#!/usr/bin/env python3
"""Randomized differential test ("soak") for moshfs.

Runs random file operations on a moshfs mount and, identically, on a plain
local reference directory, and requires the same outcome for each (success,
or the same error, and the same data read). After every round the mount, and
after `sync` the server's real directory too, must equal the reference.
Faults are injected between and during rounds: dropped replies (retries),
the server frozen (the client works offline), unmount and remount, kill -9
of the client after a sync, changes made directly on the server in a
folder the client only reads, which must show up within --attr-timeout,
and changes by "someone else" on the server in the folders the client is
working in, while its own changes are still on their way: to names it
hasn't touched since its last sync, so both sets of changes must survive
and the mount must soon show them all.

    scripts/soak.py                         # a random seed, default rounds
    scripts/soak.py --seed 42 --rounds 30   # reproduce / run longer
    scripts/soak.py --drop 7                # the server drops 1 reply in 7

Everything is decided by the seed, so a failure can be replayed. On a
mismatch it stops, prints the last operations, and keeps the directories.
Set BIN to test another build (default: target/debug/moshfs, built first).
"""

import argparse
import errno
import hashlib
import os
import random
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

ATTR_TIMEOUT = 1.0
# One operation taking longer than this is a hang: reported, and the server
# is thawed (if frozen) so the run can finish.
HANG_AFTER = 30.0
NAMES_DIRS = ["d0", "d1", "d2"]
NAMES_FILES = ["f0", "f1", "f2", "f3"]
SERVER_ONLY = "srv"  # changed only on the server; the client reads it


class Mismatch(Exception):
    pass


def mounted(path):
    """Whether something is mounted on `path`, even a dead FUSE mount."""
    return run(["findmnt", "-rn", "--mountpoint", path]).returncode == 0


def run(cmd, **kw):
    return subprocess.run(cmd, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)


class Mount:
    def __init__(self, binary, work, export, mnt, drop):
        self.binary, self.work, self.export, self.mnt, self.drop = binary, work, export, mnt, drop
        self.client = None
        self.server = None
        self.n = 0

    def up(self):
        self.n += 1
        log = open(os.path.join(self.work, f"client-{self.n}.log"), "w")
        server_log = os.path.join(self.work, f"server-{self.n}.log")
        env = dict(os.environ)
        if self.drop:
            env["MOSHFS_TEST_DROP_REPLY_EVERY"] = str(self.drop)
        self.client = subprocess.Popen(
            [self.binary, "mount", "--local", "--server-idle-exit", "60", "--attr-timeout", str(ATTR_TIMEOUT),
             "--cache-dir", os.path.join(self.work, "cache"), "--server-log", server_log, self.export, self.mnt],
            stdout=log, stderr=subprocess.STDOUT, env=env)
        for _ in range(100):
            if mounted(self.mnt):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("mount failed; see " + log.name)
        out = run(["pgrep", "-n", "-f", f"moshfs server .*--log {server_log}"]).stdout.strip()
        self.server = int(out) if out else None

    def down(self, kill=False):
        if self.client is None:
            return
        if kill:
            self.client.kill()
        else:
            self.client.send_signal(signal.SIGINT)
        try:
            self.client.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.client.kill()
            self.client.wait()
        if mounted(self.mnt):
            run(["fusermount3", "-u", "-z", self.mnt])
        for _ in range(50):
            if not mounted(self.mnt):
                break
            time.sleep(0.1)
        if kill and self.server:
            # Its client is gone without saying so: stop it (as its idle
            # timer would, eventually).
            try:
                os.kill(self.server, signal.SIGTERM)
            except ProcessLookupError:
                pass
        self.client = None

    def freeze(self):
        os.kill(self.server, signal.SIGSTOP)

    def thaw(self):
        os.kill(self.server, signal.SIGCONT)

    def sync(self):
        r = run(["sync", self.mnt], timeout=120)
        if r.returncode != 0:
            raise Mismatch(f"sync {self.mnt} failed: {r.stdout.strip()}")


def outcome(f):
    """Run f; return ('ok', value) or ('err', errno name)."""
    try:
        return ("ok", f())
    except OSError as e:
        return ("err", errno.errorcode.get(e.errno, str(e.errno)))


class Soak:
    def __init__(self, args, work):
        self.args = args
        self.rng = random.Random(args.seed)
        self.work = work
        self.E = os.path.join(work, "export")
        self.M = os.path.join(work, "mnt")
        self.R = os.path.join(work, "reference")
        for d in (self.E, self.M, self.R):
            os.makedirs(d)
        os.makedirs(os.path.join(self.E, SERVER_ONLY))
        os.makedirs(os.path.join(self.R, SERVER_ONLY))
        self.mount = Mount(args.bin, work, self.E, self.M, args.drop)
        self.history = []
        self.op_started = None  # (time, description) of the operation running
        self.hung = None
        threading.Thread(target=self.watchdog, daemon=True).start()
        # Open handles: slot -> (relative path, fd on the mount, fd on the reference)
        self.handles = {}
        self.ops_done = 0
        # Paths the client changed (or tried to) since its last sync: someone
        # else's changes stay clear of them, so neither side's are a conflict.
        self.touched = set()
        # How long the mount took to show someone else's changes, each time.
        self.caught_up = []

    # ----- random choices --------------------------------------------------

    def path(self, kind=None):
        depth = self.rng.choice([0, 1, 1, 2])
        parts = [self.rng.choice(NAMES_DIRS) for _ in range(depth)]
        last = kind or self.rng.choice(["file", "file", "dir"])
        parts.append(self.rng.choice(NAMES_FILES if last == "file" else NAMES_DIRS))
        return "/".join(parts)

    def touch(self, *paths):
        self.touched.update(paths)

    def clear_of_client(self, path):
        """Whether `path` is clear of the client's unsynced changes: not one of
        them, nor above or below one, nor a file it has open, nor another
        name of a file among them (a hard link: the same file)."""
        busy = self.touched | {p for p, _, _ in self.handles.values()}
        if any(path == b or path.startswith(b + "/") or b.startswith(path + "/") for b in busy):
            return False
        def ino(p):
            try:
                s = os.lstat(os.path.join(self.R, p))
                return s.st_ino if not stat.S_ISDIR(s.st_mode) else None
            except OSError:
                return None
        # (Open files by what is open, wherever it has been renamed to since.)
        open_files = {os.fstat(fr).st_ino for _, _, fr in self.handles.values()}
        mine = ino(path)
        return mine is None or mine not in {ino(b) for b in busy} | open_files

    def data(self):
        size = self.rng.choice([0, 1, 100, 4000, 20000, 70000, 300000])
        if self.rng.random() < 0.5:
            words = [b"alpha ", b"beta ", b"gamma ", b"delta\n", b"moshfs "]
            out = bytearray()
            while len(out) < size:
                out += self.rng.choice(words)
            return bytes(out[:size])
        return self.rng.randbytes(size)

    # ----- operations ------------------------------------------------------

    def watchdog(self):
        while True:
            time.sleep(1)
            started = self.op_started
            if started and time.time() - started[0] > HANG_AFTER and self.hung is None:
                self.hung = f"{started[1]} blocked for over {HANG_AFTER:.0f}s"
                print(f"HANG: {self.hung}; thawing the server", flush=True)
                try:
                    self.mount.thaw()
                except (ProcessLookupError, TypeError):
                    pass

    def both(self, desc, f):
        """Apply f(root) to the mount and the reference; outcomes must match."""
        self.history.append(desc)
        self.ops_done += 1
        self.op_started = (time.time(), desc)
        a = outcome(lambda: f(self.M))
        self.op_started = None
        if self.hung:
            raise Mismatch(f"hang: {self.hung}")
        b = outcome(lambda: f(self.R))
        if a != b:
            def short(o):
                s = repr(o)
                return s if len(s) < 200 else s[:200] + "..."
            raise Mismatch(f"{desc}: mount gave {short(a)}, reference gave {short(b)}")
        return a

    def random_op(self):
        r = self.rng
        kind = r.choices(
            ["write", "append", "pwrite", "truncate", "read", "mkdir", "rmdir", "unlink", "rename", "link",
             "symlink", "readlink", "chmod", "utime", "listdir", "stat", "handle"],
            weights=[10, 5, 5, 3, 8, 6, 3, 4, 8, 0 if self.args.no_links else 2, 2, 1, 2, 2, 4, 4, 6])[0]
        j = os.path.join
        if kind == "write":
            p, d = self.path("file"), self.data()
            self.touch(p)
            def f(root):
                with open(j(root, p), "wb") as fh:
                    fh.write(d)
            self.both(f"write {p} ({len(d)} bytes)", f)
        elif kind == "append":
            p, d = self.path("file"), self.data()[:5000]
            self.touch(p)
            def f(root):
                with open(j(root, p), "ab") as fh:
                    fh.write(d)
            self.both(f"append {len(d)} bytes to {p}", f)
        elif kind == "pwrite":
            p, d, off = self.path("file"), self.data()[:9000], r.choice([0, 7, 4096, 262140, 300000])
            self.touch(p)
            def f(root):
                fd = os.open(j(root, p), os.O_WRONLY)
                try:
                    os.pwrite(fd, d, off)
                finally:
                    os.close(fd)
            self.both(f"pwrite {len(d)} bytes at {off} of {p}", f)
        elif kind == "truncate":
            p, n = self.path("file"), r.choice([0, 5, 4096, 262144, 400000])
            self.touch(p)
            self.both(f"truncate {p} to {n}", lambda root: os.truncate(j(root, p), n))
        elif kind == "read":
            p = self.path("file")
            def f(root):
                with open(j(root, p), "rb") as fh:
                    return hashlib.sha256(fh.read()).hexdigest()
            self.both(f"read {p}", f)
        elif kind == "mkdir":
            p = self.path("dir")
            self.touch(p)
            self.both(f"mkdir {p}", lambda root: os.mkdir(j(root, p), 0o755))
        elif kind == "rmdir":
            p = self.path("dir")
            self.touch(p)
            self.both(f"rmdir {p}", lambda root: os.rmdir(j(root, p)))
        elif kind == "unlink":
            p = self.path("file")
            self.touch(p)
            self.both(f"unlink {p}", lambda root: os.unlink(j(root, p)))
        elif kind == "rename":
            a, b = self.path(), self.path()
            if r.random() < 0.3:
                b = a.rsplit("/", 1)[0] + "/" + b.rsplit("/", 1)[-1] if "/" in a else b
            self.touch(a, b)
            self.both(f"rename {a} -> {b}", lambda root: os.rename(j(root, a), j(root, b)))
        elif kind == "link":
            a, b = self.path("file"), self.path("file")
            self.touch(a, b)
            self.both(f"link {a} -> {b}", lambda root: os.link(j(root, a), j(root, b)))
        elif kind == "symlink":
            p, target = self.path("file"), r.choice(["f0", "../d1/f2", "/nowhere", "d0"])
            self.touch(p)
            self.both(f"symlink {p} -> {target}", lambda root: os.symlink(target, j(root, p)))
        elif kind == "readlink":
            p = self.path("file")
            self.both(f"readlink {p}", lambda root: os.readlink(j(root, p)))
        elif kind == "chmod":
            # (Directories stay searchable: one without x can't be walked
            # to compare trees.)
            p, mode = self.path(), r.choice([0o600, 0o644, 0o755, 0o700])
            self.touch(p)
            def f(root):
                full = j(root, p)
                if os.path.islink(full):
                    return None
                m = mode | 0o100 if os.path.isdir(full) and not self.args.allow_unsearchable else mode
                return os.chmod(full, m)
            self.both(f"chmod {p} {oct(mode)} (+x for a directory)", f)
        elif kind == "utime":
            p, t = self.path(), r.choice([1_000_000_000, 1_700_000_000])
            self.touch(p)
            self.both(f"utime {p} {t}", lambda root: os.utime(j(root, p), (t, t), follow_symlinks=False))
        elif kind == "listdir":
            p = r.choice(["."] + [self.path("dir") for _ in range(3)])
            self.both(f"listdir {p}", lambda root: sorted(os.listdir(j(root, p))))
        elif kind == "stat":
            p = self.path()
            def f(root):
                s = os.lstat(j(root, p))
                size = s.st_size if not stat.S_ISDIR(s.st_mode) else None
                return (stat.S_IFMT(s.st_mode), stat.S_IMODE(s.st_mode), size,
                        s.st_nlink if stat.S_ISREG(s.st_mode) else None)
            self.both(f"stat {p}", f)
        elif kind == "handle":
            self.handle_op()

    def handle_op(self):
        """Operations through files kept open across other operations."""
        r = self.rng
        slot = r.randrange(2)
        if slot not in self.handles:
            p = self.path("file")
            flags = r.choice([os.O_RDWR, os.O_RDWR | os.O_CREAT, os.O_RDWR | os.O_APPEND])
            self.touch(p)
            fds = {}
            def f(root):
                fds[root] = os.open(os.path.join(root, p), flags, 0o644)
            res = self.both(f"open {p} (slot {slot})", f)
            if res[0] == "ok":
                self.handles[slot] = (p, fds[self.M], fds[self.R])
            else:
                for fd in fds.values():
                    os.close(fd)
            return
        p, fm, fr = self.handles[slot]
        fd = {self.M: fm, self.R: fr}
        action = r.choice(["write", "read", "fstat", "close", "close"])
        if action == "write":
            d, off = self.data()[:20000], r.choice([0, 100, 300000])
            extra = f" [data {d[:8].hex()}, reference inode {os.fstat(fr).st_ino}]" if os.environ.get("SOAK_DEBUG") else ""
            self.both(f"pwrite {len(d)} at {off} via handle on {p}{extra}", lambda root: os.pwrite(fd[root], d, off))
        elif action == "read":
            self.both(f"read via handle on {p}",
                      lambda root: hashlib.sha256(os.pread(fd[root], 1 << 20, 0)).hexdigest())
        elif action == "fstat":
            self.both(f"fstat via handle on {p}", lambda root: os.fstat(fd[root]).st_size)
        else:
            self.both(f"close handle on {p}", lambda root: os.close(fd[root]))
            del self.handles[slot]

    def close_handles(self):
        for slot, (p, fm, fr) in list(self.handles.items()):
            for fd in (fm, fr):
                try:
                    os.close(fd)
                except OSError:
                    pass
            del self.handles[slot]

    # ----- comparing trees -------------------------------------------------

    @staticmethod
    def snapshot(root, skip=()):
        tree = {}
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = os.path.relpath(dirpath, root)
            for name in dirnames + filenames:
                rel = os.path.normpath(os.path.join(rel_dir, name))
                if rel.split("/")[0] in skip:
                    continue
                full = os.path.join(dirpath, name)
                s = os.lstat(full)
                kind = stat.S_IFMT(s.st_mode)
                entry = [kind]
                if stat.S_ISLNK(s.st_mode):
                    entry.append(os.readlink(full))
                else:
                    entry.append(oct(stat.S_IMODE(s.st_mode)))
                if stat.S_ISREG(s.st_mode):
                    with open(full, "rb") as fh:
                        entry += [s.st_size, s.st_nlink, hashlib.sha256(fh.read()).hexdigest()[:16]]
                tree[rel] = tuple(entry)
        return tree

    def compare(self, where, root, skip=()):
        got, want = self.snapshot(root, skip), self.snapshot(self.R, skip)
        if got != want:
            lines = []
            for k in sorted(set(got) | set(want)):
                if got.get(k) != want.get(k):
                    lines.append(f"    {k}: {where} {got.get(k)}  reference {want.get(k)}")
            raise Mismatch(f"{where} differs from the reference:\n" + "\n".join(lines[:20]))

    # ----- server-side changes ---------------------------------------------

    def server_changes(self):
        """Change the server-only folder directly; the mount must see it."""
        r = self.rng
        for _ in range(r.randint(1, 4)):
            p = f"{SERVER_ONLY}/{r.choice(NAMES_FILES)}"
            full = os.path.join(self.E, p)
            if r.random() < 0.7:
                with open(full, "wb") as fh:
                    fh.write(f"server {r.random()}\n".encode())
                self.history.append(f"(on the server) write {p}")
            elif os.path.exists(full):
                os.unlink(full)
                self.history.append(f"(on the server) unlink {p}")
        shutil.rmtree(os.path.join(self.R, SERVER_ONLY))
        shutil.copytree(os.path.join(self.E, SERVER_ONLY), os.path.join(self.R, SERVER_ONLY))
        # Visible within --attr-timeout normally; but if the server was slow
        # to answer (over 1.5 s, e.g. busy syncing its disk), the client
        # uses its cache for 5 s before asking again. Fail only if the mount
        # never catches up.
        deadline = time.time() + 12
        while True:
            time.sleep(0.5)
            try:
                self.compare("the mount's server-only folder", self.M)
                return
            except (Mismatch, OSError):
                # (OSError: a listing from the cache still names a file the
                # server has deleted; looking it up asks the server.)
                if time.time() > deadline:
                    raise

    def others_change(self):
        """Someone else changes the server's copy of the client's folders,
        directly (not through moshfs): one change, clear of the client's
        unsynced ones. Made on the reference too."""
        r, j = self.rng, os.path.join
        kinds = ["write", "write", "append", "unlink", "mkdir", "rmdir", "rename", "rename", "chmod", "symlink"]
        if not self.args.no_links:
            kinds.append("link")
        kind = r.choice(kinds)
        for _ in range(20):
            if kind in ("write", "append"):
                p, d = self.path("file"), self.data()[:20000]
                mode = "wb" if kind == "write" else "ab"
                def f(root, p=p, d=d, mode=mode):
                    with open(j(root, p), mode) as fh:
                        fh.write(d)
                desc, paths = f"{kind} {p} ({len(d)} bytes)", [p]
            elif kind == "unlink":
                p = self.path("file")
                f, desc, paths = (lambda root, p=p: os.unlink(j(root, p))), f"unlink {p}", [p]
            elif kind == "mkdir":
                p = self.path("dir")
                f, desc, paths = (lambda root, p=p: os.mkdir(j(root, p), 0o755)), f"mkdir {p}", [p]
            elif kind == "rmdir":
                p = self.path("dir")
                f, desc, paths = (lambda root, p=p: os.rmdir(j(root, p))), f"rmdir {p}", [p]
            elif kind == "rename":
                a, b = self.path(), self.path()
                f, desc, paths = (lambda root, a=a, b=b: os.rename(j(root, a), j(root, b))), f"rename {a} -> {b}", [a, b]
            elif kind == "chmod":
                p, m = self.path(), r.choice([0o600, 0o644, 0o755])
                def f(root, p=p, m=m):
                    full = j(root, p)
                    if not os.path.islink(full):
                        os.chmod(full, m | 0o100 if os.path.isdir(full) else m)
                desc, paths = f"chmod {p} {oct(m)}", [p]
            elif kind == "symlink":
                p, t = self.path("file"), r.choice(["f0", "../d1/f2", "/nowhere"])
                f, desc, paths = (lambda root, p=p, t=t: os.symlink(t, j(root, p))), f"symlink {p} -> {t}", [p]
            else:
                a, b = self.path("file"), self.path("file")
                f, desc, paths = (lambda root, a=a, b=b: os.link(j(root, a), j(root, b), follow_symlinks=False)), f"link {a} -> {b}", [a, b]
            # (Going through a symlink reaches its target, which must be
            # clear too: so leave symlinks alone, as a written file or as a
            # directory on the way.)
            def via_link(p, last):
                parts = p.split("/")
                return any(os.path.islink(j(self.R, *parts[:i])) for i in range(1, len(parts) + last))
            through_link = any(via_link(p, kind in ("write", "append")) for p in paths)
            if all(self.clear_of_client(p) for p in paths) and not through_link:
                break
        else:
            return  # nothing clear of the client's changes this time
        at = time.time()
        if os.environ.get("SOAK_DEBUG"):
            def info(p):
                try:
                    st = os.lstat(os.path.join(self.E, p))
                    return f"{st.st_ino}/{st.st_nlink}/{st.st_mtime_ns}"
                except OSError:
                    return "-"
            desc += " [" + " ".join(f"{p}={info(p)}" for p in paths) + "]"
        got, want = outcome(lambda: f(self.E)), outcome(lambda: f(self.R))
        self.history.append(f"(someone else on the server, at {at:.3f}) {desc}: {got[0] if got[0] == 'ok' else got[1]}")
        if got != want:
            raise Mismatch(f"someone else's {desc} went differently on the server ({got}) and on the "
                           f"reference ({want}): the two differ there, though the client hasn't changed it")

    def catch_up(self):
        """The mount must soon show what someone else changed."""
        start = time.time()
        while True:
            try:
                self.compare("the mount after someone else's changes", self.M, skip=(SERVER_ONLY,))
                break
            except (Mismatch, OSError) as e:
                # (OSError: a name went away between listing and looking.)
                if time.time() - start > 15:
                    if isinstance(e, OSError):
                        raise Mismatch(f"the mount still lists {e.filename}, which isn't there") from e
                    raise
                time.sleep(0.05)
        self.caught_up.append(time.time() - start)

    # ----- rounds ----------------------------------------------------------

    def round(self, n):
        r = self.rng
        fault = r.choice(["none", "none", "offline", "remount", "kill", "server", "others"])
        fault = self.args.fault or fault
        ops = self.args.ops
        print(f"round {n + 1}/{self.args.rounds}: {ops} operations, fault: {fault}", flush=True)
        frozen_at = r.randrange(ops // 4, ops // 2) if fault == "offline" else -1
        thaw_at = frozen_at + min(40, ops // 4)
        others_at = set(r.sample(range(ops), min(5, ops))) if fault == "others" else set()
        for i in range(ops):
            if i in others_at:
                for _ in range(r.randint(1, 3)):
                    self.others_change()
                self.catch_up()
            if i == frozen_at:
                self.history.append("(server frozen: offline)")
                self.mount.freeze()
            if i == thaw_at:
                self.history.append("(server thawed)")
                self.mount.thaw()
            self.random_op()
            if self.args.check_every and (i + 1) % self.args.check_every == 0 and frozen_at <= i < thaw_at:
                pass  # (offline: keep it cheap)
            elif self.args.check_every and (i + 1) % self.args.check_every == 0:
                self.compare(f"the mount (checked after operation {self.ops_done})", self.M, skip=(SERVER_ONLY,))
            if self.args.pace:
                time.sleep(self.args.pace / 1000)
        if fault == "offline" and thaw_at >= ops:
            self.mount.thaw()
        self.compare("the mount", self.M, skip=(SERVER_ONLY,))
        self.close_handles()
        self.mount.sync()
        self.touched.clear()
        self.compare("the server", self.E, skip=(SERVER_ONLY,))
        if fault == "remount":
            self.history.append("(unmount, mount again)")
            self.mount.down()
            self.mount.up()
            self.compare("the mount after remounting", self.M, skip=(SERVER_ONLY,))
        elif fault == "kill":
            self.history.append("(kill -9 the client after sync, mount again)")
            self.mount.down(kill=True)
            self.mount.up()
            self.compare("the mount after kill -9 and remounting", self.M, skip=(SERVER_ONLY,))
        elif fault == "server":
            self.server_changes()

    def main(self):
        self.mount.up()
        try:
            for n in range(self.args.rounds):
                self.round(n)
        finally:
            try:
                self.mount.thaw()
            except (ProcessLookupError, TypeError):
                pass
            self.close_handles()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--rounds", type=int, default=12)
    ap.add_argument("--ops", type=int, default=200, help="operations per round")
    ap.add_argument("--drop", type=int, default=0, help="the server drops 1 in N replies")
    ap.add_argument("--keep", action="store_true", help="keep the directories even on success")
    ap.add_argument("--no-links", action="store_true", help="make no hard links")
    ap.add_argument("--check-every", type=int, default=0,
                    help="also compare the trees after every N operations (finds the first one that differs)")
    ap.add_argument("--pace", type=float, default=0, help="milliseconds to wait between operations "
                    "(lets attributes expire mid-round, as on a slow or busy machine)")
    ap.add_argument("--fault", choices=["none", "offline", "remount", "kill", "server", "others"],
                    help="use this fault in every round (default: a random one each round)")
    ap.add_argument("--allow-unsearchable", action="store_true",
                    help="let chmod take x off directories (trees can't be compared then)")
    args = ap.parse_args()
    if args.seed is None:
        args.seed = random.randrange(1 << 32)
    if "BIN" in os.environ:
        args.bin = os.path.realpath(os.environ["BIN"])
    else:
        here = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        if run(["cargo", "build", "-q"], cwd=here).returncode != 0:
            sys.exit("build failed")
        args.bin = os.path.join(here, "target/debug/moshfs")
    work = tempfile.mkdtemp(prefix="moshfs-soak.", dir=os.environ.get("TMPDIR"))
    print(f"seed {args.seed} (replay: scripts/soak.py --seed {args.seed} --rounds {args.rounds} "
          f"--ops {args.ops}{f' --drop {args.drop}' if args.drop else ''}"
          f"{' --no-links' if args.no_links else ''}{' --allow-unsearchable' if args.allow_unsearchable else ''}"
          f"{f' --pace {args.pace:g}' if args.pace else ''}{f' --fault {args.fault}' if args.fault else ''})",
          flush=True)
    soak = Soak(args, work)
    start = time.time()
    try:
        soak.main()
    except Mismatch as e:
        print(f"\nMISMATCH after {soak.ops_done} operations: {e}")
        print("last operations:")
        for h in soak.history[-25:]:
            print("   ", h)
        with open(os.path.join(work, "history.txt"), "w") as fh:
            fh.write("\n".join(soak.history) + "\n")
        print(f"all {len(soak.history)} operations: {os.path.join(work, 'history.txt')}")
        if os.environ.get("SOAK_PAUSE"):
            # A debugging aid: look at the mount as it was.
            print(f"(still mounted on {soak.M} for {os.environ['SOAK_PAUSE']}s)", flush=True)
            time.sleep(float(os.environ["SOAK_PAUSE"]))
        soak.mount.down()
        print(f"directories kept in {work}")
        sys.exit(1)
    except Exception:
        soak.mount.down()
        print(f"directories kept in {work}")
        raise
    soak.mount.down()
    print(f"ALL MATCHED: {soak.ops_done} operations in {time.time() - start:.0f}s")
    if soak.caught_up:
        t = sorted(soak.caught_up)
        print(f"someone else's changes showed after {t[len(t) // 2]:.2f}s (median), {t[-1]:.2f}s (slowest), "
              f"{len(t)} times")
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
