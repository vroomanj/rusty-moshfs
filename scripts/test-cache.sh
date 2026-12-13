#!/usr/bin/env bash
# Tests for the client cache: offline use (including creating, renaming and
# deleting), conflicts over content and names, and surviving a crash.
# The "network outage" is simulated by freezing the server process
# (SIGSTOP), which looks to the client exactly like a dead link.
#
#   scripts/test-cache.sh
#
# Set BIN to test another build (default: target/debug/moshfs).

set -u
if [ -z "${BIN:-}" ]; then
    cargo build -q || exit 1
    BIN=target/debug/moshfs
fi
BIN=$(realpath "$BIN")
W=$(mktemp -d "${TMPDIR:-/tmp}/moshfs-cache-test.XXXXXX")
E=$W/export   # the server's directory: the ground truth
M=$W/mnt
mkdir -p "$E" "$M"
fail=0
CLIENT=

check() {
    local desc=$1
    shift
    if "$@"; then echo "ok    $desc"; else echo "FAIL  $desc"; fail=1; fi
}

# mount NAME [options...]: mount with cache dir $W/cache-NAME, log $W/NAME.log
mount_fs() {
    local name=$1
    shift
    "$BIN" --local --server-idle-exit 60 --cache-dir "$W/cache-$name" \
        --server-log "$W/server-$name.log" "$@" "$E" "$M" >>"$W/$name.log" 2>&1 &
    CLIENT=$!
    for _ in $(seq 50); do findmnt "$M" >/dev/null && break; sleep 0.2; done
    SERVER=$(pgrep -n -f "moshfs server .*--log $W/server-$name.log")
}

unmount_fs() {
    kill -INT "$CLIENT" 2>/dev/null
    wait "$CLIENT" 2>/dev/null
    # `wait` only waits for our own children; make sure it's really gone.
    for _ in $(seq 50); do findmnt "$M" >/dev/null || break; sleep 0.2; done
}

freeze() { kill -STOP "$SERVER"; }
thaw() { kill -CONT "$SERVER"; }

# elapsed COMMAND...: run it, print the seconds it took to stdout's last line
elapsed() {
    local t0=$EPOCHREALTIME
    "$@" >/dev/null
    echo "$EPOCHREALTIME - $t0" | bc
}

fast() { [ "$(echo "$1 < $2" | bc)" = 1 ]; }

# --- 1. offline reads and edits ------------------------------------------
echo "== offline"
echo original >"$E/notes.txt"
mkdir "$E/dir" && echo a >"$E/dir/a"
mount_fs offline
cat "$M/notes.txt" "$M/dir/a" >/dev/null # warm the cache
ls "$M/dir" >/dev/null
sleep 4 # let cached attributes go stale, so the cache must decide on its own

freeze
t=$(elapsed cat "$M/notes.txt")
check "server frozen: cached file still readable (${t}s)" fast "$t" 2
check "  ...with the right content" [ "$(cat "$M/notes.txt")" = original ]
check "  ...and the cached directory listable" [ "$(ls "$M/dir")" = a ]
t=$(elapsed bash -c "echo 'added offline' >>'$M/notes.txt'")
check "edit while offline returns at once (${t}s)" fast "$t" 0.5
check "  ...and reads back from the cache" [ "$(cat "$M/notes.txt")" = "$(printf 'original\nadded offline')" ]
check "  ...but hasn't reached the frozen server" [ "$(cat "$E/notes.txt")" = original ]
thaw
sync "$M" # waits for the upload (reconnecting if the connection timed out)
check "server back: the edit is uploaded" [ "$(cat "$E/notes.txt")" = "$(printf 'original\nadded offline')" ]
unmount_fs

# --- 2. conflict, default policy (keep both) -------------------------------
echo "== conflict: keep both"
echo v1 >"$E/doc.txt"
mount_fs keep
cat "$M/doc.txt" >/dev/null
freeze
echo "edited on the server" >"$E/doc.txt" # someone else, while we're cut off
echo "edited on the client" >"$M/doc.txt"
thaw
sync "$M"
copy=$(ls "$E"/doc.moshfs-conflict-*.txt 2>/dev/null | head -1)
check "the server's version stays in place" [ "$(cat "$E/doc.txt")" = "edited on the server" ]
check "  ...with exactly one conflict copy" [ "$(ls "$E" | grep -c '^doc.moshfs-conflict')" = 1 ]
check "the client's version is saved as a conflict copy" [ -n "$copy" -a "$(cat "${copy:-/nonexistent}" 2>/dev/null)" = "edited on the client" ]
check "the client log reports the conflict" grep -q CONFLICT "$W/keep.log"
sleep 4 # cached attributes expire
check "the mount now shows the server's version" [ "$(cat "$M/doc.txt")" = "edited on the server" ]
unmount_fs

# --- 2b. conflict found even if the file was open before the change ------
echo "== conflict: file already open"
python3 -c "open('$E/open-doc.txt', 'w').write('A' * 100000)"
mount_fs openconflict
python3 -I - "$M/open-doc.txt" "$E/open-doc.txt" <<'PY'
import os, sys, time
mounted, on_server = sys.argv[1], sys.argv[2]
fd = os.open(mounted, os.O_RDWR)
os.pread(fd, 10, 0)                         # open and read: cached, unchanged
time.sleep(4)                               # cached attributes go stale
open(on_server, "w").write("B" * 100000)    # someone else changes it
os.stat(mounted)                            # the mount checks with the server
os.pwrite(fd, b"CLIENT", 0)                 # then write through the open file
os.close(fd)
PY
sync "$M"
copy=$(ls "$E"/open-doc.moshfs-conflict-*.txt 2>/dev/null | head -1)
check "the server's version stays whole (not merged with the client's edit)" \
    [ "$(python3 -c "print(open('$E/open-doc.txt').read() == 'B' * 100000)")" = True ]
check "  ...and the client's version is the conflict copy" \
    [ "$(python3 -c "print(open('${copy:-/nonexistent}').read() == 'CLIENT' + 'A' * 99994)" 2>/dev/null)" = True ]
unmount_fs

# --- 3. conflict, --on-conflict=overwrite ---------------------------------
echo "== conflict: overwrite"
echo v1 >"$E/doc2.txt"
mount_fs overwrite --on-conflict=overwrite
cat "$M/doc2.txt" >/dev/null
freeze
echo "edited on the server" >"$E/doc2.txt"
echo "edited on the client" >"$M/doc2.txt"
thaw
sync "$M"
check "the client's version replaces the server's" [ "$(cat "$E/doc2.txt")" = "edited on the client" ]
check "  ...and no conflict copy is made" bash -c "! ls '$E'/doc2.moshfs-conflict-* 2>/dev/null"
unmount_fs

# --- 4. creating, renaming and deleting while offline ---------------------
echo "== offline: create, rename, delete"
mkdir "$E/proj" && echo keep >"$E/proj/keep.txt" && echo gone >"$E/proj/old.txt"
mount_fs ns
ls "$M/proj" >/dev/null # the listing is now cached
sleep 4
freeze
t=$(elapsed bash -c "mkdir '$M/proj/new' && echo hello >'$M/proj/new/a.txt' &&
    mv '$M/proj/new/a.txt' '$M/proj/new/b.txt' && rm '$M/proj/old.txt' &&
    ln -s b.txt '$M/proj/new/link' && mkdir '$M/proj/tmp' && rmdir '$M/proj/tmp' &&
    mv '$M/proj/new' '$M/proj/renamed'")
check "8 offline changes (mkdir, create, rename, delete, symlink...) take ${t}s" fast "$t" 3
check "  ...the mount shows the result at once" [ "$(ls "$M/proj" | tr '\n' ' ')" = "keep.txt renamed " ]
check "  ...including contents and symlinks" \
    [ "$(cat "$M/proj/renamed/b.txt")" = hello -a "$(readlink "$M/proj/renamed/link")" = b.txt ]
check "  ...while the frozen server still has the old tree" [ "$(ls "$E/proj" | tr '\n' ' ')" = "keep.txt old.txt " ]
thaw
sync "$M"
check "server back: it has the same tree" [ "$(cd "$E/proj" && find . | sort | tr '\n' ' ')" = \
    ". ./keep.txt ./renamed ./renamed/b.txt ./renamed/link " ]
check "  ...with the right content and link" \
    [ "$(cat "$E/proj/renamed/b.txt")" = hello -a "$(readlink "$E/proj/renamed/link")" = b.txt ]
unmount_fs

# --- 5. name conflicts -----------------------------------------------------
echo "== conflicts: names"
mkdir "$E/c" && echo original >"$E/c/del.txt" && echo "client's file" >"$E/c/src.txt"
mount_fs names
ls "$M/c" >/dev/null && cat "$M/c/del.txt" >/dev/null
freeze
# Each line: the server side changes first, then the client, unaware.
echo "server's" >"$E/c/same.txt";            echo "client's" >"$M/c/same.txt"
echo "changed on the server" >"$E/c/del.txt"; rm "$M/c/del.txt"
echo "server's target" >"$E/c/target.txt";   mv "$M/c/src.txt" "$M/c/target.txt"
mkdir "$E/c/shared" && echo s >"$E/c/shared/from-server"
mkdir "$M/c/shared" && echo c >"$M/c/shared/from-client"
thaw
sync "$M"
same_copy=$(ls "$E"/c/same.moshfs-conflict-*.txt 2>/dev/null | head -1)
target_copy=$(ls "$E"/c/target.moshfs-conflict-*.txt 2>/dev/null | head -1)
check "both created same.txt: the server's stays" [ "$(cat "$E/c/same.txt")" = "server's" ]
check "  ...and the client's is next to it" [ -n "$same_copy" -a "$(cat "${same_copy:-/nonexistent}" 2>/dev/null)" = "client's" ]
check "deleted a file changed on the server: it is kept" [ "$(cat "$E/c/del.txt")" = "changed on the server" ]
check "renamed onto a name the server took: theirs stays" [ "$(cat "$E/c/target.txt")" = "server's target" ]
check "  ...and the client's file is next to it" [ -n "$target_copy" -a "$(cat "${target_copy:-/nonexistent}" 2>/dev/null)" = "client's file" ]
check "  ...and moved away from its old name" [ ! -e "$E/c/src.txt" ]
check "both created shared/: merged" [ -f "$E/c/shared/from-server" -a -f "$E/c/shared/from-client" ]
check "the log reports 3 conflicts" [ "$(grep -c CONFLICT "$W/names.log")" = 3 ]
sleep 4
check "the mount shows the server's state again" \
    [ "$(cat "$M/c/same.txt")" = "server's" -a "$(cat "$M/c/del.txt")" = "changed on the server" ]
unmount_fs

# --- 6. only the changed parts of a file are uploaded ----------------------
echo "== partial uploads"
head -c 20000000 /dev/urandom >"$E/big.bin"
cp "$E/big.bin" "$W/big.ref"
export MOSHFS_TEST_TRACE=1 # the server logs each commit's size
mount_fs delta
unset MOSHFS_TEST_TRACE
cat "$M/big.bin" >/dev/null # cache it
for f in "$M/big.bin" "$W/big.ref"; do
    printf PATCHED | dd of="$f" bs=1 seek=12345678 conv=notrunc status=none
    echo "appended line" >>"$f"
done
sync "$M"
commits() { grep -o 'Commit big.bin len=[0-9]* base=true patch=[a-z0-9 ]*' "$W/server-delta.log"; }
check "two small edits to a 20 MB file: content right" cmp -s "$W/big.ref" "$E/big.bin"
check "  ...and only the changed bytes were sent ($(commits | sed 's/.*len=\([0-9]*\).*/\1/' | tr '\n' '+')0)" \
    [ "$(commits | grep -c patch=1)" = 2 -a "$(commits | sed 's/.*len=\([0-9]*\).*/\1/' | sort -n | tail -1)" -lt 100 ]
for f in "$M/big.bin" "$W/big.ref"; do
    python3 -I -c "import sys; f = open(sys.argv[1], 'r+b'); f.truncate(1000); f.seek(5000); f.write(b'X'); f.close()" "$f"
done
sync "$M"
check "truncate, then write past the cut: the gap reads as zeros" cmp -s "$W/big.ref" "$E/big.bin"
cat "$M/big.bin" >/dev/null
freeze
echo "server's change" >>"$E/big.bin"
printf CLIENT | dd of="$M/big.bin" bs=1 seek=10 conv=notrunc status=none
printf CLIENT | dd of="$W/big.ref" bs=1 seek=10 conv=notrunc status=none
thaw
sync "$M"
copy=$(ls "$E"/big.moshfs-conflict-*.bin 2>/dev/null | head -1)
check "a patch onto a file changed meanwhile isn't applied" grep -q "server's change" "$E/big.bin"
check "  ...the whole file goes to the conflict copy instead" cmp -s "$W/big.ref" "${copy:-/nonexistent}"
unmount_fs

# --- 7. only the parts of a file that are read are downloaded --------------
echo "== partial downloads"
head -c 50000000 /dev/urandom >"$E/data.bin"
head -c 20000000 /dev/urandom >"$E/changing.bin"
head -c 30000000 /dev/urandom >"$E/edit.bin" && cp "$E/edit.bin" "$W/edit.ref"
export MOSHFS_TEST_TRACE=1 # the server logs each piece it sends
mount_fs fetch
unset MOSHFS_TEST_TRACE
pieces() { grep -c "ReadPath { path: \[$(printf %s "$1" | od -An -tu1 | xargs | tr ' ' ',' | sed 's/,/, /g')\]" "$W/server-fetch.log"; }
dd if="$M/data.bin" bs=4096 skip=7324 count=1 status=none >"$W/piece"
dd if="$E/data.bin" bs=4096 skip=7324 count=1 status=none >"$W/piece.ref"
check "4 KB from the middle of a 50 MB file: right bytes" cmp -s "$W/piece" "$W/piece.ref"
check "  ...fetching $(pieces data.bin) of its 191 pieces" [ "$(pieces data.bin)" -le 10 ]
check "reading all of it: identical" cmp -s "$M/data.bin" "$E/data.bin"
n=$(pieces data.bin)
cat "$M/data.bin" >/dev/null
check "  ...and reading it again fetches nothing more" [ "$(pieces data.bin)" = "$n" ]
python3 -I - "$M/changing.bin" "$E/changing.bin" <<'PY'
import os, sys
mounted, on_server = sys.argv[1], sys.argv[2]
fd = os.open(mounted, os.O_RDONLY)
os.pread(fd, 4096, 0)                   # fetch the first pieces
new = os.urandom(20_000_000)
with open(on_server, "wb") as f:        # meanwhile, someone rewrites it
    f.write(new)
got = os.pread(fd, 4096, 15_000_000)    # a piece not fetched yet
sys.exit(0 if got == new[15_000_000:15_004_096] else 1)
PY
check "file rewritten on the server while partly cached: later reads get the new version, not a mix" [ $? = 0 ]
printf EDITS | dd of="$M/edit.bin" bs=1 seek=20000000 conv=notrunc status=none
printf EDITS | dd of="$W/edit.ref" bs=1 seek=20000000 conv=notrunc status=none
sync "$M"
check "writing into a partly fetched file: content right" cmp -s "$W/edit.ref" "$E/edit.bin"
check "  ...and only the change was uploaded" grep -q "Commit edit.bin len=5 base=true patch=1 ranges" "$W/server-fetch.log"
unmount_fs

# --- 8. replaying changes the server applied but never confirmed ----------
echo "== replay after an interrupted mount"
export MOSHFS_TEST_DROP_REPLY_EVERY=1 # the server applies changes but every reply is lost
mount_fs replay
unset MOSHFS_TEST_DROP_REPLY_EVERY
echo hello >"$M/fresh.txt"
ln -s fresh.txt "$M/fresh-link"
mkfifo "$M/fresh-fifo"
sleep 2
kill -9 "$CLIENT"
wait "$CLIENT" 2>/dev/null
fusermount3 -u -z "$M"
kill -9 "$SERVER"
check "the creates reached the server before the mount died" [ -e "$E/fresh.txt" -a -L "$E/fresh-link" -a -p "$E/fresh-fifo" ]
mount_fs replay # replays them; the new server says "already exists"
sync "$M"
check "replayed creates are recognised as already done" [ "$(ls "$E" | grep -c "^fresh.*moshfs-conflict")" = 0 ]
check "  ...and the file's content still arrives" [ "$(cat "$E/fresh.txt")" = hello ]
check "  ...with no conflict reported" bash -c "! grep -q CONFLICT '$W/replay.log'"
unmount_fs

# --- 9. --timeout applies to programs, not to the upload queue ------------
echo "== --timeout and queued changes"
echo start >"$E/timeout.txt"
mount_fs timeout --timeout 2
cat "$M/timeout.txt" >/dev/null
freeze
for i in 1 2 3; do echo "line $i" >>"$M/timeout.txt"; done
sleep 5 # longer than --timeout, shorter than the connection's idle timeout
thaw
sync "$M"
check "changes queued during an outage longer than --timeout all arrive" \
    [ "$(cat "$E/timeout.txt")" = "$(printf 'start\nline 1\nline 2\nline 3')" ]
check "  ...without being reported as failed" bash -c "! grep -q ERROR '$W/timeout.log'"
unmount_fs

# --- 10. a log that can't be written doesn't take the mount down -----------
echo "== unwritable log"
echo v1 >"$E/nolog.txt"
"$BIN" --local --server-idle-exit 60 --cache-dir "$W/cache-nolog" \
    --server-log "$W/server-nolog.log" "$E" "$M" 2>/dev/full >/dev/null &
CLIENT=$!
for _ in $(seq 50); do findmnt "$M" >/dev/null && break; sleep 0.2; done
SERVER=$(pgrep -n -f "moshfs server .*--log $W/server-nolog.log")
check "mounting works with stderr failing (like a closed terminal)" findmnt "$M"
cat "$M/nolog.txt" >/dev/null
freeze
echo "server's" >"$E/nolog.txt"
echo "client's" >"$M/nolog.txt"
thaw
check "  ...and a conflict (which logs a message) still completes" timeout 30 sync "$M"
check "  ...with both versions kept" [ "$(ls "$E" | grep -c '^nolog.moshfs-conflict')" = 1 ]
unmount_fs

# --- 11. queued changes and directories -----------------------------------
echo "== a queued chmod doesn't hide a directory's contents"
mkdir "$E/perm" && touch "$E/perm/a" "$E/perm/b"
export MOSHFS_TEST_LATENCY_MS=500 # so the chmod is still on its way during the ls
mount_fs chmoddir
unset MOSHFS_TEST_LATENCY_MS
chmod 700 "$M/perm"
check "listing it at once shows the server's files" [ "$(ls "$M/perm" | tr '\n' ' ')" = "a b " ]
sync "$M"
unmount_fs

echo "== a file under a conflict name follows its folder"
mkdir "$E/rd"
mount_fs redir
ls "$M/rd" >/dev/null
freeze
echo theirs >"$E/rd/f"
echo ours >"$M/rd/f"
mv "$M/rd" "$M/rd2"
echo more >>"$M/rd2/f"
thaw
sync "$M"
copy=$(ls "$E"/rd2/f.moshfs-conflict-* 2>/dev/null | head -1)
check "their file is untouched" [ "$(cat "$E/rd2/f")" = theirs ]
check "  ...and ours, with the later edit, is the one conflict copy" \
    [ "$(ls "$E/rd2" | grep -c moshfs-conflict)" = 1 -a "$(cat "${copy:-/nonexistent}" 2>/dev/null)" = "$(printf 'ours\nmore')" ]
unmount_fs

echo "== edit, then delete, while offline"
echo original >"$E/gone.txt"
mount_fs editdel
cat "$M/gone.txt" >/dev/null
freeze
echo edit >>"$M/gone.txt"
rm "$M/gone.txt"
thaw
sync "$M"
check "the file is gone from the server" [ ! -e "$E/gone.txt" ]
check "  ...with no conflict copy left behind" [ "$(ls "$E" | grep -c '^gone.moshfs-conflict')" = 0 ]
unmount_fs

# --- 12. open files ---------------------------------------------------------
echo "== open files"
python3 -c "open('$E/old.txt', 'w').write('old file')" && touch -d '2001-02-03 04:05:06' "$E/old.txt"
head -c 2000000 /dev/urandom >"$E/huge.bin" # bigger than --max-cached-file below
echo clean >"$E/clean.txt"
mount_fs openfiles --max-cached-file 1M
python3 -I - "$M/old.txt" "$(date -d '2001-02-03 04:05:06' +%s)" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
os.read(fd, 100)
sys.exit(0 if int(os.fstat(fd).st_mtime) == int(os.stat(sys.argv[1]).st_mtime) == int(sys.argv[2]) else 1)
PY
check "an open file shows the server's mtime, not when it was fetched" [ $? = 0 ]
python3 -I - "$M/huge.bin" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND)
os.write(fd, b"0123456789")
sys.exit(0 if os.fstat(fd).st_size == 2_000_010 else 1)
PY
check "a file too big to cache: fstat after a write shows the new size" [ $? = 0 ]
printf 'AAAAAAAA' >"$M/mapped.bin"
python3 -I - "$M/mapped.bin" <<'PY'
import mmap, os, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_APPEND)
m = mmap.mmap(fd, 8)
m[0:2] = b"ZZ"      # change the start through a shared mapping
m.flush()
m.close()
os.close(fd)
PY
sync "$M"
check "mmap writes through an O_APPEND descriptor land in place" [ "$(cat "$E/mapped.bin")" = ZZAAAAAA ]
cat "$M/clean.txt" >/dev/null
freeze
echo "unrelated change" >"$M/other.txt"
t=$(elapsed python3 -I -c "import os, sys; fd = os.open(sys.argv[1], os.O_RDONLY); os.fsync(fd)" "$M/clean.txt")
thaw
check "offline, fsync of an unchanged file returns at once (${t}s)" fast "$t" 1
sync "$M"
unmount_fs

# --- 13. starting up --------------------------------------------------------
echo "== startup"
export SSH_CONNECTION="198.51.100.7 40000 192.0.2.1 22" # the server "sees" itself at an unreachable address
mount_fs fallback
unset SSH_CONNECTION
check "an unreachable advertised address falls back to the host name" findmnt "$M"
unmount_fs
# `exec`, so $! is moshfs itself, not a wrapper subshell.
(cd "$W" && exec "$BIN" --local --server-idle-exit 60 --cache-dir "$W/cache-rel" --server-log rel.log \
    "$E" "$M" >"$W/rel.log.client" 2>&1) &
CLIENT=$!
for _ in $(seq 50); do findmnt "$M" >/dev/null && break; sleep 0.2; done
check "a relative --server-log path is where it was given" [ -s "$W/rel.log" ]
check "  ...and readable by its owner only" [ "$(stat -c %a "$W/rel.log")" = 600 ]
unmount_fs
"$BIN" --local --server-idle-exit 600 --cache-dir "$W/cache-fail" --server-log "$W/server-fail.log" "$E" /sys \
    >"$W/fail.log" 2>&1
sleep 2
check "a mount that fails says so" grep -q "mount failed" "$W/fail.log"
check "  ...and its server doesn't linger" bash -c "! pgrep -f '[m]oshfs server .*--log $W/server-fail.log' >/dev/null"

# --- 14. connections, signals, hard links ----------------------------------
echo "== Ctrl-C while starting"
"$BIN" --local --server-idle-exit 600 --cache-dir "$W/cache-early" --server-log "$W/server-early.log" \
    "$E" "$M" >"$W/early.log" 2>&1 &
CLIENT=$!
sleep 0.05
kill -INT "$CLIENT"
for _ in $(seq 50); do kill -0 "$CLIENT" 2>/dev/null || break; sleep 0.2; done
check "the client exits" bash -c "! kill -0 $CLIENT 2>/dev/null"
check "  ...leaving nothing mounted" bash -c "! findmnt '$M' >/dev/null"
sleep 1
check "  ...and no server behind" bash -c "! pgrep -f '[m]oshfs server .*--log $W/server-early.log' >/dev/null"
unmount_fs

echo "== prefetching a directory's small files"
mkdir "$E/many" && for i in $(seq 60); do echo "content of file $i" >"$E/many/f$i"; done
mount_fs prefetch
ok=0
for i in $(seq 60); do [ "$(cat "$M/many/f$i")" = "content of file $i" ] && ok=$((ok + 1)); done
check "60 small files read through the mount (prefetched): all right ($ok)" [ "$ok" = 60 ]
echo "changed on the server" >"$E/many/f50"
sleep 4 # past --attr-timeout
check "  ...and a prefetched file changed on the server shows the change" [ "$(cat "$M/many/f50")" = "changed on the server" ]
unmount_fs

echo "== a name looked up while missing, then created on the server"
mount_fs negative
check "a missing name is missing" bash -c "! test -e '$M/appears-later'"
echo hello >"$E/appears-later"
sleep 4 # past --attr-timeout: neither the kernel nor the cache may still say "missing"
check "  ...and shows up once the server has it" [ "$(cat "$M/appears-later" 2>/dev/null)" = hello ]
unmount_fs

echo "== a file added on the server to a folder this client just changed"
mount_fs shared-dir
mkdir "$E/both"
ls "$M/both" >/dev/null
echo mine >"$M/both/mine"
sync "$M"
echo theirs >"$E/both/theirs"
sleep 5 # past --attr-timeout
check "the folder lists the server's new file too" bash -c "ls '$M/both' | grep -qx theirs"
check "  ...and it reads" [ "$(cat "$M/both/theirs" 2>/dev/null)" = theirs ]
unmount_fs

echo "== a chmod queued behind a mkdir isn't undone by the mkdir's result"
# Both queued while the server is frozen; then the chmod's reply is lost
# (1 in 2 dropped), and while it is retried the mkdir's result is in: the
# folder must keep its new mode (the kernel checks permissions against it).
MOSHFS_TEST_DROP_REPLY_EVERY=2 mount_fs perms --attr-timeout 0
ls "$M" >/dev/null
freeze
mkdir "$M/locked"
chmod 644 "$M/locked"
thaw
modes=$(for _ in $(seq 400); do stat -c %a "$M/locked"; done | sort -u | tr '\n' ' ')
check "the folder never shows its old mode meanwhile (saw: $modes)" [ "$modes" = "644 " ]
sync "$M"
check "  ...and the server ends with that mode" [ "$(stat -c %a "$E/locked")" = 644 ]
chmod 755 "$M/locked" "$E/locked"
unmount_fs

echo "== hard links: one file under two names"
mount_fs hardlinks2
echo one >"$M/hl-a"
ln "$M/hl-a" "$M/hl-b"
echo two >>"$M/hl-a"
check "a write through one name shows under the other at once" [ "$(cat "$M/hl-b")" = "$(printf 'one\ntwo')" ]
check "  ...both names are one inode, with 2 links" [ "$(stat -c '%i %h' "$M/hl-a")" = "$(stat -c '%i %h' "$M/hl-b")" -a "$(stat -c %h "$M/hl-b")" = 2 ]
chmod 600 "$M/hl-b"
touch -d '2001-02-03 04:05:06' "$M/hl-b"
check "  ...attribute changes show under both" [ "$(stat -c '%a %Y' "$M/hl-a")" = "$(stat -c '%a %Y' "$M/hl-b")" ]
rsync -aH "$M/" "$W/rsync-copy/" 2>/dev/null
check "  ...rsync -aH from the mount keeps the link" [ "$(stat -c %h "$W/rsync-copy/hl-a")" = 2 ]
exec 7<"$M/hl-a"
rm "$M/hl-b"
echo three >>"$M/hl-a"
check "  ...one name removed: the other has 1 link and reads on" [ "$(stat -c %h "$M/hl-a")" = 1 -a "$(cat <&7 | tail -1)" = three ]
exec 7<&-
freeze
echo offline >"$M/hl-c"
ln "$M/hl-c" "$M/hl-d"
echo more >>"$M/hl-d"
check "  ...offline, a link made before the file ever reached the server works" [ "$(cat "$M/hl-c")" = "$(printf 'offline\nmore')" ]
thaw
sync "$M"
check "  ...and the server has one file under both names" [ "$(stat -c '%i %h' "$E/hl-c")" = "$(stat -c '%i %h' "$E/hl-d")" -a "$(cat "$E/hl-d")" = "$(printf 'offline\nmore')" ]
check "  ...and the rest of the server's copy is right" [ "$(cat "$E/hl-a")" = "$(printf 'one\ntwo\nthree')" -a ! -e "$E/hl-b" ]
# As git stores an object: write a temporary file, link it under its real
# name, remove the temporary one, read it back. Done quickly, the upload of
# the content often lands between the link and the read.
bad=$(python3 -I - "$M" <<'PY'
import os, sys
bad = 0
for i in range(300):
    # (In new directories, as git's objects/xx/ are.)
    d = os.path.join(sys.argv[1], "objects", "%02d" % (i % 7))
    os.makedirs(d, exist_ok=True)
    tmp, final = os.path.join(d, "obj-tmp"), os.path.join(d, f"obj-{i}")
    data = b"object %d with some content" % i
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o444)
    os.write(fd, data)
    os.close(fd)
    os.link(tmp, final)
    os.unlink(tmp)
    with open(final, "rb") as f:
        bad += os.stat(final).st_size != len(data) or f.read() != data
print(bad)
PY
)
check "  ...a file linked under its real name as its upload lands reads whole (300 times; ${bad:-?} not)" [ "$bad" = 0 ]
# A new mtime set through one name isn't new content: the other names keep
# their cached copy. (Renamed while the touch was queued, the other name is
# the one the kernel opens the file by, so it must still read offline.)
echo shared >"$M/hl-e"
ln "$M/hl-e" "$M/hl-f"
sync "$M"
freeze
touch -d '2002-03-04 05:06:07' "$M/hl-e"
mv "$M/hl-e" "$M/hl-g"
thaw
sync "$M"
freeze
check "  ...after touch and rename of one name, the file still reads offline" [ "$(timeout 5 cat "$M/hl-f")" = shared ]
thaw
unmount_fs

echo "== inode numbers: the server's, kept across remounts, unique across filesystems"
echo x >"$E/ino-file"
# A second filesystem inside the export whose files have the same inode
# numbers as some outside it: a nested moshfs mount of one of its folders.
mkdir -p "$E/xdev-real" "$E/xdev-mnt"
echo y >"$E/xdev-real/f"
"$BIN" --local --cache-dir "$W/cache-xdev" "$E/xdev-real" "$E/xdev-mnt" >"$W/xdev.log" 2>&1 &
XDEV=$!
for _ in $(seq 50); do findmnt "$E/xdev-mnt" >/dev/null && break; sleep 0.2; done
mount_fs inos
check "a file's inode number is the server's" [ "$(stat -c %i "$M/ino-file")" = "$(stat -c %i "$E/ino-file")" ]
check "  ...an equal number on another filesystem in the export isn't taken for the same file" \
    [ "$(stat -c %i "$E/xdev-mnt/f")" = "$(stat -c %i "$E/xdev-real/f")" -a \
      "$(stat -c %i "$M/xdev-mnt/f")" != "$(stat -c %i "$M/xdev-real/f")" -a "$(stat -c %h "$M/xdev-mnt/f")" = 1 ]
echo new >"$M/ino-new"
sync "$M"
unmount_fs
mount_fs inos
check "  ...the same after remounting" [ "$(stat -c %i "$M/ino-file")" = "$(stat -c %i "$E/ino-file")" ]
check "  ...and a file made through the mount shows the server's number after it" [ "$(stat -c %i "$M/ino-new")" = "$(stat -c %i "$E/ino-new")" ]
unmount_fs
kill -INT "$XDEV" 2>/dev/null
wait "$XDEV" 2>/dev/null
for _ in $(seq 50); do findmnt "$E/xdev-mnt" >/dev/null || break; sleep 0.2; done

echo "== renaming one name of a file onto another"
mount_fs hardlinks
echo shared >"$M/hl1"
ln "$M/hl1" "$M/hl2"
mv "$M/hl1" "$M/hl2"
sync "$M"
check "both names stay (POSIX: a no-op)" [ -e "$M/hl1" -a -e "$M/hl2" -a -e "$E/hl1" -a -e "$E/hl2" ]
unmount_fs

echo "== --timeout while the connection is down"
mkdir -p "$E/never-listed"
mount_fs timeout2 --timeout 2
freeze
sleep 22 # past QUIC's 20 s idle timeout: the connection is declared dead
t=$(elapsed ls "$M/never-listed")
thaw
check "an operation needing the server fails within about --timeout (${t}s)" fast "$t" 4
unmount_fs

echo "== the server's session is gone"
mount_fs gone
port=$(grep -o 'UDP 127.0.0.1:[0-9]*' "$W/gone.log" | cut -d: -f2)
first=$CLIENT
kill -9 "$SERVER" # the session's server is gone...
M2=$W/mnt2 && mkdir -p "$M2"
"$BIN" --local --server-idle-exit 60 --cache-dir "$W/cache-other" "$E" "$M2" >"$W/other.log" 2>&1 &
other=$!
for _ in $(seq 50); do findmnt "$M2" >/dev/null && break; sleep 0.2; done
check "(another server took the same port)" grep -q "UDP 127.0.0.1:$port" "$W/other.log"
mkdir -p "$E/after-gone"
timeout -k 5 60 ls "$M/after-gone" >/dev/null 2>&1
status=$?
check "an operation then fails instead of hanging" [ "$status" != 0 -a "$status" != 124 ]
check "  ...and the client says to mount again" grep -q "no longer knows this session" "$W/gone.log"
kill -INT "$other"
wait "$other" 2>/dev/null
CLIENT=$first
unmount_fs

# --- 15. a crash with changes still queued ---------------------------------
echo "== crash"
echo "before" >"$E/crash.txt"
mount_fs crash
cat "$M/crash.txt" >/dev/null
freeze
echo "written just before the crash" >>"$M/crash.txt"
mkdir "$M/crashdir" && echo new >"$M/crashdir/f"
# A program that has written to a file but not closed it yet.
python3 -I -c "import sys, time; f = open(sys.argv[1], 'w'); f.write('never closed'); f.flush(); time.sleep(60)" "$M/open.txt" &
WRITER=$!
sleep 1
kill -9 "$CLIENT" # no chance to upload or clean up
kill "$WRITER" 2>/dev/null
wait "$CLIENT" 2>/dev/null
fusermount3 -u -z "$M"
kill -9 "$SERVER"
check "the edit did not reach the server before the crash" [ "$(cat "$E/crash.txt")" = before ]
mount_fs crash # same cache directory, new server
sync "$M"
check "after remounting, the queued edit is uploaded" \
    [ "$(cat "$E/crash.txt")" = "$(printf 'before\nwritten just before the crash')" ]
check "  ...and so are the new directory and file" [ "$(cat "$E/crashdir/f")" = new ]
check "  ...as the log says" grep -q "resuming 5 queued change" "$W/crash.log"
check "  ...and the file still open at the crash is uploaded too" [ "$(cat "$E/open.txt")" = "never closed" ]
unmount_fs

if [ $fail = 0 ]; then
    echo "ALL PASSED"
    rm -rf "$W"
else
    echo "SOME FAILED; logs kept in $W"
fi
exit $fail
