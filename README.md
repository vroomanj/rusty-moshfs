# moshfs

A remote filesystem that survives roaming, suspend/resume and network
outages. It works like sshfs, but borrows mosh's design: SSH is used only to
start the server, and the session then runs over UDP (QUIC), identified by a
secret session token instead of by the client's IP address.

**Status: prototype.** Reads and writes work; see the limitations below.

## How it works

1. `moshfs mount host:path ~/mnt` runs `ssh host moshfs server path`.
2. The server binds a UDP port (60001–60999), generates a fresh Ed25519
   certificate and a random 256-bit session token, prints
   `MOSHFS CONNECT <ip> <port> <cert-sha256> <token>`, and runs in the
   background. SSH exits.
3. The client connects over QUIC, accepts only the certificate whose
   fingerprint came over SSH, and authenticates with the token. It tries the
   address the server sees itself at first, then the host name as given
   (which is what works behind NAT or a jump host).
4. The directory is mounted with FUSE. Each file operation is one QUIC
   stream.

Why it survives network trouble:

| Event | What happens |
|---|---|
| Client IP/port changes (Wi-Fi ↔ cellular, NAT rebinding) | QUIC connection migration; no reconnect needed |
| Packet loss, short dropouts | QUIC retransmits |
| Outage longer than 20 s, laptop sleep | The connection times out; the client reconnects with the same token, and the server keeps open files in the session, not the connection |
| During any outage | File operations wait (like an NFS hard mount), then complete. `--timeout SECS` makes any operation that takes longer fail with EIO instead (queued uploads are never abandoned) |

## Writes run exactly once

A retry after a lost reply must not run the operation a second time: a
repeated `mkdir` fails with EEXIST, a repeated `rename` or `unlink` with
ENOENT, and a repeated append writes the data twice. moshfs uses the same
approach as NFSv4.1 sessions:

- Every state-changing request (open, create, write, setattr, mkdir, mknod,
  unlink, rmdir, rename, symlink, link, fsync, release) carries a sequence
  number, which stays the same on every retry.
- The server keeps each reply in a reply cache. A request it has already
  seen is answered from the cache, or waits for the original if that is
  still running. It is never executed again.
- Each request also says which replies the client has already received
  (`ack_below`). The server then forgets those replies, and ignores any late
  copy of an acknowledged request, for example one delayed on an old
  connection.
- The cache belongs to the session, not the connection, so it survives
  reconnects.

Reads (stat, readdir, readlink, read, statfs) are safe to repeat and are
not sequenced.

## The cache

By default the client keeps a local copy of what it has seen: attributes,
directory listings and file contents, in `~/.cache/moshfs/<id>/` (a
database plus one file per cached content). While mounted, everything but
the contents is held in memory, and file operations work on that alone; a
background thread writes the changes to the database every few
milliseconds, each batch as one transaction holding the state of one moment. Like mosh's local echo, most operations
then don't wait for the network:

- **Reads** of cached files and listings are local. File contents are
  fetched in 256 KiB pieces as they are read, with readahead that grows
  while reading sequentially (up to 16 MiB) and is topped up as the reader
  moves on, so it never waits for the next batch. A jump to another part of
  the file gets no readahead, so opening a large file to read a little of it
  downloads only that. Pieces are kept across mounts, and are
  checked to come from one version of the file: if it changes on the server
  while partly cached, the old pieces are dropped. The first write to a
  partly fetched file fetches the rest first (a conflict may need all of
  your version, and by then the server's original may be gone); `>` and
  other truncations to zero don't. While connected, the
  server tells the client what changes (see **Change notices** below), so
  what it has said stays trusted until then; where it can't, cached
  attributes are trusted for 3 s (`--attr-timeout`), then rechecked, a
  whole directory in one round trip. If the server doesn't answer within
  1.5 s, the cached answer is used.
- **Writes** go to the cached copy and return at once. On close (or fsync,
  or every 30 s for a file kept open) the change joins an on-disk
  **upload queue**. Only the parts of the file that changed are sent: the
  client records which byte ranges were written (and any truncation), and
  the server applies them in place on top of the exact version the edits
  started from. If the server's file is any other version, or the changes
  cover more than half the file, the whole file is sent instead. The queue is sent in the background, in order, with up to
  `--max-inflight` (default 128) changes in flight. The queue survives
  crashes and is resumed by the next mount of the same directory. Like a
  local file system, the cache saves changes a few milliseconds after
  making them: if moshfs itself crashes or is killed (`kill -9`), the last
  few milliseconds of changes can be lost, but never part of one, and never
  anything an `fsync` or `sync` returned for.
- **`fsync(file)`** saves the cache, then waits until that file is uploaded and flushed to the
  server's disk. **`sync ~/mnt`** (with the directory argument) waits until
  everything is uploaded, then flushes the server's filesystem. Uploads
  nobody waits for aren't flushed individually (like a local disk's page
  cache), so a power cut on the server can lose the last few seconds. A plain
  `sync` with no argument doesn't reach moshfs.
- **Unmounting** (Ctrl-C, SIGTERM or SIGHUP) waits for the queue to empty; a
  second Ctrl-C leaves the rest for the next mount; a third exits at once
  (needed if a program still has files open on the mount, which keeps it
  alive). Ctrl-C before the mount is up stops the server and exits.
- **Inode numbers** (`st_ino`) are the server's, so they stay the same
  across remounts (git's index stays valid) and match what you see on the
  server; every name of a hard-linked file shows the same one (so
  `rsync -H`, `cp -a`, `tar` and `du` recognise hard links). A filesystem
  mounted inside the export gets numbers of its own that can't clash.
- **Hard links** are one file under several names, as on a local disk:
  one inode to the kernel, one cached content and set of attributes, so a
  write or chmod through one name shows under the others at once, offline
  too. A link made before its file reached the server works the same.
- **Creating, renaming and deleting** (files, directories, symlinks, hard
  links) also happen locally first and join the same queue, whenever the
  cache knows the directory's entries well enough to decide the outcome
  ("does this name exist?", "is this directory empty?"): from a listing
  that's fresh (fetched once per directory, not per file), or from any
  cached listing while offline.
- **Offline** (the mount stays; the server just can't be reached),
  everything cached keeps working: reading, editing, creating, renaming,
  deleting. Only things never cached wait for the connection: the content
  of files never opened, and changes in directories never listed.
- Files over `--max-cached-file` (default 256M) bypass the cache, as does
  everything with `--no-cache`. Cached content is limited to `--cache-size`
  (default 1G), least recently used first; changes not yet uploaded are
  never evicted.

### Change notices

The server watches (with inotify) each directory the client lists or
creates, and sends the client what changes there: on a stream of its own,
in numbered batches gathered over a few milliseconds. So instead of
rechecking everything every few seconds, the client trusts what it has
until it hears otherwise. Walking or searching a tree you've seen before
costs no round trips at all, after any pause:

| 18 ms round trip (WAN) | without notices | with notices |
|---|---|---|
| `find -ls` of 2,200 entries again, after 4 s | 4.4 s | 0.03 s |
| `grep -r` over 2,000 files again, after 4 s | 4.4 s | 0.05 s |
| `cp -a` 776 files in, sync, then `find -ls` after 4 s | 15.8 s | 0.05 s |
| ...and `grep -r` | 15.4 s | 0.07 s |
| a change made on the server shows in the mount (`cat`, `stat`, `ls`) | 2.4-3.1 s (up to 6 s) | under 0.1 s |

On a LAN (3.7 ms) the first two went from 1.06 s and 1.27 s to 0.02-0.04 s.

- What a notice covers: the entries of a watched directory (names,
  attributes, content), and the directory's own attributes. A change after
  a reply was read, whose notice arrives first, is caught: every reply says
  which batch the server had reached when it began, so it's never trusted
  past a later notice about the same thing.
- Your own changes aren't sent back. The server holds back what happens to
  paths while it changes them for you, then compares: what's there is just
  what your change left (the same version, or deleted by you) and isn't
  news. For a directory changed only by you, only its new times are sent.
  Directories you create are watched from the start, so a tree you copy in
  is trusted as it goes up.
- The kernel's own caches are told too: what it kept of a changed entry,
  file or directory listing is dropped at once (FUSE's invalidation
  notices, from a thread of their own, since they wait for the directory's
  lock). So the kernel may keep what notices vouch for much longer: 60 s
  instead of `--attr-timeout` for attributes and names, and directory
  listings until they change (`FOPEN_CACHE_DIR`; moshfs checks that the
  names it last gave the kernel are still the ones it has before letting it
  reuse them). Programs then often get answers without moshfs being asked
  at all: on a local test, `lstat` of 7,500 known paths after a pause took
  0.012-0.05 s instead of 0.05-0.12 s, and walking them (`find -ls`) 0.07 s
  warm instead of 0.13 s. "Not found" is still kept only for
  `--attr-timeout`. When the connection is lost (or notices were), the
  kernel drops all the attributes and listings it kept.
- When notices can't be relied on, the client falls back to rechecking:
  after losing the connection (until it lists again), when the server
  reports lost notices (inotify's queue overflowed), and for directories on
  network filesystems on the server (NFS, SMB, Ceph, FUSE...), which may be
  changed from other machines, out of inotify's sight. inotify also misses
  writes through shared memory maps, and changes made through another name
  of a hard-linked file in an unwatched directory, so everything trusted is
  rechecked every 10 minutes anyway. (A change noticed through one name of a
  hard-linked file makes the client check its other names too: the kernel
  reports it only for the name it was made through.)
- Each watched directory takes one inotify watch on the server. The limit
  is per user (`fs.inotify.max_user_watches`): often 8,192 on older
  systems, much more on newer ones. Past it, further directories are just
  rechecked as without notices (the server logs it once). To raise it:
  `sudo sysctl -w fs.inotify.max_user_watches=524288` (and a file in
  `/etc/sysctl.d/` to keep it).

### Conflicts

Each upload names the server version its content started from, and the
server only replaces a file still at that version. If the file changed on
the server meanwhile:

- `--on-conflict=keep-both` (default): the server's file stays; your version
  is written next to it as e.g. `report.moshfs-conflict-20261211-153000-laptop.txt`,
  and the client logs a warning. Nothing is lost.
- `--on-conflict=overwrite`: your version replaces the server's (logged on
  the server).

A file deleted on the server meanwhile is recreated with your version.

Changes to names are checked the same way, and never clobber anything
created or changed on the server while yours waited:

| You (offline) | Meanwhile on the server | Result |
|---|---|---|
| create `x` | someone created `x` | theirs stays; yours is created as `x.moshfs-conflict-…`, and your later queued changes to it follow it there |
| rename `a` to `b` | someone created `b` | theirs stays; yours goes to `b.moshfs-conflict-…` |
| delete `x` | someone edited `x` | `x` is kept |
| `rmdir d` | someone added files to `d` | `d` is kept |
| `mkdir d` | someone made `d` | the two are merged |

"Changed" means the content: a change of permissions, or of the link count,
doesn't count, and neither do your own earlier changes (the server
remembers the version each of your changes left a file at, so a change
made through another name of a hard-linked file, or still on its way back
to the client, isn't taken for someone else's). Each conflict is logged on the client; once all queued
changes are uploaded, the affected directories are re-read so the mount
shows the server's actual state. An upload the server refuses (e.g.
permission denied, disk full) is logged, and your version is saved in the
cache's `recovered/` directory.

Timings from `scripts/bench.sh` (`LATENCY=50` adds 50 ms to every request;
the server is local, so this measures round trips and CPU, not bandwidth):

| | `--no-cache`, 50 ms | cache, 50 ms | cache, 0 ms |
|---|---|---|---|
| create 200 files | 41.4 s | 0.12 s | 0.02 s |
| `ls -l` of 200 files | 0.11 s | 0.06 s | under 0.01 s |
| read 200 small files, first time | 33.4 s | 0.47 s | 0.01 s |
| read them again | 33.9 s | 0.01 s | 0.01 s |
| read a 50 MB file | 5.5 s | 0.31 s | 0.07 s |
| write a 50 MB file, then sync | | 0.44 s | 0.23 s |
| `cp -a` of 3,700 files, then sync | | 8.4 s | 0.72 s |
| append to 200 files, then sync | 34.0 s | 0.17 s | 0.02 s |

How it gets there:

- Reads fetch only the pieces needed, write each as it arrives, and read
  ahead in the background. A few cache misses in one directory in quick
  succession start fetching its other small files, 32 at a time.
- Uploads run up to `--max-inflight` (default 128) at a time, large ones
  staged 4 pieces at a time before taking their place in the order;
  consecutive attribute changes to a file are merged while queued.
- The kernel keeps attributes, "not found" answers and file pages between
  opens for `--attr-timeout`, and listings carry attributes (READDIRPLUS).
- File operations the cache can answer at once run on the FUSE thread
  itself; only those that must wait (for the server) are handed to other
  threads. The server runs the client's ordered changes on one thread, one
  straight after another, rather than waking a waiting task for each.
- In-memory lookups use hash maps with foldhash (fast, seeded per process)
  rather than SipHash or ordered maps; queueing a change copies its paths
  only where it must.
- The cache works in memory and saves in the background, so file
  operations never wait for the database; repeated changes to one item are
  saved once, and a change uploaded within a few milliseconds of being made
  never reaches the disk at all. Memory use grows with the number of cached
  items (a few hundred bytes each).
- Requests and replies of 512 bytes or more are compressed with zstd
  (level 1) when that makes them noticeably smaller: text and source code
  shrink 2.5-3.5x (more when files repeat), at several hundred MB/s.
  Already-compressed data (photos, video, archives) goes as it is: for
  long messages, a 16 KiB sample decides whether the rest is tried. Decompression never produces more than a message may hold.
- Both ends ask for 8 MiB UDP socket buffers. Linux's default limit is
  208 KiB (about 90 packets): a burst bigger than that is dropped, and QUIC
  slows down on any loss. The client says so when it gets less than 2 MiB;
  raise the limit with
  `sudo sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608`
  (and a file in `/etc/sysctl.d/` to keep it).

Over a real link (`scripts/bench-remote.sh user@host DIR MODE`: 22 ms
round trip, 4.1 MB/s up and 11 MB/s down as measured by SSH; verified on
the server by checksum):

| | moshfs (cache) | moshfs `--no-cache` | sshfs |
|---|---|---|---|
| create 200 files, then sync | 0.24 s | 15.2 s | 15.0 s |
| read 200 small files | 0.21 s | 12.2 s | 7.6 s |
| read them again | 0.01 s | 11.6 s | 7.6 s |
| read a 50 MB file | 2.9 s (17 MB/s) | 7.7 s | 4.3–5.3 s |
| 4 KB from a 50 MB file | 0.05 s (0.12 s first) | 0.06 s | 0.06 s |
| write a 50 MB file, then sync | 10.7 s | 11.7 s | 10.6 s |
| `cp -a` of 776 files (9 MB), then sync | 1.5 s | 216 s | 287 s |
| append to 200 files, then sync | 0.19 s | 11.6 s | 10.9 s |

(The 50 MB file is random data, which doesn't compress. 20 MB of text went
up in 0.6-1.3 s instead of 4.3-5.0 s, and came down in 0.4 s instead of
1.4-1.9 s.)

Over a LAN (Wi-Fi, 3.7 ms round trip, 11 MB/s each way by SSH):

| | moshfs (cache) | sshfs |
|---|---|---|
| create 200 files, then sync | 0.34 s | 1.85 s |
| read 200 small files | 0.04 s | 0.94 s |
| read them again | 0.01 s | 0.96 s |
| read a 50 MB file | 2.4 s (21 MB/s) | 4.6 s |
| write a 50 MB file, then sync | 3.2-5.0 s | 5.7 s |
| write 50 MB of text, then sync | 0.6 s | |
| `cp -a` of 776 files (9 MB), then sync | 0.6 s | 42.3 s |
| append to 200 files, then sync | 0.08 s | 1.70 s |

Uploads of incompressible data are limited by the link. The first read on
a new connection takes a few extra round trips while QUIC's congestion
window grows (slow start).

## Crypto

TLS 1.3 via [rustls](https://github.com/rustls/rustls). The handshake uses
the [rustls-openssl](https://github.com/tofay/rustls-openssl) provider with a
vendored OpenSSL (3.5+, which has ML-KEM): sessions negotiate
**X25519MLKEM768** (hybrid post-quantum) key exchange, and OpenSSL makes
the certificate and checks its signature. Packets are encrypted with
TLS13_AES_256_GCM_SHA384 as implemented by [ring](https://github.com/briansmith/ring)
(which quinn compiles in anyway): 3-4x faster per packet than the OpenSSL
provider, which builds a new cipher context for every packet. `cargo test`
checks the key exchange, the cipher suite, and that it is ring's.

## Build

Needs Rust/cargo, a C compiler, and Perl (with `FindBin` and `Time::Piece`)
to build the bundled OpenSSL. On Fedora:

    sudo dnf install cargo gcc perl-FindBin perl-Time-Piece
    cargo build --release
    cargo test

For an official release, `cargo build --profile dist` (in `target/dist/`)
optimizes the whole program as one unit: about 12% smaller, but it takes
much longer to link, so it isn't the everyday build.

The client needs FUSE (`/dev/fuse` and `fusermount3`, standard on Linux)
and Linux 5.2 or newer (FUSE protocol 7.31).

## Tests

    cargo test                  # unit tests: TLS, inode and cache bookkeeping
    scripts/test-writes.sh      # mounts a temp dir and runs ~25 file operations,
                                # cp -a of 3,700 files, and git init/commit,
                                # checking each result on the server side
    scripts/test-writes.sh 3    # the same, while the server drops 1 in 3 replies
                                # to state-changing requests, forcing retries
                                # (with the cache, add MOUNT_ARGS="--max-inflight 8":
                                # each drop closes the connection, and with 128
                                # requests in flight little gets done in between)
    MOUNT_ARGS=--no-cache scripts/test-writes.sh     # the same without the cache
    scripts/test-cache.sh       # offline reads, edits, creates, renames and
                                # deletes; content and name conflicts; partial
                                # uploads and downloads; and a crash with
                                # changes queued
    LATENCY=50 scripts/bench.sh # timings with 50 ms added to every request
    scripts/bench-remote.sh user@host DIR cache|nocache|sshfs
                                # timings over a real link, in a new folder
                                # inside DIR on the server (removed after)
    scripts/soak.py [--seed N]  # random operations on the mount and on a
                                # local reference folder, which must agree;
                                # with dropped replies (--drop N), the server
                                # frozen, remounts, kill -9, changes made on
                                # the server, and "someone else" changing the
                                # folders the client works in while its own
                                # changes are on their way (to names it hasn't
                                # touched since its last sync, nor through a
                                # symlink; the mount must show them within
                                # 15 s, typically 0.01 s).
                                # --fault NAME uses one fault every round. A
                                # seed replays a failure; SOAK_PAUSE=SECS keeps
                                # the mount up after a mismatch to look at it.

Test-only environment variables: `MOSHFS_TEST_DROP_REPLY_EVERY=N` (server:
drop every Nth reply to a state-changing request), `MOSHFS_TEST_LATENCY_MS`
(client: delay every request), `MOSHFS_TEST_TRACE` (log every request, on
the client and, with `--local`, on the server; with it,
`MOSHFS_TEST_TRACE_EVENTS` also logs each inotify event the server's
watcher reads). `SOAK_DEBUG=1` adds inode numbers and data to the soak
test's history.

In the second mode, every operation must still happen exactly once. A run
with the reply cache disabled fails it: of 200 appends, 68 were written
twice, and mkdir, O_EXCL create, rename and unlink failed with EEXIST or
ENOENT.

## Use

Install the same `moshfs` binary on both machines (on the server, somewhere
in `$PATH`, or pass `--remote-command /path/to/moshfs`). Open UDP
60001–60999 in the server's firewall.

    moshfs mount user@host:projects ~/mnt     # path is relative to remote $HOME
    moshfs mount --ssh "ssh -p 2222" host: ~/mnt
    # Ctrl-C (or SIGTERM) unmounts; the server exits too.

Local testing, without SSH:

    moshfs mount --local /some/dir ~/mnt
    moshfs mount --local --rebind-every 2 /some/dir ~/mnt   # simulate roaming

Other options: `--read-only`, `--no-cache`, `--cache-dir`, `--cache-size`,
`--max-cached-file`, `--on-conflict`, `--attr-timeout`, `--max-inflight`,
`--timeout SECS`, `--server-log PATH` (log file on the
server), `--server-idle-exit SECS` (the server exits after this long with no
client; default one day).

## Limitations / next steps

- Offline, changes in a directory the cache has never listed wait for the
  connection (the cache can't tell whether a name is taken there).
- After a lost connection the kernel drops every attribute and listing it
  kept, but not the names themselves (dropping all at once made the kernel
  look everything up again, and names went missing in that churn while
  changes were being made). A name removed on the server meanwhile then
  fails at its next attribute check instead.
- A file made through the mount shows an inode number of the client's own
  until the next remount, then the server's.
- Writing to a large file you haven't read downloads it first (see above).
  Files over `--max-cached-file` aren't cached at all, so writes to them
  wait for the server.
- A file written while open when the client crashed is uploaded whole on
  the next mount (which parts changed isn't recorded until close).
- A conflict is decided per file; there is no merging.
- If the client crashes in the middle of an upload, the retry after
  remounting can occasionally produce a spurious conflict copy (identical
  retries are recognised; partially overlapping ones aren't).
- A directory listing is one message of at most 16 MiB, roughly 150,000
  entries.
- With `--timeout`, an operation reported as failed (EIO) may still have
  completed on the server, if it was already running there. `--timeout`
  applies only to operations programs wait on; queued changes are never
  abandoned (that would leave a gap in the order every later change waits on).
- An upload that fails partway on the server (say, the disk fills up) can
  leave that file half old, half new there; the client's version is kept in
  `recovered/`.
- Hard links appear as separate inodes (nlink is still correct), as in sshfs.
- No file locking (flock/fcntl locks apply on the client only).
- Inode table grows without bound (FUSE `forget` is ignored).
- A server restart ends the session; you must remount. The client notices
  when the server says it's exiting, or when something else now answers on
  its address: it then says so, programs get "not connected" errors, and
  changes not yet uploaded wait in the cache for the next mount.
- Linux only.
