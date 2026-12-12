#!/usr/bin/env bash
# Integration test for writes: mounts a temporary directory with --local,
# runs file operations through the mount, and checks each result against the
# server's real directory (not through the mount).
#
#   scripts/test-writes.sh        # normal run
#   scripts/test-writes.sh 3      # the server drops the reply to every 3rd
#                                 # state-changing request, forcing retries
#
# Set BIN to test another build (default: target/debug/moshfs), and
# MOUNT_ARGS for extra mount options, e.g. MOUNT_ARGS=--no-cache.

set -u
if [ -z "${BIN:-}" ]; then
    cargo build -q || exit 1   # never test a stale binary
    BIN=target/debug/moshfs
fi
BIN=$(realpath "$BIN")
DROP=${1:-}
W=$(mktemp -d "${TMPDIR:-/tmp}/moshfs-test.XXXXXX")
E=$W/export   # what the server exports: the ground truth
M=$W/mnt      # the moshfs mount
mkdir -p "$E" "$M"
fail=0

check() {
    local desc=$1
    shift
    if "$@"; then echo "ok    $desc"; else echo "FAIL  $desc"; fail=1; fi
}

# With the cache, changes reach the server in the background; `sync DIR`
# waits until everything is uploaded. It has to run before `check`'s
# arguments are evaluated (they often read the server's files), so each
# check below is preceded by `settle`.
settle() { sync "$M"; }

# shellcheck disable=SC2086  # MOUNT_ARGS is meant to split, e.g. "--no-cache"
MOSHFS_TEST_DROP_REPLY_EVERY=$DROP "$BIN" mount --local --server-idle-exit 30 \
    --cache-dir "$W/cache" --server-log "$W/server.log" ${MOUNT_ARGS:-} "$E" "$M" >"$W/client.log" 2>&1 &
CLIENT=$!
for _ in $(seq 50); do findmnt "$M" >/dev/null && break; sleep 0.2; done
if ! findmnt "$M" >/dev/null; then
    echo "mount failed:"; cat "$W/client.log"; exit 1
fi
[ -n "$DROP" ] && echo "(the server drops the reply to 1 in every $DROP state-changing requests)"
[ -n "${MOUNT_ARGS:-}" ] && echo "(mount options: $MOUNT_ARGS)"
start=$SECONDS

# --- files ---------------------------------------------------------------
echo hello >"$M/a.txt"
settle
check "create and write" [ "$(cat "$E/a.txt")" = hello ]

for i in $(seq 200); do echo "line $i" >>"$M/log.txt"; done
settle
check "200 appends, each exactly once" cmp -s <(seq 200 | sed 's/^/line /') "$E/log.txt"

head -c 8000000 /dev/urandom >"$W/big.bin"
cp "$W/big.bin" "$M/big.bin"
settle
check "copy in an 8 MB file" cmp -s "$W/big.bin" "$E/big.bin"

printf XYZ | dd of="$M/big.bin" bs=1 seek=1000 conv=notrunc status=none
printf XYZ | dd of="$W/big.bin" bs=1 seek=1000 conv=notrunc status=none
settle
check "overwrite in the middle" cmp -s "$W/big.bin" "$E/big.bin"

truncate -s 1234 "$M/big.bin"
settle
check "truncate" [ "$(stat -c %s "$E/big.bin")" = 1234 ]

python3 -I - "$M/excl" <<'EOF'
import os, sys
os.close(os.open(sys.argv[1], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
try:
    os.open(sys.argv[1], os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    sys.exit(1)
except FileExistsError:
    pass
EOF
settle
check "O_EXCL create: first succeeds, second fails" [ $? = 0 -a -f "$E/excl" ]

python3 -I - "$M/tmpfile" <<'EOF'
import os, sys
fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)
os.write(fd, b"before ")
os.unlink(sys.argv[1])
os.write(fd, b"after unlink")
assert os.fstat(fd).st_size == 19, os.fstat(fd).st_size
assert os.pread(fd, 100, 0) == b"before after unlink"
os.close(fd)
EOF
settle
check "write, fstat and read an unlinked open file" [ $? = 0 -a ! -e "$E/tmpfile" ]

# --- directories, renames, links -------------------------------------------
mkdir -p "$M/d1/d2/d3"
settle
check "mkdir -p" [ -d "$E/d1/d2/d3" ]
settle
check "mkdir on an existing dir fails" bash -c "! mkdir '$M/d1' 2>/dev/null"

mv "$M/a.txt" "$M/d1/d2/b.txt"
settle
check "rename a file" [ ! -e "$E/a.txt" -a "$(cat "$E/d1/d2/b.txt")" = hello ]

mv "$M/d1" "$M/renamed"
settle
check "rename a directory tree, then read inside it" [ "$(cat "$M/renamed/d2/b.txt")" = hello ]

echo one >"$M/x"; echo two >"$M/y"
mv --exchange "$M/x" "$M/y"
settle
check "atomic exchange (RENAME_EXCHANGE)" [ "$(cat "$E/x")" = two -a "$(cat "$E/y")" = one ]
python3 -I - "$M/x" "$M/y" <<'EOF'
import ctypes, errno, sys
libc = ctypes.CDLL(None, use_errno=True)
AT_FDCWD, RENAME_NOREPLACE = -100, 1
rc = libc.renameat2(AT_FDCWD, sys.argv[1].encode(), AT_FDCWD, sys.argv[2].encode(), RENAME_NOREPLACE)
sys.exit(0 if rc == -1 and ctypes.get_errno() == errno.EEXIST else 1)
EOF
settle
check "RENAME_NOREPLACE refuses to overwrite" [ $? = 0 -a "$(cat "$E/x")" = two -a "$(cat "$E/y")" = one ]

ln -s b.txt "$M/renamed/d2/link"
settle
check "symlink" [ "$(readlink "$E/renamed/d2/link")" = b.txt -a "$(cat "$M/renamed/d2/link")" = hello ]

ln "$M/renamed/d2/b.txt" "$M/hard"
settle
check "hard link" [ "$(stat -c %h "$E/hard")" = 2 ]

chmod 640 "$M/hard"
settle
check "chmod" [ "$(stat -c %a "$E/hard")" = 640 ]

touch -d '2001-02-03 04:05:06' "$M/hard"
settle
check "set mtime" [ "$(stat -c %Y "$E/hard")" = "$(date -d '2001-02-03 04:05:06' +%s)" ]

mkfifo "$M/fifo"
settle
check "mkfifo (mknod)" [ -p "$E/fifo" ]

rm "$M/hard" "$M/fifo"
settle
check "unlink" [ ! -e "$E/hard" -a ! -e "$E/fifo" -a "$(stat -c %h "$E/renamed/d2/b.txt")" = 1 ]

settle
check "rmdir on a non-empty dir fails" bash -c "! rmdir '$M/renamed' 2>/dev/null"
rm -r "$M/renamed"
settle
check "rm -r" [ ! -e "$E/renamed" ]

# --- real workloads --------------------------------------------------------
cp -a /usr/share/licenses "$M/licenses"
settle
check "cp -a of $(find /usr/share/licenses -type f | wc -l) files" diff -r /usr/share/licenses "$E/licenses"

(
    cd "$M" && git init -q repo && cd repo &&
        for i in 1 2 3; do
            echo "change $i" >>file.txt
            git add file.txt && git -c user.name=t -c user.email=t@t commit -qm "commit $i"
        done
) >/dev/null 2>&1
settle
check "git init + 3 commits" [ "$(git -C "$E/repo" rev-list --count HEAD 2>/dev/null)" = 3 ]
settle
check "  ...and the repository is consistent" git -C "$E/repo" fsck --strict --no-progress

elapsed=$((SECONDS - start))
kill -INT "$CLIENT"
wait "$CLIENT" 2>/dev/null

echo "--- $elapsed s"
dropped=$(grep -c 'dropping its reply' "$W/server.log")
cached=$(grep -c 'answering from the reply cache' "$W/server.log")
stale=$(grep -c 'ignoring late copy' "$W/server.log")
echo "replies dropped: $dropped, retries answered from the reply cache: $cached, late copies ignored: $stale"
if [ $fail = 0 ]; then
    echo "ALL PASSED"
    rm -rf "$W"
else
    echo "SOME FAILED; logs kept in $W"
fi
exit $fail
