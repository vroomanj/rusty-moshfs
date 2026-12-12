#!/usr/bin/env bash
# Benchmarks over a real link. Mounts a fresh folder on the server with moshfs
# (with or without its cache) or sshfs, times common jobs, checks every result
# against the server by checksum, then unmounts and deletes the folder.
#
#   scripts/bench-remote.sh user@host DIR MODE
#
# DIR:  a folder on the server (relative to the home directory) that may be
#       used for testing; a bench-MODE-<time> folder is created inside it.
# MODE: cache | nocache | sshfs
#
# BIN (default target/release/moshfs) and REMOTE_BIN (default
# .local/bin/moshfs) say which moshfs to use on each side.

set -u
HOST=$1
BASE=$2
MODE=$3
BIN=$(realpath "${BIN:-target/release/moshfs}")
REMOTE_BIN=${REMOTE_BIN:-.local/bin/moshfs}
TREE=/usr/share/licenses
SUBSET='[a-f]*' # about 800 files, 9 MB
W=$(mktemp -d "${TMPDIR:-/tmp}/moshfs-rbench.XXXXXX")
M=$W/mnt
R="$BASE/bench-$MODE-$(date +%s)"
mkdir -p "$M"
on_server() { ssh -o BatchMode=yes "$HOST" "$@"; }

# Fixtures: 200 small files and 50 MB of random data, made on the server.
on_server "mkdir -p '$R/existing' && cd '$R' && for i in \$(seq 200); do echo \"file \$i\" >existing/f\$i; done &&
    head -c 50000000 /dev/urandom >big.bin" || exit 1
head -c 50000000 /dev/urandom >"$W/upload.src"

t0=$EPOCHREALTIME
case $MODE in
cache) "$BIN" mount --remote-command "$REMOTE_BIN" --cache-dir "$W/cache" "$HOST:$R" "$M" >"$W/log" 2>&1 & ;;
nocache) "$BIN" mount --no-cache --remote-command "$REMOTE_BIN" "$HOST:$R" "$M" >"$W/log" 2>&1 & ;;
sshfs) sshfs "$HOST:$R" "$M" -o reconnect >"$W/log" 2>&1 ;;
*) echo "MODE must be cache, nocache or sshfs"; exit 2 ;;
esac
CLIENT=${!:-} # (sshfs backgrounds itself: no job)
for _ in $(seq 150); do findmnt "$M" >/dev/null && break; sleep 0.2; done
if ! findmnt "$M" >/dev/null; then echo "mount failed:"; cat "$W/log"; exit 1; fi
mount_time=$(echo "$EPOCHREALTIME - $t0" | bc)

t() {
    local t0=$EPOCHREALTIME
    if ! "$@" >/dev/null 2>&1; then
        printf "%7s" FAILED
        return
    fi
    printf "%7.2fs" "$(echo "$EPOCHREALTIME - $t0" | bc)"
}
settle() { sync "$M" 2>/dev/null || true; }

echo "$MODE over $HOST"
printf "  mount                       %7.2fs\n" "$mount_time"
printf "  create 200 files + sync    "; t bash -c "for i in \$(seq 200); do echo x >'$M/new'\$i; done; sync '$M'"; echo
printf "  ls -l of 200 files         "; t ls -l "$M/existing"; echo
printf "  read 200 small files       "; t cat "$M"/existing/f{1..200}; echo
printf "  read them again            "; t cat "$M"/existing/f{1..200}; echo
printf "  4 KB from a 50 MB file     "; t dd if="$M/big.bin" bs=4096 skip=6000 count=1; echo
printf "  read the 50 MB file        "; t cat "$M/big.bin"; echo
printf "  write a 50 MB file + sync  "; t bash -c "cp '$W/upload.src' '$M/upload.bin'; sync '$M'"; echo
printf "  cp -a 776 files + sync     "; t bash -c "mkdir '$M/lic' && cp -a $TREE/$SUBSET '$M/lic/'; sync '$M'"; echo
printf "  append to 200 + sync       "; t bash -c "for i in \$(seq 200); do echo y >>'$M/existing/f'\$i; done; sync '$M'"; echo
settle

# Unmount (moshfs uploads anything still queued first), then check the server.
if [ "$MODE" = sshfs ]; then
    fusermount3 -u "$M"
else
    kill -INT "$CLIENT"
    wait "$CLIENT" 2>/dev/null
fi
local_tree=$(cd "$TREE" && find $SUBSET -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16)
local_upload=$(sha256sum <"$W/upload.src" | cut -c1-16)
expected_appends=$(for i in $(seq 200); do printf 'file %s\ny\n' "$i"; done | sha256sum | cut -c1-16)
read -r server_tree server_upload server_appends server_new < <(on_server "cd '$R' &&
    echo \$(cd lic && find $SUBSET -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16) \
         \$(sha256sum <upload.bin | cut -c1-16) \
         \$(for i in \$(seq 200); do cat existing/f\$i; done | sha256sum | cut -c1-16) \
         \$(ls new* | wc -l)")
verdict() { [ "$1" = "$2" ] && echo ok || echo "MISMATCH"; }
echo "  checked on the server: tree $(verdict "$local_tree" "$server_tree"), 50 MB upload $(verdict "$local_upload" "$server_upload"), appends $(verdict "$expected_appends" "$server_appends"), $server_new/200 new files"
on_server "rm -rf '$R'"
rm -rf "$W"
