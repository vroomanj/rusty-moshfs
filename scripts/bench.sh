#!/usr/bin/env bash
# Rough timings of common jobs on a moshfs mount, with an optional simulated
# round-trip latency (milliseconds added to every request).
#
#   scripts/bench.sh                      # cache, no added latency
#   LATENCY=50 scripts/bench.sh           # cache, 50 ms per request
#   LATENCY=50 scripts/bench.sh --no-cache
#
# Extra arguments are passed to `moshfs mount`. Set BIN to test another
# build (default: target/release/moshfs).

set -u
if [ -z "${BIN:-}" ]; then
    cargo build -q --release || exit 1
    BIN=target/release/moshfs
fi
BIN=$(realpath "$BIN")
W=$(mktemp -d "${TMPDIR:-/tmp}/moshfs-bench.XXXXXX")
E=$W/export
M=$W/mnt
mkdir -p "$E/existing" "$M"
for i in $(seq 200); do echo "file $i" >"$E/existing/f$i"; done
head -c 50000000 /dev/urandom >"$E/big.bin"

MOSHFS_TEST_LATENCY_MS=${LATENCY:-0} "$BIN" mount --local --cache-dir "$W/cache" --server-idle-exit 30 \
    "$@" "$E" "$M" >"$W/log" 2>&1 &
CLIENT=$!
for _ in $(seq 50); do findmnt "$M" >/dev/null && break; sleep 0.2; done
if ! findmnt "$M" >/dev/null; then
    echo "mount failed:"
    cat "$W/log"
    exit 1
fi

t() {
    local t0=$EPOCHREALTIME
    if ! "$@" >/dev/null 2>&1; then
        printf "%7s" FAILED
        return
    fi
    printf "%6.2fs" "$(echo "$EPOCHREALTIME - $t0" | bc)"
}

echo "latency ${LATENCY:-0} ms, options: ${*:-(none)}"
printf "  create 200 files       "; t bash -c "for i in \$(seq 200); do echo x >'$M/new'\$i; done"; echo
printf "  ...then sync           "; t sync "$M"; echo
printf "  ls -l of 200 files     "; t ls -l "$M/existing"; echo
printf "  read 200 files         "; t cat "$M"/existing/f{1..200}; echo
printf "  read them again        "; t cat "$M"/existing/f{1..200}; echo
printf "  read a 50 MB file       "; t cat "$M/big.bin"; echo
printf "  4 KB from its middle    "; t dd if="$M/big.bin" bs=4096 skip=6000 count=1; echo
printf "  write a 50 MB file+sync "; t bash -c "head -c 50000000 '$E/big.bin' >'$M/big-copy.bin'; sync '$M'"; echo
printf "  cp -a 3700 files + sync "; t bash -c "cp -a /usr/share/licenses '$M/lic'; sync '$M'"; echo
printf "  append to 200 + sync   "; t bash -c "for i in \$(seq 200); do echo y >>'$M/existing/f'\$i; done; sync '$M'"; echo

kill -INT "$CLIENT"
wait "$CLIENT" 2>/dev/null
if findmnt "$M" >/dev/null; then
    echo "WARNING: still mounted after Ctrl-C; log in $W/log"
    exit 1
fi
rm -rf "$W"
