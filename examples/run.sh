#!/bin/sh
# SPDX-License-Identifier: MIT
# Runs every example in out/ against a tnlockd of its own, in a private
# directory. Exits 1 if an example fails, or if tnlockd does not start.
# Without CAP_SYS_PTRACE, example_lease_break is skipped with a notice.
# When none failed but one skipped, it exits 77, since a skip checked
# nothing.
#   run.sh [lib.so]
# lib.so is the library the examples load as libtnlock, by default
# out/libtnl_direct.so. out/libtnl_null.so must fail.
set -u
cd "$(dirname "$0")/.." || exit 2
LIB=$(realpath "${1:-out/libtnl_direct.so}") || exit 2
EXAMPLES="basic lease_break delete_on_close status rust"
for x in tnlockd $(for e in $EXAMPLES; do echo "example_$e"; done); do
	if [ ! -x "out/$x" ]; then
		echo "missing out/$x: run ./build.sh"
		exit 2
	fi
done

# S10.5 refuses a region whose directory others may change. mktemp
# makes it 0700.
D=$(mktemp -d /dev/shm/tnl-examples-XXXXXX) || exit 2
daemon=
cleanup() {
	if [ -n "$daemon" ]; then
		kill "$daemon" 2>/dev/null
		wait "$daemon"
	fi
	rm -rf "$D"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$D/lib" "$D/files"
version=$(sed -n 's/^#define TNL_ABI_VERSION //p' include/tnlock.h)
ln -s "$LIB" "$D/lib/libtnlock.so.$version"

# tnlockd keeps a memfd region and hands it out on the socket at
# $D/region, as it does at /run/tnlock/region on TrueNAS. Its control
# socket comes up after the handout socket, so the examples may attach
# once it is there.
out/tnlockd --memfd "$D/region" 2>"$D/tnlockd.log" &
daemon=$!
n=0
while [ ! -S "$D/tnlockd.sock" ]; do
	n=$((n + 1))
	if [ $n -gt 100 ] || ! kill -0 "$daemon" 2>/dev/null; then
		echo "tnlockd did not start:"
		sed 's/^/  /' "$D/tnlockd.log"
		exit 1
	fi
	sleep 0.1
done

# example_lease_break polls its event descriptor for a break that its
# other process rings. A ring into another process needs CAP_SYS_PTRACE
# (SPEC S10.5), and without it the poll times out. sed reads its own
# capabilities here, which are the ones an example started from this
# shell gets.
CAP_SYS_PTRACE=19
caps=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)
can_ring=$((0x${caps:-0} >> CAP_SYS_PTRACE & 1))

# TNL_TEST_CONFIG names a config file for the examples to read instead of
# /etc/tnlock.conf (SPEC S10.8), through a preloaded object that build.sh
# makes.
preload=
if [ -n "${TNL_TEST_CONFIG:-}" ]; then
	preload=$PWD/out/tnl_test_config.so
	[ -r "$preload" ] || { echo "missing $preload: run ./build.sh"; exit 2; }
fi

rc=0
skipped=0
for x in $EXAMPLES; do
	if [ "$x" = lease_break ] && [ "$can_ring" -eq 0 ]; then
		echo "skip example_$x: its break rings a doorbell in another" \
			"process, which needs CAP_SYS_PTRACE"
		skipped=1
		continue
	fi
	if LD_PRELOAD="$preload" LD_LIBRARY_PATH="$D/lib" timeout 60 \
		"out/example_$x" "$D/region" "$D/files" >"$D/output" 2>&1; then
		echo "pass example_$x"
	else
		echo "FAIL example_$x"
		sed 's/^/  /' "$D/output"
		rc=1
	fi
done
if [ $rc -eq 0 ] && [ $skipped -eq 1 ]; then
	exit 77
fi
exit $rc
