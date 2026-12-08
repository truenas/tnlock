#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Runs the multi-process tests.
#   run.sh [lib.so] [seconds]            as they are
#   VALGRIND=1 run.sh [lib.so] [seconds] each under memcheck
# Every test that uses a seed prints it. Pass it as the third argument to
# repeat a run.
# It exits 0 when every test passed and 1 when one failed. When none
# failed but one skipped, it exits 77, since a skip checked nothing.
set -e
cd "$(dirname "$0")/../.."
LIB=${1:-out/libtnl_direct.so}
SECS=${2:-3}
SEED=${3:-0}
VG=""
if [ -n "${VALGRIND:-}" ]; then
	# The tests fork peers, and the peers are what they test, so memcheck
	# traces children. An error fails the run.
	VG="valgrind --tool=memcheck --error-exitcode=42 --trace-children=yes
		--child-silent-after-fork=no --errors-for-leak-kinds=definite
		--leak-check=full --quiet"
fi
failed=""
skipped=""
# A test exits 77 when it skipped (MP_SKIPPED in mp.h).
run() {
	name=$1
	shift
	status=0
	# shellcheck disable=SC2086
	$VG "$@" || status=$?
	case $status in
	0) ;;
	77) skipped="$skipped, $name" ;;
	*) failed="$failed, $name" ;;
	esac
}
for t in out/mp_layout; do
	[ -x "$t" ] || { echo "missing $t: run tests/mp/build.sh"; exit 2; }
	echo "== $t"
	run "$t" "$t" "$LIB"
done
# The guard test runs once for each half of the region. The front half
# holds the process slots, stripes, buckets and most slot tables, and the
# back half the last log blocks, the name slots and the context slots with
# their undo logs and slot caches.
for half in back front; do
	t=out/mp_guard
	[ -x "$t" ] || { echo "missing $t: run tests/mp/build.sh"; exit 2; }
	echo "== $t $half"
	run "$t $half" "$t" "$LIB" "$SECS" "$SEED" "$half"
done
if [ -n "$skipped" ]; then
	echo "skipped: ${skipped#, }"
fi
if [ -n "$failed" ]; then
	echo "failed: ${failed#, }"
	exit 1
fi
if [ -n "$skipped" ]; then
	exit 77
fi
exit 0
