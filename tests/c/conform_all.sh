#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: conform_all.sh <lib.so> ...
# Runs the whole conformance suite on each library. Prints the failed and
# skipped tests with their messages and one summary line per library.
# Exits 1 if a library fails a test, or the suite cannot run on it. When
# none failed but a test skipped, it exits 77, as tnl_conform does, since
# a skip checked nothing.
C=$(cd "$(dirname "$0")/../.." && pwd)/out/tnl_conform
if [ $# -eq 0 ]; then
	echo "usage: conform_all.sh <lib.so> ..." >&2
	exit 2
fi
rc=0
skipped=0
for lib in "$@"; do
	out=$(timeout 600 "$C" "$lib" 2>&1)
	st=$?
	echo "$out" | grep -v '^pass ' | grep -v ' operations$' |
		grep -v ' kills$'
	if [ $st -eq 77 ]; then
		skipped=1
	elif [ $st -ne 0 ]; then
		echo "$lib: tnl_conform exit status $st"
		rc=1
	fi
done
if [ $rc -eq 0 ] && [ $skipped -eq 1 ]; then
	exit 77
fi
exit $rc
