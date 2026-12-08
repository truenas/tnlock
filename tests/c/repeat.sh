#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: repeat.sh <reps> <test> <lib.so> ...
# Runs one conformance test <reps> times on each library and prints the
# pass, skip and fail counts per library. A run that exits 77 skipped
# (CONTRIBUTING.md). Failed runs go to repeat-<lib>.log in the current
# directory.
N=$1
T=$2
shift 2
C=$(cd "$(dirname "$0")/../.." && pwd)/out/tnl_conform
for lib in "$@"; do
	pass=0
	skip=0
	fail=0
	log=repeat-$(basename "$lib" .so).log
	for i in $(seq 1 "$N"); do
		out=$(timeout 300 "$C" "$lib" "$T" 2>&1)
		status=$?
		if [ $status -eq 0 ]; then
			pass=$((pass + 1))
		elif [ $status -eq 77 ]; then
			skip=$((skip + 1))
		else
			fail=$((fail + 1))
			printf '== run %d\n%s\n' "$i" "$out" >> "$log"
		fi
	done
	echo "$(basename "$lib") $T pass $pass skip $skip fail $fail"
done
