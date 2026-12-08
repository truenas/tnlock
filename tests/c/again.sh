#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: again.sh <runs> <command> [args...]
# Runs a test command <runs> times. Prints the pass, skip and fail counts
# and the last three lines of each failed run. A run that exits 77
# skipped (CONTRIBUTING.md).
N=$1
shift
pass=0
skip=0
fail=0
for i in $(seq 1 "$N"); do
	out=$(timeout 600 "$@" 2>&1)
	status=$?
	if [ $status -eq 0 ]; then
		pass=$((pass + 1))
	elif [ $status -eq 77 ]; then
		skip=$((skip + 1))
	else
		fail=$((fail + 1))
		echo "run $i: $(echo "$out" | tail -n 3 | tr '\n' ' ')"
	fi
done
echo "$(basename "$1") ${*:2}: pass $pass skip $skip fail $fail"
