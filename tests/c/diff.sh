#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: diff.sh <libA.so> <libB.so> <first seed> <last seed> <calls>
# Runs tnl_trace with each seed on both libraries and prints the
# first difference of each seed with the 12 trace lines before it. Traces
# go to trace-<seed>-a.txt and trace-<seed>-b.txt in the current
# directory. Prints a count of seeds that differ at the end.
T=$(cd "$(dirname "$0")/../.." && pwd)/out/tnl_trace
A=$1
B=$2
bad=0
for s in $(seq "$3" "$4"); do
	timeout 300 "$T" "$A" "$s" "$5" > "trace-$s-a.txt" 2>&1
	timeout 300 "$T" "$B" "$s" "$5" > "trace-$s-b.txt" 2>&1
	line=$(cmp "trace-$s-a.txt" "trace-$s-b.txt" 2>/dev/null |
		sed -n 's/.* line \([0-9]*\).*/\1/p')
	if [ -n "$line" ]; then
		bad=$((bad + 1))
		from=$((line > 12 ? line - 12 : 1))
		echo "== seed $s differs at line $line"
		sed -n "${from},$((line - 1))p" "trace-$s-a.txt"
		echo "-- a: $(sed -n "${line}p" "trace-$s-a.txt")"
		echo "-- b: $(sed -n "${line}p" "trace-$s-b.txt")"
	fi
done
echo "seeds $3-$4: $bad differ"
