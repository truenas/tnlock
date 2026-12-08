#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: series.sh <outdir> <reps> <lib.so> ...
# Runs every workload at 1, 4, 14, 28, 56 and 112 client processes for
# each library. The library order rotates per repetition. Appends rows to
# <outdir>/series.csv, whose columns bench/summarize.sh lists.
# Set THREADS=1 for threads instead of processes, COUNTS and WORKLOADS to
# narrow the run.
# A run of tnl_bench that fails, such as one with a client error, a stuck
# client or a counter it could not read, is named in series.log and on
# stderr. The script then goes on, and exits 1 at the end.
O=$1
R=$2
shift 2
B=$(cd "$(dirname "$0")/.." && pwd)/out/tnl_bench
LIBS=("$@")
N=${#LIBS[@]}
COUNTS=${COUNTS:-1,4,14,28,56,112}
WORKLOADS=${WORKLOADS:-pair hot hotlease lock io rec named}
T=""
[ "${THREADS:-0}" = 1 ] && T=-T
mkdir -p "$O" || exit 1
{
	echo "start $(date -u +%FT%TZ) reps=$R threads=${THREADS:-0}"
	echo "governor $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
	echo "load $(cut -d' ' -f1-3 /proc/loadavg)"
	echo "libs ${LIBS[*]}"
} >> "$O/env.txt"
failed=0
for r in $(seq 1 "$R"); do
	for w in $WORKLOADS; do
		for i in $(seq 0 $((N - 1))); do
			lib=${LIBS[$(((i + r) % N))]}
			echo "== rep $r $w $lib $(date -u +%T)" >> "$O/series.log"
			$B -l "$lib" -w "$w" -c "$COUNTS" -t 2 -W 0.5 $T \
				-p /dev/shm/tnl-series -o "$O/series.csv" \
				>> "$O/series.log" 2>&1
			status=$?
			if [ $status -ne 0 ]; then
				echo "FAILED rep $r $w $lib: tnl_bench exit status $status" |
					tee -a "$O/series.log" >&2
				failed=1
			fi
		done
	done
done
echo "done $(date -u +%FT%TZ)" >> "$O/env.txt"
exit $failed
