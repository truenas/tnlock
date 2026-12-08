#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: final.sh <outdir> <libdir> [reps]
# The full-box comparison. <outdir> is outside the tree. <libdir> holds
# the libraries to compare (libtnl_*.so), for example a baseline build
# and a new one. Baselines built elsewhere, such as TDB ones, are added
# with TDB_LIBS="a.so b.so".
# Runs, with nothing else on the box:
#   1. processes: all libraries, all workloads, 1-112 clients, <reps>
#      repetitions (default 3)
#   2. threads: the libraries in <libdir>, which allow many contexts per
#      process, THREAD_REPS repetitions (default 2)
#   3. oversubscribed: 224 clients (4 per CPU) on pair, hot and lock
# Then writes <outdir>/tables-*.md and, with TDB_LIBS, <outdir>/ratio-*.md,
# which compare every library with each base that RATIO_BASES names, by
# the name the base library reports (default tdb).
# A step that fails, such as a series with a failed run, is named on
# stderr. The script goes on with the other steps, and exits 1 at the end.
O=$1
L=$2
R=${3:-3}
RT=${THREAD_REPS:-2}
B=$(cd "$(dirname "$0")" && pwd)
read -r -a EXTRA <<< "${TDB_LIBS:-}"
mkdir -p "$O/procs" "$O/threads" "$O/over" || exit 1
VARS=("$L"/libtnl_*.so)
failed=0
# Runs a step, and notes its failure.
step() {
	"$@"
	status=$?
	if [ $status -ne 0 ]; then
		echo "FAILED $*: exit status $status" >&2
		failed=1
	fi
}
{
	echo "start $(date -u +%FT%TZ)"
	echo "libdir $L"
	for f in "${EXTRA[@]}" "${VARS[@]}"; do
		echo "lib $(sha256sum "$f")"
	done
	echo "repo $(git -C "$B" rev-parse --short HEAD)"
} > "$O/env.txt"
step "$B/series.sh" "$O/procs" "$R" "${EXTRA[@]}" "${VARS[@]}"
THREADS=1 step "$B/series.sh" "$O/threads" "$RT" "${VARS[@]}"
COUNTS=224 WORKLOADS="pair hot lock" step "$B/series.sh" "$O/over" 2 \
	"${EXTRA[@]}" "${VARS[@]}"
for m in its cpu insn p99; do
	step "$B/summarize.sh" "$O/procs/series.csv" "$m" > "$O/tables-procs-$m.md"
	step "$B/summarize.sh" "$O/threads/series.csv" "$m" > \
		"$O/tables-threads-$m.md"
	step "$B/summarize.sh" "$O/over/series.csv" "$m" > "$O/tables-over-$m.md"
done
if [ ${#EXTRA[@]} -gt 0 ]; then
	for base in ${RATIO_BASES:-tdb}; do
		step "$B/ratio.sh" "$O/procs/series.csv" "$base" > \
			"$O/ratio-procs-$base.md"
		step "$B/ratio.sh" "$O/over/series.csv" "$base" > "$O/ratio-over-$base.md"
	done
fi
echo "done $(date -u +%FT%TZ)" >> "$O/env.txt"
exit $failed
