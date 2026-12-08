#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: gate.sh <base> <new> <series.csv>... [-- lo hi]
# Compares a candidate with a baseline measured in the same runs, by the
# median iterations/s and instructions per iteration of every workload,
# client count and mode. <base> and <new> are names from the first CSV
# column, which bench/summarize.sh describes. Rows below lo (default 0.98)
# of the base's iterations/s, or above hi (default 1.02) of its
# instructions, are marked OUT, and the gate of
# docs/ARCHITECTURE.ENGINE.md section 3 reruns them. A row is marked ERRS
# or STUCK if a run of either build had a client error or a stuck client,
# since the numbers of such a run measure a fault and not the build.
# It exits 1 if a row is marked, if a row was measured for one build only,
# if no row was measured for both, or if <base> and <new> are the same
# name, which compares nothing. It exits 0 otherwise.
set -o pipefail
if [ $# -lt 3 ]; then
	echo "usage: gate.sh <base> <new> <series.csv>... [-- lo hi]" >&2
	exit 2
fi
B=$1
N=$2
if [ "$B" = "$N" ]; then
	echo "base and new are both $B, so nothing is compared" >&2
	exit 1
fi
shift 2
LO=0.98
HI=1.02
FILES=()
while [ $# -gt 0 ]; do
	if [ "$1" = "--" ]; then
		LO=$2
		HI=$3
		break
	fi
	FILES+=("$1")
	shift
done
awk -F, -v b="$B" -v n="$N" -v lo="$LO" -v hi="$HI" '
($1 == b || $1 == n) {
	k = $2 SUBSEP $3 SUBSEP $4 SUBSEP $1
	c[k]++
	its[k, c[k]] = $5 + 0
	ins[k, c[k]] = $8 + 0
	errs[k] += $14
	stuck[k] += $15
	rows[$2 SUBSEP $3 SUBSEP $4] = 1
}
# Says on stderr if the runs of build `lib` in row `p` went wrong.
function faults(p, k, lib) {
	if (errs[k] != 0 || stuck[k] != 0)
		printf("%s %s %s: %s had errs %d and stuck %d\n", p[1], p[2], p[3], lib,
			errs[k], stuck[k]) > "/dev/stderr"
}
function med(arr, k,    m, i, j, t, a) {
	m = c[k]
	for (i = 1; i <= m; i++)
		a[i] = arr[k, i]
	for (i = 2; i <= m; i++) {
		t = a[i]
		for (j = i - 1; j >= 1 && a[j] > t; j--)
			a[j + 1] = a[j]
		a[j + 1] = t
	}
	return (m % 2) ? a[(m + 1) / 2] : (a[m / 2] + a[m / 2 + 1]) / 2
}
END {
	workloads = split("pair hot hotlease lock io rec named", order, " ")
	for (o = 1; o <= workloads; o++)
		rank[order[o]] = o
	for (r in rows) {
		split(r, p, SUBSEP)
		kb = r SUBSEP b
		kn = r SUBSEP n
		# A row that one build lacks cannot be compared, so it fails.
		if (!(kb in c) || !(kn in c)) {
			printf("%s %s %s: measured for %s only\n", p[1], p[2], p[3],
				(kb in c) ? b : n) > "/dev/stderr"
			bad = 1
			continue
		}
		compared++
		ri = med(its, kn) / med(its, kb)
		rn = med(ins, kn) / med(ins, kb)
		mark = (ri < lo || rn > hi) ? "OUT" : ""
		if (errs[kb] + errs[kn] != 0)
			mark = mark " ERRS"
		if (stuck[kb] + stuck[kn] != 0)
			mark = mark " STUCK"
		sub(/^ /, "", mark)
		faults(p, kb, b)
		faults(p, kn, n)
		if (mark != "")
			bad = 1
		printf("%d %06d %s|| %s | %s | %s | %.3f | %.3f | %s |\n",
			rank[p[1]], p[2], p[3], p[1], p[2], p[3], ri, rn, mark)
	}
	if (compared == 0) {
		printf("no row was measured for both %s and %s\n", b, n) > "/dev/stderr"
		bad = 1
	}
	exit bad
}' "${FILES[@]}" | sort -k1,1n -k2,2n -k3,3 | sed 's/^[^|]*||/|/' | {
	echo "| workload | clients | mode | its new/base | insn new/base | |"
	echo "|---|---|---|---|---|---|"
	cat
}
