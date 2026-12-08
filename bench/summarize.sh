#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: summarize.sh <series.csv> [metric]
# Prints the median over repetitions, per workload, of one metric for
# each library (columns) and client count (rows), as a markdown table.
# Metrics: its (iterations/s, default), cpu (CPU ns per iteration),
# insn (instructions per iteration), p99 (latency ns).
# CSV columns: lib,workload,clients,mode,its,calls,cpu,insn,uinsn,cyc,
# p50,p99,p999,errs,stuck
F=$1
M=${2:-its}
case $M in
its) C=5 ;;
cpu) C=7 ;;
insn) C=8 ;;
p99) C=12 ;;
*) echo "unknown metric $M" >&2; exit 2 ;;
esac
awk -F, -v col="$C" -v metric="$M" '
{
	key = $2 SUBSEP $1 SUBSEP $3
	n[key]++
	v[key, n[key]] = $col + 0
	if ($14 + 0 != 0 || $15 + 0 != 0)
		bad[key] = 1
	libs[$1] = 1
	wls[$2] = 1
	cls[$3 + 0] = 1
}
function median(key,    i, j, t, m, a) {
	m = n[key]
	for (i = 1; i <= m; i++)
		a[i] = v[key, i]
	for (i = 2; i <= m; i++) {
		t = a[i]
		for (j = i - 1; j >= 1 && a[j] > t; j--)
			a[j + 1] = a[j]
		a[j + 1] = t
	}
	if (m % 2)
		return a[(m + 1) / 2]
	return (a[m / 2] + a[m / 2 + 1]) / 2
}
function fmt(x) {
	if (metric == "its") {
		if (x >= 1e6)
			return sprintf("%.2fM", x / 1e6)
		return sprintf("%.0fK", x / 1e3)
	}
	return sprintf("%.0f", x)
}
END {
	nl = 0
	for (l in libs)
		lib[++nl] = l
	for (i = 2; i <= nl; i++) {
		t = lib[i]
		for (j = i - 1; j >= 1 && lib[j] > t; j--)
			lib[j + 1] = lib[j]
		lib[j + 1] = t
	}
	nc = 0
	for (c in cls)
		cl[++nc] = c + 0
	for (i = 2; i <= nc; i++) {
		t = cl[i]
		for (j = i - 1; j >= 1 && cl[j] > t; j--)
			cl[j + 1] = cl[j]
		cl[j + 1] = t
	}
	workloads = split("pair hot hotlease lock io rec named", order, " ")
	for (o = 1; o <= workloads; o++) {
		w = order[o]
		if (!(w in wls))
			continue
		printf("\n%s, %s (median)\n\n| clients |", w, metric)
		for (i = 1; i <= nl; i++)
			printf(" %s |", lib[i])
		printf("\n|---|")
		for (i = 1; i <= nl; i++)
			printf("---|")
		printf("\n")
		for (k = 1; k <= nc; k++) {
			printf("| %d |", cl[k])
			for (i = 1; i <= nl; i++) {
				key = w SUBSEP lib[i] SUBSEP cl[k]
				if (!(key in n))
					printf(" - |")
				else
					printf(" %s%s |", fmt(median(key)),
					       (key in bad) ? " (err)" : "")
			}
			printf("\n")
		}
	}
}' "$F"
