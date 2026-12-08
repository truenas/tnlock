#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# usage: ratio.sh <series.csv> [base]
# For each library and workload, divides the median iterations/s of the
# library by the median of the base library (default tdb) at the same
# client count, and prints the lowest and highest ratio over the client
# counts, with the counts where they occur. The same for CPU per
# iteration, inverted, so above 1 means less CPU than the base.
F=$1
BASE=${2:-tdb}
echo "| library | workload | its vs $BASE: min (at) | max (at)" \
	"| cpu vs $BASE: min (at) | max (at) |"
echo "|---|---|---|---|---|---|"
awk -F, -v base="$BASE" '
{
	key = $1 SUBSEP $2 SUBSEP $3
	n[key]++
	its[key, n[key]] = $5 + 0
	cpu[key, n[key]] = $7 + 0
	libs[$1] = 1
	wls[$2] = 1
	cls[$3 + 0] = 1
}
function med(arr, key,    i, j, t, m, a) {
	m = n[key]
	for (i = 1; i <= m; i++)
		a[i] = arr[key, i]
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
END {
	workloads = split("pair hot hotlease lock io rec named", order, " ")
	for (l in libs) {
		if (l == base)
			continue
		for (o = 1; o <= workloads; o++) {
			w = order[o]
			if (!(w in wls))
				continue
			lo = 1e18; hi = -1; clo = clo2 = chi = chi2 = ""
			plo = 1e18; phi = -1
			for (c in cls) {
				k = l SUBSEP w SUBSEP c
				b = base SUBSEP w SUBSEP c
				if (!(k in n) || !(b in n))
					continue
				r = med(its, k) / med(its, b)
				if (r < lo) { lo = r; clo = c }
				if (r > hi) { hi = r; chi = c }
				p = med(cpu, b) / med(cpu, k)
				if (p < plo) { plo = p; clo2 = c }
				if (p > phi) { phi = p; chi2 = c }
			}
			if (hi < 0)
				continue
			printf("| %s | %s | %.2fx (%s) | %.2fx (%s) | %.2fx (%s) | %.2fx (%s) |\n",
			       l, w, lo, clo, hi, chi, plo, clo2, phi, chi2)
		}
	}
}' "$F" | sort -t'|' -k2,2 -k3,3
