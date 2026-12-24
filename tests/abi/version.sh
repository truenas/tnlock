#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Checks that a change of the public headers that breaks a caller raises
# TNL_ABI_VERSION (ABI.md). Such a change alters or removes a call, a type or a
# constant. An added one breaks no caller, and neither does another name for a
# call's parameter.
# usage: tests/abi/version.sh [commit]
#        tests/abi/version.sh <old include dir> <new include dir>
# The first form compares the headers here with those of `commit`. Without one,
# it takes the commit on master that this branch started from.
set -u
new=${2:-$(dirname "$0")/../../include}
D=$(mktemp -d) || exit 2
trap 'rm -rf "$D"' EXIT

if [ $# -eq 2 ]; then
	old=$1
else
	base=${1:-$(git merge-base HEAD origin/master)}
	old=$D/include
	mkdir "$old" || exit 2
	for h in tnlock.h tnlock_iter.h; do
		if ! git show "$base:include/$h" >"$old/$h"; then
			echo "git has no include/$h of ${base:-the commit this branch started from}"
			exit 2
		fi
	done
fi

# Prints each call, type and constant that the headers in $1 declare, one to a
# line, sorted. cc only removes the comments here.
declared() {
	for h in tnlock.h tnlock_iter.h; do
		cc -fpreprocessed -dD -E -P "$1/$h" >"$D/$h" || return 1
	done
	awk '
	/^#ifdef __cplusplus/ { cplusplus = 1 }
	cplusplus { if (/^#endif/) cplusplus = 0; next }
	/^#define TNL_ABI_VERSION / { next }
	/^#define / { $1 = $1; print; next }
	/^#/ { next }
	{ text = text " " $0 }
	END {
		gsub(/[ \t]+/, " ", text)
		for (at = 1; at <= length(text); at++) {
			char = substr(text, at, 1)
			depth += (char == "{") - (char == "}")
			if (char == ";" && depth == 0) {
				declare(one)
				one = ""
			} else {
				one = one char
			}
		}
	}
	# An enum may gain a constant, so each of its constants is a line.
	function declare(one,    count, part, which) {
		sub(/^ /, "", one)
		if (one !~ /^enum [^{]*{/) {
			print one
			return
		}
		gsub(/^[^{]*{|}.*$/, "", one)
		count = split(one, part, ",")
		for (which = 1; which <= count; which++)
			if (part[which] ~ /[^ ]/)
				print "enum" part[which]
	}' "$D/tnlock.h" "$D/tnlock_iter.h" |
		sed '/^typedef/!s/\([ *]\)[A-Za-z_][A-Za-z0-9_]*\([,)]\)/\1\2/g' | sort
}
version() {
	sed -n 's/^#define TNL_ABI_VERSION //p' "$1/tnlock.h"
}

declared "$old" >"$D/old" && declared "$new" >"$D/new" && [ -s "$D/old" ] || exit 2
broken=$(comm -23 "$D/old" "$D/new")
if [ -n "$broken" ] && [ "$(version "$new")" -le "$(version "$old")" ]; then
	echo "TNL_ABI_VERSION is still $(version "$new"), though these changed or went:"
	printf '%s\n' "$broken" | sed 's/^/  /'
	exit 1
fi
