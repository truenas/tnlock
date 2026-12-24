#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Checks R8.5 of docs/ARCHITECTURE.ENGINE.md. The library exports only
# the tnl_* calls and holds no change-hook code, since the Native
# platform's hook compiles away. Its exports are the names that the
# .symbols file of the Debian package lists, no more and no fewer. The
# package is named for the library's version (ABI.md).
# usage: tests/nm_check.sh [lib.so]
lib=${1:-out/libtnl_direct.so}
top=$(dirname "$0")/..
version=$(sed -n 's/^#define TNL_ABI_VERSION //p' "$top/include/tnlock.h")
symbols=$top/debian/libtnlock$version.symbols
# Each check below looks for a name that should not be there, so a library
# that nm cannot read, or one with no symbols, must fail here instead.
if ! dynamic=$(nm -D --defined-only "$lib"); then
	echo "nm cannot read the exports of $lib"
	exit 1
fi
exports=$(printf '%s\n' "$dynamic" | awk 'NF { print $NF }')
if [ -z "$exports" ]; then
	echo "$lib exports nothing"
	exit 1
fi
bad=$(printf '%s\n' "$exports" | grep -v '^tnl_')
if [ -n "$bad" ]; then
	echo "$lib exports more than tnl_*: $bad"
	exit 1
fi
if [ ! -r "$symbols" ]; then
	echo "cannot read $symbols"
	exit 1
fi
# A symbol line there reads " tnl_attach@Base 0.1.0".
listed=$(sed -n 's/^ \([^@ ]*\)@.*/\1/p' "$symbols")
missing=
for name in $listed; do
	printf '%s\n' "$exports" | grep -qxF -e "$name" || missing="$missing $name"
done
extra=
for name in $exports; do
	printf '%s\n' "$listed" | grep -qxF -e "$name" || extra="$extra $name"
done
if [ -n "$missing" ] || [ -n "$extra" ]; then
	[ -n "$missing" ] && echo "$lib does not export, though $symbols lists:$missing"
	[ -n "$extra" ] && echo "$lib exports, though $symbols does not list:$extra"
	exit 1
fi
if ! table=$(nm -C "$lib"); then
	echo "nm cannot read the symbol table of $lib"
	exit 1
fi
if [ -z "$table" ]; then
	echo "$lib has no symbol table, so it cannot be checked for change-hook code"
	exit 1
fi
if printf '%s\n' "$table" | grep -qi 'hook_begin\|hook_entry\|hook_commit\|hook_abort'; then
	echo "$lib holds change-hook code"
	exit 1
fi
echo "ok: $lib"
