#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Checks tests/abi/version.sh. It must refuse each change of the headers below
# that breaks a caller, and let the others pass.
# usage: tests/abi/version_test.sh
set -u
cd "$(dirname "$0")/../.." || exit 2
D=$(mktemp -d) || exit 2
trap 'rm -rf "$D"' EXIT
rc=0

# Runs the check on a copy of the headers that the sed script $3 changed. $1 is
# the exit status it must give, and $2 says what the change is.
change() {
	rm -rf "$D/include"
	cp -r include "$D/include"
	sed -i "$3" "$D/include/tnlock.h"
	if cmp -s include/tnlock.h "$D/include/tnlock.h"; then
		echo "FAIL $2: the sed script changed nothing"
		rc=1
		return
	fi
	tests/abi/version.sh include "$D/include" >"$D/said" 2>&1
	status=$?
	if [ $status -ne "$1" ]; then
		echo "FAIL $2: exit status $status in place of $1"
		sed 's/^/  /' "$D/said"
		rc=1
	fi
}

wider='s/^\(int tnl_break_end(tnl_ctx \*ctx, uint\)64_t handle);/\132_t handle);/'
change 1 "a changed call" "$wider"
change 1 "a call that is gone" '/^int tnl_break_end(/d'
change 1 "a changed struct" 's/^\(	uint32_t \)wait_ms;/\1pad, wait_ms;/'
change 1 "a changed constant" 's/^#define TNL_READ 0x1u/#define TNL_READ 0x8u/'
change 1 "a changed enum constant" 's/^	TNL_EV_RETRY = 2,/	TNL_EV_RETRY = 9,/'
change 0 "a changed call of a later version" "$wider
	s/^#define TNL_ABI_VERSION .*/#define TNL_ABI_VERSION 999/"
change 0 "a new call" 's/^int tnl_break_end(/int tnl_new(tnl_ctx *ctx);\n&/'
change 0 "a new constant" 's/^#define TNL_READ /#define TNL_NEW 1u\n&/'
change 0 "a new enum constant" 's/^	TNL_EV_RETRY = 2,/&\n	TNL_EV_NEW = 99,/'
change 0 "another name for a parameter" \
	's/^\(int tnl_break_end(tnl_ctx \*\)ctx, uint64_t handle);/\1c, uint64_t open);/'
change 0 "a changed comment" 's/The ABI this header describes/The interface of this header/'
[ $rc -eq 0 ] && echo "version_test: ok"
exit $rc
