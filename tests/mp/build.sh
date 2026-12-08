#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Builds the multi-process tests into out/. CC and CFLAGS are honoured,
# so that a build under a sanitizer can set them.
set -e
cd "$(dirname "$0")/../.."
CC=${CC:-cc}
CF="-O2 -g -rdynamic -Wall -Wextra -std=gnu11 -Iinclude -Itests/c -Itests/mp"
mkdir -p out
for t in mp_guard mp_layout; do
	# shellcheck disable=SC2086
	$CC $CF ${CFLAGS:-} -o "out/$t" "tests/mp/$t.c" tests/c/peer.c -ldl \
		-lpthread
	echo "built out/$t"
done
