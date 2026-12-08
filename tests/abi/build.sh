#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Builds out/abi_test. abi_test.c includes abi_test2.c.
# usage: out/abi_test <lib.so> [test-prefix...]
set -e
d=$(cd "$(dirname "$0")" && pwd)
out="$d/../../out"
mkdir -p "$out"
cc -O1 -g -Wall -I"$d/../../include" -I"$d" -o "$out/abi_test" \
	"$d/abi_test.c" "$d/abi_env.c" -ldl -lpthread
