#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Checks tnlock-client, the crate through which Rust servers call
# the library, and the Rust example. It checks their format and lints,
# then runs the crate's tests. Both link a library build as libtnlock, by
# the names debian/rules installs. The build is out/libtnl_direct.so
# unless one is given.
#   tests/client.sh [lib.so]
set -eu
cd "$(dirname "$0")/.."
LIB=$(realpath "${1:-out/libtnl_direct.so}")
D=$(mktemp -d /dev/shm/tnl-client-lib-XXXXXX)
trap 'rm -rf "$D"' EXIT
SONAME=libtnlock.so.$(sed -n 's/^#define TNL_ABI_VERSION //p' include/tnlock.h)
ln -s "$LIB" "$D/$SONAME"
ln -s "$SONAME" "$D/libtnlock.so"
export TNLOCK_LIB_DIR="$D" LD_LIBRARY_PATH="$D"
T=target/client
for m in crates/client/Cargo.toml examples/rust/Cargo.toml; do
	cargo +1.100.0 fmt --check --manifest-path "$m"
	cargo +1.100.0 clippy --offline --all-targets --manifest-path "$m" \
		--target-dir "$T" -- -D warnings
done
# TNL_TEST_CONFIG names a config file for the tests to read instead of
# /etc/tnlock.conf (SPEC S10.8), through a preloaded object that build.sh
# makes. Cargo and rustc get it too. It leaves alone a program that does
# not link the library.
preload=
if [ -n "${TNL_TEST_CONFIG:-}" ]; then
	preload=$PWD/out/tnl_test_config.so
	[ -r "$preload" ] || { echo "missing $preload: run ./build.sh"; exit 2; }
fi
LD_PRELOAD="$preload" cargo +1.100.0 test --offline \
	--manifest-path crates/client/Cargo.toml --target-dir "$T"
