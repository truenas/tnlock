#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Builds every variant in release mode, with the C conformance and stress
# suites, the benchmark tools and the examples, into out/. CPUS pins the
# build to a CPU list with taskset, and an empty CPUS pins nothing.
set -e
cd "$(dirname "$0")"
CPUS=${CPUS-0-13,28-41}
pin() {
	if [ -n "$CPUS" ]; then taskset -c "$CPUS" "$@"; else "$@"; fi
}
pin cargo +1.100.0 build --release --offline
# cargo says where its target directory is, since a config or
# CARGO_TARGET_DIR may move it.
R=$(cargo +1.100.0 metadata --format-version 1 --no-deps --offline |
	sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/release
mkdir -p out
cp "$R/libtnl_direct.so" "$R/tnlockd" "$R/tnlockctl" out/
CC=${CC:-cc}
CF="-O2 -g -Wall -Wextra -std=gnu11 -Iinclude"
T=tests/c
# The library under test calls tnl_conform's bind(), which bindspy.c
# defines.
pin $CC $CF -Wl,--export-dynamic-symbol=bind -o out/tnl_conform \
	$T/conform.c $T/conform_*.c $T/bindspy.c $T/peer.c -ldl -lpthread
pin $CC $CF -o out/tnl_storm $T/storm.c $T/peer.c -ldl -lpthread
pin $CC $CF -o out/tnl_threads $T/threads.c $T/peer.c -ldl -lpthread
pin $CC $CF -o out/tnl_fork $T/fork.c $T/peer.c -ldl -lpthread
pin $CC $CF -o out/tnl_trace $T/trace.c $T/peer.c -ldl -lpthread
pin $CC $CF -fPIC -shared -fvisibility=hidden -o out/libtnl_null.so \
	$T/null.c
# Preloaded into the programs that link the library, for a run of the
# suites with another config file (CONTRIBUTING.md). Its name keeps it
# out of the libtnl_*.so that bench/final.sh compares.
pin $CC $CF -fPIC -shared -o out/tnl_test_config.so $T/test_config.c -ldl
pin $CC $CF -o out/tnl_bench bench/tnl_bench.c -ldl -lpthread
pin $CC $CF -o out/tnl_endcost bench/tnl_endcost.c $T/peer.c -ldl \
	-lpthread
pin $CC $CF -o out/tnl_size bench/tnl_size.c $T/peer.c -ldl -lpthread
pin $CC $CF -o out/tnl_revoke bench/tnl_revoke.c $T/peer.c -ldl -lpthread
# The examples link libtnlock as a server does, by the names that
# debian/rules installs. libtnlock.so is for the link, and the name with
# the version is the SONAME.
SONAME=libtnlock.so.$(sed -n 's/^#define TNL_ABI_VERSION //p' include/tnlock.h)
ln -sf libtnl_direct.so "out/$SONAME"
ln -sf "$SONAME" out/libtnlock.so
for x in basic lease_break delete_on_close status; do
	pin $CC $CF -o "out/example_$x" "examples/c/$x.c" -Lout -ltnlock
done
# The Rust example, and tnlock-client with it, link the library too.
# So each is a cargo package of its own, built after the tree's.
X=$(dirname "$R")/examples
pin env TNLOCK_LIB_DIR="$PWD/out" cargo +1.100.0 build --release --offline \
	--manifest-path examples/rust/Cargo.toml --target-dir "$X"
cp "$X/release/example_rust" out/
for x in out/libtnl_*.so out/tnl_* out/example_*; do
	echo "built $x"
done
