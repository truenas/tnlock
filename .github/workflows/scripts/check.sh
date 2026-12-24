#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Runs one of the checks of CONTRIBUTING.md's "Before a commit". ci.yml runs
# them on hosted runners, and vm.yml on the kernel of a TrueNAS nightly. Both
# run the tests as root, so that each test has the privileges it needs. Only
# the refusals run as a normal user. A hosted runner's CPU may have no
# protection keys. So the other checks leave out the tests that need them.
# The keys check runs those, in vm.yml on a CPU that QEMU emulates.
#   check.sh crates | lint | version [commit] | format | clippy | build |
#            rust | refusals | keys | conformance | stress | exports | abi |
#            mp | examples | client | null
# A skip checked nothing, so here it fails the check. A C suite that skipped
# exits 77. TNL_TEST_SKIP_FAILS makes a Rust test fail where it would skip.
set -u
cd "$(dirname "$0")/../../.." || exit 2
export TNL_TEST_SKIP_FAILS=1

# Runs a suite and returns its status. A skip fails.
suite() {
	status=0
	"$@" || status=$?
	if [ "$status" -eq 77 ]; then
		echo "::error::$* skipped a test, which then checked nothing"
		return 1
	fi
	return "$status"
}

# Runs a suite on out/libtnl_null.so, which does nothing. So the suite must
# fail. A skip does not count as a failure. Nor does status 2, which means
# that the suite could not start.
fails() {
	status=0
	"$@" || status=$?
	case $status in
	0 | 2 | 77)
		echo "::error::$* gave exit status $status, but it must fail"
		return 1
		;;
	esac
	return 0
}

# Whether the running kernel is Linux $1 or later.
kernel_at_least() {
	[ "$(printf '%s\n' "$1" "$(uname -r)" | sort -V | head -n 1)" = "$1" ]
}

# Runs the tests of crates/core/tests/protect.rs, among them those of its
# module needs_keys, which need protection keys. Without -p, cargo builds
# them with the features of the whole workspace, as in the rust check. So
# the build of one serves the other.
keys_rust() {
	cargo +1.100.0 test --release --offline --no-fail-fast --test protect "$@"
}

# Leaves the conformance test of protection keys out of the conformance
# suite. It is built only for x86_64, where tnlock has keys.
omit_keys() {
	if [ "$(uname -m)" = x86_64 ]; then
		export TNL_CONFORM_OMIT=protect_keys
	fi
}

case ${1-} in
crates)
	for m in Cargo.toml crates/client/Cargo.toml examples/rust/Cargo.toml; do
		cargo +1.100.0 fetch --locked --manifest-path "$m" || exit
	done
	;;
lint)
	tests/lint.sh
	;;
version)
	# git needs the commit that the headers are compared with. An empty name
	# stands for the one on master that the branch started from.
	tests/abi/version_test.sh && tests/abi/version.sh ${2:+"$2"}
	;;
format)
	# cargo fmt does not follow the include! in crates/direct/src/lib.rs. So
	# rustfmt takes each file by name.
	files=$(git ls-files '*.rs') && [ -n "$files" ] || exit 1
	printf '%s\n' "$files" | xargs -d '\n' rustfmt +1.100.0 --check --edition 2021
	;;
clippy)
	cargo +1.100.0 clippy --offline --all-targets -- -D warnings
	;;
build)
	# An empty CPUS keeps build.sh from pinning the build to a CPU list. The
	# keys check may run on a CPU that QEMU emulates, which would take long
	# to build anything. So its Rust tests build here.
	CPUS='' ./build.sh && tests/mp/build.sh && tests/abi/build.sh &&
		keys_rust --no-run
	;;
rust)
	# tnlockd uses calls that came in kernels up to Linux 6.15, such as the
	# mount events of fanotify. Its tests expect them. On an older kernel
	# the other tests run, and the check fails. The tests in the module
	# needs_keys of crates/core/tests/protect.rs run in the keys check.
	if kernel_at_least 6.15; then
		cargo +1.100.0 test --release --offline --no-fail-fast -- \
			--skip needs_keys::
	else
		echo "::error::Linux $(uname -r) is older than 6.15, so the tests" \
			"of tnl_tools cannot run here"
		cargo +1.100.0 test --release --offline --no-fail-fast --workspace \
			--exclude tnl_tools -- --skip needs_keys::
		exit 1
	fi
	;;
refusals)
	# These two tests of tnlockd check what root may do when they run as
	# root, and the refusal when they do not (crates/tools/README.md). The
	# other checks run as root. So these run as a normal user here.
	if [ "$(id -u)" -eq 0 ]; then
		echo "::error::the refusals must run as a user that is not root"
		exit 1
	fi
	status=0
	out=$(cargo +1.100.0 test --release --offline --no-fail-fast -p tnl_tools \
		--test memfd --test memfd_daemon -- --exact \
		a_region_others_hold_or_map_is_found_and_taken \
		a_restart_without_the_store_takes_the_region_from_a_peer 2>&1) || status=$?
	printf '%s\n' "$out"
	# A name that matched no test would run nothing and pass. So each of
	# the two binaries must have run one.
	if [ "$(printf '%s\n' "$out" | grep -c '^test result: ok\. 1 passed;')" -ne 2 ]; then
		echo "::error::the refusals did not run one test in each binary"
		status=1
	fi
	exit "$status"
	;;
keys)
	# This check runs the tests that the other checks leave out because
	# they need protection keys. They are those of protect.rs and the
	# conformance tests of protection.
	if ! grep -qw ospke /proc/cpuinfo; then
		echo "::error::this CPU or its kernel has no protection keys"
		exit 1
	fi
	rc=0
	keys_rust || rc=1
	suite out/tnl_conform out/libtnl_direct.so protect_config protect_keys || rc=1
	exit $rc
	;;
conformance)
	omit_keys
	suite tests/c/conform_all.sh out/libtnl_direct.so
	;;
stress)
	# All three run, so that one failure hides no other.
	rc=0
	suite out/tnl_storm out/libtnl_direct.so 20 || rc=1
	suite out/tnl_threads out/libtnl_direct.so 20 || rc=1
	suite out/tnl_fork out/libtnl_direct.so || rc=1
	exit $rc
	;;
exports)
	tests/nm_check.sh out/libtnl_direct.so
	;;
abi)
	suite out/abi_test out/libtnl_direct.so
	;;
mp)
	suite tests/mp/run.sh
	;;
examples)
	suite examples/run.sh
	;;
client)
	tests/client.sh
	;;
null)
	omit_keys
	rc=0
	fails tests/c/conform_all.sh out/libtnl_null.so || rc=1
	fails examples/run.sh out/libtnl_null.so || rc=1
	fails tests/client.sh out/libtnl_null.so || rc=1
	exit $rc
	;;
*)
	echo "usage: check.sh crates | lint | version [commit] | format | clippy |" \
		"build | rust | refusals | keys | conformance | stress | exports |" \
		"abi | mp | examples | client | null" >&2
	exit 2
	;;
esac
