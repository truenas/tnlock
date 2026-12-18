#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Runs one of the checks of CONTRIBUTING.md's "Before a commit". ci.yml runs
# them on hosted runners as a normal user. vm.yml runs them as root, on the
# kernel of a TrueNAS nightly.
#   check.sh crates | lint | format | clippy | build | rust | conformance |
#            stress | exports | abi | mp | examples | client | null
# Exit status 77 means that a test skipped. A skip checked nothing. It is
# not a failure either. So it passes here, with a warning on the run.
set -u
cd "$(dirname "$0")/../../.." || exit 2

# Runs a suite and returns its status, with a skip as a warning.
suite() {
	status=0
	"$@" || status=$?
	if [ "$status" -eq 77 ]; then
		echo "::warning::$* skipped a test, so that test checked nothing"
		return 0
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

case ${1-} in
crates)
	for m in Cargo.toml crates/client/Cargo.toml examples/rust/Cargo.toml; do
		cargo +1.100.0 fetch --locked --manifest-path "$m" || exit
	done
	;;
lint)
	tests/lint.sh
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
	# An empty CPUS keeps build.sh from pinning the build to a CPU list.
	CPUS='' ./build.sh && tests/mp/build.sh && tests/abi/build.sh
	;;
rust)
	# tnlockd uses calls that came in kernels up to Linux 6.15, such as the
	# mount events of fanotify. Its tests expect them. On an older kernel
	# they run only in vm.yml.
	if kernel_at_least 6.15; then
		cargo +1.100.0 test --release --offline --no-fail-fast
	else
		echo "::warning::Linux $(uname -r) is older than 6.15, so the tests" \
			"of tnl_tools do not run here"
		cargo +1.100.0 test --release --offline --no-fail-fast --workspace \
			--exclude tnl_tools
	fi
	;;
conformance)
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
	rc=0
	fails tests/c/conform_all.sh out/libtnl_null.so || rc=1
	fails examples/run.sh out/libtnl_null.so || rc=1
	fails tests/client.sh out/libtnl_null.so || rc=1
	exit $rc
	;;
*)
	echo "usage: check.sh crates | lint | format | clippy | build | rust |" \
		"conformance | stress | exports | abi | mp | examples | client | null" >&2
	exit 2
	;;
esac
