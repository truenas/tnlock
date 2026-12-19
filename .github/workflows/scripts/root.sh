#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Runs a command as root, for ci.yml, which runs the tests that way so
# that each has the privileges it needs (check.sh). The command keeps the
# PATH and the Rust toolchain of the runner's user.
#   root.sh COMMAND...
exec sudo env "PATH=$PATH" "RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}" \
	"CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "RUST_BACKTRACE=${RUST_BACKTRACE-}" "$@"
