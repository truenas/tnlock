# tnlock

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

tnlock keeps the open and lock state that the processes of a host must
share when they serve or use the same files. It is built for a variety
of consumers. Each one opens files with the semantics it needs. An
SMB-style open has an NT access mask, share modes, oplocks and leases.
An NFS-style open has share reservations and delegations. A plain local
open denies nothing and caches nothing. The rules apply between opens of
every kind. So each consumer sees the share modes, caching grants,
byte-range locks, delete-pending state and durable opens of the others.
This repository is its Rust implementation. It is self-contained. The
rules, the C ABI, the tests and the design documents are all here.

| Path | Content |
|---|---|
| `SPEC.md` | the rules (S1 to S11): the contract the library implements |
| `include/tnlock.h` | the C ABI that every consumer calls |
| `include/tnlock_iter.h` | the listing calls, for status tools |
| `include/tnlock_private.h` | the calls of tnlockd and tnlockctl, not installed |
| `examples/` | small C and Rust programs that use the library as servers do, and `run.sh`, which runs them |
| `docs/README.md` | the design, with an index of the other documents |
| `docs/SPEC-ALIGNMENT.md` | each rule and the MS-FSA, MS-SMB2 and RFC 8881 sections it follows |
| `docs/GAPS.md` | what the library covers, and what is missing |
| `crates/` | the Rust crates: the C ABI's types, the engine, the library, the tools, and `tnlock-client` for Rust servers (`crates/README.md`) |
| `dist/` | the systemd unit and tmpfiles.d entry of `tnlockd` |
| `debian/` | the Debian packages `libtnlock1`, `libtnlock-dev` and `truenas-tnlock` |
| `tests/c/` | the C conformance suite, crash storm, thread test, traces |
| `tests/abi/` | a second C ABI test, written with the engine |
| `tests/mp/` | tests between processes: a peer that corrupts the region, and one that rewrites its layout (`tests/mp/README.md`) |
| `bench/` | the benchmark harness and the gate scripts |
| `.github/workflows/` | the checks that run on GitHub for each push and pull request, as root on amd64 and arm64 runners and in a virtual machine on the TrueNAS kernel, and the build of the Debian packages |
| `CONTRIBUTING.md` | the rules for changing this repository |

## Build

`./build.sh` needs Rust 1.100.0 (`cargo +1.100.0 ... --offline`, with
the crates that `CONTRIBUTING.md` allows) and a C compiler. The
library, `tnlockd`, `tnlockctl`, the test tools, the benchmark tools and
the examples land in `out/`.
`CPUS` pins the build to a CPU list with `taskset`. The default is
`0-13,28-41`. `CPUS= ./build.sh` does not pin.

`dpkg-buildpackage -us -uc -b` builds the Debian packages. It needs the
network. It fetches the Rust of `rust-toolchain.toml` with rustup into
`debian/rustup`, and the crates that `Cargo.lock` pins into
`debian/cargo`.
`debian/rules clean` removes both.
`.github/workflows/debs.yml` builds them on Debian trixie for each push and
pull request. A push to master publishes them as the assets of the
prerelease `master-nightly`, with `SHA256SUMS` and a `manifest.json` that
lists them.

## Test

| Command | What it checks |
|---|---|
| `cargo +1.100.0 test --release --offline` | the Rust tests: the engine's and the tools' |
| `tests/c/conform_all.sh out/libtnl_direct.so` | the rules of SPEC.md through the C ABI. No C test covers the handout (S10.6), which the Rust tests check. |
| `out/tnl_storm out/libtnl_direct.so 20` | SIGKILL at random moments: nothing wedges or breaks |
| `out/tnl_threads out/libtnl_direct.so 20` | many contexts in one process, killed at random |
| `tests/c/diff.sh <a.so> <b.so> <seed> <seed> <calls>` | two libraries give identical traces |
| `tests/c/conform_all.sh out/libtnl_null.so` | must fail: the tests still bite |
| `tests/nm_check.sh out/libtnl_direct.so` | the library exports `tnl_*` only, and holds no change-hook code |
| `tests/abi/build.sh && out/abi_test out/libtnl_direct.so` | the second ABI test |
| `tests/abi/version.sh` | a change of the headers that breaks a caller raised the library's version (`ABI.md`) |
| `tests/mp/build.sh && tests/mp/run.sh` | the region's guards and its fixed block, against a peer that writes into it |
| `tests/lint.sh` | the rules of `CONTRIBUTING.md` that a script can check |
| `examples/run.sh` | the examples, against a tnlockd of their own |
| `tests/client.sh` | `tnlock-client` and the Rust example: format, lints and the crate's tests |

For performance, `bench/final.sh <outdir> <libdir>` compares the
libraries in `<libdir>` on seven workloads at 1 to 224 clients.
`bench/gate.sh` turns its output into the gate table
(`docs/ARCHITECTURE.ENGINE.md` section 3).

## License

tnlock is under the GNU Lesser General Public License, version 3 or
later ([`COPYING.LESSER`](COPYING.LESSER), which builds on the GPL in
[`COPYING`](COPYING)). The public headers, the `tnl_abi` and
`tnlock-client` crates and the examples are under the MIT license, so
that any program can build them in. See [`LICENSE`](LICENSE).
