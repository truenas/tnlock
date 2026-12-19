# Contributing

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

## License and provenance

- The library, `tnlockd`, `tnlockctl`, the tests and the documents are
  under the GNU Lesser General Public License, version 3 or later
  (`COPYING.LESSER`, which builds on the GPL in `COPYING`). The public
  headers, the `tnl_abi` and `tnlock-client` crates and the examples are
  under the MIT license (`LICENSE`), so that any program can build them
  in. Every source file starts with an SPDX line that names its license,
  and `tests/lint.sh` checks it.
- Do not read, copy or translate Samba or tdb code (or code derived
  from them) for this repository. smbd is GPL, so none of its code can
  go into tnlock.
- Rules come from `SPEC.md` and the public protocol documents: MS-FSA,
  MS-SMB2 and RFC 8881 (with RFC 7862), and POSIX-FSA of the SMB3 POSIX
  extensions for POSIX opens. `docs/SPEC-ALIGNMENT.md` lists
  the sections each rule follows. It was written from them alone.
- A change to a rule changes `SPEC.md` first, with the section of the
  public document it follows. The code and the tests come after. Whoever
  implements a rule works from `SPEC.md` and the public documents
  only. Engine work that carries no rule (memory layout, locking,
  recovery, speed) has no such limit. But it must not add rules.
- Dependencies: the library uses Rust std, the `libc` crate, the
  pinned `twox-hash` crate, for XXH3-64 alone, and `truenas_ros`,
  TrueNAS's MIT crate of system calls, with only its `configfile`
  feature, to read `/etc/tnlock.conf`. `truenas_ros` brings the
  `bitflags` crate. The tools also use the `mount` and `fanotify`
  features of `truenas_ros`, for the mount table, and `configfile`, so
  that tnlockd reads `/etc/tnlock.conf` by the library's rules. Builds
  are `--offline`, and the C tests use libc. Nothing else.

## Code

- Keep files to about 1000 lines at most, with plain names. Write short
  comments where the code is not obvious. Tests go in `tests/`
  directories. The engine's are in `crates/core/tests/`, and the C
  suites in `tests/c/`.
- Every change to the shared region goes through a transaction
  (`Txn` in `crates/core/src/engine.rs`). Then a process that dies at
  any instruction leaves state that others repair
  (`docs/ARCHITECTURE.RECOVERY.md`). And the change hook sees the
  change (`docs/ARCHITECTURE.ENGINE.md`).
- Every C entry point that touches the region opens a `Window`
  (`crates/core/src/protect.rs`) before its first access, and a listing
  suspends it around each callback (SPEC S10.8, `docs/README.md`,
  "The region's mapping"). A new entry point does the same. With write
  protection on, one without a window faults at its first write.
- Compile-time asserts in `crates/core/src/layout.rs` fix the record
  sizes. Change them only on purpose.
- `include/tnlock.h`, `include/tnlock_iter.h`,
  `include/tnlock_private.h` and `crates/abi/src/lib.rs` change
  together.
- Each crate under `crates/` has a `README.md`. It says what is in the
  crate, what its modules are for, and how to check it. Draw anything
  with a shape (the region's layout, a message on the wire) as ASCII in
  a fenced block, within 72 columns.
- Formatting: `cargo fmt`, with `rustfmt.toml` (100 columns). `cargo
  fmt` does not follow the `include!` in `crates/direct/src/lib.rs`. So
  `imp.rs` and `list.rs` there are formatted by name. No line passes 100
  columns, except a markdown table row and a sample inside a fenced
  block. `tests/lint.sh` checks this.
- Comments and documents: plain English, one complete sentence for each
  thought, and few comments. Say why the code is right, not what it
  does. Cite the rule a comment implements (`S7.8`), and for a protocol
  text say briefly what it requires. `AGENTS.md` has the details.

## No `&mut` into the region

The region is memory that other processes map and change. A `&mut T`
tells the compiler that nothing else reads or writes those bytes while
it lives. A stripe lock does not give that. Other processes read a
slot's generation, state and `aux` without any lock.

- A slot accessor returns `&T`, never `&mut T`. The few accessors that
  return a raw pointer are listed in `Engine`'s accessor block, each
  with its reason.
- Scalar fields are atomics. A relaxed load or store is the same
  instruction as a plain read or write.
- Wider fields are `Wide<T>`. `get` reads, `set` writes, and `update`
  changes one field. `get` returns a copy, so `slot.f.get().x = v`
  compiles and changes nothing. Use `update(|v| v.x = ...)` instead.
  Byte payloads use `bytes` and `write_at`.
- A read-modify-write under a stripe lock stays a load and a store, not
  `fetch_add`. The lock makes it safe, and a locked instruction costs
  more.
- Two places keep a `&mut` on purpose, each with a comment where it is.
  One is `init_region`, which fills a region no other process can find
  yet. The other is the combining mailbox, which hands its body from
  poster to combiner and back.
- `tests/lint.sh` refuses an accessor that returns `&mut` from `&self`,
  and an assignment or a `&mut` through `get()`.

## Before a commit

- Run the gate as root. Parts of it need CAP_SYS_PTRACE and
  CAP_SYS_ADMIN. `tnl_bench` counts kernel time, which
  `perf_event_paranoid` 2 allows only to root. Without these, some tests
  skip, others check the refusal instead (`crates/tools/README.md`), and
  the bench refuses to run.
- Run `./build.sh` and `cargo +1.100.0 test --release --offline
  --no-fail-fast`. `--no-fail-fast` keeps one failing test binary from
  hiding the ones after it.
- `tests/c/conform_all.sh out/libtnl_direct.so` passes, and fails
  on `out/libtnl_null.so`. So do `examples/run.sh` and
  `tests/client.sh`, which take the library as their argument.
- Exit status 77 means that nothing failed but a test skipped, for want
  of a privilege or a CPU feature. `tests/c/conform_all.sh`,
  `examples/run.sh` and `tests/mp/run.sh` exit 77 then, and say what
  skipped and why. A skip checked nothing, so it is not a pass, and it
  is not a failure either. On an x86_64 machine without protection
  keys, `conform_all.sh` exits 77 for `protect_keys`. The checks on
  GitHub run the tests as root and fail on any skip
  (`.github/workflows/scripts/check.sh`). The Rust tests fail instead
  of skipping while `TNL_TEST_SKIP_FAILS` is set.
- `out/tnl_storm out/libtnl_direct.so 20` and `out/tnl_threads
  out/libtnl_direct.so 20` report 0 problems, and `out/tnl_fork
  out/libtnl_direct.so` passes. `tnl_fork` checks that a fork does
  not wait for an owner's end in another thread.
- `tests/lint.sh` passes, and so do the multi-process tests,
  `tests/mp/build.sh && tests/mp/run.sh` (`tests/mp/README.md`).
- Write protection is off by default (SPEC S10.8). The conformance test
  `protect_keys` and the tests of the module `needs_keys` of
  `crates/core/tests/protect.rs` turn it on. They need a machine with
  protection keys (`grep -w pku /proc/cpuinfo`), and elsewhere they say
  they skipped. tnlock has protection keys only on x86_64, so those
  tests are not built for arm64. A hosted runner's CPU may have no keys.
  So the checks on GitHub leave those tests out of the others, with
  `--skip needs_keys::` and `TNL_CONFORM_OMIT=protect_keys`. They run
  them in a virtual machine on a CPU that QEMU emulates. `tnl_conform`
  leaves out the tests that `TNL_CONFORM_OMIT` names, separated by
  spaces.
- For a change to an entry point or to how the region is mapped, run
  the C suites, `tests/mp/run.sh`, `examples/run.sh` and
  `tests/client.sh` with protection on, on a machine with keys. An entry
  point without a window shows there. A test must not change
  `/etc/tnlock.conf`, which every process on the host reads. So make a
  file elsewhere, owned by root with mode 0644, that holds `[tnlock]`
  and `write_protect = yes`. Then set `TNL_TEST_CONFIG` to its path, and
  those suites read it through the private `tnl_config_file()`.
- `cargo +1.100.0 clippy --offline --all-targets -- -D warnings` exits
  0, so the workspace has no compiler or clippy warning.
  `tests/client.sh` checks the same for `crates/client` and
  `examples/rust`, which the workspace leaves out.
- tnlock must run on arm64 (`AGENTS.md`). `cargo +nightly check
  --offline -Zbuild-std=std,panic_abort --target
  aarch64-unknown-linux-gnu --all-targets` exits 0, and so does the
  same with `--manifest-path crates/client/Cargo.toml` and with
  `--manifest-path examples/rust/Cargo.toml`. It builds the standard
  library from the nightly's `rust-src`, so no arm64 target needs to be
  installed. It compiles every target for arm64, which catches a break
  behind `cfg(target_arch)` or in libc's arm64 types. It runs nothing,
  so it shows nothing about memory order on arm64.
- For changes to how the engine reaches the region (references to
  slots, undo logs, event queues), run the Miri lane.
  `MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test
  --offline -p tnl_core --test heap` passes under Stacked Borrows,
  Miri's default, in about 4 minutes. Under Tree Borrows
  (`-Zmiri-tree-borrows`) it takes more than 40. This lane leaves out
  the sections of `heap.rs` that combine, and the tests it ignores under
  Miri. Its other threads run, and Miri checks them for data races.
- With the Miri lane, run its threaded form. `TNL_MIRI_THREADS=1
  MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test --offline
  -p tnl_core --test heap -- --include-ignored` passes in about 6
  minutes. It runs every test and section of `heap.rs`, those that
  combine too. Miri checks them for data races, with its emulation of
  weak memory, and checks their references under Stacked Borrows. Its
  threaded tests also pass under Tree Borrows when run by name, in at
  most about 10 minutes.
- The threaded form also passes with `--target
  aarch64-unknown-linux-gnu` after `--offline`. It runs the code paths
  and types of arm64, such as an unsigned `c_char`, under the same
  checks, with a standard library that Miri builds for arm64 from
  `rust-src`. Miri's weak memory follows the Rust memory model, not the
  arm64 hardware, and tries only some of the orders that the model
  allows. So a pass means that Miri found no race on the paths it ran.
  It does not prove that the order holds on arm64.
- For engine changes, run the performance gate of
  `docs/ARCHITECTURE.ENGINE.md` section 3 against the previous build.
  Keep its output outside the tree. Give its outcome in the commit
  message in words, without the run's figures.
- Regions live in a private directory (SPEC S10.5). Tests and
  benchmarks make one under `/dev/shm/tnl-*` and remove it when done.
  The C ones make it with `mkdtemp` (`tests/c/shmdir.h`). The engine's
  tests make `tnl-test-<name>-<pid>` with mode 0700
  (`crates/core/tests/common.rs`). A change to how the region or its
  doorbells are opened keeps the test `unprivileged` passing
  (docs/ARCHITECTURE.SECURITY.md).

## Commits

- Write a terse subject and wrap the body at 72 columns.
- Add no attribution trailers, tool names or model names.
- Say what changed and why it was wrong. Do not describe the review or
  the agent.
- Make one commit per logical change.
- Write commit messages and pull request descriptions in the same plain
  style as comments (`AGENTS.md`).
