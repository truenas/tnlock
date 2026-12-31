# Architecture: the engine and its seams

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: partly built. The engine (`crates/core/`) keeps the rules of
SPEC.md apart from where the state lives and from the platform it runs
on. The requirements R1 to R10 below say what that takes. Section 2 says
how each is met, and how much of it is built. The built seam is one
trait, `Platform` (`crates/core/src/platform.rs`). It covers the clock,
liveness, the doorbells and the change hook. `Native` is the
implementation that the library uses. There is no storage trait. The
rules reach the region through `Engine` and `Txn` directly.

## Requirements

| | Requirement |
|---|---|
| R1 | The rules reach shared state only through one storage interface (allocation, record access, links, change notification), with static dispatch (R1.2). The library has one implementation, the region (R1.3). |
| R2 | Every change passes one hook, where the undo log records it (R2.1). The hook gets each change as the changed bytes, or as the operation and its inputs (R2.2). The hook sees begin, commit and abort (R2.3). In the library it compiles to nothing (R2.4). It covers all state, not only the durable state of `crates/core/src/backend.rs` (R2.5). |
| R3 | The rules never read the clock. Time comes in with each call (R3.1). For the same state, operation and time, the result and the changes are the same (R3.2). |
| R4 | Liveness is behind an interface (R4.1). "This owner ended" is accepted as an input (R4.2). A platform can turn the liveness checks and sweeps off (R4.3). |
| R5 | Event delivery is behind an interface (R5.1). |
| R6 | Each call can report the sequence number of its last change (R6.1). |
| R7 | The layout does not depend on the build (R7.2). |
| R8 | The performance gate of section 3. Record sizes are fixed by compile-time asserts (R8.4). The library has no change-hook code, which `nm` checks (R8.5, `tests/nm_check.sh`). |
| R9 | The correctness gate of section 3. |
| R10 | The seams leave the C header unchanged (R10.1). LGPL code with MIT public headers and client crates, an SPDX line in every file, and no code from another implementation (R10.2). The library uses only the `libc` crate, the `twox-hash` crate, for XXH3-64 alone, and the `configfile` feature of `truenas_ros` with the `bitflags` crate it brings. The tools also use the `mount` and `fanotify` features of `truenas_ros` (R10.2). |

The seams do not change the header (R10.1). Following the protocol
texts changes SPEC.md and the header on purpose. So each engine change
after the seams gates against the build before it.

## 1. Layers

| Layer | Code today | Job |
|---|---|---|
| ABI | `crates/direct/src/imp.rs`, `crates/direct/src/list.rs`, `crates/abi/src/lib.rs`, `crates/core/src/req.rs` | the C calls, which check arguments and turn a typed request into the engine's |
| Rules | `files.rs`, `opens.rs`, `creates.rs`, `deletes.rs`, `below.rs`, `moves.rs`, `grants.rs`, `holds.rs`, `dirs.rs`, `unread.rs`, `brl.rs`, `records.rs`, `events.rs`, `procs.rs`, `names.rs`, `list.rs`, `revoke.rs`, `stats.rs` | SPEC.md's share modes, creates, deletes, renames, breaks, holds, directory changes, orphans, locks, records, events, listings and revokes |
| Engine | `engine.rs` (`Txn`), `combine.rs`, `mbox.rs`, `lock.rs`, `refusals.rs` | transactions, undo logs, stripe locks, combining, and the count of damaged values that calls step over |
| Storage | `layout.rs`, `fixed.rs`, `protect.rs`, `alloc.rs`, slot tables in the region | slots, links, allocation, the fixed block, the mapping with its guards and write protection |
| Checks | `chains.rs`, `file_checks.rs`, `findings.rs`, `scrub.rs`, `check.rs` | tnlockd's scrub and the tests' checks of the region. They change no state, but for a damaged copy of the fixed block that the scrub writes back |
| Platform | `platform.rs` (`Platform`, `Native`), `sys.rs`, `bell.rs` | clock, liveness (`F_GETLK`), bells (an eventfd per context), the change hook, and futexes |

The rules reach state only through the engine and storage (R1). A
platform supplies the clock, the change hook, liveness and the bells. It
never replaces the rules.

## 2. The seams

### R1 Storage interface

- Built: the engine is `Engine<P: Platform = Native>`, with one type
  parameter. The ABI names `Engine<Native>`, so every call is static
  dispatch, and inlined (R1.2). The storage interface is the engine's
  own. It is the slot accessors, `Txn::alloc`, `Txn::free` and the
  `touch` family. Its one implementation is the region (R1.3).
- Design: the rules become generic over a `Store` type as well. It
  covers slot access by table and index, chain heads, allocation and
  freeing, and the change notification. The ABI would still name one
  concrete type.
- Stripe locks stay in the engine. In the design, a store that one
  thread owns can make them do nothing through the same generic
  parameter.

### R2 One change hook

- Every change that a rollback undoes passes `Txn::touch` or one of its
  variants (`touch_open`, `touch_u32`, `touch_u64`, `touch_bytes`). They
  all end in `touch_raw`. The rules call them at about 120 sites. Every
  allocation, free and event passes `Txn::alloc`, `Txn::free` and
  `Txn::queue_event`. Each of these puts an undo entry, and the hook
  (`Platform::hook_entry`) sits beside it (R2.1). Words that a rollback
  leaves alone change outside the log, so they pass no hook. They are
  hints and counts, such as the I/O check's lock count (`header.aux`), a
  file's quiet word (`FileSlot::quiet`), a grant's link to its unread
  break (`GrantSlot::unread`) and the counts of directory changes
  (`Stripe::dir_change_count`).
- The operation boundaries are the hook's begin, commit and abort
  (R2.3). `Engine::begin` opens a transaction, and the hook sees its
  start at the first entry (`Txn::start`). The commit (`Txn::done`,
  `Txn::commit`) and the rollback end it. With combining, each posted
  request is its own transaction, so it is its own operation in the
  hook.
- Two forms come from the same points (R2.2):
  - Changed bytes. At commit, the hook reads the new contents of every
    range that the undo log holds an image of. It adds the allocation,
    free and event entries.
  - Operations. The ABI layer gives the hook the call, its inputs, the
    time and the ids it allocated.
- `Native` is a zero-sized type whose hook methods are empty. Every call
  to them is behind `if P::HOOK`, which is false for `Native`. So the
  hook compiles to nothing (R2.4). The durable hooks of
  `crates/core/src/backend.rs` stay as they are (R2.5).

### R3 Time as an input

- The rules take time only from the platform. `P::now_ms()` gives break
  deadlines and timeouts, orphan expiry and an owner's end time.
  `P::coarse_ms()` gives the liveness cache and the sweep. `Native`
  reads the clock when a rule needs it, so a call costs nothing extra.
  Another platform can give one time for the whole call (R3.1).
- The wall clock of the listings does not come from the platform. The
  attach time, and the header's `now_s` that gives an open its `opened`
  time (S11.2), come from `sys::wall_s()` (`procs.rs`, `stats.rs`).
- R3.2 needs the other inputs of a call to be the same too. One is which
  free slot an allocation takes, from the per-context free-list shards.
  Another is a liveness answer inside an operation. `hash_file` and
  `hash_key` have no seed, so every region places a file, a durable
  cookie and a record in the same bucket. A stream's bucket in its
  file's group and a grant's bucket are keyed with the region's random
  secret (`Header::secret`, `Engine::file_place`, `grant_bucket`).

### R4 Liveness

- The platform answers "is this process alive" (`proc_alive`). It also
  takes and drops the caller's own liveness mark (`proc_register`,
  `proc_unregister`). The engine runs the sweep, and keeps the 5 ms
  cache and the 250 ms period (`procs.rs`). In `Native`, the mark is a
  POSIX record lock, tested with `F_GETLK` (`sys.rs`) (R4.1).
- An internal entry ends an owner on request (R4.2).
  `reap_owner(c, p, g, force)` ends owner (p, g), dead or not. It runs
  the same owner end as the death of a process
  (ARCHITECTURE.RECOVERY.md).
- A platform can set `Platform::SWEEPS` to false. The engine then runs
  no sweep, ends no owner itself and claims no cleanup identity (R4.3).

### R5 Events

- At the commit, the engine puts each event on its context's inbox in
  the region (`events.rs`). The platform then wakes the context with
  `Platform::ring`. When the context ends, `Platform::unbell` makes sure
  that no one rings it again. In `Native`, the bell is the context's
  eventfd (`bell.rs`) (R5.1).
- An event names its target as (context slot, generation), which are the
  arguments of `ring`.

### R6 Sequence per call

The hook returns a sequence number at each commit
(`Platform::hook_commit`). The thread that committed keeps the last one
(`engine.rs` `last_seq`). `Native` keeps none (R6.1). A posted request
commits on its combiner's thread, so today its poster does not get that
number.

### R7 Handles and the layout

- A handle is the file slot (21 bits), the low 21 bits of the open
  slot's generation, and the open slot (22 bits), from the high bits to
  the low (`opens.rs` `make_handle`). So the I/O check reads the open
  and the file without one waiting for the other. Grant epochs and retry
  tokens are counters in the region.
- The layout depends only on the format and the config, never on build
  features (R7.2). An attach recomputes the layout from the config that
  the header implies. It refuses a region whose layout differs
  (`-EUCLEAN`). So no offset, count or mask is taken from shared memory
  unchecked.

## 3. Gates

- Performance (R8): `bench/final.sh <outdir> <libdir>`, with the
  baseline build and the new one in `<libdir>`. Both are measured in one
  run, with the library order rotated. The workloads are pair, hot,
  hotlease, lock, io, rec and named, at 1, 4, 14, 28, 56 and 112 client
  processes. pair, hot and lock also run at 224 clients. A threads mode
  runs as well. `bench/gate.sh` gives the table. In every row, the
  median iterations per second must be at least 98% of the baseline, and
  the median instructions per iteration at most 102%. A row outside
  these limits gets a rerun of 5 repetitions before it counts. Busy rows
  swing by about 10% with placement.
- Correctness (R9): `tests/c/conform_all.sh`, `out/tnl_storm`,
  `out/tnl_threads`, and differential traces against the baseline build
  (`tests/c/diff.sh`). The null library must still fail the suite, and
  `cargo test` must pass.
- Interface (R10): LGPL code with MIT public headers and client crates,
  an SPDX line in every file, and the headers in step with
  `crates/abi/src/lib.rs`. The library uses only the `libc` crate, the
  `twox-hash` crate, for XXH3-64 alone, and the `configfile` feature of
  `truenas_ros` with the `bitflags` crate it brings. The tools also use
  the `mount` and `fanotify` features of `truenas_ros`.

## 4. Order of work

1. The seams (this document), with the header, the record sizes and the
   test suites unchanged, so that the gates above compare like with
   like. Section 2 says which parts are built.
2. The proposed API and tables (ARCHITECTURE.API.md, DB.md, DIRS.md).
   Part of them is built. They bring a changed header and larger
   records. They are measured against step 1 on the same workloads,
   with new conformance tests for the new rules. They cost more by
   design where they record more (stat opens, names). Those rows get
   their own limits.

Doing the API changes first would leave no like-for-like baseline for
the refactor.
