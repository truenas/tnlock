# Multi-process tests

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

The region is shared memory that every server process maps. So the
failures that matter are between processes. One process writes a slot
while another reads it, one dies mid-transaction, or one writes bytes
no correct process would. The engine's Miri lane
(`crates/core/tests/heap.rs`) runs one process over a heap region. That
is what lets Miri check it, and it is also why the lane cannot see any
of that. Most of the engine's other tests (`crates/core/tests/`) map a
real region, and some fork. `crash.rs` kills forked children at random
moments. Some write bad values into the region (`bounds.rs`), but from
the test's own process, one at a time. None has another process corrupt
the region while the engine runs. These tests fork peers and drive them
through the public ABI.

```
  parent                      peers                     region
    |                           |                          |
    | serve + attach ---------------------------------------> created
    | fork ------------------>  | attach ------------------>|
    |                           |                          |
    | tnl_* in a loop           | tnl_* / corrupt bytes    |
    |         \                 |         /                 |
    |          +----- both reach the same slots ------------+
    |                           |                          |
    | stop, wait, check         | exit                     |
```

## What each test does, and what would catch a failure

A test is only worth its runtime if something in it fails when the
property breaks. Each one below names its detector, and the test fails
when the mechanism it checks is removed.

### mp_guard: the region's edges, under a corrupting peer

An index read out of the region becomes a slot pointer. If it is not
bounded, the access lands outside the region. **No sanitizer catches
that.** AddressSanitizer and memcheck put redzones around the heap, the
stack and globals, not around an arbitrary shared mapping. When the
kernel has placed another mapping next to the region, a read one byte
past its end returns a value, and the process goes on.

So the fault has to happen. The library maps the region between two
inaccessible guards of at least 2 MiB (SPEC S10.8), so every access
past either end of the region faults.

* **Control**: a child reads one byte past the end and must die of
  SIGSEGV or SIGBUS. If it survives, the guard is not there, and the
  test fails instead of passing.
* **Subject**: a peer writes garbage over half the region while this
  process runs opens, locks, I/O checks and file queries. Write
  protection is on by default where the CPU has protection keys
  (S10.8), so the peer first gives itself the right to write, as a bug
  could (`mp_allow_writes`). `front` is the first half past the
  header's first page. It holds the rest of the header (free lists,
  high-water marks), the process slots, stripes, buckets, and the slot
  tables up to most of the log blocks. `back` is the default. It holds
  the other log blocks, the name slots, and the contexts with their
  undo logs and slot caches, which `compute_layout` puts last. This
  process counts the calls that succeed, and fails if none did.
* **Detector**: a fault handler prints the address, with a backtrace.
  It says whether the address was past the end of the region, before
  its start, inside it, or wild. A wild address means a pointer was
  built from a corrupt index. A missing bound can fault at such an
  address, not in a guard itself. The peer's handler leaves with
  status 4. This process reads the peer's status, and waits at most 30
  seconds for it once it has told the peer to stop. A peer that
  faulted, could not attach, or did not leave by then fails the run.
* **The seed fixes the bytes written, not when.** The interleaving with
  this process is not controlled. So a seed makes the corruption
  repeatable, but not the run as a whole. A fault has to be read from
  its backtrace, not re-run.
* **Skips** only when the region's mapping is not in
  `/proc/self/maps`. It then prints SKIP and exits 77. `run.sh` exits
  77 too when no test failed.
* **WEDGED** is not a failure. A peer that corrupts a stripe lock can
  stop everyone. When a call of this process does not return, an alarm
  says so rather than hanging, and prints the stack of the call. The
  detach at the end has such an alarm too. When the alarm fires, a
  peer that has already ended must have ended well, or the run fails,
  since its exit status is its only report of a fault. The alarm and
  the fault report both leave by `_exit()`, which runs no `atexit`
  handler. So each removes the region's directory itself first, with
  `shmdir_remove()` of `tests/c/shmdir.h`. That makes async-signal-safe
  calls only. Without it, every wedged run would leave its region in
  `/dev/shm`.

In `back` mode the test reaches three bounds, since the context slots
hold the slot caches and the undo logs. They are a cached slot index in
`Txn::alloc`, a cached log block in `Txn::extend`, and a segment length
word used by both `extend` and the commit.
`crates/core/tests/bounds.rs` has a deterministic test for each.

**One open item.** `front` can fault in `tnl_close` ->
`Engine::close` -> `remove_open`, at address 0 through a `FileSlot`
pointer. It is rare, and a run of the same seed does not repeat it, so
the interleaving, not the byte pattern, is what reaches it. It is not
diagnosed (`docs/GAPS.md`). The `front` half holds the header's free
lists, the stripes and most of the undo log blocks. Those are the
engine's own bookkeeping, so some of what that mode corrupts may not be
defensible at all. Whether this fault is such a case is not known.

### mp_layout: the layout a peer can rewrite

The layout is in the region's fixed block. It alone says where each
table, stripe, bucket array and process slot is, and how far it runs.
Any attached process can write it. The header keeps the block with a
checksum, and the region's last 4096 bytes keep a second copy with its
own (SPEC S10.9). An attach takes the header's copy if its checksum
agrees, or else the end copy, and refuses a region whose copies both
fail. A layout that passes a checksum must also be the one that
recomputing it from its own config gives back (`layout_sound`), which
`crates/core/tests/layout.rs` checks by writing each changed layout,
with its checksum, into the header's copy.

* **Control**: a sound region must attach, so a refusal for some other
  reason cannot be mistaken for the check working.
* **Subject**: a peer inverts one word of the header's layout and
  reads it back, and a fresh attach must still succeed, from the end
  copy. Then it inverts the same word of the end copy, and a fresh
  attach must refuse the region with `-EUCLEAN`.
* **Detector**: the attach's own return value, over 48 words, and the
  library's warning on stderr that it took the end copy. The checksum
  covers every word, including the config inputs that `layout_sound`
  takes as they are. So each of the 48 must attach with that warning
  after the first change and be refused after the second. The test
  fails too if a word could not be changed, or did not read back as
  written.

## Running them

```sh
tests/mp/build.sh
tests/mp/run.sh                       # out/libtnl_direct.so, 3 s
tests/mp/run.sh out/libtnl_null.so    # the control library
VALGRIND=1 tests/mp/run.sh '' 1       # under memcheck, shorter
out/mp_guard out/libtnl_direct.so 3 511 front   # one half, one seed
```

What memcheck adds is its own checking of the process-local code the
peers run. It finds uninitialised reads, bad frees and overruns of
ordinary buffers. The guards and memcheck cover different ground. That
is why the suite is meant to run both ways.

memcheck must redirect `strcmp` in `ld.so`, which is stripped. So a
machine that runs it needs `libc6-dbg` installed, and the repository
has no CI file that installs it. With it, `VALGRIND=1 tests/mp/run.sh
'' 1` passes, mp_layout and both halves of mp_guard, with no memcheck
error and no definite leak. memcheck traces the forked peers too
(`--trace-children=yes`). Nothing runs it over the conformance suite or
the stress programs (`docs/GAPS.md`).

## What these tests cannot do

* **A handle belongs to the process that opened it** (S1.4). So a stale
  handle served from a recycled slot is a single-process property. A
  peer cannot use another process's handle at all. It is refused on the
  owner, before the generation is even compared. So a cross-process
  test of that rule passes whether or not the generation is checked.
* **`tnl_file_info_get` takes the stripe lock**, so its several counts
  are always one consistent snapshot. A test for a torn read there
  would prove nothing. The one multi-field read without a lock is
  `tnl_io_check`. It is a handle path, so the same limit applies.
* **Liveness under corruption is not memory safety.** A peer that
  scribbles over a lock word can wedge the region. No design that hands
  root peers a shared mapping can prevent that. mp_guard checks only
  that nothing is read or written outside the region.
* **Recovery after a kill is already covered**, by `out/tnl_storm`
  (a SIGKILL every 5 to 35 ms, then a whole-region invariant check),
  `out/tnl_threads`, `out/tnl_fork` and the engine's `crash.rs`. This
  suite adds to those rather than repeating them.
