# tnl_core

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

The engine. It holds open state, grants, byte-range locks, records and
events in one region of shared memory. It changes them under stripe
locks, with undo logs in each context. It runs no thread of its own.
The caller runs every operation in its own process. `tnl_direct`
wraps this crate in the C ABI, and `tnl_tools` uses it for queries and
housekeeping.

Rules are in `SPEC.md`, cited in the code as S3.4, S7.8 and so on.

## The region

In the order of `compute_layout` (`layout.rs`):

```
 +------------------------------------------------------------+
 | header     magic, format, region id, layout, token_seq,    |
 |            sweep time, now_s, counters; per table the free |
 |            lists and the high-water mark; rename holds,    |
 |            the move count, the ring of moves and the       |
 |            announced moves; the fixed block's checksum;    |
 |            tnlockd's scrub: its pass, cursor and pause     |
 +------------------------------------------------------------+
 | processes  one slot each: state, generation, pid, cleaner, |
 |            attach time, tag                                |
 +------------------------------------------------------------+
 | stripes    a lock, the holder's log, the number of the     |
 |            last move that visited it, a pending mask and   |
 |            PENDING_SLOTS post slots                        |
 | buckets    file, grant, cookie and record hash chains      |
 | deadlines  the earliest deadline of each file stripe       |
 +------------------------------------------------------------+
 | slot tables  files, opens, grants, locks, waiters, blobs,  |
 |              cookies, records (two sizes), log blocks,     |
 |              names, and last the contexts: one slot each   |
 |              with an inbox, two undo logs, a slot cache,   |
 |              counters, a ring of refusals, the doorbell, a |
 |              mailbox, the combining word                   |
 +------------------------------------------------------------+
 | end copy   the fixed block again, with its checksum        |
 +------------------------------------------------------------+
```

The fixed block is the format, the daemon flag, the region id, the
layout, the secret and the creation time. An attach takes the header's
copy if its checksum agrees, or else the end copy (`fixed.rs`, S10.9).

A process's liveness lock is not in the region's memory. It is a POSIX
record lock on a byte of the region's file, past its end.

Each process maps the region at a 2 MiB boundary, between two
inaccessible guards of at least 2 MiB (`layout.rs` `map_fd`, S10.8). A
process with write protection on also tags its mapping with its
protection key (`protect.rs`).

Every slot of a slot table starts with a header. Its generation and
state words read as one 64-bit atomic (`SlotHdr::gen_state`). A
free-list link and the table's own word (`aux`) follow. A handle names
its open slot by index and by the low 21 bits of that slot's generation.
It names its file's slot too. A stale handle is refused until the open slot's
generation wraps those bits (`docs/ARCHITECTURE.md`, Limits).

## A change

```
  caller                       stripe                 region
    |                            |                      |
    | begin(stripe) ------------>| take the lock        |
    |                            |                      |
    | touch(slot) --------------------------------------> undo image
    |                            |                      |  into the
    | write fields (atomics) ---------------------------->  context log
    |                            |                      |
    | done(): commit mark ----------------------------->|
    |         then unlock ------>|                      |
```

If the caller dies before the commit mark, the next process to take
that stripe rolls the log back, newest entry first. The change is then
gone. If the caller dies after the mark, that process finishes the
change's frees and events instead. So from the commit mark on, a crash
keeps the change. Readers without the lock can see fields change before
the mark.

Slot bodies are reached through accessors that return `&T`, never
`&mut`. Other processes read a slot's generation, state and `aux`
without any lock. So a `&mut` would promise something the lock does not
give. Scalar fields are atomics. Wider fields are `Wide<T>`, a
transparent `UnsafeCell` with `get`, `set`, `update` and `as_ptr`. Byte
payloads use `bytes` to read and `write_at` to write. `write_at` copies
through the pointer and forms no reference.

## Modules

| file | what it holds |
| --- | --- |
| `lib.rs` | the crate's surface: its modules, and `Engine`, `Caller`, `Scratch`, `Platform` and `Native` re-exported. `abi` is the `tnl_abi` crate, the C ABI's constants and struct layouts. |
| `req.rs` | the typed open requests of the C ABI, in the engine's terms. The member of an SMB2, NFS4 or LOCAL open becomes a `KindArgs`. The engine reads the rest of the request in place. brl.rs reads a lock's kind itself. |
| `layout.rs` | the region: header, slots, where each table sits, and its mapping between two guards |
| `fixed.rs` | the fixed block of the header, its checksum and its second copy at the region's end, and the rule by which an attach takes one (S10.9) |
| `protect.rs` | write protection with protection keys (S10.8): the process's key, the tag of each mapping, the write window of a C call and its suspension around a callback, and the check that lets a thread read |
| `engine.rs` | typed access to the region, transactions, undo logs |
| `alloc.rs` | the slot allocator: sharded free lists, per-context cache |
| `lock.rs` | the spin-then-futex lock in shared memory |
| `combine.rs`, `mbox.rs` | flat combining on busy stripes |
| `procs.rs` | attach, contexts, liveness, reaping the dead |
| `files.rs` | file entries and the opens, grants, locks and waiters on them |
| `opens.rs` | opens, reconnect, file info, the durable cookie index |
| `creates.rs` | the name reservations of creates. An open of a reserved name from another context waits until the creator's open is made (S3.8). |
| `deletes.rs` | the delete at close, whose two steps are `tnl_close` and `tnl_close_finish`. If the closer's owner ends first, the delete passes to the context that `tnl_delete_ctx` registered (S3.5). So does the delete of a close with no closer, an orphan's or an ending owner's open (S1.5, S6.3). |
| `below.rs` | the count of the opens below a directory, and the rename's hold that makes new Windows opens below it wait (S3.9). It also moves stored paths after a rename (S11.1, `tnl_path_moved`). |
| `moves.rs` | the count and ring of recent moves and the stripes' stamps, which refuse an open looked up before a move (S11.1), and the moves that servers announce before a rename, which holds wait for (S3.9) |
| `grants.rs` | leases, oplocks and delegations: break targets, acks, timeouts |
| `holds.rs` | holds. A hold keeps the grants of other keys from rising above a break's target until the operation is done. It ends at `tnl_break_end`, the close, the context's next call on the file, or `break_timeout_ms` (S4.11). No ack ends it. |
| `dirs.rs` | directory changes (S4.12) and directory delegations (S4.13) |
| `brl.rs` | byte-range locks, Windows and POSIX |
| `records.rs` | `(ns, key) -> value` in slots of two sizes |
| `events.rs`, `unread.rs`, `bell.rs` | event queues, unread breaks, doorbells |
| `names.rs` | an open's path and tag, inline or in a chain, and the part of a path past `TNL_PATH_MAX` that is stored (S11.1) |
| `list.rs`, `stats.rs` | listings and counters |
| `refusals.rs` | the count and ring of the values that calls refuse, and their sites (S11.4) |
| `revoke.rs` | the revoke of an fsid after a rollback or receive. It breaks the fsid's grants to none and purges its orphans (S11.6). |
| `findings.rs` | what the checks of the region find: a check, a place, the values expected and found, the file |
| `file_checks.rs`, `chains.rs` | the checks that the test checker and tnlockd's scrub share: a group of file buckets (chains, back-links, counts and rules of each file), a whole file stripe, cookie and record buckets, an inbox. A walk finds a loop by Brent's method. |
| `scrub.rs` | tnlockd's scrub: the cursor in the header, the steps, the sweep of slot headers with no lock, the check of the fixed block, and the driver that defers a busy lock, reports a stuck one and holds back a finding across locks for a second pass |
| `check.rs` | whole-region invariant checks, for tests. They run the scrub's checks over the whole region, and those that only a region at rest shows. |
| `platform.rs` | what the engine takes from outside: clock, liveness, bells, the change hook |
| `sys.rs`, `hash.rs`, `handout.rs`, `backend.rs` | system calls, XXH3-64 from the `twox-hash` crate for stream ids and for the keys of names, holds and moves, the descriptor handout, the hooks for durable state |

## Tests

```
cargo +1.100.0 test --release --offline -p tnl_core
```

That is the main check. Most tests in `tests/` map a region in a
private directory under `/dev/shm` (`tests/common.rs`). `tests/heap.rs`
drives the engine over a region in the heap instead, with a platform
that makes no system call. So it needs no kernel mappings or locks, and
Miri can run it:

```
MIRIFLAGS=-Zmiri-disable-isolation \
  cargo +nightly miri test --offline -p tnl_core --test heap
```

Miri runs one process, so it checks the access rules inside one process
only. The C suites in `tests/c` and `tests/mp` check behaviour across
processes.
