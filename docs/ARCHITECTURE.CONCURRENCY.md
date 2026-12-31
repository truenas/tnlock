# Architecture: concurrency

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: as built, with the proposed additions marked. Crash safety is in
ARCHITECTURE.RECOVERY.md.

## 1. Stripe locks

- A file stripe guards a set of hash buckets. That covers every FILE on
  them, with the file's opens and their paths and tags (SPEC S11.1),
  grants, locks, waiters and holds, and (proposed) a NAME per name in
  use (ARCHITECTURE.DB.md). A name's reservation (S3.8) is a FILE in the
  bucket of its key. Cookie stripes guard the cookie index, and record
  stripes guard the records.
- The file buckets are `max_files` rounded up to a power of two. The
  file stripes are a 64th of that, but never fewer than 64 nor more than
  4096 (`compute_layout`). So with a `max_files` from 2,049 to 262,144,
  a stripe guards 64 buckets. At the default of 1,048,576 it guards 256,
  and at the maximum 512. A stripe's buckets lie together, so a file's
  stripe is its bucket's high bits (`file_place`). A file's streams sit
  in the group of 16 buckets around its own, or of all its stripe's
  buckets when a stripe has fewer, under the same lock.
- The lock (`crates/core/src/lock.rs`) is a word in shared memory that
  holds the holder's process slot. For the cleanup identity, it holds
  the slot's generation too (ARCHITECTURE.RECOVERY.md). A waiter spins,
  and backs off after it loses a race for a free lock. After 256 spins
  it calls `sched_yield()` every 64 spins. After 4000 spins it sleeps on
  the futex for at most 50 ms. `TNL_YIELD` and `TNL_SPIN` change the
  counts for experiments. After each timeout, the waiter asks whether
  the holder is alive, and takes the lock over from a dead one. It also
  asks at a yield once 5 ms have passed on the coarse clock since it
  first yielded or last asked, whatever its count of spins (`ASK_MS`).
  Yields have no time bound when threads outnumber CPUs, and SPEC S1.6
  lets a dead owner hold up an operation for a second at most. A holder
  in the waiter's own process is alive by definition, because `F_GETLK`
  never reports the caller's own locks.
- Lock order: file stripe, then cookie stripe. Inbox locks come after
  either. Record stripes stand alone. No operation holds two file
  stripes. An open with a name key takes the stripe of the name's
  reservation only when that stripe counts one, and releases it before
  the open takes the file's stripe (SPEC S3.8). The locks of the free
  lists and of the high-water marks (`alloc.rs`) are leaves. An
  allocation or a free takes one of them while it holds any of the
  others. A change in a directory breaks the directory's leases in a
  call of its own (`tnl_dir_change()`, SPEC S4.12), which takes the
  directory's file stripe alone. A rename makes that call at each
  parent, one directory at a time.

## 2. Flat combining (the direct variant)

Flat combining serves `tnl_open`, `tnl_close`, `tnl_lock` and
`tnl_unlock` (`crates/core/src/combine.rs`), and no other call. A
combiner refuses a mailbox that names any other opcode with `-EINVAL`
(`mbox.rs`). The mailbox's data area is the only bound a combiner puts
on a posted open's lengths, so the engine's own checks refuse a blob
that is too long, as they do when the caller runs the open itself. The
engine does not bound a tag, so the combiner refuses one past 64 bytes,
as `tnl_open` does. An open whose blob, path and tag together pass 4096
bytes does not fit a mailbox, and neither does the range of an I/O open
(SPEC S3.7). So such an open always takes the lock itself
(`crates/direct/src/imp.rs`). A close's delete path can
be up to 8192 bytes (SPEC S11.1), and one that does not fit stays with
the file, whose delete the close gave to the poster's process (SPEC
S3.5). The combiner names the file in the mailbox, and the poster reads
the path there as `tnl_delete_take` does.

- If the stripe lock is free and nothing is posted, the call takes the
  plain path (two extra loads).
- Otherwise the caller writes its request into its context's mailbox. It
  puts (context, generation) into one of the stripe's 64 slots, and sets
  its bit. With all 64 slots taken, it waits for the lock like a plain
  caller.
- The holder of the stripe takes every posted request at once, one per
  slot, so at most 64. It prefetches their mailboxes, and runs each
  request as its own transaction. The mailbox's "done" is part of that
  transaction. So a combiner killed at any instant leaves each request
  either done or not done. The holder takes no new batch once it has
  run 256 requests (`SERVE_MAX`). It waits briefly for more before it
  unlocks, and drains again after unlocking.
- A poster spins on its own mailbox, and tries the lock when it looks
  free. It yields as above, and naps 1 ms on its mailbox futex. After
  each nap, and at a yield once 5 ms have passed as for a lock's waiter,
  it takes the lock over if its holder has died, since a dead combiner
  never serves the post (SPEC S1.6). After about 60 naps it takes the
  lock the slow way.
- Some requests go back to their own process and run there
  (`RUN_BY_POSTER`). One is a request that would have to end a dead
  owner while a combiner holds the stripe. Another is a durable open
  whose cookie names an orphan of a file on another stripe. A third is
  an open that must wait for a rename hold (SPEC S3.9), since the wait
  takes another stripe.

Why: on a hot file, the stripe's data stays in the combiner's cache. It
does not move with the lock from core to core.

## 3. Reads without a lock

- `tnl_io_check` reads the file's lock count, the one the I/O check sees
  (`header.aux`). Then it reads the open's generation and state as one
  word, its owner and its file (`Engine::io_fast`). The open must be in
  use at the handle's generation. A handle keeps only 21 bits of the
  generation (SPEC S1.4), and a rollback can leave a free slot with its
  owner and file, so the state is what refuses such a slot.
- `tnl_break` with `TNL_BREAK_NO_HOLD` reads the file's quiet word
  (`FileSlot::quiet`), and then checks the open as `tnl_io_check` does
  (`Engine::break_fast`). The word is 1 only while no grant of the file
  has caching and the file has no wait holds. A grant that gets caching
  and a wait's hold set it to 0 under the lock, before their change is
  logged. Only a locked break without a hold sets it to 1, outside a
  combiner's transaction and before its own transaction logs a change,
  so a rollback cannot bring back a grant that it missed. The word is
  outside undo images, so a crash leaves it at 0 or at a value that is
  true.
- `handle_stripe` reads a file slot's `bucket` with no lock, through any
  handle that names the slot, a stale one too. So `create_file` zeroes a
  new file's slot around `bucket`, and then stores it as one word. Such
  a reader may get the bucket of the slot's last file, which names the
  wrong stripe, and it checks again under the lock.
- An undo image is copied as bytes into the log before a change
  (`Txn::put`). An open's `list_pos`, which the library writes with no
  lock, lies past the open's image, as a grant's `unread` lies past the
  grant's. So that copy races neither.
- A rollback writes an image back (`Engine::restore`, from `recover_log`
  and `Txn::undo_spill`) after a death or a failed operation, such as
  one that finds a table full. It writes only the bytes that differ from
  the image. Each record type that a transaction logs lists the fields
  that callers load with no lock, with the width of those loads
  (`Raced` in `layout.rs`, built from the types' offsets). The rollback
  writes such a field back with one atomic store of that width. A plain
  copy would race those loads, and so would a store of another width
  over the same bytes. The other bytes are copied, since only the
  lock's holder reads them.
- The fields read with no lock are these. For an open, they are the
  owner pair (one 8-byte word) and `file`, which `my_open` and
  `io_fast` read, the state and stamps that `tnl_stats` and the end of
  grace read, and the flags and cookie that the cookie index reads under
  the cookie's lock alone. For a file, `bucket`, which `file_stripe`
  reads. For a grant, a waiter or a record, the fields that an owner's
  end and `tnl_stats` read before they lock. For a stripe, its counts of
  reservations and of directory grants. Then there are the stripes'
  deadlines, the file, grant, cookie and record bucket heads, a rename
  hold's `marked`, an announced move's owner and a poster's mailbox
  state.
- An open's client key and a record's key are read with no lock too, as
  bytes, so no store can make them atomic. They never change while
  their slot is in use, so a rollback finds them equal and leaves them
  alone.
- Proposed: each FILE has a seqlock, odd while a holder changes it.
  Readers of several fields retry when it moved, and so do chain walks
  without locks. It would let `tnl_file_info_get` and the stream check,
  which take the stripe's lock, read without it. Slots are never
  unmapped. A reader that follows a slot that was freed sees its
  generation change, and retries.
- A directory change (`tnl_dir_change()`, SPEC S4.12) reads its
  stripe's count of directory leases and delegations
  (`dir_grant_count`), and takes the stripe's lock only when that count
  is not 0. It counts itself in the stripe (`dir_change_count`) before
  that read, and a directory delegation raises `dir_grant_count` before
  it reads `dir_change_count`. Both sides use sequentially consistent
  steps, so either the change sees the delegation or no delegation is
  granted (`dirs.rs`, S4.13).
- `tnl_open_below()` and `tnl_path_moved()` with no file take one file
  stripe's lock at a time. Each stripe's part of the answer is its state
  at some instant during the walk.
- A rename hold (SPEC S3.9) is in the header's table before its walk
  starts, and the walk marks each stripe under its lock. A Windows open,
  or a path set on one, reads its stripe's mark in its own transaction.
  So an open or a set that took the lock before the walk's visit is
  counted, and one that took it after sees the mark. Neither side needs
  a fence.
- An announced move (SPEC S3.9) is recorded under the lock of file
  stripe 0, the moves stripe, after the announcer looks at the holds in
  the header's table. A hold's walk visits that stripe first and looks
  at the announced moves there. So either the walk sees the move, or the
  announcer sees the hold. The move's announcement ends after its walk
  has moved every path, so a walk that comes after sees those paths.
- Each move takes its number and records its old path under the moves
  stripe's lock, raises the count with Release, and then stamps each
  stripe it visits under that stripe's lock (SPEC S11.1). An open that
  passes the count, read with Acquire before its lookup, checks its
  stripe's stamp under the lock. So it is either visited by the move or
  refused, as `crates/core/src/moves.rs` argues.
- tnlockd's scrub (ARCHITECTURE.DAEMON.md, "The scrub") reads only
  atomics with no lock, each at the width that other code uses for it.
  - The bucket heads, to skip an empty group.
  - A stripe's lock word, `pending_mask` and counts, to defer a busy
    stripe or to skip an empty one.
  - The high-water marks, loaded with Acquire.
  - The copies of the fixed block, a word at a time.
  - The slot headers up to each mark. It reads a generation and a state
    as one 8-byte word (`SlotHdr::gen_state`), a context slot's state
    alone, and a free slot's link as the 4-byte word that a list's push
    writes.

  Each link that a list writes into a free slot names a slot below the
  mark, which only rises, so a link at or past the mark is damage. A
  slot's generation moves on each time it becomes free, so a link read
  between two equal reads of the generation and state is the slot's
  own. The scrub never reads past a mark, since touching a page of a
  memfd allocates it.
- The scrub takes a stripe through `begin`, so a dead holder's stripe is
  repaired first, and changes no slot under it. It takes an inbox
  through `inbox_lock`, copies the queue and the chains of stray breaks,
  and judges the copy after the unlock. Four of its checks cross locks.
  They are a cookie's open, a grant's link to its unread break, a
  deleting file's holder and a reservation's context. They read the far
  side with no lock, as `cookie_open` does, and count only when two
  passes agree.

## 3a. Memory order on amd64 and arm64

Recovery rests on a peer reading what a dead holder wrote. The holder
performs no release when it dies, so no store in the region orders its
work for the peer. Two things do instead.

The first is the program order. Each undo entry, and each step of a
free list's journal, is written before the change it covers.
`compiler_fence` keeps the compiler from moving the change ahead of its
entry (`Txn::put`, `Txn::extend`, and the journals in `alloc.rs`). It
emits no instruction.

The second is the death. A peer reads a holder's state only after the
kernel reports the holder dead through its liveness lock, and after an
Acquire fence (`Native::proc_alive`, `Native::proc_register`). The
holder's exit dropped that lock after all of its stores. So the peer
sees every store the holder made, and none it did not make. That is a
prefix of the holder's program, which the logs and journals are built
to undo or finish, on amd64 and arm64 alike. The fence matters because
F_GETLK can see a lock gone without taking the kernel's own lock. It is
no instruction on amd64, and one barrier on arm64, taken only after a
death. The cleanup identity's generation (procs.rs) passes the news on
as a Release store read by an Acquire load. So does an owner's cleaning
state. A reaper that finds an owner already cleaning asks no liveness
question and takes no fence of its own. Its Acquire load of the state
reads the Release store that the cleaner made after its fence
(`reap_owner_with`).

A stripe's `log` word names the log of the last holder that set it. A
holder that dies after it takes the lock, and before it names its own
log, leaves the last holder's log named, and that holder may live and
run a transaction on another stripe. So the lock's takeover passes the
dead holder's identity on, and recovery skips a log whose context's
owner lives (`Engine::recover`). The owner may differ from the dead
holder and still be gone. A repairer that dies leaves the stripe naming
the log it was repairing, and the next taker finishes that repair. A
transaction stores its log's stripe before a Release store that makes
the log active, and recovery loads the state with Acquire before the
stripe. So a log that reads as active shows the stripe of its own
transaction, and a live holder's log never reads as active on a stripe
that another holds. The cleanup identity's context goes from each
holder of that identity to the next, so recovery relies on that order
alone for it. A successor takes every stripe once before its first
transaction, so no waiter still repairs from the last holder's logs
when it writes them.

Between live processes, the words read outside a lock are Release
stores read by Acquire loads, or read-modify-writes. The mailboxes
(combine.rs), the doorbell slots (bell.rs) and the stripe locks work
that way. So do a slot's generation and state. Every step of the
allocator stores them with Release, and so does the allocation that
marks a slot in use. So do the bucket heads. Every change stores one
with Release, and every read without the lock loads it with Acquire. A
context's end moves its generation on before it frees the slot, and
the next attach marks the slot in use with Release. So a reader loads
the state first, with Acquire, and the generation last (`ctx_valid`).
Read the other way round, an old generation and the next context's
state would pass for a context that has ended. `dead_home` reads the
state and the owner before the generation for the same reason. The
threaded Miri lane of `crates/core/tests/heap.rs` checks both orders
with Miri's weak memory. Nothing relies on amd64 keeping stores in
order, and `debian/control` builds for amd64 and arm64.

## 4. Allocation

Each context keeps up to 16 free slots of each table in its own slot
(`CtxLocal`). Every table but the contexts' has such a cache. Only the
thread that runs the context's transactions uses it. So most allocations
and frees take no atomic operation. That saves 8 atomic operations and 4
atomic increments per open/close pair. Allocations and frees are logged
in the transaction, and frees take effect at the commit. Behind the
caches, each of these tables has 64 free lists, one per shard of
contexts. It also has a high-water mark for slots never used. An empty
cache refills to 8 from its shard's list or any other, and only then
past the mark. Log blocks refill one at a time. A full cache gives 8
back. Only a few steps take a lock. They are these refills and
give-backs, a free straight onto a list (`free_slot`, in a repair or
without a cache), and a cache's drain. Each takes the list's lock, or
the mark's (`crates/core/src/alloc.rs`).

The region's memory is every slot ever touched, because tmpfs keeps the
pages. Slots flow between contexts. A file's last closer, an event's
reader, the end of a dead owner and the purge of an orphan all free
slots that other contexts took. So taking free slots first keeps the
region at its peak use. A refill past the mark while other lists hold
free slots would make the region grow with every process lifetime.
`crates/core/tests/churn.rs` checks that the region's resident memory
levels off over 3000 process lives. Free lists are sharded per context,
so the threads of one process don't contend on them.

No kill point loses a slot or frees one twice
(ARCHITECTURE.RECOVERY.md). A slot's state says where it is. It is in
use, in a context's cache (`SLOT_CACHED`, with the entry there naming its
generation), on a list, or being put on shard s's list
(`SLOT_PUSHING | s`). The generation moves on whenever a slot leaves use,
and when it leaves a cache for a list. So each stay in a cache has its
own generation, and a stale entry never matches. A cache entry is
written before its slot's stay begins. If a death cuts that step short,
whoever finishes or undoes the step moves the generation past the one
the entry names. Generation and state change in one atomic step. A
free onto a list is a CAS from the pair it expects. That CAS decides
between the agents that may free one slot after a death. They are the
log's recovery, the cache's drain and a queue's repair. A list changes
only under its lock, one step at a time, with the step journaled beside
the list. The lists are not lock-free stacks (ABA-tagged Treiber
stacks). There, a kill between a pop and its log entry would lose the
slot. So would a kill between a release's generation bump and its push.

## 5. Scaling

`bench/tnl_bench` measures open and close on separate files and on one
hot file, lock and unlock on one hot file, and the I/O check, with
client processes or threads (`bench/series.sh`).

A hot file's rate is set by the cache line moves per request (about
four), and by one combiner. So it does not grow with clients. It holds
up when clients outnumber CPUs, because spinners yield and posters
withdraw to the futex.
