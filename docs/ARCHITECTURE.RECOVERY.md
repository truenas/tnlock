# Architecture: crash recovery

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: as built, with the proposed additions marked. Every process that
uses tnlock can die at any instruction, by SIGKILL or a crash. The
others must not depend on it to clean up (SPEC S1.6).

## 1. Transactions and undo logs

- Every change under a stripe lock is a transaction
  (`crates/core/src/engine.rs`). Before the holder changes an existing
  object, it copies the bytes into the undo log in its own context. A
  context has two logs of 64 KiB. One is for file stripes, and the other
  for cookie and record stripes. Allocations are logged, and frees wait
  for the commit mark. The stripe records whose log is in use. An entry
  takes 16 bytes, and a copy adds its bytes. So a log holds about 4000
  events, allocations or frees, or about 450 copies of 128 bytes.
- A log that fills goes on in a 64 KiB log block (a slot table sized at
  2 KiB per file). The entry that names the block (`ENTRY_NEXT_BLOCK`)
  goes in space kept at the end of the full log or block. It is written
  before the block leaves the context's cache. So a death leaves the
  block either cached, for the cache's drain to free, or named by the
  log. The log names its tail block too, for a combiner's transaction
  that goes on. Commit and repair walk the chain a block at a time, in a
  loop. A walk stops at a block it passed already, and counts a refusal
  (SPEC S11.4). Only a forged entry names such a block. The walk marks
  the blocks it passed in a bitmap over the table, made once the chain
  reaches its second block. A rollback goes newest first across the
  blocks. The blocks go back, last first, after every entry is handled.
  So a repair that stops at a block already freed has nothing left in
  it to do. Contexts refill one block at a time. With no block free,
  the entries past the log stay in the process, and tnlock says so on
  stderr (`crates/core/tests/undo.rs`).
- If the holder dies, the next locker takes the lock over and repairs
  the stripe. Before the commit mark, it rolls the log back. It writes
  the images back in reverse order, and releases the allocations. After
  the mark, it finishes the frees and delivers the events. A repairer
  that dies is repeated, so a repair must be harmless twice. Images
  leave out the slot header, and a file slot's id, which is set only
  when the slot is made (`Journalled::START`). Only an open's access
  mask, the header's `aux`, has an image of its own. A repair writes
  back only an image that lies in one slot past its generation, state
  and free-list link, or outside the tables. Any other is forged, and
  could write those words byte by byte while the allocator changes them
  by CAS. So the repair refuses it (`Layout::image_fits`). An undo skips
  the images of slots that its log allocated, if they have moved on
  since. Such a slot was freed by the first run, or by a new owner.
  Frees are CASes on the generation and state
  (`crates/core/tests/recovery.rs`).
- A stripe names its holder's log only after the lock is taken, so a
  holder that dies before that leaves the previous holder's log named.
  The repairer therefore skips a log whose owner lives. It undoes the
  log of the holder that died, of a context that is free, or of an
  owner that a fresh liveness check finds dead. That last case finishes
  the repair of a repairer that died. A log's stripe is published
  before its ACTIVE state, with Release, so a repairer that reads ACTIVE
  also reads the stripe the transaction is on.
- A rollback writes back the fields that other processes read without
  the lock with atomic stores of each field's own width. It writes
  other bytes only where they differ from the slot's, so it never
  writes a field that has not changed, such as an open's client key
  (ARCHITECTURE.CONCURRENCY.md section 3).
- Events are log entries of their transaction, and they are delivered at
  the commit (ARCHITECTURE.EVENTS.md). So a committed event is never
  lost while its context lives.
- The NAME slots that hold opens' paths and tags (SPEC S11.1) are
  logged like any other change. Proposed: so are the NAME slots per name
  in use, and the DATA and TOKEN chunks (ARCHITECTURE.DB.md). Nothing
  new needs its own recovery.

## 2. Liveness

- Each process holds a POSIX write lock (`F_SETLK`) on its own byte of
  the region file, at offset 2^40 + its process slot. The kernel drops
  it when the process dies. Others ask with `F_GETLK` about a read lock,
  which only a write lock blocks. So a read lock that a read-only peer
  takes on the byte keeps no dead owner alive. The answer is cached for
  5 ms. A waiter on a stripe or inbox lock asks after its futex wait
  times out (50 ms) with the same holder. While it spins, it also asks
  at a yield once 5 ms have passed on the coarse clock, so its yields
  cannot put the question off without bound
  (ARCHITECTURE.CONCURRENCY.md).
- Two rules of POSIX record locks shape the code. First, `F_GETLK` never
  reports the caller's own locks, so a holder in the caller's process is
  alive by definition. Second, a process that closes any descriptor of
  the file loses all its record locks on it. So a process never closes a
  region descriptor while it is attached. A forked child keeps the
  descriptors it inherited open until it exits or execs (`Region` in
  `crates/core/src/layout.rs`; `tests/c` test fork_liveness). An attach
  in one thread waits while another thread's last detach has not yet
  closed its descriptors (`Closing` in `crates/direct/src/imp.rs`;
  `tests/c` test attach_churn). OFD locks would survive such a close.
  But they belong to the open file description, which a child's
  inherited descriptor or mapping keeps alive after its parent died. A
  lock that the process owns gives the liveness wanted.
- An operation that conflicts with an owner checks that owner at once.
- An attacher takes a slot's liveness lock before it claims the slot. So
  a sweep that finds a slot still attaching, with its lock free, ends it
  like a dead owner. A kill between the claim and the activation leaks
  nothing.
- A sweep runs from the operation path at most every 250 ms, in one
  process at a time (a CAS on the header's sweep time). It checks every
  active or attaching slot. A context looks at the clock for it on every
  16th call (SPEC S1.6), and `tnl_events` looks on each wakeup. So a
  death is noticed within a second of the 16th call after it, even if
  nobody touches the dead owner's state. `tnl_io_check` looks every 1024
  calls.
- A dead context's cached free slots go back to the shared lists when
  its slot is freed. Entries whose slot moved on are skipped.
- An attach that finds every process slot taken does not wait for a
  sweep. It ends the dead owners itself (`proc_attach`). It needs an
  identity to lock and to log with, so the region sets one aside, the
  cleanup identity. That is a process slot after the `max_procs` others,
  and the last context slot. The attacher claims it by taking its
  liveness lock, so only one live process holds it. It then ends the
  dead owners with it, gives it back and takes a slot. An attacher that
  finds it held waits for the holder, for up to a second. So does one
  that, after its sweep, finds slots that live cleaners are still
  ending.
- A holder of the cleanup identity that dies is ended like any owner. A
  sweep ends it. So can the next attacher, which takes its liveness
  lock, ends it and takes its place. The cleanup identity's lock words,
  and its claims on other owners' ends, carry the slot's generation as
  well as the slot (`lock_id`). The successor moves the generation on
  first. The dead holder's locks and claims are then dead to everyone,
  and the successor's are live. Each is taken over by a CAS that names
  the one it replaces. The successor repairs the free lists the holder
  held before it empties the holder's cache, as an owner's end does
  (section 3). It also takes every stripe once before its first
  transaction, so no waiter is still repairing from the holder's logs
  when the successor writes over them.
- Forks: an atfork child handler bumps a counter, and every call
  compares one load. So an inherited context returns `-ESTALE` (SPEC
  S1.3) without a `getpid()` per call. The prepare handler holds the
  process-wide lock across the fork, so the child gets it free
  (`tests/c` test fork_attach).

## 3. Ending an owner

`crates/core/src/procs.rs` ends an owner at its last `tnl_detach`,
before that call returns, or when its death is noticed:

1. Take over and repair the locks the owner held.
2. Close its opens that are not durable, as `tnl_close()` would, with
   delete on close (SPEC S1.5).
3. Turn its persistent opens into orphans, with their grants and locks.
   Do the same with its durable opens whose grant holds handle caching
   and is not in a break. The orphan clock starts here. Its other
   durable opens close, as in step 2 (SPEC S6.2; `files.rs` `orphans`).
4. Drop its waiters and holds (SPEC S4.11), its owned records and its
   contexts.

- Finding the owner's opens. Each context keeps the handles opened
  through it, in the process's memory (`Ctx` in
  `crates/direct/src/imp.rs`). A detaching context's list moves to its
  process. So the last detach visits only its own opens, however many
  others are held. A dead owner's opens are found by a scan of the open
  table, up to its high-water mark. The scan needs no list that a crash
  could break, and `bench/tnl_endcost.c` measures it.
- One cleaner per owner. The process slot's cleaner field is the claim,
  set by a CAS from 0 to the cleaner's identity. A thread whose own
  process already cleans the owner leaves it alone. The release moves
  the generation first. A reaper that finds the generation moved on ends
  only what is left of the owner's state. The owner's locks are gone,
  and the locks of its slot may be a new owner's. So may the slot's count
  of deletes, so that reaper passes no deletes on. The claim names a
  slot, not a generation. So the end of an owner drops the claims it
  held on others. The next sweep ends the owners that a dead reaper had
  claimed, even once a new process has the reaper's slot
  (`crates/core/tests/reap.rs`).
- A context's life word says who has it at every step. It is free,
  attaching, in use by an owner (process slot and generation), or ending
  by a caller (its identity). `ctx_attach` claims a free context with a
  CAS that names its owner. So contexts take no free list that a kill
  could cut. `ctx_end` marks a context ending under the inbox lock, and
  only that caller goes on to free it. When another process ends an
  owner, it marks the owner's contexts, then takes every stripe once,
  and only then frees them. It does so for two reasons. A waiter that
  took a stripe over from the owner repairs it from the owner's undo
  log, which a new attacher of the context would overwrite. And a
  combiner may still be writing the mailbox of one of them
  (`crates/core/tests/reap.rs`). The end of a dead owner ends the
  contexts it was attaching, and finishes those it was ending. It runs
  each step again. The context's grants get new homes, and its rename
  holds, name reservations and directory changes end (SPEC S3.9, S3.8,
  S4.12). Its queue is dropped and its doorbell retired. Its cache is
  drained, its generation moved on, and its slot freed. The queue drop
  takes each node off the queue before it frees it, and names it in the
  context (`pending_event`) meanwhile. A stolen inbox lock is repaired,
  so no queue is left half dropped.
- Slots of the other tables. A free list's lock holder that died left
  its one step journaled beside the list. The next holder finishes or
  undoes that step. So does the owner's end, which steals the lock as it
  does a stripe's. A slot that left the list, but not yet for a cache,
  goes back. Its generation moves on, even if it never left the list,
  because the dead holder may have written its cache entry first. A
  repair that finishes a committed free lists the slot two generations
  on for the same reason, since `cache_put` writes its entry before it
  moves the slot. Every committed free, at a commit, from the spill or
  in a repair, takes the slot only from the generation that its entry
  names, in use (`free_logged`). So a slot that has moved on stays with
  its new owner, and a free that runs twice frees once. A freed lock
  leaves the count that the I/O check sees only after its free. A slot
  being put on the list is linked. A move of a high-water mark journals
  its range, and the slots of that range that reached no cache go on a
  list. A cache is drained by its context's end, or when a cleanup
  identity changes hands. The drain goes by the slots' states, not the
  cache's count. Every slot still cached there goes back, and every
  entry is cleared. A slot whose allocation was logged but not yet
  marked in use is still cached, so the log's rollback leaves it to the
  drain. The rollback frees a slot marked in use. Each of these frees is
  a CAS of generation and state, so only one agent frees a slot
  (`crates/core/src/alloc.rs`). `crates/core/tests/crash.rs` checks this
  in allocator_killed_at_random_moments, with `check_slots`.
  `crates/core/tests/alloc.rs` leaves each step half done by hand.
- A file deleting between a `tnl_close` that handed over its delete and
  the closer's `tnl_close_finish` stays deleting when the closer's owner
  ends. Its delete passes to the context that `tnl_delete_ctx`
  registered, as `TNL_EV_DELETE`, or with none, delete pending goes
  (SPEC S3.5). The dead owner's opens close as `tnl_close()` would. A
  delete that such a close would hand over, as the last Windows open of
  a file or the last open of a delete-pending stream, passes on in the
  same way, in the transaction that closes the open (S1.5).
- The end walks the files for the owner's deletes only when the owner's
  count of them is not 0, and sets the count to 0 after the walk
  (`pass_deletes` in `crates/core/src/deletes.rs`). The count is not in
  the undo log, since a rollback of one stripe would undo the hand-overs
  that other stripes added. So it may be too high but never too low. A
  hand-over adds to it before its commit. A finish takes one off only
  after its commit, so a death in the finish leaves the delete counted,
  and the end undoes the finish and passes the delete on. A death just
  after the commit leaves the count one too high, which costs the end a
  walk that finds nothing. A cleaner that dies in the walk leaves the
  count as it was, for the next end. A hand-over to the
  registered context adds to its owner's count under the file's stripe
  lock. One that landed after the look, or after the walk passed its
  stripe, would stay with an owner that has ended. So the registered
  context stops taking deletes before its owner's walk: when it
  detaches, when `tnl_delete_ctx` turns it off, or at the start of its
  owner's end. Each of these clears the header's deleter word with a CAS
  from that context to 0, and then takes every file stripe once. A
  hand-over that read the word before the CAS has landed by then, and a
  later one finds no deleter. A dead deleter needs this too. Its
  reaper's claim makes it count as alive, so hand-overs reach it until
  the reaper marks its contexts ending. Only the deleter pays for the
  walk of the stripes (`crates/core/tests/deletes.rs`).
- An NFS client is not a process. An NFS server ends a client's opens
  itself, with `tnl_close()` when it revokes them, or with
  `tnl_orphan_expired()`, which keeps an open as a courtesy orphan (SPEC
  S6.6).

## 4. Limits

- If the application opens and closes the region file itself, POSIX
  drops its liveness lock, and others treat it as dead.
- A dead owner's end scans the open table. Every owner end scans the
  waiter and event nodes, records and contexts up to their high-water
  marks. It also scans the grants, for each of its contexts that homes
  one. It walks the file stripes when the owner has deletes to pass on
  (S3.5), and a context's end walks them for its rename holds (S3.9)
  and reserved names (S3.8).
- An operation whose undo outgrows its log, and finds no log block free,
  keeps the rest in its own process. It still completes or undoes whole.
  But a crash during it undoes only the part in the region. tnlock says
  so on stderr. The blocks hold 2 KiB of undo per file.
- A context that never reads its events keeps their nodes, and many of
  them can fill the node table.

## 5. Damage

A crash leaves the region as the undo logs say. Damage is anything
else: a stray write, a bug in tnlock, or a fault in memory. tnlock
reports damage it meets, and repairs none of it but one copy of the
fixed block.

- Refusals (SPEC S11.4). The engine bounds each index and walk that it
  reads from the region (`valid_idx` and the helpers of
  `crates/core/src/refusals.rs`). A link past its table, a chain longer
  than its table, which only a loop makes, and a few values that must
  hold, such as a file that its bucket's chain must reach, are refused.
  So are an undo log's block that its chain names twice and an undo
  image over a slot's generation and state (section 1).
  The call goes on as if the value named nothing, as it does without the
  count, so a refusal changes no answer. Each refusal counts for the
  caller's context, and goes into the context slot's ring with the
  check's site, the table and the slot. The writing is in cold branches
  only, and no walk makes a call in its loop to do it, since the call
  would cost the loop registers. A walk in a transaction notes a refusal
  in the last bytes of its undo log (`Txn::note`, `LogNotes`), which
  recovery never reads, and the transaction's end records it. Other
  walks record the link they stopped at once they leave their loop
  (`link_refused`). A walk that keeps no context at hand counts for the
  context that the stripe's log word names, which is its holder's. A
  link of 0, which names no slot, and a value from the caller, such as
  a handle, are no refusal. Kills and races damage nothing, so
  `tnl_storm` checks that its runs count none.
- The fixed block (SPEC S10.9). A process reads the region's layout,
  id and secret once, when it maps the region, so damage there would
  mislead each process that maps it later. For example, one flipped bit
  of the secret would put new processes' streams in other buckets than
  those of the processes already attached, and they would stop seeing
  each other's opens. The checksum shows the damage, so the attach does
  not take a damaged copy, and the copy at the region's end lets the
  attach go on. Only tnlockd may write a copy back, from a block whose
  checksum agrees (`Engine::fixed_rewrite`), and that repair is safe
  because the block never changes.
- tnlockd reads every context's ring (`Engine::refusals_all`) once a
  second, and logs each refusal once. Its scrub checks both copies of
  the fixed block (`Engine::fixed_read`) against the copy it keeps, and
  looks for the damage that no call steps over (SPEC S11.7;
  ARCHITECTURE.DAEMON.md, "The scrub").
