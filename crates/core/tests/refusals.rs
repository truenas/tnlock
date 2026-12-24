// SPDX-License-Identifier: LGPL-3.0-or-later
//! A call that steps over a damaged value in the region counts a refusal
//! for its context, and puts the check's site, the table and the slot in
//! the context's ring (S11.4). Most tests damage the region as a bug or a
//! stray write could. Each of them checks that the call behaves as it
//! would without the count, that `n_refused` counts the damage once, and
//! that the ring names it. The others check that a transaction records the
//! refusals it notes, that the ring wraps, that a reader in another
//! process gets whole entries, and that the counters never fall while
//! contexts come and go.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::refusals::{site, Refusal, RingRead};

/// An index past every table and the region, as a torn or buggy link could
/// hold.
const FAR: u32 = 0x7fff_fff0;

fn refused(engine: &SimEngine) -> u64 {
    let mut stats = Stats::default();
    engine.stats(&mut stats);
    stats.n_refused
}

/// Runs `call`, and gives the refusals it counted and the entries it added
/// to context `ctx`'s ring.
fn refusals_of(engine: &SimEngine, ctx: u32, call: impl FnOnce()) -> (u64, Vec<Refusal>) {
    let (count, since) = (refused(engine), engine.cache(ctx).refusals.written.load(Relaxed));
    call();
    let mut entries = Vec::new();
    let read = engine.refusals_since(ctx, since, &mut entries);
    assert_eq!(read.lost, 0, "the ring lost entries");
    (refused(engine) - count, entries)
}

fn entry(site: u16, table: usize, slot: u32) -> Refusal {
    Refusal { site, table: table as u8, slot }
}

/// Two files in one bucket. The newer one, b, links to a. Gives the two
/// handles and the two file slots.
fn two_in_a_bucket(engine: &SimEngine, owner: &mut Who) -> (u64, u64, u32, u32) {
    let bucket = engine.file_place(&fid(1)).0;
    let other = (2..u64::MAX).find(|&i| engine.file_place(&fid(i)).0 == bucket).unwrap();
    let handle_a = open(engine, owner, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    let handle_b = open(engine, owner, &oreq(other, TNL_READ, SHARE_ALL)).1.handle;
    let file_a = engine.open_s(engine.my_open(&owner.caller, handle_a)).file.load(Relaxed);
    let file_b = engine.open_s(engine.my_open(&owner.caller, handle_b)).file.load(Relaxed);
    assert_eq!(engine.file(file_b).next.load(Relaxed), file_a);
    (handle_a, handle_b, file_a, file_b)
}

/// A file chain whose link points past the table ends the walk that drops
/// a file. The file stays, and the refusal names the link.
#[test]
fn a_file_link_past_its_table_counts_once() {
    let region = env("ref-file-far");
    let engine = &region.engine;
    let mut owner = who(engine);
    let (handle_a, _, file_a, file_b) = two_in_a_bucket(engine, &mut owner);
    engine.file(file_b).next.store(FAR, Relaxed);
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        assert_eq!(close(engine, &mut owner, handle_a).0, TNL_OK);
    });
    assert_eq!(engine.file(file_a).header.load_state(Relaxed), SLOT_USED, "the file was dropped");
    assert_eq!((count, entries), (1, vec![entry(site::MAYBE_DROP_FILE, TABLE_FILE, FAR)]));
}

/// A file chain that loops ends the walk at its bound, and the refusal names
/// the slot where it stopped.
#[test]
fn a_file_chain_that_loops_counts_once() {
    let region = env("ref-file-loop");
    let engine = &region.engine;
    let mut owner = who(engine);
    let (handle_a, _, file_a, file_b) = two_in_a_bucket(engine, &mut owner);
    engine.file(file_b).next.store(file_b, Relaxed);
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        assert_eq!(close(engine, &mut owner, handle_a).0, TNL_OK);
    });
    assert_eq!(engine.file(file_a).header.load_state(Relaxed), SLOT_USED, "the file was dropped");
    assert_eq!((count, entries), (1, vec![entry(site::MAYBE_DROP_FILE, TABLE_FILE, file_b)]));
}

/// maybe_drop_file keeps a file that its bucket's chain does not reach, and
/// the refusal names that file.
#[test]
fn a_file_missing_from_its_chain_counts_once() {
    let region = env("ref-file-cut");
    let engine = &region.engine;
    let mut owner = who(engine);
    let (handle_a, _, file_a, file_b) = two_in_a_bucket(engine, &mut owner);
    engine.file(file_b).next.store(0, Relaxed);
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        assert_eq!(close(engine, &mut owner, handle_a).0, TNL_OK);
    });
    assert_eq!(engine.file(file_a).header.load_state(Relaxed), SLOT_USED, "the file was dropped");
    assert_eq!((count, entries), (1, vec![entry(site::MAYBE_DROP_FILE, TABLE_FILE, file_a)]));
}

/// An open whose grant word names no slot of the grant table reads as an
/// open without a grant (hardening.rs), and the read is refused.
#[test]
fn a_grant_word_past_its_table_counts_once() {
    let region = env("ref-grant");
    let engine = &region.engine;
    let mut caller = who(engine);
    let handle =
        open(engine, &mut caller, &lreq(1, TNL_READ | TNL_WRITE, 0, 7, CACHE_READ)).1.handle;
    let open_index = engine.my_open(&caller.caller, handle);
    let grant = engine.open_s(open_index).grant.load(Relaxed);
    engine.open_s(open_index).grant.store(u32::MAX - 1, Relaxed);
    let mut other_caller = who(engine);
    let mut other_req = oreq(1, TNL_READ, SHARE_ALL);
    other_req.client = Key { hi: 8, lo: 0 };
    let (count, entries) = refusals_of(engine, other_caller.caller.ctx, || {
        assert_eq!(open(engine, &mut other_caller, &other_req).0, TNL_SHARING_VIOLATION);
    });
    assert_eq!((count, entries), (1, vec![entry(site::OPEN_GRANT, TABLE_GRANT, u32::MAX - 1)]));
    engine.open_s(open_index).grant.store(grant, Relaxed);
    assert_eq!(close(engine, &mut caller, handle).0, TNL_OK);
}

/// The I/O check's walk ends at a lock link past the table, and grants the
/// I/O as the locks it saw allow.
#[test]
fn a_lock_link_past_its_table_counts_once() {
    let region = env("ref-lock");
    let engine = &region.engine;
    let mut owner = who(engine);
    let handle = open(engine, &mut owner, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let file = engine.open_s(engine.my_open(&owner.caller, handle)).file.load(Relaxed);
    let lock_req = lk(handle, 1, 0, 10, LK_EXCL);
    assert_eq!(lock(engine, &mut owner, &lock_req).0, TNL_OK);
    let first = engine.file(file).locks.load(Relaxed);
    engine.lock_s(first).next.store(FAR, Relaxed);
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        assert_eq!(io(engine, &mut owner, handle, 1, 0, 10, false), TNL_OK);
    });
    assert_eq!((count, entries), (1, vec![entry(site::IO_CHECK, TABLE_LOCK, FAR)]));
    engine.lock_s(first).next.store(0, Relaxed);
    assert_eq!(unlock(engine, &mut owner, &lock_req), TNL_OK);
    assert_eq!(close(engine, &mut owner, handle).0, TNL_OK);
}

/// A record chain that loops, or that links past its table, ends a lookup
/// as not found. The walk keeps no context at hand, so its refusal counts
/// for the context that holds the record's stripe, the caller's.
#[test]
fn a_record_chain_that_breaks_counts_once() {
    let region = env("ref-rec");
    let engine = &region.engine;
    let mut owner = who(engine);
    let key = Key { hi: 1, lo: 2 };
    assert_eq!(rec_put(engine, &mut owner, 1, &key, b"v", 0), TNL_OK);
    let (bucket, _) = engine.rec_place(1, &key);
    let head = engine.rbucket(bucket).load(Relaxed);
    let other = (3..u64::MAX)
        .map(|lo| Key { hi: 1, lo })
        .find(|x| engine.rec_place(1, x).0 == bucket)
        .unwrap();
    let mut buf = [0u8; 8];
    let mut len = 0u32;
    for (bad, stop) in [(head, head), (FAR, FAR)] {
        engine.rec(TABLE_RECORDS_SMALL, head).next.store(bad, Relaxed);
        let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
            let status = engine.rec_get(&owner.caller, 1, &other, &mut buf, &mut len);
            assert_eq!(status, TNL_NOT_FOUND);
        });
        assert_eq!(
            (count, entries),
            (1, vec![entry(site::REC_FIND, TABLE_RECORDS_SMALL, stop)]),
            "next {:#x}",
            bad
        );
    }
    engine.rec(TABLE_RECORDS_SMALL, head).next.store(0, Relaxed);
    assert_eq!(rec_del(engine, &mut owner, 1, &key), TNL_OK);
}

/// With its queue's head past the table, a drain takes nothing, and counts
/// the refusal for the draining context.
#[test]
fn an_event_queue_head_past_its_table_counts_once() {
    let region = env("ref-queue");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    open(engine, &mut owner_a, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
    let handle = open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut owner_b, handle, BREAK_DATA).0, TNL_OK);
    let ctx_slot = engine.ctx_s(owner_a.caller.ctx);
    let first = ctx_slot.head.load(Relaxed);
    assert_ne!(first, 0, "no event was queued");
    ctx_slot.head.store(FAR, Relaxed);
    let (count, entries) = refusals_of(engine, owner_a.caller.ctx, || {
        assert_eq!(events(engine, &owner_a).len(), 0);
    });
    assert_eq!((count, entries), (1, vec![entry(site::POP_EVENTS, TABLE_WAITER, FAR)]));
    ctx_slot.head.store(first, Relaxed);
    assert_eq!(events(engine, &owner_a).len(), 1);
}

/// A slot cache entry past its table is left to the slow path, which takes
/// a sound slot, and each such entry counts.
#[test]
fn a_cached_slot_past_its_table_counts_once_each() {
    let region = env("ref-cache");
    let engine = &region.engine;
    let mut owner = who(engine);
    let (status, res) = open(engine, &mut owner, &oreq(1, TNL_READ, 7));
    assert_eq!(status, TNL_OK);
    assert_eq!(close(engine, &mut owner, res.handle).0, TNL_OK);
    let slot_cache = engine.cache(owner.caller.ctx);
    for table in [TABLE_FILE, TABLE_OPEN] {
        let count = slot_cache.cache_len[table].load(Relaxed) as usize;
        assert_ne!(count, 0, "{}: nothing was cached", TABLE_NAMES[table]);
        let entry = slot_cache.cache[table][count - 1].load(Relaxed);
        slot_cache.cache[table][count - 1]
            .store((FAR as u64) << 32 | (entry & 0xffff_ffff), Relaxed);
    }
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        let (status, res) = open(engine, &mut owner, &oreq(2, TNL_READ, 7));
        assert_eq!(status, TNL_OK);
        assert_eq!(close(engine, &mut owner, res.handle).0, TNL_OK);
    });
    assert_eq!(
        (count, entries),
        (2, vec![entry(site::ALLOC, TABLE_FILE, FAR), entry(site::ALLOC, TABLE_OPEN, FAR)])
    );
}

/// An undo segment's length past its capacity is corrupt, not full. The
/// entry spills into the process, and the refusal names the context whose
/// log it is.
#[test]
fn a_segment_length_past_its_capacity_counts_once() {
    let region = env("ref-seg");
    let engine = &region.engine;
    let owner = who(engine);
    let (_, stripe) = engine.file_place(&FileId { fsid: 9, ino: 1, ..FileId::default() });
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        let mut txn = engine.begin(stripe, &owner.caller);
        txn.touch_u32(engine.fbucket(0));
        unsafe { (*engine.ctx_log(owner.caller.ctx, 0)).len = 0xffff_fff0 };
        txn.touch_u32(engine.fbucket(1));
        let spill = unsafe { (*engine.ctx_log(owner.caller.ctx, 0)).spill };
        txn.done();
        assert_ne!(spill, 0, "the entry did not spill");
    });
    assert_eq!((count, entries), (1, vec![entry(site::EXTEND, TABLE_CTX, owner.caller.ctx)]));
}

/// A committed free of a slot past its table frees nothing, and each one
/// counts.
#[test]
fn a_free_past_its_table_counts_once_each() {
    let region = env("ref-free");
    let engine = &region.engine;
    let owner = who(engine);
    let (_, stripe) = engine.file_place(&FileId { fsid: 9, ino: 1, ..FileId::default() });
    let past = 0xffff_fff0u32;
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        let mut txn = engine.begin(stripe, &owner.caller);
        for table in [TABLE_LOCK, TABLE_OPEN] {
            txn.touch_u32(engine.fbucket(0));
            let log = unsafe { &mut *engine.ctx_log(owner.caller.ctx, 0) };
            unsafe {
                let entry = (log as *mut LogHdr as *mut u8)
                    .add(std::mem::size_of::<LogHdr>())
                    .add(log.len as usize);
                *(entry as *mut u32) = tnl_core::engine::ENTRY_FREE;
                *(entry.add(4) as *mut u32) = table as u32;
                *(entry.add(8) as *mut u64) = ((past as u64) << 32) | 3;
            }
            log.len += 16;
        }
        assert!(txn.done());
    });
    assert_eq!(
        (count, entries),
        (
            2,
            vec![
                entry(site::FREE_LOGGED, TABLE_LOCK, past),
                entry(site::FREE_LOGGED, TABLE_OPEN, past)
            ]
        )
    );
    engine.check().unwrap();
}

/// A grant whose home names a context past the table reads as a grant
/// whose home ended. The break goes to the context of a live open of the
/// key instead (S4.4), and the two reads of the home count.
#[test]
fn a_grant_home_past_the_context_table_counts_once_each() {
    let region = env("ref-home");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    open(engine, &mut owner_a, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
    let grant = grant_of(engine, 1, 1, false);
    assert_ne!(grant, 0, "no grant");
    let past = engine.layout.tables[TABLE_CTX].count + 3;
    engine.grant(grant).home.store(past, Relaxed);
    let handle = open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let (count, entries) = refusals_of(engine, owner_b.caller.ctx, || {
        assert_eq!(brk(engine, &mut owner_b, handle, BREAK_DATA).0, TNL_OK);
    });
    assert_eq!(
        (count, entries),
        (
            2,
            vec![
                entry(site::BREAK_HOME, TABLE_CTX, past),
                entry(site::HOME_COUNT, TABLE_CTX, past)
            ]
        )
    );
    assert_eq!(engine.grant(grant).home.load(Relaxed), owner_a.caller.ctx, "no new home");
    assert_eq!(breaks(engine, &owner_a).len(), 1, "the break went nowhere");
}

/// A walk inside a transaction notes its refusals, and the transaction's end
/// counts and records them in the order they came.
#[test]
fn a_transaction_records_its_notes_when_it_ends() {
    let region = env("ref-notes");
    let engine = &region.engine;
    let owner = who(engine);
    let before = refused(engine);
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        let mut txn = engine.begin(0, &owner.caller);
        txn.note(site::UNLOCK, TABLE_LOCK, FAR);
        txn.note(site::REC_FIND, TABLE_RECORDS_SMALL, 7);
        assert_eq!(refused(engine), before, "a note counted before the end");
        assert!(txn.done());
    });
    assert_eq!(
        (count, entries),
        (
            2,
            vec![
                entry(site::UNLOCK, TABLE_LOCK, FAR),
                entry(site::REC_FIND, TABLE_RECORDS_SMALL, 7)
            ]
        )
    );
}

/// A transaction keeps its first NOTES refusals for the ring, and counts
/// the ones after them.
#[test]
fn a_transaction_counts_the_notes_past_those_it_keeps() {
    let region = env("ref-notes-many");
    let engine = &region.engine;
    let owner = who(engine);
    let slots = 1..NOTES as u32 + 3;
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        let mut txn = engine.begin(0, &owner.caller);
        for slot in slots.clone() {
            txn.note(site::UNLOCK, TABLE_LOCK, slot);
        }
        assert!(txn.done());
    });
    let kept: Vec<_> =
        slots.clone().take(NOTES).map(|slot| entry(site::UNLOCK, TABLE_LOCK, slot)).collect();
    assert_eq!((count, entries), (slots.len() as u64, kept));
}

/// A transaction that rolls back, or is aborted, still records its notes,
/// since the damage was met either way.
#[test]
fn a_transaction_that_rolls_back_records_its_notes() {
    let region = env("ref-notes-rollback");
    let engine = &region.engine;
    let owner = who(engine);
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        let mut txn = engine.begin(0, &owner.caller);
        txn.note(site::UNLOCK, TABLE_LOCK, FAR);
        txn.set_failed(true);
        assert!(!txn.done());
        let mut txn = engine.begin(0, &owner.caller);
        txn.note(site::UNLOCK, TABLE_LOCK, FAR - 1);
        txn.abort();
        engine.unlock_stripe(0);
    });
    assert_eq!(
        (count, entries),
        (2, vec![entry(site::UNLOCK, TABLE_LOCK, FAR), entry(site::UNLOCK, TABLE_LOCK, FAR - 1)])
    );
}

/// A refusal without a context counts in the region's totals, and the
/// counts of a context that ends stay in its slot, so stats lose neither.
#[test]
fn refusals_count_in_the_totals_without_a_context_and_after_its_end() {
    let region = env("ref-totals");
    let engine = &region.engine;
    let owner = who(engine);
    let before = refused(engine);
    engine.refused(0, site::FIND_FILE, TABLE_FILE, FAR);
    engine.refused(owner.caller.ctx, site::FIND_FILE, TABLE_FILE, FAR);
    assert_eq!(refused(engine), before + 2);
    engine.ctx_detach(&owner.caller, owner.caller.ctx, owner.caller.ctx_gen);
    assert_eq!(refused(engine), before + 2, "the ended context's count was lost");
}

/// The ring keeps the newest REFUSAL_RING entries. A read from an older
/// number gets those, and counts the ones replaced as lost. A read from
/// where the last one ended gets only the new ones.
#[test]
fn the_ring_wraps_and_keeps_the_newest_entries() {
    let region = env("ref-wrap");
    let engine = &region.engine;
    let owner = who(engine);
    let ctx = owner.caller.ctx;
    let total = 3 * REFUSAL_RING as u32 + 5;
    for slot in 0..total {
        engine.refused(ctx, site::FIND_FILE + (slot % 7) as u16, slot as usize % TABLES, slot);
    }
    let expected = |from: u32| {
        (from..total)
            .map(|slot| entry(site::FIND_FILE + (slot % 7) as u16, slot as usize % TABLES, slot))
            .collect::<Vec<_>>()
    };
    let mut entries = Vec::new();
    let read = engine.refusals_since(ctx, 0, &mut entries);
    let ring = REFUSAL_RING as u64;
    assert_eq!(read, RingRead { written: total as u64, lost: total as u64 - ring });
    assert_eq!(entries, expected(total - REFUSAL_RING as u32));
    entries.clear();
    let read = engine.refusals_since(ctx, total as u64 - 3, &mut entries);
    assert_eq!(read, RingRead { written: total as u64, lost: 0 });
    assert_eq!(entries, expected(total - 3));
    entries.clear();
    let read = engine.refusals_since(ctx, total as u64, &mut entries);
    assert_eq!((read, entries.len()), (RingRead { written: total as u64, lost: 0 }, 0));
    // A reader of every ring starts at 0 for each slot and goes on from
    // where it ended.
    let (mut seen, mut all) = (Vec::new(), Vec::new());
    assert_eq!(engine.refusals_all(&mut seen, &mut all), total as u64 - ring);
    assert!(all.iter().all(|&(slot, _)| slot == ctx) && all.len() == REFUSAL_RING);
    all.clear();
    engine.refused(ctx, site::EXPIRE, TABLE_FILE, 9);
    assert_eq!(engine.refusals_all(&mut seen, &mut all), 0);
    assert_eq!(all, vec![(ctx, entry(site::EXPIRE, TABLE_FILE, 9))]);
}

/// A process that reads a context's ring while the context's thread writes
/// it gets whole entries, each in its place. The writer's entries are
/// numbered by their slot, so the reader checks each against its number.
#[test]
fn a_reader_in_another_process_sees_whole_entries() {
    let region = env("ref-reader");
    let engine = &region.engine;
    let owner = who(engine);
    let ctx = owner.caller.ctx;
    let total = 200_000u32;
    let mut ready = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(ready.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // The child maps the region afresh and reads until the last entry.
        let mapped = map_region(&region.dir.path).expect("map");
        let reader = tnl_core::Engine::new(mapped, false);
        unsafe { libc::write(ready[1], b"r".as_ptr() as *const libc::c_void, 1) };
        let (mut since, mut checked, mut lost) = (0u64, 0u64, 0u64);
        let mut entries = Vec::new();
        while since < total as u64 {
            entries.clear();
            let read = reader.refusals_since(ctx, since, &mut entries);
            let first = read.written - entries.len() as u64;
            for (number, found) in (first..).zip(entries.iter()) {
                let slot = number as u32;
                let whole =
                    entry(site::FIND_FILE + (slot % 7) as u16, slot as usize % TABLES, slot);
                if *found != whole {
                    unsafe { libc::_exit(1) };
                }
            }
            if first != since + read.lost {
                unsafe { libc::_exit(2) };
            }
            (checked, lost, since) =
                (checked + entries.len() as u64, lost + read.lost, read.written);
        }
        unsafe { libc::_exit(if checked + lost == total as u64 { 0 } else { 3 }) };
    }
    let mut byte = [0u8; 1];
    assert_eq!(unsafe { libc::read(ready[0], byte.as_mut_ptr() as *mut libc::c_void, 1) }, 1);
    for slot in 0..total {
        engine.refused(ctx, site::FIND_FILE + (slot % 7) as u16, slot as usize % TABLES, slot);
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status), "the reader died of signal {}", libc::WTERMSIG(status));
    assert_eq!(libc::WEXITSTATUS(status), 0, "the reader saw an entry out of place");
}

/// S11.4: the counters only grow. A thread counts opens and refusals, then
/// detaches its context and attaches a new one, while this one reads stats
/// in a loop. The counts stay in the context slot, so no read misses them
/// between the detach and the next attach.
#[test]
fn counters_never_fall_while_contexts_come_and_go() {
    let region = env("ref-grow");
    let engine = &region.engine;
    let _reader = who(engine);
    let (proc, proc_gen) = engine.proc_attach(1).expect("proc");
    let stop = std::sync::atomic::AtomicBool::new(false);
    let detaches = std::sync::atomic::AtomicU64::new(0);
    let mut falls = 0u64;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut ctx, mut ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
            while !stop.load(Relaxed) {
                for _ in 0..8 {
                    engine.count_cx(ctx, COUNT_OPENS);
                    engine.refused(ctx, site::RECOVER, TABLE_CTX, 0);
                }
                let caller = tnl_core::Caller::new(proc, proc_gen, ctx, ctx_gen);
                engine.ctx_detach(&caller, ctx, ctx_gen);
                (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
                detaches.fetch_add(1, Relaxed);
            }
        });
        // On a busy machine all the reads could pass before that thread runs.
        spin_for(|| detaches.load(Relaxed) > 0);
        let mut last = (0u64, 0u64);
        for _ in 0..40_000 {
            let mut stats = Stats::default();
            engine.stats(&mut stats);
            let now = (stats.n_opens, stats.n_refused);
            falls += (now.0 < last.0 || now.1 < last.1) as u64;
            last = now;
        }
        stop.store(true, Relaxed);
    });
    let detaches = detaches.into_inner();
    assert!(detaches > 0, "the context never detached");
    assert_eq!(falls, 0, "a counter fell in {} reads, over {} detaches", falls, detaches);
}
