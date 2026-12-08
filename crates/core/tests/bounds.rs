// SPDX-License-Identifier: LGPL-3.0-or-later
//! The engine bounds the values it reads out of the region before it uses
//! them. A record's stored length is bounded by its slot, a record chain by
//! the tables, and a slot index in a log entry by its table. Each test
//! changes a value as a buggy peer or a torn write could, and expects no
//! read or write out of place.

mod common;
use common::*;
use tnl_core::abi::*;
use tnl_core::layout::*;

use std::sync::atomic::Ordering::Relaxed;
#[test]
fn a_record_slot_holds_what_its_table_says() {
    let region = env("rec-cap");
    assert_eq!(region.engine.rec_cap(TABLE_RECORDS_SMALL), RECS_MAX);
    assert_eq!(region.engine.rec_cap(TABLE_RECORDS_LARGE), REC_MAX);
    assert_ne!(RECS_MAX, REC_MAX);
}

/// A small record whose stored length says 4000 bytes is read as the
/// RECS_MAX bytes its slot holds, not into the records after it.
#[test]
fn a_record_length_past_its_slot_is_clamped() {
    let region = env("rec-len");
    let engine = &region.engine;
    let owner = who(engine);
    let key = Key { hi: 1, lo: 2 };
    assert_eq!(engine.rec_put(&owner.caller, 1, &key, b"small", 0), TNL_OK);
    let (bucket, _) = engine.rec_place(1, &key);
    let head = engine.rbucket(bucket).load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(head & 0x8000_0000, 0, "not a small record");
    engine.rec(TABLE_RECORDS_SMALL, head).len.store(4000, Relaxed);
    let mut buf = vec![0u8; REC_MAX];
    let mut len = 0u32;
    assert_eq!(engine.rec_get(&owner.caller, 1, &key, &mut buf, &mut len), TNL_OK);
    assert_eq!(len as usize, RECS_MAX);
}

/// A record chain that loops back on itself ends a lookup, not a loop.
#[test]
fn a_record_chain_that_loops_ends() {
    let region = env("rec-loop");
    let engine = &region.engine;
    let owner = who(engine);
    let key = Key { hi: 1, lo: 2 };
    assert_eq!(engine.rec_put(&owner.caller, 1, &key, b"v", 0), TNL_OK);
    let (bucket, _) = engine.rec_place(1, &key);
    let head = engine.rbucket(bucket).load(std::sync::atomic::Ordering::Relaxed);
    engine.rec(TABLE_RECORDS_SMALL, head).next.store(head, Relaxed);
    let mut buf = [0u8; 8];
    let mut len = 0u32;
    // A lookup of another key in the same bucket walks the whole chain.
    let other = (3..u64::MAX)
        .map(|lo| Key { hi: 1, lo })
        .find(|x| engine.rec_place(1, x).0 == bucket)
        .unwrap();
    assert_eq!(engine.rec_get(&owner.caller, 1, &other, &mut buf, &mut len), TNL_NOT_FOUND);
    engine.rec(TABLE_RECORDS_SMALL, head).next.store(0x7fff_fff0, Relaxed);
    assert_eq!(engine.rec_get(&owner.caller, 1, &other, &mut buf, &mut len), TNL_NOT_FOUND);
    engine.rec(TABLE_RECORDS_SMALL, head).next.store(0, Relaxed);
}

/// A committed free of a slot past its table, as a torn log entry could
/// name, frees nothing and touches nothing.
#[test]
fn a_free_of_a_slot_past_its_table_is_ignored() {
    let region = env("free-past");
    let engine = &region.engine;
    let owner = who(engine);
    let (_, stripe) = engine.file_place(&FileId { fsid: 9, ino: 1, ..FileId::default() });
    let mut txn = engine.begin(stripe, &owner.caller);
    for table in [TABLE_LOCK, TABLE_OPEN] {
        // Something real is logged first, so that the log is active.
        txn.touch_u32(engine.fbucket(0));
        let log = unsafe { &mut *engine.ctx_log(owner.caller.ctx, 0) };
        unsafe {
            let entry = (log as *mut LogHdr as *mut u8)
                .add(std::mem::size_of::<LogHdr>())
                .add(log.len as usize);
            *(entry as *mut u32) = tnl_core::engine::ENTRY_FREE;
            *(entry.add(4) as *mut u32) = table as u32;
            *(entry.add(8) as *mut u64) = (0xffff_fff0u64 << 32) | 3;
        }
        log.len += 16;
    }
    assert!(txn.done());
    engine.check().unwrap();
}

/// A peer's bug could leave an open whose file index is past the file
/// table. The I/O check's fast path refuses it, the slow path says the
/// handle names nothing, and neither reads past the table.
#[test]
fn an_open_naming_a_file_past_its_table_is_refused() {
    let region = env("io-file");
    let engine = &region.engine;
    let mut owner = who(engine);
    let (status, res) = open(engine, &mut owner, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_OK);
    let open_index = engine.my_open(&owner.caller, res.handle);
    let file = engine.open_s(open_index).file.load(Relaxed);
    assert!(engine.io_fast(&owner.caller, res.handle));
    // The index lies far past the file table and the region.
    engine
        .open_s(open_index)
        .file
        .store(engine.layout.tables[TABLE_FILE].count + (1 << 28), Relaxed);
    assert!(
        !engine.io_fast(&owner.caller, res.handle),
        "the fast path passed a file past its table"
    );
    assert_ne!(io(engine, &mut owner, res.handle, 1, 0, 10, false), TNL_OK);
    engine.open_s(open_index).file.store(file, Relaxed);
    assert_eq!(io(engine, &mut owner, res.handle, 1, 0, 10, false), TNL_OK);
    assert_eq!(close(engine, &mut owner, res.handle).0, TNL_OK);
}

/// An index past every table and the region, as a torn or buggy link could
/// hold.
const FAR: u32 = 0x7fff_fff0;

/// A file chain whose link points past the table or back on itself ends
/// the walk that drops a file. The file stays, and nothing past the table
/// is read.
#[test]
fn a_file_chain_that_breaks_ends_a_drop() {
    let region = env("file-chain");
    let engine = &region.engine;
    let mut owner = who(engine);
    // Two files share one bucket, and b's newer entry links to a's.
    let bucket = engine.file_place(&fid(1)).0;
    let other = (2..u64::MAX).find(|&i| engine.file_place(&fid(i)).0 == bucket).unwrap();
    let mut handle_a = open(engine, &mut owner, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    let handle_b = open(engine, &mut owner, &oreq(other, TNL_READ, SHARE_ALL)).1.handle;
    let file_a = engine.open_s(engine.my_open(&owner.caller, handle_a)).file.load(Relaxed);
    let file_b = engine.open_s(engine.my_open(&owner.caller, handle_b)).file.load(Relaxed);
    assert_eq!(engine.file(file_b).next.load(Relaxed), file_a);
    for bad in [FAR, file_b] {
        // a's drop walks into the bad link.
        engine.file(file_b).next.store(bad, Relaxed);
        assert_eq!(close(engine, &mut owner, handle_a).0, TNL_OK);
        engine.file(file_b).next.store(file_a, Relaxed);
        handle_a = open(engine, &mut owner, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
        assert_eq!(
            engine.open_s(engine.my_open(&owner.caller, handle_a)).file.load(Relaxed),
            file_a,
            "a file left in a broken chain was dropped"
        );
    }
    assert_eq!(close(engine, &mut owner, handle_a).0, TNL_OK);
    assert_eq!(close(engine, &mut owner, handle_b).0, TNL_OK);
    assert_eq!(engine.fbucket(bucket).load(std::sync::atomic::Ordering::Relaxed), 0);
    engine.check().unwrap();
}

/// A file's open, grant and lock chains with a link past their tables
/// end a listing's walks there.
#[test]
fn a_listing_ends_at_a_link_past_its_table() {
    let region = env("list-chain");
    let engine = &region.engine;
    let mut owner = who(engine);
    let handle1 =
        open(engine, &mut owner, &lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL)).1.handle;
    let handle2 =
        open(engine, &mut owner, &lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut owner, &lk(handle1, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    let file = engine.open_s(engine.my_open(&owner.caller, handle1)).file.load(Relaxed);
    let (open_head, grant_head, lock_head) = (
        engine.file(file).opens.load(Relaxed),
        engine.file(file).grants.load(Relaxed),
        engine.file(file).locks.load(Relaxed),
    );
    let saved = (
        engine.open_s(open_head).next.load(Relaxed),
        engine.grant(grant_head).next.load(Relaxed),
        engine.lock_s(lock_head).next.load(Relaxed),
    );
    engine.open_s(open_head).next.store(FAR, Relaxed);
    engine.grant(grant_head).next.store(FAR, Relaxed);
    engine.lock_s(lock_head).next.store(FAR, Relaxed);
    let mut rows = 0;
    let status = engine.file_list(
        &owner.caller,
        &fid(1),
        LIST_OPENS | LIST_GRANTS | LIST_LOCKS,
        &mut |row: &FileList| {
            rows += 1;
            assert!(row.info.opens <= 2 && row.info.grants == 1 && row.info.locks == 1);
            0
        },
    );
    assert_eq!(status, TNL_OK);
    assert_eq!(rows, 1);
    engine.open_s(open_head).next.store(saved.0, Relaxed);
    engine.grant(grant_head).next.store(saved.1, Relaxed);
    engine.lock_s(lock_head).next.store(saved.2, Relaxed);
    assert_eq!(close(engine, &mut owner, handle1).0, TNL_OK);
    assert_eq!(close(engine, &mut owner, handle2).0, TNL_OK);
    engine.check().unwrap();
}

/// When an event queue's head or link points past the table, a drain takes
/// nothing past it, and a repair's search for its node stops there.
#[test]
fn an_event_queue_ends_at_a_link_past_its_table() {
    use std::sync::atomic::Ordering::Relaxed;
    let region = env("queue-chain");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    open(engine, &mut owner_a, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
    open(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 2, CACHE_READ));
    let handle1 = open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let handle2 = open(engine, &mut owner_b, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    // owner_a's queue gets two break nodes.
    assert_eq!(brk(engine, &mut owner_b, handle1, BREAK_DATA).0, TNL_OK);
    assert_eq!(brk(engine, &mut owner_b, handle2, BREAK_DATA).0, TNL_OK);
    let ctx_slot = engine.ctx_s(owner_a.caller.ctx);
    let (first_node, second_node) = (ctx_slot.head.load(Relaxed), ctx_slot.tail.load(Relaxed));
    assert!(first_node != 0 && second_node != 0 && first_node != second_node);
    // A repair of the second node, as after its deliverer died, looks for
    // it in the queue and meets a link past the table first.
    engine.waiter(first_node).next.store(FAR, Relaxed);
    engine.waiter(second_node).kind.store(NODE_PENDING, Relaxed);
    let gen = engine.slot_hdr(TABLE_WAITER, second_node).gen.load(Relaxed);
    engine.deliver_node(0, second_node, gen, true, owner_b.caller.identity, owner_b.caller.shard);
    engine.waiter(first_node).next.store(second_node, Relaxed);
    engine.waiter(second_node).next.store(0, Relaxed);
    // With the head past the table, nothing is taken.
    ctx_slot.head.store(FAR, Relaxed);
    let mut received = [Event::default(); 4];
    assert_eq!(
        engine.pop_events(
            owner_a.caller.ctx,
            owner_a.caller.identity,
            owner_a.caller.shard,
            &mut received
        ),
        0
    );
    ctx_slot.head.store(first_node, Relaxed);
    assert_eq!(events(engine, &owner_a).len(), 2);
    engine.check().unwrap();
}

/// A file's lock counts stop at their ends. The I/O check's count stops at
/// the top, where one more lock must not wrap it to "no locks". The listed
/// count stops at 0, where an unlock must not wrap it to 2^32-1.
#[test]
fn a_lock_count_at_its_end_does_not_wrap() {
    use std::sync::atomic::Ordering::Relaxed;
    let region = env("lock-count");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let handle_a = open(engine, &mut owner_a, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let handle_b = open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let file = engine.open_s(engine.my_open(&owner_a.caller, handle_a)).file.load(Relaxed);
    engine.io_locks(file).store(u32::MAX, Relaxed);
    let lock_req = lk(handle_a, 1, 0, 10, LK_EXCL);
    assert_eq!(lock(engine, &mut owner_a, &lock_req).0, TNL_OK);
    assert!(
        !engine.io_fast(&owner_b.caller, handle_b),
        "the I/O check's count wrapped to no locks"
    );
    engine.file(file).lock_count.store(0, Relaxed);
    assert_eq!(unlock(engine, &mut owner_a, &lock_req), TNL_OK);
    assert_eq!(engine.file(file).lock_count.load(Relaxed), 0, "the lock count wrapped");
    engine.io_locks(file).store(0, Relaxed);
    engine.check().unwrap();
}

/// A slot index in a context's slot cache is bounded before the
/// allocator forms a pointer from it. `cache_put` bounds it going in, so
/// only a peer's bug or a torn write can put a bad one there. The
/// allocator writes the slot's generation and state through the pointer, so
/// without the bound the next allocation would write them at
/// `base + off + size * index`, anywhere in the address space.
#[test]
fn a_cached_slot_index_past_its_table_is_refused() {
    let region = env("cache-idx");
    let engine = &region.engine;
    let mut owner = who(engine);
    // A close frees the slots into this context's cache.
    let req = oreq(1, TNL_READ, 7);
    let (status, res) = open(engine, &mut owner, &req);
    assert_eq!(status, TNL_OK);
    assert_eq!(close(engine, &mut owner, res.handle).0, TNL_OK);

    let mut corrupted = 0;
    for table in [TABLE_OPEN, TABLE_FILE] {
        let slot_cache = engine.cache(owner.caller.ctx);
        let count = slot_cache.cache_len[table].load(Relaxed) as usize;
        if count == 0 {
            continue;
        }
        let entry = slot_cache.cache[table][count - 1].load(Relaxed);
        // The entry keeps its generation but names a slot far past the
        // table.
        slot_cache.cache[table][count - 1]
            .store((0x7fff_fff0u64 << 32) | (entry & 0xffff_ffff), Relaxed);
        corrupted += 1;
    }
    assert!(corrupted > 0, "nothing was cached, so nothing was tested");

    // The allocator must take the slow path instead of the poisoned entry.
    let (status, res) = open(engine, &mut owner, &oreq(2, TNL_READ, 7));
    assert_eq!(status, TNL_OK, "an open after a poisoned cache entry");
    assert_eq!(close(engine, &mut owner, res.handle).0, TNL_OK);
}

/// The log-block cache is bounded the same way. Its entry becomes a
/// pointer that `extend` writes a length word through. When a peer writes
/// a count and a bad index, the transaction must spill into the process
/// instead of writing at `base + off + size * index`.
#[test]
fn a_cached_log_block_past_its_table_is_refused() {
    let region = env("cache-logx");
    let engine = &region.engine;
    let owner = who(engine);
    // A corrupting peer leaves a count and a bad entry behind.
    let slot_cache = engine.cache(owner.caller.ctx);
    slot_cache.cache[TABLE_LOG_BLOCK][0].store(0x7fff_fff0u64 << 32, Relaxed);
    slot_cache.cache_len[TABLE_LOG_BLOCK].store(1, Relaxed);

    // One transaction touches distinct words so that the log fills.
    // `touch_raw` logs a range once, so touching one word 4096 times makes
    // one entry and tests nothing.
    let (_, stripe) = engine.file_place(&FileId { fsid: 9, ino: 1, ..FileId::default() });
    let mut txn = engine.begin(stripe, &owner.caller);
    for bucket in 0..=engine.layout.file_bucket_mask {
        txn.touch_u32(engine.fbucket(bucket));
    }
    for i in 1..engine.layout.tables[TABLE_OPEN].count.min(4096) {
        txn.touch_u32(&engine.open_s(i).lock_count);
    }
    // The spill shows that the test is not vacuous. The log overflowed, so
    // `extend` was asked for the block and refused it. Without the bound
    // it would have taken the poisoned entry and written through it. The
    // spill is read before the commit, which puts the log back to idle.
    let spill = unsafe { (*engine.ctx_log(owner.caller.ctx, 0)).spill };
    txn.done();
    assert_ne!(spill, 0, "the log never overflowed: extend was not reached");
    let slot_cache = engine.cache(owner.caller.ctx);
    assert_eq!(
        slot_cache.cache_len[TABLE_LOG_BLOCK].load(Relaxed),
        1,
        "the poisoned block was taken"
    );
    assert_eq!(
        slot_cache.cache[TABLE_LOG_BLOCK][0].load(Relaxed) >> 32,
        0x7fff_fff0,
        "the entry changed"
    );
}

/// A segment's length word is region data as well. `Txn::put` bounds it against
/// the segment's capacity and sends an entry that does not fit to `put_ext`,
/// which calls `extend`. `extend` takes the same word as the offset at which it
/// writes the ENTRY_NEXT_BLOCK entry. A length past the capacity is corrupt
/// rather than full, so `extend` must refuse it, and the entry must spill into
/// the process instead.
///
/// The commit walks the log by the same word, so the test leaves the word
/// corrupt. `finish` clamps it the way `log_entries` clamps it for a
/// recovering peer. Without either bound this test crashes.
#[test]
fn a_segment_length_past_its_capacity_is_refused() {
    let region = env("seg-len");
    let engine = &region.engine;
    let owner = who(engine);
    let (_, stripe) = engine.file_place(&FileId { fsid: 9, ino: 1, ..FileId::default() });
    let mut txn = engine.begin(stripe, &owner.caller);
    // The log is made active, and then its length says the segment is
    // nearly 4 GiB long.
    txn.touch_u32(engine.fbucket(0));
    unsafe { (*engine.ctx_log(owner.caller.ctx, 0)).len = 0xffff_fff0 };
    // The entry cannot fit, so this goes through put_ext to extend.
    txn.touch_u32(engine.fbucket(1));
    let spill = unsafe { (*engine.ctx_log(owner.caller.ctx, 0)).spill };
    // The length stays corrupt on purpose, because the commit must clamp it
    // too.
    txn.done();
    assert_ne!(spill, 0, "the entry did not spill: extend was not reached");
}

/// The I/O check walks a file's lock list without the stripe's lock, so
/// a link out of the table is a read at `base + off + size * index`. This
/// test and the next cover the paths that operations take, as the test of
/// a listing covers the listing's walks.
#[test]
fn the_io_check_ends_at_a_lock_link_past_its_table() {
    let region = env("io-lock-chain");
    let engine = &region.engine;
    let mut owner = who(engine);
    let handle = open(engine, &mut owner, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let file = engine.open_s(engine.my_open(&owner.caller, handle)).file.load(Relaxed);
    // One lock of owner 1 makes the walk start and not stop on it.
    let lock_req = lk(handle, 1, 0, 10, LK_EXCL);
    assert_eq!(lock(engine, &mut owner, &lock_req).0, TNL_OK);
    let first = engine.file(file).locks.load(Relaxed);
    assert_ne!(first, 0, "no lock on the list");
    assert_ne!(engine.io_locks(file).load(Relaxed), 0, "the I/O check would take the fast path");
    // The same owner has no conflict with this lock, so the walk follows
    // next.
    assert_eq!(io(engine, &mut owner, handle, 1, 0, 10, false), TNL_OK);
    let saved = engine.lock_s(first).next.load(Relaxed);
    assert_eq!(saved, 0, "expected a one-entry list");
    engine.lock_s(first).next.store(FAR, Relaxed);
    assert_eq!(
        io(engine, &mut owner, handle, 1, 0, 10, false),
        TNL_OK,
        "the walk followed the bad link"
    );
    engine.lock_s(first).next.store(saved, Relaxed);
    assert_eq!(unlock(engine, &mut owner, &lock_req), TNL_OK);
    assert_eq!(close(engine, &mut owner, handle).0, TNL_OK);
}

/// `unlink_lock` is the write side of the same case. It copies the lock
/// that `prev` names into the undo log and stores through it. A link out
/// of the table is treated as the head, which is what a zero link means.
#[test]
fn an_unlock_ends_at_a_prev_link_past_its_table() {
    let region = env("unlock-prev");
    let engine = &region.engine;
    let mut owner = who(engine);
    let handle = open(engine, &mut owner, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let file = engine.open_s(engine.my_open(&owner.caller, handle)).file.load(Relaxed);
    let first_lock = lk(handle, 1, 0, 10, LK_EXCL);
    let second_lock = lk(handle, 1, 20, 30, LK_EXCL);
    assert_eq!(lock(engine, &mut owner, &first_lock).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner, &second_lock).0, TNL_OK);
    let head = engine.file(file).locks.load(Relaxed);
    let second = engine.lock_s(head).next.load(Relaxed);
    assert_ne!(second, 0, "expected two locks on the list");
    assert_eq!(engine.lock_s(second).prev.load(Relaxed), head, "prev is not the head");
    engine.lock_s(second).prev.store(FAR, Relaxed);
    assert_eq!(unlock(engine, &mut owner, &first_lock), TNL_OK, "the unlink followed the bad link");
    engine.lock_s(second).prev.store(head, Relaxed);
    assert_eq!(close(engine, &mut owner, handle).0, TNL_OK);
}
