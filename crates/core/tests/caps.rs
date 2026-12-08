// SPDX-License-Identifier: LGPL-3.0-or-later
//! S10.7 caps the number of locks and of streams that a file has.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::Caller;

fn other(engine: &SimEngine) -> Who {
    let (proc, proc_gen) = engine.proc_attach(2).expect("proc");
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    Who { caller: Caller::new(proc, proc_gen, ctx, ctx_gen), scratch: tnl_core::Scratch::new() }
}

/// A file holds no more than `file_locks` locks, whoever takes them.
#[test]
fn a_file_holds_no_more_than_its_lock_cap() {
    let region = env_cfg("q-flocks", |c| c.file_locks = 8);
    let engine = &region.engine;
    let (mut first, mut second) = (who(engine), other(engine));
    let (_, first_open) = open(engine, &mut first, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL));
    let (_, second_open) = open(engine, &mut second, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL));
    for i in 0..4 {
        assert_eq!(lock(engine, &mut first, &lk(first_open.handle, 1, i * 10, 1, 0)).0, TNL_OK);
        assert_eq!(
            lock(engine, &mut second, &lk(second_open.handle, 2, i * 10 + 5, 1, 0)).0,
            TNL_OK
        );
    }
    assert_eq!(lock(engine, &mut first, &lk(first_open.handle, 1, 100, 1, 0)).0, TNL_RESOURCES);
    let (_, second_file) = open(engine, &mut first, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(lock(engine, &mut first, &lk(second_file.handle, 1, 100, 1, 0)).0, TNL_OK);
    engine.check().unwrap();
}

/// Calls tnl_lock_test, which takes no lock and so no slot.
fn lock_test(engine: &SimEngine, who: &mut Who, req: &LockReq) -> i32 {
    let mut conflict = LockReq::default();
    engine.lock_test(&who.caller, &mut who.scratch, req, &mut conflict)
}

/// The locks that the file of `handle` counts.
fn lock_count(engine: &SimEngine, handle: u64) -> u32 {
    let file = tnl_core::opens::handle_parts(handle).1;
    engine.file(file).lock_count.load(Relaxed)
}

/// S10.7 (RFC 8881 18.12.4): an unlock that would split a POSIX lock past
/// the cap gets TNL_RESOURCES and changes nothing. So a client cannot pass
/// the cap by unlocking the middles of its locks. A trim and a whole unlock
/// still go through at the cap.
#[test]
fn an_unlock_that_would_split_past_the_cap_changes_nothing() {
    let region = env_cfg("q-split", |c| c.file_locks = 4);
    let engine = &region.engine;
    let (mut nfs, mut probe) = (who(engine), other(engine));
    let handle = open(engine, &mut nfs, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let probe_handle = open(engine, &mut probe, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut nfs, &lk(handle, 1, 0, 1000, LK_POSIX | LK_EXCL)).0, TNL_OK);
    let mut seen = Vec::new();
    for i in 0..12 {
        let status = unlock(engine, &mut nfs, &lk(handle, 1, 100 + i * 50, 10, LK_POSIX));
        seen.push((status, lock_count(engine, handle)));
    }
    let mut expected = vec![(TNL_OK, 2), (TNL_OK, 3), (TNL_OK, 4)];
    expected.resize(12, (TNL_RESOURCES, 4));
    assert_eq!(seen, expected);
    // The refused unlocks left their bytes locked.
    let test = lk(probe_handle, 2, 255, 1, LK_POSIX);
    assert_eq!(lock_test(engine, &mut probe, &test), TNL_LOCK_CONFLICT);
    assert_eq!(unlock(engine, &mut nfs, &lk(handle, 1, 0, 50, LK_POSIX)), TNL_OK);
    assert_eq!(lock_count(engine, handle), 4);
    assert_eq!(unlock(engine, &mut nfs, &lk(handle, 1, 0, u64::MAX, LK_POSIX)), TNL_OK);
    assert_eq!(lock_count(engine, handle), 0);
    engine.check().unwrap();
}

/// S7.5, S10.4, S10.7: a trim leaves one piece of a lock in the lock's own
/// slot, so it goes through with the lock table full. A split needs a slot,
/// and then gets -ENOSPC and changes nothing.
#[test]
fn a_trim_goes_through_with_the_lock_table_full() {
    let region = env("q-trim-full");
    let engine = &region.engine;
    let (mut nfs, mut probe) = (who(engine), other(engine));
    let handle = open(engine, &mut nfs, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let probe_handle = open(engine, &mut probe, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut nfs, &lk(handle, 1, 0, 1000, LK_POSIX | LK_EXCL)).0, TNL_OK);
    // The test fills the table by emptying the caller's cache of lock slots
    // and taking every slot past the high-water mark.
    let cache_len = &engine.cache(nfs.caller.ctx).cache_len[TABLE_LOCK];
    let cached = cache_len.swap(0, Relaxed);
    let (count, table) = (engine.layout.tables[TABLE_LOCK].count, &engine.hdr().tables[TABLE_LOCK]);
    let base = table.high_water.load(Relaxed);
    for slot in base..count {
        engine.slot_hdr(TABLE_LOCK, slot).state.store(SLOT_USED, Relaxed);
    }
    table.high_water.store(count, Relaxed);
    assert_eq!(unlock(engine, &mut nfs, &lk(handle, 1, 0, 100, LK_POSIX)), TNL_OK);
    assert_eq!(unlock(engine, &mut nfs, &lk(handle, 1, 900, u64::MAX, LK_POSIX)), TNL_OK);
    assert_eq!(unlock(engine, &mut nfs, &lk(handle, 1, 500, 10, LK_POSIX)), -libc::ENOSPC);
    assert_eq!(lock_count(engine, handle), 1);
    let test = |off: u64| lk(probe_handle, 2, off, 1, LK_POSIX);
    assert_eq!(lock_test(engine, &mut probe, &test(50)), TNL_OK, "the trim left byte 50 locked");
    assert_eq!(lock_test(engine, &mut probe, &test(950)), TNL_OK, "the trim left byte 950");
    assert_eq!(lock_test(engine, &mut probe, &test(505)), TNL_LOCK_CONFLICT);
    for slot in base..count {
        engine.slot_hdr(TABLE_LOCK, slot).state.store(SLOT_FREE, Relaxed);
    }
    table.high_water.store(base, Relaxed);
    cache_len.store(cached, Relaxed);
    engine.check().unwrap();
}

/// S10.7: a POSIX lock that splits a lock of its owner in another mode adds
/// two locks. Past the cap it gets TNL_RESOURCES and changes nothing. One
/// that ends at the cap goes through.
#[test]
fn a_lock_that_would_split_past_the_cap_changes_nothing() {
    let region = env_cfg("q-lock-split", |c| c.file_locks = 8);
    let engine = &region.engine;
    let (mut nfs, mut probe) = (who(engine), other(engine));
    let handle = open(engine, &mut nfs, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let probe_handle = open(engine, &mut probe, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    for i in 0..6 {
        assert_eq!(lock(engine, &mut probe, &lk(probe_handle, 2, 2000 + i * 10, 1, 0)).0, TNL_OK);
    }
    assert_eq!(lock(engine, &mut nfs, &lk(handle, 1, 0, 100, LK_POSIX)).0, TNL_OK);
    let split = lk(handle, 1, 40, 10, LK_POSIX | LK_EXCL);
    assert_eq!(lock(engine, &mut nfs, &split).0, TNL_RESOURCES);
    assert_eq!(lock_count(engine, handle), 7);
    let mut conflict = LockReq::default();
    let probe_req = lk(probe_handle, 3, 45, 1, LK_POSIX | LK_EXCL);
    let status = engine.lock_test(&probe.caller, &mut probe.scratch, &probe_req, &mut conflict);
    assert_eq!((status, conflict.off, conflict.len), (TNL_LOCK_CONFLICT, 0, 100));
    let trim = lk(handle, 1, 0, 50, LK_POSIX | LK_EXCL);
    assert_eq!(lock(engine, &mut nfs, &trim).0, TNL_OK);
    assert_eq!(lock_count(engine, handle), 8);
    engine.check().unwrap();
}

/// A file has no more than `file_streams` streams with state. A stream that
/// already has state still opens, and so does the file itself.
#[test]
fn a_file_has_no_more_than_its_stream_cap() {
    let region = env_cfg("q-streams", |c| c.file_streams = 3);
    let engine = &region.engine;
    let mut caller = who(engine);
    let req = |stream: u64| {
        let mut req = oreq(1, TNL_READ, SHARE_ALL);
        req.file.stream = stream;
        req
    };
    for number in 1..=3 {
        assert_eq!(open(engine, &mut caller, &req(number)).0, TNL_OK);
    }
    assert_eq!(open(engine, &mut caller, &req(4)).0, TNL_RESOURCES);
    assert_eq!(open(engine, &mut caller, &req(2)).0, TNL_OK);
    assert_eq!(open(engine, &mut caller, &req(0)).0, TNL_OK);
    let mut other_file = req(4);
    other_file.file.ino = 2;
    assert_eq!(open(engine, &mut caller, &other_file).0, TNL_OK);
    engine.check().unwrap();
}

/// S10.7, S6.3: an orphan that expired is no state, so the streams that
/// only such orphans held leave room under the stream cap. Expiry applies
/// before the count, as for any use of the file.
#[test]
fn expired_orphans_leave_room_under_the_stream_cap() {
    let region = env_cfg("q-streams-expired", |c| c.file_streams = 2);
    let engine = &region.engine;
    let (mut owner, mut caller) = (other(engine), who(engine));
    let req = |stream: u64| {
        let mut req = oreq(1, TNL_READ, SHARE_ALL);
        req.file.stream = stream;
        req
    };
    for stream in 1..=2 {
        let mut persistent = durable(req(stream), stream);
        persistent.flags |= OPEN_PERSIST;
        persistent.durable_ms = 10;
        assert_eq!(open(engine, &mut owner, &persistent).0, TNL_OK);
    }
    engine.reap_owner(&caller.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    assert_eq!(open(engine, &mut caller, &req(3)).0, TNL_RESOURCES, "a live orphan's stream");
    advance(engine, 100);
    assert_eq!(open(engine, &mut caller, &req(3)).0, TNL_OK);
    // A delegation that outlived its open is state (S2.2, S4.8), so its
    // stream still counts.
    let mut delegated = rreq(1, TNL_READ, SHARE_ALL, 7, CACHE_READ);
    delegated.file.stream = 4;
    let handle = open(engine, &mut caller, &delegated).1.handle;
    assert_eq!(close(engine, &mut caller, handle).0, TNL_OK);
    assert_eq!(open(engine, &mut caller, &req(5)).0, TNL_RESOURCES);
    engine.check().unwrap();
}
