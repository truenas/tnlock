// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests damage the region as a bug or a stray write could, each on
//! the code path where the damage matters. A slot must leave the context's
//! cache only at the generation its free named. A grant index outside its
//! table reads as no grant. A file chain that loops ends the sweep.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::layout::*;

/// Two frees of one slot in one transaction cache it twice. The take
/// must refuse the stale entry, or two owners get the same slot. No
/// corruption is needed for this one.
#[test]
fn a_slot_freed_twice_is_not_handed_out_twice() {
    let region = env("hard-dupfree");
    let engine = &region.engine;
    let caller = who(engine);
    let slot = {
        let mut txn = engine.begin(0, &caller.caller);
        let slot = txn.alloc(TABLE_WAITER);
        assert_ne!(slot, 0, "no waiter slot");
        txn.free(TABLE_WAITER, slot);
        txn.free(TABLE_WAITER, slot);
        txn.done();
        slot
    };
    let mut txn = engine.begin(0, &caller.caller);
    let first = txn.alloc(TABLE_WAITER);
    let second = txn.alloc(TABLE_WAITER);
    txn.done();
    assert_ne!(first, second, "one slot handed to two owners (slot {} freed twice)", slot);
}

/// An open whose `grant` word names no slot of the grant table reads as an
/// open without a grant. The conflicting open decides, and nothing outside
/// the region is read.
#[test]
fn an_open_whose_grant_word_is_out_of_the_table_has_no_grant() {
    let region = env("hard-grant");
    let engine = &region.engine;
    let mut caller = who(engine);
    let mut req = oreq(1, TNL_READ | TNL_WRITE, 0);
    req.client = Key { hi: 7, lo: 0 };
    req.lease = Key { hi: 7, lo: 1 };
    req.want = CACHE_READ;
    let handle = open(engine, &mut caller, &req).1.handle;
    assert_ne!(handle, 0);
    let open_index = engine.my_open(&caller.caller, handle);
    let grant = engine.open_s(open_index).grant.load(Relaxed);
    assert_ne!(grant, 0, "the open took no grant");
    engine.open_s(open_index).grant.store(u32::MAX - 1, Relaxed);
    // S3.2: an open that shares nothing still conflicts. Its grant reads
    // as none, and no grant holds handle caching (S3.4 step 4), so the
    // answer is a sharing violation rather than a break or a fault.
    let mut other_caller = who(engine);
    let mut other_req = oreq(1, TNL_READ, SHARE_ALL);
    other_req.client = Key { hi: 8, lo: 0 };
    assert_eq!(open(engine, &mut other_caller, &other_req).0, TNL_SHARING_VIOLATION);
    // With its grant word put back, the open itself still closes.
    engine.open_s(open_index).grant.store(grant, Relaxed);
    assert_eq!(close(engine, &mut caller, handle).0, TNL_OK);
}

/// An upgrade reads the open's grant word to raise the delegation (S4.4).
/// A word past the grant table reads as no grant there too. The first
/// index past the table is still inside the region, so a missing bound
/// shows as a write there rather than as a fault.
#[test]
fn an_upgrade_reads_a_grant_word_past_the_table_as_no_grant() {
    // OPEN4args share_access bits (RFC 8881 18.16).
    const NFS_READ: u32 = 1;
    const NFS_WRITE: u32 = 2;
    const WANT_READ_DELEG: u32 = 0x0100;
    let region = env("hard-upgrade");
    let engine = &region.engine;
    let mut caller = who(engine);
    let req = OpenReq {
        file: fid(1),
        client: keys(1).0,
        ..OpenReq::nfs4(Nfs4Open { share_access: NFS_READ | WANT_READ_DELEG, share_deny: 0 })
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    let (status, res) = open(engine, &mut caller, &args);
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ));
    let open_index = engine.my_open(&caller.caller, res.handle);
    let grant = engine.open_s(open_index).grant.load(Relaxed);
    let table = engine.layout.tables[TABLE_GRANT];
    let past_table = unsafe {
        engine.region.base.add(table.offset as usize + table.size as usize * table.count as usize)
    };
    let read_past =
        || unsafe { std::slice::from_raw_parts(past_table, table.size as usize) }.to_vec();
    let before = read_past();
    engine.open_s(open_index).grant.store(table.count, Relaxed);
    let mut upgraded = OpenRes::default();
    let status = engine.open_upgrade(
        &caller.caller,
        &mut caller.scratch,
        res.handle,
        0,
        NFS_WRITE,
        0,
        &mut upgraded,
    );
    assert_eq!(status, TNL_OK);
    assert_eq!(read_past(), before, "the upgrade wrote past the grant table");
    assert_eq!(
        (upgraded.granted, upgraded.epoch),
        (0, 0),
        "the upgrade read a grant past the table"
    );
    engine.open_s(open_index).grant.store(grant, Relaxed);
    assert_eq!(close(engine, &mut caller, res.handle).0, TNL_OK);
    engine.check().unwrap();
}

/// The sweep's expiry walks the file buckets of each stripe whose earliest
/// deadline has passed. A `next` that names its own slot must end that walk,
/// because the walk holds the stripe's lock inside a call of any process.
#[test]
fn a_file_chain_that_loops_ends_the_sweep() {
    let region = env("hard-expire");
    let engine = &region.engine;
    let mut caller = who(engine);
    // The open stays so that the file keeps its state and its bucket holds
    // it. A closed file is dropped, and the walk would not meet it.
    let handle = open(engine, &mut caller, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    let open_index = engine.my_open(&caller.caller, handle);
    let file = engine.open_s(open_index).file.load(Relaxed);
    let stripe = engine.file_stripe(file);
    assert_eq!(
        engine.fbucket(engine.file(file).bucket.load(Relaxed)).load(Relaxed),
        file,
        "not the bucket head"
    );
    engine.file(file).next.store(file, Relaxed);
    engine.file(file).deadline.store(1, Relaxed);
    engine.exp(stripe).store(1, Relaxed);
    engine.expire(&caller.caller);
    assert_eq!(close(engine, &mut caller, handle).0, TNL_OK);
}

/// A handle's call finds its stripe from the file slot's bucket without a
/// lock. A scribbled bucket must still name a stripe of the table, so that
/// at worst the call locks a wrong stripe and never memory past the
/// stripes.
#[test]
fn a_scribbled_file_bucket_names_a_stripe_in_the_table() {
    let region = env("hard-bucket");
    let engine = &region.engine;
    let mut caller = who(engine);
    let handle = open(engine, &mut caller, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut caller, &lk(handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    let file = tnl_core::opens::handle_parts(handle).1;
    let file_slot = engine.file(file);
    let bucket = file_slot.bucket.load(Relaxed);
    file_slot.bucket.store(u32::MAX, Relaxed);
    assert!(engine.handle_stripe(handle).unwrap() < engine.nstripes());
    // The I/O check takes its slow path, since the file has a lock.
    let _ = io(engine, &mut caller, handle, 2, 0, 10, false);
    file_slot.bucket.store(bucket, Relaxed);
    assert_eq!(close(engine, &mut caller, handle).0, TNL_OK);
    engine.check().unwrap();
}
