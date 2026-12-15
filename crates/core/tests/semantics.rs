// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check the rules of SPEC.md on the engine itself, with
//! several owners in one process whose liveness the test sets.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::layout::{SLOT_FREE, SLOT_USED, TABLE_BLOB};
use tnl_core::opens::handle_parts;

/// S3.1 to S3.3 (MS-FSA 2.1.5.1.2.2): an open that shares nothing refuses
/// other data opens, even its own owner's, while an attribute open still
/// gets a handle. A right outside TNL_ACC_VALID is refused.
#[test]
fn share_modes_and_attribute_opens() {
    let region = env("share");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    let (status, res_a) = open(&region.engine, &mut owner_a, &oreq(1, TNL_WRITE, 0));
    assert_eq!(status, TNL_OK);
    assert_eq!(
        open(&region.engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL)).0,
        TNL_SHARING_VIOLATION
    );
    assert_eq!(
        open(&region.engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL)).0,
        TNL_SHARING_VIOLATION
    );
    // S3.3: an attribute open is recorded and gets a handle.
    let (status, res_b) = open(&region.engine, &mut owner_b, &oreq(1, 0, 0));
    assert_eq!(status, TNL_OK);
    assert_ne!(res_b.handle, 0);
    assert_eq!(info(&region.engine, &mut owner_b, 1).unwrap().opens, 2);
    assert_eq!(close(&region.engine, &mut owner_a, res_a.handle).0, TNL_OK);
    assert_eq!(info(&region.engine, &mut owner_b, 1).unwrap().opens, 1);
    assert_eq!(close(&region.engine, &mut owner_b, res_b.handle).0, TNL_OK);
    assert!(info(&region.engine, &mut owner_b, 1).is_none());
    assert_eq!(close(&region.engine, &mut owner_b, 0).0, TNL_NOT_FOUND);
    // S3.1: a right outside TNL_ACC_VALID is refused, though READ_EA, which
    // is 8, is valid.
    assert_eq!(open(&region.engine, &mut owner_b, &oreq(2, 0x200, 0)).0, TNL_INVALID);
    region.engine.check().unwrap();
}

/// S3.5, S5.3 (MS-FSA 2.1.5.5 phases 1 and 3, 2.1.1.4): once a
/// delete-on-close open closes, the file is delete pending and refuses new
/// opens. The last close hands the delete over with the setter's cookie,
/// and only that closer's finish with that cookie ends it. A delete-on-close
/// open without delete access is refused.
#[test]
fn delete_pending_and_close() {
    let region = env("delete");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    let mut req_a = oreq(3, TNL_READ | TNL_DELETE, SHARE_ALL);
    req_a.flags = OPEN_DELETE_ON_CLOSE;
    req_a.cookie = 42;
    let (_, res_a) = open(&region.engine, &mut owner_a, &req_a);
    let (_, res_b) = open(&region.engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL));
    let (status, closed) = close(&region.engine, &mut owner_a, res_a.handle);
    assert_eq!((status, closed.flags), (TNL_OK, 0));
    assert_eq!(open(&region.engine, &mut owner_a, &oreq(3, 0, 0)).0, TNL_DELETE_PENDING);
    let (_, closed) = close(&region.engine, &mut owner_b, res_b.handle);
    assert_eq!((closed.flags, closed.delete_cookie), (CLOSE_DELETE, 42));
    // Until the closer's finish, after its unlink, no open reaches the
    // file, whose name is going (MS-FSA 2.1.5.5).
    assert_eq!(
        open(&region.engine, &mut owner_a, &oreq(3, TNL_READ, SHARE_ALL)).0,
        TNL_DELETE_PENDING
    );
    assert_eq!(
        finish(&region.engine, &mut owner_a, 3, 42),
        TNL_NOT_FOUND,
        "another process's delete"
    );
    assert_eq!(finish(&region.engine, &mut owner_b, 3, 41), TNL_NOT_FOUND, "another cookie");
    assert_eq!(finish(&region.engine, &mut owner_b, 3, 42), TNL_OK);
    assert!(info(&region.engine, &mut owner_a, 3).is_none());
    let mut req = oreq(4, TNL_READ, SHARE_ALL);
    req.flags = OPEN_DELETE_ON_CLOSE;
    assert_eq!(open(&region.engine, &mut owner_a, &req).0, TNL_ACCESS_DENIED);
    region.engine.check().unwrap();
}

/// S4.3 to S4.5 (MS-FSA 2.1.4.12, MS-SMB2 3.3.5.22.2): another key's open
/// breaks a lease with write caching to read and handle caching and waits
/// for the ack. An ack above the break's target is refused, and the right
/// ack wakes the waiter with a retry.
#[test]
fn lease_break_and_ack() {
    let region = env("break");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    let (_, res_a) =
        open(&region.engine, &mut owner_a, &lreq(5, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!((res_a.granted, res_a.epoch), (CACHE_ALL, 1));
    let (status, res_b) =
        open(&region.engine, &mut owner_b, &lreq(5, TNL_READ, SHARE_ALL, 2, CACHE_READ));
    assert_eq!(status, TNL_BREAK_PENDING);
    let received = events(&region.engine, &owner_a);
    assert_eq!(received.len(), 1);
    assert_eq!(
        (received[0].type_, received[0].from, received[0].to, received[0].epoch, received[0].flags),
        (EV_BREAK, CACHE_ALL, CACHE_READ_HANDLE, 2, EVF_ACK)
    );
    let file_id = FileId { fsid: 9, ino: 5, ..FileId::default() };
    let (client, lease) = (Key { hi: 1, lo: 0 }, Key { hi: 1, lo: 1 });
    assert_eq!(
        region.engine.break_ack(
            &owner_a.caller,
            &mut owner_a.scratch,
            &file_id,
            KIND_SMB2,
            &client,
            &lease,
            CACHE_ALL
        ),
        TNL_INVALID
    );
    assert_eq!(
        region.engine.break_ack(
            &owner_a.caller,
            &mut owner_a.scratch,
            &file_id,
            KIND_SMB2,
            &client,
            &lease,
            CACHE_READ_HANDLE
        ),
        TNL_OK
    );
    let received = events(&region.engine, &owner_b);
    assert_eq!((received[0].type_, received[0].token), (EV_RETRY, res_b.token));
    let (status, res_b) =
        open(&region.engine, &mut owner_b, &lreq(5, TNL_READ, SHARE_ALL, 2, CACHE_READ));
    assert_eq!((status, res_b.granted), (TNL_OK, CACHE_READ));
    // The key never breaks its own grant. Other keys keep it from getting
    // write caching (S4.1, S4.4).
    let (status, reopened) =
        open(&region.engine, &mut owner_a, &lreq(5, TNL_READ, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!((status, reopened.granted, reopened.epoch), (TNL_OK, CACHE_READ_HANDLE, 2));
    region.engine.check().unwrap();
}

/// S4.6, S4.3 (MS-SMB2 3.3.6.5, RFC 8881 18.16.4): a break that is never
/// acked times out, and the waiter then gets its open. A read open leaves a
/// recall grant alone, and a write open recalls it.
#[test]
fn break_timeout_and_recall() {
    let region = env("timeout");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    open(&region.engine, &mut owner_a, &lreq(6, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(
        open(&region.engine, &mut owner_b, &lreq(6, TNL_READ, SHARE_ALL, 2, CACHE_READ)).0,
        TNL_BREAK_PENDING
    );
    advance(&region.engine, 260);
    assert_eq!(
        open(&region.engine, &mut owner_b, &lreq(6, TNL_READ, SHARE_ALL, 2, CACHE_READ)).0,
        TNL_OK
    );
    // A write open recalls a recall grant.
    let mut req = lreq(7, TNL_READ, SHARE_ALL, 3, CACHE_READ);
    req.flags = OPEN_RECALL;
    open(&region.engine, &mut owner_a, &req);
    assert_eq!(open(&region.engine, &mut owner_b, &oreq(7, TNL_READ, SHARE_ALL)).0, TNL_OK);
    assert_eq!(
        open(&region.engine, &mut owner_b, &oreq(7, TNL_READ | TNL_WRITE, SHARE_ALL)).0,
        TNL_BREAK_PENDING
    );
    let received = events(&region.engine, &owner_a);
    assert_eq!((received.last().unwrap().to, received.last().unwrap().flags), (0, EVF_ACK));
    region.engine.check().unwrap();
}

/// S6.1, S6.2, S6.4 (MS-SMB2 3.3.7.1, 3.3.5.9.7): a client's durable
/// cookie names one open. When the owner ends, a durable open with handle
/// caching becomes an orphan, and a reconnect gets back its grant, epoch
/// and blob. After the reconnected open closes, the cookie finds nothing.
#[test]
fn durable_orphan_and_reconnect() {
    let region = env("durable");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    let mut req = lreq(8, TNL_READ | TNL_WRITE, TNL_READ, 1, CACHE_ALL);
    req.flags = OPEN_DURABLE;
    req.cookie = 77;
    let mut res = OpenRes::default();
    assert_eq!(
        region.engine.open(&owner_a.caller, &mut owner_a.scratch, &req, b"blob-data", &mut res),
        TNL_OK
    );
    let mut req_b = oreq(9, TNL_READ, SHARE_ALL);
    req_b.client = req.client;
    req_b.flags = OPEN_DURABLE;
    req_b.cookie = 77;
    assert_eq!(open(&region.engine, &mut owner_b, &req_b).0, TNL_EXISTS);
    // The owner ends. With handle caching in its grant, the open becomes
    // an orphan (S6.2).
    region.engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    let file_info = info(&region.engine, &mut owner_b, 8).unwrap();
    assert_eq!((file_info.opens, file_info.orphans, file_info.grants), (1, 1, 1));
    let mut buf = [0u8; 64];
    let mut reconnected = ReconnectRes { blob_len: 64, ..Default::default() };
    let status = region.engine.reconnect(
        &owner_b.caller,
        &mut owner_b.scratch,
        KIND_SMB2,
        &req.client,
        77,
        None,
        &mut reconnected,
        Some(&mut buf),
        None,
    );
    assert_eq!(
        (status, reconnected.granted, reconnected.epoch, reconnected.blob_len),
        (TNL_OK, CACHE_ALL, 1, 9)
    );
    assert_eq!(&buf[..9], b"blob-data");
    assert_eq!(close(&region.engine, &mut owner_b, reconnected.handle).0, TNL_OK);
    assert_eq!(
        region.engine.reconnect(
            &owner_b.caller,
            &mut owner_b.scratch,
            KIND_SMB2,
            &req.client,
            77,
            None,
            &mut reconnected,
            None,
            None
        ),
        TNL_NOT_FOUND
    );
    region.engine.check().unwrap();
}

/// S6.4, S6.5: a reconnect may give the open new owner data, and its result
/// still gives the orphan's. The orphan that the next end of its owner
/// leaves keeps the new owner data, and a reconnect without any keeps it.
/// Owner data past its maximum is refused, and so is owner data that needs a
/// blob slot when the table is full. Both leave the orphan. An open left
/// with neither a blob nor owner data gives up its slot.
#[test]
fn a_reconnect_replaces_the_owner_data() {
    let region = env("owner-data");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (mut owner_c, mut owner_d) = (who(engine), who(engine));
    let mut req = oreq(12, TNL_READ, SHARE_ALL);
    req.client = keys(4).0;
    req.flags = OPEN_DURABLE | OPEN_PERSIST;
    req.cookie = 66;
    assert_eq!(open(engine, &mut owner_a, &req).0, TNL_OK);
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    let new: &[u8] = b"slot 1 seq 5";
    let mut res = ReconnectRes::default();
    let too_long = [7u8; OWNER_DATA_MAX + 1];
    assert_eq!(
        engine.reconnect(
            &owner_b.caller,
            &mut owner_b.scratch,
            KIND_SMB2,
            &req.client,
            66,
            Some(&too_long),
            &mut res,
            None,
            None
        ),
        TNL_INVALID
    );
    // The orphan has no blob slot, and the blob table is full.
    let blob_cache = &engine.cache(owner_b.caller.ctx).cache_len[TABLE_BLOB];
    let cached = blob_cache.swap(0, Relaxed);
    let (count, table) = (engine.layout.tables[TABLE_BLOB].count, &engine.hdr().tables[TABLE_BLOB]);
    let base = table.high_water.load(Relaxed);
    for slot in base..count {
        engine.slot_hdr(TABLE_BLOB, slot).state.store(SLOT_USED, Relaxed);
    }
    table.high_water.store(count, Relaxed);
    assert_eq!(
        engine.reconnect(
            &owner_b.caller,
            &mut owner_b.scratch,
            KIND_SMB2,
            &req.client,
            66,
            Some(new),
            &mut res,
            None,
            None
        ),
        -libc::ENOSPC
    );
    for slot in base..count {
        engine.slot_hdr(TABLE_BLOB, slot).state.store(SLOT_FREE, Relaxed);
    }
    table.high_water.store(base, Relaxed);
    blob_cache.store(cached, Relaxed);
    assert_eq!(
        engine.reconnect(
            &owner_b.caller,
            &mut owner_b.scratch,
            KIND_SMB2,
            &req.client,
            66,
            Some(new),
            &mut res,
            None,
            None
        ),
        TNL_OK
    );
    assert_eq!(res.owner_len, 0, "the orphan had no owner data");
    // owner_b ends, and owner_c reconnects without new owner data.
    engine.reap_owner(&owner_c.caller, owner_b.caller.proc_, owner_b.caller.proc_gen, true);
    let mut owner_data = [0u8; OWNER_DATA_MAX];
    let mut res = ReconnectRes { owner_len: OWNER_DATA_MAX as u32, ..ReconnectRes::default() };
    assert_eq!(
        engine.reconnect(
            &owner_c.caller,
            &mut owner_c.scratch,
            KIND_SMB2,
            &req.client,
            66,
            None,
            &mut res,
            None,
            Some(&mut owner_data)
        ),
        TNL_OK
    );
    assert_eq!(&owner_data[..res.owner_len as usize], new);
    // owner_c ends, and the orphan still has the owner data. Empty owner
    // data clears it, and the open gives up its slot.
    engine.reap_owner(&owner_d.caller, owner_c.caller.proc_, owner_c.caller.proc_gen, true);
    owner_data.fill(0);
    let mut res = ReconnectRes { owner_len: OWNER_DATA_MAX as u32, ..ReconnectRes::default() };
    assert_eq!(
        engine.reconnect(
            &owner_d.caller,
            &mut owner_d.scratch,
            KIND_SMB2,
            &req.client,
            66,
            Some(&[]),
            &mut res,
            None,
            Some(&mut owner_data)
        ),
        TNL_OK
    );
    assert_eq!(&owner_data[..res.owner_len as usize], new);
    let open_index = handle_parts(res.handle).0;
    assert_eq!(engine.open_s(open_index).blob.load(Relaxed), 0, "the open kept its blob slot");
    assert_eq!(close(engine, &mut owner_d, res.handle).0, TNL_OK);
    engine.check().unwrap();
}

/// S3.4 step 3, S6.3 (MS-SMB2 3.3.4.7): an open that conflicts with an
/// orphan purges the orphan and goes through.
#[test]
fn orphan_purged_by_conflict() {
    let region = env("purge");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    // A durable open whose grant holds handle caching becomes an orphan
    // (S6.2).
    let mut req = lreq(10, TNL_WRITE, 0, 5, CACHE_READ_HANDLE);
    req.flags = OPEN_DURABLE;
    req.cookie = 1;
    assert_eq!(open(&region.engine, &mut owner_a, &req).1.granted, CACHE_READ_HANDLE);
    region.engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(info(&region.engine, &mut owner_b, 10).unwrap().orphans, 1);
    assert_eq!(open(&region.engine, &mut owner_b, &oreq(10, TNL_READ, SHARE_ALL)).0, TNL_OK);
    assert_eq!(info(&region.engine, &mut owner_b, 10).unwrap().orphans, 0);
    region.engine.check().unwrap();
}

/// S7.2 to S7.8, S7.10 (MS-FSA 2.1.4.10, RFC 8881 9.3, 18.12.4): a Windows
/// lock conflicts with other owners' locks and I/O, and a waiting lock gets
/// a retry when the range frees. POSIX locks split and merge. A range that
/// wraps past the largest offset is refused, and a close drops the handle's
/// locks.
#[test]
fn windows_and_posix_locks() {
    let region = env("locks");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    let (_, res_a) = open(&region.engine, &mut owner_a, &oreq(11, TNL_READ | TNL_WRITE, SHARE_ALL));
    let (_, res_b) = open(&region.engine, &mut owner_b, &oreq(11, TNL_READ | TNL_WRITE, SHARE_ALL));
    let (handle_a, handle_b) = (res_a.handle, res_b.handle);
    let mut token = 0;
    let engine = &region.engine;
    assert_eq!(
        engine.lock(
            &owner_a.caller,
            &mut owner_a.scratch,
            &lk(handle_a, handle_a, 0, 10, LK_EXCL),
            false,
            &mut token,
            &mut LockReq::default()
        ),
        TNL_OK
    );
    assert_eq!(
        engine.lock(
            &owner_b.caller,
            &mut owner_b.scratch,
            &lk(handle_b, handle_b, 5, 1, 0),
            false,
            &mut token,
            &mut LockReq::default()
        ),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(
        engine.io_check(&owner_b.caller, &mut owner_b.scratch, handle_b, handle_b, 5, 1, false),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(
        engine.io_check(&owner_a.caller, &mut owner_a.scratch, handle_a, handle_a, 5, 1, true),
        TNL_OK
    );
    assert_eq!(
        engine.lock(
            &owner_a.caller,
            &mut owner_a.scratch,
            &lk(handle_a, handle_a, 0, 10, LK_EXCL),
            false,
            &mut token,
            &mut LockReq::default()
        ),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(
        engine.lock(
            &owner_b.caller,
            &mut owner_b.scratch,
            &lk(handle_b, handle_b, 0, 10, LK_EXCL | LK_WAIT),
            true,
            &mut token,
            &mut LockReq::default()
        ),
        TNL_BREAK_PENDING
    );
    assert_eq!(
        engine.unlock(&owner_a.caller, &mut owner_a.scratch, &lk(handle_a, handle_a, 0, 10, 0)),
        TNL_OK
    );
    let received = events(engine, &owner_b);
    assert_eq!((received[0].type_, received[0].token), (EV_RETRY, token));
    assert_eq!(
        engine.unlock(&owner_a.caller, &mut owner_a.scratch, &lk(handle_a, handle_a, 0, 10, 0)),
        TNL_NOT_LOCKED
    );
    // POSIX locks split and merge (S7.5).
    let posix = LK_POSIX;
    assert_eq!(
        engine.lock(
            &owner_a.caller,
            &mut owner_a.scratch,
            &lk(handle_a, 7, 0, 100, LK_EXCL | posix),
            false,
            &mut token,
            &mut LockReq::default()
        ),
        TNL_OK
    );
    assert_eq!(
        engine.lock(
            &owner_a.caller,
            &mut owner_a.scratch,
            &lk(handle_a, 7, 40, 20, posix),
            false,
            &mut token,
            &mut LockReq::default()
        ),
        TNL_OK
    );
    assert_eq!(
        engine.unlock(&owner_a.caller, &mut owner_a.scratch, &lk(handle_a, 7, 0, 50, posix)),
        TNL_OK
    );
    assert_eq!(info(engine, &mut owner_a, 11).unwrap().locks, 2);
    assert_eq!(
        engine.lock(
            &owner_a.caller,
            &mut owner_a.scratch,
            &lk(handle_a, 7, 50, 10, LK_EXCL | posix),
            false,
            &mut token,
            &mut LockReq::default()
        ),
        TNL_OK
    );
    assert_eq!(info(engine, &mut owner_a, 11).unwrap().locks, 1);
    let mut conflict = LockReq::default();
    assert_eq!(
        engine.lock_test(
            &owner_b.caller,
            &mut owner_b.scratch,
            &lk(handle_b, 8, 99, 1, posix),
            &mut conflict
        ),
        TNL_LOCK_CONFLICT
    );
    assert_eq!((conflict.off, conflict.len), (50, 50));
    assert_eq!(
        engine.lock(
            &owner_a.caller,
            &mut owner_a.scratch,
            &lk(handle_a, 7, u64::MAX - 5, 10, 0),
            false,
            &mut token,
            &mut LockReq::default()
        ),
        TNL_RANGE
    );
    // A close takes the handle's locks (S7.10).
    assert_eq!(close(engine, &mut owner_a, handle_a).0, TNL_OK);
    assert_eq!(info(engine, &mut owner_b, 11).unwrap().locks, 0);
    region.engine.check().unwrap();
}

/// S8.1 to S8.4, S1.5: records are put, read and deleted, and a buffer too
/// small gets TNL_TOO_BIG with the length needed. An owner's end removes
/// its owned records and keeps the others.
#[test]
fn records_and_owned_records() {
    let region = env("records");
    let (mut owner_a, owner_b) = (who(&region.engine), who(&region.engine));
    let engine = &region.engine;
    let (plain_key, owned_key) = (Key { hi: 1, lo: 2 }, Key { hi: 3, lo: 4 });
    assert_eq!(engine.rec_put(&owner_a.caller, 1, &plain_key, b"abc", 0), TNL_OK);
    assert_eq!(engine.rec_put(&owner_a.caller, 1, &plain_key, b"x", REC_CREATE), TNL_EXISTS);
    let big = vec![7u8; REC_MAX];
    assert_eq!(engine.rec_put(&owner_a.caller, 1, &owned_key, &big, REC_OWNED), TNL_OK);
    let mut buf = vec![0u8; REC_MAX];
    let mut len = 0u32;
    assert_eq!(
        engine.rec_get(&owner_b.caller, 1, &owned_key, &mut buf[..10], &mut len),
        TNL_TOO_BIG
    );
    assert_eq!(len as usize, REC_MAX);
    assert_eq!(engine.rec_get(&owner_b.caller, 1, &owned_key, &mut buf, &mut len), TNL_OK);
    assert_eq!(buf, big);
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(engine.rec_get(&owner_b.caller, 1, &owned_key, &mut buf, &mut len), TNL_NOT_FOUND);
    assert_eq!(engine.rec_get(&owner_b.caller, 1, &plain_key, &mut buf, &mut len), TNL_OK);
    assert_eq!(engine.rec_del(&owner_b.caller, 1, &plain_key), TNL_OK);
    assert_eq!(engine.rec_del(&owner_b.caller, 1, &plain_key), TNL_NOT_FOUND);
    let _ = &mut owner_a;
    region.engine.check().unwrap();
}

/// S4.4, S2.2: many owners open and close read leases on one file in
/// rounds, and the file's state goes with the last close.
#[test]
fn many_opens_one_file() {
    let region = env("many");
    let mut owners: Vec<Who> = (0..8).map(|_| who(&region.engine)).collect();
    let mut handles = Vec::new();
    for round in 0..50u64 {
        for (i, owner) in owners.iter_mut().enumerate() {
            let (status, res) = open(
                &region.engine,
                owner,
                &lreq(12, TNL_READ, SHARE_ALL, i as u64 + 1, CACHE_READ),
            );
            assert_eq!(status, TNL_OK, "round {}", round);
            handles.push((i, res.handle));
        }
        if round % 3 == 0 {
            region.engine.check().unwrap();
        }
        for (i, handle) in handles.drain(..).rev() {
            assert_eq!(close(&region.engine, &mut owners[i], handle).0, TNL_OK);
        }
    }
    assert!(info(&region.engine, &mut owners[0], 12).is_none());
    region.engine.check().unwrap();
}

/// S9.3, S9.4: hundreds of breaks reach one context, and the retry of every
/// waiter reaches the other.
#[test]
fn many_events_reach_one_context() {
    let region = env("burst");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    let count = 300u64;
    for i in 0..count {
        assert_eq!(
            open(
                &region.engine,
                &mut owner_a,
                &lreq(1000 + i, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL)
            )
            .0,
            TNL_OK
        );
    }
    let mut tokens = Vec::new();
    for i in 0..count {
        let (status, res) =
            open(&region.engine, &mut owner_b, &lreq(1000 + i, TNL_READ, SHARE_ALL, 2, CACHE_READ));
        assert_eq!(status, TNL_BREAK_PENDING);
        tokens.push(res.token);
    }
    let mut acked = 0;
    loop {
        let received = events(&region.engine, &owner_a);
        if received.is_empty() {
            break;
        }
        for event in received {
            assert_eq!(
                (event.type_, event.flags, event.to),
                (EV_BREAK, EVF_ACK, CACHE_READ_HANDLE)
            );
            assert_eq!(
                region.engine.break_ack(
                    &owner_a.caller,
                    &mut owner_a.scratch,
                    &event.file,
                    event.kind,
                    &event.client,
                    &event.lease,
                    CACHE_READ_HANDLE
                ),
                TNL_OK
            );
            acked += 1;
        }
    }
    assert_eq!(acked, count);
    let mut got = std::collections::HashSet::new();
    loop {
        let received = events(&region.engine, &owner_b);
        if received.is_empty() {
            break;
        }
        for event in received {
            assert_eq!(event.type_, EV_RETRY);
            got.insert(event.token);
        }
    }
    assert!(tokens.iter().all(|k| got.contains(k)));
    region.engine.check().unwrap();
}

/// S9.3: the waits of one context on one file share a token and one
/// waiter, so one ack wakes them all with one retry.
#[test]
fn waiters_of_one_context_share_a_token() {
    let region = env("share-token");
    let (mut owner_a, mut owner_b) = (who(&region.engine), who(&region.engine));
    open(&region.engine, &mut owner_a, &lreq(20, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    let mut tokens = Vec::new();
    for _ in 0..20 {
        let (status, res) =
            open(&region.engine, &mut owner_b, &lreq(20, TNL_READ, SHARE_ALL, 2, CACHE_READ));
        assert_eq!(status, TNL_BREAK_PENDING);
        tokens.push(res.token);
    }
    assert!(tokens.iter().all(|&k| k == tokens[0] && k != 0));
    assert_eq!(info(&region.engine, &mut owner_b, 20).unwrap().waiters, 1);
    let file_id = FileId { fsid: 9, ino: 20, ..FileId::default() };
    let (client, lease) = (Key { hi: 1, lo: 0 }, Key { hi: 1, lo: 1 });
    assert_eq!(
        region.engine.break_ack(
            &owner_a.caller,
            &mut owner_a.scratch,
            &file_id,
            KIND_SMB2,
            &client,
            &lease,
            CACHE_READ_HANDLE
        ),
        TNL_OK
    );
    let received = events(&region.engine, &owner_b);
    assert_eq!(received.len(), 1);
    assert_eq!((received[0].type_, received[0].token), (EV_RETRY, tokens[0]));
    assert_eq!(info(&region.engine, &mut owner_b, 20).unwrap().waiters, 0);
    region.engine.check().unwrap();
}
