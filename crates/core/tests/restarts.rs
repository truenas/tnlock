// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check what NFS needs across a client's or a server's restart
//! (RFC 8881 8.4.2.1, 8.4.3, 10.2, 10.2.1).

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::req::OpenArgs;

fn extend(engine: &SimEngine, who: &mut Who, ino: u64, key: u64, millis: u32) -> i32 {
    let (client, lease) = keys(key);
    engine.break_extend(&who.caller, &mut who.scratch, &fid(ino), &client, &lease, millis)
}

/// S4.6 (RFC 8881 10.2): a recall whose client is flushing runs on past
/// its timeout, until the time it was given, and then times out.
#[test]
fn a_recall_runs_on_while_its_client_flushes() {
    let region = env("rs-extend");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let deleg = rreq(1, TNL_READ, SHARE_ALL, 7, CACHE_READ);
    assert_eq!(open(engine, &mut owner_a, &deleg).1.granted, CACHE_READ);
    let delete_req = oreq(1, TNL_READ | TNL_DELETE, SHARE_ALL);
    assert_eq!(extend(engine, &mut owner_a, 1, 7, 5000), TNL_NOT_BREAKING);
    assert_eq!(open(engine, &mut owner_b, &delete_req).0, TNL_BREAK_PENDING);
    assert_eq!(extend(engine, &mut owner_a, 1, 7, 0), TNL_INVALID);
    assert_eq!(extend(engine, &mut owner_a, 1, 9, 5000), TNL_NOT_FOUND);
    // The region's timeout is 200 ms. The recall may run for 700 ms.
    assert_eq!(extend(engine, &mut owner_a, 1, 7, 700), TNL_OK);
    advance(engine, 400);
    assert_eq!(
        open(engine, &mut owner_b, &delete_req).0,
        TNL_BREAK_PENDING,
        "past the timeout, it goes on"
    );
    advance(engine, 500);
    assert_eq!(open(engine, &mut owner_b, &delete_req).0, TNL_OK, "past its time, it timed out");
    assert_eq!(extend(engine, &mut owner_a, 1, 7, 5000), TNL_NOT_BREAKING);
    engine.check().unwrap();
}

/// An SMB lease's break cannot be extended, because the lookup finds only
/// recall grants.
#[test]
fn a_lease_break_cannot_be_extended() {
    let region = env("rs-lease");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(
        open(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 7, CACHE_ALL)).1.granted,
        CACHE_ALL
    );
    assert_eq!(open(engine, &mut owner_b, &oreq(2, TNL_WRITE, SHARE_ALL)).0, TNL_BREAK_PENDING);
    assert_eq!(extend(engine, &mut owner_a, 2, 7, 5000), TNL_NOT_FOUND);
}

/// OPEN4_SHARE_ACCESS_READ, OPEN4_SHARE_ACCESS_BOTH,
/// OPEN4_SHARE_ACCESS_WANT_NO_DELEG and OPEN4_SHARE_DENY_WRITE (RFC 8881
/// 18.16.3).
const NFS_READ: u32 = 1;
const NFS_BOTH: u32 = 3;
const NFS_NO_DELEG: u32 = 0x0400;
const NFS_DENY_WRITE: u32 = 2;

/// A durable, persistent NFS4 open of client `key`, as a server that keeps
/// its clients' state across restarts makes it. It wants no delegation.
fn nfs4(ino: u64, access: u32, deny: u32, key: u64, cookie: u64) -> OpenArgs {
    let req = OpenReq {
        file: fid(ino),
        client: keys(key).0,
        cookie,
        flags: OPEN_DURABLE | OPEN_PERSIST,
        ..OpenReq::nfs4(Nfs4Open { share_access: access | NFS_NO_DELEG, share_deny: deny })
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    args
}

fn expire(engine: &SimEngine, who: &mut Who, handle: u64) -> i32 {
    expire_for(engine, who, handle, 0)
}

/// Makes open `handle` a courtesy orphan that lasts `life_ms`.
fn expire_for(engine: &SimEngine, who: &mut Who, handle: u64, life_ms: u32) -> i32 {
    engine.orphan_expired(&who.caller, &mut who.scratch, handle, life_ms)
}

/// The TNL_EV_PURGED events of context `who`, as (file, client, cookie).
fn purges(engine: &SimEngine, who: &Who) -> Vec<(FileId, Key, u64)> {
    let queued = events(engine, who);
    queued.iter().filter(|e| e.type_ == EV_PURGED).map(|e| (e.file, e.client, e.token)).collect()
}

fn take_back(engine: &SimEngine, who: &mut Who, key: u64, cookie: u64) -> i32 {
    let mut reconnected = ReconnectRes::default();
    reconnect(engine, who, KIND_NFS4, &keys(key).0, cookie, &mut reconnected)
}

/// S6.6 (RFC 8881 8.4.3): an expired client's open stays as an orphan,
/// and gives way to the first open that its share modes refuse, though
/// it is persistent.
#[test]
fn an_expired_clients_open_gives_way_to_a_conflicting_open() {
    let region = env("rs-share");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    let handle = open(engine, &mut server, &nfs4(10, NFS_READ, NFS_DENY_WRITE, 1, 1)).1.handle;
    assert_eq!(open(engine, &mut smb, &oreq(10, TNL_WRITE, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    assert_eq!(expire(engine, &mut server, handle), TNL_OK);
    assert_eq!(info(engine, &mut server, 10).expect("counts").orphans, 1);
    assert_eq!(open(engine, &mut smb, &oreq(10, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    assert_eq!(take_back(engine, &mut server, 1, 1), TNL_NOT_FOUND);
    engine.check().unwrap();
}

/// S6.6, S6.4: a client that comes back takes its open back, and then
/// holds it as before.
#[test]
fn a_returning_client_takes_its_open_back() {
    let region = env("rs-back");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    let handle = open(engine, &mut server, &nfs4(11, NFS_READ, NFS_DENY_WRITE, 2, 2)).1.handle;
    assert_eq!(expire(engine, &mut server, handle), TNL_OK);
    assert_eq!(take_back(engine, &mut server, 2, 2), TNL_OK);
    assert_eq!(info(engine, &mut server, 11).expect("counts").orphans, 0);
    assert_eq!(open(engine, &mut smb, &oreq(11, TNL_WRITE, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    engine.check().unwrap();
}

/// S6.6 (RFC 8881 8.4.3): a lock that meets an expired client's lock
/// purges its open, with all its locks. A lock test sees no conflict.
#[test]
fn an_expired_clients_lock_gives_way_to_a_conflicting_lock() {
    let region = env("rs-lock");
    let engine = &region.engine;
    let (mut server, mut other) = (who(engine), who(engine));
    let server_handle = open(engine, &mut server, &nfs4(12, NFS_BOTH, 0, 3, 3)).1.handle;
    let held = LockReq {
        handle: server_handle,
        owner: 3,
        len: 100,
        flags: LK_EXCL,
        kind: LOCK_POSIX,
        ..LockReq::default()
    };
    assert_eq!(lock(engine, &mut server, &held).0, TNL_OK);
    let other_handle = open(engine, &mut other, &nfs4(12, NFS_BOTH, 0, 4, 4)).1.handle;
    let want = LockReq { handle: other_handle, owner: 4, off: 50, ..held };
    assert_eq!(lock(engine, &mut other, &want).0, TNL_LOCK_CONFLICT);
    assert_eq!(expire(engine, &mut server, server_handle), TNL_OK);
    let mut conflict = LockReq::default();
    assert_eq!(engine.lock_test(&other.caller, &mut other.scratch, &want, &mut conflict), TNL_OK);
    assert_eq!(lock(engine, &mut other, &want).0, TNL_OK);
    assert_eq!(take_back(engine, &mut server, 3, 3), TNL_NOT_FOUND);
    engine.check().unwrap();
}

/// S6.6: only a durable NFS4 open of the caller's process becomes a
/// courtesy orphan.
#[test]
fn only_a_durable_nfs4_open_becomes_a_courtesy_orphan() {
    let region = env("rs-which");
    let engine = &region.engine;
    let (mut server, mut other) = (who(engine), who(engine));
    let plain = OpenArgs { flags: 0, cookie: 0, ..nfs4(13, NFS_READ, 0, 5, 0) };
    let handle = open(engine, &mut server, &plain).1.handle;
    assert_eq!(expire(engine, &mut server, handle), TNL_INVALID);
    let handle = open(engine, &mut server, &oreq(14, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(expire(engine, &mut server, handle), TNL_INVALID);
    let handle = open(engine, &mut server, &nfs4(15, NFS_READ, 0, 5, 7)).1.handle;
    assert_eq!(expire(engine, &mut other, handle), TNL_NOT_FOUND);
    assert_eq!(expire(engine, &mut server, handle), TNL_OK);
    assert_eq!(expire(engine, &mut server, handle), TNL_NOT_FOUND);
}

/// S6.6: a courtesy orphan lasts the life that its server gave it, longer
/// or shorter than the open's `durable_ms`, and a listing shows that life.
/// Once its client took the open back, an orphan of it lasts `durable_ms`.
#[test]
fn a_courtesy_orphan_has_a_life_of_its_own() {
    let region = env("rs-life");
    let engine = &region.engine;
    let (mut server, mut other) = (who(engine), who(engine));
    let mut lasting = |ino, durable_ms| {
        let req = OpenArgs { durable_ms, ..nfs4(ino, NFS_READ, 0, 5, ino) };
        open(engine, &mut server, &req).1.handle
    };
    let (long, short) = (lasting(16, 1000), lasting(17, 600_000));
    assert_eq!(expire_for(engine, &mut server, long, 600_000), TNL_OK);
    assert_eq!(expire_for(engine, &mut server, short, 1000), TNL_OK);
    let (mut cursor, mut shown) = (Cursor::default(), None);
    let status = engine.forall(&other.caller, LIST_OPENS, &mut cursor, &mut |entry| {
        if entry.file == fid(16) {
            let open_info = unsafe { *entry.opens };
            shown = Some((open_info.durable_ms, open_info.expires_ms > 500_000));
        }
        0
    });
    assert_eq!((status, shown), (TNL_OK, Some((600_000, true))));
    advance(engine, 2000);
    assert!(info(engine, &mut other, 17).is_none(), "it outlived its life");
    assert_eq!(info(engine, &mut other, 16).expect("counts").orphans, 1, "it ended too early");
    assert_eq!(take_back(engine, &mut server, 5, 16), TNL_OK);
    engine.reap_owner(&other.caller, server.caller.proc_, server.caller.proc_gen, true);
    assert_eq!(info(engine, &mut other, 16).expect("counts").orphans, 1);
    advance(engine, 2000);
    assert!(info(engine, &mut other, 16).is_none(), "it kept the courtesy orphan's life");
    engine.check().unwrap();
}

/// S9.3: the context that made a courtesy orphan gets one TNL_EV_PURGED when
/// a conflict, its expiry, a revoke or another process's purge ends it. It
/// gets none when the client takes the open back, or when its own process
/// purges the orphan.
#[test]
fn the_end_of_a_courtesy_orphan_reaches_the_context_that_made_it() {
    let region = env("rs-purged");
    let engine = &region.engine;
    let (mut server, mut other) = (who(engine), who(engine));
    let mut closer = another_ctx(engine, &server);
    let client = keys(6).0;
    for ino in 50..=56 {
        let req = nfs4(ino, NFS_READ, NFS_DENY_WRITE, 6, ino);
        let handle = open(engine, &mut server, &req).1.handle;
        let life_ms = if ino == 52 { 100 } else { 0 };
        assert_eq!(expire_for(engine, &mut closer, handle, life_ms), TNL_OK);
    }
    let purge = |by: &mut Who, cookie| {
        engine.purge_orphan(&by.caller, &mut by.scratch, KIND_NFS4, &client, cookie)
    };
    let ended = |ino| (fid(ino), client, ino);
    assert_eq!(purges(engine, &closer), vec![]);

    // A conflict counts whoever makes it, another client of the server too.
    assert_eq!(open(engine, &mut other, &oreq(50, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    assert_eq!(open(engine, &mut server, &nfs4(51, NFS_BOTH, 0, 7, 99)).0, TNL_OK);
    assert_eq!(purges(engine, &closer), vec![ended(50), ended(51)]);

    advance(engine, 200);
    engine.maintain(&other.caller);
    assert_eq!(purges(engine, &closer), vec![ended(52)]);

    assert_eq!(purge(&mut other, 53), TNL_OK);
    assert_eq!(purges(engine, &closer), vec![ended(53)]);

    assert_eq!(purge(&mut server, 54), TNL_OK);
    assert_eq!(take_back(engine, &mut server, 6, 55), TNL_OK);
    assert_eq!(purges(engine, &closer), vec![]);

    let mut revoked = RevokeRes::default();
    assert_eq!(
        engine.fsid_revoke(&other.caller, &mut other.scratch, 9, REVOKE_ORPHANS, &mut revoked),
        TNL_OK
    );
    assert_eq!(purges(engine, &closer), vec![ended(56)]);
    assert_eq!(purges(engine, &server), vec![], "the context that only opened the files");
    engine.check().unwrap();
}

/// S9.4: a purge goes on when the event table is full, and drops its event.
#[test]
fn a_full_event_table_holds_back_no_purge() {
    let region = env_cfg("rs-purged-full", |cfg| cfg.max_files = 64);
    let engine = &region.engine;
    let (mut server, mut other) = (who(engine), who(engine));
    let req = nfs4(57, NFS_READ, NFS_DENY_WRITE, 6, 57);
    let handle = open(engine, &mut server, &req).1.handle;
    assert_eq!(expire(engine, &mut server, handle), TNL_OK);
    let (count, table) =
        (engine.layout.tables[TABLE_WAITER].count, &engine.hdr().tables[TABLE_WAITER]);
    let base = table.high_water.load(Relaxed);
    for slot in base..count {
        engine.slot_hdr(TABLE_WAITER, slot).state.store(SLOT_USED, Relaxed);
    }
    table.high_water.store(count, Relaxed);
    assert_eq!(open(engine, &mut other, &oreq(57, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    // The slots taken by hand go on a free list, so check() finds none leaked.
    for slot in base..count {
        engine.free_slot(TABLE_WAITER, slot, 0, SLOT_USED, other.caller.identity, 0);
    }
    assert_eq!(purges(engine, &server), vec![]);
    assert_eq!(take_back(engine, &mut server, 6, 57), TNL_NOT_FOUND);
    engine.check().unwrap();
}

/// S6.7 (RFC 8881 8.4.2.1): the end of grace purges the orphans of the
/// protocol that were there when the server attached. Its own courtesy
/// orphans and other protocols' orphans stay.
#[test]
fn the_end_of_grace_purges_what_no_client_reclaimed() {
    let region = env("rs-grace");
    let engine = &region.engine;
    let (mut old_server, mut owner_b) = (who(engine), who(engine));
    assert_eq!(open(engine, &mut old_server, &nfs4(20, NFS_READ, 0, 8, 8)).0, TNL_OK);
    let mut smb = oreq(21, TNL_READ, SHARE_ALL);
    (smb.flags, smb.cookie) = (OPEN_DURABLE | OPEN_PERSIST, 9);
    assert_eq!(open(engine, &mut old_server, &smb).0, TNL_OK);
    engine.reap_owner(&owner_b.caller, old_server.caller.proc_, old_server.caller.proc_gen, true);
    advance(engine, 5);
    // After its restart the server is a new owner, with a client that
    // expires.
    let mut server = who(engine);
    advance(engine, 5);
    let handle = open(engine, &mut server, &nfs4(22, NFS_READ, 0, 9, 10)).1.handle;
    assert_eq!(expire(engine, &mut server, handle), TNL_OK);
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_NFS4, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 1);
    assert_eq!(info(engine, &mut owner_b, 20), None, "the old orphan is gone");
    assert_eq!(info(engine, &mut owner_b, 21).expect("counts").orphans, 1, "SMB's stays");
    assert_eq!(info(engine, &mut owner_b, 22).expect("counts").orphans, 1, "the new one stays");
    assert_eq!(engine.grace_end(&server.caller, &mut server.scratch, 99, &mut purged), TNL_INVALID);
    engine.check().unwrap();
}

/// S6.7: an instance that died unseen before its successor attached
/// still loses what no client reclaimed at the end of grace, since its
/// opens and delegations are judged by when they were made.
#[test]
fn the_end_of_grace_purges_what_an_unseen_death_left() {
    let region = env("rs-grace-unseen");
    let engine = &region.engine;
    let (mut old_server, mut owner_b) = (who(engine), who(engine));
    assert_eq!(open(engine, &mut old_server, &nfs4(23, NFS_READ, 0, 8, 8)).0, TNL_OK);
    delegate(engine, &mut old_server, 24, 9, PERSIST, 5000);
    engine.platform.kill(old_server.caller.proc_);
    let mut server = who(engine);
    assert_eq!(info(engine, &mut owner_b, 23).expect("counts").orphans, 0, "no one ended it yet");
    // An owner that answered alive is taken as alive for a short while.
    std::thread::sleep(Duration::from_millis(10));
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_NFS4, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 2, "the open's orphan and the delegation");
    assert_eq!(info(engine, &mut owner_b, 23), None);
    assert_eq!(open(engine, &mut owner_b, &oreq(24, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S6.6, S7.8: an SMB write that meets an expired client's POSIX lock
/// purges the client's open, with its locks.
#[test]
fn an_expired_clients_lock_gives_way_to_a_write() {
    let region = env("rs-io");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    let handle = open(engine, &mut server, &nfs4(16, NFS_BOTH, 0, 6, 6)).1.handle;
    let held = LockReq {
        handle,
        owner: 6,
        len: 100,
        flags: LK_EXCL,
        kind: LOCK_POSIX,
        ..LockReq::default()
    };
    assert_eq!(lock(engine, &mut server, &held).0, TNL_OK);
    let smb_handle = open(engine, &mut smb, &oreq(16, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(io(engine, &mut smb, smb_handle, 1, 10, 10, true), TNL_LOCK_CONFLICT);
    assert_eq!(expire(engine, &mut server, handle), TNL_OK);
    assert_eq!(io(engine, &mut smb, smb_handle, 1, 10, 10, true), TNL_OK);
    assert_eq!(take_back(engine, &mut server, 6, 6), TNL_NOT_FOUND);
    engine.check().unwrap();
}

/// An NFS4 read open of client `key`, with `flags`, that takes the read
/// delegation it is offered. Orphans of it last `durable_ms`.
fn nfs4_deleg(ino: u64, key: u64, cookie: u64, flags: u32, durable_ms: u32) -> OpenArgs {
    let req = OpenReq {
        file: fid(ino),
        client: keys(key).0,
        cookie,
        flags,
        durable_ms,
        ..OpenReq::nfs4(Nfs4Open { share_access: NFS_READ, share_deny: 0 })
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    args
}

const PERSIST: u32 = OPEN_DURABLE | OPEN_PERSIST;

/// Server `server` gives client `key` a read delegation of file `ino`, and
/// the client closes its open. The delegation stays (S4.8).
fn delegate(engine: &SimEngine, server: &mut Who, ino: u64, key: u64, flags: u32, durable_ms: u32) {
    let (status, res) = open(engine, server, &nfs4_deleg(ino, key, key, flags, durable_ms));
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ));
    assert_eq!(close(engine, server, res.handle).0, TNL_OK);
}

/// Server `server` restarts, so its owner ends and a new one attaches.
fn restart(engine: &SimEngine, server: &Who, by: &Who) -> Who {
    engine.reap_owner(&by.caller, server.caller.proc_, server.caller.proc_gen, true);
    advance(engine, 5);
    let successor = who(engine);
    advance(engine, 5);
    successor
}

/// S6.8 (RFC 8881 10.2.1): a delegation kept after its last CLOSE outlives
/// its server. An SMB open that would recall it gets TNL_UNAVAILABLE. The
/// client's reclaim is an open of its key, and it takes the delegation
/// back.
#[test]
fn a_delegation_outlives_its_server_until_a_reclaim() {
    let region = env("rs-deleg");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 30, 8, PERSIST, 5000);
    let mut server = restart(engine, &server, &smb);
    let file_info = info(engine, &mut smb, 30).expect("the delegation's file");
    assert_eq!((file_info.opens, file_info.orphans, file_info.grants), (0, 0, 1));
    let write = oreq(30, TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut smb, &write).0, TNL_UNAVAILABLE);
    let (status, res) = open(engine, &mut smb, &oreq(30, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_OK, "a read open recalls nothing");
    assert_eq!(close(engine, &mut smb, res.handle).0, TNL_OK);
    // The reclaim is an OPEN with CLAIM_PREVIOUS and then its CLOSE.
    let (status, res) = open(engine, &mut server, &nfs4_deleg(30, 8, 9, PERSIST, 5000));
    assert_eq!((status, res.granted, res.flags), (TNL_OK, CACHE_READ, 0));
    assert_eq!(close(engine, &mut server, res.handle).0, TNL_OK);
    assert_eq!(open(engine, &mut smb, &write).0, TNL_BREAK_PENDING, "now it is recalled");
    assert_eq!(breaks(engine, &server).len(), 1, "at its new home");
    engine.check().unwrap();
}

/// S6.8: a delegation no client reclaims lasts as long as its opens'
/// orphans would.
#[test]
fn an_unreclaimed_delegation_expires() {
    let region = env("rs-deleg-exp");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 31, 8, PERSIST, 300);
    let _server = restart(engine, &server, &smb);
    let write = oreq(31, TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut smb, &write).0, TNL_UNAVAILABLE);
    advance(engine, 400);
    assert_eq!(open(engine, &mut smb, &write).0, TNL_OK);
    assert_eq!(info(engine, &mut smb, 31).expect("counts").grants, 0);
    engine.check().unwrap();
}

/// S6.7, S6.8 (RFC 8881 8.4.2.1): the end of grace purges a delegation no
/// client reclaimed.
#[test]
fn the_end_of_grace_purges_an_unreclaimed_delegation() {
    let region = env("rs-deleg-grace");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 32, 8, PERSIST, 5000);
    let mut server = restart(engine, &server, &smb);
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_SMB2, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 0, "it is an NFS4 delegation");
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_NFS4, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 1);
    assert_eq!(open(engine, &mut smb, &oreq(32, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S1.5, S4.8: a delegation that no persistent open had goes with its
/// server.
#[test]
fn a_delegation_without_a_persistent_open_goes_with_its_server() {
    let region = env("rs-deleg-plain");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 33, 8, OPEN_DURABLE, 5000);
    let _server = restart(engine, &server, &smb);
    assert_eq!(info(engine, &mut smb, 33), None);
    assert_eq!(open(engine, &mut smb, &oreq(33, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S4.6, S6.8: a recall in progress when the server ends is held past its
/// timeout. The reclaim gets it again, and the delegation's return lets
/// the waiting open in.
#[test]
fn a_recall_in_progress_waits_for_the_reclaim() {
    let region = env("rs-deleg-recall");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 34, 8, PERSIST, 5000);
    let write = oreq(34, TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut smb, &write).0, TNL_BREAK_PENDING);
    let mut server = restart(engine, &server, &smb);
    // The region's break timeout is 200 ms.
    advance(engine, 300);
    assert_eq!(open(engine, &mut smb, &write).0, TNL_UNAVAILABLE);
    let (status, res) = open(engine, &mut server, &nfs4_deleg(34, 8, 9, PERSIST, 5000));
    assert_eq!((status, res.granted, res.flags), (TNL_OK, CACHE_READ, OPEN_RES_BREAKING));
    assert_eq!(breaks(engine, &server).len(), 1, "the recall again, at the new home");
    assert_eq!(close(engine, &mut server, res.handle).0, TNL_OK);
    let client = keys(8).0;
    assert_eq!(
        engine.grant_release(&server.caller, &mut server.scratch, &fid(34), &client, &client, 0),
        TNL_OK
    );
    assert!(!retries(engine, &smb).is_empty());
    assert_eq!(open(engine, &mut smb, &write).0, TNL_OK);
    engine.check().unwrap();
}

/// S6.8, S7.6: a write's break or a lock that would recall an orphan
/// delegation gets TNL_UNAVAILABLE too.
#[test]
fn a_write_or_a_lock_cannot_recall_an_orphan_delegation() {
    let region = env("rs-deleg-io");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    let handle = open(engine, &mut smb, &oreq(35, TNL_READ, SHARE_ALL)).1.handle;
    delegate(engine, &mut server, 35, 8, PERSIST, 5000);
    let _server = restart(engine, &server, &smb);
    assert_eq!(brk(engine, &mut smb, handle, BREAK_DATA).0, TNL_UNAVAILABLE);
    assert_eq!(lock(engine, &mut smb, &lk(handle, 1, 0, 10, LK_EXCL)).0, TNL_UNAVAILABLE);
    engine.check().unwrap();
}

/// S11.6: a revoke drops an orphan delegation, since no one can return it.
#[test]
fn a_revoke_drops_an_orphan_delegation() {
    let region = env("rs-deleg-revoke");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 36, 8, PERSIST, 5000);
    let _server = restart(engine, &server, &smb);
    let mut res = RevokeRes::default();
    assert_eq!(
        engine.fsid_revoke(&smb.caller, &mut smb.scratch, 9, REVOKE_GRANTS, &mut res),
        TNL_OK
    );
    assert_eq!((res.grants, res.orphans), (1, 0));
    assert_eq!(info(engine, &mut smb, 36), None);
    engine.check().unwrap();
}

/// A listing marks an orphan delegation. It has no process, and its
/// timeout is the time until it expires.
#[test]
fn a_listing_marks_an_orphan_delegation() {
    let region = env("rs-deleg-list");
    let engine = &region.engine;
    let (mut server, smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 37, 8, PERSIST, 5000);
    let _server = restart(engine, &server, &smb);
    let (mut cursor, mut got) = (Cursor::default(), None);
    let status = engine.forall(&smb.caller, LIST_GRANTS, &mut cursor, &mut |entry| {
        if entry.file == fid(37) && entry.info.grants == 1 {
            let grant_info = unsafe { *entry.grants };
            got = Some((grant_info.flags, grant_info.pid, grant_info.opens, grant_info.timeout_ms));
        }
        0
    });
    assert_eq!(status, TNL_OK);
    let (flags, pid, opens, timeout_ms) = got.expect("the delegation");
    assert_eq!((flags, pid, opens), (GI_DELEG | GI_ORPHAN, 0, 0));
    assert!(timeout_ms > 4000 && timeout_ms <= 5000, "{} ms left", timeout_ms);
}

/// S6.8: a clean detach ends the server's context before its opens. A
/// delegation that a persistent open had stays, though a plain open of it
/// was open until then.
#[test]
fn a_delegation_outlives_a_clean_detach_through_a_plain_open() {
    let region = env("rs-deleg-plainopen");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 38, 8, PERSIST, 5000);
    let (status, res) = open(engine, &mut server, &nfs4_deleg(38, 8, 0, 0, 0));
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ));
    // This is what tnl_detach of its last context does.
    engine.ctx_detach(&server.caller, server.caller.ctx, server.caller.ctx_gen);
    let _server = restart(engine, &server, &smb);
    let file_info = info(engine, &mut smb, 38).expect("the delegation's file");
    assert_eq!((file_info.opens, file_info.grants), (0, 1));
    assert_eq!(open(engine, &mut smb, &oreq(38, TNL_WRITE, SHARE_ALL)).0, TNL_UNAVAILABLE);
    engine.check().unwrap();
}

/// S6.8: when the end of its owner misses a delegation, as after a crash
/// left the count of its home's grants low, the first operation that
/// would recall it keeps it as an orphan.
#[test]
fn a_delegation_its_owners_end_missed_becomes_an_orphan() {
    let region = env("rs-deleg-missed");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 39, 8, PERSIST, 5000);
    engine.ctx_s(server.caller.ctx).homed_count.store(0, Relaxed);
    let _server = restart(engine, &server, &smb);
    let write = oreq(39, TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut smb, &write).0, TNL_UNAVAILABLE);
    assert_eq!(open(engine, &mut smb, &write).0, TNL_UNAVAILABLE);
    engine.check().unwrap();
}

/// S6.7: the end of grace keeps the orphan of an open made after the
/// caller attached, in the second of that attach, and purges the one made
/// before. Many processes serve SMB2, so a sibling makes both.
#[test]
fn the_end_of_grace_keeps_an_open_made_since_the_attach() {
    let region = env("rs-grace-open-since");
    let engine = &region.engine;
    let (mut sibling, mut other) = (who(engine), who(engine));
    let persistent =
        |ino, cookie| OpenArgs { flags: PERSIST, cookie, ..oreq(ino, TNL_READ, SHARE_ALL) };
    assert_eq!(open(engine, &mut sibling, &persistent(41, 1)).0, TNL_OK);
    let mut server = who(engine);
    assert_eq!(open(engine, &mut sibling, &persistent(42, 2)).0, TNL_OK);
    engine.reap_owner(&other.caller, sibling.caller.proc_, sibling.caller.proc_gen, true);
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_SMB2, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 1);
    assert_eq!(info(engine, &mut other, 41), None, "the open made before the attach goes");
    assert_eq!(info(engine, &mut other, 42).expect("counts").orphans, 1, "the later one stays");
    engine.check().unwrap();
}

/// S6.7, S6.8: the end of grace keeps an orphan delegation made after the
/// server attached, in the second of that attach, and purges the one made
/// before. The earlier instance made the second delegation while its
/// successor started.
#[test]
fn the_end_of_grace_keeps_a_delegation_made_since_the_attach() {
    let region = env("rs-grace-deleg-since");
    let engine = &region.engine;
    let (mut old_server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut old_server, 43, 8, PERSIST, 5000);
    let mut server = who(engine);
    delegate(engine, &mut old_server, 44, 9, PERSIST, 5000);
    engine.reap_owner(&smb.caller, old_server.caller.proc_, old_server.caller.proc_gen, true);
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_NFS4, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 1);
    assert_eq!(info(engine, &mut smb, 43), None, "the delegation made before the attach goes");
    assert_eq!(info(engine, &mut smb, 44).expect("counts").grants, 1, "the later one stays");
    engine.check().unwrap();
}

/// S6.7: the count of attaches wraps, and the end of grace still tells the
/// opens made since the attach from those made before it.
#[test]
fn the_end_of_grace_orders_opens_across_a_wrap_of_the_attach_count() {
    let region = env("rs-grace-wrap");
    let engine = &region.engine;
    // The first open comes at the last count before the wrap, and the
    // server attaches at the first count after it.
    engine.hdr().attaches.store(u32::MAX - 2, Relaxed);
    let (mut old_server, mut smb) = (who(engine), who(engine));
    assert_eq!(open(engine, &mut old_server, &nfs4(45, NFS_READ, 0, 8, 8)).0, TNL_OK);
    let mut server = who(engine);
    assert_eq!(engine.hdr().attaches.load(Relaxed), 0, "the server's attach wrapped the count");
    assert_eq!(open(engine, &mut old_server, &nfs4(46, NFS_READ, 0, 9, 9)).0, TNL_OK);
    engine.reap_owner(&smb.caller, old_server.caller.proc_, old_server.caller.proc_gen, true);
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_NFS4, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 1);
    assert_eq!(info(engine, &mut smb, 45), None, "the open made before the attach goes");
    assert_eq!(info(engine, &mut smb, 46).expect("counts").orphans, 1, "the later one stays");
    engine.check().unwrap();
}

/// Makes open `handle` of file `ino` a courtesy orphan whose expiry falls in
/// the millisecond of `server`'s attach (S6.6). The two calls tie only by
/// chance, so the tie is pinned by hand.
fn expire_in_the_attachs_ms(engine: &SimEngine, server: &mut Who, ino: u64, handle: u64) {
    assert_eq!(expire(engine, server, handle), TNL_OK);
    let file = engine.find_file(0, engine.file_place(&fid(ino)).0, &fid(ino));
    let open_slot = engine.open_s(engine.file(file).opens.load(Relaxed));
    let attached_ms = engine.proc_slot(server.caller.proc_).attached_ms.load(Relaxed);
    assert!(open_slot.orphan_since.load(Relaxed) >= attached_ms, "the expiry came first");
    open_slot.orphan_since.store(attached_ms, Relaxed);
}

/// S6.7: the orphans of opens made since the attach stay, and so a courtesy
/// orphan whose open was made since stays, even when its expiry falls in the
/// millisecond of the attach. The courtesy orphan the earlier instance left
/// goes.
#[test]
fn the_end_of_grace_keeps_a_courtesy_orphan_of_an_open_made_since_the_attach() {
    let region = env("rs-grace-courtesy-since");
    let engine = &region.engine;
    let (mut old_server, mut smb) = (who(engine), who(engine));
    let left = open(engine, &mut old_server, &nfs4(81, NFS_READ, 0, 81, 81)).1.handle;
    assert_eq!(expire(engine, &mut old_server, left), TNL_OK);
    let mut server = who(engine);
    let kept = open(engine, &mut server, &nfs4(82, NFS_READ, NFS_DENY_WRITE, 82, 82)).1.handle;
    expire_in_the_attachs_ms(engine, &mut server, 82, kept);
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_NFS4, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 1, "only the courtesy orphan the earlier instance left");
    assert_eq!(info(engine, &mut smb, 81), None, "the one made before the attach goes");
    assert_eq!(info(engine, &mut smb, 82).expect("counts").orphans, 1, "the later one stays");
    engine.check().unwrap();
}

/// S6.6, S6.7 (RFC 8881 8.4.3): the courtesy orphan that the end of grace
/// keeps does not hold a conflicting open off. It gives way inside the
/// first open that its share modes refuse. An orphan that is not a courtesy
/// orphan does hold that open off (S6.3).
#[test]
fn a_courtesy_orphan_the_end_of_grace_kept_gives_way_to_a_conflicting_open() {
    let region = env("rs-grace-courtesy-conflict");
    let engine = &region.engine;
    let mut smb = who(engine);
    let mut server = who(engine);
    let kept = open(engine, &mut server, &nfs4(83, NFS_READ, NFS_DENY_WRITE, 83, 83)).1.handle;
    expire_in_the_attachs_ms(engine, &mut server, 83, kept);
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_NFS4, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 0, "the orphan of an open made since the attach stays");
    assert_eq!(info(engine, &mut smb, 83).expect("counts").orphans, 1);
    let (status, res) = open(engine, &mut smb, &oreq(83, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_OK, "the courtesy orphan did not give way");
    assert_eq!(info(engine, &mut smb, 83).expect("counts").orphans, 0);
    assert_eq!(close(engine, &mut smb, res.handle).0, TNL_OK);
    // The orphan of a persistent open whose owner ended refuses that open.
    let mut dead = who(engine);
    assert_eq!(open(engine, &mut dead, &nfs4(84, NFS_READ, NFS_DENY_WRITE, 84, 84)).0, TNL_OK);
    engine.reap_owner(&smb.caller, dead.caller.proc_, dead.caller.proc_gen, true);
    assert_eq!(info(engine, &mut smb, 84).expect("counts").orphans, 1);
    assert_eq!(open(engine, &mut smb, &oreq(84, TNL_WRITE, SHARE_ALL)).0, TNL_UNAVAILABLE);
    assert_eq!(info(engine, &mut smb, 84).expect("counts").orphans, 1);
    engine.check().unwrap();
}

/// S6.7 (RFC 8881 8.4.2.1): an orphan that a client reclaims counts as made
/// at the reclaim. A process that attached after the server reclaims an
/// orphan open and an orphan delegation, and its end leaves both orphans
/// again. The end of grace keeps them.
#[test]
fn the_end_of_grace_keeps_what_was_reclaimed_since_the_attach() {
    let region = env("rs-grace-reclaimed");
    let engine = &region.engine;
    let (mut old_server, mut smb) = (who(engine), who(engine));
    assert_eq!(open(engine, &mut old_server, &nfs4(85, NFS_READ, 0, 8, 8)).0, TNL_OK);
    delegate(engine, &mut old_server, 86, 9, PERSIST, 5000);
    engine.reap_owner(&smb.caller, old_server.caller.proc_, old_server.caller.proc_gen, true);
    let mut server = who(engine);
    let mut sibling = who(engine);
    assert_eq!(take_back(engine, &mut sibling, 8, 8), TNL_OK);
    // An open of the delegation's key takes it back (S6.8).
    delegate(engine, &mut sibling, 86, 9, PERSIST, 5000);
    engine.reap_owner(&smb.caller, sibling.caller.proc_, sibling.caller.proc_gen, true);
    assert_eq!(info(engine, &mut smb, 85).expect("counts").orphans, 1);
    assert_eq!(info(engine, &mut smb, 86).expect("counts").grants, 1);
    let mut purged = 0;
    assert_eq!(
        engine.grace_end(&server.caller, &mut server.scratch, KIND_NFS4, &mut purged),
        TNL_OK
    );
    assert_eq!(purged, 0, "a reclaim since the attach counts as made since");
    assert_eq!(info(engine, &mut smb, 85).expect("counts").orphans, 1);
    assert_eq!(info(engine, &mut smb, 86).expect("counts").grants, 1);
    engine.check().unwrap();
}

/// S6.8: a release of its key ends an orphan delegation, as a server does
/// for a client whose RECLAIM_COMPLETE left it out (RFC 8881 18.51.3).
#[test]
fn a_release_ends_an_orphan_delegation() {
    let region = env("rs-deleg-release");
    let engine = &region.engine;
    let (mut server, mut smb) = (who(engine), who(engine));
    delegate(engine, &mut server, 40, 8, PERSIST, 5000);
    let mut server = restart(engine, &server, &smb);
    let client = keys(8).0;
    assert_eq!(
        engine.grant_release(&server.caller, &mut server.scratch, &fid(40), &client, &client, 0),
        TNL_OK
    );
    assert_eq!(info(engine, &mut smb, 40), None);
    assert_eq!(open(engine, &mut smb, &oreq(40, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}
