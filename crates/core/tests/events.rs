// SPDX-License-Identifier: LGPL-3.0-or-later
//! S9.4: a later break of the same grant replaces in place a TNL_EV_BREAK
//! that its context has not read yet. A grant is its protocol, client and
//! lease on its file (S4.1). So a context that does not read holds at most
//! one break per grant.

mod common;
use common::*;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::{Caller, Scratch};

/// The number of event nodes in use, counting waiters and queued events.
fn nodes(engine: &SimEngine) -> usize {
    let high_water =
        engine.hdr().tables[TABLE_WAITER].high_water.load(std::sync::atomic::Ordering::Relaxed);
    (1..high_water)
        .filter(|&i| {
            engine.slot_hdr(TABLE_WAITER, i).state.load(std::sync::atomic::Ordering::Relaxed)
                == SLOT_USED
        })
        .count()
}

/// Writes through `handle`, which takes the data break and then ends its hold
/// once the write is done (S4.7, S4.11).
fn write(engine: &SimEngine, caller: &mut Who, handle: u64) -> i32 {
    let status = brk(engine, caller, handle, BREAK_DATA).0;
    assert_eq!(engine.break_end(&caller.caller, &mut caller.scratch, handle), TNL_OK);
    status
}

/// S9.1: a ringer whose send fails, or that dies before it sends, holds
/// back no later ringer. One whose send went through saves the sends after
/// it until the owner drains its socket.
#[test]
fn a_failed_ring_holds_back_no_other() {
    let region = env("ev-ring");
    let engine = &region.engine;
    let ctx = who(engine).caller.ctx;
    let sent = std::cell::Cell::new(0);
    let ok = || {
        sent.set(sent.get() + 1);
        true
    };
    // One ringer's send fails while another rings, and the other still
    // sends.
    engine.ring_with(ctx, || {
        engine.ring_with(ctx, ok);
        false
    });
    assert_eq!(sent.get(), 1);
    // A datagram is waiting, so the next ringer saves its send.
    engine.ring_with(ctx, ok);
    assert_eq!(sent.get(), 1);
    // After the owner drains its socket, a send fails and the next goes
    // through.
    engine.bell_reset(ctx);
    engine.ring_with(ctx, || false);
    engine.ring_with(ctx, ok);
    assert_eq!(sent.get(), 2);
    // The owner drains the socket after a send, so the next ringer sends.
    engine.bell_reset(ctx);
    engine.ring_with(ctx, || {
        engine.bell_reset(ctx);
        true
    });
    engine.ring_with(ctx, ok);
    assert_eq!(sent.get(), 3);
    engine.check().unwrap();
}

#[test]
fn unread_breaks_of_a_grant_are_replaced() {
    let region = env("ev-replace");
    let engine = &region.engine;
    let (mut holder, mut writer, mut blocker) = (who(engine), who(engine), who(engine));
    open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
    let handle = open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    // A retry queued behind the break keeps its place.
    open(engine, &mut blocker, &lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 3, CACHE_ALL));
    let (status, waiting) = open(engine, &mut holder, &oreq(2, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(ack(engine, &mut blocker, 2, 3, CACHE_READ_HANDLE), TNL_OK);
    // holder's opens promote its grant again and writer's writes break it
    // again, while holder reads nothing.
    let base = nodes(engine);
    for _ in 0..100 {
        assert_eq!(
            open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ)).1.granted,
            CACHE_READ
        );
        assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    }
    assert_eq!(nodes(engine), base);
    engine.check().unwrap();
    let queued = events(engine, &holder);
    assert_eq!(queued.len(), 2);
    assert_eq!(
        (queued[0].type_, queued[0].from, queued[0].to, queued[0].flags, queued[0].epoch),
        (EV_BREAK, CACHE_READ, 0, 0, 202)
    );
    assert_eq!((queued[0].file, queued[0].client, queued[0].lease), (fid(1), keys(1).0, keys(1).1));
    assert_eq!((queued[1].type_, queued[1].token), (EV_RETRY, waiting.token));
    // Once the break is read, the next break is an event of its own.
    assert_eq!(
        open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ)).1.epoch,
        203
    );
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    assert_eq!(breaks(engine, &holder), vec![(CACHE_READ, 0, 0, 204)]);
    engine.check().unwrap();
}

#[test]
fn a_grant_is_its_key_on_its_file() {
    let region = env("ev-key");
    let engine = &region.engine;
    let (mut holder, mut writer) = (who(engine), who(engine));
    let first_handle =
        open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let second_handle =
        open(engine, &mut writer, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    // A new grant of the same key after the last close is the same grant.
    for _ in 0..50 {
        let (_, opened) = open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
        assert_eq!(write(engine, &mut writer, first_handle), TNL_OK);
        assert_eq!(close(engine, &mut holder, opened.handle).0, TNL_OK);
    }
    // Another key and another file get breaks of their own.
    open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 2, CACHE_READ));
    open(engine, &mut holder, &lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ));
    assert_eq!(write(engine, &mut writer, first_handle), TNL_OK);
    assert_eq!(write(engine, &mut writer, second_handle), TNL_OK);
    engine.check().unwrap();
    let mut got: Vec<(u64, u64, u32)> =
        events(engine, &holder).iter().map(|v| (v.file.ino, v.lease.lo, v.epoch)).collect();
    got.sort();
    assert_eq!(got, vec![(1, 1, 2), (1, 2, 2), (2, 1, 2)]);
}

/// A grant made again in another slot after its key's last close still
/// replaces the unread break of the one before, through the chains of
/// unread.rs. A grant that stays finds its own break in one look, however
/// many are unread.
#[test]
fn a_key_made_again_elsewhere_and_many_unread() {
    let region = env("ev-again");
    let engine = &region.engine;
    let (mut holder, mut writer) = (who(engine), who(engine));
    let first_handle =
        open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    for i in 0..20u64 {
        let (_, opened) = open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
        assert_eq!(write(engine, &mut writer, first_handle), TNL_OK);
        assert_eq!(close(engine, &mut holder, opened.handle).0, TNL_OK);
        // Another grant takes the freed slot.
        open(engine, &mut holder, &lreq(100 + i, TNL_READ, SHARE_ALL, 9, CACHE_READ));
    }
    engine.check().unwrap();
    let got: Vec<(u64, u64)> =
        events(engine, &holder).iter().map(|v| (v.file.ino, v.lease.lo)).collect();
    assert_eq!(got, vec![(1, 1)]);
    // One context has many unread breaks, and the next break of each grant
    // replaces its own.
    let count = 1000u64;
    let handles: Vec<u64> = (0..count)
        .map(|i| {
            open(engine, &mut writer, &oreq(1000 + i, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle
        })
        .collect();
    for i in 0..count {
        open(engine, &mut holder, &lreq(1000 + i, TNL_READ, SHARE_ALL, 2, CACHE_READ));
    }
    for _ in 0..2 {
        for &handle in &handles {
            assert_eq!(write(engine, &mut writer, handle), TNL_OK);
        }
        for i in 0..count {
            assert_eq!(
                open(engine, &mut holder, &lreq(1000 + i, TNL_READ, SHARE_ALL, 2, CACHE_READ))
                    .1
                    .granted,
                CACHE_READ
            );
        }
    }
    engine.check().unwrap();
    let mut got = 0;
    loop {
        let popped = events(engine, &holder).len() as u64;
        if popped == 0 {
            break;
        }
        got += popped;
    }
    assert_eq!(got, count);
}

/// S9.4, S4.6 (MS-SMB2 3.3.6.5): when a break times out before its holder
/// reads it, the timeout's event replaces the unread break.
#[test]
fn the_timeout_replaces_an_unread_break() {
    let region = env("ev-timeout");
    let engine = &region.engine;
    let (mut holder, mut opener) = (who(engine), who(engine));
    let mut req = lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
    req.break_ms = 30;
    open(engine, &mut holder, &req);
    assert_eq!(open(engine, &mut opener, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    advance(engine, 60);
    assert!(info(engine, &mut opener, 1).is_some());
    assert_eq!(breaks(engine, &holder), vec![(CACHE_ALL, 0, EVF_TIMEOUT, 2)]);
    engine.check().unwrap();
}

/// S9.4, S4.6: a close applies its file's timeouts first. So the close of a
/// lease's last open after its break timed out queues the timeout's break
/// and drops the grant in one transaction. The unread break then waits for
/// a later grant of its key, and the freed grant slot does not link it.
#[test]
fn a_close_after_a_timeout_leaves_the_break_to_its_key() {
    use std::sync::atomic::Ordering::Relaxed;
    let region = env("ev-timeout-close");
    let engine = &region.engine;
    let (mut holder, mut opener) = (who(engine), who(engine));
    let mut req = lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
    req.break_ms = 30;
    let handle = open(engine, &mut holder, &req).1.handle;
    let slot = grant_of(engine, 1, 1, false);
    assert_ne!(slot, 0, "no lease to break");
    assert_eq!(open(engine, &mut opener, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    advance(engine, 60);
    assert_eq!(close(engine, &mut holder, handle).0, TNL_OK);
    assert_eq!(grant_of(engine, 1, 1, false), 0, "the lease went with its last open");
    assert_eq!(engine.grant_unread(slot).load(Relaxed), 0, "a freed grant slot links a break");
    assert_eq!(engine.ctx_s(holder.caller.ctx).stray_count.load(Relaxed), 1);
    engine.check().unwrap();
    assert_eq!(breaks(engine, &holder), vec![(CACHE_ALL, 0, EVF_TIMEOUT, 2)]);
    engine.check().unwrap();
}

/// S9.4, S4.6: when the holder read a lease's break before the close that
/// applies its timeout, the timeout's break is the grant's first unread
/// one. Its delivery then finds no break to replace. The grant goes in the
/// same transaction, so the break must wait in the chains for a later grant
/// of its key, and the freed grant slot must not link it.
#[test]
fn a_first_unread_break_of_a_grant_that_goes_waits_in_the_chains() {
    use std::sync::atomic::Ordering::Relaxed;
    let region = env("ev-timeout-first");
    let engine = &region.engine;
    let (mut holder, mut opener) = (who(engine), who(engine));
    let mut req = lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
    req.break_ms = 30;
    let handle = open(engine, &mut holder, &req).1.handle;
    let slot = grant_of(engine, 1, 1, false);
    assert_ne!(slot, 0, "no lease to break");
    assert_eq!(open(engine, &mut opener, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    // The break raised the grant's epoch from 1 to 2 (S4.3). Once it is
    // read, nothing of the grant's key is unread.
    assert_eq!(breaks(engine, &holder), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_eq!(engine.grant_unread(slot).load(Relaxed), 0, "the grant links an unread break");
    let strays = &engine.ctx_s(holder.caller.ctx).stray_count;
    assert_eq!(strays.load(Relaxed), 0, "a break waits in the chains");
    advance(engine, 60);
    assert_eq!(close(engine, &mut holder, handle).0, TNL_OK);
    assert_eq!(grant_of(engine, 1, 1, false), 0, "the lease went with its last open");
    assert_eq!(engine.grant_unread(slot).load(Relaxed), 0, "a freed grant slot links a break");
    assert_eq!(strays.load(Relaxed), 1, "the timeout's break is not in the chains");
    engine.check().unwrap();
    assert_eq!(breaks(engine, &holder), vec![(CACHE_ALL, 0, EVF_TIMEOUT, 2)]);
    engine.check().unwrap();
}

/// OPEN4_SHARE_ACCESS_READ, OPEN4_SHARE_ACCESS_WANT_READ_DELEG and
/// OPEN4_SHARE_DENY_WRITE (RFC 8881 18.16.1).
const NFS_READ: u32 = 0x1;
const NFS_WANT_READ_DELEG: u32 = 0x0100;
const NFS_DENY_WRITE: u32 = 0x2;

/// A durable NFS4 OPEN of client `key` that reads, denies writes and wants
/// a read delegation.
fn nfs_read(ino: u64, key: u64, cookie: u64) -> OpenArgs {
    let nfs_open =
        Nfs4Open { share_access: NFS_READ | NFS_WANT_READ_DELEG, share_deny: NFS_DENY_WRITE };
    let req = OpenReq {
        file: fid(ino),
        client: keys(key).0,
        cookie,
        flags: OPEN_DURABLE,
        ..OpenReq::nfs4(nfs_open)
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    args
}

/// The grant slot of NFS4 client `key`'s delegation of file `ino`, or 0.
fn deleg_slot(engine: &SimEngine, ino: u64, key: u64) -> u32 {
    let (bucket, stripe) = engine.file_place(&fid(ino));
    let file = engine.find_file(0, bucket, &fid(ino));
    if file == 0 {
        return 0;
    }
    let client = keys(key).0;
    engine.find_grant(0, stripe, file, &client, &client, true)
}

/// S9.4, S6.6: an open and a revoke apply their file's timeouts before they
/// purge orphans (S6.3). So when a delegation's recall times out while its
/// only open is a courtesy orphan, an open that the orphan's deny mode
/// refuses queues the timeout's break and drops the delegation in one
/// transaction. So does a revoke of orphans. The unread break then waits
/// for a later grant of its key, and the freed grant slot does not link it.
#[test]
fn a_purge_after_a_timeout_leaves_the_break_to_its_key() {
    use std::sync::atomic::Ordering::Relaxed;
    let region = env_cfg("ev-timeout-purge", |cfg| cfg.break_timeout_ms = 30);
    let engine = &region.engine;
    let (mut server, mut writer) = (who(engine), who(engine));
    for (ino, revoke) in [(1, false), (2, true)] {
        let opened = open(engine, &mut server, &nfs_read(ino, 5, ino)).1;
        assert_eq!(opened.granted, CACHE_READ, "file {}", ino);
        let slot = deleg_slot(engine, ino, 5);
        assert_ne!(slot, 0, "no delegation to recall, file {}", ino);
        // The delegation covers the open that the write conflicts with, so
        // the write recalls it (S3.4 step 4).
        let write_open = oreq(ino, TNL_WRITE, SHARE_ALL);
        assert_eq!(open(engine, &mut writer, &write_open).0, TNL_BREAK_PENDING, "file {}", ino);
        let status = engine.orphan_expired(&server.caller, &mut server.scratch, opened.handle, 0);
        assert_eq!(status, TNL_OK);
        advance(engine, 60);
        if revoke {
            let mut revoked = RevokeRes::default();
            let status = engine.fsid_revoke(
                &writer.caller,
                &mut writer.scratch,
                9,
                REVOKE_ORPHANS,
                &mut revoked,
            );
            assert_eq!((status, revoked.orphans), (TNL_OK, 1));
        } else {
            assert_eq!(open(engine, &mut writer, &write_open).0, TNL_OK);
        }
        assert_eq!(deleg_slot(engine, ino, 5), 0, "the delegation went with its orphan");
        assert_eq!(engine.grant_unread(slot).load(Relaxed), 0, "a freed grant slot links a break");
        assert_eq!(engine.ctx_s(server.caller.ctx).stray_count.load(Relaxed), 1, "file {}", ino);
        engine.check().unwrap();
        let got: Vec<_> = breaks(engine, &server).into_iter().map(|b| (b.0, b.1, b.2)).collect();
        assert_eq!(got, vec![(CACHE_READ, 0, EVF_TIMEOUT)], "file {}", ino);
        engine.check().unwrap();
    }
}

#[test]
fn a_reader_that_stalls_cannot_fill_the_table() {
    let region = env("ev-stall");
    let engine = &region.engine;
    let (mut reader, mut locker) = (who(engine), who(engine));
    let handle = open(engine, &mut locker, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let max = engine.layout.tables[TABLE_WAITER].count as usize;
    for i in 0..2 * max {
        let (status, opened) =
            open(engine, &mut reader, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
        assert_eq!(status, TNL_OK, "round {}", i);
        let mut conflict = LockReq::default();
        let mut token = 0;
        // A lock breaks read caching as a write does (S7.6).
        assert_eq!(
            engine.lock(
                &locker.caller,
                &mut locker.scratch,
                &lk(handle, 1, 0, 8, LK_EXCL),
                false,
                &mut token,
                &mut conflict
            ),
            TNL_OK,
            "round {}",
            i
        );
        assert_eq!(unlock(engine, &mut locker, &lk(handle, 1, 0, 8, 0)), TNL_OK);
        assert_eq!(close(engine, &mut reader, opened.handle).0, TNL_OK);
    }
    assert!(nodes(engine) < 8, "{} nodes in use", nodes(engine));
    assert_eq!(events(engine, &reader).len(), 1);
    engine.check().unwrap();
}

#[test]
fn home_moves_and_owner_ends() {
    let region = env("ev-home");
    let engine = &region.engine;
    let (mut holder, mut writer) = (who(engine), who(engine));
    let (proc, proc_gen) = (holder.caller.proc_, holder.caller.proc_gen);
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let other_thread =
        Who { caller: Caller::new(proc, proc_gen, ctx, ctx_gen), scratch: Scratch::new() };
    // holder's first context has an unread break that needs an ack. When that
    // context ends, the home moves and the second context gets the break
    // once.
    open(engine, &mut holder, &lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(open(engine, &mut writer, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    engine.ctx_detach(&holder.caller, holder.caller.ctx, holder.caller.ctx_gen);
    engine.check().unwrap();
    assert_eq!(breaks(engine, &other_thread), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    // Unread breaks go with their owner.
    let mut reader = who(engine);
    let handle = open(engine, &mut writer, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    for _ in 0..10 {
        open(engine, &mut reader, &lreq(2, TNL_READ, SHARE_ALL, 3, CACHE_READ));
        assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    }
    let before = nodes(engine);
    engine.reap_owner(&writer.caller, reader.caller.proc_, reader.caller.proc_gen, true);
    assert_eq!(nodes(engine), before - 1);
    engine.check().unwrap();
}

/// S4.4: an open whose key's grant has lost its home context takes the
/// home, and with it a break in progress. The same TNL_EV_BREAK goes to the
/// new home, which can then ack it as after a reconnect (S6.4).
#[test]
fn an_open_that_takes_a_dead_home_gets_the_break() {
    use std::sync::atomic::Ordering::Relaxed;
    let region = env("ev-open-home");
    let engine = &region.engine;
    let (mut holder, mut opener, mut taker) = (who(engine), who(engine), who(engine));
    // The open is persistent, because a durable open in a break closes at
    // its owner's end (S6.2). It is an NFS4 open, since an SMB2 open of a
    // file with an SMB2 persistent orphan is unavailable (S3.4 step 3).
    let mut req = nfs_read(1, 1, 11);
    req.flags |= OPEN_PERSIST;
    assert_eq!(open(engine, &mut holder, &req).1.granted, CACHE_READ);
    assert_eq!(
        open(engine, &mut opener, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).0,
        TNL_BREAK_PENDING
    );
    // When holder's owner ends, its open becomes an orphan and its grant's home
    // is gone.
    engine.reap_owner(&opener.caller, holder.caller.proc_, holder.caller.proc_gen, true);
    let delegation = || engine.grant(deleg_slot(engine, 1, 1));
    let breaking = |flags: u32| flags & GRANT_FLAG_BREAKING != 0;
    assert!(breaking(delegation().flags.load(Relaxed)), "the break ended with the owner");
    let (status, opened) = open(engine, &mut taker, &nfs_read(1, 1, 12));
    assert_eq!(status, TNL_OK);
    assert_eq!(opened.flags & OPEN_RES_BREAKING, OPEN_RES_BREAKING);
    assert_eq!(
        breaks(engine, &taker),
        vec![(CACHE_READ, 0, EVF_ACK, 2)],
        "the new home did not get the break"
    );
    let client = keys(1).0;
    let status = engine.break_ack(
        &taker.caller,
        &mut taker.scratch,
        &fid(1),
        KIND_NFS4,
        &client,
        &client,
        0,
    );
    assert_eq!(status, TNL_OK);
    assert_eq!(delegation().state.load(Relaxed), 0);
    assert!(!breaking(delegation().flags.load(Relaxed)));
    engine.check().unwrap();
}

/// S9.4, S4.1: a key names a grant only within its protocol. So a break of
/// an SMB2 lease does not replace the unread break of an NFS4 delegation of
/// the same key, also once the delegation went and its break waits for a
/// later grant of its key.
#[test]
fn a_break_replaces_no_break_of_the_other_protocol() {
    use std::sync::atomic::Ordering::Relaxed;
    let region = env("ev-protocol");
    let engine = &region.engine;
    let (mut holder, mut writer) = (who(engine), who(engine));
    // The lease breaks the delegation of its own key as another key's would.
    let req = rreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 5, CACHE_READ_WRITE);
    let delegation = open(engine, &mut holder, &req).1;
    assert_eq!(delegation.granted, CACHE_READ_WRITE);
    let req = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ);
    assert_eq!(open(engine, &mut holder, &req).0, TNL_BREAK_PENDING);
    assert_eq!(ack(engine, &mut holder, 1, 5, 0), TNL_OK);
    assert_eq!(open(engine, &mut holder, &req).1.granted, CACHE_READ);
    // The delegation goes with its open, and its unread break waits.
    assert_eq!(close(engine, &mut holder, delegation.handle).0, TNL_OK);
    assert_eq!(engine.ctx_s(holder.caller.ctx).stray_count.load(Relaxed), 1);
    let handle = open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    engine.check().unwrap();
    let mut got: Vec<(u32, u32)> = events(engine, &holder)
        .iter()
        .filter(|event| event.type_ == EV_BREAK)
        .map(|event| (event.kind, event.from))
        .collect();
    got.sort();
    let mut want = vec![(KIND_NFS4, CACHE_READ_WRITE), (KIND_SMB2, CACHE_READ)];
    want.sort();
    assert_eq!(got, want);
}

/// S6.4, S9.4: a reconnect leaves a lease's home in place while the home
/// holds a live open of the lease, and sends a break in progress again
/// only to a new home. MS-SMB2 3.3.4.7 sends one notification per break,
/// on the first available connection, and 3.3.5.9.12 sends again only one
/// that was never sent. So while the home holds its open, the later breaks
/// replace its unread one, and the reconnecting context gets none.
#[test]
fn a_reconnect_leaves_a_live_home_its_breaks() {
    let region = env("ev-reconnect-home");
    let engine = &region.engine;
    let (mut home, mut holder, mut writer, mut reconnector) =
        (who(engine), who(engine), who(engine), who(engine));
    // The home and a persistent open share a lease. The persistent open is
    // an orphan at its owner's end, even in a break (S6.2).
    let lease = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_ALL);
    assert_eq!(open(engine, &mut home, &lease).1.granted, CACHE_ALL);
    let mut persistent = durable(lease, 77);
    persistent.flags |= OPEN_PERSIST;
    assert_eq!(open(engine, &mut holder, &persistent).0, TNL_OK);
    let read_write = oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut writer, &read_write).0, TNL_BREAK_PENDING);
    engine.reap_owner(&writer.caller, holder.caller.proc_, holder.caller.proc_gen, true);
    let mut res = ReconnectRes::default();
    let status = reconnect(engine, &mut reconnector, KIND_SMB2, &keys(5).0, 77, &mut res);
    assert_eq!((status, res.flags), (TNL_OK, RECONNECT_BREAKING));
    // Three more breaks follow, each after the ack of the one before.
    assert_eq!(ack(engine, &mut home, 1, 5, CACHE_READ_HANDLE), TNL_OK);
    let handle = open(engine, &mut writer, &read_write).1.handle;
    let again = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ_HANDLE);
    for round in 0..3 {
        if round > 0 {
            assert_eq!(ack(engine, &mut home, 1, 5, 0), TNL_OK);
            assert_eq!(open(engine, &mut home, &again).1.granted, CACHE_READ_HANDLE);
        }
        assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    }
    engine.check().unwrap();
    let epoch = grant(engine, 1, 5).unwrap().3;
    assert_eq!(breaks(engine, &home), vec![(CACHE_READ_HANDLE, 0, EVF_ACK, epoch)]);
    assert_eq!(breaks(engine, &reconnector), vec![]);
    engine.check().unwrap();
}

/// S6.4, S4.4: a reconnect takes a lease's home from a live context that
/// has closed its open of the lease while no live context held another.
/// MS-SMB2 3.3.4.7 looks for the connection that a lease break goes on
/// among the lease's opens (Lease.LeaseOpens). So the reconnecting context
/// gets the break in progress again, and then the next break, each once.
#[test]
fn a_reconnect_takes_the_home_from_a_context_that_closed_its_open() {
    let region = env("ev-reconnect-closed");
    let engine = &region.engine;
    let (mut home, mut holder, mut writer, mut reconnector) =
        (who(engine), who(engine), who(engine), who(engine));
    let lease = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_ALL);
    let first = open(engine, &mut home, &lease).1;
    assert_eq!(first.granted, CACHE_ALL);
    let mut persistent = durable(lease, 77);
    persistent.flags |= OPEN_PERSIST;
    assert_eq!(open(engine, &mut holder, &persistent).0, TNL_OK);
    let read_write = oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut writer, &read_write).0, TNL_BREAK_PENDING);
    let epoch = grant(engine, 1, 5).unwrap().3;
    let first_break = (CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, epoch);
    assert_eq!(breaks(engine, &home), vec![first_break]);
    // The other open is an orphan when the home closes its own, so the home
    // lives on without one.
    engine.reap_owner(&writer.caller, holder.caller.proc_, holder.caller.proc_gen, true);
    assert_eq!(close(engine, &mut home, first.handle).0, TNL_OK);
    let mut res = ReconnectRes::default();
    let status = reconnect(engine, &mut reconnector, KIND_SMB2, &keys(5).0, 77, &mut res);
    assert_eq!((status, res.flags), (TNL_OK, RECONNECT_BREAKING));
    assert_eq!(breaks(engine, &reconnector), vec![first_break]);
    assert_eq!(ack(engine, &mut reconnector, 1, 5, CACHE_READ_HANDLE), TNL_OK);
    let handle = open(engine, &mut writer, &read_write).1.handle;
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    engine.check().unwrap();
    let epoch = grant(engine, 1, 5).unwrap().3;
    assert_eq!(breaks(engine, &reconnector), vec![(CACHE_READ_HANDLE, 0, EVF_ACK, epoch)]);
    assert_eq!(breaks(engine, &home), vec![]);
    engine.check().unwrap();
}

/// S4.4: when the home closes its last open of a lease while another live
/// context holds one, that context becomes the home. MS-SMB2 3.3.4.7 looks
/// for the connection that a lease break goes on among the lease's opens.
/// The new home gets the break in progress again, and then the next break,
/// each once.
#[test]
fn a_close_moves_the_home_to_another_open_of_the_lease() {
    let region = env("ev-close-home");
    let engine = &region.engine;
    let (mut home, mut other, mut writer) = (who(engine), who(engine), who(engine));
    let lease = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_ALL);
    let first = open(engine, &mut home, &lease).1;
    assert_eq!(first.granted, CACHE_ALL);
    assert_eq!(open(engine, &mut other, &lease).1.granted, CACHE_ALL);
    let read_write = oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut writer, &read_write).0, TNL_BREAK_PENDING);
    let epoch = grant(engine, 1, 5).unwrap().3;
    let first_break = (CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, epoch);
    assert_eq!(breaks(engine, &home), vec![first_break]);
    assert_eq!(close(engine, &mut home, first.handle).0, TNL_OK);
    assert_eq!(breaks(engine, &other), vec![first_break]);
    assert_eq!(ack(engine, &mut other, 1, 5, CACHE_READ_HANDLE), TNL_OK);
    let handle = open(engine, &mut writer, &read_write).1.handle;
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    engine.check().unwrap();
    let epoch = grant(engine, 1, 5).unwrap().3;
    assert_eq!(breaks(engine, &other), vec![(CACHE_READ_HANDLE, 0, EVF_ACK, epoch)]);
    assert_eq!(breaks(engine, &home), vec![]);
    engine.check().unwrap();
}

/// S4.4: an open that joins a lease whose home holds no live open of it
/// takes the home, and with it the break in progress. The home closed its
/// open when the only other open belonged to a context that had ended,
/// whose process lives on.
#[test]
fn an_open_takes_the_home_from_a_home_without_an_open() {
    let region = env("ev-join-home");
    let engine = &region.engine;
    let (mut home, mut ended, mut joiner, mut writer) =
        (who(engine), who(engine), who(engine), who(engine));
    // The ended context's process keeps another context, so its open lives.
    let (proc, proc_gen) = (ended.caller.proc_, ended.caller.proc_gen);
    engine.ctx_attach(proc, proc_gen).unwrap();
    let lease = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_ALL);
    let first = open(engine, &mut home, &lease).1;
    assert_eq!(first.granted, CACHE_ALL);
    assert_eq!(open(engine, &mut ended, &lease).1.granted, CACHE_ALL);
    let read_write = oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut writer, &read_write).0, TNL_BREAK_PENDING);
    let epoch = grant(engine, 1, 5).unwrap().3;
    let first_break = (CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, epoch);
    assert_eq!(breaks(engine, &home), vec![first_break]);
    engine.ctx_detach(&ended.caller, ended.caller.ctx, ended.caller.ctx_gen);
    assert_eq!(close(engine, &mut home, first.handle).0, TNL_OK);
    let joined = open(engine, &mut joiner, &lease).1;
    assert_eq!(joined.flags & OPEN_RES_BREAKING, OPEN_RES_BREAKING);
    assert_eq!(breaks(engine, &joiner), vec![first_break]);
    assert_eq!(ack(engine, &mut joiner, 1, 5, CACHE_READ_HANDLE), TNL_OK);
    let handle = open(engine, &mut writer, &read_write).1.handle;
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    engine.check().unwrap();
    let epoch = grant(engine, 1, 5).unwrap().3;
    assert_eq!(breaks(engine, &joiner), vec![(CACHE_READ_HANDLE, 0, EVF_ACK, epoch)]);
    assert_eq!(breaks(engine, &home), vec![]);
    engine.check().unwrap();
}

/// S4.4: the home stays while it holds a live open of the lease, whichever
/// other opens close, its own included.
#[test]
fn the_home_stays_while_it_holds_an_open() {
    let region = env("ev-home-stays");
    let engine = &region.engine;
    let (mut home, mut other, mut writer) = (who(engine), who(engine), who(engine));
    let lease = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ);
    let first = open(engine, &mut home, &lease).1;
    assert_eq!(open(engine, &mut home, &lease).1.granted, CACHE_READ);
    let second = open(engine, &mut other, &lease).1;
    let third = open(engine, &mut other, &lease).1;
    assert_eq!(close(engine, &mut other, second.handle).0, TNL_OK);
    assert_eq!(close(engine, &mut home, first.handle).0, TNL_OK);
    let handle = open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    engine.check().unwrap();
    let epoch = grant(engine, 1, 5).unwrap().3;
    assert_eq!(breaks(engine, &home), vec![(CACHE_READ, 0, 0, epoch)]);
    assert_eq!(breaks(engine, &other), vec![]);
    assert_eq!(close(engine, &mut other, third.handle).0, TNL_OK);
    engine.check().unwrap();
}

/// S4.4: a break that finds its home holding no live open of the lease, while
/// a live context holds one, goes to that context, as `live_home` picks it.
/// No call leaves such a home in place, so the test sets the home itself.
#[test]
fn a_break_moves_the_home_from_a_home_without_an_open() {
    let region = env("ev-break-home");
    let engine = &region.engine;
    let (mut home, mut other, mut writer, bare) =
        (who(engine), who(engine), who(engine), who(engine));
    let lease = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ);
    assert_eq!(open(engine, &mut home, &lease).1.granted, CACHE_READ);
    assert_eq!(open(engine, &mut other, &lease).1.granted, CACHE_READ);
    let grant_slot = grant_of(engine, 1, 5, false);
    let mut txn = engine.begin(engine.file_place(&fid(1)).1, &bare.caller);
    engine.set_home(&mut txn, grant_slot, bare.caller.ctx, bare.caller.ctx_gen);
    engine.note_home_open(&mut txn, grant_slot, false);
    assert!(txn.done());
    let handle = open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    engine.check().unwrap();
    let epoch = grant(engine, 1, 5).unwrap().3;
    assert_eq!(breaks(engine, &other), vec![(CACHE_READ, 0, 0, epoch)]);
    assert_eq!(breaks(engine, &bare), vec![]);
    assert_eq!(breaks(engine, &home), vec![]);
}

/// S9.4: a later break of a grant finds the context's unread break of it,
/// which its grant links or the context's chains hold (unread.rs). When a
/// grant's home moves to a live context with an unread break left in the
/// old one, the new home's later breaks leave the old home's link in
/// place, so each context holds one unread break and reads one.
#[test]
fn a_new_homes_breaks_leave_the_old_homes_unread_break() {
    let region = env("ev-two-homes");
    let engine = &region.engine;
    let (mut old_home, new_home, mut writer) = (who(engine), who(engine), who(engine));
    let lease = lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ);
    assert_eq!(open(engine, &mut old_home, &lease).1.granted, CACHE_READ);
    let handle = open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    // The test moves the home itself.
    let grant_slot = grant_of(engine, 1, 5, false);
    let mut txn = engine.begin(engine.file_place(&fid(1)).1, &new_home.caller);
    engine.set_home(&mut txn, grant_slot, new_home.caller.ctx, new_home.caller.ctx_gen);
    assert!(txn.done());
    for _ in 0..2 {
        assert_eq!(open(engine, &mut old_home, &lease).1.granted, CACHE_READ);
        assert_eq!(write(engine, &mut writer, handle), TNL_OK);
    }
    engine.check().unwrap();
    assert_eq!(breaks(engine, &old_home).len(), 1);
    assert_eq!(breaks(engine, &new_home).len(), 1);
    engine.check().unwrap();
}
