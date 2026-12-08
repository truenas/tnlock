// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests kill owners and check that the engine notices through
//! liveness as the library sees it, not in daemon mode. Each test kills a
//! process slot on its platform. A dead holder's stripe lock is taken over
//! and its transaction undone. A dead owner's exclusive open gives way to
//! the next open (S1.6). A sweep ends a dead owner that nobody touches.

mod common;
use common::*;
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::layout::*;

use std::sync::atomic::Ordering::Relaxed;
/// The holder dies in the middle of a transaction. A Txn has no Drop, so
/// its lock stays held and its log active, as a SIGKILL leaves them.
fn die(_txn: tnl_core::engine::Txn<'_, Sim>) {}

#[test]
fn a_dead_holders_lock_is_taken_over_and_undone() {
    let region = env("live-lock");
    let engine = &region.engine;
    let (mut holder, waiter) = (who(engine), who(engine));
    let handle = open(engine, &mut holder, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let file = engine.open_s(engine.my_open(&holder.caller, handle)).file.load(Relaxed);
    let stripe = engine.file_place(&engine.file(file).id.get()).1;
    // holder changes the file under its lock and dies before the commit.
    let mut txn = engine.begin(stripe, &holder.caller);
    txn.touch(engine.file(file));
    engine.file(file).open_count.store(77, Relaxed);
    die(txn);
    engine.platform.kill(holder.caller.proc_);
    // waiter waits, finds the holder dead, takes the lock and undoes its work.
    let start = Instant::now();
    let txn = engine.begin(stripe, &waiter.caller);
    assert!(txn.done());
    assert!(start.elapsed() < Duration::from_secs(2), "the takeover took {:?}", start.elapsed());
    assert_eq!(engine.file(file).open_count.load(Relaxed), 1, "the dead holder's change stayed");
    engine.reap_owner(&waiter.caller, holder.caller.proc_, holder.caller.proc_gen, false);
    engine.check().unwrap();
}

#[test]
fn a_dead_owners_open_gives_way() {
    let region = env("live-open");
    let engine = &region.engine;
    let (mut owner, mut opener) = (who(engine), who(engine));
    assert_eq!(open(engine, &mut owner, &oreq(2, TNL_READ | TNL_WRITE, 0)).0, TNL_OK);
    assert_eq!(open(engine, &mut opener, &oreq(2, TNL_READ, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    engine.platform.kill(owner.caller.proc_);
    let start = Instant::now();
    loop {
        let status = open(engine, &mut opener, &oreq(2, TNL_READ, SHARE_ALL)).0;
        if status == TNL_OK {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "the dead owner's open still conflicts ({})",
            status
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    engine.check().unwrap();
}

#[test]
fn a_sweep_ends_an_owner_nobody_touches() {
    let region = env("live-sweep");
    let engine = &region.engine;
    let (owner, sweeper) = (who(engine), who(engine));
    let key = Key { hi: 3, lo: 3 };
    assert_eq!(engine.rec_put(&owner.caller, 1, &key, b"mine", REC_OWNED), TNL_OK);
    engine.platform.kill(owner.caller.proc_);
    let start = Instant::now();
    let mut buf = [0u8; 8];
    let mut len = 0u32;
    while engine.proc_slot(owner.caller.proc_).state.load(std::sync::atomic::Ordering::Acquire)
        != PROC_FREE
    {
        assert!(start.elapsed() < Duration::from_secs(1), "no sweep ended the dead owner");
        engine.maybe_sweep(&sweeper.caller);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        engine.rec_get(&sweeper.caller, 1, &key, &mut buf, &mut len),
        TNL_NOT_FOUND,
        "the dead owner's record stayed"
    );
    engine.check().unwrap();
}

/// S6.1, S1.6: a durable open finds its cookie held by an open of a dead
/// owner. It ends that owner, whose open closes with it, and then gets the
/// cookie.
#[test]
fn a_dead_owners_cookie_gives_way() {
    let region = env("live-cookie");
    let engine = &region.engine;
    let (mut owner, mut opener) = (who(engine), who(engine));
    let mut req = oreq(4, TNL_READ, SHARE_ALL);
    req.client = Key { hi: 5, lo: 5 };
    req.flags = OPEN_DURABLE;
    req.cookie = 41;
    assert_eq!(open(engine, &mut owner, &req).0, TNL_OK);
    assert_eq!(open(engine, &mut opener, &req).0, TNL_EXISTS);
    engine.platform.kill(owner.caller.proc_);
    let start = Instant::now();
    loop {
        let status = open(engine, &mut opener, &req).0;
        if status == TNL_OK {
            break;
        }
        assert_eq!(status, TNL_EXISTS);
        assert!(start.elapsed() < Duration::from_secs(1), "the dead owner's cookie still holds");
        std::thread::sleep(Duration::from_millis(2));
    }
    engine.check().unwrap();
}
