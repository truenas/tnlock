// SPDX-License-Identifier: LGPL-3.0-or-later
//! A break with BREAK_NO_HOLD breaks as the call without the flag does, and
//! makes no hold (S4.7). On a quiet file it answers without the lock
//! (FileSlot::quiet). A grant that gets caching and a wait's hold end the
//! quiet before a later break looks.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::opens::handle_parts;

const WRITE: u32 = BREAK_DATA | BREAK_NO_HOLD;

fn quiet(engine: &SimEngine, handle: u64) -> u32 {
    engine.file(handle_parts(handle).1).quiet.load(Relaxed)
}

/// The holder dies in the middle of a transaction. Its Txn has no Drop, so
/// its log stays active, as a SIGKILL leaves it.
fn die<P: tnl_core::Platform>(_txn: tnl_core::engine::Txn<'_, P>) {}

fn broke(engine: &SimEngine, who: &Who) -> Vec<(u32, u32)> {
    breaks(engine, who).iter().map(|&(from, to, _, _)| (from, to)).collect()
}

/// S4.7: a break without a hold revokes read caching as the break without
/// the flag does (MS-SMB2 3.3.1.4), and holds nothing. So a lease that comes
/// after the break gets read caching.
#[test]
fn a_break_without_a_hold_breaks_and_holds_nothing() {
    let region = env("quiet-nohold");
    let engine = &region.engine;
    let (mut reader, mut writer, mut other) = (who(engine), who(engine), who(engine));
    let read = open(engine, &mut reader, &lreq(1, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1;
    assert_eq!(read.granted, CACHE_READ);
    let handle = open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut writer, handle, WRITE), (TNL_OK, 0));
    assert_eq!(broke(engine, &reader), [(CACHE_READ, 0)]);
    let opened = open(engine, &mut other, &lreq(1, TNL_READ, SHARE_ALL, 8, CACHE_READ)).1;
    assert_eq!(opened.granted, CACHE_READ, "the break held read caching");
    engine.check().unwrap();
}

/// S4.11: a break without a hold leaves the hold of an earlier break
/// through the same handle until tnl_break_end.
#[test]
fn a_break_without_a_hold_leaves_earlier_holds() {
    let region = env("quiet-earlier");
    let engine = &region.engine;
    let (mut writer, mut other) = (who(engine), who(engine));
    let handle = open(engine, &mut writer, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut writer, handle, BREAK_DATA).0, TNL_OK);
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(open(engine, &mut other, &lreq(2, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted, 0);
    assert_eq!(engine.break_end(&writer.caller, &mut writer.scratch, handle), TNL_OK);
    assert_eq!(
        open(engine, &mut other, &lreq(2, TNL_READ, SHARE_ALL, 8, CACHE_READ)).1.granted,
        CACHE_READ
    );
    engine.check().unwrap();
}

/// S4.7: the flag names no change, so alone, or with an unknown bit, it is
/// invalid. It joins each change.
#[test]
fn the_flag_needs_a_known_change() {
    let region = env("quiet-invalid");
    let engine = &region.engine;
    let mut writer = who(engine);
    let handle = open(engine, &mut writer, &oreq(3, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut writer, handle, BREAK_NO_HOLD).0, TNL_INVALID);
    assert_eq!(brk(engine, &mut writer, handle, WRITE | 0x10).0, TNL_INVALID);
    for what in [BREAK_DATA, BREAK_NAME, BREAK_ATTR, BREAK_SECURITY] {
        assert_eq!(brk(engine, &mut writer, handle, what | BREAK_NO_HOLD).0, TNL_OK);
    }
    engine.check().unwrap();
}

/// A break without a hold that finds nothing to break makes the file quiet.
/// Then the fast path answers for the caller's open, and for no stale or
/// other process's handle.
#[test]
fn a_file_with_nothing_to_break_becomes_quiet() {
    let region = env("quiet-becomes");
    let engine = &region.engine;
    let (mut writer, mut other) = (who(engine), who(engine));
    let handle = open(engine, &mut writer, &oreq(4, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(quiet(engine, handle), 0);
    assert!(!engine.break_fast(&writer.caller, handle));
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(quiet(engine, handle), 1);
    assert!(engine.break_fast(&writer.caller, handle));
    assert!(!engine.break_fast(&other.caller, handle), "another process's handle");
    // A hold of an open is no wait, and a grant at 0 has no caching.
    assert_eq!(brk(engine, &mut writer, handle, BREAK_DATA).0, TNL_OK);
    assert_eq!(open(engine, &mut other, &lreq(4, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted, 0);
    assert!(engine.break_fast(&writer.caller, handle));
    engine.check().unwrap();
    assert_eq!(close(engine, &mut writer, handle).0, TNL_OK);
    assert!(!engine.break_fast(&writer.caller, handle), "a closed handle");
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_NOT_FOUND);
}

/// A grant that gets caching ends the quiet at once, so the next break
/// without a hold breaks it. The grant may be new, or one whose key keeps
/// an open after its caching went (S4.8).
#[test]
fn a_grant_that_gets_caching_ends_the_quiet() {
    let region = env("quiet-grant");
    let engine = &region.engine;
    let (mut reader, mut writer) = (who(engine), who(engine));
    let handle = open(engine, &mut writer, &oreq(5, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(quiet(engine, handle), 1);
    let read = lreq(5, TNL_READ, SHARE_ALL, 7, CACHE_READ);
    assert_eq!(open(engine, &mut reader, &read).1.granted, CACHE_READ);
    assert_eq!(quiet(engine, handle), 0, "a new grant left the file quiet");
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(broke(engine, &reader), [(CACHE_READ, 0)]);
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(quiet(engine, handle), 1);
    assert_eq!(grant(engine, 5, 7).map(|g| g.0), Some(0));
    assert_eq!(open(engine, &mut reader, &read).1.granted, CACHE_READ);
    assert_eq!(quiet(engine, handle), 0, "a grant that got caching again left the file quiet");
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(broke(engine, &reader), [(CACHE_READ, 0)]);
    engine.check().unwrap();
}

/// A break that leaves a grant's caching, such as a change of attributes
/// under a lease with read caching, leaves the file not quiet. So the next
/// write still breaks the lease (S4.7).
#[test]
fn a_break_that_leaves_caching_keeps_the_file_not_quiet() {
    let region = env("quiet-leaves");
    let engine = &region.engine;
    let (mut reader, mut writer) = (who(engine), who(engine));
    let read = lreq(11, TNL_READ, SHARE_ALL, 7, CACHE_READ);
    assert_eq!(open(engine, &mut reader, &read).1.granted, CACHE_READ);
    let handle = open(engine, &mut writer, &oreq(11, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    for what in [BREAK_ATTR, BREAK_NAME, BREAK_SECURITY] {
        assert_eq!(brk(engine, &mut writer, handle, what | BREAK_NO_HOLD).0, TNL_OK);
        assert_eq!(quiet(engine, handle), 0, "a lease with read caching left the file quiet");
    }
    assert!(broke(engine, &reader).is_empty());
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(broke(engine, &reader), [(CACHE_READ, 0)]);
    engine.check().unwrap();
}

/// S4.11: a break without a hold that waits holds as a wait. Its retry goes
/// through the lock and ends that hold, so another key then gets read
/// caching.
#[test]
fn a_wait_ends_the_quiet_until_its_retry() {
    let region = env("quiet-wait");
    let engine = &region.engine;
    let (mut owner, mut writer, mut other) = (who(engine), who(engine), who(engine));
    let all = lreq(6, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
    assert_eq!(open(engine, &mut owner, &all).1.granted, CACHE_ALL);
    let handle = open(engine, &mut writer, &oreq(6, 0, SHARE_ALL)).1.handle;
    let (status, token) = brk(engine, &mut writer, handle, WRITE);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(quiet(engine, handle), 0);
    assert_eq!(ack(engine, &mut owner, 6, 1, 0), TNL_OK);
    assert_eq!(retries(engine, &writer), [token]);
    assert_eq!(open(engine, &mut other, &lreq(6, TNL_READ, SHARE_ALL, 8, CACHE_READ)).1.granted, 0);
    // A break of another context finds the wait's hold, so the file stays
    // not quiet.
    let third = open(engine, &mut other, &oreq(6, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut other, third, WRITE).0, TNL_OK);
    assert_eq!(quiet(engine, handle), 0, "a wait's hold left the file quiet");
    assert!(!engine.break_fast(&writer.caller, handle), "the retry skipped the lock");
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(
        open(engine, &mut other, &lreq(6, TNL_READ, SHARE_ALL, 9, CACHE_READ)).1.granted,
        CACHE_READ
    );
    engine.check().unwrap();
}

/// Inside a combiner's transaction a break without a hold leaves the file
/// as it is, since what is in flight there may still roll back.
#[test]
fn a_break_inside_a_combiners_transaction_makes_nothing_quiet() {
    let region = env("quiet-nested");
    let engine = &region.engine;
    let mut writer = who(engine);
    let handle = open(engine, &mut writer, &oreq(7, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let stripe = engine.file_place(&fid(7)).1;
    let outer = engine.begin(stripe, &writer.caller);
    engine.hold(stripe, &writer.caller);
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    engine.unhold(&writer.caller);
    assert!(outer.done());
    assert_eq!(quiet(engine, handle), 0);
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(quiet(engine, handle), 1);
    engine.check().unwrap();
}

/// S1.6: a holder that dies after a grant got caching leaves the file not
/// quiet. The repair undoes the change, and the break after it makes the
/// file quiet again.
#[test]
fn a_holder_that_dies_after_a_grant_got_caching_leaves_the_file_not_quiet() {
    let region = env("quiet-dies");
    let engine = &region.engine;
    let (mut reader, mut writer, dying) = (who(engine), who(engine), who(engine));
    let read = lreq(8, TNL_READ, SHARE_ALL, 7, CACHE_READ);
    assert_eq!(open(engine, &mut reader, &read).1.granted, CACHE_READ);
    let handle = open(engine, &mut writer, &oreq(8, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(quiet(engine, handle), 1);
    let (file, stripe) = (handle_parts(handle).1, engine.file_place(&fid(8)).1);
    let mut txn = engine.begin(stripe, &dying.caller);
    engine.grant_set_state(&mut txn, file, grant_of(engine, 8, 7, false), CACHE_READ);
    assert_eq!(quiet(engine, handle), 0);
    die(txn);
    let caller = &dying.caller;
    engine.recover(0, stripe, caller.identity, caller.identity, caller.shard);
    engine.unlock_stripe(stripe);
    assert_eq!(grant(engine, 8, 7).map(|g| g.0), Some(0), "the repair kept the caching");
    assert_eq!(quiet(engine, handle), 0, "the repair brought back the quiet");
    assert_eq!(brk(engine, &mut writer, handle, WRITE).0, TNL_OK);
    assert_eq!(quiet(engine, handle), 1);
    assert_eq!(broke(engine, &reader), [(CACHE_READ, 0)]);
    engine.check().unwrap();
}

/// A break that changed something leaves the quiet to a later one, since
/// its own transaction may still roll back.
#[test]
fn a_break_that_changed_something_makes_nothing_quiet() {
    let region = env("quiet-changed");
    let engine = &region.engine;
    let (mut reader, mut writer, dying) = (who(engine), who(engine), who(engine));
    let read = lreq(10, TNL_READ, SHARE_ALL, 7, CACHE_READ);
    assert_eq!(open(engine, &mut reader, &read).1.granted, CACHE_READ);
    let handle = open(engine, &mut writer, &oreq(10, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let (file, stripe) = (handle_parts(handle).1, engine.file_place(&fid(10)).1);
    let mut txn = engine.begin(stripe, &dying.caller);
    engine.grant_set_state(&mut txn, file, grant_of(engine, 10, 7, false), 0);
    engine.mark_quiet(&mut txn, file);
    assert_eq!(quiet(engine, handle), 0, "a change in flight made the file quiet");
    die(txn);
    let caller = &dying.caller;
    engine.recover(0, stripe, caller.identity, caller.identity, caller.shard);
    engine.unlock_stripe(stripe);
    assert_eq!(grant(engine, 10, 7).map(|g| g.0), Some(CACHE_READ));
    engine.check().unwrap();
}

/// The check finds a quiet file that has a grant with caching.
#[test]
fn the_check_finds_a_quiet_file_with_caching() {
    let region = env("quiet-check");
    let engine = &region.engine;
    let mut reader = who(engine);
    let read = open(engine, &mut reader, &lreq(9, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1;
    engine.file(handle_parts(read.handle).1).quiet.store(1, Relaxed);
    let found = engine.check().unwrap_err();
    assert!(found.contains("a quiet file with caching or a wait hold"), "{}", found);
}
