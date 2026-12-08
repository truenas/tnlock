// SPDX-License-Identifier: LGPL-3.0-or-later
//! check() refuses the states it is there to catch. Each test makes such a
//! state by hand, as a bug would leave it.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;

/// S4.6: check() refuses a stripe's earliest-deadline word that is empty
/// or later than a deadline of one of its files, because the sweep would
/// never apply that timeout. An earlier word is allowed.
#[test]
fn a_stripe_word_past_a_file_deadline_is_refused() {
    let region = env("check-deadline");
    let engine = &region.engine;
    let (mut holder, mut writer) = (who(engine), who(engine));
    open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_ALL));
    // A write open breaks write caching. The break has a timeout.
    assert_eq!(
        open(engine, &mut writer, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).0,
        TNL_BREAK_PENDING
    );
    let (bucket, stripe) = engine.file_place(&fid(1));
    let deadline = engine.file(engine.find_file(0, bucket, &fid(1))).deadline.load(Relaxed);
    let stripe_word = engine.exp(stripe);
    let word = stripe_word.load(Relaxed);
    assert!(deadline != 0 && word != 0 && word <= deadline);
    engine.check().unwrap();
    for bad in [0, deadline + 1] {
        stripe_word.store(bad, Relaxed);
        assert!(
            engine.check().is_err(),
            "a stripe word of {} passed against a deadline of {}",
            bad,
            deadline
        );
    }
    stripe_word.store(deadline - 1, Relaxed);
    engine.check().unwrap();
    stripe_word.store(word, Relaxed);
}

/// S7.10: a close removes an open's locks only while the open counts some.
/// So check() refuses an open whose lock count is not the number of locks
/// that name it, whether the count is too low or too high.
#[test]
fn an_open_whose_lock_count_differs_from_its_locks_is_refused() {
    let region = env("check-open-locks");
    let engine = &region.engine;
    let mut owner = who(engine);
    let handle = open(engine, &mut owner, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut owner, &lk(handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    let open_slot = engine.open_s(engine.my_open(&owner.caller, handle));
    assert_eq!(open_slot.lock_count.load(Relaxed), 1);
    engine.check().unwrap();
    for bad in [0, 2] {
        open_slot.lock_count.store(bad, Relaxed);
        assert!(engine.check().is_err(), "an open with one lock that counts {} passed", bad);
    }
    open_slot.lock_count.store(1, Relaxed);
    engine.check().unwrap();
}

/// S9.4: check() refuses an unread break that a later break of its grant
/// cannot find because the grant's link to it is lost. It also refuses the
/// two unread breaks of one grant that follow from that.
#[test]
fn an_unread_break_no_later_break_finds_is_refused() {
    let region = env("check-unread");
    let engine = &region.engine;
    let (mut holder, mut breaker) = (who(engine), who(engine));
    open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_ALL));
    let handle = open(engine, &mut breaker, &oreq(1, 0, 0)).1.handle;
    // The holder acks a break to read and write caching before it reads the
    // break.
    assert_eq!(brk(engine, &mut breaker, handle, BREAK_NAME).0, TNL_BREAK_PENDING);
    assert_eq!(ack(engine, &mut holder, 1, 1, CACHE_READ_WRITE), TNL_OK);
    engine.check().unwrap();
    let (bucket, stripe) = engine.file_place(&fid(1));
    let (client, lease) = keys(1);
    let grant =
        engine.find_grant(0, stripe, engine.find_file(0, bucket, &fid(1)), &client, &lease, false);
    let link = engine.grant_unread(grant).load(Relaxed);
    assert_ne!(link, 0);
    engine.grant_unread(grant).store(0, Relaxed);
    assert!(engine.check().is_err(), "an unread break no grant links and no chain holds passed");
    // A later break of the grant cannot find the unread one, so it queues a
    // second.
    assert_eq!(brk(engine, &mut breaker, handle, BREAK_DATA).0, TNL_BREAK_PENDING);
    assert!(engine.check().is_err(), "two unread breaks of one grant passed");
    assert_eq!(breaks(engine, &holder).len(), 2);
    assert_eq!(ack(engine, &mut holder, 1, 1, 0), TNL_OK);
    engine.check().unwrap();
}

/// The break nodes queued for context `ctx`, oldest first.
fn queued_breaks(engine: &SimEngine, ctx: u32) -> Vec<u32> {
    let mut nodes = Vec::new();
    let mut node = engine.ctx_s(ctx).head.load(Relaxed);
    while engine.valid_idx(tnl_core::layout::TABLE_WAITER, node) {
        if engine.waiter(node).event.get().type_ == EV_BREAK {
            nodes.push(node);
        }
        node = engine.waiter(node).next.load(Relaxed);
    }
    nodes
}

/// S9.4, S4.1: a key names a grant only within its protocol. So one unread
/// break each of an SMB2 lease and an NFS4 delegation of one key on one
/// file is a legal state. Two unread breaks of one protocol of that key
/// are two of one grant, and check() refuses them.
#[test]
fn an_unread_break_of_each_protocol_of_one_key_is_taken() {
    let region = env("check-protocol");
    let engine = &region.engine;
    let (mut holder, mut breaker) = (who(engine), who(engine));
    // Each grant holds read caching, which the other's open leaves alone.
    assert_eq!(open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ)).0, TNL_OK);
    assert_eq!(open(engine, &mut holder, &rreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ)).0, TNL_OK);
    let handle = open(engine, &mut breaker, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut breaker, handle, BREAK_DATA).0, TNL_BREAK_PENDING);
    let nodes = queued_breaks(engine, holder.caller.ctx);
    assert_eq!(nodes.len(), 2, "each grant has its break");
    engine.check().unwrap();
    let kind = engine.waiter(nodes[0]).event.get().kind;
    engine.waiter(nodes[1]).event.update(|event| event.kind = kind);
    let message = engine.check().expect_err("two unread breaks of one grant passed");
    assert!(message.contains("two unread breaks of one grant"), "{}", message);
}

/// S4.1, S9.4: a key names a grant only within its protocol, so a grant
/// links only an unread break of its own protocol. check() refuses a link
/// that is wrong in its protocol alone, as a grant slot that the other
/// protocol of its key took over would leave it.
#[test]
fn a_grant_that_links_the_other_protocols_break_is_refused() {
    let region = env("check-link-protocol");
    let engine = &region.engine;
    let (mut holder, mut reader) = (who(engine), who(engine));
    // Each grant holds read caching, which the other's open leaves alone.
    assert_eq!(open(engine, &mut holder, &lreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ)).0, TNL_OK);
    assert_eq!(open(engine, &mut holder, &rreq(1, TNL_READ, SHARE_ALL, 5, CACHE_READ)).0, TNL_OK);
    let (recall, lease) = (grant_of(engine, 1, 5, true), grant_of(engine, 1, 5, false));
    assert!(recall != 0 && lease != 0, "grants {} {}", recall, lease);
    let handle = open(engine, &mut reader, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut reader, handle, BREAK_DATA).0, TNL_BREAK_PENDING);
    let (recall_node, lease_node) =
        (engine.grant_unread(recall).load(Relaxed), engine.grant_unread(lease).load(Relaxed));
    assert!(recall_node != 0 && lease_node != 0, "nodes {} {}", recall_node, lease_node);
    let kind_of = |node: u32| engine.waiter(node).event.get().kind;
    assert_eq!((kind_of(recall_node), kind_of(lease_node)), (KIND_NFS4, KIND_SMB2));
    engine.check().unwrap();
    // The two breaks share their file, client and lease, so swapping them
    // between the grants leaves the protocol as their only fault. A node
    // names the grant that links it, so each moves with its link.
    engine.grant_unread(recall).store(lease_node, Relaxed);
    engine.grant_unread(lease).store(recall_node, Relaxed);
    engine.waiter(lease_node).file.store(recall, Relaxed);
    engine.waiter(recall_node).file.store(lease, Relaxed);
    let message = engine.check().expect_err("a link to a break of the other protocol passed");
    assert!(message.contains("links an unread break"), "{}", message);
    engine.grant_unread(recall).store(recall_node, Relaxed);
    engine.grant_unread(lease).store(lease_node, Relaxed);
    engine.waiter(lease_node).file.store(lease, Relaxed);
    engine.waiter(recall_node).file.store(recall, Relaxed);
    engine.check().unwrap();
}
