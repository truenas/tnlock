// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests race an event's delivery against its context. In one, a
//! repair delivers an event again through deliver_node with `again` while
//! the context's reader takes and frees that node. In the other, a late
//! deliverer holds the inbox lock across the context's end and the next
//! attach of its slot.

mod common;
use common::*;
use std::sync::mpsc::channel;
use tnl_core::abi::*;
use tnl_core::layout::*;

use std::sync::atomic::Ordering::Relaxed;
/// A deliverer that died between linking its node and marking it queued
/// leaves the node in the queue as NODE_PENDING. Its repair waits for the
/// inbox lock. If the reader takes the node and frees it meanwhile, the
/// repair must not link the freed slot back into the queue.
#[test]
fn a_repair_does_not_queue_a_node_the_reader_freed() {
    let region = env("deliver-again");
    let engine = &region.engine;
    let (mut reader, mut breaker) = (who(engine), who(engine));
    open(engine, &mut reader, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
    let handle = open(engine, &mut breaker, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut breaker, handle, BREAK_DATA).0, TNL_OK);
    let ctx = reader.caller.ctx;
    let node = engine.ctx_s(ctx).head.load(Relaxed);
    assert_ne!(node, 0, "no break queued");
    let node_gen = engine.slot_hdr(TABLE_WAITER, node).gen.load(Relaxed);
    // A dead deliverer leaves the node linked but not yet marked queued.
    engine.waiter(node).kind.store(NODE_PENDING, Relaxed);
    // reader holds the inbox lock, and the repair waits on it. When the repair
    // asks whether reader lives, the hook lets reader drain the queue before
    // the repair goes on.
    engine.inbox_lock(0, ctx, reader.caller.identity);
    let (asked, asked_rx) = channel();
    let (drained, drained_rx) = channel::<()>();
    *engine.platform.on_alive.lock().unwrap() = Some(Box::new(move |_slot| {
        asked.send(()).unwrap();
        drained_rx.recv().unwrap();
    }));
    let (identity, shard) = (breaker.caller.identity, breaker.caller.shard);
    std::thread::scope(|thread_scope| {
        let delivery = thread_scope
            .spawn(move || engine.deliver_node(0, node, node_gen, true, identity, shard));
        asked_rx.recv().unwrap();
        engine.ctx_s(ctx).lock.unlock();
        let mut popped = [Event::default(); 4];
        assert_eq!(
            engine.pop_events(ctx, reader.caller.identity, reader.caller.shard, &mut popped),
            1
        );
        drained.send(()).unwrap();
        delivery.join().unwrap();
    });
    let head = engine.ctx_s(ctx).head.load(Relaxed);
    assert!(
        head == 0 || engine.slot_hdr(TABLE_WAITER, head).state.load(Relaxed) == SLOT_USED,
        "a freed node is queued again"
    );
    engine.check().unwrap();
}

/// A deliverer late for a context that ended takes its inbox lock, finds
/// the context gone and lets go. If the slot's next context is attached
/// meanwhile, the attach must leave the lock to its holder. If the attach
/// cleared it, the new context's caller could take it too, and the late
/// unlock would then free it under that caller.
#[test]
fn an_attach_leaves_the_inbox_lock_to_a_late_holder() {
    let region = env("inbox-late");
    let engine = &region.engine;
    let (owner, deliverer) = (who(engine), who(engine));
    let ctx = owner.caller.ctx;
    engine.ctx_detach(&owner.caller, ctx, owner.caller.ctx_gen);
    engine.ctx_s(ctx).lock.lock(deliverer.caller.identity, engine);
    let (new_ctx, _) = engine.ctx_attach(owner.caller.proc_, owner.caller.proc_gen).unwrap();
    assert_eq!(new_ctx, ctx, "the slot was not attached again");
    assert_eq!(
        engine.ctx_s(ctx).lock.holder(),
        deliverer.caller.identity,
        "the attach took the inbox lock from its holder"
    );
    engine.ctx_s(ctx).lock.unlock();
    engine.check().unwrap();
}
