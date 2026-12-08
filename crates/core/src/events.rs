// SPDX-License-Identifier: LGPL-3.0-or-later
//! Each context has a queue of event nodes (S9). A node is appended under
//! the context's inbox lock when the transaction that made it commits. The
//! context's owner pops it. Nodes share one table with the waiters, so a
//! full table fails the operation that makes the event (S10.4). A write to
//! the context's doorbell, an eventfd (bell.rs), wakes it (S9.1). The
//! `bell` word saves that write while an earlier one is unread
//! (`ring_with`).
//!
//! A later break of a grant replaces its unread TNL_EV_BREAK in place
//! (S9.4). That happens at the commit, under the inbox lock, and finds the
//! unread break in one look (unread.rs). A repair redoes it, as it redoes
//! a delivery.

use crate::abi::{Event, EV_BREAK};
use crate::engine::Engine;
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::*;

impl<P: Platform> Engine<P> {
    /// Takes a context's inbox lock, and repairs the queue after a dead holder.
    /// Context `log` counts a refusal, here and in the calls below.
    pub fn inbox_lock(&self, log: u32, ctx: u32, identity: u32) {
        let ctx_slot = self.ctx_s(ctx);
        if ctx_slot.lock.lock(identity.max(1), self) != 0 {
            self.inbox_repair(log, ctx, identity);
        }
    }

    /// Repairs a queue taken over from a dead holder. It frees the node the
    /// holder was taking off (`pending_event`), then rebuilds the tail and the
    /// chains of unread breaks.
    pub fn inbox_repair(&self, log: u32, ctx: u32, identity: u32) {
        self.pend_free(log, ctx, identity, ctx);
        let ctx_slot = self.ctx_s(ctx);
        let mut last = 0u32;
        let mut node = ctx_slot.head.load(Relaxed);
        let mut steps = 0u32;
        while self.step_ok(log, site::INBOX_REPAIR, TABLE_WAITER, node, steps) {
            last = node;
            node = self.waiter(node).next.load(Relaxed);
            steps += 1;
        }
        if last == 0 {
            ctx_slot.head.store(0, Relaxed);
        } else {
            self.waiter(last).next.store(0, Relaxed);
        }
        ctx_slot.tail.store(last, Release);
        self.unread_rebuild(log, ctx);
    }

    /// Queues node (node, gen) for its context, or frees it if the context is
    /// gone (S9.4). `again` marks a repair, which may find it queued already.
    /// Context `log` counts a refusal.
    #[cold]
    #[inline(never)]
    pub fn deliver_node(
        &self,
        log: u32,
        node: u32,
        gen: u32,
        again: bool,
        identity: u32,
        shard: u32,
    ) {
        if !self.link_ok(log, site::DELIVER_NODE, TABLE_WAITER, node) {
            return;
        }
        // Both slots are reached by pointer. The calls below take their own
        // references to this node (unread_add, chained, the `again` scan)
        // and to the context. Under Stacked Borrows, no reference of ours
        // may live across them.
        let node_slot = self.waiter_ptr(node);
        // Is the node still (node, gen), in use, and not yet queued?
        let ours = || {
            let (gen_state, kind) = unsafe {
                ((*node_slot).header.gen_state().load(Acquire), (*node_slot).kind.load(Relaxed))
            };
            gen_state == pack(gen, SLOT_USED) && (kind == NODE_WAITER || kind == NODE_PENDING)
        };
        if unsafe { (*node_slot).header.gen_state().load(Acquire) } != pack(gen, SLOT_USED) {
            return;
        }
        if unsafe { (*node_slot).kind.load(Relaxed) } == 0 && again {
            // Its deliverer died while freeing it.
            self.free_slot(TABLE_WAITER, node, gen, SLOT_USED, identity, shard);
            return;
        }
        if !ours() {
            return;
        }
        let (ctx, ctx_gen) =
            unsafe { ((*node_slot).ctx.load(Relaxed), (*node_slot).ctx_gen.load(Relaxed)) };
        if !self.ctx_valid(log, site::DELIVER_NODE, ctx, ctx_gen)
            || self.ctx_s(ctx).proc_.load(Relaxed) == 0
        {
            unsafe { (*node_slot).kind.store(0, Relaxed) };
            self.free_slot(TABLE_WAITER, node, gen, SLOT_USED, identity, shard);
            return;
        }
        let ctx_slot = self.ctx_ptr(ctx);
        self.inbox_lock(log, ctx, identity);
        // Check again under the lock. In a repair the node may be queued
        // already, and the reader may have taken and freed it meanwhile.
        if !ours() {
            unsafe { (*ctx_slot).lock.unlock() };
            return;
        }
        if !self.ctx_valid(log, site::DELIVER_NODE, ctx, ctx_gen)
            || unsafe { (*ctx_slot).proc_.load(Relaxed) } == 0
        {
            // The context detached meanwhile, and its queue is gone.
            unsafe { (*ctx_slot).lock.unlock() };
            unsafe { (*node_slot).kind.store(0, Relaxed) };
            self.free_slot(TABLE_WAITER, node, gen, SLOT_USED, identity, shard);
            return;
        }
        let mut present = false;
        if again {
            let mut current = unsafe { (*ctx_slot).head.load(Relaxed) };
            let mut steps = 0;
            while !present && self.step_ok(log, site::DELIVER_NODE, TABLE_WAITER, current, steps) {
                present = current == node;
                current = self.waiter(current).next.load(Relaxed);
                steps += 1;
            }
        }
        if unsafe { (*node_slot).event.get().type_ } == EV_BREAK {
            if !present {
                // S9.4: an unread break of the grant takes this one's state.
                let unread = self.unread_take(log, ctx, ctx_gen, node);
                if unread != 0 {
                    let event = unsafe { (*node_slot).event.get() };
                    self.waiter(unread).event.update(|old| {
                        (old.from, old.to, old.epoch, old.flags) =
                            (event.from, event.to, event.epoch, event.flags);
                    });
                    unsafe { (*ctx_slot).lock.unlock() };
                    unsafe { (*node_slot).kind.store(0, Relaxed) };
                    self.free_slot(TABLE_WAITER, node, gen, SLOT_USED, identity, shard);
                    return;
                }
                self.unread_add(log, ctx, node);
            } else {
                let grant = unsafe { (*node_slot).file.load(Relaxed) };
                if !(self.link_ok(log, site::DELIVER_NODE, TABLE_GRANT, grant)
                    && self.grant_unread(grant).load(Relaxed) == node)
                    && !self.chained(log, ctx, node)
                {
                    self.unread_add(log, ctx, node);
                }
            }
        }
        if !present {
            unsafe { (*node_slot).next.store(0, Relaxed) };
            let tail = unsafe { (*ctx_slot).tail.load(Relaxed) };
            // The tail is a region word, and this writes through it. A tail
            // outside the table, 0 included, counts as an empty queue, and
            // the node becomes the head. With a broken tail, the events
            // already queued are then lost. That breaks S9.4, under which a
            // live context loses no event. The other choice is a write
            // outside the region, and this one leaves the queue usable.
            if self.link_ok(log, site::DELIVER_NODE, TABLE_WAITER, tail) {
                self.waiter(tail).next.store(node, Relaxed);
            } else {
                unsafe { (*ctx_slot).head.store(node, Release) };
            }
            unsafe { (*ctx_slot).tail.store(node, Release) };
        }
        unsafe { (*node_slot).kind.store(NODE_QUEUED, Release) };
        unsafe { (*ctx_slot).lock.unlock() };
        self.ring_with(ctx, || self.platform.ring(self, ctx, ctx_gen));
    }

    /// Takes context `ctx`'s events into `out`, for its owner, whose
    /// context counts a refusal.
    pub fn pop_events(&self, ctx: u32, identity: u32, shard: u32, out: &mut [Event]) -> usize {
        // Both slots are reached by pointer. The calls in the loop take
        // their own references to the node (unread_read, pend_take,
        // free_slot) and to the context (pend_take).
        let ctx_slot = self.ctx_ptr(ctx);
        if unsafe { (*ctx_slot).head.load(Acquire) } == 0 {
            return 0;
        }
        self.inbox_lock(ctx, ctx, identity);
        let mut count = 0;
        while count < out.len() {
            let node = unsafe { (*ctx_slot).head.load(Relaxed) };
            if !self.link_ok(ctx, site::POP_EVENTS, TABLE_WAITER, node) {
                break;
            }
            let node_slot = self.waiter_ptr(node);
            let event = unsafe { (*node_slot).event.get() };
            out[count] = event;
            count += 1;
            if event.type_ == EV_BREAK {
                self.unread_read(ctx, ctx, node);
            }
            let gen = unsafe { (*node_slot).header.load_gen(Relaxed) };
            self.pend_take(ctx, node);
            unsafe { (*node_slot).kind.store(0, Relaxed) };
            self.free_slot(TABLE_WAITER, node, gen, SLOT_USED, identity, shard);
            unsafe { (*ctx_slot).pending_event.store(0, Release) };
        }
        unsafe { (*ctx_slot).lock.unlock() };
        count
    }

    /// Takes head node `node` off the queue. `pending_event` names it until it
    /// is freed.
    #[inline]
    fn pend_take(&self, ctx: u32, node: u32) {
        let ctx_slot = self.ctx_s(ctx);
        let gen = self.slot_hdr(TABLE_WAITER, node).load_gen(Relaxed);
        ctx_slot.pending_event.store((node as u64) << 32 | gen as u64, Release);
        let next = self.waiter(node).next.load(Relaxed);
        ctx_slot.head.store(next, Release);
        if next == 0 {
            ctx_slot.tail.store(0, Release);
        }
    }

    /// Frees the node that `pending_event` names, if any. It is one whose taker
    /// died before freeing it, or the one drop_queue just took. A node still at
    /// the head leaves the queue first. The caller holds the inbox lock.
    fn pend_free(&self, log: u32, ctx: u32, identity: u32, shard: u32) {
        let ctx_slot = self.ctx_s(ctx);
        let pending_event = ctx_slot.pending_event.load(Acquire);
        if pending_event == 0 {
            return;
        }
        let (node, gen) = ((pending_event >> 32) as u32, pending_event as u32);
        if self.link_ok(log, site::PEND_FREE, TABLE_WAITER, node)
            && self.slot_hdr(TABLE_WAITER, node).load_gen(Acquire) == gen
        {
            if ctx_slot.head.load(Relaxed) == node {
                self.pend_take(ctx, node);
            }
            self.waiter(node).kind.store(0, Relaxed);
            self.free_slot(TABLE_WAITER, node, gen, SLOT_USED, identity, shard);
        }
        ctx_slot.pending_event.store(0, Release);
    }

    pub fn has_events(&self, ctx: u32) -> bool {
        self.ctx_s(ctx).head.load(Acquire) != 0
    }

    /// Rings context `ctx` with `send` after events reached its queue,
    /// unless a ring is known to be unread (S9.1). The bell word's low bit
    /// says one is. A ringer sets the bit only after its write went
    /// through, and only in the epoch it read (the bits above). The owner
    /// moves the epoch on when it drains its doorbell. So a ringer that
    /// cannot ring, or dies first, holds back no later ringer.
    #[inline]
    pub fn ring_with(&self, ctx: u32, send: impl FnOnce() -> bool) {
        let bell = &self.ctx_s(ctx).bell;
        // The load is a read-modify-write, so that an owner that moves the
        // epoch on later sees the event.
        let value = bell.fetch_or(0, SeqCst);
        if value & 1 == 0 {
            if send() {
                let _ = bell.compare_exchange(value, value | 1, SeqCst, Relaxed);
            } else {
                self.hdr().totals[COUNT_RING_FAILS].fetch_add(1, Relaxed);
            }
        }
    }

    /// The owner drained context `ctx`'s doorbell and reads its queue next,
    /// or the context is new. Either way, the next event rings again.
    pub fn bell_reset(&self, ctx: u32) {
        let _ = self.ctx_s(ctx).bell.try_update(SeqCst, SeqCst, |v| Some((v | 1).wrapping_add(1)));
    }

    /// Frees the queued events of a context that is going away. A node
    /// leaves the queue before it is freed, so a successor of a caller that
    /// died here finds a whole queue and frees each node once. Context `log`
    /// counts a refusal.
    pub fn drop_queue(&self, log: u32, ctx: u32, identity: u32, shard: u32) {
        self.inbox_lock(log, ctx, identity);
        self.unread_clear(ctx);
        let ctx_slot = self.ctx_s(ctx);
        loop {
            self.pend_free(log, ctx, identity, shard);
            let node = ctx_slot.head.load(Relaxed);
            if !self.link_ok(log, site::DROP_QUEUE, TABLE_WAITER, node) {
                break;
            }
            self.pend_take(ctx, node);
        }
        ctx_slot.head.store(0, Relaxed);
        ctx_slot.tail.store(0, Relaxed);
        ctx_slot.lock.unlock();
    }
}
