// SPDX-License-Identifier: LGPL-3.0-or-later
//! A later break of a grant replaces its unread TNL_EV_BREAK node in place
//! (S9.4). The grant links to its node (GrantSlot::unread), and the node
//! names its grant (`file`). So a break finds the node in one look,
//! however many a context holds.
//!
//! A node can lose that link. Its grant went, or its home moved and the
//! grant links to another node. Such a node waits in its context's
//! `stray_breaks` chains, hashed by (file, client, lease), for a later
//! break of the same key, by its grant or by a later one (S4.1).
//! `stray_count` counts these nodes, and nothing looks in the chains while
//! it is 0. The context's inbox lock guards the chains and the count. A
//! grant's link is only a hint, checked against the node it names.

use crate::abi::{Event, EV_BREAK};
use crate::engine::{hash_file, hash_key, Engine};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::{AtomicU32, Ordering::*};

/// Are `first` and `second` breaks of one grant? A key names a grant only
/// within its protocol (S4.1), which a break's kind gives.
#[inline]
fn same_grant(first: &Event, second: &Event) -> bool {
    first.file == second.file
        && first.lease == second.lease
        && first.client == second.client
        && first.kind == second.kind
}

#[inline]
fn chain_of(event: &Event) -> usize {
    (hash_key(&event.lease, hash_key(&event.client, hash_file(&event.file))) as usize)
        & (STRAY_BUCKETS - 1)
}

impl<P: Platform> Engine<P> {
    /// Context `ctx`'s chains of unread breaks that no grant links to.
    #[inline]
    pub fn stray_breaks(&self, ctx: u32) -> &[AtomicU32; STRAY_BUCKETS] {
        unsafe { &(*self.ctx_ptr(ctx)).stray_breaks }
    }

    /// Is `node` a queued, unread break of `event`'s key? Context `log`
    /// counts a refusal, here and in the calls below.
    fn unread_of_key(&self, log: u32, node: u32, event: &Event) -> bool {
        if !self.link_ok(log, site::UNREAD, TABLE_WAITER, node) {
            return false;
        }
        let node_slot = self.waiter(node);
        node_slot.kind.load(Relaxed) == NODE_QUEUED
            && node_slot.event.get().type_ == EV_BREAK
            && same_grant(&node_slot.event.get(), event)
    }

    /// The unread break in context (ctx, ctx_gen)'s queue that break node
    /// `node` replaces, or 0 if there is none. One found in the chains is taken
    /// out.
    pub(crate) fn unread_take(&self, log: u32, ctx: u32, ctx_gen: u32, node: u32) -> u32 {
        let node_slot = self.waiter(node);
        let grant = node_slot.file.load(Relaxed);
        let here = |unread: u32| {
            let unread_slot = self.waiter(unread);
            (unread_slot.ctx.load(Relaxed), unread_slot.ctx_gen.load(Relaxed)) == (ctx, ctx_gen)
        };
        if self.link_ok(log, site::UNREAD, TABLE_GRANT, grant) {
            let unread = self.grant_unread(grant).load(Relaxed);
            if unread != node
                && self.unread_of_key(log, unread, &node_slot.event.get())
                && self.waiter(unread).file.load(Relaxed) == grant
                && here(unread)
            {
                return unread;
            }
        }
        if self.ctx_s(ctx).stray_count.load(Relaxed) == 0 {
            return 0;
        }
        let unread = self.chain_take(log, ctx, chain_of(&node_slot.event.get()), |unread| {
            self.unread_of_key(log, unread, &node_slot.event.get()) && here(unread)
        });
        if unread != 0 {
            // The node belongs to this grant now, and the grant links it.
            // It stays in the chains instead if the grant is going, or if the
            // grant links another unread break of its key, as another
            // context's can be. That link must stay, or no later break finds
            // the other one.
            self.waiter(unread).file.store(grant, Relaxed);
            if self.grant_listed(log, grant) && !self.linked_elsewhere(log, grant, unread) {
                self.grant_unread(grant).store(unread, Relaxed);
            } else {
                self.chain_put(ctx, unread);
            }
        }
        unread
    }

    /// Does grant `grant` link an unread break of its key other than `node`?
    fn linked_elsewhere(&self, log: u32, grant: u32, node: u32) -> bool {
        let unread = self.grant_unread(grant).load(Relaxed);
        unread != node
            && self.unread_of_key(log, unread, &self.waiter(node).event.get())
            && self.waiter(unread).file.load(Relaxed) == grant
    }

    /// Is grant `grant` still on its file's list? The commit of a transaction
    /// that broke a grant and then dropped it delivers the break before it
    /// frees the slot. That slot must not link the break, since a later grant
    /// in the slot could overwrite the link and lose the break (S9.4). The
    /// caller holds the grant's stripe lock, as a commit and a repair do.
    fn grant_listed(&self, log: u32, grant: u32) -> bool {
        if !self.link_ok(log, site::UNREAD, TABLE_GRANT, grant) {
            return false;
        }
        let (prev, file) = {
            let grant_slot = self.grant(grant);
            (grant_slot.prev.load(Relaxed), grant_slot.file.load(Relaxed))
        };
        if self.link_ok(log, site::UNREAD, TABLE_GRANT, prev) {
            self.grant(prev).next.load(Relaxed) == grant
        } else {
            self.link_ok(log, site::UNREAD, TABLE_FILE, file)
                && self.file(file).grants.load(Relaxed) == grant
        }
    }

    /// Queued break node `node` becomes its grant's unread break. If the grant
    /// links to another one still unread, or is going, `node` waits in the
    /// chains instead.
    pub(crate) fn unread_add(&self, log: u32, ctx: u32, node: u32) {
        let grant = self.waiter(node).file.load(Relaxed);
        if self.grant_listed(log, grant) {
            let link = self.grant_unread(grant);
            if link.load(Relaxed) == node {
                return;
            }
            if !self.linked_elsewhere(log, grant, node) {
                link.store(node, Relaxed);
                return;
            }
        }
        self.chain_put(ctx, node);
    }

    /// Break node `node` was read, so it leaves its grant's link or the chains.
    pub(crate) fn unread_read(&self, log: u32, ctx: u32, node: u32) {
        let grant = self.waiter(node).file.load(Relaxed);
        if self.link_ok(log, site::UNREAD, TABLE_GRANT, grant)
            && self.grant_unread(grant).compare_exchange(node, 0, Relaxed, Relaxed).is_ok()
        {
            return;
        }
        if self.ctx_s(ctx).stray_count.load(Relaxed) != 0 {
            self.chain_take(log, ctx, chain_of(&self.waiter(node).event.get()), |m| m == node);
        }
    }

    /// Grant `grant` goes. Its unread break, if any, waits in its context's
    /// chains for a later grant of the key. The caller holds the grant's
    /// stripe lock. This takes the context's inbox lock, as a delivery does.
    pub(crate) fn unread_orphan(&self, log: u32, grant: u32, identity: u32) {
        let link = self.grant_unread(grant);
        let unread = link.load(Relaxed);
        if !self.link_ok(log, site::UNREAD, TABLE_WAITER, unread) {
            return;
        }
        let (ctx, ctx_gen) = {
            let unread_slot = self.waiter(unread);
            (unread_slot.ctx.load(Relaxed), unread_slot.ctx_gen.load(Relaxed))
        };
        if !self.ctx_valid(log, site::UNREAD, ctx, ctx_gen) {
            return;
        }
        self.inbox_lock(log, ctx, identity);
        let unread_slot = self.waiter(unread);
        if link.load(Relaxed) == unread
            && unread_slot.kind.load(Relaxed) == NODE_QUEUED
            && unread_slot.event.get().type_ == EV_BREAK
            && unread_slot.file.load(Relaxed) == grant
            && (unread_slot.ctx.load(Relaxed), unread_slot.ctx_gen.load(Relaxed)) == (ctx, ctx_gen)
        {
            link.store(0, Relaxed);
            self.chain_put(ctx, unread);
        }
        self.ctx_s(ctx).lock.unlock();
    }

    /// Rebuilds the chains of a queue taken over after a death, from its
    /// unread breaks that no grant links to. The caller holds the inbox
    /// lock.
    pub(crate) fn unread_rebuild(&self, log: u32, ctx: u32) {
        for head in self.stray_breaks(ctx).iter() {
            head.store(0, Relaxed);
        }
        self.ctx_s(ctx).stray_count.store(0, Relaxed);
        let mut node = self.ctx_s(ctx).head.load(Relaxed);
        let mut steps = 0;
        while self.step_ok(log, site::UNREAD, TABLE_WAITER, node, steps) {
            steps += 1;
            let node_slot = self.waiter(node);
            let next = node_slot.next.load(Relaxed);
            if node_slot.kind.load(Relaxed) == NODE_QUEUED
                && node_slot.event.get().type_ == EV_BREAK
            {
                let grant = node_slot.file.load(Relaxed);
                if !(self.link_ok(log, site::UNREAD, TABLE_GRANT, grant)
                    && self.grant_unread(grant).load(Relaxed) == node)
                {
                    self.chain_put(ctx, node);
                }
            }
            node = next;
        }
    }

    /// Empties the chains of a queue that goes.
    pub(crate) fn unread_clear(&self, ctx: u32) {
        for head in self.stray_breaks(ctx).iter() {
            head.store(0, Relaxed);
        }
        self.ctx_s(ctx).stray_count.store(0, Relaxed);
    }

    fn chain_put(&self, ctx: u32, node: u32) {
        let chains = self.stray_breaks(ctx);
        let chain = chain_of(&self.waiter(node).event.get());
        self.waiter(node).prev.store(chains[chain].load(Relaxed), Relaxed);
        chains[chain].store(node, Relaxed);
        let ctx_slot = self.ctx_s(ctx);
        ctx_slot.stray_count.store(ctx_slot.stray_count.load(Relaxed) + 1, Relaxed);
    }

    /// Takes the first node that `hit` accepts out of chain `chain`, or returns
    /// 0 if there is none.
    fn chain_take<F: Fn(u32) -> bool>(&self, log: u32, ctx: u32, chain: usize, hit: F) -> u32 {
        let chains = self.stray_breaks(ctx);
        let (mut prev, mut node) = (0u32, chains[chain].load(Relaxed));
        let mut steps = 0;
        while self.step_ok(log, site::UNREAD, TABLE_WAITER, node, steps) {
            steps += 1;
            let next = self.waiter(node).prev.load(Relaxed);
            if hit(node) {
                if prev == 0 {
                    chains[chain].store(next, Relaxed);
                } else {
                    self.waiter(prev).prev.store(next, Relaxed);
                }
                let ctx_slot = self.ctx_s(ctx);
                ctx_slot
                    .stray_count
                    .store(ctx_slot.stray_count.load(Relaxed).saturating_sub(1), Relaxed);
                return node;
            }
            prev = node;
            node = next;
        }
        0
    }

    /// Is node `node` in its context's chains?
    pub(crate) fn chained(&self, log: u32, ctx: u32, node: u32) -> bool {
        let chains = self.stray_breaks(ctx);
        let mut current = chains[chain_of(&self.waiter(node).event.get())].load(Relaxed);
        let mut steps = 0;
        while self.step_ok(log, site::UNREAD, TABLE_WAITER, current, steps) {
            if current == node {
                return true;
            }
            steps += 1;
            current = self.waiter(current).prev.load(Relaxed);
        }
        false
    }
}
