// SPDX-License-Identifier: LGPL-3.0-or-later
//! A hold (S4.11) keeps the grants of other keys from coming back above
//! the targets of an operation's breaks until the operation is done.
//! MS-FSA 2.1.4.12 breaks oplocks before an operation goes on, and a
//! request that waited "MUST resume from the point where it broke the
//! oplock" (2.1.4.12.1). RFC 8881 18.30.4 and 18.9.4 keep a SETATTR or a
//! LINK from going on until the delegations are returned. tnlock breaks,
//! and the server makes the change after the call, so a hold covers the
//! time between.
//!
//! An open holds with OPEN_STATE_HOLD. A delete open and an I/O open that
//! writes hold for as long as they live, and an open that tnl_break went
//! through holds until tnl_break_end or its close. A wait for a break holds
//! with a NODE_HOLD node on the file's `holds` list, until its context calls
//! on the file again or `break_timeout_ms` passes. The file's `hold_count`
//! counts both, so S4.4 looks for holds only on a file that has some.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch, Txn};
use crate::grants::{classify, open_target, what_target};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::*;

/// A request's breaks and key, as a hold keeps them.
#[derive(Clone, Copy, Default)]
pub struct Hold {
    /// The request's kind, REQUEST_OPEN or REQUEST_BREAK.
    pub request_kind: u32,
    /// The share-mode bits of the access for REQUEST_OPEN, or the TNL_BREAK_*
    /// bits for REQUEST_BREAK.
    pub request_bits: u32,
    pub share: u32,
    pub flags: u32,
    pub classes: u32,
    pub client: Key,
    pub lease: Key,
    pub recall: bool,
}

impl Hold {
    /// The target this hold gives a grant of state `state` and flags
    /// `grant_flags`.
    fn target(&self, state: u32, grant_flags: u32) -> u32 {
        if self.request_kind == REQUEST_BREAK {
            what_target(state, grant_flags, self.request_bits)
        } else {
            open_target(state, grant_flags, self.request_bits, self.share, self.flags, self.classes)
        }
    }

    /// Is this the hold of key (client, lease, recall)? A request without
    /// a key asks for no grant, so it is never exempt from a hold.
    fn of_key(&self, client: &Key, lease: &Key, recall: bool) -> bool {
        !self.lease.is_zero()
            && self.lease == *lease
            && self.client == *client
            && self.recall == recall
    }
}

impl<P: Platform> Engine<P> {
    /// The hold of open `open`, if it has OPEN_STATE_HOLD. A delete open holds
    /// as it broke when it was made. An I/O open that writes holds as a data
    /// change. Any other open holds as the tnl_break calls through it broke,
    /// whose bits it keeps in `io_offset`. A delete open may have those too,
    /// and its hold is then the lower of the two.
    fn open_hold(&self, open: u32) -> (Hold, u32) {
        let open_slot = self.open_s(open);
        let flags = open_slot.flags.load(Relaxed) as u32;
        let open_state = open_slot.open_state.load(Relaxed);
        let mut hold = Hold {
            client: open_slot.client.get(),
            lease: open_slot.lease.get(),
            recall: flags & OPEN_RECALL != 0,
            ..Hold::default()
        };
        let mut what = 0;
        if open_state & OPEN_STATE_IO != 0 {
            (hold.request_kind, hold.request_bits) = (REQUEST_BREAK, BREAK_DATA);
        } else {
            what = open_slot.io_offset.load(Relaxed) as u32;
            if flags & OPEN_BREAK_HANDLE != 0 {
                hold.request_kind = REQUEST_OPEN;
                hold.request_bits = open_slot.access.load(Relaxed) as u32;
                hold.share = open_slot.share.load(Relaxed) as u32;
                hold.flags = flags;
                hold.classes = classify(open_slot.header.aux.load(Relaxed)).1;
            } else {
                (hold.request_kind, hold.request_bits) = (REQUEST_BREAK, what);
                what = 0;
            }
        }
        (hold, what)
    }

    /// S4.11: what the holds of other keys on file `file` leave of `limit`, for
    /// a grant of key (client, lease, recall) with grant flags `grant_flags`.
    /// S4.4 calls it only when the file has holds. Context `log` counts a
    /// refusal.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    pub fn hold_limit(
        &self,
        log: u32,
        file: u32,
        client: &Key,
        lease: &Key,
        recall: bool,
        grant_flags: u32,
        mut limit: u32,
    ) -> u32 {
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while limit != 0 && self.step_ok(log, site::HOLD_LIMIT, TABLE_OPEN, open, open_steps) {
            open_steps += 1;
            let open_slot = self.open_s(open);
            if open_slot.open_state.load(Relaxed) & OPEN_STATE_HOLD != 0 {
                let (hold, what) = self.open_hold(open);
                if !hold.of_key(client, lease, recall) {
                    limit = hold.target(limit, grant_flags);
                    if what != 0 {
                        limit = what_target(limit, grant_flags, what);
                    }
                }
            }
            open = open_slot.next.load(Relaxed);
        }
        let mut node = self.file(file).holds.load(Relaxed);
        let mut steps = 0;
        while limit != 0 && self.step_ok(log, site::HOLD_LIMIT, TABLE_WAITER, node, steps) {
            steps += 1;
            let hold = self.node_hold(node);
            if !hold.of_key(client, lease, recall) {
                limit = hold.target(limit, grant_flags);
            }
            node = self.waiter(node).next.load(Relaxed);
        }
        limit
    }

    /// The hold of a break of `what` through open `open`, with its key.
    pub fn what_hold(&self, open: u32, what: u32) -> Hold {
        let open_slot = self.open_s(open);
        Hold {
            request_kind: REQUEST_BREAK,
            request_bits: what,
            client: open_slot.client.get(),
            lease: open_slot.lease.get(),
            recall: open_slot.flags.load(Relaxed) as u32 & OPEN_RECALL != 0,
            ..Hold::default()
        }
    }

    fn node_hold(&self, node: u32) -> Hold {
        let waiter_slot = self.waiter(node);
        let event = waiter_slot.event.get();
        Hold {
            request_kind: waiter_slot.request_kind.load(Relaxed),
            request_bits: waiter_slot.request_bits.load(Relaxed),
            share: waiter_slot.share.load(Relaxed),
            flags: waiter_slot.flags.load(Relaxed),
            classes: waiter_slot.classes.load(Relaxed),
            client: event.client,
            lease: event.lease,
            recall: waiter_slot.recall.load(Relaxed) != 0,
        }
    }

    /// Makes open `open` of file `file` hold, as a delete open, an I/O open
    /// that writes, or the first break through an open does (S4.11).
    pub fn hold_open(&self, txn: &mut Txn<'_, P>, file: u32, open: u32) {
        let open_slot = self.open_s(open);
        if open_slot.open_state.load(Relaxed) & OPEN_STATE_HOLD != 0 {
            return;
        }
        txn.touch_open(open_slot);
        open_slot.open_state.store(open_slot.open_state.load(Relaxed) | OPEN_STATE_HOLD, Relaxed);
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.hold_count.store(file_slot.hold_count.load(Relaxed) + 1, Relaxed);
    }

    /// Open `open` of file `file` stops holding, because its owner ended or
    /// because a break hold ended on an open that has no other.
    pub fn hold_open_end(&self, txn: &mut Txn<'_, P>, file: u32, open: u32) {
        let open_slot = self.open_s(open);
        if open_slot.open_state.load(Relaxed) & OPEN_STATE_HOLD == 0 {
            return;
        }
        if open_slot.open_state.load(Relaxed) & OPEN_STATE_IO == 0
            && open_slot.io_offset.load(Relaxed) != 0
        {
            txn.touch_u64(&open_slot.io_offset);
            open_slot.io_offset.store(0, Relaxed);
        }
        txn.touch_open(open_slot);
        open_slot.open_state.store(open_slot.open_state.load(Relaxed) & !OPEN_STATE_HOLD, Relaxed);
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.hold_count.store(file_slot.hold_count.load(Relaxed) - 1, Relaxed);
    }

    /// S4.7, S4.11: tnl_break through open `open` holds until tnl_break_end
    /// or the open's close. An I/O open keeps its bytes where the bits go,
    /// and holds as it opened.
    pub fn hold_break(&self, txn: &mut Txn<'_, P>, file: u32, open: u32, what: u32) {
        let open_slot = self.open_s(open);
        if open_slot.open_state.load(Relaxed) & OPEN_STATE_IO != 0 {
            return;
        }
        let old = open_slot.io_offset.load(Relaxed);
        if old & what as u64 != what as u64 {
            txn.touch_u64(&open_slot.io_offset);
            open_slot.io_offset.store(old | what as u64, Relaxed);
        }
        self.hold_open(txn, file, open);
    }

    /// tnl_break_end (S4.11) ends the break holds through `handle`. A
    /// delete open and an I/O open that writes keep theirs until they close.
    pub fn break_end(&self, caller: &Caller, scratch: &mut Scratch, handle: u64) -> i32 {
        let Some((mut txn, open, file)) = self.lock_open(caller, handle) else {
            return TNL_NOT_FOUND;
        };
        let open_slot = self.open_s(open);
        if open_slot.open_state.load(Relaxed) & OPEN_STATE_IO == 0
            && open_slot.io_offset.load(Relaxed) != 0
        {
            if open_slot.flags.load(Relaxed) as u32 & OPEN_BREAK_HANDLE != 0 {
                txn.touch_u64(&open_slot.io_offset);
                open_slot.io_offset.store(0, Relaxed);
            } else {
                self.hold_open_end(&mut txn, file, open);
            }
        }
        self.end_txn(txn, caller, scratch, TNL_OK)
    }

    /// S4.11: a wait of context `caller` for a break on file `file` holds as
    /// its request breaks, until the context calls on the file again, or until
    /// `break_timeout_ms` after the break ends. It holds with no clock while
    /// the break runs, and its clock starts in hold_start, when the waiters
    /// wake. One node per context and file keeps the latest request's
    /// breaks. With no room for a node, nothing holds.
    pub fn hold_wait(&self, txn: &mut Txn<'_, P>, caller: &Caller, file: u32, hold: &Hold) {
        self.unquiet(file);
        let until = 0;
        let file_slot = self.file(file);
        let mut node = file_slot.holds.load(Relaxed);
        let mut steps = 0;
        while txn.step_ok(site::HOLD_WAIT, TABLE_WAITER, node, steps) {
            steps += 1;
            let waiter_slot = self.waiter(node);
            if waiter_slot.ctx.load(Relaxed) == caller.ctx
                && waiter_slot.ctx_gen.load(Relaxed) == caller.ctx_gen
            {
                txn.touch(waiter_slot);
                self.set_node_hold(node, hold, until);
                return;
            }
            node = waiter_slot.next.load(Relaxed);
        }
        let node = txn.alloc(TABLE_WAITER);
        if node == 0 {
            return;
        }
        let waiter_slot = self.waiter(node);
        waiter_slot.file.store(file, Relaxed);
        waiter_slot.ctx.store(caller.ctx, Relaxed);
        waiter_slot.ctx_gen.store(caller.ctx_gen, Relaxed);
        waiter_slot.kind.store(NODE_HOLD, Relaxed);
        waiter_slot.event.set(Event { file: file_slot.id.get(), ..Default::default() });
        self.set_node_hold(node, hold, until);
        waiter_slot.prev.store(0, Relaxed);
        let head = file_slot.holds.load(Relaxed);
        waiter_slot.next.store(head, Relaxed);
        if self.valid_idx(TABLE_WAITER, head) {
            let head_slot = self.waiter(head);
            txn.touch(head_slot);
            head_slot.prev.store(node, Relaxed);
        }
        txn.touch(file_slot);
        file_slot.holds.store(node, Relaxed);
        file_slot.hold_count.store(file_slot.hold_count.load(Relaxed) + 1, Relaxed);
    }

    /// Starts the clocks of the wait holds on file `file` as its waiters wake
    /// (hold_wait).
    #[cold]
    #[inline(never)]
    pub fn hold_start(&self, txn: &mut Txn<'_, P>, file: u32) {
        let until = self.platform.now_ms() + self.layout.break_timeout_ms as u64;
        let mut node = self.file(file).holds.load(Relaxed);
        let mut steps = 0;
        let mut started = false;
        while txn.step_ok(site::HOLD_START, TABLE_WAITER, node, steps) {
            steps += 1;
            let waiter_slot = self.waiter(node);
            if waiter_slot.until.load(Relaxed) == 0 {
                txn.touch(waiter_slot);
                waiter_slot.until.store(until, Relaxed);
                started = true;
            }
            node = waiter_slot.next.load(Relaxed);
        }
        if started {
            self.set_deadline(txn, file, until);
        }
    }

    fn set_node_hold(&self, node: u32, hold: &Hold, until: u64) {
        let waiter_slot = self.waiter(node);
        waiter_slot.until.store(until, Relaxed);
        waiter_slot.request_kind.store(hold.request_kind, Relaxed);
        waiter_slot.request_bits.store(hold.request_bits, Relaxed);
        waiter_slot.share.store(hold.share, Relaxed);
        waiter_slot.flags.store(hold.flags, Relaxed);
        waiter_slot.classes.store(hold.classes, Relaxed);
        waiter_slot.recall.store(hold.recall as u32, Relaxed);
        waiter_slot.event.update(|event| {
            event.client = hold.client;
            event.lease = hold.lease;
        });
    }

    /// S4.11: context `caller` calls on file `file` again, which ends its
    /// wait's hold there. The caller tested `hold_count` first.
    #[cold]
    #[inline(never)]
    pub fn hold_retry(&self, txn: &mut Txn<'_, P>, caller: &Caller, file: u32) {
        let mut node = self.file(file).holds.load(Relaxed);
        let mut steps = 0;
        while txn.step_ok(site::HOLD_RETRY, TABLE_WAITER, node, steps) {
            steps += 1;
            let waiter_slot = self.waiter(node);
            let next = waiter_slot.next.load(Relaxed);
            if waiter_slot.ctx.load(Relaxed) == caller.ctx
                && waiter_slot.ctx_gen.load(Relaxed) == caller.ctx_gen
            {
                self.unlink_hold(txn, file, node);
            }
            node = next;
        }
    }

    /// tnl_wait_cancel (S4.9, S4.11): ends the waits of context `caller` on
    /// file `file_id`, and their hold, for a request that is never retried.
    /// MS-FSA 2.1.5.20 fails a cancelled operation with STATUS_CANCELED and
    /// undoes none of its breaks, so the breaks go on.
    pub fn wait_cancel(&self, caller: &Caller, scratch: &mut Scratch, file_id: &FileId) -> i32 {
        let (bucket, stripe) = self.file_place(file_id);
        let mut txn = self.begin(stripe, caller);
        let file = self.find_file(txn.log(), bucket, file_id);
        if file == 0 {
            return self.end_txn(txn, caller, scratch, TNL_NOT_FOUND);
        }
        // A timeout that is due wakes the waiters first (S6.3).
        self.prune(&mut txn, scratch, file);
        let mine = |engine: &Self, node: u32| {
            let waiter_slot = engine.waiter(node);
            waiter_slot.ctx.load(Relaxed) == caller.ctx
                && waiter_slot.ctx_gen.load(Relaxed) == caller.ctx_gen
        };
        let mut found = false;
        let mut waiter = self.file(file).waiters.load(Relaxed);
        let mut steps = 0;
        while txn.step_ok(site::WAIT_CANCEL, TABLE_WAITER, waiter, steps) {
            steps += 1;
            let next = self.waiter(waiter).next.load(Relaxed);
            if mine(self, waiter) {
                self.unlink_waiter(&mut txn, file, waiter);
                found = true;
            }
            waiter = next;
        }
        let mut node = self.file(file).holds.load(Relaxed);
        let mut steps = 0;
        while txn.step_ok(site::WAIT_CANCEL, TABLE_WAITER, node, steps) {
            steps += 1;
            let next = self.waiter(node).next.load(Relaxed);
            if mine(self, node) {
                self.unlink_hold(&mut txn, file, node);
                found = true;
            }
            node = next;
        }
        self.maybe_drop_file(&mut txn, file);
        self.end_txn(txn, caller, scratch, if found { TNL_OK } else { TNL_NOT_FOUND })
    }

    /// Ends the wait holds of file `file` whose time has passed, and gives the
    /// earliest end of those left, or `next` if that is earlier (prune).
    pub fn prune_holds(&self, txn: &mut Txn<'_, P>, file: u32, now: u64, mut next: u64) -> u64 {
        let mut node = self.file(file).holds.load(Relaxed);
        let mut steps = 0;
        while txn.step_ok(site::PRUNE_HOLDS, TABLE_WAITER, node, steps) {
            steps += 1;
            let waiter_slot = self.waiter(node);
            let next_node = waiter_slot.next.load(Relaxed);
            let until = waiter_slot.until.load(Relaxed);
            if until != 0 && now >= until {
                self.unlink_hold(txn, file, node);
            } else if until != 0 && (next == 0 || until < next) {
                next = until;
            }
            node = next_node;
        }
        next
    }

    pub fn unlink_hold(&self, txn: &mut Txn<'_, P>, file: u32, node: u32) {
        let file_slot = self.file(file);
        let waiter_slot = self.waiter(node);
        let (prev, next) = (waiter_slot.prev.load(Relaxed), waiter_slot.next.load(Relaxed));
        if txn.link_ok(site::UNLINK_HOLD, TABLE_WAITER, prev) {
            let prev_slot = self.waiter(prev);
            txn.touch(prev_slot);
            prev_slot.next.store(next, Relaxed);
        } else {
            txn.touch(file_slot);
            file_slot.holds.store(next, Relaxed);
        }
        if txn.link_ok(site::UNLINK_HOLD, TABLE_WAITER, next) {
            let next_slot = self.waiter(next);
            txn.touch(next_slot);
            next_slot.prev.store(prev, Relaxed);
        }
        txn.touch(file_slot);
        file_slot.hold_count.store(file_slot.hold_count.load(Relaxed) - 1, Relaxed);
        txn.free(TABLE_WAITER, node);
    }
}
