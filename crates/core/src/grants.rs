// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module handles caching grants (S4). It has the break targets and
//! the code for breaks, waits, acks, timeouts, releases, tnl_break and
//! tnl_set_delete.

use crate::abi::*;
use crate::engine::{valid_state, Caller, Engine, Scratch, Txn, RETRIES};
use crate::files::{orphan_life, persists};
use crate::layout::*;
use crate::opens::KIND_BITS;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};

/// Request classes (S3.3). An attribute open breaks no grant of its kind.
pub const STAT_LEASE: u32 = 1;
pub const STAT_OPLOCK: u32 = 2;
/// The rights of an attribute open (S3.3).
pub const ATTR_RIGHTS: u32 = ACC_READ_ATTRIBUTES | ACC_WRITE_ATTRIBUTES | ACC_SYNCHRONIZE;

/// S3.1, S3.3: the share-mode bits of an NT access mask (MS-FSA
/// 2.1.5.1.2.2) and its attribute classes (MS-FSA 2.1.4.12, the OPEN
/// case). Leases ignore READ_ATTRIBUTES, WRITE_ATTRIBUTES, READ_CONTROL
/// and SYNCHRONIZE. Oplocks ignore the same rights except READ_CONTROL.
// Every open runs this. With four callers, the compiler may leave the
// open's call out of line without this attribute.
#[inline(always)]
pub fn classify(mask: u32) -> (u32, u32) {
    let mut access_bits = 0;
    if mask & (ACC_READ_DATA | ACC_EXECUTE) != 0 {
        access_bits |= TNL_READ;
    }
    if mask & (ACC_WRITE_DATA | ACC_APPEND_DATA) != 0 {
        access_bits |= TNL_WRITE;
    }
    if mask & ACC_DELETE != 0 {
        access_bits |= TNL_DELETE;
    }
    let mut classes = 0;
    if mask & !(ATTR_RIGHTS | ACC_READ_CONTROL) == 0 {
        classes |= STAT_LEASE;
    }
    if mask & !ATTR_RIGHTS == 0 {
        classes |= STAT_OPLOCK;
    }
    (access_bits, classes)
}

/// Is `grant_slot` a lease with read, write and handle caching? Of a persistent
/// orphan's grants, only that kind makes a conflicting open or lock wait
/// rather than fail with TNL_UNAVAILABLE (S3.4 step 3, S7.6;
/// MS-SMB2 3.3.5.9 and <302>).
#[inline]
pub fn read_write_handle_lease(grant_slot: &GrantSlot) -> bool {
    grant_slot.flags.load(Relaxed) & (GRANT_FLAG_OPLOCK | GRANT_FLAG_RECALL) == 0
        && grant_slot.state.load(Relaxed) == CACHE_READ | CACHE_WRITE | CACHE_HANDLE
}

/// Is a request of class `classes` an attribute open for a grant with flags
/// `grant_flags`?
#[inline]
pub fn is_stat(grant_flags: u32, classes: u32) -> bool {
    classes & if grant_flags & GRANT_FLAG_OPLOCK != 0 { STAT_OPLOCK } else { STAT_LEASE } != 0
}

/// S4.3: an open's target for another key's grant, which has flags
/// `grant_flags` and state `state` before any break (MS-FSA 2.1.4.12, MS-SMB2
/// 3.3.1.4). Recall grants follow RFC 8881 18.16.4 and 10.4.4, and attribute
/// opens follow S3.3 and RFC 8881 18.7.4. `access` holds share-mode bits, and
/// `classes` holds the classes. An overwrite (`OPEN_BREAK_READ`) truncates the
/// file, which is a write. So the attribute-open exception does not apply to it
/// (MS-FSA 2.1.5.1.2, 2.1.4.12).
#[inline]
pub fn open_target(
    state: u32,
    grant_flags: u32,
    access: u32,
    share: u32,
    flags: u32,
    classes: u32,
) -> u32 {
    let recall = grant_flags & GRANT_FLAG_RECALL != 0;
    if is_stat(grant_flags, classes) && flags & OPEN_BREAK_READ == 0 {
        return if recall && state & CACHE_WRITE != 0 { 0 } else { state };
    }
    if grant_flags & GRANT_FLAG_OPLOCK != 0 {
        return oplock_open_target(state, flags);
    }
    let mut target = state & !CACHE_WRITE;
    if flags & OPEN_BREAK_READ != 0 {
        target = 0;
    }
    if flags & OPEN_BREAK_HANDLE != 0 {
        target &= !CACHE_HANDLE;
    }
    // Delete access counts too. A read delegation's holder may make
    // DENY_WRITE opens that the server never sees, and those do not share
    // delete (S4.3).
    if recall
        && (access & (TNL_WRITE | TNL_DELETE) != 0
            || share & TNL_READ == 0
            || flags & (OPEN_BREAK_READ | OPEN_BREAK_HANDLE) != 0
            || state & CACHE_WRITE != 0)
    {
        target = 0;
    }
    if target & CACHE_HANDLE != 0 && target & CACHE_READ == 0 {
        target = 0;
    }
    target
}

/// The target S4.3 gives an oplock grant (MS-FSA 2.1.4.12, the OPEN and
/// SET_INFORMATION cases). An overwrite or a supersede breaks it to none
/// (BreakToNone). An open that renames or deletes (OPEN_BREAK_HANDLE)
/// takes batch to none. Any other open takes exclusive and batch to
/// Level II (BreakToTwo) and leaves Level II alone.
#[inline]
pub fn oplock_open_target(state: u32, flags: u32) -> u32 {
    if flags & OPEN_BREAK_READ != 0 || flags & OPEN_BREAK_HANDLE != 0 && state & CACHE_HANDLE != 0 {
        0
    } else if state & CACHE_WRITE != 0 {
        CACHE_READ
    } else {
        state
    }
}

/// The changes that tnl_break takes (S4.7).
pub const BREAK_KINDS: u32 = BREAK_DATA | BREAK_NAME | BREAK_ATTR | BREAK_SECURITY;

/// True if `what`, without BREAK_NO_HOLD, names a change and no unknown bit
/// (S4.7).
#[inline(always)]
pub fn break_valid(what: u32) -> bool {
    what != 0 && what & !BREAK_KINDS == 0
}

/// S4.7: the target of tnl_break(`what`) for a grant with flags `grant_flags`
/// in state `state` (MS-FSA 2.1.4.12, MS-SMB2 3.3.1.4, RFC 8881 18.32.4,
/// 10.4.4, 18.30.4). A data change takes every grant that holds read or write
/// caching to 0. A lease loses handle caching to a name or a security change.
/// An oplock loses batch to a name change only, since MS-FSA breaks no oplock
/// for a security change. Any of the changes recalls a recall grant.
#[inline]
pub fn what_target(state: u32, grant_flags: u32, what: u32) -> u32 {
    let recall = grant_flags & GRANT_FLAG_RECALL != 0;
    let oplock = grant_flags & GRANT_FLAG_OPLOCK != 0;
    let mut target = state;
    if what & BREAK_DATA != 0 && state & (CACHE_READ | CACHE_WRITE) != 0 {
        target = 0;
    }
    if recall && what & (BREAK_NAME | BREAK_SECURITY | BREAK_ATTR) != 0 {
        target = 0;
    }
    if oplock {
        if what & BREAK_NAME != 0 && state & CACHE_HANDLE != 0 {
            target = 0;
        }
    } else if what & (BREAK_NAME | BREAK_SECURITY) != 0 {
        target &= !CACHE_HANDLE;
    }
    target
}

/// S3.4 steps 2 and 4: the target that a failed sharing check gives a grant
/// of another key, with state `state` and flags `grant_flags` (MS-FSA
/// 2.1.5.1.2). OPEN_BREAK_H takes handle caching from a lease. A batch oplock
/// breaks as the open breaks it (`open_target`), since the text breaks it
/// before its checks. Other grants keep their state.
#[inline]
pub fn handle_break_target(
    state: u32,
    grant_flags: u32,
    access: u32,
    share: u32,
    flags: u32,
    classes: u32,
) -> u32 {
    if state & CACHE_HANDLE == 0 {
        state
    } else if grant_flags & GRANT_FLAG_OPLOCK != 0 {
        open_target(state, grant_flags, access, share, flags, classes)
    } else {
        state & !CACHE_HANDLE
    }
}

/// S3.4 step 3: the target a share conflict gives the grant of a persistent
/// orphan. It takes handle caching from a lease. It takes a batch oplock to
/// Level II, since MS-FSA 2.1.5.1.2 breaks it with the OPEN case before the
/// sharing check. It recalls a recall grant (RFC 8881 10.4).
#[inline]
pub fn share_target(grant_slot: &GrantSlot) -> u32 {
    let (state, grant_flags) = (grant_slot.state.load(Relaxed), grant_slot.flags.load(Relaxed));
    if grant_flags & GRANT_FLAG_RECALL != 0 {
        0
    } else if grant_flags & GRANT_FLAG_OPLOCK != 0 {
        state & CACHE_READ
    } else {
        state & !CACHE_HANDLE
    }
}

/// S4.3: a break from `state` to `target` needs an ack if it removes write or
/// handle caching, or if the grant is a recall grant (MS-SMB2 3.3.4.7).
#[inline]
pub fn needs_ack(state: u32, target: u32, recall: bool) -> bool {
    recall
        || (state & CACHE_WRITE != 0 && target & CACHE_WRITE == 0)
        || (state & CACHE_HANDLE != 0 && target & CACHE_HANDLE == 0)
}

/// S4.9: does an operation that takes a grant from `state`, its state before
/// any break, to `target` wait (MS-FSA 2.1.4.12: NeedToWait; RFC 8881 10.2)?
/// With `breaks_handle` it also waits for handle caching to break. A delete
/// open, BREAK_NAME, BREAK_SECURITY, tnl_set_delete and a failed sharing
/// check (opens.rs `sharing_breaks`) pass `breaks_handle`. A share conflict
/// with a persistent orphan waits without this test (opens.rs
/// `open_purge`), and so does a recall.
#[inline]
pub fn must_wait(state: u32, target: u32, recall: bool, breaks_handle: bool) -> bool {
    target != state
        && (recall
            || (state & CACHE_WRITE != 0 && target & CACHE_WRITE == 0)
            || (breaks_handle && state & CACHE_HANDLE != 0 && target & CACHE_HANDLE == 0))
}

/// S4.9: the state that the wait test takes for `grant_slot`. In a break, it
/// is the state that the break began from, which an ack that breaks again
/// keeps (S4.5; MS-FSA 2.1.5.19). Otherwise it is the grant's state.
#[inline]
pub fn wait_state(grant_slot: &GrantSlot) -> u32 {
    let grant_flags = grant_slot.flags.load(Relaxed);
    if grant_flags & GRANT_FLAG_BREAKING != 0 {
        (grant_flags & GRANT_FROM_MASK) >> GRANT_FROM_SHIFT
    } else {
        grant_slot.state.load(Relaxed)
    }
}

/// Is `grant_slot` the grant of key (client, lease)? A zero lease names no
/// grant. A key names a grant only within its protocol (S4.1). NFS4 grants are
/// recall grants and SMB2 grants never are, so `recall` gives the protocol.
#[inline]
pub fn key_is(grant_slot: &GrantSlot, client: &Key, lease: &Key, recall: bool) -> bool {
    !lease.is_zero()
        && grant_slot.lease.get() == *lease
        && grant_slot.client.get() == *client
        && (grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0) == recall
}

/// Does recall grant `grant_slot`, with no opens and its home gone, stay as an
/// orphan grant (S6.8)? It does only if a persistent open had it, and it
/// holds something or is in a break.
#[inline]
pub fn keeps_orphan(grant_slot: &GrantSlot) -> bool {
    let grant_flags = grant_slot.flags.load(Relaxed);
    grant_flags & GRANT_FLAG_PERSIST != 0
        && (grant_slot.state.load(Relaxed) != 0 || grant_flags & GRANT_FLAG_BREAKING != 0)
}

/// What a break pass asks of its caller.
pub enum Brk {
    Go,
    /// The caller waits, and gets TNL_BREAK_PENDING (S4.9).
    Wait,
    /// A grant to wait for has a dead home. The caller ends that owner and
    /// retries (S1.6).
    Reap(u32, u32),
    /// The caller gets TNL_UNAVAILABLE, since the break would reach a
    /// persistent orphan's grant that no one can ack (S4.7, S5.1).
    Unavailable,
}

impl<P: Platform> Engine<P> {
    /// Breaks grant `grant` toward `target` (S4.3). A grant in a break only
    /// gets a lower target, with no event. The ack finds the rest (MS-FSA
    /// 2.1.4.12, the BREAK_TO cases). False says that a break started and no
    /// context could take its event (ev_break).
    pub fn break_grant(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, target: u32) -> bool {
        let grant_slot = self.grant(grant);
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
            let new_target = grant_slot.break_to.load(Relaxed) & target;
            if new_target != grant_slot.break_to.load(Relaxed) {
                txn.touch(grant_slot);
                grant_slot.break_to.store(new_target, Relaxed);
            }
            true
        } else if target != grant_slot.state.load(Relaxed) {
            self.start_break(txn, file, grant, target)
        } else {
            true
        }
    }

    /// Starts a break to `target` (S4.3), and the home gets TNL_EV_BREAK. The
    /// epoch goes up by one, but a break that an ack starts keeps it. A break
    /// that needs an ack lasts until the ack or the timeout (S4.6). Otherwise
    /// the grant is at `target` at once. The result is that of ev_break.
    pub fn start_break(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, target: u32) -> bool {
        self.start_break_from(txn, file, grant, target, false)
    }

    /// Does what start_break does. With `spare`, the event takes the node
    /// that the file keeps for the grant's break, if it keeps one (S4.12).
    /// A grant that is in a break is one that an ack breaks again (S4.5).
    /// Its epoch (MS-SMB2 3.3.4.7 <249>), the state that its first break
    /// began from (S4.9) and its lowered target stay. Only the target sent
    /// changes.
    pub fn start_break_from(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        grant: u32,
        target: u32,
        spare: bool,
    ) -> bool {
        let file_slot = self.file(file);
        let grant_slot = self.grant(grant);
        let from = grant_slot.state.load(Relaxed);
        let ack = needs_ack(from, target, grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0);
        let again = grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0;
        txn.touch(grant_slot);
        txn.count(COUNT_BREAKS);
        if !again {
            grant_slot.epoch.store(grant_slot.epoch.load(Relaxed).wrapping_add(1), Relaxed);
        }
        if ack {
            let timeout_ms = if grant_slot.break_ms.load(Relaxed) != 0 {
                grant_slot.break_ms.load(Relaxed)
            } else {
                self.layout.break_timeout_ms
            };
            let deadline = self.platform.now_ms() + timeout_ms as u64;
            if !again {
                let began = (from << GRANT_FROM_SHIFT) & GRANT_FROM_MASK;
                grant_slot
                    .flags
                    .store(grant_slot.flags.load(Relaxed) | GRANT_FLAG_BREAKING | began, Relaxed);
                txn.touch(file_slot);
                file_slot.breaking_count.store(file_slot.breaking_count.load(Relaxed) + 1, Relaxed);
                grant_slot.break_to.store(target, Relaxed);
            }
            grant_slot.sent.store(target, Relaxed);
            grant_slot.deadline.store(deadline, Relaxed);
            self.set_deadline(txn, file, deadline);
        } else {
            if again {
                self.end_break(txn, file, grant);
            }
            self.grant_set_state(txn, file, grant, target);
        }
        self.ev_break_from(txn, grant, file, from, target, if ack { EVF_ACK } else { 0 }, spare)
    }

    /// Ends the grant's break. Its state stays.
    pub fn end_break(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) {
        let file_slot = self.file(file);
        let grant_slot = self.grant(grant);
        txn.touch(grant_slot);
        grant_slot.flags.store(
            grant_slot.flags.load(Relaxed) & !(GRANT_FLAG_BREAKING | GRANT_FROM_MASK),
            Relaxed,
        );
        grant_slot.deadline.store(0, Relaxed);
        txn.touch(file_slot);
        file_slot.breaking_count.store(file_slot.breaking_count.load(Relaxed) - 1, Relaxed);
    }

    /// Applies an ack of `state` (S4.5). The state becomes `state`. On a
    /// delete-pending stream the target loses handle caching. If the target
    /// was lowered, a state still above it breaks again toward it (MS-FSA
    /// 2.1.5.19). Waiters retry.
    pub fn ack_break(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, state: u32) {
        txn.count(COUNT_ACKS);
        self.grant_set_state(txn, file, grant, state);
        let grant_slot = self.grant(grant);
        // MS-FSA 2.1.5.19 tests Open.Stream.IsDeleted, which only a named
        // stream's delete sets. The delete of a file itself marks its link
        // (2.1.5.15.3).
        if self.file(file).flags.load(Relaxed) & (FILE_DELETE_PENDING | FILE_STREAM)
            == FILE_DELETE_PENDING | FILE_STREAM
            && grant_slot.break_to.load(Relaxed) & CACHE_HANDLE != 0
        {
            txn.touch(grant_slot);
            grant_slot.break_to.store(grant_slot.break_to.load(Relaxed) & !CACHE_HANDLE, Relaxed);
        }
        if state & !grant_slot.break_to.load(Relaxed) != 0 {
            // A lease loses handle caching alone first, as Windows servers
            // do, and its next ack takes it on to the target (S4.5).
            let lease =
                grant_slot.flags.load(Relaxed) & (GRANT_FLAG_RECALL | GRANT_FLAG_OPLOCK) == 0;
            let to = if lease && state & CACHE_HANDLE != 0 {
                state & !CACHE_HANDLE
            } else {
                grant_slot.break_to.load(Relaxed)
            };
            self.start_break(txn, file, grant, to);
        } else {
            self.end_break(txn, file, grant);
        }
        self.wake_waiters(txn, file);
        self.recall_gone(txn, file, grant);
    }

    /// S4.6: is recall grant `grant` held in its break? It is while every open
    /// of it is a persistent orphan, or while it is an orphan grant (S6.8),
    /// since no one can flush its client's cache, and a reclaim "must be
    /// granted those resources" (RFC 8881 10.2.1). When it is held, the
    /// result is the first expiry after `now`. Context `log` counts a
    /// refusal.
    pub fn recall_held(&self, log: u32, file: u32, grant: u32, now: u64) -> Option<u64> {
        let grant_slot = self.grant(grant);
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_ORPHAN != 0 {
            let deadline = self.grant_expiry(grant_slot);
            return (deadline > now).then_some(deadline);
        }
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL == 0
            || grant_slot.open_count.load(Relaxed) == 0
        {
            return None;
        }
        let mut first = 0u64;
        let mut open = self.file(file).opens.load(Relaxed);
        let mut steps = 0;
        while self.step_ok(log, site::RECALL_HELD, TABLE_OPEN, open, steps) {
            steps += 1;
            let open_slot = self.open_s(open);
            if open_slot.grant.load(Relaxed) == grant {
                if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN == 0
                    || !persists(open_slot)
                {
                    return None;
                }
                let deadline = open_slot.orphan_since.load(Relaxed)
                    + orphan_life(open_slot.durable_ms.load(Relaxed)) as u64;
                if deadline > now && (first == 0 || deadline < first) {
                    first = deadline;
                }
            }
            open = open_slot.next.load(Relaxed);
        }
        (first != 0).then_some(first)
    }

    /// Starts grant `grant`'s break timeout again, at a reconnect whether or
    /// not the home moves (S6.4), and at the reclaim of an orphan grant
    /// (S6.8).
    pub fn restart_break(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) {
        let grant_slot = self.grant(grant);
        let timeout_ms = match grant_slot.break_ms.load(Relaxed) {
            0 => self.layout.break_timeout_ms,
            timeout_ms => timeout_ms,
        };
        let deadline = self.platform.now_ms() + timeout_ms as u64;
        txn.touch(grant_slot);
        grant_slot.deadline.store(deadline, Relaxed);
        self.set_deadline(txn, file, deadline);
    }

    /// S4.6: an unacked break ends at 0 (MS-SMB2 3.3.6.5, RFC 8881 10.4.5).
    /// The epoch stays. Orphans that lose handle caching are purged. A
    /// persistent one stays unless its grant is an oplock (S6.3).
    pub fn break_timeout(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        file: u32,
        grant: u32,
    ) {
        let from = self.grant(grant).state.load(Relaxed);
        txn.count(COUNT_TIMEOUTS);
        self.end_break(txn, file, grant);
        self.grant_set_state(txn, file, grant, 0);
        self.ev_break(txn, grant, file, from, 0, EVF_TIMEOUT);
        self.wake_waiters(txn, file);
        if self.grant(grant).open_count.load(Relaxed) == 0 {
            // A recall grant without opens goes at 0 (S4.8).
            self.drop_grant(txn, file, grant);
            return;
        }
        if from & CACHE_HANDLE != 0 && self.file(file).orphan_count.load(Relaxed) > 0 {
            let mut open = self.file(file).opens.load(Relaxed);
            let mut open_steps = 0;
            while txn.step_ok(site::BREAK_TIMEOUT, TABLE_OPEN, open, open_steps) {
                let open_slot = self.open_s(open);
                let next = open_slot.next.load(Relaxed);
                if open_slot.grant.load(Relaxed) == grant
                    && open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0
                    && (!persists(open_slot)
                        || self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_OPLOCK != 0)
                {
                    self.close_abandoned(txn, scratch, file, open);
                }
                open = next;
                open_steps += 1;
            }
        }
    }

    /// Open `open` of grant `grant` went (S4.8). A lease or an oplock grant
    /// goes with its key's last open. A recall grant outlives its opens (RFC
    /// 8881 10.4) while it holds something or is in a break, and while its
    /// home context lives. `live` says the open was not an orphan, so its
    /// owner closed it or ended. Then a persistent recall grant whose home
    /// ended stays as an orphan grant (S6.8). Only the home's own open, with
    /// others left, can move the home (S4.4).
    #[inline]
    pub fn grant_unref(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, open: u32, live: bool) {
        let grant_slot = self.grant(grant);
        txn.touch(grant_slot);
        grant_slot.open_count.store(grant_slot.open_count.load(Relaxed) - 1, Relaxed);
        if grant_slot.open_count.load(Relaxed) == 0 {
            if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL == 0
                || (grant_slot.state.load(Relaxed) == 0
                    && grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING == 0)
                || !self.ctx_valid(
                    txn.log(),
                    site::GRANT_UNREF,
                    grant_slot.home.load(Relaxed),
                    grant_slot.home_gen.load(Relaxed),
                )
            {
                // Its owner's end finished the home first (procs.rs). An
                // orphan's expiry or purge takes the grant with it.
                if live && keeps_orphan(grant_slot) {
                    self.orphan_grant(txn, file, grant, self.platform.now_ms());
                } else {
                    self.drop_grant(txn, file, grant);
                }
            } else {
                // A recall grant without opens keeps its home, which holds
                // none now.
                self.note_home_open(txn, grant, false);
            }
        } else {
            let open_slot = self.open_s(open);
            if open_slot.ctx.load(Relaxed) == grant_slot.home.load(Relaxed)
                && open_slot.ctx_gen.load(Relaxed) == grant_slot.home_gen.load(Relaxed)
            {
                self.home_lost_open(txn, file, grant);
            }
        }
    }

    /// S4.4: the home of grant `grant` lost an open of the grant, which went
    /// or became an orphan. If the home holds no other live open, the context
    /// of a live open takes the home, and a break in progress goes there
    /// again. MS-SMB2 3.3.4.7 looks for the connection that a lease break goes
    /// on among the lease's opens. With no such context, a home that lives
    /// stays, noted as holding no open.
    #[cold]
    #[inline(never)]
    pub fn home_lost_open(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) {
        let grant_slot = self.grant(grant);
        let (home, home_gen) = (grant_slot.home.load(Relaxed), grant_slot.home_gen.load(Relaxed));
        if self.home_holds_open(txn.log(), site::LIVE_HOME, file, grant, home, home_gen) {
            return;
        }
        match self.live_home(txn.log(), file, grant, 0) {
            Some((ctx, ctx_gen)) => {
                self.set_home(txn, grant, ctx, ctx_gen);
                if self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                    // The old home was sent the event, so a full table fails
                    // no close or owner's end for want of this copy.
                    let failed = txn.failed();
                    self.resend_break(txn, file, grant);
                    txn.set_failed(failed);
                }
            }
            None => {
                if self.ctx_valid(txn.log(), site::LIVE_HOME, home, home_gen) {
                    self.note_home_open(txn, grant, false);
                }
            }
        }
    }

    /// A recall grant without opens goes at 0 outside a break (S4.8).
    pub fn recall_gone(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) {
        let grant_slot = self.grant(grant);
        if grant_slot.open_count.load(Relaxed) == 0
            && grant_slot.state.load(Relaxed) == 0
            && grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING == 0
        {
            self.drop_grant(txn, file, grant);
            self.wake_waiters(txn, file);
        }
    }

    /// Is `grant_slot` a recall grant without opens whose home ended, and not
    /// an orphan grant? No one can ack it (S4.8). Context `log` counts a
    /// refusal.
    #[inline]
    pub fn stale_recall(&self, log: u32, grant_slot: &GrantSlot) -> bool {
        grant_slot.flags.load(Relaxed) & (GRANT_FLAG_RECALL | GRANT_FLAG_ORPHAN)
            == GRANT_FLAG_RECALL
            && grant_slot.open_count.load(Relaxed) == 0
            && !self.ctx_valid(
                log,
                site::STALE_RECALL,
                grant_slot.home.load(Relaxed),
                grant_slot.home_gen.load(Relaxed),
            )
    }

    /// Sends the same event of a break in progress again, to a new home
    /// after a reconnect (S6.4; MS-SMB2 3.3.5.9.12) or a move (S4.4).
    pub fn resend_break(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) {
        let grant_slot = self.grant(grant);
        let (from, to) = (grant_slot.state.load(Relaxed), grant_slot.sent.load(Relaxed));
        self.ev_break(txn, grant, file, from, to, EVF_ACK);
    }

    /// The process of a grant's home context, if it is dead. Context `log`
    /// counts a refusal.
    pub fn dead_home(&self, log: u32, grant_slot: &GrantSlot) -> Option<(u32, u32)> {
        let home = grant_slot.home.load(Relaxed);
        if !self.link_ok(log, site::DEAD_HOME, TABLE_CTX, home) {
            return None;
        }
        // The state and the owner come before the generation, each with
        // Acquire, as in `ctx_valid`. A generation that still matches then
        // shows that they belong to the home's context, not the next one.
        let ctx_slot = self.ctx_s(home);
        if ctx_slot.header.state.load(Acquire) != SLOT_USED {
            return None;
        }
        let (proc, proc_gen) = (ctx_slot.proc_.load(Acquire), ctx_slot.proc_gen.load(Acquire));
        if ctx_slot.header.gen.load(Relaxed) != grant_slot.home_gen.load(Relaxed) {
            return None;
        }
        if self.owner_alive(proc, proc_gen) {
            None
        } else {
            Some((proc, proc_gen))
        }
    }

    /// S3.4 step 3, S7.6: would `target_of` break the grant of a persistent
    /// orphan of another key? Oplocks don't count, since S6.3 purges them. Nor
    /// does a lease with read, write and handle caching, which breaks while the
    /// caller waits. A yes gives the caller TNL_UNAVAILABLE (MS-SMB2 3.3.5.9
    /// and <302>; RFC 8881 8.4.2.1). Context `log` counts a refusal.
    pub fn persist_blocks<F: Fn(u32, u32) -> u32>(
        &self,
        log: u32,
        file: u32,
        client: &Key,
        lease: &Key,
        recall: bool,
        target_of: F,
    ) -> bool {
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while self.step_ok(log, site::PERSIST_BLOCKS, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0 && persists(open_slot) {
                if let Some((_, grant_slot)) = self.open_grant(log, open_slot) {
                    let (state, grant_flags) =
                        (grant_slot.state.load(Relaxed), grant_slot.flags.load(Relaxed));
                    if grant_flags & GRANT_FLAG_OPLOCK == 0
                        && !key_is(grant_slot, client, lease, recall)
                        && !read_write_handle_lease(grant_slot)
                        && target_of(state, grant_flags) != state
                    {
                        return true;
                    }
                }
            }
            open = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        false
    }

    /// S6.8: would `target_of` break an orphan grant of another key? A yes
    /// gives the caller TNL_UNAVAILABLE, as for a persistent orphan, since only
    /// a reclaim may take what it holds (RFC 8881 8.4.2.1). Context `log`
    /// counts a refusal.
    pub fn orphan_grant_blocks<F: Fn(u32, u32) -> u32>(
        &self,
        log: u32,
        file: u32,
        client: &Key,
        lease: &Key,
        recall: bool,
        target_of: F,
    ) -> bool {
        let mut grant = self.file(file).grants.load(Relaxed);
        let mut grant_steps = 0;
        while self.step_ok(log, site::ORPHAN_GRANT_BLOCKS, TABLE_GRANT, grant, grant_steps) {
            let grant_slot = self.grant(grant);
            let (state, grant_flags) =
                (grant_slot.state.load(Relaxed), grant_slot.flags.load(Relaxed));
            if grant_flags & GRANT_FLAG_ORPHAN != 0
                && !key_is(grant_slot, client, lease, recall)
                && target_of(state, grant_flags) != state
            {
                return true;
            }
            grant = grant_slot.next.load(Relaxed);
            grant_steps += 1;
        }
        false
    }

    /// Would `target_of` break the grant of a persistent orphan, or an orphan
    /// grant, of another key (S3.4 step 3, S6.8, S7.6)? Context `log` counts
    /// a refusal.
    #[inline]
    pub fn orphans_block<F: Fn(u32, u32) -> u32>(
        &self,
        log: u32,
        file: u32,
        client: &Key,
        lease: &Key,
        recall: bool,
        target_of: &F,
    ) -> bool {
        let file_slot = self.file(file);
        file_slot.orphan_count.load(Relaxed) > 0
            && self.persist_blocks(log, file, client, lease, recall, target_of)
            || file_slot.orphan_grant_count.load(Relaxed) > 0
                && self.orphan_grant_blocks(log, file, client, lease, recall, target_of)
    }

    /// S4.3, S4.9: runs the break pass of key (client, lease) over the
    /// grants of other keys. With `purge`, the orphans whose grant it breaks
    /// go first, since they cannot ack (S6.3; MS-SMB2 3.3.4.7). Stale recall
    /// grants go on the way (S4.8). A target of 0 also breaks the key's own
    /// Level II oplock. `requester` is the context of an SMB2 caller, which
    /// takes a lease break that no other context can (`lost_break`).
    #[allow(clippy::too_many_arguments)]
    pub fn break_others<F: Fn(u32, u32) -> u32>(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        file: u32,
        client: &Key,
        lease: &Key,
        recall: bool,
        breaks_handle: bool,
        purge: bool,
        requester: Option<(u32, u32)>,
        target_of: F,
    ) -> Brk {
        if purge && self.file(file).orphan_count.load(Relaxed) > 0 {
            let mut open = self.file(file).opens.load(Relaxed);
            let mut open_steps = 0;
            while txn.step_ok(site::BREAK_OTHERS, TABLE_OPEN, open, open_steps) {
                let open_slot = self.open_s(open);
                let next = open_slot.next.load(Relaxed);
                if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0 {
                    let Some((_, grant_slot)) = self.open_grant(txn.log(), open_slot) else {
                        open = next;
                        open_steps += 1;
                        continue;
                    };
                    // Persistent orphans stay. But an oplock break that
                    // cannot be sent closes even those (S6.3; MS-SMB2 3.3.4.6).
                    // MS-SMB2 3.3.4.7 closes a durable open with no
                    // connection only when the new lease state lacks handle
                    // caching, and every oplock break target lacks it.
                    let state = grant_slot.state.load(Relaxed);
                    let target = target_of(state, grant_slot.flags.load(Relaxed));
                    if (!persists(open_slot)
                        || grant_slot.flags.load(Relaxed) & GRANT_FLAG_OPLOCK != 0)
                        && !key_is(grant_slot, client, lease, recall)
                        && target != state
                        && target & CACHE_HANDLE == 0
                    {
                        self.close_abandoned(txn, scratch, file, open);
                    }
                }
                open = next;
                open_steps += 1;
            }
        }
        let mut wait = false;
        let mut grant = self.file(file).grants.load(Relaxed);
        let mut grant_steps = 0;
        while txn.step_ok(site::BREAK_OTHERS, TABLE_GRANT, grant, grant_steps) {
            let grant_slot = self.grant(grant);
            let next = grant_slot.next.load(Relaxed);
            if !key_is(grant_slot, client, lease, recall) {
                if self.stale_recall(txn.log(), grant_slot) && keeps_orphan(grant_slot) {
                    // Its owner's end missed it (S6.8).
                    self.orphan_grant(txn, file, grant, self.platform.now_ms());
                    let state = grant_slot.state.load(Relaxed);
                    if target_of(state, grant_slot.flags.load(Relaxed)) != state {
                        return Brk::Unavailable;
                    }
                } else if self.stale_recall(txn.log(), grant_slot) {
                    self.drop_grant(txn, file, grant);
                    self.wake_waiters(txn, file);
                } else {
                    let grant_flags = grant_slot.flags.load(Relaxed);
                    let recall = grant_flags & GRANT_FLAG_RECALL != 0;
                    let state = grant_slot.state.load(Relaxed);
                    let target = target_of(state, grant_flags);
                    // S4.9: the wait test takes the state that a break in
                    // progress began from.
                    let from = wait_state(grant_slot);
                    if target != state && !self.break_grant(txn, file, grant, target) {
                        self.lost_break(txn, file, grant, client, requester);
                    }
                    if must_wait(from, target_of(from, grant_flags), recall, breaks_handle)
                        && grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0
                    {
                        if let Some((proc, proc_gen)) = self.dead_home(txn.log(), grant_slot) {
                            return Brk::Reap(proc, proc_gen);
                        }
                        wait = true;
                    }
                }
            } else if grant_slot.flags.load(Relaxed) & GRANT_FLAG_OPLOCK != 0
                && grant_slot.state.load(Relaxed) == CACHE_READ
                && target_of(CACHE_READ, grant_slot.flags.load(Relaxed)) == 0
            {
                // MS-FSA 2.1.4.12: BreakToNone breaks every Level II oplock,
                // with no test of its key. Only a lease keeps its read
                // caching for its own key (2.1.4.12.2). A Level II break
                // needs no ack, so the caller does not wait.
                self.break_grant(txn, file, grant, 0);
            }
            grant = next;
            grant_steps += 1;
        }
        if wait {
            Brk::Wait
        } else {
            Brk::Go
        }
    }

    /// Runs the breaks of an operation through open `open` (S4.7, S5.1, S7.6),
    /// after expiries and timeouts (S6.3). A file with no grants costs one
    /// load.
    #[inline]
    pub fn handle_breaks<F: Fn(u32, u32) -> u32>(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        file: u32,
        open: u32,
        breaks_handle: bool,
        target_of: F,
    ) -> Brk {
        if self.file(file).grant_count.load(Relaxed) == 0 {
            return Brk::Go;
        }
        self.prune(txn, scratch, file);
        self.breaks_through(txn, scratch, file, open, breaks_handle, target_of)
            .unwrap_or(Brk::Unavailable)
    }

    /// The break pass of an operation through open `open`, which spares the
    /// open's own key, in its grant's protocol (S4.1). As in step 3 of S3.4,
    /// only a persistent orphan's lease with read, write and handle caching
    /// breaks while the caller waits. Any other grant of one, or an orphan
    /// grant, gives None, and nothing breaks (S6.8, S7.6).
    #[inline]
    pub fn breaks_through<F: Fn(u32, u32) -> u32>(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        file: u32,
        open: u32,
        breaks_handle: bool,
        target_of: F,
    ) -> Option<Brk> {
        let (client, lease, recall, requester) = {
            let open_slot = self.open_s(open);
            let recall = open_slot.flags.load(Relaxed) as u32 & OPEN_RECALL != 0;
            let requester = (open_slot.open_state.load(Relaxed) & KIND_BITS == 0)
                .then(|| (open_slot.ctx.load(Relaxed), open_slot.ctx_gen.load(Relaxed)));
            (open_slot.client.get(), open_slot.lease.get(), recall, requester)
        };
        if self.orphans_block(txn.log(), file, &client, &lease, recall, &target_of) {
            return None;
        }
        Some(self.break_others(
            txn,
            scratch,
            file,
            &client,
            &lease,
            recall,
            breaks_handle,
            true,
            requester,
            target_of,
        ))
    }

    /// S4.4, S6.3: lease grant `grant` started a break whose event no context
    /// could take, since its opens are all orphans and its home ended.
    /// MS-SMB2 3.3.4.7 sends a lease break on "the first available
    /// connection" of the lease's ClientGuid. So `requester`, the context of
    /// an SMB2 caller with client key `client`, takes it when `client` is the
    /// lease's. Otherwise the send fails. A persistent open's lease then
    /// stays in its break ("the server MUST take no further action"). The
    /// other orphans went before the break (break_unsent), and a lease whose
    /// opens are left is at 0 at once, as 3.3.4.7 completes the break with
    /// "NONE". Oplocks and recall grants are left as they are, since S6.3
    /// purges the orphans of an oplock that breaks, and a recall waits for a
    /// reclaim.
    #[cold]
    #[inline(never)]
    pub fn lost_break(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        grant: u32,
        client: &Key,
        requester: Option<(u32, u32)>,
    ) {
        let grant_slot = self.grant(grant);
        if grant_slot.flags.load(Relaxed)
            & (GRANT_FLAG_BREAKING | GRANT_FLAG_RECALL | GRANT_FLAG_OPLOCK)
            != GRANT_FLAG_BREAKING
        {
            return;
        }
        if let Some((ctx, ctx_gen)) = requester {
            if grant_slot.client.get() == *client
                && self.ctx_valid(txn.log(), site::LOST_BREAK, ctx, ctx_gen)
            {
                self.set_home(txn, grant, ctx, ctx_gen);
                self.note_home_open(txn, grant, false);
                self.resend_break(txn, file, grant);
                return;
            }
        }
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while txn.step_ok(site::LOST_BREAK, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            if open_slot.grant.load(Relaxed) == grant && persists(open_slot) {
                return;
            }
            open = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        self.end_break(txn, file, grant);
        self.grant_set_state(txn, file, grant, 0);
        self.wake_waiters(txn, file);
    }

    /// S6.3: would a break of lease grant `grant` reach no context, as
    /// lost_break finds? That holds when the lease is not in a break, its
    /// home ended with no live open of it left (ev_break), and `requester`
    /// does not have its client key. Windows servers then close the lease's
    /// durable opens, so step 3 of S3.4 purges such orphans first. Context
    /// `log` counts a refusal.
    #[cold]
    #[inline(never)]
    pub fn break_unsent(
        &self,
        log: u32,
        file: u32,
        grant: u32,
        client: &Key,
        requester: Option<(u32, u32)>,
    ) -> bool {
        let grant_slot = self.grant(grant);
        grant_slot.flags.load(Relaxed)
            & (GRANT_FLAG_BREAKING | GRANT_FLAG_RECALL | GRANT_FLAG_OPLOCK)
            == 0
            && !self.ctx_valid(
                log,
                site::UNSENT_BREAK,
                grant_slot.home.load(Relaxed),
                grant_slot.home_gen.load(Relaxed),
            )
            && self.live_home(log, file, grant, 0).is_none()
            && !requester.is_some_and(|(ctx, ctx_gen)| {
                grant_slot.client.get() == *client
                    && self.ctx_valid(log, site::UNSENT_BREAK, ctx, ctx_gen)
            })
    }

    /// File `file` may now have a grant with caching or a wait hold, so a
    /// break without a hold takes the lock (FileSlot::quiet). The caller
    /// holds the file's stripe, which makes it the one writer of the word.
    #[inline]
    pub fn unquiet(&self, file: u32) {
        let quiet = &self.file(file).quiet;
        if quiet.load(Relaxed) != 0 {
            quiet.store(0, Release);
        }
    }

    /// A locked break without a hold found nothing to break on file `file`.
    /// The file becomes quiet (FileSlot::quiet) if no grant has caching, the
    /// file has no wait holds, and nothing is in flight on its stripe. That
    /// is so outside a combiner's transaction and before this one logs a
    /// change. A rollback could bring back a change that is in flight.
    pub fn mark_quiet(&self, txn: &mut Txn<'_, P>, file: u32) {
        let file_slot = self.file(file);
        if txn.nested()
            || txn.logged()
            || file_slot.quiet.load(Relaxed) != 0
            || file_slot.holds.load(Relaxed) != 0
        {
            return;
        }
        let mut grant = file_slot.grants.load(Relaxed);
        let mut steps = 0;
        while txn.step_ok(site::MARK_QUIET, TABLE_GRANT, grant, steps) {
            let grant_slot = self.grant(grant);
            if grant_slot.state.load(Relaxed) != 0 {
                return;
            }
            grant = grant_slot.next.load(Relaxed);
            steps += 1;
        }
        // A refused link ends the walk early, so only its end makes the file
        // quiet.
        if grant == 0 {
            file_slot.quiet.store(1, Release);
        }
    }

    /// tnl_break (S4.7). tnl_break_read is this call with `what` set to
    /// TNL_BREAK_DATA.
    pub fn brk(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        what: u32,
        want_token: bool,
        token: &mut u64,
    ) -> i32 {
        *token = 0;
        let no_hold = what & BREAK_NO_HOLD != 0;
        let what = what & !BREAK_NO_HOLD;
        if !break_valid(what) {
            return TNL_INVALID;
        }
        for _ in 0..RETRIES {
            let Some((mut txn, open, file)) = self.lock_open(caller, handle) else {
                return TNL_NOT_FOUND;
            };
            // S3.7: an I/O open broke as it opened, and holds as it writes.
            if self.open_s(open).open_state.load(Relaxed) & OPEN_STATE_IO != 0 {
                txn.done();
                return TNL_INVALID;
            }
            if self.file(file).hold_count.load(Relaxed) != 0 {
                self.hold_retry(&mut txn, caller, file);
            }
            let breaks_handle = what & (BREAK_NAME | BREAK_SECURITY) != 0;
            let status = match self.handle_breaks(
                &mut txn,
                scratch,
                file,
                open,
                breaks_handle,
                |state, grant_flags| what_target(state, grant_flags, what),
            ) {
                // S4.11: the change follows, so the break holds until
                // tnl_break_end or the close (RFC 8881 18.30.4, 18.9.4).
                Brk::Go if !no_hold => {
                    self.hold_break(&mut txn, file, open, what);
                    TNL_OK
                }
                Brk::Go => {
                    self.mark_quiet(&mut txn, file);
                    TNL_OK
                }
                Brk::Unavailable => TNL_UNAVAILABLE,
                Brk::Wait => {
                    // The call waits even if the caller gave no place
                    // for the token (S9.3).
                    let waiter_token = self.add_waiter(&mut txn, caller, file);
                    if want_token {
                        *token = waiter_token;
                    }
                    if !no_hold {
                        self.hold_break(&mut txn, file, open, what);
                    }
                    let hold = self.what_hold(open, what);
                    self.hold_wait(&mut txn, caller, file, &hold);
                    TNL_BREAK_PENDING
                }
                Brk::Reap(proc, proc_gen) => {
                    txn.done();
                    self.flush(caller, scratch);
                    if !self.reap(caller, proc, proc_gen) {
                        return crate::engine::RUN_BY_POSTER;
                    }
                    continue;
                }
            };
            return self.end_txn(txn, caller, scratch, status);
        }
        -libc::EAGAIN
    }

    /// tnl_set_delete (S5.1, S5.2; MS-FSA 2.1.5.15.3). Setting it breaks as
    /// an open with OPEN_BREAK_HANDLE does (MS-FSA 2.1.4.12, RFC 8881
    /// 10.4.4). The caller's own open, with DELETE, has taken write caching
    /// from every other key already. So a lease loses handle caching and a
    /// recall grant goes to 0. An oplock can only be Level II by then. It
    /// stays, since MS-FSA breaks no oplock for FileDispositionInformation.
    pub fn set_delete(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        on: bool,
        want_token: bool,
        token: &mut u64,
    ) -> i32 {
        *token = 0;
        for _ in 0..RETRIES {
            let Some((mut txn, open, file)) = self.lock_open(caller, handle) else {
                return TNL_NOT_FOUND;
            };
            if self.file(file).hold_count.load(Relaxed) != 0 {
                self.hold_retry(&mut txn, caller, file);
            }
            let (access, share, cookie) = {
                let open_slot = self.open_s(open);
                (
                    open_slot.access.load(Relaxed) as u32,
                    open_slot.share.load(Relaxed) as u32,
                    open_slot.cookie.load(Relaxed),
                )
            };
            let status = if access & TNL_DELETE == 0 {
                TNL_ACCESS_DENIED
            } else if self.handed_over(txn.log(), file) {
                // S5.1, S5.2: POSIX-FSA 2.1.4.2 removed the name at the close
                // that handed the delete over. Setting or clearing IsDeleted
                // on that link, or on a stream of the deleted file (MS-FSA
                // 2.1.5.15.3), changes nothing then.
                TNL_OK
            } else if !on {
                self.delete_clear(&mut txn, file);
                TNL_OK
            } else {
                match self.handle_breaks(
                    &mut txn,
                    scratch,
                    file,
                    open,
                    true,
                    |state, grant_flags| {
                        open_target(state, grant_flags, access, share, OPEN_BREAK_HANDLE, 0)
                    },
                ) {
                    Brk::Go => {
                        // The breaks may have purged the file's last Windows
                        // open, whose end handed the delete over (S6.3). That
                        // delete stays its taker's, as above.
                        if !self.handed_over(txn.log(), file) {
                            let path = self.open_path(txn.log(), open);
                            self.delete_set(&mut txn, file, cookie, &path);
                        }
                        TNL_OK
                    }
                    Brk::Wait => {
                        let waiter_token = self.add_waiter(&mut txn, caller, file);
                        if want_token {
                            *token = waiter_token;
                        }
                        // S4.11: the wait holds as the delete breaks.
                        let open_slot = self.open_s(open);
                        let hold = crate::holds::Hold {
                            request_kind: REQUEST_OPEN,
                            request_bits: access,
                            share,
                            flags: OPEN_BREAK_HANDLE,
                            classes: 0,
                            client: open_slot.client.get(),
                            lease: open_slot.lease.get(),
                            recall: open_slot.flags.load(Relaxed) as u32 & OPEN_RECALL != 0,
                        };
                        self.hold_wait(&mut txn, caller, file, &hold);
                        TNL_BREAK_PENDING
                    }
                    Brk::Unavailable => TNL_UNAVAILABLE,
                    Brk::Reap(proc, proc_gen) => {
                        txn.done();
                        self.flush(caller, scratch);
                        if !self.reap(caller, proc, proc_gen) {
                            return crate::engine::RUN_BY_POSTER;
                        }
                        continue;
                    }
                }
            };
            return self.end_txn(txn, caller, scratch, status);
        }
        -libc::EAGAIN
    }

    /// Locks `file_id`'s stripe and finds the file and its grant. Either is 0
    /// when there is none.
    fn lock_grant<'a>(
        &'a self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: &FileId,
        client: &Key,
        lease: &Key,
        recall: bool,
    ) -> (Txn<'a, P>, u32, u32) {
        let (bucket, stripe) = self.file_place(file_id);
        let mut txn = self.begin(stripe, caller);
        let file = self.find_file(txn.log(), bucket, file_id);
        if file == 0 {
            return (txn, 0, 0);
        }
        self.prune(&mut txn, scratch, file);
        let grant = self.find_grant(txn.log(), stripe, file, client, lease, recall);
        (txn, file, grant)
    }

    /// tnl_break_ack (S4.5; MS-SMB2 3.3.5.22.2). The acked state must be
    /// within the target that was sent.
    #[allow(clippy::too_many_arguments)]
    pub fn break_ack(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: &FileId,
        kind: u32,
        client: &Key,
        lease: &Key,
        state: u32,
    ) -> i32 {
        // Grants are SMB2's or NFS4's (S4.1). A LOCAL open has none.
        if kind != KIND_SMB2 && kind != KIND_NFS4 {
            return TNL_INVALID;
        }
        let (mut txn, file, grant) =
            self.lock_grant(caller, scratch, file_id, client, lease, kind == KIND_NFS4);
        let status = if grant == 0 {
            TNL_NOT_FOUND
        } else {
            let grant_slot = self.grant(grant);
            if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING == 0 {
                TNL_NOT_BREAKING
            } else if !valid_state(state) || state & !grant_slot.sent.load(Relaxed) != 0 {
                TNL_INVALID
            } else {
                self.ack_break(&mut txn, file, grant, state);
                TNL_OK
            }
        };
        if file != 0 {
            self.maybe_drop_file(&mut txn, file);
        }
        self.end_txn(txn, caller, scratch, status)
    }

    /// tnl_break_extend (S4.6; RFC 8881 10.2): the client of a recall in
    /// progress is flushing, so the recall may run until `duration_ms` from
    /// now, if that is later than its deadline. Only a recall grant is found,
    /// since SMB has no such step.
    pub fn break_extend(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: &FileId,
        client: &Key,
        lease: &Key,
        duration_ms: u32,
    ) -> i32 {
        if duration_ms == 0 {
            return TNL_INVALID;
        }
        let (mut txn, file, grant) = self.lock_grant(caller, scratch, file_id, client, lease, true);
        let status = if grant == 0 {
            TNL_NOT_FOUND
        } else if self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_BREAKING == 0 {
            TNL_NOT_BREAKING
        } else {
            // The deadline only moves later. The file's word may stay
            // earlier, and prune then finds this one (files.rs).
            let grant_slot = self.grant(grant);
            let deadline = self.platform.now_ms() + duration_ms as u64;
            if deadline > grant_slot.deadline.load(Relaxed) {
                txn.touch(grant_slot);
                grant_slot.deadline.store(deadline, Relaxed);
            }
            TNL_OK
        };
        if file != 0 {
            self.maybe_drop_file(&mut txn, file);
        }
        self.end_txn(txn, caller, scratch, status)
    }

    /// tnl_grant_release (S4.10; RFC 8881 10.4.4). It takes recall grants
    /// only, since SMB lowers leases by acks (MS-SMB2 3.3.1.4). In a break
    /// it is an ack.
    pub fn grant_release(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: &FileId,
        client: &Key,
        lease: &Key,
        state: u32,
    ) -> i32 {
        let (mut txn, file, grant) = self.lock_grant(caller, scratch, file_id, client, lease, true);
        let status = if grant == 0 {
            TNL_NOT_FOUND
        } else {
            let grant_slot = self.grant(grant);
            if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL == 0
                || !valid_state(state)
                || state & !grant_slot.state.load(Relaxed) != 0
            {
                TNL_INVALID
            } else if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                let acked = state & grant_slot.sent.load(Relaxed);
                self.ack_break(&mut txn, file, grant, acked);
                TNL_OK
            } else {
                self.grant_set_state(&mut txn, file, grant, state);
                self.wake_waiters(&mut txn, file);
                self.recall_gone(&mut txn, file, grant);
                TNL_OK
            }
        };
        if file != 0 {
            self.maybe_drop_file(&mut txn, file);
        }
        self.end_txn(txn, caller, scratch, status)
    }

    /// Drops the grants of file `file`, whose delete a close hands over
    /// (S3.5). With `unheld` only those that no open holds go, since the
    /// grants of the POSIX opens left behind stay. Otherwise the file has no
    /// open, and every grant goes. `closer` says that the close has a closer
    /// (`deleted_grant`).
    #[cold]
    #[inline(never)]
    pub fn drop_grants(&self, txn: &mut Txn<'_, P>, file: u32, unheld: bool, closer: bool) {
        if unheld {
            return self.drop_unheld(txn, file, closer);
        }
        let mut grant = self.file(file).grants.load(Relaxed);
        if grant == 0 {
            return;
        }
        // drop_grant takes the head off the list. But if the head's `prev`,
        // which should be 0, names a slot of the table, it relinks that
        // slot and the head stays (files.rs). The loop stops then, and
        // leaves the grant listed for Engine::check to report. Going on
        // would drop the same slot on every step under this stripe.
        let mut grant_steps = 0;
        while txn.step_ok(site::DROP_GRANTS, TABLE_GRANT, grant, grant_steps) {
            self.deleted_grant(txn, file, grant, closer);
            let next = self.file(file).grants.load(Relaxed);
            if next == grant {
                txn.note(site::DROP_GRANTS, TABLE_GRANT, grant);
                break;
            }
            grant = next;
            grant_steps += 1;
        }
        self.wake_waiters(txn, file);
    }

    /// Drops file `file`'s grants that no open holds, which are recall grants
    /// without opens and orphan grants. The grants of its opens stay.
    #[cold]
    #[inline(never)]
    fn drop_unheld(&self, txn: &mut Txn<'_, P>, file: u32, closer: bool) {
        let mut grant = self.file(file).grants.load(Relaxed);
        let mut grant_steps = 0;
        while txn.step_ok(site::DROP_UNHELD, TABLE_GRANT, grant, grant_steps) {
            grant_steps += 1;
            let next = self.grant(grant).next.load(Relaxed);
            if self.grant(grant).open_count.load(Relaxed) == 0 {
                self.deleted_grant(txn, file, grant, closer);
            }
            grant = next;
        }
        self.wake_waiters(txn, file);
    }

    /// Drops grant `grant` of file `file`, whose delete a close hands over.
    /// RFC 8881 10.9.2: "If another client removes the directory for which
    /// a delegation has been granted, the server will recall the
    /// delegation". The grant goes at once, so its home gets the break to 0
    /// marked as a timeout, as at a recall that timed out (S4.6). A close
    /// with no closer must not fail for want of an event node (S3.5), so it
    /// goes without the event then.
    fn deleted_grant(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, closer: bool) {
        let grant_slot = self.grant(grant);
        let state = grant_slot.state.load(Relaxed);
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0 && state != 0 {
            let failed = txn.failed();
            self.ev_break(txn, grant, file, state, 0, EVF_TIMEOUT);
            if !closer {
                txn.set_failed(failed);
            }
        }
        self.drop_grant(txn, file, grant);
    }
}
