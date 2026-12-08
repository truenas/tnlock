// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module keeps byte-range locks (S7). Windows and POSIX locks share
//! one list per file.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch, Txn, RETRIES};
use crate::grants::{what_target, Brk};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::*;

/// One past the last byte offset, where a range that runs to the end stops.
const OFFSET_END: u128 = 1 << 64;

/// The exclusive end of a POSIX range. A `len` of u64::MAX runs to the end.
#[inline]
fn end(offset: u64, len: u64) -> u128 {
    if len == u64::MAX {
        OFFSET_END
    } else {
        offset as u128 + len as u128
    }
}

/// Do two POSIX ranges share a byte?
#[inline]
fn overlaps(offset1: u64, len1: u64, offset2: u64, len2: u64) -> bool {
    len1 != 0
        && len2 != 0
        && (offset1 as u128) < end(offset2, len2)
        && (offset2 as u128) < end(offset1, len1)
}

#[inline]
fn len_of(start: u128, end: u128) -> u64 {
    if end >= OFFSET_END {
        u64::MAX
    } else {
        (end - start) as u64
    }
}

/// The bytes `first` to `last` that a lock or an I/O holds (S7.2).
/// `zero_length` marks a zero-length lock at `first`.
#[derive(Clone, Copy)]
pub struct Span {
    first: u64,
    last: u64,
    zero_length: bool,
}

/// The span of a lock range that `range_err` accepts.
#[inline]
pub fn span(offset: u64, len: u64, flags: u32) -> Span {
    if len == 0 {
        return Span { first: offset, last: offset, zero_length: true };
    }
    let last_byte = if flags & LK_POSIX != 0 && len == u64::MAX {
        u64::MAX
    } else {
        offset.wrapping_add(len - 1)
    };
    Span { first: offset, last: last_byte, zero_length: false }
}

/// Do two spans overlap (S7.2; MS-FSA 2.1.4.10)? They do if they share a
/// byte, or if one is a zero-length lock at `p > 0` and the other holds
/// `p - 1` and `p`. Two zero-length locks never overlap.
#[inline]
pub fn overlap(one: Span, other: Span) -> bool {
    match (one.zero_length, other.zero_length) {
        (false, false) => one.first <= other.last && other.first <= one.last,
        (true, true) => false,
        (true, false) => one.first > 0 && other.first < one.first && one.first <= other.last,
        (false, true) => other.first > 0 && one.first < other.first && other.first <= one.last,
    }
}

/// Does cutting `[cut_start, cut_end)` out of the POSIX lock `[lock_start,
/// lock_end)` add a lock? It does when the lock keeps a piece on each
/// side, or keeps only the piece `[0, 2^64 - 1)`, which takes two locks
/// (S7.5).
#[inline]
fn splits(lock_start: u128, lock_end: u128, cut_start: u128, cut_end: u128) -> bool {
    lock_start < cut_start
        && cut_start < lock_end
        && (lock_end > cut_end || cut_start - lock_start == u64::MAX as u128)
}

/// The flags a request may carry (S7.1). The kind, not a flag, says POSIX.
const LK_FLAGS: u32 = LK_EXCL | LK_WAIT | LK_ALLOC;

/// Does the request have an unknown flag or kind (S7.1)?
#[inline]
fn bad_req(req: &LockReq) -> bool {
    req.flags & !LK_FLAGS != 0 || req.kind != LOCK_WINDOWS && req.kind != LOCK_POSIX
}

/// S7.2: a POSIX length of 0 is TNL_INVALID. The result is TNL_RANGE if
/// `offset + len` overflows for POSIX (RFC 8881 18.10.3), or if the last byte
/// does for Windows (MS-FSA 2.1.5.8).
#[inline]
pub fn range_err(offset: u64, len: u64, flags: u32) -> i32 {
    if flags & LK_POSIX != 0 {
        if len == 0 {
            return TNL_INVALID;
        }
        if len != u64::MAX && offset.checked_add(len).is_none() {
            return TNL_RANGE;
        }
    } else if len != 0 && offset.checked_add(len - 1).is_none() {
        return TNL_RANGE;
    }
    TNL_OK
}

/// Does held lock `lock_slot` overlap `range` (S7.2)? Its last byte is stored.
#[inline(always)]
fn held_overlaps(lock_slot: &LockSlot, range: Span) -> bool {
    if lock_slot.len.load(Relaxed) != 0 && !range.zero_length {
        lock_slot.offset.load(Relaxed) <= range.last && range.first <= lock_slot.last.load(Relaxed)
    } else {
        overlap(
            span(
                lock_slot.offset.load(Relaxed),
                lock_slot.len.load(Relaxed),
                lock_slot.flags.load(Relaxed),
            ),
            range,
        )
    }
}

impl<P: Platform> Engine<P> {
    /// S7.3 (MS-FSA 2.1.4.10): does `lock_slot` conflict with this owner's
    /// request?
    #[inline]
    fn lock_conflicts(
        lock_slot: &LockSlot,
        caller: &Caller,
        owner: u64,
        range: Span,
        flags: u32,
    ) -> bool {
        if !held_overlaps(lock_slot, range) {
            return false;
        }
        let same = lock_slot.proc_.load(Relaxed) == caller.proc_
            && lock_slot.proc_gen.load(Relaxed) == caller.proc_gen
            && lock_slot.owner.load(Relaxed) == owner;
        if !same {
            return (lock_slot.flags.load(Relaxed) | flags) & LK_EXCL != 0;
        }
        // A Windows owner's exclusive request conflicts with its own locks.
        (lock_slot.flags.load(Relaxed) | flags) & LK_POSIX == 0 && flags & LK_EXCL != 0
    }

    /// The courtesy orphan (S6.6) whose lock `lock` is. A caller that ends
    /// the orphan uses this index, which is bounded, rather than loading the
    /// lock's `open` again. The error is the lock's open link when that is
    /// past the table, a refusal that the caller records, or 0.
    #[inline]
    fn courtesy_lock(&self, lock: u32) -> Result<u32, u32> {
        let open = self.lock_s(lock).open.load(Relaxed);
        if !self.valid_idx(TABLE_OPEN, open) {
            return Err(open);
        }
        let both = OPEN_STATE_ORPHAN | OPEN_STATE_COURTESY;
        if self.open_s(open).open_state.load(Relaxed) & both == both {
            Ok(open)
        } else {
            Err(0)
        }
    }

    /// The newest lock that conflicts with the request, or 0 (S7.3). With
    /// `courtesy`, a courtesy orphan's lock counts. A lock request meets it
    /// and purges its orphan, but a test skips it, since the lock would be
    /// granted (S6.6).
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn find_conflict(
        &self,
        file: u32,
        caller: &Caller,
        owner: u64,
        offset: u64,
        len: u64,
        flags: u32,
        courtesy: bool,
    ) -> u32 {
        let mut lock = self.file(file).locks.load(Relaxed);
        if lock == 0 {
            return 0;
        }
        let range = span(offset, len, flags);
        let mut lock_steps = 0;
        // The walk records its refusals with `caller` once it leaves its
        // loop, so that the loop makes no call.
        while self.valid_idx(TABLE_LOCK, lock) && lock_steps < self.counts[TABLE_LOCK] {
            let lock_slot = self.lock_s(lock);
            if Self::lock_conflicts(lock_slot, caller, owner, range, flags) {
                if courtesy {
                    return lock;
                }
                if let Err(link) = self.courtesy_lock(lock) {
                    self.link_refused(caller.log, site::COURTESY_LOCK, TABLE_OPEN, link);
                    return lock;
                }
            }
            lock = lock_slot.next.load(Relaxed);
            lock_steps += 1;
        }
        self.link_refused(caller.log, site::FIND_CONFLICT, TABLE_LOCK, lock);
        0
    }

    /// S7.7: describes lock `lock` as a LOCK4denied does (RFC 8881 18.10.2).
    fn describe(&self, caller: &Caller, lock: u32) -> LockReq {
        let lock_slot = self.lock_s(lock);
        let mine = lock_slot.proc_.load(Relaxed) == caller.proc_
            && lock_slot.proc_gen.load(Relaxed) == caller.proc_gen;
        let lock_flags = lock_slot.flags.load(Relaxed);
        LockReq {
            handle: 0,
            owner: lock_slot.owner.load(Relaxed),
            off: lock_slot.offset.load(Relaxed),
            len: lock_slot.len.load(Relaxed),
            flags: lock_flags & !LK_POSIX | if mine { LK_MINE } else { 0 },
            kind: if lock_flags & LK_POSIX != 0 { LOCK_POSIX } else { LOCK_WINDOWS },
            alloc_size: 0,
        }
    }

    pub fn dead_lock_owner(&self, lock: u32) -> Option<(u32, u32)> {
        let lock_slot = self.lock_s(lock);
        if self.owner_alive(lock_slot.proc_.load(Relaxed), lock_slot.proc_gen.load(Relaxed)) {
            None
        } else {
            Some((lock_slot.proc_.load(Relaxed), lock_slot.proc_gen.load(Relaxed)))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_lock(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        file: u32,
        open: u32,
        handle: u64,
        owner: u64,
        offset: u64,
        len: u64,
        flags: u32,
    ) -> bool {
        let lock = txn.alloc(TABLE_LOCK);
        if lock == 0 {
            return false;
        }
        let lock_slot = self.lock_s(lock);
        lock_slot.file.store(file, Relaxed);
        lock_slot.open.store(open, Relaxed);
        lock_slot.proc_.store(caller.proc_, Relaxed);
        lock_slot.proc_gen.store(caller.proc_gen, Relaxed);
        lock_slot.flags.store(flags & (LK_EXCL | LK_POSIX), Relaxed);
        lock_slot.owner.store(owner, Relaxed);
        lock_slot.handle.store(handle, Relaxed);
        lock_slot.offset.store(offset, Relaxed);
        lock_slot.len.store(len, Relaxed);
        lock_slot.last.store(span(offset, len, flags).last, Relaxed);
        self.link_lock(txn, file, lock);
        let open_slot = self.open_s(open);
        txn.touch_open(open_slot);
        open_slot.lock_count.store(open_slot.lock_count.load(Relaxed) + 1, Relaxed);
        true
    }

    /// Adds the POSIX lock `[start, end)`. A cut or a merge can leave a range
    /// 2^64-1 bytes long that stops short of the end. Its length would read
    /// as "to the end" (S7.2), so it goes in as two locks (S7.5).
    #[allow(clippy::too_many_arguments)]
    fn add_posix(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        file: u32,
        open: u32,
        handle: u64,
        owner: u64,
        start: u128,
        end: u128,
        flags: u32,
    ) -> bool {
        if end < OFFSET_END && end - start == u64::MAX as u128 {
            return self.add_lock(txn, caller, file, open, handle, owner, start as u64, 1, flags)
                && self.add_lock(
                    txn,
                    caller,
                    file,
                    open,
                    handle,
                    owner,
                    start as u64 + 1,
                    u64::MAX - 1,
                    flags,
                );
        }
        self.add_lock(
            txn,
            caller,
            file,
            open,
            handle,
            owner,
            start as u64,
            len_of(start, end),
            flags,
        )
    }

    fn drop_lock(&self, txn: &mut Txn<'_, P>, file: u32, lock: u32) {
        let open = self.lock_s(lock).open.load(Relaxed);
        if txn.link_ok(site::DROP_LOCK, TABLE_OPEN, open) {
            let open_slot = self.open_s(open);
            txn.touch_open(open_slot);
            open_slot
                .lock_count
                .store(open_slot.lock_count.load(Relaxed).saturating_sub(1), Relaxed);
        }
        self.unlink_lock(txn, file, lock);
    }

    /// Gives lock `lock` the range `[start, end)`, in place. The range
    /// `[0, 2^64 - 1)` has no length of its own (S7.5), so it keeps `[0, 1)`
    /// here and `[1, 2^64 - 1)` goes in a new lock.
    #[allow(clippy::too_many_arguments)]
    fn posix_reshape(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        file: u32,
        open: u32,
        lock: u32,
        start: u128,
        end: u128,
    ) {
        let lock_slot = self.lock_s(lock);
        let (flags, handle, owner) = (
            lock_slot.flags.load(Relaxed),
            lock_slot.handle.load(Relaxed),
            lock_slot.owner.load(Relaxed),
        );
        let whole = !(end < OFFSET_END && end - start == u64::MAX as u128);
        let len = if whole { len_of(start, end) } else { 1 };
        txn.touch(lock_slot);
        lock_slot.offset.store(start as u64, Relaxed);
        lock_slot.len.store(len, Relaxed);
        lock_slot.last.store(span(start as u64, len, flags).last, Relaxed);
        if !whole {
            self.add_lock(
                txn,
                caller,
                file,
                open,
                handle,
                owner,
                start as u64 + 1,
                u64::MAX - 1,
                flags,
            );
        }
    }

    /// S7.5: cuts `[offset, offset+len)` out of the owner's POSIX locks of any
    /// handle. The pieces keep their handle. A lock that keeps one piece
    /// keeps its slot, so a trim takes none. It returns whether anything
    /// changed. A split adds a lock, so at the cap of S10.7 it gives None,
    /// and changes nothing. Only a lock that holds the whole range splits,
    /// and no other lock of the owner then meets the range, so the refusal
    /// comes before any change. A lock request never meets the cap here,
    /// since tnl_lock refuses a request at the cap before its cut.
    fn posix_cut(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        file: u32,
        owner: u64,
        offset: u64,
        len: u64,
    ) -> Option<bool> {
        let (cut_start, cut_end) = (offset as u128, end(offset, len));
        let mut changed = false;
        let mut lock = self.file(file).locks.load(Relaxed);
        let mut lock_steps = 0;
        while txn.step_ok(site::POSIX_CUT, TABLE_LOCK, lock, lock_steps) {
            let lock_slot = self.lock_s(lock);
            let next = lock_slot.next.load(Relaxed);
            // `open` is a region word, and the pieces put back write through
            // it to the open's lock_count. So it is read once and bounded, as
            // in drop_lock. A lock that names no open is left whole.
            let open = lock_slot.open.load(Relaxed);
            if lock_slot.flags.load(Relaxed) & LK_POSIX != 0
                && txn.link_ok(site::POSIX_CUT, TABLE_OPEN, open)
                && lock_slot.proc_.load(Relaxed) == caller.proc_
                && lock_slot.proc_gen.load(Relaxed) == caller.proc_gen
                && lock_slot.owner.load(Relaxed) == owner
                && overlaps(
                    lock_slot.offset.load(Relaxed),
                    lock_slot.len.load(Relaxed),
                    offset,
                    len,
                )
            {
                let (lock_start, lock_end) = (
                    lock_slot.offset.load(Relaxed) as u128,
                    end(lock_slot.offset.load(Relaxed), lock_slot.len.load(Relaxed)),
                );
                let (flags, handle) =
                    (lock_slot.flags.load(Relaxed), lock_slot.handle.load(Relaxed));
                if !changed
                    && splits(lock_start, lock_end, cut_start, cut_end)
                    && self.file(file).lock_count.load(Relaxed) >= self.layout.file_locks
                {
                    return None;
                }
                if lock_start < cut_start {
                    self.posix_reshape(txn, caller, file, open, lock, lock_start, cut_start);
                    if lock_end > cut_end {
                        self.add_posix(
                            txn, caller, file, open, handle, owner, cut_end, lock_end, flags,
                        );
                    }
                } else if lock_end > cut_end {
                    self.posix_reshape(txn, caller, file, open, lock, cut_end, lock_end);
                } else {
                    self.drop_lock(txn, file, lock);
                }
                changed = true;
            }
            lock = next;
            lock_steps += 1;
        }
        Some(changed)
    }

    /// S10.7: would POSIX lock request `req` through open `open` take the
    /// file past its cap? Its cut splits a lock of its owner that holds its
    /// whole range, and the split and the new lock add two. A lock of the
    /// request's type and open merges back with it instead, which adds
    /// nothing.
    #[cold]
    #[inline(never)]
    fn split_past_cap(
        &self,
        log: u32,
        caller: &Caller,
        file: u32,
        open: u32,
        req: &LockReq,
    ) -> bool {
        if self.file(file).lock_count.load(Relaxed).saturating_add(2) <= self.layout.file_locks {
            return false;
        }
        let (cut_start, cut_end) = (req.off as u128, end(req.off, req.len));
        let kind = req.eflags() & (LK_EXCL | LK_POSIX);
        let mut lock = self.file(file).locks.load(Relaxed);
        let mut lock_steps = 0;
        while self.step_ok(log, site::POSIX_CUT, TABLE_LOCK, lock, lock_steps) {
            let lock_slot = self.lock_s(lock);
            let (lock_start, lock_end) = (
                lock_slot.offset.load(Relaxed) as u128,
                end(lock_slot.offset.load(Relaxed), lock_slot.len.load(Relaxed)),
            );
            if lock_slot.flags.load(Relaxed) & LK_POSIX != 0
                && lock_slot.proc_.load(Relaxed) == caller.proc_
                && lock_slot.proc_gen.load(Relaxed) == caller.proc_gen
                && lock_slot.owner.load(Relaxed) == req.owner
                && lock_slot.len.load(Relaxed) != 0
                && splits(lock_start, lock_end, cut_start, cut_end)
            {
                return lock_slot.flags.load(Relaxed) != kind
                    || lock_slot.open.load(Relaxed) != open;
            }
            lock = lock_slot.next.load(Relaxed);
            lock_steps += 1;
        }
        false
    }

    /// Checks a lock request's flags and range (S7.1, S7.2). A range error on
    /// another process's handle is TNL_NOT_FOUND (S7.9).
    fn lock_args(&self, caller: &Caller, req: &LockReq) -> i32 {
        if bad_req(req) {
            return TNL_INVALID;
        }
        match range_err(req.off, req.len, req.eflags()) {
            TNL_OK => TNL_OK,
            TNL_INVALID => TNL_INVALID,
            status => {
                if self.my_open(caller, req.handle) == 0 {
                    TNL_NOT_FOUND
                } else {
                    status
                }
            }
        }
    }

    /// tnl_lock (S7.3 to S7.7). `out` gets the conflicting lock.
    pub fn lock(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        req: &LockReq,
        want_token: bool,
        token: &mut u64,
        out: &mut LockReq,
    ) -> i32 {
        *token = 0;
        let status = self.lock_args(caller, req);
        if status != TNL_OK {
            return status;
        }
        for _ in 0..RETRIES {
            let Some((mut txn, open, file)) = self.lock_open(caller, req.handle) else {
                return TNL_NOT_FOUND;
            };
            // S7.6: a lock breaks as TNL_BREAK_DATA does, then checks for
            // conflicts (MS-FSA 2.1.5.8, MS-SMB2 3.3.1.4, RFC 8881 18.10.4).
            // A file with no grants and no locks skips both.
            let file_slot = self.file(file);
            // The walk is skipped only if the lock count is 0 too, not just
            // the list head. A head of 0 with locks counted would otherwise
            // grant a range another owner holds. Both words are in this
            // slot, and the check of a file's locks compares the list with
            // the count (file_checks.rs).
            if file_slot.grant_count.load(Relaxed) != 0
                || file_slot.locks.load(Relaxed) != 0
                || file_slot.lock_count.load(Relaxed) != 0
                || file_slot.io_open_count.load(Relaxed) != 0
                || file_slot.hold_count.load(Relaxed) != 0
            {
                // S10.7 caps the locks of a file. Only a file with locks can
                // be full. Nothing has changed yet, so a refusal breaks
                // nothing. A POSIX lock that splits a lock of its owner adds
                // two, so the count after its cut decides.
                if file_slot.lock_count.load(Relaxed) >= self.layout.file_locks
                    || req.kind == LOCK_POSIX
                        && self.split_past_cap(txn.log(), caller, file, open, req)
                {
                    txn.done();
                    self.flush(caller, scratch);
                    return TNL_RESOURCES;
                }
                match self.lock_slow(txn, caller, scratch, file, open, req, want_token, token, out)
                {
                    Some(status) => return status,
                    None => continue,
                }
            }
            // Only a POSIX cut frees a range, so only it wakes waiters (S7.6).
            let (ok, cut) = if req.kind == LOCK_POSIX {
                self.posix_lock(&mut txn, caller, file, open, req)
            } else {
                (
                    self.add_lock(
                        &mut txn,
                        caller,
                        file,
                        open,
                        req.handle,
                        req.owner,
                        req.off,
                        req.len,
                        req.eflags(),
                    ),
                    false,
                )
            };
            if ok && cut {
                self.wake_waiters(&mut txn, file);
            }
            let ok = txn.done() && ok;
            self.flush(caller, scratch);
            return if ok { TNL_OK } else { -libc::ENOSPC };
        }
        -libc::EAGAIN
    }

    /// Does tnl_lock's work on a file with grants or locks. None means the
    /// caller retries after a reap.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn lock_slow(
        &self,
        mut txn: Txn<'_, P>,
        caller: &Caller,
        scratch: &mut Scratch,
        file: u32,
        open: u32,
        req: &LockReq,
        want_token: bool,
        token: &mut u64,
        out: &mut LockReq,
    ) -> Option<i32> {
        // Expired orphans and timed-out breaks take effect first (S6.3).
        if self.file(file).deadline.load(Relaxed) != 0 {
            self.prune(&mut txn, scratch, file);
        }
        if self.file(file).hold_count.load(Relaxed) != 0 {
            self.hold_retry(&mut txn, caller, file);
        }
        let outcome = if self.file(file).grant_count.load(Relaxed) == 0 {
            Brk::Go
        } else {
            match self.lock_breaks(&mut txn, scratch, file, open, req) {
                Some(result) => result,
                // A persistent orphan's grant, or an orphan grant, may not
                // break (S6.8, S7.6).
                None => {
                    return Some(self.end_txn(txn, caller, scratch, TNL_UNAVAILABLE));
                }
            }
        };
        match outcome {
            Brk::Go => {}
            Brk::Unavailable => {
                txn.done();
                self.flush(caller, scratch);
                return Some(TNL_UNAVAILABLE);
            }
            Brk::Wait => {
                // The call waits even if the caller gave no place for the
                // token (S9.3).
                let waiter_token = self.add_waiter(&mut txn, caller, file);
                if want_token {
                    *token = waiter_token;
                }
                // S4.11: the wait holds as the lock breaks (S7.6).
                let hold = self.what_hold(open, BREAK_DATA);
                self.hold_wait(&mut txn, caller, file, &hold);
                return Some(self.end_txn(txn, caller, scratch, TNL_BREAK_PENDING));
            }
            Brk::Reap(proc, proc_gen) => {
                txn.done();
                self.flush(caller, scratch);
                if !self.reap(caller, proc, proc_gen) {
                    return Some(crate::engine::RUN_BY_POSTER);
                }
                return None;
            }
        }
        // RFC 8881 9.1.2: no conflicting mandatory lock is granted while an
        // I/O with a special stateid runs. The lock waits for the I/O open,
        // with or without LK_WAIT, and its conflict stays zeroed (S7.6).
        if req.kind == LOCK_WINDOWS
            && self.file(file).io_open_count.load(Relaxed) != 0
            && self.io_held(txn.log(), file, open, req)
        {
            let waiter_token = self.add_waiter(&mut txn, caller, file);
            if want_token {
                *token = waiter_token;
            }
            return Some(self.end_txn(txn, caller, scratch, TNL_BREAK_PENDING));
        }
        let mut conflict =
            self.find_conflict(file, caller, req.owner, req.off, req.len, req.eflags(), true);
        // S6.6 (RFC 8881 8.4.3): a courtesy orphan's lock gives way. The
        // orphan goes with all its locks, as every lock of a stateid does.
        let mut gave_way = false;
        while conflict != 0 {
            let open = match self.courtesy_lock(conflict) {
                Ok(open) => open,
                Err(link) => {
                    self.link_refused(caller.log, site::COURTESY_LOCK, TABLE_OPEN, link);
                    break;
                }
            };
            self.close_abandoned(&mut txn, scratch, file, open);
            conflict =
                self.find_conflict(file, caller, req.owner, req.off, req.len, req.eflags(), true);
            gave_way = true;
        }
        if gave_way {
            self.wake_waiters(&mut txn, file);
        }
        if conflict != 0 {
            if let Some((proc, proc_gen)) = self.dead_lock_owner(conflict) {
                txn.done();
                self.flush(caller, scratch);
                if !self.reap(caller, proc, proc_gen) {
                    return Some(crate::engine::RUN_BY_POSTER);
                }
                return None;
            }
            // The conflict is described with LK_WAIT too, so that an NFS
            // server can answer NFS4ERR_DENIED (S7.7; RFC 8881 18.10.3).
            *out = self.describe(caller, conflict);
            let status = if req.flags & LK_WAIT != 0 {
                let waiter_token = self.add_waiter(&mut txn, caller, file);
                if want_token {
                    *token = waiter_token;
                }
                TNL_BREAK_PENDING
            } else {
                TNL_LOCK_CONFLICT
            };
            return Some(self.end_txn(txn, caller, scratch, status));
        }
        let (ok, cut) = if req.kind == LOCK_POSIX {
            self.posix_lock(&mut txn, caller, file, open, req)
        } else {
            (
                self.add_lock(
                    &mut txn,
                    caller,
                    file,
                    open,
                    req.handle,
                    req.owner,
                    req.off,
                    req.len,
                    req.eflags(),
                ),
                false,
            )
        };
        if ok && cut {
            self.wake_waiters(&mut txn, file);
        }
        let ok = txn.done() && ok;
        self.flush(caller, scratch);
        Some(if ok { TNL_OK } else { -libc::ENOSPC })
    }

    /// The breaks of lock request `req` through open `open`, as
    /// `breaks_through` gives them (S7.6).
    #[cold]
    #[inline(never)]
    fn lock_breaks(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        file: u32,
        open: u32,
        req: &LockReq,
    ) -> Option<Brk> {
        // MS-FSA 2.1.5.8: with LK_ALLOC, a lock at or beyond the allocation
        // size breaks no lease or oplock. Recall grants are recalled all
        // the same (RFC 8881 18.10.4).
        let beyond = req.flags & LK_ALLOC != 0 && req.off >= req.alloc_size;
        self.breaks_through(txn, scratch, file, open, false, |state, grant_flags| {
            if beyond && grant_flags & GRANT_FLAG_RECALL == 0 {
                state
            } else {
                what_target(state, grant_flags, BREAK_DATA)
            }
        })
    }

    /// S7.5: replaces the owner's POSIX locks in the range, then merges with
    /// adjacent ones of the same type and handle. Merging only within one
    /// handle keeps S7.10 exact.
    fn posix_lock(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        file: u32,
        open: u32,
        req: &LockReq,
    ) -> (bool, bool) {
        let cut = self.posix_cut(txn, caller, file, req.owner, req.off, req.len) == Some(true);
        let kind = req.eflags() & (LK_EXCL | LK_POSIX);
        let (mut new_start, mut new_end) = (req.off as u128, end(req.off, req.len));
        loop {
            let mut merged = false;
            let mut lock = self.file(file).locks.load(Relaxed);
            let mut lock_steps = 0;
            while txn.step_ok(site::POSIX_LOCK, TABLE_LOCK, lock, lock_steps) {
                let lock_slot = self.lock_s(lock);
                let next = lock_slot.next.load(Relaxed);
                if lock_slot.flags.load(Relaxed) == kind
                    && lock_slot.proc_.load(Relaxed) == caller.proc_
                    && lock_slot.proc_gen.load(Relaxed) == caller.proc_gen
                    && lock_slot.owner.load(Relaxed) == req.owner
                    && lock_slot.open.load(Relaxed) == open
                    && lock_slot.len.load(Relaxed) != 0
                {
                    let (lock_start, lock_end) = (
                        lock_slot.offset.load(Relaxed) as u128,
                        end(lock_slot.offset.load(Relaxed), lock_slot.len.load(Relaxed)),
                    );
                    if lock_start <= new_end && lock_end >= new_start {
                        new_start = new_start.min(lock_start);
                        new_end = new_end.max(lock_end);
                        self.drop_lock(txn, file, lock);
                        merged = true;
                    }
                }
                lock = next;
                lock_steps += 1;
            }
            if !merged {
                break;
            }
        }
        (
            self.add_posix(
                txn, caller, file, open, req.handle, req.owner, new_start, new_end, kind,
            ),
            cut,
        )
    }

    /// tnl_unlock (S7.4, S7.5, S10.7).
    pub fn unlock(&self, caller: &Caller, scratch: &mut Scratch, req: &LockReq) -> i32 {
        let status = self.lock_args(caller, req);
        if status != TNL_OK {
            return status;
        }
        let Some((mut txn, _open, file)) = self.lock_open(caller, req.handle) else {
            return TNL_NOT_FOUND;
        };
        let status;
        if req.kind == LOCK_POSIX {
            // S10.7: an unlock that would split a lock past the cap changes
            // nothing. RFC 8881 18.12.4 lets LOCKU refuse a range that is
            // not exactly a lock with NFS4ERR_LOCK_RANGE. A trim or a whole
            // unlock adds no lock, so it is never refused.
            status = match self.posix_cut(&mut txn, caller, file, req.owner, req.off, req.len) {
                Some(cut) => {
                    if cut {
                        self.wake_waiters(&mut txn, file);
                    }
                    TNL_OK
                }
                None => TNL_RESOURCES,
            };
        } else {
            // Of the exact matches, the unlock takes the exclusive one if
            // there is one, and the newest if not (S7.4; MS-FSA 2.1.5.9).
            let (mut newest, mut exclusive) = (0u32, 0u32);
            let mut lock = self.file(file).locks.load(Relaxed);
            let mut lock_steps = 0;
            while self.valid_idx(TABLE_LOCK, lock) && lock_steps < self.counts[TABLE_LOCK] {
                let lock_slot = self.lock_s(lock);
                if lock_slot.flags.load(Relaxed) & LK_POSIX == 0
                    && lock_slot.proc_.load(Relaxed) == caller.proc_
                    && lock_slot.proc_gen.load(Relaxed) == caller.proc_gen
                    && lock_slot.owner.load(Relaxed) == req.owner
                    && lock_slot.handle.load(Relaxed) == req.handle
                    && lock_slot.offset.load(Relaxed) == req.off
                    && lock_slot.len.load(Relaxed) == req.len
                {
                    if newest == 0 {
                        newest = lock;
                    }
                    if lock_slot.flags.load(Relaxed) & LK_EXCL != 0 {
                        exclusive = lock;
                        break;
                    }
                }
                lock = lock_slot.next.load(Relaxed);
                lock_steps += 1;
            }
            // A walk that found no exclusive lock stops on a link only at
            // damage.
            if exclusive == 0 {
                self.link_refused(caller.log, site::UNLOCK, TABLE_LOCK, lock);
            }
            let lock = if exclusive != 0 { exclusive } else { newest };
            if lock != 0 {
                self.drop_lock(&mut txn, file, lock);
                self.wake_waiters(&mut txn, file);
                status = TNL_OK;
            } else {
                status = TNL_NOT_LOCKED;
            }
        }
        self.end_txn(txn, caller, scratch, status)
    }

    /// tnl_lock_test (S7.7).
    pub fn lock_test(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        req: &LockReq,
        out: &mut LockReq,
    ) -> i32 {
        *out = LockReq::default();
        let status = self.lock_args(caller, req);
        if status != TNL_OK {
            return status;
        }
        for _ in 0..RETRIES {
            let Some((mut txn, _open, file)) = self.lock_open(caller, req.handle) else {
                return TNL_NOT_FOUND;
            };
            if self.file(file).deadline.load(Relaxed) != 0 {
                self.prune(&mut txn, scratch, file);
            }
            let conflict =
                self.find_conflict(file, caller, req.owner, req.off, req.len, req.eflags(), false);
            if conflict == 0 {
                txn.done();
                self.flush(caller, scratch);
                return TNL_OK;
            }
            if let Some((proc, proc_gen)) = self.dead_lock_owner(conflict) {
                txn.done();
                self.flush(caller, scratch);
                if !self.reap(caller, proc, proc_gen) {
                    return crate::engine::RUN_BY_POSTER;
                }
                continue;
            }
            *out = self.describe(caller, conflict);
            txn.done();
            self.flush(caller, scratch);
            return TNL_LOCK_CONFLICT;
        }
        -libc::EAGAIN
    }

    /// tnl_lock_test_file (S7.7) tests without an open, for the calling
    /// process and `req.owner`. RFC 8881 18.11.4: LOCKT needs no open. A file
    /// without state has no locks.
    pub fn lock_test_file(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: &FileId,
        req: &LockReq,
        out: &mut LockReq,
    ) -> i32 {
        *out = LockReq::default();
        if bad_req(req) {
            return TNL_INVALID;
        }
        let status = range_err(req.off, req.len, req.eflags());
        if status != TNL_OK {
            return status;
        }
        let (bucket, stripe) = self.file_place(file_id);
        for _ in 0..RETRIES {
            let mut txn = self.begin(stripe, caller);
            let file = self.find_file(txn.log(), bucket, file_id);
            if file == 0 {
                txn.done();
                return TNL_OK;
            }
            self.prune(&mut txn, scratch, file);
            let conflict =
                self.find_conflict(file, caller, req.owner, req.off, req.len, req.eflags(), false);
            if conflict == 0 {
                self.maybe_drop_file(&mut txn, file);
                txn.done();
                self.flush(caller, scratch);
                return TNL_OK;
            }
            if let Some((proc, proc_gen)) = self.dead_lock_owner(conflict) {
                txn.done();
                self.flush(caller, scratch);
                if !self.reap(caller, proc, proc_gen) {
                    return crate::engine::RUN_BY_POSTER;
                }
                continue;
            }
            *out = self.describe(caller, conflict);
            txn.done();
            self.flush(caller, scratch);
            return TNL_LOCK_CONFLICT;
        }
        -libc::EAGAIN
    }

    /// A Windows lock that binds the I/O of an open with no locks of its
    /// own, over `len` bytes from `offset`, or 0. RFC 8881 9.1.2: a mandatory
    /// lock over the bytes refuses the READ or WRITE. Windows locks are
    /// mandatory, and POSIX locks are advisory to NFS I/O (S7.8).
    pub fn io_lock_hit(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        offset: u64,
        len: u64,
        write: bool,
    ) -> u32 {
        let range =
            Span { first: offset, last: offset.saturating_add(len - 1), zero_length: false };
        let mut lock = self.file(file).locks.load(Relaxed);
        let mut lock_steps = 0;
        while txn.step_ok(site::IO_LOCK_HIT, TABLE_LOCK, lock, lock_steps) {
            let lock_slot = self.lock_s(lock);
            let flags = lock_slot.flags.load(Relaxed);
            if flags & LK_POSIX == 0
                && (write || flags & LK_EXCL != 0)
                && held_overlaps(lock_slot, range)
            {
                return lock;
            }
            lock = lock_slot.next.load(Relaxed);
            lock_steps += 1;
        }
        0
    }

    /// Was POSIX lock `lock_slot` taken through an SMB2 POSIX open? POSIX-FSA
    /// 2.1.3.2 makes such a lock advisory to all I/O (S7.8).
    fn posix_open_lock(&self, txn: &mut Txn<'_, P>, lock_slot: &LockSlot) -> bool {
        let open = lock_slot.open.load(Relaxed);
        txn.link_ok(site::POSIX_OPEN_LOCK, TABLE_OPEN, open)
            && self.open_s(open).open_state.load(Relaxed) & OPEN_STATE_POSIX != 0
    }

    /// S3.7, S7.6: does an I/O open other than `open` hold bytes that Windows
    /// lock request `req` would conflict with? RFC 8881 9.1.2: a shared lock
    /// conflicts with a write, and an exclusive one with a read or a write.
    /// Context `log` counts a refusal.
    #[cold]
    #[inline(never)]
    fn io_held(&self, log: u32, file: u32, open: u32, req: &LockReq) -> bool {
        let range = span(req.off, req.len, req.eflags());
        let mut other = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while self.step_ok(log, site::IO_HELD, TABLE_OPEN, other, open_steps) {
            let open_slot = self.open_s(other);
            let (offset, len) = (open_slot.io_offset.load(Relaxed), open_slot.io_len.load(Relaxed));
            if other != open
                && open_slot.open_state.load(Relaxed) & OPEN_STATE_IO != 0
                && len != 0
                && (req.flags & LK_EXCL != 0
                    || open_slot.access.load(Relaxed) as u32 & TNL_WRITE != 0)
                && overlap(
                    Span {
                        first: offset,
                        last: offset.saturating_add(len - 1),
                        zero_length: false,
                    },
                    range,
                )
            {
                return true;
            }
            other = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        false
    }

    /// tnl_io_check (S7.8; MS-FSA 2.1.4.10, MS-SMB2 2.2.26.1). It takes no
    /// lock when the file has no locks, since it is on every read and
    /// write path.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn io_check(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        owner: u64,
        offset: u64,
        len: u64,
        write: bool,
    ) -> i32 {
        if self.my_open(caller, handle) == 0 {
            return TNL_NOT_FOUND;
        }
        // my_open checked that the handle's file slot is the open's.
        let file = crate::opens::handle_parts(handle).1;
        if !self.valid_idx(TABLE_FILE, file) {
            return TNL_NOT_FOUND;
        }
        if self.io_locks(file).load(Acquire) == 0 || len == 0 {
            return TNL_OK;
        }
        self.io_check_slow(caller, scratch, handle, owner, offset, len, write)
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn io_check_slow(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        owner: u64,
        offset: u64,
        len: u64,
        write: bool,
    ) -> i32 {
        let range =
            Span { first: offset, last: offset.saturating_add(len - 1), zero_length: false };
        for _ in 0..RETRIES {
            let Some((mut txn, open, file)) = self.lock_open(caller, handle) else {
                return TNL_NOT_FOUND;
            };
            // Through an NFS4 or LOCAL open, only Windows locks bind the
            // I/O. POSIX locks are advisory to it (S7.8).
            let advisory = self.open_s(open).open_state.load(Relaxed)
                & (OPEN_STATE_NFS4 | OPEN_STATE_LOCAL)
                != 0;
            // Under the lock, `lock_count` is the committed count. A crash or a
            // rollback can leave the lock-free count above it, so this call
            // repairs it. A combiner's open transaction does not, because its
            // `lock_count` may hold a posted unlock that can still roll back
            // (Txn::nested).
            let (seen, lock_count) =
                (self.io_locks(file), self.file(file).lock_count.load(Relaxed));
            if !txn.nested() && seen.load(Relaxed) > lock_count {
                seen.store(lock_count, Release);
            }
            // Expired orphans' locks go first (S6.3).
            if self.file(file).deadline.load(Relaxed) != 0 {
                self.prune(&mut txn, scratch, file);
            }
            let mut lock = self.file(file).locks.load(Relaxed);
            let mut hit = 0u32;
            let mut lock_steps = 0;
            while txn.step_ok(site::IO_CHECK, TABLE_LOCK, lock, lock_steps) {
                let lock_slot = self.lock_s(lock);
                if held_overlaps(lock_slot, range)
                    && !(lock_slot.flags.load(Relaxed) & LK_POSIX != 0
                        && (advisory || self.posix_open_lock(&mut txn, lock_slot)))
                {
                    let same = lock_slot.proc_.load(Relaxed) == caller.proc_
                        && lock_slot.proc_gen.load(Relaxed) == caller.proc_gen
                        && lock_slot.owner.load(Relaxed) == owner;
                    // S7.8: another owner's exclusive lock conflicts. For a
                    // write, so does a shared Windows lock of any owner, or a
                    // shared POSIX lock of another owner.
                    let bad = if lock_slot.flags.load(Relaxed) & LK_EXCL != 0 {
                        !same
                    } else {
                        write && (lock_slot.flags.load(Relaxed) & LK_POSIX == 0 || !same)
                    };
                    if bad {
                        hit = lock;
                        break;
                    }
                }
                lock = lock_slot.next.load(Relaxed);
                lock_steps += 1;
            }
            if hit == 0 {
                txn.done();
                self.flush(caller, scratch);
                return TNL_OK;
            }
            match self.courtesy_lock(hit) {
                Ok(gone) => {
                    // S6.6 (RFC 8881 8.4.3): a courtesy orphan gives way, with
                    // all its locks, and the check runs again.
                    self.close_abandoned(&mut txn, scratch, file, gone);
                    self.wake_waiters(&mut txn, file);
                    txn.done();
                    self.flush(caller, scratch);
                    continue;
                }
                Err(link) => txn.link_refused(site::COURTESY_LOCK, TABLE_OPEN, link),
            }
            if let Some((proc, proc_gen)) = self.dead_lock_owner(hit) {
                txn.done();
                self.flush(caller, scratch);
                if !self.reap(caller, proc, proc_gen) {
                    return crate::engine::RUN_BY_POSTER;
                }
                continue;
            }
            txn.done();
            self.flush(caller, scratch);
            return TNL_LOCK_CONFLICT;
        }
        -libc::EAGAIN
    }
}
