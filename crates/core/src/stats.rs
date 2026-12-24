// SPDX-License-Identifier: LGPL-3.0-or-later
//! Each context keeps its own counters, and stats sum them when read
//! (S11.4). The counts in stats come from the tables, read without locks.
//! Housekeeping (S11.5) is the sweep on demand (tnl_maintain) and
//! tnl_purge_orphan.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::*;

/// The caching bits of a grant's state, by which stats count grants (S11.4).
const CACHE_BITS: u32 = CACHE_READ | CACHE_WRITE | CACHE_HANDLE;
/// The longest tnl_maintain asks its caller to wait, in ms (S11.5).
const MAINTAIN_MAX_MS: u64 = 1000;

/// Was the open or grant that keeps `attaches_before` made before the attach
/// numbered `attach_number` (S6.7)? The count wraps, so the sign of the
/// difference decides. That is right while fewer than 2^31 attaches lie
/// between the two. Past that, an orphan left earlier looks newer and stays
/// until it expires (S6.3).
fn made_before(attaches_before: u32, attach_number: u32) -> bool {
    (attaches_before.wrapping_sub(attach_number) as i32) < 0
}

impl<P: Platform> Engine<P> {
    /// Adds one to counter `counter` (COUNT_*) of context `ctx`. Only the
    /// context's thread writes it, so a plain load and store will do. The
    /// count stays in the context slot when the context ends, for the
    /// slot's next context to go on from. Without a context, it adds to the
    /// region's total instead.
    #[inline]
    pub fn count_cx(&self, ctx: u32, counter: usize) {
        self.count_cx_by(ctx, counter, 1);
    }

    /// Adds `by` to counter `counter` of context `ctx`, as `count_cx` adds one.
    #[inline]
    pub fn count_cx_by(&self, ctx: u32, counter: usize, by: u64) {
        if ctx != 0 {
            let word = &self.ctx_s(ctx).local.counters[counter];
            word.store(word.load(Relaxed).wrapping_add(by), Relaxed);
        } else {
            self.hdr().totals[counter].fetch_add(by, Relaxed);
        }
    }

    #[inline]
    pub fn count(&self, caller: &Caller, counter: usize) {
        self.count_cx(caller.log, counter);
    }

    /// Serves tnl_stats_get (S11.4) in one pass over each table's slots, up
    /// to its high-water mark.
    pub fn stats(&self, out: &mut Stats) {
        *out = Stats::default();
        let header = self.hdr();
        out.created = self.region.fixed.created;
        out.bytes = self.layout.total;
        out.ntables = TABLES as u32;
        for table in 0..TABLES {
            let table_layout = &self.layout.tables[table];
            let high_water = self.scan_end(table);
            let mut used = 0u64;
            for i in 1..high_water {
                // A context slot's state is read alone, and any other slot's
                // with its generation (SlotHdr).
                let slot_header = self.slot_hdr(table, i);
                let state = if table == TABLE_CTX {
                    slot_header.state.load(Relaxed)
                } else {
                    slot_header.load_state(Relaxed)
                };
                if state != SLOT_USED {
                    continue;
                }
                used += 1;
                match table {
                    TABLE_OPEN => {
                        if self.open_s(i).open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0 {
                            out.orphans += 1;
                        } else {
                            out.opens += 1;
                        }
                    }
                    TABLE_GRANT => {
                        let grant_slot = self.grant(i);
                        out.grants[(grant_slot.state.load(Relaxed) & CACHE_BITS) as usize] += 1;
                        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                            out.breaks += 1;
                        }
                    }
                    TABLE_WAITER => {
                        if self.waiter(i).kind.load(Relaxed) == NODE_WAITER {
                            out.waiters += 1;
                        }
                    }
                    // The cleanup identity's context belongs to no one.
                    TABLE_CTX if i != self.clean_ctx() => out.contexts += 1,
                    _ => {}
                }
            }
            let table_stats = &mut out.tables[table];
            // The name ends in a NUL.
            let name_len = TABLE_NAMES[table].len().min(table_stats.name.len() - 1);
            table_stats.name[..name_len]
                .copy_from_slice(&TABLE_NAMES[table].as_bytes()[..name_len]);
            table_stats.capacity = table_layout.count.saturating_sub(1) as u64;
            table_stats.used = used;
            table_stats.high = high_water.saturating_sub(1) as u64;
            table_stats.slot_size = table_layout.size as u64;
            match table {
                TABLE_FILE => out.files = used,
                TABLE_LOCK => out.locks = used,
                TABLE_RECORDS_SMALL | TABLE_RECORDS_LARGE => out.records += used,
                _ => {}
            }
        }
        out.procs = (1..=self.layout.max_procs)
            .filter(|&p| self.proc_slot(p).state.load(Relaxed) == PROC_ACTIVE)
            .count() as u64;
        let mut totals = [0u64; COUNTERS];
        for (counter, total) in totals.iter_mut().enumerate() {
            *total = header.totals[counter].load(Relaxed);
        }
        // Every word summed here only grows, so a later read never sums less
        // than an earlier one. A context slot keeps its counts from one
        // context to the next, so the slots are summed whatever their state,
        // the cleanup identity's too.
        let high_water = self.scan_end(TABLE_CTX);
        let clean = self.clean_ctx();
        for i in (1..high_water).chain((clean >= high_water).then_some(clean)) {
            let counters = &self.ctx_s(i).local.counters;
            for (counter, total) in totals.iter_mut().enumerate() {
                *total += counters[counter].load(Relaxed);
            }
        }
        out.n_opens = totals[COUNT_OPENS];
        out.n_closes = totals[COUNT_CLOSES];
        out.n_breaks = totals[COUNT_BREAKS];
        out.n_acks = totals[COUNT_ACKS];
        out.n_timeouts = totals[COUNT_TIMEOUTS];
        out.n_orphaned = totals[COUNT_ORPHANED];
        out.n_reclaimed = totals[COUNT_RECLAIMED];
        out.n_purged = totals[COUNT_PURGED];
        out.n_reaped = totals[COUNT_REAPED];
        out.n_ring_fails = totals[COUNT_RING_FAILS];
        out.n_refused = totals[COUNT_REFUSED];
    }

    /// tnl_maintain (S11.5) ends dead owners, then applies due timeouts and
    /// expiries. Returns the ms until the next deadline, at most
    /// MAINTAIN_MAX_MS.
    pub fn maintain(&self, caller: &Caller) -> i32 {
        if caller.proc_ == 0 {
            return -libc::EINVAL;
        }
        // Other callers' periodic sweeps may skip this round.
        self.hdr().sweep_ms.store(self.platform.coarse_ms(), Relaxed);
        self.hdr().now_s.store(crate::sys::wall_s(), Relaxed);
        self.sweep(caller);
        self.expire(caller);
        let now = self.platform.now_ms();
        let mut next = MAINTAIN_MAX_MS;
        for stripe in 0..self.layout.file_stripes {
            let deadline = self.exp(stripe).load(Relaxed);
            if deadline != 0 {
                next = next.min(deadline.saturating_sub(now));
            }
        }
        next as i32
    }

    /// tnl_grace_end (S6.7) purges the orphans and orphan grants (S6.8) of
    /// protocol `kind` that an earlier instance of the caller's server
    /// left, which no client reclaimed in the grace period (RFC 8881
    /// 8.4.2.1). Their opens and grants were made, or last reclaimed, before
    /// the caller's process attached, however late their owner's end came. A
    /// courtesy orphan (S6.6) goes only if it was an orphan by then, so those
    /// made since stay.
    pub fn grace_end(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        kind: u32,
        purged: &mut u64,
    ) -> i32 {
        *purged = 0;
        let Some(kind_bits) = crate::opens::kind_bits(kind) else {
            return TNL_INVALID;
        };
        // An earlier instance whose death no one saw yet still owns its
        // opens. Its end makes them orphans first. In a daemon's region
        // tnlockd's sweeps end it.
        if !self.daemon && P::SWEEPS {
            self.sweep(caller);
        }
        let proc_slot = self.proc_slot(caller.proc_);
        let since = (proc_slot.attach_number.load(Relaxed), proc_slot.attached_ms.load(Relaxed));
        for open in 1..self.scan_end(TABLE_OPEN) {
            // The open is checked without the lock, then again under it.
            let file = self.open_s(open).file.load(Relaxed);
            if !self.left_by(open, kind_bits, since)
                || !self.link_ok(caller.log, site::GRACE_END, TABLE_FILE, file)
            {
                continue;
            }
            let mut txn = self.begin(self.file_stripe(file), caller);
            let mut did = 0;
            if self.left_by(open, kind_bits, since) && self.open_s(open).file.load(Relaxed) == file
            {
                self.close_abandoned(&mut txn, scratch, file, open);
                self.maybe_drop_file(&mut txn, file);
                did = 1;
            }
            let ok = txn.done();
            self.flush(caller, scratch);
            if !ok {
                return -libc::ENOSPC;
            }
            *purged += did;
        }
        // Orphan grants are NFS4 delegations (S6.8).
        if kind_bits != OPEN_STATE_NFS4 {
            return TNL_OK;
        }
        for grant in 1..self.scan_end(TABLE_GRANT) {
            let file = self.grant(grant).file.load(Relaxed);
            if !self.grant_left_by(grant, since)
                || !self.link_ok(caller.log, site::GRACE_END, TABLE_FILE, file)
            {
                continue;
            }
            let mut txn = self.begin(self.file_stripe(file), caller);
            let mut did = 0;
            if self.grant_left_by(grant, since) && self.grant(grant).file.load(Relaxed) == file {
                self.drop_grant(&mut txn, file, grant);
                self.wake_waiters(&mut txn, file);
                self.maybe_drop_file(&mut txn, file);
                did = 1;
            }
            let ok = txn.done();
            self.flush(caller, scratch);
            if !ok {
                return -libc::ENOSPC;
            }
            *purged += did;
        }
        TNL_OK
    }

    /// Is grant slot `grant` an orphan grant made before the attach at `since`?
    fn grant_left_by(&self, grant: u32, since: (u32, u64)) -> bool {
        let grant_slot = self.grant(grant);
        grant_slot.header.load_state(Relaxed) == SLOT_USED
            && grant_slot.flags.load(Relaxed) & GRANT_FLAG_ORPHAN != 0
            && made_before(grant_slot.attaches_before.load(Relaxed), since.0)
    }

    /// Is open slot `open` an orphan of kind bits `kind_bits` that an earlier
    /// instance left (S6.7)? Its open was made before the attach at `since`
    /// (attach number, ms). A courtesy orphan (S6.6) must also have been an
    /// orphan by then.
    fn left_by(&self, open: u32, kind_bits: u8, since: (u32, u64)) -> bool {
        let open_slot = self.open_s(open);
        let open_state = open_slot.open_state.load(Relaxed);
        open_slot.header.load_state(Relaxed) == SLOT_USED
            && open_state & OPEN_STATE_ORPHAN != 0
            && open_state & (OPEN_STATE_NFS4 | OPEN_STATE_LOCAL) == kind_bits
            && made_before(open_slot.attaches_before.load(Relaxed), since.0)
            && (open_state & OPEN_STATE_COURTESY == 0
                || open_slot.orphan_since.load(Relaxed) <= since.1)
    }

    /// tnl_purge_orphan (S11.5) purges the orphan that `tnl_reconnect` would
    /// find, a persistent one too, as a purge of S6.3 does. MS-SMB2
    /// 3.3.5.9.13 closes the old open of an app instance as 3.3.4.17 does.
    pub fn purge_orphan(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        kind: u32,
        client: &Key,
        cookie: u64,
    ) -> i32 {
        let Some(kind_bits) = crate::opens::kind_bits(kind) else {
            return TNL_INVALID;
        };
        let (mut txn, open, _, file) =
            match self.lock_orphan(caller, scratch, kind_bits, client, cookie) {
                Ok(locked) => locked,
                Err(status) => return status,
            };
        // S9.3: a process gets no event for a courtesy orphan that it purges
        // itself. So the orphan ends as any other orphan does.
        let open_slot = self.open_s(open);
        let (ctx, ctx_gen) = (open_slot.ctx.load(Relaxed), open_slot.ctx_gen.load(Relaxed));
        if self.ctx_valid(txn.log(), site::PURGE_ORPHAN, ctx, ctx_gen)
            && self.ctx_s(ctx).proc_.load(Relaxed) == caller.proc_
        {
            txn.touch_open(open_slot);
            let open_state = open_slot.open_state.load(Relaxed);
            open_slot.open_state.store(open_state & !OPEN_STATE_COURTESY, Relaxed);
        }
        self.close_abandoned(&mut txn, scratch, file, open);
        self.maybe_drop_file(&mut txn, file);
        self.end_txn(txn, caller, scratch, TNL_OK)
    }
}
