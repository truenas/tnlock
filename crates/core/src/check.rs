// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests check the invariants of the whole region with these functions.
//! They run every check of tnlockd's scrub (file_checks.rs, chains.rs,
//! scrub.rs) over the whole region, and fail on its first finding. They
//! also check what only a region at rest shows: that no slot leaked, that
//! no context is left half attached, and the counts that cross stripes.
//! Call them while nothing runs.

use crate::chains::Tally;
use crate::engine::Engine;
use crate::findings::Finding;
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering::*;

/// The first of `found`, as the checker's error.
fn first(found: &[Finding]) -> Result<(), String> {
    match found.first() {
        Some(finding) => Err(finding.to_string()),
        None => Ok(()),
    }
}

impl<P: Platform> Engine<P> {
    pub fn check(&self) -> Result<usize, String> {
        let (mut tally, mut found) = (Tally::default(), Vec::new());
        let mut files = 0usize;
        for group in 0..self.groups() {
            files += self.check_group(group, &mut tally, &mut found);
            first(&found)?;
        }
        for stripe in 0..self.nstripes() {
            if self.stripe(stripe).lock.holder() != 0 {
                return Err(format!("stripe {} still locked", stripe));
            }
        }
        for stripe in 0..self.layout.file_stripes {
            self.check_stripe(stripe, &mut found);
        }
        for records in [false, true] {
            for step in 0..self.side_steps(records) {
                self.check_side(records, step, &mut found);
            }
        }
        for ctx in 1..self.scan_end(TABLE_CTX) {
            self.check_inbox(ctx, &mut tally, &mut found);
        }
        for table in 0..TABLES {
            for from in (1..self.scan_end(table)).step_by(crate::scrub::HEADER_SLICE as usize) {
                self.sweep_headers(table, from, &mut found);
            }
        }
        self.check_fixed(&self.region.fixed, &mut found);
        first(&found)?;
        self.check_marks()?;
        self.check_slots()?;
        self.check_contexts()?;
        self.check_moves()?;
        Ok(files)
    }

    /// The counts and marks that cross stripes. S4.13: each directory change
    /// that runs or waits is a mark of a live context, which its stripe
    /// counts. S3.9: a rename hold belongs to a live context, and has its
    /// key. S3.8: each holder of a reservation counts at least the ones it
    /// holds, so its end looks for them.
    pub fn check_marks(&self) -> Result<(), String> {
        let high_water = self.scan_end(TABLE_CTX);
        for stripe in 0..self.layout.file_stripes {
            let marks = (1..high_water)
                .filter(|&ctx| self.ctx_s(ctx).header.state.load(Relaxed) == SLOT_USED)
                .flat_map(|ctx| self.ctx_s(ctx).dir_changes.iter())
                .filter(|mark| mark.load(Relaxed) & !MARK_WAITING == stripe + 1)
                .count() as u32;
            let counted = self.stripe(stripe).dir_change_count.load(Relaxed);
            if counted != marks {
                return Err(format!(
                    "file stripe {}: {} directory changes, but it counts {}",
                    stripe, marks, counted
                ));
            }
        }
        for (i, hold) in self.hdr().renames.iter().enumerate() {
            let owner = hold.owner.load(Relaxed);
            if owner != 0
                && (!self.ctx_valid(0, site::CHECK, owner as u32, (owner >> 32) as u32)
                    || hold.key.load(Relaxed) == 0)
            {
                return Err(format!("rename hold {}: owner {:#x} gone or no key", i, owner));
            }
        }
        let mut held = HashMap::<u32, u32>::new();
        for bucket in 0..=self.layout.file_bucket_mask {
            let mut file = self.fbucket(bucket).load(Relaxed);
            let mut file_steps = 0;
            while self.valid_idx(TABLE_FILE, file) && file_steps < self.counts[TABLE_FILE] {
                file_steps += 1;
                let file_slot = self.file(file);
                if file_slot.flags.load(Relaxed) & FILE_RESERVED != 0 {
                    *held.entry(file_slot.holder.load(Relaxed)).or_default() += 1;
                }
                file = file_slot.next.load(Relaxed);
            }
        }
        for (ctx, reserved) in held {
            let counted = if self.valid_idx(TABLE_CTX, ctx) {
                self.ctx_s(ctx).reserved_count.load(Relaxed)
            } else {
                0
            };
            if counted < reserved {
                return Err(format!(
                    "context {}: holds {} reservations, but counts {}",
                    ctx, reserved, counted
                ));
            }
        }
        Ok(())
    }

    /// Each context is free, or in use by an owner that has not ended. None
    /// is left attaching or ending, or with an event node half freed. If a
    /// caller dies in one of those steps, its successor finishes the step.
    pub fn check_contexts(&self) -> Result<(), String> {
        for ctx in 1..self.scan_end(TABLE_CTX) {
            if ctx == self.clean_ctx() {
                continue;
            }
            let ctx_slot = self.ctx_s(ctx);
            let life = ctx_slot.life.load(Relaxed);
            let used = ctx_slot.header.state.load(Relaxed) == SLOT_USED;
            if ctx_slot.pending_event.load(Relaxed) != 0 {
                return Err(format!("context {}: an event node half freed", ctx));
            }
            if life == 0 && !used {
                continue;
            }
            if life & LIFE_KIND != LIFE_IN_USE {
                return Err(format!("context {}: left attaching or ending ({:#x})", ctx, life));
            }
            let (proc, proc_gen) = ((life & ID_SLOT as u64) as u32, (life >> 32) as u32);
            if !used
                || ctx_slot.proc_.load(Relaxed) != proc
                || ctx_slot.proc_gen.load(Relaxed) != proc_gen
            {
                return Err(format!(
                    "context {}: in use by ({}, {}) but not marked so",
                    ctx, proc, proc_gen
                ));
            }
            if proc == 0
                || proc > self.layout.max_procs
                || self.proc_slot(proc).gen.load(Relaxed) != proc_gen
                || self.proc_slot(proc).state.load(Relaxed) == PROC_FREE
            {
                return Err(format!(
                    "context {}: its owner ({}, {}) has ended",
                    ctx, proc, proc_gen
                ));
            }
        }
        Ok(())
    }

    /// Every slot of the tables but contexts is in use and named by the
    /// region's structures, in the cache of a context in use, or on one
    /// free list. So none leaked, and none is free twice or while in use.
    /// The lists and their journals are at rest.
    pub fn check_slots(&self) -> Result<(), String> {
        let used = self.reachable()?;
        let ctx_high_water = self.scan_end(TABLE_CTX);
        for table in 0..CACHED_TABLES {
            let table_state = &self.hdr().tables[table];
            let count = self.layout.tables[table].count;
            let high_water = self.scan_end(table);
            if table_state.bump.lock.holder() != 0 || table_state.bump.step.load(Relaxed) != 0 {
                return Err(format!("table {}: a high-water mark move left half done", table));
            }
            let mut listed = HashSet::new();
            for (shard, pool) in table_state.pools.iter().enumerate() {
                if pool.lock.holder() != 0 || pool.step.load(Relaxed) != 0 {
                    return Err(format!(
                        "table {} shard {}: list locked or a step left half done",
                        table, shard
                    ));
                }
                let mut slot = pool.head.load(Relaxed);
                while slot != 0 {
                    if slot >= high_water || listed.len() as u32 > count {
                        return Err(format!("table {} shard {}: bad free list", table, shard));
                    }
                    if !listed.insert(slot) {
                        return Err(format!("table {} slot {} on a free list twice", table, slot));
                    }
                    if self.slot_hdr(table, slot).state.load(Relaxed) != SLOT_FREE {
                        return Err(format!(
                            "table {} slot {} on a free list but not free",
                            table, slot
                        ));
                    }
                    slot = self.slot_hdr(table, slot).next_free.load(Relaxed);
                }
            }
            let mut cached = HashMap::new();
            for ctx in 1..ctx_high_water {
                if self.ctx_s(ctx).header.state.load(Relaxed) != SLOT_USED {
                    continue;
                }
                let local = &self.ctx_s(ctx).local;
                let cache_len = local.cache_len[table].load(Relaxed) as usize;
                if cache_len > CACHE_SLOTS {
                    return Err(format!("context {}: cache of table {} overflows", ctx, table));
                }
                for entry in &local.cache[table][..cache_len] {
                    let slot = (entry.load(Relaxed) >> 32) as u32;
                    if slot >= high_water
                        || !self.valid_idx(table, slot)
                        || self.slot_hdr(table, slot).gen_state().load(Relaxed)
                            != pack(entry.load(Relaxed) as u32, SLOT_CACHED)
                    {
                        return Err(format!(
                            "context {}: cache of table {} names slot {}, not cached there",
                            ctx, table, slot
                        ));
                    }
                    if cached.insert(slot, ctx).is_some() {
                        return Err(format!("table {} slot {} cached twice", table, slot));
                    }
                }
            }
            for slot in 1..high_water {
                let state = self.slot_hdr(table, slot).state.load(Relaxed);
                let ok = match state {
                    SLOT_USED => used[table].contains(&slot),
                    SLOT_FREE => listed.contains(&slot),
                    SLOT_CACHED => cached.contains_key(&slot),
                    _ => false,
                };
                if !ok {
                    return Err(format!(
                        "table {} slot {} leaked (state {:#x})",
                        table, slot, state
                    ));
                }
            }
            for &slot in &used[table] {
                if slot >= high_water || self.slot_hdr(table, slot).state.load(Relaxed) != SLOT_USED
                {
                    return Err(format!("table {} slot {} named but not in use", table, slot));
                }
            }
        }
        Ok(())
    }

    /// The slots of each table that the region's structures name, which
    /// are files and what hangs off them, queued events, cookies and records.
    fn reachable(&self) -> Result<Vec<HashSet<u32>>, String> {
        let mut used: Vec<HashSet<u32>> = (0..CACHED_TABLES).map(|_| HashSet::new()).collect();
        let mut add = |table: usize, slot: u32| -> Result<(), String> {
            if self.valid_idx(table, slot) && used[table].insert(slot) {
                Ok(())
            } else {
                Err(format!("table {} slot {} named twice or out of range", table, slot))
            }
        };
        for bucket in 0..=self.layout.file_bucket_mask {
            let mut file = self.fbucket(bucket).load(Relaxed);
            let mut file_steps = 0;
            while self.valid_idx(TABLE_FILE, file) && file_steps < self.counts[TABLE_FILE] {
                add(TABLE_FILE, file)?;
                let file_slot = self.file(file);
                let mut node = file_slot.delete_path.load(Relaxed);
                while node != 0 {
                    add(TABLE_NAME, node)?;
                    node = self.name_s(node).next.load(Relaxed);
                }
                let mut open = file_slot.opens.load(Relaxed);
                while open != 0 {
                    add(TABLE_OPEN, open)?;
                    if self.open_s(open).blob.load(Relaxed) != 0 {
                        add(TABLE_BLOB, self.open_s(open).blob.load(Relaxed))?;
                    }
                    let mut node = self.names_chain(open);
                    while node != 0 {
                        add(TABLE_NAME, node)?;
                        node = self.name_s(node).next.load(Relaxed);
                    }
                    open = self.open_s(open).next.load(Relaxed);
                }
                let mut grant = file_slot.grants.load(Relaxed);
                while grant != 0 {
                    add(TABLE_GRANT, grant)?;
                    grant = self.grant(grant).next.load(Relaxed);
                }
                let mut lock = file_slot.locks.load(Relaxed);
                while lock != 0 {
                    add(TABLE_LOCK, lock)?;
                    lock = self.lock_s(lock).next.load(Relaxed);
                }
                let mut waiter = file_slot.waiters.load(Relaxed);
                while waiter != 0 {
                    add(TABLE_WAITER, waiter)?;
                    waiter = self.waiter(waiter).next.load(Relaxed);
                }
                let mut waiter = file_slot.holds.load(Relaxed);
                while waiter != 0 {
                    add(TABLE_WAITER, waiter)?;
                    waiter = self.waiter(waiter).next.load(Relaxed);
                }
                let mut waiter = file_slot.spares.load(Relaxed);
                while waiter != 0 {
                    add(TABLE_WAITER, waiter)?;
                    waiter = self.waiter(waiter).next.load(Relaxed);
                }
                file = file_slot.next.load(Relaxed);
                file_steps += 1;
            }
        }
        for ctx in 1..self.scan_end(TABLE_CTX) {
            if self.ctx_s(ctx).header.state.load(Relaxed) == SLOT_USED {
                let mut node = self.ctx_s(ctx).head.load(Relaxed);
                while node != 0 {
                    add(TABLE_WAITER, node)?;
                    node = self.waiter(node).next.load(Relaxed);
                }
            }
        }
        for entry in &self.hdr().announced {
            let mut node = entry.to.load(Relaxed);
            while node != 0 {
                add(TABLE_NAME, node)?;
                node = self.name_s(node).next.load(Relaxed);
            }
        }
        for bucket in 0..=self.layout.cookie_bucket_mask {
            let mut cookie = self.cbucket(bucket).load(Relaxed);
            while cookie != 0 {
                add(TABLE_COOKIE, cookie)?;
                cookie = self.cookie_s(cookie).next.load(Relaxed);
            }
        }
        for bucket in 0..=self.layout.record_bucket_mask {
            let mut link = self.rbucket(bucket).load(Relaxed);
            while link != 0 {
                let (table, index) = Self::rec_ref(link);
                add(table, index)?;
                link = self.rec(table, index).next.load(Relaxed);
            }
        }
        Ok(used)
    }
}
