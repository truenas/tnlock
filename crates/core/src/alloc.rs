// SPDX-License-Identifier: LGPL-3.0-or-later
//! The slot allocator, for every table but contexts. A slot is in use
//! (SLOT_USED), in one context's cache (SLOT_CACHED, with the cache entry
//! naming its generation), on one shard's free list (SLOT_FREE), or past the
//! table's high-water mark. Its generation moves on each time it leaves
//! use for a cache or a list, and each time it leaves a cache for a list.
//! So one generation names one stay in one cache, and a stale entry
//! elsewhere never matches it.
//!
//! A cache entry is written before its slot's stay begins. When a death cuts
//! that step short, whoever finishes or undoes the step moves the slot's
//! generation past the one the entry names, before another cache can take
//! the slot. That is the list's repair (STEP_POP), the mark's repair
//! (STEP_BUMP) or the log's recovery, which lists a slot two generations on
//! (`free_logged_slow`).
//!
//! A list changes only under its shard's lock, one journaled step at a
//! time. The successor of a holder that died then finishes or undoes that
//! step. A slot's generation and state change in one atomic step. A free
//! onto a list is a compare-and-swap from the (generation, state) pair it
//! was given. After a death, a log's recovery, a cache's drain and a
//! queue's repair may each try to free one slot, and that compare-and-swap
//! decides between them. So no kill point loses a slot or frees one twice.
//!
//! Allocations come from the context's cache and are logged before they
//! leave it. An empty cache refills to half (one block for TABLE_LOG_BLOCK). It
//! takes from its shard's list, or else from any other, and only then from
//! past the high-water mark. A full cache gives half back. Only these
//! refills and spills, a free straight onto a list (`free_slot`) and a
//! drain take a lock.

use crate::engine::Engine;
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::{compiler_fence, Ordering::*};

pub const STEP_NONE: u32 = 0;
/// `slot` leaves the list for context `ctx`'s cache.
pub const STEP_POP: u32 = 1;
/// `slot` goes on the list as generation `gen + 1`.
pub const STEP_PUSH: u32 = 2;
/// In the bump journal, slots `slot .. slot + gen` go to `ctx`'s cache.
pub const STEP_BUMP: u32 = 3;

/// Slots a refill brings and a spill leaves in a cache.
const CACHE_REFILL: usize = CACHE_SLOTS / 2;

/// The generations a slot moves on when it goes onto a list from use or
/// from a cache.
const LIST_STEP: u32 = 1;
/// The generations a slot moves on when a committed free lists it
/// (`free_logged_slow`).
const LOGGED_STEP: u32 = 2;

/// Slots a refill of table `table` brings. Log blocks (64 KiB) come one at a
/// time, so no context keeps blocks others may need. They go back to the
/// lists when a transaction ends (engine.rs).
#[inline]
fn refill_n(table: usize) -> usize {
    if table == TABLE_LOG_BLOCK {
        1
    } else {
        CACHE_REFILL
    }
}

impl<P: Platform> Engine<P> {
    /// Context `ctx`'s slot cache, in its local block. Its transactions run
    /// on one thread, but stats read the block's counters from any process.
    /// So the block is shared. It is all atomics, and never behind a `&mut`.
    #[inline]
    pub fn cache(&self, ctx: u32) -> &CtxLocal {
        unsafe { &*std::ptr::addr_of_mut!((*self.ctx_ptr(ctx)).local) }
    }

    #[inline]
    fn pool(&self, table: usize, shard: usize) -> &Pool {
        &self.hdr().tables[table].pools[shard]
    }

    /// Locks shard `shard`'s list of table `table`. After a dead holder, it
    /// first finishes or undoes that holder's step.
    fn pool_lock(&self, table: usize, shard: usize, identity: u32) -> &Pool {
        let list = self.pool(table, shard);
        if list.lock.lock(identity, self) != 0 {
            self.pool_repair(table, shard);
        }
        list
    }

    /// Finishes or undoes the step that a holder of shard `shard`'s lock died
    /// in. Its reaper, which steals the lock, calls this too (procs.rs).
    pub(crate) fn pool_repair(&self, table: usize, shard: usize) {
        let list = self.pool(table, shard);
        let index = list.slot.load(Relaxed);
        // The repair runs for whoever takes the lock, with no context at
        // hand, so a refusal counts in the region's totals.
        if self.link_ok(0, site::POOL_REPAIR, table, index) {
            let header = self.slot_hdr(table, index);
            let (gen, state) = header.load_gen_state(Relaxed);
            match list.step.load(Relaxed) {
                // The slot did not reach the cache. The holder may have
                // written its cache entry, which the dead cache's drain would
                // match once another cache took the slot. So the generation
                // moves on, even for a slot still at the head. A slot that
                // left the list goes back on it.
                STEP_POP if state == SLOT_FREE => {
                    header.store_gen_state(gen.wrapping_add(1), SLOT_FREE, Release);
                    if list.head.load(Relaxed) != index {
                        self.link(list, header, index);
                    }
                }
                STEP_PUSH
                    if (gen, state)
                        == (
                            list.gen.load(Relaxed).wrapping_add(1),
                            SLOT_PUSHING | shard as u32,
                        ) =>
                {
                    if list.head.load(Relaxed) != index {
                        self.link(list, header, index);
                    }
                    header.store_gen_state(gen, SLOT_FREE, Release);
                }
                _ => {}
            }
        }
        list.step.store(STEP_NONE, Relaxed);
    }

    #[inline]
    fn link(&self, list: &Pool, header: &SlotHdr, index: u32) {
        header.next_free.store(list.head.load(Relaxed), Relaxed);
        compiler_fence(SeqCst);
        list.head.store(index, Relaxed);
        compiler_fence(SeqCst);
    }

    /// Under shard `shard`'s lock, puts slot `index` on the list as generation
    /// `gen + step`, if it is still of generation `gen` and state `from`.
    fn put_locked(
        &self,
        table: usize,
        shard: usize,
        index: u32,
        gen: u32,
        from: u32,
        step: u32,
    ) -> bool {
        if !self.valid_idx(table, index) {
            return false;
        }
        let list = self.pool(table, shard);
        let header = self.slot_hdr(table, index);
        let new_gen = gen.wrapping_add(step);
        list.slot.store(index, Relaxed);
        list.gen.store(new_gen.wrapping_sub(1), Relaxed);
        list.step.store(STEP_PUSH, Relaxed);
        compiler_fence(SeqCst);
        let to = pack(new_gen, SLOT_PUSHING | shard as u32);
        let freed =
            header.gen_state().compare_exchange(pack(gen, from), to, AcqRel, Relaxed).is_ok();
        if freed {
            self.link(list, header, index);
            header.store_gen_state(new_gen, SLOT_FREE, Release);
        }
        compiler_fence(SeqCst);
        list.step.store(STEP_NONE, Relaxed);
        freed
    }

    /// Frees slot `index` of table `table` onto `shard`'s list if it is still
    /// of generation `gen` and state `from`. However many agents try, it is
    /// freed once, and only the one that freed it gets true.
    pub fn free_slot(
        &self,
        table: usize,
        index: u32,
        gen: u32,
        from: u32,
        identity: u32,
        shard: u32,
    ) -> bool {
        if table >= CACHED_TABLES
            || !self.valid_idx(table, index)
            || self.slot_hdr(table, index).gen_state().load(Relaxed) != pack(gen, from)
        {
            return false;
        }
        let shard_index = shard as usize % SHARDS;
        let list = self.pool_lock(table, shard_index, identity);
        let freed = self.put_locked(table, shard_index, index, gen, from, LIST_STEP);
        list.lock.unlock();
        freed
    }

    /// The free of slot `place` (index << 32 | generation) of table `table`
    /// that a log entry names, at a commit, from the spill or in a repair.
    /// The slot goes only from that generation, in use, so a free that runs
    /// twice frees it once. A commit or the spill passes `cached`, and the
    /// slot goes into context `log`'s cache if it has room. Otherwise `slow`
    /// frees it, by `free_logged_slow`. A commit's `slow` reads the identity
    /// and shard from its transaction, so its loop over the entries keeps
    /// neither in a register. A freed lock then shows to the I/O check, and
    /// only then. A crash between the two leaves the count high. Context
    /// `log` counts a refusal.
    #[inline(always)]
    pub(crate) fn free_logged(
        &self,
        log: u32,
        table: usize,
        place: u64,
        cached: bool,
        slow: impl FnOnce() -> bool,
    ) {
        let index = (place >> 32) as u32;
        let file = if table == TABLE_LOCK && self.valid_idx(TABLE_LOCK, index) {
            self.lock_s(index).file.load(Relaxed)
        } else {
            0
        };
        let freed = (cached && self.cache_put(log, table, place)) || slow();
        if freed && file != 0 {
            self.lock_gone(log, file);
        }
    }

    /// A committed free of slot `place`, in use at its generation, into
    /// context `ctx`'s cache. It returns false if the cache is full, there is
    /// none, or the slot has moved on. The entry goes first, then the
    /// generation and state in one store, then the count. So a death leaves
    /// the slot in use, for the log's recovery to free, or cached, for the
    /// drain.
    #[inline]
    pub(crate) fn cache_put(&self, ctx: u32, table: usize, place: u64) -> bool {
        // A single test of both conditions keeps a loop over log entries
        // from being split.
        if (table >= CACHED_TABLES) | (ctx == 0) {
            return false;
        }
        let (index, gen) = ((place >> 32) as u32, place as u32);
        // `index` comes from a log entry, which is region data, so bound it by
        // its table. `table` is in bounds here, and the reserved slot 0 passes.
        if index >= self.counts[table] {
            return false;
        }
        let local = self.cache(ctx);
        let count = local.cache_len[table].load(Relaxed) as usize;
        if count >= CACHE_SLOTS {
            return false;
        }
        let header = self.slot_hdr(table, index);
        // A free applied twice in one transaction finds the slot cached
        // already, and caching it again would hand it to two owners. No
        // compare-and-swap is needed, because the caller holds the stripe of
        // the log it is finishing. So it is the only writer of a slot in use,
        // and the slot is on no list for anyone else to take.
        if header.gen_state().load(Relaxed) != pack(gen, SLOT_USED) {
            return false;
        }
        let new_gen = gen.wrapping_add(1);
        local.cache[table][count].store(((index as u64) << 32) | new_gen as u64, Relaxed);
        compiler_fence(SeqCst);
        header.store_gen_state(new_gen, SLOT_CACHED, Release);
        compiler_fence(SeqCst);
        local.cache_len[table].store(count as u32 + 1, Relaxed);
        true
    }

    /// A committed free that the cache did not take. A commit spills half of
    /// its full cache and tries it again. Otherwise the slot goes onto
    /// `shard`'s list, by one compare-and-swap from the logged generation in
    /// use, as that generation + 2. The dead holder of a log that a repair
    /// finishes may have written its own free's cache entry, which names
    /// generation + 1, before it died. Listed at that generation, the slot
    /// would match the entry once another cache took it, and the dead
    /// cache's drain would free it from its new owner. It returns whether it
    /// freed the slot. Context `log` counts a refusal.
    #[cold]
    #[inline(never)]
    pub(crate) fn free_logged_slow(
        &self,
        log: u32,
        table: usize,
        place: u64,
        cached: bool,
        identity: u32,
        shard: u32,
    ) -> bool {
        let (index, gen) = ((place >> 32) as u32, place as u32);
        // A context slot is never freed here, and its header has no 8-byte
        // access (SlotHdr). A committed free comes from a log entry, so a
        // table or slot out of place is refused.
        if table >= CACHED_TABLES || !self.valid_idx(table, index) {
            self.refused(log, site::FREE_LOGGED, table, index);
            return false;
        }
        if self.slot_hdr(table, index).gen_state().load(Relaxed) != pack(gen, SLOT_USED) {
            return false;
        }
        if cached && log != 0 {
            self.cache_spill(table, log, identity, shard);
            if self.cache_put(log, table, place) {
                return true;
            }
        }
        let shard_index = shard as usize % SHARDS;
        let list = self.pool_lock(table, shard_index, identity);
        let freed = self.put_locked(table, shard_index, index, gen, SLOT_USED, LOGGED_STEP);
        list.lock.unlock();
        freed
    }

    /// Gives half of context `ctx`'s full cache of table `table` to its shard's
    /// list.
    fn cache_spill(&self, table: usize, ctx: u32, identity: u32, shard: u32) {
        let shard_index = shard as usize % SHARDS;
        let list = self.pool_lock(table, shard_index, identity);
        let local = self.cache(ctx);
        let mut count = (local.cache_len[table].load(Relaxed) as usize).min(CACHE_SLOTS);
        while count > CACHE_REFILL {
            let entry = local.cache[table][count - 1].load(Relaxed);
            if !self.valid_idx(table, (entry >> 32) as u32) {
                self.refused(ctx, site::CACHE_SPILL, table, (entry >> 32) as u32);
            }
            self.put_locked(
                table,
                shard_index,
                (entry >> 32) as u32,
                entry as u32,
                SLOT_CACHED,
                LIST_STEP,
            );
            count -= 1;
            local.cache_len[table].store(count as u32, Relaxed);
        }
        list.lock.unlock();
    }

    /// Refills context `ctx`'s empty cache of table `table` with `refill_n`
    /// slots. They come from its shard's list, or else from any other
    /// shard's, and only then from past the high-water mark. The region's
    /// memory is every slot ever touched, since tmpfs keeps the pages. So
    /// free slots go first, wherever they wait. Returns the count, or 0 if
    /// the table is full.
    #[cold]
    #[inline(never)]
    pub(crate) fn cache_refill(&self, table: usize, ctx: u32, identity: u32, shard: u32) -> usize {
        let shard_index = shard as usize % SHARDS;
        for i in 0..SHARDS {
            let count = self.pool_take(table, (shard_index + i) % SHARDS, ctx, identity);
            if count > 0 {
                return count;
            }
        }
        self.bump_take(table, ctx, identity)
    }

    /// Moves up to `refill_n` slots from shard `shard`'s list to context
    /// `ctx`'s empty cache, and returns the count. The entry is written before
    /// the slot leaves the list, and the state after. A death leaves the slot
    /// listed or cached. The journal (STEP_POP) covers the step between.
    fn pool_take(&self, table: usize, shard: usize, ctx: u32, identity: u32) -> usize {
        if self.pool(table, shard).head.load(Relaxed) == 0 {
            return 0;
        }
        let list = self.pool_lock(table, shard, identity);
        let local = self.cache(ctx);
        let mut count = 0;
        let mut stop = 0;
        while count < refill_n(table) {
            let index = list.head.load(Relaxed);
            if !self.valid_idx(table, index) {
                stop = index;
                break;
            }
            let header = self.slot_hdr(table, index);
            list.slot.store(index, Relaxed);
            list.ctx.store(ctx, Relaxed);
            list.step.store(STEP_POP, Relaxed);
            compiler_fence(SeqCst);
            let gen = header.load_gen(Relaxed);
            local.cache[table][count].store(((index as u64) << 32) | gen as u64, Relaxed);
            compiler_fence(SeqCst);
            list.head.store(header.next_free.load(Relaxed), Relaxed);
            compiler_fence(SeqCst);
            header.store_gen_state(gen, SLOT_CACHED, Release);
            count += 1;
            compiler_fence(SeqCst);
            local.cache_len[table].store(count as u32, Relaxed);
            compiler_fence(SeqCst);
            list.step.store(STEP_NONE, Relaxed);
        }
        list.lock.unlock();
        self.link_refused(ctx, site::POOL_TAKE, table, stop);
        count
    }

    /// Moves the high-water mark of table `table` on by up to `refill_n` slots
    /// for context `ctx`'s empty cache, and returns the count. The mark
    /// moves first, under the bump lock, with the range journaled.
    fn bump_take(&self, table: usize, ctx: u32, identity: u32) -> usize {
        let table_state = &self.hdr().tables[table];
        let count = self.layout.tables[table].count;
        if table_state.high_water.load(Relaxed) >= count {
            return 0;
        }
        let bump = &table_state.bump;
        if bump.lock.lock(identity, self) != 0 {
            self.bump_repair(table, identity);
        }
        let base = table_state.high_water.load(Relaxed);
        let amount = (count.saturating_sub(base) as usize).min(refill_n(table));
        if amount > 0 {
            let local = self.cache(ctx);
            bump.slot.store(base, Relaxed);
            bump.gen.store(amount as u32, Relaxed);
            bump.ctx.store(ctx, Relaxed);
            bump.step.store(STEP_BUMP, Relaxed);
            compiler_fence(SeqCst);
            table_state.high_water.store(base + amount as u32, Release);
            for j in 0..amount {
                let index = base + j as u32;
                let header = self.slot_hdr(table, index);
                compiler_fence(SeqCst);
                let gen = header.load_gen(Relaxed);
                local.cache[table][j].store(((index as u64) << 32) | gen as u64, Relaxed);
                compiler_fence(SeqCst);
                header.store_gen_state(gen, SLOT_CACHED, Release);
                compiler_fence(SeqCst);
                local.cache_len[table].store(j as u32 + 1, Relaxed);
            }
            compiler_fence(SeqCst);
            bump.step.store(STEP_NONE, Relaxed);
        }
        bump.lock.unlock();
        amount
    }

    /// Repairs a bump whose holder died, for the next locker or for the
    /// reaper that steals the lock (procs.rs). The slots the holder claimed
    /// but did not cache go on lists. They were never used, so their
    /// generation and state are 0.
    pub(crate) fn bump_repair(&self, table: usize, identity: u32) {
        let table_state = &self.hdr().tables[table];
        let bump = &table_state.bump;
        if bump.step.load(Relaxed) == STEP_BUMP {
            let (base, amount) = (bump.slot.load(Relaxed), bump.gen.load(Relaxed));
            if table_state.high_water.load(Relaxed) >= base.saturating_add(amount) {
                for index in base..base.saturating_add(amount) {
                    self.free_slot(table, index, 0, SLOT_FREE, identity, index);
                }
            }
        }
        bump.step.store(STEP_NONE, Relaxed);
    }

    /// Frees what context `ctx`'s cache holds once its user is gone. The
    /// user is its owner, or the holder of a cleanup identity. Every entry
    /// whose slot is still cached there goes, whatever the count says. Then
    /// every entry is cleared, because none is valid after the drain. One
    /// left in place would be tested again at the context slot's next
    /// attach, against slots that other contexts hold by then.
    pub fn cache_drain(&self, ctx: u32, identity: u32, shard: u32) {
        let shard_index = shard as usize % SHARDS;
        for table in 0..CACHED_TABLES {
            let local = self.cache(ctx);
            let cached = |entry: u64| {
                let index = (entry >> 32) as u32;
                self.valid_idx(table, index)
                    && self.slot_hdr(table, index).gen_state().load(Relaxed)
                        == pack(entry as u32, SLOT_CACHED)
            };
            if local.cache[table].iter().any(|cell| cached(cell.load(Relaxed))) {
                let list = self.pool_lock(table, shard_index, identity);
                for cell in local.cache[table].iter() {
                    let entry = cell.load(Relaxed);
                    if cached(entry) {
                        self.put_locked(
                            table,
                            shard_index,
                            (entry >> 32) as u32,
                            entry as u32,
                            SLOT_CACHED,
                            LIST_STEP,
                        );
                    }
                }
                list.lock.unlock();
            }
            for cell in local.cache[table].iter() {
                let index = (cell.load(Relaxed) >> 32) as u32;
                if index >= self.counts[table] {
                    self.refused(ctx, site::CACHE_DRAIN, table, index);
                }
                cell.store(0, Relaxed);
            }
            local.cache_len[table].store(0, Relaxed);
        }
    }

    /// Steals the lists' and the marks' locks that dead owner `proc` holds,
    /// and finishes or undoes their step (procs.rs, as for stripes). For
    /// each table the lists go first, because a mark's repair puts slots
    /// on them.
    pub(crate) fn pools_steal(&self, proc: u32, identity: u32) {
        for table in 0..CACHED_TABLES {
            for shard in 0..SHARDS {
                let lock = &self.pool(table, shard).lock;
                let holder_id = lock.holder();
                if self.held_by(holder_id, proc, identity) && lock.steal(holder_id, identity) {
                    self.pool_repair(table, shard);
                    lock.unlock();
                }
            }
            let bump_lock = &self.hdr().tables[table].bump.lock;
            let holder_id = bump_lock.holder();
            if self.held_by(holder_id, proc, identity) && bump_lock.steal(holder_id, identity) {
                self.bump_repair(table, identity);
                bump_lock.unlock();
            }
        }
    }
}
