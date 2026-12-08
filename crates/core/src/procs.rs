// SPDX-License-Identifier: LGPL-3.0-or-later
//! The attach of processes and contexts, their liveness, and the end of an
//! owner (S1.5, S1.6). Liveness is a POSIX lock that each process holds on
//! its own byte of the region file.
//!
//! The cleanup identity is a process slot and a context slot that attach
//! never hands out. An attach that finds every slot taken claims it, ends
//! the dead owners with it, gives it back and tries again. So no attach
//! depends on a live process to sweep. The claimer holds the identity's
//! liveness lock, so it is the only live holder. A claimer that dies is
//! ended like any owner, by a sweep or by the next claimer, which takes its
//! place. Each holder locks and claims under an identity that carries the
//! slot's generation. So a dead holder's locks and claims are never taken
//! for its successor's.

use crate::engine::{Caller, Engine, Scratch};
use crate::grants::keeps_orphan;
use crate::layout::*;
use crate::lock::Liveness;
use crate::platform::Platform;
use crate::refusals::{site, Site};
use std::sync::atomic::Ordering::*;

/// The shortest time between two sweeps, in ms. S1.6 allows a death to go
/// unnoticed for up to a second.
pub const SWEEP_MS: u64 = 250;
const ALIVE_CACHE_MS: u64 = 5;
/// An attach naps 1 ms at most this many times while another process holds
/// the cleanup identity or ends owners. That process frees slots too.
const CLEAN_NAPS: u32 = 1000;
/// `Engine::identity` while a thread claims the cleanup identity. It names no
/// slot.
const CLAIMING: u32 = u32::MAX;
/// Knuth's multiplicative hash constant, a prime near 2^32 divided by the
/// golden ratio.
const KNUTH_MUL: u32 = 2_654_435_761;

/// The owner (proc, proc_gen) that a context's life word names while the
/// context attaches or is in use. It is None while the context is free or
/// ending.
#[inline]
pub fn life_owner(life: u64) -> Option<(u32, u32)> {
    match life & LIFE_KIND {
        LIFE_ATTACHING | LIFE_IN_USE => Some(((life & ID_SLOT as u64) as u32, (life >> 32) as u32)),
        _ => None,
    }
}

/// What a try for the cleanup identity found.
pub enum Claim {
    /// The caller to end dead owners with. `clean_release` gives it back.
    Got(Caller),
    /// A live process holds it, or ends the dead one that held it.
    Busy,
    /// The identity is not available in daemon mode, on a platform without
    /// sweeps (R4.3) or to an attached process.
    No,
}

impl<P: Platform> Engine<P> {
    /// Claims a process slot, taking its liveness lock before its state.
    /// With every slot taken, it first ends the dead owners (S1.6), and
    /// waits a little for those that live cleaners are ending.
    pub fn proc_attach(&self, pid: i32) -> Result<(u32, u32), i32> {
        let mut swept = false;
        for _ in 0..CLEAN_NAPS {
            if let Some(owner) = self.proc_take(pid) {
                return Ok(owner);
            }
            if !swept {
                match self.clean_claim(pid) {
                    Claim::Got(caller) => {
                        self.sweep(&caller);
                        self.clean_release(&caller);
                        swept = true;
                        continue;
                    }
                    Claim::Busy => {}
                    Claim::No => break,
                }
            } else if !(1..=self.layout.max_procs)
                .any(|p| self.proc_slot(p).state.load(Acquire) == PROC_CLEANING)
            {
                // Every slot holds a live process.
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Err(-libc::ENOSPC)
    }

    /// Looks for a free slot in one pass, starting at the pid's hash.
    fn proc_take(&self, pid: i32) -> Option<(u32, u32)> {
        let max_procs = self.layout.max_procs;
        let start = (pid as u32).wrapping_mul(KNUTH_MUL) % max_procs;
        for offset in 0..max_procs {
            let proc = 1 + (start + offset) % max_procs;
            if self.proc_slot(proc).state.load(Acquire) != PROC_FREE {
                continue;
            }
            if !self.daemon && !self.platform.proc_register(self, proc) {
                continue;
            }
            match self.proc_enter(proc, pid) {
                Some(proc_gen) => {
                    if !self.daemon {
                        self.identity.store(proc, Relaxed);
                    }
                    return Some((proc, proc_gen));
                }
                None => {
                    if !self.daemon {
                        self.platform.proc_unregister(self, proc);
                    }
                }
            }
        }
        None
    }

    /// Takes free slot `proc`, whose liveness lock the caller holds. Returns
    /// its generation, or None if another process took it first.
    fn proc_enter(&self, proc: u32, pid: i32) -> Option<u32> {
        let proc_slot = self.proc_slot(proc);
        if proc_slot.state.compare_exchange(PROC_FREE, PROC_ATTACHING, AcqRel, Relaxed).is_err() {
            return None;
        }
        proc_slot.pid.store(pid, Relaxed);
        proc_slot.cleaner.store(0, Relaxed);
        proc_slot.last_ok.store(self.platform.coarse_ms(), Relaxed);
        proc_slot.ended.store(0, Relaxed);
        let now_s = crate::sys::wall_s();
        proc_slot.attached.store(now_s, Relaxed);
        proc_slot.attached_ms.store(self.platform.now_ms(), Relaxed);
        // Opens read this clock. An attach after a quiet spell updates it.
        self.hdr().now_s.store(now_s, Relaxed);
        // What is made from here on keeps this number or a later one (S6.7).
        let number = self.hdr().attaches.fetch_add(1, Release).wrapping_add(1);
        proc_slot.attach_number.store(number, Relaxed);
        // The new owner has no tag yet. A writer that died may have left the
        // sequence odd.
        proc_slot.tag_len.store(0, Relaxed);
        let seq = proc_slot.tag_seq.load(Relaxed);
        proc_slot.tag_seq.store(seq.wrapping_add(seq & 1), Relaxed);
        let proc_gen = proc_slot.gen.load(Relaxed);
        proc_slot.state.store(PROC_ACTIVE, Release);
        Some(proc_gen)
    }

    /// The cleanup identity's process slot, after the attachable ones.
    #[inline]
    pub fn clean_slot(&self) -> u32 {
        self.layout.max_procs + 1
    }

    /// The cleanup identity's context, the last one, with its undo logs.
    #[inline]
    pub fn clean_ctx(&self) -> u32 {
        self.layout.tables[TABLE_CTX].count - 1
    }

    /// The identity that owner (proc, proc_gen) locks and claims with. It is
    /// the slot, with the generation too for the cleanup slot (layout.rs
    /// ID_SHIFT).
    #[inline]
    pub fn lock_id(&self, proc: u32, proc_gen: u32) -> u32 {
        if proc == self.clean_slot() {
            proc | (proc_gen & ID_GEN) << ID_SHIFT
        } else {
            proc
        }
    }

    /// Is the holder of lock or claim identity `id` alive? Its slot's process
    /// must be alive. For the cleanup slot, `id` must also carry the slot's
    /// generation or the next one. A successor takes the next one before it
    /// moves the generation on (clean_take_over).
    pub fn id_alive(&self, id: u32) -> bool {
        let proc = id & ID_SLOT;
        if proc == self.clean_slot() {
            let proc_gen = self.proc_slot(proc).gen.load(Acquire);
            if id != self.lock_id(proc, proc_gen)
                && id != self.lock_id(proc, proc_gen.wrapping_add(1))
            {
                return false;
            }
        }
        self.platform.proc_alive(self, proc)
    }

    /// Takes the cleanup identity for an attach that found every slot taken,
    /// or for the end of an owner whose last context detached
    /// (`end_detached`). The liveness lock comes first, so no other live
    /// process holds the identity, and a holder that died is ended before
    /// reuse.
    pub fn clean_claim(&self, pid: i32) -> Claim {
        if self.daemon || !P::SWEEPS {
            return Claim::No;
        }
        // POSIX locks belong to the process, so one thread claims at a time.
        // `Engine::identity` holds CLAIMING, then the cleanup identity. An
        // attached process never claims.
        match self.identity.compare_exchange(0, CLAIMING, Acquire, Relaxed) {
            Ok(_) => {}
            Err(current) if current == CLAIMING || current & ID_SLOT == self.clean_slot() => {
                return Claim::Busy
            }
            Err(_) => return Claim::No,
        }
        let proc = self.clean_slot();
        if self.platform.proc_register(self, proc) {
            let proc_slot = self.proc_slot(proc);
            let proc_gen = proc_slot.gen.load(Acquire);
            let got = if proc_slot.state.load(Acquire) == PROC_FREE {
                self.proc_enter(proc, pid).map(|proc_gen| self.clean_start(proc_gen))
            } else {
                self.clean_take_over(pid, proc_gen)
            };
            if let Some(caller) = got {
                return Claim::Got(caller);
            }
            self.platform.proc_unregister(self, proc);
        }
        self.identity.store(0, Release);
        Claim::Busy
    }

    /// The Caller for the cleanup identity of generation `proc_gen`, now this
    /// thread's.
    fn clean_start(&self, proc_gen: u32) -> Caller {
        let (proc, ctx) = (self.clean_slot(), self.clean_ctx());
        let identity = self.lock_id(proc, proc_gen);
        self.identity.store(identity, Relaxed);
        Caller {
            proc_: proc,
            proc_gen,
            ctx,
            ctx_gen: self.ctx_s(ctx).header.gen.load(Relaxed),
            shard: ctx,
            identity,
            log: ctx,
        }
    }

    /// Resets the context of a cleanup identity that ended. Its cached free
    /// slots go back to the shared lists.
    fn clean_ctx_reset(&self, caller: &Caller) {
        let ctx = self.clean_ctx();
        self.cache_drain(ctx, caller.identity, caller.shard);
        self.held_word(ctx).store(u32::MAX, Relaxed);
    }

    /// Succeeds a holder of the cleanup identity that died, and ends it. The
    /// caller holds the slot's liveness lock. It claims the holder's end and
    /// moves the generation on, so the holder's locks and claims are dead to
    /// everyone. Then it ends the holder under the new identity. It returns
    /// None if a live process is already ending the holder.
    fn clean_take_over(&self, pid: i32, proc_gen: u32) -> Option<Caller> {
        let proc = self.clean_slot();
        let proc_slot = self.proc_slot(proc);
        let new_gen = proc_gen.wrapping_add(1);
        let identity = self.lock_id(proc, new_gen);
        let claim = proc_slot.cleaner.load(Acquire);
        if claim != 0 && self.id_alive(claim) {
            return None;
        }
        if proc_slot.cleaner.compare_exchange(claim, identity, AcqRel, Relaxed).is_err() {
            return None;
        }
        if proc_slot.gen.load(Acquire) != proc_gen || proc_slot.state.load(Acquire) == PROC_FREE {
            // A reaper freed it meanwhile. Claim it afresh next time.
            proc_slot.cleaner.store(0, Release);
            return None;
        }
        proc_slot.state.store(PROC_CLEANING, Release);
        proc_slot.ended.store(self.platform.now_ms(), Relaxed);
        proc_slot.pid.store(pid, Relaxed);
        proc_slot.gen.store(new_gen, Release);
        let caller = self.clean_start(new_gen);
        // The holder may have died moving a slot from another shard's list
        // into its cache. That list's repair comes before the drain, or it
        // would find the drained slot free and list it a second time.
        self.pools_steal(proc, caller.identity);
        // The holder may have left the context's cache half changed, so reset
        // it before use.
        self.clean_ctx_reset(&caller);
        self.cleanup(&caller, proc, proc_gen, None, false);
        proc_slot.last_ok.store(self.platform.coarse_ms(), Relaxed);
        // The cleaner claim stays until the release moves the generation on. A
        // reaper that read PROC_CLEANING must not find it free
        // (reap_owner_with).
        proc_slot.state.store(PROC_ACTIVE, Release);
        Some(caller)
    }

    /// Gives the cleanup identity back, freeing the slot as an owner's end does.
    pub fn clean_release(&self, caller: &Caller) {
        let proc = self.clean_slot();
        let proc_slot = self.proc_slot(proc);
        self.clean_ctx_reset(caller);
        proc_slot.pid.store(0, Relaxed);
        proc_slot.gen.fetch_add(1, AcqRel);
        proc_slot.cleaner.store(0, Release);
        proc_slot.state.store(PROC_FREE, Release);
        self.platform.proc_unregister(self, proc);
        self.identity.store(0, Release);
    }

    /// Takes a free context for owner (proc, proc_gen). The claim names the
    /// owner from its first instruction, so the owner's end frees a context
    /// that it died attaching. Contexts have no free list, which a kill could
    /// cut.
    pub fn ctx_attach(&self, proc: u32, proc_gen: u32) -> Result<(u32, u32), i32> {
        let attaching = LIFE_ATTACHING | proc as u64 | (proc_gen as u64) << 32;
        let mut ctx = 0;
        for slot in 1..self.clean_ctx() {
            let life = &self.ctx_s(slot).life;
            if life.load(Relaxed) != 0 {
                continue;
            }
            // Scans of contexts stop at the high-water mark, so raise it first.
            self.hdr().tables[TABLE_CTX].high_water.fetch_max(slot + 1, AcqRel);
            if life.compare_exchange(0, attaching, AcqRel, Relaxed).is_ok() {
                ctx = slot;
                break;
            }
        }
        if ctx == 0 {
            return Err(-libc::ENOSPC);
        }
        let ctx_slot = self.ctx_ptr(ctx);
        // The slot's last end moved the generation on before it freed the
        // slot, and this attach read that free through its claim. So a reader
        // that loads this state with Acquire finds the new generation too
        // (`ctx_valid`).
        unsafe { (*ctx_slot).header.state.store(SLOT_USED, Release) };
        self.cache_drain(ctx, self.lock_id(proc, proc_gen), ctx);
        // Leave the inbox lock as it is. A deliverer late for the slot's last
        // context may hold it until it sees that context gone. If such a
        // holder dies, the taker of its lock repairs this empty queue.
        unsafe {
            (*ctx_slot).local.held_stripe.store(u32::MAX, Relaxed);
            (*ctx_slot).head.store(0, Relaxed);
            (*ctx_slot).tail.store(0, Relaxed);
        }
        // The bell starts a new epoch, so a late ringer of the slot's last
        // context sets nothing.
        self.bell_reset(ctx);
        unsafe {
            (*ctx_slot).homed_count.store(0, Relaxed);
            (*ctx_slot).pending_event.store(0, Relaxed);
            for head in (*ctx_slot).stray_breaks.iter() {
                head.store(0, Relaxed);
            }
            (*ctx_slot).stray_count.store(0, Relaxed);
            (*ctx_slot).mbox.state.store(MBOX_IDLE, Relaxed);
            (*ctx_slot).mbox.waiting.store(0, Relaxed);
            (*ctx_slot).proc_gen.store(proc_gen, Release);
            (*ctx_slot).proc_.store(proc, Release);
            (*ctx_slot).life.store(LIFE_IN_USE | proc as u64 | (proc_gen as u64) << 32, Release);
            Ok((ctx, (*ctx_slot).header.gen.load(Relaxed)))
        }
    }

    /// Is context `ctx` in use at generation `gen`? A context past the table
    /// is refused at `site` for context `log` (refusals.rs). It is forced
    /// inline, because its refusal makes it long enough that the compiler
    /// would otherwise call it.
    #[inline(always)]
    pub fn ctx_valid(&self, log: u32, site: Site, ctx: u32, gen: u32) -> bool {
        if !self.link_ok(log, site, TABLE_CTX, ctx) {
            return false;
        }
        // An end moves the generation on, then frees the slot, and the next
        // attach marks it in use again. So the state comes first, with
        // Acquire. Read the other way round, an old generation and the next
        // context's state would pass for a context that has ended.
        let ctx_slot = self.ctx_s(ctx);
        ctx_slot.header.state.load(Acquire) == SLOT_USED && ctx_slot.header.gen.load(Relaxed) == gen
    }

    pub fn ctx_detach(&self, caller: &Caller, ctx: u32, gen: u32) {
        if !self.ctx_valid(caller.log, site::CTX_DETACH, ctx, gen) {
            return;
        }
        // Once the context is free, its owner's end cannot tell that it took
        // deletes, so it stops taking them here (S3.5).
        self.deleter_off(caller, ctx, gen);
        self.ctx_end(
            caller,
            ctx,
            |ctx_slot| ctx_slot.header.gen.load(Relaxed) == gen,
            caller.shard,
        );
    }

    /// Ends a context once. Only the caller that marks it ending goes on to
    /// free it (`ctx_mark`).
    fn ctx_end(&self, caller: &Caller, ctx: u32, still: impl Fn(&CtxSlot) -> bool, shard: u32) {
        if self.ctx_mark(caller, ctx, still) {
            self.ctx_finish(caller, ctx, shard);
        }
    }

    /// Marks context `ctx` ending under its inbox lock, if `still` holds. It
    /// returns true if this caller marked it, and so must free it. The mark
    /// names the caller, so a successor finishes for one that dies
    /// (cleanup). From the mark on, no combiner runs a request the context
    /// posts (run_posted).
    fn ctx_mark(&self, caller: &Caller, ctx: u32, still: impl Fn(&CtxSlot) -> bool) -> bool {
        self.inbox_lock(caller.log, ctx, caller.identity);
        let ctx_slot = self.ctx_s(ctx);
        let life = ctx_slot.life.load(Acquire);
        let mine = life & LIFE_KIND != LIFE_ENDING && life_owner(life).is_some() && still(ctx_slot);
        if mine {
            ctx_slot.life.store(
                LIFE_ENDING | (life & ID_SLOT as u64) | (caller.identity as u64) << 32,
                Release,
            );
            ctx_slot.proc_.store(0, Release);
        }
        ctx_slot.lock.unlock();
        mine
    }

    /// Frees a context that the caller marked ending. Its grants get new
    /// homes, and its events and doorbell go. Each step can run again after a
    /// predecessor died in it. The generation moves on before the slot is free.
    fn ctx_finish(&self, caller: &Caller, ctx: u32, shard: u32) {
        let ctx_slot = self.ctx_ptr(ctx);
        let (life, header) = unsafe { (&(*ctx_slot).life, &(*ctx_slot).header) };
        let proc = (life.load(Acquire) & ID_SLOT as u64) as u32;
        if header.state.load(Acquire) == SLOT_USED {
            unsafe { (*ctx_slot).proc_.store(0, Release) };
            let ctx_gen = header.gen.load(Relaxed);
            let proc_gen = unsafe { (*ctx_slot).proc_gen.load(Relaxed) };
            self.rehome(caller, ctx, ctx_gen, proc, proc_gen);
            self.below_end_ctx(caller, ctx, ctx_gen);
            self.moving_end_ctx(caller, ctx, ctx_gen);
            self.ctx_names_end(caller, ctx, ctx_gen);
            self.dir_unmark_ctx(ctx);
            self.drop_queue(caller.log, ctx, caller.identity, shard);
            self.platform.unbell(self, ctx, ctx_gen);
            self.cache_drain(ctx, caller.identity, shard);
            header.gen.store(ctx_gen.wrapping_add(1), Release);
            header.state.store(SLOT_FREE, Release);
        }
        life.store(0, Release);
    }

    /// Moves the grants homed on (ctx, ctx_gen) to a live open of their key
    /// (S4.4) or to another context of the owner, and sends a break in progress
    /// again. A recall grant with no opens and no new home goes (S1.5, S4.8),
    /// or stays as an orphan grant if a persistent open had it (S6.8).
    pub fn rehome(&self, caller: &Caller, ctx: u32, ctx_gen: u32, proc: u32, proc_gen: u32) {
        if self.ctx_s(ctx).homed_count.load(Relaxed) == 0 {
            return;
        }
        for grant in 1..self.scan_end(TABLE_GRANT) {
            let grant_slot = self.grant(grant);
            if grant_slot.header.load_state(Relaxed) != SLOT_USED
                || grant_slot.home.load(Relaxed) != ctx
                || grant_slot.home_gen.load(Relaxed) != ctx_gen
            {
                continue;
            }
            let file = grant_slot.file.load(Relaxed);
            if !self.link_ok(caller.log, site::REHOME, TABLE_FILE, file) {
                continue;
            }
            let stripe = self.file_stripe(file);
            let mut txn = self.begin(stripe, caller);
            let grant_slot = self.grant(grant);
            if grant_slot.header.load_state(Relaxed) == SLOT_USED
                && grant_slot.home.load(Relaxed) == ctx
                && grant_slot.home_gen.load(Relaxed) == ctx_gen
                && grant_slot.file.load(Relaxed) == file
            {
                let new_home = match self.live_home(txn.log(), file, grant, ctx) {
                    Some(found) => Some((found, true)),
                    None => self.other_ctx(proc, proc_gen, ctx).map(|found| (found, false)),
                };
                match new_home {
                    Some(((new_ctx, new_gen), holds)) => {
                        self.set_home(&mut txn, grant, new_ctx, new_gen);
                        if self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                            self.resend_break(&mut txn, file, grant);
                        }
                        // Noted after the resend. Noted before it, the resend
                        // would look for a live open's context again, and
                        // could pick this ending one.
                        self.note_home_open(&mut txn, grant, holds);
                    }
                    None => {
                        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0
                            && grant_slot.open_count.load(Relaxed) == 0
                        {
                            if keeps_orphan(grant_slot) {
                                self.orphan_grant(&mut txn, file, grant, self.platform.now_ms());
                            } else {
                                self.drop_grant(&mut txn, file, grant);
                                self.wake_waiters(&mut txn, file);
                                self.maybe_drop_file(&mut txn, file);
                            }
                        }
                    }
                }
            }
            txn.done();
        }
    }

    fn other_ctx(&self, proc: u32, proc_gen: u32, skip: u32) -> Option<(u32, u32)> {
        if proc == 0 || proc > self.layout.max_procs {
            return None;
        }
        let proc_slot = self.proc_slot(proc);
        if proc_slot.gen.load(Acquire) != proc_gen || proc_slot.state.load(Acquire) != PROC_ACTIVE {
            return None;
        }
        for i in 1..self.scan_end(TABLE_CTX) {
            let ctx_slot = self.ctx_s(i);
            if i != skip
                && ctx_slot.header.state.load(Relaxed) == SLOT_USED
                && ctx_slot.proc_.load(Relaxed) == proc
                && ctx_slot.proc_gen.load(Relaxed) == proc_gen
            {
                return Some((i, ctx_slot.header.gen.load(Relaxed)));
            }
        }
        None
    }

    fn on_waiters(&self, log: u32, file: u32, node: u32) -> bool {
        self.on_list(log, self.file(file).waiters.load(Relaxed), node)
    }

    /// Is node `node` on file `file`'s list of holds (S4.11)?
    fn on_holds(&self, log: u32, file: u32, node: u32) -> bool {
        self.on_list(log, self.file(file).holds.load(Relaxed), node)
    }

    /// Is node `node` on the list from `head`? Context `log` counts a
    /// refusal.
    fn on_list(&self, log: u32, head: u32, node: u32) -> bool {
        let mut current = head;
        let mut waiter_steps = 0;
        while self.step_ok(log, site::ON_LIST, TABLE_WAITER, current, waiter_steps) {
            waiter_steps += 1;
            if current == node {
                return true;
            }
            current = self.waiter(current).next.load(Relaxed);
        }
        false
    }

    /// Is the claim `claim` on an owner's end held by a live cleaner?
    /// `identity` is the asking caller's identity.
    fn cleaner_alive(&self, claim: u32, identity: u32) -> bool {
        if claim == 0 {
            return false;
        }
        if claim == identity || claim == self.identity.load(Relaxed) || self.daemon {
            return true;
        }
        self.id_alive(claim)
    }

    /// Is owner (proc, proc_gen) alive? A short cache answers first, then the
    /// kernel's locks.
    pub fn owner_alive(&self, proc: u32, proc_gen: u32) -> bool {
        // Owner 0 owns the orphans and their locks, and no one reaps it.
        if proc == 0 || proc > self.layout.max_procs {
            return true;
        }
        let proc_slot = self.proc_slot(proc);
        if proc_slot.gen.load(Acquire) != proc_gen {
            return false;
        }
        if proc == self.identity.load(Relaxed) {
            return true;
        }
        match proc_slot.state.load(Acquire) {
            PROC_ACTIVE => {}
            PROC_CLEANING => return self.cleaner_alive(proc_slot.cleaner.load(Relaxed), 0),
            PROC_ATTACHING => return true,
            _ => return false,
        }
        if self.daemon {
            return true;
        }
        let now = self.platform.coarse_ms();
        if now.saturating_sub(proc_slot.last_ok.load(Relaxed)) < ALIVE_CACHE_MS {
            return true;
        }
        if self.platform.proc_alive(self, proc) {
            proc_slot.last_ok.store(now, Relaxed);
            true
        } else {
            false
        }
    }

    /// Ends owner (proc, proc_gen) if it is dead, or if `force` is set. `force`
    /// is for its last detach, and for an end reported from outside (R4.2).
    /// Returns once the end is done or another caller is ending the owner.
    pub fn reap_owner(&self, caller: &Caller, proc: u32, proc_gen: u32, force: bool) {
        self.reap_owner_with(caller, proc, proc_gen, force, None)
    }

    /// Works as reap_owner does. `opens`, if given, spares a scan of the
    /// open table.
    pub fn reap_owner_with(
        &self,
        caller: &Caller,
        proc: u32,
        proc_gen: u32,
        force: bool,
        opens: Option<&[u64]>,
    ) {
        if proc == 0 || proc > self.clean_slot() {
            return;
        }
        let proc_slot = self.proc_slot(proc);
        let identity = caller.identity;
        // This process itself is alive. An earlier owner of its slot is dead,
        // as owner_alive says.
        if !force && proc == self.identity.load(Relaxed) && proc_gen == proc_slot.gen.load(Acquire)
        {
            return;
        }
        // The cleaner field claims the owner, so one cleaner works at a time.
        let my_claim = if identity == 0 { self.lock_id(proc, proc_gen) } else { identity };
        let stale = loop {
            if proc_slot.gen.load(Acquire) != proc_gen {
                break true;
            }
            let state = proc_slot.state.load(Acquire);
            if state == PROC_FREE {
                return;
            }
            // A cleaning owner gets no liveness question here, so no fence
            // follows a report of its death (`Native::proc_alive`). The
            // Acquire load of the state stands in for that fence. It reads
            // the Release store of PROC_CLEANING, which the cleaner made
            // after its own fence. So the dead owner's stores come before
            // what this reaper reads.
            if state != PROC_CLEANING
                && !force
                && (self.daemon || self.platform.proc_alive(self, proc))
            {
                proc_slot.last_ok.store(self.platform.coarse_ms(), Relaxed);
                return;
            }
            let claim = proc_slot.cleaner.load(Acquire);
            if claim == 0 {
                if proc_slot.cleaner.compare_exchange(0, my_claim, AcqRel, Relaxed).is_ok() {
                    if proc_slot.gen.load(Acquire) != proc_gen {
                        proc_slot.cleaner.store(0, Release);
                        break true;
                    }
                    proc_slot.state.store(PROC_CLEANING, Release);
                    proc_slot.ended.store(self.platform.now_ms(), Relaxed);
                    break false;
                }
                continue;
            }
            if claim == my_claim
                || claim == self.identity.load(Relaxed)
                || self.cleaner_alive(claim, identity)
            {
                return;
            }
            if proc_slot.cleaner.compare_exchange(claim, my_claim, AcqRel, Relaxed).is_ok() {
                break false;
            }
        };
        self.cleanup(caller, proc, proc_gen, opens, stale);
        if !stale {
            if !force {
                self.count(caller, COUNT_REAPED);
            }
            if proc == self.clean_slot() {
                self.clean_ctx_reset(caller);
            }
            // Move the generation on first, so late reapers see a stale owner.
            proc_slot.pid.store(0, Relaxed);
            proc_slot.gen.fetch_add(1, AcqRel);
            proc_slot.cleaner.store(0, Release);
            proc_slot.state.store(PROC_FREE, Release);
        }
    }

    /// Ends a dead owner. It returns false if the thread is a combiner (see
    /// RUN_BY_POSTER).
    pub fn reap(&self, caller: &Caller, proc: u32, proc_gen: u32) -> bool {
        if crate::engine::held() != u32::MAX {
            return false;
        }
        self.reap_owner(caller, proc, proc_gen, false);
        true
    }

    /// Is lock word `holder` held by dead owner `proc`? To its reaper, every
    /// identity of the cleanup slot is dead except the caller's own
    /// (`identity`).
    #[inline]
    pub(crate) fn held_by(&self, holder: u32, proc: u32, identity: u32) -> bool {
        holder != identity
            && (holder == proc || (proc == self.clean_slot() && holder & ID_SLOT == proc))
    }

    /// Ends owner (proc, proc_gen). `stale` means another reaper ended it and
    /// its slot moved on. Its locks are gone, and others' may carry its
    /// identity.
    fn cleanup(
        &self,
        caller: &Caller,
        proc: u32,
        proc_gen: u32,
        opens: Option<&[u64]>,
        stale: bool,
    ) {
        let mut scratch = Scratch::new();
        let shard = caller.shard;
        // `other` is false at the owner's own last detach, which holds no
        // lock.
        let other = self.lock_id(proc, proc_gen) != caller.identity;
        if other && !stale {
            for stripe in 0..self.nstripes() {
                let lock = &self.stripe(stripe).lock;
                let holder = lock.holder();
                if self.held_by(holder, proc, caller.identity)
                    && lock.steal(holder, caller.identity)
                {
                    self.recover(caller.log, stripe, holder, caller.identity, shard);
                    lock.unlock();
                }
            }
            for i in 1..self.scan_end(TABLE_CTX) {
                let lock = &self.ctx_s(i).lock;
                let holder = lock.holder();
                if self.held_by(holder, proc, caller.identity)
                    && lock.steal(holder, caller.identity)
                {
                    self.inbox_repair(caller.log, i, caller.identity);
                    lock.unlock();
                }
            }
            self.pools_steal(proc, caller.identity);
            // Drop its claims on the owners it was ending when it died.
            // Otherwise a claim would name the next process in this slot,
            // which lives, and no one would end those owners
            // (core/tests/reap.rs).
            for owner in 1..=self.clean_slot() {
                let owner_slot = self.proc_slot(owner);
                let claim = owner_slot.cleaner.load(Acquire);
                if claim != 0 && self.held_by(claim, proc, caller.identity) {
                    let _ = owner_slot.cleaner.compare_exchange(claim, 0, AcqRel, Relaxed);
                }
            }
            // The successor of a cleanup identity's holder goes on with the
            // undo logs of the holder it ends. A waiter that took one of the
            // holder's stripes over may still be repairing from them, so the
            // successor waits for every stripe before its first transaction.
            if proc == self.clean_slot() && caller.log == self.clean_ctx() {
                self.stripes_pass(caller, shard);
            }
        }
        self.deleter_end(caller, proc, proc_gen);
        self.end_state(caller, &mut scratch, proc, proc_gen, opens, stale);
        // Mark another owner's contexts now, and free them only after the
        // barrier below. A waiter that took over one of the owner's stripes
        // still needs its undo log, and a combiner may still be writing its
        // mailbox (core/tests/reap.rs).
        let mut ending = Vec::new();
        for i in 1..self.scan_end(TABLE_CTX) {
            let ctx_slot = self.ctx_s(i);
            let life = ctx_slot.life.load(Acquire);
            if life_owner(life) == Some((proc, proc_gen)) {
                if self.ctx_mark(caller, i, |ctx_slot| {
                    life_owner(ctx_slot.life.load(Relaxed)) == Some((proc, proc_gen))
                }) {
                    if other {
                        ending.push(i);
                    } else {
                        self.ctx_finish(caller, i, shard);
                    }
                }
            } else if other
                && !stale
                && life & LIFE_KIND == LIFE_ENDING
                && self.held_by((life >> 32) as u32, proc, caller.identity)
            {
                // This owner was ending the context when it died, so this
                // caller finishes the end.
                let new_life = (life & 0xffff_ffff) | (caller.identity as u64) << 32;
                if ctx_slot.life.compare_exchange(life, new_life, AcqRel, Relaxed).is_ok() {
                    ending.push(i);
                }
            }
        }
        if other {
            // Taking every stripe once waits for those waiters and combiners.
            // Then the contexts go, and a second pass ends what the
            // combiners made.
            self.stripes_pass(caller, shard);
            for &i in &ending {
                self.ctx_finish(caller, i, shard);
            }
            self.end_state(caller, &mut scratch, proc, proc_gen, None, stale);
        }
    }

    /// Takes every stripe once, which waits for the callers that hold one.
    /// It also repairs a stripe whose holder died. It takes such a stripe at
    /// once rather than after the spin and sleep a waiter gives a live
    /// holder, because S1.6 bounds how long a dead owner's state stays.
    fn stripes_pass(&self, caller: &Caller, shard: u32) {
        for stripe in 0..self.nstripes() {
            let lock = &self.stripe(stripe).lock;
            let holder = lock.holder();
            let dead =
                if holder != 0 && !self.holder_alive(holder) && lock.steal(holder, caller.identity)
                {
                    holder
                } else {
                    lock.lock(caller.identity, self)
                };
            if dead != 0 {
                self.recover(caller.log, stripe, dead, caller.identity, shard);
            }
            lock.unlock();
        }
    }

    /// Ends the opens, waiters and owned records of (proc, proc_gen). `opens`,
    /// when given, lists the owner's opens, so the open table is not scanned.
    /// `stale` is as for cleanup.
    fn end_state(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        proc: u32,
        proc_gen: u32,
        opens: Option<&[u64]>,
        stale: bool,
    ) {
        let now = self.platform.now_ms();
        let high_water = self.scan_end(TABLE_OPEN);
        let (listed, all) = match opens {
            Some(handles) => (
                Some(
                    handles
                        .iter()
                        .map(|&h| crate::opens::handle_parts(h).0)
                        .filter(|&open| self.valid_idx(TABLE_OPEN, open)),
                ),
                None,
            ),
            None => (None, Some(1..high_water)),
        };
        for open in listed.into_iter().flatten().chain(all.into_iter().flatten()) {
            let open_slot = self.open_s(open);
            if open_slot.header.load_state(Relaxed) != SLOT_USED
                || open_slot.load_owner(Relaxed) != (proc, proc_gen)
            {
                continue;
            }
            let file = open_slot.file.load(Relaxed);
            if !self.link_ok(caller.log, site::END_STATE, TABLE_FILE, file) {
                continue;
            }
            let stripe = self.file_stripe(file);
            let mut txn = self.begin(stripe, caller);
            let open_slot = self.open_s(open);
            // The open may have moved to a file of another stripe meanwhile, so
            // its owner is read whole, as without a lock.
            if open_slot.header.load_state(Relaxed) == SLOT_USED
                && open_slot.load_owner(Relaxed) == (proc, proc_gen)
                && open_slot.file.load(Relaxed) == file
            {
                self.end_open(&mut txn, scratch, file, open, now);
                self.maybe_drop_file(&mut txn, file);
            }
            if !txn.done() {
                crate::sys::warn(format_args!(
                    "tnlock: clean-up of open {} failed: log or table full",
                    open
                ));
            }
            self.flush(caller, scratch);
        }
        for node in 1..self.scan_end(TABLE_WAITER) {
            let waiter_slot = self.waiter(node);
            let kind = waiter_slot.kind.load(Relaxed);
            if waiter_slot.header.load_state(Relaxed) != SLOT_USED
                || kind != NODE_WAITER && kind != NODE_HOLD
            {
                continue;
            }
            let (ctx, ctx_gen, file) = (
                waiter_slot.ctx.load(Relaxed),
                waiter_slot.ctx_gen.load(Relaxed),
                waiter_slot.file.load(Relaxed),
            );
            if !self.waiter_gone(caller.log, ctx, ctx_gen, proc, proc_gen)
                || !self.link_ok(caller.log, site::END_STATE, TABLE_FILE, file)
            {
                continue;
            }
            let stripe = self.file_stripe(file);
            let mut txn = self.begin(stripe, caller);
            let waiter_slot = self.waiter(node);
            let same = waiter_slot.header.load_state(Relaxed) == SLOT_USED
                && waiter_slot.kind.load(Relaxed) == kind
                && waiter_slot.ctx.load(Relaxed) == ctx
                && waiter_slot.ctx_gen.load(Relaxed) == ctx_gen
                && waiter_slot.file.load(Relaxed) == file;
            // A context that ended never retries, so its holds end too
            // (S4.11).
            if same && kind == NODE_WAITER && self.on_waiters(txn.log(), file, node) {
                self.unlink_waiter(&mut txn, file, node);
                self.maybe_drop_file(&mut txn, file);
            } else if same && kind == NODE_HOLD && self.on_holds(txn.log(), file, node) {
                self.unlink_hold(&mut txn, file, node);
                self.maybe_drop_file(&mut txn, file);
            }
            txn.done();
        }
        // A stale owner's end passed its deletes on, and the slot's count is
        // now a new owner's.
        if !stale {
            self.pass_deletes(caller, scratch, proc, proc_gen);
        }
        self.rec_reap(caller, proc, proc_gen);
    }

    fn waiter_gone(&self, log: u32, ctx: u32, ctx_gen: u32, proc: u32, proc_gen: u32) -> bool {
        if !self.ctx_valid(log, site::WAITER_GONE, ctx, ctx_gen) {
            return true;
        }
        let ctx_slot = self.ctx_s(ctx);
        ctx_slot.proc_.load(Relaxed) == proc && ctx_slot.proc_gen.load(Relaxed) == proc_gen
    }

    /// Notices deaths no call ran into (S1.6). One caller runs it per SWEEP_MS.
    #[inline]
    pub fn maybe_sweep(&self, caller: &Caller) {
        if self.daemon || !P::SWEEPS {
            return;
        }
        let now = self.platform.coarse_ms();
        let last = self.hdr().sweep_ms.load(Relaxed);
        if now < last + SWEEP_MS {
            return;
        }
        if self.hdr().sweep_ms.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
            return;
        }
        self.hdr().now_s.store(crate::sys::wall_s(), Relaxed);
        self.sweep(caller);
        if caller.proc_ != 0 {
            self.expire(caller);
        }
    }

    /// Ends the dead owners, the cleanup identity's holder included. A caller
    /// with no process slot ends no one, since it cannot lock.
    #[cold]
    pub fn sweep(&self, caller: &Caller) {
        let now = self.platform.coarse_ms();
        for proc in 1..=self.clean_slot() {
            if proc == caller.proc_ {
                continue;
            }
            let proc_slot = self.proc_slot(proc);
            let proc_gen = proc_slot.gen.load(Acquire);
            match proc_slot.state.load(Acquire) {
                // An attacher takes the liveness lock before its claim. So an
                // attaching slot whose lock is free has lost its attacher.
                PROC_ACTIVE | PROC_ATTACHING => {
                    if self.platform.proc_alive(self, proc) {
                        proc_slot.last_ok.store(now, Relaxed);
                    } else if caller.proc_ != 0 {
                        self.reap(caller, proc, proc_gen);
                    }
                }
                PROC_CLEANING
                    if caller.proc_ != 0
                        && !self
                            .cleaner_alive(proc_slot.cleaner.load(Relaxed), caller.identity) =>
                {
                    self.reap(caller, proc, proc_gen);
                }
                _ => {}
            }
        }
    }

    /// Ends owner (proc, proc_gen) of this process, whose last context detached
    /// with no context free for the clean-up. It returns once the owner has
    /// ended, because S1.5 has the last tnl_detach() return after that. The
    /// caller has unregistered the owner, so it is dead to everyone. It ends as
    /// a dead owner does, under the cleanup identity or by the live process
    /// already ending it. `opens` is as for reap_owner_with. In a daemon's
    /// region the sweeps end it. On a platform without sweeps, the platform
    /// ends it (R4.3).
    pub fn end_detached(&self, proc: u32, proc_gen: u32, opens: Option<&[u64]>) {
        if self.daemon || !P::SWEEPS {
            return;
        }
        let pid = unsafe { libc::getpid() };
        // From here, proc is not this process's owner (owner_alive,
        // reap_owner_with).
        let _ = self.identity.compare_exchange(proc, 0, Relaxed, Relaxed);
        loop {
            let proc_slot = self.proc_slot(proc);
            if proc_slot.gen.load(Acquire) != proc_gen || proc_slot.state.load(Acquire) == PROC_FREE
            {
                return;
            }
            match self.clean_claim(pid) {
                Claim::Got(caller) => {
                    self.reap_owner_with(&caller, proc, proc_gen, true, opens);
                    self.clean_release(&caller);
                }
                // A live process holds it, and ends this owner along the way.
                Claim::Busy => std::thread::sleep(std::time::Duration::from_millis(1)),
                // The identity is not available here, so a sweep ends the
                // owner.
                Claim::No => return,
            }
        }
    }

    /// Ends the caller's own owner at its last detach.
    pub fn proc_end(&self, caller: &Caller, opens: Option<&[u64]>) {
        self.reap_owner_with(caller, caller.proc_, caller.proc_gen, true, opens);
        if !self.daemon {
            self.platform.proc_unregister(self, caller.proc_);
        }
    }
}
