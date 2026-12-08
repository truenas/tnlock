// SPDX-License-Identifier: LGPL-3.0-or-later
//! Busy file stripes use flat combining. A caller posts its request in its
//! context's mailbox and names the context in a slot of the stripe
//! (`pending`). The lock holder runs the posted requests, with the data
//! already in its cache. Each request is its own transaction, mailbox
//! state included. So a dead combiner leaves each one done or not done.

use crate::engine::{Caller, Engine, Scratch, RUN_BY_POSTER};
use crate::layout::*;
use crate::lock::{yield_and_time, Liveness, YIELD_CHECK_SPINS};
use crate::mbox::execute;
use crate::platform::Platform;
use crate::refusals::site;
use crate::sys::{cpu_relax, futex_wait, futex_wake};
use std::sync::atomic::{AtomicU32, Ordering::*};

fn post_spin() -> u32 {
    static CACHED: AtomicU32 = AtomicU32::new(u32::MAX);
    let cached = CACHED.load(Relaxed);
    if cached != u32::MAX {
        return cached;
    }
    let spins =
        std::env::var("TNL_POST_SPIN").ok().and_then(|x| x.parse().ok()).unwrap_or(POST_SPIN);
    CACHED.store(spins, Relaxed);
    spins
}
/// Spins a poster waits for a combiner to serve it, unless TNL_POST_SPIN
/// says.
const POST_SPIN: u32 = 4000;
/// Most requests a combiner serves in one pass before it unlocks.
const SERVE_MAX: u32 = 256;
/// Spins a combiner waits for more requests before it unlocks.
const SERVE_IDLE: u32 = 200;
/// How many 1 ms naps a poster takes before it locks the slow way. The slow
/// way also takes over from a dead holder.
const POST_NAPS: u32 = 60;

pub type Own<'a> = &'a mut dyn FnMut(&Caller, &mut Scratch) -> i32;
/// Reads the status of a request that a combiner served, and its results in
/// the mailbox's body.
pub type Decode<'a> = &'a mut dyn FnMut(i32, &Payload);

/// Asks for the four cache lines at `ptr`.
///
/// # Safety
///
/// Any address will do, since a prefetch never faults. The function is
/// unsafe only because the intrinsic is.
#[inline(always)]
pub unsafe fn prefetch(ptr: *const u8) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        use std::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
        // x86 caches 64-byte lines.
        const CACHE_LINE: usize = 64;
        _mm_prefetch::<_MM_HINT_T0>(ptr as *const i8);
        _mm_prefetch::<_MM_HINT_T0>(ptr.wrapping_add(CACHE_LINE) as *const i8);
        _mm_prefetch::<_MM_HINT_T0>(ptr.wrapping_add(2 * CACHE_LINE) as *const i8);
        _mm_prefetch::<_MM_HINT_T0>(ptr.wrapping_add(3 * CACHE_LINE) as *const i8);
    }
    // Other targets do without, since stable Rust has no portable prefetch.
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ptr;
}

impl<P: Platform> Engine<P> {
    /// Runs one request on file stripe `stripe`, here by `own` or by a combiner
    /// through `encode` and `decode`. Only the check for a free stripe is
    /// inline. A large function costs its saved registers on every call, though
    /// the plain path needs none of them.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub fn combine(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        stripe: u32,
        opcode: u32,
        own: Own,
        encode: &dyn Fn(&mut Payload),
        decode: Decode,
    ) -> i32 {
        let stripe_ref = self.stripe(stripe);
        // With no holder and no posts, take the plain path. It locks the
        // stripe itself.
        if stripe_ref.lock.holder() == 0 && stripe_ref.pending_mask.load(Relaxed) == 0 {
            return own(caller, scratch);
        }
        self.post(caller, scratch, stripe, opcode, own, encode, decode)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn post(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        stripe: u32,
        opcode: u32,
        own: Own,
        encode: &dyn Fn(&mut Payload),
        decode: Decode,
    ) -> i32 {
        let stripe_ref = self.stripe(stripe);
        // While posted, the body is the combiner's, and the poster reads it
        // again only once its post is done. The encoder borrows the body
        // alone, because the combiner of the last request may still be
        // reading `waiting`.
        let mailbox = self.mbox(caller.ctx);
        unsafe {
            encode(&mut *(*mailbox).body.get());
            (*mailbox).opcode.store(opcode, Relaxed);
            (*mailbox).stripe.store(stripe, Relaxed);
        }
        let (state, waiting) = unsafe { (&(*mailbox).state, &(*mailbox).waiting) };
        state.store(MBOX_POSTED, Release);
        let entry = ((caller.ctx_gen as u64) << 32) | caller.ctx as u64;
        let mut slot = usize::MAX;
        let start = caller.ctx as usize % PENDING_SLOTS;
        for i in 0..PENDING_SLOTS {
            let index = (start + i) % PENDING_SLOTS;
            if stripe_ref.pending[index].load(Relaxed) == 0
                && stripe_ref.pending[index].compare_exchange(0, entry, AcqRel, Relaxed).is_ok()
            {
                slot = index;
                break;
            }
        }
        if slot == usize::MAX {
            // Every slot is taken. Wait for the lock like a plain locker.
            state.store(MBOX_IDLE, Relaxed);
            let dead = stripe_ref.lock.lock(caller.identity, self);
            if dead != 0 {
                self.recover(caller.log, stripe, dead, caller.identity, caller.shard);
            }
            return self.session(caller, scratch, stripe, own);
        }
        stripe_ref.pending_mask.fetch_or(1u64 << slot, Release);
        let mut spins = 0u32;
        let mut naps = 0u32;
        let mut asked_ms = None;
        let limit = post_spin();
        loop {
            if state.load(Acquire) == MBOX_DONE {
                state.store(MBOX_IDLE, Relaxed);
                let status = unsafe { (*mailbox).result.load(Relaxed) };
                decode(status, unsafe { &*(*mailbox).body.get() });
                return self.again(caller, scratch, status, own);
            }
            if stripe_ref.lock.holder() == 0 && stripe_ref.lock.try_lock(caller.identity) {
                return self.after_post(caller, scratch, stripe, slot, own, decode);
            }
            if spins < limit {
                spins += 1;
                if spins.is_multiple_of(YIELD_CHECK_SPINS) && spins > crate::lock::yield_after() {
                    if self.poster_yield(stripe, caller, state, &mut asked_ms) {
                        return self.after_post(caller, scratch, stripe, slot, own, decode);
                    }
                } else {
                    cpu_relax();
                }
                continue;
            }
            // These SeqCst accesses pair with run_posted's, as in Dekker's
            // algorithm. Either this poster sees MBOX_DONE, or run_posted sees
            // `waiting` and wakes it.
            waiting.store(1, SeqCst);
            if state.load(SeqCst) == MBOX_POSTED {
                futex_wait(state, MBOX_POSTED, 1);
            }
            waiting.store(0, Relaxed);
            naps += 1;
            // A combiner that died never serves this post. So a post that is
            // still not done after its nap takes over the stripe of a dead
            // holder (S1.6). A served post skips the check, which can cost a
            // system call.
            if state.load(Acquire) != MBOX_DONE && self.take_from_dead(stripe, caller) {
                return self.after_post(caller, scratch, stripe, slot, own, decode);
            }
            if naps > POST_NAPS {
                let dead = stripe_ref.lock.lock(caller.identity, self);
                if dead != 0 {
                    self.recover(caller.log, stripe, dead, caller.identity, caller.shard);
                }
                return self.after_post(caller, scratch, stripe, slot, own, decode);
            }
            spins = limit / 2;
        }
    }

    /// The poster yields the CPU. As a lock's waiter does, it asks about the
    /// stripe's holder once ASK_MS have passed (lock.rs), since a dead
    /// combiner never serves the post. It returns true if it took the
    /// stripe over. It stays out of line, so that the poster's wait loop
    /// stays small.
    #[cold]
    #[inline(never)]
    fn poster_yield(
        &self,
        stripe: u32,
        caller: &Caller,
        state: &AtomicU32,
        asked_ms: &mut Option<u64>,
    ) -> bool {
        yield_and_time(self, asked_ms)
            && state.load(Acquire) != MBOX_DONE
            && self.take_from_dead(stripe, caller)
    }

    /// Takes stripe `stripe` over from a holder that died, and repairs it.
    /// Returns false if the holder lives or another caller took it first.
    /// It stays out of line, so that the poster's wait loop stays small.
    #[cold]
    #[inline(never)]
    fn take_from_dead(&self, stripe: u32, caller: &Caller) -> bool {
        let lock = &self.stripe(stripe).lock;
        let holder = lock.holder();
        if holder != 0 && !self.holder_alive(holder) && lock.steal(holder, caller.identity) {
            self.recover(caller.log, stripe, holder, caller.identity, caller.shard);
            return true;
        }
        false
    }

    /// The poster holds the lock. Its request is done, or was committed by
    /// a combiner that died, or is still to run here.
    fn after_post(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        stripe: u32,
        slot: usize,
        own: Own,
        decode: Decode,
    ) -> i32 {
        let stripe_ref = self.stripe(stripe);
        let entry = ((caller.ctx_gen as u64) << 32) | caller.ctx as u64;
        let _ = stripe_ref.pending[slot].compare_exchange(entry, 0, AcqRel, Relaxed);
        let mailbox = self.mbox(caller.ctx);
        let state_word = unsafe { &(*mailbox).state };
        let state = state_word.load(Acquire);
        if state == MBOX_DONE || state == MBOX_DONE_PENDING {
            state_word.store(MBOX_IDLE, Relaxed);
            let status = unsafe { (*mailbox).result.load(Relaxed) };
            decode(status, unsafe { &*(*mailbox).body.get() });
            self.hold(stripe, caller);
            self.serve(caller, scratch, stripe);
            self.release(caller, scratch, stripe);
            return self.again(caller, scratch, status, own);
        }
        state_word.store(MBOX_IDLE, Relaxed);
        self.session(caller, scratch, stripe, own)
    }

    fn session(&self, caller: &Caller, scratch: &mut Scratch, stripe: u32, own: Own) -> i32 {
        self.hold(stripe, caller);
        let status = own(caller, scratch);
        self.held_commit(stripe, caller);
        self.flush_held(caller, scratch);
        self.serve(caller, scratch, stripe);
        self.release(caller, scratch, stripe);
        self.again(caller, scratch, status, own)
    }

    /// A RUN_BY_POSTER request runs again here, with no stripe held.
    #[inline]
    fn again(&self, caller: &Caller, scratch: &mut Scratch, status: i32, own: Own) -> i32 {
        if status == RUN_BY_POSTER {
            own(caller, scratch)
        } else {
            status
        }
    }

    /// Unlocks and drains again, so a late post never waits for a next locker.
    fn release(&self, caller: &Caller, scratch: &mut Scratch, stripe: u32) {
        let stripe_ref = self.stripe(stripe);
        self.unhold(caller);
        stripe_ref.lock.unlock();
        while stripe_ref.pending_mask.load(Acquire) != 0
            && stripe_ref.lock.try_lock(caller.identity)
        {
            self.hold(stripe, caller);
            self.serve(caller, scratch, stripe);
            self.unhold(caller);
            stripe_ref.lock.unlock();
        }
    }

    fn serve(&self, caller: &Caller, scratch: &mut Scratch, stripe: u32) {
        self.serve_for(caller, scratch, stripe, SERVE_IDLE);
    }

    fn serve_for(&self, caller: &Caller, scratch: &mut Scratch, stripe: u32, idle_max: u32) {
        let stripe_ref = self.stripe(stripe);
        let mut idle = 0u32;
        let mut served = 0u32;
        while served < SERVE_MAX {
            if stripe_ref.pending_mask.load(Relaxed) == 0 {
                // Stay the combiner a little while, in case more requests come.
                if served == 0 || idle >= idle_max {
                    return;
                }
                idle += 1;
                cpu_relax();
                continue;
            }
            idle = 0;
            let mut bits = stripe_ref.pending_mask.swap(0, AcqRel);
            // Take the whole batch first, to fetch the mailboxes in parallel.
            let mut batch = [0u64; PENDING_SLOTS];
            let mut count = 0;
            while bits != 0 {
                let index = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let entry = stripe_ref.pending[index].swap(0, AcqRel);
                if entry != 0 && self.link_ok(caller.log, site::SERVE, TABLE_CTX, entry as u32) {
                    batch[count] = entry;
                    count += 1;
                    unsafe { prefetch(self.mbox(entry as u32) as *const u8) };
                }
            }
            for &entry in &batch[..count] {
                self.run_posted(caller, scratch, stripe, entry as u32, (entry >> 32) as u32);
                served += 1;
            }
        }
    }

    fn run_posted(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        stripe: u32,
        ctx: u32,
        ctx_gen: u32,
    ) {
        if !self.ctx_valid(caller.log, site::SERVE, ctx, ctx_gen) || ctx == caller.ctx {
            return;
        }
        let ctx_slot = self.ctx_ptr(ctx);
        let mailbox = self.mbox(ctx);
        let (state, waiting) = unsafe { (&(*mailbox).state, &(*mailbox).waiting) };
        if state.load(Acquire) != MBOX_POSTED
            || unsafe { (*mailbox).stripe.load(Relaxed) } != stripe
        {
            return;
        }
        let (owner, owner_gen) = unsafe { (&(*ctx_slot).proc_, &(*ctx_slot).proc_gen) };
        let poster = Caller {
            proc_: owner.load(Relaxed),
            proc_gen: owner_gen.load(Relaxed),
            ctx,
            ctx_gen,
            shard: caller.shard,
            identity: caller.identity,
            log: caller.log,
        };
        if poster.proc_ == 0 {
            // The poster's owner has ended (ctx_end cleared it). State made
            // for owner 0 would never end, so the request does not run.
            return;
        }
        // The mailbox is posted, and this thread holds its stripe.
        unsafe { execute(self, &poster, scratch, mailbox) };
        if !self.ctx_valid(caller.log, site::SERVE, ctx, ctx_gen) {
            // The poster died meanwhile. Its owner's end cleans this up.
            self.held_commit(stripe, caller);
            self.flush_held(caller, scratch);
            return;
        }
        // DONE_PENDING rolls back with the request. Posters wait for DONE.
        self.held_touch(stripe, caller, state);
        state.store(MBOX_DONE_PENDING, Relaxed);
        self.held_commit(stripe, caller);
        self.flush_held(caller, scratch);
        state.store(MBOX_DONE, SeqCst);
        if waiting.load(SeqCst) != 0 {
            futex_wake(state, 1);
        }
    }
}
