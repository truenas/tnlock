// SPDX-License-Identifier: LGPL-3.0-or-later
//! A lock in shared memory that spins, then sleeps on a futex. The word
//! holds the holder's identity, which is its process slot, with a
//! generation for the cleanup identity (procs.rs `lock_id`). So a waiter
//! can take the lock over from a dead holder.

use crate::sys::{cpu_relax, futex_wait, futex_wake};
use std::sync::atomic::{AtomicU32, Ordering::*};

#[repr(C)]
pub struct RLock {
    pub word: AtomicU32,
    pub sleepers: AtomicU32,
}

pub trait Liveness {
    /// Returns false when the holder `id` is known to be dead.
    fn holder_alive(&self, id: u32) -> bool;
    /// The platform's coarse clock, in ms (Platform::coarse_ms).
    fn coarse_ms(&self) -> u64;
}

/// Spins before a waiter starts to yield the CPU, unless TNL_YIELD says.
const YIELD_AFTER: u32 = 256;
/// A spinner checks whether to yield once in this many spins.
pub const YIELD_CHECK_SPINS: u32 = 64;
/// Spins before a waiter sleeps, unless TNL_SPIN says, for experiments.
const SPIN_MAX: u32 = 4000;
/// The most pauses a waiter takes after another took the lock first.
const BACKOFF_MAX: u32 = 256;

pub fn yield_after() -> u32 {
    static CACHED: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        std::env::var("TNL_YIELD").ok().and_then(|x| x.parse().ok()).unwrap_or(YIELD_AFTER)
    })
}

pub fn spin_max() -> u32 {
    static CACHED: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        std::env::var("TNL_SPIN").ok().and_then(|x| x.parse().ok()).unwrap_or(SPIN_MAX)
    })
}

/// The longest a waiter sleeps before it checks that the holder lives (S1.6).
const WAIT_MS: i64 = 50;
/// A spinning waiter asks whether the holder lives once this many ms have
/// passed on the coarse clock, whatever its count of spins. Spins that
/// yield have no time bound when threads outnumber CPUs, and S1.6 lets a
/// dead owner hold up an operation for a second at most. A live holder
/// keeps a lock for microseconds, so the question, a system call, is rare
/// at 5 ms, which is still well inside that second.
pub const ASK_MS: u64 = 5;

/// Yields the CPU, and says whether ASK_MS have passed on the coarse clock
/// since `asked_ms`, which then moves on. The first call starts the clock.
/// Its callers stay out of line, so that a spin loop stays small.
#[inline]
pub fn yield_and_time<L: Liveness + ?Sized>(live: &L, asked_ms: &mut Option<u64>) -> bool {
    unsafe { libc::sched_yield() };
    let now = live.coarse_ms();
    let due = asked_ms.is_some_and(|asked| now.saturating_sub(asked) >= ASK_MS);
    if due || asked_ms.is_none() {
        *asked_ms = Some(now);
    }
    due
}

impl RLock {
    /// Returns the identity of the dead holder that the lock was taken over
    /// from, or 0. The caller then repairs what the lock guards, from what
    /// that holder left.
    #[inline]
    pub fn lock<L: Liveness + ?Sized>(&self, identity: u32, live: &L) -> u32 {
        if self.word.compare_exchange(0, identity, Acquire, Relaxed).is_ok() {
            return 0;
        }
        self.lock_slow(identity, live)
    }

    #[inline]
    pub fn try_lock(&self, identity: u32) -> bool {
        self.word.load(Relaxed) == 0
            && self.word.compare_exchange(0, identity, Acquire, Relaxed).is_ok()
    }

    #[cold]
    fn lock_slow<L: Liveness + ?Sized>(&self, identity: u32, live: &L) -> u32 {
        let mut spins = 0u32;
        let mut backoff = 2u32;
        let spin_limit = spin_max();
        let mut asked_ms = None;
        loop {
            let seen = self.word.load(Relaxed);
            if seen == 0 {
                if self.word.compare_exchange_weak(0, identity, Acquire, Relaxed).is_ok() {
                    return 0;
                }
                // Another waiter took it first. Back off.
                for _ in 0..backoff {
                    cpu_relax();
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
                spins += backoff;
                continue;
            }
            if spins < spin_limit {
                spins += 1;
                if spins.is_multiple_of(YIELD_CHECK_SPINS) && spins > yield_after() {
                    // The holder may be waiting for this CPU.
                    if self.yield_and_ask(seen, identity, live, &mut asked_ms) {
                        return seen;
                    }
                } else {
                    cpu_relax();
                }
                continue;
            }
            self.sleepers.fetch_add(1, SeqCst);
            let woke = futex_wait(&self.word, seen, WAIT_MS);
            self.sleepers.fetch_sub(1, SeqCst);
            if !woke && self.take_over(seen, identity, live) {
                return seen;
            }
            spins = spin_limit / 2;
        }
    }

    /// Yields the CPU, and takes the lock over from holder `seen` if ASK_MS
    /// have passed since the waiter last asked and `seen` is dead. It stays
    /// out of line, so that the spin loop stays small.
    #[cold]
    #[inline(never)]
    fn yield_and_ask<L: Liveness + ?Sized>(
        &self,
        seen: u32,
        identity: u32,
        live: &L,
        asked_ms: &mut Option<u64>,
    ) -> bool {
        yield_and_time(live, asked_ms) && self.take_over(seen, identity, live)
    }

    /// Takes the lock over from holder `seen` if `seen` still holds it and
    /// is dead.
    #[inline]
    fn take_over<L: Liveness + ?Sized>(&self, seen: u32, identity: u32, live: &L) -> bool {
        let holder = self.word.load(Acquire);
        holder == seen
            && !live.holder_alive(holder)
            && self.word.compare_exchange(holder, identity, Acquire, Relaxed).is_ok()
    }

    #[inline]
    pub fn unlock(&self) {
        // The swap is SeqCst, like the `sleepers` count, so a waiter that
        // counted itself either sees the 0 or gets the wake.
        self.word.swap(0, SeqCst);
        if self.sleepers.load(SeqCst) != 0 {
            futex_wake(&self.word, 1);
        }
    }

    /// Takes the lock from `dead` if it still holds it.
    pub fn steal(&self, dead: u32, identity: u32) -> bool {
        self.word.compare_exchange(dead, identity, Acquire, Relaxed).is_ok()
    }

    pub fn holder(&self) -> u32 {
        self.word.load(Relaxed)
    }
}
