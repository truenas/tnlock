// SPDX-License-Identifier: LGPL-3.0-or-later
//! The engine takes the clock, liveness, doorbells and the change hook from
//! its platform (docs/ARCHITECTURE.ENGINE.md). The library uses the
//! zero-sized `Native`, whose hooks compile away.

use crate::engine::Engine;
use crate::layout::LIVE_BASE;
use std::sync::atomic::{fence, Ordering::Acquire};

pub trait Platform: Sized + Send + Sync + 'static {
    /// The clock for timeouts, expiry and owner end times (R3).
    fn now_ms(&self) -> u64;
    /// A cheap clock for the liveness cache and the sweep (R3).
    fn coarse_ms(&self) -> u64;

    /// Is the process in `slot` alive (R4)?
    fn proc_alive(&self, engine: &Engine<Self>, slot: u32) -> bool;
    /// Marks the caller alive in `slot`. It returns false if another process
    /// holds the slot.
    fn proc_register(&self, engine: &Engine<Self>, slot: u32) -> bool;
    fn proc_unregister(&self, engine: &Engine<Self>, slot: u32);
    /// It is false on a platform that runs no sweeps and ends no owner
    /// itself (R4.3).
    const SWEEPS: bool = true;

    /// Wakes context (ctx, ctx_gen) after events reached its queue (R5), and
    /// returns false if it could not.
    fn ring(&self, engine: &Engine<Self>, ctx: u32, ctx_gen: u32) -> bool;
    /// Context (ctx, ctx_gen) ended. No one rings its doorbell from now on.
    fn unbell(&self, _engine: &Engine<Self>, _ctx: u32, _ctx_gen: u32) {}

    /// The change hook (R2) is called only when this is true.
    const HOOK: bool = false;
    fn hook_begin(&self, _engine: &Engine<Self>, _stripe: u32) {}
    /// An undo entry (engine.rs ENTRY_*). With `tag` 1, `word` bytes at offset
    /// `place` are about to change. Tags 2 (alloc), 3 (free) and 4 (event) have
    /// the table in `word` and slot << 32 | gen in `place`. Tag 0x100
    /// (ENTRY_NEXT_BLOCK) has TABLE_LOG_BLOCK in `word`, and `place` names the
    /// log block the next entries go in.
    fn hook_entry(&self, _engine: &Engine<Self>, _tag: u32, _word: u32, _place: u64) {}
    /// The transaction committed. Returns its sequence number (R6).
    fn hook_commit(&self, _engine: &Engine<Self>) -> u64 {
        0
    }
    fn hook_abort(&self, _engine: &Engine<Self>) {}

    /// Owner `proc`'s end has passed on the deletes it found, and its count
    /// of them goes to 0 next (deletes.rs `pass_deletes`). Tests pass the
    /// owner a delete here, which must not stay with it.
    fn deletes_passed(&self, _engine: &Engine<Self>, _proc: u32) {}
}

/// The library's platform. It uses the system clock, record locks for
/// liveness, and an eventfd per context as its doorbell (bell.rs). It has
/// no change hook.
#[derive(Clone, Copy, Debug, Default)]
pub struct Native;

impl Platform for Native {
    #[inline]
    fn now_ms(&self) -> u64 {
        crate::sys::now_ms()
    }
    #[inline]
    fn coarse_ms(&self) -> u64 {
        crate::sys::coarse_ms()
    }
    #[inline]
    fn proc_alive(&self, engine: &Engine<Self>, slot: u32) -> bool {
        let alive = crate::sys::byte_locked(engine.region.fd, LIVE_BASE + slot as u64);
        if !alive {
            // A dead process releases nothing, and F_GETLK may see its lock
            // gone without taking the kernel's lock. So this fence is what
            // orders its stores before the caller reads what it left.
            fence(Acquire);
        }
        alive
    }
    #[inline]
    fn proc_register(&self, engine: &Engine<Self>, slot: u32) -> bool {
        let got = crate::sys::byte_lock(engine.region.fd, LIVE_BASE + slot as u64);
        if got {
            // The slot's last holder, if any, is dead. As in proc_alive, the
            // fence orders its stores before what the caller reads.
            fence(Acquire);
        }
        got
    }
    #[inline]
    fn proc_unregister(&self, engine: &Engine<Self>, slot: u32) {
        crate::sys::byte_unlock(engine.region.fd, LIVE_BASE + slot as u64)
    }
    #[inline]
    fn ring(&self, engine: &Engine<Self>, ctx: u32, ctx_gen: u32) -> bool {
        crate::bell::ring(engine, ctx, ctx_gen)
    }
    fn unbell(&self, engine: &Engine<Self>, ctx: u32, _ctx_gen: u32) {
        crate::bell::unpublish(&engine.ctx_s(ctx).local.bell)
    }
}
