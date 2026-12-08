// SPDX-License-Identifier: LGPL-3.0-or-later
//! A process ends the state that an earlier owner of its own process slot
//! left behind.

mod common;
use common::*;
use std::sync::atomic::Ordering::*;
use tnl_core::abi::*;
use tnl_core::layout::*;

/// An owner whose cleanup failed leaves its open and lock behind while its
/// slot is freed and its generation moves on. `end_state` in procs.rs logs
/// such a failure. When the next process takes that slot, the stale lock
/// belongs to an earlier generation of the caller's own slot. Its owner is
/// dead, and the caller must end the lock as it would any other dead
/// owner's instead of waiting for ever.
#[test]
fn a_lock_of_an_earlier_owner_of_my_slot_is_reaped() {
    let region = env("stale-self");
    let engine = &region.engine;
    let mut old_owner = who(engine);
    let old_handle =
        open(engine, &mut old_owner, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut old_owner, &lk(old_handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    // A failed cleanup frees the slot with the open and lock still there.
    let proc = old_owner.caller.proc_;
    let proc_slot = engine.proc_slot(proc);
    proc_slot.gen.fetch_add(1, AcqRel);
    proc_slot.state.store(PROC_FREE, Release);
    let mut new_owner = who(engine);
    assert_eq!(new_owner.caller.proc_, proc, "the next process did not take the slot");
    let new_handle =
        open(engine, &mut new_owner, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut new_owner, &lk(new_handle, 2, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(io(engine, &mut new_owner, new_handle, 2, 0, 10, true), TNL_OK);
    engine.check().unwrap();
}
