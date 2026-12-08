// SPDX-License-Identifier: LGPL-3.0-or-later
//! The direct library's C calls, built into the tools from the library's
//! source. The library itself stays a cdylib, since a Rust library beside
//! it would turn off its link-time optimization.

#![allow(dead_code, clippy::missing_safety_doc)]

const COMBINE: bool = true;
const NAME: &std::ffi::CStr = c"direct";

/// The tools read no config, so they never take a key and their windows
/// stay closed (S10.8).
fn read_config() {}

include!("../../direct/src/imp.rs");
include!("../../direct/src/list.rs");

/// The engine and the caller of context `ctx`, for tnlockd's scrub, which
/// runs in tnlockd's thread between its calls. The library has no such
/// call.
///
/// # Safety
/// `ctx` is a live context of this process from `tnl_attach` or
/// `attach_fd`, and outlives the references.
pub unsafe fn engine_of<'a>(ctx: *mut c_void) -> Option<(&'a Engine, Caller)> {
    if ctx.is_null() {
        return None;
    }
    let context = unsafe { &*(ctx as *const Ctx) };
    if context.fork_gen != FORK_GEN.load(Relaxed) {
        return None;
    }
    Some((unsafe { &*context.engine }, context.caller))
}
