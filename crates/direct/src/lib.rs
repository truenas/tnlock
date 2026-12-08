// SPDX-License-Identifier: LGPL-3.0-or-later
//! libtnl_direct runs each caller's operations in the caller's own
//! process. On a busy file stripe, the lock holder runs the others'
//! requests too (flat combining). The C calls are unsafe because they take
//! the caller's pointers. The headers in include/ and SPEC.md set the
//! contract for each.
#![allow(clippy::missing_safety_doc)]

const COMBINE: bool = true;
const NAME: &std::ffi::CStr = c"direct";

mod config;
mod settings;
use config::read_config;

include!("imp.rs");
include!("list.rs");
