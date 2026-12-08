// SPDX-License-Identifier: LGPL-3.0-or-later
//! The tnlock engine behind the direct library. Its state lives in a
//! region of shared memory and changes under stripe locks, with undo logs.

pub use tnl_abi as abi;
pub mod alloc;
pub mod backend;
pub mod bell;
pub mod below;
pub mod brl;
pub mod chains;
pub mod check;
pub mod combine;
pub mod creates;
pub mod deletes;
pub mod dirs;
pub mod engine;
pub mod events;
pub mod file_checks;
pub mod files;
pub mod findings;
pub mod fixed;
pub mod grants;
pub mod handout;
pub mod hash;
pub mod holds;
pub mod layout;
pub mod list;
pub mod lock;
pub mod mbox;
pub mod moves;
pub mod names;
pub mod opens;
pub mod platform;
pub mod procs;
pub mod protect;
pub mod records;
pub mod refusals;
pub mod req;
pub mod revoke;
pub mod scrub;
pub mod stats;
pub mod sys;
pub mod unread;

pub use engine::{Caller, Engine, Scratch};
pub use platform::{Native, Platform};
