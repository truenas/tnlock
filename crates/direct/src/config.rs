// SPDX-License-Identifier: LGPL-3.0-or-later
//! The library's config file (S10.8). A process reads it once, at its
//! first attach, before it maps a region. Its one setting can turn off
//! write protection of the region, which is on by default.

use super::settings::{setting, CONFIG_PATH};
use std::ffi::{c_char, c_int, CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::*};
use std::sync::Mutex;
use tnl_core::sys;

const WRITE_PROTECT: &str = "write_protect";

/// The file that tnl_config_file named.
static TEST_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
/// Set once the process has read its config. It is stored after the key,
/// so a thread that sees it set sees the key too.
static READ: AtomicBool = AtomicBool::new(false);

/// Reads the config once per process, before the first attach maps a
/// region. PROCS keeps a fork out of the read, as it does for an attach, so
/// no child starts with the read half done.
pub fn read_config() {
    if READ.load(Acquire) {
        return;
    }
    let _procs = super::PROCS.lock().unwrap();
    if READ.load(Relaxed) {
        return;
    }
    let path = TEST_PATH.lock().unwrap().take().unwrap_or_else(|| PathBuf::from(CONFIG_PATH));
    let protect = setting(&path, WRITE_PROTECT);
    if protect != Some(false) {
        let asked = protect == Some(true);
        // Where protection is only the default, a process that cannot have
        // it says nothing, or every process without keys would warn.
        if let Err(why) = tnl_core::protect::enable(asked) {
            if asked {
                sys::warn(format_args!(
                    "tnlock: {} asks for write protection, but {}; the region is not protected",
                    path.display(),
                    why
                ));
            }
        }
    }
    READ.store(true, Release);
}

/// tnl_config_file (tnlock_private.h) names the file to read in place of
/// /etc/tnlock.conf, for tests.
#[no_mangle]
pub unsafe extern "C" fn tnl_config_file(path: *const c_char) -> c_int {
    if path.is_null() {
        return -libc::EINVAL;
    }
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    if !bytes.starts_with(b"/") {
        return -libc::EINVAL;
    }
    let _procs = super::PROCS.lock().unwrap();
    if READ.load(Relaxed) {
        return -libc::EBUSY;
    }
    *TEST_PATH.lock().unwrap() = Some(PathBuf::from(OsStr::from_bytes(bytes)));
    0
}
