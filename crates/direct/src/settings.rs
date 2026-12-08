// SPDX-License-Identifier: LGPL-3.0-or-later
//! The rules by which tnlock reads its config file (S10.8). The library
//! (config.rs) and tnlockd, which builds this file in, share them.

use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::Path;
use truenas_ros::configfile::ConfigFile;
use truenas_ros::sync_fs::{safe_open, Mode, OFlag};
use truenas_ros::{Errno, Error, AT_FDCWD};

/// The file that is read, unless a test names another.
pub const CONFIG_PATH: &str = "/etc/tnlock.conf";
pub const SECTION: &str = "tnlock";

/// What the file at `path` says of the yes-or-no setting `key` in
/// [tnlock], or None when it says nothing and the default stands. A
/// missing file says nothing. A file that is not root's own, that its
/// group or others may write, or that cannot be read or parsed, is ignored
/// with a warning, and so is a value that is no boolean.
pub fn setting(path: &Path, key: &str) -> Option<bool> {
    let ignored = |why: &str| {
        tnl_core::sys::warn(format_args!("tnlock: {} is ignored: {}", path.display(), why));
        None
    };
    // A link anywhere in the path refuses the open. O_NONBLOCK keeps the
    // open of a FIFO from waiting for a writer.
    let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOCTTY | OFlag::O_NONBLOCK;
    let mut file = match safe_open(AT_FDCWD, path, flags, Mode::empty()) {
        Ok(file) => file,
        Err(Error::Errno(Errno::ENOENT)) => return None,
        Err(Error::SymlinkInPath { .. }) => return ignored("its path has a symbolic link"),
        Err(err) => return ignored(&format!("it cannot be opened: {}", err)),
    };
    // The checks are of the descriptor opened, so the file read is the
    // file checked.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0 {
        return ignored(&format!("fstat: {}", std::io::Error::last_os_error()));
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_uid != 0 {
        return ignored("it is not a regular file owned by root");
    }
    if stat.st_mode & 0o022 != 0 {
        return ignored("its group or others may write it");
    }
    let mut text = String::new();
    if let Err(err) = file.read_to_string(&mut text) {
        return ignored(&format!("it cannot be read: {}", err));
    }
    let mut config = ConfigFile::new();
    if let Err(err) = config.read_str(&text) {
        // The parser names text it was handed "<string>".
        return ignored(&err.to_string().replace("<string>:", "line "));
    }
    if !config.has_section(SECTION) {
        return None;
    }
    match config.get_bool(SECTION, key) {
        Ok(on) => on,
        Err(err) => ignored(&format!("{} in [{}]: {}", key, SECTION, err)),
    }
}
