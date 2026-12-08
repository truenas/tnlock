// SPDX-License-Identifier: LGPL-3.0-or-later
//! The code of tnlockd and tnlockctl, which look after a tnlock region and
//! answer queries about it (docs/ARCHITECTURE.DAEMON.md).

pub mod api;
pub mod datasets;
pub mod direct;
pub mod handouts;
pub mod json;
pub mod maps;
pub mod memfd;
pub mod ops;
pub mod scrub;
pub mod sd;
/// The library's rules for reading /etc/tnlock.conf, built in from its
/// source, so that tnlockd reads the file as the library does.
#[path = "../../direct/src/settings.rs"]
pub mod settings;
pub mod watch;

/// tnlockd's exit status after tnlockctl shutdown ends its region. The unit
/// does not restart it then (RestartPreventExitStatus, dist/).
pub const EXIT_SHUTDOWN: i32 = 10;

/// The region's path when none is given, where tnlockd hands out its memfd
/// (dist/tnlock.service).
pub const DEFAULT_REGION: &str = "/run/tnlock/region";

/// Prints `message` after the name the program was run by, as err(3) does,
/// and exits with status 1.
pub fn die(message: &str) -> ! {
    let run_as = std::env::args_os().next().unwrap_or_default();
    let name = std::path::Path::new(&run_as).file_name().unwrap_or_default().to_string_lossy();
    eprintln!("{}: {}", name, message);
    std::process::exit(1)
}

/// The daemon's socket, `tnlockd.sock` beside the region.
pub fn socket_of(region: impl AsRef<std::path::Path>) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let region = region.as_ref().as_os_str().as_bytes();
    let dir = match region.iter().rposition(|&byte| byte == b'/') {
        Some(0) => &b"/"[..],
        Some(slash) => &region[..slash],
        None => &b""[..],
    };
    std::path::Path::new(std::ffi::OsStr::from_bytes(dir)).join("tnlockd.sock")
}
