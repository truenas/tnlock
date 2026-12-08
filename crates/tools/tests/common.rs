// SPDX-License-Identifier: LGPL-3.0-or-later
//! Helpers shared by the tools tests.
#![allow(dead_code)]

use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::process::ChildStdout;
use std::time::{Duration, Instant};

/// How long a test waits for a process it started to say it is ready.
pub const READY_LIMIT: Duration = Duration::from_secs(60);

/// Reads `out`, the output of `what`, until `done` holds of what it said,
/// and gives that. It fails the test if `what` ends or says nothing more
/// within READY_LIMIT. The pipe stays open, since a peer that wrote to a
/// closed pipe would die of SIGPIPE.
pub fn read_until(mut out: ChildStdout, what: &str, done: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + READY_LIMIT;
    let mut said = Vec::new();
    while !done(&String::from_utf8_lossy(&said)) {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut poll_fd = libc::pollfd { fd: out.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let polled = unsafe { libc::poll(&mut poll_fd, 1, left.as_millis() as i32) };
        if polled < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        let text = String::from_utf8_lossy(&said);
        assert_eq!(polled, 1, "{} said nothing more in {:?}: {:?}", what, READY_LIMIT, text);
        let mut buf = [0u8; 4096];
        let len = out.read(&mut buf).unwrap();
        assert!(len > 0, "{} ended: {:?}", what, text);
        said.extend_from_slice(&buf[..len]);
    }
    std::mem::forget(out);
    String::from_utf8_lossy(&said).into_owned()
}

/// Whether READY=1 comes to `notify` within `wait`.
pub fn ready(notify: &UnixDatagram, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        notify.set_read_timeout(Some(left)).unwrap();
        let Ok(len) = notify.recv(&mut buf) else {
            return false;
        };
        if String::from_utf8_lossy(&buf[..len]).lines().any(|l| l == "READY=1") {
            return true;
        }
    }
}
