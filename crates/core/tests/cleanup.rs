// SPDX-License-Identifier: LGPL-3.0-or-later
//! A test that dies of a signal leaves no region behind. No unwind guard
//! runs then, so the handler in common removes the process's directories.

mod common;
use common::*;

#[test]
fn a_fatal_signal_removes_the_test_regions() {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // The fault is expected, so it should leave no core file.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) };
        std::mem::forget(env("crash-demo"));
        unsafe { std::ptr::read_volatile(std::ptr::dangling::<u64>()) };
        unsafe { libc::_exit(0) };
    }
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSEGV,
        "status {:#x}",
        status
    );
    let dir = format!("/dev/shm/{}crash-demo-{}", PREFIX, pid);
    assert!(!std::path::Path::new(&dir).exists(), "{} is left", dir);
}
