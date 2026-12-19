// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check write protection with protection keys (S10.8). A
//! process that turns it on tags its regions with its key. A thread writes
//! them only inside a window and reads them at any time. Each test runs in
//! a forked child, since a key changes the whole process. The tests in
//! `needs_keys` need a CPU with protection keys. On a CPU without them they
//! say they skipped. tnlock protects regions only on x86_64
//! (crates/core/src/protect.rs). So on another CPU those tests are not
//! built. The test of a process without keys runs everywhere.

mod common;
use tnl_core::abi::Config;
use tnl_core::layout::{create_region, map_region, Region};
use tnl_core::protect::{bits, enable, inside, outside, taken, Window};

/// SIGSEGV's code for an access that the thread's rights for a key refuse
/// (Linux's asm-generic/siginfo.h), which the libc crate does not define.
const SEGV_PKUERR: i32 = 4;
/// What a child exits with when a write faulted with SEGV_PKUERR.
const KEY_FAULT: i32 = 42;
/// What it exits with for a fault of another kind.
const OTHER_FAULT: i32 = 43;
/// What it exits with when the CPU or the kernel has no protection keys.
const NO_KEYS: i32 = 77;

fn cfg() -> Config {
    common::config(1024, 16, 200)
}

extern "C" fn on_fault(_signal: i32, info: *mut libc::siginfo_t, _context: *mut libc::c_void) {
    let code = unsafe { (*info).si_code };
    unsafe { libc::_exit(if code == SEGV_PKUERR { KEY_FAULT } else { OTHER_FAULT }) };
}

/// Runs `body` in a forked child, and returns what it returns as the
/// child's exit status, or KEY_FAULT or OTHER_FAULT when it faulted.
fn in_child(body: impl FnOnce() -> i32) -> i32 {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction =
                on_fault as extern "C" fn(i32, *mut libc::siginfo_t, *mut libc::c_void) as usize;
            action.sa_flags = libc::SA_SIGINFO;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(libc::SIGSEGV, &action, std::ptr::null_mut());
            libc::_exit(body());
        }
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status), "the child died of signal {}", libc::WTERMSIG(status));
    libc::WEXITSTATUS(status)
}

/// A byte of the region's header, written back with what it holds.
fn touch(region: &Region) {
    let at = region.base;
    unsafe { std::ptr::write_volatile(at, std::ptr::read_volatile(at)) };
}

/// Inside a call, a thread's rights let it read and write the key's pages.
/// Outside, they let it read but not write them. Each leaves the bits of
/// the other keys as they were.
#[test]
fn rights_inside_and_outside_a_call() {
    for key in 1..16 {
        let (access_off, write_off) = bits(key);
        assert_eq!((access_off, write_off), (1 << (2 * key), 2 << (2 * key)));
        let mine = access_off | write_off;
        for rights in [0, 0x5555_5554, 0xaaaa_aaa8, u32::MAX] {
            assert_eq!(inside(rights, key) & mine, 0);
            assert_eq!(outside(rights, key) & mine, write_off);
            assert_eq!(inside(rights, key) & !mine, rights & !mine);
            assert_eq!(outside(rights, key) & !mine, rights & !mine);
        }
    }
}

/// A process that cannot have protection gets the reason and runs as
/// before. Its windows and its read check change no rights, which would
/// fault with SIGILL where the kernel has not turned keys on, and its
/// regions take writes outside a window. On a CPU with keys the child first
/// takes every free key, so that it can have none.
#[test]
fn protection_without_keys_says_why_and_changes_nothing() {
    let dir = common::test_dir("protect-none");
    let path = &dir.path;
    drop(create_region(path, &cfg(), false).expect("region"));
    let status = in_child(|| {
        while unsafe { libc::syscall(libc::SYS_pkey_alloc, 0, 0) } >= 0 {}
        match enable(true) {
            Ok(()) => i32::from(taken().is_none()),
            Err(why) if !why.contains("protection key") || taken().is_some() => 2,
            Err(_) => {
                let region = map_region(path).expect("map");
                drop(Window::open().suspend());
                tnl_core::protect::allow_reads();
                touch(&region);
                NO_KEYS
            }
        }
    });
    assert_eq!(status, NO_KEYS);
}

/// The tests that need protection keys. A hosted runner's CPU may have
/// none. So the checks on GitHub leave these out of the other checks and
/// run them on a CPU that QEMU emulates (.github/workflows/scripts/check.sh).
#[cfg(target_arch = "x86_64")]
mod needs_keys {
    use super::*;
    use std::io::Write;

    /// Says on stderr that the calling test skipped, and why. libtest captures
    /// what eprintln! prints for a test that passes, but not a write to the
    /// stderr handle.
    /// With TNL_TEST_SKIP_FAILS set, as in the checks on GitHub, the skip fails the test.
    fn skipped(why: &str) {
        let thread = std::thread::current();
        let test = thread.name().filter(|name| *name != "main").unwrap_or("a test");
        let notice = format!("\nskipped: {}: {}\n", test, why);
        let skips_fail = std::env::var_os("TNL_TEST_SKIP_FAILS").is_some();
        assert!(!skips_fail, "{}, and TNL_TEST_SKIP_FAILS makes a skip fail", notice.trim());
        let _ = std::io::stderr().write_all(notice.as_bytes());
    }

    /// Runs a test that needs protection keys in a child that has them on,
    /// with `region_name`'s region mapped. A status of NO_KEYS says it
    /// skipped.
    fn with_keys(region_name: &str, body: impl FnOnce(&Region) -> i32) -> i32 {
        let dir = common::test_dir(region_name);
        let path = &dir.path;
        drop(create_region(path, &cfg(), false).expect("region"));
        let status = in_child(|| {
            if enable(true).is_err() {
                return NO_KEYS;
            }
            let region = map_region(path).expect("map");
            body(&region)
        });
        if status == NO_KEYS {
            skipped("needs a CPU and a kernel with protection keys (pku in /proc/cpuinfo)");
        }
        status
    }

    /// The ProtectionKey of this process's mapping at `base`, from
    /// /proc/self/smaps.
    fn smaps_key(base: *mut u8) -> Option<i32> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
        let start = format!("{:08x}-", base as usize);
        let mut lines = smaps.lines().skip_while(|line| !line.starts_with(&start));
        lines.next()?;
        // A mapping's fields are named with a colon, and the next mapping's
        // line starts with its address range.
        lines
            .take_while(|line| {
                line.split_whitespace().next().is_some_and(|name| name.ends_with(':'))
            })
            .find_map(|line| line.strip_prefix("ProtectionKey:"))
            .and_then(|value| value.trim().parse().ok())
    }

    /// With protection on, a mapped and locked region carries the process's
    /// key. A write inside a window lands, and one after it faults.
    #[test]
    fn a_write_outside_a_window_faults() {
        let status = with_keys("protect-write", |region| {
            if smaps_key(region.base) != taken() {
                return 1;
            }
            {
                let _window = Window::open();
                touch(region);
            }
            touch(region);
            2
        });
        assert!(status == KEY_FAULT || status == NO_KEYS, "exit status {}", status);
    }

    /// A suspended window, as around a listing's callback, takes the right to
    /// write away.
    #[test]
    fn a_suspended_window_lets_no_write_through() {
        let status = with_keys("protect-suspend", |region| {
            let window = Window::open();
            touch(region);
            let _closed = window.suspend();
            touch(region);
            1
        });
        assert!(status == KEY_FAULT || status == NO_KEYS, "exit status {}", status);
    }

    /// A thread that existed before the key was taken starts with no access.
    /// The read check lets it read, and it still cannot write.
    #[test]
    fn an_older_thread_may_read_but_not_write() {
        let dir = common::test_dir("protect-thread");
        let path = &dir.path;
        drop(create_region(path, &cfg(), false).expect("region"));
        let status = in_child(|| {
            // The thread gets the region's address, or 0 when there are no keys.
            let (to_thread, from_main) = std::sync::mpsc::channel::<usize>();
            let older = std::thread::spawn(move || {
                let base = from_main.recv().unwrap() as *mut u8;
                if base.is_null() {
                    return;
                }
                tnl_core::protect::allow_reads();
                let first = unsafe { std::ptr::read_volatile(base) };
                unsafe { std::ptr::write_volatile(base, first) };
            });
            if enable(true).is_err() {
                to_thread.send(0).unwrap();
                older.join().unwrap();
                return NO_KEYS;
            }
            let region = map_region(path).expect("map");
            to_thread.send(region.base as usize).unwrap();
            older.join().unwrap();
            1
        });
        if status == NO_KEYS {
            skipped("needs a CPU and a kernel with protection keys (pku in /proc/cpuinfo)");
        }
        assert!(status == KEY_FAULT || status == NO_KEYS, "exit status {}", status);
    }

    /// A child forked from a protected process keeps the key, the tags and
    /// the rights, so it cannot write the region it inherits.
    #[test]
    fn a_forked_child_cannot_write_the_region() {
        let status = with_keys("protect-fork", |region| {
            let base = region.base as usize;
            let mut child_status = 0;
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let at = base as *mut u8;
                unsafe { std::ptr::write_volatile(at, std::ptr::read_volatile(at)) };
                unsafe { libc::_exit(1) };
            }
            unsafe { libc::waitpid(pid, &mut child_status, 0) };
            if libc::WIFEXITED(child_status) {
                libc::WEXITSTATUS(child_status)
            } else {
                2
            }
        });
        assert!(status == KEY_FAULT || status == NO_KEYS, "exit status {}", status);
    }
}
