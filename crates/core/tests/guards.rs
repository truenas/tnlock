// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check the guards around a region's mapping (S10.8). A
//! region starts at a 2 MiB boundary with an inaccessible guard of at
//! least 2 MiB on each side. A write into either guard faults, and the
//! guards go with the region. A map fails when they cannot be reserved.

mod common;
use tnl_core::abi::Config;
use tnl_core::layout::{create_region, map_region, map_region_fd, memfd_region, Region, GUARD};

/// SIGSEGV's code for an access that a mapping's protection refuses
/// (Linux's asm-generic/siginfo.h), which the libc crate does not define.
const SEGV_ACCERR: i32 = 2;
/// What a child exits with when a write faulted with SEGV_ACCERR, so that
/// the parent can tell a guard's fault from any other death.
const GUARD_FAULT: i32 = 42;
/// What it exits with for a fault of another kind.
const OTHER_FAULT: i32 = 43;

fn cfg() -> Config {
    common::config(1024, 16, 200)
}

fn size_of_fd(fd: i32) -> u64 {
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut stat_buf) }, 0);
    stat_buf.st_size as u64
}

/// The mappings of /proc/self/maps, as start, end and permissions.
fn maps() -> Vec<(usize, usize, String)> {
    let text = std::fs::read_to_string("/proc/self/maps").expect("/proc/self/maps");
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (range, perms) = (fields.next()?, fields.next()?);
            let (start, end) = range.split_once('-')?;
            let parse = |hex| usize::from_str_radix(hex, 16).ok();
            Some((parse(start)?, parse(end)?, perms.to_string()))
        })
        .collect()
}

/// Whether every byte from `from` to `to` lies in mappings with no access.
fn inaccessible(maps: &[(usize, usize, String)], from: usize, to: usize) -> bool {
    let mut at = from;
    while at < to {
        match maps.iter().find(|(start, end, _)| *start <= at && at < *end) {
            Some((_, end, perms)) if perms == "---p" => at = *end,
            _ => return false,
        }
    }
    true
}

/// Where the region's own mapping ends, which is past its last page.
fn mapping_end(region: &Region) -> usize {
    let base = region.base as usize;
    let maps = maps();
    let (_, end, perms) =
        maps.iter().find(|(start, _, _)| *start == base).expect("the region's mapping");
    assert_eq!(perms, "rw-s", "the region's mapping");
    *end
}

fn assert_guarded(region: &Region) {
    let base = region.base as usize;
    assert_eq!(base % GUARD, 0, "the region starts at {:#x}, off a 2 MiB boundary", base);
    let end = mapping_end(region);
    assert!(end >= base + region.len);
    let maps = maps();
    assert!(inaccessible(&maps, base - GUARD, base), "no guard below {:#x}", base);
    assert!(inaccessible(&maps, end, end + GUARD), "no guard above {:#x}", end);
}

/// A region made, then mapped from its file, starts at a 2 MiB boundary
/// and has an inaccessible guard of at least 2 MiB below and above it.
#[test]
fn a_mapped_region_file_has_a_guard_on_each_side() {
    let dir = common::test_dir("guards-file");
    let path = &dir.path;
    let made = create_region(path, &cfg(), false).expect("region");
    assert_guarded(&made);
    drop(made);
    let mapped = map_region(path).expect("map");
    assert_guarded(&mapped);
}

/// A region in a memfd, mapped as from a handout, has the same guards.
#[test]
fn a_mapped_memfd_region_has_a_guard_on_each_side() {
    let (fd, id) = memfd_region(&cfg()).expect("memfd region");
    let mapped = map_region_fd(fd, id, size_of_fd(fd)).expect("map");
    assert_guarded(&mapped);
    drop(mapped);
    unsafe { libc::close(fd) };
}

extern "C" fn on_fault(_signal: i32, info: *mut libc::siginfo_t, _context: *mut libc::c_void) {
    let code = unsafe { (*info).si_code };
    unsafe { libc::_exit(if code == SEGV_ACCERR { GUARD_FAULT } else { OTHER_FAULT }) };
}

/// Runs `write` in a forked child that reports how it died, and returns
/// the child's exit status.
fn in_child(write: impl FnOnce()) -> i32 {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction =
                on_fault as extern "C" fn(i32, *mut libc::siginfo_t, *mut libc::c_void) as usize;
            action.sa_flags = libc::SA_SIGINFO;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(libc::SIGSEGV, &action, std::ptr::null_mut());
        }
        write();
        unsafe { libc::_exit(0) };
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status), "the child died of signal {}", libc::WTERMSIG(status));
    libc::WEXITSTATUS(status)
}

/// A byte written just below the region, and one just past its last page,
/// fault with SEGV_ACCERR, so an overrun from a neighbouring mapping stops
/// at a guard.
#[test]
fn a_write_just_outside_the_region_faults() {
    let dir = common::test_dir("guards-fault");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    let (below, above) = (region.base as usize - 1, mapping_end(&region));
    for at in [below, above] {
        let status = in_child(|| unsafe { std::ptr::write_volatile(at as *mut u8, 1) });
        assert_eq!(status, GUARD_FAULT, "a write at {:#x} gave exit status {}", at, status);
    }
    // As a control, the region's own first and last bytes take a write of
    // what they hold.
    let last = region.base as usize + region.len - 1;
    for at in [region.base as usize, last] {
        let status = in_child(|| unsafe {
            std::ptr::write_volatile(at as *mut u8, std::ptr::read_volatile(at as *const u8))
        });
        assert_eq!(status, 0, "a write at {:#x} inside the region faulted", at);
    }
}

/// Dropping the region unmaps it with both guards. A fresh mapping that
/// may replace nothing then fits where they were.
#[test]
fn the_guards_go_with_the_region() {
    let dir = common::test_dir("guards-drop");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    let (low, high) = (region.base as usize - GUARD, mapping_end(&region) + GUARD);
    // In a child, no other thread can map into the range meanwhile.
    let status = in_child(move || {
        drop(region);
        let probe = unsafe {
            libc::mmap(
                low as *mut libc::c_void,
                high - low,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        unsafe { libc::_exit(if probe == low as *mut libc::c_void { 0 } else { 1 }) };
    });
    assert_eq!(status, 0, "part of the region or its guards stayed mapped");
}

/// The bytes of address space this process has now, from /proc/self/statm.
fn address_space() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").expect("/proc/self/statm");
    let pages: u64 = statm.split_whitespace().next().unwrap().parse().unwrap();
    pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64
}

/// With room for the region but not for its guards, the map fails with
/// -ENOMEM rather than mapping the region without them. With the limit
/// lifted, the same map works.
#[test]
fn a_map_without_room_for_its_guards_fails() {
    let dir = common::test_dir("guards-room");
    let path = &dir.path;
    let len = create_region(path, &cfg(), false).expect("region").len as u64;
    let status = in_child(move || {
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut limit) };
        let hard = limit.rlim_max;
        let tight = address_space() + len + GUARD as u64;
        limit.rlim_cur = tight;
        let failed = unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) } == 0
            && matches!(map_region(path), Err(err) if err == -libc::ENOMEM);
        limit.rlim_cur = hard;
        let lifted = unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) } == 0;
        let mapped = lifted && map_region(path).is_ok();
        unsafe {
            libc::_exit(if !failed {
                1
            } else if !mapped {
                2
            } else {
                0
            })
        };
    });
    assert_eq!(status, 0, "1: the map did not fail with -ENOMEM; 2: it failed without the limit");
}
