// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check a region in a memfd (S10.6). They cover record locks
//! on it across processes, a forked child's own liveness lock, the seals,
//! and a read-only description that cannot be mapped writable.

mod common;
use std::io::Write;
use tnl_core::abi::Config;
use tnl_core::layout::{map_region_fd, memfd_region, Header, SEALS};
use tnl_core::{Engine, Platform};

/// Says on stderr that the calling test skipped, and why. libtest captures
/// what eprintln! prints for a test that passes, but not a write to the
/// stderr handle. The newline in front keeps the notice off a result line
/// that libtest has begun, which may be another test's.
/// With TNL_TEST_SKIP_FAILS set, as in the checks on GitHub, the skip fails the test.
fn skipped(why: &str) {
    let thread = std::thread::current();
    let test = thread.name().filter(|name| *name != "main").unwrap_or("a test");
    let notice = format!("\nskipped: {}: {}\n", test, why);
    let skips_fail = std::env::var_os("TNL_TEST_SKIP_FAILS").is_some();
    assert!(!skips_fail, "{}, and TNL_TEST_SKIP_FAILS makes a skip fail", notice.trim());
    let _ = std::io::stderr().write_all(notice.as_bytes());
}

fn cfg() -> Config {
    common::config(1024, 16, 200)
}

fn size_of_fd(fd: i32) -> u64 {
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut stat_buf) }, 0);
    stat_buf.st_size as u64
}

fn region() -> (Engine, i32, u64) {
    let (fd, id) = memfd_region(&cfg()).expect("memfd region");
    let engine = Engine::new(map_region_fd(fd, id, size_of_fd(fd)).expect("map"), false);
    (engine, fd, id)
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap()
}

/// Reads one u32 a child wrote, with a deadline.
fn read_u32(fd: i32) -> u32 {
    let mut poll_fd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    assert_eq!(unsafe { libc::poll(&mut poll_fd, 1, 5000) }, 1, "the child said nothing");
    let mut bytes = [0u8; 4];
    assert_eq!(unsafe { libc::read(fd, bytes.as_mut_ptr() as *mut libc::c_void, 4) }, 4);
    u32::from_ne_bytes(bytes)
}

fn write_u32(fd: i32, value: u32) {
    unsafe { libc::write(fd, value.to_ne_bytes().as_ptr() as *const libc::c_void, 4) };
}

fn until(what: &str, condition: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !condition() {
        assert!(start.elapsed().as_secs() < 5, "{}", what);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Another process's liveness lock on the memfd shows to F_GETLK, and
/// goes with that process.
#[test]
fn record_locks_on_a_memfd_work_across_processes() {
    let (engine, _fd, _) = region();
    let mut pipe_fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let (slot, _) = engine.proc_attach(unsafe { libc::getpid() }).unwrap_or((0, 0));
        write_u32(pipe_fds[1], slot);
        loop {
            unsafe { libc::pause() };
        }
    }
    let slot = read_u32(pipe_fds[0]);
    assert_ne!(slot, 0, "the child could not attach");
    assert!(engine.platform.proc_alive(&engine, slot), "F_GETLK does not see the child's lock");
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    assert!(!engine.platform.proc_alive(&engine, slot), "the dead child's lock stayed");
}

/// A parent and its forked child share the description, and each holds its
/// own liveness lock. When the parent dies while the child lives, the
/// parent is found dead and the child alive. An OFD lock would keep the
/// parent alive in its child's description.
#[test]
fn a_forked_child_has_its_own_liveness_lock() {
    let (engine, _fd, _) = region();
    let (mut parent_pipe, mut child_pipe) = ([0i32; 2], [0i32; 2]);
    assert_eq!(unsafe { libc::pipe(parent_pipe.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::pipe(child_pipe.as_mut_ptr()) }, 0);
    let parent = unsafe { libc::fork() };
    if parent == 0 {
        let (parent_slot, _) = engine.proc_attach(unsafe { libc::getpid() }).unwrap_or((0, 0));
        if unsafe { libc::fork() } == 0 {
            let (child_slot, _) = engine.proc_attach(unsafe { libc::getpid() }).unwrap_or((0, 0));
            write_u32(child_pipe[1], child_slot);
            write_u32(child_pipe[1], unsafe { libc::getpid() } as u32);
            loop {
                unsafe { libc::pause() };
            }
        }
        write_u32(parent_pipe[1], parent_slot);
        loop {
            unsafe { libc::pause() };
        }
    }
    let parent_slot = read_u32(parent_pipe[0]);
    let (child_slot, child) = (read_u32(child_pipe[0]), read_u32(child_pipe[0]) as i32);
    assert!(
        parent_slot != 0 && child_slot != 0 && parent_slot != child_slot,
        "slots {} {}",
        parent_slot,
        child_slot
    );
    assert!(
        engine.platform.proc_alive(&engine, parent_slot)
            && engine.platform.proc_alive(&engine, child_slot)
    );
    unsafe {
        libc::kill(parent, libc::SIGKILL);
        libc::waitpid(parent, std::ptr::null_mut(), 0);
    }
    assert!(
        !engine.platform.proc_alive(&engine, parent_slot),
        "the dead parent looks alive through its child"
    );
    assert!(
        engine.platform.proc_alive(&engine, child_slot),
        "the child's own lock went with its parent"
    );
    unsafe { libc::kill(child, libc::SIGKILL) };
    until("the dead child's lock stayed", || !engine.platform.proc_alive(&engine, child_slot));
}

/// No holder can shrink or grow the region or change its seals.
#[test]
fn the_seals_refuse_truncation_and_growth() {
    let (_engine, fd, _) = region();
    let size = size_of_fd(fd) as i64;
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    assert_eq!(seals & SEALS, SEALS, "seals {:#x}", seals);
    assert_eq!(unsafe { libc::ftruncate(fd, size - 4096) }, -1);
    assert_eq!(errno(), libc::EPERM);
    assert_eq!(unsafe { libc::ftruncate(fd, size + 4096) }, -1);
    assert_eq!(errno(), libc::EPERM);
    assert_eq!(unsafe { libc::fallocate(fd, 0, size, 4096) }, -1);
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_WRITE) }, -1);
    assert_eq!(errno(), libc::EPERM);
    let bytes = [0u8; 8];
    assert_eq!(unsafe { libc::pwrite(fd, bytes.as_ptr() as *const libc::c_void, 8, size) }, -1);
    assert_eq!(size_of_fd(fd) as i64, size);
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut stat_buf) }, 0);
    assert_eq!(stat_buf.st_mode & 0o777, 0o600, "a memfd region not 0600");
}

/// A read-only description maps for reading only, and the region refuses
/// it. A process that is not root cannot reopen it for writing.
#[test]
fn a_read_only_description_cannot_be_mapped_writable() {
    let (_engine, fd, id) = region();
    let size = size_of_fd(fd);
    let read_only = unsafe {
        libc::open(
            format!("/proc/self/fd/{}\0", fd).as_ptr() as *const libc::c_char,
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    assert!(read_only >= 0);
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            read_only,
            0,
        )
    };
    assert_eq!(mapping, libc::MAP_FAILED, "a read-only description mapped writable");
    assert_eq!(errno(), libc::EACCES);
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size as usize,
            libc::PROT_READ,
            libc::MAP_SHARED,
            read_only,
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    assert_eq!(unsafe { (*(mapping as *const Header)).uid }, id);
    unsafe { libc::munmap(mapping, size as usize) };
    assert_eq!(map_region_fd(read_only, id, size).err(), Some(-libc::EACCES));
    if unsafe { libc::geteuid() } != 0 {
        skipped("the rest needs root, to try a writable reopen as another user");
        return;
    }
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let ok = unsafe {
            libc::setresgid(65534, 65534, 65534) == 0 && libc::setresuid(65534, 65534, 65534) == 0
        };
        let read_write = unsafe {
            libc::open(
                format!("/proc/self/fd/{}\0", read_only).as_ptr() as *const libc::c_char,
                libc::O_RDWR,
            )
        };
        unsafe {
            libc::_exit(if !ok {
                9
            } else if read_write >= 0 {
                1
            } else {
                0
            })
        };
    }
    let mut status = -1;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(status, 0, "a process that is not root reopened the region read-write");
}

/// The id, the size and the seals of what the handout sends are checked
/// before it is used.
#[test]
fn a_descriptor_that_is_not_the_named_region_is_refused() {
    let (_engine, fd, id) = region();
    let size = size_of_fd(fd);
    assert_eq!(map_region_fd(fd, id ^ 1, size).err(), Some(-libc::EPROTO), "another id");
    assert_eq!(map_region_fd(fd, id, size + 4096).err(), Some(-libc::EPROTO), "another size");
    // This memfd holds the same bytes but has no seals.
    let bare = unsafe { libc::memfd_create(c"bare".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(bare >= 0);
    let mut buf = vec![0u8; size as usize];
    assert_eq!(
        unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) },
        size as isize
    );
    assert_eq!(
        unsafe { libc::pwrite(bare, buf.as_ptr() as *const libc::c_void, buf.len(), 0) },
        size as isize
    );
    assert_eq!(map_region_fd(bare, id, size).err(), Some(-libc::EPROTO), "no seals");
    assert!(map_region_fd(fd, id, size).is_ok());
}

/// A futex on a word of the memfd's shared mapping wakes a waiter in
/// another process, as the engine's lock and combining waits need.
#[test]
fn a_futex_in_the_memfd_wakes_another_process() {
    use std::sync::atomic::Ordering::SeqCst;
    let (engine, _fd, _) = region();
    // Stripe 0's sleeper count is a word of the region that nothing else
    // uses here.
    let word = &engine.stripe(0).lock.sleepers;
    word.store(7, SeqCst);
    let mut pipe_fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        write_u32(pipe_fds[1], 1);
        let start = std::time::Instant::now();
        tnl_core::sys::futex_wait(word, 7, 5000);
        let waited_ms = start.elapsed().as_millis() as u32;
        unsafe { libc::_exit(if word.load(SeqCst) == 8 && waited_ms < 2000 { 0 } else { 1 }) };
    }
    read_u32(pipe_fds[0]);
    std::thread::sleep(std::time::Duration::from_millis(50));
    word.store(8, SeqCst);
    tnl_core::sys::futex_wake(word, 1);
    let mut status = -1;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(status, 0, "the waiter in the other process was not woken");
}
