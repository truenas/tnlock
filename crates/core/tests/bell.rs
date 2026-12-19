// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check doorbells (S9.1). A doorbell is a context's eventfd,
//! which other processes ring through a descriptor they fetch once with
//! pidfd_getfd. The tests need root, because under Yama's ptrace_scope 1
//! only a process with CAP_SYS_PTRACE may fetch from a process that is not
//! its descendant.

mod common;
use std::io::Write;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::layout::create_region;
use tnl_core::{bell, Caller, Engine};

/// CAP_SYS_PTRACE's bit in a capability set (linux/capability.h).
const CAP_SYS_PTRACE: u32 = 19;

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

/// Whether CAP_SYS_PTRACE is in this process's effective set, as the CapEff
/// line of /proc/self/status shows it.
fn can_ptrace() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|caps| u64::from_str_radix(caps.trim(), 16).ok())
        .is_some_and(|caps| caps & 1 << CAP_SYS_PTRACE != 0)
}

/// The engine drops before the directory of its region.
struct Rig {
    engine: Engine,
    dir: common::TestDir,
}

fn rig(name: &str) -> Option<Rig> {
    if unsafe { libc::geteuid() } != 0 {
        skipped("fetching another process's doorbell needs root");
        return None;
    }
    if !can_ptrace() {
        skipped("fetching another process's doorbell needs CAP_SYS_PTRACE");
        return None;
    }
    let dir = common::test_dir(name);
    let cfg = common::config(1024, 16, 200);
    let engine = Engine::new(create_region(&dir.path, &cfg, false).expect("region"), false);
    Some(Rig { engine, dir })
}

/// Attaches a context of this process with a doorbell, and gives the
/// context's slot, its generation and the eventfd.
fn context(engine: &Engine) -> (u32, u32, i32) {
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).expect("proc");
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    let (fd, id) = bell::make().expect("eventfd");
    bell::publish(&engine.ctx_s(ctx).local.bell, fd, id);
    (ctx, ctx_gen, fd)
}

fn readable(fd: i32) -> bool {
    let mut poll_fd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut poll_fd, 1, 0) == 1 }
}

/// Runs `body` in a forked child, which exits with the result of `body`.
fn in_child(body: impl FnOnce() -> i32) -> i32 {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let code = body();
        unsafe { libc::_exit(code) };
    }
    let mut status = -1;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    status
}

#[test]
fn a_ring_from_another_process_wakes_the_context_once_fetched() {
    let Some(region) = rig("bell-ring") else { return };
    let (ctx, ctx_gen, fd) = context(&region.engine);
    assert!(!readable(fd));
    let status = in_child(|| {
        let before = bell::fetches();
        let ok = bell::ring(&region.engine, ctx, ctx_gen)
            && bell::ring(&region.engine, ctx, ctx_gen)
            && bell::ring(&region.engine, ctx, ctx_gen);
        if !ok {
            1
        } else if bell::fetches() - before != 1 {
            2
        } else {
            0
        }
    });
    assert_eq!(status, 0, "child status {:#x}", status);
    assert!(readable(fd), "no ring arrived");
    assert!(bell::drain(fd));
    assert!(!readable(fd));
}

#[test]
fn a_ring_as_a_clients_user_fetches_with_its_processs_root_uid() {
    let Some(region) = rig("bell-ids") else { return };
    let (ctx, ctx_gen, fd) = context(&region.engine);
    let status = in_child(|| unsafe {
        // As a server does, the child takes the client's uid as its real and
        // effective uid and keeps root as its saved uid.
        if libc::setresgid(65534, 65534, 0) != 0 || libc::setresuid(65534, 65534, 0) != 0 {
            return 9;
        }
        let ok = bell::ring(&region.engine, ctx, ctx_gen);
        let (mut real_uid, mut effective_uid, mut saved_uid) = (0, 0, 0);
        libc::getresuid(&mut real_uid, &mut effective_uid, &mut saved_uid);
        let fs_uid = libc::setfsuid(u32::MAX) as u32;
        // The ring must leave the thread's ids as it found them.
        if !ok {
            1
        } else if (real_uid, effective_uid, saved_uid, fs_uid) != (65534, 65534, 0, 65534) {
            2
        } else {
            0
        }
    });
    assert_eq!(status, 0, "child status {:#x}", status);
    assert!(readable(fd), "no ring arrived");
}

#[test]
fn a_process_with_no_root_id_cannot_ring() {
    let Some(region) = rig("bell-noroot") else { return };
    let (ctx, ctx_gen, fd) = context(&region.engine);
    let status = in_child(|| unsafe {
        if libc::setresgid(65534, 65534, 65534) != 0 || libc::setresuid(65534, 65534, 65534) != 0 {
            return 9;
        }
        if bell::ring(&region.engine, ctx, ctx_gen) {
            1
        } else {
            0
        }
    });
    assert_eq!(status, 0, "child status {:#x}: a process with no root id rang", status);
    assert!(!readable(fd));
}

/// When the slot names a descriptor that is not the context's doorbell, the
/// ringer fetches it, sees another eventfd id or none, and writes nothing.
#[test]
fn a_fetched_descriptor_that_is_not_the_doorbell_is_refused() {
    let Some(region) = rig("bell-wrong") else { return };
    let (ctx, ctx_gen, fd) = context(&region.engine);
    let (decoy, decoy_id) = bell::make().unwrap();
    let mut pipe = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    let id = bell::efd_id(fd).unwrap();
    assert_ne!(id, decoy_id);
    let doorbell = &region.engine.ctx_s(ctx).local.bell;
    // Another eventfd and then a pipe are published under the doorbell's id.
    for wrong in [decoy, pipe[1]] {
        bell::publish(doorbell, wrong, id);
        let status = in_child(|| if bell::ring(&region.engine, ctx, ctx_gen) { 1 } else { 0 });
        assert_eq!(status, 0, "a ring went to descriptor {}, which is not the doorbell", wrong);
    }
    assert!(!readable(decoy), "the decoy eventfd was written");
    assert!(!readable(pipe[0]), "the pipe was written");
    assert!(!readable(fd));
    // The right descriptor rings.
    bell::publish(doorbell, fd, id);
    assert_eq!(in_child(|| if bell::ring(&region.engine, ctx, ctx_gen) { 0 } else { 1 }), 0);
    assert!(readable(fd));
}

/// A request for a byte-range write lock on byte 0, or a query for one.
fn lock_req() -> libc::flock {
    let mut request: libc::flock = unsafe { std::mem::zeroed() };
    request.l_type = libc::F_WRLCK as i16;
    request.l_whence = libc::SEEK_SET as i16;
    request.l_len = 1;
    request
}

/// A fetched descriptor that is some other file stays open. The owner
/// reused the doorbell's number for a file the ringer locks too, and a
/// close of any descriptor of a file drops all of the closer's record
/// locks on it. For the region, that lock is the ringer's liveness lock.
#[test]
fn a_fetched_file_that_is_not_the_doorbell_keeps_the_ringers_locks() {
    let Some(region) = rig("bell-locks") else { return };
    let (ctx, ctx_gen, fd) = context(&region.engine);
    let id = bell::efd_id(fd).unwrap();
    let locked_path = std::path::Path::new(&region.dir.path).parent().unwrap().join("locked");
    let path = std::ffi::CString::new(locked_path.to_str().unwrap()).unwrap();
    let flags = libc::O_RDWR | libc::O_CLOEXEC;
    let mine = unsafe { libc::open(path.as_ptr(), flags | libc::O_CREAT, 0o600) };
    assert!(mine >= 0);
    bell::publish(&region.engine.ctx_s(ctx).local.bell, mine, id);
    let status = in_child(|| {
        let own = unsafe { libc::open(path.as_ptr(), flags) };
        if own < 0 || unsafe { libc::fcntl(own, libc::F_SETLK, &lock_req()) } != 0 {
            return 2;
        }
        if bell::ring(&region.engine, ctx, ctx_gen) {
            return 3;
        }
        // Another open file description sees the child's lock if the lock
        // still holds.
        let probe = unsafe { libc::open(path.as_ptr(), flags) };
        let mut query = lock_req();
        if probe < 0 || unsafe { libc::fcntl(probe, libc::F_OFD_GETLK, &mut query) } != 0 {
            return 4;
        }
        if query.l_type == libc::F_UNLCK as i16 {
            1
        } else {
            0
        }
    });
    assert_eq!(status, 0, "the ring closed a fetched file and dropped the ringer's lock on it");
    unsafe { libc::close(mine) };
}

/// The end of a context retires its doorbell, so no one rings it afterwards.
#[test]
fn an_ended_contexts_doorbell_is_not_rung() {
    let Some(region) = rig("bell-ended") else { return };
    let (ctx, ctx_gen, fd) = context(&region.engine);
    let ctx_slot = region.engine.ctx_s(ctx);
    let caller =
        Caller::new(ctx_slot.proc_.load(Relaxed), ctx_slot.proc_gen.load(Relaxed), ctx, ctx_gen);
    region.engine.ctx_detach(&caller, ctx, ctx_gen);
    assert_eq!(ctx_slot.local.bell.pid.load(Relaxed), 0, "the end left the doorbell named");
    assert_eq!(
        in_child(|| if bell::ring(&region.engine, ctx, ctx_gen) { 1 } else { 0 }),
        0,
        "an ended context was rung"
    );
    assert!(!readable(fd));
}

/// Measures the cost of a ring to another process's context once its
/// doorbell is fetched. A child rings 200,000 times, and the test prints the
/// nanoseconds per ring. Run it with
/// `cargo test --release --test bell -- --ignored --nocapture`.
#[test]
#[ignore]
fn ring_cost() {
    let Some(region) = rig("bell-cost") else { return };
    let (ctx, ctx_gen, fd) = context(&region.engine);
    let rings = 200_000u64;
    let mut pipe_fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    let status = in_child(|| {
        if !bell::ring(&region.engine, ctx, ctx_gen) {
            return 1;
        }
        let start = std::time::Instant::now();
        for _ in 0..rings {
            if !bell::ring(&region.engine, ctx, ctx_gen) {
                return 2;
            }
        }
        let nanos = start.elapsed().as_nanos() as u64 / rings;
        unsafe { libc::write(pipe_fds[1], nanos.to_ne_bytes().as_ptr() as *const libc::c_void, 8) };
        0
    });
    assert_eq!(status, 0);
    let mut bytes = [0u8; 8];
    assert_eq!(unsafe { libc::read(pipe_fds[0], bytes.as_mut_ptr() as *mut libc::c_void, 8) }, 8);
    println!("eventfd ring: {} ns", u64::from_ne_bytes(bytes));
    assert!(bell::drain(fd));
}
