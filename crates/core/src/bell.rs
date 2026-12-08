// SPDX-License-Identifier: LGPL-3.0-or-later
//! Each context has a doorbell (S9.1), an eventfd made by its owner's
//! process and named in the context slot by (pid, fd, id) (`BellAddr`).
//!
//! A ringer in another process fetches the descriptor once with
//! pidfd_getfd. It fetches only from the pid of the context's owner, as
//! the context's life word and the owner's process slot name it. It then
//! checks that the descriptor is that context's own, by the eventfd id in
//! fdinfo and by the slot being unchanged. It caches the descriptor per
//! (region, context, generation) and writes 1 to it. A fetched descriptor
//! that is no eventfd is never closed (`park`), because the owner reused
//! the number for a file that this process may hold record locks on, such
//! as the region or a database. Closing any descriptor of a file drops all
//! of those locks.
//!
//! Writing to a descriptor needs no permission. Fetching one needs root
//! (CAP_SYS_PTRACE). A thread running as a client's user takes its
//! process's root uid for the fetch, and has its own credentials back by
//! the time the call returns. A process with no root uid cannot ring
//! others at all. tnlock says so on stderr once and counts the ring as
//! failed.

use crate::engine::Engine;
use crate::layout::BellAddr;
use crate::platform::Platform;
use crate::refusals::site;
use crate::sys::errno;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*};
use std::sync::{Mutex, MutexGuard, Once};

/// A new doorbell for a context of this process, as the eventfd and its id.
pub fn make() -> Result<(i32, u32), i32> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(-errno());
    }
    match efd_id(fd) {
        Some(id) => Ok((fd, id)),
        None => {
            unsafe { libc::close(fd) };
            Err(-libc::ENOTSUP)
        }
    }
}

/// Names the doorbell in `bell`, in its context's slot. The slot's readers
/// check `pid`, so it goes last.
pub fn publish(bell: &BellAddr, fd: i32, id: u32) {
    bell.fd.store(fd as u32, Relaxed);
    bell.id.store(id, Relaxed);
    bell.pid.store(unsafe { libc::getpid() } as u32, Release);
}

/// The context ended. No ringer fetches its doorbell from now on.
pub fn unpublish(bell: &BellAddr) {
    bell.pid.store(0, Release);
}

/// The eventfd id of descriptor `fd` of this process (`eventfd-id:` in
/// /proc/self/fdinfo), or None if it is no eventfd.
pub fn efd_id(fd: i32) -> Option<u32> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd)).ok()?;
    info.lines().find_map(|l| l.strip_prefix("eventfd-id:")).and_then(|v| v.trim().parse().ok())
}

/// Wakes the holder of eventfd `fd`. A full counter is readable already.
pub fn wake(fd: i32) -> bool {
    let one = 1u64;
    let size = std::mem::size_of::<u64>();
    let written = unsafe { libc::write(fd, &one as *const u64 as *const libc::c_void, size) };
    written == size as isize || written < 0 && errno() == libc::EAGAIN
}

/// Takes the rings an eventfd holds, and returns false if it held none.
pub fn drain(fd: i32) -> bool {
    let mut rings = 0u64;
    let size = std::mem::size_of::<u64>();
    unsafe { libc::read(fd, &mut rings as *mut u64 as *mut libc::c_void, size) == size as isize }
}

/// Fetched doorbells, from (region id, context) to (generation,
/// descriptor). A forked child starts afresh. It leaves what it inherited
/// open and unused, since the application may have reused the numbers.
struct Cache {
    fork_gen: u64,
    map: HashMap<(u64, u32), (u32, i32)>,
}

/// At this many fetched doorbells, those of ended contexts are closed.
const CACHE_MAX: usize = 256;

static CACHE: Mutex<Option<Cache>> = Mutex::new(None);
static FETCHES: AtomicU64 = AtomicU64::new(0);
static DENIED: AtomicBool = AtomicBool::new(false);
static AT_FORK: Once = Once::new();

/// Fetched descriptors that were no eventfd, left open for good.
static PARKED: AtomicUsize = AtomicUsize::new(0);
/// At this many, the process fetches no more. Its rings fail, and their
/// events wait for tnl_events().
const PARK_MAX: usize = 64;

thread_local! {
    /// CACHE's lock, held across fork() by the thread that forks.
    static FORK_HELD: Cell<Option<MutexGuard<'static, Option<Cache>>>> = const { Cell::new(None) };
}

extern "C" fn fork_prepare() {
    let guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    FORK_HELD.with(|h| h.set(Some(guard)));
}

extern "C" fn fork_parent() {
    FORK_HELD.with(|h| drop(h.take()));
}

extern "C" fn fork_child() {
    FORK_HELD.with(|held| {
        if let Some(mut guard) = held.take() {
            *guard = None;
        }
    });
}

fn cache() -> MutexGuard<'static, Option<Cache>> {
    AT_FORK.call_once(|| unsafe {
        libc::pthread_atfork(Some(fork_prepare), Some(fork_parent), Some(fork_child));
    });
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let generation = crate::sys::fork_gen();
    if guard.as_ref().is_none_or(|c| c.fork_gen != generation) {
        *guard = Some(Cache { fork_gen: generation, map: HashMap::new() });
    }
    guard
}

/// How many times this process has tried to fetch another process's
/// doorbell, failures included. Tests read it.
pub fn fetches() -> u64 {
    FETCHES.load(Relaxed)
}

/// Rings context (ctx, ctx_gen) with the doorbell fetched before, or else with
/// one fetched now. It returns false if the context went, or if this
/// process may not fetch. The write happens under the cache's lock, so no
/// thread writes to a descriptor that another closes.
pub fn ring<P: Platform>(engine: &Engine<P>, ctx: u32, ctx_gen: u32) -> bool {
    if !engine.ctx_valid(0, site::BELL, ctx, ctx_gen) {
        return false;
    }
    let bell = &engine.ctx_s(ctx).local.bell;
    let pid = bell.pid.load(Acquire);
    let (fd_number, id) = (bell.fd.load(Relaxed), bell.id.load(Relaxed));
    if pid == 0 {
        return false;
    }
    {
        let mut guard = cache();
        let fetched = guard.as_mut().unwrap();
        if let Some(&(gen, fd)) = fetched.map.get(&(engine.uid, ctx)) {
            if gen == ctx_gen {
                return wake(fd);
            }
        }
    }
    // Re-reading the three words above proves only that nobody changed
    // them. Whose descriptor it is must come from elsewhere. The context's
    // own life word names its owner, and the owner's slot holds the pid. A
    // pid that the region does not name as this context's owner is not
    // rung, however consistent the triple looks.
    let owner_pid = crate::procs::life_owner(engine.ctx_s(ctx).life.load(Acquire))
        .filter(|&(proc, proc_gen)| {
            proc >= 1
                && proc <= engine.layout.max_procs + 1
                && engine.proc_slot(proc).gen.load(Acquire) == proc_gen
        })
        .map(|(proc, _)| engine.proc_slot(proc).pid.load(Acquire));
    if owner_pid != Some(pid as i32) {
        return false;
    }
    let Some(fd) = fetch(pid, fd_number, id) else {
        return false;
    };
    // The slot must still name that doorbell, for that context.
    if !engine.ctx_valid(0, site::BELL, ctx, ctx_gen)
        || bell.pid.load(Acquire) != pid
        || bell.fd.load(Relaxed) != fd_number
        || bell.id.load(Relaxed) != id
    {
        unsafe { libc::close(fd) };
        return false;
    }
    let mut guard = cache();
    let fetched = guard.as_mut().unwrap();
    if fetched.map.len() >= CACHE_MAX {
        trim(engine, &mut fetched.map);
    }
    if let Some((_, old)) = fetched.map.insert((engine.uid, ctx), (ctx_gen, fd)) {
        unsafe { libc::close(old) };
    }
    wake(fd)
}

/// Closes the fetched doorbells of this region's ended contexts. If there
/// are still too many, it closes all of them.
fn trim<P: Platform>(engine: &Engine<P>, map: &mut HashMap<(u64, u32), (u32, i32)>) {
    map.retain(|&(uid, ctx), &mut (ctx_gen, fd)| {
        let keep = uid != engine.uid || engine.ctx_valid(0, site::BELL, ctx, ctx_gen);
        if !keep {
            unsafe { libc::close(fd) };
        }
        keep
    });
    if map.len() >= CACHE_MAX / 2 {
        for (_, (_, fd)) in map.drain() {
            unsafe { libc::close(fd) };
        }
    }
}

/// Descriptor `fd_number` of process `pid`, if it is the eventfd with id `id`.
/// The result is None if the process is gone, if the descriptor is
/// another, or if this thread may not fetch even with its process's root
/// uid.
fn fetch(pid: u32, fd_number: u32, id: u32) -> Option<i32> {
    if PARKED.load(Relaxed) >= PARK_MAX {
        return None;
    }
    FETCHES.fetch_add(1, Relaxed);
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) } as i32;
    if pidfd < 0 {
        return None;
    }
    let get = || unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd, fd_number as i32, 0) } as i32;
    let mut fd = get();
    if fd < 0 && matches!(errno(), libc::EPERM | libc::EACCES) {
        fd = as_root(get);
    }
    let err = errno();
    unsafe { libc::close(pidfd) };
    if fd < 0 {
        if matches!(err, libc::EPERM | libc::EACCES) && !DENIED.swap(true, Relaxed) {
            crate::sys::warn(format_args!(
                "tnlock: this process cannot fetch the doorbells of other \
                 processes ({}): rings need root (CAP_SYS_PTRACE); the events \
                 it queues wait for tnl_events()",
                std::io::Error::from_raw_os_error(err)
            ));
        }
        return None;
    }
    match efd_id(fd) {
        Some(found) if found == id => Some(fd),
        // It is another eventfd, which no one holds record locks on, so
        // closing it is safe.
        Some(_) => {
            unsafe { libc::close(fd) };
            None
        }
        None => {
            park(fd);
            None
        }
    }
}

/// Keeps open a fetched descriptor that is no eventfd. The owner reused
/// the doorbell's number for another file. This process may hold POSIX
/// record locks on it, such as the region's liveness lock (S1.6) or a
/// database's locks. Closing any descriptor of a file drops all of them.
/// So this one is never closed, and goes when the process exits or execs.
fn park(_fd: i32) {
    if PARKED.fetch_add(1, Relaxed) + 1 == PARK_MAX {
        crate::sys::warn(format_args!(
            "tnlock: {} fetched doorbells were other files; this process \
             rings no others now, and their events wait for tnl_events()",
            PARK_MAX
        ));
    }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

/// The version of capget's and capset's structs that this uses, the
/// kernel's _LINUX_CAPABILITY_VERSION_3 (linux/capability.h).
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
/// How many data structs that version takes, _LINUX_CAPABILITY_U32S_3
/// (linux/capability.h).
const LINUX_CAPABILITY_U32S_3: usize = 2;
/// The words of one data struct, which are the effective, permitted and
/// inheritable sets.
const CAP_SETS: usize = 3;

/// The calling thread's capability sets (effective, permitted, inheritable).
type Caps = [[u32; CAP_SETS]; LINUX_CAPABILITY_U32S_3];

fn caps_get() -> Option<Caps> {
    let mut header = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let mut caps: Caps = [[0; CAP_SETS]; LINUX_CAPABILITY_U32S_3];
    (unsafe { libc::syscall(libc::SYS_capget, &mut header, caps.as_mut_ptr()) } == 0)
        .then_some(caps)
}

fn caps_set(caps: &Caps) {
    let mut header = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    unsafe { libc::syscall(libc::SYS_capset, &mut header, caps.as_ptr()) };
}

/// Runs `get`, which gives a descriptor or -1, with the calling thread's
/// effective uid set to root. A server thread running as a client's user
/// may take root back while its real or saved uid is root. Afterwards the
/// thread gets back its effective uid, filesystem uid and capabilities.
/// This uses raw system calls, since the C library would change every
/// thread of the process.
fn as_root(get: impl FnOnce() -> i32) -> i32 {
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    if unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) } != 0
        || effective == 0
        || real != 0 && saved != 0
    {
        unsafe { *libc::__errno_location() = libc::EPERM };
        return -1;
    }
    // (uid_t)-1 changes nothing and returns the id in force.
    let fsuid = unsafe { libc::setfsuid(u32::MAX) } as u32;
    let caps = caps_get();
    if unsafe { libc::syscall(libc::SYS_setresuid, u32::MAX, 0u32, u32::MAX) } != 0 {
        return -1;
    }
    let fd = get();
    let err = errno();
    // A thread that cannot take back its user must not go on as root.
    if unsafe { libc::syscall(libc::SYS_setresuid, u32::MAX, effective, u32::MAX) } != 0 {
        unsafe { libc::abort() };
    }
    unsafe { libc::setfsuid(fsuid) };
    if let Some(old) = caps.filter(|old| caps_get() != Some(*old)) {
        caps_set(&old);
    }
    unsafe { *libc::__errno_location() = err };
    fd
}
