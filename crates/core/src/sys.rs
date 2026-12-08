// SPDX-License-Identifier: LGPL-3.0-or-later
//! System call wrappers, and the access checks of S10.5.

use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// Monotonic milliseconds, shared by every process on the host.
pub fn now_ms() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
}

pub fn now_ns() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

/// A futex wait that works across processes. It returns false only on a
/// timeout.
pub fn futex_wait(word: &AtomicU32, val: u32, timeout_ms: i64) -> bool {
    let timeout;
    let timeout_ptr = if timeout_ms < 0 {
        std::ptr::null()
    } else {
        timeout =
            libc::timespec { tv_sec: timeout_ms / 1000, tv_nsec: (timeout_ms % 1000) * 1_000_000 };
        &timeout as *const libc::timespec
    };
    let status = unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAIT,
            val,
            timeout_ptr,
            0usize,
            0u32,
        )
    };
    !(status < 0 && errno() == libc::ETIMEDOUT)
}

pub fn futex_wake(word: &AtomicU32, count: i32) {
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAKE,
            count,
            0usize,
            0usize,
            0u32,
        );
    }
}

#[inline(always)]
pub fn cpu_relax() {
    std::hint::spin_loop();
}

fn flock_req(lock_type: i32, off: u64) -> libc::flock {
    let mut request: libc::flock = unsafe { std::mem::zeroed() };
    request.l_type = lock_type as i16;
    request.l_whence = libc::SEEK_SET as i16;
    request.l_start = off as i64;
    request.l_len = 1;
    request
}

/// A process-owned POSIX lock on one byte. It goes when the process dies.
/// It also goes when the process closes any descriptor of the file, so an
/// attached process never closes one (`Region`). An OFD lock would outlive
/// a dead parent whose forked child keeps the descriptor or mapping.
pub fn byte_lock(fd: i32, off: u64) -> bool {
    let request = flock_req(libc::F_WRLCK, off);
    unsafe { libc::fcntl(fd, libc::F_SETLK, &request) == 0 }
}

pub fn byte_unlock(fd: i32, off: u64) {
    let request = flock_req(libc::F_UNLCK, off);
    unsafe { libc::fcntl(fd, libc::F_SETLK, &request) };
}

/// Returns true if another process write-locks the byte. F_GETLK cannot
/// see the caller's own locks. It asks about a read lock, which only a
/// write lock blocks. Liveness is a write lock (`byte_lock`). A process
/// with a read-only descriptor of the region can take read locks, and those
/// must not keep a dead owner alive. An error counts as locked, so it never
/// ends an owner.
pub fn byte_locked(fd: i32, off: u64) -> bool {
    let mut request = flock_req(libc::F_RDLCK, off);
    let status = unsafe { libc::fcntl(fd, libc::F_GETLK, &mut request) };
    if status != 0 {
        return true;
    }
    request.l_type != libc::F_UNLCK as i16
}

pub fn poll_in(fd: i32, timeout_ms: i32) -> bool {
    let mut pollfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let ready = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
    ready > 0
}

pub fn random_u64() -> u64 {
    let mut random = 0u64;
    let size = std::mem::size_of::<u64>();
    let got = unsafe { libc::getrandom(&mut random as *mut u64 as *mut libc::c_void, size, 0) };
    if got != size as isize {
        random = now_ns() ^ ((unsafe { libc::getpid() } as u64) << 32);
    }
    random
}

/// Coarse wall-clock seconds since the Unix epoch, for the open and attach
/// times in listings (S11.2).
#[inline]
pub fn wall_s() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut now) };
    now.tv_sec as u64
}

/// A cheap clock for rate limits, good to a few ms.
#[inline]
pub fn coarse_ms() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut now) };
    now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
}

// ---- fork

/// It goes up in each forked child, so a region mapped at an older value
/// was inherited.
static FORK_GEN: AtomicU64 = AtomicU64::new(1);
static ATFORK: std::sync::Once = std::sync::Once::new();

extern "C" fn fork_child() {
    FORK_GEN.fetch_add(1, Relaxed);
}

pub fn fork_gen() -> u64 {
    ATFORK.call_once(|| unsafe {
        libc::pthread_atfork(None, None, Some(fork_child));
    });
    FORK_GEN.load(Relaxed)
}

// ---- the region's directory

/// A checked region directory held open (O_PATH), with the file's name.
pub struct RegionDir {
    pub fd: i32,
    pub base: std::ffi::CString,
}

fn trusted(stat: &libc::stat) -> bool {
    stat.st_uid == 0 || stat.st_uid == unsafe { libc::geteuid() }
}

fn fstat_fd(fd: i32) -> Result<libc::stat, i32> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(-errno());
    }
    Ok(stat)
}

/// Walks the absolute directory `dir` from /, without following new links
/// (S10.5). Each directory must be owned by root or the caller. One that
/// others may write must be sticky, with the next step owned by root or
/// the caller too. Returns the last directory's (O_PATH) descriptor and stat.
fn walk(dir: &[u8]) -> Result<(i32, libc::stat), i32> {
    let c_dir = std::ffi::CString::new(dir).map_err(|_| -libc::EINVAL)?;
    // Resolve links once, as /var/run is often /run. The walk refuses new ones.
    let real = unsafe { libc::realpath(c_dir.as_ptr(), std::ptr::null_mut()) };
    if real.is_null() {
        return Err(-errno());
    }
    let resolved = unsafe { std::ffi::CStr::from_ptr(real) }.to_bytes().to_vec();
    unsafe { libc::free(real as *mut libc::c_void) };
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut fd = unsafe { libc::open(c"/".as_ptr(), flags) };
    if fd < 0 {
        return Err(-errno());
    }
    let fail = |fd: i32, err: i32| {
        unsafe { libc::close(fd) };
        Err(err)
    };
    let mut stat = match fstat_fd(fd) {
        Ok(found) => found,
        Err(err) => return fail(fd, err),
    };
    if !trusted(&stat) || stat.st_mode & 0o022 != 0 {
        return fail(fd, -libc::EPERM);
    }
    for component in resolved.split(|&byte| byte == b'/').filter(|name| !name.is_empty()) {
        let name = std::ffi::CString::new(component).map_err(|_| -libc::EINVAL)?;
        let next = unsafe { libc::openat(fd, name.as_ptr(), flags) };
        if next < 0 {
            let err = errno();
            return fail(
                fd,
                if err == libc::ELOOP || err == libc::ENOTDIR { -libc::EPERM } else { -err },
            );
        }
        let next_stat = match fstat_fd(next) {
            Ok(found) => found,
            Err(err) => {
                unsafe { libc::close(next) };
                return fail(fd, err);
            }
        };
        // A directory owned by another user is one that user may change.
        let open_parent = stat.st_mode & 0o022 != 0;
        if !trusted(&next_stat) || open_parent && stat.st_mode & libc::S_ISVTX == 0 {
            unsafe { libc::close(next) };
            return fail(fd, -libc::EPERM);
        }
        unsafe { libc::close(fd) };
        fd = next;
        stat = next_stat;
    }
    Ok((fd, stat))
}

/// Writes a line to stderr. A failed write, to a closed pipe or a full
/// disk, is ignored. eprintln! would panic instead, and the library runs
/// inside servers and is built to abort on a panic.
pub fn warn(args: std::fmt::Arguments) {
    use std::io::Write;
    let line = format!("{}\n", args);
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// The longest file name of a region, which leaves room within NAME_MAX for
/// the suffix of its temporary name (layout.rs `create_region_at`).
const REGION_NAME_MAX: usize = 200;

/// The directory and file name of the region at the absolute `path`. A
/// path is bytes, which need not be UTF-8.
fn split_path(path: &[u8]) -> Result<(&[u8], &[u8]), i32> {
    if !path.starts_with(b"/") || path.contains(&0) {
        return Err(-libc::EINVAL);
    }
    let slash = path.iter().rposition(|&byte| byte == b'/').unwrap();
    let (dir, base) = (if slash == 0 { &b"/"[..] } else { &path[..slash] }, &path[slash + 1..]);
    if base.is_empty() || base == b"." || base == b".." || base.len() > REGION_NAME_MAX {
        return Err(-libc::EINVAL);
    }
    Ok((dir, base))
}

/// Opens the directory of the region at the absolute `path` (S10.5). It
/// gives -EPERM if anyone but root and the caller could change it or one
/// above it, or if it lets its group or others in at all.
pub fn region_dir(path: impl AsRef<Path>) -> Result<RegionDir, i32> {
    let (dir, base) = split_path(path.as_ref().as_os_str().as_bytes())?;
    let (fd, stat) = walk(dir)?;
    if !trusted(&stat) || stat.st_mode & 0o077 != 0 {
        unsafe { libc::close(fd) };
        return Err(-libc::EPERM);
    }
    let base = std::ffi::CString::new(base).map_err(|_| -libc::EINVAL)?;
    Ok(RegionDir { fd, base })
}

/// As region_dir, but makes the region's directory if it is missing
/// (S10.1). It makes only the last component, in a parent that passes
/// S10.5, with mode 0700 whatever the umask. Then it checks the directory
/// as any other.
pub fn region_dir_make(path: impl AsRef<Path>) -> Result<RegionDir, i32> {
    let path = path.as_ref();
    match region_dir(path) {
        Err(err) if err == -libc::ENOENT => {}
        result => return result,
    }
    let (dir, _) = split_path(path.as_os_str().as_bytes())?;
    let slash = dir.iter().rposition(|&byte| byte == b'/').unwrap();
    let (parent, last) = (if slash == 0 { &b"/"[..] } else { &dir[..slash] }, &dir[slash + 1..]);
    if last.is_empty() || last == b"." || last == b".." {
        return Err(-libc::ENOENT);
    }
    let c_last = std::ffi::CString::new(last).map_err(|_| -libc::EINVAL)?;
    let (parent_fd, parent_stat) = walk(parent)?;
    // In a parent that others may write, only the sticky bit keeps the new
    // directory ours.
    if parent_stat.st_mode & 0o022 != 0 && parent_stat.st_mode & libc::S_ISVTX == 0 {
        unsafe { libc::close(parent_fd) };
        return Err(-libc::EPERM);
    }
    let made = unsafe { libc::mkdirat(parent_fd, c_last.as_ptr(), 0o700) } == 0;
    let err = errno();
    if made {
        let fd = unsafe {
            libc::openat(
                parent_fd,
                c_last.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            if fstat_fd(fd).is_ok_and(|stat| stat.st_uid == unsafe { libc::geteuid() }) {
                unsafe { libc::fchmod(fd, 0o700) };
            }
            unsafe { libc::close(fd) };
        }
    }
    unsafe { libc::close(parent_fd) };
    if !made && err != libc::EEXIST {
        return Err(-err);
    }
    region_dir(path)
}

/// The region file's (dev, ino), checked without opening it (S10.5).
pub fn region_file_key(dir: &RegionDir) -> Result<(u64, u64), i32> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir.fd, dir.base.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) }
        != 0
    {
        return Err(-errno());
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_nlink != 1
        || !trusted(&stat)
        || stat.st_mode & 0o077 != 0
    {
        return Err(-libc::EPERM);
    }
    Ok((stat.st_dev, stat.st_ino))
}

/// The (dev, ino) of a handout socket at the region's name (S10.6). It is
/// checked as a region file is, with a socket in place of a regular file.
/// It must have one link, be owned by root or the caller, and give its
/// group and others no access. It gives Ok(None) if another kind of file
/// is there.
pub fn region_socket_key(dir: &RegionDir) -> Result<Option<(u64, u64)>, i32> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir.fd, dir.base.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) }
        != 0
    {
        return Err(-errno());
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Ok(None);
    }
    if stat.st_nlink != 1 || !trusted(&stat) || stat.st_mode & 0o077 != 0 {
        return Err(-libc::EPERM);
    }
    Ok(Some((stat.st_dev, stat.st_ino)))
}

pub fn fd_key(fd: i32) -> Result<(u64, u64), i32> {
    fstat_fd(fd).map(|stat| (stat.st_dev, stat.st_ino))
}

/// The (dev, ino) of the regular file at the region's name, for
/// tnl_shutdown. It skips region_file_key's checks and follows no link.
/// Anything else there gives -ENOENT.
pub fn region_file_any(dir: &RegionDir) -> Result<(u64, u64), i32> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir.fd, dir.base.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) }
        != 0
    {
        return Err(-errno());
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(-libc::ENOENT);
    }
    Ok((stat.st_dev, stat.st_ino))
}

/// Reads the start of file `key`, at the region's name, into `buf`. It
/// gives -ENOENT if another file is there now, or if it is shorter. It does
/// not wait for a lease or a FIFO's writer. Its close drops this process's
/// record locks on the file, so it is not for a process attached to it.
pub fn region_head(dir: &RegionDir, key: (u64, u64), buf: &mut [u8]) -> Result<(), i32> {
    let fd = unsafe {
        libc::openat(
            dir.fd,
            dir.base.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(-errno());
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let result = if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        Err(-errno())
    } else if (stat.st_dev, stat.st_ino) != key {
        Err(-libc::ENOENT)
    } else {
        match unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) } {
            got if got == buf.len() as isize => Ok(()),
            got if got < 0 => Err(-errno()),
            _ => Err(-libc::ENOENT),
        }
    };
    unsafe { libc::close(fd) };
    result
}
