// SPDX-License-Identifier: LGPL-3.0-or-later
//! The region as a memfd (ARCHITECTURE.DAEMON.md, "The handout"). tnlockd
//! makes it once and keeps it, and so does the service manager's store. A
//! tnlockd that starts without it finds it again in the processes that
//! hold or map it.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use tnl_core::abi::Config;
use tnl_core::layout::{
    fixed_in_file, layout_sound, memfd_region_named, Header, FORMAT, MAGIC, SEALS,
};

/// The longest name memfd_create takes, NAME_MAX less the "memfd:" the kernel
/// puts before it (MFD_NAME_MAX_LEN in mm/memfd.c).
const MFD_NAME_MAX_LEN: usize = libc::NAME_MAX as usize - "memfd:".len();

/// The memfd's name for the region handed out at `base` in the directory
/// that descriptor `dir` holds. It is "tnlock:" and the socket's path,
/// with the links of its directory resolved. tnlockd finds its own region
/// again by this name, and no other's. A tnlockd of another path keeps
/// another region. The name keeps the path's bytes, UTF-8 or not, so two
/// paths never share a name.
pub fn name_for(dir: i32, base: &std::ffi::CStr) -> Result<Vec<u8>, String> {
    let dir_path = std::fs::read_link(format!("/proc/self/fd/{}", dir))
        .map_err(|err| format!("the region's directory: {}", err))?;
    let mut name = b"tnlock:".to_vec();
    name.extend_from_slice(dir_path.as_os_str().as_bytes());
    while name.last() == Some(&b'/') {
        name.pop();
    }
    name.push(b'/');
    name.extend_from_slice(base.to_bytes());
    if name.len() > MFD_NAME_MAX_LEN {
        return Err(format!("{}: too long to name a memfd", String::from_utf8_lossy(&name)));
    }
    Ok(name)
}

/// How /proc names a memfd called `name`.
pub fn link_of(name: &[u8]) -> Vec<u8> {
    [&b"/memfd:"[..], name, &b" (deleted)"[..]].concat()
}

/// What a region descriptor holds. That is its id (the header's `uid`), its
/// size, and the (dev, ino) of its memfd.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub id: u64,
    pub size: u64,
    pub key: (u64, u64),
}

fn os_err(what: &str) -> String {
    format!("{}: {}", what, std::io::Error::last_os_error())
}

/// A new region in a memfd called `name`, with what check() finds in it.
/// layout::memfd_region_named makes it mode 0600, sized and sealed.
pub fn create(cfg: &Config, name: impl AsRef<[u8]>) -> Result<(i32, Region), String> {
    let c_name = std::ffi::CString::new(name.as_ref()).map_err(|_| "a name with a 0 byte")?;
    let (fd, _) = memfd_region_named(&c_name, cfg)
        .map_err(|err| format!("a memfd region: {}", std::io::Error::from_raw_os_error(-err)))?;
    match check(fd) {
        Ok(region) => Ok((fd, region)),
        Err(err) => {
            unsafe { libc::close(fd) };
            Err(err)
        }
    }
}

/// What `fd` holds, if it is a region this tnlockd can serve. That takes a
/// tnlock memfd, sealed as create() seals it, whose header is a region of
/// this format that fills it. Otherwise the result is the reason why not.
pub fn check(fd: i32) -> Result<Region, String> {
    let link = std::fs::read_link(format!("/proc/self/fd/{}", fd))
        .map_err(|e| format!("descriptor {}: {}", fd, e))?;
    if !link.as_os_str().as_bytes().starts_with(b"/memfd:tnlock") {
        return Err(format!("{} is no tnlock memfd", link.display()));
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(os_err("fstat"));
    }
    // Only the name says which region this is, and any process may make a
    // memfd with that name. So the creator must be one that S10.5 admits,
    // which is root or this daemon's own user. Without this check, a local
    // user's memfd would be adopted and handed to every server, while the
    // user keeps a writable mapping.
    let own_uid = unsafe { libc::geteuid() };
    if stat.st_uid != 0 && stat.st_uid != own_uid {
        return Err(format!("a memfd of uid {}, not root or {}", stat.st_uid, own_uid));
    }
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    if seals < 0 || seals & SEALS != SEALS {
        return Err(format!(
            "seals {:#x}: not sealed against shrinking, growing and new seals",
            seals
        ));
    }
    let mut head = vec![0u8; std::mem::size_of::<Header>()];
    if unsafe { libc::pread(fd, head.as_mut_ptr() as *mut libc::c_void, head.len(), 0) }
        != head.len() as isize
    {
        return Err("too short for a region".into());
    }
    let at =
        |o: usize| u64::from_ne_bytes(head[o..o + std::mem::size_of::<u64>()].try_into().unwrap());
    let version = u32::from_ne_bytes(
        head[std::mem::offset_of!(Header, version)..][..std::mem::size_of::<u32>()]
            .try_into()
            .unwrap(),
    );
    if at(std::mem::offset_of!(Header, magic)) != MAGIC {
        return Err("no region header".into());
    }
    // The block comes from a copy whose checksum agrees, as at an attach.
    let Some(fixed) = fixed_in_file(fd, stat.st_size as u64) else {
        if version != FORMAT {
            return Err(format!("a region of format {:#x}, not {:#x}", version, FORMAT));
        }
        return Err("a region whose fixed block fails its checksum in both copies".into());
    };
    if fixed.version != FORMAT {
        return Err(format!("a region of format {:#x}, not {:#x}", fixed.version, FORMAT));
    }
    if fixed.layout.total != stat.st_size as u64 || !layout_sound(&fixed.layout) {
        return Err("a region header that does not fit its memfd".into());
    }
    Ok(Region { id: fixed.uid, size: stat.st_size as u64, key: (stat.st_dev, stat.st_ino) })
}

/// A read-only description of the region (O_RDONLY through /proc/self/fd),
/// for read-only handouts. Its holder keeps it open, since closing any
/// descriptor of the region drops the process's record locks on it.
pub fn read_only(fd: i32) -> Result<i32, String> {
    let path = std::ffi::CString::new(format!("/proc/self/fd/{}", fd)).unwrap();
    let reopened = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if reopened < 0 {
        return Err(os_err("read-only reopen"));
    }
    Ok(reopened)
}

/// A process other than this one that holds a tnlock memfd (`fd`), or only
/// maps it (`range`, as /proc/<pid>/map_files names the mapping).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    pub pid: i32,
    pub fd: Option<i32>,
    pub range: Option<String>,
    pub key: (u64, u64),
    /// The holding process's user, from /proc/<pid>. It decides whether
    /// S10.5 admits the holder at all.
    pub uid: u32,
}

/// Every process but this one that holds or maps a memfd called `name`,
/// from /proc. A holder appears once per descriptor. A mapper appears only
/// if it holds no descriptor of the memfd. A process this one may not
/// inspect is not seen.
pub fn holders(name: impl AsRef<[u8]>) -> Vec<Holder> {
    let link = link_of(name.as_ref());
    let listed = crate::maps::as_listed(&link);
    let mut found = Vec::new();
    for pid in crate::maps::pids() {
        let uid =
            std::fs::metadata(format!("/proc/{}", pid)).map(|info| info.uid()).unwrap_or(u32::MAX);
        let mut held = Vec::new();
        for fd_entry in
            std::fs::read_dir(format!("/proc/{}/fd", pid)).into_iter().flatten().flatten()
        {
            let path = fd_entry.path();
            let Some(fd_number) = fd_entry.file_name().to_str().and_then(|s| s.parse().ok()) else {
                continue;
            };
            if std::fs::read_link(&path).is_ok_and(|l| l.as_os_str().as_bytes() == link) {
                if let Ok(info) = std::fs::metadata(&path) {
                    held.push((info.dev(), info.ino()));
                    found.push(Holder {
                        pid,
                        fd: Some(fd_number),
                        range: None,
                        key: (info.dev(), info.ino()),
                        uid,
                    });
                }
            }
        }
        let lines = crate::maps::lines_of(pid);
        for info in lines.iter().filter_map(|line| crate::maps::parse(line)) {
            if info.path != listed.as_slice() {
                continue;
            }
            let key = (libc::makedev(info.dev.0, info.dev.1), info.ino);
            if !held.contains(&key) && !found.iter().any(|h: &Holder| h.pid == pid && h.key == key)
            {
                found.push(Holder { pid, fd: None, range: Some(info.range.to_string()), key, uid });
            }
        }
    }
    found
}

/// A descriptor of the memfd that `holder` holds, taken from its process with
/// pidfd_getfd. For a mapping alone, it is opened through
/// /proc/<pid>/map_files. Either way needs root, or ptrace rights over the
/// holder. It must still be the memfd `holder` named.
pub fn take(holder: &Holder) -> Result<i32, String> {
    let fd = match (holder.fd, &holder.range) {
        (Some(fd_number), _) => {
            let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, holder.pid, 0) } as i32;
            if pidfd < 0 {
                return Err(os_err("pidfd_open"));
            }
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd, fd_number, 0) } as i32;
            let err = os_err("pidfd_getfd");
            unsafe { libc::close(pidfd) };
            if fd < 0 {
                return Err(err);
            }
            fd
        }
        (None, Some(range)) => {
            let path = std::ffi::CString::new(format!("/proc/{}/map_files/{}", holder.pid, range))
                .unwrap();
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(os_err("map_files"));
            }
            fd
        }
        (None, None) => return Err("nothing to take".into()),
    };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 || (stat.st_dev, stat.st_ino) != holder.key {
        unsafe { libc::close(fd) };
        return Err("the descriptor changed meanwhile".into());
    }
    Ok(fd)
}

/// Where the region tnlockd serves came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The service manager's store, passed back at start (LISTEN_FDS).
    Store,
    /// A region taken from this process, which held or mapped it.
    Taken(i32),
    /// A new region made at this start.
    Made,
}

/// The region to serve at start. That is the one the service manager
/// passed back, which belongs to the unit whatever tnlock memfd it is.
/// Otherwise it is the memfd called `name` that processes still hold or
/// map, and otherwise a new one. There is never a new one while a process
/// that S10.5 admits holds or maps one. While none of theirs can be taken,
/// `wait` gets their pids and the reason. If `wait` returns false, the
/// wait ends with None. Descriptors passed back but not used are closed.
/// Nothing is attached yet, so no record lock goes with them. They leave
/// the store too, because otherwise one of another format would stay
/// there for good after an upgrade, as a region the wait below never sees
/// end.
pub fn obtain(
    cfg: &Config,
    name: &[u8],
    passed: Vec<(i32, String)>,
    wait: &mut dyn FnMut(&[i32], &str) -> bool,
) -> Result<Option<(i32, Region, Origin)>, String> {
    let (mut found, mut gone): (Option<(i32, Region, String)>, Vec<String>) = (None, Vec::new());
    for (fd, stored) in passed {
        match check(fd) {
            Ok(region) if found.is_none() => found = Some((fd, region, stored)),
            other => {
                let why = other.err().unwrap_or_else(|| "a second region".into());
                eprintln!("tnlockd: the store's descriptor {:?} leaves the store: {}", stored, why);
                unsafe { libc::close(fd) };
                if !gone.contains(&stored) {
                    gone.push(stored);
                }
            }
        }
    }
    for stored in &gone {
        if let Err(err) = crate::sd::notify(&format!("FDSTOREREMOVE=1\nFDNAME={}", stored), None) {
            eprintln!("tnlockd: {}", err);
        }
    }
    if let Some((fd, region, stored)) = found {
        // The removal by name took this one out too, so put it back.
        if gone.contains(&stored) {
            let _ = crate::sd::notify(&format!("FDSTORE=1\nFDNAME={}", stored), Some(fd));
        }
        return Ok(Some((fd, region, Origin::Store)));
    }
    let own_uid = unsafe { libc::geteuid() };
    loop {
        // Only a holder that S10.5 admits counts. A memfd of another user is
        // not this region, whatever its name says. Counting it as a second
        // region would stop the takeover. Waiting for it would let any local
        // process keep the region from being made
        // (ARCHITECTURE.SECURITY.md section 1).
        let admitted: Vec<Holder> = holders(name)
            .into_iter()
            .filter(|holder| holder.uid == 0 || holder.uid == own_uid)
            .collect();
        if admitted.is_empty() {
            let (fd, region) = create(cfg, name)?;
            return Ok(Some((fd, region, Origin::Made)));
        }
        let mut keys: Vec<(u64, u64)> = admitted.iter().map(|holder| holder.key).collect();
        keys.sort_unstable();
        keys.dedup();
        let mut why = format!("{} regions are held", keys.len());
        if keys.len() == 1 {
            for holder in &admitted {
                match take(holder).and_then(|fd| {
                    check(fd).map(|region| (fd, region)).inspect_err(|_| unsafe {
                        libc::close(fd);
                    })
                }) {
                    Ok((fd, region)) => return Ok(Some((fd, region, Origin::Taken(holder.pid)))),
                    Err(err) => why = format!("pid {}: {}", holder.pid, err),
                }
            }
        }
        let mut pids: Vec<i32> = admitted.iter().map(|holder| holder.pid).collect();
        pids.dedup();
        if !wait(&pids, &why) {
            return Ok(None);
        }
    }
}
