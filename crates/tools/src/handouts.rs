// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnlockd's side of the handout (ARCHITECTURE.DAEMON.md, "The handout";
//! SPEC S10.6). It decides who may have the region, and sends the reply
//! that brings it. The messages and socket calls are in tnl_core::handout.

use std::time::{Duration, Instant};
use tnl_core::handout::{self, Reply, HANDOUT_READ_ONLY};

/// What tnlockd hands out, and to whom.
pub struct Giver {
    /// The region opened read-write, which is tnlockd's own memfd.
    pub read_write: i32,
    /// The region opened read-only, through a description opened once and
    /// kept (memfd::read_only).
    pub read_only: i32,
    pub id: u64,
    pub size: u64,
    /// The systemd units whose processes may attach. With none, any root process may.
    pub units: Vec<String>,
}

/// How long a connection has to send its request before tnlockd drops it,
/// so that silent peers do not keep every place of WAITING_MAX.
const TURN_MS: u64 = 1000;
/// The pause after a failed accept or poll, so a lasting error does not spin.
const ACCEPT_PAUSE_MS: u64 = 100;
/// The most connections that wait for their requests at once. Later ones
/// wait in the socket's backlog.
const WAITING_MAX: usize = 128;

/// A connection that tnlockd accepted and has not closed yet.
struct Waiting {
    connection: i32,
    /// The peer's pid, uid and unit, for the log.
    who: String,
    /// When the connection goes if no request has come.
    deadline: Instant,
    /// The peer was refused, and its refusal sent. The connection stays
    /// until the peer sends or hangs up. A close while the peer's request
    /// lay unread would fail the peer's read of the refusal with
    /// ECONNRESET.
    refused: bool,
}

impl Giver {
    /// Checks the peer of connection `connection`, which was just accepted,
    /// waits up to TURN_MS for its request, answers it and closes it. It
    /// returns the line to log, which names who attached, read-write or
    /// read-only, or who was refused and why. tnlockd serves through
    /// spawn, and the tests serve one connection at a time through this.
    pub fn serve(&self, connection: i32) -> String {
        let (waiting, refusal) = self.admit(connection);
        let Some(waiting) = waiting else {
            return refusal.unwrap_or_default();
        };
        let wait = waiting.deadline.saturating_duration_since(Instant::now());
        let mut entry = libc::pollfd { fd: connection, events: libc::POLLIN, revents: 0 };
        let ready = unsafe { libc::poll(&mut entry, 1, wait.as_millis() as i32) } > 0;
        let line = self.finish(waiting, ready);
        refusal.or(line).unwrap_or_default()
    }

    /// Checks the peer of connection `connection` before anything is read
    /// from it. A peer that may not attach gets its refusal at once. It
    /// returns the connection to wait on, unless it closed it, and the line
    /// to log now, if any.
    fn admit(&self, connection: i32) -> (Option<Waiting>, Option<String>) {
        let deadline = Instant::now() + Duration::from_millis(TURN_MS);
        let (pid, uid, _) = match handout::peer_cred(connection) {
            Ok(credentials) => credentials,
            Err(error) => {
                unsafe { libc::close(connection) };
                return (None, Some(format!("handout: no peer credentials: {}", err(error))));
            }
        };
        let unit = peer_unit(connection);
        let who = format!("pid {} uid {} unit {}", pid, uid, unit.as_deref().unwrap_or("-"));
        // Root may attach, and so may tnlockd's own user when tnlockd runs
        // as another user, as in tests.
        let refusal = if uid != 0 && uid != unsafe { libc::geteuid() } {
            Some((-libc::EPERM, "not root".to_string()))
        } else if self.units.is_empty() || pid == unsafe { libc::getpid() } {
            None
        } else {
            match &unit {
                Ok(name) if self.units.iter().any(|a| a == name) => None,
                Ok(name) => Some((-libc::EACCES, format!("unit {} is not allowed", name))),
                Err(error) => Some((-libc::EACCES, format!("no unit: {}", error))),
            }
        };
        let line = refusal.map(|(status, why)| {
            let _ = handout::send_reply(connection, &Reply::refuse(status), None);
            format!("refused {}: {}", who, why)
        });
        let refused = line.is_some();
        (Some(Waiting { connection, who, deadline, refused }), line)
    }

    /// Ends connection `waiting`, which has a request or a hangup to read
    /// if `ready`, or else ran out of time. It returns the line to log, if
    /// any.
    fn finish(&self, waiting: Waiting, ready: bool) -> Option<String> {
        let Waiting { connection, who, refused, .. } = waiting;
        let line = if refused {
            if ready {
                let _ = handout::recv_request(connection);
            }
            None
        } else if ready {
            Some(self.answer(connection, &who))
        } else {
            Some(format!("handout: {}: no request within {} ms", who, TURN_MS))
        };
        unsafe { libc::close(connection) };
        line
    }

    /// Reads the request of connection `connection`, whose peer `who` passed
    /// the checks, and answers it.
    fn answer(&self, connection: i32, who: &str) -> String {
        let req = match handout::recv_request(connection) {
            Ok(req) => req,
            Err(error) => return format!("handout: {}: no request: {}", who, err(error)),
        };
        let wants_read_only = req.flags & HANDOUT_READ_ONLY != 0;
        let access = if wants_read_only { "read-only" } else { "read-write" };
        if let Err(reply) = handout::check_request(&req) {
            let _ = handout::send_reply(connection, &Reply::refuse(reply.status), None);
            return format!(
                "refused {} {}: request version {} kind {} flags {:#x}",
                who, access, req.version, req.kind, req.flags
            );
        }
        let reply = Reply {
            version: handout::VERSION,
            status: 0,
            flags: if wants_read_only { HANDOUT_READ_ONLY } else { 0 },
            id: self.id,
            size: self.size,
            format: tnl_core::layout::FORMAT,
        };
        match handout::send_reply(
            connection,
            &reply,
            Some(if wants_read_only { self.read_only } else { self.read_write }),
        ) {
            Ok(()) => format!("attach {} {}", who, access),
            Err(error) => format!("handout: {} {}: {}", who, access, err(error)),
        }
    }

    /// Serves handouts on listening socket `listener` until the process
    /// ends. It polls the listener and every connection that waits for its
    /// request. So a peer that sends nothing holds up only itself.
    fn run(&self, listener: i32) {
        unsafe {
            let flags = libc::fcntl(listener, libc::F_GETFL);
            libc::fcntl(listener, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        let mut waiting: Vec<Waiting> = Vec::new();
        loop {
            let soonest = waiting.iter().map(|item| item.deadline).min();
            let timeout = soonest.map_or(-1, |deadline| {
                // Rounded up, so that a deadline is due when poll returns.
                let left = deadline.saturating_duration_since(Instant::now());
                left.as_millis() as i32 + 1
            });
            let mut fds = Vec::with_capacity(waiting.len() + 1);
            let more = if waiting.len() < WAITING_MAX { libc::POLLIN } else { 0 };
            fds.push(libc::pollfd { fd: listener, events: more, revents: 0 });
            for item in &waiting {
                fds.push(libc::pollfd { fd: item.connection, events: libc::POLLIN, revents: 0 });
            }
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) } < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINTR) {
                    eprintln!("tnlockd: handout: {}", err);
                    std::thread::sleep(Duration::from_millis(ACCEPT_PAUSE_MS));
                }
                continue;
            }
            let now = Instant::now();
            let mut kept = Vec::with_capacity(waiting.len());
            for (item, entry) in waiting.drain(..).zip(&fds[1..]) {
                let ready = entry.revents != 0;
                if !ready && now < item.deadline {
                    kept.push(item);
                } else if let Some(line) = self.finish(item, ready) {
                    eprintln!("tnlockd: {}", line);
                }
            }
            waiting = kept;
            if fds[0].revents != 0 {
                self.accept_all(listener, &mut waiting);
            }
        }
    }

    /// Accepts the connections that `listener` has queued, up to
    /// WAITING_MAX waiting in all, and checks each peer.
    fn accept_all(&self, listener: i32, waiting: &mut Vec<Waiting>) {
        while waiting.len() < WAITING_MAX {
            let connection = unsafe {
                libc::accept4(
                    listener,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                )
            };
            if connection < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) | Some(libc::ECONNABORTED) => continue,
                    Some(libc::EAGAIN) => {}
                    _ => {
                        eprintln!("tnlockd: handout: {}", err);
                        std::thread::sleep(Duration::from_millis(ACCEPT_PAUSE_MS));
                    }
                }
                return;
            }
            let (item, line) = self.admit(connection);
            if let Some(line) = line {
                eprintln!("tnlockd: {}", line);
            }
            waiting.extend(item);
        }
    }
}

fn err(status: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(-status)
}

/// The systemd unit of a cgroup. That is the first part of its path that is
/// not a slice ("/system.slice/app.service" gives app.service).
pub fn unit_of(cgroup: &str) -> Option<&str> {
    cgroup.split('/').find(|c| !c.is_empty() && !c.ends_with(".slice"))
}

/// struct pidfd_info in its first version (64 bytes, Linux 6.13).
#[repr(C)]
#[derive(Default)]
struct PidfdInfo {
    mask: u64,
    cgroupid: u64,
    pid: u32,
    /// The fields after pid, tgid to exit_code, which tnlockd does not read.
    rest: [u32; 11],
}

/// The magic number of the pidfs ioctls (linux/pidfd.h).
const PIDFS_IOCTL_MAGIC: u32 = 0xff;
/// PIDFD_GET_INFO's number among the pidfs ioctls (linux/pidfd.h).
const PIDFD_GET_INFO_NR: u32 = 11;
/// PIDFD_GET_INFO for PidfdInfo, whose size in the number tells the kernel how
/// much to fill.
const PIDFD_GET_INFO: libc::c_ulong =
    libc::_IOWR::<PidfdInfo>(PIDFS_IOCTL_MAGIC, PIDFD_GET_INFO_NR);

/// The unit of the process at the other end of `connection`, found through its
/// pidfd (SO_PEERPIDFD, Linux 6.5). /proc/<pid>/cgroup names the cgroup, and
/// that cgroup's inode must equal the pidfd's cgroup id, so neither a reused
/// pid nor a move to another cgroup since is taken for the peer's.
pub fn peer_unit(connection: i32) -> Result<String, String> {
    let mut pidfd: i32 = -1;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            connection,
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            &mut pidfd as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    } != 0
    {
        return Err(format!("SO_PEERPIDFD: {}", std::io::Error::last_os_error()));
    }
    let mut info = PidfdInfo {
        mask: u64::from(libc::PIDFD_INFO_PID | libc::PIDFD_INFO_CGROUPID),
        ..Default::default()
    };
    let status = unsafe { libc::ioctl(pidfd, PIDFD_GET_INFO, &mut info as *mut PidfdInfo) };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(pidfd) };
    if status != 0 {
        return Err(format!("PIDFD_GET_INFO: {}", err));
    }
    if info.mask & u64::from(libc::PIDFD_INFO_CGROUPID) == 0 {
        return Err("no cgroup id".into());
    }
    let cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", info.pid))
        .map_err(|err| format!("cgroup: {}", err))?;
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::")).ok_or("no cgroup v2 path")?;
    let ino = std::fs::metadata(format!("/sys/fs/cgroup{}", path))
        .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
        .map_err(|err| format!("{}: {}", path, err))?;
    if ino != info.cgroupid {
        return Err(format!("{} is not the peer's cgroup now", path));
    }
    unit_of(path).map(str::to_string).ok_or_else(|| format!("{} is in no unit", path))
}

/// Serves handouts on listening socket `listener` until the process ends,
/// on a thread of its own, and logs each connection.
pub fn spawn(listener: i32, giver: Giver) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || giver.run(listener))
}
