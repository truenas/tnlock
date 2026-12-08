// SPDX-License-Identifier: LGPL-3.0-or-later
//! The handout is how a process gets the region's descriptor from tnlockd
//! (S10.6, and docs/ARCHITECTURE.DAEMON.md, "The handout"). One
//! connection to a SOCK_SEQPACKET socket carries one request and one
//! reply. The reply brings the region's memfd with SCM_RIGHTS. Both sides
//! use this module, the library's tnl_attach and tnlockd.

use crate::sys::errno;

/// "TNLH", the first word of every message.
pub const MAGIC: u32 = u32::from_le_bytes(*b"TNLH");
/// The protocol version this side speaks.
pub const VERSION: u16 = 1;
/// The request kind that asks for the region.
pub const HANDOUT_ATTACH: u16 = 1;
/// The reply kind, which brings the region or the reason for a refusal.
pub const HANDOUT_REGION: u16 = 2;
/// In a request, a read-only description will do. In a reply, the
/// description sent is read-only.
pub const HANDOUT_READ_ONLY: u32 = 1;
pub const REQUEST_LEN: usize = 16;
pub const REPLY_LEN: usize = 40;
/// Connections the handout socket queues before tnlockd accepts them.
const BACKLOG: i32 = 128;
/// The longest message read. Up to this size, the bytes past REQUEST_LEN
/// or REPLY_LEN are ignored, as fields of a later version. A longer
/// message arrives truncated and gives -EBADMSG (`recv_msg`).
const MSG_MAX: usize = 256;
/// How long a client waits for the daemon (connect, send, reply).
pub const TIMEOUT_MS: u64 = 10_000;
/// Where a message's version lies, after its magic word.
const VERSION_AT: usize = 4;
/// Where a message's kind lies.
const KIND_AT: usize = 6;
/// Where a request's flags lie.
const REQUEST_FLAGS_AT: usize = 8;
/// Where a reply's status lies.
const STATUS_AT: usize = 8;
/// Where a reply's flags lie.
const REPLY_FLAGS_AT: usize = 12;
/// Where a reply's region id lies.
const ID_AT: usize = 16;
/// Where a reply's region size lies.
const SIZE_AT: usize = 24;
/// Where a reply's region format lies.
const FORMAT_AT: usize = 32;
/// The size of a send's control buffer, in u64 words.
const SEND_CONTROL_WORDS: usize = 4;
/// The size of a receive's control buffer, in u64 words.
const RECEIVE_CONTROL_WORDS: usize = 16;

/// A request from client to server, 16 bytes, little-endian.
///
/// | off | type | field |
/// |---|---|---|
/// | 0 | u32 | MAGIC |
/// | 4 | u16 | version |
/// | 6 | u16 | kind: HANDOUT_ATTACH |
/// | 8 | u32 | flags: HANDOUT_READ_ONLY |
/// | 12 | u32 | 0 |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub version: u16,
    pub kind: u16,
    pub flags: u32,
}

/// A reply from server to client, 40 bytes, little-endian. With status 0
/// it brings exactly one descriptor (SCM_RIGHTS).
///
/// | off | type | field |
/// |---|---|---|
/// | 0 | u32 | MAGIC |
/// | 4 | u16 | version |
/// | 6 | u16 | kind: HANDOUT_REGION |
/// | 8 | i32 | status: 0 or -errno |
/// | 12 | u32 | flags: HANDOUT_READ_ONLY |
/// | 16 | u64 | id: the region's random id (its header's `uid`) |
/// | 24 | u64 | size: the region's length in bytes |
/// | 32 | u32 | format: the region's format (layout::FORMAT) |
/// | 36 | u32 | 0 |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub version: u16,
    pub status: i32,
    pub flags: u32,
    pub id: u64,
    pub size: u64,
    pub format: u32,
}

impl Request {
    pub fn attach(flags: u32) -> Request {
        Request { version: VERSION, kind: HANDOUT_ATTACH, flags }
    }

    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut bytes = [0u8; REQUEST_LEN];
        put(&mut bytes, 0, &MAGIC.to_le_bytes());
        put(&mut bytes, VERSION_AT, &self.version.to_le_bytes());
        put(&mut bytes, KIND_AT, &self.kind.to_le_bytes());
        put(&mut bytes, REQUEST_FLAGS_AT, &self.flags.to_le_bytes());
        bytes
    }

    /// A message that is no request gives -EBADMSG. A request of another
    /// version still decodes, for the server to answer -EPROTONOSUPPORT.
    pub fn decode(bytes: &[u8]) -> Result<Request, i32> {
        if bytes.len() < REQUEST_LEN || u32le(bytes, 0) != MAGIC {
            return Err(-libc::EBADMSG);
        }
        Ok(Request {
            version: u16le(bytes, VERSION_AT),
            kind: u16le(bytes, KIND_AT),
            flags: u32le(bytes, REQUEST_FLAGS_AT),
        })
    }
}

impl Reply {
    /// A refusal, which brings no descriptor.
    pub fn refuse(status: i32) -> Reply {
        Reply { version: VERSION, status, ..Reply::default() }
    }

    pub fn encode(&self) -> [u8; REPLY_LEN] {
        let mut bytes = [0u8; REPLY_LEN];
        put(&mut bytes, 0, &MAGIC.to_le_bytes());
        put(&mut bytes, VERSION_AT, &self.version.to_le_bytes());
        put(&mut bytes, KIND_AT, &HANDOUT_REGION.to_le_bytes());
        put(&mut bytes, STATUS_AT, &self.status.to_le_bytes());
        put(&mut bytes, REPLY_FLAGS_AT, &self.flags.to_le_bytes());
        put(&mut bytes, ID_AT, &self.id.to_le_bytes());
        put(&mut bytes, SIZE_AT, &self.size.to_le_bytes());
        put(&mut bytes, FORMAT_AT, &self.format.to_le_bytes());
        bytes
    }

    /// A message that is no reply gives -EBADMSG, and one of a version this
    /// side does not speak gives -EPROTO.
    pub fn decode(bytes: &[u8]) -> Result<Reply, i32> {
        if bytes.len() < REPLY_LEN
            || u32le(bytes, 0) != MAGIC
            || u16le(bytes, KIND_AT) != HANDOUT_REGION
        {
            return Err(-libc::EBADMSG);
        }
        let version = u16le(bytes, VERSION_AT);
        if version != VERSION {
            return Err(-libc::EPROTO);
        }
        Ok(Reply {
            version,
            status: u32le(bytes, STATUS_AT) as i32,
            flags: u32le(bytes, REPLY_FLAGS_AT),
            id: u64le(bytes, ID_AT),
            size: u64le(bytes, SIZE_AT),
            format: u32le(bytes, FORMAT_AT),
        })
    }
}

/// Checks a request, before the server's own checks of the peer. The
/// result is Ok for an attach it can serve, or else the refusal to send.
pub fn check_request(req: &Request) -> Result<(), Reply> {
    if req.version != VERSION {
        return Err(Reply::refuse(-libc::EPROTONOSUPPORT));
    }
    if req.kind != HANDOUT_ATTACH || req.flags & !HANDOUT_READ_ONLY != 0 {
        return Err(Reply::refuse(-libc::EINVAL));
    }
    Ok(())
}

fn put(bytes: &mut [u8], offset: usize, field: &[u8]) {
    bytes[offset..offset + field.len()].copy_from_slice(field);
}

fn u16le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + std::mem::size_of::<u32>()].try_into().unwrap())
}

fn u64le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + std::mem::size_of::<u64>()].try_into().unwrap())
}

// ---- sockets

/// The socket named `base` in directory `dir`, as an address that resolves
/// through the descriptor `dir`, not through the path again. An O_PATH
/// descriptor will do. The address fits sun_path for any directory.
fn addr_at(dir: i32, base: &std::ffi::CStr) -> Result<(libc::sockaddr_un, libc::socklen_t), i32> {
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as u16;
    let mut name = format!("/proc/self/fd/{}/", dir).into_bytes();
    name.extend_from_slice(base.to_bytes());
    if name.len() >= address.sun_path.len() {
        return Err(-libc::ENAMETOOLONG);
    }
    for (i, byte) in name.iter().enumerate() {
        address.sun_path[i] = *byte as libc::c_char;
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + name.len() + 1;
    Ok((address, len as libc::socklen_t))
}

fn sock(kind: i32) -> Result<i32, i32> {
    let fd = unsafe { libc::socket(libc::AF_UNIX, kind | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(-errno());
    }
    Ok(fd)
}

fn seqpacket() -> Result<i32, i32> {
    sock(libc::SOCK_SEQPACKET)
}

fn set_timeouts(socket: i32, ms: u64) {
    let duration = std::time::Duration::from_millis(ms);
    let timeout = libc::timeval {
        tv_sec: duration.as_secs() as libc::time_t,
        tv_usec: duration.subsec_micros() as libc::suseconds_t,
    };
    for option in [libc::SO_SNDTIMEO, libc::SO_RCVTIMEO] {
        unsafe {
            libc::setsockopt(
                socket,
                libc::SOL_SOCKET,
                option,
                &timeout as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
    }
}

/// A server's listening socket `base` in directory `dir`, of type `kind`,
/// with any flags the caller wants besides `SOCK_CLOEXEC`. Its mode is
/// 0600 from the start. The mode is set on the socket before bind(), and
/// bind() makes the file with it, less the umask. So no one can connect
/// while the mode is wider. A socket file already at the name is removed
/// first. Any other file there gives -EEXIST.
///
/// Every step works on `dir`'s descriptor, bind() included. So the
/// directory's path is not looked up again, and no other directory can
/// be swapped in between (ARCHITECTURE.SECURITY.md section 2).
pub fn listen_kind_at(dir: i32, base: &std::ffi::CStr, kind: i32) -> Result<i32, i32> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir, base.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            return Err(-libc::EEXIST);
        }
        unsafe { libc::unlinkat(dir, base.as_ptr(), 0) };
    }
    let socket = sock(kind)?;
    let fail = |err: i32| {
        unsafe { libc::close(socket) };
        Err(err)
    };
    if unsafe { libc::fchmod(socket, 0o600) } != 0 {
        return fail(-errno());
    }
    let (address, len) = match addr_at(dir, base) {
        Ok(pair) => pair,
        Err(err) => return fail(err),
    };
    if unsafe { libc::bind(socket, &address as *const _ as *const libc::sockaddr, len) } != 0 {
        return fail(-errno());
    }
    if unsafe { libc::listen(socket, BACKLOG) } != 0 {
        let err = -errno();
        unsafe { libc::unlinkat(dir, base.as_ptr(), 0) };
        return fail(err);
    }
    Ok(socket)
}

/// `listen_kind_at` for the handout protocol's socket, which is
/// SOCK_SEQPACKET.
pub fn listen_at(dir: i32, base: &std::ffi::CStr) -> Result<i32, i32> {
    listen_kind_at(dir, base, libc::SOCK_SEQPACKET)
}

/// A client's connection to the socket `base` in directory `dir`, which
/// gives up on the daemon after TIMEOUT_MS.
pub fn connect_at(dir: i32, base: &std::ffi::CStr) -> Result<i32, i32> {
    let (address, len) = addr_at(dir, base)?;
    let socket = seqpacket()?;
    set_timeouts(socket, TIMEOUT_MS);
    if unsafe { libc::connect(socket, &address as *const _ as *const libc::sockaddr, len) } != 0 {
        let err = errno();
        unsafe { libc::close(socket) };
        return Err(-if err == libc::EAGAIN || err == libc::EINPROGRESS {
            libc::ETIMEDOUT
        } else {
            err
        });
    }
    Ok(socket)
}

/// The (pid, uid, gid) of the process at the other end (SO_PEERCRED). They
/// are as they were at its connect(), or for a server, at its listen().
pub fn peer_cred(socket: i32) -> Result<(i32, u32, u32), i32> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut len,
        )
    } != 0
    {
        return Err(-errno());
    }
    Ok((credentials.pid, credentials.uid, credentials.gid))
}

fn send_msg(socket: i32, bytes: &[u8], fd: Option<i32>) -> Result<(), i32> {
    let mut iov =
        libc::iovec { iov_base: bytes.as_ptr() as *mut libc::c_void, iov_len: bytes.len() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // The buffer has room for one descriptor and is aligned for cmsghdr.
    let mut control = [0u64; SEND_CONTROL_WORDS];
    if let Some(fd) = fd {
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as usize;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut i32, fd);
        }
    }
    let sent = unsafe { libc::sendmsg(socket, &msg, libc::MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(-errno());
    }
    if sent as usize != bytes.len() {
        return Err(-libc::EMSGSIZE);
    }
    Ok(())
}

/// One message and the descriptors that came with it, close-on-exec.
/// More descriptors than `control` has room for, or more than MSG_MAX bytes,
/// make the message -EBADMSG. The descriptors that arrived are returned
/// all the same, for the caller to judge. One for a region this process
/// holds must not be closed (S10.6).
fn recv_msg(socket: i32, fds: &mut Vec<i32>) -> Result<Vec<u8>, i32> {
    let mut bytes = vec![0u8; MSG_MAX];
    let mut iov =
        libc::iovec { iov_base: bytes.as_mut_ptr() as *mut libc::c_void, iov_len: bytes.len() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut control = [0u64; RECEIVE_CONTROL_WORDS];
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = std::mem::size_of_val(&control);
    let received = unsafe { libc::recvmsg(socket, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if received < 0 {
        let err = errno();
        return Err(-if err == libc::EAGAIN { libc::ETIMEDOUT } else { err });
    }
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let count = ((*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize)
                    / std::mem::size_of::<i32>();
                for i in 0..count {
                    fds.push(std::ptr::read_unaligned(
                        (libc::CMSG_DATA(cmsg) as *const i32).add(i),
                    ));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if received == 0 {
        return Err(-libc::ECONNRESET);
    }
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(-libc::EBADMSG);
    }
    bytes.truncate(received as usize);
    Ok(bytes)
}

/// A client's whole exchange. It connects to `base` in `dir`, checks that
/// the server is root or this process's user, asks, and reads the reply.
/// On success the region's descriptor is the one in `fds`. Every
/// descriptor that came is there, on failure too, for the caller to judge.
pub fn ask_at(
    dir: i32,
    base: &std::ffi::CStr,
    flags: u32,
    fds: &mut Vec<i32>,
) -> Result<Reply, i32> {
    let socket = connect_at(dir, base)?;
    let reply = peer_cred(socket)
        .and_then(|(_, uid, _)| {
            if uid == 0 || uid == unsafe { libc::geteuid() } {
                Ok(())
            } else {
                Err(-libc::EPERM)
            }
        })
        .and_then(|_| send_request(socket, &Request::attach(flags)))
        .and_then(|_| recv_reply(socket, fds));
    unsafe { libc::close(socket) };
    match reply {
        Ok(reply) if reply.status < 0 => Err(reply.status),
        other => other,
    }
}

pub fn send_request(socket: i32, req: &Request) -> Result<(), i32> {
    send_msg(socket, &req.encode(), None)
}

/// A server's read of a request. A descriptor sent with one is closed.
pub fn recv_request(socket: i32) -> Result<Request, i32> {
    let mut fds = Vec::new();
    let result = recv_msg(socket, &mut fds);
    for fd in fds {
        unsafe { libc::close(fd) };
    }
    Request::decode(&result?)
}

/// Sends `reply`, with `fd` when its status is 0. The descriptor is shared,
/// not moved, so the caller keeps its own.
pub fn send_reply(socket: i32, reply: &Reply, fd: Option<i32>) -> Result<(), i32> {
    if (reply.status == 0) != fd.is_some() {
        return Err(-libc::EINVAL);
    }
    send_msg(socket, &reply.encode(), fd)
}

/// A client's read of the reply. Every descriptor received is in `fds`,
/// exactly one on success. The caller decides what to close.
pub fn recv_reply(socket: i32, fds: &mut Vec<i32>) -> Result<Reply, i32> {
    let bytes = recv_msg(socket, fds)?;
    let reply = Reply::decode(&bytes)?;
    if reply.status > 0 || (reply.status == 0) != (fds.len() == 1) {
        return Err(-libc::EBADMSG);
    }
    Ok(reply)
}
