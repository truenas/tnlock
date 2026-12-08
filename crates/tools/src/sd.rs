// SPDX-License-Identifier: LGPL-3.0-or-later
//! Talks to the service manager without libsystemd. It sends notify
//! messages, one of which can carry a descriptor into the service's
//! descriptor store. It also takes the descriptors passed back at start
//! (LISTEN_FDS).

/// The store's name for the region's memfd.
pub const FDNAME: &str = "tnlock-region";

/// The control buffer's length in u64 words, room for the message that carries
/// one descriptor.
const CONTROL_WORDS: usize = 4;

/// Sends `message` to $NOTIFY_SOCKET, with `fd` attached (SCM_RIGHTS) if given.
/// With `FDSTORE=1` the store keeps that descriptor. It returns Ok(false)
/// when no service manager asked for messages.
pub fn notify(message: &str, fd: Option<i32>) -> Result<bool, String> {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    let path = path.as_encoded_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as u16;
    if path.is_empty() || path.len() >= address.sun_path.len() {
        return Err("NOTIFY_SOCKET: no usable address".into());
    }
    for (i, &c) in path.iter().enumerate() {
        address.sun_path[i] = c as libc::c_char;
    }
    // "@name" is an abstract address. It starts with a 0 byte and has no 0 at the end.
    let len = if path[0] == b'@' {
        address.sun_path[0] = 0;
        std::mem::size_of::<libc::sa_family_t>() + path.len()
    } else {
        std::mem::size_of::<libc::sa_family_t>() + path.len() + 1
    };
    let socket_fd =
        unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if socket_fd < 0 {
        return Err(format!("notify socket: {}", std::io::Error::last_os_error()));
    }
    let mut iov =
        libc::iovec { iov_base: message.as_ptr() as *mut libc::c_void, iov_len: message.len() };
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_name = &mut address as *mut _ as *mut libc::c_void;
    header.msg_namelen = len as libc::socklen_t;
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    let mut control = [0u64; CONTROL_WORDS];
    if let Some(fd) = fd {
        header.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        header.msg_controllen =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as usize;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&header);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut i32, fd);
        }
    }
    let sent = unsafe { libc::sendmsg(socket_fd, &header, libc::MSG_NOSIGNAL) };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(socket_fd) };
    if sent < 0 {
        return Err(format!("notify: {}", err));
    }
    Ok(true)
}

/// The first descriptor the service manager passes (sd-daemon.h).
const SD_LISTEN_FDS_START: i32 = 3;
/// The most passed descriptors taken, whatever LISTEN_FDS says.
const LISTEN_FDS_MAX: i32 = 64;

/// The descriptors the service manager passed at start, from 3 up, with
/// their names (LISTEN_FDS, LISTEN_FDNAMES). There are none unless
/// LISTEN_PID is this process. The variables are removed so that no child
/// takes them for its own. The descriptors become close-on-exec. Call it
/// before any thread starts.
pub fn listen_fds() -> Vec<(i32, String)> {
    let var = |name| std::env::var(name).ok();
    let (pid, count, names) = (var("LISTEN_PID"), var("LISTEN_FDS"), var("LISTEN_FDNAMES"));
    for name in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        std::env::remove_var(name);
    }
    if pid.and_then(|p| p.parse::<u32>().ok()) != Some(std::process::id()) {
        return Vec::new();
    }
    let count: i32 = count.and_then(|count| count.parse().ok()).unwrap_or(0);
    let names: Vec<String> = names.unwrap_or_default().split(':').map(str::to_string).collect();
    (0..count.clamp(0, LISTEN_FDS_MAX))
        .map(|i| {
            let fd = SD_LISTEN_FDS_START + i;
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            (fd, names.get(i as usize).cloned().unwrap_or_default())
        })
        .collect()
}
