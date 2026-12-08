// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check the handout protocol of SPEC S10.6. They cover its
//! messages and their versions, and one exchange over a real
//! SOCK_SEQPACKET socket that brings a memfd.

mod common;
use std::ffi::CString;
use tnl_core::handout::*;

#[test]
fn messages_round_trip_and_bad_ones_are_refused() {
    let req = Request::attach(HANDOUT_READ_ONLY);
    assert_eq!(req.encode().len(), REQUEST_LEN);
    assert_eq!(Request::decode(&req.encode()), Ok(req));
    assert_eq!(&req.encode()[0..4], b"TNLH");
    let reply = Reply {
        version: VERSION,
        status: 0,
        flags: HANDOUT_READ_ONLY,
        id: 0x0123_4567_89ab_cdef,
        size: 1 << 30,
        format: 7,
    };
    assert_eq!(Reply::decode(&reply.encode()), Ok(reply));
    // A longer message keeps its meaning, because later fields go at the
    // end.
    let mut long = reply.encode().to_vec();
    long.extend_from_slice(&[0xee; 24]);
    assert_eq!(Reply::decode(&long), Ok(reply));
    // A message that is short, foreign or of another version is refused.
    assert_eq!(Request::decode(&req.encode()[..15]), Err(-libc::EBADMSG));
    let mut foreign = req.encode();
    foreign[0] ^= 1;
    assert_eq!(Request::decode(&foreign), Err(-libc::EBADMSG));
    assert_eq!(Reply::decode(&reply.encode()[..39]), Err(-libc::EBADMSG));
    let mut bad = reply.encode();
    bad[0] ^= 1;
    assert_eq!(Reply::decode(&bad), Err(-libc::EBADMSG));
    let mut other = reply.encode();
    other[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(Reply::decode(&other), Err(-libc::EPROTO));
    // A server answers a request of another version or kind with a refusal.
    let mut altered = req;
    altered.version = 9;
    assert_eq!(check_request(&altered), Err(Reply::refuse(-libc::EPROTONOSUPPORT)));
    altered = req;
    altered.kind = 7;
    assert_eq!(check_request(&altered), Err(Reply::refuse(-libc::EINVAL)));
    assert_eq!(check_request(&req), Ok(()));
}

fn memfd() -> i32 {
    let fd = unsafe { libc::memfd_create(c"tnlock-test".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    assert_eq!(unsafe { libc::ftruncate(fd, 8192) }, 0);
    fd
}

fn ino(fd: i32) -> (u64, u64) {
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut stat_buf) }, 0);
    (stat_buf.st_dev, stat_buf.st_ino)
}

/// Accepts one connection, reads its request and answers with `reply`
/// and `fd`.
fn serve_one(listener: i32, reply: Reply, fd: Option<i32>) -> Request {
    let connection = unsafe {
        libc::accept4(listener, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC)
    };
    assert!(connection >= 0);
    let (pid, uid, _) = peer_cred(connection).unwrap();
    assert_eq!(pid, unsafe { libc::getpid() });
    assert_eq!(uid, unsafe { libc::geteuid() });
    let req = recv_request(connection).unwrap();
    check_request(&req).unwrap();
    send_reply(connection, &reply, fd).unwrap();
    unsafe { libc::close(connection) };
    req
}

#[test]
fn a_handout_brings_the_region_descriptor() {
    let private_dir = common::test_dir("handout");
    let dir = tnl_core::sys::region_dir(&private_dir.path).unwrap();
    let name = CString::new("h").unwrap();
    let old = unsafe { libc::umask(0) };
    let listener = listen_at(dir.fd, &name);
    unsafe { libc::umask(old) };
    let listener = listener.unwrap();
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::fstatat(dir.fd, name.as_ptr(), &mut stat_buf, libc::AT_SYMLINK_NOFOLLOW) },
        0
    );
    assert_eq!(stat_buf.st_mode & 0o7777, 0o600, "the socket's mode under umask 0");
    assert_eq!(stat_buf.st_mode & libc::S_IFMT, libc::S_IFSOCK);

    let region_fd = memfd();
    let reply = Reply {
        version: VERSION,
        status: 0,
        flags: 0,
        id: 42,
        size: 8192,
        format: tnl_core::layout::FORMAT,
    };
    let server = std::thread::spawn(move || serve_one(listener, reply, Some(region_fd)));
    let mut fds = Vec::new();
    let got = ask_at(dir.fd, &name, 0, &mut fds).unwrap();
    let req = server.join().unwrap();
    assert_eq!(req, Request::attach(0));
    assert_eq!(got, reply);
    assert_eq!(fds.len(), 1);
    assert_eq!(ino(fds[0]), ino(region_fd), "the descriptor is not the server's memfd");
    assert_ne!(
        unsafe { libc::fcntl(fds[0], libc::F_GETFD) } & libc::FD_CLOEXEC,
        0,
        "received without close-on-exec"
    );

    // A refusal brings no descriptor.
    let server =
        std::thread::spawn(move || serve_one(listener, Reply::refuse(-libc::EACCES), None));
    let mut other_fds = Vec::new();
    assert_eq!(ask_at(dir.fd, &name, 0, &mut other_fds), Err(-libc::EACCES));
    server.join().unwrap();
    assert!(other_fds.is_empty());

    // A status that does not go with its descriptors is not sent.
    assert_eq!(
        send_reply(listener, &Reply::refuse(-libc::EIO), Some(region_fd)),
        Err(-libc::EINVAL)
    );
    unsafe {
        libc::close(listener);
        libc::close(region_fd);
        libc::close(fds[0]);
    }
    // With no daemon listening, the socket refuses the connection.
    assert_eq!(ask_at(dir.fd, &name, 0, &mut other_fds), Err(-libc::ECONNREFUSED));
    // A server's socket replaces a stale socket but never another file.
    let new_listener = listen_at(dir.fd, &name).unwrap();
    unsafe { libc::close(new_listener) };
    let file_name = CString::new("file").unwrap();
    let fd = unsafe {
        libc::openat(
            dir.fd,
            file_name.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
            0o600,
        )
    };
    assert!(fd >= 0);
    unsafe { libc::close(fd) };
    assert_eq!(listen_at(dir.fd, &file_name), Err(-libc::EEXIST));
    unsafe { libc::close(dir.fd) };
}
