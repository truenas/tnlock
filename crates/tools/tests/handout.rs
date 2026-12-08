// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests of tnl_attach through a handout socket (SPEC S10.6), against a
//! server in this test that hands out a memfd region. They cover the
//! attach, a second attach and a forked child's attach that ask nothing,
//! and the refusals.

use std::ffi::{c_void, CString};
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::Arc;
use tnl_core::abi::*;
use tnl_core::handout::{check_request, listen_at, recv_request, send_reply, Reply, VERSION};
use tnl_core::layout::memfd_region;
use tnl_tools::direct as d;

struct Dir(String);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    let path = format!("/dev/shm/tnl-test-{}-{}", name, std::process::id());
    let _ = std::fs::remove_dir_all(&path);
    std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    Dir(path)
}

type Answer = Box<dyn Fn() -> (Reply, Option<i32>) + Send>;

/// A handout server on socket `name` in `dir`. It answers every request
/// with `answer`, counts connections, and stops when `stop` is set.
struct Server {
    conns: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    path: CString,
}

impl Server {
    fn start(dir: &Dir, name: &str, answer: Answer) -> Server {
        let socket_dir = tnl_core::sys::region_dir(format!("{}/{}", dir.0, name)).unwrap();
        let listener = listen_at(socket_dir.fd, &socket_dir.base).unwrap();
        unsafe { libc::close(socket_dir.fd) };
        let (conns, stop) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicBool::new(false)));
        let (thread_conns, thread_stop) = (conns.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Relaxed) {
                let mut poll_fd = libc::pollfd { fd: listener, events: libc::POLLIN, revents: 0 };
                if unsafe { libc::poll(&mut poll_fd, 1, 20) } != 1 {
                    continue;
                }
                let conn = unsafe {
                    libc::accept4(
                        listener,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_CLOEXEC,
                    )
                };
                if conn < 0 {
                    continue;
                }
                thread_conns.fetch_add(1, Relaxed);
                if let Ok(req) = recv_request(conn) {
                    let (reply, fd) = match check_request(&req) {
                        Ok(()) => answer(),
                        Err(reply) => (reply, None),
                    };
                    let _ = send_reply(conn, &reply, fd);
                }
                unsafe { libc::close(conn) };
            }
            unsafe { libc::close(listener) };
        });
        Server {
            conns,
            stop,
            thread: Some(thread),
            path: CString::new(format!("{}/{}", dir.0, name)).unwrap(),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

fn cfg() -> Config {
    Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files: 1024,
        max_procs: 16,
        shards: 0,
        break_timeout_ms: 200,
        flags: 0,
        file_locks: 0,
        file_streams: 0,
        pad: 0,
    }
}

fn size_of_fd(fd: i32) -> u64 {
    let mut file_stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut file_stat) }, 0);
    file_stat.st_size as u64
}

fn attach(path: &CString) -> Result<*mut c_void, i32> {
    let mut ctx = std::ptr::null_mut();
    match unsafe { d::tnl_attach(path.as_ptr(), &mut ctx) } {
        0 => Ok(ctx),
        err => Err(err),
    }
}

fn open(ctx: *mut c_void, ino: u64, access: u32, share: u32) -> i32 {
    let mut req = OpenReq::smb2(Smb2Open { access, share, ..Smb2Open::default() });
    req.file = FileId { fsid: 9, ino, ..FileId::default() };
    let mut res = OpenRes::default();
    unsafe { d::tnl_open(ctx, &req, &mut res) }
}

#[test]
fn an_attach_through_the_handout_and_a_forked_childs_ask_once() {
    let test_dir = dir("handout-ok");
    let (memfd, id) = memfd_region(&cfg()).unwrap();
    let size = size_of_fd(memfd);
    let reply =
        Reply { version: VERSION, status: 0, flags: 0, id, size, format: tnl_core::layout::FORMAT };
    let server = Server::start(&test_dir, "region", Box::new(move || (reply, Some(memfd))));

    let ctx1 = attach(&server.path).expect("attach through the handout");
    assert_eq!(server.conns.load(Relaxed), 1);
    assert_eq!(open(ctx1, 1, TNL_READ | TNL_WRITE, 0), TNL_OK);
    // A second context of this process asks nothing, and sees the open.
    let ctx2 = attach(&server.path).expect("second attach");
    assert_eq!(server.conns.load(Relaxed), 1, "a second attach asked the daemon");
    assert_eq!(open(ctx2, 1, TNL_READ, TNL_READ | TNL_WRITE), TNL_SHARING_VIOLATION);

    // A forked child attaches with the descriptor it inherited.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let code = match attach(&server.path) {
            Err(_) => 1,
            Ok(child_ctx)
                if open(child_ctx, 1, TNL_READ, TNL_READ | TNL_WRITE) != TNL_SHARING_VIOLATION =>
            {
                2
            }
            Ok(child_ctx) if open(child_ctx, 2, TNL_READ | TNL_WRITE, 0) != TNL_OK => 3,
            Ok(_) => 0,
        };
        // The child dies with its open.
        unsafe { libc::_exit(code) };
    }
    let mut wait_status = -1;
    unsafe { libc::waitpid(pid, &mut wait_status, 0) };
    assert_eq!(
        wait_status, 0,
        "child status {:#x} (1 attach, 2 the parent's open unseen, 3 its own open)",
        wait_status
    );
    assert_eq!(server.conns.load(Relaxed), 1, "the forked child asked the daemon");
    // The child's liveness lock went with it, so its open gives way (S1.6).
    let wait_start = std::time::Instant::now();
    while open(ctx1, 2, TNL_READ | TNL_WRITE, 0) != TNL_OK {
        assert!(wait_start.elapsed().as_millis() < 2000, "the dead child's open stays");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    unsafe {
        d::tnl_detach(ctx2);
        d::tnl_detach(ctx1);
    }
    // The owner ended, and a new attach maps the kept descriptor without
    // asking.
    let ctx1 = attach(&server.path).expect("attach again");
    assert_eq!(server.conns.load(Relaxed), 1, "an attach after the owner ended asked again");
    assert_eq!(open(ctx1, 1, TNL_READ | TNL_WRITE, 0), TNL_OK);
    unsafe { d::tnl_detach(ctx1) };
}

#[test]
fn a_handout_refused_or_wrong_fails_the_attach() {
    let test_dir = dir("handout-bad");
    let (memfd, id) = memfd_region(&cfg()).unwrap();
    let size = size_of_fd(memfd);
    let good =
        Reply { version: VERSION, status: 0, flags: 0, id, size, format: tnl_core::layout::FORMAT };
    let server =
        Server::start(&test_dir, "refused", Box::new(|| (Reply::refuse(-libc::EACCES), None)));
    assert_eq!(attach(&server.path).err(), Some(-libc::EACCES));
    drop(server);
    let server = Server::start(
        &test_dir,
        "other-id",
        Box::new(move || (Reply { id: id ^ 1, ..good }, Some(memfd))),
    );
    assert_eq!(attach(&server.path).err(), Some(-libc::EPROTO));
    drop(server);
    let server = Server::start(
        &test_dir,
        "other-format",
        Box::new(move || (Reply { format: good.format + 1, ..good }, Some(memfd))),
    );
    assert_eq!(attach(&server.path).err(), Some(-libc::EPROTO));
    drop(server);
    // A memfd with the same bytes but no seals is refused.
    let bare = unsafe { libc::memfd_create(c"bare".as_ptr(), libc::MFD_CLOEXEC) };
    let mut buf = vec![0u8; size as usize];
    assert_eq!(
        unsafe { libc::pread(memfd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) },
        size as isize
    );
    assert_eq!(
        unsafe { libc::pwrite(bare, buf.as_ptr() as *const c_void, buf.len(), 0) },
        size as isize
    );
    let server = Server::start(&test_dir, "unsealed", Box::new(move || (good, Some(bare))));
    assert_eq!(attach(&server.path).err(), Some(-libc::EPROTO));
    let path = server.path.clone();
    // With no daemon behind the socket, the connection is refused.
    drop(server);
    assert_eq!(attach(&path).err(), Some(-libc::ECONNREFUSED));
    // A socket that others may reach is refused.
    let server = Server::start(&test_dir, "wide", Box::new(move || (good, Some(memfd))));
    assert_eq!(unsafe { libc::chmod(server.path.as_ptr(), 0o666) }, 0);
    assert_eq!(attach(&server.path).err(), Some(-libc::EPERM));
    assert_eq!(server.conns.load(Relaxed), 0);
    // tnl_shutdown removes no socket (S10.2).
    assert_eq!(unsafe { d::tnl_shutdown(server.path.as_ptr()) }, -libc::ENOENT);
    assert!(std::path::Path::new(server.path.to_str().unwrap()).exists());
}
