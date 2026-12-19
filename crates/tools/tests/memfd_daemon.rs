// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests of tnlockd keeping a memfd region, end to end in a private
//! directory (ARCHITECTURE.DAEMON.md, "The handout"). The test plays the
//! service manager. It keeps what tnlockd puts in the descriptor store,
//! and passes it back at a restart (LISTEN_FDS) or does not. Peers are
//! this test binary run again, and they attach through the handout socket
//! with tnl_attach.

mod common;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::handout;
use tnl_tools::api::Ctx;
use tnl_tools::json::{self, Value};
use tnl_tools::EXIT_SHUTDOWN;

const TNLOCKD: &str = env!("CARGO_BIN_EXE_tnlockd");
const TNLOCKCTL: &str = env!("CARGO_BIN_EXE_tnlockctl");
/// How long a test waits for a line in tnlockd's log.
const LOG_WAIT_MS: u64 = 5000;
/// The pause between two reads of the log while a test waits.
const LOG_POLL_MS: u64 = 10;

/// Says that the running test skipped some or all of its checks, and why.
/// The harness hides what eprintln! prints for a test that passes, but not
/// what is written to stderr itself. The notice starts a line of its own,
/// since the harness may have begun one with a test's name.
/// With TNL_TEST_SKIP_FAILS set, as in the checks on GitHub, the skip fails the test.
fn skipped(why: &str) {
    let thread = std::thread::current();
    let notice = format!("\n{}: skipped: {}\n", thread.name().unwrap_or("a test"), why);
    let skips_fail = std::env::var_os("TNL_TEST_SKIP_FAILS").is_some();
    assert!(!skips_fail, "{}, and TNL_TEST_SKIP_FAILS makes a skip fail", notice.trim());
    let _ = std::io::stderr().write_all(notice.as_bytes());
}

/// Runs as a peer when TNL_MEMFD_PEER is "attach PATH" or "read-only
/// PATH". The peer attaches and holds an open, or asks for a read-only
/// description and says whether it maps writable. Then it prints "ready"
/// and waits to be killed.
#[test]
#[ignore = "a role that another test runs"]
fn peer() {
    let Ok(what) = std::env::var("TNL_MEMFD_PEER") else {
        return;
    };
    let say = |text: &str| {
        // Write straight to the descriptor, because the harness captures
        // println!.
        let text = format!("{}\nready\n", text);
        unsafe { libc::write(1, text.as_ptr() as *const libc::c_void, text.len()) };
    };
    let (how, path) = what.split_once(' ').unwrap();
    let _keep;
    match how {
        "attach" => match Ctx::attach(path) {
            Ok(ctx) => {
                let mut req = OpenReq::smb2(Smb2Open {
                    access: ACC_READ_DATA,
                    share: TNL_READ | TNL_WRITE | TNL_DELETE,
                    ..Smb2Open::default()
                });
                req.file = FileId { fsid: 7, ino: std::process::id() as u64, ..FileId::default() };
                let mut reply = OpenRes::default();
                assert_eq!(
                    unsafe { tnl_tools::direct::tnl_open(ctx.raw(), &req, &mut reply) },
                    TNL_OK
                );
                _keep = ctx;
                say("attached");
            }
            Err(err) => {
                say(&format!("refused {}", err));
                std::process::exit(0);
            }
        },
        "read-only" => {
            let (dir, base) = path.rsplit_once('/').unwrap();
            let dir_path = std::ffi::CString::new(dir).unwrap();
            let dir_fd = unsafe {
                libc::open(dir_path.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            };
            let mut fds = Vec::new();
            let reply = handout::ask_at(
                dir_fd,
                &std::ffi::CString::new(base).unwrap(),
                handout::HANDOUT_READ_ONLY,
                &mut fds,
            )
            .unwrap();
            let map = |prot| unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    reply.size as usize,
                    prot,
                    libc::MAP_SHARED,
                    fds[0],
                    0,
                )
            };
            let writable = map(libc::PROT_READ | libc::PROT_WRITE) != libc::MAP_FAILED;
            let mapping = map(libc::PROT_READ);
            let magic = mapping != libc::MAP_FAILED
                && unsafe { *(mapping as *const u64) } == tnl_core::layout::MAGIC;
            let raised = mapping != libc::MAP_FAILED
                && unsafe { libc::mprotect(mapping, 4096, libc::PROT_READ | libc::PROT_WRITE) }
                    == 0;
            say(&format!(
                "flags {} writable {} reads {} mprotect {}",
                reply.flags, writable, magic, raised
            ));
        }
        _ => panic!("no peer {}", how),
    }
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Runs in a child before exec, and makes `fd` its descriptor 3, kept
/// across exec. dup2() onto the same descriptor changes nothing, so a
/// region memfd that already is 3 needs its close-on-exec flag
/// (MFD_CLOEXEC) cleared all the same.
fn to_fd3(fd: i32) -> std::io::Result<()> {
    if unsafe { libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 } {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The test's directory and the processes it started, which go when it
/// is dropped, at the end of a failed test too.
struct Dir(String, std::cell::RefCell<Vec<u32>>);

impl Dir {
    fn new() -> Dir {
        let mut template = *b"/dev/shm/tnl-mdaemon-XXXXXX\0";
        assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
        Dir(
            String::from_utf8_lossy(&template[..template.len() - 1]).into_owned(),
            Default::default(),
        )
    }

    fn track(&self, child: &Child) {
        self.1.borrow_mut().push(child.id());
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        for &pid in self.1.borrow().iter() {
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The service manager as far as tnlockd sees it, which is the notify
/// socket, the descriptor store and the starts.
struct Manager {
    sock: UnixDatagram,
    path: String,
    log: String,
    /// The descriptor in the store.
    store: Option<i32>,
    status: Vec<String>,
}

impl Manager {
    fn new(dir: &Dir) -> Manager {
        let path = format!("{}/notify", dir.0);
        Manager {
            sock: UnixDatagram::bind(&path).unwrap(),
            path,
            log: format!("{}/tnlockd.log", dir.0),
            store: None,
            status: Vec::new(),
        }
    }

    /// Starts tnlockd on `region`, with the store passed back if `pass`,
    /// and appends its stderr to the log.
    fn start(&self, dir: &Dir, region: &str, extra: &[&str], pass: bool) -> Child {
        let log = std::fs::OpenOptions::new().create(true).append(true).open(&self.log).unwrap();
        let mut cmd = Command::new("sh");
        if pass {
            let fd = self.store.expect("nothing in the store");
            cmd.args([
                "-c",
                "LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES=tnlock-region exec \"$0\" \"$@\"",
            ]);
            unsafe {
                cmd.pre_exec(move || to_fd3(fd));
            }
        } else {
            cmd.args(["-c", "exec \"$0\" \"$@\""]);
        }
        cmd.arg(TNLOCKD)
            .args(["--memfd", region, "--max-files", "4096", "--max-procs", "64"])
            .args(extra);
        let child = cmd.env("NOTIFY_SOCKET", &self.path).stderr(log).spawn().unwrap();
        dir.track(&child);
        child
    }

    /// Reads notifications for up to `timeout_ms`, and returns true once
    /// READY=1 came. It keeps what FDSTORE=1 sends and drops what
    /// FDSTOREREMOVE=1 names.
    fn ready(&mut self, timeout_ms: u64) -> bool {
        let end = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            self.sock.set_read_timeout(Some(left)).unwrap();
            let Some((text, fd)) = recv(&self.sock) else {
                return false;
            };
            let lines: Vec<&str> = text.lines().collect();
            if lines.contains(&"FDSTORE=1") {
                assert!(lines.contains(&"FDNAME=tnlock-region"), "{}", text);
                if let Some(old) = self.store.replace(fd.expect("FDSTORE=1 without a descriptor")) {
                    unsafe { libc::close(old) };
                }
            } else if let Some(fd) = fd {
                unsafe { libc::close(fd) };
            }
            if lines.contains(&"FDSTOREREMOVE=1") {
                assert!(lines.contains(&"FDNAME=tnlock-region"), "{}", text);
                if let Some(old) = self.store.take() {
                    unsafe { libc::close(old) };
                }
            }
            self.status
                .extend(lines.iter().filter_map(|l| l.strip_prefix("STATUS=")).map(str::to_string));
            if lines.contains(&"READY=1") {
                return true;
            }
        }
    }

    /// Empties the store, as a service manager without one would be.
    fn forget(&mut self) {
        if let Some(fd) = self.store.take() {
            unsafe { libc::close(fd) };
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Waits up to LOG_WAIT_MS for the log to satisfy `wanted`, and says
    /// whether it did. tnlockd logs a handout after it answers the peer, so
    /// the peer can report before the line is written.
    fn log_shows(&self, wanted: impl Fn(&str) -> bool) -> bool {
        let end = Instant::now() + Duration::from_millis(LOG_WAIT_MS);
        loop {
            if wanted(&self.log()) {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(LOG_POLL_MS));
        }
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        self.forget();
    }
}

/// One notification and the descriptor that came with it, if any.
fn recv(socket: &UnixDatagram) -> Option<(String, Option<i32>)> {
    let mut buf = [0u8; 4096];
    let mut iov =
        libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut control = [0u64; 8];
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    header.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    header.msg_controllen = std::mem::size_of_val(&control);
    let len = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut header, libc::MSG_CMSG_CLOEXEC) };
    if len < 0 {
        return None;
    }
    let mut fd = None;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&header);
        if !cmsg.is_null()
            && (*cmsg).cmsg_level == libc::SOL_SOCKET
            && (*cmsg).cmsg_type == libc::SCM_RIGHTS
        {
            fd = Some(std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const i32));
        }
    }
    Some((String::from_utf8_lossy(&buf[..len as usize]).into_owned(), fd))
}

fn start_peer(dir: &Dir, what: &str) -> (Child, String) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "peer", "--include-ignored", "--test-threads=1", "--nocapture"])
        .env("TNL_MEMFD_PEER", what)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    dir.track(&child);
    let out = child.stdout.take().unwrap();
    let text = common::read_until(out, &format!("peer {}", what), |said| {
        said.lines().any(|line| line.starts_with("ready"))
    });
    // The peer says what it found on the line before "ready", which the
    // harness may have begun with "test peer ... ".
    let lines: Vec<&str> = text.lines().collect();
    let ready_at = lines.iter().position(|line| line.starts_with("ready")).unwrap();
    let said = if ready_at == 0 { "" } else { lines[ready_at - 1].trim() };
    (child, said.rsplit_once("... ").map_or(said, |(_, s)| s).to_string())
}

fn status(region: &str) -> Value {
    let output =
        Command::new(TNLOCKCTL).args(["--region", region, "--json", "status"]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    json::parse(String::from_utf8_lossy(&output.stdout).trim()).unwrap()
}

fn id(region: &str) -> String {
    status(region).get("id").and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn exit_code(child: &mut Child, timeout_ms: u64) -> Option<i32> {
    let end = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < end {
        if let Some(exit_status) = child.try_wait().unwrap() {
            return exit_status.code();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

fn stop(child: &mut Child) {
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(exit_code(child, 5000), Some(0));
}

/// A private directory, its region's path, a service manager, and a
/// tnlockd that has started on a new region.
fn setup(extra: &[&str]) -> (Dir, String, Manager, Child) {
    let dir = Dir::new();
    let region = format!("{}/run/r", dir.0);
    let mut manager = Manager::new(&dir);
    let daemon = manager.start(&dir, &region, extra, false);
    assert!(manager.ready(10000), "no READY=1 from tnlockd: {}", manager.log());
    (dir, region, manager, daemon)
}

#[test]
fn peers_attach_through_the_socket() {
    let (dir, region, manager, mut daemon) = setup(&[]);
    assert_eq!(status(&region).get("mode").and_then(|x| x.as_str()), Some("memfd"));
    let (mut peer, said) = start_peer(&dir, &format!("attach {}", region));
    assert_eq!(said, "attached");
    let output =
        Command::new(TNLOCKCTL).args(["--region", &region, "--json", "opens"]).output().unwrap();
    let opens = json::parse(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert!(
        opens
            .get("opens")
            .unwrap()
            .as_arr()
            .iter()
            .any(|x| x.get("pid").and_then(|v| v.as_u64()) == Some(peer.id() as u64)),
        "{:?}",
        opens
    );
    // The log shows the peer's own uid, which is root's or this test's
    // user's.
    let uid = unsafe { libc::geteuid() };
    let line = format!("attach pid {} uid {} ", peer.id(), uid);
    assert!(
        manager.log_shows(|log| log.contains(&line) && log.contains("read-write")),
        "{}",
        manager.log()
    );
    let _ = peer.kill();
    let _ = peer.wait();
    stop(&mut daemon);
}

#[test]
fn a_restart_with_the_store_keeps_the_region() {
    let (dir, region, mut manager, mut daemon) = setup(&[]);
    assert!(manager.store.is_some(), "the region is not in the store");
    let first = id(&region);
    assert_eq!(first.len(), 16);
    stop(&mut daemon);
    let mut daemon = manager.start(&dir, &region, &[], true);
    assert!(manager.ready(10000));
    assert_eq!(id(&region), first);
    assert!(manager.log().contains("from the service manager's store"), "{}", manager.log());
    stop(&mut daemon);
}

#[test]
fn a_restart_without_the_store_takes_the_region_from_a_peer() {
    let (dir, region, mut manager, mut daemon) = setup(&[]);
    let first = id(&region);
    let (mut peer, _) = start_peer(&dir, &format!("attach {}", region));
    unsafe { libc::kill(daemon.id() as i32, libc::SIGKILL) };
    let _ = daemon.wait();
    manager.forget();
    let before = manager.log().len();
    let mut daemon = manager.start(&dir, &region, &[], false);
    // Taking a region from a process that is no descendant needs
    // CAP_SYS_ADMIN for the map_files open, or ptrace rights for
    // pidfd_getfd, and yama ptrace_scope=1 gives a sibling neither.
    // Root has both, so that is the gate. The other branch asserts what
    // tnlockd must do when it cannot take the region.
    if unsafe { libc::geteuid() } == 0 {
        assert!(manager.ready(10000));
        assert_eq!(id(&region), first);
        assert!(
            manager.log().contains(&format!("taken from pid {}", peer.id())),
            "{}",
            manager.log()
        );
        // The region goes into the store again.
        assert!(manager.store.is_some());
    } else {
        assert!(!manager.ready(3000), "{}", manager.log());
        let said = format!("{}", peer.id());
        assert!(
            manager.status.iter().any(|s| s.contains(&said) && s.contains("cannot take")),
            "{:?}",
            manager.status
        );
        // No second region is made, because two would split the state.
        let mut log = manager.log();
        let tail = log.split_off(before.min(log.len()));
        assert!(!tail.contains("made"), "{}", tail);
        assert!(manager.store.is_none(), "{}", tail);
    }
    let _ = peer.kill();
    let _ = peer.wait();
    stop(&mut daemon);
}

/// A memfd of the region's name that another user made and holds is no
/// region of this tnlockd (S10.5). It neither stops the takeover from a
/// peer nor is waited for.
#[test]
fn another_users_memfd_of_the_name_stops_no_takeover() {
    if unsafe { libc::geteuid() } != 0 {
        skipped("making a process of another user needs root");
        return;
    }
    let (dir, region, mut manager, mut daemon) = setup(&[]);
    let first = id(&region);
    let (mut peer, _) = start_peer(&dir, &format!("attach {}", region));
    let memfd_name = std::ffi::CString::new(format!("tnlock:{}", region)).unwrap();
    let mut other = Command::new("sleep");
    other.arg("600");
    unsafe {
        other.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) < 0
                || libc::setgid(65534) < 0
                || libc::setuid(65534) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let fd = libc::memfd_create(memfd_name.as_ptr(), libc::MFD_CLOEXEC);
            if fd < 0 || libc::ftruncate(fd, 1 << 20) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            to_fd3(fd)
        });
    }
    let mut other_child = other.spawn().unwrap();
    dir.track(&other_child);
    unsafe { libc::kill(daemon.id() as i32, libc::SIGKILL) };
    let _ = daemon.wait();
    manager.forget();
    let mut daemon = manager.start(&dir, &region, &[], false);
    assert!(manager.ready(10000), "{}", manager.log());
    assert_eq!(id(&region), first);
    assert!(manager.log().contains(&format!("taken from pid {}", peer.id())), "{}", manager.log());
    for child in [&mut peer, &mut other_child] {
        let _ = child.kill();
        let _ = child.wait();
    }
    stop(&mut daemon);
}

#[test]
fn a_restart_with_nothing_holding_it_makes_a_new_region() {
    let (dir, region, mut manager, mut daemon) = setup(&[]);
    let first = id(&region);
    stop(&mut daemon);
    manager.forget();
    let mut daemon = manager.start(&dir, &region, &[], false);
    assert!(manager.ready(10000));
    assert_ne!(id(&region), first);
    stop(&mut daemon);
}

#[test]
fn shutdown_exits_10_and_empties_the_store() {
    let (dir, region, mut manager, mut daemon) = setup(&[]);
    assert!(manager.store.is_some());
    let (mut peer, _) = start_peer(&dir, &format!("attach {}", region));
    // Shutdown is refused while the peer is attached, unless forced.
    let output = Command::new(TNLOCKCTL).args(["--region", &region, "shutdown"]).output().unwrap();
    assert!(!output.status.success());
    assert!(daemon.try_wait().unwrap().is_none());
    let output = Command::new(TNLOCKCTL)
        .args(["--region", &region, "shutdown", "--force"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    // Status 10 keeps the unit stopped. The store gives the region up and
    // the handout socket goes, while the peer keeps what it maps.
    assert_eq!(exit_code(&mut daemon, 3000), Some(EXIT_SHUTDOWN));
    manager.ready(300);
    assert!(manager.store.is_none(), "the region stays in the store");
    assert!(std::fs::symlink_metadata(&region).is_err(), "the handout socket stays");
    let _ = peer.kill();
    let _ = peer.wait();
}

#[test]
fn no_region_is_made_while_a_process_holds_one_that_cannot_be_taken() {
    let dir = Dir::new();
    let region = format!("{}/run/r", dir.0);
    // A process holds a memfd with the name tnlockd gives this path's
    // region, but the memfd is no region, as with one of another format.
    let memfd_name = std::ffi::CString::new(format!("tnlock:{}", region)).unwrap();
    let fd = unsafe { libc::memfd_create(memfd_name.as_ptr(), libc::MFD_CLOEXEC) };
    assert_eq!(unsafe { libc::ftruncate(fd, 1 << 20) }, 0);
    let mut holder = Command::new("sleep");
    holder.arg("600");
    unsafe {
        holder.pre_exec(move || to_fd3(fd));
    }
    let mut holder_child = holder.spawn().unwrap();
    dir.track(&holder_child);
    unsafe { libc::close(fd) };
    let mut manager = Manager::new(&dir);
    let mut daemon = manager.start(&dir, &region, &[], false);
    assert!(!manager.ready(1500), "tnlockd made a region beside one it cannot take");
    assert!(std::fs::symlink_metadata(&region).is_err());
    assert!(
        manager.status.iter().any(|s| s.contains(&holder_child.id().to_string())),
        "{:?}",
        manager.status
    );
    let _ = holder_child.kill();
    let _ = holder_child.wait();
    assert!(manager.ready(5000), "tnlockd still waits");
    assert!(manager.log().contains("made"), "{}", manager.log());
    stop(&mut daemon);
}

#[test]
fn the_unit_policy_refuses_and_logs_a_peer_outside_it() {
    let (dir, region, mut manager, mut daemon) = setup(&["--allow-unit", "app.service"]);
    let (mut peer, said) = start_peer(&dir, &format!("attach {}", region));
    assert_eq!(said, format!("refused {}", -libc::EACCES));
    let _ = peer.wait();
    let uid = unsafe { libc::geteuid() };
    let line = format!("refused pid {} uid {} ", peer.id(), uid);
    assert!(
        manager.log_shows(|log| log.contains(&line) && log.contains("is not allowed")),
        "{}",
        manager.log()
    );
    stop(&mut daemon);
    // The peer's own unit is let in.
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let own =
        tnl_tools::handouts::unit_of(cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap())
            .unwrap()
            .to_string();
    let mut daemon =
        manager.start(&dir, &region, &["--allow-unit", "app.service", "--allow-unit", &own], true);
    assert!(manager.ready(10000));
    let (mut peer, said) = start_peer(&dir, &format!("attach {}", region));
    assert_eq!(said, "attached");
    let _ = peer.kill();
    let _ = peer.wait();
    stop(&mut daemon);
}

#[test]
fn a_read_only_attach_cannot_map_the_region_writable() {
    let (dir, region, manager, mut daemon) = setup(&[]);
    let (mut peer, said) = start_peer(&dir, &format!("read-only {}", region));
    assert_eq!(said, "flags 1 writable false reads true mprotect false");
    let line = format!("attach pid {} ", peer.id());
    assert!(
        manager.log_shows(|log| log.contains(&line) && log.contains("read-only")),
        "{}",
        manager.log()
    );
    let _ = peer.kill();
    let _ = peer.wait();
    stop(&mut daemon);
}

#[test]
fn a_second_tnlockd_of_the_path_stops_at_once() {
    let (dir, region, mut manager, mut daemon) = setup(&[]);
    let first = id(&region);
    let output = Command::new(TNLOCKD)
        .args(["--memfd", &region, "--socket", &format!("{}/other.sock", dir.0)])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("another tnlockd keeps"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The second tnlockd took nothing from the first.
    assert!(!manager.ready(300));
    assert_eq!(id(&region), first);
    stop(&mut daemon);
}

/// An upgrade that changes the region's format leaves in the store a
/// descriptor this tnlockd cannot serve. It must leave the store, or the
/// service manager would hold it for good and tnlockd, which makes no
/// region while one is held, would never be ready.
#[test]
fn a_stored_descriptor_that_is_no_region_leaves_the_store() {
    let dir = Dir::new();
    let region = format!("{}/run/r", dir.0);
    let mut manager = Manager::new(&dir);
    let memfd_name = std::ffi::CString::new(format!("tnlock:{}", region)).unwrap();
    let fd = unsafe { libc::memfd_create(memfd_name.as_ptr(), libc::MFD_CLOEXEC) };
    assert_eq!(unsafe { libc::ftruncate(fd, 1 << 20) }, 0);
    manager.store = Some(fd);
    let mut daemon = manager.start(&dir, &region, &[], true);
    assert!(manager.ready(5000), "tnlockd waits for the store's descriptor: {}", manager.log());
    assert!(manager.log().contains("leaves the store"), "{}", manager.log());
    // The new region is in the store in its place.
    let mut file_stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::fstat(manager.store.expect("no region in the store"), &mut file_stat) },
        0
    );
    assert_ne!(file_stat.st_size, 1 << 20);
    stop(&mut daemon);
}

/// The directory of the handout socket at `region`, opened, and the
/// socket's name in it.
fn socket_at(region: &str) -> (i32, std::ffi::CString) {
    let (dir, base) = region.rsplit_once('/').unwrap();
    let dir_path = std::ffi::CString::new(dir).unwrap();
    let dir_fd = unsafe {
        libc::open(dir_path.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
    };
    assert!(dir_fd >= 0);
    (dir_fd, std::ffi::CString::new(base).unwrap())
}

/// Asks the handout socket at `region` for the region, as tnl_attach does,
/// and returns how long the answer took.
fn timed_ask(dir_fd: i32, base: &std::ffi::CStr) -> Duration {
    let start = Instant::now();
    let mut fds = Vec::new();
    let reply = handout::ask_at(dir_fd, base, 0, &mut fds);
    let took = start.elapsed();
    assert!(reply.is_ok_and(|reply| reply.status == 0), "{:?}", reply);
    // This process holds no lock on the region, so the descriptor may go.
    for fd in fds {
        unsafe { libc::close(fd) };
    }
    took
}

/// A peer that connects and sends nothing holds up only itself. An attach
/// behind several of them is answered at once, and each of them is
/// dropped once its turn has passed.
#[test]
fn silent_peers_hold_up_no_attach() {
    const SILENT: usize = 8;
    let (_dir, region, manager, mut daemon) = setup(&[]);
    let (dir_fd, base) = socket_at(&region);
    let alone = timed_ask(dir_fd, &base);
    let silent: Vec<i32> =
        (0..SILENT).map(|_| handout::connect_at(dir_fd, &base).unwrap()).collect();
    let behind = timed_ask(dir_fd, &base);
    // One silent peer served first would hold the attach for its whole
    // turn of a second.
    assert!(
        behind < Duration::from_millis(500),
        "an attach behind {} silent peers took {:?}, and {:?} alone",
        SILENT,
        behind,
        alone
    );
    assert!(
        manager.log_shows(|log| log.matches("no request").count() == SILENT),
        "{}",
        manager.log()
    );
    for fd in silent {
        unsafe { libc::close(fd) };
    }
    unsafe { libc::close(dir_fd) };
    stop(&mut daemon);
}

/// A peer outside --allow-unit is refused as soon as it connects, before
/// it sends its request, and the refusal is logged.
#[test]
fn a_peer_outside_the_units_is_refused_before_it_asks() {
    let (_dir, region, manager, mut daemon) = setup(&["--allow-unit", "app.service"]);
    let (dir_fd, base) = socket_at(&region);
    let socket = handout::connect_at(dir_fd, &base).unwrap();
    // Nothing is sent, and the refusal comes well within the turn that a
    // request has.
    let mut entry = libc::pollfd { fd: socket, events: libc::POLLIN, revents: 0 };
    let ready = unsafe { libc::poll(&mut entry, 1, 500) };
    assert_eq!(ready, 1, "no refusal before the request: {}", manager.log());
    let mut fds = Vec::new();
    let reply = handout::recv_reply(socket, &mut fds).unwrap();
    assert_eq!((reply.status, fds.len()), (-libc::EACCES, 0));
    unsafe {
        libc::close(socket);
        libc::close(dir_fd);
    }
    let line = format!("refused pid {} uid {} ", std::process::id(), unsafe { libc::geteuid() });
    assert!(
        manager.log_shows(|log| log.contains(&line) && log.contains("is not allowed")),
        "{}",
        manager.log()
    );
    assert!(!manager.log().contains("no request"), "{}", manager.log());
    stop(&mut daemon);
}
