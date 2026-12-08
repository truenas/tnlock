// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests of tnlockd and tnlockctl end to end. The daemon makes the region
//! and its directory. Peers, which are this test binary run again, attach
//! with named opens, locks and owned records, and the listings show them.
//! A killed peer's state leaves the listings within a second. A restarted
//! daemon keeps the region. Shutdown removes it and stops the daemon for
//! good. No daemon makes a region while a process maps a removed one.

mod common;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_tools::api::Ctx;
use tnl_tools::json::{self, Value};
use tnl_tools::EXIT_SHUTDOWN;

const TNLOCKD: &str = env!("CARGO_BIN_EXE_tnlockd");
const TNLOCKCTL: &str = env!("CARGO_BIN_EXE_tnlockctl");

/// Makes an SMB2 open with a lease, a path and a tag, durable or not.
fn open(ctx: &Ctx, ino: u64, client_id: u64, durable: bool, path: &str, tag: &str) -> u64 {
    let mut req = OpenReq::smb2(Smb2Open {
        access: ACC_READ_DATA | ACC_WRITE_DATA,
        share: TNL_READ | TNL_WRITE | TNL_DELETE,
        oplock: 0xff, // a lease
        lease_state: if durable {
            CACHE_READ | CACHE_HANDLE
        } else {
            CACHE_READ | CACHE_WRITE | CACHE_HANDLE
        },
        key: Key { hi: client_id, lo: ino },
        ..Smb2Open::default()
    });
    req.file = FileId { fsid: 7, ino, ..FileId::default() };
    req.client = Key { hi: client_id, lo: 0 };
    req.cookie = if durable { 1000 + client_id } else { 0 };
    req.flags = if durable { OPEN_DURABLE } else { 0 };
    req.durable_ms = 60000;
    req.path = Datum::of(path.as_bytes());
    req.tag = Datum::of(tag.as_bytes());
    let mut res = OpenRes::default();
    assert_eq!(unsafe { tnl_tools::direct::tnl_open(ctx.raw(), &req, &mut res) }, TNL_OK);
    res.handle
}

/// Runs as a peer when TNL_ITEST_PEER names the region. It makes its
/// state and then prints "ready".
#[test]
#[ignore = "a role that another test runs"]
fn peer() {
    let Ok(region) = std::env::var("TNL_ITEST_PEER") else {
        return;
    };
    let peer_number: u64 = std::env::var("TNL_ITEST_K").unwrap().parse().unwrap();
    let ctx = Ctx::attach(&region).unwrap();
    assert_eq!(ctx.set_tag(format!("peer{}", peer_number).as_bytes()), 0);
    let handle = open(
        &ctx,
        100 + peer_number,
        peer_number,
        false,
        &format!("/share/peer{}/file.txt", peer_number),
        &format!("open{}", peer_number),
    );
    open(
        &ctx,
        200 + peer_number,
        peer_number,
        true,
        &format!("/share/peer{}/durable.txt", peer_number),
        "",
    );
    let lock = LockReq {
        handle,
        owner: handle,
        off: 0,
        len: 100,
        flags: LK_EXCL,
        kind: LOCK_WINDOWS,
        alloc_size: 0,
    };
    assert_eq!(
        unsafe {
            tnl_tools::direct::tnl_lock(
                ctx.raw(),
                &lock,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        TNL_OK
    );
    let put = |namespace: u32, key: Key, value: &str, record_flags: u32| {
        assert_eq!(
            unsafe {
                tnl_tools::direct::tnl_rec_put(
                    ctx.raw(),
                    namespace,
                    &key,
                    Datum::of(value.as_bytes()),
                    record_flags,
                )
            },
            TNL_OK
        );
    };
    put(
        NS_SESSION,
        Key { hi: peer_number, lo: 1 },
        &format!("{{\"user\":\"peer{}\",\"client\":\"10.0.0.{}\"}}", peer_number, peer_number),
        REC_OWNED,
    );
    put(NS_SHARE, Key { hi: peer_number, lo: 2 }, "{\"share\":\"data\"}", 0);
    // Write straight to the descriptor, because the test harness captures
    // println!.
    let msg = format!("ready {}\n", std::process::id());
    unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The test's directory and the processes it started. Both go at the end,
/// even after a failed test.
struct Dir(String, std::cell::RefCell<Vec<u32>>);

impl Dir {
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

fn start_peer(region: &str, peer_number: u64) -> Child {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "peer", "--include-ignored", "--test-threads=1"])
        .env("TNL_ITEST_PEER", region)
        .env("TNL_ITEST_K", peer_number.to_string())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The harness may have begun the line with "test peer ... ".
    let out = child.stdout.take().unwrap();
    common::read_until(out, &format!("peer {}", peer_number), |said| said.contains("ready "));
    child
}

fn spawn_daemon(region: &str, notify_path: &str) -> Child {
    Command::new(TNLOCKD)
        .args(["--region", region, "--max-files", "4096", "--max-procs", "64"])
        .env("NOTIFY_SOCKET", notify_path)
        .spawn()
        .unwrap()
}

/// Reads the daemon's notifications for up to `timeout_ms`, and returns true
/// once one says READY=1. `status` gets their STATUS= lines.
fn ready(notify: &UnixDatagram, timeout_ms: u64, status: &mut Vec<String>) -> bool {
    let end = Instant::now() + Duration::from_millis(timeout_ms);
    let mut buf = [0u8; 4096];
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        notify.set_read_timeout(Some(left)).unwrap();
        let Ok(len) = notify.recv(&mut buf) else {
            return false;
        };
        let text = String::from_utf8_lossy(&buf[..len]).into_owned();
        status.extend(text.lines().filter_map(|l| l.strip_prefix("STATUS=")).map(str::to_string));
        if text.lines().any(|l| l == "READY=1") {
            return true;
        }
    }
}

fn start_daemon(region: &str, notify: &UnixDatagram, notify_path: &str) -> Child {
    let child = spawn_daemon(region, notify_path);
    assert!(ready(notify, 10000, &mut Vec::new()), "no READY=1 from tnlockd");
    child
}

fn exists(path: &str) -> bool {
    std::path::Path::new(path).exists()
}

fn ctl(region: &str, args: &[&str]) -> (bool, Value) {
    let output = Command::new(TNLOCKCTL)
        .arg("--region")
        .arg(region)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let value = if output.status.success() {
        json::parse(text.trim()).unwrap_or_else(|e| panic!("{}: {}", e, text))
    } else {
        Value::Null
    };
    (output.status.success(), value)
}

fn items(value: &Value, key: &str) -> Vec<Value> {
    value.get(key).map(|x| x.as_arr().to_vec()).unwrap_or_default()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

fn num(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(|x| x.as_u64()).unwrap_or(u64::MAX)
}

fn wait_exit(child: &mut Child, timeout_ms: u64) -> Option<std::process::ExitStatus> {
    let end = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < end {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

#[test]
fn daemon_end_to_end() {
    let mut template = *b"/dev/shm/tnl-itest-XXXXXX\0";
    assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
    let dir = Dir(
        String::from_utf8_lossy(&template[..template.len() - 1]).into_owned(),
        Default::default(),
    );
    let region = format!("{}/run/r", dir.0);
    let notify_path = format!("{}/notify", dir.0);
    let notify = UnixDatagram::bind(&notify_path).unwrap();

    // The daemon makes the region and its directory (S10.1).
    let mut daemon = start_daemon(&region, &notify, &notify_path);
    dir.track(&daemon);
    let mode = std::fs::metadata(format!("{}/run", dir.0)).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o700);
    let mut peer1 = start_peer(&region, 1);
    dir.track(&peer1);
    let mut peer2 = start_peer(&region, 2);
    dir.track(&peer2);

    let (ok, summary) = ctl(&region, &["status"]);
    assert!(ok);
    assert_eq!(num(&summary, "daemon"), daemon.id() as u64);
    let pids: Vec<u64> = items(&summary, "procs").iter().map(|proc| num(proc, "pid")).collect();
    for proc in [daemon.id(), peer1.id(), peer2.id()] {
        assert!(pids.contains(&(proc as u64)), "pid {} not in {:?}", proc, pids);
    }
    assert_eq!(
        (num(&summary, "opens"), num(&summary, "locks"), num(&summary, "records")),
        (4, 2, 4)
    );
    let tag = items(&summary, "procs")
        .iter()
        .find(|proc| num(proc, "pid") == peer1.id() as u64)
        .map(|proc| text(proc, "tag").to_string());
    assert_eq!(tag.as_deref(), Some("peer1"));

    let (_, listed) = ctl(&region, &["opens"]);
    let opens = items(&listed, "opens");
    assert_eq!(opens.len(), 4);
    let open1 = opens.iter().find(|entry| num(entry, "ino") == 101).expect("peer 1's open");
    assert_eq!(text(open1, "path"), "/share/peer1/file.txt");
    assert_eq!(text(open1, "tag"), "open1");
    assert_eq!(text(open1, "owner_tag"), "peer1");
    assert_eq!(text(open1, "granted"), "RWH");
    assert_eq!(num(open1, "pid"), peer1.id() as u64);
    let (_, lock_list) = ctl(&region, &["locks"]);
    let locks = items(&lock_list, "locks");
    assert_eq!(locks.len(), 2);
    assert!(locks
        .iter()
        .any(|entry| text(entry, "path") == "/share/peer2/file.txt" && num(entry, "len") == 100));
    let (_, record_list) = ctl(&region, &["records", "--ns", "session"]);
    let recs = items(&record_list, "records");
    assert_eq!(recs.len(), 2);
    assert!(recs.iter().any(|entry| entry
        .get("value")
        .and_then(|v| v.get("user"))
        .and_then(|u| u.as_str())
        == Some("peer1")));

    // A killed peer's opens close or become orphans, and its owned record
    // goes, within a second (S1.6, S11.2).
    peer1.kill().unwrap();
    peer1.wait().unwrap();
    let start = Instant::now();
    let orphan;
    loop {
        let (_, listed) = ctl(&region, &["opens"]);
        let (_, record_list) = ctl(&region, &["records", "--ns", "session"]);
        let opens = items(&listed, "opens");
        let live1 = opens.iter().any(|entry| num(entry, "ino") == 101);
        let listed = opens.iter().find(|entry| {
            num(entry, "ino") == 201 && entry.get("orphan").and_then(|b| b.as_bool()) == Some(true)
        });
        if let (false, Some(listed), 1) = (live1, listed, items(&record_list, "records").len()) {
            orphan = listed.clone();
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(3), "peer 1's state still listed");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(start.elapsed() <= Duration::from_millis(1000), "gone after {:?}", start.elapsed());
    assert_eq!(num(&orphan, "pid"), 0);
    assert_eq!(text(&orphan, "path"), "/share/peer1/durable.txt");
    let cookie = num(&orphan, "cookie").to_string();
    let (ok, _) =
        ctl(&region, &["purge-orphan", text(&orphan, "kind"), text(&orphan, "client"), &cookie]);
    assert!(ok);
    let (_, listed) = ctl(&region, &["opens"]);
    assert!(!items(&listed, "opens").iter().any(|entry| num(entry, "ino") == 201));

    // A restarted daemon keeps the region.
    let created = num(&summary, "created");
    unsafe { libc::kill(daemon.id() as i32, libc::SIGTERM) };
    assert!(wait_exit(&mut daemon, 5000).expect("tnlockd did not stop").success());
    assert!(std::path::Path::new(&region).exists());
    let (ok, summary) = ctl(&region, &["status"]);
    assert!(ok && summary.get("daemon") == Some(&Value::Null));
    let mut daemon = start_daemon(&region, &notify, &notify_path);
    dir.track(&daemon);
    let (_, summary) = ctl(&region, &["status"]);
    assert_eq!(num(&summary, "daemon"), daemon.id() as u64);
    assert_eq!(num(&summary, "created"), created);
    assert_eq!(num(&summary, "opens"), 2);

    // Shutdown goes through the daemon, which does not count itself. It is
    // refused while peer 2 is attached, unless forced.
    let (ok, _) = ctl(&region, &["shutdown"]);
    assert!(!ok);
    assert!(exists(&region));
    let (ok, _) = ctl(&region, &["shutdown", "--force"]);
    assert!(ok);
    assert!(!exists(&region));
    // The daemon stops for good, and its unit does not restart it.
    assert_eq!(wait_exit(&mut daemon, 3000).and_then(|s| s.code()), Some(EXIT_SHUTDOWN));
    // Peer 2 still maps the removed region, so a new daemon makes none
    // beside it until peer 2 ends. It says whom it waits for.
    let mut daemon = spawn_daemon(&region, &notify_path);
    dir.track(&daemon);
    let mut status = Vec::new();
    assert!(!ready(&notify, 1500, &mut status), "tnlockd made a region beside the removed one");
    assert!(!exists(&region));
    assert!(status.iter().any(|s| s.contains(&peer2.id().to_string())), "{:?}", status);
    peer2.kill().unwrap();
    peer2.wait().unwrap();
    assert!(ready(&notify, 5000, &mut status), "tnlockd still waits");
    assert!(exists(&region));
    // With only the daemon attached, shutdown needs no force.
    let (ok, _) = ctl(&region, &["shutdown"]);
    assert!(ok);
    assert!(!exists(&region));
    assert_eq!(wait_exit(&mut daemon, 3000).and_then(|s| s.code()), Some(EXIT_SHUTDOWN));
    // A region removed by other means ends the daemon with an error, so
    // that it restarts.
    let mut daemon = start_daemon(&region, &notify, &notify_path);
    dir.track(&daemon);
    std::fs::remove_file(&region).unwrap();
    assert_eq!(wait_exit(&mut daemon, 3000).and_then(|s| s.code()), Some(1));
    // With no daemon, tnlockctl removes the region itself.
    let mut daemon = start_daemon(&region, &notify, &notify_path);
    dir.track(&daemon);
    unsafe { libc::kill(daemon.id() as i32, libc::SIGTERM) };
    assert_eq!(wait_exit(&mut daemon, 5000).and_then(|s| s.code()), Some(0));
    let (ok, _) = ctl(&region, &["shutdown"]);
    assert!(ok);
    assert!(!exists(&region));
}

/// S10.5 covers the JSON socket's directory, `--socket` included, and no
/// file but a socket at its name is removed.
#[test]
fn the_control_socket_is_checked_like_the_region() {
    let mut template = *b"/dev/shm/tnl-sock-XXXXXX\0";
    assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
    let dir = Dir(
        String::from_utf8_lossy(&template[..template.len() - 1]).into_owned(),
        Default::default(),
    );
    let region = format!("{}/run/r", dir.0);
    let notify_path = format!("{}/notify", dir.0);
    let notify = UnixDatagram::bind(&notify_path).unwrap();

    // The positive case is the name beside the region, in the directory
    // the daemon makes at 0700.
    let mut daemon = start_daemon(&region, &notify, &notify_path);
    dir.track(&daemon);
    let sock = format!("{}/run/tnlockd.sock", dir.0);
    let metadata = std::fs::symlink_metadata(&sock).unwrap();
    assert!(metadata.file_type().is_socket(), "{} is no socket", sock);
    assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
    unsafe { libc::kill(daemon.id() as i32, libc::SIGTERM) };
    assert!(wait_exit(&mut daemon, 10000).is_some(), "the daemon stayed");

    // Each run makes its own region, because tnl_serve refuses a path that
    // has one already, which would hide the socket's own refusal.
    let run = |name: &str, socket: &str| {
        let output = Command::new(TNLOCKD)
            .args([
                "--region",
                &format!("{}/run/{}", dir.0, name),
                "--socket",
                socket,
                "--no-watch",
            ])
            .env("NOTIFY_SOCKET", &notify_path)
            .output()
            .unwrap();
        assert!(!output.status.success(), "tnlockd took {}", socket);
        String::from_utf8_lossy(&output.stderr).into_owned()
    };

    // The socket goes in a directory that its group or others may reach,
    // which the region's own directory never is.
    let wide = format!("{}/wide", dir.0);
    std::fs::create_dir(&wide).unwrap();
    std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755)).unwrap();
    let elsewhere = format!("{}/tnlockd.sock", wide);
    let err = run("r2", &elsewhere);
    assert!(err.contains("the directory it goes in"), "{}", err);
    assert!(!exists(&elsewhere), "bound in a directory others may reach");

    // A file at the name that is no socket is refused, and it stays.
    let plain = format!("{}/run/other.sock", dir.0);
    std::fs::write(&plain, b"not a socket").unwrap();
    let err = run("r3", &plain);
    assert!(err.contains("exists and is no socket"), "{}", err);
    assert_eq!(std::fs::read(&plain).unwrap(), b"not a socket");
}
