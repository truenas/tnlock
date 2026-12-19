// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests of tnlockd's watch on datasets, in a private mount namespace
//! (unshare -m) with tmpfs mounts standing for datasets and state under
//! their fsids. An unmount, a lazy one and the last of two bind mounts
//! revoke a dataset's state, but the first of two does not. Other fsids
//! keep theirs. tnlockd holds nothing on a mount it probed. A mount over a
//! dataset revokes nothing, but a parent detached with a covered dataset
//! in it does. A revoke that fails is tried again, and at last given up.

mod common;
use common::{read_until, ready};
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_tools::api::Ctx;
use tnl_tools::datasets;
use tnl_tools::json::{self, Value};

const TNLOCKD: &str = env!("CARGO_BIN_EXE_tnlockd");
const TNLOCKCTL: &str = env!("CARGO_BIN_EXE_tnlockctl");

fn root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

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

// ---- peers as in datasets.rs, which are this test binary run again

/// Opens file (fsid, ino) for client `client_id` with grant key (client_id,
/// key). The grant is an SMB2 lease, or an SMB2 oplock with OPEN_OPLOCK, or an
/// NFS4 delegation with OPEN_RECALL, whose key is the client's.
fn open(
    ctx: &Ctx,
    (fsid, ino): (u64, u64),
    client_id: u64,
    key: u64,
    access: u32,
    flags: u32,
    want: u32,
) -> (i32, u64) {
    let durable = flags & OPEN_DURABLE != 0;
    let mut req = if flags & OPEN_RECALL != 0 {
        // OPEN4_SHARE_ACCESS_READ or _BOTH, WANT_READ_DELEG or _WRITE_DELEG
        let nfs_access = if access & ACC_WRITE_DATA != 0 { 3 } else { 1 };
        let nfs_want = if want & CACHE_WRITE != 0 { 0x200 } else { 0x100 };
        OpenReq::nfs4(Nfs4Open { share_access: nfs_access | nfs_want, ..Nfs4Open::default() })
    } else {
        // RequestedOplockLevel is none, batch or a lease.
        let oplock = if want == 0 {
            0
        } else if flags & OPEN_OPLOCK != 0 {
            0x09
        } else {
            0xff
        };
        OpenReq::smb2(Smb2Open {
            access,
            share: TNL_READ | TNL_WRITE | TNL_DELETE,
            oplock,
            lease_state: want,
            key: Key { hi: client_id, lo: key },
            ..Smb2Open::default()
        })
    };
    req.file = FileId { fsid, ino, ..FileId::default() };
    req.client = Key { hi: client_id, lo: 0 };
    req.cookie = if durable { client_id * 1000 + ino } else { 0 };
    req.flags = flags & OPEN_PUBLIC;
    req.durable_ms = 60000;
    let mut res = OpenRes::default();
    let status = unsafe { tnl_tools::direct::tnl_open(ctx.raw(), &req, &mut res) };
    (status, res.handle)
}

fn lock(ctx: &Ctx, handle: u64, off: u64) {
    let req = LockReq {
        handle,
        owner: handle,
        off,
        len: 10,
        flags: LK_EXCL,
        kind: LOCK_WINDOWS,
        alloc_size: 0,
    };
    assert_eq!(
        unsafe {
            tnl_tools::direct::tnl_lock(ctx.raw(), &req, std::ptr::null_mut(), std::ptr::null_mut())
        },
        TNL_OK
    );
}

const READ_WRITE_DATA: u32 = ACC_READ_DATA | ACC_WRITE_DATA;
const CACHE_ALL: u32 = CACHE_READ | CACHE_WRITE | CACHE_HANDLE;

/// Runs as a peer. TNL_W_PEER names the region, and TNL_W_ROLE says what
/// to hold on files of fsids TNL_W_F1 and TNL_W_F2. A holder takes a lease
/// and an oplock on F1, and a delegation with two locks on F2. A durable
/// peer takes durable opens with leases on both, which become orphans when
/// it is killed.
#[test]
#[ignore = "a role that another test runs"]
fn peer() {
    let Ok(region) = std::env::var("TNL_W_PEER") else {
        return;
    };
    let env_number = |k: &str| std::env::var(k).unwrap().parse::<u64>().unwrap();
    let (fsid1, fsid2) = (env_number("TNL_W_F1"), env_number("TNL_W_F2"));
    let ctx = Ctx::attach(&region).unwrap();
    match std::env::var("TNL_W_ROLE").unwrap().as_str() {
        "holder" => {
            let (status, handle) = open(&ctx, (fsid1, 1), 1, 1, READ_WRITE_DATA, 0, CACHE_ALL);
            assert_eq!(status, TNL_OK);
            lock(&ctx, handle, 0);
            assert_eq!(
                open(&ctx, (fsid1, 2), 1, 2, READ_WRITE_DATA, OPEN_OPLOCK, CACHE_ALL).0,
                TNL_OK
            );
            let (status, handle) =
                open(&ctx, (fsid2, 1), 1, 3, ACC_READ_DATA, OPEN_RECALL, CACHE_READ);
            assert_eq!(status, TNL_OK);
            lock(&ctx, handle, 0);
            lock(&ctx, handle, 20);
        }
        "durable" => {
            assert_eq!(
                open(
                    &ctx,
                    (fsid1, 3),
                    3,
                    3,
                    READ_WRITE_DATA,
                    OPEN_DURABLE,
                    CACHE_READ | CACHE_HANDLE
                )
                .0,
                TNL_OK
            );
            assert_eq!(
                open(
                    &ctx,
                    (fsid2, 2),
                    3,
                    4,
                    READ_WRITE_DATA,
                    OPEN_DURABLE,
                    CACHE_READ | CACHE_HANDLE
                )
                .0,
                TNL_OK
            );
        }
        role => panic!("no role {}", role),
    }
    let msg = format!("ready {}\n", std::process::id());
    unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The test's directory under /dev/shm and the processes it started.
struct Dir(String, RefCell<Vec<Child>>);

impl Dir {
    fn new() -> Dir {
        let mut template = *b"/dev/shm/tnl-tools-XXXXXX\0";
        assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
        Dir(
            String::from_utf8_lossy(&template[..template.len() - 1]).into_owned(),
            Default::default(),
        )
    }

    fn keep(&self, child: Child) -> u32 {
        let pid = child.id();
        self.1.borrow_mut().push(child);
        pid
    }

    fn end(&self, pid: u32, sig: i32) -> std::process::ExitStatus {
        let mut child = {
            let mut children = self.1.borrow_mut();
            let index = children.iter().position(|child| child.id() == pid).expect("no such child");
            children.remove(index)
        };
        unsafe { libc::kill(pid as i32, sig) };
        child.wait().unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        for child in self.1.get_mut().iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn start_peer(dir: &Dir, region: &str, role: &str, fsid1: u64, fsid2: u64) -> u32 {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "peer", "--include-ignored", "--test-threads=1"])
        .env("TNL_W_PEER", region)
        .env("TNL_W_ROLE", role)
        .env("TNL_W_F1", fsid1.to_string())
        .env("TNL_W_F2", fsid2.to_string())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let pid = dir.keep(child);
    read_until(out, &format!("peer {}", role), |said| said.contains("ready "));
    pid
}

/// Starts tnlockd on the region file `dir`/`name`/r with `more` arguments
/// and its stderr in `dir`/`name`.log, and returns once it is ready.
fn start_daemon(dir: &Dir, name: &str, more: &[&str]) -> (u32, String, String) {
    let region = format!("{}/{}/r", dir.0, name);
    let notify_path = format!("{}/{}.notify", dir.0, name);
    let _ = std::fs::remove_file(&notify_path);
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let log = format!("{}/{}.log", dir.0, name);
    let child = Command::new(TNLOCKD)
        .args([
            "--region",
            &region,
            "--max-files",
            "4096",
            "--max-procs",
            "64",
            "--break-timeout",
            "120000",
        ])
        .args(more)
        .env("NOTIFY_SOCKET", &notify_path)
        .stderr(std::fs::OpenOptions::new().create(true).append(true).open(&log).unwrap())
        .spawn()
        .unwrap();
    let pid = dir.keep(child);
    assert!(ready(&notify, Duration::from_secs(10)), "no READY=1 from tnlockd");
    (pid, region, log)
}

fn ctl(region: &str, args: &[&str]) -> Value {
    let output = Command::new(TNLOCKCTL)
        .arg("--region")
        .arg(region)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "tnlockctl {:?}: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    json::parse(String::from_utf8_lossy(&output.stdout).trim()).unwrap()
}

fn num(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(|x| x.as_u64()).unwrap_or(u64::MAX)
}

fn hex(fsid: u64) -> String {
    format!("{:016x}", fsid)
}

/// The row of `fsid` in stats --by-dataset.
fn row(region: &str, fsid: u64) -> Value {
    let value = ctl(region, &["stats", "--by-dataset"]);
    let rows = value.get("datasets").map(|x| x.as_arr().to_vec()).unwrap_or_default();
    rows.into_iter()
        .find(|r| r.get("fsid").and_then(|x| x.as_str()) == Some(&hex(fsid)))
        .unwrap_or_else(|| panic!("no row for {}", hex(fsid)))
}

fn counts(row: &Value) -> [u64; 8] {
    ["files", "opens", "orphans", "leases", "oplocks", "delegations", "locks", "breaks"]
        .map(|k| num(row, k))
}

/// The first line of the log that holds all of `needles`, within 10
/// seconds.
fn wait_log(log: &str, needles: &[&str]) -> String {
    let start = Instant::now();
    loop {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        if let Some(line) = text.lines().find(|line| needles.iter().all(|n| line.contains(n))) {
            return line.to_string();
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no line with {:?} in:\n{}",
            needles,
            text
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn lines_with(log: &str, needle: &str) -> usize {
    std::fs::read_to_string(log).unwrap_or_default().lines().filter(|l| l.contains(needle)).count()
}

/// The test's mounts, which are lazily unmounted before its directory is
/// removed.
#[derive(Default)]
struct Mounts(RefCell<Vec<String>>);

impl Mounts {
    fn mount(&self, src: &str, target: &str, fstype: Option<&str>, flags: libc::c_ulong) {
        let cstring = |source: &str| std::ffi::CString::new(source).unwrap();
        let (source, target_c) = (cstring(src), cstring(target));
        let fstype_c = fstype.map(cstring);
        std::fs::create_dir_all(target).unwrap();
        let status = unsafe {
            libc::mount(
                source.as_ptr(),
                target_c.as_ptr(),
                fstype_c.as_ref().map_or(std::ptr::null(), |f| f.as_ptr()),
                flags,
                std::ptr::null(),
            )
        };
        assert_eq!(status, 0, "mount {} on {}: {}", src, target, std::io::Error::last_os_error());
        self.0.borrow_mut().push(target.to_string());
    }
}

impl Drop for Mounts {
    fn drop(&mut self) {
        for target in self.0.get_mut().iter().rev() {
            let _ = umount(target, libc::MNT_DETACH);
        }
    }
}

/// Unmounts `target` as a real caller does, retrying on EBUSY for a while.
/// A tnlockd probe of a mount pins it for a moment, as any statfs() does.
fn umount(target: &str, flags: i32) -> std::io::Result<()> {
    let target_c = std::ffi::CString::new(target).unwrap();
    let start = Instant::now();
    loop {
        if unsafe { libc::umount2(target_c.as_ptr(), flags) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EBUSY) || start.elapsed() > Duration::from_secs(5) {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn fsid_at(path: &str) -> u64 {
    let path_c = std::ffi::CString::new(path).unwrap();
    let mut fs_stat: libc::statfs = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::statfs(path_c.as_ptr(), &mut fs_stat) }, 0);
    datasets::fsid_of(&fs_stat)
}

/// One request to tnlockd's JSON socket beside `region`.
fn ask(region: &str, req: &str) -> Value {
    let mut stream = UnixStream::connect(tnl_tools::socket_of(region)).unwrap();
    stream.write_all(format!("{}\n", req).as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    json::parse(line.trim()).unwrap()
}

fn wait_orphans(region: &str, count: usize) {
    let start = Instant::now();
    loop {
        let orphans = ctl(region, &["opens", "--orphans"]);
        if orphans.get("opens").map_or(0, |x| x.as_arr().len()) == count {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "no {} orphans", count);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs this binary's test `role` under unshare -m, so its mounts change
/// nothing outside.
fn in_namespace(role: &str) {
    if !root() {
        skipped("mounting needs root");
        return;
    }
    let output = Command::new("unshare")
        .args(["-m", "--propagation", "private"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", role, "--include-ignored", "--test-threads=1", "--nocapture"])
        .env("TNL_W_NS", role)
        .output()
        .expect("unshare");
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success() && out.contains(&format!("{} ok", role)), "{}", out);
}

fn role_is(role: &str) -> bool {
    std::env::var("TNL_W_NS").is_ok_and(|v| v == role)
}

fn done(role: &str) {
    let msg = format!("{} ok\n", role);
    unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
}

#[test]
fn unmounts_revoke_datasets() {
    in_namespace("unmount_role");
}

#[test]
#[ignore = "a role that another test runs"]
fn unmount_role() {
    if !role_is("unmount_role") {
        return;
    }
    let dir = Dir::new();
    let mounts = Mounts::default();
    let (daemon, region, log) = start_daemon(&dir, "d", &[]);
    let at = |n: &str| format!("{}/{}", dir.0, n);
    mounts.mount("tank/a", &at("a"), Some("tmpfs"), 0);
    mounts.mount("tank/b", &at("b"), Some("tmpfs"), 0);
    mounts.mount("tank/c", &at("c"), Some("tmpfs"), 0);
    mounts.mount(&at("c"), &at("c2"), None, libc::MS_BIND);
    let (fsid_a, fsid_b, fsid_c) = (fsid_at(&at("a")), fsid_at(&at("b")), fsid_at(&at("c")));
    assert_eq!(fsid_at(&at("c2")), fsid_c);
    const OTHER: u64 = 0x77;
    start_peer(&dir, &region, "holder", fsid_a, fsid_b);
    start_peer(&dir, &region, "holder", fsid_c, OTHER);
    let durable = start_peer(&dir, &region, "durable", fsid_a, fsid_b);
    dir.end(durable, libc::SIGKILL);
    wait_orphans(&region, 2);
    let other = counts(&row(&region, OTHER));
    assert_eq!(row(&region, fsid_a).get("dataset").and_then(|x| x.as_str()), Some("tank/a"));

    // After an unmount, the orphan goes and the lease and oplock break.
    umount(&at("a"), 0).unwrap();
    let line = wait_log(&log, &["revoke on unmount", &hex(fsid_a)]);
    assert!(
        line.ends_with(&format!("dataset tank/a fsid {}: 2 grants, 1 orphans", hex(fsid_a))),
        "{}",
        line
    );
    let row_a = row(&region, fsid_a);
    assert_eq!((num(&row_a, "orphans"), num(&row_a, "breaks")), (0, 2), "{}", row_a);
    // A lazy unmount revokes too.
    umount(&at("b"), libc::MNT_DETACH).unwrap();
    let line = wait_log(&log, &["revoke on unmount", &hex(fsid_b)]);
    assert!(
        line.ends_with(&format!("dataset tank/b fsid {}: 1 grants, 1 orphans", hex(fsid_b))),
        "{}",
        line
    );
    // After one of two bind mounts goes, the dataset is still mounted.
    umount(&at("c2"), 0).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(lines_with(&log, &hex(fsid_c)), 0);
    assert_eq!(num(&row(&region, fsid_c), "breaks"), 0);
    umount(&at("c"), 0).unwrap();
    let line = wait_log(&log, &["revoke on unmount", &hex(fsid_c)]);
    assert!(
        line.ends_with(&format!("dataset tank/c fsid {}: 2 grants, 0 orphans", hex(fsid_c))),
        "{}",
        line
    );
    // Another fsid's state is as it was.
    assert_eq!(counts(&row(&region, OTHER)), other);

    // tnlockd holds nothing on a mount it probed, so an unmount right
    // after goes through.
    mounts.mount("tank/e", &at("e"), Some("tmpfs"), 0);
    let fsid_e = fsid_at(&at("e"));
    let start = Instant::now();
    while ask(&region, &format!("{{\"op\":\"resolve\",\"fsid\":\"{}\"}}", hex(fsid_e)))
        .get("dataset")
        .and_then(|x| x.as_str())
        != Some("tank/e")
    {
        assert!(start.elapsed() < Duration::from_secs(5), "tnlockd did not probe tank/e");
        std::thread::sleep(Duration::from_millis(10));
    }
    for entry in std::fs::read_dir(format!("/proc/{}/fd", daemon)).unwrap() {
        let target = std::fs::read_link(entry.unwrap().path()).unwrap_or_default();
        assert!(!target.starts_with(at("e")), "tnlockd holds {:?}", target);
    }
    umount(&at("e"), 0).unwrap();
    done("unmount_role");
}

#[test]
fn mounts_over_datasets_revoke_nothing() {
    in_namespace("cover_role");
}

#[test]
#[ignore = "a role that another test runs"]
fn cover_role() {
    if !role_is("cover_role") {
        return;
    }
    let dir = Dir::new();
    let mounts = Mounts::default();
    let (_daemon, region, log) = start_daemon(&dir, "d", &[]);
    let at = |name: &str| format!("{}/{}", dir.0, name);
    let fsid = |src: &str, name: &str| {
        mounts.mount(src, &at(name), Some("tmpfs"), 0);
        fsid_at(&at(name))
    };
    // The mounts are a pool's root with a dataset below, a dataset with a
    // child, and a dataset in a parent mount that will go with everything
    // in it.
    let (fsid_tank, fsid_a) = (fsid("tank", "tank"), fsid("tank/a", "tank/a"));
    let (fsid_p, fsid_q) = (fsid("tank/p", "p"), fsid("tank/p/q", "p/q"));
    mounts.mount("parent", &at("pp"), Some("tmpfs"), 0);
    let fsid_c = fsid("tank/c", "pp/c");
    start_peer(&dir, &region, "holder", fsid_tank, fsid_a);
    start_peer(&dir, &region, "holder", fsid_p, fsid_q);
    start_peer(&dir, &region, "holder", fsid_c, 0x66);
    // Cover a dataset with a tmpfs, cover the pool's root, and put a type
    // that is not local over a dataset with a child, with mqueue standing
    // in for autofs.
    mounts.mount("cover", &at("tank/a"), Some("tmpfs"), 0);
    mounts.mount("cover", &at("tank"), Some("tmpfs"), 0);
    mounts.mount("none", &at("p"), Some("mqueue"), 0);
    mounts.mount("cover", &at("pp/c"), Some("tmpfs"), 0);
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(lines_with(&log, "revoke on"), 0, "{}", std::fs::read_to_string(&log).unwrap());
    for id in [fsid_tank, fsid_a, fsid_p, fsid_q, fsid_c] {
        assert_eq!(num(&row(&region, id), "breaks"), 0);
    }
    // The parent goes with the covered dataset in it, which counts as an
    // unmount.
    umount(&at("pp"), libc::MNT_DETACH).unwrap();
    let line = wait_log(&log, &["revoke on unmount", &hex(fsid_c)]);
    assert!(
        line.ends_with(&format!("dataset tank/c fsid {}: 2 grants, 0 orphans", hex(fsid_c))),
        "{}",
        line
    );
    // When the covers go, nothing is revoked yet. When the datasets go,
    // they are revoked.
    for name in ["tank", "tank/a", "p"] {
        umount(&at(name), 0).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(lines_with(&log, "revoke on"), 1);
    umount(&at("tank/a"), 0).unwrap();
    wait_log(&log, &["revoke on unmount: dataset tank/a", &hex(fsid_a)]);
    umount(&at("p/q"), 0).unwrap();
    wait_log(&log, &["revoke on unmount: dataset tank/p/q", &hex(fsid_q)]);
    assert_eq!(lines_with(&log, &hex(fsid_tank)) + lines_with(&log, &hex(fsid_p)), 0);
    done("cover_role");
}

#[test]
fn a_failed_revoke_is_tried_again_and_at_last_given_up() {
    use tnl_tools::datasets::Counts;
    use tnl_tools::watch::{Revokes, TRIES};
    let state: std::collections::BTreeMap<u64, Counts> = [7u64, 8, 9]
        .into_iter()
        .map(|fsid| (fsid, Counts { files: 1, ..Counts::default() }))
        .collect();
    let mut revokes = Revokes::default();
    revokes.add(7, b"tank/a");
    revokes.add(8, b"tank/b");
    revokes.add(9, b"tank/c");
    revokes.add(10, b"tank/d");
    // The revoke of fsid 7 fails once and that of fsid 8 fails every time.
    // Of the others, fsid 9 is mounted again and fsid 10 has no state.
    let mut calls: Vec<u64> = Vec::new();
    let mut revoke = |fsid: u64| {
        calls.push(fsid);
        if fsid == 8 || (fsid == 7 && calls.iter().filter(|&&x| x == 7).count() == 1) {
            Err(-libc::ENOSPC)
        } else {
            Ok(RevokeRes { grants: 2, orphans: 1 })
        }
    };
    let start = Instant::now();
    let log = revokes.settle(&state, start, &mut |fsid| fsid == 9, &mut revoke);
    assert!(
        log.iter().any(|line| line
            .contains("revoke on unmount of dataset tank/a fsid 0000000000000007 failed")
            && line.ends_with("again in 1 s")),
        "{:?}",
        log
    );
    assert!(
        log.iter()
            .any(|line| line.contains("dataset tank/c fsid 0000000000000009 is mounted again")),
        "{:?}",
        log
    );
    assert!(!log.iter().any(|line| line.contains("tank/d")), "{:?}", log);
    assert!(!revokes.due(start) && revokes.due(start + Duration::from_secs(1)));
    let log = revokes.settle(&state, start + Duration::from_secs(1), &mut |_| false, &mut revoke);
    let want = "tnlockd: revoke on unmount: dataset tank/a \
                fsid 0000000000000007: 2 grants, 1 orphans";
    assert!(log.iter().any(|line| line == want), "{:?}", log);
    assert!(
        log.iter().any(|line| line.contains("dataset tank/b") && line.ends_with("again in 2 s")),
        "{:?}",
        log
    );
    // The revoke of fsid 8 waits 1, 2, 4, 8 and 16 seconds, and then gives
    // up.
    let mut when = start + Duration::from_secs(1);
    for attempt in 2..TRIES {
        when = revokes.next().unwrap();
        let log = revokes.settle(&state, when, &mut |_| false, &mut revoke);
        assert_eq!(log.len(), 1, "{:?}", log);
        if attempt + 1 < TRIES {
            assert!(log[0].ends_with(&format!("again in {} s", 1 << attempt)), "{:?}", log);
        } else {
            assert!(
                log[0].starts_with("tnlockd: WARNING: revoke on unmount of dataset tank/b")
                    && log[0].ends_with("given up"),
                "{:?}",
                log
            );
        }
    }
    assert!(revokes.is_empty() && when > start);
    assert_eq!(calls.iter().filter(|&&fsid| fsid == 8).count() as u32, TRIES);
}
