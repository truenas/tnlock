// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests of state by dataset, and of revoke. resolver.rs runs the resolver
//! against made-up mounts. Against the real table, a tmpfs mount's fsid
//! names that mount. tnlockd counts files opened under made-up fsids,
//! tnlockctl filters them, and a revoke of one fsid leaves another's state
//! as it was. In a private mount namespace (unshare -m), fanotify's mount
//! events and statmount follow a tmpfs, a bind mount, a stack of two, a
//! move, a rename of a directory above a mount point and the unmounts.
//! tnlockd names a tmpfs mounted with a dataset's name. It is still known
//! by name once unmounted, and is revoked by name. A tnlockd that may not
//! mark the namespace polls the table instead. A mount point that is not
//! UTF-8 is taken whole. No probe sends a request to an autofs mount that
//! hides a tmpfs, or that is stacked on one.

mod common;
use common::{read_until, ready};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_tools::api::Ctx;
use tnl_tools::datasets::{self, Mount, MountEvents, Names, Table, Unreached};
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

// ---- the resolver, on the real mount table

#[test]
fn a_tmpfs_mounts_fsid_names_that_mount() {
    let mut kernel = datasets::Kernel;
    let mounts: Vec<Mount> =
        kernel.ids().unwrap().into_iter().filter_map(|id| kernel.stat(id).unwrap()).collect();
    let Some(&index) = datasets::probe_order(&mounts).iter().find(|&&index| {
        let mount = &mounts[index];
        mount.fstype == "tmpfs" && mount.root == "/" && mount.source.is_some()
    }) else {
        skipped("no tmpfs mount to look at");
        return;
    };
    let mount = &mounts[index];
    let path = std::ffi::CString::new(mount.point.clone()).unwrap();
    let mut fs_stat: libc::statfs = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::statfs(path.as_ptr(), &mut fs_stat) }, 0);
    let fsid = datasets::fsid_of(&fs_stat);
    assert_ne!(fsid, 0, "tmpfs gives an fsid");
    let chain = chain_at(&mounts, &mount.point);
    assert_eq!(datasets::probe(&chain.iter().collect::<Vec<_>>()), Ok(Some(fsid)));
    let named = mount.source.clone().map(|source| (source, Some(mount.point.clone())));
    assert_eq!(Names::new().name(fsid), named);
}

// ---- peers, which are this test binary run again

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

/// Runs as a peer. TNL_DS_PEER names the region, and TNL_DS_ROLE says what
/// to hold on files of fsids TNL_DS_F1 and TNL_DS_F2. Then it prints
/// "ready".
/// - holder: on F1, ino 1 gets a lock and a lease with read, write and
///   handle caching, and ino 2 gets a batch oplock. On F2, ino 1 gets a
///   read delegation with two locks.
/// - durable: durable opens on F1 ino 3 and F2 ino 2, with leases that
///   hold read and handle caching. The test kills this peer to make them
///   orphans.
/// - breaker: an open for write of F1 ino 1, which breaks the holder's
///   lease and is never acked.
#[test]
#[ignore = "a role that another test runs"]
fn peer() {
    let Ok(region) = std::env::var("TNL_DS_PEER") else {
        return;
    };
    let env_number = |k: &str| std::env::var(k).unwrap().parse::<u64>().unwrap();
    let (fsid1, fsid2) = (env_number("TNL_DS_F1"), env_number("TNL_DS_F2"));
    let ctx = Ctx::attach(&region).unwrap();
    match std::env::var("TNL_DS_ROLE").unwrap().as_str() {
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
        "breaker" => {
            assert_eq!(open(&ctx, (fsid1, 1), 2, 0, ACC_WRITE_DATA, 0, 0).0, TNL_BREAK_PENDING)
        }
        role => panic!("no role {}", role),
    }
    let msg = format!("ready {}\n", std::process::id());
    unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The test's directory under /dev/shm and the processes it started. Both
/// go at the end, even after a failed test.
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

    /// Sends `sig` to child `pid` and waits for it.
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
        // A role that failed leaves its mounts, which keep their
        // directories from going.
        detach_below(Path::new(&self.0));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Lazily unmounts every mount on a directory under `path`, the top of a
/// stack first.
fn detach_below(path: &Path) {
    let Ok(entries) = std::fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            let target = path_cstring(&entry.path());
            let flags = libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW;
            while unsafe { libc::umount2(target.as_ptr(), flags) } == 0 {}
            detach_below(&entry.path());
        }
    }
}

/// Starts a peer in `role`, and returns its pid once it is ready.
fn start_peer(dir: &Dir, region: &str, role: &str, fsid1: u64, fsid2: u64) -> u32 {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "peer", "--include-ignored", "--test-threads=1"])
        .env("TNL_DS_PEER", region)
        .env("TNL_DS_ROLE", role)
        .env("TNL_DS_F1", fsid1.to_string())
        .env("TNL_DS_F2", fsid2.to_string())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let pid = dir.keep(child);
    // The harness may have begun the line with "test peer ... ".
    read_until(out, &format!("peer {}", role), |said| said.contains("ready "));
    pid
}

/// Starts tnlockd on a region file in `dir` with `more` arguments and its
/// stderr in `dir`/log. It returns the pid and the region once tnlockd is
/// ready.
fn start_daemon(dir: &Dir, more: &[&str]) -> (u32, String) {
    start_daemon_under(dir, &[], more)
}

/// Starts tnlockd as start_daemon does, through the command `under` if it
/// names one, such as setpriv.
fn start_daemon_under(dir: &Dir, under: &[&str], more: &[&str]) -> (u32, String) {
    let (pid, region, notify) = spawn_daemon(dir, under, more);
    assert!(ready(&notify, Duration::from_secs(10)), "no READY=1 from tnlockd");
    (pid, region)
}

/// Starts tnlockd as start_daemon_under does, and returns at once with the
/// socket that its READY=1 comes to.
fn spawn_daemon(dir: &Dir, under: &[&str], more: &[&str]) -> (u32, String, UnixDatagram) {
    let region = format!("{}/run/r", dir.0);
    let notify_path = format!("{}/notify", dir.0);
    let _ = std::fs::remove_file(&notify_path);
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let log = std::fs::File::create(format!("{}/log", dir.0)).unwrap();
    let mut command = match under {
        [] => Command::new(TNLOCKD),
        [program, args @ ..] => {
            let mut command = Command::new(program);
            command.args(args).arg(TNLOCKD);
            command
        }
    };
    let child = command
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
        .stderr(log)
        .spawn()
        .unwrap();
    (dir.keep(child), region, notify)
}

/// Runs tnlockctl --json, and returns its success and its answer.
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

fn num(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(|x| x.as_u64()).unwrap_or(u64::MAX)
}

fn hex(fsid: u64) -> String {
    format!("{:016x}", fsid)
}

/// The row of `fsid` in stats --by-dataset.
fn row(region: &str, fsid: u64) -> Option<Value> {
    let (ok, value) = ctl(region, &["stats", "--by-dataset"]);
    assert!(ok);
    items(&value, "datasets")
        .into_iter()
        .find(|r| r.get("fsid").and_then(|x| x.as_str()) == Some(&hex(fsid)))
}

/// A row's counts of files, opens, orphans, leases, oplocks, delegations,
/// locks and breaks, in that order.
fn counts(row: &Value) -> [u64; 8] {
    ["files", "opens", "orphans", "leases", "oplocks", "delegations", "locks", "breaks"]
        .map(|k| num(row, k))
}

fn wait_orphans(region: &str, count: usize) {
    let start = Instant::now();
    loop {
        // The flag matters. A failed ctl gives Value::Null, whose `items`
        // is empty, so discarding the flag would make
        // wait_orphans(region, 0) return at once however it failed.
        let (ok, orphans) = ctl(region, &["opens", "--orphans"]);
        if ok && items(&orphans, "opens").len() == count {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "no {} orphans", count);
        std::thread::sleep(Duration::from_millis(20));
    }
}

const F1: u64 = 0x5eed_0000_1111_aaaa;
const F2: u64 = 0x5eed_0000_2222_bbbb;

#[test]
fn counts_by_fsid_and_revoke() {
    let dir = Dir::new();
    let (daemon, region) = start_daemon(&dir, &[]);
    start_peer(&dir, &region, "holder", F1, F2);
    let durable = start_peer(&dir, &region, "durable", F1, F2);
    dir.end(durable, libc::SIGKILL);
    wait_orphans(&region, 2);
    start_peer(&dir, &region, "breaker", F1, F2);

    // Made-up fsids have no dataset, so the names are null and the table
    // shows the fsid.
    let row1 = row(&region, F1).expect("no row for F1");
    let row2 = row(&region, F2).expect("no row for F2");
    assert_eq!((row1.get("dataset"), row1.get("mount")), (Some(&Value::Null), Some(&Value::Null)));
    assert_eq!(counts(&row1), [3, 2, 1, 2, 1, 0, 1, 1], "{}", row1);
    assert_eq!(counts(&row2), [2, 1, 1, 1, 0, 1, 2, 0], "{}", row2);
    let output = Command::new(TNLOCKCTL)
        .args(["--region", &region, "stats", "--by-dataset"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("DATASET") && lines[0].ends_with("BREAKS"), "{}", text);
    let fsid_text = hex(F1);
    assert!(
        lines.iter().any(|l| l.split_whitespace().take(3).eq([
            fsid_text.as_str(),
            "-",
            fsid_text.as_str()
        ])),
        "{}",
        text
    );

    // tnlockctl applies the filters on its side.
    let (_, output) = ctl(&region, &["opens", "--fsid", &hex(F1)]);
    assert_eq!(items(&output, "opens").len(), 3);
    assert!(items(&output, "opens").iter().all(|x| num(x, "fsid") == F1));
    let (_, locks) = ctl(&region, &["locks", "--fsid", &format!("0x{:x}", F2)]);
    assert_eq!(items(&locks, "locks").len(), 2);
    let (_, stats) = ctl(&region, &["stats", "--by-dataset", "--fsid", &hex(F2)]);
    assert_eq!(items(&stats, "datasets").len(), 1);
    assert!(!ctl(&region, &["opens", "--fsid", "xyz"]).0);
    assert!(!ctl(&region, &["opens", "--dataset", "tank/no-such-dataset"]).0);

    // A revoke of F1 purges its orphan first, and then both grants break
    // to none.
    let (ok, reply) = ctl(&region, &["revoke", &hex(F1)]);
    assert!(ok);
    assert_eq!((num(&reply, "grants"), num(&reply, "orphans")), (2, 1), "{}", reply);
    let revoked = items(&reply, "revoked");
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].get("fsid").and_then(|x| x.as_str()), Some(hex(F1).as_str()));
    let row1 = row(&region, F1).expect("F1's live opens stay");
    assert_eq!(
        (num(&row1, "files"), num(&row1, "opens"), num(&row1, "orphans"), num(&row1, "locks")),
        (2, 2, 0, 1),
        "{}",
        row1
    );
    assert_eq!(
        num(&row1, "breaks"),
        num(&row1, "leases") + num(&row1, "oplocks"),
        "every grant left is in a break: {}",
        row1
    );
    // F2's state is as it was.
    assert_eq!(row(&region, F2).as_ref().map(counts), Some(counts(&row2)));
    // Revoke only the grants of F2, and then only its orphans.
    let (ok, reply) = ctl(&region, &["revoke", &format!("0x{:x}", F2), "--grants"]);
    assert!(ok && (num(&reply, "grants"), num(&reply, "orphans")) == (2, 0), "{}", reply);
    let row2 = row(&region, F2).unwrap();
    assert_eq!(num(&row2, "orphans"), 1);
    let (ok, reply) = ctl(&region, &["revoke", &hex(F2), "--orphans"]);
    assert!(ok && (num(&reply, "grants"), num(&reply, "orphans")) == (0, 1), "{}", reply);

    // The revoke is logged with the caller and the counts.
    let log = std::fs::read_to_string(format!("{}/log", dir.0)).unwrap();
    let line = log
        .lines()
        .find(|l| l.contains(&format!("fsid {}: 2 grants, 1 orphans", hex(F1))))
        .unwrap_or_else(|| panic!("{}", log));
    // The peer's uid is root's, or that of tnlockd's own user, which is
    // this test's.
    let uid = format!(" uid {} ", unsafe { libc::geteuid() });
    assert!(
        line.starts_with("tnlockd: revoke by pid ")
            && line.contains(&uid)
            && line.contains(" unit ")
            && line.contains("dataset - "),
        "{}",
        line
    );

    // A peer that is not root does not reach the socket.
    if root() {
        let output = Command::new("setpriv")
            .args([
                "--reuid=65534",
                "--regid=65534",
                "--clear-groups",
                TNLOCKCTL,
                "--region",
                &region,
                "revoke",
                &hex(F1),
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("revoke goes through tnlockd"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    } else {
        skipped("a caller that is not root needs root to make");
    }
    // With no daemon, tnlockctl gives the counts itself, but no revoke.
    assert!(dir.end(daemon, libc::SIGTERM).success());
    let row1 = row(&region, F1).expect("tnlockctl counts without the daemon");
    assert_eq!(num(&row1, "opens"), 2);
    let output =
        Command::new(TNLOCKCTL).args(["--region", &region, "revoke", &hex(F1)]).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("revoke goes through tnlockd"));
}

// ---- names in a private mount namespace

fn path_cstring(path: &Path) -> std::ffi::CString {
    std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap()
}

fn mount(src: &str, target: impl AsRef<Path>, fstype: Option<&str>, flags: libc::c_ulong) {
    let target = target.as_ref();
    let cstring = |source: &str| std::ffi::CString::new(source).unwrap();
    let (source, target_c) = (cstring(src), path_cstring(target));
    let fstype_c = fstype.map(cstring);
    let status = unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            fstype_c.as_ref().map_or(std::ptr::null(), |f| f.as_ptr()),
            flags,
            std::ptr::null(),
        )
    };
    assert_eq!(
        status,
        0,
        "mount {} on {}: {}",
        src,
        target.display(),
        std::io::Error::last_os_error()
    );
}

fn umount(target: impl AsRef<Path>) {
    let target = target.as_ref();
    assert_eq!(
        unsafe { libc::umount2(path_cstring(target).as_ptr(), 0) },
        0,
        "umount {}: {}",
        target.display(),
        std::io::Error::last_os_error()
    );
}

fn fsid_at(path: impl AsRef<Path>) -> u64 {
    let mut fs_stat: libc::statfs = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::statfs(path_cstring(path.as_ref()).as_ptr(), &mut fs_stat) }, 0);
    datasets::fsid_of(&fs_stat)
}

/// The lines of the log in `dir` that say tnlockd polls the table, because
/// it may not mark the mount namespace.
fn polling_lines(dir: &Dir) -> usize {
    let log = std::fs::read_to_string(format!("{}/log", dir.0)).unwrap_or_default();
    log.lines().filter(|line| line.contains("no fanotify mount events")).count()
}

/// Whether process `pid` holds a fanotify group.
fn holds_fanotify(pid: u32) -> bool {
    std::fs::read_dir(format!("/proc/{}/fd", pid)).unwrap().any(|entry| {
        std::fs::read_link(entry.unwrap().path())
            .is_ok_and(|to| to == Path::new("anon_inode:[fanotify]"))
    })
}

/// Runs under `unshare -m`, so mounts here change nothing outside.
#[test]
#[ignore = "a role that another test runs"]
fn in_namespace() {
    if std::env::var("TNL_DS_NS").is_err() {
        return;
    }
    let dir = Dir::new();
    // The test revokes by hand after an unmount, so tnlockd itself must not
    // revoke first.
    let (daemon, region) = start_daemon(&dir, &["--no-watch"]);
    // As root, tnlockd learns of mounts from its fanotify group.
    assert_eq!(polling_lines(&dir), 0);
    assert!(holds_fanotify(daemon), "tnlockd holds no fanotify group");
    // tnlockd lists the table before the dataset is mounted.
    start_peer(&dir, &region, "holder", 5, 6);
    assert_eq!(
        row(&region, 5).and_then(|fsid_row| fsid_row.get("dataset").cloned()),
        Some(Value::Null)
    );
    let (mnt, bind) = (format!("{}/mnt", dir.0), format!("{}/bind", dir.0));
    std::fs::create_dir(&mnt).unwrap();
    std::fs::create_dir(&bind).unwrap();
    mount("tank/ds@snap", &mnt, Some("tmpfs"), 0);
    std::fs::create_dir(format!("{}/sub", mnt)).unwrap();
    mount(&format!("{}/sub", mnt), &bind, None, libc::MS_BIND);
    let fsid = fsid_at(&mnt);
    assert_eq!(fsid_at(&bind), fsid);
    start_peer(&dir, &region, "holder", fsid, 7);
    // The fsid is named after the change, because it was probed when it
    // was mounted. The name comes from its own mount, not the bind mount.
    let fsid_row = row(&region, fsid).expect("no row for the tmpfs");
    assert_eq!(
        fsid_row.get("dataset").and_then(|x| x.as_str()),
        Some("tank/ds@snap"),
        "{}",
        fsid_row
    );
    assert_eq!(fsid_row.get("mount").and_then(|x| x.as_str()), Some(mnt.as_str()), "{}", fsid_row);
    let (ok, opens) = ctl(&region, &["opens", "--dataset", "tank/ds@snap"]);
    assert!(ok);
    assert_eq!(items(&opens, "opens").len(), 2);
    assert!(items(&opens, "opens").iter().all(|x| num(x, "fsid") == fsid));
    // Once unmounted, the dataset is still known by name and is revoked by
    // name.
    umount(&bind);
    umount(&mnt);
    let fsid_row = row(&region, fsid).unwrap();
    assert_eq!(
        fsid_row.get("dataset").and_then(|x| x.as_str()),
        Some("tank/ds@snap"),
        "{}",
        fsid_row
    );
    assert_eq!(fsid_row.get("mount"), Some(&Value::Null), "{}", fsid_row);
    let (ok, reply) = ctl(&region, &["revoke", "tank/ds@snap"]);
    assert!(ok, "revoke by name after the unmount");
    assert_eq!((num(&reply, "grants"), num(&reply, "orphans")), (2, 0), "{}", reply);
    assert_eq!(
        items(&reply, "revoked")[0].get("dataset").and_then(|x| x.as_str()),
        Some("tank/ds@snap")
    );
    let log = std::fs::read_to_string(format!("{}/log", dir.0)).unwrap();
    assert!(
        log.contains(&format!("dataset tank/ds@snap fsid {}: 2 grants, 0 orphans", hex(fsid))),
        "{}",
        log
    );
    let msg = "namespace role ok\n";
    unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
}

/// Reads the mount events queued for `names`, and gives the fsids that it
/// found gone. The kernel queues an event before the mount call returns,
/// so one read finds the events of every call made.
fn take_events(events: &MountEvents, names: &mut Names) -> BTreeMap<u64, Vec<u8>> {
    events.read(names);
    names.update();
    names.take_gone()
}

/// The kernel's table, counting its listings.
struct Counted(Rc<Cell<usize>>);

impl Table for Counted {
    fn ids(&mut self) -> std::io::Result<Vec<u64>> {
        self.0.set(self.0.get() + 1);
        datasets::Kernel.ids()
    }

    fn stat(&mut self, id: u64) -> std::io::Result<Option<Mount>> {
        datasets::Kernel.stat(id)
    }
}

/// Runs under `unshare -m`. The fanotify group reports a tmpfs mount, a
/// bind mount of part of it, a tmpfs below it, a tmpfs stacked on that one
/// and the unmounts. Names takes each in by a statmount of the mount it
/// names, with no listing after the first. A move names only the mount
/// that moved, so it lists the table again, which finds the tmpfs below at
/// its new place. statmount gives a mount point as the kernel's bytes, so
/// the move to one that is not UTF-8 keeps the tmpfs in the table.
#[test]
#[ignore = "a role that another test runs"]
fn events_in_namespace() {
    if std::env::var("TNL_DS_NS").is_err() {
        return;
    }
    let dir = Dir::new();
    let (events, refused) = MountEvents::open().unwrap();
    assert_eq!(refused, None);
    let listings = Rc::new(Cell::new(0));
    let mut names = Names::with(Box::new(Counted(listings.clone())), Box::new(datasets::probe));
    names.update();
    let (mnt, bind) = (format!("{}/mnt", dir.0), format!("{}/bind", dir.0));
    let moved = OsString::from_vec([dir.0.as_bytes(), b"/caf\xe9"].concat());
    for path in [mnt.as_ref(), bind.as_ref(), moved.as_os_str()] {
        std::fs::create_dir(path).unwrap();
    }
    mount("tank/events", &mnt, Some("tmpfs"), 0);
    std::fs::create_dir(format!("{}/sub", mnt)).unwrap();
    std::fs::create_dir(format!("{}/below", mnt)).unwrap();
    mount(&format!("{}/sub", mnt), &bind, None, libc::MS_BIND);
    mount("tank/below", format!("{}/below", mnt), Some("tmpfs"), 0);
    let (fsid, below) = (fsid_at(&mnt), fsid_at(format!("{}/below", mnt)));
    assert!(take_events(&events, &mut names).is_empty());
    // The name comes from the tmpfs's own mount, not the bind mount.
    let named_at = |point: &[u8]| Some((b"tank/events".to_vec(), Some(point.to_vec())));
    assert_eq!(names.name(fsid), named_at(mnt.as_bytes()));
    assert_eq!(names.fsids(b"tank/events"), vec![fsid]);
    // A path to the point of a stack of mounts leads to the top one, which
    // is probed and named.
    let below_path = format!("{}/below", mnt);
    mount("tank/top", &below_path, Some("tmpfs"), 0);
    let top = fsid_at(&below_path);
    assert!(take_events(&events, &mut names).is_empty());
    assert_eq!(names.name(top), Some((b"tank/top".to_vec(), Some(below_path.clone().into()))));
    umount(&below_path);
    assert_eq!(take_events(&events, &mut names), BTreeMap::from([(top, b"tank/top".to_vec())]));
    assert_eq!(listings.get(), 1, "a mount was taken in by a listing, not by its event");
    mount(&mnt, &moved, None, libc::MS_MOVE);
    let gone = take_events(&events, &mut names);
    assert!(gone.is_empty(), "a mount point that is not UTF-8 marked {} fsids gone", gone.len());
    assert_eq!(names.name(fsid), named_at(moved.as_bytes()));
    assert_eq!(names.fsids(b"tank/events"), vec![fsid]);
    let below_at = [moved.as_bytes(), b"/below"].concat();
    assert_eq!(names.name(below), Some((b"tank/below".to_vec(), Some(below_at.clone()))));
    assert_eq!(listings.get(), 2, "a move did not list the table again");
    // With the bind mount gone, the tmpfs is still mounted.
    umount(&bind);
    assert!(take_events(&events, &mut names).is_empty());
    assert!(names.mounted(fsid));
    umount(OsString::from_vec(below_at));
    umount(&moved);
    let both_gone =
        BTreeMap::from([(fsid, b"tank/events".to_vec()), (below, b"tank/below".to_vec())]);
    assert_eq!(take_events(&events, &mut names), both_gone);
    assert_eq!(names.name(fsid), Some((b"tank/events".to_vec(), None)));
    assert_eq!(listings.get(), 2, "an unmount was taken in by a listing, not by its event");
    // A tmpfs first seen covered, then a rename of the directory above it,
    // which gives no event. The cover is named where it is now. Once the
    // cover goes, the tmpfs is probed and named where it is now, after one
    // listing that brings the table up to date.
    let (above, renamed) = (format!("{}/above", dir.0), format!("{}/renamed", dir.0));
    std::fs::create_dir_all(format!("{}/m", above)).unwrap();
    mount("tank/above", format!("{}/m", above), Some("tmpfs"), 0);
    mount("cover", format!("{}/m", above), Some("tmpfs"), 0);
    let cover = fsid_at(format!("{}/m", above));
    assert!(take_events(&events, &mut names).is_empty());
    std::fs::rename(&above, &renamed).unwrap();
    assert!(take_events(&events, &mut names).is_empty());
    let cover_at = Some(format!("{}/m", renamed).into_bytes());
    assert_eq!(names.name(cover), Some((b"cover".to_vec(), cover_at)));
    umount(format!("{}/m", renamed));
    let gone = take_events(&events, &mut names);
    assert_eq!(gone, BTreeMap::from([(cover, b"cover".to_vec())]));
    let first = fsid_at(format!("{}/m", renamed));
    let named = Some((b"tank/above".to_vec(), Some(format!("{}/m", renamed).into_bytes())));
    assert_eq!(names.name(first), named);
    assert_eq!(listings.get(), 3);
    umount(format!("{}/m", renamed));
    let msg = "namespace role ok\n";
    unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
}

/// Runs under `unshare -m`. A tnlockd without CAP_SYS_ADMIN may not mark
/// the mount namespace. It says so once, and learns of mounts from POLLPRI
/// on /proc/self/mountinfo instead. It names a tmpfs, and revokes it once
/// unmounted.
#[test]
#[ignore = "a role that another test runs"]
fn refused_events_in_namespace() {
    if std::env::var("TNL_DS_NS").is_err() {
        return;
    }
    let dir = Dir::new();
    let without = ["setpriv", "--inh-caps=-sys_admin", "--bounding-set=-sys_admin"];
    let (daemon, region) = start_daemon_under(&dir, &without, &[]);
    assert_eq!(polling_lines(&dir), 1);
    assert!(!holds_fanotify(daemon), "tnlockd holds a fanotify group");
    let mnt = format!("{}/mnt", dir.0);
    std::fs::create_dir(&mnt).unwrap();
    mount("tank/polled", &mnt, Some("tmpfs"), 0);
    let fsid = fsid_at(&mnt);
    start_peer(&dir, &region, "holder", fsid, 7);
    let fsid_row = row(&region, fsid).expect("no row for the tmpfs");
    assert_eq!(fsid_row.get("dataset").and_then(|x| x.as_str()), Some("tank/polled"));
    assert_eq!(fsid_row.get("mount").and_then(|x| x.as_str()), Some(mnt.as_str()));
    umount(&mnt);
    let revoked = format!("revoke on unmount: dataset tank/polled fsid {}", hex(fsid));
    let start = Instant::now();
    while !std::fs::read_to_string(format!("{}/log", dir.0)).unwrap().contains(&revoked) {
        assert!(start.elapsed() < Duration::from_secs(10), "no revoke on unmount");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(polling_lines(&dir), 1);
    let msg = "namespace role ok\n";
    unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
}

/// Runs as a process group of its own, which an autofs mount takes as its
/// daemon's. autofs sends no request for a lookup that the daemon's group
/// makes, so no other process of the test may be in it.
#[test]
#[ignore = "a role that another test runs"]
fn idle() {
    if std::env::var("TNL_DS_IDLE").is_err() {
        return;
    }
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Starts this binary's idle role in a process group of its own, and gives
/// the group's id.
fn idle_group(dir: &Dir) -> u32 {
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "idle", "--include-ignored", "--test-threads=1"])
        .env("TNL_DS_IDLE", "1")
        .process_group(0)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    dir.keep(child)
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut ends = [0; 2];
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) }
}

/// Mounts autofs at `point`, "indirect" or "direct" as `kind` says. It
/// writes its requests to the pipe `requests`, and takes process group
/// `group` as its daemon's.
fn mount_autofs(point: &str, requests: &OwnedFd, group: u32, kind: &str) -> std::io::Result<()> {
    let options =
        format!("fd={},pgrp={},minproto=5,maxproto=5,{}", requests.as_raw_fd(), group, kind);
    let (point, options) = (CString::new(point).unwrap(), CString::new(options).unwrap());
    let status = unsafe {
        libc::mount(
            c"tnl-test".as_ptr(),
            point.as_ptr(),
            c"autofs".as_ptr(),
            0,
            options.as_ptr() as *const libc::c_void,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The names that autofs requests on `pipe` asked for within `wait`. The
/// name ends a request, before the zeros that fill it out.
fn requests(pipe: &OwnedFd, wait: Duration) -> Vec<String> {
    let deadline = Instant::now() + wait;
    let mut names = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now()).as_millis() as i32;
        let mut entry = libc::pollfd { fd: pipe.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        if left == 0 || unsafe { libc::poll(&mut entry, 1, left) } <= 0 {
            return names;
        }
        let mut packet = [0u8; 512];
        let buf = packet.as_mut_ptr() as *mut libc::c_void;
        let len = unsafe { libc::read(pipe.as_raw_fd(), buf, packet.len()) };
        let packet = &packet[..len.max(0) as usize];
        let end = packet.iter().rposition(|&byte| byte != 0).map_or(0, |last| last + 1);
        let start =
            packet[..end].iter().rposition(|byte| !byte.is_ascii_graphic()).map_or(0, |at| at + 1);
        names.push(String::from_utf8_lossy(&packet[start..end]).into_owned());
    }
}

/// Makes one lookup under each of `points`, autofs mounts whose pipe is
/// closed. autofs fails to write the request, which puts the mount in
/// catatonic mode and wakes every waiter. It gives the points whose lookup
/// did not come back within 5 s.
fn release(points: &[String]) -> Vec<String> {
    let (done, finished) = mpsc::channel();
    for point in points {
        let (done, point) = (done.clone(), point.clone());
        std::thread::spawn(move || {
            let _ = std::fs::symlink_metadata(format!("{}/release", point));
            let _ = done.send(point);
        });
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut left = points.to_vec();
    while !left.is_empty() {
        let wait = deadline.saturating_duration_since(Instant::now());
        let Ok(point) = finished.recv_timeout(wait) else {
            break;
        };
        left.retain(|other| *other != point);
    }
    left
}

/// The mounts from the mount at "/" down to the one at `point`, as the
/// listing `mounts` gives them.
fn chain_at(mounts: &[Mount], point: &[u8]) -> Vec<Mount> {
    let find = |id: u64| mounts.iter().find(|mount| mount.id == id);
    let mut chain = vec![mounts.iter().find(|mount| mount.point == point).unwrap()];
    while let Some(parent) = find(chain[chain.len() - 1].parent) {
        if chain.contains(&parent) {
            break;
        }
        chain.push(parent);
    }
    chain.into_iter().rev().cloned().collect()
}

/// Lazily unmounts the mounts at and below a path when it goes, so that
/// Dir can remove the path.
struct Detach(String);

impl Drop for Detach {
    fn drop(&mut self) {
        unsafe { libc::umount2(CString::new(self.0.clone()).unwrap().as_ptr(), libc::MNT_DETACH) };
    }
}

/// Runs under `unshare -m`. autofs mounts whose requests no daemon answers
/// hide a tmpfs at a/b/c (an indirect autofs on a/b) and one at x/y/z (a
/// direct autofs on x), and a direct autofs is stacked on a tmpfs at s.
/// tnlockd starts with them in its table. A resolver in this process takes
/// them in from their mount events, and probes the three tmpfs mounts by
/// the chains of mounts they had before. The test reads the autofs pipe
/// itself, and no request comes, so nothing looked a name up in an autofs
/// or triggered one. Then it closes the pipe and makes one more lookup in
/// each autofs, which releases any waiter.
#[test]
#[ignore = "a role that another test runs"]
fn autofs_in_namespace() {
    if std::env::var("TNL_DS_NS").is_err() {
        return;
    }
    let dir = Dir::new();
    let group = idle_group(&dir);
    let base = format!("{}/base", dir.0);
    let at = |path: &str| format!("{}/{}", base, path);
    let (to_resolver, from_main) = mpsc::channel::<(Vec<Vec<Mount>>, u64)>();
    let (to_main, from_resolver) = mpsc::channel();
    std::thread::spawn(move || {
        let (events, _) = MountEvents::open().unwrap();
        let probed = Rc::new(RefCell::new(Vec::new()));
        let record = probed.clone();
        let mut names = Names::with(
            Box::new(datasets::Kernel),
            Box::new(move |chain: &[&Mount]| {
                record.borrow_mut().push(chain[chain.len() - 1].point.clone());
                datasets::probe(chain)
            }),
        );
        // The listing comes before the mounts, so they come in by events.
        names.update();
        to_main.send(None).unwrap();
        let Ok((chains, base_fsid)) = from_main.recv() else {
            return;
        };
        let walks: Vec<Result<Option<u64>, Unreached>> =
            chains.iter().map(|chain| datasets::probe(&chain.iter().collect::<Vec<_>>())).collect();
        events.read(&mut names);
        names.update();
        let base_named = names.name(base_fsid);
        to_main.send(Some((walks, probed.take(), base_named))).unwrap();
    });
    from_resolver.recv().unwrap();
    std::fs::create_dir(&base).unwrap();
    mount("tnl-autofs-base", &base, Some("tmpfs"), 0);
    let _detach = Detach(base.clone());
    let tmpfs = ["a/b/c", "x/y/z", "s"];
    for path in tmpfs {
        std::fs::create_dir_all(at(path)).unwrap();
        mount(&format!("tank/{}", path), at(path), Some("tmpfs"), 0);
    }
    let mut kernel = datasets::Kernel;
    let listed: Vec<Mount> =
        kernel.ids().unwrap().into_iter().filter_map(|id| kernel.stat(id).unwrap()).collect();
    let chains: Vec<Vec<Mount>> =
        tmpfs.iter().map(|path| chain_at(&listed, at(path).as_bytes())).collect();
    let (requests_read, requests_write) = pipe();
    let autofs = [("a/b", "indirect"), ("x", "direct"), ("s", "direct")];
    for (path, kind) in autofs {
        match mount_autofs(&at(path), &requests_write, group, kind) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(libc::ENODEV) => {
                let msg = "namespace role skipped: this kernel has no autofs\n";
                unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
                return;
            }
            Err(err) => panic!("autofs on {}: {}", path, err),
        }
    }
    drop(requests_write);
    let (_, region, notify) = spawn_daemon(&dir, &[], &[]);
    to_resolver.send((chains, fsid_at(&base))).unwrap();
    let asked = requests(&requests_read, Duration::from_secs(2));
    let served = ready(&notify, Duration::from_millis(100));
    drop(requests_read);
    let stuck = release(&autofs.map(|(path, _)| at(path)));
    let resolved = from_resolver.recv_timeout(Duration::from_secs(10));
    let mut wrong = Vec::new();
    if !asked.is_empty() {
        wrong.push(format!("autofs got requests for {:?}", asked));
    }
    if !stuck.is_empty() {
        wrong.push(format!("lookups in {:?} still wait", stuck));
    }
    if !served {
        wrong.push("tnlockd sent no READY=1 within 2 s".to_string());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("; "));
    assert!(ctl(&region, &["stats"]).0, "tnlockd does not answer");
    let (walks, probed, base_named) = resolved.expect("the resolver still waits").unwrap();
    assert_eq!(walks, [Err(Unreached); 3], "a walk reached a hidden tmpfs");
    for path in tmpfs {
        assert!(!probed.contains(&at(path).into_bytes()), "{} was probed", path);
    }
    assert_eq!(base_named, Some((b"tnl-autofs-base".to_vec(), Some(base.clone().into_bytes()))));
    let msg = "namespace role ok\n";
    unsafe { libc::write(1, msg.as_ptr() as *const libc::c_void, msg.len()) };
}

/// Runs this binary's test `role` as root under `unshare -m`, so its
/// mounts change nothing outside.
fn run_in_namespace(role: &str) {
    if !root() {
        skipped("mounting needs root");
        return;
    }
    let output = Command::new("unshare")
        .args(["-m", "--propagation", "private"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", role, "--include-ignored", "--test-threads=1", "--nocapture"])
        .env("TNL_DS_NS", "1")
        .output()
        .expect("unshare");
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if let Some((_, why)) = out.split_once("namespace role skipped: ") {
        skipped(why.lines().next().unwrap_or_default());
        return;
    }
    assert!(output.status.success() && out.contains("namespace role ok"), "{}", out);
}

#[test]
fn names_in_a_private_mount_namespace() {
    run_in_namespace("in_namespace");
}

#[test]
fn mount_events_name_mounts_by_their_ids() {
    run_in_namespace("events_in_namespace");
}

#[test]
fn a_tnlockd_refused_mount_events_polls_the_table() {
    run_in_namespace("refused_events_in_namespace");
}

#[test]
fn no_probe_waits_on_an_autofs_that_no_daemon_answers() {
    run_in_namespace("autofs_in_namespace");
}
