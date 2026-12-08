// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests that the paths of a region and of tnlockd's sockets are bytes,
//! which need not be UTF-8. A region whose directory and name hold such
//! bytes works through tnl_serve, tnl_attach and tnl_shutdown, through
//! tnlockd keeping it as a file or handing it out as a memfd, and through
//! tnlockctl with a daemon or without one. The checks of S10.5 still run on
//! such a path.

mod common;
use std::ffi::{c_void, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_tools::direct;
use tnl_tools::json::{self, Value};
use tnl_tools::EXIT_SHUTDOWN;

const TNLOCKD: &str = env!("CARGO_BIN_EXE_tnlockd");
const TNLOCKCTL: &str = env!("CARGO_BIN_EXE_tnlockctl");

/// A private directory under /dev/shm and the daemons started in it, which
/// go at the end, after a failed test too.
struct Dir(PathBuf, Vec<Child>);

impl Dir {
    fn new() -> Dir {
        let mut template = *b"/dev/shm/tnl-paths-XXXXXX\0";
        assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
        Dir(PathBuf::from(OsStr::from_bytes(&template[..template.len() - 1])), Vec::new())
    }

    /// The path of `tail` in the directory, from bytes.
    fn at(&self, tail: &[u8]) -> PathBuf {
        self.0.join(OsStr::from_bytes(tail))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        for child in self.1.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn c_path(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

fn cfg() -> Config {
    Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files: 1024,
        max_procs: 16,
        ..Default::default()
    }
}

/// Attaches the region at `path` through the C calls, makes an open and
/// closes it, and detaches. It returns the first call's result that is not
/// 0.
fn attach_and_open(path: &Path) -> i32 {
    let path = c_path(path);
    let mut ctx: *mut c_void = std::ptr::null_mut();
    let status = unsafe { direct::tnl_attach(path.as_ptr(), &mut ctx) };
    if status != 0 {
        return status;
    }
    let mut req = OpenReq::smb2(Smb2Open {
        access: ACC_READ_DATA,
        share: TNL_READ | TNL_WRITE | TNL_DELETE,
        ..Smb2Open::default()
    });
    req.file = FileId { fsid: 7, ino: 1, ..FileId::default() };
    let mut res = OpenRes::default();
    let mut status = unsafe { direct::tnl_open(ctx, &req, &mut res) };
    if status == TNL_OK {
        status = unsafe { direct::tnl_close(ctx, res.handle, std::ptr::null_mut()) };
    }
    unsafe { direct::tnl_detach(ctx) };
    status
}

/// Runs tnlockctl on `region`, with `socket` if given, and `args`.
fn ctl(region: &Path, socket: Option<&Path>, args: &[&str]) -> Output {
    let mut command = Command::new(TNLOCKCTL);
    command.arg("--region").arg(region);
    if let Some(socket) = socket {
        command.arg("--socket").arg(socket);
    }
    command.arg("--json").args(args).output().unwrap()
}

fn answer(output: &Output) -> Value {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    json::parse(String::from_utf8_lossy(&output.stdout).trim()).unwrap()
}

/// The path that an answer gives under `name`, which is in hex under
/// `name` + "_hex" for a path that is not UTF-8.
fn path_in(value: &Value, name: &str) -> Option<Vec<u8>> {
    let digits = value.get(&format!("{}_hex", name))?.as_str()?;
    json::unhex(digits)
}

/// Starts tnlockd with `args` and waits for its READY=1.
fn start_daemon(dir: &mut Dir, args: &[&OsStr]) {
    let notify_path = dir.at(b"notify");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let log = std::fs::File::create(dir.at(b"log")).unwrap();
    let child = Command::new(TNLOCKD)
        .args(args)
        .args(["--max-files", "1024", "--max-procs", "16", "--no-watch"])
        .env("NOTIFY_SOCKET", &notify_path)
        .stderr(log)
        .spawn()
        .unwrap();
    dir.1.push(child);
    assert!(
        common::ready(&notify, Duration::from_secs(10)),
        "no READY=1: {}",
        std::fs::read_to_string(dir.at(b"log")).unwrap_or_default()
    );
}

/// The exit status of the last daemon started, within `timeout_ms`.
fn exit_code(dir: &mut Dir, timeout_ms: u64) -> Option<i32> {
    let child = dir.1.last_mut()?;
    let end = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < end {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

#[test]
fn a_region_at_a_path_that_is_not_utf8_serves_and_attaches() {
    let dir = Dir::new();
    // tnl_serve makes the directory, whose name holds a byte that is not
    // UTF-8 too.
    let region = dir.at(b"run\xfe/r\xff");
    let path = c_path(&region);
    assert_eq!(unsafe { direct::tnl_serve(path.as_ptr(), &cfg()) }, 0);
    assert!(std::fs::symlink_metadata(&region).is_ok(), "no region file");
    assert_eq!(attach_and_open(&region), TNL_OK);
    // S10.5 refuses that directory once others may reach it.
    let run = dir.at(b"run\xfe");
    std::fs::set_permissions(&run, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert_eq!(attach_and_open(&region), -libc::EPERM);
    std::fs::set_permissions(&run, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    assert_eq!(unsafe { direct::tnl_shutdown(path.as_ptr()) }, 0);
    assert!(std::fs::symlink_metadata(&region).is_err(), "the region stays");
}

#[test]
fn tnlockd_and_tnlockctl_keep_a_region_file_at_a_path_that_is_not_utf8() {
    let mut dir = Dir::new();
    let region = dir.at(b"run\xfe/r\xff");
    // The JSON socket goes beside the region, in its directory.
    start_daemon(&mut dir, &[OsStr::new("--region"), region.as_os_str()]);
    assert!(std::fs::symlink_metadata(dir.at(b"run\xfe/tnlockd.sock")).is_ok());
    assert_eq!(attach_and_open(&region), TNL_OK);
    let status = answer(&ctl(&region, None, &["status"]));
    assert_eq!(status.get("mode").and_then(|mode| mode.as_str()), Some("file"));
    assert_eq!(path_in(&status, "region").as_deref(), Some(region.as_os_str().as_bytes()));
    assert!(status.get("daemon").and_then(|pid| pid.as_u64()).is_some(), "{}", status);
    // The daemon takes a shutdown that names the region in hex.
    let removed = answer(&ctl(&region, None, &["shutdown"]));
    assert_eq!(path_in(&removed, "removed").as_deref(), Some(region.as_os_str().as_bytes()));
    assert_eq!(exit_code(&mut dir, 5000), Some(EXIT_SHUTDOWN));
    assert!(std::fs::symlink_metadata(&region).is_err(), "the region stays");

    // With no daemon, tnlockctl reads and removes the region itself.
    let path = c_path(&region);
    assert_eq!(unsafe { direct::tnl_serve(path.as_ptr(), &cfg()) }, 0);
    let status = answer(&ctl(&region, None, &["status"]));
    assert_eq!(status.get("daemon"), Some(&Value::Null));
    assert_eq!(path_in(&status, "region").as_deref(), Some(region.as_os_str().as_bytes()));
    answer(&ctl(&region, None, &["shutdown"]));
    assert!(std::fs::symlink_metadata(&region).is_err(), "the region stays");
}

/// tnlockctl shutdown with no daemon counts the processes that map a file
/// it cannot attach, here a region of another format version. It finds
/// them by the path's bytes in /proc/<pid>/maps.
#[test]
fn tnlockctl_counts_the_mappers_of_a_region_at_a_path_that_is_not_utf8() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = Dir::new();
    std::fs::DirBuilder::new().mode(0o700).create(dir.at(b"run\xfe")).unwrap();
    let region = dir.at(b"run\xfe/r\xff");
    let mut header = vec![0u8; 4096];
    header[..8].copy_from_slice(&tnl_core::layout::MAGIC.to_ne_bytes());
    let at = std::mem::offset_of!(tnl_core::layout::Header, version);
    header[at..at + 4].copy_from_slice(&tnl_core::layout::FORMAT.wrapping_add(1).to_ne_bytes());
    let mut options = std::fs::OpenOptions::new();
    let file = options.read(true).write(true).create_new(true).mode(0o600).open(&region).unwrap();
    std::io::Write::write_all(&mut &file, &header).unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
    let mapping =
        unsafe { libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_SHARED, fd, 0) };
    assert_ne!(mapping, libc::MAP_FAILED);
    let output = ctl(&region, None, &["shutdown"]);
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && said.contains(&std::process::id().to_string()), "{}", said);
    assert!(std::fs::symlink_metadata(&region).is_ok(), "the region went");
    unsafe { libc::munmap(mapping, 4096) };
    answer(&ctl(&region, None, &["shutdown"]));
    assert!(std::fs::symlink_metadata(&region).is_err(), "the region stays");
}

#[test]
fn tnlockd_hands_out_a_memfd_on_a_socket_that_is_not_utf8() {
    let mut dir = Dir::new();
    let handout = dir.at(b"run\xfe/h\xff");
    let socket = dir.at(b"run\xfe/c\xff.sock");
    start_daemon(
        &mut dir,
        &[OsStr::new("--memfd"), handout.as_os_str(), OsStr::new("--socket"), socket.as_os_str()],
    );
    assert_eq!(attach_and_open(&handout), TNL_OK);
    let status = answer(&ctl(&handout, Some(&socket), &["status"]));
    assert_eq!(status.get("mode").and_then(|mode| mode.as_str()), Some("memfd"));
    assert_eq!(path_in(&status, "region").as_deref(), Some(handout.as_os_str().as_bytes()));
    answer(&ctl(&handout, Some(&socket), &["shutdown"]));
    assert_eq!(exit_code(&mut dir, 5000), Some(EXIT_SHUTDOWN));
    assert!(std::fs::symlink_metadata(&handout).is_err(), "the handout socket stays");
}
