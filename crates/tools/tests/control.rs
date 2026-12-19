// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests that tnlockd's control socket survives or refuses a client key of
//! 32 bytes but fewer characters, a revoke flag that is not a boolean, a
//! shutdown that names no region, a purge from a peer that is not root, a
//! client that sends and never reads, and the socket's own removal. An
//! argument that is not UTF-8 gets the tools' usage message.

mod common;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_tools::api::{self, Ctx};
use tnl_tools::json::{self, Value};
use tnl_tools::ops::{self, key_parse, key_str, Server};

const TNLOCKD: &str = env!("CARGO_BIN_EXE_tnlockd");
const TNLOCKCTL: &str = env!("CARGO_BIN_EXE_tnlockctl");

/// A private directory under /dev/shm, and the daemon in it.
struct Dir(String, Option<Child>);

impl Dir {
    fn new() -> Dir {
        let mut template = *b"/dev/shm/tnl-tools-XXXXXX\0";
        assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
        Dir(String::from_utf8_lossy(&template[..template.len() - 1]).into_owned(), None)
    }

    /// Starts tnlockd on a region file here and returns once it is ready.
    /// Its stderr goes to `log`.
    fn daemon(&mut self) -> String {
        let region = format!("{}/run/r", self.0);
        let notify_path = format!("{}/notify", self.0);
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        let log = std::fs::File::create(format!("{}/log", self.0)).unwrap();
        let child = Command::new(TNLOCKD)
            .args(["--region", &region, "--max-files", "1024", "--max-procs", "16", "--no-watch"])
            .env("NOTIFY_SOCKET", &notify_path)
            .stderr(log)
            .spawn()
            .unwrap();
        self.1 = Some(child);
        assert!(common::ready(&notify, Duration::from_secs(10)), "no READY=1");
        region
    }

    fn log(&self) -> String {
        std::fs::read_to_string(format!("{}/log", self.0)).unwrap_or_default()
    }

    /// The daemon's exit status within `timeout_ms`, if it ended.
    fn ended(&mut self, timeout_ms: u64) -> Option<std::process::ExitStatus> {
        let child = self.1.as_mut()?;
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(timeout_ms) {
            if let Some(status) = child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        if let Some(child) = self.1.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ask(region: &str, req: &str) -> Value {
    let mut stream = UnixStream::connect(tnl_tools::socket_of(region)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.write_all(format!("{}\n", req).as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    json::parse(line.trim()).unwrap_or_else(|e| panic!("{}: {:?}", e, line))
}

fn ok(value: &Value) -> bool {
    value.get("ok").and_then(|b| b.as_bool()) == Some(true)
}

#[test]
fn a_key_of_32_bytes_but_fewer_characters_is_refused() {
    let key = key_parse("0123456789abcdef0123456789abcdef").expect("32 hex digits");
    assert_eq!((key.hi, key.lo), (0x0123456789abcdef, 0x0123456789abcdef));
    assert!(key_parse("short").is_none());
    assert!(key_parse("0123456789abcdef0123456789abcdeg").is_none());
    // The first string is 15 bytes, a two-byte character and 15 more, so
    // it is 32 bytes with byte 16 inside the é.
    for text in [
        "aaaaaaaaaaaaaaa\u{e9}aaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaa\u{e9}aaaaaaaaaaaaaa",
        "\u{4e2d}aaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert_eq!(text.len(), 32);
        assert!(key_parse(text).is_none(), "{:?}", text);
    }
}

#[test]
fn such_a_key_does_not_end_tnlockd() {
    let mut dir = Dir::new();
    let region = dir.daemon();
    // The key is 32 bytes long, and its two-byte é spans byte 16, where
    // key_parse splits a key in two.
    let answer = ask(
        &region,
        concat!(
            r#"{"op":"purge_orphan","kind":"smb2","#,
            r#""client":"aaaaaaaaaaaaaaaéaaaaaaaaaaaaaaa","cookie":1}"#
        ),
    );
    assert!(!ok(&answer), "{:?}", answer);
    assert!(dir.ended(200).is_none(), "tnlockd ended: {}", dir.log());
    assert!(ok(&ask(&region, r#"{"op":"status"}"#)));
}

#[test]
fn a_revoke_flag_that_is_not_a_boolean_is_refused() {
    let dir = Dir::new();
    let region = format!("{}/r", dir.0);
    let cfg = Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files: 1024,
        max_procs: 8,
        ..Default::default()
    };
    assert_eq!(api::serve(&region, &cfg), 0);
    let ctx = Ctx::attach(&region).unwrap();
    let names = std::cell::RefCell::new(tnl_tools::datasets::Names::new());
    let server =
        Server { ctx: &ctx, region: Path::new(&region), daemon: None, memfd: None, names: &names };
    // This is what tnlockd calls once it has checked the peer.
    let go = |body: &str| {
        json::parse(&ops::revoke(&server, &json::parse(body).unwrap(), "pid 1 uid 0 unit -"))
            .unwrap()
    };
    for good in [
        r#"{"fsid":"0x7"}"#,
        r#"{"fsid":"0x7","grants":true}"#,
        r#"{"fsid":"0x7","orphans":true}"#,
        r#"{"fsid":"0x7","grants":true,"orphans":false}"#,
    ] {
        assert!(ok(&go(good)), "{} refused", good);
    }
    assert!(!ok(&go(r#"{"fsid":"0x7","grants":false}"#)), "a lone false asks for nothing");
    for bad in [
        r#"{"fsid":"0x7","grants":1}"#,
        r#"{"fsid":"0x7","grants":"true"}"#,
        r#"{"fsid":"0x7","orphans":0}"#,
        r#"{"fsid":"0x7","grants":null}"#,
    ] {
        let answer = go(bad);
        assert!(!ok(&answer), "{} taken as both: {:?}", bad, answer);
    }
}

#[test]
fn shutdown_names_its_region_and_is_logged() {
    let mut dir = Dir::new();
    let region = dir.daemon();
    // A shutdown that names no region is refused, and the daemon goes on.
    let answer = ask(&region, r#"{"op":"shutdown"}"#);
    assert!(!ok(&answer), "{:?}", answer);
    assert!(dir.ended(300).is_none(), "a bare shutdown ended tnlockd");
    let answer = ask(&region, r#"{"op":"shutdown","region":"/nowhere/r"}"#);
    assert!(!ok(&answer), "{:?}", answer);
    let output = Command::new(TNLOCKCTL).args(["--region", &region, "shutdown"]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(dir.ended(3000).and_then(|s| s.code()), Some(tnl_tools::EXIT_SHUTDOWN));
    let log = dir.log();
    let lines: Vec<&str> =
        log.lines().filter(|l| l.starts_with("tnlockd: shutdown by pid ")).collect();
    assert_eq!(lines.len(), 3, "{}", log);
    assert!(lines.iter().all(|l| l.contains(" uid ") && l.contains(" unit ")), "{}", log);
    assert!(
        lines[0].contains("refused")
            && lines[1].contains("refused")
            && lines[2].ends_with(&format!("{} ended", region)),
        "{}",
        log
    );
}

/// The resident memory of process `pid`, in KiB.
fn rss(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{}/status", pid)).unwrap();
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap()
}

#[test]
fn a_client_that_never_reads_is_held_back() {
    let mut dir = Dir::new();
    let region = dir.daemon();
    let pid = dir.1.as_ref().unwrap().id();
    let before = rss(pid);
    let mut stream = UnixStream::connect(tnl_tools::socket_of(&region)).unwrap();
    stream.set_write_timeout(Some(Duration::from_millis(100))).unwrap();
    // Send two seconds of requests whose answers are never read. tnlockd
    // must stop taking them once its answers pile up, rather than keep
    // them all.
    let req = b"{\"op\":\"stats\"}\n".repeat(4096);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        let _ = stream.write(&req);
    }
    let grew = rss(pid).saturating_sub(before);
    assert!(grew < 16 << 10, "tnlockd grew by {} KiB for one client that does not read", grew);
    // Another client is served meanwhile.
    let ask_start = Instant::now();
    assert!(ok(&ask(&region, r#"{"op":"status"}"#)));
    assert!(ask_start.elapsed() < Duration::from_secs(2));
    // The first client gets its answers once it reads.
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut first = [0u8; 4096];
    assert!(stream.read(&mut first).unwrap() > 0);
    assert!(dir.ended(100).is_none());
}

#[test]
fn a_removed_control_socket_ends_tnlockd() {
    let mut dir = Dir::new();
    let region = dir.daemon();
    std::fs::remove_file(tnl_tools::socket_of(&region)).unwrap();
    // tnlockd exits with an error, so its unit restarts it and it binds the
    // socket again.
    assert_eq!(dir.ended(3000).and_then(|s| s.code()), Some(1), "{}", dir.log());
    assert!(dir.log().contains("was removed"), "{}", dir.log());
}

/// Runs `program` with `args`, and kills it if it has not ended within
/// 10 s.
fn run_briefly(program: &str, args: &[&std::ffi::OsStr]) -> std::process::Output {
    let mut child = Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

/// An argument that is not UTF-8 gets the usage message and status 1, not
/// an abort. A path's value is taken as it is. Each run names a region in
/// a private directory first, so that a parse that went on would not
/// touch the system's region.
#[test]
fn an_argument_that_is_not_utf8_gets_the_usage() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let dir = Dir::new();
    let region = format!("{}/run/r", dir.0);
    let at = ["--region", &region].map(OsStr::new);
    let (bad, worse) = (OsStr::from_bytes(b"\xff"), OsStr::from_bytes(b"\xfe\xff"));
    for (program, args) in [
        (TNLOCKCTL, vec![at[0], at[1], bad]),
        (TNLOCKCTL, vec![at[0], at[1], OsStr::new("status"), bad]),
        (TNLOCKD, vec![at[0], at[1], bad]),
        (TNLOCKD, vec![at[0], at[1], OsStr::new("--tag"), worse]),
        (TNLOCKD, vec![at[0], at[1], OsStr::new("--allow-unit"), bad]),
    ] {
        let output = run_briefly(program, &args);
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{} {:?}: {}", program, args, said);
        assert!(said.contains("usage: "), "{} {:?}: {}", program, args, said);
    }
    let socket = format!("{}/", dir.0).into_bytes().into_iter().chain(*b"\xff.sock").collect();
    let socket = std::ffi::OsString::from_vec(socket);
    let output = run_briefly(
        TNLOCKCTL,
        &[at[0], at[1], OsStr::new("--socket"), &socket, OsStr::new("status")],
    );
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{}", said);
    assert!(said.contains("no daemon on ") && !said.contains("usage"), "{}", said);
}

/// Says on stderr, which the harness does not hide, that the running test
/// skipped some of its checks, and why.
/// With TNL_TEST_SKIP_FAILS set, as in the checks on GitHub, the skip fails the test.
fn skipped(why: &str) {
    let thread = std::thread::current();
    let notice = format!("\n{}: skipped: {}\n", thread.name().unwrap_or("a test"), why);
    let skips_fail = std::env::var_os("TNL_TEST_SKIP_FAILS").is_some();
    assert!(!skips_fail, "{}, and TNL_TEST_SKIP_FAILS makes a skip fail", notice.trim());
    let _ = std::io::stderr().write_all(notice.as_bytes());
}

/// A purge ends an orphan and applies its delete on close (SPEC S6.3). So
/// tnlockd checks the peer again, and logs each purge with the peer,
/// refused or done.
#[test]
fn purge_orphan_is_roots_and_each_one_is_logged() {
    let mut dir = Dir::new();
    let region = dir.daemon();
    // A durable open whose lease holds handle caching becomes an orphan
    // when its process detaches (S6.2).
    {
        let ctx = Ctx::attach(&region).unwrap();
        let mut req = OpenReq::smb2(Smb2Open {
            access: ACC_READ_DATA,
            share: TNL_READ | TNL_WRITE | TNL_DELETE,
            // RequestedOplockLevel SMB2_OPLOCK_LEVEL_LEASE (MS-SMB2 2.2.13).
            oplock: 0xff,
            lease_state: CACHE_READ | CACHE_HANDLE,
            key: Key { hi: 5, lo: 1 },
            ..Smb2Open::default()
        });
        req.file = FileId { fsid: 7, ino: 1, ..FileId::default() };
        req.client = Key { hi: 5, lo: 0 };
        req.cookie = 9;
        req.flags = OPEN_DURABLE;
        req.durable_ms = 60_000;
        let mut res = OpenRes::default();
        assert_eq!(unsafe { tnl_tools::direct::tnl_open(ctx.raw(), &req, &mut res) }, TNL_OK);
    }
    let client = key_str(&Key { hi: 5, lo: 0 });
    let purge = ["--region", &region, "purge-orphan", "smb2", &client, "9"];
    let root = unsafe { libc::geteuid() } == 0;
    if root {
        // With CAP_DAC_OVERRIDE, a user that is not root reaches the socket,
        // which is root's alone. tnlockd's own check must refuse it.
        let output = Command::new("setpriv")
            .args(["--reuid=65534", "--regid=65534", "--clear-groups"])
            .args(["--inh-caps=+dac_override", "--ambient-caps=+dac_override", TNLOCKCTL])
            .args(purge)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && said.contains("purge_orphan is root's"), "{}", said);
    } else {
        skipped("a peer that is not root needs root to make");
    }
    let output = Command::new(TNLOCKCTL).args(purge).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let log = dir.log();
    let lines: Vec<&str> =
        log.lines().filter(|l| l.starts_with("tnlockd: purge_orphan by pid ")).collect();
    let done = format!(" uid {} ", unsafe { libc::geteuid() });
    let purged = format!(": kind smb2 client {} cookie 9: purged", client);
    let refused = |line: &str| line.contains(" uid 65534 ") && line.ends_with(" refused: not root");
    let allowed = |line: &str| line.contains(&done) && line.ends_with(&purged);
    match lines.as_slice() {
        [first, second] if root => assert!(refused(first) && allowed(second), "{}", log),
        [only] if !root => assert!(allowed(only), "{}", log),
        _ => panic!("{}", log),
    }
}
