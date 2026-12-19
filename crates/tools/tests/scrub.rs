// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests of tnlockd's scrub end to end, with the pacing that TNL_TEST_SCRUB
//! asks for: the first pass at once, a pass every second, and a lock stuck
//! after a second. The test damages a region file that tnlockd keeps, and
//! reads tnlockd's log and `tnlockctl scrub`.

use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::fixed::{fixed_copy_at, read_block, BlockCopy, Fixed};
use tnl_core::layout::Header;
use tnl_tools::api::Ctx;
use tnl_tools::json::{self, Value};

const TNLOCKD: &str = env!("CARGO_BIN_EXE_tnlockd");
const TNLOCKCTL: &str = env!("CARGO_BIN_EXE_tnlockctl");

/// Says that the running test skipped some of its checks, and why, on
/// stderr itself, which the harness does not hide.
/// With TNL_TEST_SKIP_FAILS set, as in the checks on GitHub, the skip fails the test.
fn skipped(why: &str) {
    let thread = std::thread::current();
    let notice = format!("\n{}: skipped: {}\n", thread.name().unwrap_or("a test"), why);
    let skips_fail = std::env::var_os("TNL_TEST_SKIP_FAILS").is_some();
    assert!(!skips_fail, "{}, and TNL_TEST_SKIP_FAILS makes a skip fail", notice.trim());
    let _ = std::io::stderr().write_all(notice.as_bytes());
}

/// A test's directory, its tnlockd and that daemon's log. The daemon is
/// killed and the directory removed at the end, even after a failure.
struct Setup {
    dir: String,
    region: String,
    notify: UnixDatagram,
    daemon: Option<Child>,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let dir = format!("/dev/shm/tnl-scrub-{}-{}", name, std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let notify = UnixDatagram::bind(format!("{}/notify", dir)).unwrap();
        Setup { region: format!("{}/run/r", dir), dir, notify, daemon: None }
    }

    fn log_path(&self) -> String {
        format!("{}/tnlockd.log", self.dir)
    }

    /// Starts tnlockd with test pacing and `args`, and waits for READY=1.
    /// Its log goes on after the last one's.
    fn start(&mut self, args: &[&str]) {
        let log =
            std::fs::OpenOptions::new().create(true).append(true).open(self.log_path()).unwrap();
        let child = Command::new(TNLOCKD)
            .args(["--region", &self.region, "--max-files", "4096", "--max-procs", "64"])
            .arg("--no-watch")
            .args(args)
            .env("NOTIFY_SOCKET", format!("{}/notify", self.dir))
            .env("TNL_TEST_SCRUB", "1")
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        self.daemon = Some(child);
        let end = Instant::now() + Duration::from_secs(10);
        let mut buf = [0u8; 4096];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "no READY=1 from tnlockd: {}", self.log());
            self.notify.set_read_timeout(Some(left)).unwrap();
            if let Ok(len) = self.notify.recv(&mut buf) {
                if String::from_utf8_lossy(&buf[..len]).lines().any(|line| line == "READY=1") {
                    return;
                }
            }
        }
    }

    /// Stops tnlockd with SIGTERM, which leaves the region.
    fn stop(&mut self) {
        let mut child = self.daemon.take().unwrap();
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        assert!(child.wait().unwrap().success());
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.log_path()).unwrap_or_default()
    }

    /// tnlockctl with `args`, as JSON when `as_json`. It gives whether it
    /// succeeded, and its output.
    fn ctl(&self, args: &[&str], as_json: bool) -> (bool, String) {
        let mut command = Command::new(TNLOCKCTL);
        command.arg("--region").arg(&self.region);
        if as_json {
            command.arg("--json");
        }
        let output = command.args(args).output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        (output.status.success(), text)
    }

    /// The scrub's state from `tnlockctl scrub --json`.
    fn status(&self) -> Value {
        let (ok, text) = self.ctl(&["scrub"], true);
        assert!(ok, "{}", text);
        json::parse(text.trim()).unwrap_or_else(|err| panic!("{}: {}", err, text))
    }

    /// Waits up to 10 s for the scrub's state to pass `test`, and gives it.
    fn wait_for(&self, what: &str, test: impl Fn(&Value) -> bool) -> Value {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let status = self.status();
            if test(&status) {
                return status;
            }
            assert!(Instant::now() < end, "{}: {}\n{}", what, status, self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits for a pass to start and end after now, and gives the state
    /// then.
    fn next_pass(&self) -> Value {
        let passes = num(&self.status(), "passes");
        self.wait_for("two more passes", |status| num(status, "passes") >= passes + 2)
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn num(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(|found| found.as_u64()).unwrap_or(u64::MAX)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(|found| found.as_str()).unwrap_or("")
}

/// A check's count in counts by check, such as "last_pass".
fn count(value: &Value, counts: &str, check: &str) -> u64 {
    value
        .get(counts)
        .and_then(|counts| counts.get(check))
        .and_then(|found| found.as_u64())
        .unwrap_or(0)
}

/// The region file mapped writable, as a stray write would reach it. The
/// test process takes no lock on the file, so closing it drops none.
struct Mapped {
    base: *mut u8,
    len: usize,
}

impl Mapped {
    fn new(region: &str) -> Mapped {
        let file = std::fs::OpenOptions::new().read(true).write(true).open(region).unwrap();
        let len = file.metadata().unwrap().len() as usize;
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        Mapped { base: base as *mut u8, len }
    }

    fn word(&self, at: usize) -> &AtomicU64 {
        unsafe { &*(self.base.add(at) as *const AtomicU64) }
    }

    fn block(&self, copy: BlockCopy) -> (Fixed, bool) {
        let read = unsafe { read_block(self.base, self.len, copy) };
        (read.fixed, read.sound)
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.base as *mut libc::c_void, self.len) };
    }
}

#[test]
fn tnlockctl_scrub_shows_the_state_and_pauses_resumes_and_restarts_it() {
    let mut setup = Setup::new("control");
    setup.start(&[]);
    let status = setup.wait_for("a first pass", |status| num(status, "passes") >= 1);
    assert!(["running", "waiting"].contains(&text(&status, "state")), "{}", status);
    assert_eq!((num(&status, "open_count"), num(&status, "crash_skips")), (0, 0));
    let (ok, shown) = setup.ctl(&["scrub"], false);
    assert!(ok, "{}", shown);
    for line in ["scrub ", "passes ", "this pass ", "last pass ", "log ", "locks ", "refused "] {
        assert!(shown.contains(line), "no {:?} in\n{}", line, shown);
    }
    assert!(shown.contains("0 open findings"), "{}", shown);

    let (ok, paused) = setup.ctl(&["scrub", "pause"], true);
    assert!(ok, "{}", paused);
    let paused = json::parse(paused.trim()).unwrap();
    assert_eq!(text(&paused, "state"), "paused");
    std::thread::sleep(Duration::from_millis(2500));
    let still = setup.status();
    assert_eq!(text(&still, "state"), "paused");
    assert_eq!(num(&still, "passes"), num(&paused, "passes"), "a pass ran while paused");
    assert!(setup.log().contains("scrub pause by pid"), "{}", setup.log());

    // The pause is in the region, so a restarted tnlockd keeps it.
    setup.stop();
    setup.start(&[]);
    std::thread::sleep(Duration::from_millis(1500));
    let restarted = setup.status();
    assert_eq!(text(&restarted, "state"), "paused", "{}", restarted);
    assert_eq!(num(&restarted, "pass"), num(&paused, "pass"));

    let (ok, resumed) = setup.ctl(&["scrub", "resume"], false);
    assert!(ok && !resumed.contains("paused"), "{}", resumed);
    setup.wait_for("a pass after the resume", |status| {
        num(status, "passes") > num(&paused, "passes")
    });
    let before = setup.status();
    let (ok, again) = setup.ctl(&["scrub", "restart"], true);
    assert!(ok, "{}", again);
    let again = json::parse(again.trim()).unwrap();
    assert!(num(&again, "pass") > num(&before, "pass"), "{} after {}", again, before);
    let (ok, refused) = setup.ctl(&["scrub", "nonsense"], false);
    assert!(!ok && refused.contains("usage"), "{}", refused);
}

/// The cursor is in the region, so a tnlockd that restarts in the middle
/// of a pass goes on with that pass, not a new one.
#[test]
fn a_restarted_tnlockd_goes_on_with_the_pass_under_way() {
    let mut setup = Setup::new("resume");
    setup.start(&[]);
    setup.wait_for("a first pass", |status| num(status, "passes") >= 1);
    setup.ctl(&["scrub", "pause"], false);
    setup.stop();
    let (pass, passes) = {
        let ctx = Ctx::attach(&setup.region).unwrap();
        let (engine, _) = ctx.engine().unwrap();
        let block = engine.scrub();
        // A pass under way, stopped in its groups.
        engine.scrub_start(tnl_core::sys::wall_s());
        let at = tnl_core::scrub::cursor(tnl_core::scrub::Phase::Groups, 3);
        block.cursor.store(at, Relaxed);
        (block.pass.load(Relaxed), block.passes.load(Relaxed))
    };
    setup.start(&[]);
    let status = setup.status();
    assert_eq!((num(&status, "pass"), text(&status, "phase")), (pass, "groups"), "{}", status);
    assert_eq!(num(&status, "done"), 3);
    setup.ctl(&["scrub", "resume"], false);
    setup.wait_for("the pass's end", |status| num(status, "passes") > passes);
    // Another pass may follow at once, so the log names the one that ended.
    assert!(setup.log().contains(&format!("scrub: pass {} done", pass)), "{}", setup.log());
}

/// A tnlockd that dies in a step leaves its mark in the region. The next
/// one logs where, and passes that step over once.
#[test]
fn the_step_a_tnlockd_died_in_is_logged_and_passed_over_once() {
    let mut setup = Setup::new("crash");
    setup.start(&[]);
    setup.wait_for("a first pass", |status| num(status, "passes") >= 1);
    setup.ctl(&["scrub", "pause"], false);
    setup.stop();
    {
        let ctx = Ctx::attach(&setup.region).unwrap();
        let (engine, _) = ctx.engine().unwrap();
        engine.scrub_start(tnl_core::sys::wall_s());
        let at = tnl_core::scrub::cursor(tnl_core::scrub::Phase::Stripes, 5);
        engine.scrub().cursor.store(at, Relaxed);
        engine.scrub().running.store(at + 1, Relaxed);
    }
    setup.start(&[]);
    let status = setup.status();
    assert_eq!(num(&status, "crash_skips"), 1, "{}", status);
    assert_eq!((text(&status, "phase"), num(&status, "done")), ("stripes", 6));
    let log = setup.log();
    assert_eq!(log.matches("the last tnlockd died in step stripes 5").count(), 1, "{}", log);
    setup.stop();
    setup.start(&[]);
    assert_eq!(num(&setup.status(), "crash_skips"), 0);
    assert_eq!(setup.log().matches("the last tnlockd died").count(), 1);
}

/// A stripe's lock word, which a test set to its own process's identity,
/// and which goes back to 0 at the end, before the test's context ends.
/// Otherwise that end would wait for this process, which holds the word.
struct Held<'a>(&'a AtomicU32);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.store(0, Relaxed);
    }
}

/// One live holder that keeps a stripe past the limit is reported with its
/// pid, once.
#[test]
fn a_stripe_one_live_holder_keeps_is_reported_with_its_pid() {
    let mut setup = Setup::new("stuck");
    setup.start(&[]);
    let ctx = Ctx::attach(&setup.region).unwrap();
    let (engine, caller) = ctx.engine().unwrap();
    let mut req = OpenReq::smb2(Smb2Open {
        access: ACC_READ_DATA,
        share: TNL_READ | TNL_WRITE | TNL_DELETE,
        ..Smb2Open::default()
    });
    req.file = FileId { fsid: 3, ino: 33, ..FileId::default() };
    let mut res = OpenRes::default();
    assert_eq!(unsafe { tnl_tools::direct::tnl_open(ctx.raw(), &req, &mut res) }, TNL_OK);
    let stripe = engine.file_place(&req.file).1;
    let held = Held(&engine.stripe(stripe).lock.word);
    held.0.store(caller.identity, Relaxed);
    let wanted = format!("stuck_lock: stripe {} held by pid {} ", stripe, std::process::id());
    let end = Instant::now() + Duration::from_secs(10);
    while !setup.log().contains(&wanted) {
        assert!(Instant::now() < end, "no {:?} in\n{}", wanted, setup.log());
        std::thread::sleep(Duration::from_millis(50));
    }
    // Later steps and passes pass the stripe over, with no new line.
    let status = setup.next_pass();
    drop(held);
    assert!(num(&status, "stuck") >= 1, "{}", status);
    assert_eq!(setup.log().matches("stuck_lock:").count(), 1, "{}", setup.log());
}

/// tnlockd keeps the fixed block it verified at its attach, and each pass
/// writes back a copy in the region that differs from it (S10.9).
#[test]
fn the_fixed_block_is_written_back_from_tnlockds_copy() {
    let mut setup = Setup::new("fixed");
    setup.start(&[]);
    setup.wait_for("a first pass", |status| num(status, "passes") >= 1);
    let mapped = Mapped::new(&setup.region);
    let (kept, sound) = mapped.block(BlockCopy::Header);
    assert!(sound);
    let secret = std::mem::offset_of!(Header, secret);
    let end_secret = fixed_copy_at(mapped.len) + std::mem::offset_of!(Fixed, secret);

    mapped.word(secret).fetch_xor(1, Relaxed);
    setup.next_pass();
    assert_eq!(mapped.block(BlockCopy::Header), (kept, true));
    assert!(setup.log().contains("fixed_block header copy"), "{}", setup.log());

    mapped.word(end_secret).fetch_xor(1, Relaxed);
    setup.next_pass();
    assert_eq!(mapped.block(BlockCopy::End), (kept, true));
    assert!(setup.log().contains("fixed_block end copy"), "{}", setup.log());

    // With both copies damaged, a new attach is refused until the scrub
    // writes them back. tnlockctl on a socket where no daemon answers
    // attaches itself.
    setup.ctl(&["scrub", "pause"], false);
    mapped.word(secret).fetch_xor(1, Relaxed);
    mapped.word(end_secret).fetch_xor(1, Relaxed);
    let alone = ["--socket", "/nonexistent/tnlockd.sock", "status"];
    let (ok, refused) = setup.ctl(&alone, false);
    assert!(!ok && refused.contains("Structure needs cleaning"), "{}", refused);
    setup.ctl(&["scrub", "resume"], false);
    let status = setup.next_pass();
    assert_eq!(mapped.block(BlockCopy::Header), (kept, true));
    assert_eq!(mapped.block(BlockCopy::End), (kept, true));
    assert_eq!(num(&status, "repairs"), 4, "{}", status);
    let (ok, shown) = setup.ctl(&alone, false);
    assert!(ok, "{}", shown);
    assert_eq!(setup.log().matches("rewritten from tnlockd's copy").count(), 4, "{}", setup.log());
}

/// Each refusal that a call records in its context's ring is logged once
/// (S11.4).
#[test]
fn each_refusal_in_a_ring_is_logged_once() {
    let mut setup = Setup::new("rings");
    setup.start(&[]);
    let holder = Ctx::attach(&setup.region).unwrap();
    let (engine, _) = holder.engine().unwrap();
    let file = FileId { fsid: 3, ino: 44, ..FileId::default() };
    let open_of = |client: u64, lease_state: u32| {
        let mut req = OpenReq::smb2(Smb2Open {
            access: ACC_READ_DATA | ACC_WRITE_DATA,
            share: if lease_state == 0 { TNL_READ } else { 0 },
            oplock: 0xff,
            lease_state,
            key: Key { hi: client, lo: 1 },
            ..Smb2Open::default()
        });
        req.file = file;
        req.client = Key { hi: client, lo: 0 };
        req
    };
    let mut res = OpenRes::default();
    let req = open_of(1, CACHE_READ);
    assert_eq!(unsafe { tnl_tools::direct::tnl_open(holder.raw(), &req, &mut res) }, TNL_OK);
    // The open's grant word leaves the grant table, as in hardening.rs. A
    // second open steps over it and counts a refusal.
    let open = engine.my_open(&holder.engine().unwrap().1, res.handle);
    let grant = &engine.open_s(open).grant;
    let kept = grant.load(Relaxed);
    grant.store(u32::MAX - 1, Relaxed);
    let other = Ctx::attach(&setup.region).unwrap();
    let mut refused = OpenRes::default();
    let status = unsafe { tnl_tools::direct::tnl_open(other.raw(), &open_of(2, 0), &mut refused) };
    grant.store(kept, Relaxed);
    assert_eq!(status, TNL_SHARING_VIOLATION);
    let (mut seen, mut entries) = (Vec::new(), Vec::new());
    engine.refusals_all(&mut seen, &mut entries);
    assert!(!entries.is_empty(), "the open recorded no refusal");
    let wanted = entries.len();
    let end = Instant::now() + Duration::from_secs(10);
    while setup.log().matches("refusal in context").count() < wanted {
        assert!(Instant::now() < end, "{} entries, log:\n{}", wanted, setup.log());
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(2500));
    let log = setup.log();
    assert_eq!(log.matches("refusal in context").count(), wanted, "{}", log);
    assert!(log.contains("open_grant: an open's grant"), "{}", log);
    let status = setup.status();
    assert_eq!(num(&status, "refusals_logged"), wanted as u64, "{}", status);
    assert!(num(&status, "refused") >= wanted as u64, "{}", status);
}

/// 1000 damaged files give 1000 findings in a pass, which the counts show
/// exactly, while the log holds at most 10 lines for the check in a minute.
#[test]
fn a_thousand_damaged_files_log_ten_lines_and_count_exactly() {
    let mut setup = Setup::new("rate");
    setup.start(&[]);
    let ctx = Ctx::attach(&setup.region).unwrap();
    let (engine, _) = ctx.engine().unwrap();
    let mut req = OpenReq::smb2(Smb2Open {
        access: ACC_READ_DATA,
        share: TNL_READ | TNL_WRITE | TNL_DELETE,
        ..Smb2Open::default()
    });
    let path = b"/share/damaged";
    req.path = Datum::of(path);
    let mut files = Vec::new();
    for ino in 0..1000u64 {
        req.file = FileId { fsid: 5, ino, ..FileId::default() };
        let mut res = OpenRes::default();
        assert_eq!(unsafe { tnl_tools::direct::tnl_open(ctx.raw(), &req, &mut res) }, TNL_OK);
        files.push(tnl_core::opens::handle_parts(res.handle).1);
    }
    for &file in &files {
        let count = &engine.file(file).open_count;
        count.store(count.load(Relaxed) + 1, Relaxed);
    }
    let status = setup.wait_for("a pass with every damaged file", |status| {
        count(status, "last_pass", "count") == 1000
    });
    assert_eq!(num(&status, "open_count"), 1000, "{}", status);
    assert_eq!(count(&status, "since_start", "count"), 1000, "{}", status);
    let lines = setup.log().matches("scrub: count open_count").count();
    assert_eq!(lines, 10, "{}", setup.log());
    assert!(num(&status, "suppressed") >= 990, "{}", status);
    // The same findings in later passes are open already, and log nothing.
    setup.next_pass();
    assert_eq!(setup.log().matches("scrub: count open_count").count(), 10);
    let (ok, shown) = setup.ctl(&["scrub"], false);
    assert!(ok && shown.contains("1000 open findings"), "{}", shown);
    assert!(shown.contains("/share/damaged"), "{}", shown);
    for &file in &files {
        let count = &engine.file(file).open_count;
        count.store(count.load(Relaxed) - 1, Relaxed);
    }
    let healed = setup.next_pass();
    assert_eq!(num(&healed, "open_count"), 0, "{}", healed);
}

/// `[tnlock] scrub = no` in the config file turns the scrub off. A file
/// that its group or others may write is ignored with one warning, and
/// the scrub stays on.
#[test]
fn the_config_file_turns_the_scrub_off() {
    if unsafe { libc::geteuid() } != 0 {
        skipped("the config file must be root's");
        return;
    }
    let mut setup = Setup::new("config");
    let config = format!("{}/tnlock.conf", setup.dir);
    std::fs::write(&config, "[tnlock]\nscrub = no\n").unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
    setup.start(&["--config", &config]);
    std::thread::sleep(Duration::from_millis(1500));
    let status = setup.status();
    assert_eq!((text(&status, "state"), num(&status, "passes")), ("off", 0), "{}", status);
    assert!(setup.log().contains("scrub: off, as the config file says"), "{}", setup.log());
    let (ok, refused) = setup.ctl(&["scrub", "pause"], false);
    assert!(!ok && refused.contains("off in the config file"), "{}", refused);
    setup.stop();

    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o666)).unwrap();
    setup.start(&["--config", &config]);
    let status = setup.wait_for("a pass", |status| num(status, "passes") >= 1);
    assert_ne!(text(&status, "state"), "off");
    let warning = format!("tnlock: {} is ignored: its group or others may write it", config);
    assert_eq!(setup.log().matches(&warning).count(), 1, "{}", setup.log());
}
