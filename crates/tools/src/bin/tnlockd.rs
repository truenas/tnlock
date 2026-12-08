// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnlockd keeps a tnlock region (docs/ARCHITECTURE.DAEMON.md). By default
//! the region is a memfd that it makes once, keeps in the service manager's
//! store and hands out on a socket (S10.6). With --region it is a file. It
//! runs tnl_maintain at least every 250 ms. It answers JSON requests, one
//! per line, on a unix socket beside the region's path. A walk for counts
//! by dataset runs in slices between the other work. It watches the mount
//! table and revokes a dataset's state when its last mount goes (watch.rs).
//! When it has nothing else to do, it scrubs the region (scrub.rs). On
//! SIGTERM, SIGINT or SIGHUP it detaches and exits. The region stays.

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use tnl_core::abi::{Config, OWNER_TAG_MAX};
use tnl_core::{handout, sys};
use tnl_tools::api::{self, strerror, Ctx};
use tnl_tools::datasets::{MountEvents, Names, Tally};
use tnl_tools::handouts::{self, Giver};
use tnl_tools::json::{self, Obj, Value};
use tnl_tools::memfd::{self, Origin};
use tnl_tools::ops::{self, Server};
use tnl_tools::scrub::{Pacing, Scrub};
use tnl_tools::settings::{self, CONFIG_PATH};
use tnl_tools::watch::Watch;
use tnl_tools::{die, maps, sd, DEFAULT_REGION, EXIT_SHUTDOWN};

const USAGE: &str = "usage: tnlockd [--memfd PATH | --region PATH] \
     [--socket PATH] [--allow-unit UNIT]... [--max-files N] [--max-procs N] \
     [--break-timeout MS] [--file-locks N] [--file-streams N] \
     [--tag TAG] [--no-watch] [--config PATH]";
/// The setting in [tnlock] of the config file that turns the scrub off.
const SCRUB: &str = "scrub";
/// Requests are short. A client that sends more without a newline is dropped.
const LINE_MAX: usize = 1 << 20;
/// The most bytes of a client's requests that one read takes.
const READ_CHUNK: usize = 16384;
/// Once this many bytes of a client's answers are unread, its next
/// requests wait until it reads.
const OUT_MAX: usize = 1 << 20;
/// The longest wait between two tnl_maintain calls.
const MAINTAIN_MS: i32 = 250;
/// The shortest wait between two tnl_maintain calls, so a deadline that stays
/// due does not spin.
const MAINTAIN_MIN_MS: i32 = 10;
/// How long tnlockd waits at a time for old processes to end.
const PIDS_WAIT_MS: i32 = 1000;
/// How long the service manager waits for tnlockd's next message while tnlockd
/// waits for old processes, in microseconds (EXTEND_TIMEOUT_USEC in
/// sd_notify(3)).
const START_EXTEND_USEC: u64 = 5_000_000;
/// The most control connections at once.
const CLIENTS_MAX: usize = 256;
/// How long tnlockd may take to send the answer to a shutdown before it exits.
const LAST_ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

struct Client {
    stream: UnixStream,
    input: Vec<u8>,
    output: Vec<u8>,
    eof: bool,
    /// The client shut the region down, so tnlockd answers it and then
    /// exits.
    stop: bool,
    /// The client's walk for datasets while it is under way. Its later
    /// requests wait for it.
    job: Option<Tally>,
}

/// How tnlockd keeps the region at the path servers attach to.
enum Kept {
    /// A region file there, by (dev, ino).
    File((u64, u64)),
    /// A memfd, handed out on the socket there. It keeps the socket's
    /// directory, the socket file's (dev, ino) and the region's id.
    Memfd { dir: sys::RegionDir, sock: (u64, u64), id: u64 },
}

fn arg_u32(value: Option<String>, what: &str) -> u32 {
    value
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die(&format!("{} needs a number\n{}", what, USAGE)))
}

/// Sends a message to the service manager, if one asked for them.
fn notify(message: &str, fd: Option<i32>) {
    if let Err(err) = sd::notify(message, fd) {
        eprintln!("tnlockd: {}", err);
    }
}

/// SIGTERM, SIGINT and SIGHUP as a descriptor to poll.
fn signal_fd() -> RawFd {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for blocked in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, blocked);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 {
            die(&format!("signalfd: {}", std::io::Error::last_os_error()));
        }
        fd
    }
}

/// Waits one second for the processes `pids`, and logs them when they
/// change. Meanwhile it sets the unit's status and extends its start
/// timeout. It returns false if a signal came.
fn wait_for(signals: RawFd, seen: &mut Vec<i32>, pids: &[i32], what: &str) -> bool {
    if pids != seen.as_slice() {
        eprintln!("tnlockd: pids {:?} {}; no new region until they end", pids, what);
        *seen = pids.to_vec();
    }
    notify(
        &format!(
            "STATUS=waiting for pids {:?}, which {}\nEXTEND_TIMEOUT_USEC={}",
            pids, what, START_EXTEND_USEC
        ),
        None,
    );
    let mut poll_entry = libc::pollfd { fd: signals, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut poll_entry, 1, PIDS_WAIT_MS) <= 0 }
}

/// Runs before a region file is made where none is. Processes that still
/// map one removed from that path would never meet the processes that
/// attach to a new one, so tnlockd waits until they have ended. It returns
/// false if a signal ended the wait.
fn wait_removed(region: &Path, signals: RawFd) -> bool {
    let mut seen = Vec::new();
    loop {
        // No directory means no region was there to remove.
        let Some((path, dev)) = maps::region_file(region) else {
            return true;
        };
        let pids = maps::mappers(&path, dev, true);
        let shown = String::from_utf8_lossy(&path);
        if std::fs::symlink_metadata(region).is_ok() {
            if !pids.is_empty() {
                eprintln!(
                    "tnlockd: warning: pids {:?} map a removed region {}, \
                     apart from the one there now",
                    pids, shown
                );
            }
            return true;
        }
        if pids.is_empty() {
            return true;
        }
        if !wait_for(signals, &mut seen, &pids, &format!("still map the removed region {}", shown))
        {
            return false;
        }
    }
}

/// A region file at `region`, made if missing (tnl_serve), and the
/// daemon's context on it.
fn start_file(region: &Path, cfg: &Config, signals: RawFd) -> (Ctx, Kept) {
    if !wait_removed(region, signals) {
        eprintln!("tnlockd: signal; no region made");
        std::process::exit(0);
    }
    let status = api::serve(region, cfg);
    if status != 0 {
        die(&format!("tnl_serve {}: {}", region.display(), strerror(status)));
    }
    let ctx = Ctx::attach(region)
        .unwrap_or_else(|e| die(&format!("tnl_attach {}: {}", region.display(), strerror(e))));
    let ino = std::fs::metadata(region)
        .map(|m| (m.dev(), m.ino()))
        .unwrap_or_else(|e| die(&format!("{}: {}", region.display(), e)));
    (ctx, Kept::File(ino))
}

/// The memfd region (memfd::obtain) and the daemon's context on it. The
/// region is kept in the service manager's store, and handed out on a
/// socket at `path` to the processes `units` allows.
fn start_memfd(
    path: &Path,
    cfg: &Config,
    passed: Vec<(i32, String)>,
    units: Vec<String>,
    signals: RawFd,
) -> (Ctx, Kept) {
    // The socket's directory, made if missing and checked as S10.5 says.
    let dir = sys::region_dir_make(path)
        .unwrap_or_else(|err| die(&format!("{}: {}", path.display(), strerror(err))));
    let name = memfd::name_for(dir.fd, &dir.base).unwrap_or_else(|err| die(&err));
    let mut seen = Vec::new();
    let got = memfd::obtain(cfg, &name, passed, &mut |pids, why| {
        wait_for(signals, &mut seen, pids, &format!("hold a region tnlockd cannot take ({})", why))
    });
    let (fd, region, from) = match got {
        Ok(Some(obtained)) => obtained,
        Ok(None) => {
            eprintln!("tnlockd: signal; no region made");
            std::process::exit(0);
        }
        Err(err) => die(&err),
    };
    match from {
        Origin::Store => {
            eprintln!("tnlockd: region {:016x} from the service manager's store", region.id)
        }
        Origin::Taken(pid) => {
            eprintln!("tnlockd: region {:016x} taken from pid {}", region.id, pid)
        }
        Origin::Made => eprintln!("tnlockd: region {:016x} made", region.id),
    }
    let others: Vec<i32> =
        memfd::holders(&name).iter().filter(|h| h.key != region.key).map(|h| h.pid).collect();
    if !others.is_empty() {
        eprintln!(
            "tnlockd: warning: pids {:?} hold another region, apart from the one served",
            others
        );
    }
    // The store keeps it across a restart of tnlockd.
    if from != Origin::Store {
        notify(&format!("FDSTORE=1\nFDNAME={}", sd::FDNAME), Some(fd));
    }
    let read_only_fd = memfd::read_only(fd).unwrap_or_else(|err| die(&err));
    let listener = handout::listen_at(dir.fd, &dir.base).unwrap_or_else(|err| {
        die(&format!("the handout socket {}: {}", path.display(), strerror(err)))
    });
    let sock = std::fs::symlink_metadata(path)
        .map(|m| (m.dev(), m.ino()))
        .unwrap_or_else(|err| die(&format!("{}: {}", path.display(), err)));
    let ctx = Ctx::attach_fd(fd, region.id).unwrap_or_else(|err| {
        die(&format!("attach to region {:016x}: {}", region.id, strerror(err)))
    });
    handouts::spawn(
        listener,
        Giver { read_write: fd, read_only: read_only_fd, id: region.id, size: region.size, units },
    );
    (ctx, Kept::Memfd { dir, sock, id: region.id })
}

/// Dies unless this is the only tnlockd of `path`. Two at once would each
/// keep a region. It holds a lock on `<path>.lock`, beside the region,
/// until exit. That lock is a flock, not a record lock like the region's.
/// It also dies if a daemon answers on the JSON socket.
fn alone(path: &Path, socket: &Path) {
    let dir = sys::region_dir_make(path)
        .unwrap_or_else(|e| die(&format!("{}: {}", path.display(), strerror(e))));
    let lock = std::ffi::CString::new([dir.base.to_bytes(), b".lock"].concat()).unwrap();
    let fd = unsafe {
        libc::openat(
            dir.fd,
            lock.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        die(&format!("{}.lock: {}", path.display(), std::io::Error::last_os_error()));
    }
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        die(&format!("another tnlockd keeps {}", path.display()));
    }
    unsafe { libc::close(dir.fd) };
    if UnixStream::connect(socket).is_ok() {
        die(&format!("another daemon answers on {}", socket.display()));
    }
}

/// The JSON socket. Like the handout socket, it is mode 0600 from the start
/// and made through a descriptor of its directory, so the name is looked
/// up once and the directory is one S10.5 admits. A stale socket file is
/// removed first. Any other file at the name is refused. The listener is
/// non-blocking, which the accept loop in main() relies on.
fn listen(path: &Path) -> UnixListener {
    let dir = sys::region_dir(path).unwrap_or_else(|err| {
        die(&format!("{}: the directory it goes in: {}", path.display(), strerror(err)))
    });
    let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK;
    let socket = handout::listen_kind_at(dir.fd, &dir.base, kind);
    unsafe { libc::close(dir.fd) };
    match socket {
        Ok(socket) => unsafe { UnixListener::from_raw_fd(socket) },
        Err(err) if err == -libc::EEXIST => {
            die(&format!("{} exists and is no socket", path.display()))
        }
        Err(err) => die(&format!("bind {}: {}", path.display(), strerror(err))),
    }
}

/// Whether `first` and `second` are the same file if both exist, or else
/// whether they are the same name.
fn same_file(first: &Path, second: &Path) -> bool {
    match (std::fs::metadata(first), std::fs::metadata(second)) {
        (Ok(first_file), Ok(second_file)) => {
            (first_file.dev(), first_file.ino()) == (second_file.dev(), second_file.ino())
        }
        _ => first.as_os_str() == second.as_os_str(),
    }
}

/// Answers {"op":"shutdown","region":R,"force":B} from tnlockctl shutdown.
/// Unless forced, it is refused while processes other than this one are
/// attached. A region file is removed (S10.2). A memfd leaves the service
/// manager's store, and its handout socket is removed. Processes that map
/// it keep it until they end. It returns true once done. tnlockd then
/// exits with EXIT_SHUTDOWN, which its unit does not restart.
///
/// The request must name the region, and come from an allowed peer
/// (allowed_peer). Each request is logged with the peer's pid, uid and
/// unit.
fn shutdown(server: &Server, kept: &Kept, client: &Client, req: &Value) -> (String, bool) {
    let who = match allowed_peer(client, "shutdown", "not root") {
        Ok(found) => found,
        Err(answer) => return (answer, false),
    };
    let result = shut(server, kept, req);
    match &result {
        Ok(_) => eprintln!("tnlockd: shutdown by {}: {} ended", who, server.region.display()),
        Err(err) => eprintln!("tnlockd: shutdown by {} refused: {}", who, err),
    }
    let removed = server.region.as_os_str().as_bytes();
    match result {
        Ok(()) => (Obj::new().bool("ok", true).bytes("removed", removed).done(), true),
        Err(err) => (ops::error(&err), false),
    }
}

fn shut(server: &Server, kept: &Kept, req: &Value) -> Result<(), String> {
    // A path that is not UTF-8 comes in hex (Obj::bytes).
    let named = match (req.get("region"), req.get("region_hex")) {
        (Some(text), None) => text.as_str().map(|text| text.as_bytes().to_vec()),
        (None, Some(digits)) => digits.as_str().and_then(json::unhex),
        _ => None,
    };
    let Some(named) = named else {
        return Err("it names no region".into());
    };
    let region = Path::new(OsStr::from_bytes(&named));
    if !same_file(region, server.region) {
        return Err(format!(
            "this daemon keeps {}, not {}",
            server.region.display(),
            region.display()
        ));
    }
    let force = req.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    // End dead owners first, so only the living count.
    server.ctx.maintain();
    match server.ctx.others() {
        Err(err) => return Err(format!("processes: {}", strerror(err))),
        Ok(pids) if !pids.is_empty() && !force => return Err(ops::attached(&pids)),
        Ok(_) => {}
    }
    match kept {
        Kept::File(_) => match api::shutdown(server.region) {
            0 => {}
            status => return Err(format!("tnl_shutdown: {}", strerror(status))),
        },
        Kept::Memfd { dir, .. } => {
            notify(&format!("FDSTOREREMOVE=1\nFDNAME={}", sd::FDNAME), None);
            unsafe { libc::unlinkat(dir.fd, dir.base.as_ptr(), 0) };
        }
    }
    Ok(())
}

/// The process at the other end of `client`, described for the log with its
/// pid, uid and unit, if it is root or tnlockd's own user, as in tests. The
/// JSON socket is that user's alone, with mode 0600 in a directory of its
/// own, and this checks the peer again. A request `what` from another peer
/// is logged as refused, and the error is its answer, with `refusal` as the
/// message.
fn allowed_peer(client: &Client, what: &str, refusal: &str) -> Result<String, String> {
    let fd = client.stream.as_raw_fd();
    let (pid, uid) = match handout::peer_cred(fd) {
        Ok((pid, uid, _)) => (pid, uid),
        Err(err) => return Err(ops::status_error("the peer's credentials", err)),
    };
    let unit = handouts::peer_unit(fd).unwrap_or_else(|_| "-".into());
    let who = format!("pid {} uid {} unit {}", pid, uid, unit);
    if uid != 0 && uid != unsafe { libc::geteuid() } {
        eprintln!("tnlockd: {} by {} refused: not root", what, who);
        return Err(ops::error(refusal));
    }
    Ok(who)
}

/// Answers {"op":"revoke"} through ops::revoke for an allowed peer. Each
/// request is logged with the peer's pid, uid and unit.
fn revoke(server: &Server, client: &Client, req: &Value) -> String {
    match allowed_peer(client, "revoke", "revoke is root's") {
        Ok(who) => ops::revoke(server, req, &who),
        Err(answer) => answer,
    }
}

/// Answers {"op":"purge_orphan"} through ops::purge for an allowed peer. A
/// purge ends the orphan and applies its delete on close (S6.3). Each
/// request is logged with the peer's pid, uid and unit, refused or done.
fn purge_orphan(server: &Server, client: &Client, req: &Value) -> String {
    match allowed_peer(client, "purge_orphan", "purge_orphan is root's") {
        Ok(who) => ops::purge(server, req, Some(&who)),
        Err(answer) => answer,
    }
}

/// Takes the complete lines of `client` and queues their answers. It drains the
/// input once, at the end, since removing each line from the front would
/// cost the square of a burst. It takes no line after a shutdown, while the
/// client's walk for datasets is under way, or while its answers pile up
/// unread (OUT_MAX).
fn serve_lines(server: &Server, kept: &Kept, scrub: &RefCell<Scrub>, client: &mut Client) {
    let mut start = 0;
    while client.job.is_none() && client.output.len() <= OUT_MAX {
        let Some(line_len) = client.input[start..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let line = client.input[start..start + line_len].to_vec();
        start += line_len + 1;
        let text = String::from_utf8_lossy(&line);
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let response = match json::parse(text) {
            Ok(req) => match req.get("op").and_then(|v| v.as_str()) {
                Some("shutdown") => {
                    let (reply, stop) = shutdown(server, kept, client, &req);
                    client.stop = stop;
                    reply
                }
                // step_jobs answers it once the walk is done.
                Some("datasets") => {
                    client.job = Some(Tally::new());
                    continue;
                }
                Some("revoke") => revoke(server, client, &req),
                Some("purge_orphan") => purge_orphan(server, client, &req),
                Some("scrub") => scrub_answer(server, scrub, client, &req),
                _ => ops::answer(server, &req),
            },
            Err(err) => ops::error(&format!("bad request: {}", err)),
        };
        client.output.extend_from_slice(response.as_bytes());
        client.output.push(b'\n');
        if client.stop {
            client.input.clear();
            return;
        }
    }
    client.input.drain(..start);
}

/// Whether tnlockd reads more of `client`'s requests. It does not while the
/// client's answers pile up unread, or once LINE_MAX bytes of requests are
/// pending.
fn wants_input(client: &Client) -> bool {
    client.output.len() <= OUT_MAX && client.input.len() < LINE_MAX
}

/// Reads and writes what the socket allows. It returns false when the
/// client is done.
fn pump(
    server: &Server,
    kept: &Kept,
    scrub: &RefCell<Scrub>,
    client: &mut Client,
    readable: bool,
    writable: bool,
) -> bool {
    if readable && wants_input(client) {
        let mut buf = [0u8; READ_CHUNK];
        while client.input.len() < LINE_MAX {
            match client.stream.read(&mut buf) {
                Ok(0) => {
                    client.eof = true;
                    break;
                }
                Ok(count) => client.input.extend_from_slice(&buf[..count]),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
    }
    serve_lines(server, kept, scrub, client);
    // A request longer than LINE_MAX drops the client.
    if client.input.len() >= LINE_MAX && !client.input.contains(&b'\n') {
        return false;
    }
    if writable || !client.output.is_empty() {
        while !client.output.is_empty() {
            match client.stream.write(&client.output) {
                Ok(count) => {
                    client.output.drain(..count);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        // With its answers read, serve its next requests.
        serve_lines(server, kept, scrub, client);
    }
    // A walk under way, or requests held back, still owe answers.
    !(client.eof
        && client.output.is_empty()
        && client.job.is_none()
        && !client.input.contains(&b'\n'))
}

/// Runs one slice of each walk for datasets under way. A walk that ends
/// queues its answer and lets the client's next requests in. It returns
/// true while a walk remains, so the loop does not wait in poll.
fn step_jobs(server: &Server, kept: &Kept, scrub: &RefCell<Scrub>, clients: &mut [Client]) -> bool {
    let mut busy = false;
    for client in clients.iter_mut() {
        let Some(mut tally) = client.job.take() else {
            continue;
        };
        let response = match tally.step(server.ctx, ops::STEP) {
            Ok(false) => {
                client.job = Some(tally);
                busy = true;
                continue;
            }
            Ok(true) => ops::datasets_answer(server, &tally),
            Err(err) => ops::status_error("walk", err),
        };
        client.output.extend_from_slice(response.as_bytes());
        client.output.push(b'\n');
        serve_lines(server, kept, scrub, client);
        busy |= client.job.is_some();
    }
    busy
}

/// Answers {"op":"scrub"} with the scrub's state, and
/// {"op":"scrub","do":"pause"}, "resume" or "restart" by doing that first.
/// An action is only for an allowed peer, as revoke is, and is logged with
/// the peer.
fn scrub_answer(server: &Server, scrub: &RefCell<Scrub>, client: &Client, req: &Value) -> String {
    let Some((engine, _)) = server.ctx.engine() else {
        return ops::error("no engine");
    };
    if let Some(action) = req.get("do") {
        let Some(action) = action.as_str() else {
            return ops::error("scrub: do is pause, resume or restart");
        };
        let what = format!("scrub {}", action);
        let who = match allowed_peer(client, &what, "scrub actions are root's") {
            Ok(found) => found,
            Err(answer) => return answer,
        };
        if let Err(err) = scrub.borrow_mut().control(engine, action) {
            return ops::error(&err);
        }
        eprintln!("tnlockd: scrub {} by {}", action, who);
    }
    let refused = server.ctx.stats().map_or(0, |stats| stats.n_refused);
    scrub.borrow().status(engine, refused)
}

/// Checks that what the servers attach to, the region file or the handout
/// socket, is still there. It checks the control socket too, by the dev
/// and ino in `control`. If either is gone, the result says why.
fn still_there(
    region: &Path,
    kept: &Kept,
    socket: &Path,
    control: (u64, u64),
) -> Result<(), String> {
    let (want, what) = match kept {
        Kept::File(ino) => (*ino, "region"),
        Kept::Memfd { sock, .. } => (*sock, "handout socket"),
    };
    let is = |path: &Path, id: (u64, u64)| {
        std::fs::symlink_metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == id)
    };
    if !is(region, want) {
        return Err(format!("the {} {} was removed", what, region.display()));
    }
    if !is(socket, control) {
        return Err(format!("the control socket {} was removed", socket.display()));
    }
    Ok(())
}

fn main() {
    // Take the descriptors the service manager passed back before any
    // thread starts.
    let passed = sd::listen_fds();
    let mut region = OsString::from(DEFAULT_REGION);
    let mut is_memfd = true;
    let mut socket = None;
    let mut units = Vec::new();
    let mut tag = String::from("tnlockd");
    let mut watching = true;
    let mut config = PathBuf::from(CONFIG_PATH);
    let mut cfg = Config { size: std::mem::size_of::<Config>() as u32, ..Default::default() };
    // A path's value is taken as it is. Any other argument must be UTF-8.
    let mut args = std::env::args_os().skip(1);
    let text = |arg: Option<OsString>| arg.map(|a| a.into_string().unwrap_or_else(|_| die(USAGE)));
    while let Some(arg) = text(args.next()) {
        match arg.as_str() {
            "--memfd" | "--region" => {
                is_memfd = arg == "--memfd";
                region = args.next().unwrap_or_else(|| die(USAGE));
            }
            "--socket" => socket = Some(args.next().unwrap_or_else(|| die(USAGE))),
            "--allow-unit" => units.push(text(args.next()).unwrap_or_else(|| die(USAGE))),
            "--tag" => tag = text(args.next()).unwrap_or_else(|| die(USAGE)),
            "--max-files" => cfg.max_files = arg_u32(text(args.next()), &arg),
            "--max-procs" => cfg.max_procs = arg_u32(text(args.next()), &arg),
            "--break-timeout" => cfg.break_timeout_ms = arg_u32(text(args.next()), &arg),
            "--file-locks" => cfg.file_locks = arg_u32(text(args.next()), &arg),
            "--file-streams" => cfg.file_streams = arg_u32(text(args.next()), &arg),
            "--no-watch" => watching = false,
            "--config" => config = PathBuf::from(args.next().unwrap_or_else(|| die(USAGE))),
            "-h" | "--help" => {
                println!("{}", USAGE);
                return;
            }
            _ => die(USAGE),
        }
    }
    let region = PathBuf::from(region);
    let socket = socket.map_or_else(|| tnl_tools::socket_of(&region), PathBuf::from);
    // Read once, before anything else, as the library reads its own
    // setting (S10.8).
    let scrub_on = settings::setting(&config, SCRUB).unwrap_or(true);
    let signals = signal_fd();
    alone(&region, &socket);
    let (ctx, kept) = if is_memfd {
        start_memfd(&region, &cfg, passed, units, signals)
    } else {
        for (fd, _) in passed {
            unsafe { libc::close(fd) };
        }
        start_file(&region, &cfg, signals)
    };
    if ctx.set_tag(&tag.as_bytes()[..tag.len().min(OWNER_TAG_MAX)]) != 0 {
        eprintln!("tnlockd: the owner tag was refused");
    }
    let listener = listen(&socket);
    let control = std::fs::symlink_metadata(&socket)
        .map(|m| (m.dev(), m.ino()))
        .unwrap_or_else(|err| die(&format!("{}: {}", socket.display(), err)));
    let memfd_id = match &kept {
        Kept::Memfd { id, .. } => Some(*id),
        Kept::File(_) => None,
    };
    let (engine, caller) =
        ctx.engine().unwrap_or_else(|| die("the daemon's context has no engine"));
    let pacing =
        if std::env::var_os("TNL_TEST_SCRUB").is_some() { Pacing::TEST } else { Pacing::DAEMON };
    let scrub = RefCell::new(Scrub::new(engine, scrub_on, pacing));
    let names = RefCell::new(Names::new());
    let server = Server {
        ctx: &ctx,
        region: &region,
        daemon: Some(std::process::id() as i32),
        memfd: memfd_id,
        names: &names,
    };
    // The events start before the first listing, so no change after it
    // goes unseen. Each change is taken in, new mounts are probed, and the
    // fsids whose last mount went are revoked. Where the kernel or the
    // daemon's privileges refuse the events, tnlockd polls the table
    // instead of exiting, since the servers need the region whatever
    // becomes of the names. POLLPRI misses no change, but each change then
    // costs a listing of the whole table.
    let (mount_events, refused) =
        MountEvents::open().unwrap_or_else(|err| die(&format!("/proc/self/mountinfo: {}", err)));
    if let Some(refusal) = refused {
        eprintln!(
            "tnlockd: no fanotify mount events ({}); polling /proc/self/mountinfo instead",
            refusal
        );
    }
    let (mounts_fd, mounts_wanted) = mount_events.poll_for();
    names.borrow_mut().update();
    let mut watch = Watch::new(watching);
    eprintln!(
        "tnlockd: {} ({}{}) on {}",
        region.display(),
        api::variant(),
        if is_memfd { ", memfd" } else { "" },
        socket.display()
    );
    notify("READY=1\nSTATUS=serving", None);
    let mut clients: Vec<Client> = Vec::new();
    let mut next = std::time::Instant::now();
    let mut status = 0;
    while status == 0 {
        let now = std::time::Instant::now();
        if now >= next {
            let until_next_ms = ctx.maintain();
            let wait = if until_next_ms < 0 {
                MAINTAIN_MS
            } else {
                until_next_ms.clamp(MAINTAIN_MIN_MS, MAINTAIN_MS)
            };
            next = now + std::time::Duration::from_millis(wait as u64);
            // The region went by other means than tnlockctl shutdown. Exit
            // with an error, so that a restart finds the region again or
            // waits.
            if let Err(err) = still_there(&region, &kept, &socket, control) {
                eprintln!("tnlockd: {}; exiting", err);
                status = 1;
                break;
            }
        }
        let busy = step_jobs(&server, &kept, &scrub, &mut clients);
        watch.unmounted(names.borrow_mut().take_gone());
        let busy = watch.step(&server) | busy;
        scrub.borrow_mut().read_rings(engine);
        scrub.borrow_mut().turn(engine, &caller, busy);
        let mut fds = vec![
            libc::pollfd { fd: signals, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: mounts_fd, events: mounts_wanted, revents: 0 },
        ];
        let first = fds.len();
        for client in &clients {
            let wanted = (if wants_input(client) { libc::POLLIN } else { 0 })
                | if client.output.is_empty() { 0 } else { libc::POLLOUT };
            fds.push(libc::pollfd { fd: client.stream.as_raw_fd(), events: wanted, revents: 0 });
        }
        let due = next.saturating_duration_since(std::time::Instant::now()).as_millis() as i32 + 1;
        let timeout = if busy {
            0
        } else {
            [watch.timeout_ms(), scrub.borrow().timeout_ms(engine)]
                .into_iter()
                .flatten()
                .fold(due, i32::min)
        };
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if ready <= 0 {
            continue;
        }
        if fds[0].revents != 0 {
            let mut siginfo = [0u8; std::mem::size_of::<libc::signalfd_siginfo>()];
            unsafe {
                libc::read(signals, siginfo.as_mut_ptr() as *mut libc::c_void, siginfo.len())
            };
            eprintln!("tnlockd: signal; detaching, the region stays");
            break;
        }
        if fds[2].revents != 0 {
            let mut names_now = names.borrow_mut();
            mount_events.read(&mut names_now);
            names_now.update();
            watch.unmounted(names_now.take_gone());
        }
        let mut keep = Vec::with_capacity(clients.len());
        for (i, mut client) in clients.drain(..).enumerate() {
            let ready = fds[i + first].revents;
            let ok = ready & (libc::POLLERR | libc::POLLNVAL) == 0
                && pump(
                    &server,
                    &kept,
                    &scrub,
                    &mut client,
                    ready & (libc::POLLIN | libc::POLLHUP) != 0,
                    ready & libc::POLLOUT != 0,
                );
            if client.stop {
                // Send the answer before the exit.
                let _ = client.stream.set_nonblocking(false);
                let _ = client.stream.set_write_timeout(Some(LAST_ANSWER_TIMEOUT));
                let _ = client.stream.write_all(&client.output);
                eprintln!("tnlockd: {} ended by tnlockctl shutdown; exiting", region.display());
                status = EXIT_SHUTDOWN;
            } else if ok {
                keep.push(client);
            }
        }
        clients = keep;
        if status == 0 && fds[1].revents & libc::POLLIN != 0 {
            while let Ok((stream, _)) = listener.accept() {
                if stream.set_nonblocking(true).is_ok() && clients.len() < CLIENTS_MAX {
                    clients.push(Client {
                        stream,
                        input: Vec::new(),
                        output: Vec::new(),
                        eof: false,
                        stop: false,
                        job: None,
                    });
                }
            }
        }
    }
    drop(clients);
    // Remove the control socket, if it is still this daemon's.
    if std::fs::symlink_metadata(&socket).is_ok_and(|m| (m.dev(), m.ino()) == control) {
        let _ = std::fs::remove_file(&socket);
    }
    drop(ctx);
    if status != 0 {
        std::process::exit(status);
    }
}
