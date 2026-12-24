// SPDX-License-Identifier: LGPL-3.0-or-later
//! Helpers shared by the engine tests.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::layout::*;
pub use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Platform, Scratch};

use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::sync::atomic::{AtomicBool, AtomicU64};
/// A hook that runs once, with the slot asked about.
pub type OnAlive = Box<dyn FnOnce(u32) + Send>;
/// A hook that runs once, with the engine and the owner whose end it is.
pub type OnPassed = Box<dyn FnOnce(&Engine<Sim>, u32) + Send>;

/// The test sets liveness, and a process slot lives while it is in
/// `alive`. Everything else runs as in the library outside daemon mode,
/// including sweeps, owner checks, the takeover of a dead holder's lock
/// and its repair.
#[derive(Default)]
pub struct Sim {
    pub alive: Mutex<HashSet<u32>>,
    /// Runs once at the next liveness question. Tests use it to order
    /// threads at the point where a lock's waiter asks whether the holder
    /// lives.
    pub on_alive: Mutex<Option<OnAlive>>,
    /// Runs once when an owner's end has passed on its deletes, just before
    /// its count of them goes to 0 (Platform::deletes_passed).
    pub on_passed: Mutex<Option<OnPassed>>,
    /// The clock moves this far ahead just after its next read, so that a
    /// deadline falls due between two reads of one call.
    pub jump_ms: AtomicU64,
    /// How far the clock runs ahead of the system's.
    pub ahead_ms: AtomicU64,
    /// The undo entry at which a call stops, as tag << 32 | word, or 0 for
    /// none (`crash_at`).
    pub crash_entry: AtomicU64,
}

/// What a call that `crash_at` stops unwinds with.
struct Crash;

impl Sim {
    /// The process in `slot` dies, as for the kernel's liveness locks.
    pub fn kill(&self, slot: u32) {
        self.alive.lock().unwrap().remove(&slot);
    }
}

impl Platform for Sim {
    fn now_ms(&self) -> u64 {
        let now = tnl_core::sys::now_ms() + self.ahead_ms.load(Relaxed);
        let jump = self.jump_ms.swap(0, Relaxed);
        if jump != 0 {
            self.ahead_ms.fetch_add(jump, Relaxed);
        }
        now
    }
    fn coarse_ms(&self) -> u64 {
        tnl_core::sys::coarse_ms()
    }
    fn proc_alive(&self, _engine: &Engine<Self>, slot: u32) -> bool {
        let hook = self.on_alive.lock().unwrap().take();
        if let Some(callback) = hook {
            callback(slot);
        }
        self.alive.lock().unwrap().contains(&slot)
    }
    /// Always succeeds. An owner the tests end by force stays "alive" until
    /// its slot's next owner takes it, which proc_enter makes exclusive.
    fn proc_register(&self, _engine: &Engine<Self>, slot: u32) -> bool {
        self.alive.lock().unwrap().insert(slot);
        true
    }
    fn proc_unregister(&self, _engine: &Engine<Self>, slot: u32) {
        self.alive.lock().unwrap().remove(&slot);
    }
    fn ring(&self, _engine: &Engine<Self>, _ctx: u32, _ctx_gen: u32) -> bool {
        true
    }
    const HOOK: bool = true;
    fn hook_entry(&self, _engine: &Engine<Self>, tag: u32, word: u32, _place: u64) {
        let entry = (tag as u64) << 32 | word as u64;
        if self.crash_entry.load(Relaxed) == entry
            && self.crash_entry.compare_exchange(entry, 0, Relaxed, Relaxed).is_ok()
        {
            std::panic::resume_unwind(Box::new(Crash));
        }
    }
    fn deletes_passed(&self, engine: &Engine<Self>, proc: u32) {
        let hook = self.on_passed.lock().unwrap().take();
        if let Some(callback) = hook {
            callback(engine, proc);
        }
    }
}

pub type SimEngine = Engine<Sim>;

/// Runs `call` until it logs the undo entry with `tag` and `word`
/// (engine.rs ENTRY_*), and stops it there as a kill would. A Txn has no
/// Drop, so the call's stripe stays locked and its log active. Once the test
/// kills the caller's process, the next locker undoes the call. It returns
/// false if the call ended without logging that entry.
pub fn crash_at(engine: &SimEngine, tag: u32, word: u32, call: impl FnOnce()) -> bool {
    engine.platform.crash_entry.store((tag as u64) << 32 | word as u64, Relaxed);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call));
    engine.platform.crash_entry.store(0, Relaxed);
    match result {
        Ok(()) => false,
        Err(payload) if payload.is::<Crash>() => true,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// The engine drops before the directory of its region.
pub struct Env {
    pub engine: SimEngine,
    pub dir: TestDir,
}

/// A test's private directory and the path of a region file in it. The
/// directory goes when this drops, also when a failed test unwinds. A
/// forked child's copy leaves it to the process that made it.
pub struct TestDir {
    pub path: String,
    maker: u32,
}

impl Drop for TestDir {
    fn drop(&mut self) {
        if std::process::id() == self.maker {
            if let Some(dir) = std::path::Path::new(&self.path).parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

pub fn test_dir(name: &str) -> TestDir {
    TestDir { path: region_path(name), maker: std::process::id() }
}

/// The start of a test region's directory name, which ends with "-<pid>".
pub const PREFIX: &str = "tnl-test-";

/// Gives a region file in a private directory under /dev/shm with mode
/// 0700, because tnlock refuses a region in a directory that others may
/// write (SPEC S10.5). A fatal signal unwinds nothing, so `crash` removes
/// this process's directories then. The first region of a later run
/// removes those of test processes that were killed outright.
fn region_path(name: &str) -> String {
    use std::os::unix::fs::DirBuilderExt;
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        sweep_dead();
        on_crash();
    });
    // Each test runs in its own thread of one process, so a name that two
    // tests share would remove the region of one while it runs.
    static NAMES: Mutex<Option<HashMap<String, std::thread::ThreadId>>> = Mutex::new(None);
    let this_thread = std::thread::current().id();
    let mut names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    let owner =
        *names.get_or_insert_with(HashMap::new).entry(name.to_string()).or_insert(this_thread);
    assert_eq!(owner, this_thread, "two tests use the region name {}", name);
    drop(names);
    let dir = format!("/dev/shm/{}{}-{}", PREFIX, name, std::process::id());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir).expect("private directory");
    format!("{}/r", dir)
}

/// Removes the test directories of processes that are gone.
fn sweep_dead() {
    let Ok(entries) = std::fs::read_dir("/dev/shm") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|s| s.strip_prefix(PREFIX)) else {
            continue;
        };
        let Some(pid) = rest.rsplit_once('-').and_then(|(_, p)| p.parse::<u32>().ok()) else {
            continue;
        };
        if !std::path::Path::new(&format!("/proc/{}", pid)).exists() {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// The signals `crash` sees first, and the actions it hands them back to.
const FATAL: [libc::c_int; 5] =
    [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGABRT];
static OLD: [std::sync::OnceLock<libc::sigaction>; 5] = [const { std::sync::OnceLock::new() }; 5];

fn on_crash() {
    for (i, &sig) in FATAL.iter().enumerate() {
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = crash as extern "C" fn(libc::c_int) as usize;
            action.sa_flags = libc::SA_ONSTACK;
            libc::sigemptyset(&mut action.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(sig, &action, &mut old) == 0 {
                let _ = OLD[i].set(old);
            }
        }
    }
}

/// Handles a fatal signal by removing this process's test directories. The
/// signal then goes to the action from before, as the fault recurs or
/// abort raises it again.
extern "C" fn crash(sig: libc::c_int) {
    unsafe {
        remove_mine();
        if let Some(old) = FATAL.iter().position(|&s| s == sig).and_then(|k| OLD[k].get()) {
            libc::sigaction(sig, old, std::ptr::null_mut());
        }
    }
}

/// Removes this process's /dev/shm/<PREFIX>*-<pid> with system calls only,
/// because it runs in a signal handler.
unsafe fn remove_mine() {
    let mut buf = [0u8; 12];
    let tail = pid_tail(unsafe { libc::getpid() } as u32, &mut buf);
    let shm = unsafe {
        libc::open(c"/dev/shm".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
    };
    if shm < 0 {
        return;
    }
    // A removal moves the entries under a read, so the loop reads again
    // until nothing matches.
    for _ in 0..64 {
        let mut found = false;
        unsafe {
            each_entry(shm, &mut |name| {
                let bytes = std::ffi::CStr::from_ptr(name).to_bytes();
                if bytes.starts_with(PREFIX.as_bytes()) && bytes.ends_with(tail) {
                    remove_dir_at(shm, name);
                    found = true;
                }
            })
        };
        if !found {
            break;
        }
    }
    unsafe { libc::close(shm) };
}

/// Writes "-<pid>" at the end of `buf` and returns it.
fn pid_tail(mut pid: u32, buf: &mut [u8; 12]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (pid % 10) as u8;
        pid /= 10;
        if pid == 0 {
            break;
        }
    }
    i -= 1;
    buf[i] = b'-';
    &buf[i..]
}

/// Calls `visit` with the name of each entry of directory `fd` but . and ..
unsafe fn each_entry(fd: libc::c_int, visit: &mut dyn FnMut(*const libc::c_char)) {
    let mut buf = [0u64; 128];
    unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    loop {
        let len = unsafe {
            libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), std::mem::size_of_val(&buf))
        };
        if len <= 0 {
            return;
        }
        let base = buf.as_ptr() as *const u8;
        let mut offset = 0usize;
        while offset < len as usize {
            // A linux_dirent64 holds ino, off, a u16 reclen, a u8 type and
            // the name.
            let rec_len =
                unsafe { std::ptr::read_unaligned(base.add(offset + 16) as *const u16) } as usize;
            let name = unsafe { base.add(offset + 19) } as *const libc::c_char;
            let bytes = unsafe { std::ffi::CStr::from_ptr(name) }.to_bytes();
            if bytes != b"." && bytes != b".." {
                visit(name);
            }
            if rec_len == 0 {
                return;
            }
            offset += rec_len;
        }
    }
}

/// Removes directory `name` in `parent` and the files in it.
unsafe fn remove_dir_at(parent: libc::c_int, name: *const libc::c_char) {
    let dir = unsafe {
        libc::openat(
            parent,
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir >= 0 {
        for _ in 0..64 {
            let mut any = false;
            unsafe {
                each_entry(dir, &mut |entry| {
                    libc::unlinkat(dir, entry, 0);
                    any = true;
                })
            };
            if !any {
                break;
            }
        }
        unsafe { libc::close(dir) };
    }
    unsafe { libc::unlinkat(parent, name, libc::AT_REMOVEDIR) };
}

/// A region as the library maps it, with liveness from `Sim`, so one test
/// process can act as several owners that live or die as it says.
pub fn env(name: &str) -> Env {
    env_cfg(name, |_| {})
}

/// Does what env() does, with a config that `adjust` changes, such as the caps
/// of S10.7.
pub fn env_cfg(name: &str, adjust: impl FnOnce(&mut Config)) -> Env {
    let dir = test_dir(name);
    let mut cfg = config(4096, 64, 200);
    adjust(&mut cfg);
    let region = create_region(&dir.path, &cfg, false).expect("region");
    Env { engine: Engine::with_platform(region, false, Sim::default()), dir }
}

/// A region's config with every other field left to its default.
pub fn config(max_files: u32, max_procs: u32, break_timeout_ms: u32) -> Config {
    Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files,
        max_procs,
        break_timeout_ms,
        ..Config::default()
    }
}

/// Moves the test clock `ms` ahead, which passes timeouts and expiries as
/// a sleep would. The coarse clock of the liveness cache and the sweep
/// stays with the system's.
pub fn advance(engine: &SimEngine, ms: u64) {
    engine.platform.ahead_ms.fetch_add(ms, Relaxed);
}

/// One step of a xorshift generator, so that a test's random choices
/// repeat from its seed.
pub fn next_random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// How long a test waits for another thread or process, or for a pass to
/// end, before it fails. Miri runs about a thousand times slower.
pub const WAIT_LIMIT: Duration = Duration::from_secs(if cfg!(miri) { 3600 } else { 60 });

/// Spins until `done` holds or WAIT_LIMIT passes, and says whether it held.
pub fn spin_for(done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + WAIT_LIMIT;
    while !done() {
        if Instant::now() >= deadline {
            return done();
        }
        std::thread::yield_now();
    }
    true
}

/// Runs `post`, which posts `poster`'s request on `stripe`, so that
/// `combiner` and not the poster runs the request. `holder` holds the
/// stripe while the combiner posts, so the combiner takes the stripe next
/// and serves the poster's request while it holds it.
pub fn served_by_a_combiner<P: Platform, R>(
    engine: &Engine<P>,
    (holder, combiner, poster): (&Caller, &Caller, &Caller),
    stripe: u32,
    post: impl FnOnce() -> R,
) -> R {
    let stripe_ref = engine.stripe(stripe);
    let posted = |caller: &Caller| {
        let entry = (caller.ctx_gen as u64) << 32 | caller.ctx as u64;
        let mask = stripe_ref.pending_mask.load(Acquire);
        (0..PENDING_SLOTS)
            .any(|i| mask & 1 << i != 0 && stripe_ref.pending[i].load(Acquire) == entry)
    };
    let serving = AtomicBool::new(false);
    let held = engine.begin(stripe, holder);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut scratch = Scratch::new();
            let mut serve = |_: &Caller, _: &mut Scratch| {
                serving.store(true, Release);
                assert!(spin_for(|| posted(poster)), "the poster did not post");
                TNL_OK
            };
            let status = engine.combine(
                combiner,
                &mut scratch,
                stripe,
                tnl_core::mbox::OPCODE_CLOSE,
                &mut serve,
                &|message: &mut Payload| message.words[tnl_core::mbox::HANDLE_WORD] = 0,
                &mut |_: i32, _: &Payload| {},
            );
            assert_eq!(status, TNL_OK);
        });
        // The holder lets the stripe go before a failure, or the combiner
        // would wait for it for good.
        let combiner_posted = spin_for(|| posted(combiner));
        held.done();
        assert!(combiner_posted, "the combiner did not post");
        assert!(spin_for(|| serving.load(Acquire)), "the combiner did not serve");
        post()
    })
}

/// Runs a whole pass of tnlockd's scrub with `driver`, in turns of `turn`
/// each, and gives what it found.
pub fn scrub_pass<P: Platform>(
    engine: &Engine<P>,
    caller: &Caller,
    driver: &mut tnl_core::scrub::Scrubber,
    turn: Duration,
) -> Vec<tnl_core::findings::Finding> {
    engine.scrub_start(1);
    let deadline = Instant::now() + WAIT_LIMIT;
    let mut found = Vec::new();
    loop {
        let done = driver.turn(engine, caller, Instant::now() + turn, &mut found);
        assert!(!done.idle, "the pass went idle before its end");
        if done.ended {
            return found;
        }
        assert!(Instant::now() < deadline, "the pass did not end within {:?}", WAIT_LIMIT);
    }
}

pub struct Who {
    pub caller: Caller,
    pub scratch: Scratch,
}

pub fn who(engine: &SimEngine) -> Who {
    let (proc, proc_gen) = engine.proc_attach(1).expect("proc");
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    Who { caller: Caller::new(proc, proc_gen, ctx, ctx_gen), scratch: Scratch::new() }
}

/// Another context of the process of `who`.
pub fn another_ctx(engine: &SimEngine, who: &Who) -> Who {
    let (proc, proc_gen) = (who.caller.proc_, who.caller.proc_gen);
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    Who { caller: Caller::new(proc, proc_gen, ctx, ctx_gen), scratch: Scratch::new() }
}

/// In the tests, TNL_READ, TNL_WRITE and TNL_DELETE in `access` stand for
/// READ_DATA, WRITE_DATA and DELETE. Higher bits are NT rights as they are
/// (S3.1).
pub fn nt(access: u32) -> u32 {
    (access & (TNL_READ | TNL_WRITE))
        | if access & TNL_DELETE != 0 { ACC_DELETE } else { 0 }
        | (access & !7)
}

pub fn oreq(ino: u64, access: u32, share: u32) -> OpenArgs {
    let access = nt(access);
    OpenArgs {
        file: FileId { fsid: 9, ino, ..FileId::default() },
        client: Key::default(),
        lease: Key::default(),
        cookie: 0,
        moves: 0,
        blob_len: 0,
        access,
        share,
        flags: 0,
        want: 0,
        durable_ms: 0,
        epoch: 0,
        break_ms: 0,
        pad: 0,
        alloc_size: 0,
    }
}

pub fn lreq(ino: u64, access: u32, share: u32, key: u64, want: u32) -> OpenArgs {
    let mut req = oreq(ino, access, share);
    req.client = Key { hi: key, lo: 0 };
    req.lease = Key { hi: key, lo: key };
    req.want = want;
    req
}

pub fn open(engine: &SimEngine, who: &mut Who, req: &OpenArgs) -> (i32, OpenRes) {
    open_named(engine, who, req, &tnl_core::names::Names::NONE)
}

pub fn open_named(
    engine: &SimEngine,
    who: &mut Who,
    req: &OpenArgs,
    names: &tnl_core::names::Names,
) -> (i32, OpenRes) {
    let mut res = OpenRes::default();
    let status = engine.open_ext(&who.caller, &mut who.scratch, req, &[], &[], names, &mut res);
    (status, res)
}

pub fn close(engine: &SimEngine, who: &mut Who, handle: u64) -> (i32, CloseRes) {
    let mut res = CloseRes::default();
    let status = engine.close(&who.caller, &mut who.scratch, handle, &mut res);
    (status, res)
}

/// Closes `handle` and gives the path of a delete that the close hands back
/// (S3.5).
pub fn close_path(engine: &SimEngine, who: &mut Who, handle: u64) -> (i32, CloseRes, Vec<u8>) {
    let mut res = CloseRes::default();
    let status = engine.close(&who.caller, &mut who.scratch, handle, &mut res);
    let len = (res.path_len as usize).min(who.scratch.path.len());
    (status, res, who.scratch.path[..len].to_vec())
}

pub fn events(engine: &SimEngine, who: &Who) -> Vec<Event> {
    let mut out = vec![Event::default(); 16];
    let count = engine.pop_events(who.caller.ctx, who.caller.identity, who.caller.shard, &mut out);
    out.truncate(count);
    out
}

pub fn info(engine: &SimEngine, who: &mut Who, ino: u64) -> Option<FileInfo> {
    let mut file_info = FileInfo::default();
    match engine.file_info(
        &who.caller,
        &mut who.scratch,
        &FileId { fsid: 9, ino, ..FileId::default() },
        &mut file_info,
    ) {
        TNL_OK => Some(file_info),
        _ => None,
    }
}

pub const SHARE_ALL: u32 = TNL_READ | TNL_WRITE | TNL_DELETE;
pub use tnl_core::abi::CACHE_READ;
pub const CACHE_READ_HANDLE: u32 = CACHE_READ | CACHE_HANDLE;
pub const CACHE_READ_WRITE: u32 = CACHE_READ | CACHE_WRITE;
pub const CACHE_ALL: u32 = CACHE_READ | CACHE_WRITE | CACHE_HANDLE;

pub fn fid(ino: u64) -> FileId {
    FileId { fsid: 9, ino, ..FileId::default() }
}

/// The client and lease keys `lreq` uses for `key`.
pub fn keys(key: u64) -> (Key, Key) {
    (Key { hi: key, lo: 0 }, Key { hi: key, lo: key })
}

/// A request for a recall grant, as an NFS delegation is.
pub fn rreq(ino: u64, access: u32, share: u32, key: u64, want: u32) -> OpenArgs {
    let mut req = lreq(ino, access, share, key, want);
    req.flags = OPEN_RECALL;
    req
}

/// Calls tnl_break_ack for key `key`'s grant on file `ino`, in whichever
/// protocol the grant is (S4.1).
pub fn ack(engine: &SimEngine, who: &mut Who, ino: u64, key: u64, state: u32) -> i32 {
    let (client, lease) = keys(key);
    let kind = if grant_of(engine, ino, key, true) != 0 { KIND_NFS4 } else { KIND_SMB2 };
    engine.break_ack(&who.caller, &mut who.scratch, &fid(ino), kind, &client, &lease, state)
}

/// Key `key`'s grant slot on file `ino` in protocol `recall`, or 0.
pub fn grant_of(engine: &SimEngine, ino: u64, key: u64, recall: bool) -> u32 {
    let id = fid(ino);
    let (bucket, stripe) = engine.file_place(&id);
    let file = engine.find_file(0, bucket, &id);
    if file == 0 {
        return 0;
    }
    let (client, lease) = keys(key);
    engine.find_grant(0, stripe, file, &client, &lease, recall)
}

pub fn release(engine: &SimEngine, who: &mut Who, ino: u64, key: u64, state: u32) -> i32 {
    let (client, lease) = keys(key);
    engine.grant_release(&who.caller, &mut who.scratch, &fid(ino), &client, &lease, state)
}

/// Calls tnl_break with a token.
pub fn brk(engine: &SimEngine, who: &mut Who, handle: u64, what: u32) -> (i32, u64) {
    let mut token = 0;
    let status = engine.brk(&who.caller, &mut who.scratch, handle, what, true, &mut token);
    (status, token)
}

/// Calls tnl_close_finish for file `ino`'s delete after the unlink (S3.5).
pub fn finish(engine: &SimEngine, who: &mut Who, ino: u64, cookie: u64) -> i32 {
    engine.close_finish(&who.caller, &mut who.scratch, &fid(ino), cookie)
}

pub fn set_delete(engine: &SimEngine, who: &mut Who, handle: u64, on: bool) -> (i32, u64) {
    let mut token = 0;
    let status = engine.set_delete(&who.caller, &mut who.scratch, handle, on, true, &mut token);
    (status, token)
}

/// A lock request. LK_POSIX in `flags` is the tests' shorthand for a POSIX
/// lock, which the request says by its kind (S7.1).
pub fn lk(handle: u64, owner: u64, off: u64, len: u64, flags: u32) -> LockReq {
    let kind = if flags & LK_POSIX != 0 { LOCK_POSIX } else { LOCK_WINDOWS };
    LockReq { handle, owner, off, len, flags: flags & !LK_POSIX, kind, alloc_size: 0 }
}

/// Calls tnl_lock with a token and a conflict description.
pub fn lock(engine: &SimEngine, who: &mut Who, req: &LockReq) -> (i32, u64, LockReq) {
    let mut token = 0;
    let mut conflict = LockReq::default();
    let status = engine.lock(&who.caller, &mut who.scratch, req, true, &mut token, &mut conflict);
    (status, token, conflict)
}

pub fn unlock(engine: &SimEngine, who: &mut Who, req: &LockReq) -> i32 {
    engine.unlock(&who.caller, &mut who.scratch, req)
}

pub fn rec_put(
    engine: &SimEngine,
    who: &mut Who,
    namespace: u32,
    key: &Key,
    val: &[u8],
    flags: u32,
) -> i32 {
    engine.rec_put(&who.caller, namespace, key, val, flags)
}

pub fn rec_del(engine: &SimEngine, who: &mut Who, namespace: u32, key: &Key) -> i32 {
    engine.rec_del(&who.caller, namespace, key)
}

pub fn reconnect(
    engine: &SimEngine,
    who: &mut Who,
    kind: u32,
    client: &Key,
    cookie: u64,
    res: &mut ReconnectRes,
) -> i32 {
    engine.reconnect(&who.caller, &mut who.scratch, kind, client, cookie, None, res, None, None)
}

pub fn io(
    engine: &SimEngine,
    who: &mut Who,
    handle: u64,
    owner: u64,
    off: u64,
    len: u64,
    write: bool,
) -> i32 {
    engine.io_check(&who.caller, &mut who.scratch, handle, owner, off, len, write)
}

/// Key `key`'s grant on file `ino`, read without the lock because each
/// test has its own region. Gives the state, the break target, whether a
/// break is in progress, and the epoch.
pub fn grant(engine: &SimEngine, ino: u64, key: u64) -> Option<(u32, u32, bool, u32)> {
    let grant_index = match grant_of(engine, ino, key, false) {
        0 => grant_of(engine, ino, key, true),
        grant_index => grant_index,
    };
    if grant_index == 0 {
        return None;
    }
    let grant_slot = engine.grant(grant_index);
    Some((
        grant_slot.state.load(Relaxed),
        grant_slot.break_to.load(Relaxed),
        grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0,
        grant_slot.epoch.load(Relaxed),
    ))
}

/// The from state, to state, flags and epoch of each of a context's
/// breaks. Its retries are lost.
pub fn breaks(engine: &SimEngine, who: &Who) -> Vec<(u32, u32, u32, u32)> {
    events(engine, who)
        .iter()
        .filter(|v| v.type_ == EV_BREAK)
        .map(|v| (v.from, v.to, v.flags, v.epoch))
        .collect()
}

pub fn retries(engine: &SimEngine, who: &Who) -> Vec<u64> {
    events(engine, who).iter().filter(|v| v.type_ == EV_RETRY).map(|v| v.token).collect()
}

/// Makes `req` durable with `cookie`. When its owner ends, it becomes an
/// orphan only if it is persistent, or if its grant holds handle caching
/// and is not in a break (S6.2).
pub fn durable(mut req: OpenArgs, cookie: u64) -> OpenArgs {
    req.flags |= OPEN_DURABLE;
    req.cookie = cookie;
    req
}
