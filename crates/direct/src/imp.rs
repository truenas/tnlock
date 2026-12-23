// SPDX-License-Identifier: LGPL-3.0-or-later
// The C calls of the direct library. With COMBINE set, an open, close,
// lock or unlock on a busy file stripe goes through flat combining.

use std::cell::Cell;
use std::ffi::{c_char, c_int, c_void, CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use tnl_core::abi::*;
use tnl_core::engine::RUN_BY_POSTER;
use tnl_core::layout::{
    compute_layout, create_region_at, map_region_at, map_region_fd, region_layout_at, FORMAT,
};
use tnl_core::layout::{Payload, MBOX_DATA};
use tnl_core::mbox::{get, put, CLOSE_FILE_WORD, FIRST_RESULT};
use tnl_core::names::Names;
use tnl_core::opens::handle_parts;
use tnl_core::protect::Window;
use tnl_core::records::RecKey;
use tnl_core::req::{KindArgs, OpenArgs};
use tnl_core::{bell, sys};
use tnl_core::{Caller, Engine, Scratch};

/// The fork generation goes up in each forked child, so a context from
/// before the fork gives -ESTALE (S1.3).
static FORK_GEN: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// The PROCS guard, which the thread that forks holds across fork().
    static FORK_HELD: Cell<Option<MutexGuard<'static, Procs>>> = const { Cell::new(None) };
}

/// Takes PROCS before fork(), so the child gets it unlocked rather than
/// held by a thread the child does not have. An attachment's own locks
/// are not taken, because the child never takes them. The child's calls
/// on the parent's contexts give -ESTALE, and its detach of one only frees
/// memory.
extern "C" fn fork_prepare() {
    let guard = PROCS.lock().unwrap_or_else(|e| e.into_inner());
    FORK_HELD.with(|h| h.set(Some(guard)));
}

extern "C" fn fork_parent() {
    FORK_HELD.with(|h| drop(h.take()));
}

extern "C" fn fork_child() {
    FORK_GEN.fetch_add(1, Relaxed);
    FORK_HELD.with(|h| drop(h.take()));
}

/// Registers the fork handlers when the library loads, before any call, so
/// that no fork can find the registration half done.
#[used]
#[link_section = ".init_array"]
static AT_LOAD: extern "C" fn() = at_load;

extern "C" fn at_load() {
    // The engine's fork counter registers its own handler on first use, so
    // this call uses it now.
    sys::fork_gen();
    unsafe { libc::pthread_atfork(Some(fork_prepare), Some(fork_parent), Some(fork_child)) };
}

/// A process's attachment to a region. Its contexts share one owner (S1.1).
struct Proc {
    engine: Engine,
    /// The (dev, ino) of the region's file or memfd.
    key: (u64, u64),
    /// The (dev, ino) of the handout socket it came through (S10.6).
    via: Option<(u64, u64)>,
    fork_gen: u64,
    slot: u32,
    gen: u32,
    /// The number of attached contexts, or ENDED.
    ctx_count: Mutex<u32>,
    /// Opens of detached contexts, handed to the owner's end.
    left: Mutex<Vec<u64>>,
    /// This field is last so that it drops after `engine` has closed its
    /// descriptors.
    closing: Closing,
}

/// The value of `ctx_count` once release_if_idle has ended the owner. An attach
/// that got the attachment meanwhile makes a new one.
const ENDED: u32 = u32::MAX;

/// A guard armed when the attachment ends. Closing the attachment's
/// descriptor of the region file drops every record lock this process
/// holds on the file, so attaches of the region wait until it is closed.
/// That happens when the last reference goes, in whichever thread.
struct Closing {
    key: (u64, u64),
    fork_gen: u64,
    armed: AtomicBool,
}

impl Drop for Closing {
    fn drop(&mut self) {
        if *self.armed.get_mut() {
            let mut procs = PROCS.lock().unwrap();
            procs.attaching.retain(|&m| m != (self.key, self.fork_gen));
            ATTACHED.notify_all();
        }
    }
}

/// The process's attachments. `attaching` holds, by file id and fork
/// generation, the regions that a thread is attaching now or that an ended
/// attachment has not closed yet. Attaches of those wait on ATTACHED. A
/// region from a handout socket goes by the socket's id here.
struct Procs {
    list: Vec<Arc<Proc>>,
    attaching: Vec<((u64, u64), u64)>,
    /// The memfds this process got from a daemon. They are never closed
    /// (S10.6), so a forked child has them too and attaches without asking.
    handouts: Vec<Handout>,
}

struct Handout {
    /// The socket's (dev, ino).
    via: (u64, u64),
    fd: i32,
    id: u64,
    size: u64,
    /// The memfd's (dev, ino). `fd` must still name it.
    key: (u64, u64),
}

static PROCS: Mutex<Procs> =
    Mutex::new(Procs { list: Vec::new(), attaching: Vec::new(), handouts: Vec::new() });
static ATTACHED: Condvar = Condvar::new();

pub struct Ctx {
    fork_gen: u64,
    engine: *const Engine,
    caller: Caller,
    scratch: Scratch,
    /// The doorbell, an eventfd (tnl_event_fd).
    event_fd: i32,
    calls: u32,
    /// The handles opened through this context, each checked before use.
    /// With this list, the owner's end needs no scan.
    opens: Vec<u64>,
    /// The context may have a move announced (S3.9), which its close of an
    /// open of the moved file ends.
    moving: bool,
    proc_: Arc<Proc>,
}

/// A context prunes its list of opens when the list reaches this length,
/// and at each doubling after.
const PRUNE_FROM: usize = 1024;

#[inline]
fn track(context: &mut Ctx, handle: u64) {
    let engine = eng(context);
    context.opens.push(handle);
    engine.open_s(handle_parts(handle).0).list_pos.store(context.opens.len() as u32, Relaxed);
    if context.opens.len() >= PRUNE_FROM && context.opens.len().is_power_of_two() {
        // Closes through other contexts leave stale entries, so prune them
        // now and then.
        let caller = context.caller;
        context.opens.retain(|&handle| engine.my_open(&caller, handle) != 0);
        for (i, &handle) in context.opens.iter().enumerate() {
            engine.open_s(handle_parts(handle).0).list_pos.store(i as u32 + 1, Relaxed);
        }
    }
}

// Both close entry points inline the close (close_handle), and this stays
// inline in each.
#[inline(always)]
fn untrack(context: &mut Ctx, handle: u64) {
    let engine = eng(context);
    let open = handle_parts(handle).0;
    if engine.my_open(&context.caller, handle) == 0 {
        return;
    }
    let position = engine.open_s(open).list_pos.load(Relaxed) as usize;
    if position == 0 || position > context.opens.len() || context.opens[position - 1] != handle {
        return;
    }
    context.opens.swap_remove(position - 1);
    if position - 1 < context.opens.len() {
        let moved = context.opens[position - 1];
        if engine.my_open(&context.caller, moved) != 0 {
            engine.open_s(handle_parts(moved).0).list_pos.store(position as u32, Relaxed);
        }
    }
}

// The context behind a C pointer. A forked child gets -ESTALE (S1.3).
macro_rules! ctx {
    ($p:expr) => {{
        if $p.is_null() {
            return -libc::EINVAL;
        }
        let context = unsafe { &mut *($p as *mut Ctx) };
        if context.fork_gen != FORK_GEN.load(Relaxed) {
            return -libc::ESTALE;
        }
        context
    }};
}

// The file id behind a C pointer. A NULL gives -EINVAL. An id whose pad is
// not 0 names no file (S2.1), so it gives TNL_INVALID.
macro_rules! file_id {
    ($pointer:expr) => {
        match unsafe { $pointer.as_ref() } {
            None => return -libc::EINVAL,
            Some(id) if id.pad != 0 => return TNL_INVALID,
            Some(id) => id,
        }
    };
}

/// Writes `value` to a caller's out-parameter, unless the caller passed
/// NULL for it. The value comes by reference, so that a large one, such as
/// tnl_lock's conflict, is copied only after the check.
#[inline(always)]
unsafe fn write_out<T: Copy>(out: *mut T, value: &T) {
    if !out.is_null() {
        unsafe { *out = *value };
    }
}

/// A context looks for dead owners (S1.6) once in this many calls.
const SWEEP_EVERY: u32 = 16;

impl Ctx {
    /// One call in SWEEP_EVERY looks for dead owners (S1.6). Counting is
    /// cheaper than reading the clock.
    #[inline]
    fn tick(&mut self) {
        self.calls = self.calls.wrapping_add(1);
        if self.calls.is_multiple_of(SWEEP_EVERY) {
            eng(self).maybe_sweep(&self.caller);
        }
    }
}

#[inline]
fn eng(context: &Ctx) -> &'static Engine {
    unsafe { &*context.engine }
}

/// A region's path from the caller. Its bytes are taken as they are, since
/// a path need not be UTF-8.
fn path_arg<'a>(path: *const c_char) -> Result<&'a Path, c_int> {
    if path.is_null() {
        return Err(-libc::EINVAL);
    }
    Ok(Path::new(OsStr::from_bytes(unsafe { CStr::from_ptr(path) }.to_bytes())))
}

#[no_mangle]
pub extern "C" fn tnl_name() -> *const c_char {
    // A TNL_BUILD_NAME set at build time tells a candidate build from the baseline.
    match option_env!("TNL_BUILD_NAME") {
        None => NAME.as_ptr(),
        Some(name) => {
            static CACHED: std::sync::OnceLock<std::ffi::CString> = std::sync::OnceLock::new();
            CACHED.get_or_init(|| std::ffi::CString::new(name).unwrap_or_default()).as_ptr()
        }
    }
}

#[no_mangle]
pub extern "C" fn tnl_info() -> u32 {
    // The bits leave out TNL_INFO_DAEMON because tnl_serve only creates
    // the region (S10.1).
    0
}

/// The longest path a call takes, of which an open keeps up to PATH_MAX
/// bytes (S11.1). The engine counts a path's names in 32 bits, so a longer
/// length is refused rather than read.
const LONGEST_PATH: usize = u32::MAX as usize;

/// The bytes of a tnl_config that a `size` of 0 stands for (ABI.md).
const CONFIG_SIZE_0: usize = 24;
/// The most bytes a caller's tnl_config may say it has.
const CFG_MAX: usize = 4096;

/// Copies the caller's `size` bytes, where 0 means CONFIG_SIZE_0, so a
/// shorter Config works. Bytes past the fields this build knows must be 0,
/// or the call gives -E2BIG. `flags` and `pad` must be 0, or it gives
/// -EINVAL. That way a library refuses a field or flag added after it
/// rather than dropping it unseen.
fn read_cfg(cfg: *const Config) -> Result<Config, c_int> {
    let mut config = Config::default();
    if cfg.is_null() {
        return Ok(config);
    }
    let size = match unsafe { (*cfg).size } as usize {
        0 => CONFIG_SIZE_0,
        given => given,
    };
    if size > CFG_MAX {
        return Err(-libc::E2BIG);
    }
    let known = std::mem::size_of::<Config>();
    unsafe {
        std::ptr::copy_nonoverlapping(
            cfg as *const u8,
            &mut config as *mut Config as *mut u8,
            size.min(known),
        )
    };
    if size > known {
        let past = unsafe { (cfg as *const u8).add(known) };
        let rest = unsafe { std::slice::from_raw_parts(past, size - known) };
        if rest.iter().any(|&b| b != 0) {
            return Err(-libc::E2BIG);
        }
    }
    if config.flags != 0 || config.pad != 0 {
        return Err(-libc::EINVAL);
    }
    Ok(config)
}

/// How many times tnl_serve looks for the region before it gives up with
/// -EEXIST.
const SERVE_TRIES: u32 = 3;

/// S10.1: makes the region and its directory if missing. A region of the
/// same layout stays. Any other file gives -EEXIST.
#[no_mangle]
pub unsafe extern "C" fn tnl_serve(path: *const c_char, cfg: *const Config) -> c_int {
    let _window = Window::open();
    let region = match path_arg(path) {
        Ok(region) => region,
        Err(err) => return err,
    };
    let cfg = match read_cfg(cfg) {
        Ok(config) => config,
        Err(err) => return err,
    };
    let want = compute_layout(&cfg);
    // Another call may make the region between the look and the create,
    // and then the loop looks again.
    for _ in 0..SERVE_TRIES {
        let dir = match sys::region_dir_make(region) {
            Ok(dir) => dir,
            Err(err) => return err,
        };
        match sys::region_file_key(&dir) {
            Ok(key) => {
                let same = region_layout(&dir, key).is_some_and(|(v, l)| v == FORMAT && l == want);
                unsafe { libc::close(dir.fd) };
                return if same { 0 } else { -libc::EEXIST };
            }
            Err(err) if err == -libc::ENOENT => {}
            Err(err) => {
                unsafe { libc::close(dir.fd) };
                return err;
            }
        }
        match create_region_at(dir, &cfg, false, true) {
            Ok(_) => return 0,
            Err(err) if err == -libc::EEXIST => continue,
            Err(err) => return err,
        }
    }
    -libc::EEXIST
}

/// The version and layout of region file `key` in `dir`, from a copy of its
/// fixed block whose checksum agrees. They come from this process's
/// attachment if it has one, since reading the file would drop the
/// attachment's record locks. Otherwise they come from the file.
fn region_layout(dir: &sys::RegionDir, key: (u64, u64)) -> Option<(u32, tnl_core::layout::Layout)> {
    with_attached(key, |attached| match attached {
        Some(attached) => Some((attached.engine.region.fixed.version, attached.engine.layout)),
        None => region_layout_at(dir, key),
    })
}

/// Runs `read` with PROCS held, on this process's attachment of region file
/// `key`, or on None when it has none. It waits first for an attach of the
/// region that is under way, and for an ended attachment of it to close.
/// No attach starts while PROCS is held, so on None `read` may open the
/// file without dropping record locks of this process when it closes it.
fn with_attached<T>(key: (u64, u64), read: impl FnOnce(Option<&Arc<Proc>>) -> T) -> T {
    let fork_gen = FORK_GEN.load(Relaxed);
    let mut procs = PROCS.lock().unwrap();
    while procs.attaching.contains(&(key, fork_gen)) {
        procs = ATTACHED.wait(procs).unwrap();
    }
    read(procs.list.iter().find(|attached| attached.key == key && attached.fork_gen == fork_gen))
}

/// S10.2: removes the region, and nothing else.
#[no_mangle]
pub unsafe extern "C" fn tnl_shutdown(path: *const c_char) -> c_int {
    let region = match path_arg(path) {
        Ok(region) => region,
        Err(err) => return err,
    };
    let dir = match sys::region_dir(region) {
        Ok(dir) => dir,
        Err(err) => return err,
    };
    let status = match region_id(&dir) {
        Ok(_) => {
            if unsafe { libc::unlinkat(dir.fd, dir.base.as_ptr(), 0) } != 0 {
                -sys::errno()
            } else {
                0
            }
        }
        Err(err) => err,
    };
    unsafe { libc::close(dir.fd) };
    status
}

/// What the file in `dir` is. A region gives Ok with its id. A region of
/// another format version gives Ok(None), so tnlockctl shutdown removes
/// one that tnl_serve refused. No region gives -ENOENT, and a file it
/// cannot tell about gives -errno. The id comes from this process's
/// attachment, or else from the file's header (with_attached).
fn region_id(dir: &sys::RegionDir) -> Result<Option<u64>, c_int> {
    use std::mem::{offset_of, size_of};
    use tnl_core::layout::{Header, MAGIC};
    /// The bytes of the header up to the end of its id.
    const HEAD_LEN: usize = offset_of!(Header, uid) + size_of::<u64>();
    let key = sys::region_file_any(dir)?;
    with_attached(key, |attached| {
        if let Some(attached) = attached {
            return Ok(Some(attached.engine.uid));
        }
        let (magic_at, version_at, uid_at) =
            (offset_of!(Header, magic), offset_of!(Header, version), offset_of!(Header, uid));
        let mut head = [0u8; HEAD_LEN];
        sys::region_head(dir, key, &mut head)?;
        let magic = &head[magic_at..magic_at + size_of::<u64>()];
        if u64::from_ne_bytes(magic.try_into().unwrap()) != MAGIC {
            return Err(-libc::ENOENT);
        }
        let version =
            u32::from_ne_bytes(head[version_at..version_at + size_of::<u32>()].try_into().unwrap());
        Ok((version == FORMAT).then(|| {
            u64::from_ne_bytes(head[uid_at..uid_at + size_of::<u64>()].try_into().unwrap())
        }))
    })
}

/// What a look for this process's attachment of a region found.
enum Found {
    Attached(Arc<Proc>),
    /// No attachment, so this thread attaches the region. PROCS is still
    /// held, and the claim ends when the attach is done.
    Claimed(MutexGuard<'static, Procs>, Claim),
}

/// The mark in `attaching` of a region that this thread attaches.
struct Claim {
    mark: (u64, u64),
    fork_gen: u64,
}

/// The attachment of fork generation `fork_gen` that `find` picks, or else a
/// claim on the region that `mark` names. One thread at a time attaches a
/// region, without PROCS held, so the others wait for its claim to end, as
/// they wait for an ended attachment of the region to close. A forked
/// child has none of the attachments of earlier generations, so they are
/// dropped from the lists first.
fn find_or_claim(mark: (u64, u64), fork_gen: u64, find: impl Fn(&Proc) -> bool) -> Found {
    let mut procs = PROCS.lock().unwrap();
    loop {
        procs.list.retain(|attached| attached.fork_gen == fork_gen);
        procs.attaching.retain(|&(_, g)| g == fork_gen);
        if let Some(attached) = procs.list.iter().find(|attached| find(attached)) {
            return Found::Attached(attached.clone());
        }
        if !procs.attaching.iter().any(|&(claimed, _)| claimed == mark) {
            break;
        }
        procs = ATTACHED.wait(procs).unwrap();
    }
    procs.attaching.push((mark, fork_gen));
    Found::Claimed(procs, Claim { mark, fork_gen })
}

impl Claim {
    /// Ends the claim, and lists the attachment that the attach made.
    fn finish(self, result: Result<Arc<Proc>, c_int>) -> Result<Arc<Proc>, c_int> {
        let mut procs = PROCS.lock().unwrap();
        procs.attaching.retain(|&entry| entry != (self.mark, self.fork_gen));
        if let Ok(attached) = &result {
            procs.list.push(attached.clone());
        }
        ATTACHED.notify_all();
        result
    }
}

/// The region at `path`, found by file id without a second open. Closing a
/// second descriptor would drop this process's record locks (byte_lock).
/// The attach may end dead owners first, or wait for another process that
/// does.
fn get_proc(path: &Path) -> Result<Arc<Proc>, c_int> {
    let dir = sys::region_dir(path)?;
    match sys::region_socket_key(&dir) {
        Ok(Some(via)) => return get_proc_handout(dir, via),
        Ok(None) => {}
        Err(err) => {
            unsafe { libc::close(dir.fd) };
            return Err(err);
        }
    }
    let key = match sys::region_file_key(&dir) {
        Ok(file_key) => file_key,
        Err(err) => {
            unsafe { libc::close(dir.fd) };
            return Err(err);
        }
    };
    let fork_gen = FORK_GEN.load(Relaxed);
    match find_or_claim(key, fork_gen, |attached| attached.key == key) {
        Found::Attached(attached) => {
            unsafe { libc::close(dir.fd) };
            Ok(attached)
        }
        Found::Claimed(procs, claim) => {
            drop(procs);
            claim.finish(map_region_at(dir).and_then(|region| proc_on(region, key, None, fork_gen)))
        }
    }
}

/// The owner of this process in mapped region `region`.
fn proc_on(
    region: tnl_core::layout::Region,
    key: (u64, u64),
    via: Option<(u64, u64)>,
    fork_gen: u64,
) -> Result<Arc<Proc>, c_int> {
    // Only the engine's tests make a daemon-mode region.
    if region.fixed.daemon != 0 {
        return Err(-libc::EPROTOTYPE);
    }
    let engine = Engine::new(region, false);
    let (slot, gen) = engine.proc_attach(unsafe { libc::getpid() })?;
    let closing = Closing { key: via.unwrap_or(key), fork_gen, armed: AtomicBool::new(false) };
    Ok(Arc::new(Proc {
        engine,
        key,
        via,
        fork_gen,
        slot,
        gen,
        ctx_count: Mutex::new(0),
        left: Mutex::new(Vec::new()),
        closing,
    }))
}

/// Does `fd` still name the file `key`? A forked child may have closed an
/// inherited descriptor, and its number may name another file now.
fn fd_names(fd: i32, key: (u64, u64)) -> bool {
    sys::fd_key(fd) == Ok(key)
}

/// Closes an unused descriptor that came from a daemon. A descriptor of a
/// region this process holds stays open for good, since closing it would
/// drop the region's record locks (S10.6).
fn put_away(fd: i32) {
    let Ok(key) = sys::fd_key(fd) else {
        return;
    };
    let procs = PROCS.lock().unwrap();
    if !procs.list.iter().any(|x| x.key == key) && !procs.handouts.iter().any(|h| h.key == key) {
        unsafe { libc::close(fd) };
    }
}

/// The region behind handout socket `via` in `dir` (S10.6). It uses a
/// descriptor that this process holds, or that its parent held before the
/// fork. Otherwise the daemon sends one. One thread asks at a time.
fn get_proc_handout(dir: sys::RegionDir, via: (u64, u64)) -> Result<Arc<Proc>, c_int> {
    let fork_gen = FORK_GEN.load(Relaxed);
    let (procs, claim) = match find_or_claim(via, fork_gen, |attached| attached.via == Some(via)) {
        Found::Attached(attached) => {
            unsafe { libc::close(dir.fd) };
            return Ok(attached);
        }
        Found::Claimed(procs, claim) => (procs, claim),
    };
    let known = procs
        .handouts
        .iter()
        .find(|h| h.via == via && fd_names(h.fd, h.key))
        .map(|h| (h.fd, h.id, h.size, h.key));
    drop(procs);
    let got = match known {
        Some(handout) => Ok(handout),
        None => ask(&dir),
    };
    unsafe { libc::close(dir.fd) };
    let result = got.and_then(|(fd, id, size, key)| {
        let result = map_region_fd(fd, id, size)
            .and_then(|result| proc_on(result, key, Some(via), fork_gen));
        match &result {
            Ok(_) if known.is_none() => {
                PROCS.lock().unwrap().handouts.push(Handout { via, fd, id, size, key })
            }
            Err(_) if known.is_none() => put_away(fd),
            _ => {}
        }
        result
    });
    claim.finish(result)
}

/// Asks the daemon at the socket in `dir` for the region. Returns its
/// descriptor, id, size and (dev, ino).
fn ask(dir: &sys::RegionDir) -> Result<(i32, u64, u64, (u64, u64)), c_int> {
    use tnl_core::handout;
    let mut fds = Vec::new();
    let result = handout::ask_at(dir.fd, &dir.base, 0, &mut fds).and_then(|reply| {
        if reply.format != FORMAT || reply.flags & handout::HANDOUT_READ_ONLY != 0 {
            return Err(-libc::EPROTO);
        }
        let key = sys::fd_key(fds[0])?;
        Ok((fds[0], reply.id, reply.size, key))
    });
    if result.is_err() {
        for fd in fds {
            put_away(fd);
        }
    }
    result
}

/// tnlockd's own attach to the region with id `id` in memfd `fd`, which it
/// made, took from a holder or got back from the service manager. Returns
/// a context, as tnl_attach does. The descriptor is never closed.
pub fn attach_fd(fd: i32, id: u64) -> Result<*mut c_void, c_int> {
    let key = sys::fd_key(fd)?;
    let mut state: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut state) } != 0 {
        return Err(-sys::errno());
    }
    let size = state.st_size as u64;
    loop {
        let fork_gen = FORK_GEN.load(Relaxed);
        let proc = match find_or_claim(key, fork_gen, |attached| attached.key == key) {
            Found::Attached(attached) => attached,
            Found::Claimed(procs, claim) => {
                drop(procs);
                let result = map_region_fd(fd, id, size)
                    .and_then(|region| proc_on(region, key, None, fork_gen));
                claim.finish(result)?
            }
        };
        match attach_ctx(proc) {
            Ok(attached) => return Ok(Box::into_raw(attached) as *mut c_void),
            Err(None) => continue,
            Err(Some(err)) => return Err(err),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_attach(path: *const c_char, out: *mut *mut c_void) -> c_int {
    // S10.8: the config is read before the window opens, so that the window
    // already has the key the attach tags its mapping with.
    read_config();
    let _window = Window::open();
    if out.is_null() {
        return -libc::EINVAL;
    }
    let region = match path_arg(path) {
        Ok(region) => region,
        Err(err) => return err,
    };
    loop {
        let proc = match get_proc(region) {
            Ok(attached) => attached,
            Err(err) => return err,
        };
        match attach_ctx(proc) {
            Ok(attached) => {
                unsafe { *out = Box::into_raw(attached) as *mut c_void };
                return 0;
            }
            // Another thread's last detach ended the owner meanwhile.
            Err(None) => continue,
            Err(Some(err)) => return err,
        }
    }
}

/// A new context of `proc`, or Err(None) if its owner ended first.
fn attach_ctx(proc: Arc<Proc>) -> Result<Box<Ctx>, Option<c_int>> {
    let mut count = proc.ctx_count.lock().unwrap();
    if *count == ENDED {
        return Err(None);
    }
    let (ctx, ctx_gen) = match proc.engine.ctx_attach(proc.slot, proc.gen) {
        Ok(slot) => slot,
        Err(err) => {
            drop(count);
            release_if_idle(&proc);
            return Err(Some(err));
        }
    };
    let event_fd = match bell::make() {
        Ok((fd, id)) => {
            bell::publish(&proc.engine.ctx_s(ctx).local.bell, fd, id);
            fd
        }
        Err(err) => {
            proc.engine.ctx_detach(&Caller::new(proc.slot, proc.gen, ctx, ctx_gen), ctx, ctx_gen);
            drop(count);
            release_if_idle(&proc);
            return Err(Some(err));
        }
    };
    *count += 1;
    drop(count);
    let caller = Caller::new(proc.slot, proc.gen, ctx, ctx_gen);
    Ok(Box::new(Ctx {
        fork_gen: proc.fork_gen,
        engine: &proc.engine as *const Engine,
        caller,
        scratch: Scratch::new(),
        event_fd,
        calls: 0,
        opens: Vec::new(),
        moving: false,
        proc_: proc,
    }))
}

/// Ends the owner when no context is left. S1.5: this happens before detach
/// returns. Attaches of the region then wait until its descriptors close.
fn release_if_idle(proc: &Arc<Proc>) {
    let mut procs = PROCS.lock().unwrap();
    let mut count = proc.ctx_count.lock().unwrap();
    if *count != 0 {
        return;
    }
    let Some(index) = procs.list.iter().position(|x| Arc::ptr_eq(x, proc)) else {
        return;
    };
    let gone = procs.list.remove(index);
    *count = ENDED;
    procs.attaching.push((proc.closing.key, proc.fork_gen));
    proc.closing.armed.store(true, Relaxed);
    // The end runs without PROCS, which a fork takes first (fork_prepare),
    // so a fork does not wait for the end. Meanwhile an attach of the
    // region waits for the Closing. A new context of this owner waits for
    // `ctx_count`. A child forked now finds the owner gone from its list.
    drop(procs);
    // The clean-up needs a context for its undo logs and slot cache. If
    // none is free, the owner ends as a dead one does, and the detach waits
    // for that end (S1.5).
    let opens = std::mem::take(&mut *proc.left.lock().unwrap());
    match proc.engine.ctx_attach(proc.slot, proc.gen) {
        Ok((ctx, ctx_gen)) => {
            let caller = Caller::new(proc.slot, proc.gen, ctx, ctx_gen);
            proc.engine.proc_end(&caller, Some(&opens));
        }
        Err(_) => {
            tnl_core::Platform::proc_unregister(&proc.engine.platform, &proc.engine, proc.slot);
            proc.engine.end_detached(proc.slot, proc.gen, Some(&opens));
        }
    }
    drop(count);
    drop(gone);
}

#[no_mangle]
pub unsafe extern "C" fn tnl_detach(ctx: *mut c_void) {
    let _window = Window::open();
    if ctx.is_null() {
        return;
    }
    let context = unsafe { Box::from_raw(ctx as *mut Ctx) };
    // S1.3: in a forked child, detach only frees local memory.
    if context.fork_gen != FORK_GEN.load(Relaxed) {
        unsafe { libc::close(context.event_fd) };
        return;
    }
    let proc = context.proc_.clone();
    // The context's end retires the doorbell (unbell) before the eventfd closes.
    proc.engine.ctx_detach(&context.caller, context.caller.ctx, context.caller.ctx_gen);
    unsafe { libc::close(context.event_fd) };
    let last = {
        let mut count = proc.ctx_count.lock().unwrap();
        proc.left.lock().unwrap().extend_from_slice(&context.opens);
        *count -= 1;
        *count == 0
    };
    drop(context);
    if last {
        release_if_idle(&proc);
    }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_open(
    ctx: *mut c_void,
    req: *const OpenReq,
    res: *mut OpenRes,
) -> c_int {
    let _window = Window::open();
    // The handle comes back only in `res`. Without it, the open could never
    // be closed.
    if res.is_null() {
        return -libc::EINVAL;
    }
    // No handle from an earlier call survives a failure (S1.4).
    unsafe { *res = OpenRes::default() };
    let context = ctx!(ctx);
    if req.is_null() {
        return -libc::EINVAL;
    }
    let req = unsafe { &*req };
    // S3.0: convert the kind's fields. The engine reads the rest of the
    // request in place.
    let mut args = KindArgs::default();
    let status = tnl_core::req::kind_args(req, &mut args);
    if status != TNL_OK {
        return status;
    }
    let kind_args = &args;
    if req.blob.len > 0 && req.blob.data.is_null() {
        return TNL_INVALID;
    }
    // S11.1: the path and the tag are read only when one has a length. Most
    // opens have neither. A path past PATH_MAX is taken whole, for the checks
    // of moves and holds, and the open keeps its stored part.
    let names = if req.path.len | req.tag.len == 0 {
        Names::NONE
    } else {
        let (path_len, tag_len) = (req.path.len as usize, req.tag.len as usize);
        // A tag that long is refused anyway, so a test of the joined lengths
        // is the same test. It reuses the join above at no cost.
        if (path_len | tag_len) > LONGEST_PATH
            || tag_len > TAG_MAX
            || path_len > 0 && req.path.data.is_null()
            || tag_len > 0 && req.tag.data.is_null()
        {
            return TNL_INVALID;
        }
        let part = |p: *const c_void, len: usize| {
            if len == 0 {
                &[][..]
            } else {
                unsafe { std::slice::from_raw_parts(p as *const u8, len) }
            }
        };
        Names { path: part(req.path.data, path_len), tag: part(req.tag.data, tag_len) }
    };
    let blob: &[u8] = if req.blob.len == 0 {
        &[]
    } else if req.blob.len as usize > BLOB_MAX {
        return TNL_INVALID;
    } else {
        unsafe { std::slice::from_raw_parts(req.blob.data as *const u8, req.blob.len as usize) }
    };
    // S6.5: owner data is bounded as the blob is.
    let owner_data: &[u8] = if req.owner_data.len == 0 {
        &[]
    } else if req.owner_data.len as usize > OWNER_DATA_MAX || req.owner_data.data.is_null() {
        return TNL_INVALID;
    } else {
        let (data, len) = (req.owner_data.data as *const u8, req.owner_data.len as usize);
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    let kept = tnl_core::opens::Kept { blob, owner_data };
    let engine = eng(context);
    context.tick();
    // S3.8: an open of a name that another context reserved waits for its
    // creator. The posted request carries no key, so this comes first.
    if req.name_key != 0 && req.flags & OPEN_CREATED == 0 {
        let mut wait_token = 0;
        let status = engine.reserved_wait(
            &context.caller,
            &mut context.scratch,
            req.name_key,
            &mut wait_token,
        );
        if status != TNL_OK {
            unsafe { *res = OpenRes { token: wait_token, ..OpenRes::default() } };
            return status;
        }
    }
    let mut result = OpenRes::default();
    // A request whose blob, names and owner data do not fit in a mailbox runs
    // here. So does an I/O open, whose bytes the posted request has no room
    // for.
    let fits = blob.len() + names.path.len() + names.tag.len() + owner_data.len()
        <= tnl_core::layout::MBOX_DATA
        && kind_args.flags & OPEN_IO == 0;
    let status = if COMBINE && fits {
        let stripe = engine.file_place(&req.file).1;
        let mut served = None;
        let status = engine.combine(
            &context.caller,
            &mut context.scratch,
            stripe,
            tnl_core::mbox::OPCODE_OPEN,
            &mut |c, s| engine.open_req(c, s, req, kind_args, &kept, &names, &mut result),
            &|mailbox: &mut Payload| {
                put(&mut mailbox.words, 0, &OpenArgs::join(req, kind_args));
                // `pad` and the 4 bytes after it carry the lengths of the names
                // and of the owner data (mbox.rs).
                mailbox.words[tnl_core::mbox::NAMES_WORD] =
                    tnl_core::layout::lens_pack(names.path.len(), names.tag.len()) as u64
                        | (owner_data.len() as u64) << 32;
                let (blob_len, path_len) = (blob.len(), names.path.len());
                let names_end = blob_len + path_len + names.tag.len();
                mailbox.data[..blob_len].copy_from_slice(blob);
                mailbox.data[blob_len..blob_len + path_len].copy_from_slice(names.path);
                mailbox.data[blob_len + path_len..names_end].copy_from_slice(names.tag);
                mailbox.data[names_end..names_end + owner_data.len()].copy_from_slice(owner_data);
            },
            // After a combiner's RUN_BY_POSTER the open reran here, so keep
            // that result.
            &mut |status: i32, body: &Payload| {
                if status != RUN_BY_POSTER {
                    served = Some(get::<OpenRes>(&body.words, FIRST_RESULT));
                }
            },
        );
        if let Some(answer) = served {
            result = answer;
        }
        status
    } else {
        engine.open_req(
            &context.caller,
            &mut context.scratch,
            req,
            kind_args,
            &kept,
            &names,
            &mut result,
        )
    };
    if status == TNL_OK && result.handle != 0 {
        track(context, result.handle);
        // S3.8: the creator's open is made, so its reservation ends.
        if req.flags & OPEN_CREATED != 0 && req.name_key != 0 {
            engine.create_end(&context.caller, &mut context.scratch, req.name_key);
        }
    }
    unsafe { *res = result };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_name_key(parent: *const FileId, name: Datum, flags: u32) -> u64 {
    let Some(parent_id) = (unsafe { parent.as_ref() }) else {
        return 0;
    };
    let bytes: &[u8] = if name.len == 0 || name.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(name.data as *const u8, name.len as usize) }
    };
    tnl_core::creates::name_key(parent_id, bytes, flags)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_create_begin(ctx: *mut c_void, key: u64, token: *mut u64) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    context.tick();
    let mut wait_token = 0u64;
    let status = engine.create_begin(&context.caller, &mut context.scratch, key, &mut wait_token);
    unsafe { write_out(token, &wait_token) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_dir_change(
    ctx: *mut c_void,
    dir: *const FileId,
    except: *const Key,
    what: u32,
    token: *mut u64,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let Some(dir_id) = (unsafe { dir.as_ref() }) else {
        return -libc::EINVAL;
    };
    let except_key = unsafe { except.as_ref() }.copied().unwrap_or_default();
    let engine = eng(context);
    context.tick();
    let mut wait_token = 0u64;
    let status = engine.dir_change(
        &context.caller,
        &mut context.scratch,
        dir_id,
        &except_key,
        what,
        &mut wait_token,
    );
    unsafe { write_out(token, &wait_token) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_dir_change_end(
    ctx: *mut c_void,
    dir: *const FileId,
    except: *const Key,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let Some(dir_id) = (unsafe { dir.as_ref() }) else {
        return -libc::EINVAL;
    };
    let except_key = unsafe { except.as_ref() }.copied().unwrap_or_default();
    let engine = eng(context);
    context.tick();
    engine.dir_change_end(&context.caller, &mut context.scratch, dir_id, &except_key)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_dir_deleg(
    ctx: *mut c_void,
    dir: *const FileId,
    client: *const Key,
    break_ms: u32,
    granted: *mut u32,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let (Some(dir_id), Some(client_key)) = (unsafe { dir.as_ref() }, unsafe { client.as_ref() })
    else {
        return -libc::EINVAL;
    };
    let engine = eng(context);
    context.tick();
    let mut state = 0u32;
    let status = engine.dir_deleg(
        &context.caller,
        &mut context.scratch,
        dir_id,
        client_key,
        break_ms,
        &mut state,
    );
    unsafe { write_out(granted, &state) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_create_end(ctx: *mut c_void, key: u64) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    context.tick();
    engine.create_end(&context.caller, &mut context.scratch, key)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_open_upgrade(
    ctx: *mut c_void,
    handle: u64,
    flags: u32,
    share_access: u32,
    share_deny: u32,
    res: *mut OpenRes,
) -> c_int {
    let _window = Window::open();
    // No result from an earlier call survives a failure (S1.4).
    unsafe { write_out(res, &OpenRes::default()) };
    let context = ctx!(ctx);
    let engine = eng(context);
    context.tick();
    let mut result = OpenRes::default();
    let status = engine.open_upgrade(
        &context.caller,
        &mut context.scratch,
        handle,
        flags,
        share_access,
        share_deny,
        &mut result,
    );
    unsafe { write_out(res, &result) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_open_downgrade(
    ctx: *mut c_void,
    handle: u64,
    share_access: u32,
    share_deny: u32,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    context.tick();
    engine.open_downgrade(&context.caller, handle, share_access, share_deny)
}

/// The stripe on which a call through handle `handle` combines, or None to
/// run the call here. The stripe is a hint, which the engine checks again
/// under the stripe's lock.
fn combining_stripe(engine: &Engine, handle: u64) -> Option<u32> {
    if COMBINE {
        engine.handle_stripe(handle)
    } else {
        None
    }
}

/// The C result of a close or of a delete's take. Its path points into the
/// context's scratch, which keeps it until the context's next call.
#[inline(always)]
fn close_result(result: &CloseRes, path: &[u8]) -> CloseResC {
    let path_len = (result.path_len as usize).min(path.len());
    CloseResC {
        delete_cookie: result.delete_cookie,
        flags: result.flags,
        pad: 0,
        path: if path_len == 0 { Datum::default() } else { Datum::of(&path[..path_len]) },
    }
}

/// Gives a close that a combiner served the delete path that the mailbox
/// could not hold. The combiner named the path's file in the mailbox's
/// words, and that file's delete is this process's now (S3.5), so the path
/// is read from it.
#[cold]
#[inline(never)]
fn delete_path_from_file(engine: &Engine, context: &mut Ctx, result: &mut CloseRes) {
    // The combiner wrote the words before it marked the post done, and only
    // this context posts to its mailbox.
    let words = unsafe { &(*(*engine.mbox(context.caller.ctx)).body.get()).words };
    let file = get::<FileId>(words, CLOSE_FILE_WORD);
    let mut taken = CloseRes::default();
    let cookie = result.delete_cookie;
    engine.delete_take(&context.caller, &mut context.scratch, &file, cookie, &mut taken);
    result.path_len = taken.path_len;
}

#[no_mangle]
pub unsafe extern "C" fn tnl_close(ctx: *mut c_void, handle: u64, res: *mut CloseResC) -> c_int {
    unsafe { close_handle(ctx, handle, 0, res) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_close_flags(
    ctx: *mut c_void,
    handle: u64,
    flags: u32,
    res: *mut CloseResC,
) -> c_int {
    unsafe { close_handle(ctx, handle, flags, res) }
}

/// tnl_close and tnl_close_flags. A close with flags is rare, since it is for
/// a directory that is not empty or for an open whose connection ended. So it
/// is never posted to a combiner.
#[inline(always)]
unsafe fn close_handle(ctx: *mut c_void, handle: u64, flags: u32, res: *mut CloseResC) -> c_int {
    let _window = Window::open();
    // No flags from an earlier call survive a failure (S1.4).
    unsafe { write_out(res, &CloseResC::default()) };
    let context = ctx!(ctx);
    if flags & !(CLOSE_NOT_EMPTY | CLOSE_ORPHAN | CLOSE_ORPHAN_ANY) != 0
        || flags & (CLOSE_ORPHAN | CLOSE_ORPHAN_ANY) == CLOSE_ORPHAN | CLOSE_ORPHAN_ANY
    {
        return TNL_INVALID;
    }
    let engine = eng(context);
    context.tick();
    let mut result = CloseRes::default();
    if handle != 0 {
        untrack(context, handle);
    }
    if context.moving && handle != 0 {
        context.moving = engine.moving_closing(&context.caller, &mut context.scratch, handle);
    }
    // The path of a delete ends in `context.scratch.path`, which the result
    // points into. The close leaves it there. A combiner serves the closes of
    // other contexts into a spare (mbox.rs). The path of a close that another
    // context served comes back in the mailbox, or when the mailbox cannot
    // hold it, from the file whose delete is this process's now (S3.5).
    let stripe = if handle != 0 && flags == 0 { combining_stripe(engine, handle) } else { None };
    let status = match stripe {
        Some(stripe) => {
            let (mut served, mut posted) = (None, Vec::new());
            let status = engine.combine(
                &context.caller,
                &mut context.scratch,
                stripe,
                tnl_core::mbox::OPCODE_CLOSE,
                &mut |c, s| engine.close(c, s, handle, &mut result),
                &|mailbox: &mut Payload| mailbox.words[tnl_core::mbox::HANDLE_WORD] = handle,
                &mut |status: i32, body: &Payload| {
                    if status != RUN_BY_POSTER {
                        let answer = get::<CloseRes>(&body.words, FIRST_RESULT);
                        let path_len = answer.path_len as usize;
                        if path_len != 0 && path_len <= MBOX_DATA {
                            posted.extend_from_slice(&body.data[..path_len]);
                        }
                        served = Some(answer);
                    }
                },
            );
            if let Some(answer) = served {
                result = answer;
                context.scratch.path = posted;
                if result.path_len as usize > MBOX_DATA {
                    delete_path_from_file(engine, context, &mut result);
                }
            }
            status
        }
        None if flags == CLOSE_NOT_EMPTY => {
            engine.close_not_empty(&context.caller, &mut context.scratch, handle, &mut result)
        }
        None if flags != 0 => {
            engine.close_orphan(&context.caller, &mut context.scratch, handle, flags, &mut result)
        }
        None => engine.close(&context.caller, &mut context.scratch, handle, &mut result),
    };
    if status != TNL_OK && engine.my_open(&context.caller, handle) != 0 {
        // The close failed and the handle is still open, so track it again.
        track(context, handle);
    }
    if result.flags != 0 {
        unsafe { write_out(res, &close_result(&result, &context.scratch.path)) };
    }
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_close_finish(
    ctx: *mut c_void,
    file: *const FileId,
    cookie: u64,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let file = file_id!(file);
    let engine = eng(context);
    context.tick();
    engine.close_finish(&context.caller, &mut context.scratch, file, cookie)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_delete_take(
    ctx: *mut c_void,
    file: *const FileId,
    cookie: u64,
    res: *mut CloseResC,
) -> c_int {
    let _window = Window::open();
    unsafe { write_out(res, &CloseResC::default()) };
    let context = ctx!(ctx);
    if res.is_null() {
        return -libc::EINVAL;
    }
    let file = file_id!(file);
    let engine = eng(context);
    context.tick();
    let mut result = CloseRes::default();
    let status =
        engine.delete_take(&context.caller, &mut context.scratch, file, cookie, &mut result);
    if status == TNL_OK {
        unsafe { *res = close_result(&result, &context.scratch.path) };
    }
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_delete_ctx(ctx: *mut c_void, on: Bool) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    eng(context).delete_ctx(&context.caller, on != 0)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_set_delete(
    ctx: *mut c_void,
    handle: u64,
    on: Bool,
    token: *mut u64,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    context.tick();
    let mut wait_token = 0u64;
    let status = engine.set_delete(
        &context.caller,
        &mut context.scratch,
        handle,
        on != 0,
        !token.is_null(),
        &mut wait_token,
    );
    unsafe { write_out(token, &wait_token) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_break_ack(
    ctx: *mut c_void,
    file: *const FileId,
    kind: u32,
    client: *const Key,
    lease: *const Key,
    state: u32,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let (Some(client), Some(lease)) = (unsafe { client.as_ref() }, unsafe { lease.as_ref() })
    else {
        return -libc::EINVAL;
    };
    let file = file_id!(file);
    let engine = eng(context);
    context.tick();
    engine.break_ack(&context.caller, &mut context.scratch, file, kind, client, lease, state)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_break(
    ctx: *mut c_void,
    handle: u64,
    what: u32,
    token: *mut u64,
) -> c_int {
    if what & BREAK_NO_HOLD != 0 {
        // As tnl_io_check's, the fast path only reads the region, so it
        // opens no window (S10.8).
        if tnl_core::protect::taken().is_some() {
            return break_readable(ctx, handle, what, token);
        }
        return unsafe { break_fast(ctx, handle, what, token) };
    }
    unsafe { break_locked(ctx, handle, what, token, true) }
}

#[inline(never)]
unsafe extern "C" fn break_readable(
    ctx: *mut c_void,
    handle: u64,
    what: u32,
    token: *mut u64,
) -> c_int {
    tnl_core::protect::allow_reads();
    unsafe { break_fast(ctx, handle, what, token) }
}

/// The fast path of a break without a hold, on a quiet file (S4.7,
/// `Engine::break_fast`). As tnl_io_check's, one call in IO_SWEEP_EVERY
/// takes the locked path, which sweeps.
#[inline(always)]
unsafe fn break_fast(ctx: *mut c_void, handle: u64, what: u32, token: *mut u64) -> c_int {
    if !ctx.is_null() {
        let context = unsafe { &mut *(ctx as *mut Ctx) };
        context.calls = context.calls.wrapping_add(1);
        if context.fork_gen == FORK_GEN.load(Relaxed)
            && !context.calls.is_multiple_of(IO_SWEEP_EVERY)
            && tnl_core::grants::break_valid(what & !BREAK_NO_HOLD)
            && eng(context).break_fast(&context.caller, handle)
        {
            unsafe { write_out(token, &0u64) };
            return TNL_OK;
        }
    }
    unsafe { break_locked(ctx, handle, what, token, false) }
}

/// tnl_break under the file's lock. `tick` is false after the fast path,
/// which counted the call, and then it sweeps as tnl_io_check's slow path
/// does.
unsafe fn break_locked(
    ctx: *mut c_void,
    handle: u64,
    what: u32,
    token: *mut u64,
    tick: bool,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    if tick {
        context.tick();
    } else if context.calls.is_multiple_of(IO_SWEEP_EVERY) {
        engine.maybe_sweep(&context.caller);
    }
    let mut wait_token = 0u64;
    let status = engine.brk(
        &context.caller,
        &mut context.scratch,
        handle,
        what,
        !token.is_null(),
        &mut wait_token,
    );
    unsafe { write_out(token, &wait_token) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_break_end(ctx: *mut c_void, handle: u64) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    context.tick();
    engine.break_end(&context.caller, &mut context.scratch, handle)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_break_read(ctx: *mut c_void, handle: u64, token: *mut u64) -> c_int {
    tnl_break(ctx, handle, BREAK_DATA, token)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_grant_release(
    ctx: *mut c_void,
    file: *const FileId,
    client: *const Key,
    lease: *const Key,
    state: u32,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let (Some(client), Some(lease)) = (unsafe { client.as_ref() }, unsafe { lease.as_ref() })
    else {
        return -libc::EINVAL;
    };
    let file = file_id!(file);
    let engine = eng(context);
    context.tick();
    engine.grant_release(&context.caller, &mut context.scratch, file, client, lease, state)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_orphan_expired(ctx: *mut c_void, handle: u64, life_ms: u32) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    context.tick();
    // The handle stays in the context's list. Once it stops being this
    // process's open, the list skips it and drops it in time (track).
    engine.orphan_expired(&context.caller, &mut context.scratch, handle, life_ms)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_grace_end(ctx: *mut c_void, kind: u32, purged: *mut u64) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    context.tick();
    let mut count = 0;
    let status = engine.grace_end(&context.caller, &mut context.scratch, kind, &mut count);
    unsafe { write_out(purged, &count) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_break_extend(
    ctx: *mut c_void,
    file: *const FileId,
    client: *const Key,
    lease: *const Key,
    ms: u32,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let (Some(client), Some(lease)) = (unsafe { client.as_ref() }, unsafe { lease.as_ref() })
    else {
        return -libc::EINVAL;
    };
    let file = file_id!(file);
    let engine = eng(context);
    context.tick();
    engine.break_extend(&context.caller, &mut context.scratch, file, client, lease, ms)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_reconnect(
    ctx: *mut c_void,
    kind: u32,
    client: *const Key,
    cookie: u64,
    new_owner_data: *const Datum,
    res: *mut ReconnectRes,
) -> c_int {
    let _window = Window::open();
    if res.is_null() {
        return -libc::EINVAL;
    }
    // The results start at 0, and go back to 0 on a failure (S1.4, S6.4).
    // Clearing keeps the caller's buffers and their sizes.
    let result = unsafe { &mut *res };
    let clear = |result: &mut ReconnectRes| {
        *result = ReconnectRes {
            blob: result.blob,
            blob_len: result.blob_len,
            owner_data: result.owner_data,
            owner_len: result.owner_len,
            ..ReconnectRes::default()
        }
    };
    clear(result);
    let context = ctx!(ctx);
    if client.is_null() {
        return -libc::EINVAL;
    }
    // S6.5: new owner data is bounded as an open's is, and NULL keeps the
    // orphan's.
    let new_owner_data: Option<&[u8]> = match unsafe { new_owner_data.as_ref() } {
        None => None,
        Some(datum) if datum.len == 0 => Some(&[]),
        Some(datum) if datum.len as usize > OWNER_DATA_MAX || datum.data.is_null() => {
            return TNL_INVALID;
        }
        Some(datum) => {
            Some(unsafe { std::slice::from_raw_parts(datum.data as *const u8, datum.len as usize) })
        }
    };
    let engine = eng(context);
    context.tick();
    let blob = if result.blob.is_null() {
        None
    } else {
        Some(unsafe {
            std::slice::from_raw_parts_mut(
                result.blob as *mut u8,
                (result.blob_len as usize).min(BLOB_MAX),
            )
        })
    };
    let owner_data = if result.owner_data.is_null() {
        None
    } else {
        Some(unsafe {
            std::slice::from_raw_parts_mut(
                result.owner_data as *mut u8,
                (result.owner_len as usize).min(OWNER_DATA_MAX),
            )
        })
    };
    let status = engine.reconnect(
        &context.caller,
        &mut context.scratch,
        kind,
        unsafe { &*client },
        cookie,
        new_owner_data,
        result,
        blob,
        owner_data,
    );
    if status == TNL_OK && result.handle != 0 {
        track(context, result.handle);
    } else if status != TNL_OK {
        // A reconnect that was rolled back had filled them in. On
        // TNL_TOO_BIG, `blob_len` and `owner_len` keep the sizes stored.
        clear(result);
    }
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_token_wait(ctx: *mut c_void, token: u64, ms: *mut u32) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if ms.is_null() {
        return -libc::EINVAL;
    }
    let engine = eng(context);
    context.tick();
    unsafe { engine.token_wait(&context.caller, token, &mut *ms) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_wait_cancel(ctx: *mut c_void, file: *const FileId) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let file = file_id!(file);
    let engine = eng(context);
    context.tick();
    engine.wait_cancel(&context.caller, &mut context.scratch, file)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_orphan_get(
    ctx: *mut c_void,
    kind: u32,
    client: *const Key,
    cookie: u64,
    blob: *mut c_void,
    len: *mut u32,
    owner_data: *mut c_void,
    owner_len: *mut u32,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if client.is_null() || len.is_null() {
        return -libc::EINVAL;
    }
    let engine = eng(context);
    context.tick();
    let capacity = (unsafe { *len } as usize).min(BLOB_MAX);
    let out = (!blob.is_null())
        .then(|| unsafe { std::slice::from_raw_parts_mut(blob as *mut u8, capacity) });
    // S6.4: a NULL `owner_len` asks for no owner data.
    let owner_out = if owner_len.is_null() || owner_data.is_null() {
        None
    } else {
        let owner_capacity = (unsafe { *owner_len } as usize).min(OWNER_DATA_MAX);
        Some(unsafe { std::slice::from_raw_parts_mut(owner_data as *mut u8, owner_capacity) })
    };
    let (mut blob_len, mut owner_data_len) = (0, 0);
    let status = engine.orphan_get(
        &context.caller,
        &mut context.scratch,
        kind,
        unsafe { &*client },
        cookie,
        out,
        &mut blob_len,
        owner_out,
        &mut owner_data_len,
    );
    if status == TNL_OK || status == TNL_TOO_BIG {
        unsafe { *len = blob_len };
        if !owner_len.is_null() {
            unsafe { *owner_len = owner_data_len };
        }
    }
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_lock(
    ctx: *mut c_void,
    req: *const LockReq,
    token: *mut u64,
    conflict: *mut LockReq,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if req.is_null() {
        return -libc::EINVAL;
    }
    // The engine reads the request as it is, kind included (S7.1).
    let lock_req = unsafe { &*req };
    let engine = eng(context);
    context.tick();
    let mut wait_token = 0u64;
    let mut conflicting = LockReq::default();
    let want = !token.is_null();
    let caller = &context.caller;
    let status = match combining_stripe(engine, lock_req.handle) {
        Some(stripe) => {
            let (mut served_token, mut served_conflict) = (None, None);
            let status = engine.combine(
                caller,
                &mut context.scratch,
                stripe,
                tnl_core::mbox::OPCODE_LOCK,
                &mut |c, s| engine.lock(c, s, lock_req, want, &mut wait_token, &mut conflicting),
                &|mailbox: &mut Payload| {
                    put(&mut mailbox.words, 0, lock_req);
                    mailbox.words[tnl_core::mbox::LOCK_WANT_TOKEN_WORD] = want as u64;
                },
                &mut |status: i32, body: &Payload| {
                    if status != RUN_BY_POSTER {
                        served_token = Some(body.words[FIRST_RESULT]);
                        if status == TNL_LOCK_CONFLICT || status == TNL_BREAK_PENDING {
                            served_conflict = Some(get::<LockReq>(&body.words, FIRST_RESULT + 1));
                        }
                    }
                },
            );
            if let Some(answer) = served_token {
                wait_token = answer;
            }
            if let Some(answer) = served_conflict {
                conflicting = answer;
            }
            status
        }
        None => engine.lock(
            caller,
            &mut context.scratch,
            lock_req,
            want,
            &mut wait_token,
            &mut conflicting,
        ),
    };
    unsafe { write_out(token, &wait_token) };
    // A wait for a lock (TNL_LK_WAIT) describes the lock too. A wait for a
    // break gives a zeroed description (S7.7).
    if status == TNL_LOCK_CONFLICT || status == TNL_BREAK_PENDING {
        unsafe { write_out(conflict, &conflicting) };
    }
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_unlock(ctx: *mut c_void, req: *const LockReq) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if req.is_null() {
        return -libc::EINVAL;
    }
    let lock_req = unsafe { &*req };
    let engine = eng(context);
    context.tick();
    let caller = &context.caller;
    match combining_stripe(engine, lock_req.handle) {
        Some(stripe) => engine.combine(
            caller,
            &mut context.scratch,
            stripe,
            tnl_core::mbox::OPCODE_UNLOCK,
            &mut |c, s| engine.unlock(c, s, lock_req),
            &|m: &mut Payload| put(&mut m.words, 0, lock_req),
            &mut |_: i32, _: &Payload| {},
        ),
        None => engine.unlock(caller, &mut context.scratch, lock_req),
    }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_lock_test(
    ctx: *mut c_void,
    req: *const LockReq,
    conflict: *mut LockReq,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if req.is_null() {
        return -libc::EINVAL;
    }
    let lock_req = unsafe { &*req };
    let engine = eng(context);
    context.tick();
    let mut conflicting = LockReq::default();
    let status =
        engine.lock_test(&context.caller, &mut context.scratch, lock_req, &mut conflicting);
    if status == TNL_LOCK_CONFLICT {
        unsafe { write_out(conflict, &conflicting) };
    }
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_lock_test_file(
    ctx: *mut c_void,
    file: *const FileId,
    req: *const LockReq,
    conflict: *mut LockReq,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let Some(lock_req) = (unsafe { req.as_ref() }) else {
        return -libc::EINVAL;
    };
    let file = file_id!(file);
    let engine = eng(context);
    context.tick();
    let mut conflicting = LockReq::default();
    let status = engine.lock_test_file(
        &context.caller,
        &mut context.scratch,
        file,
        lock_req,
        &mut conflicting,
    );
    if status == TNL_LOCK_CONFLICT {
        unsafe { write_out(conflict, &conflicting) };
    }
    status
}

/// tnl_io_check takes its slow path, which looks for dead owners, once in this
/// many calls.
const IO_SWEEP_EVERY: u32 = 1024;

#[no_mangle]
pub unsafe extern "C" fn tnl_io_check(
    ctx: *mut c_void,
    handle: u64,
    owner: u64,
    off: u64,
    len: u64,
    write: Bool,
) -> c_int {
    // The fast path only reads the region, so it opens no window (S10.8).
    // With protection on, the check that the thread may read runs in a
    // function of its own, so the path without it calls nothing.
    if tnl_core::protect::taken().is_some() {
        return io_check_readable(ctx, handle, owner, off, len, write);
    }
    unsafe { io_check_fast(ctx, handle, owner, off, len, write) }
}

#[inline(never)]
unsafe extern "C" fn io_check_readable(
    ctx: *mut c_void,
    handle: u64,
    owner: u64,
    off: u64,
    len: u64,
    write: Bool,
) -> c_int {
    tnl_core::protect::allow_reads();
    unsafe { io_check_fast(ctx, handle, owner, off, len, write) }
}

/// The fast path of S7.8. One call in IO_SWEEP_EVERY takes the slow path,
/// which sweeps.
#[inline(always)]
unsafe fn io_check_fast(
    ctx: *mut c_void,
    handle: u64,
    owner: u64,
    off: u64,
    len: u64,
    write: Bool,
) -> c_int {
    if !ctx.is_null() {
        let context = unsafe { &mut *(ctx as *mut Ctx) };
        context.calls = context.calls.wrapping_add(1);
        if context.fork_gen == FORK_GEN.load(Relaxed)
            && !context.calls.is_multiple_of(IO_SWEEP_EVERY)
            && eng(context).io_fast(&context.caller, handle)
        {
            return TNL_OK;
        }
    }
    io_check_slow(ctx, handle, owner, off, len, write)
}

/// Runs when the file has locks, on an error, and now and then to check
/// for dead owners.
#[cold]
#[inline(never)]
unsafe extern "C" fn io_check_slow(
    ctx: *mut c_void,
    handle: u64,
    owner: u64,
    off: u64,
    len: u64,
    write: Bool,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let engine = eng(context);
    if context.calls.is_multiple_of(IO_SWEEP_EVERY) {
        engine.maybe_sweep(&context.caller);
    }
    engine.io_check(&context.caller, &mut context.scratch, handle, owner, off, len, write != 0)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_file_info_get(
    ctx: *mut c_void,
    file: *const FileId,
    out: *mut FileInfo,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if out.is_null() {
        return -libc::EINVAL;
    }
    let file = file_id!(file);
    let engine = eng(context);
    context.tick();
    unsafe { engine.file_info(&context.caller, &mut context.scratch, file, &mut *out) }
}

/// The record key a call names, which is a `Key` or a file (S8.1).
unsafe fn rec_key<T>(ptr: *const T, of: fn(&T) -> RecKey) -> Option<RecKey> {
    (!ptr.is_null()).then(|| of(unsafe { &*ptr }))
}

/// S2.1: an id whose pad is not 0 names no file.
fn bad_pad(file: *const FileId) -> bool {
    unsafe { file.as_ref() }.is_some_and(|file| file.pad != 0)
}

// Each record call opens its window first and runs one of these helpers
// inline. Out of line, the helper's result would have to be kept across
// the window's close, which costs instructions on every call.
#[inline(always)]
unsafe fn rec_put(ctx: *mut c_void, ns: u32, key: Option<RecKey>, val: Datum, flags: u32) -> c_int {
    let context = ctx!(ctx);
    let Some(key) = key else {
        return -libc::EINVAL;
    };
    if val.len > 0 && val.data.is_null() {
        return -libc::EINVAL;
    }
    if val.len > REC_MAX as u64 {
        return TNL_INVALID;
    }
    let engine = eng(context);
    context.tick();
    let bytes: &[u8] = if val.len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(val.data as *const u8, val.len as usize) }
    };
    engine.rec_put(&context.caller, ns, &key, bytes, flags)
}

#[inline(always)]
unsafe fn rec_get(
    ctx: *mut c_void,
    ns: u32,
    key: Option<RecKey>,
    buf: *mut c_void,
    len: *mut u32,
) -> c_int {
    let context = ctx!(ctx);
    let Some(key) = key else {
        return -libc::EINVAL;
    };
    if len.is_null() {
        return -libc::EINVAL;
    }
    let engine = eng(context);
    context.tick();
    // No value is longer than REC_MAX, so the slice claims no more than a
    // read can write.
    let capacity = (unsafe { *len } as usize).min(REC_MAX);
    let out: &mut [u8] = if capacity == 0 || buf.is_null() {
        &mut []
    } else {
        unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, capacity) }
    };
    engine.rec_get(&context.caller, ns, &key, out, unsafe { &mut *len })
}

#[inline(always)]
unsafe fn rec_del(ctx: *mut c_void, ns: u32, key: Option<RecKey>) -> c_int {
    let context = ctx!(ctx);
    let Some(key) = key else {
        return -libc::EINVAL;
    };
    let engine = eng(context);
    context.tick();
    engine.rec_del(&context.caller, ns, &key)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_rec_put(
    ctx: *mut c_void,
    ns: u32,
    key: *const Key,
    val: Datum,
    flags: u32,
) -> c_int {
    let _window = Window::open();
    unsafe { rec_put(ctx, ns, rec_key(key, RecKey::of_key), val, flags) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_rec_get(
    ctx: *mut c_void,
    ns: u32,
    key: *const Key,
    buf: *mut c_void,
    len: *mut u32,
) -> c_int {
    let _window = Window::open();
    unsafe { rec_get(ctx, ns, rec_key(key, RecKey::of_key), buf, len) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_rec_del(ctx: *mut c_void, ns: u32, key: *const Key) -> c_int {
    let _window = Window::open();
    unsafe { rec_del(ctx, ns, rec_key(key, RecKey::of_key)) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_rec_put_file(
    ctx: *mut c_void,
    ns: u32,
    file: *const FileId,
    val: Datum,
    flags: u32,
) -> c_int {
    let _window = Window::open();
    if bad_pad(file) {
        return TNL_INVALID;
    }
    unsafe { rec_put(ctx, ns, rec_key(file, RecKey::of_file), val, flags) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_rec_get_file(
    ctx: *mut c_void,
    ns: u32,
    file: *const FileId,
    buf: *mut c_void,
    len: *mut u32,
) -> c_int {
    let _window = Window::open();
    if bad_pad(file) {
        return TNL_INVALID;
    }
    unsafe { rec_get(ctx, ns, rec_key(file, RecKey::of_file), buf, len) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_rec_del_file(ctx: *mut c_void, ns: u32, file: *const FileId) -> c_int {
    let _window = Window::open();
    if bad_pad(file) {
        return TNL_INVALID;
    }
    unsafe { rec_del(ctx, ns, rec_key(file, RecKey::of_file)) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_stream_hash(name: Datum) -> u64 {
    // No name to read means the empty name.
    let bytes: &[u8] = if name.len == 0 || name.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(name.data as *const u8, name.len as usize) }
    };
    tnl_core::hash::stream_hash(bytes)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_event_fd(ctx: *mut c_void) -> c_int {
    let context = ctx!(ctx);
    context.event_fd
}

/// tnl_events polls for at most this long at a time, so that a waiting
/// caller still sweeps (S1.6).
const POLL_SLICE_MS: i32 = 1000;

#[no_mangle]
pub unsafe extern "C" fn tnl_events(
    ctx: *mut c_void,
    ev: *mut Event,
    max: c_int,
    timeout_ms: c_int,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if ev.is_null() || max <= 0 {
        return -libc::EINVAL;
    }
    let engine = eng(context);
    context.tick();
    let out = unsafe { std::slice::from_raw_parts_mut(ev, max as usize) };
    let ctx_index = context.caller.ctx;
    let deadline = if timeout_ms > 0 { sys::now_ms() + timeout_ms as u64 } else { 0 };
    loop {
        bell::drain(context.event_fd);
        engine.bell_reset(ctx_index);
        let popped =
            engine.pop_events(ctx_index, context.caller.identity, context.caller.shard, out);
        // The eventfd stays readable while events are left (S9.1).
        if engine.has_events(ctx_index) {
            engine.ring_with(ctx_index, || bell::wake(context.event_fd));
        }
        if popped > 0 {
            return popped as c_int;
        }
        if timeout_ms == 0 {
            return 0;
        }
        let wait = if timeout_ms < 0 {
            POLL_SLICE_MS
        } else {
            let now = sys::now_ms();
            if now >= deadline {
                return 0;
            }
            (deadline - now).min(POLL_SLICE_MS as u64) as i32
        };
        sys::poll_in(context.event_fd, wait);
        engine.maybe_sweep(&context.caller);
    }
}
