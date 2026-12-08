// SPDX-License-Identifier: LGPL-3.0-or-later
// The calls of S11 (names and tags, moves, listings, stats, housekeeping
// and revoke) and of S3.9 (the opens below a directory and announced
// moves). A listing copies the caller and the engine out of the context,
// so its callback may use the context for other calls meanwhile.

type FileCb = extern "C" fn(*const FileList, *mut c_void) -> c_int;
type OpenCb = extern "C" fn(*const OpenInfo, *mut c_void) -> c_int;
type LockCb = extern "C" fn(*const LockInfo, *mut c_void) -> c_int;
type RecCb = extern "C" fn(*const RecInfo, *mut c_void) -> c_int;
type ProcCb = extern "C" fn(*const ProcInfo, *mut c_void) -> c_int;

/// The bytes of `datum`, or None if its `len` passes `max` or its `data` is
/// NULL with a `len` above 0.
fn bytes_in<'a>(datum: Datum, max: usize) -> Option<&'a [u8]> {
    if datum.len > max as u64 || datum.len > 0 && datum.data.is_null() {
        return None;
    }
    Some(if datum.len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(datum.data as *const u8, datum.len as usize) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn tnl_open_set_path(
    ctx: *mut c_void,
    handle: u64,
    path: Datum,
    moves: u64,
    token: *mut u64,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let Some(path_bytes) = bytes_in(path, LONGEST_PATH) else {
        return TNL_INVALID;
    };
    context.tick();
    let caller = context.caller;
    let mut wait_token = 0;
    let status = eng(context).set_name(
        &caller,
        &mut context.scratch,
        handle,
        Some(path_bytes),
        None,
        moves,
        &mut wait_token,
    );
    unsafe { write_out(token, &wait_token) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_moves(ctx: *mut c_void) -> u64 {
    // A count of 0 checks nothing, and the next call through a context that
    // is NULL or a forked child's fails anyway.
    if ctx.is_null() {
        return 0;
    }
    let context = unsafe { &*(ctx as *const Ctx) };
    if context.fork_gen != FORK_GEN.load(Relaxed) {
        return 0;
    }
    // The count is one load, so the call opens no window (S10.8).
    if tnl_core::protect::taken().is_some() {
        return moves_readable(eng(context));
    }
    eng(context).moves()
}

/// tnl_moves with protection on, where the thread may first need the right
/// to read.
#[inline(never)]
fn moves_readable(engine: &Engine) -> u64 {
    tnl_core::protect::allow_reads();
    engine.moves()
}

#[no_mangle]
pub unsafe extern "C" fn tnl_path_moving(
    ctx: *mut c_void,
    file: *const FileId,
    new: Datum,
    token: *mut u64,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let Some(file_id) = (unsafe { file.as_ref() }) else {
        return -libc::EINVAL;
    };
    let Some(new_path) = bytes_in(new, LONGEST_PATH) else {
        return TNL_INVALID;
    };
    context.tick();
    let caller = context.caller;
    let mut wait_token = 0;
    let status =
        eng(context).path_moving(&caller, &mut context.scratch, file_id, new_path, &mut wait_token);
    if status == TNL_OK && !new_path.is_empty() {
        context.moving = true;
    }
    unsafe { write_out(token, &wait_token) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_path_moved(
    ctx: *mut c_void,
    file: *const FileId,
    old: Datum,
    new: Datum,
    flags: u32,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let (Some(old_path), Some(new_path)) =
        (bytes_in(old, LONGEST_PATH), bytes_in(new, LONGEST_PATH))
    else {
        return TNL_INVALID;
    };
    let file_id = unsafe { file.as_ref() };
    context.tick();
    let caller = context.caller;
    eng(context).path_moved(&caller, &mut context.scratch, file_id, old_path, new_path, flags)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_open_below(
    ctx: *mut c_void,
    dir: Datum,
    flags: u32,
    count: *mut u64,
    token: *mut u64,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let Some(dir_path) = bytes_in(dir, PATH_MAX) else {
        return TNL_INVALID;
    };
    context.tick();
    let caller = context.caller;
    let (mut open_count, mut wait_token) = (0, 0);
    let status = eng(context).open_below(
        &caller,
        &mut context.scratch,
        dir_path,
        flags,
        &mut open_count,
        &mut wait_token,
    );
    unsafe { write_out(count, &open_count) };
    unsafe { write_out(token, &wait_token) };
    status
}

#[no_mangle]
pub unsafe extern "C" fn tnl_open_below_end(ctx: *mut c_void) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    context.tick();
    let caller = context.caller;
    eng(context).open_below_end(&caller, &mut context.scratch)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_open_set_tag(ctx: *mut c_void, handle: u64, tag: Datum) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let Some(tag_bytes) = bytes_in(tag, TAG_MAX) else {
        return TNL_INVALID;
    };
    context.tick();
    let caller = context.caller;
    eng(context).set_name(&caller, &mut context.scratch, handle, None, Some(tag_bytes), 0, &mut 0)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_set_tag(ctx: *mut c_void, tag: Datum) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    let Some(tag_bytes) = bytes_in(tag, OWNER_TAG_MAX) else {
        return TNL_INVALID;
    };
    eng(context).set_owner_tag(&context.caller, tag_bytes)
}

/// The engine and caller of a context, for a listing.
macro_rules! lister {
    ($p:expr) => {{
        let context = ctx!($p);
        (eng(context), context.caller)
    }};
}

/// The status that the C caller gets. A combiner never runs these calls, so
/// none of them needs the rerun that RUN_BY_POSTER asks for.
fn public_status(status: c_int) -> c_int {
    if status == RUN_BY_POSTER {
        -libc::EAGAIN
    } else {
        status
    }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_forall(
    ctx: *mut c_void,
    flags: u32,
    cursor: *mut Cursor,
    callback: Option<FileCb>,
    arg: *mut c_void,
) -> c_int {
    let window = Window::open();
    let (engine, caller) = lister!(ctx);
    let Some(callback) = callback else {
        return -libc::EINVAL;
    };
    let mut own = Cursor::default();
    let walk_cursor = if cursor.is_null() { &mut own } else { unsafe { &mut *cursor } };
    // S10.8: the callback is server code, which must not write the region.
    public_status(engine.forall(&caller, flags, walk_cursor, &mut |f| {
        let _closed = window.suspend();
        callback(f, arg)
    }))
}

/// Hands each open or each lock of one file to `callback` (S11.2), as
/// `entries` picks them out of the file's listing.
unsafe fn file_entries<T>(
    window: &Window,
    ctx: *mut c_void,
    file: *const FileId,
    what: u32,
    entries: impl Fn(&FileList) -> (*const T, u32),
    callback: Option<extern "C" fn(*const T, *mut c_void) -> c_int>,
    arg: *mut c_void,
) -> c_int {
    let (engine, caller) = lister!(ctx);
    let Some(callback) = callback else {
        return -libc::EINVAL;
    };
    let file = file_id!(file);
    public_status(engine.file_list(&caller, file, what, &mut |listing| {
        let _closed = window.suspend();
        let (first, count) = entries(listing);
        for i in 0..count as usize {
            let status = callback(unsafe { first.add(i) }, arg);
            if status != 0 {
                return status;
            }
        }
        TNL_OK
    }))
}

#[no_mangle]
pub unsafe extern "C" fn tnl_file_opens(
    ctx: *mut c_void,
    file: *const FileId,
    callback: Option<OpenCb>,
    arg: *mut c_void,
) -> c_int {
    let window = Window::open();
    let opens = |listing: &FileList| (listing.opens, listing.info.opens);
    unsafe { file_entries(&window, ctx, file, LIST_OPENS, opens, callback, arg) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_file_locks(
    ctx: *mut c_void,
    file: *const FileId,
    callback: Option<LockCb>,
    arg: *mut c_void,
) -> c_int {
    let window = Window::open();
    let locks = |listing: &FileList| (listing.locks, listing.info.locks);
    unsafe { file_entries(&window, ctx, file, LIST_LOCKS, locks, callback, arg) }
}

#[no_mangle]
pub unsafe extern "C" fn tnl_rec_forall(
    ctx: *mut c_void,
    ns: u32,
    cursor: *mut Cursor,
    callback: Option<RecCb>,
    arg: *mut c_void,
) -> c_int {
    let window = Window::open();
    let (engine, caller) = lister!(ctx);
    let Some(callback) = callback else {
        return -libc::EINVAL;
    };
    let mut own = Cursor::default();
    let walk_cursor = if cursor.is_null() { &mut own } else { unsafe { &mut *cursor } };
    public_status(engine.rec_forall(&caller, ns, walk_cursor, &mut |r| {
        let _closed = window.suspend();
        callback(r, arg)
    }))
}

#[no_mangle]
pub unsafe extern "C" fn tnl_proc_forall(
    ctx: *mut c_void,
    callback: Option<ProcCb>,
    arg: *mut c_void,
) -> c_int {
    let window = Window::open();
    let (engine, caller) = lister!(ctx);
    let Some(callback) = callback else {
        return -libc::EINVAL;
    };
    public_status(engine.proc_forall(&caller, &mut |p| {
        let _closed = window.suspend();
        callback(p, arg)
    }))
}

#[no_mangle]
pub unsafe extern "C" fn tnl_stats_get(ctx: *mut c_void, out: *mut Stats) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if out.is_null() {
        return -libc::EINVAL;
    }
    // The caller's struct may be shorter because it comes from an older
    // build, so fill only what it has.
    let size = unsafe { (*out).size } as usize;
    if size < 8 {
        return -libc::EINVAL;
    }
    let len = size.min(std::mem::size_of::<Stats>());
    let mut snapshot = Stats::default();
    eng(context).stats(&mut snapshot);
    snapshot.size = len as u32;
    unsafe {
        std::ptr::copy_nonoverlapping(&snapshot as *const Stats as *const u8, out as *mut u8, len)
    };
    TNL_OK
}

#[no_mangle]
pub unsafe extern "C" fn tnl_maintain(ctx: *mut c_void) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    eng(context).maintain(&context.caller)
}

#[no_mangle]
pub unsafe extern "C" fn tnl_purge_orphan(
    ctx: *mut c_void,
    kind: u32,
    client: *const Key,
    cookie: u64,
) -> c_int {
    let _window = Window::open();
    let context = ctx!(ctx);
    if client.is_null() {
        return -libc::EINVAL;
    }
    context.tick();
    let caller = context.caller;
    public_status(eng(context).purge_orphan(
        &caller,
        &mut context.scratch,
        kind,
        unsafe { &*client },
        cookie,
    ))
}

#[no_mangle]
pub unsafe extern "C" fn tnl_fsid_revoke(
    ctx: *mut c_void,
    fsid: u64,
    flags: u32,
    res: *mut RevokeRes,
) -> c_int {
    let _window = Window::open();
    // No counts from an earlier call survive a failure.
    unsafe { write_out(res, &RevokeRes::default()) };
    let context = ctx!(ctx);
    context.tick();
    let caller = context.caller;
    let mut result = RevokeRes::default();
    let status = eng(context).fsid_revoke(&caller, &mut context.scratch, fsid, flags, &mut result);
    unsafe { write_out(res, &result) };
    public_status(status)
}
