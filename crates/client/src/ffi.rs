// SPDX-License-Identifier: MIT
//! The calls of include/tnlock.h and include/tnlock_iter.h, as the
//! library exports them. build.rs links it.

use std::ffi::{c_char, c_int, c_void};
use tnl_abi::*;

/// tnl_ctx, which only the library sees into.
#[repr(C)]
pub struct RawCtx {
    _private: [u8; 0],
}

pub type Cb<T> = extern "C" fn(*const T, *mut c_void) -> c_int;

extern "C" {
    pub fn tnl_stream_hash(name: Datum) -> u64;
    pub fn tnl_name_key(parent: *const FileId, name: Datum, flags: u32) -> u64;
    pub fn tnl_info() -> u32;
    pub fn tnl_serve(path: *const c_char, cfg: *const Config) -> c_int;
    pub fn tnl_attach(path: *const c_char, out: *mut *mut RawCtx) -> c_int;
    pub fn tnl_detach(ctx: *mut RawCtx);
    pub fn tnl_open(ctx: *mut RawCtx, req: *const OpenReq, res: *mut OpenRes) -> c_int;
    pub fn tnl_open_upgrade(
        ctx: *mut RawCtx,
        handle: u64,
        flags: u32,
        share_access: u32,
        share_deny: u32,
        res: *mut OpenRes,
    ) -> c_int;
    pub fn tnl_open_downgrade(
        ctx: *mut RawCtx,
        handle: u64,
        share_access: u32,
        share_deny: u32,
    ) -> c_int;
    pub fn tnl_close(ctx: *mut RawCtx, handle: u64, res: *mut CloseResC) -> c_int;
    pub fn tnl_close_flags(ctx: *mut RawCtx, handle: u64, flags: u32, res: *mut CloseResC)
        -> c_int;
    pub fn tnl_set_delete(ctx: *mut RawCtx, handle: u64, on: Bool, token: *mut u64) -> c_int;
    pub fn tnl_break_ack(
        ctx: *mut RawCtx,
        file: *const FileId,
        kind: u32,
        client: *const Key,
        lease: *const Key,
        state: u32,
    ) -> c_int;
    pub fn tnl_break(ctx: *mut RawCtx, handle: u64, what: u32, token: *mut u64) -> c_int;
    pub fn tnl_token_wait(ctx: *mut RawCtx, token: u64, wait_ms: *mut u32) -> c_int;
    pub fn tnl_wait_cancel(ctx: *mut RawCtx, file: *const FileId) -> c_int;
    pub fn tnl_break_read(ctx: *mut RawCtx, handle: u64, token: *mut u64) -> c_int;
    pub fn tnl_break_end(ctx: *mut RawCtx, handle: u64) -> c_int;
    pub fn tnl_close_finish(ctx: *mut RawCtx, file: *const FileId, cookie: u64) -> c_int;
    pub fn tnl_create_begin(ctx: *mut RawCtx, key: u64, token: *mut u64) -> c_int;
    pub fn tnl_create_end(ctx: *mut RawCtx, key: u64) -> c_int;
    pub fn tnl_dir_change(
        ctx: *mut RawCtx,
        dir: *const FileId,
        except: *const Key,
        what: u32,
        token: *mut u64,
    ) -> c_int;
    pub fn tnl_dir_change_end(ctx: *mut RawCtx, dir: *const FileId, except: *const Key) -> c_int;
    pub fn tnl_dir_deleg(
        ctx: *mut RawCtx,
        dir: *const FileId,
        client: *const Key,
        break_ms: u32,
        granted: *mut u32,
    ) -> c_int;
    pub fn tnl_delete_ctx(ctx: *mut RawCtx, on: Bool) -> c_int;
    pub fn tnl_delete_take(
        ctx: *mut RawCtx,
        file: *const FileId,
        cookie: u64,
        res: *mut CloseResC,
    ) -> c_int;
    pub fn tnl_break_extend(
        ctx: *mut RawCtx,
        file: *const FileId,
        client: *const Key,
        lease: *const Key,
        extend_ms: u32,
    ) -> c_int;
    pub fn tnl_grant_release(
        ctx: *mut RawCtx,
        file: *const FileId,
        client: *const Key,
        lease: *const Key,
        state: u32,
    ) -> c_int;
    pub fn tnl_reconnect(
        ctx: *mut RawCtx,
        kind: u32,
        client: *const Key,
        cookie: u64,
        new_owner_data: *const Datum,
        res: *mut ReconnectRes,
    ) -> c_int;
    pub fn tnl_orphan_get(
        ctx: *mut RawCtx,
        kind: u32,
        client: *const Key,
        cookie: u64,
        blob: *mut c_void,
        len: *mut u32,
        owner_data: *mut c_void,
        owner_len: *mut u32,
    ) -> c_int;
    pub fn tnl_lock(
        ctx: *mut RawCtx,
        req: *const LockReq,
        token: *mut u64,
        conflict: *mut LockReq,
    ) -> c_int;
    pub fn tnl_unlock(ctx: *mut RawCtx, req: *const LockReq) -> c_int;
    pub fn tnl_lock_test(ctx: *mut RawCtx, req: *const LockReq, conflict: *mut LockReq) -> c_int;
    pub fn tnl_lock_test_file(
        ctx: *mut RawCtx,
        file: *const FileId,
        req: *const LockReq,
        conflict: *mut LockReq,
    ) -> c_int;
    pub fn tnl_io_check(
        ctx: *mut RawCtx,
        handle: u64,
        owner: u64,
        off: u64,
        len: u64,
        write: Bool,
    ) -> c_int;
    pub fn tnl_file_info_get(ctx: *mut RawCtx, file: *const FileId, out: *mut FileInfo) -> c_int;
    pub fn tnl_rec_put(
        ctx: *mut RawCtx,
        namespace: u32,
        key: *const Key,
        val: Datum,
        flags: u32,
    ) -> c_int;
    pub fn tnl_rec_get(
        ctx: *mut RawCtx,
        namespace: u32,
        key: *const Key,
        buf: *mut c_void,
        len: *mut u32,
    ) -> c_int;
    pub fn tnl_rec_del(ctx: *mut RawCtx, namespace: u32, key: *const Key) -> c_int;
    pub fn tnl_rec_put_file(
        ctx: *mut RawCtx,
        namespace: u32,
        file: *const FileId,
        val: Datum,
        flags: u32,
    ) -> c_int;
    pub fn tnl_rec_get_file(
        ctx: *mut RawCtx,
        namespace: u32,
        file: *const FileId,
        buf: *mut c_void,
        len: *mut u32,
    ) -> c_int;
    pub fn tnl_rec_del_file(ctx: *mut RawCtx, namespace: u32, file: *const FileId) -> c_int;
    pub fn tnl_event_fd(ctx: *mut RawCtx) -> c_int;
    pub fn tnl_events(ctx: *mut RawCtx, events: *mut Event, max: c_int, timeout_ms: c_int)
        -> c_int;
    pub fn tnl_open_set_path(
        ctx: *mut RawCtx,
        handle: u64,
        path: Datum,
        moves: u64,
        token: *mut u64,
    ) -> c_int;
    pub fn tnl_moves(ctx: *mut RawCtx) -> u64;
    pub fn tnl_path_moving(
        ctx: *mut RawCtx,
        file: *const FileId,
        new: Datum,
        token: *mut u64,
    ) -> c_int;
    pub fn tnl_open_set_tag(ctx: *mut RawCtx, handle: u64, tag: Datum) -> c_int;
    pub fn tnl_path_moved(
        ctx: *mut RawCtx,
        file: *const FileId,
        old: Datum,
        new: Datum,
        flags: u32,
    ) -> c_int;
    pub fn tnl_open_below_end(ctx: *mut RawCtx) -> c_int;
    pub fn tnl_open_below(
        ctx: *mut RawCtx,
        dir: Datum,
        flags: u32,
        count: *mut u64,
        token: *mut u64,
    ) -> c_int;
    pub fn tnl_set_tag(ctx: *mut RawCtx, tag: Datum) -> c_int;
    pub fn tnl_purge_orphan(ctx: *mut RawCtx, kind: u32, client: *const Key, cookie: u64) -> c_int;
    pub fn tnl_orphan_expired(ctx: *mut RawCtx, handle: u64, life_ms: u32) -> c_int;
    pub fn tnl_grace_end(ctx: *mut RawCtx, kind: u32, purged: *mut u64) -> c_int;

    pub fn tnl_forall(
        ctx: *mut RawCtx,
        flags: u32,
        cursor: *mut Cursor,
        callback: Cb<FileList>,
        arg: *mut c_void,
    ) -> c_int;
    pub fn tnl_file_opens(
        ctx: *mut RawCtx,
        file: *const FileId,
        callback: Cb<OpenInfo>,
        arg: *mut c_void,
    ) -> c_int;
    pub fn tnl_file_locks(
        ctx: *mut RawCtx,
        file: *const FileId,
        callback: Cb<LockInfo>,
        arg: *mut c_void,
    ) -> c_int;
    pub fn tnl_rec_forall(
        ctx: *mut RawCtx,
        namespace: u32,
        cursor: *mut Cursor,
        callback: Cb<RecInfo>,
        arg: *mut c_void,
    ) -> c_int;
    pub fn tnl_proc_forall(ctx: *mut RawCtx, callback: Cb<ProcInfo>, arg: *mut c_void) -> c_int;
}
