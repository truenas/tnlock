// SPDX-License-Identifier: LGPL-3.0-or-later
//! Rust wrappers for the tnlock calls the tools use, through the linked-in
//! direct library. A context detaches when it is dropped. Listings take
//! closures. The only pointers the wrappers pass to the C calls are their
//! own C strings and structs, and the context. Each stays valid for the
//! call.

use crate::direct;
use std::ffi::{c_int, c_void, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use tnl_core::abi::*;

/// The bytes of `datum`, or none if its `len` is 0 or its `data` is NULL.
///
/// # Safety
/// `datum` must hold its bytes for `'a`. A listing's datums do so while its
/// callback runs.
pub unsafe fn bytes<'a>(datum: &Datum) -> &'a [u8] {
    if datum.len == 0 || datum.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(datum.data as *const u8, datum.len as usize) }
    }
}

/// The name of a TNL_* result, or the text of -errno.
pub fn strerror(status: i32) -> String {
    let name = match status {
        TNL_OK => "ok",
        TNL_SHARING_VIOLATION => "sharing violation",
        TNL_DELETE_PENDING => "delete pending",
        TNL_BREAK_PENDING => "break pending",
        TNL_LOCK_CONFLICT => "lock conflict",
        TNL_NOT_LOCKED => "not locked",
        TNL_NOT_FOUND => "not found",
        TNL_EXISTS => "exists",
        TNL_ACCESS_DENIED => "access denied",
        TNL_INVALID => "invalid",
        TNL_RANGE => "range",
        TNL_TOO_BIG => "too big",
        TNL_NOT_BREAKING => "not breaking",
        TNL_UNAVAILABLE => "unavailable",
        TNL_RESOURCES => "resources",
        TNL_MOVED => "moved",
        TNL_BUSY => "busy",
        errno if errno < 0 => return std::io::Error::from_raw_os_error(-errno).to_string(),
        other => return format!("result {}", other),
    };
    name.to_string()
}

/// A path as the C calls take it. Its bytes need not be UTF-8.
fn cpath(path: &Path) -> Result<CString, i32> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| -libc::EINVAL)
}

pub fn serve(path: impl AsRef<Path>, cfg: &Config) -> i32 {
    match cpath(path.as_ref()) {
        Ok(c_path) => unsafe { direct::tnl_serve(c_path.as_ptr(), cfg) },
        Err(err) => err,
    }
}

pub fn shutdown(path: impl AsRef<Path>) -> i32 {
    match cpath(path.as_ref()) {
        Ok(c_path) => unsafe { direct::tnl_shutdown(c_path.as_ptr()) },
        Err(err) => err,
    }
}

pub fn variant() -> String {
    unsafe { std::ffi::CStr::from_ptr(direct::tnl_name()) }.to_string_lossy().into_owned()
}

pub struct Ctx {
    raw: *mut c_void,
}

type Cb<'a, T> = &'a mut dyn FnMut(&T) -> i32;

extern "C" fn tramp<T>(item: *const T, arg: *mut c_void) -> c_int {
    let callback = unsafe { &mut *(arg as *mut Cb<'_, T>) };
    callback(unsafe { &*item })
}

impl Ctx {
    pub fn attach(path: impl AsRef<Path>) -> Result<Ctx, i32> {
        let c_path = cpath(path.as_ref())?;
        let mut raw = std::ptr::null_mut();
        match unsafe { direct::tnl_attach(c_path.as_ptr(), &mut raw) } {
            0 => Ok(Ctx { raw }),
            err => Err(err),
        }
    }

    /// tnlockd's own context on the memfd region it keeps. `fd` holds the
    /// region with id `id` and is never closed (ARCHITECTURE.DAEMON.md).
    pub fn attach_fd(fd: i32, id: u64) -> Result<Ctx, i32> {
        direct::attach_fd(fd, id).map(|p| Ctx { raw: p })
    }

    /// The context for the C calls.
    pub fn raw(&self) -> *mut c_void {
        self.raw
    }

    /// The engine behind the context and its caller, for tnlockd's scrub
    /// and for tests. None in a forked child.
    pub fn engine(&self) -> Option<(&tnl_core::Engine, tnl_core::Caller)> {
        unsafe { direct::engine_of(self.raw) }
    }

    pub fn set_tag(&self, tag: &[u8]) -> i32 {
        unsafe { direct::tnl_set_tag(self.raw, Datum::of(tag)) }
    }

    pub fn forall(&self, flags: u32, cursor: &mut Cursor, mut callback: Cb<'_, FileList>) -> i32 {
        let arg = &mut callback as *mut Cb<'_, FileList> as *mut c_void;
        unsafe { direct::tnl_forall(self.raw, flags, cursor, Some(tramp::<FileList>), arg) }
    }

    pub fn rec_forall(&self, ns: u32, cursor: &mut Cursor, mut callback: Cb<'_, RecInfo>) -> i32 {
        let arg = &mut callback as *mut Cb<'_, RecInfo> as *mut c_void;
        unsafe { direct::tnl_rec_forall(self.raw, ns, cursor, Some(tramp::<RecInfo>), arg) }
    }

    pub fn proc_forall(&self, mut callback: Cb<'_, ProcInfo>) -> i32 {
        let arg = &mut callback as *mut Cb<'_, ProcInfo> as *mut c_void;
        unsafe { direct::tnl_proc_forall(self.raw, Some(tramp::<ProcInfo>), arg) }
    }

    pub fn stats(&self) -> Result<Stats, i32> {
        let mut snapshot =
            Stats { size: std::mem::size_of::<Stats>() as u32, ..Default::default() };
        match unsafe { direct::tnl_stats_get(self.raw, &mut snapshot) } {
            0 => Ok(snapshot),
            err => Err(err),
        }
    }

    pub fn maintain(&self) -> i32 {
        unsafe { direct::tnl_maintain(self.raw) }
    }

    /// The pids of the attached processes, except this one.
    pub fn others(&self) -> Result<Vec<i32>, i32> {
        let mut pids = Vec::new();
        match self.proc_forall(&mut |info| {
            if info.flags & PI_SELF == 0 {
                pids.push(info.pid);
            }
            0
        }) {
            0 => Ok(pids),
            err => Err(err),
        }
    }

    pub fn purge_orphan(&self, kind: u32, client: &Key, cookie: u64) -> i32 {
        unsafe { direct::tnl_purge_orphan(self.raw, kind, client, cookie) }
    }

    /// Calls tnl_fsid_revoke (S11.6), and returns its counts of grants and
    /// of orphans (tnl_revoke_res).
    pub fn fsid_revoke(&self, fsid: u64, flags: u32) -> Result<RevokeRes, i32> {
        let mut result = RevokeRes::default();
        match unsafe { direct::tnl_fsid_revoke(self.raw, fsid, flags, &mut result) } {
            0 => Ok(result),
            err => Err(err),
        }
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe { direct::tnl_detach(self.raw) };
    }
}
