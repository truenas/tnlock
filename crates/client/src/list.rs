// SPDX-License-Identifier: MIT
//! Listings, which are walks of files, opens, locks, records and processes
//! (S11.2, S11.3). A walk calls a closure with a view into its buffer. The
//! view lives only through that call, so nothing it lends outlives the
//! buffer. The closure returns `ControlFlow::Break` to stop the walk.

use crate::{ffi, Ctx, Error, Result};
use std::any::Any;
use std::ffi::{c_int, c_void};
use std::ops::{ControlFlow, Deref};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use tnl_abi::{
    Cursor, Datum, FileId, FileInfo, FileList, GrantInfo, LockInfo, OpenInfo, ProcInfo, RecInfo,
    TNL_OK,
};

/// The bytes of a datum that the library handed a walk's callback.
///
/// # Safety
/// `datum` must come from the walk's buffer, and the bytes are good only
/// until the callback returns.
unsafe fn bytes(datum: &Datum) -> &[u8] {
    if datum.len == 0 || datum.data.is_null() {
        return &[];
    }
    unsafe { std::slice::from_raw_parts(datum.data.cast::<u8>(), datum.len as usize) }
}

/// The `count` entries at `ptr` that a walk's buffer holds, or none.
///
/// # Safety
/// The rules for `bytes` apply here too.
unsafe fn entries<'a, T>(ptr: *const T, count: u32) -> &'a [T] {
    if ptr.is_null() || count == 0 {
        return &[];
    }
    unsafe { std::slice::from_raw_parts(ptr, count as usize) }
}

/// One file in a [`Ctx::forall`] walk, read at one instant (S11.2).
#[derive(Clone, Copy)]
pub struct FileView<'a> {
    raw: &'a FileList,
}

impl<'a> FileView<'a> {
    pub fn file(&self) -> FileId {
        self.raw.file
    }

    /// The file's counts. `opens`, `grants` and `locks` are also the
    /// lengths of what the walk read of each.
    pub fn info(&self) -> FileInfo {
        self.raw.info
    }

    /// With `FILE_DELETE_PENDING`, the cookie of the open that set it.
    pub fn delete_cookie(&self) -> u64 {
        self.raw.delete_cookie
    }

    /// The file's opens, if the walk asked for them (`LIST_OPENS`).
    pub fn opens(&self) -> impl Iterator<Item = OpenView<'a>> {
        unsafe { entries(self.raw.opens, self.raw.info.opens) }.iter().map(OpenView)
    }

    /// The file's grants, if the walk asked for them (`LIST_GRANTS`).
    pub fn grants(&self) -> &'a [GrantInfo] {
        unsafe { entries(self.raw.grants, self.raw.info.grants) }
    }

    /// The file's locks, if the walk asked for them (`LIST_LOCKS`).
    pub fn locks(&self) -> impl Iterator<Item = LockView<'a>> {
        unsafe { entries(self.raw.locks, self.raw.info.locks) }.iter().map(LockView)
    }
}

/// An open in a listing. Its fixed fields come through `Deref`.
#[derive(Clone, Copy)]
pub struct OpenView<'a>(&'a OpenInfo);

impl Deref for OpenView<'_> {
    type Target = OpenInfo;
    fn deref(&self) -> &OpenInfo {
        self.0
    }
}

impl<'a> OpenView<'a> {
    /// The server's name for the file (S11.1).
    pub fn path(&self) -> &'a [u8] {
        unsafe { bytes(&self.0.path) }
    }

    /// The server's own tag for the open (S11.1).
    pub fn tag(&self) -> &'a [u8] {
        unsafe { bytes(&self.0.tag) }
    }

    /// The tag of the process that holds the open (S11.1).
    pub fn owner_tag(&self) -> &'a [u8] {
        unsafe { bytes(&self.0.owner_tag) }
    }

    /// What the process that made the open kept with it (S6.5).
    pub fn owner_data(&self) -> &'a [u8] {
        unsafe { bytes(&self.0.owner_data) }
    }
}

/// A byte-range lock in a listing. Its fixed fields come through `Deref`.
#[derive(Clone, Copy)]
pub struct LockView<'a>(&'a LockInfo);

impl Deref for LockView<'_> {
    type Target = LockInfo;
    fn deref(&self) -> &LockInfo {
        self.0
    }
}

impl<'a> LockView<'a> {
    /// The tag of the process that holds the lock (S11.1).
    pub fn owner_tag(&self) -> &'a [u8] {
        unsafe { bytes(&self.0.owner_tag) }
    }
}

/// A record in a listing (S11.3). Its fixed fields come through `Deref`.
#[derive(Clone, Copy)]
pub struct RecView<'a>(&'a RecInfo);

impl Deref for RecView<'_> {
    type Target = RecInfo;
    fn deref(&self) -> &RecInfo {
        self.0
    }
}

impl<'a> RecView<'a> {
    pub fn val(&self) -> &'a [u8] {
        unsafe { bytes(&self.0.val) }
    }

    /// The tag of the process that owns the record, for one put with
    /// `REC_OWNED` (S11.1).
    pub fn owner_tag(&self) -> &'a [u8] {
        unsafe { bytes(&self.0.owner_tag) }
    }
}

/// A process in a listing. Its fixed fields come through `Deref`.
#[derive(Clone, Copy)]
pub struct ProcView<'a>(&'a ProcInfo);

impl Deref for ProcView<'_> {
    type Target = ProcInfo;
    fn deref(&self) -> &ProcInfo {
        self.0
    }
}

impl<'a> ProcView<'a> {
    /// The process's tag (S11.1).
    pub fn owner_tag(&self) -> &'a [u8] {
        unsafe { bytes(&self.0.owner_tag) }
    }
}

/// What a callback returns to stop its walk, which the walk returns. No
/// result and no -errno is this large.
const STOP: c_int = c_int::MAX;

struct Walk<F> {
    visit: F,
    panic: Option<Box<dyn Any + Send>>,
}

/// The library's callback for one entry of type `T`.
extern "C" fn call<T, F: FnMut(&T) -> ControlFlow<()>>(item: *const T, arg: *mut c_void) -> c_int {
    // `arg` is the Walk that `walk` passed, which outlives the walk.
    let state = unsafe { &mut *arg.cast::<Walk<F>>() };
    let Some(item) = (unsafe { item.as_ref() }) else {
        return 0;
    };
    // A panic must not unwind through the library. It stops the walk,
    // and `walk` raises it again in the caller.
    match catch_unwind(AssertUnwindSafe(|| (state.visit)(item))) {
        Ok(ControlFlow::Continue(())) => 0,
        Ok(ControlFlow::Break(())) => STOP,
        Err(payload) => {
            state.panic = Some(payload);
            STOP
        }
    }
}

fn walk<T, F: FnMut(&T) -> ControlFlow<()>>(
    visit: F,
    run: impl FnOnce(ffi::Cb<T>, *mut c_void) -> c_int,
) -> Result<()> {
    let mut state = Walk { visit, panic: None };
    let status = run(call::<T, F>, (&mut state as *mut Walk<F>).cast());
    if let Some(payload) = state.panic {
        resume_unwind(payload);
    }
    match status {
        TNL_OK | STOP => Ok(()),
        status => Err(Error::of(status)),
    }
}

fn cursor_ptr(cursor: Option<&mut Cursor>) -> *mut Cursor {
    cursor.map_or(std::ptr::null_mut(), |cursor| cursor as *mut Cursor)
}

impl Ctx {
    /// Walks every file that has state (S11.2). `flags` (`LIST_*`) says
    /// what each view carries besides the counts. A file that has state
    /// from the walk's start to its end is seen once. `cursor` starts
    /// zeroed, and lets a later walk resume where this one stopped.
    pub fn forall(
        &mut self,
        flags: u32,
        cursor: Option<&mut Cursor>,
        mut visit: impl FnMut(FileView<'_>) -> ControlFlow<()>,
    ) -> Result<()> {
        let (ctx, raw_cursor) = (self.as_mut_ptr(), cursor_ptr(cursor));
        walk(
            |x: &FileList| visit(FileView { raw: x }),
            |callback, arg| unsafe { ffi::tnl_forall(ctx, flags, raw_cursor, callback, arg) },
        )
    }

    /// Walks the opens of one file (S11.2).
    pub fn file_opens(
        &mut self,
        file: &FileId,
        mut visit: impl FnMut(OpenView<'_>) -> ControlFlow<()>,
    ) -> Result<()> {
        let ctx = self.as_mut_ptr();
        walk(
            |x: &OpenInfo| visit(OpenView(x)),
            |callback, arg| unsafe { ffi::tnl_file_opens(ctx, file, callback, arg) },
        )
    }

    /// Walks the byte-range locks of one file (S11.2).
    pub fn file_locks(
        &mut self,
        file: &FileId,
        mut visit: impl FnMut(LockView<'_>) -> ControlFlow<()>,
    ) -> Result<()> {
        let ctx = self.as_mut_ptr();
        walk(
            |x: &LockInfo| visit(LockView(x)),
            |callback, arg| unsafe { ffi::tnl_file_locks(ctx, file, callback, arg) },
        )
    }

    /// Walks the records of namespace `namespace` (S11.3). `cursor` works as
    /// for [`Ctx::forall`].
    pub fn rec_forall(
        &mut self,
        namespace: u32,
        cursor: Option<&mut Cursor>,
        mut visit: impl FnMut(RecView<'_>) -> ControlFlow<()>,
    ) -> Result<()> {
        let (ctx, raw_cursor) = (self.as_mut_ptr(), cursor_ptr(cursor));
        walk(
            |x: &RecInfo| visit(RecView(x)),
            |callback, arg| unsafe {
                ffi::tnl_rec_forall(ctx, namespace, raw_cursor, callback, arg)
            },
        )
    }

    /// Walks the processes attached to the region (S11.2).
    pub fn proc_forall(
        &mut self,
        mut visit: impl FnMut(ProcView<'_>) -> ControlFlow<()>,
    ) -> Result<()> {
        let ctx = self.as_mut_ptr();
        walk(
            |x: &ProcInfo| visit(ProcView(x)),
            |callback, arg| unsafe { ffi::tnl_proc_forall(ctx, callback, arg) },
        )
    }
}
