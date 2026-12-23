// SPDX-License-Identifier: MIT
//! Safe Rust calls into libtnlock, for file servers written in Rust.
//!
//! The library is the C ABI of `include/tnlock.h` and `tnlock_iter.h`.
//! This crate links it (`libtnlock.so`) rather than compiling the engine
//! in. A Rust server therefore runs the same engine as every other process
//! on the region. A fix to the library ships without a rebuild of the
//! server. Section numbers are SPEC.md's.
//!
//! A [`Ctx`] is one thread's handle on the region. Any thread may use it,
//! one at a time (S1.2), so it moves between threads but is never
//! shared. A request never waits for a break. It fails with
//! [`Error::BreakPending`]. The retry comes as an event on the context's
//! descriptor ([`Ctx::event_fd`]).
//!
//! The library does no I/O on the files it keeps state for (S1.7), and
//! neither does this crate. The server makes each [`FileId`] from its
//! own stat of the file. It does its own reads, writes and unlinks.

mod ffi;
mod list;

pub use list::{FileView, LockView, OpenView, ProcView, RecView};
pub use tnl_abi::{
    Config, Cursor, Event, FileId, FileInfo, GrantInfo, Key, LocalOpen, LockReq, Nfs4Open, Smb2Open,
};
pub use tnl_abi::{
    ACC_APPEND_DATA, ACC_DELETE, ACC_DELETE_CHILD, ACC_EXECUTE, ACC_READ_ATTRIBUTES,
    ACC_READ_CONTROL, ACC_READ_DATA, ACC_READ_EA, ACC_SYNCHRONIZE, ACC_SYSTEM_SECURITY, ACC_VALID,
    ACC_WRITE_ATTRIBUTES, ACC_WRITE_DAC, ACC_WRITE_DATA, ACC_WRITE_EA, ACC_WRITE_OWNER,
    BELOW_BREAK, BELOW_HOLD, BLOB_MAX, BREAK_ATTR, BREAK_DATA, BREAK_NAME, BREAK_NO_HOLD,
    BREAK_SECURITY, CACHE_HANDLE, CACHE_READ, CACHE_WRITE, CLOSE_DELETE, CLOSE_DELETE_FILE,
    CLOSE_NOT_EMPTY, CLOSE_ORPHAN, CLOSE_ORPHANED, CLOSE_ORPHAN_ANY, DIR_ENTRY, DIR_NAMES, EVF_ACK,
    EVF_TIMEOUT, EV_BREAK, EV_DELETE, EV_PURGED, EV_RETRY, FILE_DELETE_PENDING, GI_BREAKING,
    GI_DELEG, GI_OPLOCK, GI_ORPHAN, INFO_DAEMON, KIND_LOCAL, KIND_NFS4, KIND_SMB2, LIST_GRANTS,
    LIST_LOCKS, LIST_OPENS, LK_ALLOC, LK_EXCL, LK_MINE, LK_WAIT, LOCK_POSIX, LOCK_WINDOWS,
    NAME_CASELESS, NS_RESERVED, NS_SESSION, NS_SHARE, OI_BREAKING, OI_MINE, OI_ORPHAN, OPEN_ALLOC,
    OPEN_CREATED, OPEN_DELETE_ON_CLOSE, OPEN_DIR, OPEN_DURABLE, OPEN_IO, OPEN_PERSIST, OPEN_POSIX,
    OPEN_RES_BREAKING, OPEN_SUPERSEDE, OPEN_TRUNCATE, OWNER_DATA_MAX, OWNER_TAG_MAX, PATH_MAX,
    PI_SELF, RECONNECT_BREAKING, REC_CREATE, REC_DURABLE, REC_MAX, REC_OWNED, TAG_MAX,
    TNL_ACCESS_DENIED, TNL_BREAK_PENDING, TNL_BUSY, TNL_DELETE, TNL_DELETE_PENDING, TNL_EXISTS,
    TNL_INVALID, TNL_LOCK_CONFLICT, TNL_MOVED, TNL_NOT_BREAKING, TNL_NOT_FOUND, TNL_NOT_LOCKED,
    TNL_OK, TNL_RANGE, TNL_READ, TNL_RESOURCES, TNL_SHARING_VIOLATION, TNL_TOO_BIG,
    TNL_UNAVAILABLE, TNL_WRITE,
};

use std::ffi::{c_int, c_void, CString};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::NonNull;
use tnl_abi::{CloseResC, Datum, OpenReq, OpenRes, ReconnectRes, TNL_FALSE, TNL_TRUE};

/// Why a call did not do what it was asked. Most variants are the
/// protocol's answer, which the server passes on to its client.
/// [`Error::Os`] is a fault of the server's own, which it logs before it
/// fails the request.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The share modes refuse the open (S3.4).
    SharingViolation,
    /// The file is delete pending (S5.3).
    DeletePending,
    /// A break must end first. Nothing is recorded. Retry once a
    /// [`EV_RETRY`] event names `token`, or after `wait_ms` if it is not 0
    /// (S4.9, S9.3). A lock with `LK_WAIT` that waits for another lock
    /// describes that lock in `conflict`, so that an NFS server can answer
    /// NFS4ERR_DENIED with it (S7.7; RFC 8881 18.10.3). Any other wait has
    /// none.
    BreakPending {
        token: u64,
        wait_ms: u32,
        conflict: Option<LockReq>,
    },
    /// A lock is in the way. `conflict` describes one of the locks in the
    /// way, for the calls that report it (S7.7).
    LockConflict {
        conflict: Option<LockReq>,
    },
    /// An unlock found no such lock (S7.4).
    NotLocked,
    NotFound,
    Exists,
    AccessDenied,
    /// An argument the rules do not allow.
    Invalid,
    /// A lock range that overflows 64 bits (S7.2).
    Range,
    /// A buffer too small for what it should hold.
    TooBig,
    /// An ack for a grant that is not in a break (S4.5).
    NotBreaking,
    /// A persistent orphan, or a delegation kept for a reclaim, holds what
    /// the request needs (S6.8).
    Unavailable,
    /// The file is at a cap (S10.7).
    Resources,
    /// A rename moved the path after the server looked it up. Read
    /// [`Ctx::moves`] again, look the path up again, and retry (S11.1).
    Moved,
    /// Both directory changes that the context keeps run. End one, and
    /// retry (S4.12).
    Busy,
    /// A result this crate does not know, by its number.
    Other(i32),
    /// A fault of the server's own, given as an errno.
    Os(io::Error),
}

impl Error {
    /// The library's number for this result, which is a `TNL_*` value or
    /// `-errno`.
    pub fn code(&self) -> i32 {
        match self {
            Error::SharingViolation => TNL_SHARING_VIOLATION,
            Error::DeletePending => TNL_DELETE_PENDING,
            Error::BreakPending { .. } => TNL_BREAK_PENDING,
            Error::LockConflict { .. } => TNL_LOCK_CONFLICT,
            Error::NotLocked => TNL_NOT_LOCKED,
            Error::NotFound => TNL_NOT_FOUND,
            Error::Exists => TNL_EXISTS,
            Error::AccessDenied => TNL_ACCESS_DENIED,
            Error::Invalid => TNL_INVALID,
            Error::Range => TNL_RANGE,
            Error::TooBig => TNL_TOO_BIG,
            Error::NotBreaking => TNL_NOT_BREAKING,
            Error::Unavailable => TNL_UNAVAILABLE,
            Error::Resources => TNL_RESOURCES,
            Error::Moved => TNL_MOVED,
            Error::Busy => TNL_BUSY,
            Error::Other(status) => *status,
            Error::Os(err) => -err.raw_os_error().unwrap_or(EIO),
        }
    }

    /// The error of a result other than TNL_OK. It gives a break or a lock
    /// conflict without details, which the calls that have them fill in.
    fn of(status: c_int) -> Error {
        match status {
            TNL_SHARING_VIOLATION => Error::SharingViolation,
            TNL_DELETE_PENDING => Error::DeletePending,
            TNL_BREAK_PENDING => Error::BreakPending { token: 0, wait_ms: 0, conflict: None },
            TNL_LOCK_CONFLICT => Error::LockConflict { conflict: None },
            TNL_NOT_LOCKED => Error::NotLocked,
            TNL_NOT_FOUND => Error::NotFound,
            TNL_EXISTS => Error::Exists,
            TNL_ACCESS_DENIED => Error::AccessDenied,
            TNL_INVALID => Error::Invalid,
            TNL_RANGE => Error::Range,
            TNL_TOO_BIG => Error::TooBig,
            TNL_NOT_BREAKING => Error::NotBreaking,
            TNL_UNAVAILABLE => Error::Unavailable,
            TNL_RESOURCES => Error::Resources,
            TNL_MOVED => Error::Moved,
            TNL_BUSY => Error::Busy,
            status if status < 0 => Error::Os(io::Error::from_raw_os_error(-status)),
            status => Error::Other(status),
        }
    }
}

/// EIO, for an io::Error that carries no errno. Every io::Error that this
/// crate makes carries one. Linux numbers EIO 5 on amd64 and arm64 alike
/// (asm-generic).
const EIO: i32 = 5;

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Error::BreakPending { token, conflict: Some(lock), .. } => {
                return write!(
                    formatter,
                    "the lock waits for owner {:#x}'s lock of {} bytes at {} (token {token:#x})",
                    lock.owner, lock.len, lock.off
                );
            }
            Error::BreakPending { token, conflict: None, .. } => {
                return write!(formatter, "a break is pending (token {token:#x})");
            }
            Error::LockConflict { conflict: Some(lock) } => {
                return write!(
                    formatter,
                    "a lock of owner {:#x} holds {} bytes at {}",
                    lock.owner, lock.len, lock.off
                );
            }
            Error::Other(status) => return write!(formatter, "result {status}"),
            Error::Os(err) => return err.fmt(formatter),
            Error::SharingViolation => "a sharing violation",
            Error::DeletePending => "the file is delete pending",
            Error::LockConflict { conflict: None } => "a lock is in the way",
            Error::NotLocked => "no such lock",
            Error::NotFound => "not found",
            Error::Exists => "it exists",
            Error::AccessDenied => "access denied",
            Error::Invalid => "an invalid argument",
            Error::Range => "a range past 64 bits",
            Error::TooBig => "too big for the buffer",
            Error::NotBreaking => "no break to ack",
            Error::Unavailable => "a persistent orphan holds it",
            Error::Resources => "over a cap",
            Error::Moved => "a rename moved the path",
            Error::Busy => "two directory changes of the context run",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(err: Error) -> io::Error {
        match err {
            Error::Os(err) => err,
            err => io::Error::other(err),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn check(status: c_int) -> Result<()> {
    if status == TNL_OK {
        Ok(())
    } else {
        Err(Error::of(status))
    }
}

/// A request to record an open (tnl_open_req, S3.4). The bytes it
/// borrows need to live only through the call.
#[derive(Clone, Copy, Debug)]
pub struct Open<'a> {
    pub kind: Kind,
    /// `OPEN_*` flags.
    pub flags: u32,
    pub file: FileId,
    /// For SMB2, the ClientGuid. For NFS4, a key the server makes from the
    /// client's client_owner4.
    pub client: Key,
    /// The server's id for a durable open, which a reconnect names (S6.4).
    pub cookie: u64,
    /// What the server keeps with a durable open, for a reconnect.
    pub blob: &'a [u8],
    /// The server's name for the file, which is its absolute path.
    /// Listings show it, and a delete that another server carries out uses
    /// it (S11.1, S3.5).
    pub path: &'a [u8],
    /// The server's own bytes for listings, such as the client's name
    /// (S11.1).
    pub tag: &'a [u8],
    /// How long a durable open outlives its owner, or 0 for the default.
    pub durable_ms: u32,
    /// How long a break of this open's grant may take, or 0 for the
    /// default.
    pub break_ms: u32,
    /// The [`name_key`] of the name the server found the file by, or 0 for
    /// an open by handle. While another context creates that name, the open
    /// waits (S3.8).
    pub name_key: u64,
    /// [`Ctx::moves`] as read before the lookup that gave `path`, or 0 to
    /// skip the check. A path that a rename moved since gives
    /// [`Error::Moved`] (S11.1).
    pub moves: u64,
    /// What the process making the open keeps with it for itself, when
    /// `blob` holds another server's record (S6.5). A reconnect, an
    /// [`Ctx::orphan_get`] and listings give it back.
    pub owner_data: &'a [u8],
}

/// An open's protocol, with that protocol's fields.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Smb2(Smb2Open),
    Nfs4(Nfs4Open),
    Local(LocalOpen),
}

impl Open<'static> {
    /// A request of `kind` on `file`, with no flags, keys or names.
    pub fn new(kind: Kind, file: FileId) -> Open<'static> {
        Open {
            kind,
            flags: 0,
            file,
            client: Key::default(),
            cookie: 0,
            blob: &[],
            path: &[],
            tag: &[],
            durable_ms: 0,
            break_ms: 0,
            name_key: 0,
            moves: 0,
            owner_data: &[],
        }
    }
}

impl Open<'_> {
    fn raw(&self) -> OpenReq {
        let mut req = match self.kind {
            Kind::Smb2(args) => OpenReq::smb2(args),
            Kind::Nfs4(args) => OpenReq::nfs4(args),
            Kind::Local(args) => OpenReq::local(args),
        };
        req.flags = self.flags;
        req.file = self.file;
        req.client = self.client;
        req.cookie = self.cookie;
        req.blob = Datum::of(self.blob);
        req.path = Datum::of(self.path);
        req.tag = Datum::of(self.tag);
        req.durable_ms = self.durable_ms;
        req.break_ms = self.break_ms;
        req.name_key = self.name_key;
        req.moves = self.moves;
        req.owner_data = Datum::of(self.owner_data);
        req
    }
}

/// What an open got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The open's handle. Every context of this process may use it (S1.4).
    pub handle: u64,
    /// The caching granted, `CACHE_*` bits, and the grant's epoch.
    pub granted: u32,
    pub epoch: u32,
    /// `OPEN_RES_*` flags.
    pub flags: u32,
}

/// A delete that a close hands to its caller (S3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delete {
    /// The whole file goes, not just the stream the handle opened, because
    /// the last Windows open of the file and its streams closed
    /// (`CLOSE_DELETE_FILE`).
    pub file: bool,
    /// The cookie of the open that set delete pending.
    pub cookie: u64,
    /// That open's path, or empty if it stored none. Before it unlinks the
    /// path, the server checks by fsid, ino and gen that the path still
    /// names the file, because a rename may have come between.
    pub path: Vec<u8>,
}

/// What [`Ctx::close_orphan`] did with an open (S6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Closed {
    /// The open became an orphan (`CLOSE_ORPHANED`), which a reconnect may
    /// take back (S6.4).
    Orphaned,
    /// The open closed as at [`Ctx::close`], which may hand over a delete.
    Closed(Option<Delete>),
}

/// The delete that a close's result hands over, if it hands one over.
fn handed_over(res: &CloseResC) -> Option<Delete> {
    if res.flags & (CLOSE_DELETE | CLOSE_DELETE_FILE) == 0 {
        return None;
    }
    // The bytes are the context's until its next call, so copy them now.
    let path = if res.path.len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(res.path.data.cast::<u8>(), res.path.len as usize) }
            .to_vec()
    };
    let file = res.flags & CLOSE_DELETE_FILE != 0;
    Some(Delete { file, cookie: res.delete_cookie, path })
}

/// What a reconnect took back (S6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reconnected {
    pub file: FileId,
    pub handle: u64,
    /// The grant's caching and epoch, as for [`Opened`].
    pub granted: u32,
    pub epoch: u32,
    /// With `RECONNECT_BREAKING`, the grant is in a break to `break_to`. If
    /// this context became the grant's home, the break's event comes to it
    /// again (S6.4).
    pub break_to: u32,
    pub flags: u32,
    /// What the server stored with the open.
    pub blob: Vec<u8>,
    /// What the process that made the open kept with it (S6.5).
    pub owner_data: Vec<u8>,
}

/// What an orphan keeps for the servers, which [`Ctx::orphan_get`] reads
/// (S6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrphanData {
    /// What the server stored with the open.
    pub blob: Vec<u8>,
    /// What the process that made the open kept with it (S6.5).
    pub owner_data: Vec<u8>,
}

/// A context, which is one thread's handle on the region (S1). Dropping
/// it detaches it. The last detach in a process ends its owner (S1.5).
pub struct Ctx {
    raw: NonNull<ffi::RawCtx>,
}

// S1.2: one thread at a time uses a context, and it may be any thread.
// Ctx stays !Sync, since a shared reference would let two threads call it.
unsafe impl Send for Ctx {}

impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe { ffi::tnl_detach(self.raw.as_ptr()) }
    }
}

impl Ctx {
    /// Attaches to the region at `path`. That is the socket tnlockd hands
    /// the region out on, which is `/run/tnlock/region` on TrueNAS, or a
    /// region that [`serve`] made.
    pub fn attach(path: impl AsRef<Path>) -> io::Result<Ctx> {
        let path = cstring(path.as_ref())?;
        let mut raw = std::ptr::null_mut();
        let status = unsafe { ffi::tnl_attach(path.as_ptr(), &mut raw) };
        if status < 0 {
            return Err(io::Error::from_raw_os_error(-status));
        }
        NonNull::new(raw)
            .map(|raw| Ctx { raw })
            .ok_or_else(|| io::Error::other("tnl_attach returned no context"))
    }

    /// The context for a C call. It takes `&mut self`, so that one call at a
    /// time uses the context (S1.2).
    fn as_mut_ptr(&mut self) -> *mut ffi::RawCtx {
        self.raw.as_ptr()
    }

    /// Records an open (S3.4).
    pub fn open(&mut self, request: &Open<'_>) -> Result<Opened> {
        let req = request.raw();
        let mut res = OpenRes::default();
        match unsafe { ffi::tnl_open(self.as_mut_ptr(), &req, &mut res) } {
            TNL_OK => Ok(Opened {
                handle: res.handle,
                granted: res.granted,
                epoch: res.epoch,
                flags: res.flags,
            }),
            TNL_BREAK_PENDING => {
                Err(Error::BreakPending { token: res.token, wait_ms: res.wait_ms, conflict: None })
            }
            status => Err(Error::of(status)),
        }
    }

    /// Adds an NFS4 OPEN's bits to `handle`, an open of the same
    /// open-owner and file (S3.6; RFC 8881 9.9). `flags` is
    /// `OPEN_TRUNCATE` or 0. The result has the same handle.
    pub fn open_upgrade(
        &mut self,
        handle: u64,
        flags: u32,
        share_access: u32,
        share_deny: u32,
    ) -> Result<Opened> {
        let mut res = OpenRes::default();
        let status = unsafe {
            ffi::tnl_open_upgrade(
                self.as_mut_ptr(),
                handle,
                flags,
                share_access,
                share_deny,
                &mut res,
            )
        };
        match status {
            TNL_OK => Ok(Opened {
                handle: res.handle,
                granted: res.granted,
                epoch: res.epoch,
                flags: res.flags,
            }),
            TNL_BREAK_PENDING => {
                Err(Error::BreakPending { token: res.token, wait_ms: res.wait_ms, conflict: None })
            }
            status => Err(Error::of(status)),
        }
    }

    /// Sets an NFS4 open's bits to those of an OPEN_DOWNGRADE, a subset of
    /// its own (S3.6; RFC 8881 18.18.3).
    pub fn open_downgrade(
        &mut self,
        handle: u64,
        share_access: u32,
        share_deny: u32,
    ) -> Result<()> {
        check(unsafe {
            ffi::tnl_open_downgrade(self.as_mut_ptr(), handle, share_access, share_deny)
        })
    }

    /// Closes `handle`, which drops its share modes and the locks taken
    /// through it (S7.10). A close that leaves a delete-pending file with no
    /// Windows open hands the delete to the caller (S3.5).
    pub fn close(&mut self, handle: u64) -> Result<Option<Delete>> {
        let mut res = CloseResC::default();
        check(unsafe { ffi::tnl_close(self.as_mut_ptr(), handle, &mut res) })?;
        Ok(handed_over(&res))
    }

    /// Closes `handle` as [`Ctx::close`] does, with `CLOSE_*` flags. With
    /// `CLOSE_NOT_EMPTY` the server found the directory that the handle
    /// opened not empty, so its delete on close sets nothing (S3.5). The
    /// orphan flags need [`Ctx::close_orphan`], whose result says whether
    /// the open became an orphan.
    pub fn close_flags(&mut self, handle: u64, flags: u32) -> Result<Option<Delete>> {
        let mut res = CloseResC::default();
        check(unsafe { ffi::tnl_close_flags(self.as_mut_ptr(), handle, flags, &mut res) })?;
        Ok(handed_over(&res))
    }

    /// Ends `handle` while this process goes on. A durable open becomes an
    /// orphan as at its owner's end with `CLOSE_ORPHAN`, for the loss of its
    /// connection, and whatever its grant with `CLOSE_ORPHAN_ANY`, for a
    /// LOGOFF. Any other open closes as at [`Ctx::close`] (S6.2). `flags`
    /// may add `CLOSE_NOT_EMPTY`, which applies if the open closes.
    pub fn close_orphan(&mut self, handle: u64, flags: u32) -> Result<Closed> {
        let mut res = CloseResC::default();
        check(unsafe { ffi::tnl_close_flags(self.as_mut_ptr(), handle, flags, &mut res) })?;
        if res.flags & CLOSE_ORPHANED != 0 {
            return Ok(Closed::Orphaned);
        }
        Ok(Closed::Closed(handed_over(&res)))
    }

    /// Finishes the delete of `file` that a close handed over, once the
    /// unlink is made or given up (S3.5). Until then the file takes no
    /// open.
    pub fn close_finish(&mut self, file: &FileId, cookie: u64) -> Result<()> {
        check(unsafe { ffi::tnl_close_finish(self.as_mut_ptr(), file, cookie) })
    }

    /// Takes, or stops taking, the deletes that no closer takes. Those are
    /// the deletes of closers whose owners end before they finish, and of
    /// orphans and ending owners' opens that close as the last Windows
    /// open. Each comes as an [`EV_DELETE`] event (S3.5).
    pub fn delete_ctx(&mut self, on: bool) -> Result<()> {
        check(unsafe { ffi::tnl_delete_ctx(self.as_mut_ptr(), tnl_bool(on)) })
    }

    /// The delete that an [`EV_DELETE`] event passed to this process, with
    /// its cookie and path as a close hands them over (S3.5).
    pub fn delete_take(&mut self, file: &FileId, cookie: u64) -> Result<Delete> {
        let mut res = CloseResC::default();
        check(unsafe { ffi::tnl_delete_take(self.as_mut_ptr(), file, cookie, &mut res) })?;
        let path = if res.path.len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(res.path.data.cast::<u8>(), res.path.len as usize) }
                .to_vec()
        };
        Ok(Delete { file: false, cookie: res.delete_cookie, path })
    }

    /// Reserves the name of `key` before the server makes it (S3.8). An
    /// open of the name from another context waits until this context's
    /// open of the new file with `OPEN_CREATED`, which ends the
    /// reservation. Another context's reservation gives
    /// [`Error::BreakPending`].
    pub fn create_begin(&mut self, key: u64) -> Result<()> {
        let mut token = 0;
        let status = unsafe { ffi::tnl_create_begin(self.as_mut_ptr(), key, &mut token) };
        pending(status, token)
    }

    /// Ends this context's reservation of a name whose create made no file,
    /// or whose creator's open failed (S3.8).
    pub fn create_end(&mut self, key: u64) -> Result<()> {
        check(unsafe { ffi::tnl_create_end(self.as_mut_ptr(), key) })
    }

    /// Begins a change of `what` (`DIR_NAMES`, `DIR_ENTRY`) in directory
    /// `dir` (S4.12). The directory's leases break without a wait. With
    /// `DIR_NAMES` its NFS4 delegations are recalled, which gives
    /// [`Error::BreakPending`] until they are back (RFC 8881 10.9.2).
    /// `except` is the key that keeps its lease or delegation. After `Ok`,
    /// the caller makes the change and then calls [`Ctx::dir_change_end`].
    /// While two changes of the context run, it gives [`Error::Busy`].
    pub fn dir_change(&mut self, dir: &FileId, except: Option<&Key>, what: u32) -> Result<()> {
        let key = except.map_or(std::ptr::null(), |key| key as *const Key);
        let mut token = 0;
        let status = unsafe { ffi::tnl_dir_change(self.as_mut_ptr(), dir, key, what, &mut token) };
        pending(status, token)
    }

    /// Ends a change that [`Ctx::dir_change`] began, whether it ran or
    /// waited. Leases granted while it ran break now (S4.12).
    pub fn dir_change_end(&mut self, dir: &FileId, except: Option<&Key>) -> Result<()> {
        let key = except.map_or(std::ptr::null(), |key| key as *const Key);
        check(unsafe { ffi::tnl_dir_change_end(self.as_mut_ptr(), dir, key) })
    }

    /// A read delegation of directory `dir` for NFS4 client `client`, as
    /// GET_DIR_DELEGATION asks (S4.13). It gives `CACHE_READ`, or 0 while a
    /// change of a directory runs or a hold keeps it back (S4.11).
    pub fn dir_deleg(&mut self, dir: &FileId, client: &Key, break_ms: u32) -> Result<u32> {
        let mut granted = 0;
        check(unsafe {
            ffi::tnl_dir_deleg(self.as_mut_ptr(), dir, client, break_ms, &mut granted)
        })?;
        Ok(granted)
    }

    /// Sets or clears delete pending through `handle` (S5).
    pub fn set_delete(&mut self, handle: u64, on: bool) -> Result<()> {
        let mut token = 0;
        let status =
            unsafe { ffi::tnl_set_delete(self.as_mut_ptr(), handle, tnl_bool(on), &mut token) };
        pending(status, token)
    }

    /// Acks the break that event `event` reported, keeping `state` (S4.5).
    pub fn ack(&mut self, event: &Event, state: u32) -> Result<()> {
        self.break_ack(&event.file, event.kind, &event.client, &event.lease, state)
    }

    /// Acks a break of the grant of (`file`, `client`, `lease`) of
    /// protocol `kind`, keeping `state` (S4.5).
    pub fn break_ack(
        &mut self,
        file: &FileId,
        kind: u32,
        client: &Key,
        lease: &Key,
        state: u32,
    ) -> Result<()> {
        check(unsafe { ffi::tnl_break_ack(self.as_mut_ptr(), file, kind, client, lease, state) })
    }

    /// Breaks other keys' grants before an operation on `handle`'s file
    /// that `what` (`BREAK_*` bits) names (S4.7).
    pub fn break_for(&mut self, handle: u64, what: u32) -> Result<()> {
        let mut token = 0;
        let status = unsafe { ffi::tnl_break(self.as_mut_ptr(), handle, what, &mut token) };
        pending(status, token)
    }

    /// [`Ctx::break_for`] with `BREAK_DATA`, which breaks other keys'
    /// read and write caching (S4.7).
    pub fn break_read(&mut self, handle: u64) -> Result<()> {
        let mut token = 0;
        let status = unsafe { ffi::tnl_break_read(self.as_mut_ptr(), handle, &mut token) };
        pending(status, token)
    }
    /// Ends the holds of the breaks made through `handle`, once the change
    /// they made way for is done (S4.11).
    pub fn break_end(&mut self, handle: u64) -> Result<()> {
        check(unsafe { ffi::tnl_break_end(self.as_mut_ptr(), handle) })
    }

    /// The milliseconds until a wait for `token` can end without a retry
    /// event, or 0 when the file has no deadline (S4.9). A server that
    /// polls only its event descriptor arms a timer with it.
    pub fn token_wait(&mut self, token: u64) -> Result<u32> {
        let mut wait_ms = 0;
        check(unsafe { ffi::tnl_token_wait(self.as_mut_ptr(), token, &mut wait_ms) })?;
        Ok(wait_ms)
    }

    /// Ends this context's waits on `file` for a request that will not be
    /// retried, such as a cancelled one, and their hold (S4.9, S4.11). The
    /// breaks go on.
    pub fn wait_cancel(&mut self, file: &FileId) -> Result<()> {
        check(unsafe { ffi::tnl_wait_cancel(self.as_mut_ptr(), file) })
    }

    /// Lets the recall of the delegation (`file`, `client`, `lease`) run until
    /// `extend_ms` from now, if later, while its client flushes (S4.6; RFC 8881
    /// 10.2).
    pub fn break_extend(
        &mut self,
        file: &FileId,
        client: &Key,
        lease: &Key,
        extend_ms: u32,
    ) -> Result<()> {
        check(unsafe { ffi::tnl_break_extend(self.as_mut_ptr(), file, client, lease, extend_ms) })
    }

    /// Returns the delegation (`file`, `client`, `lease`) down to `state`,
    /// as DELEGRETURN does with 0 (S4.10; RFC 8881 18.6). Leases and
    /// oplocks go down only by acks.
    pub fn grant_release(
        &mut self,
        file: &FileId,
        client: &Key,
        lease: &Key,
        state: u32,
    ) -> Result<()> {
        check(unsafe { ffi::tnl_grant_release(self.as_mut_ptr(), file, client, lease, state) })
    }

    /// Takes back the orphan of the durable open of protocol `kind` that
    /// `client` made with `cookie` (S6.4). With `new_owner_data`, the open
    /// keeps it in place of the orphan's owner data (S6.5). The result holds
    /// the orphan's blob and owner data.
    pub fn reconnect(
        &mut self,
        kind: u32,
        client: &Key,
        cookie: u64,
        new_owner_data: Option<&[u8]>,
    ) -> Result<Reconnected> {
        let mut blob = [MaybeUninit::<u8>::uninit(); BLOB_MAX];
        let mut owner_data = [MaybeUninit::<u8>::uninit(); OWNER_DATA_MAX];
        let mut res = ReconnectRes {
            blob_len: BLOB_MAX as u32,
            blob: blob.as_mut_ptr().cast::<c_void>(),
            owner_len: OWNER_DATA_MAX as u32,
            owner_data: owner_data.as_mut_ptr().cast::<c_void>(),
            ..ReconnectRes::default()
        };
        let new_owner_data = new_owner_data.map(Datum::of);
        let new_owner_ptr =
            new_owner_data.as_ref().map_or(std::ptr::null(), |datum| datum as *const Datum);
        check(unsafe {
            ffi::tnl_reconnect(self.as_mut_ptr(), kind, client, cookie, new_owner_ptr, &mut res)
        })?;
        let len = (res.blob_len as usize).min(BLOB_MAX);
        let owner_len = (res.owner_len as usize).min(OWNER_DATA_MAX);
        Ok(Reconnected {
            file: res.file,
            handle: res.handle,
            granted: res.granted,
            epoch: res.epoch,
            break_to: res.break_to,
            flags: res.flags,
            blob: unsafe { std::slice::from_raw_parts(blob.as_ptr().cast::<u8>(), len) }.to_vec(),
            owner_data: unsafe {
                std::slice::from_raw_parts(owner_data.as_ptr().cast::<u8>(), owner_len)
            }
            .to_vec(),
        })
    }

    /// Reads the blob and the owner data of the orphan that
    /// [`Ctx::reconnect`] would take, and leaves it an orphan (S6.4). A
    /// server checks the user who made the open in them first.
    pub fn orphan_get(&mut self, kind: u32, client: &Key, cookie: u64) -> Result<OrphanData> {
        let mut blob = [MaybeUninit::<u8>::uninit(); BLOB_MAX];
        let mut owner_data = [MaybeUninit::<u8>::uninit(); OWNER_DATA_MAX];
        let (mut len, mut owner_len) = (BLOB_MAX as u32, OWNER_DATA_MAX as u32);
        let (ptr, owner_ptr) =
            (blob.as_mut_ptr().cast::<c_void>(), owner_data.as_mut_ptr().cast::<c_void>());
        check(unsafe {
            ffi::tnl_orphan_get(
                self.as_mut_ptr(),
                kind,
                client,
                cookie,
                ptr,
                &mut len,
                owner_ptr,
                &mut owner_len,
            )
        })?;
        let len = (len as usize).min(BLOB_MAX);
        let owner_len = (owner_len as usize).min(OWNER_DATA_MAX);
        Ok(OrphanData {
            blob: unsafe { std::slice::from_raw_parts(blob.as_ptr().cast::<u8>(), len) }.to_vec(),
            owner_data: unsafe {
                std::slice::from_raw_parts(owner_data.as_ptr().cast::<u8>(), owner_len)
            }
            .to_vec(),
        })
    }

    /// The client of NFS4 open `handle` let its lease expire. The open
    /// becomes an orphan that any conflict purges, until the client comes
    /// back and [`Ctx::reconnect`] takes it (S6.6; RFC 8881 8.4.3). It
    /// expires after `life_ms`, where 0 means 60000. When it is purged or
    /// expires, this context gets an [`EV_PURGED`] event.
    pub fn orphan_expired(&mut self, handle: u64, life_ms: u32) -> Result<()> {
        check(unsafe { ffi::tnl_orphan_expired(self.as_mut_ptr(), handle, life_ms) })
    }

    /// Ends the grace period of a restarted server. It purges the orphans
    /// and kept delegations of protocol `kind` that were there when this
    /// process attached, and returns how many it purged (S6.7; RFC 8881
    /// 8.4.2.1).
    pub fn grace_end(&mut self, kind: u32) -> Result<u64> {
        let mut purged = 0;
        check(unsafe { ffi::tnl_grace_end(self.as_mut_ptr(), kind, &mut purged) })?;
        Ok(purged)
    }

    /// Purges the orphan that [`Ctx::reconnect`] would take (S6.3).
    pub fn purge_orphan(&mut self, kind: u32, client: &Key, cookie: u64) -> Result<()> {
        check(unsafe { ffi::tnl_purge_orphan(self.as_mut_ptr(), kind, client, cookie) })
    }

    /// Takes a byte-range lock (S7). With `LK_WAIT` a conflict waits as a
    /// break does, with [`Error::BreakPending`] and then a retry event. That
    /// error describes the lock in the way.
    pub fn lock(&mut self, req: &LockReq) -> Result<()> {
        let (mut token, mut conflict) = (0, LockReq::default());
        match unsafe { ffi::tnl_lock(self.as_mut_ptr(), req, &mut token, &mut conflict) } {
            TNL_OK => Ok(()),
            TNL_LOCK_CONFLICT => Err(Error::LockConflict { conflict: Some(conflict) }),
            // S7.7: a wait for a break leaves the description zeroed, with
            // its kind 0.
            TNL_BREAK_PENDING => Err(Error::BreakPending {
                token,
                wait_ms: 0,
                conflict: (conflict.kind != 0).then_some(conflict),
            }),
            status => check(status),
        }
    }

    /// Removes the Windows lock of this exact range and owner (S7.4), or
    /// cuts the range out of the owner's POSIX locks (S7.5). A POSIX unlock
    /// that would split a lock past the file's cap gives
    /// [`Error::Resources`] (S10.7).
    pub fn unlock(&mut self, req: &LockReq) -> Result<()> {
        check(unsafe { ffi::tnl_unlock(self.as_mut_ptr(), req) })
    }

    /// Tests whether `req` would be granted now, and changes nothing (S7.7).
    pub fn lock_test(&mut self, req: &LockReq) -> Result<()> {
        let mut conflict = LockReq::default();
        conflict_of(unsafe { ffi::tnl_lock_test(self.as_mut_ptr(), req, &mut conflict) }, conflict)
    }

    /// Tests a lock as [`Ctx::lock_test`] does, on a file this process has
    /// no open of (S7.7).
    pub fn lock_test_file(&mut self, file: &FileId, req: &LockReq) -> Result<()> {
        let mut conflict = LockReq::default();
        let status =
            unsafe { ffi::tnl_lock_test_file(self.as_mut_ptr(), file, req, &mut conflict) };
        conflict_of(status, conflict)
    }

    /// Checks whether the I/O of `len` bytes at `off` through `handle`, by
    /// lock owner `owner`, may go ahead (S7.8). The server checks each read
    /// and write before it does it.
    pub fn io_check(
        &mut self,
        handle: u64,
        owner: u64,
        off: u64,
        len: u64,
        write: bool,
    ) -> Result<()> {
        check(unsafe {
            ffi::tnl_io_check(self.as_mut_ptr(), handle, owner, off, len, tnl_bool(write))
        })
    }

    /// One file's counts of opens, orphans, grants, locks and waiters.
    pub fn file_info(&mut self, file: &FileId) -> Result<FileInfo> {
        let mut out = FileInfo::default();
        check(unsafe { ffi::tnl_file_info_get(self.as_mut_ptr(), file, &mut out) })?;
        Ok(out)
    }

    /// Stores `val` under (`namespace`, `key`) with `REC_*` flags (S8).
    pub fn rec_put(&mut self, namespace: u32, key: &Key, val: &[u8], flags: u32) -> Result<()> {
        check(unsafe { ffi::tnl_rec_put(self.as_mut_ptr(), namespace, key, Datum::of(val), flags) })
    }

    /// The value under (`namespace`, `key`) (S8.3).
    pub fn rec_get(&mut self, namespace: u32, key: &Key) -> Result<Vec<u8>> {
        let mut buf = [MaybeUninit::<u8>::uninit(); REC_MAX];
        let mut len = REC_MAX as u32;
        let ptr = buf.as_mut_ptr().cast::<c_void>();
        check(unsafe { ffi::tnl_rec_get(self.as_mut_ptr(), namespace, key, ptr, &mut len) })?;
        Ok(filled(&buf, len))
    }

    /// Deletes the record under (`namespace`, `key`) (S8.4).
    pub fn rec_del(&mut self, namespace: u32, key: &Key) -> Result<()> {
        check(unsafe { ffi::tnl_rec_del(self.as_mut_ptr(), namespace, key) })
    }

    /// [`Ctx::rec_put`] for a record keyed by a whole file id (S8.1).
    pub fn rec_put_file(
        &mut self,
        namespace: u32,
        file: &FileId,
        val: &[u8],
        flags: u32,
    ) -> Result<()> {
        check(unsafe {
            ffi::tnl_rec_put_file(self.as_mut_ptr(), namespace, file, Datum::of(val), flags)
        })
    }

    /// [`Ctx::rec_get`] for a record keyed by a whole file id (S8.1).
    pub fn rec_get_file(&mut self, namespace: u32, file: &FileId) -> Result<Vec<u8>> {
        let mut buf = [MaybeUninit::<u8>::uninit(); REC_MAX];
        let mut len = REC_MAX as u32;
        let ptr = buf.as_mut_ptr().cast::<c_void>();
        check(unsafe { ffi::tnl_rec_get_file(self.as_mut_ptr(), namespace, file, ptr, &mut len) })?;
        Ok(filled(&buf, len))
    }

    /// [`Ctx::rec_del`] for a record keyed by a whole file id (S8.1).
    pub fn rec_del_file(&mut self, namespace: u32, file: &FileId) -> Result<()> {
        check(unsafe { ffi::tnl_rec_del_file(self.as_mut_ptr(), namespace, file) })
    }

    /// The descriptor that is readable while this context has events
    /// (S9.1). Poll it, but never read or close it, because [`Ctx::events`]
    /// drains it. An async server registers a duplicate with its reactor
    /// (`try_clone_to_owned`, then tokio's `AsyncFd`), and on each wake
    /// takes the events with a timeout of 0.
    pub fn event_fd(&self) -> io::Result<BorrowedFd<'_>> {
        // The call only reads the context's descriptor.
        let fd = unsafe { ffi::tnl_event_fd(self.raw.as_ptr()) };
        if fd < 0 {
            return Err(io::Error::from_raw_os_error(-fd));
        }
        Ok(unsafe { BorrowedFd::borrow_raw(fd) })
    }

    /// Takes this context's waiting events into `out`, and returns how many
    /// (S9.2). `timeout_ms` bounds the wait for the first event. A timeout
    /// of 0 does not wait, and -1 waits without limit.
    pub fn events(&mut self, out: &mut [Event], timeout_ms: i32) -> io::Result<usize> {
        let max = out.len().min(c_int::MAX as usize) as c_int;
        let count =
            unsafe { ffi::tnl_events(self.as_mut_ptr(), out.as_mut_ptr(), max, timeout_ms) };
        if count < 0 {
            return Err(io::Error::from_raw_os_error(-count));
        }
        Ok(count as usize)
    }

    /// Sets the path that `handle`'s open shows in listings and hands to
    /// a delete (S11.1). `moves` is as for [`Open::moves`]. A Windows
    /// open's path below a directory that another context holds for a
    /// rename gives [`Error::BreakPending`], as its open would (S3.9). The
    /// call after the retry gives [`Error::Moved`] if the rename went ahead.
    pub fn open_set_path(&mut self, handle: u64, path: &[u8], moves: u64) -> Result<()> {
        let mut token = 0;
        let path = Datum::of(path);
        let status =
            unsafe { ffi::tnl_open_set_path(self.as_mut_ptr(), handle, path, moves, &mut token) };
        pending(status, token)
    }

    /// The region's count of moves, which is never 0 (S11.1). A server
    /// reads it before the lookup that gives an open's path, and passes it
    /// in [`Open::moves`].
    pub fn moves(&mut self) -> u64 {
        unsafe { ffi::tnl_moves(self.as_mut_ptr()) }
    }

    /// Announces that this context moves `file` to `new`, before its rename
    /// (S3.9). A server that renames a directory calls
    /// [`Ctx::open_below`] first. When another context holds a directory
    /// that `new` is below, nothing is recorded, this context's hold ends,
    /// and the call gives [`Error::BreakPending`]. The rename starts again
    /// after the retry. An empty `new` ends the announcement when the
    /// rename fails. [`Ctx::path_moved`] ends it too.
    pub fn path_moving(&mut self, file: &FileId, new: &[u8]) -> Result<()> {
        let mut token = 0;
        let status =
            unsafe { ffi::tnl_path_moving(self.as_mut_ptr(), file, Datum::of(new), &mut token) };
        pending(status, token)
    }

    /// Sets the tag that `handle`'s open shows in listings (S11.1).
    pub fn open_set_tag(&mut self, handle: u64, tag: &[u8]) -> Result<()> {
        check(unsafe { ffi::tnl_open_set_tag(self.as_mut_ptr(), handle, Datum::of(tag)) })
    }

    /// Moves the paths of the opens at `old` or below it to the same place
    /// under `new`, after a rename (S11.1). `file` limits the move to that
    /// file and its streams. `flags` is `NAME_CASELESS` or 0.
    pub fn path_moved(
        &mut self,
        file: Option<&FileId>,
        old: &[u8],
        new: &[u8],
        flags: u32,
    ) -> Result<()> {
        let id = file.map_or(std::ptr::null(), |id| id as *const FileId);
        check(unsafe {
            ffi::tnl_path_moved(self.as_mut_ptr(), id, Datum::of(old), Datum::of(new), flags)
        })
    }

    /// The number of Windows opens below directory `dir` (S3.9). With
    /// `BELOW_BREAK` the handle caching below breaks first, which gives
    /// [`Error::BreakPending`] until the acks are in. `flags` may add
    /// `NAME_CASELESS`.
    pub fn open_below(&mut self, dir: &[u8], flags: u32) -> Result<u64> {
        let (mut count, mut token) = (0, 0);
        let status = unsafe {
            ffi::tnl_open_below(self.as_mut_ptr(), Datum::of(dir), flags, &mut count, &mut token)
        };
        pending(status, token).map(|()| count)
    }

    /// Ends this context's hold from [`Ctx::open_below`] with `BELOW_HOLD`,
    /// when the rename is refused or fails (S3.9). A [`Ctx::path_moved`] of
    /// the directory ends it too.
    pub fn open_below_end(&mut self) -> Result<()> {
        check(unsafe { ffi::tnl_open_below_end(self.as_mut_ptr()) })
    }

    /// Sets this process's tag, which listings show with its opens, locks
    /// and owned records (S11.1).
    pub fn set_tag(&mut self, tag: &[u8]) -> Result<()> {
        check(unsafe { ffi::tnl_set_tag(self.as_mut_ptr(), Datum::of(tag)) })
    }
}

/// The hash of a stream's canonical name, for [`FileId::stream`] (S2.1).
pub fn stream_hash(name: &[u8]) -> u64 {
    unsafe { ffi::tnl_stream_hash(Datum::of(name)) }
}

/// The key of `name` in directory `parent`, for [`Ctx::create_begin`] and
/// [`Open::name_key`] (S3.8). On a dataset where any lookup ignores case,
/// every server passes `NAME_CASELESS`. It returns 0 for flags it does not
/// know, or for a `parent` whose pad is not 0.
pub fn name_key(parent: &FileId, name: &[u8], flags: u32) -> u64 {
    unsafe { ffi::tnl_name_key(parent, Datum::of(name), flags) }
}

/// The library's `INFO_*` bits.
pub fn info() -> u32 {
    unsafe { ffi::tnl_info() }
}

/// Makes a region at `path` with the sizes of `cfg`, where 0 means the
/// default. `path` is an absolute path in a directory that only its owner
/// may change (S10.5). A server does this only where no tnlockd runs, as
/// tests do.
pub fn serve(path: impl AsRef<Path>, cfg: &Config) -> io::Result<()> {
    let path = cstring(path.as_ref())?;
    let cfg = Config { size: std::mem::size_of::<Config>() as u32, ..*cfg };
    let status = unsafe { ffi::tnl_serve(path.as_ptr(), &cfg) };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(-status));
    }
    Ok(())
}

fn cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn tnl_bool(flag: bool) -> u32 {
    if flag {
        TNL_TRUE
    } else {
        TNL_FALSE
    }
}

/// The result of a call that may wait for a break, with its token.
fn pending(status: c_int, token: u64) -> Result<()> {
    match status {
        TNL_BREAK_PENDING => Err(Error::BreakPending { token, wait_ms: 0, conflict: None }),
        status => check(status),
    }
}

/// The result of a lock test, with the lock in the way.
fn conflict_of(status: c_int, conflict: LockReq) -> Result<()> {
    match status {
        TNL_LOCK_CONFLICT => Err(Error::LockConflict { conflict: Some(conflict) }),
        status => check(status),
    }
}

/// The first `len` bytes of `buf`, which the library wrote.
fn filled(buf: &[MaybeUninit<u8>], len: u32) -> Vec<u8> {
    let len = (len as usize).min(buf.len());
    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) }.to_vec()
}
