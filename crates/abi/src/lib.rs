// SPDX-License-Identifier: MIT
//! The constants and struct layouts of the C ABI in include/tnlock.h,
//! tnlock_iter.h and tnlock_private.h. The library implements the ABI
//! with these types, and tnlock-client calls it with them, so the two
//! cannot disagree. The asserts at the end of this file and those in
//! tests/abi/abi_test.c hold the layouts to the headers.

use std::ffi::c_void;

/// tnl_bool is TNL_FALSE for no and any other value for yes. Read it as
/// `!= 0` and never as a Rust bool, which may hold only 0 and 1.
pub type Bool = u32;
pub const TNL_FALSE: Bool = 0;
pub const TNL_TRUE: Bool = 1;

pub const TNL_OK: i32 = 0;
pub const TNL_SHARING_VIOLATION: i32 = 1;
pub const TNL_DELETE_PENDING: i32 = 2;
pub const TNL_BREAK_PENDING: i32 = 3;
pub const TNL_LOCK_CONFLICT: i32 = 4;
pub const TNL_NOT_LOCKED: i32 = 5;
pub const TNL_NOT_FOUND: i32 = 6;
pub const TNL_EXISTS: i32 = 7;
pub const TNL_ACCESS_DENIED: i32 = 8;
pub const TNL_INVALID: i32 = 9;
pub const TNL_RANGE: i32 = 10;
pub const TNL_TOO_BIG: i32 = 11;
pub const TNL_NOT_BREAKING: i32 = 12;
pub const TNL_UNAVAILABLE: i32 = 13;
pub const TNL_RESOURCES: i32 = 14;
/// A rename moved the path a call names after the server looked it up
/// (S11.1).
pub const TNL_MOVED: i32 = 15;
/// Both directory changes that a context keeps run, so a third changes
/// nothing until the server ends one and calls again (S4.12).
pub const TNL_BUSY: i32 = 16;

pub const TNL_READ: u32 = 1;
pub const TNL_WRITE: u32 = 2;
pub const TNL_DELETE: u32 = 4;

pub const CACHE_READ: u32 = 1;
pub const CACHE_HANDLE: u32 = 2;
pub const CACHE_WRITE: u32 = 4;

pub const BLOB_MAX: usize = 1024;
pub const OWNER_DATA_MAX: usize = 64;
pub const REC_MAX: usize = 4096;
pub const PATH_MAX: usize = 8192;
pub const TAG_MAX: usize = 64;
pub const OWNER_TAG_MAX: usize = 32;

/// The tnl_info() bit that says tnl_serve() runs a daemon (S10.1). This
/// implementation never sets it.
pub const INFO_DAEMON: u32 = 1;

/// The kinds of open, in tnl_open_req.kind. The kind says which member of
/// the union holds the protocol's request (S3.0).
pub const KIND_SMB2: u32 = 1;
pub const KIND_NFS4: u32 = 2;
pub const KIND_LOCAL: u32 = 3;

/// The flags of tnl_open_req.flags, for every kind of open. They are the
/// engine's own flags of the same name, so they pass through to it
/// unchanged. OPEN_TRUNCATE is the engine's OPEN_BREAK_READ (S3.3, S4.3).
pub const OPEN_DELETE_ON_CLOSE: u32 = 0x01;
pub const OPEN_DURABLE: u32 = 0x02;
pub const OPEN_TRUNCATE: u32 = 0x04;
pub const OPEN_DIR: u32 = 0x20;
pub const OPEN_PERSIST: u32 = 0x40;
pub const OPEN_ALLOC: u32 = 0x100;
pub const OPEN_IO: u32 = 0x200;
/// The open's context made the file, under the reservation of `name_key`
/// (S3.8).
pub const OPEN_CREATED: u32 = 0x2000;
/// Asks tnl_name_key to fold the name's case first (S3.8).
pub const NAME_CASELESS: u32 = 0x1;
/// An SMB2 open with the SMB3 POSIX create context (S3.0; POSIX-FSA
/// 2.1.1.3).
pub const OPEN_POSIX: u32 = 0x4000;
/// An SMB2 open with CreateDisposition FILE_SUPERSEDE, beside
/// OPEN_TRUNCATE (S3.1; MS-FSA 2.1.5.1.2).
pub const OPEN_SUPERSEDE: u32 = 0x8000;
/// Tells tnl_dir_change that a name in the directory is added, removed or
/// renamed, or that the directory's own attributes change (S4.12).
pub const DIR_NAMES: u32 = 0x1;
/// Tells tnl_dir_change that an entry's attributes, times or size change
/// (S4.12).
pub const DIR_ENTRY: u32 = 0x2;
/// Asks tnl_open_below to break handle caching below the directory first
/// (S3.9).
pub const BELOW_BREAK: u32 = 0x2;
/// Asks tnl_open_below to hold new Windows opens below the directory until
/// the rename is done (S3.9).
pub const BELOW_HOLD: u32 = 0x4;
pub const OPEN_PUBLIC: u32 = OPEN_DELETE_ON_CLOSE
    | OPEN_DURABLE
    | OPEN_TRUNCATE
    | OPEN_DIR
    | OPEN_PERSIST
    | OPEN_ALLOC
    | OPEN_IO
    | OPEN_CREATED
    | OPEN_POSIX
    | OPEN_SUPERSEDE;

// tnl_open() derives the engine's other open flags, in
// req::KindArgs::flags, from the kind's request (req.rs). They are not in
// the header.
/// The open truncates (S3.3). It is the engine's name for OPEN_TRUNCATE.
pub const OPEN_BREAK_READ: u32 = OPEN_TRUNCATE;
/// The open renames or deletes the name. A LOCAL open with TNL_DELETE sets it.
pub const OPEN_BREAK_HANDLE: u32 = 0x08;
/// The grant is a recall grant, which is an NFS4 delegation (S4.4).
pub const OPEN_RECALL: u32 = 0x10;
/// The grant is an SMB2 oplock (S3.3, S4.3).
pub const OPEN_OPLOCK: u32 = 0x80;
/// The open is an NFS4 or a LOCAL one. POSIX locks are advisory to its
/// I/O (S7.8). Listings show its kind. An open with neither bit is SMB2.
pub const OPEN_KIND_NFS4: u32 = 0x400;
pub const OPEN_KIND_LOCAL: u32 = 0x800;
/// The grant gets the state asked for or none. An NFS4 WANT_WRITE_DELEG
/// sets it (S3.0, S4.4; RFC 8881 18.16.3).
pub const OPEN_WANT_EXACT: u32 = 0x1000;
pub const OPEN_FLAGS: u32 = 0xffff;

/// NT access rights, as in tnl_open_req.args.smb2.access (S3.1; MS-SMB2
/// 2.2.13.1.1).
pub const ACC_READ_DATA: u32 = 0x1;
pub const ACC_WRITE_DATA: u32 = 0x2;
pub const ACC_APPEND_DATA: u32 = 0x4;
pub const ACC_READ_EA: u32 = 0x8;
pub const ACC_WRITE_EA: u32 = 0x10;
pub const ACC_EXECUTE: u32 = 0x20;
pub const ACC_DELETE_CHILD: u32 = 0x40;
pub const ACC_READ_ATTRIBUTES: u32 = 0x80;
pub const ACC_WRITE_ATTRIBUTES: u32 = 0x100;
pub const ACC_DELETE: u32 = 0x1_0000;
pub const ACC_READ_CONTROL: u32 = 0x2_0000;
pub const ACC_WRITE_DAC: u32 = 0x4_0000;
pub const ACC_WRITE_OWNER: u32 = 0x8_0000;
pub const ACC_SYNCHRONIZE: u32 = 0x10_0000;
pub const ACC_SYSTEM_SECURITY: u32 = 0x100_0000;
pub const ACC_VALID: u32 = 0x011f_01ff;

pub const OPEN_RES_BREAKING: u32 = 1;

pub const BREAK_DATA: u32 = 1;
pub const BREAK_NAME: u32 = 2;
pub const BREAK_ATTR: u32 = 4;
pub const BREAK_SECURITY: u32 = 8;
/// A tnl_break() flag beside the BREAK_* kinds. With it the call holds nothing (S4.7).
pub const BREAK_NO_HOLD: u32 = 0x100;

pub const RECONNECT_BREAKING: u32 = 1;

pub const CLOSE_DELETE: u32 = 1;
/// The close hands over the delete of the whole file whose stream it closed.
/// MS-FSA 2.1.5.5 phase 3: the file's name goes with the last open of any of
/// its streams (S3.5).
pub const CLOSE_DELETE_FILE: u32 = 2;
/// A tnl_close_flags() flag: the directory that the handle opened is not
/// empty, so the close sets no delete pending (S3.5; MS-FSA 2.1.5.5 phase
/// 1).
pub const CLOSE_NOT_EMPTY: u32 = 4;
/// A tnl_close_flags() flag: the open's connection is gone, and a durable
/// open becomes an orphan as at its owner's end (S6.2; MS-SMB2 3.3.7.1).
pub const CLOSE_ORPHAN: u32 = 8;
/// A tnl_close_flags() flag: the open's session logged off, and a durable
/// open becomes an orphan whatever its grant (S6.2; MS-SMB2 3.3.5.6).
pub const CLOSE_ORPHAN_ANY: u32 = 0x10;
/// A tnl_close_res flag: the open became an orphan and did not close
/// (S6.2).
pub const CLOSE_ORPHANED: u32 = 0x20;

pub const LK_EXCL: u32 = 1;
/// A lock slot's mark of a POSIX lock, which `LockReq::eflags` sets from
/// the request's kind. It is not in the header.
pub const LK_POSIX: u32 = 2;
pub const LK_WAIT: u32 = 4;
pub const LK_MINE: u32 = 8;
pub const LK_ALLOC: u32 = 0x10;
/// The values of tnl_lock_req.kind.
pub const LOCK_WINDOWS: u32 = 1;
pub const LOCK_POSIX: u32 = 2;

pub const FILE_DELETE_PENDING: u32 = 1;

pub const REC_CREATE: u32 = 1;
pub const REC_OWNED: u32 = 2;
pub const REC_DURABLE: u32 = 4;
/// The RecInfo flag that says the record is keyed by a file (S8.1).
pub const REC_FILE: u32 = 8;

pub const EV_BREAK: u32 = 1;
pub const EV_RETRY: u32 = 2;
/// A delete that no closer takes, passed to the context that
/// tnl_delete_ctx registered (S3.5).
pub const EV_DELETE: u32 = 3;
/// The end of a courtesy orphan, for the context that made it (S6.6).
pub const EV_PURGED: u32 = 4;
pub const EVF_ACK: u32 = 1;
pub const EVF_TIMEOUT: u32 = 2;

/// The id of a file (S2.1). Two ids name one file only if every field is
/// the same.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Hash)]
pub struct FileId {
    pub fsid: u64,
    pub ino: u64,
    pub gen: u32,
    /// The header requires 0 here. It is compared with the other fields.
    pub pad: u32,
    pub stream: u64,
}

/// The number of words in a file id and in a record key (records.rs).
pub const ID_WORDS: usize = 4;

impl FileId {
    /// The id's fields in order, as words. Listings sort files by them. A
    /// record keyed by a file is hashed and keyed by them. The file table's
    /// hash leaves the stream out (engine.rs `hash_file`), so a file's
    /// streams stay in its group of buckets (Engine::file_place).
    #[inline]
    pub fn words(&self) -> [u64; ID_WORDS] {
        [self.fsid, self.ino, (self.gen as u64) << 32 | self.pad as u64, self.stream]
    }

    #[inline]
    pub fn from_words(id_words: [u64; ID_WORDS]) -> FileId {
        FileId {
            fsid: id_words[0],
            ino: id_words[1],
            gen: (id_words[2] >> 32) as u32,
            pad: id_words[2] as u32,
            stream: id_words[3],
        }
    }

    /// Are both ids streams of one file? Every field but `stream` is equal.
    #[inline]
    pub fn same_file(&self, other: &FileId) -> bool {
        (self.fsid, self.ino, self.gen, self.pad) == (other.fsid, other.ino, other.gen, other.pad)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Hash)]
pub struct Key {
    pub hi: u64,
    pub lo: u64,
}

impl Key {
    pub fn is_zero(&self) -> bool {
        self.hi == 0 && self.lo == 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Config {
    pub size: u32,
    pub max_files: u32,
    pub max_procs: u32,
    pub shards: u32,
    pub break_timeout_ms: u32,
    pub flags: u32,
    pub file_locks: u32,
    pub file_streams: u32,
    pub pad: u32,
}

/// tnl_open_req.args.smb2 holds an SMB2 CREATE (MS-SMB2 2.2.13). The fields
/// hold the protocol's values. `access` is the access granted, not the
/// one asked for (S3.1).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Smb2Open {
    pub access: u32,
    pub share: u32,
    pub oplock: u32,
    pub lease_state: u32,
    pub key: Key,
    pub epoch: u32,
    pub pad: u32,
    pub alloc_size: u64,
}

/// tnl_open_req.args.nfs4 holds an NFSv4.1 OPEN (RFC 8881 18.16).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Nfs4Open {
    pub share_access: u32,
    pub share_deny: u32,
}

/// tnl_open_req.args.local holds an open that denies nothing and gets no
/// grant. With OPEN_IO, `off` and `len` are the bytes of the I/O, which
/// RFC 8881 9.1.2 checks against share reservations and mandatory locks
/// (S3.7).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct LocalOpen {
    pub access: u32,
    pub pad: u32,
    pub off: u64,
    pub len: u64,
}

/// The union of tnl_open_req. Read the member that `kind` names. Every
/// member is plain integers, so any bytes are a valid value of each.
/// `space` is in Rust only. It spans the union so that the union can be
/// zeroed and printed.
#[repr(C)]
#[derive(Clone, Copy)]
pub union OpenKind {
    pub smb2: Smb2Open,
    pub nfs4: Nfs4Open,
    pub local: LocalOpen,
    pub space: [u64; 6],
}

impl std::fmt::Debug for OpenKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Every member is plain integers, so any bytes are a valid `space`.
        write!(formatter, "OpenKind {:x?}", unsafe { self.space })
    }
}

/// tnl_datum is `len` bytes at `data`. The caller holds them in a
/// request, the walk's buffer in a listing, and the context's buffer in a
/// close's result.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Datum {
    pub data: *const c_void,
    pub len: u64,
}

impl Default for Datum {
    fn default() -> Datum {
        Datum { data: std::ptr::null(), len: 0 }
    }
}

impl Datum {
    /// The datum of `bytes`. It is valid only while `bytes` lives.
    pub fn of(bytes: &[u8]) -> Datum {
        Datum { data: bytes.as_ptr() as *const c_void, len: bytes.len() as u64 }
    }
}

/// tnl_open_req.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OpenReq {
    pub kind: u32,
    pub flags: u32,
    pub file: FileId,
    pub client: Key,
    pub cookie: u64,
    pub blob: Datum,
    pub path: Datum,
    pub tag: Datum,
    pub durable_ms: u32,
    pub break_ms: u32,
    pub args: OpenKind,
    /// The tnl_name_key() of the name the file was found by, or 0 (S3.8).
    pub name_key: u64,
    /// The tnl_moves() that the server read before the lookup that gave
    /// `path`, or 0 for no check (S11.1).
    pub moves: u64,
    /// The bytes that the process making the open keeps with it (S6.5).
    pub owner_data: Datum,
}

impl Default for OpenReq {
    fn default() -> OpenReq {
        OpenReq {
            kind: 0,
            flags: 0,
            file: FileId::default(),
            client: Key::default(),
            cookie: 0,
            blob: Datum::default(),
            path: Datum::default(),
            tag: Datum::default(),
            durable_ms: 0,
            break_ms: 0,
            args: OpenKind { space: [0; 6] },
            name_key: 0,
            moves: 0,
            owner_data: Datum::default(),
        }
    }
}

impl OpenReq {
    /// An SMB2 request with `open` and every other field at its default.
    pub fn smb2(open: Smb2Open) -> OpenReq {
        let mut req = OpenReq { kind: KIND_SMB2, ..OpenReq::default() };
        req.args.smb2 = open;
        req
    }
    /// An NFS4 request with `open` and every other field at its default.
    pub fn nfs4(open: Nfs4Open) -> OpenReq {
        let mut req = OpenReq { kind: KIND_NFS4, ..OpenReq::default() };
        req.args.nfs4 = open;
        req
    }
    /// A LOCAL request with `open` and every other field at its default.
    pub fn local(open: LocalOpen) -> OpenReq {
        let mut req = OpenReq { kind: KIND_LOCAL, ..OpenReq::default() };
        req.args.local = open;
        req
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct OpenRes {
    pub handle: u64,
    pub token: u64,
    pub granted: u32,
    pub epoch: u32,
    pub flags: u32,
    /// With TNL_BREAK_PENDING, the milliseconds until the file's next
    /// deadline, at least 1, or 0 if there is none (S4.9).
    pub wait_ms: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct CloseRes {
    pub delete_cookie: u64,
    pub flags: u32,
    /// The length of the setter's path, or 0 if there is none (S3.5).
    pub path_len: u32,
}

/// tnl_close_res. `path` points into the context's own buffer, which keeps
/// it until the context's next call (S3.5).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CloseResC {
    pub delete_cookie: u64,
    pub flags: u32,
    pub pad: u32,
    pub path: Datum,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ReconnectRes {
    pub file: FileId,
    pub handle: u64,
    pub granted: u32,
    pub epoch: u32,
    pub break_to: u32,
    pub flags: u32,
    pub blob_len: u32,
    pub owner_len: u32,
    pub blob: *mut c_void,
    pub owner_data: *mut c_void,
}

impl Default for ReconnectRes {
    fn default() -> ReconnectRes {
        ReconnectRes {
            file: FileId::default(),
            handle: 0,
            granted: 0,
            epoch: 0,
            break_to: 0,
            flags: 0,
            blob_len: 0,
            owner_len: 0,
            blob: std::ptr::null_mut(),
            owner_data: std::ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct LockReq {
    pub handle: u64,
    pub owner: u64,
    pub off: u64,
    pub len: u64,
    pub flags: u32,
    /// LOCK_WINDOWS or LOCK_POSIX (S7.1). Any other value is TNL_INVALID.
    pub kind: u32,
    /// With LK_ALLOC, the stream's allocation size (S7.6).
    pub alloc_size: u64,
}

impl LockReq {
    /// The request's flags, with LK_POSIX added for a POSIX lock. Lock
    /// slots keep this form, and the code in brl.rs computes with it.
    #[inline]
    pub fn eflags(&self) -> u32 {
        self.flags | if self.kind == LOCK_POSIX { LK_POSIX } else { 0 }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub opens: u32,
    pub orphans: u32,
    pub grants: u32,
    pub locks: u32,
    pub waiters: u32,
    pub flags: u32,
    /// For a file itself, which is stream 0, the opens of its streams
    /// (S2.2).
    pub stream_opens: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Event {
    pub type_: u32,
    pub flags: u32,
    pub from: u32,
    pub to: u32,
    pub epoch: u32,
    /// For EV_BREAK, the grant's protocol, which is KIND_SMB2 or KIND_NFS4
    /// (S4.1).
    pub kind: u32,
    pub token: u64,
    pub file: FileId,
    pub client: Key,
    pub lease: Key,
}

pub const OI_ORPHAN: u32 = 1;
pub const OI_MINE: u32 = 2;
pub const OI_BREAKING: u32 = 4;

/// An open in a listing (S11.2). Its datums point into the listing's buffer.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OpenInfo {
    pub file: FileId,
    pub client: Key,
    pub lease: Key,
    pub cookie: u64,
    pub id: u64,
    pub opened: u64,
    pub expires_ms: u64,
    pub path: Datum,
    pub tag: Datum,
    pub owner_tag: Datum,
    pub access: u32,
    pub share: u32,
    pub flags: u32,
    pub info: u32,
    pub granted: u32,
    pub epoch: u32,
    pub break_to: u32,
    pub pid: i32,
    pub durable_ms: u32,
    pub kind: u32,
    pub owner_data: Datum,
}

pub const GI_DELEG: u32 = 1;
pub const GI_OPLOCK: u32 = 2;
pub const GI_BREAKING: u32 = 4;
pub const GI_ORPHAN: u32 = 8;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct GrantInfo {
    pub file: FileId,
    pub client: Key,
    pub lease: Key,
    pub state: u32,
    pub epoch: u32,
    pub break_to: u32,
    pub flags: u32,
    pub opens: u32,
    pub pid: i32,
    pub timeout_ms: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct LockInfo {
    pub file: FileId,
    pub owner: u64,
    pub off: u64,
    pub len: u64,
    pub open: u64,
    pub owner_tag: Datum,
    pub flags: u32,
    pub pid: i32,
    pub kind: u32,
    pub pad: u32,
}

pub const LIST_OPENS: u32 = 1;
pub const LIST_GRANTS: u32 = 2;
pub const LIST_LOCKS: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileList {
    pub file: FileId,
    pub info: FileInfo,
    pub delete_cookie: u64,
    pub opens: *const OpenInfo,
    pub grants: *const GrantInfo,
    pub locks: *const LockInfo,
}

/// A walk's position (S11.2). It is opaque to callers.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub words: [u64; 8],
}

pub const NS_RESERVED: u32 = 0xfff0_0000;
pub const NS_SESSION: u32 = 0xfff0_0001;
pub const NS_SHARE: u32 = 0xfff0_0002;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RecInfo {
    pub key: Key,
    pub file: FileId,
    pub ns: u32,
    pub flags: u32,
    pub val: Datum,
    pub owner_tag: Datum,
    pub pid: i32,
    pub pad: u32,
}

pub const PI_SELF: u32 = 1;

pub const REVOKE_GRANTS: u32 = 1;
pub const REVOKE_ORPHANS: u32 = 2;

/// What tnl_fsid_revoke did (S11.6).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct RevokeRes {
    pub grants: u64,
    pub orphans: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcInfo {
    pub pid: i32,
    pub contexts: u32,
    pub flags: u32,
    pub pad: u32,
    pub owner_tag: Datum,
    pub attached: u64,
}

pub const STATS_TABLES: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct TableStats {
    pub name: [u8; 16],
    pub capacity: u64,
    /// Slots in use. Each context may keep up to 16 more slots free in its
    /// cache, where no other context can take them. So a call can get
    /// -ENOSPC while `used` is below `capacity` (S10.4).
    pub used: u64,
    pub high: u64,
    pub slot_size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub size: u32,
    pub ntables: u32,
    pub created: u64,
    pub bytes: u64,
    pub tables: [TableStats; STATS_TABLES],
    pub files: u64,
    pub opens: u64,
    pub orphans: u64,
    pub grants: [u64; 8],
    pub breaks: u64,
    pub waiters: u64,
    pub locks: u64,
    pub records: u64,
    pub procs: u64,
    pub contexts: u64,
    pub n_opens: u64,
    pub n_closes: u64,
    pub n_breaks: u64,
    pub n_acks: u64,
    pub n_timeouts: u64,
    pub n_orphaned: u64,
    pub n_reclaimed: u64,
    pub n_purged: u64,
    pub n_reaped: u64,
    pub n_ring_fails: u64,
    pub n_refused: u64,
}

const _: () = assert!(
    std::mem::size_of::<FileId>() == 32
        && std::mem::offset_of!(FileId, gen) == 16
        && std::mem::offset_of!(FileId, stream) == 24
        && std::mem::size_of::<FileId>() == ID_WORDS * 8
);
const _: () = assert!(std::mem::size_of::<Datum>() == 16 && std::mem::offset_of!(Datum, len) == 8);
const _: () = assert!(
    std::mem::size_of::<OpenReq>() == 200
        && std::mem::offset_of!(OpenReq, name_key) == 168
        && std::mem::offset_of!(OpenReq, moves) == 176
        && std::mem::offset_of!(OpenReq, cookie) == 56
        && std::mem::offset_of!(OpenReq, blob) == 64
        && std::mem::offset_of!(OpenReq, path) == 80
        && std::mem::offset_of!(OpenReq, tag) == 96
        && std::mem::offset_of!(OpenReq, durable_ms) == 112
        && std::mem::offset_of!(OpenReq, break_ms) == 116
        && std::mem::offset_of!(OpenReq, args) == 120
        && std::mem::offset_of!(OpenReq, owner_data) == 184
);
const _: () = assert!(
    std::mem::size_of::<OpenKind>() == 48
        && std::mem::size_of::<Smb2Open>() == 48
        && std::mem::offset_of!(Smb2Open, key) == 16
        && std::mem::offset_of!(Smb2Open, alloc_size) == 40
        && std::mem::size_of::<Nfs4Open>() == 8
        && std::mem::size_of::<LocalOpen>() == 24
        && std::mem::offset_of!(LocalOpen, off) == 8
);
const _: () =
    assert!(std::mem::size_of::<OpenInfo>() == 200 && std::mem::offset_of!(OpenInfo, path) == 96);
const _: () = assert!(
    std::mem::offset_of!(OpenInfo, owner_tag) == 128
        && std::mem::offset_of!(OpenInfo, access) == 144
        && std::mem::offset_of!(OpenInfo, durable_ms) == 176
        && std::mem::offset_of!(OpenInfo, kind) == 180
        && std::mem::offset_of!(OpenInfo, owner_data) == 184
);
const _: () = assert!(
    std::mem::size_of::<GrantInfo>() == 96 && std::mem::offset_of!(GrantInfo, timeout_ms) == 88
);
const _: () = assert!(
    std::mem::size_of::<LockInfo>() == 96 && std::mem::offset_of!(LockInfo, owner_tag) == 64
);
const _: () = assert!(std::mem::size_of::<FileInfo>() == 32);
const _: () =
    assert!(std::mem::size_of::<FileList>() == 96 && std::mem::offset_of!(FileList, opens) == 72);
const _: () = assert!(std::mem::size_of::<Cursor>() == 64);
const _: () = assert!(
    std::mem::size_of::<RecInfo>() == 96
        && std::mem::offset_of!(RecInfo, file) == 16
        && std::mem::offset_of!(RecInfo, val) == 56
        && std::mem::offset_of!(RecInfo, owner_tag) == 72
        && std::mem::offset_of!(RecInfo, pid) == 88
);
const _: () = assert!(
    std::mem::size_of::<ProcInfo>() == 40
        && std::mem::offset_of!(ProcInfo, owner_tag) == 16
        && std::mem::offset_of!(ProcInfo, attached) == 32
);
const _: () = assert!(
    std::mem::size_of::<TableStats>() == 48
        && std::mem::size_of::<RevokeRes>() == 16
        && std::mem::offset_of!(RevokeRes, orphans) == 8
);
const _: () =
    assert!(std::mem::size_of::<Stats>() == 1016 && std::mem::offset_of!(Stats, files) == 792);
const _: () = assert!(
    std::mem::offset_of!(Stats, n_opens) == 928
        && std::mem::offset_of!(Stats, n_ring_fails) == 1000
        && std::mem::offset_of!(Stats, n_refused) == 1008
);
const _: () = assert!(std::mem::size_of::<OpenRes>() == 32);
const _: () = assert!(std::mem::size_of::<ReconnectRes>() == 80);
const _: () = assert!(std::mem::size_of::<LockReq>() == 48);
const _: () = assert!(
    std::mem::size_of::<Event>() == 96
        && std::mem::offset_of!(Event, file) == 32
        && std::mem::offset_of!(Event, lease) == 80
);
const _: () = assert!(std::mem::offset_of!(OpenRes, flags) == 24);
const _: () = assert!(
    std::mem::offset_of!(LockReq, kind) == 36 && std::mem::offset_of!(LockInfo, kind) == 88
);
const _: () = assert!(
    std::mem::offset_of!(ReconnectRes, break_to) == 48
        && std::mem::offset_of!(ReconnectRes, owner_len) == 60
        && std::mem::offset_of!(ReconnectRes, blob) == 64
        && std::mem::offset_of!(ReconnectRes, owner_data) == 72
);
const _: () = assert!(std::mem::size_of::<Key>() == 16);
const _: () = assert!(
    std::mem::size_of::<CloseResC>() == 32
        && std::mem::offset_of!(CloseResC, flags) == 8
        && std::mem::offset_of!(CloseResC, path) == 16
);
const _: () = assert!(
    std::mem::size_of::<Config>() == 36
        && std::mem::offset_of!(Config, file_locks) == 24
        && std::mem::offset_of!(Config, pad) == 32
);
