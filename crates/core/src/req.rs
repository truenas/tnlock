// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module puts the typed requests of the C ABI in the engine's terms.
//! The member of an SMB2, NFS4 or LOCAL open becomes a `KindArgs` (S3.0).
//! It holds an NT access mask, share bits, a grant key and state, and the
//! engine's flags. The engine reads the request's other fields in place
//! (opens.rs `open_req`). `OpenArgs` holds both by value, for tests and for
//! a request posted to a combiner. The rules that run after this see no
//! protocol. A lock request needs no translation, since brl.rs reads its
//! kind (S7.1).

use crate::abi::*;

// These are the values of the protocols' own fields, as the client sends
// them. The header names none of them, since each server has them already.
/// SMB2 RequestedOplockLevel (MS-SMB2 2.2.13).
const SMB2_OPLOCK_NONE: u32 = 0x00;
const SMB2_OPLOCK_II: u32 = 0x01;
const SMB2_OPLOCK_EXCLUSIVE: u32 = 0x08;
const SMB2_OPLOCK_BATCH: u32 = 0x09;
const SMB2_OPLOCK_LEASE: u32 = 0xff;
/// NFS4 OPEN4args share_access and share_deny (RFC 8881 18.16).
const NFS4_ACCESS_READ: u32 = 0x1;
const NFS4_ACCESS_WRITE: u32 = 0x2;
const NFS4_WANT_MASK: u32 = 0xff00;
const NFS4_WANT_NO_PREFERENCE: u32 = 0x0000;
const NFS4_WANT_READ_DELEG: u32 = 0x0100;
const NFS4_WANT_WRITE_DELEG: u32 = 0x0200;
const NFS4_WANT_ANY_DELEG: u32 = 0x0300;
const NFS4_WANT_CANCEL: u32 = 0x0500;
const NFS4_WANT_SIGNAL_DELEG_WHEN_RESRC_AVAIL: u32 = 0x1_0000;
const NFS4_WANT_PUSH_DELEG_WHEN_UNCONTENDED: u32 = 0x2_0000;
const NFS4_DENY_READ: u32 = 0x1;
const NFS4_DENY_WRITE: u32 = 0x2;

/// An open in the engine's terms (opens.rs), which every kind of request
/// becomes. `flags` holds the engine's OPEN_* bits. `pad` is the engine's
/// own, and a posted request carries the names' lengths in it. The struct
/// is posted whole to a combiner (mbox.rs). It holds the blob's length
/// but not its address, which means nothing to a combiner in another
/// process. The blob goes beside it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenArgs {
    pub file: FileId,
    pub client: Key,
    /// The grant's key, with `client`, or zero for no grant (S4.1).
    pub lease: Key,
    pub cookie: u64,
    /// The tnl_moves() read before the lookup that gave the path (S11.1).
    pub moves: u64,
    pub blob_len: u32,
    pub access: u32,
    pub share: u32,
    pub flags: u32,
    pub want: u32,
    pub durable_ms: u32,
    pub epoch: u32,
    pub break_ms: u32,
    pub pad: u32,
    /// The stream's allocation size, with OPEN_ALLOC (S4.4).
    pub alloc_size: u64,
}

/// The kind's part of an open in the engine's terms, beside the request
/// it came from (opens.rs `open_req`). The engine reads the fields every
/// kind shares, such as the file, client, cookie and times, from the
/// request in place. These are the fields each kind maps. `flags` holds
/// the engine's OPEN_* bits, both the request's and those its kind adds.
#[derive(Clone, Copy, Debug, Default)]
pub struct KindArgs {
    /// The grant's key, with the request's client, or zero for no grant (S4.1).
    pub lease: Key,
    /// The stream's allocation size, with OPEN_ALLOC (S4.4).
    pub alloc_size: u64,
    pub access: u32,
    pub share: u32,
    pub flags: u32,
    pub want: u32,
    pub epoch: u32,
    /// The bytes of the I/O, with OPEN_IO (S3.7). An open posted to a
    /// combiner never has OPEN_IO, so OpenArgs leaves them out.
    pub io_off: u64,
    pub io_len: u64,
}

impl OpenArgs {
    /// Splits an open held by value, as tests and a combiner's posting hold
    /// it, into the request and the kind's part.
    pub fn split(&self) -> (OpenReq, KindArgs) {
        let req = OpenReq {
            flags: self.flags & OPEN_PUBLIC,
            file: self.file,
            client: self.client,
            cookie: self.cookie,
            durable_ms: self.durable_ms,
            break_ms: self.break_ms,
            moves: self.moves,
            ..OpenReq::default()
        };
        let args = KindArgs {
            lease: self.lease,
            alloc_size: self.alloc_size,
            access: self.access,
            share: self.share,
            flags: self.flags,
            want: self.want,
            epoch: self.epoch,
            ..KindArgs::default()
        };
        (req, args)
    }

    /// Joins request `req` and its kind's part `args` into an open by value.
    pub fn join(req: &OpenReq, args: &KindArgs) -> OpenArgs {
        OpenArgs {
            file: req.file,
            client: req.client,
            lease: args.lease,
            cookie: req.cookie,
            moves: req.moves,
            // A length past 32 bits stays past every limit (S6.5).
            blob_len: req.blob.len.min(u32::MAX as u64) as u32,
            access: args.access,
            share: args.share,
            flags: args.flags,
            want: args.want,
            durable_ms: req.durable_ms,
            epoch: args.epoch,
            break_ms: req.break_ms,
            pad: 0,
            alloc_size: args.alloc_size,
        }
    }
}

/// S3.0: builds the engine's open for request `req` by value, for tests.
/// tnl_open() uses `kind_args`, and the engine reads the rest of `req` in
/// place.
pub fn open_args(req: &OpenReq, out: &mut OpenArgs) -> i32 {
    let mut args = KindArgs::default();
    let status = kind_args(req, &mut args);
    if status == TNL_OK {
        *out = OpenArgs::join(req, &args);
    }
    status
}

/// S3.0: writes the kind's part of request `req` to `args` and returns TNL_OK.
/// A field out of its range gives TNL_INVALID. Only that part is written.
/// The engine reads the rest of `req` in place, since a copy of the request
/// costs an open more than the mapping does. The caller checks the names
/// and the blob, which are pointers.
pub fn kind_args(req: &OpenReq, args: &mut KindArgs) -> i32 {
    // S2.1: a pad left unset would name another file. S3.0: only SMB2
    // has a POSIX open, since NFS4 and LOCAL opens are POSIX opens already.
    // S3.1: only an SMB2 open that truncates supersedes.
    if req.flags & !OPEN_PUBLIC != 0
        || req.file.pad != 0
        || req.flags & (OPEN_POSIX | OPEN_SUPERSEDE) != 0
            && (req.kind != KIND_SMB2
                || req.flags & (OPEN_SUPERSEDE | OPEN_TRUNCATE) == OPEN_SUPERSEDE)
    {
        return TNL_INVALID;
    }
    // The common flags are the engine's own (tnl_abi).
    *args = KindArgs { flags: req.flags, ..KindArgs::default() };
    // Each member is plain integers, so reading the one `kind` names reads
    // defined bytes, whichever member the caller wrote. SMB2 goes first,
    // since an if costs it less than a jump table would.
    let result = if req.kind == KIND_SMB2 {
        smb2(args, unsafe { &req.args.smb2 })
    } else if req.kind == KIND_NFS4 {
        nfs4(args, &req.client, unsafe { &req.args.nfs4 })
    } else if req.kind == KIND_LOCAL {
        local(args, &req.client, req.cookie, unsafe { &req.args.local })
    } else {
        Err(TNL_INVALID)
    };
    match result {
        Ok(()) => TNL_OK,
        Err(status) => status,
    }
}

/// S3.0 maps an SMB2 open (MS-SMB2 2.2.13, MS-FSA 2.1.5.1). The NT access
/// and the share modes pass as they are. An oplock is a grant with the
/// oplock flag. Level II is read caching, exclusive is read and write
/// caching, and batch is read, write and handle caching. A lease is its
/// key, its state and its epoch. The engine checks the access, the share
/// and a lease's state for every open (opens.rs `open_ext`), so they pass
/// here unchecked.
fn smb2(args: &mut KindArgs, open: &Smb2Open) -> Result<(), i32> {
    if open.pad != 0 || args.flags & OPEN_IO != 0 {
        return Err(TNL_INVALID);
    }
    args.access = open.access;
    args.share = open.share;
    args.alloc_size = open.alloc_size;
    let want = match open.oplock {
        SMB2_OPLOCK_NONE => return Ok(()),
        SMB2_OPLOCK_II => CACHE_READ,
        SMB2_OPLOCK_EXCLUSIVE => CACHE_READ | CACHE_WRITE,
        SMB2_OPLOCK_BATCH => CACHE_READ | CACHE_WRITE | CACHE_HANDLE,
        SMB2_OPLOCK_LEASE => open.lease_state,
        _ => return Err(TNL_INVALID),
    };
    if open.key.is_zero() {
        return Err(TNL_INVALID);
    }
    args.lease = open.key;
    args.want = want;
    if open.oplock == SMB2_OPLOCK_LEASE {
        args.epoch = open.epoch;
    } else {
        args.flags |= OPEN_OPLOCK;
    }
    Ok(())
}

/// S3.0 maps an NFS4 open (RFC 8881 9.7, 18.16). READ is READ_DATA, and
/// WRITE is WRITE_DATA and APPEND_DATA. With a deny of READ the open does
/// not share read. With a deny of WRITE it shares neither write nor delete,
/// since a name opened so should not be removed (18.25.4). Every open of
/// the client shares one recall grant keyed by the client, so its opens
/// never recall its own delegation.
fn nfs4(args: &mut KindArgs, client: &Key, open: &Nfs4Open) -> Result<(), i32> {
    let access = open.share_access & (NFS4_ACCESS_READ | NFS4_ACCESS_WRITE);
    let want = open.share_access & NFS4_WANT_MASK;
    let known = NFS4_ACCESS_READ
        | NFS4_ACCESS_WRITE
        | NFS4_WANT_MASK
        | NFS4_WANT_SIGNAL_DELEG_WHEN_RESRC_AVAIL
        | NFS4_WANT_PUSH_DELEG_WHEN_UNCONTENDED;
    if access == 0
        || open.share_access & !known != 0
        || want > NFS4_WANT_CANCEL
        || open.share_deny & !(NFS4_DENY_READ | NFS4_DENY_WRITE) != 0
        || args.flags & (OPEN_ALLOC | OPEN_IO) != 0
        || client.is_zero()
    {
        return Err(TNL_INVALID);
    }
    args.access = 0;
    if access & NFS4_ACCESS_READ != 0 {
        args.access |= ACC_READ_DATA;
    }
    if access & NFS4_ACCESS_WRITE != 0 {
        args.access |= ACC_WRITE_DATA | ACC_APPEND_DATA;
    }
    args.share = 0;
    if open.share_deny & NFS4_DENY_READ == 0 {
        args.share |= TNL_READ;
    }
    if open.share_deny & NFS4_DENY_WRITE == 0 {
        args.share |= TNL_WRITE | TNL_DELETE;
    }
    args.flags |= OPEN_RECALL | OPEN_KIND_NFS4;
    args.lease = *client;
    // WRITE_DELEG wants a write delegation or none (RFC 8881 18.16.3).
    if want == NFS4_WANT_WRITE_DELEG {
        args.flags |= OPEN_WANT_EXACT;
    }
    args.want = match want {
        NFS4_WANT_READ_DELEG => CACHE_READ,
        NFS4_WANT_WRITE_DELEG | NFS4_WANT_ANY_DELEG => CACHE_READ | CACHE_WRITE,
        NFS4_WANT_NO_PREFERENCE if access & NFS4_ACCESS_WRITE != 0 => CACHE_READ | CACHE_WRITE,
        NFS4_WANT_NO_PREFERENCE => CACHE_READ,
        // NO_DELEG and CANCEL get the key without a state.
        _ => 0,
    };
    Ok(())
}

/// S3.6: the bits of an NFS4 OPEN that upgrades an open of `client` (RFC
/// 8881 9.9), with the request's `flags`, as S3.0 maps them.
pub fn nfs4_upgrade(
    client: &Key,
    flags: u32,
    share_access: u32,
    share_deny: u32,
    args: &mut KindArgs,
) -> i32 {
    *args = KindArgs { flags, ..KindArgs::default() };
    match nfs4(args, client, &Nfs4Open { share_access, share_deny }) {
        Ok(()) => TNL_OK,
        Err(status) => status,
    }
}

/// S3.6: the bits of an OPEN_DOWNGRADE. Its WANT bits mean nothing there,
/// and any other bit but READ and WRITE gives TNL_INVALID (RFC 8881 18.18.3).
pub fn nfs4_downgrade(
    client: &Key,
    share_access: u32,
    share_deny: u32,
    args: &mut KindArgs,
) -> i32 {
    let access = share_access & !NFS4_WANT_MASK;
    if access & !(NFS4_ACCESS_READ | NFS4_ACCESS_WRITE) != 0 {
        return TNL_INVALID;
    }
    nfs4_upgrade(client, 0, access, share_deny, args)
}

/// S3.0 maps a LOCAL open. Read access is READ_DATA, write access is
/// WRITE_DATA and APPEND_DATA, and delete access is DELETE. The open shares
/// all three. Delete access breaks handle caching first (OPEN_BREAK_HANDLE).
/// No access at all is an attribute open, with READ_ATTRIBUTES alone (S3.3).
fn local(args: &mut KindArgs, client: &Key, cookie: u64, open: &LocalOpen) -> Result<(), i32> {
    if open.access & !(TNL_READ | TNL_WRITE | TNL_DELETE) != 0
        || open.pad != 0
        || args.flags & OPEN_ALLOC != 0
    {
        return Err(TNL_INVALID);
    }
    if args.flags & OPEN_IO != 0 {
        io(args, client, cookie, open)?;
    } else if open.off | open.len != 0 {
        return Err(TNL_INVALID);
    }
    args.access = 0;
    if open.access & TNL_READ != 0 {
        args.access |= ACC_READ_DATA;
    }
    if open.access & TNL_WRITE != 0 {
        args.access |= ACC_WRITE_DATA | ACC_APPEND_DATA;
    }
    if open.access & TNL_DELETE != 0 {
        args.access |= ACC_DELETE;
        args.flags |= OPEN_BREAK_HANDLE;
    }
    if args.access == 0 {
        args.access = ACC_READ_ATTRIBUTES;
    }
    args.share = TNL_READ | TNL_WRITE | TNL_DELETE;
    args.flags |= OPEN_KIND_LOCAL;
    Ok(())
}

/// S3.7: an I/O open reads or writes, and lives for one I/O. A write
/// breaks as a data change does, which is what a truncation breaks too
/// (OPEN_BREAK_READ). RFC 8881 18.32.4: a WRITE recalls other clients'
/// delegations. RFC 8881 10.4.1: the sender's own needs no recall, so the
/// NFS4 client's key, as its recall grant has it, spares that grant in
/// the breaks. The open itself gets no grant.
fn io(args: &mut KindArgs, client: &Key, cookie: u64, open: &LocalOpen) -> Result<(), i32> {
    // A size change is a write of its bytes, so it needs no OPEN_TRUNCATE.
    const NOT_IO: u32 =
        OPEN_DURABLE | OPEN_PERSIST | OPEN_DELETE_ON_CLOSE | OPEN_DIR | OPEN_TRUNCATE;
    if open.access & (TNL_READ | TNL_WRITE) == 0
        || open.access & TNL_DELETE != 0
        || args.flags & NOT_IO != 0
        || cookie != 0
    {
        return Err(TNL_INVALID);
    }
    if open.access & TNL_WRITE != 0 {
        args.flags |= OPEN_BREAK_READ;
    }
    if !client.is_zero() {
        args.lease = *client;
        args.flags |= OPEN_RECALL;
    }
    args.io_off = open.off;
    args.io_len = open.len;
    Ok(())
}
