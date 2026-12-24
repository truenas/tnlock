// SPDX-License-Identifier: LGPL-3.0-or-later
//! S3.0: req.rs puts the typed open requests of the C ABI in the engine's
//! terms. Each case is a rule of SPEC.md S3.0 with the protocol section it
//! follows. A lock's kind is checked in locks.rs.

mod common;
use common::{env, open, who};
use tnl_core::abi::*;
use tnl_core::req::{KindArgs, OpenArgs};

const SHARE_ALL: u32 = TNL_READ | TNL_WRITE | TNL_DELETE;
const CACHE_ALL: u32 = CACHE_READ | CACHE_WRITE | CACHE_HANDLE;

fn key(value: u64) -> Key {
    Key { hi: value, lo: value }
}

fn smb2(smb2_open: Smb2Open) -> OpenReq {
    OpenReq { client: key(1), ..OpenReq::smb2(smb2_open) }
}

fn nfs4(access: u32, deny: u32) -> OpenReq {
    OpenReq { client: key(1), ..OpenReq::nfs4(Nfs4Open { share_access: access, share_deny: deny }) }
}

fn local(access: u32) -> OpenReq {
    OpenReq { client: key(1), ..OpenReq::local(LocalOpen { access, ..LocalOpen::default() }) }
}

fn open_args(req: &OpenReq) -> Result<OpenArgs, i32> {
    let mut args = OpenArgs::default();
    match tnl_core::req::open_args(req, &mut args) {
        TNL_OK => Ok(args),
        status => Err(status),
    }
}

fn ok(req: &OpenReq) -> OpenArgs {
    match open_args(req) {
        Ok(args) => args,
        Err(status) => panic!("refused {:?}: {}", req, status),
    }
}

/// MS-SMB2 2.2.13: an SMB2 open's access and share pass as they are. An
/// oplock level becomes a state with the oplock flag. A lease becomes its
/// key, state and epoch.
#[test]
fn smb2_maps_access_share_and_grants() {
    let smb2_open =
        Smb2Open { access: ACC_READ_DATA | ACC_DELETE, share: TNL_READ, ..Smb2Open::default() };
    let args = ok(&smb2(smb2_open));
    assert_eq!(
        (args.access, args.share, args.want, args.flags),
        (ACC_READ_DATA | ACC_DELETE, TNL_READ, 0, 0)
    );
    assert!(args.lease.is_zero(), "no oplock asked, no grant");
    for (level, want) in [(0x01, CACHE_READ), (0x08, CACHE_READ | CACHE_WRITE), (0x09, CACHE_ALL)] {
        let args = ok(&smb2(Smb2Open { oplock: level, key: key(5), ..smb2_open }));
        assert_eq!((args.want, args.lease, args.flags & OPEN_OPLOCK), (want, key(5), OPEN_OPLOCK));
    }
    let args = ok(&smb2(Smb2Open {
        oplock: 0xff,
        key: key(6),
        lease_state: CACHE_ALL,
        epoch: 4,
        ..smb2_open
    }));
    assert_eq!(
        (args.want, args.lease, args.epoch, args.flags & OPEN_OPLOCK),
        (CACHE_ALL, key(6), 4, 0)
    );
    // Only a lease has an epoch.
    let args = ok(&smb2(Smb2Open { oplock: 0x09, key: key(5), epoch: 4, ..smb2_open }));
    assert_eq!(args.epoch, 0);
    // The flags pass through, and TRUNCATE becomes the engine's BREAK_READ.
    let req =
        OpenReq { flags: OPEN_TRUNCATE | OPEN_DELETE_ON_CLOSE | OPEN_ALLOC, ..smb2(smb2_open) };
    let mut alloc_req = req;
    alloc_req.args.smb2.alloc_size = 4096;
    let args = ok(&alloc_req);
    assert_eq!(args.flags, OPEN_BREAK_READ | OPEN_DELETE_ON_CLOSE | OPEN_ALLOC);
    assert_eq!(args.alloc_size, 4096);
}

#[test]
fn smb2_refuses_what_no_create_says() {
    let smb2_open = Smb2Open { access: ACC_READ_DATA, share: SHARE_ALL, ..Smb2Open::default() };
    // The translation refuses the values that only it knows about.
    for bad in [
        Smb2Open { oplock: 0x02, ..smb2_open },
        Smb2Open { oplock: 0x09, ..smb2_open },
        Smb2Open { oplock: 0xff, ..smb2_open },
        Smb2Open { pad: 1, ..smb2_open },
    ] {
        assert_eq!(open_args(&smb2(bad)).unwrap_err(), TNL_INVALID, "{:?}", bad);
    }
    // It passes on what the engine checks for every open (S3.1, S4.2).
    let region = env("smb2bad");
    let mut caller = who(&region.engine);
    for bad in [
        Smb2Open { access: 0x0200_0000, ..smb2_open },
        Smb2Open { share: 8, ..smb2_open },
        Smb2Open { oplock: 0xff, key: key(1), lease_state: CACHE_WRITE, ..smb2_open },
    ] {
        assert_eq!(open(&region.engine, &mut caller, &ok(&smb2(bad))).0, TNL_INVALID, "{:?}", bad);
    }
}

/// RFC 8881 9.7, 18.16 and 18.25.4: an NFS4 open's READ and WRITE are data
/// rights. A deny takes the bit out of the share. A deny of WRITE takes out
/// the delete bit too.
#[test]
fn nfs4_maps_access_and_deny() {
    let cases = [
        (0x1, 0, ACC_READ_DATA, SHARE_ALL),
        (0x2, 0, ACC_WRITE_DATA | ACC_APPEND_DATA, SHARE_ALL),
        (0x3, 1, ACC_READ_DATA | ACC_WRITE_DATA | ACC_APPEND_DATA, TNL_WRITE | TNL_DELETE),
        (0x1, 2, ACC_READ_DATA, TNL_READ),
        (0x1, 3, ACC_READ_DATA, 0),
    ];
    for (share_access, deny, access, share) in cases {
        let args = ok(&nfs4(share_access | 0x0400, deny));
        assert_eq!(
            (args.access, args.share),
            (access, share),
            "access {} deny {}",
            share_access,
            deny
        );
        assert_eq!(args.flags & (OPEN_RECALL | OPEN_KIND_NFS4), OPEN_RECALL | OPEN_KIND_NFS4);
        // The delegation's key is the client, so the client's own opens
        // never recall it.
        assert_eq!((args.client, args.lease), (key(1), key(1)));
    }
}

/// RFC 8881 18.16.3 says what each WANT asks for.
#[test]
fn nfs4_wants() {
    let cases = [
        (0x1, CACHE_READ),               // READ with no WANT bits gets a read delegation
        (0x3, CACHE_READ | CACHE_WRITE), // WRITE with no WANT bits gets a write one
        (0x1 | 0x0100, CACHE_READ),      // WANT_READ_DELEG
        (0x1 | 0x0200, CACHE_READ | CACHE_WRITE), // WANT_WRITE_DELEG, whatever the access
        (0x1 | 0x0300, CACHE_READ | CACHE_WRITE), // WANT_ANY_DELEG
        (0x3 | 0x0400, 0),               // WANT_NO_DELEG
        (0x3 | 0x0500, 0),               // WANT_CANCEL
        (0x1 | 0x0100 | 0x1_0000 | 0x2_0000, CACHE_READ),
    ];
    for (share_access, want) in cases {
        assert_eq!(ok(&nfs4(share_access, 0)).want, want, "share_access {:#x}", share_access);
    }
}

#[test]
fn nfs4_refuses_what_no_open_says() {
    for (share_access, deny) in [(0, 0), (0x1 | 0x0600, 0), (0x1 | 0x4, 0), (0x1, 4)] {
        assert_eq!(
            open_args(&nfs4(share_access, deny)).unwrap_err(),
            TNL_INVALID,
            "{:#x} {}",
            share_access,
            deny
        );
    }
    let req = OpenReq { client: Key::default(), ..nfs4(0x1, 0) };
    assert_eq!(open_args(&req).unwrap_err(), TNL_INVALID, "an NFS4 open names its client");
    let req = OpenReq { flags: OPEN_ALLOC, ..nfs4(0x1, 0) };
    assert_eq!(open_args(&req).unwrap_err(), TNL_INVALID, "an allocation size is SMB2's");
    // A truncation passes as BREAK_READ.
    let req = OpenReq { flags: OPEN_TRUNCATE, ..nfs4(0x2, 0) };
    assert_eq!(ok(&req).flags & OPEN_BREAK_READ, OPEN_BREAK_READ);
}

/// A LOCAL open's read and write access become data rights. Delete access
/// becomes DELETE, which breaks handle caching first. No access at all
/// makes an attribute open. The open shares read, write and delete.
#[test]
fn local_maps_access() {
    let args = ok(&local(TNL_READ | TNL_WRITE));
    assert_eq!(
        (args.access, args.share),
        (ACC_READ_DATA | ACC_WRITE_DATA | ACC_APPEND_DATA, SHARE_ALL)
    );
    assert_eq!(args.flags & (OPEN_BREAK_HANDLE | OPEN_KIND_LOCAL), OPEN_KIND_LOCAL);
    // The client's key spares its delegation, and asks for no caching.
    assert_eq!((args.lease, args.flags & OPEN_RECALL, args.want), (key(1), OPEN_RECALL, 0));
    let no_client = OpenReq { client: Key::default(), ..local(TNL_READ) };
    assert_eq!((ok(&no_client).lease, ok(&no_client).flags & OPEN_RECALL), (Key::default(), 0));
    let args = ok(&local(TNL_DELETE));
    assert_eq!((args.access, args.flags & OPEN_BREAK_HANDLE), (ACC_DELETE, OPEN_BREAK_HANDLE));
    assert_eq!(ok(&local(0)).access, ACC_READ_ATTRIBUTES);
    assert_eq!(open_args(&local(8)).unwrap_err(), TNL_INVALID);
    let mut req = local(TNL_READ);
    req.args.local.pad = 1;
    assert_eq!(open_args(&req).unwrap_err(), TNL_INVALID);
}

/// S3.7: an I/O open is LOCAL, reads or writes, and lives for one I/O. A
/// write breaks as a data change does. An I/O open with the key of an NFS4
/// client's delegation spares that delegation, and the open gets no grant.
#[test]
fn an_io_open_reads_or_writes_and_nothing_else() {
    let io = |access: u32, flags: u32| OpenReq {
        flags: OPEN_IO | flags,
        ..OpenReq {
            client: key(1),
            ..OpenReq::local(LocalOpen { access, off: 4096, len: 512, ..LocalOpen::default() })
        }
    };
    let args = |req: &OpenReq| {
        let mut kind = KindArgs::default();
        match tnl_core::req::kind_args(req, &mut kind) {
            TNL_OK => Ok(kind),
            status => Err(status),
        }
    };
    let kind = args(&io(TNL_WRITE, 0)).unwrap();
    assert_eq!((kind.io_off, kind.io_len, kind.lease), (4096, 512, key(1)));
    let want = OPEN_IO | OPEN_BREAK_READ | OPEN_RECALL | OPEN_KIND_LOCAL;
    assert_eq!(kind.flags, want);
    let kind = args(&OpenReq { client: Key::default(), ..io(TNL_READ, 0) }).unwrap();
    assert_eq!((kind.flags, kind.lease), (OPEN_IO | OPEN_KIND_LOCAL, Key::default()));
    for (access, flags) in [
        (0, 0),
        (TNL_DELETE, 0),
        (TNL_READ | TNL_DELETE, 0),
        (TNL_READ, OPEN_DURABLE),
        (TNL_READ, OPEN_PERSIST),
        (TNL_READ, OPEN_DELETE_ON_CLOSE),
        (TNL_READ, OPEN_DIR),
        (TNL_WRITE, OPEN_TRUNCATE),
    ] {
        assert_eq!(args(&io(access, flags)).unwrap_err(), TNL_INVALID, "{} {:#x}", access, flags);
    }
    assert_eq!(args(&OpenReq { cookie: 5, ..io(TNL_READ, 0) }).unwrap_err(), TNL_INVALID);
    let req = OpenReq { flags: OPEN_IO, ..nfs4(0x1, 0) };
    assert_eq!(args(&req).unwrap_err(), TNL_INVALID, "only a LOCAL open is an I/O open");
    let smb2_open = Smb2Open { access: ACC_READ_DATA, share: SHARE_ALL, ..Smb2Open::default() };
    assert_eq!(args(&OpenReq { flags: OPEN_IO, ..smb2(smb2_open) }).unwrap_err(), TNL_INVALID);
    let mut req = local(TNL_READ);
    req.args.local.len = 1;
    assert_eq!(args(&req).unwrap_err(), TNL_INVALID, "no bytes without OPEN_IO");
}

/// Every kind checks the common part of a request (S2.1). It needs a known
/// kind, only the public flags, and a zero pad in the request and in its
/// file id.
#[test]
fn every_kind_refuses_the_rest() {
    let smb2_open = Smb2Open { access: ACC_READ_DATA, share: SHARE_ALL, ..Smb2Open::default() };
    let mut req = smb2(smb2_open);
    req.file.pad = 1;
    assert_eq!(open_args(&req).unwrap_err(), TNL_INVALID, "a file id's pad");
    for kind in [0, 4, u32::MAX] {
        let req = OpenReq { kind, ..smb2(smb2_open) };
        assert_eq!(open_args(&req).unwrap_err(), TNL_INVALID, "kind {}", kind);
    }
    for flag in [OPEN_BREAK_HANDLE, OPEN_RECALL, OPEN_OPLOCK, OPEN_KIND_NFS4, 0x8000] {
        let req = OpenReq { flags: flag, ..smb2(smb2_open) };
        assert_eq!(open_args(&req).unwrap_err(), TNL_INVALID, "flag {:#x}", flag);
    }
}
