// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check rules taken from MS-SMB2, MS-FSA and RFC 8881. Each
//! test cites the section it follows. Several owners share one process,
//! and the break timeout is 200 ms.

mod common;
use common::*;
use tnl_core::abi::*;

const READ_WRITE: u32 = TNL_READ | TNL_WRITE;

/// Makes `req` persistent with `cookie` and gives it a short break timeout.
fn persist(req: OpenArgs, cookie: u64) -> OpenArgs {
    let mut req = durable(req, cookie);
    req.flags |= OPEN_PERSIST;
    req.break_ms = 60;
    req
}

/// An SMB2 oplock request with key `key`, as req.rs makes one.
fn oplock(ino: u64, access: u32, share: u32, key: u64, want: u32) -> OpenArgs {
    let mut req = lreq(ino, access, share, key, want);
    req.flags |= OPEN_OPLOCK;
    req
}

/// An NFS4 OPEN of client `key` on file `ino`, through the S3.0 mapping.
fn nfs4(ino: u64, share_access: u32, key: u64) -> OpenArgs {
    let req = OpenReq {
        file: fid(ino),
        client: keys(key).0,
        ..OpenReq::nfs4(Nfs4Open { share_access, share_deny: 0 })
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    args
}

/// S4.4: an oplock on a directory gets nothing (MS-FSA 2.1.5.18). A lease
/// that asks for read and handle caching still gets it.
#[test]
fn no_oplock_on_a_directory() {
    let region = env("al-dir");
    let engine = &region.engine;
    let mut owner = who(engine);
    for ino in [1, 2] {
        let mut req = oplock(ino, TNL_READ, SHARE_ALL, 1, CACHE_ALL);
        req.flags |= OPEN_DIR;
        let (status, res) = open(engine, &mut owner, &req);
        assert_eq!((status, res.granted), (TNL_OK, 0), "file {}", ino);
    }
    let mut req = lreq(3, TNL_READ, SHARE_ALL, 2, CACHE_READ_HANDLE);
    req.flags |= OPEN_DIR;
    assert_eq!(open(engine, &mut owner, &req).1.granted, CACHE_READ_HANDLE);
    engine.check().unwrap();
}

/// S4.4: a write delegation needs every other open to be its client's,
/// attribute opens included (RFC 8881 18.16.4). A lease's write caching
/// does not. An attribute open denies nothing (S3.2), so a read delegation
/// is granted beside one whatever its share.
#[test]
fn delegations_and_attribute_opens() {
    let region = env("al-attr");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    open(engine, &mut owner_b, &oreq(1, ACC_READ_ATTRIBUTES, SHARE_ALL));
    assert_eq!(
        open(engine, &mut owner_a, &rreq(1, READ_WRITE, SHARE_ALL, 7, CACHE_READ_WRITE)).1.granted,
        CACHE_READ
    );
    open(engine, &mut owner_b, &oreq(2, ACC_READ_ATTRIBUTES, SHARE_ALL));
    assert_eq!(
        open(engine, &mut owner_a, &lreq(2, READ_WRITE, SHARE_ALL, 1, CACHE_ALL)).1.granted,
        CACHE_ALL
    );
    open(engine, &mut owner_b, &oreq(3, ACC_READ_ATTRIBUTES, 0));
    assert_eq!(
        open(engine, &mut owner_a, &rreq(3, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        CACHE_READ
    );
    engine.check().unwrap();
}

/// S3.0, S4.4: WANT_WRITE_DELEG gets a write delegation or none, and
/// WANT_ANY_DELEG may get a read one (RFC 8881 18.16.3).
#[test]
fn want_write_deleg_is_exact() {
    let region = env("al-want");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    const BOTH: u32 = 0x3;
    const WANT_WRITE: u32 = 0x0200;
    const WANT_ANY: u32 = 0x0300;
    let req = nfs4(1, BOTH | WANT_WRITE, 7);
    assert_ne!(req.flags & OPEN_WANT_EXACT, 0);
    assert_eq!(
        open(engine, &mut owner_a, &req).1.granted,
        CACHE_READ_WRITE,
        "alone it gets read and write caching"
    );
    open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL));
    assert_eq!(open(engine, &mut owner_a, &nfs4(2, BOTH | WANT_WRITE, 7)).1.granted, 0);
    open(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL));
    assert_eq!(open(engine, &mut owner_a, &nfs4(3, BOTH | WANT_ANY, 7)).1.granted, CACHE_READ);
    engine.check().unwrap();
}

/// S4.3, S4.4, S3.5: an open with delete access, including a
/// delete-on-close open, recalls the read delegations of other clients and
/// keeps new ones away. A holder may have DENY_WRITE opens of its own that
/// the server never saw (RFC 8881 10.4).
#[test]
fn delete_access_recalls_read_delegations() {
    let region = env("al-del");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(
        open(engine, &mut owner_a, &rreq(1, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        CACHE_READ
    );
    let (status, res_b) = open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_DELETE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    assert_eq!(release(engine, &mut owner_a, 1, 7, 0), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_DELETE, SHARE_ALL)).0, TNL_OK);
    assert_eq!(
        open(engine, &mut owner_a, &rreq(1, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        0
    );
    // Delete on close needs delete access, so it recalls too.
    assert_eq!(
        open(engine, &mut owner_a, &rreq(2, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        CACHE_READ
    );
    let mut req = oreq(2, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.flags |= OPEN_DELETE_ON_CLOSE;
    req.cookie = 5;
    assert_eq!(open(engine, &mut owner_b, &req).0, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    // A read open recalls nothing.
    assert_eq!(
        open(engine, &mut owner_a, &rreq(3, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        CACHE_READ
    );
    assert_eq!(open(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL)).0, TNL_OK);
    assert!(breaks(engine, &owner_a).is_empty());
    engine.check().unwrap();
}

/// S6.3, S3.4 step 3: a persistent orphan with an oplock goes when an open
/// or a lock would break it (MS-SMB2 3.3.4.6).
#[test]
fn a_persistent_oplock_orphan_is_purged() {
    let region = env("al-poplock");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    for ino in [1, 2] {
        let req = persist(oplock(ino, READ_WRITE, SHARE_ALL, 1, CACHE_ALL), 10 + ino);
        assert_eq!(open(engine, &mut owner_a, &req).1.granted, CACHE_ALL);
    }
    // The attribute open breaks nothing. It is made before the orphan,
    // since an SMB2 open of a file with a persistent orphan that stays is
    // unavailable (S3.4 step 3).
    let handle = open(engine, &mut owner_b, &oreq(2, ACC_READ_ATTRIBUTES, SHARE_ALL)).1.handle;
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(info(engine, &mut owner_b, 1).unwrap().orphans, 1);
    // An open takes a batch oplock to Level II, so the orphan goes and the
    // open goes on.
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_OK);
    assert_eq!(info(engine, &mut owner_b, 1).unwrap().orphans, 0);
    // The attribute open's lock breaks the oplock to none.
    assert_eq!(info(engine, &mut owner_b, 2).unwrap().orphans, 1);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle, 2, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(info(engine, &mut owner_b, 2).unwrap().orphans, 0);
    engine.check().unwrap();
}

/// S7.6: a lock that would break a persistent orphan's lease gets
/// TNL_UNAVAILABLE, unless the lease has read, write and handle caching
/// (RFC 8881 8.4.2.1, MS-SMB2 3.3.5.9 and <302>).
#[test]
fn a_persistent_orphan_makes_a_lock_unavailable() {
    let region = env("al-plock");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(
        open(
            engine,
            &mut owner_a,
            &persist(lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE), 11)
        )
        .1
        .granted,
        CACHE_READ_HANDLE
    );
    // The open comes before the orphan, which would make it unavailable
    // (S3.4 step 3).
    let handle = open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    assert_ne!(handle, 0);
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle, 2, 0, 10, LK_EXCL)).0, TNL_UNAVAILABLE);
    assert_eq!(grant(engine, 1, 1).map(|g| (g.0, g.2)), Some((CACHE_READ_HANDLE, false)));
    assert_eq!(info(engine, &mut owner_b, 1).unwrap().orphans, 1);
    // The I/O check breaks nothing, so it goes on (S7.8).
    assert_eq!(io(engine, &mut owner_b, handle, 2, 0, 10, true), TNL_OK);
    engine.check().unwrap();
}

/// S7.7: with TNL_LK_WAIT a lock that waits for another describes it, so
/// that NFS can answer NFS4ERR_DENIED (RFC 8881 18.10.3). One that waits
/// for a break describes nothing.
#[test]
fn a_lock_that_waits_describes_the_conflict() {
    let region = env("al-lkwait");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let handle_a = open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let handle_b = open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    let (status, token, conflict) =
        lock(engine, &mut owner_b, &lk(handle_b, 2, 5, 1, LK_EXCL | LK_WAIT));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(
        (conflict.kind, conflict.off, conflict.len, conflict.flags & LK_EXCL),
        (LOCK_WINDOWS, 0, 10, LK_EXCL)
    );
    assert_eq!(
        open(engine, &mut owner_a, &rreq(2, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        CACHE_READ
    );
    let handle2 = open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL)).1.handle;
    let (status, _, conflict) =
        lock(engine, &mut owner_b, &lk(handle2, 2, 0, 10, LK_EXCL | LK_WAIT));
    assert_eq!((status, conflict.kind), (TNL_BREAK_PENDING, 0));
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    engine.check().unwrap();
}

/// S5.3: while a file is delete pending, its streams take no new open
/// (MS-FSA 2.1.1.4). A stream's own delete pending holds back that stream
/// only.
#[test]
fn the_streams_of_a_delete_pending_file() {
    let region = env("al-stream");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let stream = |ino: u64, stream_id: u64, access: u32| {
        let mut req = oreq(ino, access, SHARE_ALL);
        req.file.stream = stream_id;
        req
    };
    let mut req = oreq(1, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.cookie = 3;
    let handle = open(engine, &mut owner_a, &req).1.handle;
    assert_eq!(open(engine, &mut owner_b, &stream(1, 5, TNL_READ)).0, TNL_OK);
    assert_eq!(set_delete(engine, &mut owner_a, handle, true).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_b, &stream(1, 5, TNL_READ)).0, TNL_DELETE_PENDING);
    assert_eq!(open(engine, &mut owner_b, &stream(1, 6, TNL_READ)).0, TNL_DELETE_PENDING);
    assert_eq!(set_delete(engine, &mut owner_a, handle, false).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_b, &stream(1, 6, TNL_READ)).0, TNL_OK);
    let mut req = stream(2, 5, TNL_READ | TNL_DELETE);
    req.cookie = 4;
    let stream_handle = open(engine, &mut owner_a, &req).1.handle;
    assert_eq!(set_delete(engine, &mut owner_a, stream_handle, true).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_b, &stream(2, 5, TNL_READ)).0, TNL_DELETE_PENDING);
    assert_eq!(open(engine, &mut owner_b, &stream(2, 6, TNL_READ)).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S6.2: a durable open whose lease is in a break when its owner ends
/// closes, so the waiter goes on (MS-SMB2 3.3.7.1: OplockState Held). One
/// whose lease is held stays as an orphan.
#[test]
fn an_open_in_a_break_is_no_orphan() {
    let region = env("al-orph");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    open(engine, &mut owner_a, &durable(lreq(1, READ_WRITE, SHARE_ALL, 1, CACHE_ALL), 11));
    open(engine, &mut owner_a, &durable(lreq(2, READ_WRITE, SHARE_ALL, 1, CACHE_ALL), 12));
    let (status, res_b) = open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    // The waiter's hold keeps the file until its retry (S4.11), with no
    // open and no orphan.
    let file_info = info(engine, &mut owner_b, 1).unwrap_or_default();
    assert_eq!((file_info.opens, file_info.orphans), (0, 0));
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(info(engine, &mut owner_b, 2).unwrap().orphans, 1);
    advance(engine, 1);
    engine.check().unwrap();
}

/// S4.4: a new lease granted nothing keeps the client's epoch (MS-SMB2
/// 3.3.5.9.11). A promotion that cannot be had whole is asked for again
/// without write caching (MS-SMB2 3.3.5.9), and takes what it can have when
/// that holds more than the lease has.
#[test]
fn lease_epochs_and_upgrades() {
    let region = env("al-epoch");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // A byte-range lock keeps a shared lease away, so nothing is granted.
    let handle = open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut owner_b, &lk(handle, 9, 0, 10, LK_EXCL)).0, TNL_OK);
    let mut req = lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ);
    req.epoch = 7;
    let (status, res) = open(engine, &mut owner_a, &req);
    assert_eq!((status, res.granted, res.epoch), (TNL_OK, 0, 7));
    // Beside another lease with read caching, write caching cannot be
    // had. Asking for read, write and handle caching takes the lease up to
    // read and handle caching, and its epoch with it.
    assert_eq!(
        open(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ)).1.granted,
        CACHE_READ
    );
    assert_eq!(
        open(engine, &mut owner_b, &lreq(2, TNL_READ, SHARE_ALL, 2, CACHE_READ)).1.granted,
        CACHE_READ
    );
    let (_, res) = open(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!((res.granted, res.epoch), (CACHE_READ_HANDLE, 2));
    // A request that holds no more than the lease changes nothing.
    let (_, res) = open(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    assert_eq!((res.granted, res.epoch), (CACHE_READ_HANDLE, 2));
    engine.check().unwrap();
}

/// S4.4: unlike a lease, a recall grant takes the limited state. A client
/// whose grant got nothing still gets a read delegation for WANT_ANY_DELEG
/// (RFC 8881 18.16.3).
#[test]
fn recall_grants_take_the_limited_state() {
    let region = env("al-recall");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    const BOTH: u32 = 0x3;
    const WANT_WRITE: u32 = 0x0200;
    const WANT_ANY: u32 = 0x0300;
    open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL));
    assert_eq!(open(engine, &mut owner_a, &nfs4(1, BOTH | WANT_WRITE, 7)).1.granted, 0);
    assert_eq!(open(engine, &mut owner_a, &nfs4(1, BOTH | WANT_ANY, 7)).1.granted, CACHE_READ);
    engine.check().unwrap();
}

/// OPEN4_SHARE_ACCESS_READ (RFC 8881 18.16).
const NFS4_READ: u32 = 0x1;

/// S4.4, S3.3: a grant at 0 does not keep write caching away. Here it is
/// the lease of an attribute open that got nothing beside a byte-range lock.
#[test]
fn a_grant_without_caching_does_not_block_write_caching() {
    let region = env("al-w0");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    let handle_c = open(engine, &mut owner_c, &oreq(4, READ_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut owner_c, &lk(handle_c, 9, 0, 10, LK_EXCL)).0, TNL_OK);
    let (status, res_b) =
        open(engine, &mut owner_b, &lreq(4, ACC_READ_ATTRIBUTES, SHARE_ALL, 2, CACHE_READ));
    assert_eq!((status, res_b.granted), (TNL_OK, 0));
    assert_eq!(close(engine, &mut owner_c, handle_c).0, TNL_OK);
    assert_eq!(
        open(engine, &mut owner_a, &lreq(4, READ_WRITE, SHARE_ALL, 1, CACHE_ALL)).1.granted,
        CACHE_ALL
    );
    engine.check().unwrap();
}

/// S3.1, RFC 8881 18.30.3: a truncation is a write for share modes, for
/// every kind. The open keeps the access it was granted.
#[test]
fn a_truncation_is_a_write_for_share_modes() {
    let region = env("al-trunc");
    let engine = &region.engine;
    let (mut smb, mut nfs) = (who(engine), who(engine));
    assert_eq!(open(engine, &mut smb, &oreq(7, TNL_READ, TNL_READ)).0, TNL_OK);
    let mut req = nfs4(7, NFS4_READ, 7);
    req.flags |= OPEN_TRUNCATE;
    assert_eq!(open(engine, &mut nfs, &req).0, TNL_SHARING_VIOLATION);
    assert_eq!(open(engine, &mut nfs, &nfs4(7, NFS4_READ, 8)).0, TNL_OK);
    // A read open that truncated is no writer afterwards.
    let mut req = nfs4(8, NFS4_READ, 9);
    req.flags |= OPEN_TRUNCATE;
    assert_eq!(open(engine, &mut nfs, &req).0, TNL_OK);
    assert_eq!(open(engine, &mut smb, &oreq(8, TNL_READ, TNL_READ)).0, TNL_OK);
    engine.check().unwrap();
}

/// S3.4 step 3, MS-FSA 2.1.4.12.2: an open breaks no grant of its own key.
/// A share conflict with an orphan of the same key refuses the open, and
/// the orphan stays for its reconnect.
#[test]
fn a_share_conflict_keeps_an_orphan_of_the_same_key() {
    let region = env("al-ownkey");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (status, open_res) =
        open(engine, &mut owner_a, &durable(lreq(6, READ_WRITE, 0, 1, CACHE_READ_HANDLE), 61));
    assert_eq!((status, open_res.granted), (TNL_OK, CACHE_READ_HANDLE));
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(info(engine, &mut owner_b, 6).unwrap().orphans, 1);
    let mut owner_a2 = who(engine);
    assert_eq!(
        open(engine, &mut owner_a2, &lreq(6, READ_WRITE, 0, 1, CACHE_READ_HANDLE)).0,
        TNL_SHARING_VIOLATION
    );
    let (client, _) = keys(1);
    let mut res = ReconnectRes::default();
    assert_eq!(
        engine.reconnect(
            &owner_a2.caller,
            &mut owner_a2.scratch,
            KIND_SMB2,
            &client,
            61,
            None,
            &mut res,
            None,
            None
        ),
        TNL_OK
    );
    engine.check().unwrap();
}

/// S3.4 step 2, MS-FSA 2.1.5.1.2.1: deleting stream 0 deletes the
/// file, so a delete open of stream 0 and a stream open that does not
/// share DELETE conflict, both ways.
#[test]
fn a_delete_of_stream_0_meets_its_streams() {
    let region = env("al-d17");
    let engine = &region.engine;
    let (mut smb, mut nfs) = (who(engine), who(engine));
    let stream = |ino, access, share, id| {
        let mut req = oreq(ino, access, share);
        req.file.stream = id;
        req
    };
    // This is a LOCAL delete open of stream 0, as for an NFS REMOVE or an
    // object store's DELETE.
    let local_req = OpenReq {
        file: fid(8),
        ..OpenReq::local(LocalOpen { access: TNL_DELETE, ..LocalOpen::default() })
    };
    let mut delete_args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&local_req, &mut delete_args), TNL_OK);
    let stream_handle = open(engine, &mut smb, &stream(8, TNL_READ, TNL_READ, 5)).1.handle;
    assert_eq!(open(engine, &mut nfs, &delete_args).0, TNL_SHARING_VIOLATION);
    assert_eq!(close(engine, &mut smb, stream_handle).0, TNL_OK);
    assert_eq!(open(engine, &mut smb, &stream(8, TNL_READ, SHARE_ALL, 5)).0, TNL_OK);
    assert_eq!(open(engine, &mut nfs, &delete_args).0, TNL_OK);
    // The conflict holds the other way round too.
    assert_eq!(open(engine, &mut smb, &stream(8, TNL_READ, TNL_READ, 6)).0, TNL_SHARING_VIOLATION);
    assert_eq!(open(engine, &mut smb, &stream(8, ACC_READ_ATTRIBUTES, 0, 6)).0, TNL_OK);
    engine.check().unwrap();
}

/// S4.7, S5.1: tnl_break and tnl_set_delete meet a persistent orphan as an
/// open does (S3.4 step 3, MS-SMB2 3.3.5.9 and <302>). A grant other than
/// a lease with read, write and handle caching gives TNL_UNAVAILABLE, and
/// nothing breaks. Such a lease breaks while the caller waits.
#[test]
fn a_break_meets_a_persistent_orphan_as_an_open_does() {
    let region = env("al-pbrk");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (status, res) = open(
        engine,
        &mut owner_a,
        &persist(lreq(9, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE), 91),
    );
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ_HANDLE));
    let (status, res) =
        open(engine, &mut owner_a, &persist(lreq(10, TNL_READ, SHARE_ALL, 2, CACHE_ALL), 92));
    assert_eq!((status, res.granted), (TNL_OK, CACHE_ALL));
    // The opens come before the orphans, which would make them unavailable
    // (S3.4 step 3).
    let handle9 = open(engine, &mut owner_b, &oreq(9, ACC_READ_ATTRIBUTES, SHARE_ALL)).1.handle;
    let delete_handle = open(engine, &mut owner_b, &oreq(9, TNL_DELETE, SHARE_ALL)).1.handle;
    let handle10 = open(engine, &mut owner_b, &oreq(10, ACC_READ_ATTRIBUTES, SHARE_ALL)).1.handle;
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(brk(engine, &mut owner_b, handle9, BREAK_NAME).0, TNL_UNAVAILABLE);
    assert_eq!(set_delete(engine, &mut owner_b, delete_handle, true).0, TNL_UNAVAILABLE);
    assert_eq!(info(engine, &mut owner_b, 9).unwrap().flags & FILE_DELETE_PENDING, 0);
    assert_eq!(brk(engine, &mut owner_b, handle10, BREAK_NAME).0, TNL_BREAK_PENDING);
    engine.check().unwrap();
}

/// OPEN4_SHARE_ACCESS_BOTH and the WANT bits of a write delegation (RFC
/// 8881 18.16).
const NFS4_BOTH: u32 = 0x3;
const NFS4_WANT_WRITE: u32 = 0x0200;

/// S4.1: a key names a grant only within its protocol. An SMB2 lease whose
/// ClientGuid and LeaseKey are an NFS4 client's key gets a grant of its
/// own, and recalls that client's write delegation (RFC 8881 10.4).
#[test]
fn a_key_names_a_grant_within_its_protocol() {
    let region = env("al-kind");
    let engine = &region.engine;
    let (mut nfs, mut smb) = (who(engine), who(engine));
    let (status, res) = open(engine, &mut nfs, &nfs4(20, NFS4_BOTH | NFS4_WANT_WRITE, 7));
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ_WRITE));
    let mut req = lreq(20, READ_WRITE, SHARE_ALL, 7, CACHE_ALL);
    req.lease = req.client;
    assert_eq!(open(engine, &mut smb, &req).0, TNL_BREAK_PENDING);
    let received = events(engine, &nfs);
    assert_eq!(received.len(), 1);
    assert_eq!((received[0].type_, received[0].kind, received[0].to), (EV_BREAK, KIND_NFS4, 0));
    // An ack names the grant's protocol. LOCAL opens have no grants.
    let (client, _) = keys(7);
    assert_eq!(
        engine.break_ack(&nfs.caller, &mut nfs.scratch, &fid(20), KIND_SMB2, &client, &client, 0),
        TNL_NOT_FOUND
    );
    assert_eq!(
        engine.break_ack(&nfs.caller, &mut nfs.scratch, &fid(20), KIND_LOCAL, &client, &client, 0),
        TNL_INVALID
    );
    assert_eq!(
        engine.break_ack(&nfs.caller, &mut nfs.scratch, &fid(20), KIND_NFS4, &client, &client, 0),
        TNL_OK
    );
    engine.check().unwrap();
}

/// S6.1, S6.4: a cookie names a durable open only within its protocol.
/// tnl_orphan_get reads an orphan's blob and leaves the orphan, so a
/// server can check the owner first (MS-SMB2 3.3.5.9.7).
#[test]
fn a_cookie_names_an_orphan_within_its_protocol() {
    let region = env("al-cookie");
    let engine = &region.engine;
    let (mut nfs, mut owner_b) = (who(engine), who(engine));
    let mut req = nfs4(21, NFS4_READ, 8);
    req.flags |= OPEN_DURABLE | OPEN_PERSIST;
    req.cookie = 5;
    let mut res = OpenRes::default();
    assert_eq!(engine.open(&nfs.caller, &mut nfs.scratch, &req, b"owner", &mut res), TNL_OK);
    engine.reap_owner(&owner_b.caller, nfs.caller.proc_, nfs.caller.proc_gen, true);
    let (client, _) = keys(8);
    let mut reconnected = ReconnectRes::default();
    assert_eq!(
        engine.reconnect(
            &owner_b.caller,
            &mut owner_b.scratch,
            KIND_SMB2,
            &client,
            5,
            None,
            &mut reconnected,
            None,
            None
        ),
        TNL_NOT_FOUND
    );
    assert_eq!(
        engine.purge_orphan(&owner_b.caller, &mut owner_b.scratch, KIND_SMB2, &client, 5),
        TNL_NOT_FOUND
    );
    let mut buf = [0u8; 16];
    let mut len = 0;
    let status = engine.orphan_get(
        &owner_b.caller,
        &mut owner_b.scratch,
        KIND_NFS4,
        &client,
        5,
        Some(&mut buf[..2]),
        &mut len,
        None,
        &mut 0,
    );
    assert_eq!((status, len), (TNL_TOO_BIG, 5));
    let status = engine.orphan_get(
        &owner_b.caller,
        &mut owner_b.scratch,
        KIND_NFS4,
        &client,
        5,
        Some(&mut buf),
        &mut len,
        None,
        &mut 0,
    );
    assert_eq!((status, &buf[..len as usize]), (TNL_OK, &b"owner"[..]));
    assert_eq!(info(engine, &mut owner_b, 21).unwrap().orphans, 1);
    assert_eq!(
        engine.reconnect(
            &owner_b.caller,
            &mut owner_b.scratch,
            KIND_NFS4,
            &client,
            5,
            None,
            &mut reconnected,
            None,
            None
        ),
        TNL_OK
    );
    engine.check().unwrap();
}

/// S4.6, RFC 8881 10.2.1: a recall whose opens are all persistent orphans
/// does not time out, so an SMB writer stays out until the NFS client
/// reclaims. The reconnect sends the recall again (S6.4).
#[test]
fn a_recall_of_persistent_orphans_waits_for_the_reclaim() {
    let region = env("al-rgrace");
    let engine = &region.engine;
    let (mut nfs, mut smb) = (who(engine), who(engine));
    let mut req = nfs4(30, NFS4_BOTH | NFS4_WANT_WRITE, 7);
    req.flags |= OPEN_DURABLE | OPEN_PERSIST;
    req.cookie = 33;
    req.break_ms = 100;
    req.durable_ms = 60000;
    let (status, open_res) = open(engine, &mut nfs, &req);
    assert_eq!((status, open_res.granted), (TNL_OK, CACHE_READ_WRITE));
    assert_eq!(open(engine, &mut smb, &oreq(30, READ_WRITE, SHARE_ALL)).0, TNL_BREAK_PENDING);
    engine.reap_owner(&smb.caller, nfs.caller.proc_, nfs.caller.proc_gen, true);
    assert_eq!(open(engine, &mut smb, &oreq(30, READ_WRITE, SHARE_ALL)).0, TNL_UNAVAILABLE);
    advance(engine, 200);
    assert_eq!(open(engine, &mut smb, &oreq(30, READ_WRITE, SHARE_ALL)).0, TNL_UNAVAILABLE);
    let mut new_nfs = who(engine);
    let (client, _) = keys(7);
    let mut res = ReconnectRes::default();
    assert_eq!(
        engine.reconnect(
            &new_nfs.caller,
            &mut new_nfs.scratch,
            KIND_NFS4,
            &client,
            33,
            None,
            &mut res,
            None,
            None
        ),
        TNL_OK
    );
    assert_eq!((res.granted, res.flags), (CACHE_READ_WRITE, RECONNECT_BREAKING));
    engine.check().unwrap();
}

/// S4.9: a wait gives the milliseconds until the file's next deadline, so a
/// server that waits on its event descriptor alone knows when to retry.
#[test]
fn a_wait_knows_its_deadline() {
    let region = env("al-wait");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let mut req = lreq(40, READ_WRITE, SHARE_ALL, 1, CACHE_ALL);
    req.break_ms = 5000;
    assert_eq!(open(engine, &mut owner_a, &req).1.granted, CACHE_ALL);
    let (status, res) = open(engine, &mut owner_b, &oreq(40, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert!(res.wait_ms > 4000 && res.wait_ms <= 5000, "{}", res.wait_ms);
    let mut wait_ms = 0;
    assert_eq!(engine.token_wait(&owner_b.caller, res.token, &mut wait_ms), TNL_OK);
    assert!(wait_ms > 4000 && wait_ms <= 5000, "{}", wait_ms);
    assert_eq!(engine.token_wait(&owner_a.caller, res.token, &mut wait_ms), TNL_NOT_FOUND);
    assert_eq!(ack(engine, &mut owner_a, 40, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(engine.token_wait(&owner_b.caller, res.token, &mut wait_ms), TNL_NOT_FOUND);
    engine.check().unwrap();
}

/// OPEN4_SHARE_ACCESS_WANT_NO_DELEG (RFC 8881 18.16).
const NFS4_WANT_NONE: u32 = 0x0400;

/// S4.5: after an ack that others wait on, the grant holds at the break's
/// target for a second, so the waiters retry before the holder takes the
/// state back. MS-FSA 2.1.5.19 completes them at the ack.
#[test]
fn an_acked_grant_holds_while_its_waiters_retry() {
    let region = env("al-hold");
    let engine = &region.engine;
    let (mut owner_a, mut nfs) = (who(engine), who(engine));
    let nfs_req = nfs4(41, NFS4_READ | NFS4_WANT_NONE, 7);
    assert_eq!(
        open(engine, &mut owner_a, &lreq(41, READ_WRITE, SHARE_ALL, 1, CACHE_ALL)).1.granted,
        CACHE_ALL
    );
    assert_eq!(open(engine, &mut nfs, &nfs_req).0, TNL_BREAK_PENDING);
    assert_eq!(ack(engine, &mut owner_a, 41, 1, CACHE_READ_HANDLE), TNL_OK);
    let (status, res) = open(engine, &mut owner_a, &lreq(41, READ_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ_HANDLE));
    let (status, nfs_res) = open(engine, &mut nfs, &nfs_req);
    assert_eq!(status, TNL_OK, "the waiter's retry met a second break");
    assert_eq!(close(engine, &mut nfs, nfs_res.handle).0, TNL_OK);
    advance(engine, 1100);
    assert_eq!(
        open(engine, &mut owner_a, &lreq(41, READ_WRITE, SHARE_ALL, 1, CACHE_ALL)).1.granted,
        CACHE_ALL
    );
    engine.check().unwrap();
}

/// S6.3 (MS-SMB2 3.3.4.7): a durable orphan stays through a break whose
/// target keeps handle caching, since 3.3.4.7 closes such an open only when
/// the new lease state lacks it. The break waits for the reconnect, which
/// gets it and acks it, or for its timeout, which takes handle caching and
/// so purges the orphan.
#[test]
fn an_orphan_stays_through_a_break_that_keeps_handle_caching() {
    let region = env("al-keep");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    for (ino, cookie) in [(42, 91), (43, 92)] {
        let req = durable(lreq(ino, READ_WRITE, SHARE_ALL, 1, CACHE_ALL), cookie);
        assert_eq!(open(engine, &mut owner_a, &req).1.granted, CACHE_ALL);
    }
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    // The reader has the lease's client key, so its context can take the
    // break (S4.4). Without it, the lease would go to 0 at once.
    let reader = |ino| OpenArgs { client: keys(1).0, ..oreq(ino, TNL_READ, SHARE_ALL) };
    // A read open takes write caching from the lease and leaves it handle
    // caching. The orphan stays, and the open waits for the break.
    let (status, res) = open(engine, &mut owner_b, &reader(42));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(info(engine, &mut owner_b, 42).unwrap().orphans, 1);
    assert_eq!(
        grant(engine, 42, 1).map(|g| (g.0, g.1, g.2)),
        Some((CACHE_ALL, CACHE_READ_HANDLE, true))
    );
    let mut owner_a2 = who(engine);
    let mut reconnected = ReconnectRes::default();
    let status = engine.reconnect(
        &owner_a2.caller,
        &mut owner_a2.scratch,
        KIND_SMB2,
        &keys(1).0,
        91,
        None,
        &mut reconnected,
        None,
        None,
    );
    assert_eq!(status, TNL_OK);
    assert_eq!((reconnected.flags, reconnected.break_to), (RECONNECT_BREAKING, CACHE_READ_HANDLE));
    assert_eq!(breaks(engine, &owner_a2), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a2, 42, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![res.token]);
    assert_eq!(open(engine, &mut owner_b, &reader(42)).0, TNL_OK);
    // With no reconnect the break times out at 0, which purges the orphan.
    assert_eq!(open(engine, &mut owner_b, &reader(43)).0, TNL_BREAK_PENDING);
    advance(engine, 260);
    assert_eq!(open(engine, &mut owner_b, &reader(43)).0, TNL_OK);
    assert_eq!(info(engine, &mut owner_b, 43).unwrap().orphans, 0);
    engine.check().unwrap();
}

/// S3.1 (MS-FSA 2.1.5.1.2): share modes see a supersede as a delete, since
/// the text adds DELETE to its access, and an overwrite as a write, since it
/// adds FILE_WRITE_DATA there. Only an SMB2 open that truncates supersedes.
#[test]
fn a_supersede_is_a_delete_for_share_modes() {
    let region = env("al-supersede");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let truncate = |ino, access, flags| {
        let mut req = oreq(ino, access, SHARE_ALL);
        req.flags = OPEN_TRUNCATE | flags;
        req
    };
    assert_eq!(open(engine, &mut owner_a, &oreq(44, TNL_READ, TNL_READ | TNL_DELETE)).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_b, &truncate(44, TNL_READ, 0)).0, TNL_SHARING_VIOLATION);
    let supersede = truncate(44, TNL_READ | TNL_DELETE, OPEN_SUPERSEDE);
    assert_eq!(open(engine, &mut owner_b, &supersede).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_a, &oreq(45, TNL_READ, TNL_READ | TNL_WRITE)).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_b, &truncate(45, TNL_READ, 0)).0, TNL_OK);
    assert_eq!(
        open(engine, &mut owner_b, &truncate(45, TNL_READ, OPEN_SUPERSEDE)).0,
        TNL_SHARING_VIOLATION
    );
    let mut args = OpenArgs::default();
    let smb2 = OpenReq {
        file: fid(46),
        flags: OPEN_SUPERSEDE,
        ..OpenReq::smb2(Smb2Open { access: ACC_READ_DATA | ACC_DELETE, ..Smb2Open::default() })
    };
    assert_eq!(tnl_core::req::open_args(&smb2, &mut args), TNL_INVALID);
    let smb2 = OpenReq { flags: OPEN_SUPERSEDE | OPEN_TRUNCATE, ..smb2 };
    assert_eq!(tnl_core::req::open_args(&smb2, &mut args), TNL_OK);
    let nfs = OpenReq {
        file: fid(46),
        client: keys(3).0,
        flags: OPEN_SUPERSEDE | OPEN_TRUNCATE,
        ..OpenReq::nfs4(Nfs4Open { share_access: NFS4_READ, share_deny: 0 })
    };
    assert_eq!(tnl_core::req::open_args(&nfs, &mut args), TNL_INVALID);
    engine.check().unwrap();
}

/// S4.4 (MS-FSA 2.1.5.18.2): Level II is granted only beside no oplock,
/// Level II or read caching, and read and handle caching never beside
/// Level II. So an oplock gets nothing beside another key's handle caching,
/// and a lease that asks for handle caching beside a Level II oplock gets
/// read caching. Read caching and Level II go together.
#[test]
fn level_two_and_handle_caching_keep_apart() {
    let region = env("al-level2");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let granted = |owner: &mut Who, req: OpenArgs| open(engine, owner, &req).1.granted;
    assert_eq!(
        granted(&mut owner_a, lreq(47, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE)),
        CACHE_READ_HANDLE
    );
    assert_eq!(granted(&mut owner_b, oplock(47, TNL_READ, SHARE_ALL, 2, CACHE_READ)), 0);
    assert_eq!(granted(&mut owner_b, oplock(47, TNL_READ, SHARE_ALL, 3, CACHE_ALL)), 0);
    assert_eq!(granted(&mut owner_b, oplock(48, TNL_READ, SHARE_ALL, 2, CACHE_READ)), CACHE_READ);
    assert_eq!(
        granted(&mut owner_a, lreq(48, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE)),
        CACHE_READ
    );
    assert_eq!(granted(&mut owner_a, lreq(48, TNL_READ, SHARE_ALL, 4, CACHE_ALL)), CACHE_READ);
    assert_eq!(granted(&mut owner_a, lreq(49, TNL_READ, SHARE_ALL, 1, CACHE_READ)), CACHE_READ);
    assert_eq!(granted(&mut owner_b, oplock(49, TNL_READ, SHARE_ALL, 2, CACHE_READ)), CACHE_READ);
    engine.check().unwrap();
}

/// S4.7, S7.6 (MS-FSA 2.1.4.12): a write or a lock breaks every Level II
/// oplock to none, that of the open it goes through too. A lease keeps its
/// read caching for its own key (2.1.4.12.2), and an exclusive oplock its
/// write caching for its own open.
#[test]
fn a_write_breaks_its_own_level_two() {
    let region = env("al-own-l2");
    let engine = &region.engine;
    let mut owner = who(engine);
    let level_two = open(engine, &mut owner, &oplock(50, READ_WRITE, SHARE_ALL, 1, CACHE_READ)).1;
    assert_eq!(level_two.granted, CACHE_READ);
    assert_eq!(brk(engine, &mut owner, level_two.handle, BREAK_DATA).0, TNL_OK);
    assert_eq!(breaks(engine, &owner), vec![(CACHE_READ, 0, 0, 2)]);
    assert_eq!(grant(engine, 50, 1).map(|g| g.0), Some(0));
    let level_two = open(engine, &mut owner, &oplock(51, READ_WRITE, SHARE_ALL, 2, CACHE_READ)).1;
    assert_eq!(lock(engine, &mut owner, &lk(level_two.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(breaks(engine, &owner), vec![(CACHE_READ, 0, 0, 2)]);
    let lease = open(engine, &mut owner, &lreq(52, READ_WRITE, SHARE_ALL, 3, CACHE_READ)).1;
    assert_eq!(brk(engine, &mut owner, lease.handle, BREAK_DATA).0, TNL_OK);
    let exclusive =
        open(engine, &mut owner, &oplock(53, READ_WRITE, SHARE_ALL, 4, CACHE_READ_WRITE)).1;
    assert_eq!(exclusive.granted, CACHE_READ_WRITE);
    assert_eq!(brk(engine, &mut owner, exclusive.handle, BREAK_DATA).0, TNL_OK);
    assert!(breaks(engine, &owner).is_empty());
    assert_eq!(grant(engine, 52, 3).map(|g| g.0), Some(CACHE_READ));
    assert_eq!(grant(engine, 53, 4).map(|g| g.0), Some(CACHE_READ_WRITE));
    engine.check().unwrap();
}

/// S3.4 steps 2 and 4 (MS-FSA 2.1.5.1.2): a check that fails with a sharing
/// violation first breaks the handle caching of every other key, whether or
/// not its grant covers a conflicting open, and the opener waits. Its retry
/// checks again, and a conflict that stays is a violation. That holds for a
/// conflict with an open of another stream too.
#[test]
fn a_sharing_violation_breaks_handle_caching_first() {
    let region = env("al-breakh");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    let stream = |mut req: OpenArgs| {
        req.file.stream = 7;
        req
    };
    // owner_c's opens share no write and no delete, and have no grant.
    // owner_a's lease covers an open that conflicts with nothing.
    assert_eq!(open(engine, &mut owner_c, &oreq(54, TNL_READ, TNL_READ | TNL_DELETE)).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_c, &stream(oreq(55, TNL_READ, TNL_READ))).0, TNL_OK);
    for (ino, access) in [(54, TNL_WRITE), (55, TNL_DELETE)] {
        let lease =
            open(engine, &mut owner_a, &lreq(ino, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
        assert_eq!(lease.1.granted, CACHE_READ_HANDLE);
        let (status, res) = open(engine, &mut owner_b, &oreq(ino, access, SHARE_ALL));
        assert_eq!(status, TNL_BREAK_PENDING, "file {}", ino);
        assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
        assert_eq!(ack(engine, &mut owner_a, ino, 1, CACHE_READ), TNL_OK);
        assert_eq!(retries(engine, &owner_b), vec![res.token]);
        assert_eq!(
            open(engine, &mut owner_b, &oreq(ino, access, SHARE_ALL)).0,
            TNL_SHARING_VIOLATION,
            "file {}",
            ino
        );
    }
    engine.check().unwrap();
}
