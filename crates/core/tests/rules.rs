// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check SPEC.md rules S3.3 to S6.4, and each test's comment
//! names its rule. Several owners share one process, with liveness that
//! the test sets, and the break timeout is 200 ms.

mod common;
use common::*;
use tnl_core::abi::*;
use tnl_core::{Caller, Scratch};

/// S3.3 (MS-FSA 2.1.1.3, 2.1.4.12, RFC 8881 18.7.4): an attribute open is
/// recorded and gets a handle, meets no share conflict and breaks no lease.
/// It recalls a delegation that holds write caching, and a pending delete
/// waits for its close.
#[test]
fn attribute_opens() {
    let region = env("attr");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // An attribute open is recorded, gets a handle, meets no share conflict
    // and counts as an open in the file's info.
    let (status, _) = open(engine, &mut owner_a, &oreq(1, TNL_READ | TNL_WRITE, 0));
    assert_eq!(status, TNL_OK);
    let (status, attribute_res) = open(engine, &mut owner_b, &oreq(1, 0, 0));
    assert_eq!(status, TNL_OK);
    assert_ne!(attribute_res.handle, 0);
    assert_eq!(info(engine, &mut owner_b, 1).unwrap().opens, 2);
    // It breaks no lease whatever its flags, except OPEN_BREAK_READ because
    // an overwrite truncates (tests/c stat_overwrite). It is granted
    // nothing while another key holds write caching (S4.4, MS-FSA
    // 2.1.5.18.2).
    let (_, lease_res) =
        open(engine, &mut owner_a, &lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(lease_res.granted, CACHE_ALL);
    let mut req = lreq(2, 0, 0, 2, CACHE_READ);
    req.flags = OPEN_BREAK_HANDLE;
    let (status, res_b) = open(engine, &mut owner_b, &req);
    assert_eq!((status, res_b.granted), (TNL_OK, 0));
    assert!(breaks(engine, &owner_a).is_empty());
    assert_eq!(grant(engine, 2, 1).unwrap().0, CACHE_ALL);
    // It does not stop others from getting write caching. A READ_EA open
    // does (S4.4, MS-FSA 2.1.4.12 and 2.1.5.18.1).
    open(engine, &mut owner_b, &oreq(3, 0, 0));
    assert_eq!(
        open(engine, &mut owner_a, &lreq(3, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL))
            .1
            .granted,
        CACHE_ALL
    );
    open(engine, &mut owner_b, &oreq(6, ACC_READ_EA, 0));
    assert_eq!(
        open(engine, &mut owner_a, &lreq(6, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL))
            .1
            .granted,
        CACHE_READ_HANDLE
    );
    // A recall grant that holds write caching is recalled by it
    // (RFC 8881 18.7.4).
    let (_, recall_res) =
        open(engine, &mut owner_a, &rreq(4, TNL_READ | TNL_WRITE, SHARE_ALL, 7, CACHE_READ_WRITE));
    assert_eq!(recall_res.granted, CACHE_READ_WRITE);
    let (status, wait_res) = open(engine, &mut owner_b, &oreq(4, 0, 0));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_WRITE, 0, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a, 4, 7, 0), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![wait_res.token]);
    assert_eq!(open(engine, &mut owner_b, &oreq(4, 0, 0)).0, TNL_OK);
    // S3.5: the delete waits for it too (MS-FSA 2.1.5.5 phase 3).
    let (_, attribute_res) = open(engine, &mut owner_a, &oreq(5, 0, 0));
    let mut req = oreq(5, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.flags = OPEN_DELETE_ON_CLOSE;
    req.cookie = 9;
    let (_, delete_res) = open(engine, &mut owner_b, &req);
    assert_eq!(close(engine, &mut owner_b, delete_res.handle).1.flags, 0);
    assert_eq!(open(engine, &mut owner_b, &oreq(5, 0, 0)).0, TNL_DELETE_PENDING);
    let (status, closed) = close(engine, &mut owner_a, attribute_res.handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 9));
    engine.check().unwrap();
}

/// S3.4 step 3 (MS-SMB2 3.3.5.9 and <302>, RFC 8881 8.4.2.1): an open
/// never purges a persistent orphan. An SMB2 open of a file with one gets
/// TNL_UNAVAILABLE. If the orphan's lease of another key has read, write
/// and handle caching, an open that conflicts first breaks handle caching
/// and waits.
#[test]
fn persistent_orphans_in_the_way_of_an_open() {
    let region = env("persist");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // S6.1: PERSIST needs DURABLE, and DURABLE needs a cookie.
    let mut req = oreq(9, TNL_READ, SHARE_ALL);
    req.flags = OPEN_PERSIST;
    req.cookie = 1;
    assert_eq!(open(engine, &mut owner_a, &req).0, TNL_INVALID);
    req.flags = OPEN_PERSIST | OPEN_DURABLE;
    req.cookie = 0;
    assert_eq!(open(engine, &mut owner_a, &req).0, TNL_INVALID);
    let persist = |req: OpenArgs, cookie: u64| {
        let mut req = durable(req, cookie);
        req.flags |= OPEN_PERSIST;
        req.break_ms = 60;
        req
    };
    assert_eq!(
        open(engine, &mut owner_a, &persist(lreq(1, TNL_READ, TNL_READ, 1, CACHE_READ), 11))
            .1
            .granted,
        CACHE_READ
    );
    assert_eq!(
        open(engine, &mut owner_a, &persist(lreq(2, TNL_READ, TNL_READ, 1, CACHE_READ_HANDLE), 12))
            .1
            .granted,
        CACHE_READ_HANDLE
    );
    assert_eq!(
        open(
            engine,
            &mut owner_a,
            &persist(lreq(3, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL), 13)
        )
        .1
        .granted,
        CACHE_ALL
    );
    let mut req = persist(oreq(4, TNL_READ | TNL_WRITE, 0), 14);
    req.client = keys(1).0;
    assert_eq!(open(engine, &mut owner_a, &req).0, TNL_OK);
    assert_eq!(
        open(
            engine,
            &mut owner_a,
            &persist(lreq(5, TNL_READ | TNL_WRITE, TNL_READ, 1, CACHE_ALL), 15)
        )
        .1
        .granted,
        CACHE_ALL
    );
    // S6.2: a persistent open is an orphan whether or not its grant
    // holds handle caching (MS-SMB2 3.3.7.1).
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    for ino in 1..6 {
        assert_eq!(info(engine, &mut owner_b, ino).unwrap().orphans, 1, "file {}", ino);
    }
    // Without handle caching, an open gets TNL_UNAVAILABLE, whether it
    // conflicts or not.
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_WRITE, SHARE_ALL)).0, TNL_UNAVAILABLE);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_UNAVAILABLE);
    assert_eq!(info(engine, &mut owner_b, 1).unwrap().orphans, 1);
    // With read and handle caching but not write caching, a conflict
    // gets TNL_UNAVAILABLE at once and nothing breaks (S3.4 step 3,
    // MS-SMB2 <302>).
    assert_eq!(open(engine, &mut owner_b, &oreq(2, TNL_WRITE, SHARE_ALL)).0, TNL_UNAVAILABLE);
    assert_eq!(grant(engine, 2, 1).map(|g| (g.0, g.2)), Some((CACHE_READ_HANDLE, false)));
    assert_eq!(info(engine, &mut owner_b, 2).unwrap().orphans, 1);
    // With read, write and handle caching, a conflict breaks handle
    // caching and waits. After the timeout it gets TNL_UNAVAILABLE.
    let (status, res) = open(engine, &mut owner_b, &oreq(5, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(grant(engine, 5, 1).map(|g| (g.1, g.2)), Some((CACHE_READ_WRITE, true)));
    advance(engine, 100);
    assert_eq!(open(engine, &mut owner_b, &oreq(5, TNL_WRITE, SHARE_ALL)).0, TNL_UNAVAILABLE);
    assert_eq!(retries(engine, &owner_b), vec![res.token]);
    assert_eq!(info(engine, &mut owner_b, 5).unwrap().orphans, 1);
    // A compatible open waits for write caching to break. The break times
    // out at 0, and the lease no longer has handle caching, so the retry
    // gets TNL_UNAVAILABLE. Nothing is purged.
    assert_eq!(
        open(engine, &mut owner_b, &lreq(3, TNL_READ, SHARE_ALL, 2, CACHE_READ)).0,
        TNL_BREAK_PENDING
    );
    advance(engine, 100);
    assert_eq!(
        open(engine, &mut owner_b, &lreq(3, TNL_READ, SHARE_ALL, 2, CACHE_READ)).0,
        TNL_UNAVAILABLE
    );
    assert_eq!(grant(engine, 3, 1).unwrap().0, 0);
    assert_eq!(info(engine, &mut owner_b, 3).unwrap().orphans, 1);
    // An orphan without a grant makes the open unavailable.
    assert_eq!(open(engine, &mut owner_b, &oreq(4, TNL_READ, SHARE_ALL)).0, TNL_UNAVAILABLE);
    engine.check().unwrap();
}

/// S3.4 step 3: MS-SMB2 3.3.5.9 says a server SHOULD fail an SMB 3.x create
/// of a name that has a persistent open with no connection, with
/// STATUS_FILE_NOT_AVAILABLE. So an SMB2 open of a file with an SMB2
/// persistent orphan gets TNL_UNAVAILABLE, though it conflicts with
/// nothing and breaks nothing. Under MS-SMB2 <302> an open waits instead
/// for another key's lease with read, write and handle caching. Opens of
/// other kinds go on, and a reconnect takes the orphan back.
#[test]
fn an_smb2_open_over_a_persistent_orphan_is_unavailable() {
    let region = env("persist-any");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    let persist = |req: OpenArgs, cookie: u64| {
        let mut req = durable(req, cookie);
        req.flags |= OPEN_PERSIST;
        req
    };
    assert_eq!(open(engine, &mut owner_a, &persist(oreq(1, TNL_READ, SHARE_ALL), 11)).0, TNL_OK);
    let lease = persist(lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE), 12);
    assert_eq!(open(engine, &mut owner_a, &lease).1.granted, CACHE_READ_HANDLE);
    let lease = persist(lreq(3, TNL_READ, SHARE_ALL, 1, CACHE_ALL), 13);
    assert_eq!(open(engine, &mut owner_a, &lease).1.granted, CACHE_ALL);
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_UNAVAILABLE);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, 0, SHARE_ALL)).0, TNL_UNAVAILABLE);
    let other_lease = lreq(2, TNL_READ, SHARE_ALL, 2, CACHE_READ);
    assert_eq!(open(engine, &mut owner_b, &other_lease).0, TNL_UNAVAILABLE);
    let own_lease = lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
    assert_eq!(open(engine, &mut owner_b, &own_lease).0, TNL_UNAVAILABLE);
    assert_eq!(grant(engine, 2, 1).map(|g| (g.0, g.2)), Some((CACHE_READ_HANDLE, false)));
    // An open still breaks another key's lease with read, write and handle
    // caching. A read open takes write caching away and waits, and an
    // attribute open breaks nothing and goes on.
    assert_eq!(open(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    let attributes = open(engine, &mut owner_b, &oreq(3, 0, SHARE_ALL));
    assert_eq!(attributes.0, TNL_OK);
    assert_eq!(close(engine, &mut owner_b, attributes.1.handle).0, TNL_OK);
    // A LOCAL open goes on.
    let local_open = LocalOpen { access: TNL_READ, ..LocalOpen::default() };
    let mut local = OpenArgs::default();
    let local_req = OpenReq { file: fid(1), ..OpenReq::local(local_open) };
    assert_eq!(tnl_core::req::open_args(&local_req, &mut local), TNL_OK);
    let local_handle = open(engine, &mut owner_b, &local).1.handle;
    assert_ne!(local_handle, 0);
    assert_eq!(close(engine, &mut owner_b, local_handle).0, TNL_OK);
    // The reconnect takes the orphan back, and then an open goes on.
    let mut res = ReconnectRes::default();
    assert_eq!(reconnect(engine, &mut owner_c, KIND_SMB2, &Key::default(), 11, &mut res), TNL_OK);
    let after = open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL));
    assert_eq!(after.0, TNL_OK);
    assert_eq!(close(engine, &mut owner_b, after.1.handle).0, TNL_OK);
    assert_eq!(close(engine, &mut owner_c, res.handle).0, TNL_OK);
    engine.check().unwrap();
}

/// S3.4 step 4 (MS-FSA 2.1.5.1.2, MS-SMB2 3.3.4.7, RFC 8881 10.4): a share
/// conflict breaks the handle caching of other keys and recalls the
/// delegations of the conflicting opens, and the opener waits. A conflict
/// that stays is a sharing violation.
#[test]
fn share_conflicts_break_or_refuse() {
    let region = env("sharebrk");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c, mut owner_d) =
        (who(engine), who(engine), who(engine), who(engine));
    // Handle caching covers the conflict. The break takes only handle
    // caching, leaving read and write caching, and the opener waits.
    let (_, res_a) =
        open(engine, &mut owner_a, &lreq(1, TNL_READ | TNL_WRITE, TNL_READ, 1, CACHE_ALL));
    assert_eq!(res_a.granted, CACHE_ALL);
    let (status, res_b) = open(engine, &mut owner_b, &oreq(1, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_ALL, CACHE_READ_WRITE, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_READ_WRITE), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_WRITE, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    assert_eq!(close(engine, &mut owner_a, res_a.handle).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    // A recall grant that covers the conflict is recalled to 0.
    let (_, recall_res) = open(engine, &mut owner_a, &rreq(2, TNL_READ, TNL_READ, 7, CACHE_READ));
    assert_eq!(recall_res.granted, CACHE_READ);
    let (status, res_b) = open(engine, &mut owner_b, &oreq(2, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    assert_eq!(close(engine, &mut owner_a, recall_res.handle).0, TNL_OK);
    assert_eq!(ack(engine, &mut owner_a, 2, 7, 0), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(open(engine, &mut owner_b, &oreq(2, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    assert!(grant(engine, 2, 7).is_none());
    // A conflict with an open that no grant covers breaks handle caching
    // too, and purges an orphan whose grant holds it. The retry is a
    // violation.
    open(engine, &mut owner_a, &lreq(3, TNL_READ, TNL_READ, 1, CACHE_READ_HANDLE));
    open(engine, &mut owner_c, &oreq(3, TNL_READ, TNL_READ));
    assert_eq!(
        open(engine, &mut owner_d, &durable(lreq(3, TNL_READ, SHARE_ALL, 4, CACHE_READ_HANDLE), 1))
            .1
            .granted,
        CACHE_READ_HANDLE
    );
    engine.reap_owner(&owner_c.caller, owner_d.caller.proc_, owner_d.caller.proc_gen, true);
    assert_eq!(info(engine, &mut owner_c, 3).unwrap().orphans, 1);
    let (status, res_b) = open(engine, &mut owner_b, &oreq(3, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    assert_eq!(info(engine, &mut owner_c, 3).unwrap().orphans, 0);
    assert_eq!(ack(engine, &mut owner_a, 3, 1, CACHE_READ), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(open(engine, &mut owner_b, &oreq(3, TNL_WRITE, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    engine.check().unwrap();
}

/// S4.3 (RFC 8881 18.16.4, 10.4.4): another client's open recalls a
/// delegation when it writes, deletes, overwrites or does not share read.
/// Any open of another client recalls a delegation that holds write
/// caching.
#[test]
fn recall_targets() {
    let region = env("rtarget");
    let engine = &region.engine;
    let (mut nfs, mut owner_b) = (who(engine), who(engine));
    // Each case gives the file, the open's access, share and flags, the
    // delegation's want, and whether the open recalls the delegation.
    let cases: [(u64, u32, u32, u32, u32, bool); 6] = [
        (1, TNL_READ, SHARE_ALL, 0, CACHE_READ, false),
        (2, TNL_READ, TNL_WRITE | TNL_DELETE, 0, CACHE_READ, true), // does not share read
        (3, TNL_DELETE, SHARE_ALL, OPEN_BREAK_HANDLE, CACHE_READ, true), // a rename or a delete
        (4, TNL_READ, SHARE_ALL, OPEN_BREAK_READ, CACHE_READ, true), // an overwrite
        (5, TNL_READ, SHARE_ALL, 0, CACHE_READ_WRITE, true),        // it holds write caching
        (6, TNL_READ | TNL_WRITE, SHARE_ALL, 0, CACHE_READ, true),  // a write open
    ];
    for &(ino, access, share, flags, want, recalled) in &cases {
        let (_, recall_res) =
            open(engine, &mut nfs, &rreq(ino, TNL_READ | TNL_WRITE, SHARE_ALL, 7, want));
        assert_eq!(recall_res.granted, want, "file {}", ino);
        assert_eq!(close(engine, &mut nfs, recall_res.handle).0, TNL_OK);
        let mut req = oreq(ino, access, share);
        req.flags = flags;
        let status = open(engine, &mut owner_b, &req).0;
        assert_eq!(status, if recalled { TNL_BREAK_PENDING } else { TNL_OK }, "file {}", ino);
        let received = breaks(engine, &nfs);
        assert_eq!(
            received,
            if recalled { vec![(want, 0, EVF_ACK, 2)] } else { vec![] },
            "file {}",
            ino
        );
    }
    engine.check().unwrap();
}

/// S4.9 (MS-FSA 2.1.4.12, MS-SMB2 3.3.1.4, RFC 8881 10.2): an open waits
/// while write caching breaks, an open with TNL_OPEN_BREAK_HANDLE waits
/// while handle caching breaks, and a writer waits for a recall. An
/// overwrite, a compatible open, a reader and the grant's own key go on.
#[test]
fn who_waits_for_a_break() {
    let region = env("wait");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c, mut owner_d) =
        (who(engine), who(engine), who(engine), who(engine));
    // An overwrite breaks read and handle caching to none. The break
    // needs an ack, but the overwrite does not wait. Its own grant gets
    // read caching, since a break of read and handle caching keeps no
    // other key from it (S4.4).
    open(engine, &mut owner_a, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    let mut req = lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 2, CACHE_READ);
    req.flags = OPEN_BREAK_READ;
    let (status, res_b) = open(engine, &mut owner_b, &req);
    assert_eq!((status, res_b.granted, res_b.flags), (TNL_OK, CACHE_READ, 0));
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, 0, EVF_ACK, 2)]);
    assert_eq!(grant(engine, 1, 1).map(|g| (g.0, g.1, g.2)), Some((CACHE_READ_HANDLE, 0, true)));
    // While read and handle caching breaks to read caching for a share
    // conflict, a compatible open goes on, and gets read and handle
    // caching.
    open(engine, &mut owner_a, &lreq(2, TNL_READ, TNL_READ, 1, CACHE_READ_HANDLE));
    assert_eq!(open(engine, &mut owner_c, &oreq(2, TNL_WRITE, SHARE_ALL)).0, TNL_BREAK_PENDING);
    let (status, res_d) =
        open(engine, &mut owner_d, &lreq(2, TNL_READ, SHARE_ALL, 4, CACHE_READ_HANDLE));
    assert_eq!((status, res_d.granted), (TNL_OK, CACHE_READ_HANDLE));
    // While read, write and handle caching breaks to read and handle
    // caching, any other open waits for write caching to break.
    open(engine, &mut owner_a, &lreq(3, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(open(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    assert_eq!(open(engine, &mut owner_d, &oreq(3, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    // An open with TNL_OPEN_BREAK_HANDLE waits for handle caching to break.
    open(engine, &mut owner_a, &lreq(4, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    let mut req = oreq(4, TNL_DELETE, SHARE_ALL);
    req.flags = OPEN_BREAK_HANDLE;
    assert_eq!(open(engine, &mut owner_b, &req).0, TNL_BREAK_PENDING);
    assert_eq!(grant(engine, 4, 1).map(|g| g.1), Some(CACHE_READ));
    // A writer waits for a recall, and a reader goes on.
    open(engine, &mut owner_a, &rreq(5, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    assert_eq!(
        open(engine, &mut owner_b, &oreq(5, TNL_READ | TNL_WRITE, SHARE_ALL)).0,
        TNL_BREAK_PENDING
    );
    assert_eq!(open(engine, &mut owner_c, &oreq(5, TNL_READ, SHARE_ALL)).0, TNL_OK);
    // The key itself never waits, and its result says it is breaking.
    let (status, res_a) = open(engine, &mut owner_a, &rreq(5, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    assert_eq!((status, res_a.granted, res_a.flags), (TNL_OK, CACHE_READ, OPEN_RES_BREAKING));
    engine.check().unwrap();
}

/// S4.3, S4.5 (MS-FSA 2.1.4.12, 2.1.5.19): a second break during a break
/// lowers its target without a new event. The ack of the first target then
/// breaks again to the lower one, with the same epoch (MS-SMB2 3.3.4.7
/// <249>).
#[test]
fn lowered_target_and_rebreak() {
    let region = env("lower");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    // Read and handle caching breaks to read caching for a share
    // conflict. A write silently lowers the target to none. The ack of
    // read caching breaks again to none, and that break needs no ack.
    open(engine, &mut owner_a, &lreq(1, TNL_READ, TNL_READ, 1, CACHE_READ_HANDLE));
    let (status, write_res) = open(engine, &mut owner_c, &oreq(1, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    let (status, res_b) = open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_OK);
    assert_eq!(brk(engine, &mut owner_b, res_b.handle, BREAK_DATA).0, TNL_OK);
    assert_eq!(grant(engine, 1, 1).map(|g| (g.0, g.1, g.2)), Some((CACHE_READ_HANDLE, 0, true)));
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_READ_HANDLE), TNL_INVALID);
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_READ), TNL_OK);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ, 0, 0, 2)]);
    assert_eq!(grant(engine, 1, 1).map(|g| (g.0, g.2)), Some((0, false)));
    assert_eq!(ack(engine, &mut owner_a, 1, 1, 0), TNL_NOT_BREAKING);
    assert_eq!(retries(engine, &owner_c), vec![write_res.token]);
    // An opener breaks read, write and handle caching to read and handle
    // caching. TNL_OPEN_BREAK_HANDLE lowers the target to read caching.
    // The ack of read and handle caching then breaks again to read
    // caching, and that break needs an ack.
    open(engine, &mut owner_a, &lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    let (status, res_b) = open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    let mut req = oreq(2, TNL_DELETE, SHARE_ALL);
    req.flags = OPEN_BREAK_HANDLE;
    let (status, delete_res) = open(engine, &mut owner_c, &req);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(grant(engine, 2, 1).map(|g| (g.0, g.1)), Some((CACHE_ALL, CACHE_READ)));
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a, 2, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(ack(engine, &mut owner_a, 2, 1, CACHE_READ), TNL_OK);
    assert_eq!(retries(engine, &owner_c), vec![delete_res.token]);
    assert_eq!(open(engine, &mut owner_c, &req).0, TNL_OK);
    engine.check().unwrap();
}

/// S4.4 (MS-FSA 2.1.5.18, MS-SMB2 3.3.5.9.8, 3.3.5.9.11, RFC 8881 10.4): a
/// directory, another key's grant and byte-range locks each limit what a
/// grant gets. The epoch goes up by one for a new grant and for a
/// promotion, and a grant in a break is not promoted.
#[test]
fn grant_limits() {
    let region = env("limits");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // A directory gets no write caching.
    let mut req = lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_ALL);
    req.flags = OPEN_DIR;
    assert_eq!(open(engine, &mut owner_a, &req).1.granted, CACHE_READ_HANDLE);
    // Another key's grant rules out write caching. Here it is a recall
    // grant without opens.
    let (_, recall_res) = open(engine, &mut owner_b, &rreq(2, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    close(engine, &mut owner_b, recall_res.handle);
    assert_eq!(
        open(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_ALL)).1.granted,
        CACHE_READ_HANDLE
    );
    // Byte-range locks rule out a grant without write caching. A grant
    // with write caching ignores them.
    let (_, lock_res) = open(engine, &mut owner_b, &oreq(3, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(lock(engine, &mut owner_b, &lk(lock_res.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(
        open(engine, &mut owner_a, &lreq(3, TNL_READ, SHARE_ALL, 1, CACHE_ALL)).1.granted,
        0
    );
    let (_, lease_res) =
        open(engine, &mut owner_a, &lreq(4, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(lock(engine, &mut owner_a, &lk(lease_res.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(
        open(engine, &mut owner_a, &lreq(4, TNL_READ, SHARE_ALL, 1, CACHE_ALL)).1.granted,
        CACHE_ALL
    );
    // A recall grant reads only if no other key writes or denies reads.
    open(engine, &mut owner_b, &oreq(5, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(
        open(engine, &mut owner_a, &rreq(5, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        0
    );
    open(engine, &mut owner_b, &oreq(6, TNL_READ, TNL_WRITE | TNL_DELETE));
    assert_eq!(open(engine, &mut owner_a, &rreq(6, 0, SHARE_ALL, 7, CACHE_READ)).1.granted, 0);
    open(engine, &mut owner_b, &oreq(7, TNL_READ, TNL_READ));
    assert_eq!(
        open(engine, &mut owner_a, &rreq(7, TNL_READ, TNL_READ, 7, CACHE_READ)).1.granted,
        CACHE_READ
    );
    // A new grant takes the request's epoch plus 1 (MS-SMB2 3.3.5.9.11). A
    // promotion adds 1, and a request that is no superset changes nothing.
    let mut req = lreq(8, TNL_READ, SHARE_ALL, 1, CACHE_READ);
    req.epoch = 7;
    let (_, res) = open(engine, &mut owner_a, &req);
    assert_eq!((res.granted, res.epoch), (CACHE_READ, 8));
    let (_, res) = open(engine, &mut owner_a, &lreq(8, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    assert_eq!((res.granted, res.epoch), (CACHE_READ_HANDLE, 9));
    let (_, res) = open(engine, &mut owner_a, &lreq(8, TNL_READ, SHARE_ALL, 1, CACHE_READ_WRITE));
    assert_eq!((res.granted, res.epoch), (CACHE_READ_HANDLE, 9));
    // A grant in a break is not promoted, and the result says it is
    // breaking.
    open(engine, &mut owner_a, &lreq(9, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(open(engine, &mut owner_b, &oreq(9, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    let (status, res) = open(engine, &mut owner_a, &lreq(9, TNL_READ, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(
        (status, res.granted, res.epoch, res.flags),
        (TNL_OK, CACHE_ALL, 2, OPEN_RES_BREAKING)
    );
    // The grant's own break timeout applies.
    let mut req = lreq(10, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
    req.break_ms = 30;
    open(engine, &mut owner_a, &req);
    assert_eq!(open(engine, &mut owner_b, &oreq(10, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    advance(engine, 70);
    assert_eq!(open(engine, &mut owner_b, &oreq(10, TNL_READ, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S4.5 (MS-SMB2 3.3.5.22.2, MS-FSA 2.1.5.19): an ack must name a grant in
/// a break and a valid state within the break's target. On a
/// delete-pending stream the target loses handle caching.
#[test]
fn acks() {
    let region = env("acks");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(ack(engine, &mut owner_a, 1, 1, 0), TNL_NOT_FOUND);
    open(engine, &mut owner_a, &lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_ALL), TNL_NOT_BREAKING);
    assert_eq!(ack(engine, &mut owner_a, 1, 2, 0), TNL_NOT_FOUND);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_ALL), TNL_INVALID);
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_HANDLE), TNL_INVALID);
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_READ), TNL_OK);
    assert_eq!(grant(engine, 1, 1).map(|g| (g.0, g.2)), Some((CACHE_READ, false)));
    // On a delete-pending stream the target loses handle caching, since
    // MS-FSA 2.1.5.19 tests Stream.IsDeleted. The delete of a file itself
    // marks its link instead (2.1.5.15.3), and there the ack keeps handle
    // caching.
    let (client, lease) = keys(1);
    for (ino, stream) in [(2, 7), (3, 0)] {
        let at = |mut req: OpenArgs| {
            req.file.stream = stream;
            req
        };
        let file = FileId { stream, ..fid(ino) };
        let ack_at = |owner: &mut Who, state| {
            let scratch = &mut owner.scratch;
            engine.break_ack(&owner.caller, scratch, &file, KIND_SMB2, &client, &lease, state)
        };
        let lease_req = at(lreq(ino, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
        let (_, lease_res) = open(engine, &mut owner_a, &lease_req);
        let mut req = at(lreq(ino, TNL_READ | TNL_DELETE, SHARE_ALL, 1, CACHE_ALL));
        req.flags = OPEN_DELETE_ON_CLOSE;
        req.cookie = 4;
        let (_, delete_res) = open(engine, &mut owner_a, &req);
        assert_eq!(delete_res.granted, CACHE_ALL);
        let reader = at(oreq(ino, TNL_READ, SHARE_ALL));
        assert_eq!(open(engine, &mut owner_b, &reader).0, TNL_BREAK_PENDING);
        assert_eq!(close(engine, &mut owner_a, delete_res.handle).0, TNL_OK);
        assert_eq!(breaks(engine, &owner_a), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
        assert_eq!(ack_at(&mut owner_a, CACHE_READ_HANDLE), TNL_OK);
        if stream != 0 {
            assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
            assert_eq!(ack_at(&mut owner_a, CACHE_READ), TNL_OK);
        } else {
            assert_eq!(info(engine, &mut owner_a, ino).unwrap().flags, FILE_DELETE_PENDING);
            assert!(breaks(engine, &owner_a).is_empty());
            assert_eq!(grant(engine, ino, 1).map(|g| (g.0, g.2)), Some((CACHE_READ_HANDLE, false)));
        }
        let (status, closed) = close(engine, &mut owner_a, lease_res.handle);
        assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 4));
    }
    engine.check().unwrap();
}

/// S4.6, S6.3 (MS-SMB2 3.3.6.5, RFC 8881 10.4.5): a break that times out
/// leaves the grant with nothing. The holder gets a timeout event and the
/// waiter a retry. A durable open whose grant is in a break when its owner
/// ends closes instead of staying as an orphan.
#[test]
fn a_break_timeout_ends_at_zero() {
    let region = env("tmo");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    open(engine, &mut owner_a, &lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    let (status, res_b) = open(engine, &mut owner_b, &lreq(1, TNL_READ, SHARE_ALL, 2, CACHE_READ));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    advance(engine, 260);
    assert!(info(engine, &mut owner_b, 1).is_some());
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_ALL, 0, EVF_TIMEOUT, 2)]);
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(grant(engine, 1, 1).map(|g| (g.0, g.2)), Some((0, false)));
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_READ_HANDLE), TNL_NOT_BREAKING);
    assert_eq!(
        open(engine, &mut owner_b, &lreq(1, TNL_READ, SHARE_ALL, 2, CACHE_READ)).1.granted,
        CACHE_READ
    );
    // A durable open whose grant is in a break when its owner ends is no
    // orphan. It closes, and the waiter goes on (S6.2, MS-SMB2 3.3.7.1).
    open(engine, &mut owner_c, &durable(lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 3, CACHE_ALL), 5));
    let (status, res_b) = open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    engine.reap_owner(&owner_a.caller, owner_c.caller.proc_, owner_c.caller.proc_gen, true);
    // owner_b's wait holds the file until its retry (S4.11), with nothing else.
    let file_info = info(engine, &mut owner_b, 2).unwrap_or_default();
    assert_eq!((file_info.opens, file_info.orphans, file_info.grants), (0, 0, 0));
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S4.7 (MS-FSA 2.1.4.12, MS-SMB2 3.3.1.4, 3.3.4.7, RFC 8881 18.32.4): each
/// kind of tnl_break breaks the caching its operation conflicts with. A
/// data change waits only for write caching, a name or security change
/// waits for handle caching, and an attribute change recalls only
/// delegations.
#[test]
fn tnl_break_by_operation() {
    let region = env("brk");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    // A data break takes read and handle caching to none with an ack, and
    // read caching to none without one. The caller does not wait.
    open(engine, &mut owner_a, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    open(engine, &mut owner_c, &lreq(1, TNL_READ, SHARE_ALL, 3, CACHE_READ));
    let (_, res_b) = open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(brk(engine, &mut owner_b, res_b.handle, BREAK_DATA), (TNL_OK, 0));
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, 0, EVF_ACK, 2)]);
    assert_eq!(breaks(engine, &owner_c), vec![(CACHE_READ, 0, 0, 2)]);
    // A data break of a grant with write caching waits. The attribute open
    // got its handle without a break.
    assert_eq!(
        open(engine, &mut owner_a, &lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL))
            .1
            .granted,
        CACHE_ALL
    );
    let (_, data_res) = open(engine, &mut owner_b, &oreq(2, 0, 0));
    let (status, token) = brk(engine, &mut owner_b, data_res.handle, BREAK_DATA);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_ALL, 0, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a, 2, 1, 0), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![token]);
    assert_eq!(brk(engine, &mut owner_b, data_res.handle, BREAK_DATA), (TNL_OK, 0));
    // A name break takes handle caching, and the caller waits. A recall
    // grant is recalled.
    open(engine, &mut owner_a, &lreq(3, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    open(engine, &mut owner_c, &rreq(3, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    let (_, name_res) = open(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL));
    assert_eq!(brk(engine, &mut owner_b, name_res.handle, BREAK_NAME).0, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    assert_eq!(breaks(engine, &owner_c), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    // An attribute break recalls only recall grants (RFC 8881 18.30.4).
    open(engine, &mut owner_a, &lreq(4, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    open(engine, &mut owner_c, &rreq(4, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    let (_, attr_res) = open(engine, &mut owner_b, &oreq(4, TNL_READ, SHARE_ALL));
    assert_eq!(brk(engine, &mut owner_b, attr_res.handle, BREAK_ATTR).0, TNL_BREAK_PENDING);
    assert!(breaks(engine, &owner_a).is_empty());
    assert_eq!(breaks(engine, &owner_c), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    // A security break takes a lease's handle caching, and the caller
    // waits. A recall grant is recalled (MS-FSA 2.1.4.12 SET_SECURITY,
    // RFC 8881 18.30.4).
    open(engine, &mut owner_a, &lreq(6, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    open(engine, &mut owner_c, &rreq(6, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    let (_, security_res) = open(engine, &mut owner_b, &oreq(6, TNL_READ, SHARE_ALL));
    assert_eq!(brk(engine, &mut owner_b, security_res.handle, BREAK_SECURITY).0, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    assert_eq!(breaks(engine, &owner_c), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    assert_eq!(brk(engine, &mut owner_b, attr_res.handle, 0).0, TNL_INVALID);
    assert_eq!(brk(engine, &mut owner_b, attr_res.handle, 0x10).0, TNL_INVALID);
    assert_eq!(brk(engine, &mut owner_a, attr_res.handle, BREAK_DATA).0, TNL_NOT_FOUND);
    // A break purges an orphan whose grant it would break (S6.3).
    let mut owner_d = who(engine);
    open(engine, &mut owner_d, &durable(lreq(5, TNL_READ, SHARE_ALL, 4, CACHE_READ_HANDLE), 3));
    engine.reap_owner(&owner_a.caller, owner_d.caller.proc_, owner_d.caller.proc_gen, true);
    let (_, orphan_res) = open(engine, &mut owner_b, &oreq(5, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(info(engine, &mut owner_b, 5).unwrap().orphans, 1);
    assert_eq!(brk(engine, &mut owner_b, orphan_res.handle, BREAK_DATA).0, TNL_OK);
    assert_eq!(info(engine, &mut owner_b, 5).unwrap().orphans, 0);
    engine.check().unwrap();
}

/// S4.8, S1.5, S2.2 (RFC 8881 10.4, 10.4.4): a delegation stays after the
/// client's CLOSE until a recall, a timeout or its owner's end takes it. A
/// context that detaches hands it to another context of its owner.
#[test]
fn a_recall_grant_outlives_its_opens() {
    let region = env("recall");
    let engine = &region.engine;
    let (mut nfs, mut owner_b) = (who(engine), who(engine));
    // The delegation stays after the client's CLOSE. The file keeps state
    // (S2.2), and a later open recalls the delegation.
    let (_, recall_res) = open(engine, &mut nfs, &rreq(1, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    assert_eq!(close(engine, &mut nfs, recall_res.handle).0, TNL_OK);
    let file_info = info(engine, &mut owner_b, 1).unwrap();
    assert_eq!((file_info.opens, file_info.grants), (0, 1));
    let (status, res_b) = open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &nfs), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut nfs, 1, 7, 0), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert!(grant(engine, 1, 7).is_none());
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    // A timeout ends it too (S4.6, RFC 8881 10.4.5).
    let (_, recall_res) = open(engine, &mut nfs, &rreq(2, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    close(engine, &mut nfs, recall_res.handle);
    assert_eq!(open(engine, &mut owner_b, &oreq(2, TNL_WRITE, SHARE_ALL)).0, TNL_BREAK_PENDING);
    advance(engine, 260);
    // The grant went. owner_b's wait holds the file until its retry (S4.11).
    let file_info = info(engine, &mut owner_b, 2).unwrap_or_default();
    assert_eq!((file_info.opens, file_info.grants), (0, 0));
    // A context that detaches hands it to another context of its owner
    // (S4.4).
    let (proc, proc_gen) = (nfs.caller.proc_, nfs.caller.proc_gen);
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let other_ctx =
        Who { caller: Caller::new(proc, proc_gen, ctx, ctx_gen), scratch: Scratch::new() };
    let (_, recall_res) = open(engine, &mut nfs, &rreq(3, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    close(engine, &mut nfs, recall_res.handle);
    engine.ctx_detach(&nfs.caller, nfs.caller.ctx, nfs.caller.ctx_gen);
    let mut opener = who(engine);
    assert_eq!(open(engine, &mut opener, &oreq(3, TNL_WRITE, SHARE_ALL)).0, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &other_ctx), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    // S1.5: the delegation goes with its owner.
    let mut other_ctx = other_ctx;
    let (_, recall_res) =
        open(engine, &mut other_ctx, &rreq(4, TNL_READ, SHARE_ALL, 8, CACHE_READ));
    close(engine, &mut other_ctx, recall_res.handle);
    assert_eq!(info(engine, &mut owner_b, 4).unwrap().grants, 1);
    engine.reap_owner(&owner_b.caller, proc, proc_gen, true);
    assert!(info(engine, &mut owner_b, 4).is_none());
    assert_eq!(open(engine, &mut opener, &oreq(3, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S4.10 (RFC 8881 10.4.4, MS-SMB2 3.3.1.4): a release returns part or all
/// of a delegation. The grant stays at nothing while it has opens and goes
/// without them. In a break, a release is an ack limited to the target that
/// was sent.
#[test]
fn grant_release() {
    let region = env("release");
    let engine = &region.engine;
    let (mut nfs, mut owner_b) = (who(engine), who(engine));
    assert_eq!(release(engine, &mut nfs, 1, 7, 0), TNL_NOT_FOUND);
    // A release names an NFS4 key, never a lease's (S4.1).
    open(engine, &mut owner_b, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    assert_eq!(release(engine, &mut owner_b, 1, 1, 0), TNL_NOT_FOUND);
    // A partial return comes first and then a full one, and with an open
    // the grant stays.
    let (_, recall_res) =
        open(engine, &mut nfs, &rreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 7, CACHE_READ_WRITE));
    assert_eq!(recall_res.granted, CACHE_READ_WRITE);
    assert_eq!(release(engine, &mut nfs, 2, 7, CACHE_ALL), TNL_INVALID);
    assert_eq!(release(engine, &mut nfs, 2, 7, CACHE_WRITE), TNL_INVALID);
    assert_eq!(release(engine, &mut nfs, 2, 7, CACHE_READ), TNL_OK);
    assert_eq!(grant(engine, 2, 7).map(|g| g.0), Some(CACHE_READ));
    assert_eq!(release(engine, &mut nfs, 2, 7, 0), TNL_OK);
    assert_eq!(grant(engine, 2, 7).map(|g| g.0), Some(0));
    close(engine, &mut nfs, recall_res.handle);
    assert!(info(engine, &mut nfs, 2).is_none());
    // Without opens the grant goes at 0.
    let (_, recall_res) = open(engine, &mut nfs, &rreq(3, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    close(engine, &mut nfs, recall_res.handle);
    assert_eq!(release(engine, &mut nfs, 3, 7, 0), TNL_OK);
    assert!(info(engine, &mut nfs, 3).is_none());
    // In a break a release is an ack limited to the target that was sent.
    open(engine, &mut nfs, &rreq(4, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    let (status, res_b) = open(engine, &mut owner_b, &oreq(4, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(release(engine, &mut nfs, 4, 7, CACHE_READ), TNL_OK);
    assert_eq!(grant(engine, 4, 7).map(|g| (g.0, g.2)), Some((0, false)));
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(open(engine, &mut owner_b, &oreq(4, TNL_WRITE, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S5.1, S5.2 (MS-FSA 2.1.4.12, 2.1.5.15.3, RFC 8881 10.4.4): setting
/// delete pending breaks other keys' handle caching first, and the setter
/// waits with delete pending still unset. Setting and clearing it both need
/// delete access.
#[test]
fn set_delete_breaks_handle_caching_first() {
    let region = env("setdel");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // Handle caching breaks first. The setter waits, and delete pending
    // stays unset.
    let (_, res_a) =
        open(engine, &mut owner_a, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    let mut req = oreq(1, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.cookie = 33;
    let (_, res_b) = open(engine, &mut owner_b, &req);
    let (status, token) = set_delete(engine, &mut owner_b, res_b.handle, true);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(info(engine, &mut owner_b, 1).unwrap().flags, 0);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_READ), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![token]);
    assert_eq!(set_delete(engine, &mut owner_b, res_b.handle, true), (TNL_OK, 0));
    assert_eq!(info(engine, &mut owner_b, 1).unwrap().flags, FILE_DELETE_PENDING);
    assert_eq!(close(engine, &mut owner_b, res_b.handle).1.flags, 0);
    let (status, closed) = close(engine, &mut owner_a, res_a.handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 33));
    // Without a token, the result still says to wait.
    open(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 7, CACHE_READ_HANDLE));
    let (_, delete_res) = open(engine, &mut owner_b, &oreq(2, TNL_READ | TNL_DELETE, SHARE_ALL));
    let mut token_out = 5;
    assert_eq!(
        engine.set_delete(
            &owner_b.caller,
            &mut owner_b.scratch,
            delete_res.handle,
            true,
            false,
            &mut token_out
        ),
        TNL_BREAK_PENDING
    );
    assert_eq!(token_out, 0);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    // Setting and clearing delete pending both need delete access (S5.2).
    let (_, read_res) = open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL));
    assert_eq!(set_delete(engine, &mut owner_b, read_res.handle, true).0, TNL_ACCESS_DENIED);
    assert_eq!(set_delete(engine, &mut owner_b, read_res.handle, false).0, TNL_ACCESS_DENIED);
    assert_eq!(set_delete(engine, &mut owner_b, delete_res.handle, false).0, TNL_OK);
    engine.check().unwrap();
}

/// S6.2 (MS-SMB2 3.3.7.1, 3.3.4.7): at its owner's end, a durable open
/// stays as an orphan only if it is persistent, or if its grant holds
/// handle caching and is not in a break.
#[test]
fn which_opens_become_orphans() {
    let region = env("orph");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // A durable open without a grant closes, with its lock.
    let (_, durable_res) =
        open(engine, &mut owner_a, &durable(oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL), 1));
    assert_eq!(lock(engine, &mut owner_a, &lk(durable_res.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    // With read and handle caching it stays, with its lock.
    let (_, lease_res) = open(
        engine,
        &mut owner_a,
        &durable(lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_READ_HANDLE), 2),
    );
    assert_eq!(lock(engine, &mut owner_a, &lk(lease_res.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    // With read caching but no handle caching it closes.
    open(engine, &mut owner_a, &durable(lreq(3, TNL_READ, SHARE_ALL, 1, CACHE_READ), 3));
    // A persistent open stays without a grant.
    let mut req = durable(oreq(4, TNL_READ, SHARE_ALL), 4);
    req.flags |= OPEN_PERSIST;
    open(engine, &mut owner_a, &req);
    // With handle caching but in a break, it closes.
    open(engine, &mut owner_a, &durable(lreq(5, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE), 5));
    let mut req_b = oreq(5, TNL_DELETE, SHARE_ALL);
    req_b.flags = OPEN_BREAK_HANDLE;
    assert_eq!(open(engine, &mut owner_b, &req_b).0, TNL_BREAK_PENDING);
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert!(info(engine, &mut owner_b, 1).is_none());
    assert_eq!(info(engine, &mut owner_b, 2).map(|f| (f.orphans, f.locks)), Some((1, 1)));
    assert!(info(engine, &mut owner_b, 3).is_none());
    assert_eq!(info(engine, &mut owner_b, 4).unwrap().orphans, 1);
    // owner_b's delete open waited on file 5, so its hold keeps the file
    // (S4.11).
    let file_info = info(engine, &mut owner_b, 5).unwrap_or_default();
    assert_eq!((file_info.opens, file_info.orphans), (0, 0));
    // The orphan's lock stops I/O (S7.8). A lock breaks its grant's read
    // caching, which purges the orphan with its lock (S7.6, S6.3).
    let (_, res_b) = open(engine, &mut owner_b, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(io(engine, &mut owner_b, res_b.handle, 9, 0, 10, false), TNL_LOCK_CONFLICT);
    assert_eq!(lock(engine, &mut owner_b, &lk(res_b.handle, 9, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(info(engine, &mut owner_b, 2).map(|f| (f.orphans, f.locks)), Some((0, 1)));
    engine.check().unwrap();
}

/// S6.4 (MS-SMB2 3.3.5.9.12, 3.3.5.22.2): a reconnect during a break gets
/// the break and its target, and the new home gets TNL_EV_BREAK again and
/// can ack it. A reconnect with no break in progress has no break flag.
#[test]
fn reconnect_during_a_break() {
    let region = env("rebrk");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // The open is persistent, because a durable open alone would close in
    // a break (S6.2).
    let mut req = durable(lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL), 9);
    req.flags |= OPEN_PERSIST;
    open(engine, &mut owner_a, &req);
    let (status, res_b) = open(engine, &mut owner_b, &lreq(1, TNL_READ, SHARE_ALL, 2, CACHE_READ));
    assert_eq!(status, TNL_BREAK_PENDING);
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(info(engine, &mut owner_b, 1).unwrap().orphans, 1);
    let mut owner_a2 = who(engine);
    let mut reconnected = ReconnectRes::default();
    assert_eq!(
        engine.reconnect(
            &owner_a2.caller,
            &mut owner_a2.scratch,
            KIND_SMB2,
            &req.client,
            9,
            None,
            &mut reconnected,
            None,
            None
        ),
        TNL_OK
    );
    assert_eq!(
        (reconnected.granted, reconnected.epoch, reconnected.flags, reconnected.break_to),
        (CACHE_ALL, 2, RECONNECT_BREAKING, CACHE_READ_HANDLE)
    );
    assert_eq!(breaks(engine, &owner_a2), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a2, 1, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![res_b.token]);
    assert_eq!(
        open(engine, &mut owner_b, &lreq(1, TNL_READ, SHARE_ALL, 2, CACHE_READ)).1.granted,
        CACHE_READ
    );
    // When a persistent orphan's break is lowered meanwhile, the reconnect
    // resends the target that was sent, and its ack breaks again to the
    // lowered one.
    let mut req = durable(lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL), 10);
    req.flags |= OPEN_PERSIST;
    let mut owner_a3 = who(engine);
    open(engine, &mut owner_a3, &req);
    assert_eq!(open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    engine.reap_owner(&owner_b.caller, owner_a3.caller.proc_, owner_a3.caller.proc_gen, true);
    let mut delete_req = oreq(2, TNL_DELETE, SHARE_ALL);
    delete_req.flags = OPEN_BREAK_HANDLE;
    assert_eq!(open(engine, &mut owner_b, &delete_req).0, TNL_BREAK_PENDING);
    let mut owner_a4 = who(engine);
    assert_eq!(
        engine.reconnect(
            &owner_a4.caller,
            &mut owner_a4.scratch,
            KIND_SMB2,
            &req.client,
            10,
            None,
            &mut reconnected,
            None,
            None
        ),
        TNL_OK
    );
    assert_eq!((reconnected.flags, reconnected.break_to), (RECONNECT_BREAKING, CACHE_READ_HANDLE));
    assert_eq!(breaks(engine, &owner_a4), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a4, 2, 1, CACHE_ALL), TNL_INVALID);
    assert_eq!(ack(engine, &mut owner_a4, 2, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(breaks(engine, &owner_a4), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a4, 2, 1, CACHE_READ), TNL_OK);
    // Without a break the reconnect has no flag.
    let mut owner_a5 = who(engine);
    let mut req = durable(lreq(3, TNL_READ, SHARE_ALL, 5, CACHE_READ_HANDLE), 11);
    req.client = keys(5).0;
    open(engine, &mut owner_a5, &req);
    engine.reap_owner(&owner_b.caller, owner_a5.caller.proc_, owner_a5.caller.proc_gen, true);
    assert_eq!(
        engine.reconnect(
            &owner_a2.caller,
            &mut owner_a2.scratch,
            KIND_SMB2,
            &req.client,
            11,
            None,
            &mut reconnected,
            None,
            None
        ),
        TNL_OK
    );
    assert_eq!(
        (reconnected.granted, reconnected.flags, reconnected.break_to),
        (CACHE_READ_HANDLE, 0, 0)
    );
    engine.check().unwrap();
}

/// S6.3 (MS-SMB2 3.3.6.2): an orphan whose expiry has passed goes before
/// an operation uses it.
#[test]
fn expiry_takes_effect_before_use() {
    let region = env("expiry");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // These become persistent orphans without a grant, each with an
    // exclusive lock.
    let mut handles = Vec::new();
    for ino in 1..4u64 {
        let mut req = durable(oreq(ino, TNL_READ | TNL_WRITE, SHARE_ALL), ino);
        req.client = keys(1).0;
        req.flags |= OPEN_PERSIST;
        req.durable_ms = 50;
        let (_, res_a) = open(engine, &mut owner_a, &req);
        assert_eq!(lock(engine, &mut owner_a, &lk(res_a.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
        handles
            .push(open(engine, &mut owner_b, &oreq(ino, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle);
    }
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(io(engine, &mut owner_b, handles[0], 2, 0, 10, false), TNL_LOCK_CONFLICT);
    advance(engine, 80);
    // The I/O check, a lock and a lock test each see the expiry.
    assert_eq!(io(engine, &mut owner_b, handles[0], 2, 0, 10, false), TNL_OK);
    assert_eq!(lock(engine, &mut owner_b, &lk(handles[1], 2, 0, 10, LK_EXCL)).0, TNL_OK);
    let mut out = LockReq::default();
    assert_eq!(
        engine.lock_test(
            &owner_b.caller,
            &mut owner_b.scratch,
            &lk(handles[2], 2, 0, 10, LK_EXCL),
            &mut out
        ),
        TNL_OK
    );
    for ino in 1..4u64 {
        assert_eq!(info(engine, &mut owner_b, ino).unwrap().orphans, 0);
    }
    engine.check().unwrap();
}

/// S3.5, S5.1: the last closer gets the setter's cookie and path, so the
/// server that closes last can carry out the delete, whichever it is.
#[test]
fn the_last_closer_gets_the_setters_path() {
    let region = env("delpath");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let mut req = oreq(1, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.cookie = 41;
    let (_, res_a) = open(engine, &mut owner_a, &req);
    assert_eq!(
        engine.set_name(
            &owner_a.caller,
            &mut owner_a.scratch,
            res_a.handle,
            Some(b"/mnt/tank/a"),
            None,
            0,
            &mut 0
        ),
        TNL_OK
    );
    let (_, res_b) = open(engine, &mut owner_b, &oreq(1, TNL_READ, SHARE_ALL));
    assert_eq!(set_delete(engine, &mut owner_a, res_a.handle, true).0, TNL_OK);
    assert_eq!(close(engine, &mut owner_a, res_a.handle).1.flags, 0);
    let (status, closed, path) = close_path(engine, &mut owner_b, res_b.handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 41));
    assert_eq!(path, b"/mnt/tank/a");
    engine.check().unwrap();
}

/// S3.5: an open with delete on close hands its own path on at its close.
#[test]
fn a_delete_on_close_hands_its_path_to_the_last_closer() {
    let region = env("docpath");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let mut req = oreq(2, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.flags |= OPEN_DELETE_ON_CLOSE;
    req.cookie = 7;
    let (_, res_a) = open(engine, &mut owner_a, &req);
    assert_eq!(
        engine.set_name(
            &owner_a.caller,
            &mut owner_a.scratch,
            res_a.handle,
            Some(b"/mnt/tank/b"),
            None,
            0,
            &mut 0
        ),
        TNL_OK
    );
    let (_, res_b) = open(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL));
    assert_eq!(close(engine, &mut owner_a, res_a.handle).1.flags, 0);
    let (_, closed, path) = close_path(engine, &mut owner_b, res_b.handle);
    assert_eq!((closed.flags, closed.delete_cookie), (CLOSE_DELETE, 7));
    assert_eq!(path, b"/mnt/tank/b");
    engine.check().unwrap();
}

/// S5.2: clearing delete pending drops the setter's path with it.
#[test]
fn a_cleared_delete_keeps_no_path() {
    let region = env("delclear");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res_a) = open(engine, &mut owner_a, &oreq(3, TNL_READ | TNL_DELETE, SHARE_ALL));
    assert_eq!(
        engine.set_name(
            &owner_a.caller,
            &mut owner_a.scratch,
            res_a.handle,
            Some(b"/mnt/tank/c"),
            None,
            0,
            &mut 0
        ),
        TNL_OK
    );
    let (_, res_b) = open(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL));
    assert_eq!(set_delete(engine, &mut owner_a, res_a.handle, true).0, TNL_OK);
    assert_eq!(set_delete(engine, &mut owner_a, res_a.handle, false).0, TNL_OK);
    engine.check().unwrap();
    assert_eq!(close(engine, &mut owner_a, res_a.handle).1.flags, 0);
    let (_, closed, path) = close_path(engine, &mut owner_b, res_b.handle);
    assert_eq!((closed.flags, path.len()), (0, 0));
    engine.check().unwrap();
}

/// S5.1: a second setter's cookie and path replace the first's. A path
/// longer than one name slot comes back whole.
#[test]
fn a_second_setter_replaces_the_delete_path() {
    let region = env("delpath2");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    let long: Vec<u8> = (0..1000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let mut req = oreq(4, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.cookie = 1;
    let (_, res_a) = open(engine, &mut owner_a, &req);
    req.cookie = 2;
    let (_, res_b) = open(engine, &mut owner_b, &req);
    let (_, res_c) = open(engine, &mut owner_c, &oreq(4, TNL_READ, SHARE_ALL));
    assert_eq!(
        engine.set_name(
            &owner_a.caller,
            &mut owner_a.scratch,
            res_a.handle,
            Some(b"/mnt/tank/first"),
            None,
            0,
            &mut 0
        ),
        TNL_OK
    );
    let path = Some(&long[..]);
    assert_eq!(
        engine.set_name(&owner_b.caller, &mut owner_b.scratch, res_b.handle, path, None, 0, &mut 0),
        TNL_OK
    );
    assert_eq!(set_delete(engine, &mut owner_a, res_a.handle, true).0, TNL_OK);
    assert_eq!(set_delete(engine, &mut owner_b, res_b.handle, true).0, TNL_OK);
    engine.check().unwrap();
    close(engine, &mut owner_a, res_a.handle);
    close(engine, &mut owner_b, res_b.handle);
    let (_, closed, path) = close_path(engine, &mut owner_c, res_c.handle);
    assert_eq!((closed.flags, closed.delete_cookie), (CLOSE_DELETE, 2));
    assert_eq!(path, long);
    engine.check().unwrap();
}

/// S1.5: with no context registered to take it, an owner's end that takes
/// the last open of a delete-pending file ends delete pending, and drops the
/// path with it.
#[test]
fn an_owners_end_drops_the_delete_path() {
    let region = env("delend");
    let engine = &region.engine;
    let (mut owner_a, owner_b) = (who(engine), who(engine));
    let (_, res_a) = open(engine, &mut owner_a, &oreq(6, TNL_READ | TNL_DELETE, SHARE_ALL));
    assert_eq!(
        engine.set_name(
            &owner_a.caller,
            &mut owner_a.scratch,
            res_a.handle,
            Some(b"/mnt/tank/f"),
            None,
            0,
            &mut 0
        ),
        TNL_OK
    );
    assert_eq!(set_delete(engine, &mut owner_a, res_a.handle, true).0, TNL_OK);
    engine.platform.kill(owner_a.caller.proc_);
    engine.sweep(&owner_b.caller);
    assert!(info(engine, &mut { owner_b }, 6).is_none(), "the file's state is still there");
    engine.check().unwrap();
}
