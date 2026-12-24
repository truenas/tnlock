// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check what an NFS server's opens need that SMB2's do not.
//! An OPEN of the same open-owner upgrades an open in place, and
//! OPEN_DOWNGRADE lowers it in place (S3.6, RFC 8881 9.7, 9.9 and 18.18).
//! I/O with a special stateid comes with no open (S3.7, RFC 8881 9.1.2).

mod common;
use common::*;
use tnl_core::abi::*;
use tnl_core::names::Names;
use tnl_core::req::{KindArgs, OpenArgs};

/// The values of OPEN4args share_access and share_deny (RFC 8881 18.16).
const NFS_READ: u32 = 1;
const NFS_WRITE: u32 = 2;
const NFS_BOTH: u32 = 3;
const WANT_READ: u32 = 0x0100;
const WANT_NONE: u32 = 0x0400;
const DENY_NONE: u32 = 0;
const DENY_READ: u32 = 1;
const DENY_WRITE: u32 = 2;
const DENY_BOTH: u32 = 3;

/// An NFS4 OPEN of client `key`.
fn nfs(ino: u64, access: u32, deny: u32, key: u64) -> OpenArgs {
    let req = OpenReq {
        file: fid(ino),
        client: keys(key).0,
        ..OpenReq::nfs4(Nfs4Open { share_access: access, share_deny: deny })
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    args
}

fn upgrade(
    engine: &SimEngine,
    who: &mut Who,
    handle: u64,
    flags: u32,
    access: u32,
    deny: u32,
) -> (i32, OpenRes) {
    let mut res = OpenRes::default();
    let status =
        engine.open_upgrade(&who.caller, &mut who.scratch, handle, flags, access, deny, &mut res);
    (status, res)
}

fn downgrade(engine: &SimEngine, who: &mut Who, handle: u64, access: u32, deny: u32) -> i32 {
    engine.open_downgrade(&who.caller, handle, access, deny)
}

/// DELEGRETURN of client `key`'s delegation.
fn deleg_return(engine: &SimEngine, who: &mut Who, ino: u64, key: u64) -> i32 {
    let client = keys(key).0;
    engine.grant_release(&who.caller, &mut who.scratch, &fid(ino), &client, &client, 0)
}

/// RFC 8881 9.9: an upgrade leaves one open with the union of both OPENs'
/// bits.
#[test]
fn an_upgrade_leaves_one_open_with_both_opens_bits() {
    let region = env("nfs-union");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (status, res) = open(engine, &mut owner_a, &nfs(1, NFS_READ | WANT_NONE, DENY_NONE, 1));
    assert_eq!(status, TNL_OK);
    let (status, upgraded) =
        upgrade(engine, &mut owner_a, res.handle, 0, NFS_WRITE | WANT_NONE, DENY_WRITE);
    assert_eq!(status, TNL_OK);
    assert_eq!(upgraded.handle, res.handle);
    assert_eq!(info(engine, &mut owner_a, 1).unwrap().opens, 1);
    // After the upgrade the open denies writes, and it writes and reads.
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_WRITE, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_READ, TNL_READ)).0, TNL_SHARING_VIOLATION);
    assert_eq!(open(engine, &mut owner_b, &oreq(1, TNL_READ, TNL_WRITE)).0, TNL_SHARING_VIOLATION);
    engine.check().unwrap();
}

/// RFC 8881 9.7: the check of the new OPEN's bits counts the open-owner's
/// own open. A refused upgrade changes nothing.
#[test]
fn an_upgrade_meets_the_opens_own_bits() {
    let region = env("nfs-own");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res) = open(engine, &mut owner_a, &nfs(2, NFS_READ | WANT_NONE, DENY_WRITE, 1));
    let (status, upgraded) =
        upgrade(engine, &mut owner_a, res.handle, 0, NFS_WRITE | WANT_NONE, DENY_NONE);
    assert_eq!(status, TNL_SHARING_VIOLATION);
    assert_eq!(upgraded.handle, 0);
    assert_eq!(open(engine, &mut owner_b, &oreq(2, TNL_WRITE, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    let (status, res_b) = open(engine, &mut owner_b, &oreq(2, TNL_READ, TNL_READ));
    assert_eq!(status, TNL_OK, "the open still writes nothing");
    assert_eq!(close(engine, &mut owner_b, res_b.handle).0, TNL_OK);
    // An OPEN for read conflicts with the open's own deny of read.
    let (_, res) = open(engine, &mut owner_a, &nfs(3, NFS_READ | WANT_NONE, DENY_READ, 1));
    let status = upgrade(engine, &mut owner_a, res.handle, 0, NFS_READ | WANT_NONE, DENY_NONE).0;
    assert_eq!(status, TNL_SHARING_VIOLATION);
    engine.check().unwrap();
}

/// RFC 8881 18.30.3: a size change "is incompatible with a share
/// reservation that specifies OPEN4_SHARE_DENY_WRITE", so an OPEN that
/// truncates counts as a write for share modes (S3.1).
#[test]
fn an_upgrade_that_truncates_is_a_write() {
    let region = env("nfs-trunc");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res) = open(engine, &mut owner_a, &nfs(4, NFS_READ | WANT_NONE, DENY_NONE, 1));
    assert_eq!(open(engine, &mut owner_b, &oreq(4, TNL_READ, TNL_READ)).0, TNL_OK);
    let status =
        upgrade(engine, &mut owner_a, res.handle, OPEN_TRUNCATE, NFS_READ | WANT_NONE, DENY_NONE).0;
    assert_eq!(status, TNL_SHARING_VIOLATION);
    let status =
        upgrade(engine, &mut owner_a, res.handle, OPEN_DURABLE, NFS_READ | WANT_NONE, DENY_NONE).0;
    assert_eq!(status, TNL_INVALID);
    assert_eq!(
        upgrade(engine, &mut owner_a, res.handle, 0, NFS_READ | WANT_NONE, DENY_NONE).0,
        TNL_OK
    );
    engine.check().unwrap();
}

/// RFC 8881 18.18.3: other clients see a downgrade's subset at once. The
/// locks taken through the open stay, since it is the same open.
#[test]
fn a_downgrade_lets_others_in_and_keeps_the_locks() {
    let region = env("nfs-down");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res) = open(engine, &mut owner_a, &nfs(5, NFS_BOTH | WANT_NONE, DENY_WRITE, 1));
    assert_eq!(lock(engine, &mut owner_a, &lk(res.handle, 7, 0, 10, LK_POSIX | LK_EXCL)).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_b, &oreq(5, TNL_WRITE, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    assert_eq!(open(engine, &mut owner_b, &oreq(5, TNL_READ, TNL_READ)).0, TNL_SHARING_VIOLATION);
    assert_eq!(downgrade(engine, &mut owner_a, res.handle, NFS_READ, DENY_NONE), TNL_OK);
    let (status, write_res) = open(engine, &mut owner_b, &oreq(5, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_OK);
    let (status, read_res) = open(engine, &mut owner_b, &oreq(5, TNL_READ, TNL_READ | TNL_DELETE));
    assert_eq!(status, TNL_SHARING_VIOLATION, "owner_b's own writer is in the way, not owner_a's");
    assert_eq!(read_res.handle, 0);
    assert_eq!(info(engine, &mut owner_a, 5).unwrap().locks, 1);
    assert_eq!(close(engine, &mut owner_b, write_res.handle).0, TNL_OK);
    let (status, read_res) = open(engine, &mut owner_b, &oreq(5, TNL_READ, TNL_READ));
    assert_eq!(status, TNL_OK, "a no longer writes");
    assert_eq!(close(engine, &mut owner_b, read_res.handle).0, TNL_OK);
    assert_eq!(close(engine, &mut owner_a, res.handle).0, TNL_OK);
    assert!(info(engine, &mut owner_a, 5).is_none());
    engine.check().unwrap();
}

/// RFC 8881 18.18.3: a downgrade only takes bits away. Only NFS4 opens
/// change (S3.6).
#[test]
fn a_downgrade_takes_only_a_subset() {
    let region = env("nfs-subset");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res) = open(engine, &mut owner_a, &nfs(6, NFS_READ | WANT_NONE, DENY_WRITE, 1));
    let handle = res.handle;
    assert_eq!(downgrade(engine, &mut owner_a, handle, NFS_BOTH, DENY_WRITE), TNL_INVALID);
    assert_eq!(downgrade(engine, &mut owner_a, handle, NFS_READ, DENY_BOTH), TNL_INVALID);
    assert_eq!(downgrade(engine, &mut owner_a, handle, 0, DENY_NONE), TNL_INVALID);
    assert_eq!(downgrade(engine, &mut owner_a, handle, NFS_READ, 4), TNL_INVALID);
    // RFC 8881 18.18.3: the WANT bits are not checked, but other bits are.
    assert_eq!(
        downgrade(engine, &mut owner_a, handle, NFS_READ | 0x10000, DENY_WRITE),
        TNL_INVALID
    );
    assert_eq!(downgrade(engine, &mut owner_a, handle, NFS_READ | WANT_READ, DENY_WRITE), TNL_OK);
    assert_eq!(downgrade(engine, &mut owner_b, handle, NFS_READ, DENY_NONE), TNL_NOT_FOUND);
    let (status, smb_res) = open(engine, &mut owner_a, &oreq(6, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_OK);
    assert_eq!(downgrade(engine, &mut owner_a, smb_res.handle, NFS_READ, DENY_NONE), TNL_INVALID);
    assert_eq!(
        upgrade(engine, &mut owner_a, smb_res.handle, 0, NFS_READ, DENY_NONE).0,
        TNL_INVALID
    );
    // The refusals changed nothing, so the open still denies writes.
    assert_eq!(open(engine, &mut owner_b, &oreq(6, TNL_WRITE, SHARE_ALL)).0, TNL_SHARING_VIOLATION);
    engine.check().unwrap();
}

/// RFC 8881 10.4: a write by another client recalls a read delegation,
/// whether a new OPEN or an upgrade asks for it. The upgrade waits, and
/// adds nothing until it goes through.
#[test]
fn an_upgrade_recalls_another_clients_delegation() {
    let region = env("nfs-recall");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    let (_, deleg_res) = open(engine, &mut owner_b, &nfs(7, NFS_READ | WANT_READ, DENY_NONE, 2));
    assert_eq!(deleg_res.granted, CACHE_READ);
    let (_, res) = open(engine, &mut owner_a, &nfs(7, NFS_READ | WANT_NONE, DENY_NONE, 1));
    let (status, upgraded) =
        upgrade(engine, &mut owner_a, res.handle, 0, NFS_WRITE | WANT_NONE, DENY_NONE);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(upgraded.token, 0);
    assert_eq!(breaks(engine, &owner_b).len(), 1);
    let (status, res_c) = open(engine, &mut owner_c, &oreq(7, TNL_READ, TNL_READ));
    assert_eq!(status, TNL_OK, "the waiting upgrade added no write");
    assert_eq!(close(engine, &mut owner_c, res_c.handle).0, TNL_OK);
    assert_eq!(deleg_return(engine, &mut owner_b, 7, 2), TNL_OK);
    assert_eq!(retries(engine, &owner_a), vec![upgraded.token]);
    assert_eq!(
        upgrade(engine, &mut owner_a, res.handle, 0, NFS_WRITE | WANT_NONE, DENY_NONE).0,
        TNL_OK
    );
    assert_eq!(open(engine, &mut owner_c, &oreq(7, TNL_READ, TNL_READ)).0, TNL_SHARING_VIOLATION);
    engine.check().unwrap();
}

/// S4.4: an upgrade grants as a second OPEN of the client would. Its own
/// read delegation becomes a write one, with no recall.
#[test]
fn an_upgrade_promotes_the_clients_own_delegation() {
    let region = env("nfs-promote");
    let engine = &region.engine;
    let mut owner = who(engine);
    let (_, res) = open(engine, &mut owner, &nfs(8, NFS_READ | WANT_READ, DENY_NONE, 1));
    assert_eq!(res.granted, CACHE_READ);
    let (status, upgraded) = upgrade(engine, &mut owner, res.handle, 0, NFS_BOTH, DENY_NONE);
    assert_eq!(status, TNL_OK);
    assert_eq!(upgraded.granted, CACHE_READ_WRITE);
    assert_eq!(upgraded.epoch, res.epoch.wrapping_add(1));
    assert!(breaks(engine, &owner).is_empty());
    engine.check().unwrap();
}

/// S3.6: a downgrade wakes the file's waiters, as a close does.
#[test]
fn a_downgrade_wakes_the_files_waiters() {
    let region = env("nfs-wake");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res) = open(engine, &mut owner_a, &nfs(9, NFS_BOTH, DENY_WRITE, 1));
    assert_eq!(res.granted, CACHE_READ_WRITE);
    // The write delegation covers the deny, so the SMB writer waits.
    let (status, write_res) = open(engine, &mut owner_b, &oreq(9, TNL_WRITE, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(downgrade(engine, &mut owner_a, res.handle, NFS_READ, DENY_NONE), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![write_res.token]);
    engine.check().unwrap();
}

/// MS-FSA 2.1.1.4 allows no new open through a name marked deleted, and an
/// upgrade is an OPEN (S5.3). A downgrade adds nothing, so it goes
/// through. The NFS open holds back no delete (S3.5, RFC 8881 18.25.4), so
/// the SMB close hands it over, and the file stays deleting until the
/// finish.
#[test]
fn an_upgrade_of_a_delete_pending_file_is_refused() {
    let region = env("nfs-pending");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res) = open(engine, &mut owner_a, &nfs(10, NFS_BOTH | WANT_NONE, DENY_NONE, 1));
    let mut req = oreq(10, TNL_DELETE, SHARE_ALL);
    req.flags = OPEN_DELETE_ON_CLOSE;
    req.cookie = 5;
    let (status, delete_res) = open(engine, &mut owner_b, &req);
    assert_eq!(status, TNL_OK);
    let (status, closed) = close(engine, &mut owner_b, delete_res.handle);
    assert_eq!((status, closed.flags), (TNL_OK, CLOSE_DELETE));
    let status = upgrade(engine, &mut owner_a, res.handle, 0, NFS_READ | WANT_NONE, DENY_READ).0;
    assert_eq!(status, TNL_DELETE_PENDING);
    assert_eq!(downgrade(engine, &mut owner_a, res.handle, NFS_READ, DENY_NONE), TNL_OK);
    let (status, closed) = close(engine, &mut owner_a, res.handle);
    assert_eq!((status, closed.flags), (TNL_OK, 0));
    assert_eq!(finish(engine, &mut owner_b, 10, 5), TNL_OK);
    engine.check().unwrap();
}

/// Makes an I/O open (S3.7) of `access` over `len` bytes from `off` for
/// NFS4 client `key`. A `key` of 0 names no client.
fn io_open(
    engine: &SimEngine,
    who: &mut Who,
    ino: u64,
    access: u32,
    off: u64,
    len: u64,
    key: u64,
) -> (i32, u64) {
    let req = OpenReq {
        file: fid(ino),
        flags: OPEN_IO,
        client: if key == 0 { Key::default() } else { keys(key).0 },
        ..OpenReq::local(LocalOpen { access, off, len, ..LocalOpen::default() })
    };
    let mut args = KindArgs::default();
    assert_eq!(tnl_core::req::kind_args(&req, &mut args), TNL_OK);
    let mut res = OpenRes::default();
    let status = engine.open_req(
        &who.caller,
        &mut who.scratch,
        &req,
        &args,
        &tnl_core::opens::Kept::default(),
        &Names::NONE,
        &mut res,
    );
    (status, res.handle)
}

/// The state of NFS4 client `key`'s delegation on file `ino`, if it has one.
fn deleg(engine: &SimEngine, ino: u64, key: u64) -> Option<u32> {
    let id = fid(ino);
    let (bucket, stripe) = engine.file_place(&id);
    let file = engine.find_file(0, bucket, &id);
    let client = keys(key).0;
    match if file == 0 { 0 } else { engine.find_grant(0, stripe, file, &client, &client, true) } {
        0 => None,
        grant => Some(engine.grant(grant).state.load(std::sync::atomic::Ordering::Relaxed)),
    }
}

/// RFC 8881 9.1.2: a deny mode or a Windows lock that the I/O meets refuses
/// it. POSIX locks are advisory to NFS I/O (S7.8).
#[test]
fn an_io_open_meets_deny_modes_and_windows_locks() {
    let region = env("nfs-io-refuse");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res_b) = open(engine, &mut owner_b, &oreq(20, TNL_READ, TNL_READ));
    assert_eq!(io_open(engine, &mut owner_a, 20, TNL_WRITE, 0, 10, 0).0, TNL_SHARING_VIOLATION);
    let (status, handle) = io_open(engine, &mut owner_a, 20, TNL_READ, 0, 10, 0);
    assert_eq!(status, TNL_OK);
    assert_eq!(close(engine, &mut owner_a, handle).0, TNL_OK);
    assert_eq!(close(engine, &mut owner_b, res_b.handle).0, TNL_OK);
    let (_, res_b) = open(engine, &mut owner_b, &oreq(20, TNL_READ | TNL_WRITE, SHARE_ALL));
    assert_eq!(lock(engine, &mut owner_b, &lk(res_b.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_b, &lk(res_b.handle, 1, 20, 10, 0)).0, TNL_OK);
    assert_eq!(
        lock(engine, &mut owner_b, &lk(res_b.handle, 1, 100, 10, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(io_open(engine, &mut owner_a, 20, TNL_READ, 5, 10, 0).0, TNL_LOCK_CONFLICT);
    assert_eq!(io_open(engine, &mut owner_a, 20, TNL_WRITE, 29, 1, 0).0, TNL_LOCK_CONFLICT);
    for (access, off) in [(TNL_READ, 10), (TNL_READ, 20), (TNL_WRITE, 100)] {
        let (status, handle) = io_open(engine, &mut owner_a, 20, access, off, 10, 0);
        assert_eq!(status, TNL_OK, "{} at {}", access, off);
        assert_eq!(close(engine, &mut owner_a, handle).0, TNL_OK);
    }
    assert_eq!(
        info(engine, &mut owner_a, 20).unwrap().opens,
        1,
        "a refused I/O open is not recorded"
    );
    engine.check().unwrap();
}

/// RFC 8881 9.1.2: no conflicting Windows lock is granted while the I/O
/// runs. The lock waits, with its conflict zeroed, until the open closes.
/// Lock tests and I/O checks do not see the hold.
#[test]
fn a_windows_lock_waits_for_an_io_open() {
    let region = env("nfs-io-hold");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res_b) = open(engine, &mut owner_b, &oreq(21, TNL_READ | TNL_WRITE, SHARE_ALL));
    let handle = res_b.handle;
    let (status, write_handle) = io_open(engine, &mut owner_a, 21, TNL_WRITE, 0, 100, 0);
    assert_eq!(status, TNL_OK);
    let (status, token, conflict) = lock(engine, &mut owner_b, &lk(handle, 1, 50, 10, 0));
    assert_eq!(status, TNL_BREAK_PENDING, "a shared lock meets a write");
    assert_ne!(token, 0);
    assert_eq!(conflict.kind, 0);
    assert_eq!(
        lock(engine, &mut owner_b, &lk(handle, 1, 100, 10, LK_EXCL)).0,
        TNL_OK,
        "past its bytes"
    );
    assert_eq!(
        lock(engine, &mut owner_b, &lk(handle, 2, 0, 10, LK_POSIX | LK_EXCL)).0,
        TNL_OK,
        "POSIX"
    );
    let mut out = LockReq::default();
    assert_eq!(
        engine.lock_test(
            &owner_b.caller,
            &mut owner_b.scratch,
            &lk(handle, 1, 50, 10, LK_EXCL),
            &mut out
        ),
        TNL_OK
    );
    assert_eq!(io(engine, &mut owner_b, handle, 1, 50, 10, true), TNL_OK);
    assert_eq!(close(engine, &mut owner_a, write_handle).0, TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![token]);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle, 1, 50, 10, 0)).0, TNL_OK);
    // A read holds its bytes against exclusive locks only.
    let (_, read_handle) = io_open(engine, &mut owner_a, 21, TNL_READ, 300, 10, 0);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle, 1, 300, 5, 0)).0, TNL_OK);
    assert_eq!(
        lock(engine, &mut owner_b, &lk(handle, 1, 305, 5, LK_EXCL | LK_WAIT)).0,
        TNL_BREAK_PENDING
    );
    assert_eq!(close(engine, &mut owner_a, read_handle).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle, 1, 305, 5, LK_EXCL)).0, TNL_OK);
    engine.check().unwrap();
}

/// RFC 8881 18.22.4, 18.32.4, 10.4.1: the I/O recalls the delegations of
/// other clients that it conflicts with, but not its own client's.
#[test]
fn an_io_open_recalls_other_clients_delegations_only() {
    let region = env("nfs-io-recall");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, res) = open(engine, &mut owner_a, &nfs(22, NFS_BOTH, DENY_NONE, 1));
    assert_eq!(res.granted, CACHE_READ_WRITE);
    let (status, write_handle) = io_open(engine, &mut owner_a, 22, TNL_WRITE, 0, 10, 1);
    assert_eq!(status, TNL_OK, "the client's own write");
    assert!(breaks(engine, &owner_a).is_empty());
    assert_eq!(close(engine, &mut owner_a, write_handle).0, TNL_OK);
    assert_eq!(io_open(engine, &mut owner_b, 22, TNL_READ, 0, 10, 2).0, TNL_BREAK_PENDING);
    assert_eq!(
        breaks(engine, &owner_a).len(),
        1,
        "another client's read recalls a write delegation"
    );
    // A read delegation stays for another client's read but goes for a write.
    let (_, res) = open(engine, &mut owner_a, &nfs(23, NFS_READ | WANT_READ, DENY_NONE, 1));
    assert_eq!(res.granted, CACHE_READ);
    let (status, read_handle) = io_open(engine, &mut owner_b, 23, TNL_READ, 0, 10, 2);
    assert_eq!(status, TNL_OK);
    assert_eq!(close(engine, &mut owner_b, read_handle).0, TNL_OK);
    assert_eq!(deleg(engine, 23, 1), Some(CACHE_READ));
    assert_eq!(io_open(engine, &mut owner_b, 23, TNL_WRITE, 0, 10, 0).0, TNL_BREAK_PENDING);
    engine.check().unwrap();
}

/// A LOCAL open of `access` on `file` for NFS4 client `key`. A `key` of 0
/// names no client.
fn local(engine: &SimEngine, who: &mut Who, ino: u64, access: u32, key: u64) -> (i32, OpenRes) {
    let req = OpenReq {
        file: fid(ino),
        client: if key == 0 { Key::default() } else { keys(key).0 },
        ..OpenReq::local(LocalOpen { access, ..LocalOpen::default() })
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    open(engine, who, &args)
}

/// Gives clients 1 and 2 a read delegation of file `ino` each.
fn delegate_to_both(engine: &SimEngine, server: &mut Who, ino: u64) {
    for key in [1, 2] {
        let (_, res) = open(engine, server, &nfs(ino, NFS_READ | WANT_READ, DENY_NONE, key));
        assert_eq!(res.granted, CACHE_READ, "client {}", key);
    }
}

/// The clients whose delegation a break event of `who` recalls.
fn recalled(engine: &SimEngine, who: &Who) -> Vec<Key> {
    events(engine, who).iter().filter(|e| e.type_ == EV_BREAK).map(|e| e.client).collect()
}

/// S3.0 (RFC 8881 18.30.4): a LOCAL open for a REMOVE or a RENAME recalls
/// every delegation but that of the client it names. So does a change of
/// attributes through one. One that names no client recalls them all.
#[test]
fn a_local_open_spares_the_delegation_of_the_client_it_names() {
    let region = env("nfs-local-own");
    let engine = &region.engine;
    let mut server = who(engine);
    let (first, second) = (keys(1).0, keys(2).0);
    delegate_to_both(engine, &mut server, 30);
    assert_eq!(local(engine, &mut server, 30, TNL_DELETE, 1).0, TNL_BREAK_PENDING);
    assert_eq!(recalled(engine, &server), vec![second]);
    assert_eq!(deleg_return(engine, &mut server, 30, 2), TNL_OK);
    assert_eq!(local(engine, &mut server, 30, TNL_DELETE, 1).0, TNL_OK);
    assert_eq!(deleg(engine, 30, 1), Some(CACHE_READ));
    // While the name goes, no other client gets a delegation (S4.11).
    assert_eq!(deleg_return(engine, &mut server, 30, 1), TNL_OK);
    let deleg_open = |key| nfs(30, NFS_READ | WANT_READ, DENY_NONE, key);
    assert_eq!(open(engine, &mut server, &deleg_open(2)).1.granted, 0);
    assert_eq!(open(engine, &mut server, &deleg_open(1)).1.granted, CACHE_READ);

    for (ino, what) in [(31, BREAK_ATTR), (32, BREAK_SECURITY)] {
        delegate_to_both(engine, &mut server, ino);
        let handle = local(engine, &mut server, ino, 0, 1).1.handle;
        assert_eq!(brk(engine, &mut server, handle, what).0, TNL_BREAK_PENDING);
        assert_eq!(recalled(engine, &server), vec![second], "a change of {}", what);
        assert_eq!(deleg(engine, ino, 1), Some(CACHE_READ));
    }

    delegate_to_both(engine, &mut server, 36);
    let handle = local(engine, &mut server, 36, 0, 1).1.handle;
    assert_eq!(lock(engine, &mut server, &lk(handle, 1, 0, 8, LK_EXCL)).0, TNL_BREAK_PENDING);
    assert_eq!(recalled(engine, &server), vec![second], "a lock");

    delegate_to_both(engine, &mut server, 33);
    assert_eq!(local(engine, &mut server, 33, TNL_DELETE, 0).0, TNL_BREAK_PENDING);
    let mut both = recalled(engine, &server);
    both.sort_by_key(|key| *key != first);
    assert_eq!(both, vec![first, second]);
    engine.check().unwrap();
}

/// S4.1: a LOCAL open is no open of the delegation it spares. So a recall
/// still goes to the context that holds the delegation, and a client
/// without one gets none.
#[test]
fn a_local_open_never_takes_over_the_delegation_it_spares() {
    let region = env("nfs-local-home");
    let engine = &region.engine;
    let mut server = who(engine);
    let mut remover = another_ctx(engine, &server);
    let (_, res) = open(engine, &mut server, &nfs(34, NFS_READ | WANT_READ, DENY_NONE, 1));
    assert_eq!(res.granted, CACHE_READ);
    assert_eq!(close(engine, &mut server, res.handle).0, TNL_OK);
    let (status, opened) = local(engine, &mut remover, 34, 0, 1);
    assert_eq!((status, opened.granted), (TNL_OK, 0));
    assert_eq!(local(engine, &mut remover, 34, TNL_DELETE, 0).0, TNL_BREAK_PENDING);
    assert_eq!(recalled(engine, &remover), vec![]);
    assert_eq!(recalled(engine, &server), vec![keys(1).0]);

    assert_eq!(local(engine, &mut remover, 35, 0, 1).0, TNL_OK);
    assert_eq!(info(engine, &mut remover, 35).expect("counts").grants, 0);
    engine.check().unwrap();
}

/// S4.7: a write through an I/O open breaks read caching as a data change
/// does, and a read takes only write caching.
#[test]
fn an_io_write_breaks_read_caching() {
    let region = env("nfs-io-data");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(
        open(engine, &mut owner_b, &lreq(24, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        CACHE_READ
    );
    let (status, read_handle) = io_open(engine, &mut owner_a, 24, TNL_READ, 0, 10, 0);
    assert_eq!(status, TNL_OK);
    assert!(breaks(engine, &owner_b).is_empty(), "a read leaves read caching");
    assert_eq!(close(engine, &mut owner_a, read_handle).0, TNL_OK);
    let (status, write_handle) = io_open(engine, &mut owner_a, 24, TNL_WRITE, 0, 10, 0);
    assert_eq!(status, TNL_OK, "a break of read caching needs no ack");
    assert_eq!(
        breaks(engine, &owner_b).iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(),
        [(CACHE_READ, 0)]
    );
    assert_eq!(close(engine, &mut owner_a, write_handle).0, TNL_OK);
    engine.check().unwrap();
}

/// S5.3: a delete-pending file still takes I/O, though it takes no new open.
#[test]
fn an_io_open_goes_through_on_a_delete_pending_file() {
    let region = env("nfs-io-pending");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (_, keep) = open(engine, &mut owner_b, &oreq(25, TNL_READ, SHARE_ALL));
    let mut req = oreq(25, TNL_DELETE, SHARE_ALL);
    req.flags = OPEN_DELETE_ON_CLOSE;
    let (_, delete_res) = open(engine, &mut owner_b, &req);
    assert_eq!(close(engine, &mut owner_b, delete_res.handle).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_a, &oreq(25, TNL_READ, SHARE_ALL)).0, TNL_DELETE_PENDING);
    let (status, write_handle) = io_open(engine, &mut owner_a, 25, TNL_WRITE, 0, 10, 0);
    assert_eq!(status, TNL_OK);
    assert_eq!(close(engine, &mut owner_a, write_handle).0, TNL_OK);
    let (status, closed) = close(engine, &mut owner_b, keep.handle);
    assert_eq!((status, closed.flags), (TNL_OK, CLOSE_DELETE));
    engine.check().unwrap();
}

/// S4.11: an I/O open that writes holds until it closes, so a lease that
/// comes while the write runs gets no read caching (MS-SMB2 3.3.1.4).
#[test]
fn an_io_write_holds_read_caching_until_it_closes() {
    let region = env("nfs-io-write-hold");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (status, write_handle) = io_open(engine, &mut owner_a, 26, TNL_WRITE, 0, 10, 0);
    assert_eq!(status, TNL_OK);
    assert_eq!(
        open(engine, &mut owner_b, &lreq(26, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted,
        0
    );
    assert_eq!(close(engine, &mut owner_a, write_handle).0, TNL_OK);
    assert_eq!(
        open(engine, &mut owner_b, &lreq(26, TNL_READ, SHARE_ALL, 8, CACHE_READ)).1.granted,
        CACHE_READ
    );
    // A read holds nothing, so read caching goes on beside it.
    let (_, read_handle) = io_open(engine, &mut owner_a, 26, TNL_READ, 0, 10, 0);
    assert_eq!(
        open(engine, &mut owner_b, &lreq(26, TNL_READ, SHARE_ALL, 9, CACHE_READ)).1.granted,
        CACHE_READ
    );
    assert_eq!(close(engine, &mut owner_a, read_handle).0, TNL_OK);
    engine.check().unwrap();
}
