// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check POSIX opens (S3.0, S3.5). POSIX-FSA 2.1.4.2 removes a
//! delete-pending name once no Windows open of it remains. POSIX opens hold
//! no delete back and stay open on the unlinked file. An SMB2 open with
//! OPEN_POSIX is a POSIX open, and so is every NFS4 and LOCAL open (RFC
//! 8881 18.25.4).

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::req::OpenArgs;

fn posix(ino: u64, access: u32, share: u32) -> OpenArgs {
    let mut req = oreq(ino, access, share);
    req.flags |= OPEN_POSIX;
    req
}

/// A Windows open that deletes at its close, with `cookie`.
fn doc(ino: u64, cookie: u64) -> OpenArgs {
    let mut req = oreq(ino, TNL_DELETE, SHARE_ALL);
    req.flags |= OPEN_DELETE_ON_CLOSE;
    req.cookie = cookie;
    req
}

fn args(req: &OpenReq) -> (i32, OpenArgs) {
    let mut converted = OpenArgs::default();
    let status = tnl_core::req::open_args(req, &mut converted);
    (status, converted)
}

/// An NFS4 OPEN of read and write, sharing all, with no delegation.
fn nfs(ino: u64) -> OpenArgs {
    let nfs_open = Nfs4Open { share_access: 3 | 0x0400, share_deny: 0 };
    let req = OpenReq { file: fid(ino), client: keys(9).0, ..OpenReq::nfs4(nfs_open) };
    args(&req).1
}

/// A LOCAL open of read and write, as an object store's GET or a local program has.
fn local(ino: u64) -> OpenArgs {
    let local_open = LocalOpen { access: TNL_READ | TNL_WRITE, ..LocalOpen::default() };
    args(&OpenReq { file: fid(ino), ..OpenReq::local(local_open) }).1
}

/// A LOCAL open of `id` that may delete, as an object store's DELETE or an NFS4 REMOVE
/// has (S3.0).
fn local_delete(id: FileId) -> OpenArgs {
    let local_open = LocalOpen { access: TNL_READ | TNL_DELETE, ..LocalOpen::default() };
    args(&OpenReq { file: id, ..OpenReq::local(local_open) }).1
}

/// The findings of a whole pass of tnlockd's scrub, run as `scrubber`.
fn whole_pass(engine: &SimEngine, scrubber: &Who) -> Vec<tnl_core::findings::Finding> {
    let mut driver = tnl_core::scrub::Scrubber::new(engine.region.fixed);
    scrub_pass(engine, &scrubber.caller, &mut driver, std::time::Duration::from_secs(10))
}

fn delete_pending(engine: &SimEngine, caller: &mut Who, ino: u64) -> bool {
    info(engine, caller, ino).expect("the file").flags & FILE_DELETE_PENDING != 0
}

fn stream_pending(engine: &SimEngine, caller: &mut Who, ino: u64, stream: u64) -> bool {
    let mut file_info = FileInfo::default();
    let id = FileId { stream, ..fid(ino) };
    let status = engine.file_info(&caller.caller, &mut caller.scratch, &id, &mut file_info);
    assert_eq!(status, TNL_OK, "the stream");
    file_info.flags & FILE_DELETE_PENDING != 0
}

/// The last Windows close hands over the delete while a POSIX open stays.
/// The file is deleting until the finish, and then it lives on for the
/// POSIX open without a pending delete.
#[test]
fn a_posix_open_holds_back_no_delete() {
    let region = env("posix-delete");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let posix_handle = open(engine, &mut holder, &posix(1, TNL_READ, SHARE_ALL)).1.handle;
    let windows_handle = open(engine, &mut deleter, &doc(1, 7)).1.handle;
    let (status, closed) = close(engine, &mut deleter, windows_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 7));
    assert_eq!(open(engine, &mut deleter, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_DELETE_PENDING);
    assert_eq!(finish(engine, &mut deleter, 1, 7), TNL_OK);
    assert!(!delete_pending(engine, &mut holder, 1));
    let (status, closed) = close(engine, &mut holder, posix_handle);
    assert_eq!((status, closed.flags), (TNL_OK, 0));
    assert!(info(engine, &mut holder, 1).is_none());
    engine.check().unwrap();
}

/// NFS4 and LOCAL opens hold a file, not a name (RFC 8881 18.25.4), so they
/// hold no delete back either.
#[test]
fn nfs_and_local_opens_hold_back_no_delete() {
    let region = env("posix-kinds");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    for (ino, req) in [(2, nfs(2)), (3, local(3))] {
        let handle = open(engine, &mut holder, &req).1.handle;
        let windows_handle = open(engine, &mut deleter, &doc(ino, 8)).1.handle;
        assert_eq!(
            close(engine, &mut deleter, windows_handle).1.flags,
            CLOSE_DELETE,
            "file {}",
            ino
        );
        assert_eq!(finish(engine, &mut deleter, ino, 8), TNL_OK);
        assert_eq!(close(engine, &mut holder, handle).1.flags, 0);
    }
    engine.check().unwrap();
}

/// S5.1, S5.2: POSIX-FSA 2.1.4.2 removes the name at the last Windows
/// close, so a POSIX or LOCAL open with DELETE that then sets or clears
/// delete pending changes nothing. The file stays deleting, and the
/// closer's finish ends the delete.
#[test]
fn a_set_delete_after_the_hand_over_changes_nothing() {
    let region = env("posix-set-delete");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let local_open = LocalOpen { access: TNL_READ | TNL_DELETE, ..LocalOpen::default() };
    let local_req = args(&OpenReq { file: fid(9), ..OpenReq::local(local_open) }).1;
    for (ino, req) in [(8, posix(8, TNL_READ | TNL_DELETE, SHARE_ALL)), (9, local_req)] {
        let handle = open(engine, &mut holder, &req).1.handle;
        let windows_handle = open(engine, &mut deleter, &doc(ino, 13)).1.handle;
        assert_eq!(close(engine, &mut deleter, windows_handle).1.flags, CLOSE_DELETE);
        for on in [false, true] {
            assert_eq!(set_delete(engine, &mut holder, handle, on).0, TNL_OK, "file {}", ino);
            assert!(delete_pending(engine, &mut holder, ino), "file {}", ino);
            engine.check().unwrap();
        }
        assert_eq!(finish(engine, &mut deleter, ino, 13), TNL_OK, "file {}", ino);
        assert!(!delete_pending(engine, &mut holder, ino));
        assert_eq!(close(engine, &mut holder, handle).1.flags, 0);
    }
    engine.check().unwrap();
}

/// S5.1, S5.2: a POSIX open of a stream that sets or clears delete pending
/// after the file's delete was handed over changes nothing either, since
/// POSIX-FSA 2.1.4.2 removed the file's name at that close. The closer's
/// finish still ends the delete.
#[test]
fn a_set_delete_on_a_stream_after_the_hand_over_changes_nothing() {
    let region = env("posix-stream-set-delete");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let mut req = posix(14, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.file.stream = 7;
    let stream_handle = open(engine, &mut holder, &req).1.handle;
    let windows_handle = open(engine, &mut deleter, &doc(14, 15)).1.handle;
    assert_eq!(close(engine, &mut deleter, windows_handle).1.flags, CLOSE_DELETE);
    for on in [false, true] {
        assert_eq!(set_delete(engine, &mut holder, stream_handle, on).0, TNL_OK);
        assert!(!stream_pending(engine, &mut holder, 14, 7), "the stream is pending, on {}", on);
        assert!(delete_pending(engine, &mut holder, 14), "on {}", on);
        engine.check().unwrap();
    }
    assert_eq!(finish(engine, &mut deleter, 14, 15), TNL_OK);
    assert!(!delete_pending(engine, &mut holder, 14));
    assert_eq!(close(engine, &mut holder, stream_handle).1.flags, 0);
    engine.check().unwrap();
}

/// A Windows open still holds the delete back, whatever POSIX opens there
/// are (MS-FSA 2.1.5.5 phase 3).
#[test]
fn a_windows_open_still_holds_the_delete_back() {
    let region = env("posix-windows");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let posix_handle = open(engine, &mut holder, &posix(4, TNL_READ, SHARE_ALL)).1.handle;
    let delete_handle = open(engine, &mut deleter, &doc(4, 9)).1.handle;
    let windows_handle = open(engine, &mut deleter, &oreq(4, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(close(engine, &mut deleter, delete_handle).1.flags, 0);
    assert!(delete_pending(engine, &mut holder, 4));
    assert_eq!(close(engine, &mut deleter, windows_handle).1.flags, CLOSE_DELETE);
    assert_eq!(finish(engine, &mut deleter, 4, 9), TNL_OK);
    assert_eq!(close(engine, &mut holder, posix_handle).0, TNL_OK);
    engine.check().unwrap();
}

/// Among POSIX opens alone, a delete goes at its setter's close, as a POSIX
/// unlink does.
#[test]
fn a_posix_delete_goes_at_its_own_close() {
    let region = env("posix-unlink");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let posix_handle = open(engine, &mut holder, &posix(5, TNL_READ, SHARE_ALL)).1.handle;
    let mut req = posix(5, TNL_DELETE, SHARE_ALL);
    (req.flags, req.cookie) = (req.flags | OPEN_DELETE_ON_CLOSE, 10);
    let delete_handle = open(engine, &mut deleter, &req).1.handle;
    assert_eq!(close(engine, &mut deleter, delete_handle).1.flags, CLOSE_DELETE);
    assert_eq!(finish(engine, &mut deleter, 5, 10), TNL_OK);
    assert_eq!(close(engine, &mut holder, posix_handle).0, TNL_OK);
    engine.check().unwrap();
}

/// The hand-over drops only the grants no open holds. A POSIX open keeps
/// its lease on the unlinked file.
#[test]
fn a_posix_open_keeps_its_lease_on_the_deleted_file() {
    let region = env("posix-lease");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let mut req = lreq(6, TNL_READ, SHARE_ALL, 11, CACHE_READ);
    req.flags |= OPEN_POSIX;
    let opened = open(engine, &mut holder, &req).1;
    assert_eq!(opened.granted, CACHE_READ);
    let windows_handle = open(engine, &mut deleter, &doc(6, 12)).1.handle;
    assert_eq!(close(engine, &mut deleter, windows_handle).1.flags, CLOSE_DELETE);
    assert_eq!(finish(engine, &mut deleter, 6, 12), TNL_OK);
    assert!(grant(engine, 6, 11).is_some(), "the POSIX open's lease went");
    assert_eq!(close(engine, &mut holder, opened.handle).0, TNL_OK);
    engine.check().unwrap();
}

/// A POSIX open with delete on close that closes after the hand-over
/// leaves the handed-over delete to its closer.
#[test]
fn a_posix_delete_on_close_after_the_hand_over_leaves_the_closers_delete() {
    let region = env("posix-doc-after");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let mut req = posix(6, TNL_DELETE, SHARE_ALL);
    (req.flags, req.cookie) = (req.flags | OPEN_DELETE_ON_CLOSE, 11);
    let posix_handle = open(engine, &mut holder, &req).1.handle;
    let windows_handle = open(engine, &mut deleter, &doc(6, 12)).1.handle;
    let (status, closed) = close(engine, &mut deleter, windows_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 12));
    assert_eq!(close(engine, &mut holder, posix_handle).0, TNL_OK);
    assert_eq!(finish(engine, &mut deleter, 6, 12), TNL_OK, "the closer's finish");
    engine.check().unwrap();
}

/// S3.5: a POSIX open of a stream with delete on close that closes after
/// the hand-over of its file's delete takes no delete of its own. POSIX-FSA
/// 2.1.4.2 removed the file's name at that hand-over, and the stream's name
/// went with it.
#[test]
fn a_delete_on_close_of_a_stream_after_the_hand_over_takes_no_delete() {
    let region = env("posix-stream-doc");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let mut req = posix(19, TNL_READ | TNL_DELETE, SHARE_ALL);
    (req.file.stream, req.flags, req.cookie) = (7, req.flags | OPEN_DELETE_ON_CLOSE, 20);
    let stream_handle = open(engine, &mut holder, &req).1.handle;
    let windows_handle = open(engine, &mut deleter, &doc(19, 21)).1.handle;
    let handed = close(engine, &mut deleter, windows_handle).1;
    assert_eq!((handed.flags, handed.delete_cookie), (CLOSE_DELETE, 21));
    let closed = close(engine, &mut holder, stream_handle).1;
    assert_eq!((closed.flags, closed.delete_cookie), (0, 0), "the stream's close took a delete");
    // Nothing holds the stream now, so its state went with that close.
    let mut stream_info = FileInfo::default();
    let stream_id = FileId { stream: 7, ..fid(19) };
    let status =
        engine.file_info(&holder.caller, &mut holder.scratch, &stream_id, &mut stream_info);
    assert_eq!(status, TNL_NOT_FOUND, "the stream kept state past its last close");
    assert_eq!(finish(engine, &mut deleter, 19, 21), TNL_OK, "the closer's finish");
    assert!(info(engine, &mut holder, 19).is_none(), "the file's delete did not end");
    let mut again = posix(19, TNL_READ, SHARE_ALL);
    again.file.stream = 7;
    let (status, reopened) = open(engine, &mut holder, &again);
    assert_eq!(status, TNL_OK, "the stream takes no new open");
    assert_eq!(close(engine, &mut holder, reopened.handle).0, TNL_OK);
    engine.check().unwrap();
}

/// The orphan of a POSIX open with delete on close that is purged after the
/// hand-over leaves the handed-over delete to its closer too (S6.3).
#[test]
fn a_posix_orphans_delete_on_close_leaves_the_closers_delete() {
    let region = env("posix-orphan-doc");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let mut req = posix(15, TNL_DELETE, SHARE_ALL);
    req.flags |= OPEN_DELETE_ON_CLOSE | OPEN_DURABLE | OPEN_PERSIST;
    req.cookie = 16;
    assert_eq!(open(engine, &mut holder, &req).0, TNL_OK);
    // The Windows open comes before the orphan, which would make it
    // unavailable (S3.4 step 3).
    let windows_handle = open(engine, &mut deleter, &doc(15, 17)).1.handle;
    engine.reap_owner(&deleter.caller, holder.caller.proc_, holder.caller.proc_gen, true);
    let (status, closed) = close(engine, &mut deleter, windows_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 17));
    let status =
        engine.purge_orphan(&deleter.caller, &mut deleter.scratch, KIND_SMB2, &Key::default(), 16);
    assert_eq!(status, TNL_OK);
    assert_eq!(finish(engine, &mut deleter, 15, 17), TNL_OK, "the closer's finish");
    engine.check().unwrap();
}

/// S5.1: a POSIX open's tnl_set_delete() breaks the handle caching of the
/// file's last Windows open, an orphan, and so purges it (S6.3). That purge
/// hands the file's delete to the registered context, and the set leaves it
/// there.
#[test]
fn a_set_delete_whose_breaks_hand_the_delete_over_leaves_it() {
    let region = env("posix-set-purge");
    let engine = &region.engine;
    let (mut owner, mut holder, mut taker) = (who(engine), who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    let req = durable(lreq(16, TNL_READ | TNL_DELETE, SHARE_ALL, 18, CACHE_READ_HANDLE), 18);
    let windows_handle = open(engine, &mut owner, &req).1.handle;
    let posix_handle = open(engine, &mut holder, &posix(16, TNL_DELETE, SHARE_ALL)).1.handle;
    assert_eq!(set_delete(engine, &mut owner, windows_handle, true).0, TNL_OK);
    engine.reap_owner(&taker.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    assert_eq!(set_delete(engine, &mut holder, posix_handle, true).0, TNL_OK);
    let queued = events(engine, &taker);
    assert_eq!(queued.len(), 1, "the purge passed the delete on");
    assert_eq!((queued[0].type_, queued[0].file, queued[0].token), (EV_DELETE, fid(16), 18));
    assert_eq!(finish(engine, &mut taker, 16, 18), TNL_OK, "the taker's finish");
    assert_eq!(close(engine, &mut holder, posix_handle).1.flags, 0);
    engine.check().unwrap();
}

/// S1.5: with no registered context, an owner's end drops the delete of its
/// last Windows open. POSIX opens left behind do not keep the file delete
/// pending.
#[test]
fn an_owner_end_drops_a_delete_that_only_posix_opens_remain_for() {
    let region = env("posix-owner");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let posix_handle = open(engine, &mut holder, &posix(7, TNL_READ, SHARE_ALL)).1.handle;
    let windows_handle = open(engine, &mut deleter, &oreq(7, TNL_DELETE, SHARE_ALL)).1.handle;
    assert_eq!(set_delete(engine, &mut deleter, windows_handle, true).0, TNL_OK);
    engine.reap_owner(&holder.caller, deleter.caller.proc_, deleter.caller.proc_gen, true);
    assert!(!delete_pending(engine, &mut holder, 7));
    assert_eq!(close(engine, &mut holder, posix_handle).0, TNL_OK);
    engine.check().unwrap();
}

/// S3.0: only SMB2 has the POSIX flag. A listing shows it.
#[test]
fn only_an_smb2_open_takes_the_posix_flag() {
    let nfs_open = Nfs4Open { share_access: 1, share_deny: 0 };
    for mut req in [OpenReq::nfs4(nfs_open), OpenReq::local(LocalOpen::default())] {
        (req.file, req.flags) = (fid(8), OPEN_POSIX);
        assert_eq!(args(&req).0, TNL_INVALID);
    }
    let region = env("posix-list");
    let engine = &region.engine;
    let mut caller = who(engine);
    let handle = open(engine, &mut caller, &posix(8, TNL_READ, SHARE_ALL)).1.handle;
    let (mut cursor, mut flags) = (Cursor::default(), None);
    let status = engine.forall(&caller.caller, LIST_OPENS, &mut cursor, &mut |entry| {
        if entry.file == fid(8) {
            flags = Some(unsafe { (*entry.opens).flags });
        }
        0
    });
    assert_eq!((status, flags.map(|f| f & OPEN_POSIX)), (TNL_OK, Some(OPEN_POSIX)));
    assert_eq!(close(engine, &mut caller, handle).0, TNL_OK);
    engine.check().unwrap();
}

/// S3.5, and MS-FSA 2.1.5.5 phase 3 as POSIX-FSA 2.1.4.2 amends it: a
/// stream's open holds back its file's delete only if it is a Windows open.
#[test]
fn a_streams_posix_open_holds_back_no_delete_of_its_file() {
    let region = env("posix-stream");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let mut req = local(11);
    req.file.stream = 7;
    let local_handle = open(engine, &mut holder, &req).1.handle;
    let windows_handle = open(engine, &mut deleter, &doc(11, 13)).1.handle;
    assert_eq!(close(engine, &mut deleter, windows_handle).1.flags, CLOSE_DELETE);
    assert_eq!(finish(engine, &mut deleter, 11, 13), TNL_OK);
    assert_eq!(close(engine, &mut holder, local_handle).0, TNL_OK);
    engine.check().unwrap();
}

/// The close of a stream's last Windows open hands over its file's delete
/// when only POSIX opens of the file remain.
#[test]
fn a_streams_last_windows_close_hands_over_past_posix_opens() {
    let region = env("posix-base");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let posix_handle = open(engine, &mut holder, &posix(12, TNL_READ, SHARE_ALL)).1.handle;
    let mut req = oreq(12, TNL_READ, SHARE_ALL);
    req.file.stream = 7;
    let stream_handle = open(engine, &mut deleter, &req).1.handle;
    let delete_handle = open(engine, &mut deleter, &doc(12, 14)).1.handle;
    assert_eq!(
        close(engine, &mut deleter, delete_handle).1.flags,
        0,
        "the stream's open holds it back"
    );
    let (status, closed) = close(engine, &mut deleter, stream_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE_FILE, 14));
    assert_eq!(finish(engine, &mut deleter, 12, 14), TNL_OK);
    assert_eq!(close(engine, &mut holder, posix_handle).0, TNL_OK);
    engine.check().unwrap();
}

/// POSIX-FSA 2.1.3.2: a POSIX lock taken through a POSIX open binds no
/// read or write, not even a Windows one (S7.8). It still conflicts with
/// another owner's lock. An NFS4 POSIX lock still binds a Windows write,
/// and so do a Windows lock taken through a POSIX open and a POSIX lock
/// taken through a Windows open.
#[test]
fn a_posix_lock_through_a_posix_open_binds_no_io() {
    let region = env("posix-lock");
    let engine = &region.engine;
    let (mut posix_caller, mut windows_caller, mut nfs_caller) =
        (who(engine), who(engine), who(engine));
    let posix_handle =
        open(engine, &mut posix_caller, &posix(13, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let windows_handle =
        open(engine, &mut windows_caller, &oreq(13, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let nfs_handle = open(engine, &mut nfs_caller, &nfs(13)).1.handle;
    assert_eq!(
        lock(engine, &mut posix_caller, &lk(posix_handle, 1, 0, 100, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(
        io(engine, &mut windows_caller, windows_handle, 2, 0, 10, true),
        TNL_OK,
        "the POSIX lock bound a write"
    );
    assert_eq!(
        lock(engine, &mut windows_caller, &lk(windows_handle, 2, 0, 10, 0)).0,
        TNL_LOCK_CONFLICT
    );
    assert_eq!(
        lock(engine, &mut nfs_caller, &lk(nfs_handle, 3, 200, 100, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(
        io(engine, &mut windows_caller, windows_handle, 2, 200, 10, true),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(lock(engine, &mut posix_caller, &lk(posix_handle, 1, 400, 100, LK_EXCL)).0, TNL_OK);
    assert_eq!(
        io(engine, &mut windows_caller, windows_handle, 2, 400, 10, false),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(
        lock(engine, &mut windows_caller, &lk(windows_handle, 2, 600, 100, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(io(engine, &mut posix_caller, posix_handle, 1, 600, 10, false), TNL_LOCK_CONFLICT);
    engine.check().unwrap();
}

/// MS-FSA 2.1.5.15.3 needs only DELETE access to set delete pending, so a
/// POSIX or LOCAL open makes a file or a stream delete pending with no
/// Windows open. MS-FSA 2.1.5.5 removes the name or the stream at a later
/// close, and the setter's own close is one. Neither the checker nor a
/// scrub pass calls that state damage.
#[test]
fn a_posix_or_local_setter_leaves_no_finding() {
    let region = env("posix-setter");
    let engine = &region.engine;
    let mut holder = who(engine);
    for (ino, stream, local_kind) in [(20, 0, false), (21, 0, true), (22, 7, false), (23, 7, true)]
    {
        let id = FileId { stream, ..fid(ino) };
        let mut req = if local_kind {
            local_delete(id)
        } else {
            posix(ino, TNL_READ | TNL_DELETE, SHARE_ALL)
        };
        req.file = id;
        let handle = open(engine, &mut holder, &req).1.handle;
        assert_eq!(set_delete(engine, &mut holder, handle, true).0, TNL_OK, "file {}", ino);
        engine.check().unwrap();
        assert_eq!(whole_pass(engine, &holder), vec![], "file {}", ino);
        let (status, closed) = close(engine, &mut holder, handle);
        assert_eq!((status, closed.flags), (TNL_OK, CLOSE_DELETE), "file {}", ino);
        let status = engine.close_finish(&holder.caller, &mut holder.scratch, &id, 0);
        assert_eq!(status, TNL_OK, "file {}", ino);
    }
    engine.check().unwrap();
}

/// S3.5: MS-FSA 2.1.5.5 phase 2 removes a stream at the close of its last
/// open, and POSIX-FSA 2.1.4.2 changes phase 3 alone. So a stream's delete
/// waits for its POSIX opens, the stream takes no new open meanwhile, and
/// the delete goes at the last close.
#[test]
fn a_streams_delete_waits_for_its_posix_opens() {
    let region = env("posix-stream-wait");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let stream_id = FileId { stream: 7, ..fid(25) };
    let mut posix_req = posix(25, TNL_READ, SHARE_ALL);
    posix_req.file = stream_id;
    let posix_handle = open(engine, &mut holder, &posix_req).1.handle;
    let mut delete_req = doc(25, 26);
    delete_req.file = stream_id;
    let windows_handle = open(engine, &mut deleter, &delete_req).1.handle;
    let (status, closed) = close(engine, &mut deleter, windows_handle);
    assert_eq!((status, closed.flags), (TNL_OK, 0), "the delete went past a POSIX open");
    assert!(stream_pending(engine, &mut holder, 25, 7));
    engine.check().unwrap();
    let mut again = oreq(25, TNL_READ, SHARE_ALL);
    again.file = stream_id;
    assert_eq!(open(engine, &mut deleter, &again).0, TNL_DELETE_PENDING);
    let (status, closed) = close(engine, &mut holder, posix_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 26));
    let status = engine.close_finish(&holder.caller, &mut holder.scratch, &stream_id, 26);
    assert_eq!(status, TNL_OK);
    engine.check().unwrap();
}

/// S3.5, S1.5: when the owner of a stream's setter ends with no context
/// registered to take deletes, the stream's delete still waits for the
/// stream's POSIX open, whose close hands it over.
#[test]
fn a_streams_delete_outlives_its_setters_owner_for_a_posix_open() {
    let region = env("posix-stream-end");
    let engine = &region.engine;
    let (mut holder, mut deleter) = (who(engine), who(engine));
    let stream_id = FileId { stream: 7, ..fid(27) };
    let mut posix_req = posix(27, TNL_READ, SHARE_ALL);
    posix_req.file = stream_id;
    let posix_handle = open(engine, &mut holder, &posix_req).1.handle;
    let mut delete_req = doc(27, 28);
    delete_req.file = stream_id;
    assert_eq!(open(engine, &mut deleter, &delete_req).0, TNL_OK);
    engine.reap_owner(&holder.caller, deleter.caller.proc_, deleter.caller.proc_gen, true);
    assert!(stream_pending(engine, &mut holder, 27, 7));
    engine.check().unwrap();
    let (status, closed) = close(engine, &mut holder, posix_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 28));
    let status = engine.close_finish(&holder.caller, &mut holder.scratch, &stream_id, 28);
    assert_eq!(status, TNL_OK);
    engine.check().unwrap();
}

/// A delete-pending file with no open left has nothing that ends its
/// delete, and the checker and the scrub report it. The file here keeps a
/// delegation past its open's close (S4.8), and a stray write makes it
/// delete pending.
#[test]
fn a_delete_pending_file_with_no_open_is_a_finding() {
    let region = env("posix-no-open");
    let engine = &region.engine;
    let mut nfs = who(engine);
    let handle = open(engine, &mut nfs, &rreq(24, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.handle;
    assert_eq!(close(engine, &mut nfs, handle).0, TNL_OK);
    engine.check().unwrap();
    let id = fid(24);
    let file = engine.find_file(0, engine.file_place(&id).0, &id);
    assert_ne!(file, 0, "the delegation keeps the file");
    engine.file(file).flags.fetch_or(FILE_DELETE_PENDING, Relaxed);
    let what = "delete pending with no open to wait for";
    let error = engine.check().unwrap_err();
    assert!(error.contains(what), "{}", error);
    let found = whole_pass(engine, &nfs);
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert_eq!((found[0].what, found[0].slot), (what, file));
}
