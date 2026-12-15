// SPDX-License-Identifier: LGPL-3.0-or-later
//! A delete at close takes two steps (S3.5). MS-FSA 2.1.5.5 removes the
//! name inside the last close, so a file stays deleting from the close
//! that hands its delete over until the closer's finish. No open reaches
//! it in that time. A closer that ends first passes the delete on. An
//! orphan that ends, and an open whose owner ends, pass their deletes to
//! the registered context too.

mod common;
use common::*;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::mpsc::channel;
use std::time::Duration;
use tnl_core::abi::*;
use tnl_core::engine::ENTRY_FREE;
use tnl_core::layout::{SLOT_USED, TABLE_FILE, TABLE_WAITER};
use tnl_core::names::Names;
use tnl_core::req::OpenArgs;
use tnl_core::Caller;

/// A delete-on-close open of file `ino`, with `cookie`.
fn doc(ino: u64, cookie: u64) -> tnl_core::req::OpenArgs {
    let mut req = oreq(ino, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.flags = OPEN_DELETE_ON_CLOSE;
    req.cookie = cookie;
    req
}

fn take(engine: &SimEngine, caller: &mut Who, ino: u64, cookie: u64) -> (i32, CloseRes) {
    let mut result = CloseRes::default();
    let status =
        engine.delete_take(&caller.caller, &mut caller.scratch, &fid(ino), cookie, &mut result);
    (status, result)
}

/// MS-FSA 2.1.5.5: no open, not even an I/O open, reaches a file between
/// its last close and the unlink. The finish ends the file's state.
#[test]
fn a_deleting_file_takes_no_open_until_its_finish() {
    let region = env("del-two");
    let engine = &region.engine;
    let (mut closer, mut opener) = (who(engine), who(engine));
    let handle = open(engine, &mut closer, &doc(1, 5)).1.handle;
    let (status, closed) = close(engine, &mut closer, handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 5));
    assert_eq!(open(engine, &mut opener, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_DELETE_PENDING);
    assert_eq!(info(engine, &mut opener, 1).unwrap().opens, 0);
    assert_eq!(finish(engine, &mut opener, 1, 5), TNL_NOT_FOUND, "not opener's delete");
    assert_eq!(finish(engine, &mut closer, 1, 5), TNL_OK);
    assert_eq!(finish(engine, &mut closer, 1, 5), TNL_NOT_FOUND, "finished once");
    assert!(info(engine, &mut opener, 1).is_none());
    assert_eq!(open(engine, &mut opener, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S3.5: a closer whose owner ends before its finish passes the delete
/// to the registered context, which gets TNL_EV_DELETE, takes the path
/// and finishes.
#[test]
fn a_dead_closers_delete_passes_to_the_registered_context() {
    let region = env("del-pass");
    let engine = &region.engine;
    let (mut closer, mut taker) = (who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    let mut names = tnl_core::names::Names::NONE;
    names.path = b"/mnt/tank/gone";
    let handle = open_named(engine, &mut closer, &doc(2, 9), &names).1.handle;
    assert_eq!(close(engine, &mut closer, handle).1.flags, CLOSE_DELETE);
    engine.reap_owner(&taker.caller, closer.caller.proc_, closer.caller.proc_gen, true);
    let queued = events(engine, &taker);
    assert_eq!(queued.len(), 1);
    assert_eq!((queued[0].type_, queued[0].file, queued[0].token), (EV_DELETE, fid(2), 9));
    let (status, taken) = take(engine, &mut taker, 2, 9);
    assert_eq!((status, taken.flags, taken.delete_cookie), (TNL_OK, CLOSE_DELETE, 9));
    assert_eq!(&taker.scratch.path[..taken.path_len as usize], b"/mnt/tank/gone");
    assert_eq!(open(engine, &mut taker, &oreq(2, TNL_READ, SHARE_ALL)).0, TNL_DELETE_PENDING);
    assert_eq!(finish(engine, &mut taker, 2, 9), TNL_OK);
    assert!(info(engine, &mut taker, 2).is_none());
    engine.check().unwrap();
}

/// S3.5: with no context registered, a dead closer's delete is dropped as
/// an orphan's end drops one. The file then takes opens again.
#[test]
fn a_dead_closers_delete_without_a_taker_is_dropped() {
    let region = env("del-drop");
    let engine = &region.engine;
    let (mut closer, mut reaper) = (who(engine), who(engine));
    let handle = open(engine, &mut closer, &doc(3, 4)).1.handle;
    assert_eq!(close(engine, &mut closer, handle).1.flags, CLOSE_DELETE);
    engine.reap_owner(&reaper.caller, closer.caller.proc_, closer.caller.proc_gen, true);
    assert!(info(engine, &mut reaper, 3).is_none());
    assert_eq!(open(engine, &mut reaper, &oreq(3, TNL_READ, SHARE_ALL)).0, TNL_OK);
    // A registered context of the closer's own owner takes nothing.
    let mut registered = who(engine);
    assert_eq!(engine.delete_ctx(&registered.caller, true), TNL_OK);
    let handle = open(engine, &mut registered, &doc(4, 8)).1.handle;
    assert_eq!(close(engine, &mut registered, handle).1.flags, CLOSE_DELETE);
    engine.reap_owner(&reaper.caller, registered.caller.proc_, registered.caller.proc_gen, true);
    assert!(info(engine, &mut reaper, 4).is_none());
    engine.check().unwrap();
}

/// S3.5: a dead closer's delete passes on or goes. When the waiter table
/// has no node for its TNL_EV_DELETE, it goes, and a delete passed on
/// before it in the same stripe stays passed on.
#[test]
fn a_delete_that_cannot_be_passed_on_ends() {
    let region = env_cfg("del-full", |cfg| cfg.max_files = 64);
    let engine = &region.engine;
    let (mut closer, mut taker) = (who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    // Both files lie in one stripe, so one transaction passes both on.
    let stripe = engine.file_place(&fid(1)).1;
    let other = (2..10_000).find(|&ino| engine.file_place(&fid(ino)).1 == stripe).unwrap();
    let cookie_of = |ino: u64| if ino == 1 { 11 } else { 12 };
    for ino in [1, other] {
        let handle = open(engine, &mut closer, &doc(ino, cookie_of(ino))).1.handle;
        assert_eq!(close(engine, &mut closer, handle).1.flags, CLOSE_DELETE);
    }
    // Every waiter slot but the last is taken, so only one delete gets a node.
    let (count, table) =
        (engine.layout.tables[TABLE_WAITER].count, &engine.hdr().tables[TABLE_WAITER]);
    let base = table.high_water.load(Relaxed);
    for slot in base..count - 1 {
        engine.slot_hdr(TABLE_WAITER, slot).state.store(SLOT_USED, Relaxed);
    }
    table.high_water.store(count - 1, Relaxed);
    engine.reap_owner(&taker.caller, closer.caller.proc_, closer.caller.proc_gen, true);
    // The slots taken by hand go on a free list, so check() finds none leaked.
    for slot in base..count - 1 {
        engine.free_slot(TABLE_WAITER, slot, 0, SLOT_USED, taker.caller.identity, 0);
    }
    let queued = events(engine, &taker);
    assert_eq!(queued.len(), 1, "one delete passes on: {:?}", queued);
    assert_eq!(queued[0].type_, EV_DELETE);
    let (passed, ended) = if queued[0].file == fid(1) { (1, other) } else { (other, 1) };
    assert!(info(engine, &mut taker, ended).is_none(), "the other delete ended");
    assert_eq!(open(engine, &mut taker, &oreq(passed, TNL_READ, SHARE_ALL)).0, TNL_DELETE_PENDING);
    assert_eq!(finish(engine, &mut taker, passed, cookie_of(passed)), TNL_OK);
    assert!(info(engine, &mut taker, passed).is_none());
    engine.check().unwrap();
}

/// An I/O open (S3.7) of `access` on `file`.
fn io_open(engine: &SimEngine, caller: &mut Who, file: FileId, access: u32) -> (i32, u64) {
    use tnl_core::names::Names;
    let req = OpenReq {
        file,
        flags: OPEN_IO,
        ..OpenReq::local(LocalOpen { access, len: 10, ..LocalOpen::default() })
    };
    let mut kind = tnl_core::req::KindArgs::default();
    assert_eq!(tnl_core::req::kind_args(&req, &mut kind), TNL_OK);
    let mut opened = OpenRes::default();
    let status = engine.open_req(
        &caller.caller,
        &mut caller.scratch,
        &req,
        &kind,
        &tnl_core::opens::Kept::default(),
        &Names::NONE,
        &mut opened,
    );
    (status, opened.handle)
}

/// S3.7: an I/O open is refused on a deleting file because its name is
/// going. An I/O open of a stream of a deleting file goes through, and its
/// close does not hand the file's delete over again.
#[test]
fn a_deleting_files_delete_is_handed_over_once() {
    let region = env("del-once");
    let engine = &region.engine;
    let (mut closer, mut opener) = (who(engine), who(engine));
    let handle = open(engine, &mut closer, &doc(5, 6)).1.handle;
    assert_eq!(close(engine, &mut closer, handle).1.flags, CLOSE_DELETE);
    assert_eq!(io_open(engine, &mut opener, fid(5), TNL_WRITE).0, TNL_DELETE_PENDING);
    let (status, stream_handle) =
        io_open(engine, &mut opener, FileId { stream: 3, ..fid(5) }, TNL_READ);
    assert_eq!(status, TNL_OK);
    assert_eq!(close(engine, &mut opener, stream_handle).1.flags, 0);
    assert_eq!(finish(engine, &mut closer, 5, 6), TNL_OK);
    engine.check().unwrap();
}

/// The path that the opens of file `ino` store (S11.1).
fn path_of(ino: u64) -> Vec<u8> {
    format!("/mnt/tank/{}", ino).into_bytes()
}

/// A durable open of file `ino` with delete access, sharing `share`, with a
/// lease of read and handle caching under key `cookie`. Its owner's end
/// makes it an orphan (S6.2).
fn durable_req(ino: u64, cookie: u64, share: u32) -> OpenArgs {
    durable(lreq(ino, TNL_READ | TNL_DELETE, share, cookie, CACHE_READ_HANDLE), cookie)
}

/// Opens `req` with the path of its file.
fn open_with_path(engine: &SimEngine, caller: &mut Who, req: &OpenArgs) -> u64 {
    let path = path_of(req.file.ino);
    let names = Names { path: &path, ..Names::NONE };
    let (status, opened) = open_named(engine, caller, req, &names);
    assert_eq!(status, TNL_OK, "file {}", req.file.ino);
    opened.handle
}

/// The deletes that TNL_EV_DELETE passed to `taker`, as (file, cookie) in the
/// order of the files.
fn passed(engine: &SimEngine, taker: &Who) -> Vec<(u64, u64)> {
    let mut deletes: Vec<(u64, u64)> = events(engine, taker)
        .iter()
        .map(|event| {
            assert_eq!((event.type_, event.file), (EV_DELETE, fid(event.file.ino)));
            (event.file.ino, event.token)
        })
        .collect();
    deletes.sort();
    deletes
}

/// `taker` takes the delete of file `ino` that passed to it, finds that the
/// file takes no open, and finishes the delete (S3.5).
fn take_and_finish(engine: &SimEngine, taker: &mut Who, ino: u64, cookie: u64) {
    let (status, taken) = take(engine, taker, ino, cookie);
    assert_eq!((status, taken.flags, taken.delete_cookie), (TNL_OK, CLOSE_DELETE, cookie));
    assert_eq!(&taker.scratch.path[..taken.path_len as usize], &path_of(ino)[..]);
    assert_eq!(open(engine, taker, &oreq(ino, TNL_READ, SHARE_ALL)).0, TNL_DELETE_PENDING);
    assert_eq!(finish(engine, taker, ino, cookie), TNL_OK, "file {}", ino);
}

/// MS-SMB2 3.3.6.2 closes an orphan that expires as 3.3.4.17 closes an open.
/// As the file's last Windows open, it hands the file's pending delete to the
/// registered context (S3.5, S6.3).
#[test]
fn an_expired_orphans_delete_passes_to_the_registered_context() {
    let region = env("del-expiry");
    let engine = &region.engine;
    let (mut owner, mut taker) = (who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    let mut req = durable_req(20, 21, SHARE_ALL);
    req.durable_ms = 200;
    let handle = open_with_path(engine, &mut owner, &req);
    assert_eq!(set_delete(engine, &mut owner, handle, true).0, TNL_OK);
    engine.reap_owner(&taker.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    assert!(passed(engine, &taker).is_empty(), "the orphan holds the delete back");
    advance(engine, 300);
    engine.expire(&taker.caller);
    assert_eq!(passed(engine, &taker), vec![(20, 21)]);
    take_and_finish(engine, &mut taker, 20, 21);
    assert!(info(engine, &mut taker, 20).is_none());
    engine.check().unwrap();
}

/// MS-SMB2 3.3.5.9.13 closes an orphan as 3.3.4.17 does, and MS-FSA 2.1.5.5
/// phase 1 applies its delete on close. So after tnl_purge_orphan() the file
/// is delete pending with the orphan's cookie and path while another Windows
/// open remains, and the delete passes to the registered context when the
/// orphan was the last one (S3.5, S11.5).
#[test]
fn a_purged_orphan_applies_its_delete_on_close() {
    let region = env("del-purge");
    let engine = &region.engine;
    let (mut owner, mut other, mut taker) = (who(engine), who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    for (ino, cookie) in [(30, 31), (32, 33)] {
        let mut req = durable_req(ino, cookie, SHARE_ALL);
        req.flags |= OPEN_DELETE_ON_CLOSE;
        open_with_path(engine, &mut owner, &req);
    }
    let windows_handle = open(engine, &mut other, &oreq(30, TNL_READ, SHARE_ALL)).1.handle;
    engine.reap_owner(&taker.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    for (ino, cookie) in [(30, 31), (32, 33)] {
        assert_eq!(info(engine, &mut taker, ino).unwrap().flags, 0, "file {}", ino);
        let client = keys(cookie).0;
        let status =
            engine.purge_orphan(&taker.caller, &mut taker.scratch, KIND_SMB2, &client, cookie);
        assert_eq!(status, TNL_OK);
    }
    assert_eq!(passed(engine, &taker), vec![(32, 33)]);
    take_and_finish(engine, &mut taker, 32, 33);
    assert_eq!(info(engine, &mut taker, 30).unwrap().flags, FILE_DELETE_PENDING);
    let (status, closed, path) = close_path(engine, &mut other, windows_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 31));
    assert_eq!(path, path_of(30));
    assert_eq!(finish(engine, &mut other, 30, 31), TNL_OK);
    engine.check().unwrap();
}

/// S3.4 step 3: an open that purges a file's last Windows open, an orphan
/// with delete on close, finds the file deleting and gets
/// TNL_DELETE_PENDING (S6.3). So do an I/O open (S3.7) and an NFS4 upgrade
/// (S3.6).
#[test]
fn an_open_that_purges_the_last_windows_orphan_gets_delete_pending() {
    let region = env("del-conflict");
    let engine = &region.engine;
    let (mut owner, mut opener, mut taker) = (who(engine), who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    // Each orphan shares read alone, so a write conflicts with it.
    for (ino, cookie) in [(40, 41), (42, 43), (44, 45)] {
        let mut req = durable_req(ino, cookie, TNL_READ);
        req.flags |= OPEN_DELETE_ON_CLOSE;
        open_with_path(engine, &mut owner, &req);
    }
    // An NFS4 OPEN that reads and wants no delegation.
    let nfs_read = Nfs4Open { share_access: 1 | 0x0400, share_deny: 0 };
    let nfs_req = OpenReq { file: fid(44), client: keys(9).0, ..OpenReq::nfs4(nfs_read) };
    let mut nfs_args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&nfs_req, &mut nfs_args), TNL_OK);
    let nfs_handle = open(engine, &mut opener, &nfs_args).1.handle;
    engine.reap_owner(&taker.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    assert_eq!(open(engine, &mut opener, &oreq(40, TNL_WRITE, SHARE_ALL)).0, TNL_DELETE_PENDING);
    assert_eq!(io_open(engine, &mut opener, fid(42), TNL_WRITE).0, TNL_DELETE_PENDING);
    // The upgrade asks for read and write, with no delegation.
    let mut upgraded = OpenRes::default();
    let status = engine.open_upgrade(
        &opener.caller,
        &mut opener.scratch,
        nfs_handle,
        0,
        3 | 0x0400,
        0,
        &mut upgraded,
    );
    assert_eq!(status, TNL_DELETE_PENDING);
    assert_eq!(close(engine, &mut opener, nfs_handle).1.flags, 0);
    assert_eq!(passed(engine, &taker), vec![(40, 41), (42, 43), (44, 45)]);
    for (ino, cookie) in [(40, 41), (42, 43), (44, 45)] {
        take_and_finish(engine, &mut taker, ino, cookie);
        assert!(info(engine, &mut taker, ino).is_none());
    }
    engine.check().unwrap();
}

/// S3.4 step 4: a sharing violation purges the orphans that hold handle
/// caching (MS-SMB2 3.3.4.7). When a purged orphan's delete on close leaves
/// the file delete pending, the open gets TNL_DELETE_PENDING instead.
#[test]
fn a_violation_that_purges_a_delete_on_close_orphan_gives_delete_pending() {
    let region = env("del-violation");
    let engine = &region.engine;
    let (mut owner, mut holder, mut opener) = (who(engine), who(engine), who(engine));
    let mut req = durable_req(90, 91, SHARE_ALL);
    req.flags |= OPEN_DELETE_ON_CLOSE;
    open_with_path(engine, &mut owner, &req);
    // A Windows open that denies writes, which no grant covers.
    let holder_req = oreq(90, TNL_READ, TNL_READ | TNL_DELETE);
    let holder_handle = open(engine, &mut holder, &holder_req).1.handle;
    engine.reap_owner(&opener.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    let status = open(engine, &mut opener, &oreq(90, TNL_WRITE, SHARE_ALL)).0;
    assert_eq!(status, TNL_DELETE_PENDING);
    assert_eq!(info(engine, &mut opener, 90).unwrap().orphans, 0);
    let (status, closed, path) = close_path(engine, &mut holder, holder_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 91));
    assert_eq!(path, path_of(90));
    assert_eq!(finish(engine, &mut holder, 90, 91), TNL_OK);
    engine.check().unwrap();
}

/// S5.3: a stream's open checks once, after its file's due expiries, that
/// the file is not delete pending. An orphan of the file that falls due
/// later in the same call stays until the next call, so its close cannot
/// hand the file's delete over under the stream's open (S6.3).
#[test]
fn a_stream_open_finds_its_file_as_its_check_left_it() {
    let region = env("del-stream-due");
    let engine = &region.engine;
    let (mut owner, mut opener, mut taker) = (who(engine), who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    // The file's last Windows open, an orphan with delete on close.
    let mut req = durable_req(110, 111, SHARE_ALL);
    (req.flags, req.durable_ms) = (req.flags | OPEN_DELETE_ON_CLOSE, 5000);
    open_with_path(engine, &mut owner, &req);
    engine.reap_owner(&taker.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    // A stream open that does not share delete meets the orphan's delete
    // access (MS-FSA 2.1.5.1.2.1). The orphan falls due just after the
    // open's first read of the clock.
    let mut stream_req = oreq(110, TNL_READ, TNL_READ | TNL_WRITE);
    stream_req.file.stream = 7;
    engine.platform.jump_ms.store(10_000, Relaxed);
    assert_eq!(open(engine, &mut opener, &stream_req).0, TNL_SHARING_VIOLATION);
    assert!(passed(engine, &taker).is_empty(), "the open handed the delete over");
    // The next call ends the orphan, and its delete passes on.
    assert_eq!(open(engine, &mut opener, &stream_req).0, TNL_DELETE_PENDING);
    assert_eq!(passed(engine, &taker), vec![(110, 111)]);
    take_and_finish(engine, &mut taker, 110, 111);
    engine.check().unwrap();
}

/// MS-SMB2 3.3.7.1 closes a lost connection's opens as 3.3.4.17 does, so a
/// dead owner's opens close as tnl_close() would (S1.5). Its open with delete
/// on close makes the file delete pending, and its last Windows open of a
/// delete-pending file hands the delete to the registered context.
#[test]
fn a_dead_owners_opens_close_with_their_deletes() {
    let region = env("del-owner");
    let engine = &region.engine;
    let (mut owner, mut other, mut taker) = (who(engine), who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    // Files 50 and 52 get delete on close, and file 52 has another open.
    for (ino, cookie) in [(50, 51), (52, 53)] {
        let mut req = oreq(ino, TNL_DELETE, SHARE_ALL);
        (req.flags, req.cookie) = (OPEN_DELETE_ON_CLOSE, cookie);
        open_with_path(engine, &mut owner, &req);
    }
    let other_handle = open(engine, &mut other, &oreq(52, TNL_READ, SHARE_ALL)).1.handle;
    let mut req = oreq(54, TNL_DELETE, SHARE_ALL);
    req.cookie = 55;
    let handle = open_with_path(engine, &mut owner, &req);
    assert_eq!(set_delete(engine, &mut owner, handle, true).0, TNL_OK);
    engine.reap_owner(&taker.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    assert_eq!(passed(engine, &taker), vec![(50, 51), (54, 55)]);
    for (ino, cookie) in [(50, 51), (54, 55)] {
        take_and_finish(engine, &mut taker, ino, cookie);
        assert!(info(engine, &mut taker, ino).is_none());
    }
    assert_eq!(info(engine, &mut other, 52).unwrap().flags, FILE_DELETE_PENDING);
    let (status, closed, path) = close_path(engine, &mut other, other_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 53));
    assert_eq!(path, path_of(52));
    assert_eq!(finish(engine, &mut other, 52, 53), TNL_OK);
    engine.check().unwrap();
}

/// S11.6: a revoke follows a rollback or a receive, which keeps the file ids,
/// so a deleter would unlink the restored data. The revoke's purge drops an
/// orphan's pending delete and its delete on close, and sends no event.
#[test]
fn a_revoke_drops_an_orphans_delete() {
    let region = env("del-revoke");
    let engine = &region.engine;
    let (mut owner, mut taker) = (who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    let handle = open_with_path(engine, &mut owner, &durable_req(60, 61, SHARE_ALL));
    assert_eq!(set_delete(engine, &mut owner, handle, true).0, TNL_OK);
    let mut req = durable_req(62, 63, SHARE_ALL);
    req.flags |= OPEN_DELETE_ON_CLOSE;
    open_with_path(engine, &mut owner, &req);
    engine.reap_owner(&taker.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    let mut res = RevokeRes::default();
    let status = engine.fsid_revoke(
        &taker.caller,
        &mut taker.scratch,
        9,
        REVOKE_ORPHANS | REVOKE_GRANTS,
        &mut res,
    );
    assert_eq!((status, res.orphans), (TNL_OK, 2));
    assert!(passed(engine, &taker).is_empty());
    for ino in [60, 62] {
        assert!(info(engine, &mut taker, ino).is_none(), "file {}", ino);
        let handle = open(engine, &mut taker, &oreq(ino, TNL_READ, SHARE_ALL)).1.handle;
        assert_eq!(close(engine, &mut taker, handle).1.flags, 0);
    }
    engine.check().unwrap();
}

/// S6.7: the end of grace purges the orphans that no client reclaimed, and
/// MS-SMB2 3.3.6.2 closes such an open as 3.3.4.17 does. The file's last
/// Windows open hands its delete to the registered context.
#[test]
fn the_end_of_grace_passes_an_orphans_delete_on() {
    let region = env("del-grace");
    let engine = &region.engine;
    let (mut server, mut taker) = (who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    let mut req = durable_req(70, 71, SHARE_ALL);
    req.flags |= OPEN_PERSIST;
    let handle = open_with_path(engine, &mut server, &req);
    assert_eq!(set_delete(engine, &mut server, handle, true).0, TNL_OK);
    engine.reap_owner(&taker.caller, server.caller.proc_, server.caller.proc_gen, true);
    let mut successor = who(engine);
    let mut purged = 0;
    let status =
        engine.grace_end(&successor.caller, &mut successor.scratch, KIND_SMB2, &mut purged);
    assert_eq!((status, purged), (TNL_OK, 1));
    assert_eq!(passed(engine, &taker), vec![(70, 71)]);
    take_and_finish(engine, &mut taker, 70, 71);
    assert!(info(engine, &mut taker, 70).is_none());
    engine.check().unwrap();
}

/// S3.5: with no registered context, an orphan's pending delete drops when
/// it expires, and so does its delete on close when it is purged. The ending
/// owner's own registered context takes nothing either. Each file's state
/// goes, and the file takes opens again.
#[test]
fn without_a_taker_an_orphans_delete_drops() {
    let region = env("del-no-taker");
    let engine = &region.engine;
    let (mut owner, mut other) = (who(engine), who(engine));
    let mut req = durable_req(80, 81, SHARE_ALL);
    req.durable_ms = 200;
    let handle = open_with_path(engine, &mut owner, &req);
    assert_eq!(set_delete(engine, &mut owner, handle, true).0, TNL_OK);
    let mut req = durable_req(82, 83, SHARE_ALL);
    req.flags |= OPEN_DELETE_ON_CLOSE;
    open_with_path(engine, &mut owner, &req);
    engine.reap_owner(&other.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    advance(engine, 300);
    engine.expire(&other.caller);
    let client = keys(83).0;
    let status = engine.purge_orphan(&other.caller, &mut other.scratch, KIND_SMB2, &client, 83);
    assert_eq!(status, TNL_OK);
    let mut registered = who(engine);
    assert_eq!(engine.delete_ctx(&registered.caller, true), TNL_OK);
    let mut req = oreq(84, TNL_DELETE, SHARE_ALL);
    (req.flags, req.cookie) = (OPEN_DELETE_ON_CLOSE, 85);
    open_with_path(engine, &mut registered, &req);
    engine.reap_owner(&other.caller, registered.caller.proc_, registered.caller.proc_gen, true);
    for ino in [80, 82, 84] {
        assert!(info(engine, &mut other, ino).is_none(), "file {}", ino);
        let handle = open(engine, &mut other, &oreq(ino, TNL_READ, SHARE_ALL)).1.handle;
        assert_eq!(close(engine, &mut other, handle).1.flags, 0);
    }
    engine.check().unwrap();
}

/// Owner `closer` holds the delete of file `ino`, which its close handed it.
fn hold_delete(engine: &SimEngine, closer: &mut Who, ino: u64, cookie: u64) {
    let handle = open(engine, closer, &doc(ino, cookie)).1.handle;
    assert_eq!(close(engine, closer, handle).1.flags, CLOSE_DELETE);
}

/// When the end of `ending`'s owner has passed on its deletes, `reaper` ends
/// `closer`'s owner. Its delete then passes to the context that `ending`
/// registered, if that context still takes deletes.
fn pass_late(engine: &SimEngine, ending: &Who, closer: &Who, reaper: &Who) {
    let (ending, closer, reaper) = (ending.caller, closer.caller, reaper.caller);
    *engine.platform.on_passed.lock().unwrap() = Some(Box::new(move |engine, proc| {
        assert_eq!(proc, ending.proc_);
        engine.reap_owner(&reaper, closer.proc_, closer.proc_gen, true);
    }));
}

/// S3.5: another owner's end may pass a delete to the registered context
/// while the context's own owner ends. The context stops taking deletes
/// before its owner passes on those it holds, so the late delete goes and
/// does not stay with an owner that has ended. The owner ends with the
/// context attached, with and without a delete of its own.
#[test]
fn a_deleters_end_leaves_no_late_delete_with_it() {
    for (name, holds) in [("del-own-end", false), ("del-own-end-holds", true)] {
        let region = env(name);
        let engine = &region.engine;
        let (mut deleter, mut closer, mut other) = (who(engine), who(engine), who(engine));
        assert_eq!(engine.delete_ctx(&deleter.caller, true), TNL_OK);
        if holds {
            hold_delete(engine, &mut deleter, 120, 121);
        }
        hold_delete(engine, &mut closer, 122, 123);
        pass_late(engine, &deleter, &closer, &other);
        engine.proc_end(&deleter.caller, None);
        for ino in [120, 122] {
            assert!(info(engine, &mut other, ino).is_none(), "file {} is still deleting", ino);
        }
        engine.check().unwrap();
    }
}

/// S3.5, S1.6: the registered context's owner dies holding a delete.
/// Another end passes a delete on just after the owner's reaper has passed
/// on the owner's own. The owner's context has stopped taking deletes by
/// then, so that delete goes and does not stay with the owner.
#[test]
fn a_dead_deleters_end_leaves_no_late_delete_with_it() {
    let region = env("del-dead-deleter");
    let engine = &region.engine;
    let (mut deleter, mut closer) = (who(engine), who(engine));
    let (mut reaper, other) = (who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&deleter.caller, true), TNL_OK);
    hold_delete(engine, &mut deleter, 130, 131);
    hold_delete(engine, &mut closer, 132, 133);
    pass_late(engine, &deleter, &closer, &other);
    engine.platform.kill(deleter.caller.proc_);
    engine.reap_owner(&reaper.caller, deleter.caller.proc_, deleter.caller.proc_gen, false);
    for ino in [130, 132] {
        assert!(info(engine, &mut reaper, ino).is_none(), "file {} is still deleting", ino);
    }
    engine.check().unwrap();
}

/// S3.5, S1.6: a reaper may come late for an owner whose slot a new owner
/// has taken. The new owner holds a delete that its close handed it. The
/// late reap leaves the slot's count of deletes alone, so the new owner's
/// end still finds that delete and passes it on.
#[test]
fn a_late_reap_keeps_the_new_owners_count_of_deletes() {
    let region = env("del-late-reap");
    let engine = &region.engine;
    let old = who(engine);
    let (slot, old_gen) = (old.caller.proc_, old.caller.proc_gen);
    engine.proc_end(&old.caller, None);
    let mut new = who(engine);
    assert_eq!(new.caller.proc_, slot, "the new owner took another slot");
    let mut reaper = who(engine);
    hold_delete(engine, &mut new, 150, 151);
    engine.reap_owner(&reaper.caller, slot, old_gen, false);
    engine.proc_end(&new.caller, None);
    assert!(info(engine, &mut reaper, 150).is_none(), "file 150 is still deleting");
    engine.check().unwrap();
}

/// S3.5: a hand-over may find the registered context just before the
/// context detaches, or turns itself off, and land after that. The detach,
/// or the call that turns it off, waits for it. So the owner's end at its
/// last detach finds the delete and passes it on.
#[test]
fn a_deleter_that_stops_waits_for_a_delete_on_its_way() {
    for (name, turn_off) in [("del-detach", false), ("del-off", true)] {
        let region = env(name);
        let engine = &region.engine;
        let (deleter, mut closer) = (who(engine), who(engine));
        // The reaper attaches last, so the engine counts its locks alive
        // without asking the platform.
        let mut reaper = who(engine);
        assert_eq!(engine.delete_ctx(&deleter.caller, true), TNL_OK);
        hold_delete(engine, &mut closer, 140, 141);
        let stripe = engine.file_place(&fid(140)).1;
        let (proc, proc_gen) = (deleter.caller.proc_, deleter.caller.proc_gen);
        // The hand-over asks the platform whether the deleter lives, with
        // the file's stripe locked, and waits there.
        engine.proc_slot(proc).last_ok.store(0, Relaxed);
        let (asked, asked_rx) = channel();
        let (go, go_rx) = channel::<()>();
        *engine.platform.on_alive.lock().unwrap() = Some(Box::new(move |_slot| {
            asked.send(()).unwrap();
            go_rx.recv().unwrap();
        }));
        let (deleter, closer, reaper_caller) = (deleter.caller, closer.caller, reaper.caller);
        std::thread::scope(|thread_scope| {
            let handover = thread_scope.spawn(move || {
                engine.reap_owner(&reaper_caller, closer.proc_, closer.proc_gen, true)
            });
            asked_rx.recv().unwrap();
            let end = thread_scope.spawn(move || {
                if turn_off {
                    assert_eq!(engine.delete_ctx(&deleter, false), TNL_OK);
                }
                engine.ctx_detach(&deleter, deleter.ctx, deleter.ctx_gen);
                // The end at the last detach, as proc_end runs it. The
                // owner's liveness stays, since the hand-over asked first.
                let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
                let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
                engine.reap_owner_with(&caller, proc, proc_gen, true, None);
            });
            // The end finishes, or waits for the stripe the hand-over holds.
            // The hand-over goes on before a failure, or the threads would
            // wait for each other for good.
            let reached =
                || end.is_finished() || engine.stripe(stripe).lock.sleepers.load(SeqCst) != 0;
            let start = std::time::Instant::now();
            while !reached() && start.elapsed() < WAIT_LIMIT {
                std::thread::sleep(Duration::from_millis(1));
            }
            let ended_or_waited = reached();
            go.send(()).unwrap();
            assert!(ended_or_waited, "the end neither finished nor waited for the stripe");
            handover.join().unwrap();
            end.join().unwrap();
        });
        engine.platform.kill(proc);
        assert!(info(engine, &mut reaper, 140).is_none(), "file 140 is still deleting");
        engine.check().unwrap();
    }
}

/// S3.5, S1.6: a closer that dies inside its tnl_close_finish, before the
/// end of its delete commits, still holds the delete. Its end undoes the
/// finish and passes the delete to the registered context.
#[test]
fn a_closer_that_dies_in_its_finish_passes_the_delete_on() {
    let region = env("del-finish-dies");
    let engine = &region.engine;
    let (mut closer, mut taker, reaper) = (who(engine), who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&taker.caller, true), TNL_OK);
    hold_delete(engine, &mut closer, 160, 161);
    // The end of the delete frees the file's slot just before its commit.
    let crashed = crash_at(engine, ENTRY_FREE, TABLE_FILE as u32, || {
        finish(engine, &mut closer, 160, 161);
    });
    assert!(crashed, "the finish did not reach the free of the file's slot");
    engine.platform.kill(closer.caller.proc_);
    engine.reap_owner(&reaper.caller, closer.caller.proc_, closer.caller.proc_gen, false);
    let queued = events(engine, &taker);
    assert_eq!(queued.len(), 1, "the delete did not pass on: {:?}", queued);
    assert_eq!((queued[0].type_, queued[0].file, queued[0].token), (EV_DELETE, fid(160), 161));
    engine.check().unwrap();
    assert_eq!(finish(engine, &mut taker, 160, 161), TNL_OK);
    assert!(info(engine, &mut taker, 160).is_none());
}

/// S3.5, S1.6: a cleaner that dies in the walk that ends a dead closer's
/// deletes leaves them with the closer. The cleaner's end undoes its walk,
/// and the closer's next end ends the delete, so the file takes opens
/// again.
#[test]
fn a_cleaner_that_dies_in_its_walk_leaves_the_delete_to_the_next_end() {
    let region = env("del-cleaner-dies");
    let engine = &region.engine;
    let (mut closer, cleaner, mut reaper) = (who(engine), who(engine), who(engine));
    hold_delete(engine, &mut closer, 170, 171);
    engine.platform.kill(closer.caller.proc_);
    let (proc, proc_gen) = (closer.caller.proc_, closer.caller.proc_gen);
    let crashed = crash_at(engine, ENTRY_FREE, TABLE_FILE as u32, || {
        engine.reap_owner(&cleaner.caller, proc, proc_gen, false);
    });
    assert!(crashed, "the walk did not reach the free of the file's slot");
    engine.platform.kill(cleaner.caller.proc_);
    engine.reap_owner(&reaper.caller, cleaner.caller.proc_, cleaner.caller.proc_gen, false);
    engine.reap_owner(&reaper.caller, proc, proc_gen, false);
    assert!(info(engine, &mut reaper, 170).is_none(), "file 170 is still deleting");
    let handle = open(engine, &mut reaper, &oreq(170, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(close(engine, &mut reaper, handle).1.flags, 0);
    engine.check().unwrap();
}

/// S3.5 (MS-FSA 2.1.5.5 phase 1): the close of a delete-on-close directory
/// that the server found not empty marks no delete, so the directory takes
/// opens again. An empty one is deleted. The flag fits only an open of a
/// directory itself.
#[test]
fn a_directory_that_is_not_empty_stays_at_its_close() {
    let region = env("del-not-empty");
    let engine = &region.engine;
    let mut smb = who(engine);
    let directory = |ino, cookie| {
        let mut req = doc(ino, cookie);
        req.flags |= OPEN_DIR;
        req
    };
    let mut closed = CloseRes::default();
    let handle = open(engine, &mut smb, &directory(180, 7)).1.handle;
    let status = engine.close_not_empty(&smb.caller, &mut smb.scratch, handle, &mut closed);
    assert_eq!((status, closed.flags), (TNL_OK, 0));
    assert!(info(engine, &mut smb, 180).is_none());
    let handle = open(engine, &mut smb, &directory(180, 8)).1.handle;
    let (status, closed) = close(engine, &mut smb, handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 8));
    assert_eq!(finish(engine, &mut smb, 180, 8), TNL_OK);
    let mut closed = CloseRes::default();
    let handle = open(engine, &mut smb, &doc(181, 9)).1.handle;
    let status = engine.close_not_empty(&smb.caller, &mut smb.scratch, handle, &mut closed);
    assert_eq!(status, TNL_INVALID);
    let (status, closed) = close(engine, &mut smb, handle);
    assert_eq!((status, closed.flags), (TNL_OK, CLOSE_DELETE));
    assert_eq!(finish(engine, &mut smb, 181, 9), TNL_OK);
    engine.check().unwrap();
}
