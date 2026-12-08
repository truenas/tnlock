// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check the opens below a directory (S3.9) and the paths a
//! rename moves (S11.1). MS-FSA 2.1.5.15.12 refuses a directory's rename
//! while a file below it is open, and 2.1.4.2 first breaks the handle
//! caching there.

mod common;
use common::*;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::below::path_at;
use tnl_core::layout::{GRANT_FLAG_RECALL, LENS_CUT, MOVE_RING, TABLE_OPEN};
use tnl_core::names::Names;
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Scratch};

/// Opens `req` with path `file_path`.
fn open_at(engine: &SimEngine, who: &mut Who, req: &OpenArgs, file_path: &str) -> (i32, OpenRes) {
    open_named(engine, who, req, &Names { path: file_path.as_bytes(), tag: b"t" })
}

/// Calls tnl_open_below and gives its result, count and token.
fn below(engine: &SimEngine, who: &mut Who, dir: &str, flags: u32) -> (i32, u64, u64) {
    let (mut count, mut token) = (0, 0);
    let status = engine.open_below(
        &who.caller,
        &mut who.scratch,
        dir.as_bytes(),
        flags,
        &mut count,
        &mut token,
    );
    (status, count, token)
}

fn moved(
    engine: &SimEngine,
    who: &mut Who,
    file: Option<u64>,
    old: &str,
    new: &str,
    flags: u32,
) -> i32 {
    let file_id = file.map(fid);
    engine.path_moved(
        &who.caller,
        &mut who.scratch,
        file_id.as_ref(),
        old.as_bytes(),
        new.as_bytes(),
        flags,
    )
}

/// The paths of file `ino`'s opens, sorted.
fn paths(engine: &SimEngine, ino: u64) -> Vec<String> {
    let id = fid(ino);
    let file = engine.find_file(0, engine.file_place(&id).0, &id);
    let mut found = Vec::new();
    let mut open = if file == 0 { 0 } else { engine.file(file).opens.load(Relaxed) };
    while engine.valid_idx(TABLE_OPEN, open) {
        found.push(String::from_utf8_lossy(&engine.open_path(0, open)).into_owned());
        open = engine.open_s(open).next.load(Relaxed);
    }
    found.sort();
    found
}

fn posix(ino: u64) -> OpenArgs {
    let mut req = oreq(ino, TNL_READ, SHARE_ALL);
    req.flags |= OPEN_POSIX;
    req
}

/// An NFS4 OPEN for read by client `key`, which asks for a read delegation.
fn nfs(ino: u64, key: u64) -> OpenArgs {
    let req = OpenReq {
        file: fid(ino),
        client: keys(key).0,
        ..OpenReq::nfs4(Nfs4Open { share_access: 1 | 0x0100, share_deny: 0 })
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    args
}

/// The request of a LOCAL open `open` of file `ino`.
fn local_req(ino: u64, open: LocalOpen) -> OpenReq {
    OpenReq { file: fid(ino), ..OpenReq::local(open) }
}

/// The engine's open of request `req`.
fn args_of(req: &OpenReq) -> OpenArgs {
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(req, &mut args), TNL_OK);
    args
}

/// A LOCAL open for read of file `ino`.
fn local(ino: u64) -> OpenArgs {
    args_of(&local_req(ino, LocalOpen { access: TNL_READ, ..LocalOpen::default() }))
}

/// Opens `req` at `file_path`, which a lookup found after the server read
/// the count `moves` (S11.1).
fn open_seen(
    engine: &SimEngine,
    who: &mut Who,
    req: &OpenArgs,
    file_path: &str,
    moves: u64,
) -> (i32, OpenRes) {
    open_at(engine, who, &OpenArgs { moves, ..*req }, file_path)
}

/// Calls tnl_path_moving for file `ino` and gives its result and token.
fn moving(engine: &SimEngine, who: &mut Who, ino: u64, new: &str) -> (i32, u64) {
    let mut token = 0;
    let status =
        engine.path_moving(&who.caller, &mut who.scratch, &fid(ino), new.as_bytes(), &mut token);
    (status, token)
}

/// Calls tnl_open_set_path and gives its result and token.
fn set_path(engine: &SimEngine, who: &mut Who, handle: u64, path: &str, moves: u64) -> (i32, u64) {
    let mut token = 0;
    let path = Some(path.as_bytes());
    let status =
        engine.set_name(&who.caller, &mut who.scratch, handle, path, None, moves, &mut token);
    (status, token)
}

/// Calls tnl_open_set_tag.
fn set_tag(engine: &SimEngine, who: &mut Who, handle: u64, tag: &str) -> i32 {
    engine.set_name(&who.caller, &mut who.scratch, handle, None, Some(tag.as_bytes()), 0, &mut 0)
}

/// The path, tag and cut mark that the first open of file `ino` stores.
fn stored(engine: &SimEngine, ino: u64) -> (String, String, bool) {
    let id = fid(ino);
    let open = engine.file(engine.find_file(0, engine.file_place(&id).0, &id)).opens.load(Relaxed);
    let mut buf = Vec::new();
    let (path_len, tag_len) = engine.names_read(0, open, &mut buf);
    let (path, tag) = buf.split_at(path_len as usize);
    let cut = engine.open_s(open).name_lens.load(Relaxed) & LENS_CUT != 0;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (text(path), text(&tag[..tag_len as usize]), cut)
}

/// The paths that a listing shows for the opens of file `ino`.
fn listed(engine: &SimEngine, who: &Who, ino: u64) -> Vec<String> {
    let mut found = Vec::new();
    let status = engine.file_list(&who.caller, &fid(ino), LIST_OPENS, &mut |row| {
        for i in 0..row.info.opens as usize {
            let path = unsafe { (*row.opens.add(i)).path };
            let bytes =
                unsafe { std::slice::from_raw_parts(path.data as *const u8, path.len as _) };
            found.push(String::from_utf8_lossy(bytes).into_owned());
        }
        0
    });
    assert_eq!(status, TNL_OK);
    found
}

#[test]
fn a_path_is_below_a_directory_only_past_a_slash() {
    assert_eq!(path_at(b"/s/d", b"/s/d/a", false), Some(4));
    assert_eq!(path_at(b"/s/d", b"/s/d", false), Some(4));
    assert_eq!(path_at(b"/s/d/", b"/s/d/a", false), Some(4));
    assert_eq!(path_at(b"/s/d", b"/s/dx/a", false), None);
    assert_eq!(path_at(b"/s/d", b"/s", false), None);
    assert_eq!(path_at(b"/s/d", b"/S/D/a", false), None);
    assert_eq!(path_at(b"/", b"/a", false), Some(0));
    assert_eq!(path_at(b"/s/d", b"/S/D/a", true), Some(4));
    assert_eq!(path_at(b"/s/d", b"/S/DX/a", true), None);
}

/// Without case, names compare as tnl_name_key folds them (S3.8), and the
/// place returned is in the path's own bytes.
#[test]
fn caseless_paths_fold_as_name_keys_do() {
    // U+017F, the long s, has S for its upper case and takes two bytes.
    assert_eq!(path_at("/a/s".as_bytes(), "/a/\u{17f}/x".as_bytes(), true), Some(5));
    assert_eq!(path_at("/a/ss".as_bytes(), "/a/S\u{17f}/x".as_bytes(), true), Some(6));
    assert_eq!(
        path_at("/a/\u{e9}t\u{e9}".as_bytes(), "/A/\u{c9}T\u{c9}/x".as_bytes(), true),
        Some(8)
    );
    assert_eq!(path_at("/a/s".as_bytes(), "/a/\u{17f}x/y".as_bytes(), true), None);
    assert_eq!(path_at("/a/s".as_bytes(), "/a/\u{17f}".as_bytes(), false), None);
    assert_eq!(path_at(b"/a/\xff", b"/A/\xff/b", true), Some(4));
    assert_eq!(path_at(b"/a/\xff", b"/A/\xfe/b", true), None);
}

/// POSIX-FSA 2.1.3.1: opens below ignore POSIX opens, and NFS4 opens are
/// POSIX opens (S3.0). The directory's own opens are not below it.
#[test]
fn only_windows_opens_below_count() {
    let region = env("below-count");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/d/a").0, TNL_OK);
    assert_eq!(
        open_at(engine, &mut owner_a, &oreq(2, TNL_READ, SHARE_ALL), "/s/d/sub/b").0,
        TNL_OK
    );
    assert_eq!(open_at(engine, &mut owner_a, &posix(3), "/s/d/p").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &nfs(4, 1), "/s/d/n").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(5, TNL_READ, SHARE_ALL), "/s/dx/c").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(6, TNL_READ, SHARE_ALL), "/s/d").0, TNL_OK);
    assert_eq!(open(engine, &mut owner_a, &oreq(7, TNL_READ, SHARE_ALL)).0, TNL_OK);
    assert_eq!(below(engine, &mut owner_b, "/s/d", 0), (TNL_OK, 2, 0));
    assert_eq!(below(engine, &mut owner_b, "/s/d/sub", BELOW_BREAK), (TNL_OK, 1, 0));
    assert_eq!(below(engine, &mut owner_b, "/s/D", 0), (TNL_OK, 0, 0));
    assert_eq!(below(engine, &mut owner_b, "/s/D", NAME_CASELESS), (TNL_OK, 2, 0));
    assert_eq!(below(engine, &mut owner_b, "", 0).0, TNL_INVALID);
    assert_eq!(below(engine, &mut owner_b, "/s", 0x8).0, TNL_INVALID);
    engine.check().unwrap();
}

/// MS-FSA 2.1.4.2 and note 186: the rename breaks handle caching below,
/// waits for the ack, and counts again. The open that stays still counts.
#[test]
fn the_break_takes_handle_caching_and_waits_for_the_ack() {
    let region = env("below-break");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let res = open_at(
        engine,
        &mut owner_a,
        &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE),
        "/s/d/a",
    )
    .1;
    assert_eq!(res.granted, CACHE_READ_HANDLE);
    let (status, count, token) = below(engine, &mut owner_b, "/s/d", BELOW_BREAK);
    assert_eq!((status, count), (TNL_BREAK_PENDING, 1));
    assert_ne!(token, 0);
    let got: Vec<_> = breaks(engine, &owner_a).into_iter().map(|x| (x.0, x.1, x.2)).collect();
    assert_eq!(got, vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK)]);
    assert_eq!(below(engine, &mut owner_b, "/s/d", BELOW_BREAK).0, TNL_BREAK_PENDING);
    assert!(breaks(engine, &owner_a).is_empty(), "a second event for one break");
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_READ), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![token]);
    assert_eq!(below(engine, &mut owner_b, "/s/d", BELOW_BREAK), (TNL_OK, 1, 0));
    assert_eq!(close(engine, &mut owner_a, res.handle).0, TNL_OK);
    assert_eq!(below(engine, &mut owner_b, "/s/d", BELOW_BREAK), (TNL_OK, 0, 0));
    engine.check().unwrap();
}

/// MS-FSA 2.1.4.2 breaks a batch oplock below, and spares an oplock without
/// handle caching and a lease without it.
#[test]
fn a_batch_oplock_below_breaks_and_a_read_lease_does_not() {
    let region = env("below-oplock");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let mut req = lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
    req.flags |= OPEN_OPLOCK;
    assert_eq!(open_at(engine, &mut owner_a, &req, "/s/d/a").1.granted, CACHE_ALL);
    let res =
        open_at(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 2, CACHE_READ), "/s/d/b").1;
    assert_eq!(res.granted, CACHE_READ);
    assert_eq!(below(engine, &mut owner_b, "/s/d", BELOW_BREAK).0, TNL_BREAK_PENDING);
    let got: Vec<_> = breaks(engine, &owner_a).into_iter().map(|x| (x.0, x.1)).collect();
    assert_eq!(got, vec![(CACHE_ALL, 0)]);
    assert_eq!(grant(engine, 2, 2).map(|g| (g.0, g.2)), Some((CACHE_READ, false)));
    engine.check().unwrap();
}

/// MS-SMB2 3.3.4.7: an orphan cannot ack a break, so an orphan below whose
/// grant loses handle caching goes, and the rename does not wait for it.
#[test]
fn an_orphan_below_with_handle_caching_goes() {
    let region = env("below-orphan");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let req = durable(lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE), 5);
    assert_eq!(open_at(engine, &mut owner_a, &req, "/s/d/a").1.granted, CACHE_READ_HANDLE);
    engine.reap_owner(&owner_b.caller, owner_a.caller.proc_, owner_a.caller.proc_gen, true);
    assert_eq!(info(engine, &mut owner_b, 1).map(|i| i.orphans), Some(1));
    assert_eq!(below(engine, &mut owner_b, "/s/d", 0), (TNL_OK, 1, 0), "an orphan is an open");
    assert_eq!(below(engine, &mut owner_b, "/s/d", BELOW_BREAK), (TNL_OK, 0, 0));
    assert!(info(engine, &mut owner_b, 1).is_none());
    engine.check().unwrap();
}

/// RFC 8881 10.4.4 recalls a delegation below a renamed directory only
/// where open files deny the rename, and NFS4 opens deny none.
#[test]
fn delegations_below_are_not_recalled() {
    let region = env("below-deleg");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(open_at(engine, &mut owner_a, &nfs(1, 1), "/s/d/a").1.granted, CACHE_READ);
    assert_eq!(below(engine, &mut owner_b, "/s/d", BELOW_BREAK), (TNL_OK, 0, 0));
    let id = fid(1);
    let (bucket, stripe) = engine.file_place(&id);
    let client = keys(1).0;
    let grant =
        engine.find_grant(0, stripe, engine.find_file(0, bucket, &id), &client, &client, true);
    assert_ne!(grant, 0, "the delegation went");
    let grant_slot = engine.grant(grant);
    assert_eq!(grant_slot.state.load(Relaxed), CACHE_READ);
    assert_ne!(grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL, 0);
    assert!(breaks(engine, &owner_a).is_empty());
    engine.check().unwrap();
}

/// A directory's rename moves the paths of its own opens, of the opens
/// below it and of a delete pending below it. Paths that only start with
/// the same bytes stay.
#[test]
fn a_moved_directory_takes_the_paths_below_it() {
    let region = env("below-move");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/d").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(2, TNL_READ, SHARE_ALL), "/s/d/a").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &posix(3), "/s/d/sub/b").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(4, TNL_READ, SHARE_ALL), "/s/dx/c").0, TNL_OK);
    let handle =
        open_at(engine, &mut owner_a, &oreq(5, TNL_DELETE, SHARE_ALL), "/s/d/gone").1.handle;
    assert_eq!(set_delete(engine, &mut owner_a, handle, true).0, TNL_OK);
    assert_eq!(moved(engine, &mut owner_b, None, "/s/d", "/s/e", 0), TNL_OK);
    assert_eq!(paths(engine, 1), ["/s/e"]);
    assert_eq!(paths(engine, 2), ["/s/e/a"]);
    assert_eq!(paths(engine, 3), ["/s/e/sub/b"]);
    assert_eq!(paths(engine, 4), ["/s/dx/c"]);
    assert_eq!(below(engine, &mut owner_b, "/s/e", 0), (TNL_OK, 2, 0));
    assert_eq!(below(engine, &mut owner_b, "/s/d", 0), (TNL_OK, 0, 0));
    let (status, closed, path) = close_path(engine, &mut owner_a, handle);
    assert_eq!((status, closed.flags & CLOSE_DELETE), (TNL_OK, CLOSE_DELETE));
    assert_eq!(path, b"/s/e/gone");
    engine.check().unwrap();
}

/// A file's rename moves only that file's opens at the old path, and those
/// of its streams. An open through another link keeps its path.
#[test]
fn a_moved_file_takes_only_its_own_opens() {
    let region = env("below-file");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    assert_eq!(open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/x").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/link").0, TNL_OK);
    let mut req = oreq(1, TNL_READ, SHARE_ALL);
    req.file.stream = 77;
    assert_eq!(open_at(engine, &mut owner_a, &req, "/s/x").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(2, TNL_READ, SHARE_ALL), "/s/x").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(3, TNL_READ, SHARE_ALL), "/s/x/y").0, TNL_OK);
    assert_eq!(moved(engine, &mut owner_b, Some(1), "/s/x", "/s/z", 0), TNL_OK);
    assert_eq!(paths(engine, 1), ["/s/link", "/s/z"]);
    let stream_file = FileId { stream: 77, ..fid(1) };
    let file = engine.find_file(0, engine.file_place(&stream_file).0, &stream_file);
    assert_eq!(engine.open_path(0, engine.file(file).opens.load(Relaxed)), b"/s/z");
    assert_eq!(paths(engine, 2), ["/s/x"]);
    assert_eq!(paths(engine, 3), ["/s/x/y"]);
    engine.check().unwrap();
}

/// A moved path keeps the open's tag. One that would pass TNL_PATH_MAX keeps
/// its longest part that ends at a `/`, marked as cut. Without case, the
/// rest of the path keeps its own bytes. A later move or a new tag keeps
/// the mark, and a new path ends it.
#[test]
fn a_move_keeps_tags_and_cuts_paths_too_long() {
    let region = env("below-long");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let deep = format!("/s/d/{}", "n".repeat(7000));
    let handle = open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), &deep).1.handle;
    assert_eq!(open_at(engine, &mut owner_a, &oreq(2, TNL_READ, SHARE_ALL), "/S/D/Keep").0, TNL_OK);
    let long = format!("/s/{}", "m".repeat(1500));
    assert_eq!(moved(engine, &mut owner_b, None, "/s/d", &long, NAME_CASELESS), TNL_OK);
    assert_eq!(stored(engine, 1), (format!("{}/", long), "t".into(), true));
    assert_eq!(stored(engine, 2), (format!("{}/Keep", long), "t".into(), false));
    assert_eq!(moved(engine, &mut owner_b, None, "/s", "/t", 0), TNL_OK);
    let long = format!("/t/{}", "m".repeat(1500));
    assert_eq!(stored(engine, 1), (format!("{}/", long), "t".into(), true));
    assert_eq!(set_tag(engine, &mut owner_a, handle, "u"), TNL_OK);
    assert_eq!(stored(engine, 1), (format!("{}/", long), "u".into(), true));
    assert_eq!(set_path(engine, &mut owner_a, handle, "/t/f", 0), (TNL_OK, 0));
    assert_eq!(stored(engine, 1), ("/t/f".into(), "u".into(), false));
    assert_eq!(moved(engine, &mut owner_b, None, "", "/x", 0), TNL_INVALID);
    assert_eq!(moved(engine, &mut owner_b, None, "/s", "/x", 0x4), TNL_INVALID);
    engine.check().unwrap();
}

/// S3.9: a rename hold makes a new Windows open below the directory wait
/// until the rename is done. The holder's own opens, POSIX, NFS4 and
/// unnamed opens, and opens beside the directory go on.
#[test]
fn a_rename_hold_makes_windows_opens_below_wait() {
    let region = env("below-hold");
    let engine = &region.engine;
    let (mut owner_a, mut owner_c) = (who(engine), who(engine));
    assert_eq!(below(engine, &mut owner_c, "/s/d", BELOW_HOLD), (TNL_OK, 0, 0));
    let (status, res) = open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/d/a");
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(res.token, 0);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(2, TNL_READ, SHARE_ALL), "/s/dx/a").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &posix(3), "/s/d/p").0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &nfs(4, 1), "/s/d/n").0, TNL_OK);
    assert_eq!(open(engine, &mut owner_a, &oreq(5, TNL_READ, SHARE_ALL)).0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_c, &oreq(6, TNL_READ, SHARE_ALL), "/s/d/own").0, TNL_OK);
    engine.check().unwrap();
    assert_eq!(moved(engine, &mut owner_c, None, "/s/d", "/s/e", 0), TNL_OK);
    assert_eq!(retries(engine, &owner_a), vec![res.token]);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/e/a").0, TNL_OK);
    assert_eq!(paths(engine, 6), ["/s/e/own"]);
    assert_eq!(paths(engine, 3), ["/s/e/p"]);
    assert_eq!(engine.open_below_end(&owner_c.caller, &mut owner_c.scratch), TNL_NOT_FOUND);
    engine.check().unwrap();
}

/// S3.9: the hold begins before the count, so a Windows open below either
/// counts or waits. A hold ends while acks are due, so no open waits as
/// long as a break may take.
#[test]
fn a_hold_counts_what_came_before_and_ends_while_acks_are_due() {
    let region = env("below-hold-ack");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    let res = open_at(
        engine,
        &mut owner_a,
        &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE),
        "/s/d/a",
    )
    .1;
    assert_eq!(res.granted, CACHE_READ_HANDLE);
    assert_eq!(below(engine, &mut owner_c, "/s/d", BELOW_BREAK | BELOW_HOLD).0, TNL_BREAK_PENDING);
    assert_eq!(open_at(engine, &mut owner_b, &oreq(2, TNL_READ, SHARE_ALL), "/s/d/b").0, TNL_OK);
    assert_eq!(ack(engine, &mut owner_a, 1, 1, CACHE_READ), TNL_OK);
    assert_eq!(below(engine, &mut owner_c, "/s/d", BELOW_BREAK | BELOW_HOLD), (TNL_OK, 2, 0));
    assert_eq!(
        open_at(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL), "/s/d/c").0,
        TNL_BREAK_PENDING
    );
    assert_eq!(engine.open_below_end(&owner_c.caller, &mut owner_c.scratch), TNL_OK);
    assert_eq!(open_at(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL), "/s/d/c").0, TNL_OK);
    engine.check().unwrap();
}

/// S3.9: a hold reserves its directory's key (S3.8), so a second rename of
/// the directory waits for the first.
#[test]
fn a_second_rename_of_a_directory_waits_for_the_first() {
    let region = env("below-hold-two");
    let engine = &region.engine;
    let (mut owner_c, mut owner_d) = (who(engine), who(engine));
    assert_eq!(below(engine, &mut owner_c, "/s/d", BELOW_HOLD).0, TNL_OK);
    let (status, _, token) = below(engine, &mut owner_d, "/s/d/", BELOW_HOLD);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(engine.open_below_end(&owner_c.caller, &mut owner_c.scratch), TNL_OK);
    assert_eq!(retries(engine, &owner_d), vec![token]);
    assert_eq!(below(engine, &mut owner_d, "/s/d", BELOW_HOLD).0, TNL_OK);
    assert_eq!(engine.open_below_end(&owner_d.caller, &mut owner_d.scratch), TNL_OK);
    engine.check().unwrap();
}

/// S3.9: a hold ends with its context. An open that waits for a holder
/// whose process died ends that owner and goes on (S1.5).
#[test]
fn a_hold_ends_with_its_context_or_its_dead_owner() {
    let region = env("below-hold-end");
    let engine = &region.engine;
    // The engine's own process, the last attached, never dies.
    let (mut owner_b, mut owner_a, owner_c) = (who(engine), who(engine), who(engine));
    let (ctx, ctx_gen) =
        engine.ctx_attach(owner_c.caller.proc_, owner_c.caller.proc_gen).expect("ctx");
    let mut other_ctx = Who {
        caller: Caller::new(owner_c.caller.proc_, owner_c.caller.proc_gen, ctx, ctx_gen),
        scratch: Scratch::new(),
    };
    assert_eq!(below(engine, &mut other_ctx, "/s/d", BELOW_HOLD).0, TNL_OK);
    assert_eq!(
        open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/d/a").0,
        TNL_BREAK_PENDING
    );
    engine.ctx_detach(&other_ctx.caller, ctx, ctx_gen);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/d/a").0, TNL_OK);
    engine.check().unwrap();
    assert_eq!(below(engine, &mut owner_b, "/s/f", BELOW_HOLD).0, TNL_OK);
    engine.platform.kill(owner_b.caller.proc_);
    // An owner that answered alive is taken as alive for a short while.
    let start = Instant::now();
    while open_at(engine, &mut owner_a, &oreq(2, TNL_READ, SHARE_ALL), "/s/f/x").0 != TNL_OK {
        assert!(start.elapsed() < Duration::from_secs(2), "the dead holder still holds");
        std::thread::sleep(Duration::from_millis(5));
    }
    engine.check().unwrap();
}

/// S3.9: a move ends the mover's hold of the directory even when the two
/// calls differ in TNL_NAME_CASELESS, because the hold's key is folded as
/// the hold asked.
#[test]
fn a_move_ends_the_hold_when_the_caseless_flags_differ() {
    let region = env("below-hold-flags");
    let engine = &region.engine;
    let (mut owner_a, mut owner_c) = (who(engine), who(engine));
    for (hold_flags, move_flags) in [(NAME_CASELESS, 0), (0, NAME_CASELESS)] {
        assert_eq!(below(engine, &mut owner_c, "/s/d", BELOW_HOLD | hold_flags).0, TNL_OK);
        assert_eq!(moved(engine, &mut owner_c, None, "/s/d", "/s/e", move_flags), TNL_OK);
        let (status, res) = open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/d/a");
        assert_eq!(
            status, TNL_OK,
            "a hold with flags {:#x} outlived a move with flags {:#x}",
            hold_flags, move_flags
        );
        assert_eq!(close(engine, &mut owner_a, res.handle).0, TNL_OK);
        assert_eq!(engine.open_below_end(&owner_c.caller, &mut owner_c.scratch), TNL_NOT_FOUND);
    }
    engine.check().unwrap();
}

/// S11.1: an open whose server looked its path up before a directory's
/// move gets TNL_MOVED and records nothing, whatever its kind. A lookup
/// after the move finds the new path.
#[test]
fn opens_looked_up_before_a_move_get_moved() {
    let region = env("below-moved-kinds");
    let engine = &region.engine;
    let (mut opener, mut mover) = (who(engine), who(engine));
    let seen = engine.moves();
    assert_ne!(seen, 0);
    assert_eq!(moved(engine, &mut mover, None, "/s/d", "/s/e", 0), TNL_OK);
    let io = LocalOpen { access: TNL_READ, len: 9, ..LocalOpen::default() };
    let io = args_of(&OpenReq { flags: OPEN_IO, ..local_req(5, io) });
    let kinds = [oreq(1, TNL_READ, SHARE_ALL), posix(2), nfs(3, 1), local(4), io];
    for (ino, req) in (1..).zip(kinds) {
        let (status, res) = open_seen(engine, &mut opener, &req, "/s/d/x", seen);
        assert_eq!((status, res.handle), (TNL_MOVED, 0), "open {}", ino);
        assert!(paths(engine, ino).is_empty(), "open {} was recorded", ino);
        assert_eq!(open_seen(engine, &mut opener, &req, "/s/e/x", engine.moves()).0, TNL_OK);
        assert_eq!(paths(engine, ino), ["/s/e/x"]);
    }
    engine.check().unwrap();
}

/// MS-SMB2 3.3.1.4: a rename of a directory breaks the handle caching of
/// the leases below it. A POSIX open that the server looked up during an
/// earlier rename is found below the directory's new name.
#[test]
fn a_second_rename_breaks_a_posix_open_made_during_the_first() {
    let region = env("below-moved-posix");
    let engine = &region.engine;
    let (mut opener, mut first, mut second) = (who(engine), who(engine), who(engine));
    assert_eq!(below(engine, &mut first, "/s/d", BELOW_BREAK | BELOW_HOLD), (TNL_OK, 0, 0));
    let seen = engine.moves();
    assert_eq!(moved(engine, &mut first, None, "/s/d", "/s/e", 0), TNL_OK);
    let mut req = lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
    req.flags |= OPEN_POSIX;
    assert_eq!(open_seen(engine, &mut opener, &req, "/s/d/a", seen).0, TNL_MOVED);
    let (status, res) = open_seen(engine, &mut opener, &req, "/s/e/a", engine.moves());
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ_HANDLE));
    let status = below(engine, &mut second, "/s/e", BELOW_BREAK | BELOW_HOLD).0;
    assert_eq!(status, TNL_BREAK_PENDING, "the lease below /s/e kept handle caching");
    let got: Vec<_> = breaks(engine, &opener).into_iter().map(|x| (x.0, x.1)).collect();
    assert_eq!(got, vec![(CACHE_READ_HANDLE, CACHE_READ)]);
    engine.check().unwrap();
}

/// MS-FSA 2.1.5.15.12 refuses a directory's rename while a file below it
/// is open. So a move into a held directory waits, and the hold of the
/// rename that starts again counts the moved open. A move beside the
/// directory goes on.
#[test]
fn a_move_into_a_held_directory_waits() {
    let region = env("below-move-into-hold");
    let engine = &region.engine;
    let (mut opener, mut holder, mut mover) = (who(engine), who(engine), who(engine));
    assert_eq!(open_at(engine, &mut opener, &oreq(2, TNL_READ, SHARE_ALL), "/t/f").0, TNL_OK);
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_BREAK | BELOW_HOLD), (TNL_OK, 0, 0));
    let (status, token) = moving(engine, &mut mover, 2, "/s/d/f");
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(moving(engine, &mut mover, 2, "/s/dx/f").0, TNL_OK);
    assert_eq!(moving(engine, &mut mover, 2, "").0, TNL_OK);
    engine.check().unwrap();
    // The holder's rename fails.
    assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
    assert_eq!(retries(engine, &mover), vec![token]);
    assert_eq!(moving(engine, &mut mover, 2, "/s/d/f").0, TNL_OK);
    assert_eq!(moved(engine, &mut mover, Some(2), "/t/f", "/s/d/f", 0), TNL_OK);
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_BREAK | BELOW_HOLD), (TNL_OK, 1, 0));
    assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
    engine.check().unwrap();
}

/// S3.9: a hold waits for a move already announced into its directory.
/// It ends while it waits, and counts again once the move is done, as
/// NTFS counts again after a wait (MS-FSA 2.1.5.15.12, note 186). A move
/// announced beside the directory does not hold it back.
#[test]
fn a_hold_waits_for_a_move_announced_into_its_directory() {
    let region = env("below-hold-announced");
    let engine = &region.engine;
    let (mut opener, mut holder, mut mover) = (who(engine), who(engine), who(engine));
    assert_eq!(open_at(engine, &mut opener, &oreq(3, TNL_READ, SHARE_ALL), "/t/g").0, TNL_OK);
    assert_eq!(moving(engine, &mut mover, 3, "/s/dx/g").0, TNL_OK);
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_HOLD), (TNL_OK, 0, 0));
    assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
    assert_eq!(moving(engine, &mut mover, 3, "/s/d/g").0, TNL_OK);
    let (status, _, token) = below(engine, &mut holder, "/s/d", BELOW_BREAK | BELOW_HOLD);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(open_at(engine, &mut opener, &oreq(4, TNL_READ, SHARE_ALL), "/s/d/z").0, TNL_OK);
    engine.check().unwrap();
    assert_eq!(moved(engine, &mut mover, Some(3), "/t/g", "/s/d/g", 0), TNL_OK);
    assert_eq!(retries(engine, &holder), vec![token]);
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_BREAK | BELOW_HOLD), (TNL_OK, 2, 0));
    assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
    // A directory's move takes the opens of every stripe below it.
    for ino in 10..30 {
        let req = oreq(ino, TNL_READ, SHARE_ALL);
        assert_eq!(open_at(engine, &mut opener, &req, &format!("/t/x/{}", ino)).0, TNL_OK);
    }
    assert_eq!(moving(engine, &mut mover, 9, "/s/d/x").0, TNL_OK);
    let (status, _, token) = below(engine, &mut holder, "/s/d", BELOW_HOLD);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(moved(engine, &mut mover, None, "/t/x", "/s/d/x", 0), TNL_OK);
    assert_eq!(retries(engine, &holder), vec![token]);
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_HOLD), (TNL_OK, 22, 0));
    assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
    engine.check().unwrap();
}

/// S3.9: while a hold lasts, no Windows open comes below its directory.
/// One thread moves a directory with an open below it in and out of the
/// held one, and the other holds it over and over. A count taken during a
/// hold never rises above the hold's own.
#[test]
fn a_held_count_stays_while_a_directory_moves_in_and_out() {
    const ROUNDS: u32 = 1000;
    const LIMIT: Duration = Duration::from_secs(20);
    let region = env("below-hold-moves");
    let engine = &region.engine;
    let (mut opener, mover, holder) = (who(engine), who(engine), who(engine));
    for ino in 40..48 {
        let req = oreq(ino, TNL_READ, SHARE_ALL);
        assert_eq!(open_at(engine, &mut opener, &req, &format!("/t/x/{}", ino)).0, TNL_OK);
    }
    let start = Instant::now();
    let wait = |who: &Who, token: u64| {
        while !retries(engine, who).contains(&token) {
            assert!(start.elapsed() < LIMIT, "no retry came");
            std::thread::sleep(Duration::from_micros(100));
        }
    };
    std::thread::scope(|scope| {
        let mut mover = mover;
        scope.spawn(move || {
            for round in 0..ROUNDS {
                let (from, to) =
                    if round % 2 == 0 { ("/t/x", "/s/d/x") } else { ("/s/d/x", "/t/x") };
                loop {
                    let (status, token) = moving(engine, &mut mover, 39, to);
                    if status == TNL_OK {
                        break;
                    }
                    assert_eq!(status, TNL_BREAK_PENDING);
                    wait(&mover, token);
                }
                // The rename itself.
                std::thread::sleep(Duration::from_micros(50));
                assert_eq!(moved(engine, &mut mover, None, from, to, 0), TNL_OK);
            }
        });
        let mut holder = holder;
        scope.spawn(move || {
            for _ in 0..ROUNDS {
                let (status, held, token) = below(engine, &mut holder, "/s/d", BELOW_HOLD);
                if status == TNL_BREAK_PENDING {
                    wait(&holder, token);
                    continue;
                }
                assert_eq!(status, TNL_OK);
                let now = below(engine, &mut holder, "/s/d", 0).1;
                assert!(now <= held, "{} opens below a hold that counted {}", now, held);
                assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
            }
        });
    });
    engine.check().unwrap();
}

/// S3.9: a rename whose move into another held directory waits ends its
/// own hold first. So two renames of directories into each other's
/// directory both finish.
#[test]
fn renames_that_cross_both_finish() {
    let region = env("below-cross");
    let engine = &region.engine;
    let (mut left, mut right) = (who(engine), who(engine));
    assert_eq!(below(engine, &mut left, "/a", BELOW_BREAK | BELOW_HOLD).0, TNL_OK);
    assert_eq!(below(engine, &mut right, "/b", BELOW_BREAK | BELOW_HOLD).0, TNL_OK);
    let (status, token) = moving(engine, &mut left, 10, "/b/a");
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(moving(engine, &mut right, 11, "/a/b").0, TNL_OK);
    assert_eq!(moved(engine, &mut right, None, "/b", "/a/b", 0), TNL_OK);
    assert_eq!(retries(engine, &left), vec![token]);
    assert_eq!(below(engine, &mut left, "/a", BELOW_BREAK | BELOW_HOLD).0, TNL_OK);
    assert_eq!(moving(engine, &mut left, 10, "/b/a").0, TNL_OK);
    assert_eq!(moved(engine, &mut left, None, "/a", "/b/a", 0), TNL_OK);
    engine.check().unwrap();
}

/// S3.9: renames that cross over and over, from two threads that wait for
/// their retries, all finish. Either side's hold or move may wait for the
/// other's, and starts its rename again after.
#[test]
fn renames_that_cross_from_two_threads_finish() {
    const ROUNDS: u32 = 200;
    const LIMIT: Duration = Duration::from_secs(20);
    let region = env("below-cross-threads");
    let engine = &region.engine;
    let sides = [(who(engine), "/l", 20, "/r/l"), (who(engine), "/r", 21, "/l/r")];
    let start = Instant::now();
    std::thread::scope(|scope| {
        for (mut side, dir, ino, into) in sides {
            scope.spawn(move || {
                for _ in 0..ROUNDS {
                    loop {
                        assert!(start.elapsed() < LIMIT, "the renames stalled");
                        let (mut status, _, mut token) = below(engine, &mut side, dir, BELOW_HOLD);
                        if status == TNL_OK {
                            (status, token) = moving(engine, &mut side, ino, into);
                        }
                        if status == TNL_OK {
                            assert_eq!(moved(engine, &mut side, None, dir, dir, 0), TNL_OK);
                            break;
                        }
                        assert_eq!(status, TNL_BREAK_PENDING);
                        while !retries(engine, &side).contains(&token) {
                            assert!(start.elapsed() < LIMIT, "no retry came");
                            std::thread::sleep(Duration::from_micros(200));
                        }
                    }
                }
            });
        }
    });
    engine.check().unwrap();
}

/// S11.1: the ring keeps MOVE_RING moves. An open whose count the ring no
/// longer reaches back to gets TNL_MOVED, wherever its path is.
#[test]
fn a_full_ring_gives_moved() {
    let region = env("below-ring");
    let engine = &region.engine;
    let (mut opener, mut mover) = (who(engine), who(engine));
    let seen = engine.moves();
    for k in 0..MOVE_RING as u64 - 1 {
        let (old, new) = (format!("/x/{}", k), format!("/y/{}", k));
        assert_eq!(moved(engine, &mut mover, Some(100 + k), &old, &new, 0), TNL_OK);
    }
    assert_eq!(moved(engine, &mut mover, None, "/u", "/v", 0), TNL_OK);
    let req = oreq(1, TNL_READ, SHARE_ALL);
    let (status, res) = open_seen(engine, &mut opener, &req, "/s/q", seen);
    assert_eq!(status, TNL_OK, "the ring holds every move since the count");
    assert_eq!(close(engine, &mut opener, res.handle).0, TNL_OK);
    assert_eq!(moved(engine, &mut mover, Some(99), "/x/z", "/y/z", 0), TNL_OK);
    assert_eq!(open_seen(engine, &mut opener, &req, "/s/q", seen).0, TNL_MOVED);
    assert_eq!(open_seen(engine, &mut opener, &req, "/s/q", engine.moves()).0, TNL_OK);
    engine.check().unwrap();
}

/// S11.1: a `moves` of 0 checks nothing, so the open keeps the path that
/// its server gave.
#[test]
fn moves_of_zero_skip_the_check() {
    let region = env("below-moves-zero");
    let engine = &region.engine;
    let (mut opener, mut mover) = (who(engine), who(engine));
    assert_eq!(moved(engine, &mut mover, None, "/s/d", "/s/e", 0), TNL_OK);
    assert_eq!(open_seen(engine, &mut opener, &posix(1), "/s/d/x", 0).0, TNL_OK);
    assert_eq!(paths(engine, 1), ["/s/d/x"]);
    engine.check().unwrap();
}

/// S11.1: tnl_open_set_path takes the same check as an open, since its
/// path may come from a lookup before a move too.
#[test]
fn a_path_set_after_a_move_gets_moved() {
    let region = env("below-set-path");
    let engine = &region.engine;
    let (mut opener, mut mover) = (who(engine), who(engine));
    let handle = open(engine, &mut opener, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    let seen = engine.moves();
    assert_eq!(moved(engine, &mut mover, None, "/s/d", "/s/e", 0), TNL_OK);
    assert_eq!(set_path(engine, &mut opener, handle, "/s/d/x", seen).0, TNL_MOVED);
    assert_eq!(paths(engine, 1), [""]);
    assert_eq!(set_path(engine, &mut opener, handle, "/s/e/x", engine.moves()).0, TNL_OK);
    assert_eq!(paths(engine, 1), ["/s/e/x"]);
    engine.check().unwrap();
}

/// S3.9 (MS-FSA 2.1.5.15.12): a path set on a Windows open below a
/// directory that another context holds waits for the rename, as an open
/// does. It records nothing meanwhile, so a count during the hold stays.
/// After the rename the old lookup's path gets TNL_MOVED, and a new
/// lookup's path goes on.
#[test]
fn a_path_set_below_a_held_directory_waits_for_the_rename() {
    let region = env("below-set-hold");
    let engine = &region.engine;
    let (mut opener, mut holder) = (who(engine), who(engine));
    let handle = open(engine, &mut opener, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_BREAK | BELOW_HOLD), (TNL_OK, 0, 0));
    let seen = engine.moves();
    let (status, token) = set_path(engine, &mut opener, handle, "/s/d/x", seen);
    let recount = below(engine, &mut holder, "/s/d", 0).1;
    assert_eq!((status, paths(engine, 1), recount), (TNL_BREAK_PENDING, vec![String::new()], 0));
    assert_ne!(token, 0);
    engine.check().unwrap();
    assert_eq!(moved(engine, &mut holder, None, "/s/d", "/s/e", 0), TNL_OK);
    assert_eq!(retries(engine, &opener), vec![token]);
    assert_eq!(set_path(engine, &mut opener, handle, "/s/d/x", seen).0, TNL_MOVED);
    assert_eq!(set_path(engine, &mut opener, handle, "/s/e/x", engine.moves()), (TNL_OK, 0));
    assert_eq!(paths(engine, 1), ["/s/e/x"]);
    engine.check().unwrap();
}

/// S3.9: a hold keeps back only another context's Windows path below its
/// directory. The holder's own set, a POSIX open's set, a path beside the
/// directory and a new tag go on.
#[test]
fn sets_that_add_no_other_windows_path_below_a_hold_go_on() {
    let region = env("below-set-pass");
    let engine = &region.engine;
    let (mut opener, mut holder) = (who(engine), who(engine));
    let counted = open_at(engine, &mut opener, &oreq(1, TNL_READ, SHARE_ALL), "/s/d/a").1.handle;
    let beside = open(engine, &mut opener, &oreq(2, TNL_READ, SHARE_ALL)).1.handle;
    let posix_open = open(engine, &mut opener, &posix(3)).1.handle;
    let own = open(engine, &mut holder, &oreq(4, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_HOLD), (TNL_OK, 1, 0));
    assert_eq!(set_path(engine, &mut holder, own, "/s/d/own", 0), (TNL_OK, 0));
    assert_eq!(set_path(engine, &mut opener, posix_open, "/s/d/p", 0), (TNL_OK, 0));
    assert_eq!(set_path(engine, &mut opener, beside, "/s/dx/x", 0), (TNL_OK, 0));
    assert_eq!(set_tag(engine, &mut opener, counted, "u"), TNL_OK);
    assert_eq!(stored(engine, 1), ("/s/d/a".into(), "u".into(), false));
    assert_eq!(below(engine, &mut holder, "/s/d", 0), (TNL_OK, 2, 0));
    assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
    engine.check().unwrap();
}

/// S3.9, S11.1: a hold counts only opens with a path, so a Windows open
/// keeps its path, and an empty one gets TNL_INVALID. A POSIX, NFS4 or
/// LOCAL open may still clear its path.
#[test]
fn a_windows_open_keeps_its_path_and_others_may_clear_theirs() {
    let region = env("below-set-empty");
    let engine = &region.engine;
    let mut opener = who(engine);
    let kinds = [oreq(1, TNL_READ, SHARE_ALL), posix(2), nfs(3, 1), local(4)];
    for (ino, req) in (1..).zip(kinds) {
        let handle = open_at(engine, &mut opener, &req, "/s/x").1.handle;
        let status = set_path(engine, &mut opener, handle, "", 0).0;
        let kept = if ino == 1 { (TNL_INVALID, "/s/x") } else { (TNL_OK, "") };
        assert_eq!((status, paths(engine, ino)[0].as_str()), kept, "open {}", ino);
    }
    engine.check().unwrap();
}

/// S3.9, S11.1: a hold at or above a cut path counts its open, and so does
/// a hold deeper than the cut, since the open may be anywhere below it. A
/// hold beside it does not. A listing shows no path for the open, and no
/// delete takes a cut path, nor a delete's path that a move would cut.
#[test]
fn holds_count_a_cut_path_and_nothing_uses_it_as_a_name() {
    let region = env("below-cut");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let deep = format!("/s/d/{}/f", "n".repeat(7000));
    let req = oreq(1, TNL_READ | TNL_DELETE, SHARE_ALL);
    let handle = open_at(engine, &mut owner_a, &req, &deep).1.handle;
    let req = oreq(2, TNL_READ | TNL_DELETE, SHARE_ALL);
    let deep = format!("/s/d/{}/g", "n".repeat(7000));
    let early = open_at(engine, &mut owner_a, &req, &deep).1.handle;
    assert_eq!(set_delete(engine, &mut owner_a, early, true).0, TNL_OK);
    let long = format!("/s/{}", "m".repeat(1500));
    assert_eq!(moved(engine, &mut owner_b, None, "/s/d", &long, 0), TNL_OK);
    assert_eq!(stored(engine, 1), (format!("{}/", long), "t".into(), true));
    let holds = [
        ("above", "/s".to_string(), 2),
        ("at", long.clone(), 2),
        ("deeper", format!("{}/n", long), 2),
        ("much deeper", format!("{}/nn/x/y", long), 2),
        ("beside", format!("{}x", long), 0),
        ("elsewhere", "/t".to_string(), 0),
    ];
    for (place, dir, count) in holds {
        assert_eq!(below(engine, &mut owner_b, &dir, BELOW_HOLD), (TNL_OK, count, 0), "{}", place);
        assert_eq!(engine.open_below_end(&owner_b.caller, &mut owner_b.scratch), TNL_OK);
    }
    assert_eq!(listed(engine, &owner_b, 1), [""]);
    assert_eq!(set_delete(engine, &mut owner_a, handle, true).0, TNL_OK);
    for (ino, handle) in [(1, handle), (2, early)] {
        let (status, closed, path) = close_path(engine, &mut owner_a, handle);
        assert_eq!((status, closed.flags, path), (TNL_OK, CLOSE_DELETE, vec![]), "file {}", ino);
        assert_eq!(finish(engine, &mut owner_a, ino, 0), TNL_OK);
    }
    engine.check().unwrap();
}

/// S3.9: while a hold lasts, no path set puts another context's Windows
/// open below its directory. One thread sets an open's path back and forth
/// between a place beside the held directory and one below it, while the
/// other holds the directory over and over. A count taken during a hold
/// never rises above the hold's own.
#[test]
fn a_held_count_stays_while_a_path_is_set_in_and_out() {
    const ROUNDS: u32 = 1000;
    const LIMIT: Duration = Duration::from_secs(20);
    let region = env("below-set-threads");
    let engine = &region.engine;
    let (mut setter, mut holder) = (who(engine), who(engine));
    let handle = open_at(engine, &mut setter, &oreq(50, TNL_READ, SHARE_ALL), "/t/x").1.handle;
    let start = Instant::now();
    let done = &AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(move || {
            for path in ["/s/d/x", "/t/x"].into_iter().cycle() {
                // A holder that failed never says it is done.
                if done.load(Relaxed) || start.elapsed() > LIMIT {
                    break;
                }
                loop {
                    let (status, token) =
                        set_path(engine, &mut setter, handle, path, engine.moves());
                    if status == TNL_OK {
                        break;
                    }
                    assert_eq!(status, TNL_BREAK_PENDING);
                    while !retries(engine, &setter).contains(&token) {
                        assert!(start.elapsed() < LIMIT, "no retry came");
                        std::thread::sleep(Duration::from_micros(100));
                    }
                }
            }
        });
        scope.spawn(move || {
            for _ in 0..ROUNDS {
                let (status, held, _) = below(engine, &mut holder, "/s/d", BELOW_HOLD);
                assert_eq!(status, TNL_OK);
                let now = below(engine, &mut holder, "/s/d", 0).1;
                assert!(now <= held, "{} opens below a hold that counted {}", now, held);
                assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
            }
            done.store(true, Relaxed);
        });
    });
    engine.check().unwrap();
}

/// S3.9: a rename that fails ends its announcement, and the hold that
/// waited for it retries. So do the announcer's close of the moved file
/// and its context's end. A second move of the file waits for the first.
#[test]
fn an_ended_announcement_frees_the_waiting_hold() {
    let region = env("below-announce-end");
    let engine = &region.engine;
    let (mut holder, mut mover, mut other) = (who(engine), who(engine), who(engine));
    assert_eq!(moving(engine, &mut mover, 4, "").0, TNL_NOT_FOUND);
    assert_eq!(moving(engine, &mut mover, 4, "/s/d/h").0, TNL_OK);
    let (status, token) = moving(engine, &mut other, 4, "/s/e/h");
    assert_eq!(status, TNL_BREAK_PENDING);
    let (status, _, hold_token) = below(engine, &mut holder, "/s/d", BELOW_HOLD);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(moving(engine, &mut mover, 4, "").0, TNL_OK);
    assert_eq!(retries(engine, &holder), vec![hold_token]);
    assert_eq!(retries(engine, &other), vec![token]);
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_HOLD), (TNL_OK, 0, 0));
    assert_eq!(engine.open_below_end(&holder.caller, &mut holder.scratch), TNL_OK);
    // The announcer's close of an open of the file ends it too. The library
    // calls moving_closing before such a close.
    let handle = open(engine, &mut mover, &oreq(4, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(moving(engine, &mut mover, 4, "/s/d/h").0, TNL_OK);
    let token = below(engine, &mut holder, "/s/d", BELOW_HOLD).2;
    assert!(!engine.moving_closing(&mover.caller, &mut mover.scratch, handle));
    assert_eq!(close(engine, &mut mover, handle).0, TNL_OK);
    assert_eq!(retries(engine, &holder), vec![token]);
    // So does the end of the announcer's context.
    let (proc, proc_gen) = (mover.caller.proc_, mover.caller.proc_gen);
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    let mut short =
        Who { caller: Caller::new(proc, proc_gen, ctx, ctx_gen), scratch: Scratch::new() };
    assert_eq!(moving(engine, &mut short, 4, "/s/d/h").0, TNL_OK);
    let token = below(engine, &mut holder, "/s/d", BELOW_HOLD).2;
    engine.ctx_detach(&short.caller, ctx, ctx_gen);
    assert_eq!(retries(engine, &holder), vec![token]);
    assert_eq!(below(engine, &mut holder, "/s/d", BELOW_HOLD), (TNL_OK, 0, 0));
    assert!(info(engine, &mut holder, 4).is_none(), "the announcement kept the file");
    engine.check().unwrap();
}

/// S3.9: a caseless hold folds names as tnl_name_key does, and any other
/// compares bytes. The directory itself is not below it.
#[test]
fn a_caseless_hold_folds_names() {
    let region = env("below-hold-case");
    let engine = &region.engine;
    let (mut owner_a, mut owner_c) = (who(engine), who(engine));
    assert_eq!(below(engine, &mut owner_c, "/S/D", BELOW_HOLD).0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(1, TNL_READ, SHARE_ALL), "/s/d/x").0, TNL_OK);
    assert_eq!(engine.open_below_end(&owner_c.caller, &mut owner_c.scratch), TNL_OK);
    assert_eq!(below(engine, &mut owner_c, "/S/D", BELOW_HOLD | NAME_CASELESS).0, TNL_OK);
    assert_eq!(
        open_at(engine, &mut owner_a, &oreq(2, TNL_READ, SHARE_ALL), "/s/d/y").0,
        TNL_BREAK_PENDING
    );
    assert_eq!(open_at(engine, &mut owner_a, &oreq(3, TNL_READ, SHARE_ALL), "/s/d").0, TNL_OK);
    assert_eq!(moved(engine, &mut owner_c, None, "/S/D", "/S/E", NAME_CASELESS), TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &oreq(2, TNL_READ, SHARE_ALL), "/s/e/y").0, TNL_OK);
    engine.check().unwrap();
}
