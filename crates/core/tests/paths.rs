// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check the paths that opens store (S11.1) when they are
//! longer than Linux's PATH_MAX. A path of up to TNL_PATH_MAX bytes is kept
//! whole. A longer one keeps its longest part that ends at a `/`, marked as
//! cut, and holds of a directory (S3.9) still count its open.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::layout::LENS_CUT;
use tnl_core::names::Names;

fn open_at(engine: &SimEngine, who: &mut Who, req: &OpenArgs, path: &str) -> (i32, OpenRes) {
    open_named(engine, who, req, &Names { path: path.as_bytes(), tag: b"t" })
}

/// Opens `req` at `path`, which a lookup found after the server read the
/// count `moves` (S11.1).
fn open_seen(
    engine: &SimEngine,
    who: &mut Who,
    req: &OpenArgs,
    path: &str,
    moves: u64,
) -> (i32, OpenRes) {
    open_at(engine, who, &OpenArgs { moves, ..*req }, path)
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

fn below_end(engine: &SimEngine, who: &mut Who) -> i32 {
    engine.open_below_end(&who.caller, &mut who.scratch)
}

/// Calls tnl_open_set_path and gives its result and token.
fn set_path(engine: &SimEngine, who: &mut Who, handle: u64, path: &str) -> (i32, u64) {
    let mut token = 0;
    let path = Some(path.as_bytes());
    let status = engine.set_name(&who.caller, &mut who.scratch, handle, path, None, 0, &mut token);
    (status, token)
}

fn moved(engine: &SimEngine, who: &mut Who, old: &str, new: &str) -> i32 {
    engine.path_moved(&who.caller, &mut who.scratch, None, old.as_bytes(), new.as_bytes(), 0)
}

/// Calls tnl_path_moving for file `ino` and gives its result.
fn moving(engine: &SimEngine, who: &mut Who, ino: u64, new: &str) -> i32 {
    engine.path_moving(&who.caller, &mut who.scratch, &fid(ino), new.as_bytes(), &mut 0)
}

/// The path and the cut mark that the first open of file `ino` stores.
fn stored(engine: &SimEngine, ino: u64) -> (String, bool) {
    let id = fid(ino);
    let open = engine.file(engine.find_file(0, engine.file_place(&id).0, &id)).opens.load(Relaxed);
    let mut buf = Vec::new();
    let (path_len, _) = engine.names_read(0, open, &mut buf);
    let cut = engine.open_s(open).name_lens.load(Relaxed) & LENS_CUT != 0;
    (String::from_utf8_lossy(&buf[..path_len as usize]).into_owned(), cut)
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

/// A Windows open that may delete.
fn deleter(ino: u64) -> OpenArgs {
    oreq(ino, TNL_READ | TNL_DELETE, SHARE_ALL)
}

/// A directory of 5000 bytes, past Linux's PATH_MAX.
fn deep_dir() -> String {
    format!("/s/{}", "d".repeat(4997))
}

/// The part of a 9000-byte path that is kept, up to its last `/` in the
/// first 8192 bytes, and the whole path.
fn cut_path() -> (String, String) {
    let kept = format!("/s/{}/b/", "a".repeat(5000));
    let whole = format!("{}{}/f", kept, "c".repeat(9000 - kept.len() - 2));
    (kept, whole)
}

/// S11.1: a path of up to TNL_PATH_MAX bytes is kept whole, from an open
/// and from a path set, and a listing and a delete (S3.5) give it back
/// whole. S3.9: a hold of a directory that long counts the opens below
/// it, and a new Windows open below it waits.
#[test]
fn paths_up_to_the_limit_are_kept_whole() {
    let region = env("paths-whole");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let dir = deep_dir();
    let short = format!("{}/f", dir);
    let longest = format!("{}/{}", dir, "g".repeat(8192 - dir.len() - 1));
    assert_eq!((dir.len(), longest.len()), (5000, 8192));
    assert_eq!(open_at(engine, &mut owner_a, &deleter(1), &short).0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &deleter(2), &longest).0, TNL_OK);
    let set_short = open(engine, &mut owner_a, &deleter(3)).1.handle;
    assert_eq!(set_path(engine, &mut owner_a, set_short, &short), (TNL_OK, 0));
    let set_longest = open(engine, &mut owner_a, &deleter(4)).1.handle;
    assert_eq!(set_path(engine, &mut owner_a, set_longest, &longest), (TNL_OK, 0));
    for (ino, path) in [(1, &short), (2, &longest), (3, &short), (4, &longest)] {
        assert_eq!(stored(engine, ino), (path.clone(), false), "file {}", ino);
        assert_eq!(listed(engine, &owner_b, ino), [path.as_str()], "file {}", ino);
    }
    assert_eq!(below(engine, &mut owner_b, &dir, BELOW_HOLD), (TNL_OK, 4, 0));
    let late = format!("{}/late", dir);
    assert_eq!(open_at(engine, &mut owner_a, &deleter(5), &late).0, TNL_BREAK_PENDING);
    assert_eq!(below_end(engine, &mut owner_b), TNL_OK);
    assert_eq!(set_delete(engine, &mut owner_a, set_longest, true).0, TNL_OK);
    let (status, closed, path) = close_path(engine, &mut owner_a, set_longest);
    assert_eq!((status, closed.flags, path), (TNL_OK, CLOSE_DELETE, longest.into_bytes()));
    assert_eq!(finish(engine, &mut owner_a, 4, 0), TNL_OK);
    engine.check().unwrap();
}

/// S3.9: a hold needs its directory's whole path, so one of a directory
/// past TNL_PATH_MAX gives TNL_INVALID.
#[test]
fn a_hold_of_a_directory_past_the_limit_is_invalid() {
    let region = env("paths-hold");
    let engine = &region.engine;
    let mut holder = who(engine);
    let dir = format!("/s/{}", "d".repeat(8189));
    assert_eq!(dir.len(), 8192);
    assert_eq!(below(engine, &mut holder, &dir, BELOW_HOLD), (TNL_OK, 0, 0));
    assert_eq!(below_end(engine, &mut holder), TNL_OK);
    let dir = format!("{}d", dir);
    assert_eq!(below(engine, &mut holder, &dir, BELOW_HOLD).0, TNL_INVALID);
    assert_eq!(below(engine, &mut holder, &dir, 0).0, TNL_INVALID);
    engine.check().unwrap();
}

/// S11.1: a path past TNL_PATH_MAX, from an open or a path set, keeps its
/// longest part that ends at a `/` and fits, marked as cut. S3.9: a hold
/// at or above the cut counts the open, and so does one deeper than the
/// cut, since the open is somewhere below it. One beside it does not. A
/// new open and a path set wait for a hold by their whole path. A listing
/// shows no path for a cut one, and a delete takes none (S3.5).
#[test]
fn paths_past_the_limit_are_cut() {
    let region = env("paths-cut");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (kept, whole) = cut_path();
    assert_eq!(whole.len(), 9000);
    let (status, opened) = open_at(engine, &mut owner_a, &deleter(1), &whole);
    assert_eq!(status, TNL_OK);
    let set = open(engine, &mut owner_a, &deleter(2)).1.handle;
    assert_eq!(set_path(engine, &mut owner_a, set, &whole), (TNL_OK, 0));
    for ino in [1, 2] {
        assert_eq!(stored(engine, ino), (kept.clone(), true), "file {}", ino);
        assert_eq!(listed(engine, &owner_b, ino), [""], "file {}", ino);
    }
    let at = kept.strip_suffix('/').unwrap();
    let holds = [
        ("above", "/s".to_string(), 2),
        ("at", at.to_string(), 2),
        ("deeper", format!("{}/c", at), 2),
        ("much deeper", format!("{}/cc/x/y", at), 2),
        ("beside", format!("{}x", at), 0),
        ("elsewhere", "/t".to_string(), 0),
    ];
    for (place, dir, count) in holds {
        assert_eq!(below(engine, &mut owner_b, &dir, BELOW_HOLD), (TNL_OK, count, 0), "{}", place);
        assert_eq!(below_end(engine, &mut owner_b), TNL_OK);
    }
    let other = format!("{}{}/g", kept, "c".repeat(9000 - kept.len() - 2));
    assert_eq!(below(engine, &mut owner_b, at, BELOW_HOLD).0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &deleter(3), &other).0, TNL_BREAK_PENDING);
    let unnamed = open(engine, &mut owner_a, &deleter(4)).1.handle;
    assert_eq!(set_path(engine, &mut owner_a, unnamed, &other).0, TNL_BREAK_PENDING);
    assert_eq!(below_end(engine, &mut owner_b), TNL_OK);
    assert_eq!(below(engine, &mut owner_b, &format!("{}x", at), BELOW_HOLD).0, TNL_OK);
    assert_eq!(open_at(engine, &mut owner_a, &deleter(3), &other).0, TNL_OK);
    assert_eq!(below_end(engine, &mut owner_b), TNL_OK);
    assert_eq!(set_delete(engine, &mut owner_a, opened.handle, true).0, TNL_OK);
    let (status, closed, path) = close_path(engine, &mut owner_a, opened.handle);
    assert_eq!((status, closed.flags, path), (TNL_OK, CLOSE_DELETE, vec![]));
    assert_eq!(finish(engine, &mut owner_a, 1, 0), TNL_OK);
    engine.check().unwrap();
}

/// S11.1: a path past TNL_PATH_MAX with no `/` in its first TNL_PATH_MAX
/// bytes keeps nothing, so an open with it stores no path. S3.9: a Windows
/// open keeps a path, so a path set of it gives TNL_INVALID and changes
/// nothing, as an empty one does. A POSIX open's set removes its path.
#[test]
fn a_path_that_keeps_nothing_stores_none() {
    let region = env("paths-none");
    let engine = &region.engine;
    let mut opener = who(engine);
    let flat = "n".repeat(9000);
    assert_eq!(open_at(engine, &mut opener, &deleter(1), &flat).0, TNL_OK);
    assert_eq!(stored(engine, 1), (String::new(), false));
    let windows = open_at(engine, &mut opener, &deleter(2), "/s/x").1.handle;
    assert_eq!(set_path(engine, &mut opener, windows, &flat).0, TNL_INVALID);
    assert_eq!(stored(engine, 2), ("/s/x".to_string(), false));
    let mut req = deleter(3);
    req.flags |= OPEN_POSIX;
    let posix = open_at(engine, &mut opener, &req, "/s/p").1.handle;
    assert_eq!(set_path(engine, &mut opener, posix, &flat), (TNL_OK, 0));
    assert_eq!(stored(engine, 3), (String::new(), false));
    engine.check().unwrap();
}

/// S11.1: a move takes an old or a new path past TNL_PATH_MAX. An open
/// looked up before the move, whose whole path is below such an old path,
/// gets TNL_MOVED. A path that a move puts below such a new path is cut.
#[test]
fn moves_take_paths_past_the_limit() {
    let region = env("paths-moved");
    let engine = &region.engine;
    let (mut opener, mut mover) = (who(engine), who(engine));
    let (kept, whole) = cut_path();
    let seen = engine.moves();
    assert_eq!(moved(engine, &mut mover, &whole, "/s/e"), TNL_OK);
    let below_old = format!("{}/x", whole);
    assert_eq!(open_seen(engine, &mut opener, &deleter(1), &below_old, seen).0, TNL_MOVED);
    assert_eq!(open_seen(engine, &mut opener, &deleter(1), "/s/e/x", seen).0, TNL_OK);
    assert_eq!(open_at(engine, &mut opener, &deleter(2), "/s/m/f").0, TNL_OK);
    assert_eq!(moved(engine, &mut mover, "/s/m", &whole), TNL_OK);
    assert_eq!(stored(engine, 2), (kept, true));
    engine.check().unwrap();
}

/// S3.9: a move announced to a path past TNL_PATH_MAX keeps the cut part,
/// marked as cut. So a hold of a directory at, above or deeper than the
/// cut waits for the move, and a hold beside it does not. The announcer's
/// own check against holds takes the whole path. A path that keeps nothing
/// cannot be checked, and gives TNL_INVALID.
#[test]
fn announcements_take_paths_past_the_limit() {
    let region = env("paths-moving");
    let engine = &region.engine;
    let (mut holder, mut mover) = (who(engine), who(engine));
    let (kept, whole) = cut_path();
    let at = kept.strip_suffix('/').unwrap();
    assert_eq!(moving(engine, &mut mover, 4, &whole), TNL_OK);
    let holds = [
        ("above", "/s".to_string(), TNL_BREAK_PENDING),
        ("at", at.to_string(), TNL_BREAK_PENDING),
        ("deeper", format!("{}/c", at), TNL_BREAK_PENDING),
        ("beside", format!("{}x", at), TNL_OK),
    ];
    for (place, dir, status) in holds {
        assert_eq!(below(engine, &mut holder, &dir, BELOW_HOLD).0, status, "{}", place);
        if status == TNL_OK {
            assert_eq!(below_end(engine, &mut holder), TNL_OK);
        }
    }
    assert_eq!(moving(engine, &mut mover, 4, ""), TNL_OK);
    assert_eq!(below(engine, &mut holder, at, BELOW_HOLD).0, TNL_OK);
    assert_eq!(moving(engine, &mut mover, 4, &whole), TNL_BREAK_PENDING);
    assert_eq!(below_end(engine, &mut holder), TNL_OK);
    assert_eq!(moving(engine, &mut mover, 4, &"n".repeat(9000)), TNL_INVALID);
    engine.check().unwrap();
}
