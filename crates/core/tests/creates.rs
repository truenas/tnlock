// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check name reservations (S3.8). RFC 8881 9 asks for
//! "operations that atomically open or create files", and MS-FSA 2.1.5.1.1
//! makes a new file and its first open in one operation. A server makes the
//! name before it opens the file, so an open of the name from another
//! context waits until the creator's open is made.

mod common;
use common::*;
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::creates::name_key;
use tnl_core::{Caller, Scratch};

const KEY: u64 = 0x5eed;

fn begin(engine: &SimEngine, caller: &mut Who, key: u64) -> (i32, u64) {
    let mut token = 0;
    let status = engine.create_begin(&caller.caller, &mut caller.scratch, key, &mut token);
    (status, token)
}

fn end(engine: &SimEngine, caller: &mut Who, key: u64) -> i32 {
    engine.create_end(&caller.caller, &mut caller.scratch, key)
}

/// The check an open with name key `key` makes before it runs.
fn wait(engine: &SimEngine, caller: &mut Who, key: u64) -> (i32, u64) {
    let mut token = 0;
    let status = engine.reserved_wait(&caller.caller, &mut caller.scratch, key, &mut token);
    (status, token)
}

/// Another context of `caller`'s process, as another thread of a server has.
fn thread_of(engine: &SimEngine, caller: &Who) -> Who {
    let (ctx, ctx_gen) =
        engine.ctx_attach(caller.caller.proc_, caller.caller.proc_gen).expect("ctx");
    Who {
        caller: Caller::new(caller.caller.proc_, caller.caller.proc_gen, ctx, ctx_gen),
        scratch: Scratch::new(),
    }
}

/// The number of files a listing shows.
fn listed(engine: &SimEngine, caller: &Who) -> usize {
    let (mut cursor, mut count) = (Cursor::default(), 0);
    assert_eq!(
        engine.forall(&caller.caller, 0, &mut cursor, &mut |_| {
            count += 1;
            0
        }),
        TNL_OK
    );
    count
}

/// An open that finds the new name before the creator opened the file
/// waits, and then meets the creator's share modes.
#[test]
fn an_open_of_a_reserved_name_waits_for_the_creators_open() {
    let region = env("names-open");
    let engine = &region.engine;
    let (mut creator, mut opener) = (who(engine), who(engine));
    assert_eq!(begin(engine, &mut creator, KEY), (TNL_OK, 0));
    let (status, token) = wait(engine, &mut opener, KEY);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(listed(engine, &opener), 0, "a reservation is no file");
    let handle = open(engine, &mut creator, &oreq(1, TNL_READ | TNL_WRITE, TNL_READ)).1.handle;
    assert_eq!(end(engine, &mut creator, KEY), TNL_OK);
    let queued = events(engine, &opener);
    assert_eq!(queued.len(), 1);
    assert_eq!((queued[0].type_, queued[0].token), (EV_RETRY, token));
    assert_eq!((queued[0].file.ino, queued[0].file.pad), (KEY, 1), "the retry names the key");
    assert_eq!(wait(engine, &mut opener, KEY).0, TNL_OK);
    let opener_status = open(engine, &mut opener, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).0;
    assert_eq!(opener_status, TNL_SHARING_VIOLATION, "the creator denies writes");
    assert_eq!(close(engine, &mut creator, handle).0, TNL_OK);
    assert_eq!(engine.check().unwrap(), 0);
}

/// Of two creates of one name, the second waits until the first ends.
#[test]
fn a_second_create_of_a_name_waits_for_the_first() {
    let region = env("names-twice");
    let engine = &region.engine;
    let (mut first, mut second) = (who(engine), who(engine));
    assert_eq!(begin(engine, &mut first, KEY).0, TNL_OK);
    let (status, token) = begin(engine, &mut second, KEY);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(end(engine, &mut first, KEY), TNL_OK);
    assert_eq!(retries(engine, &second), vec![token]);
    assert_eq!(begin(engine, &mut second, KEY).0, TNL_OK);
    assert_eq!(end(engine, &mut second, KEY), TNL_OK);
    assert_eq!(engine.check().unwrap(), 0);
}

/// S1.1 lets a server attach a context per thread. A reservation belongs
/// to the context that made it, so the server's other threads wait too.
#[test]
fn a_reservation_holds_against_the_other_threads_of_its_process() {
    let region = env("names-thread");
    let engine = &region.engine;
    let mut holder = who(engine);
    let mut other_thread = thread_of(engine, &holder);
    assert_eq!(begin(engine, &mut holder, KEY).0, TNL_OK);
    assert_eq!(wait(engine, &mut holder, KEY).0, TNL_OK, "the holder's own open goes on");
    assert_eq!(begin(engine, &mut holder, KEY).0, TNL_OK);
    assert_eq!(wait(engine, &mut other_thread, KEY).0, TNL_BREAK_PENDING);
    assert_eq!(begin(engine, &mut other_thread, KEY).0, TNL_BREAK_PENDING);
    assert_eq!(end(engine, &mut other_thread, KEY), TNL_NOT_FOUND, "only the holder ends it");
    assert_eq!(end(engine, &mut holder, KEY), TNL_OK);
    assert_eq!(end(engine, &mut holder, KEY), TNL_NOT_FOUND, "one end for any number of begins");
    assert_eq!(wait(engine, &mut other_thread, KEY).0, TNL_OK);
    assert_eq!(
        (begin(engine, &mut holder, 0).0, end(engine, &mut holder, 0)),
        (TNL_INVALID, TNL_INVALID)
    );
    assert_eq!(engine.check().unwrap(), 0);
}

/// A context that detaches frees the names it holds.
#[test]
fn a_reservation_ends_with_its_context() {
    let region = env("names-detach");
    let engine = &region.engine;
    let (server, mut waiter) = (who(engine), who(engine));
    let mut holder = thread_of(engine, &server);
    assert_eq!(begin(engine, &mut holder, KEY).0, TNL_OK);
    let (status, token) = wait(engine, &mut waiter, KEY);
    assert_eq!(status, TNL_BREAK_PENDING);
    engine.ctx_detach(&holder.caller, holder.caller.ctx, holder.caller.ctx_gen);
    assert_eq!(retries(engine, &waiter), vec![token]);
    assert_eq!(wait(engine, &mut waiter, KEY).0, TNL_OK);
    assert_eq!(engine.check().unwrap(), 0);
}

/// A creator that dies will never open the file. The next caller that
/// meets its reservation ends it, and the waiters retry.
#[test]
fn a_dead_creators_name_is_free_again() {
    let region = env("names-dead");
    let engine = &region.engine;
    let (mut creator, mut waiter, mut next_caller) = (who(engine), who(engine), who(engine));
    assert_eq!(begin(engine, &mut creator, KEY).0, TNL_OK);
    let (status, token) = wait(engine, &mut waiter, KEY);
    assert_eq!(status, TNL_BREAK_PENDING);
    engine.platform.kill(creator.caller.proc_);
    // An owner that answered alive is taken as alive for a short while.
    let start = Instant::now();
    while begin(engine, &mut next_caller, KEY).0 != TNL_OK {
        assert!(start.elapsed() < Duration::from_secs(2), "the dead creator still holds the name");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(retries(engine, &waiter), vec![token]);
    assert_eq!(wait(engine, &mut waiter, KEY).0, TNL_BREAK_PENDING, "next_caller holds it now");
    assert_eq!(end(engine, &mut next_caller, KEY), TNL_OK);
    assert_eq!(engine.check().unwrap(), 0);
}

#[test]
fn a_name_key_names_one_name_of_one_directory() {
    let key = name_key(&fid(1), b"report.docx", 0);
    assert_eq!(key, name_key(&fid(1), b"report.docx", 0));
    assert_ne!(key, name_key(&fid(2), b"report.docx", 0));
    assert_ne!(key, name_key(&fid(1), b"report.docx.tmp", 0));
    assert_ne!(key, name_key(&fid(1), b"Report.docx", 0));
    assert_ne!(key, 0);
    assert_ne!(name_key(&fid(1), b"", 0), 0);
    let bad = FileId { pad: 1, ..fid(1) };
    assert_eq!((name_key(&bad, b"a", 0), name_key(&fid(1), b"a", 2)), (0, 0));
}

/// A case-insensitive dataset holds one name for every spelling of its
/// case. NAME_CASELESS gives them one key, in any script.
#[test]
fn a_caseless_name_key_joins_the_spellings_of_a_name() {
    let caseless = |n: &str| name_key(&fid(1), n.as_bytes(), NAME_CASELESS);
    assert_eq!(caseless("report.docx"), caseless("REPORT.docx"));
    assert_eq!(caseless("Ärger.txt"), caseless("äRGER.TXT"));
    assert_eq!(caseless("Σοφία"), caseless("ΣΟΦΊΑ"));
    assert_ne!(caseless("report.docx"), caseless("report.doc"));
    assert_eq!(caseless("REPORT.DOCX"), name_key(&fid(1), b"REPORT.DOCX", 0));
    // A long ASCII name goes in pieces, and folds as one.
    let long = "x".repeat(150) + "Y";
    assert_eq!(caseless(&long), caseless(&long.to_uppercase()));
    assert_ne!(caseless(&long), caseless(&("x".repeat(150) + "Z")));
    // A byte that is not UTF-8 stays as it is, and still counts.
    let raw = |n: &[u8]| name_key(&fid(1), n, NAME_CASELESS);
    assert_eq!(raw(b"a\xffb"), raw(b"A\xffB"));
    assert_ne!(raw(b"a\xffb"), raw(b"a\xfeb"));
}
