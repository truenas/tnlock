// SPDX-License-Identifier: LGPL-3.0-or-later
//! A durable open becomes an orphan while its process lives on, at a
//! LOGOFF (TNL_CLOSE_ORPHAN_ANY) or at the loss of its connection
//! (TNL_CLOSE_ORPHAN), and any other open closes (S6.2). An SMB2 reconnect
//! takes back only an orphan that is persistent or whose grant holds
//! handle caching (S6.4). The break timeout is 200 ms.

mod common;
use common::*;
use tnl_core::abi::*;

fn close_flags(engine: &SimEngine, who: &mut Who, handle: u64, flags: u32) -> (i32, u32) {
    let mut res = CloseRes::default();
    let status = engine.close_orphan(&who.caller, &mut who.scratch, handle, flags, &mut res);
    (status, res.flags)
}

fn take_back(engine: &SimEngine, who: &mut Who, key: u64, cookie: u64) -> (i32, ReconnectRes) {
    let mut res = ReconnectRes::default();
    let status = reconnect(engine, who, KIND_SMB2, &keys(key).0, cookie, &mut res);
    (status, res)
}

fn orphans(engine: &SimEngine, who: &mut Who, ino: u64) -> u32 {
    info(engine, who, ino).map_or(0, |file_info| file_info.orphans)
}

/// S6.2 (MS-SMB2 3.3.5.6): at a LOGOFF every durable open becomes an
/// orphan, whatever its grant, while its process and its other opens go
/// on. A non-durable open closes. The reconnect of an orphan whose lease
/// lacks handle caching, or that has no lease, fails, and the orphan stays
/// (S6.4; MS-SMB2 3.3.5.9.7).
#[test]
fn a_logoff_makes_every_durable_open_an_orphan() {
    let region = env("orph-logoff");
    let engine = &region.engine;
    let (mut server, mut other) = (who(engine), who(engine));
    let read_handle = durable(lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_READ_HANDLE), 1);
    let res_1 = open(engine, &mut server, &read_handle).1;
    assert_eq!(lock(engine, &mut server, &lk(res_1.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    let res_2 =
        open(engine, &mut server, &durable(lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ), 2)).1;
    let no_lease = OpenArgs { client: keys(1).0, ..durable(oreq(3, TNL_READ, SHARE_ALL), 3) };
    let res_3 = open(engine, &mut server, &no_lease).1;
    let res_4 = open(engine, &mut server, &lreq(4, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE)).1;
    let all = durable(lreq(5, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL), 5);
    let res_5 = open(engine, &mut server, &all).1;
    let (status, waiting) = open(engine, &mut other, &oreq(5, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    let kept = open(engine, &mut server, &oreq(6, TNL_READ, SHARE_ALL)).1;
    for res in [res_1, res_2, res_3, res_5] {
        assert_eq!(
            close_flags(engine, &mut server, res.handle, CLOSE_ORPHAN_ANY),
            (TNL_OK, CLOSE_ORPHANED)
        );
    }
    assert_eq!(close_flags(engine, &mut server, res_4.handle, CLOSE_ORPHAN_ANY), (TNL_OK, 0));
    assert!(info(engine, &mut other, 4).is_none());
    assert_eq!(info(engine, &mut other, 1).map(|f| (f.orphans, f.locks)), Some((1, 1)));
    for ino in [2, 3, 5] {
        assert_eq!(orphans(engine, &mut other, ino), 1, "file {}", ino);
    }
    // The waiter retries, and the break goes on.
    assert_eq!(retries(engine, &other), vec![waiting.token]);
    assert_eq!(open(engine, &mut other, &oreq(5, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    // The handle is gone, and the process's other open is not.
    assert_eq!(close(engine, &mut server, res_1.handle).0, TNL_NOT_FOUND);
    assert_eq!(io(engine, &mut server, kept.handle, 9, 0, 10, false), TNL_OK);
    // Reconnects.
    let mut client = who(engine);
    let (status, res) = take_back(engine, &mut client, 1, 1);
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ_HANDLE));
    assert_eq!(take_back(engine, &mut client, 1, 2).0, TNL_NOT_FOUND);
    assert_eq!(take_back(engine, &mut client, 1, 3).0, TNL_NOT_FOUND);
    assert_eq!((orphans(engine, &mut other, 2), orphans(engine, &mut other, 3)), (1, 1));
    let (status, res) = take_back(engine, &mut client, 1, 5);
    assert_eq!((status, res.granted, res.flags), (TNL_OK, CACHE_ALL, RECONNECT_BREAKING));
    engine.check().unwrap();
}

/// S6.2 (MS-SMB2 3.3.7.1): at the loss of its connection a durable open
/// becomes an orphan as at its owner's end. That takes a persistent open,
/// or a grant with handle caching that is not in a break. Any other open
/// closes, and a delete on close is handed over as at tnl_close().
#[test]
fn a_lost_connection_orphans_as_the_owner_end_does() {
    let region = env("orph-lost");
    let engine = &region.engine;
    let (mut server, mut other) = (who(engine), who(engine));
    let res_1 =
        open(engine, &mut server, &durable(lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE), 1))
            .1;
    let res_2 =
        open(engine, &mut server, &durable(lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ), 2)).1;
    let persistent =
        OpenArgs { flags: OPEN_DURABLE | OPEN_PERSIST, ..durable(oreq(3, TNL_READ, SHARE_ALL), 3) };
    let res_3 = open(engine, &mut server, &persistent).1;
    let res_4 = open(
        engine,
        &mut server,
        &durable(lreq(4, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL), 4),
    )
    .1;
    assert_eq!(open(engine, &mut other, &oreq(4, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    let mut doomed = durable(oreq(5, TNL_DELETE, SHARE_ALL), 9);
    doomed.flags |= OPEN_DELETE_ON_CLOSE;
    let res_5 = open(engine, &mut server, &doomed).1;
    assert_eq!(
        close_flags(engine, &mut server, res_1.handle, CLOSE_ORPHAN),
        (TNL_OK, CLOSE_ORPHANED)
    );
    assert_eq!(close_flags(engine, &mut server, res_2.handle, CLOSE_ORPHAN), (TNL_OK, 0));
    assert_eq!(
        close_flags(engine, &mut server, res_3.handle, CLOSE_ORPHAN),
        (TNL_OK, CLOSE_ORPHANED)
    );
    assert_eq!(close_flags(engine, &mut server, res_4.handle, CLOSE_ORPHAN), (TNL_OK, 0));
    assert_eq!(
        close_flags(engine, &mut server, res_5.handle, CLOSE_ORPHAN),
        (TNL_OK, CLOSE_DELETE)
    );
    assert_eq!(finish(engine, &mut server, 5, 9), TNL_OK);
    assert_eq!((orphans(engine, &mut other, 1), orphans(engine, &mut other, 3)), (1, 1));
    assert!(info(engine, &mut other, 2).is_none());
    assert_eq!(orphans(engine, &mut other, 4), 0);
    engine.check().unwrap();
}

/// S6.2, S6.3: an orphan made by the call counts its durable_ms from the
/// call, not from its open. TNL_CLOSE_NOT_EMPTY may come with an orphan
/// flag, and applies when the open closes. An open that is not of a
/// directory refuses it, and stays open.
#[test]
fn an_orphan_of_a_live_process_lasts_from_the_call() {
    let region = env("orph-time");
    let engine = &region.engine;
    let (mut server, mut other) = (who(engine), who(engine));
    let req = OpenArgs {
        durable_ms: 1000,
        ..durable(lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE), 1)
    };
    let res = open(engine, &mut server, &req).1;
    advance(engine, 900);
    assert_eq!(
        close_flags(engine, &mut server, res.handle, CLOSE_ORPHAN),
        (TNL_OK, CLOSE_ORPHANED)
    );
    advance(engine, 900);
    assert_eq!(orphans(engine, &mut other, 1), 1);
    advance(engine, 200);
    assert_eq!(orphans(engine, &mut other, 1), 0);
    // TNL_CLOSE_NOT_EMPTY with an orphan flag.
    let file = open(engine, &mut server, &oreq(2, TNL_READ, SHARE_ALL)).1;
    let flags = CLOSE_ORPHAN | CLOSE_NOT_EMPTY;
    assert_eq!(close_flags(engine, &mut server, file.handle, flags), (TNL_INVALID, 0));
    assert_eq!(close(engine, &mut server, file.handle).0, TNL_OK);
    let dir = OpenArgs { flags: OPEN_DIR | OPEN_DELETE_ON_CLOSE, ..oreq(3, TNL_DELETE, SHARE_ALL) };
    let res_dir = open(engine, &mut server, &dir).1;
    assert_eq!(close_flags(engine, &mut server, res_dir.handle, flags), (TNL_OK, 0));
    assert!(info(engine, &mut other, 3).is_none());
    engine.check().unwrap();
}
