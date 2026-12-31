// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnl_wait_cancel ends a context's waits on a file, for a request that is
//! never retried (S4.9). Their hold ends with them (S4.11), and the breaks
//! go on (MS-SMB2 3.3.5.16; MS-FSA 2.1.5.20). The break timeout is 200 ms.

mod common;
use common::*;
use tnl_core::abi::*;

/// FILE_ALL_ACCESS (MS-SMB2 2.2.13.1.1), in the tests' NT rights.
const ALL_ACCESS: u32 = 0x1f01ff;

fn wait_cancel(engine: &SimEngine, who: &mut Who, ino: u64) -> i32 {
    engine.wait_cancel(&who.caller, &mut who.scratch, &fid(ino))
}

/// A cancelled open gets no retry, and its hold ends. So when the lease's
/// client goes before its ack, a new open of the lease gets read, write and
/// handle caching with no break in progress. The next open of another
/// client breaks it again.
#[test]
fn a_cancelled_wait_ends_its_hold() {
    let region = env("cancel-hold");
    let engine = &region.engine;
    let (mut client_1, mut client_2) = (who(engine), who(engine));
    let lease = durable(lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL), 7);
    assert_eq!(open(engine, &mut client_1, &lease).1.granted, CACHE_ALL);
    let opener = oreq(1, ALL_ACCESS, SHARE_ALL);
    assert_eq!(open(engine, &mut client_2, &opener).0, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &client_1), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_eq!(wait_cancel(engine, &mut client_2, 1), TNL_OK);
    assert_eq!(wait_cancel(engine, &mut client_2, 1), TNL_NOT_FOUND);
    let lease_state = grant(engine, 1, 1).map(|g| (g.0, g.1, g.2));
    assert_eq!(lease_state, Some((CACHE_ALL, CACHE_READ_HANDLE, true)), "the break goes on");
    // The open is in a break, so it closes at its owner's end (S6.2).
    engine.reap_owner(&client_2.caller, client_1.caller.proc_, client_1.caller.proc_gen, true);
    assert_eq!(retries(engine, &client_2), vec![]);
    let mut client_1b = who(engine);
    let mut reconnected = ReconnectRes::default();
    let status = reconnect(engine, &mut client_1b, KIND_SMB2, &keys(1).0, 7, &mut reconnected);
    assert_eq!(status, TNL_NOT_FOUND);
    let (status, res) = open(engine, &mut client_1b, &lease);
    assert_eq!((status, res.granted, res.flags), (TNL_OK, CACHE_ALL, 0));
    assert_eq!(open(engine, &mut client_2, &opener).0, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &client_1b), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    engine.check().unwrap();
}

/// The call ends only the caller's waits, on the one file. Another context
/// that waits there still gets its retry. A lock's wait for a recall ends
/// too.
#[test]
fn a_cancel_ends_only_the_callers_waits() {
    let region = env("cancel-mine");
    let engine = &region.engine;
    let (mut client_1, mut client_2, mut client_3) = (who(engine), who(engine), who(engine));
    for ino in [1, 2] {
        open(engine, &mut client_1, &lreq(ino, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
        assert_eq!(
            open(engine, &mut client_2, &oreq(ino, TNL_READ, SHARE_ALL)).0,
            TNL_BREAK_PENDING
        );
    }
    let (status, res_3) = open(engine, &mut client_3, &oreq(1, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(wait_cancel(engine, &mut client_2, 1), TNL_OK);
    assert_eq!(wait_cancel(engine, &mut client_1, 1), TNL_NOT_FOUND);
    assert_eq!(wait_cancel(engine, &mut client_2, 3), TNL_NOT_FOUND);
    assert_eq!(ack(engine, &mut client_1, 1, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(retries(engine, &client_3), vec![res_3.token]);
    assert_eq!(retries(engine, &client_2), vec![]);
    // client_2 still waits on file 2.
    let token_2 = open(engine, &mut client_2, &oreq(2, TNL_READ, SHARE_ALL)).1.token;
    assert_eq!(ack(engine, &mut client_1, 2, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(retries(engine, &client_2), vec![token_2]);
    // A lock that waits for a recall.
    let handle = open(engine, &mut client_2, &oreq(4, TNL_READ, SHARE_ALL)).1.handle;
    let delegation = rreq(4, TNL_READ, SHARE_ALL, 7, CACHE_READ);
    assert_eq!(open(engine, &mut client_1, &delegation).1.granted, CACHE_READ);
    assert_eq!(lock(engine, &mut client_2, &lk(handle, 1, 0, 10, LK_EXCL)).0, TNL_BREAK_PENDING);
    assert_eq!(wait_cancel(engine, &mut client_2, 4), TNL_OK);
    assert_eq!(release(engine, &mut client_1, 4, 7, 0), TNL_OK);
    assert_eq!(retries(engine, &client_2), vec![]);
    engine.check().unwrap();
}
