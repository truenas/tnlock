// SPDX-License-Identifier: LGPL-3.0-or-later
//! A break that an ack starts again, because its target fell meanwhile,
//! goes on as the break that began it (S4.5, S4.9). A break of another key
//! keeps a new grant back only while it began with write caching, or is a
//! recall (S4.4). The break timeout is 200 ms.

mod common;
use common::*;
use tnl_core::abi::*;

/// FILE_ALL_ACCESS (MS-SMB2 2.2.13.1.1), in the tests' NT rights.
const ALL_ACCESS: u32 = 0x1f01ff;

/// S4.5, S4.9 (MS-FSA 2.1.4.12, 2.1.5.19; MS-SMB2 3.3.4.7 <249>): two opens
/// wait while a lease breaks from read, write and handle caching. One of
/// them overwrites, which lowers the break's target to none. The ack of
/// read and handle caching then breaks the lease to read caching, and the
/// ack of read caching breaks it to none with no ack. Both breaks keep the
/// epoch of the first, and both opens wait until the last one.
#[test]
fn opens_wait_through_a_break_that_an_ack_starts_again() {
    let region = env("chain-wait");
    let engine = &region.engine;
    let (mut owner_1, mut owner_2, mut owner_3, mut owner_4) =
        (who(engine), who(engine), who(engine), who(engine));
    let lease = lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
    assert_eq!(open(engine, &mut owner_1, &lease).1.granted, CACHE_ALL);
    // An open without a lease breaks write caching and waits.
    let opener = oreq(1, ALL_ACCESS, SHARE_ALL);
    let (status, res_2) = open(engine, &mut owner_2, &opener);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_1), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    let (status, res_1) = open(engine, &mut owner_1, &lease);
    assert_eq!((status, res_1.granted, res_1.flags), (TNL_OK, CACHE_ALL, OPEN_RES_BREAKING));
    // An overwrite lowers the target to none with no new event, and waits.
    let overwrite = OpenArgs { flags: OPEN_BREAK_READ, ..oreq(1, ALL_ACCESS, SHARE_ALL) };
    let (status, res_3) = open(engine, &mut owner_3, &overwrite);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &owner_1), vec![]);
    assert_eq!(grant(engine, 1, 1).map(|g| (g.0, g.1, g.2)), Some((CACHE_ALL, 0, true)));
    // The ack of read and handle caching breaks handle caching alone, and
    // the target stays none. The waiters retry.
    assert_eq!(ack(engine, &mut owner_1, 1, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(breaks(engine, &owner_1), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK, 2)]);
    assert_eq!(grant(engine, 1, 1), Some((CACHE_READ_HANDLE, 0, true, 2)));
    assert_eq!(retries(engine, &owner_2), vec![res_2.token]);
    assert_eq!(retries(engine, &owner_3), vec![res_3.token]);
    // The break that began with write caching goes on, so both wait again.
    let (status, res_2) = open(engine, &mut owner_2, &opener);
    assert_eq!(status, TNL_BREAK_PENDING);
    let (status, res_3) = open(engine, &mut owner_3, &overwrite);
    assert_eq!(status, TNL_BREAK_PENDING);
    let (status, res_1) = open(engine, &mut owner_1, &lease);
    assert_eq!(
        (status, res_1.granted, res_1.flags),
        (TNL_OK, CACHE_READ_HANDLE, OPEN_RES_BREAKING)
    );
    assert_eq!(breaks(engine, &owner_1), vec![]);
    // An attribute open waits for nothing, but gets no lease while the
    // break runs (S4.4).
    let attributes = lreq(1, ACC_READ_ATTRIBUTES, SHARE_ALL, 4, CACHE_READ);
    let (status, res_4) = open(engine, &mut owner_4, &attributes);
    assert_eq!((status, res_4.granted), (TNL_OK, 0));
    // The ack of read caching breaks the lease to none with no ack, which
    // ends the break, and both go on.
    assert_eq!(ack(engine, &mut owner_1, 1, 1, CACHE_READ), TNL_OK);
    assert_eq!(breaks(engine, &owner_1), vec![(CACHE_READ, 0, 0, 2)]);
    assert_eq!(grant(engine, 1, 1), Some((0, 0, false, 2)));
    assert_eq!(retries(engine, &owner_2), vec![res_2.token]);
    assert_eq!(retries(engine, &owner_3), vec![res_3.token]);
    assert_eq!(open(engine, &mut owner_2, &opener).0, TNL_OK);
    assert_eq!(open(engine, &mut owner_3, &overwrite).0, TNL_OK);
    assert_eq!(breaks(engine, &owner_1), vec![]);
    engine.check().unwrap();
}

/// S4.9 (MS-FSA 2.1.4.12): an operation that comes while a break runs,
/// after an ack started it again, waits for it as one that came before.
/// A break that began without write caching makes no one wait for write
/// caching.
#[test]
fn a_late_open_waits_for_the_whole_break() {
    let region = env("chain-late");
    let engine = &region.engine;
    let (mut owner_1, mut owner_2, mut owner_3, mut owner_4) =
        (who(engine), who(engine), who(engine), who(engine));
    open(engine, &mut owner_1, &lreq(1, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(open(engine, &mut owner_2, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    let delete = OpenArgs { flags: OPEN_BREAK_HANDLE, ..oreq(1, TNL_DELETE, SHARE_ALL) };
    assert_eq!(open(engine, &mut owner_3, &delete).0, TNL_BREAK_PENDING);
    assert_eq!(ack(engine, &mut owner_1, 1, 1, CACHE_READ_HANDLE), TNL_OK);
    let lease = grant(engine, 1, 1).map(|g| (g.0, g.1, g.2));
    assert_eq!(lease, Some((CACHE_READ_HANDLE, CACHE_READ, true)));
    // A reader would break nothing of read and handle caching, but the
    // break began with write caching.
    let (status, res_4) = open(engine, &mut owner_4, &oreq(1, TNL_READ, SHARE_ALL));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(ack(engine, &mut owner_1, 1, 1, CACHE_READ), TNL_OK);
    assert_eq!(retries(engine, &owner_4), vec![res_4.token]);
    assert_eq!(open(engine, &mut owner_4, &oreq(1, TNL_READ, SHARE_ALL)).0, TNL_OK);
    // From read and handle caching, a reader goes on while the lease
    // breaks to read caching.
    open(engine, &mut owner_1, &lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    let delete = OpenArgs { flags: OPEN_BREAK_HANDLE, ..oreq(2, TNL_DELETE, SHARE_ALL) };
    assert_eq!(open(engine, &mut owner_3, &delete).0, TNL_BREAK_PENDING);
    assert_eq!(open(engine, &mut owner_4, &oreq(2, TNL_READ, SHARE_ALL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S4.4 (MS-FSA 2.1.5.18.2, 2.1.4.13): while a lease of another key breaks
/// from read and handle caching to none, a lease asked for with read,
/// write and handle caching gets read and handle caching. The break needs
/// an ack that never comes, and an orphan in the write's way goes (S6.3).
#[test]
fn a_read_handle_break_keeps_no_other_key_back() {
    let region = env("chain-rh");
    let engine = &region.engine;
    let (mut client_1, mut client_2) = (who(engine), who(engine));
    let h1a = lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 11, CACHE_READ_HANDLE);
    let (status, res_1a) = open(engine, &mut client_1, &h1a);
    assert_eq!((status, res_1a.granted), (TNL_OK, CACHE_READ_HANDLE));
    let h1b = lreq(2, TNL_READ, SHARE_ALL, 12, CACHE_READ_HANDLE);
    assert_eq!(open(engine, &mut client_1, &h1b).1.granted, CACHE_READ_HANDLE);
    let h2 = durable(lreq(2, TNL_READ, SHARE_ALL, 2, CACHE_READ_HANDLE), 5);
    assert_eq!(open(engine, &mut client_2, &h2).1.granted, CACHE_READ_HANDLE);
    engine.reap_owner(&client_1.caller, client_2.caller.proc_, client_2.caller.proc_gen, true);
    assert_eq!(info(engine, &mut client_1, 2).unwrap().orphans, 1);
    // A write through H1a breaks L1b to none with an ack, and purges the
    // orphan, whose lease would lose handle caching.
    assert_eq!(brk(engine, &mut client_1, res_1a.handle, BREAK_DATA).0, TNL_OK);
    assert_eq!(grant(engine, 2, 12).map(|g| (g.0, g.1, g.2)), Some((CACHE_READ_HANDLE, 0, true)));
    assert_eq!(info(engine, &mut client_1, 2).unwrap().orphans, 0);
    let mut reconnected = ReconnectRes::default();
    assert_eq!(
        reconnect(engine, &mut client_1, KIND_SMB2, &keys(2).0, 5, &mut reconnected),
        TNL_NOT_FOUND
    );
    // L1a goes with its open, and comes back with read and handle caching.
    // L1b's grant keeps write caching back.
    assert_eq!(close(engine, &mut client_1, res_1a.handle).0, TNL_OK);
    assert_eq!(grant(engine, 2, 11), None);
    let again = lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 11, CACHE_ALL);
    let (status, res_1a) = open(engine, &mut client_1, &again);
    assert_eq!((status, res_1a.granted, res_1a.flags), (TNL_OK, CACHE_READ_HANDLE, 0));
    assert_eq!(grant(engine, 2, 12).map(|g| g.2), Some(true));
    engine.check().unwrap();
}

/// S4.4 (MS-FSA 2.1.5.18.1, 2.1.5.18.2; RFC 8881 10.4): while a recall
/// runs, or a lease breaks from write caching, another key gets nothing.
#[test]
fn a_recall_or_a_write_caching_break_keeps_other_keys_back() {
    let region = env("chain-back");
    let engine = &region.engine;
    let (mut owner_1, mut owner_2, mut owner_3, mut owner_4) =
        (who(engine), who(engine), who(engine), who(engine));
    // A read delegation's recall.
    open(engine, &mut owner_1, &rreq(1, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    let writer = oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut owner_2, &writer).0, TNL_BREAK_PENDING);
    let reader = lreq(1, TNL_READ, SHARE_ALL, 3, CACHE_READ);
    assert_eq!(open(engine, &mut owner_3, &reader).1.granted, 0);
    // A break from read, write and handle caching to read and handle
    // caching, which its ack started again to read caching.
    open(engine, &mut owner_1, &lreq(2, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL));
    assert_eq!(open(engine, &mut owner_2, &oreq(2, TNL_READ, SHARE_ALL)).0, TNL_BREAK_PENDING);
    let delete = OpenArgs { flags: OPEN_BREAK_HANDLE, ..oreq(2, TNL_DELETE, SHARE_ALL) };
    assert_eq!(open(engine, &mut owner_3, &delete).0, TNL_BREAK_PENDING);
    assert_eq!(ack(engine, &mut owner_1, 2, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(grant(engine, 2, 1).map(|g| (g.0, g.2)), Some((CACHE_READ_HANDLE, true)));
    let attributes = lreq(2, ACC_READ_ATTRIBUTES, SHARE_ALL, 4, CACHE_READ);
    assert_eq!(open(engine, &mut owner_4, &attributes).1.granted, 0);
    assert_eq!(ack(engine, &mut owner_1, 2, 1, CACHE_READ), TNL_OK);
    assert_eq!(open(engine, &mut owner_4, &attributes).1.granted, CACHE_READ);
    engine.check().unwrap();
}
