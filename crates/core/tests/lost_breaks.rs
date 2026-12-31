// SPDX-License-Identifier: LGPL-3.0-or-later
//! The break of a lease whose opens are all orphans, and whose home ended
//! (S4.4, S6.3). MS-SMB2 3.3.4.7 sends it on a connection of the lease's
//! ClientGuid, so a caller with the lease's client key takes it. With no
//! such caller the send fails. A persistent orphan's lease then stays in
//! its break, and any other orphan goes at once, as Windows servers close
//! it. The break timeout is 200 ms.

mod common;
use common::*;
use tnl_core::abi::*;

const ACCESS: u32 = TNL_DELETE | TNL_READ | TNL_WRITE;

/// An open of the lease's client, with another lease key.
fn same_client(ino: u64) -> OpenArgs {
    OpenArgs { lease: Key { hi: 1, lo: 2 }, ..lreq(ino, ACCESS, SHARE_ALL, 1, CACHE_ALL) }
}

fn orphan_of(engine: &SimEngine, req: &OpenArgs) {
    let mut owner = who(engine);
    let mut reaper = who(engine);
    assert_eq!(open(engine, &mut owner, req).1.granted, CACHE_ALL);
    engine.reap_owner(&reaper.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    assert_eq!(info(engine, &mut reaper, req.file.ino).unwrap().orphans, 1);
}

/// MS-SMB2 3.3.4.7, MS-FSA 2.1.4.12: the client comes back on another
/// connection and opens the file without a reconnect. Its context gets the
/// break, and the open waits for the ack. Without one, the break times out
/// and the orphan goes (S6.3).
#[test]
fn a_lease_break_goes_to_a_context_of_its_client() {
    let region = env("lost-client");
    let engine = &region.engine;
    orphan_of(engine, &durable(lreq(1, ACCESS, SHARE_ALL, 1, CACHE_ALL), 3));
    let mut client = who(engine);
    let (status, res) = open(engine, &mut client, &same_client(1));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(breaks(engine, &client), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_ne!(res.token, 0);
    advance(engine, 260);
    let (status, res) = open(engine, &mut client, &same_client(1));
    assert_eq!((status, res.granted), (TNL_OK, CACHE_ALL));
    assert_eq!(info(engine, &mut client, 1).unwrap().orphans, 0);
    engine.check().unwrap();
}

/// A reconnect during that break takes the break from the context that had
/// it, since that context holds no open of the lease (S6.4). Its ack lets
/// the open go on.
#[test]
fn a_reconnect_takes_the_break_from_the_client_context() {
    let region = env("lost-move");
    let engine = &region.engine;
    let req = durable(lreq(1, ACCESS, SHARE_ALL, 1, CACHE_ALL), 3);
    orphan_of(engine, &req);
    let mut client = who(engine);
    let (status, res) = open(engine, &mut client, &same_client(1));
    assert_eq!(status, TNL_BREAK_PENDING);
    let mut back = who(engine);
    let mut reconnected = ReconnectRes::default();
    let status = reconnect(engine, &mut back, KIND_SMB2, &req.client, 3, &mut reconnected);
    assert_eq!((status, reconnected.flags), (TNL_OK, RECONNECT_BREAKING));
    assert_eq!(breaks(engine, &back), vec![(CACHE_ALL, CACHE_READ_HANDLE, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut back, 1, 1, CACHE_READ_HANDLE), TNL_OK);
    assert_eq!(retries(engine, &client), vec![res.token]);
    let (status, res) = open(engine, &mut client, &same_client(1));
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ_HANDLE));
    engine.check().unwrap();
}

/// MS-SMB2 3.3.4.7: a lease break that no connection of its client can
/// take cannot be sent. Windows servers then close the durable open, so
/// the orphan goes at once with its lock (S3.4 step 3, S6.3). The open of
/// another client gets read, write and handle caching with no break, and
/// no reconnect finds the orphan (S6.4). An open without a lease has no
/// client key, so it purges such an orphan too. An orphan whose lease the
/// open does not break stays.
#[test]
fn a_lease_break_that_no_context_takes_purges_the_orphan() {
    let region = env("lost-none");
    let engine = &region.engine;
    let req = durable(lreq(1, ACCESS, SHARE_ALL, 1, CACHE_ALL), 4);
    let mut owner = who(engine);
    let mut other = who(engine);
    let res = open(engine, &mut owner, &req).1;
    assert_eq!(lock(engine, &mut owner, &lk(res.handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    open(engine, &mut owner, &durable(lreq(2, ACCESS, SHARE_ALL, 1, CACHE_ALL), 5));
    open(engine, &mut owner, &durable(lreq(3, ACCESS, SHARE_ALL, 1, CACHE_READ_HANDLE), 6));
    engine.reap_owner(&other.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    assert_eq!(info(engine, &mut other, 1).map(|f| (f.orphans, f.locks)), Some((1, 1)));
    let opener = durable(lreq(1, ACCESS, SHARE_ALL, 2, CACHE_ALL), 7);
    let (status, res) = open(engine, &mut other, &opener);
    assert_eq!((status, res.granted), (TNL_OK, CACHE_ALL));
    assert_eq!(grant(engine, 1, 1), None);
    assert_eq!(info(engine, &mut other, 1).map(|f| (f.orphans, f.locks)), Some((0, 0)));
    let mut back = who(engine);
    let mut reconnected = ReconnectRes::default();
    let status = reconnect(engine, &mut back, KIND_SMB2, &req.client, 4, &mut reconnected);
    assert_eq!(status, TNL_NOT_FOUND);
    assert_eq!(lock(engine, &mut other, &lk(res.handle, 2, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(open(engine, &mut other, &oreq(2, ACCESS, SHARE_ALL)).0, TNL_OK);
    assert_eq!(info(engine, &mut other, 2).unwrap().orphans, 0);
    let reader = lreq(3, TNL_READ, SHARE_ALL, 2, CACHE_ALL);
    let (status, res) = open(engine, &mut other, &reader);
    assert_eq!((status, res.granted), (TNL_OK, CACHE_READ_HANDLE));
    assert_eq!(info(engine, &mut other, 3).unwrap().orphans, 1);
    assert_eq!(breaks(engine, &other), vec![]);
    engine.check().unwrap();
}

/// MS-SMB2 3.3.4.7: for a persistent open whose lease break cannot be
/// sent, "the server MUST take no further action". So the break stays,
/// and the open waits for a reconnect or the timeout.
#[test]
fn a_persistent_orphan_keeps_its_lease_break() {
    let region = env("lost-persist");
    let engine = &region.engine;
    let mut req = durable(lreq(1, ACCESS, SHARE_ALL, 1, CACHE_ALL), 5);
    req.flags |= OPEN_PERSIST;
    orphan_of(engine, &req);
    let mut other = who(engine);
    let opener = oreq(1, ACCESS, SHARE_ALL);
    assert_eq!(open(engine, &mut other, &opener).0, TNL_BREAK_PENDING);
    let lease = grant(engine, 1, 1).map(|g| (g.0, g.1, g.2));
    assert_eq!(lease, Some((CACHE_ALL, CACHE_READ_HANDLE, true)));
    assert_eq!(breaks(engine, &other), vec![]);
    engine.check().unwrap();
}
