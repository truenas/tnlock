// SPDX-License-Identifier: LGPL-3.0-or-later
//! An operation that broke a file's grants keeps other keys' grants from
//! coming back above its targets until it is done (S4.11). A break holds
//! until its change ends, a delete open until it closes, and a wait until
//! its retry (MS-FSA 2.1.4.12 and 2.1.4.12.1, RFC 8881 18.30.4 and 18.9.4).

mod common;
use common::*;
use tnl_core::abi::*;

fn break_end(engine: &SimEngine, caller: &mut Who, handle: u64) -> i32 {
    engine.break_end(&caller.caller, &mut caller.scratch, handle)
}

/// A LOCAL open with delete access, which is the open an NFS4 REMOVE or
/// RENAME makes.
fn delete_open(ino: u64) -> tnl_core::req::OpenArgs {
    let req = OpenReq {
        file: fid(ino),
        ..OpenReq::local(LocalOpen { access: TNL_DELETE, ..LocalOpen::default() })
    };
    let mut args = tnl_core::req::OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&req, &mut args), TNL_OK);
    args
}

/// RFC 8881 18.9.4 holds a LINK "until all delegations are returned or
/// revoked", and MS-FSA 2.1.4.12 breaks handle caching before a rename. A
/// lease that comes between the break and the change keeps no handle
/// caching until the change ends.
#[test]
fn a_name_break_holds_handle_caching_until_its_change_ends() {
    let region = env("hold-name");
    let engine = &region.engine;
    let (mut breaker, mut other) = (who(engine), who(engine));
    let handle = open(engine, &mut breaker, &oreq(1, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut breaker, handle, BREAK_NAME).0, TNL_OK);
    let opened = open(engine, &mut other, &lreq(1, TNL_READ, SHARE_ALL, 7, CACHE_READ_HANDLE)).1;
    assert_eq!(opened.granted, CACHE_READ, "no handle caching while the rename runs");
    assert_eq!(break_end(engine, &mut breaker, handle), TNL_OK);
    let opened = open(engine, &mut other, &lreq(1, TNL_READ, SHARE_ALL, 8, CACHE_READ_HANDLE)).1;
    assert_eq!(opened.granted, CACHE_READ_HANDLE);
    engine.check().unwrap();
}

/// MS-SMB2 3.3.1.4: a write revokes read caching. A lease that comes
/// between the break and the write gets none until the write ends, and a
/// close ends the hold too.
#[test]
fn a_data_break_holds_read_caching_until_it_ends() {
    let region = env("hold-data");
    let engine = &region.engine;
    let (mut breaker, mut other) = (who(engine), who(engine));
    let handle = open(engine, &mut breaker, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut breaker, handle, BREAK_DATA).0, TNL_OK);
    assert_eq!(open(engine, &mut other, &lreq(2, TNL_READ, SHARE_ALL, 7, CACHE_READ)).1.granted, 0);
    assert_eq!(close(engine, &mut breaker, handle).0, TNL_OK);
    assert_eq!(
        open(engine, &mut other, &lreq(2, TNL_READ, SHARE_ALL, 8, CACHE_READ)).1.granted,
        CACHE_READ
    );
    engine.check().unwrap();
}

/// S4.11: a delete open holds until it closes, so a lease that comes while
/// the name goes gets no handle caching.
#[test]
fn a_delete_open_holds_handle_caching_until_it_closes() {
    let region = env("hold-delete");
    let engine = &region.engine;
    let (mut deleter, mut other) = (who(engine), who(engine));
    let delete_handle = open(engine, &mut deleter, &delete_open(3)).1.handle;
    let opened = open(engine, &mut other, &lreq(3, TNL_READ, SHARE_ALL, 7, CACHE_READ_HANDLE)).1;
    assert_eq!(opened.granted, CACHE_READ);
    // tnl_break_end leaves a delete open's own hold.
    assert_eq!(break_end(engine, &mut deleter, delete_handle), TNL_OK);
    let opened = open(engine, &mut other, &lreq(3, TNL_READ, SHARE_ALL, 8, CACHE_READ_HANDLE)).1;
    assert_eq!(opened.granted, CACHE_READ);
    assert_eq!(close(engine, &mut deleter, delete_handle).0, TNL_OK);
    let opened = open(engine, &mut other, &lreq(3, TNL_READ, SHARE_ALL, 9, CACHE_READ_HANDLE)).1;
    assert_eq!(opened.granted, CACHE_READ_HANDLE);
    engine.check().unwrap();
}

/// MS-FSA 2.1.4.12.1: a request that broke an oplock resumes from there.
/// A waiter retries instead, and its wait holds the broken lease at its
/// target until the retry, so the lease's holder cannot take write caching
/// back first. Without a retry, the hold ends at the break timeout.
#[test]
fn a_wait_holds_the_broken_lease_until_the_retry() {
    let region = env("hold-wait");
    let engine = &region.engine;
    let (mut waiter, mut holder) = (who(engine), who(engine));
    let lease_req = lreq(4, TNL_READ | TNL_WRITE, SHARE_ALL, 7, CACHE_READ_WRITE);
    let holder_open = open(engine, &mut holder, &lease_req).1;
    assert_eq!(holder_open.granted, CACHE_READ_WRITE);
    let write_req = oreq(4, TNL_READ | TNL_WRITE, SHARE_ALL);
    assert_eq!(open(engine, &mut waiter, &write_req).0, TNL_BREAK_PENDING);
    assert_eq!(ack(engine, &mut holder, 4, 7, CACHE_READ), TNL_OK);
    // The holder's own key asks again, and stays at its target.
    assert_eq!(open(engine, &mut holder, &lease_req).1.granted, CACHE_READ);
    // The retry goes through, and ends the hold.
    let (status, retried) = open(engine, &mut waiter, &write_req);
    assert_eq!(status, TNL_OK);
    assert_eq!(close(engine, &mut waiter, retried.handle).0, TNL_OK);
    assert_eq!(open(engine, &mut holder, &lease_req).1.granted, CACHE_READ_WRITE);
    engine.check().unwrap();

    // A waiter that never retries holds for the break timeout, which is
    // 200 ms here.
    let holder_open =
        open(engine, &mut holder, &lreq(5, TNL_READ | TNL_WRITE, SHARE_ALL, 9, CACHE_READ_WRITE)).1;
    assert_eq!(holder_open.granted, CACHE_READ_WRITE);
    assert_eq!(
        open(engine, &mut waiter, &oreq(5, TNL_READ | TNL_WRITE, SHARE_ALL)).0,
        TNL_BREAK_PENDING
    );
    assert_eq!(ack(engine, &mut holder, 5, 9, CACHE_READ), TNL_OK);
    let lease_req = lreq(5, TNL_READ | TNL_WRITE, SHARE_ALL, 9, CACHE_READ_WRITE);
    assert_eq!(open(engine, &mut holder, &lease_req).1.granted, CACHE_READ);
    advance(engine, 300);
    assert_eq!(open(engine, &mut holder, &lease_req).1.granted, CACHE_READ_WRITE);
    engine.check().unwrap();
}

/// RFC 8881 18.30.4 recalls only the delegations of clients other than the
/// one that sets the attributes. Its hold spares its own client too.
#[test]
fn a_hold_spares_its_own_clients_delegation() {
    let region = env("hold-own");
    let engine = &region.engine;
    let (mut setter, mut other) = (who(engine), who(engine));
    let opened = open(engine, &mut setter, &rreq(6, TNL_READ, SHARE_ALL, 1, CACHE_READ)).1;
    assert_eq!(opened.granted, CACHE_READ);
    assert_eq!(brk(engine, &mut setter, opened.handle, BREAK_ATTR).0, TNL_OK);
    assert!(breaks(engine, &setter).is_empty(), "the client's own delegation stays");
    assert_eq!(
        open(engine, &mut setter, &rreq(6, TNL_READ, SHARE_ALL, 1, CACHE_READ)).1.granted,
        CACHE_READ
    );
    assert_eq!(open(engine, &mut other, &rreq(6, TNL_READ, SHARE_ALL, 2, CACHE_READ)).1.granted, 0);
    assert_eq!(break_end(engine, &mut setter, opened.handle), TNL_OK);
    assert_eq!(
        open(engine, &mut other, &rreq(6, TNL_READ, SHARE_ALL, 3, CACHE_READ)).1.granted,
        CACHE_READ
    );
    engine.check().unwrap();
}

/// MS-FSA 2.1.4.12.2: an operation breaks no oplock of its own key, so its
/// hold limits nothing for that key. The holder's own lease may still
/// grow while the change runs, and another key's may not.
#[test]
fn a_hold_lets_its_own_lease_grow() {
    let region = env("hold-grow");
    let engine = &region.engine;
    let (mut breaker, mut another) = (who(engine), who(engine));
    let opened = open(engine, &mut breaker, &lreq(8, TNL_READ, SHARE_ALL, 5, CACHE_READ)).1;
    assert_eq!(opened.granted, CACHE_READ);
    assert_eq!(brk(engine, &mut breaker, opened.handle, BREAK_NAME).0, TNL_OK);
    let own = open(engine, &mut breaker, &lreq(8, TNL_READ, SHARE_ALL, 5, CACHE_READ_HANDLE)).1;
    assert_eq!(own.granted, CACHE_READ_HANDLE);
    let other = open(engine, &mut another, &lreq(8, TNL_READ, SHARE_ALL, 6, CACHE_READ_HANDLE)).1;
    assert_eq!(other.granted, CACHE_READ);
    engine.check().unwrap();
}

/// S4.11: an orphan's owner will not make the change, so its hold ends.
#[test]
fn an_orphans_hold_ends_with_its_owner() {
    let region = env("hold-orphan");
    let engine = &region.engine;
    let (mut owner, mut other) = (who(engine), who(engine));
    let req = durable(lreq(7, TNL_READ, SHARE_ALL, 4, CACHE_READ_HANDLE), 11);
    let handle = open(engine, &mut owner, &req).1.handle;
    assert_eq!(brk(engine, &mut owner, handle, BREAK_NAME).0, TNL_OK);
    let opened = open(engine, &mut other, &lreq(7, TNL_READ, SHARE_ALL, 5, CACHE_READ_HANDLE)).1;
    assert_eq!(opened.granted, CACHE_READ);
    engine.reap_owner(&other.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    let opened = open(engine, &mut other, &lreq(7, TNL_READ, SHARE_ALL, 6, CACHE_READ_HANDLE)).1;
    assert_eq!(opened.granted, CACHE_READ_HANDLE);
    engine.check().unwrap();
}
