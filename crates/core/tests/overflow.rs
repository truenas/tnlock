// SPDX-License-Identifier: LGPL-3.0-or-later
//! An operation whose undo log outgrows the 64 KiB shared log must still
//! complete and leave every invariant intact.

mod common;
use common::*;
use tnl_core::abi::*;

#[test]
fn close_with_thousands_of_locks() {
    let region = env("ovl-locks");
    let engine = &region.engine;
    let mut caller = who(engine);
    let (status, res) = open(engine, &mut caller, &oreq(1, TNL_READ | TNL_WRITE, 7));
    assert_eq!(status, TNL_OK);
    for i in 0..3000u64 {
        let lock_req = LockReq {
            handle: res.handle,
            owner: 1,
            off: i * 8,
            len: 8,
            flags: LK_EXCL,
            kind: LOCK_WINDOWS,
            alloc_size: 0,
        };
        let mut token = 0;
        assert_eq!(
            engine.lock(
                &caller.caller,
                &mut caller.scratch,
                &lock_req,
                false,
                &mut token,
                &mut LockReq::default()
            ),
            TNL_OK
        );
    }
    engine.check().unwrap();
    let (status, _) = close(engine, &mut caller, res.handle);
    assert_eq!(status, TNL_OK);
    engine.check().unwrap();
    assert!(info(engine, &mut caller, 1).is_none(), "the file keeps state after its last close");
}

#[test]
fn one_open_breaks_a_thousand_leases() {
    let region = env("ovl-breaks");
    let engine = &region.engine;
    let mut holder = who(engine);
    for i in 0..1000u64 {
        let mut req = oreq(2, TNL_READ, 7);
        req.client = Key { hi: 7, lo: 0 };
        req.lease = Key { hi: 7, lo: i + 1 };
        req.want = CACHE_READ;
        let (status, res) = open(engine, &mut holder, &req);
        assert_eq!(status, TNL_OK);
        assert_eq!(res.granted, CACHE_READ);
    }
    engine.check().unwrap();
    let mut breaker = who(engine);
    let mut req = oreq(2, TNL_WRITE, 7);
    req.flags = OPEN_BREAK_READ;
    let (status, _) = open(engine, &mut breaker, &req);
    assert_eq!(status, TNL_OK);
    engine.check().unwrap();
    let mut count = 0;
    loop {
        let got = events(engine, &holder);
        if got.is_empty() {
            break;
        }
        count += got.iter().filter(|ev| ev.type_ == EV_BREAK && ev.to == 0).count();
    }
    assert_eq!(count, 1000, "every lease gets its break");
}

#[test]
fn one_open_purges_hundreds_of_orphans() {
    let region = env("ovl-orphans");
    let engine = &region.engine;
    let mut owner = who(engine);
    for i in 0..500u64 {
        // With handle caching in its grant, a durable open becomes an
        // orphan (S6.2).
        let mut req = oreq(3, TNL_READ, 7);
        req.client = Key { hi: 9, lo: 0 };
        req.lease = Key { hi: 9, lo: i + 1 };
        req.want = CACHE_READ | CACHE_HANDLE;
        req.flags = OPEN_DURABLE;
        req.cookie = i + 1;
        let (status, _) = open(engine, &mut owner, &req);
        assert_eq!(status, TNL_OK);
    }
    let opener = who(engine);
    engine.reap_owner(&opener.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    engine.check().unwrap();
    let mut opener = opener;
    assert_eq!(info(engine, &mut opener, 3).expect("file").orphans, 500);
    let (status, _) = open(engine, &mut opener, &oreq(3, TNL_READ | TNL_WRITE, 0));
    assert_eq!(status, TNL_OK, "the conflicting orphans are purged (S6.3)");
    engine.check().unwrap();
    let file_info = info(engine, &mut opener, 3).expect("file");
    assert_eq!((file_info.opens, file_info.orphans), (1, 0));
}
