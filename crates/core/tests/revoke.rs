// SPDX-License-Identifier: LGPL-3.0-or-later
//! S11.6: a revoke that fails in one bucket goes on through the others,
//! and a second call finishes what the first could not.

mod common;
use common::*;
use tnl_core::abi::*;
use tnl_core::layout::*;

use std::sync::atomic::Ordering::Relaxed;
#[test]
fn a_revoke_goes_on_past_a_full_table_and_again_completes() {
    let region = env("revoke-full");
    let engine = &region.engine;
    let (mut holder, revoker) = (who(engine), who(engine));
    // Two files of fsid 9 lie in buckets x and y with x < y. The first file
    // gets two grants and the second gets one.
    let ino = |b: &dyn Fn(u32) -> bool| {
        (1..10_000u64).find(|&i| b(engine.file_place(&fid(i)).0)).unwrap()
    };
    let (first_ino, second_ino) = {
        let first_ino = ino(&|b| b < 100);
        (first_ino, ino(&|b| b > engine.file_place(&fid(first_ino)).0 + 100))
    };
    // Two lease keys may each hold read caching on one file. A break to
    // none needs no ack, but each lease gets an event.
    open(engine, &mut holder, &lreq(first_ino, TNL_READ, SHARE_ALL, 1, CACHE_READ));
    open(engine, &mut holder, &lreq(first_ino, TNL_READ, SHARE_ALL, 2, CACHE_READ));
    open(engine, &mut holder, &lreq(second_ino, TNL_READ, SHARE_ALL, 3, CACHE_READ));
    // With one event node left, the first bucket's two breaks cannot both
    // have one, but the second bucket's break can. The revoker's own cache
    // of nodes is emptied first.
    engine.cache(revoker.caller.ctx).cache_len[TABLE_WAITER].store(0, Relaxed);
    let (count, table) =
        (engine.layout.tables[TABLE_WAITER].count, &engine.hdr().tables[TABLE_WAITER]);
    let base = table.high_water.load(Relaxed);
    for slot in base..count - 1 {
        engine.slot_hdr(TABLE_WAITER, slot).state.store(SLOT_USED, Relaxed);
    }
    table.high_water.store(count - 1, Relaxed);
    let mut res = RevokeRes::default();
    let mut scratch = tnl_core::Scratch::new();
    assert_eq!(
        engine.fsid_revoke(&revoker.caller, &mut scratch, 9, REVOKE_GRANTS, &mut res),
        -libc::ENOSPC
    );
    assert_eq!(res.grants, 1, "the bucket after the full one was not revoked");
    assert_eq!(grant(engine, second_ino, 3).map(|g| g.0), Some(0));
    assert_eq!(grant(engine, first_ino, 1).map(|g| g.0), Some(CACHE_READ));
    assert_eq!(grant(engine, first_ino, 2).map(|g| g.0), Some(CACHE_READ));
    // With room again, a second call does the rest, and what the first call
    // did stays done.
    for slot in base..count - 1 {
        engine.slot_hdr(TABLE_WAITER, slot).state.store(SLOT_FREE, Relaxed);
    }
    table.high_water.store(base, Relaxed);
    assert_eq!(
        engine.fsid_revoke(&revoker.caller, &mut scratch, 9, REVOKE_GRANTS, &mut res),
        TNL_OK
    );
    assert_eq!(res.grants, 2);
    assert_eq!(grant(engine, first_ino, 1).map(|g| g.0), Some(0));
    assert_eq!(grant(engine, first_ino, 2).map(|g| g.0), Some(0));
    assert_eq!(events(engine, &holder).len(), 3);
}
