// SPDX-License-Identifier: LGPL-3.0-or-later
//! Most tests make by hand the state that a kill leaves at one step of the
//! slot allocator in alloc.rs. The end of the holder's owner must finish or
//! undo that step, and check() must then find no slot leaked.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::alloc::{STEP_BUMP, STEP_POP, STEP_PUSH};
use tnl_core::engine::{Txn, LOG_COMMITTED};
use tnl_core::layout::*;

/// Puts and deletes more records through `caller` than a cache holds, so that
/// its shard's list of small records holds some, and returns that shard.
fn fill_list(engine: &SimEngine, caller: &Who) -> usize {
    for i in 0..40 {
        assert_eq!(engine.rec_put(&caller.caller, 1, &Key { hi: 9, lo: i }, b"v", 0), TNL_OK);
    }
    for i in 0..40 {
        assert_eq!(engine.rec_del(&caller.caller, 1, &Key { hi: 9, lo: i }), TNL_OK);
    }
    let shard = caller.caller.shard as usize % SHARDS;
    assert_ne!(engine.hdr().tables[TABLE_RECORDS_SMALL].pools[shard].head.load(Relaxed), 0);
    shard
}

/// `reaper` ends `dead` as a dead owner.
fn end(engine: &SimEngine, reaper: &Who, dead: &Who) {
    engine.reap_owner(&reaper.caller, dead.caller.proc_, dead.caller.proc_gen, true);
    if let Err(message) = engine.check() {
        panic!("{}", message);
    }
}

#[test]
fn a_slot_taken_off_a_list_and_not_cached_goes_back() {
    let region = env("alloc-pop");
    let engine = &region.engine;
    let (survivor, holder) = (who(engine), who(engine));
    let shard = fill_list(engine, &survivor);
    let pool = &engine.hdr().tables[TABLE_RECORDS_SMALL].pools[shard];
    let slot = pool.head.load(Relaxed);
    // holder took the list's head off while it held the list, then died.
    pool.lock.word.store(holder.caller.identity, Relaxed);
    pool.slot.store(slot, Relaxed);
    pool.ctx.store(holder.caller.ctx, Relaxed);
    pool.step.store(STEP_POP, Relaxed);
    pool.head.store(engine.slot_hdr(TABLE_RECORDS_SMALL, slot).next_free.load(Relaxed), Relaxed);
    end(engine, &survivor, &holder);
    assert_eq!(pool.head.load(Relaxed), slot);
}

#[test]
fn a_slot_cached_before_its_holder_died_is_drained() {
    let region = env("alloc-pop-cached");
    let engine = &region.engine;
    let (survivor, holder) = (who(engine), who(engine));
    let shard = fill_list(engine, &survivor);
    let pool = &engine.hdr().tables[TABLE_RECORDS_SMALL].pools[shard];
    let slot = pool.head.load(Relaxed);
    let header = engine.slot_hdr(TABLE_RECORDS_SMALL, slot);
    // holder moved the head to its cache, which writes the cache entry, takes
    // the slot off the list and sets its state. It died before it counted
    // the entry.
    pool.lock.word.store(holder.caller.identity, Relaxed);
    pool.slot.store(slot, Relaxed);
    pool.ctx.store(holder.caller.ctx, Relaxed);
    pool.step.store(STEP_POP, Relaxed);
    let cache = engine.cache(holder.caller.ctx);
    cache.cache[TABLE_RECORDS_SMALL][0]
        .store((slot as u64) << 32 | header.gen.load(Relaxed) as u64, Relaxed);
    pool.head.store(header.next_free.load(Relaxed), Relaxed);
    header.state.store(SLOT_CACHED, Relaxed);
    end(engine, &survivor, &holder);
    assert_eq!(header.state.load(Relaxed), SLOT_FREE);
}

#[test]
fn a_slot_claimed_for_a_list_and_not_linked_is_linked() {
    let region = env("alloc-push");
    let engine = &region.engine;
    let (survivor, holder) = (who(engine), who(engine));
    let shard = fill_list(engine, &survivor);
    // holder took a slot of survivor's cache to free it onto list shard. It
    // claimed the slot by writing its generation and state, and died before the
    // link.
    let cache = engine.cache(survivor.caller.ctx);
    let count = cache.cache_len[TABLE_RECORDS_SMALL].load(Relaxed) as usize;
    assert!(count > 0);
    let entry = cache.cache[TABLE_RECORDS_SMALL][count - 1].load(Relaxed);
    cache.cache_len[TABLE_RECORDS_SMALL].store(count as u32 - 1, Relaxed);
    let (slot, generation) = ((entry >> 32) as u32, entry as u32);
    let pool = &engine.hdr().tables[TABLE_RECORDS_SMALL].pools[shard];
    pool.lock.word.store(holder.caller.identity, Relaxed);
    pool.slot.store(slot, Relaxed);
    pool.gen.store(generation, Relaxed);
    pool.step.store(STEP_PUSH, Relaxed);
    engine
        .slot_hdr(TABLE_RECORDS_SMALL, slot)
        .gen_state()
        .store(pack(generation + 1, SLOT_PUSHING | shard as u32), Relaxed);
    end(engine, &survivor, &holder);
    assert_eq!(pool.head.load(Relaxed), slot);
    assert_eq!(
        engine.slot_hdr(TABLE_RECORDS_SMALL, slot).gen_state().load(Relaxed),
        pack(generation + 1, SLOT_FREE)
    );
}

#[test]
fn slots_past_the_mark_that_no_cache_got_go_on_a_list() {
    let region = env("alloc-bump");
    let engine = &region.engine;
    let (survivor, holder) = (who(engine), who(engine));
    let table = &engine.hdr().tables[TABLE_RECORDS_LARGE];
    let base = table.high_water.load(Relaxed);
    // holder moved the mark on by 4 and cached the first slot by writing its
    // entry and state. It died before it counted the entry.
    table.bump.lock.word.store(holder.caller.identity, Relaxed);
    table.bump.slot.store(base, Relaxed);
    table.bump.gen.store(4, Relaxed);
    table.bump.ctx.store(holder.caller.ctx, Relaxed);
    table.bump.step.store(STEP_BUMP, Relaxed);
    table.high_water.store(base + 4, Relaxed);
    engine.cache(holder.caller.ctx).cache[TABLE_RECORDS_LARGE][0]
        .store((base as u64) << 32, Relaxed);
    engine.slot_hdr(TABLE_RECORDS_LARGE, base).state.store(SLOT_CACHED, Relaxed);
    end(engine, &survivor, &holder);
    for slot in base..base + 4 {
        assert_eq!(
            engine.slot_hdr(TABLE_RECORDS_LARGE, slot).state.load(Relaxed),
            SLOT_FREE,
            "slot {}",
            slot
        );
    }
}

/// Leaves shard `shard`'s list of small records as holder `dead` leaves it
/// when it is killed in pool_take after it wrote its cache entry for the
/// list's head. If `off_list`, it took the slot off the list too. The next
/// locker of the list finds the holder dead and repairs the step. Returns
/// the slot.
fn die_in_pool_take(engine: &SimEngine, dead: &Who, shard: usize, off_list: bool) -> u32 {
    let pool = &engine.hdr().tables[TABLE_RECORDS_SMALL].pools[shard];
    let slot = pool.head.load(Relaxed);
    let header = engine.slot_hdr(TABLE_RECORDS_SMALL, slot);
    pool.lock.word.store(dead.caller.identity, Relaxed);
    pool.slot.store(slot, Relaxed);
    pool.ctx.store(dead.caller.ctx, Relaxed);
    pool.step.store(STEP_POP, Relaxed);
    engine.cache(dead.caller.ctx).cache[TABLE_RECORDS_SMALL][0]
        .store((slot as u64) << 32 | header.gen.load(Relaxed) as u64, Relaxed);
    if off_list {
        pool.head.store(header.next_free.load(Relaxed), Relaxed);
    }
    engine.platform.kill(dead.caller.proc_);
    slot
}

/// Puts a record through `taker` from shard `shard`. Its empty cache refills
/// from that shard's list, head first, and the record takes the last slot
/// of the refill. So the list's head stays in the cache.
fn refill_from(engine: &SimEngine, taker: &Who, shard: usize) {
    let caller = tnl_core::Caller { shard: shard as u32, ..taker.caller };
    assert_eq!(engine.rec_put(&caller, 1, &Key { hi: 31, lo: 1 }, b"v", 0), TNL_OK);
}

/// Does context `ctx` hold small record slot `slot` in its cache, counted
/// and cached there?
fn cached_by(engine: &SimEngine, ctx: u32, slot: u32) -> bool {
    let cache = engine.cache(ctx);
    let count = (cache.cache_len[TABLE_RECORDS_SMALL].load(Relaxed) as usize).min(CACHE_SLOTS);
    let held = engine.slot_hdr(TABLE_RECORDS_SMALL, slot).gen_state().load(Relaxed);
    cache.cache[TABLE_RECORDS_SMALL][..count].iter().any(|cell| {
        let entry = cell.load(Relaxed);
        (entry >> 32) as u32 == slot && held == pack(entry as u32, SLOT_CACHED)
    })
}

/// A Txn has no Drop, so its log stays as a SIGKILL leaves it.
fn die(_txn: Txn<'_, Sim>) {}

#[test]
fn a_slot_put_back_on_its_list_stays_in_its_next_cache() {
    let region = env("alloc-pop-relisted");
    let engine = &region.engine;
    let (survivor, dead, taker) = (who(engine), who(engine), who(engine));
    let shard = fill_list(engine, &survivor);
    // dead took the head off the list and died before it set the state.
    let slot = die_in_pool_take(engine, &dead, shard, true);
    // taker takes the dead holder's lock, repairs the list and caches the
    // slot. The dead holder's entry must not match that stay when the dead
    // owner's end drains its cache.
    refill_from(engine, &taker, shard);
    assert!(cached_by(engine, taker.caller.ctx, slot));
    end(engine, &survivor, &dead);
    assert!(cached_by(engine, taker.caller.ctx, slot));
}

#[test]
fn a_slot_left_at_the_head_of_its_list_stays_in_its_next_cache() {
    let region = env("alloc-pop-listed");
    let engine = &region.engine;
    let (survivor, dead, taker) = (who(engine), who(engine), who(engine));
    let shard = fill_list(engine, &survivor);
    // dead wrote its cache entry and died before it moved the list's head.
    let slot = die_in_pool_take(engine, &dead, shard, false);
    refill_from(engine, &taker, shard);
    assert!(cached_by(engine, taker.caller.ctx, slot));
    end(engine, &survivor, &dead);
    assert!(cached_by(engine, taker.caller.ctx, slot));
}

#[test]
fn a_slot_whose_free_a_recovery_finishes_stays_in_its_next_cache() {
    let region = env("alloc-put-recovered");
    let engine = &region.engine;
    let (survivor, dead, taker) = (who(engine), who(engine), who(engine));
    // Stripe 0 is a file stripe, so its transactions use the context's first
    // log.
    let stripe = 0;
    let mut txn = engine.begin(stripe, &dead.caller);
    let slot = txn.alloc(TABLE_RECORDS_SMALL);
    assert!(txn.done());
    let shard = fill_list(engine, &survivor);
    // dead frees the slot and commits. Its cache_put writes the entry, which
    // names the slot's next generation, and dies before it moves the slot.
    let generation = engine.slot_hdr(TABLE_RECORDS_SMALL, slot).gen.load(Relaxed);
    let mut txn = engine.begin(stripe, &dead.caller);
    txn.free(TABLE_RECORDS_SMALL, slot);
    die(txn);
    unsafe { (*engine.ctx_log(dead.caller.ctx, 0)).state.store(LOG_COMMITTED, Relaxed) };
    let cache = engine.cache(dead.caller.ctx);
    let count = cache.cache_len[TABLE_RECORDS_SMALL].load(Relaxed) as usize;
    cache.cache[TABLE_RECORDS_SMALL][count]
        .store((slot as u64) << 32 | (generation + 1) as u64, Relaxed);
    // survivor takes the stripe and finishes the free, as the dead owner's
    // end does before its drain. The slot goes on survivor's list.
    let lock = &engine.stripe(stripe).lock;
    assert!(lock.steal(dead.caller.identity, survivor.caller.identity));
    engine.recover(
        0,
        stripe,
        dead.caller.identity,
        survivor.caller.identity,
        survivor.caller.shard,
    );
    lock.unlock();
    refill_from(engine, &taker, shard);
    assert!(cached_by(engine, taker.caller.ctx, slot));
    end(engine, &survivor, &dead);
    assert!(cached_by(engine, taker.caller.ctx, slot));
}

#[test]
fn a_drained_cache_names_no_slot() {
    let region = env("alloc-drain-clears");
    let engine = &region.engine;
    let (survivor, ender) = (who(engine), who(engine));
    fill_list(engine, &ender);
    end(engine, &survivor, &ender);
    let cache = engine.cache(ender.caller.ctx);
    for table in 0..CACHED_TABLES {
        assert_eq!(cache.cache_len[table].load(Relaxed), 0, "table {}", table);
        assert!(cache.cache[table].iter().all(|cell| cell.load(Relaxed) == 0), "table {}", table);
    }
}
