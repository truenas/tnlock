// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check repairs and rollbacks, and several run a repair
//! twice. A process that undoes a dead holder's transaction can die inside
//! the undo, before the log goes idle, and the next locker of the stripe
//! then replays the same entries. The tests are deterministic. A holder
//! that dies is a transaction forgotten while active, because a Txn has no
//! Drop and so its log stays as a SIGKILL leaves it. A repairer that dies
//! is a repair whose log is then put back as it found it.

use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::engine::{LOG_ACTIVE, LOG_COMMITTED, LOG_IDLE};
use tnl_core::layout::*;
use tnl_core::refusals::{site, Refusal};
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine};

mod common;

/// The engine drops before the directory of its region.
struct Rig {
    engine: Engine,
    caller: Caller,
    _dir: common::TestDir,
}

/// Maps a region as the library does, with liveness from the kernel's
/// locks rather than daemon mode, and attaches this process once.
fn rig(name: &str) -> Rig {
    let dir = common::test_dir(name);
    let cfg = common::config(4096, 64, 200);
    let engine = Engine::new(create_region(&dir.path, &cfg, false).expect("region"), false);
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).expect("proc");
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    Rig { engine, caller: Caller::new(proc, proc_gen, ctx, ctx_gen), _dir: dir }
}

fn file_stripe(engine: &Engine, ino: u64) -> u32 {
    engine.file_place(&FileId { fsid: 6, ino, ..FileId::default() }).1
}

/// The holder dies in the middle of a transaction. Its Txn has no Drop, so
/// the log stays active, as a SIGKILL leaves it.
fn die<P: tnl_core::Platform>(_txn: tnl_core::engine::Txn<'_, P>) {}

/// The file-stripe undo log of context `ctx`.
#[allow(clippy::mut_from_ref)]
fn log_of(engine: &Engine, ctx: u32) -> &mut LogHdr {
    unsafe { &mut *engine.ctx_log(ctx, 0) }
}

/// A holder takes a grant slot on stripe `stripe`, logs an image of it,
/// changes it and dies. Returns the slot, its generation and the log's
/// length.
fn die_holding_a_new_grant(region: &Rig, stripe: u32) -> (u32, u32, u32) {
    let mut txn = region.engine.begin(stripe, &region.caller);
    let grant = txn.alloc(TABLE_GRANT);
    assert_ne!(grant, 0, "no grant slot");
    txn.touch(region.engine.grant(grant));
    region.engine.grant(grant).open_count.store(7, Relaxed);
    let generation = region.engine.slot_hdr(TABLE_GRANT, grant).gen.load(Relaxed);
    die(txn);
    let log = log_of(&region.engine, region.caller.ctx);
    assert_eq!(log.state.load(Relaxed), LOG_ACTIVE, "the dead holder's log is not active");
    (grant, generation, log.len)
}

/// A repair of stripe `stripe` on shard `shard` dies after its undo but
/// before the log goes idle.
fn repair_and_die(region: &Rig, stripe: u32, shard: u32, len: u32) {
    region.engine.recover(0, stripe, region.caller.identity, region.caller.identity, shard);
    let log = log_of(&region.engine, region.caller.ctx);
    assert_eq!(log.state.load(Relaxed), LOG_IDLE, "the repair did not run");
    log.len = len;
    log.state.store(LOG_ACTIVE, Relaxed);
}

/// The second repair undoes the same entries. The slot the first one freed
/// must not go onto a second free list, or one slot would have two owners.
#[test]
fn a_repair_run_twice_frees_no_slot_twice() {
    let region = rig("rec-twice");
    let stripe = file_stripe(&region.engine, 1);
    let (grant, generation, len) = die_holding_a_new_grant(&region, stripe);
    repair_and_die(&region, stripe, 0, len);
    assert_eq!(
        region.engine.slot_hdr(TABLE_GRANT, grant).gen_state().load(Relaxed),
        pack(generation.wrapping_add(1), SLOT_FREE),
        "the first repair did not free the slot"
    );
    region.engine.recover(0, stripe, region.caller.identity, region.caller.identity, 1);
    assert_eq!(
        log_of(&region.engine, region.caller.ctx).state.load(Relaxed),
        LOG_IDLE,
        "the second repair did not run"
    );
    region.engine.unlock_stripe(stripe);
    if let Err(message) = region.engine.check() {
        panic!("a repair run twice broke the region: {}", message);
    }
}

/// Between the two repairs the freed slot goes to a new owner. The second
/// repair must leave that owner's slot as it is.
#[test]
fn a_repair_run_twice_leaves_a_reused_slot_alone() {
    let region = rig("rec-reuse");
    let stripe = file_stripe(&region.engine, 1);
    let other_stripe = (2..4096)
        .map(|i| file_stripe(&region.engine, i))
        .find(|&s| s != stripe)
        .expect("a second stripe");
    let (grant, generation, len) = die_holding_a_new_grant(&region, stripe);
    repair_and_die(&region, stripe, 5, len);
    region.engine.unlock_stripe(stripe);

    // Another context of this process, on the shard the slot went to,
    // takes slots until it gets that one.
    let (other_ctx, other_ctx_gen) =
        region.engine.ctx_attach(region.caller.proc_, region.caller.proc_gen).expect("ctx");
    let mut other_caller =
        Caller::new(region.caller.proc_, region.caller.proc_gen, other_ctx, other_ctx_gen);
    other_caller.shard = 5;
    let mut txn = region.engine.begin(other_stripe, &other_caller);
    let mut taken = Vec::new();
    loop {
        let slot = txn.alloc(TABLE_GRANT);
        assert_ne!(slot, 0, "the freed slot never came back");
        taken.push((slot, region.engine.slot_hdr(TABLE_GRANT, slot).gen.load(Relaxed)));
        if slot == grant {
            break;
        }
    }
    txn.commit();
    region.engine.unlock_stripe(other_stripe);
    region.engine.grant(grant).open_count.store(0x5a5a, Relaxed);
    let owned = region.engine.slot_hdr(TABLE_GRANT, grant).gen_state().load(Relaxed);
    assert_eq!(owned, pack(generation.wrapping_add(1), SLOT_USED));

    // The stripe still names the dead holder's log, so the next locker
    // repeats the repair.
    assert_eq!(region.engine.stripe(stripe).log.load(Relaxed) >> 1, region.caller.ctx);
    region.engine.stripe(stripe).lock.lock(region.caller.identity, &region.engine);
    region.engine.recover(0, stripe, region.caller.identity, region.caller.identity, 6);
    region.engine.unlock_stripe(stripe);
    assert_eq!(
        log_of(&region.engine, region.caller.ctx).state.load(Relaxed),
        LOG_IDLE,
        "the second repair did not run"
    );
    assert_eq!(
        region.engine.grant(grant).open_count.load(Relaxed),
        0x5a5a,
        "the second repair wrote over the new owner"
    );
    assert_eq!(
        region.engine.slot_hdr(TABLE_GRANT, grant).gen_state().load(Relaxed),
        owned,
        "the second repair took the slot from its new owner"
    );

    // Nothing names the new owner's slots, so they go back before the
    // check.
    for (slot, taken_gen) in taken {
        region.engine.free_slot(TABLE_GRANT, slot, taken_gen, SLOT_USED, region.caller.identity, 0);
    }
    if let Err(message) = region.engine.check() {
        panic!("{}", message);
    }
}

/// Each run of the repair puts back an existing slot that the dead
/// transaction changed, so undoing twice is the same as undoing once.
#[test]
fn a_repair_run_twice_restores_an_old_slot_once() {
    let region = rig("rec-old");
    let stripe = file_stripe(&region.engine, 1);
    // A grant is committed, and then a holder changes it and dies.
    let mut txn = region.engine.begin(stripe, &region.caller);
    let grant = txn.alloc(TABLE_GRANT);
    region.engine.grant(grant).open_count.store(3, Relaxed);
    assert!(txn.done());
    let gen_state = region.engine.slot_hdr(TABLE_GRANT, grant).gen_state().load(Relaxed);
    let mut txn = region.engine.begin(stripe, &region.caller);
    txn.touch(region.engine.grant(grant));
    region.engine.grant(grant).open_count.store(9, Relaxed);
    die(txn);
    let len = log_of(&region.engine, region.caller.ctx).len;
    repair_and_die(&region, stripe, 0, len);
    assert_eq!(region.engine.grant(grant).open_count.load(Relaxed), 3);
    region.engine.recover(0, stripe, region.caller.identity, region.caller.identity, 1);
    region.engine.unlock_stripe(stripe);
    assert_eq!(region.engine.grant(grant).open_count.load(Relaxed), 3);
    assert_eq!(
        region.engine.slot_hdr(TABLE_GRANT, grant).gen_state().load(Relaxed),
        gen_state,
        "the repair moved an old slot's header"
    );
    region.engine.free_slot(
        TABLE_GRANT,
        grant,
        gen_state as u32,
        SLOT_USED,
        region.caller.identity,
        0,
    );
    if let Err(message) = region.engine.check() {
        panic!("{}", message);
    }
}

/// A log entry's offset and length are words in shared memory. An offset
/// whose sum with the length wraps must be refused rather than copied to.
/// The test puts a forged entry beside a real one, and the real one's
/// landing shows that the walk ran.
#[test]
fn a_log_image_that_wraps_the_region_is_refused() {
    let region = rig("rec-wrap");
    let stripe = file_stripe(&region.engine, 1);
    let mut txn = region.engine.begin(stripe, &region.caller);
    let grant = txn.alloc(TABLE_GRANT);
    region.engine.grant(grant).open_count.store(0x2222, Relaxed);
    assert!(txn.done());
    let mut txn = region.engine.begin(stripe, &region.caller);
    txn.touch(region.engine.grant(grant));
    region.engine.grant(grant).open_count.store(5, Relaxed);
    die(txn);
    let log = log_of(&region.engine, region.caller.ctx);
    unsafe {
        let entry = (log as *mut LogHdr as *mut u8)
            .add(std::mem::size_of::<LogHdr>())
            .add(log.len as usize);
        *(entry as *mut u32) = tnl_core::engine::ENTRY_IMAGE;
        *(entry.add(4) as *mut u32) = 16;
        *(entry.add(8) as *mut u64) = u64::MAX - 7;
        std::ptr::write_bytes(entry.add(16), 0xee, 16);
    }
    log.len += 32;
    region.engine.recover(0, stripe, region.caller.identity, region.caller.identity, 0);
    region.engine.unlock_stripe(stripe);
    assert_eq!(
        region.engine.grant(grant).open_count.load(Relaxed),
        0x2222,
        "the real entry did not land"
    );
    let gen_state = region.engine.slot_hdr(TABLE_GRANT, grant).gen_state().load(Relaxed);
    region.engine.free_slot(
        TABLE_GRANT,
        grant,
        gen_state as u32,
        SLOT_USED,
        region.caller.identity,
        0,
    );
    if let Err(message) = region.engine.check() {
        panic!("{}", message);
    }
}

/// A holder that dies after it takes a stripe's lock, and before it names
/// its own log there, leaves the stripe naming the last holder's log. That
/// holder lives, and runs a transaction on another stripe. On arm64 a
/// repairer may see its log active together with the stripe of its last
/// transaction, which the test writes there. The takeover must leave that
/// log and what it covers alone.
#[test]
fn a_repair_leaves_alone_the_log_of_a_holder_that_lives() {
    let env = common::env("rec-live-log");
    let engine = &env.engine;
    let dead = common::who(engine);
    let live = common::who(engine);
    // It attaches last, so it is the process that the engine counts alive.
    let repairer = common::who(engine);
    let stripe = engine.file_place(&common::fid(1)).1;
    let other_stripe = (2..4096)
        .map(|ino| engine.file_place(&common::fid(ino)).1)
        .find(|&found| found != stripe)
        .expect("a second stripe");
    let last = engine.begin(stripe, &live.caller);
    assert!(last.done());
    assert_eq!(engine.stripe(stripe).log.load(Relaxed) >> 1, live.caller.ctx);
    let mut txn = engine.begin(other_stripe, &live.caller);
    let grant = txn.alloc(TABLE_GRANT);
    assert_ne!(grant, 0, "no grant slot");
    txn.touch(engine.grant(grant));
    engine.grant(grant).open_count.store(7, Relaxed);
    let log = engine.ctx_log(live.caller.ctx, 0);
    let (state, len) = unsafe { ((*log).state.load(Relaxed), (*log).len) };
    assert_eq!(state, LOG_ACTIVE);
    unsafe { (*log).stripe.store(stripe, Relaxed) };
    assert_eq!(engine.stripe(stripe).lock.lock(dead.caller.identity, engine), 0);
    engine.platform.kill(dead.caller.proc_);
    let repair = engine.begin(stripe, &repairer.caller);
    assert!(repair.done());
    assert_eq!(
        unsafe { ((*log).state.load(Relaxed), (*log).len) },
        (state, len),
        "the repair ended the live holder's transaction"
    );
    assert_eq!(engine.grant(grant).open_count.load(Relaxed), 7, "the repair undid a live change");
    assert_eq!(
        engine.slot_hdr(TABLE_GRANT, grant).load_state(Relaxed),
        SLOT_USED,
        "the repair freed the live holder's slot"
    );
    unsafe { (*log).stripe.store(other_stripe, Relaxed) };
    txn.set_failed(true);
    assert!(!txn.done());
    engine.reap_owner(&repairer.caller, dead.caller.proc_, dead.caller.proc_gen, false);
    engine.check().unwrap();
}

/// A repairer that takes a stripe over from a dead holder, and dies before
/// its repair ends, leaves the lock naming itself and the stripe naming the
/// holder's log. The next taker must finish the repair, though the log is
/// not that of the holder it took the lock from.
#[test]
fn a_repair_left_by_a_dead_repairer_is_finished() {
    let env = common::env("rec-chain");
    let engine = &env.engine;
    let holder = common::who(engine);
    let repairer = common::who(engine);
    // It attaches last, so it is the process that the engine counts alive.
    let taker = common::who(engine);
    let stripe = engine.file_place(&common::fid(1)).1;
    let grant = {
        // A Txn has no Drop, so its log stays active, as a death leaves it.
        let mut txn = engine.begin(stripe, &holder.caller);
        let grant = txn.alloc(TABLE_GRANT);
        assert_ne!(grant, 0, "no grant slot");
        txn.touch(engine.grant(grant));
        engine.grant(grant).open_count.store(7, Relaxed);
        grant
    };
    engine.platform.kill(holder.caller.proc_);
    assert!(engine.stripe(stripe).lock.steal(holder.caller.identity, repairer.caller.identity));
    engine.platform.kill(repairer.caller.proc_);
    let txn = engine.begin(stripe, &taker.caller);
    assert!(txn.done());
    assert_eq!(
        unsafe { (*engine.ctx_log(holder.caller.ctx, 0)).state.load(Relaxed) },
        LOG_IDLE,
        "the repair was not finished"
    );
    assert_ne!(
        engine.slot_hdr(TABLE_GRANT, grant).load_state(Relaxed),
        SLOT_USED,
        "the dead holder's slot stayed taken"
    );
    for dead in [&holder, &repairer] {
        engine.reap_owner(&taker.caller, dead.caller.proc_, dead.caller.proc_gen, false);
    }
    engine.check().unwrap();
}

/// A close whose transaction rolls back because a table is full (S10.4)
/// leaves the open as it was, and its durable cookie with it. A reconnect
/// still finds the cookie, and a second open with the same cookie is
/// refused (S6.1).
#[test]
fn a_rolled_back_close_keeps_the_durable_cookie() {
    let region = rig("rec-cookie");
    let mut scratch = tnl_core::Scratch::new();
    let client = Key { hi: 4, lo: 0 };
    let req = OpenArgs {
        file: FileId { fsid: 6, ino: 2, ..FileId::default() },
        client,
        access: TNL_READ,
        share: 7,
        flags: OPEN_DURABLE,
        cookie: 77,
        ..OpenArgs::default()
    };
    let mut res = OpenRes::default();
    assert_eq!(region.engine.open(&region.caller, &mut scratch, &req, &[], &mut res), TNL_OK);
    let open = region.engine.my_open(&region.caller, res.handle);
    let file_index = region.engine.open_s(open).file.load(Relaxed);
    let mut txn = region.engine.begin(file_stripe(&region.engine, 2), &region.caller);
    region.engine.remove_open(&mut txn, &mut scratch, file_index, open);
    assert!(!scratch.gone_cookies.is_empty(), "the close listed no cookie");
    txn.set_failed(true);
    assert!(!txn.done(), "the close did not roll back");
    region.engine.flush(&region.caller, &mut scratch);
    assert_eq!(
        region.engine.my_open(&region.caller, res.handle),
        open,
        "the open did not come back"
    );
    assert!(
        region.engine.cookie_find(&region.caller, &client, 77, 0).is_some(),
        "the rolled-back close took the cookie"
    );
    let mut second_res = OpenRes::default();
    assert_eq!(
        region.engine.open(&region.caller, &mut scratch, &req, &[], &mut second_res),
        TNL_EXISTS,
        "a second open got the same cookie"
    );
    let mut closed = CloseRes::default();
    assert_eq!(region.engine.close(&region.caller, &mut scratch, res.handle, &mut closed), TNL_OK);
    assert!(
        region.engine.cookie_find(&region.caller, &client, 77, 0).is_none(),
        "the close kept the cookie"
    );
    if let Err(message) = region.engine.check() {
        panic!("{}", message);
    }
}

/// A closer that dies after its close commits but before it drops the
/// durable cookie's entry leaves the entry stale, and no later lookup
/// names that client and cookie again. The next walk of its chain for any
/// key must drop it, or such entries pile up until durable opens fail.
#[test]
fn a_stale_cookie_entry_goes_with_the_next_walk_of_its_chain() {
    let region = rig("rec-stale");
    let mut scratch = tnl_core::Scratch::new();
    let client = Key { hi: 5, lo: 0 };
    let req = |ino, cookie| OpenArgs {
        file: FileId { fsid: 6, ino, ..FileId::default() },
        client,
        access: TNL_READ,
        share: 7,
        flags: OPEN_DURABLE,
        cookie,
        ..OpenArgs::default()
    };
    let mut res = OpenRes::default();
    assert_eq!(
        region.engine.open(&region.caller, &mut scratch, &req(3, 77), &[], &mut res),
        TNL_OK
    );
    let open = region.engine.my_open(&region.caller, res.handle);
    let file_index = region.engine.open_s(open).file.load(Relaxed);
    let mut txn = region.engine.begin(file_stripe(&region.engine, 3), &region.caller);
    region.engine.remove_open(&mut txn, &mut scratch, file_index, open);
    region.engine.maybe_drop_file(&mut txn, file_index);
    assert!(txn.done());
    scratch.gone_cookies.clear(); // The closer dies here.
    let bucket = region.engine.cookie_place(&client, 77).0;
    let chain = |region: &Rig| {
        let mut cookies = Vec::new();
        let mut entry = region.engine.cbucket(bucket).load(Relaxed);
        while entry != 0 {
            cookies.push(region.engine.cookie_s(entry).cookie.load(Relaxed));
            entry = region.engine.cookie_s(entry).next.load(Relaxed);
        }
        cookies
    };
    assert_eq!(chain(&region), vec![77], "no stale entry to drop");
    // Another durable open has a cookie that falls in the same chain.
    let other_cookie = (78..)
        .find(|&other_cookie| region.engine.cookie_place(&client, other_cookie).0 == bucket)
        .unwrap();
    assert_eq!(
        region.engine.open(&region.caller, &mut scratch, &req(4, other_cookie), &[], &mut res),
        TNL_OK
    );
    assert_eq!(chain(&region), vec![other_cookie], "the stale entry stayed");
    let mut closed = CloseRes::default();
    assert_eq!(region.engine.close(&region.caller, &mut scratch, res.handle, &mut closed), TNL_OK);
    assert!(chain(&region).is_empty(), "the close kept its cookie entry");
    if let Err(message) = region.engine.check() {
        panic!("{}", message);
    }
}

/// Runs `call`, and gives the refusals it counted and the entries it added
/// to context `ctx`'s ring.
fn refusals_of(engine: &common::SimEngine, ctx: u32, call: impl FnOnce()) -> (u64, Vec<Refusal>) {
    let refused = || {
        let mut stats = Stats::default();
        engine.stats(&mut stats);
        stats.n_refused
    };
    let (count, since) = (refused(), engine.cache(ctx).refusals.written.load(Relaxed));
    call();
    let mut entries = Vec::new();
    let read = engine.refusals_since(ctx, since, &mut entries);
    assert_eq!(read.lost, 0, "the ring lost entries");
    (refused() - count, entries)
}

/// Every undo image lies in one slot past the words that the allocator
/// writes, or outside the tables. A forged image that starts at a slot's
/// first byte, or that runs from one slot into the next, would write a
/// generation and state byte by byte, which the allocator changes by
/// compare-and-swap. The repair refuses each and counts it (S11.4). It
/// still writes back an image of a slot's own word, such as the access mask
/// that a change of an open's access logs.
#[test]
fn a_log_image_over_a_slot_header_is_refused() {
    let env = common::env("rec-header");
    let engine = &env.engine;
    let holder = common::who(engine);
    let repairer = common::who(engine);
    let stripe = engine.file_place(&common::fid(1)).1;
    let size = engine.layout.tables[TABLE_OPEN].size as usize;
    let first = engine.slot_hdr(TABLE_OPEN, 7) as *const SlotHdr as *const u8;
    let headers =
        || [7, 8, 9].map(|slot| engine.slot_hdr(TABLE_OPEN, slot).gen_state().load(Relaxed));
    let before = headers();
    let mask = &engine.open_s(10).header.aux;
    let mut txn = engine.begin(stripe, &holder.caller);
    txn.touch_raw(first, 8);
    // From the middle of slot 8 to the middle of slot 9, over its header.
    txn.touch_raw(unsafe { first.add(size + size / 2) }, size);
    txn.touch_u32(mask);
    mask.store(0x1234, Relaxed);
    let log = engine.ctx_log(holder.caller.ctx, 0);
    unsafe {
        let images = (log as *mut u8).add(std::mem::size_of::<LogHdr>());
        std::ptr::write_bytes(images.add(16), 0xa5, 8);
        std::ptr::write_bytes(images.add(16 + 8 + 16), 0x5a, size);
    }
    die(txn);
    engine.platform.kill(holder.caller.proc_);
    let (count, entries) = refusals_of(engine, repairer.caller.ctx, || {
        assert!(engine.begin(stripe, &repairer.caller).done());
    });
    assert_eq!(headers(), before, "the repair wrote a slot header");
    assert_eq!(mask.load(Relaxed), 0, "the repair left the access mask");
    let refusal =
        Refusal { site: site::UNDO_ENTRY, table: TABLE_CTX as u8, slot: holder.caller.ctx };
    assert_eq!((count, entries), (2, vec![refusal, refusal]));
    engine.reap_owner(&repairer.caller, holder.caller.proc_, holder.caller.proc_gen, false);
    engine.check().unwrap();
}

/// The repair of a committed free frees the slot only from the generation
/// that the log names, in use. Here the slot left use at that generation
/// and a new owner took it at the next one, so the repair's compare-and-swap
/// fails and frees nothing.
#[test]
fn a_committed_free_leaves_alone_a_slot_that_moved_on() {
    let env = common::env("rec-moved-on");
    let engine = &env.engine;
    let holder = common::who(engine);
    let mut other = common::who(engine);
    let repairer = common::who(engine);
    other.caller.shard = 7;
    let stripe = engine.file_place(&common::fid(1)).1;
    let other_stripe = (2..4096)
        .map(|ino| engine.file_place(&common::fid(ino)).1)
        .find(|&found| found != stripe)
        .expect("a second stripe");
    let mut txn = engine.begin(stripe, &holder.caller);
    let grant = txn.alloc(TABLE_GRANT);
    assert!(txn.done());
    let logged = engine.slot_hdr(TABLE_GRANT, grant).load_gen(Relaxed);
    let mut txn = engine.begin(stripe, &holder.caller);
    txn.free(TABLE_GRANT, grant);
    unsafe { (*engine.ctx_log(holder.caller.ctx, 0)).state.store(LOG_COMMITTED, Relaxed) };
    die(txn);
    engine.platform.kill(holder.caller.proc_);
    assert!(engine.free_slot(TABLE_GRANT, grant, logged, SLOT_USED, repairer.caller.identity, 7));
    let mut txn = engine.begin(other_stripe, &other.caller);
    let mut taken = Vec::new();
    loop {
        let slot = txn.alloc(TABLE_GRANT);
        assert_ne!(slot, 0, "the freed slot never came back");
        taken.push((slot, engine.slot_hdr(TABLE_GRANT, slot).load_gen(Relaxed)));
        if slot == grant {
            break;
        }
    }
    assert!(txn.done());
    let owned = engine.slot_hdr(TABLE_GRANT, grant).gen_state().load(Relaxed);
    assert_eq!(owned, pack(logged.wrapping_add(1), SLOT_USED));
    assert!(engine.begin(stripe, &repairer.caller).done());
    assert_eq!(
        engine.slot_hdr(TABLE_GRANT, grant).gen_state().load(Relaxed),
        owned,
        "the repair freed the new owner's slot"
    );
    for (slot, taken_gen) in taken {
        engine.free_slot(TABLE_GRANT, slot, taken_gen, SLOT_USED, repairer.caller.identity, 0);
    }
    engine.reap_owner(&repairer.caller, holder.caller.proc_, holder.caller.proc_gen, false);
    engine.check().unwrap();
}
