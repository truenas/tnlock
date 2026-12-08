// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests run the scrub (scrub.rs) over a loaded region at rest. With
//! no damage a pass finds nothing. Most tests then damage the region once,
//! as a stray write or a bug would, and a pass gives exactly the finding of
//! that damage. The others check the scrub's cursor in the region. A step
//! that killed tnlockd is passed over once, a new driver goes on where the
//! last stopped, and a cursor that names no step starts a new pass.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::findings::*;
use tnl_core::layout::*;
use tnl_core::scrub::*;

/// What `load` made, which the tests damage.
struct Loaded {
    /// A plain file with two plain opens, alone in its bucket.
    two_opens: u32,
    opens: [u32; 2],
    /// A file with one lock, and two lock requests that wait for it.
    locked: u32,
    lock: u32,
    /// A file whose lease is in a break, with a deadline.
    breaking: u32,
    /// The reservation of a name.
    reservation: u32,
    /// The owner the scrub runs as.
    scrubber: Who,
    /// The owners that hold the state.
    owners: Vec<Who>,
}

/// Fills a region with opens, leases, a break under way and its event,
/// locks and waiters, durable opens and their cookies, long paths,
/// records of both sizes, a stream and a reservation.
fn load(engine: &SimEngine) -> Loaded {
    let (mut first, mut second, mut third) = (who(engine), who(engine), who(engine));
    let long_path = format!("/share/{}", "d/".repeat(80));
    for ino in 100..140u64 {
        let mut req = lreq(ino, TNL_READ | TNL_WRITE, SHARE_ALL, ino, CACHE_READ_HANDLE);
        req = durable(req, ino);
        let path =
            if ino % 2 == 0 { format!("/share/f{}", ino) } else { format!("{}{}", long_path, ino) };
        let names = tnl_core::names::Names { path: path.as_bytes(), tag: b"tag" };
        assert_eq!(open_named(engine, &mut first, &req, &names).0, TNL_OK);
    }
    // A stream of file 100.
    let mut stream = oreq(100, TNL_READ, SHARE_ALL);
    stream.file.stream = 7;
    assert_eq!(open(engine, &mut second, &stream).0, TNL_OK);
    let two_opens = {
        let first_handle = open(engine, &mut first, &oreq(200, TNL_READ, SHARE_ALL)).1.handle;
        let second_handle = open(engine, &mut second, &oreq(200, TNL_READ, SHARE_ALL)).1.handle;
        (first_handle, second_handle)
    };
    let opens =
        [engine.my_open(&first.caller, two_opens.0), engine.my_open(&second.caller, two_opens.1)];
    let two_opens_file = engine.open_s(opens[0]).file.load(Relaxed);
    // A lock and two requests that wait for it (LK_WAIT).
    let locker = open(engine, &mut first, &oreq(300, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut first, &lk(locker, 1, 0, 100, LK_EXCL)).0, TNL_OK);
    for owner in [&mut second, &mut third] {
        let handle = open(engine, owner, &oreq(300, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
        let status = lock(engine, owner, &lk(handle, 2, 0, 10, LK_EXCL | LK_WAIT)).0;
        assert_eq!(status, TNL_BREAK_PENDING);
    }
    let locked = tnl_core::opens::handle_parts(locker).1;
    let lock_slot = engine.file(locked).locks.load(Relaxed);
    // A write open breaks the lease of file 400, which waits for the ack.
    assert_eq!(open(engine, &mut first, &lreq(400, TNL_READ, SHARE_ALL, 9, CACHE_ALL)).0, TNL_OK);
    assert_eq!(
        open(engine, &mut second, &oreq(400, TNL_READ | TNL_WRITE, SHARE_ALL)).0,
        TNL_BREAK_PENDING
    );
    let breaking = {
        let id = fid(400);
        engine.find_file(0, engine.file_place(&id).0, &id)
    };
    for key in 0..20u64 {
        let value = vec![key as u8; if key % 2 == 0 { 16 } else { 2000 }];
        assert_eq!(rec_put(engine, &mut first, 5, &Key { hi: 1, lo: key }, &value, 0), TNL_OK);
    }
    let mut token = 0;
    let key = 0x5eed;
    assert_eq!(engine.create_begin(&third.caller, &mut third.scratch, key, &mut token), TNL_OK);
    let reservation = {
        let id = FileId { ino: key, pad: 1, ..FileId::default() };
        engine.find_file(0, engine.file_place(&id).0, &id)
    };
    assert_ne!(reservation, 0);
    engine.check().unwrap();
    Loaded {
        two_opens: two_opens_file,
        opens,
        locked,
        lock: lock_slot,
        breaking,
        reservation,
        scrubber: who(engine),
        owners: vec![first, second, third],
    }
}

fn whole_pass(engine: &SimEngine, loaded: &Loaded, driver: &mut Scrubber) -> Vec<Finding> {
    scrub_pass(engine, &loaded.scrubber.caller, driver, Duration::from_secs(10))
}

/// The one finding of `found`, which must hold exactly one.
fn only(found: Vec<Finding>) -> Finding {
    assert_eq!(found.len(), 1, "{:#?}", found);
    found.into_iter().next().unwrap()
}

/// A region loaded and checked, a driver, and a first pass that found
/// nothing.
fn quiet(name: &str) -> (Env, Loaded, Scrubber) {
    let region = env(name);
    let loaded = load(&region.engine);
    let mut driver = Scrubber::new(region.engine.region.fixed);
    let found = whole_pass(&region.engine, &loaded, &mut driver);
    assert!(found.is_empty(), "{:#?}", found);
    (region, loaded, driver)
}

#[test]
fn a_loaded_region_at_rest_gives_no_finding_over_passes() {
    let (region, loaded, mut driver) = quiet("scrub-quiet");
    for _ in 0..3 {
        assert_eq!(whole_pass(&region.engine, &loaded, &mut driver), vec![]);
    }
    let block = region.engine.scrub();
    assert_eq!((block.pass.load(Relaxed), block.passes.load(Relaxed)), (4, 4));
    assert!(driver.counts.longest_hold > Duration::ZERO);
}

#[test]
fn a_file_chain_that_loops_gives_one_loop() {
    let (region, loaded, mut driver) = quiet("scrub-file-loop");
    let engine = &region.engine;
    engine.file(loaded.two_opens).next.store(loaded.two_opens, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::Loop, "files"));
    assert_eq!((finding.table, finding.slot), (TABLE_FILE as u8, loaded.two_opens));
}

#[test]
fn an_open_list_that_loops_gives_one_loop() {
    let (region, loaded, mut driver) = quiet("scrub-open-loop");
    let engine = &region.engine;
    let head = engine.file(loaded.two_opens).opens.load(Relaxed);
    let second = engine.open_s(head).next.load(Relaxed);
    engine.open_s(second).next.store(head, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::Loop, "opens"));
    assert_eq!(finding.file, Some(engine.file(loaded.two_opens).id.get()));
}

/// A loop that comes back to the second open reaches it from the third,
/// which reads as a wrong back-link before the walk meets its mark. It is
/// still one loop.
#[test]
fn a_loop_through_a_later_open_gives_one_loop() {
    let (region, loaded, mut driver) = quiet("scrub-later-loop");
    let engine = &region.engine;
    let head = engine.file(loaded.locked).opens.load(Relaxed);
    let second = engine.open_s(head).next.load(Relaxed);
    let third = engine.open_s(second).next.load(Relaxed);
    assert_ne!(third, 0, "the file has two opens only");
    engine.open_s(third).next.store(second, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::Loop, "opens"));
    assert_eq!(finding.file, Some(engine.file(loaded.locked).id.get()));
}

#[test]
fn a_link_past_its_table_gives_one_link() {
    let (region, loaded, mut driver) = quiet("scrub-link");
    let engine = &region.engine;
    let past = engine.layout.tables[TABLE_LOCK].count + 3;
    engine.lock_s(loaded.lock).next.store(past, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::Link, "locks"));
    assert_eq!((finding.slot, finding.found), (loaded.lock, past as u64));
}

#[test]
fn a_cut_list_gives_one_count() {
    let (region, loaded, mut driver) = quiet("scrub-cut");
    let engine = &region.engine;
    let first_waiter = engine.file(loaded.locked).waiters.load(Relaxed);
    assert_ne!(engine.waiter(first_waiter).next.load(Relaxed), 0, "one waiter only");
    engine.waiter(first_waiter).next.store(0, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::Count, "waiter_count"));
    assert_eq!((finding.expected, finding.found), (1, 2));
}

#[test]
fn a_wrong_back_link_gives_one_back_link() {
    let (region, loaded, mut driver) = quiet("scrub-back-link");
    let engine = &region.engine;
    let head = engine.file(loaded.two_opens).opens.load(Relaxed);
    let second = engine.open_s(head).next.load(Relaxed);
    engine.open_s(second).prev.store(0, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::BackLink, "open's prev"));
    assert_eq!((finding.slot, finding.expected, finding.found), (second, head as u64, 0));
    assert!(loaded.opens.contains(&second));
}

#[test]
fn a_slot_on_a_chain_not_in_use_gives_one_state() {
    let (region, loaded, mut driver) = quiet("scrub-chain-state");
    let engine = &region.engine;
    let header = &engine.open_s(loaded.opens[0]).header;
    let gen = header.load_gen(Relaxed);
    header.store_gen_state(gen, SLOT_FREE, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::State, "opens"));
    assert_eq!((finding.slot, finding.found), (loaded.opens[0], SLOT_FREE as u64));
}

#[test]
fn a_bad_state_word_in_a_free_slot_gives_one_state() {
    let (region, loaded, mut driver) = quiet("scrub-free-state");
    let engine = &region.engine;
    let high_water = engine.hdr().tables[TABLE_LOCK].high_water.load(Relaxed);
    let free = (1..high_water)
        .find(|&slot| engine.slot_hdr(TABLE_LOCK, slot).load_state(Relaxed) == SLOT_FREE)
        .or_else(|| {
            (1..high_water)
                .find(|&slot| engine.slot_hdr(TABLE_LOCK, slot).load_state(Relaxed) == SLOT_CACHED)
        })
        .expect("a lock slot not in use");
    let header = engine.slot_hdr(TABLE_LOCK, free);
    let (gen, state) = header.load_gen_state(Relaxed);
    header.store_gen_state(gen, 0x1234, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::State, "slot's state"));
    assert_eq!((finding.table, finding.slot, finding.found), (TABLE_LOCK as u8, free, 0x1234));
    header.store_gen_state(gen, state, Relaxed);
}

#[test]
fn a_count_off_by_one_gives_one_count() {
    let (region, loaded, mut driver) = quiet("scrub-count");
    let engine = &region.engine;
    let count = &engine.file(loaded.two_opens).open_count;
    count.store(count.load(Relaxed) + 1, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::Count, "open_count"));
    assert_eq!((finding.expected, finding.found), (2, 3));
}

#[test]
fn a_used_slot_in_another_bucket_gives_one_place() {
    let (region, loaded, mut driver) = quiet("scrub-place");
    let engine = &region.engine;
    let file = loaded.two_opens;
    assert_eq!(engine.file(file).next.load(Relaxed), 0, "the file is not alone in its bucket");
    let empty = (0..=engine.layout.file_bucket_mask)
        .find(|&bucket| engine.fbucket(bucket).load(Relaxed) == 0)
        .expect("an empty bucket");
    engine.fbucket(empty).store(file, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what), (Check::Place, "file's id"));
    assert_eq!((finding.slot, finding.expected), (file, empty as u64));
}

#[test]
fn a_late_deadline_word_gives_one_deadline() {
    let (region, loaded, mut driver) = quiet("scrub-deadline");
    let engine = &region.engine;
    let deadline = engine.file(loaded.breaking).deadline.load(Relaxed);
    assert_ne!(deadline, 0, "the break has no deadline");
    let stripe = engine.file_stripe(loaded.breaking);
    engine.exp(stripe).store(deadline + 1, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.table, finding.slot), (Check::Deadline, AT_STRIPE, stripe));
    assert_eq!((finding.expected, finding.found), (deadline, deadline + 1));
}

#[test]
fn a_live_identity_in_a_lock_word_gives_one_stuck_lock() {
    let (region, loaded, mut driver) = quiet("scrub-stuck");
    let engine = &region.engine;
    driver.stuck_after = Duration::from_millis(30);
    let stripe = engine.file_stripe(loaded.two_opens);
    let holder = loaded.owners[0].caller.identity;
    engine.stripe(stripe).lock.word.store(holder, Relaxed);
    let found = scrub_pass(engine, &loaded.scrubber.caller, &mut driver, Duration::from_millis(2));
    engine.stripe(stripe).lock.word.store(0, Relaxed);
    let finding = only(found);
    assert_eq!((finding.check, finding.table, finding.slot), (Check::Stuck, AT_STRIPE, stripe));
    assert_eq!(finding.found as u32, holder);
    assert!(finding.expected >= 30, "held {} ms", finding.expected);
    assert_eq!(driver.counts.stuck, 1);
}

#[test]
fn a_changed_layout_gives_one_layout_and_is_written_back() {
    let (region, loaded, mut driver) = quiet("scrub-layout");
    let engine = &region.engine;
    let file_locks =
        std::mem::offset_of!(Header, layout) + std::mem::offset_of!(Layout, file_locks);
    let word =
        unsafe { &*(engine.region.base.add(file_locks) as *const std::sync::atomic::AtomicU32) };
    word.store(word.load(Relaxed) + 1, Relaxed);
    assert!(!engine.fixed_read(BlockCopy::Header).sound);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.table, finding.slot), (Check::Layout, AT_BLOCK, 0));
    assert_eq!(engine.fixed_read(BlockCopy::Header).fixed, engine.region.fixed);
    assert!(engine.fixed_read(BlockCopy::Header).sound);
    assert_eq!(driver.counts.repairs, 1);
    assert_eq!(whole_pass(engine, &loaded, &mut driver), vec![]);
}

#[test]
fn a_damaged_end_copy_gives_one_finding_and_is_written_back() {
    let (region, loaded, mut driver) = quiet("scrub-end-copy");
    let engine = &region.engine;
    let at = fixed_copy_at(engine.region.len) + std::mem::offset_of!(Fixed, secret);
    let word = unsafe { &*(engine.region.base.add(at) as *const std::sync::atomic::AtomicU64) };
    word.store(word.load(Relaxed) ^ 1, Relaxed);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!((finding.check, finding.what, finding.slot), (Check::Fixed, "end copy", 1));
    let end = engine.fixed_read(BlockCopy::End);
    assert!(end.sound && end.fixed == engine.region.fixed);
    assert_eq!(whole_pass(engine, &loaded, &mut driver), vec![]);
}

/// A finding across locks counts only when a second pass finds it with the
/// same generations, since one pass can see it in flight.
#[test]
fn a_finding_across_locks_counts_on_its_second_pass() {
    let (region, loaded, mut driver) = quiet("scrub-cross");
    let engine = &region.engine;
    let holder_gen = &engine.file(loaded.reservation).holder_gen;
    holder_gen.store(holder_gen.load(Relaxed) + 1, Relaxed);
    assert_eq!(whole_pass(engine, &loaded, &mut driver), vec![]);
    let finding = only(whole_pass(engine, &loaded, &mut driver));
    assert_eq!(
        (finding.check, finding.what),
        (Check::Cross, "reserved by a context that has ended")
    );
    assert_eq!(finding.slot, loaded.reservation);
}

/// The step under way is marked in the region. A tnlockd that finds the
/// mark knows that its predecessor died in that step, and passes it over
/// once.
#[test]
fn a_step_that_killed_tnlockd_is_passed_over_once() {
    let (region, loaded, _) = quiet("scrub-crash");
    let engine = &region.engine;
    engine.scrub_start(1);
    let group =
        engine.file_place(&engine.file(loaded.two_opens).id.get()).0 / engine.layout.group_buckets;
    let at = cursor(Phase::Groups, group as u64);
    let block = engine.scrub();
    block.cursor.store(at, Relaxed);
    block.running.store(at + 1, Relaxed);
    assert_eq!(engine.scrub_crashed(), Some(at));
    assert_eq!(block.running.load(Relaxed), 0);
    assert_ne!(block.cursor.load(Relaxed), at);
    assert_eq!(engine.scrub_crashed(), None);
}

/// A tnlockd that restarts keeps the region's cursor, so a new driver goes
/// on where the last one stopped, in the same pass.
#[test]
fn a_new_driver_goes_on_from_the_cursor() {
    let (region, loaded, mut driver) = quiet("scrub-resume");
    let engine = &region.engine;
    engine.scrub_start(1);
    let pass = engine.scrub().pass.load(Relaxed);
    let mut found = Vec::new();
    let deadline = Instant::now() + WAIT_LIMIT;
    while cursor_parts(engine.scrub().cursor.load(Relaxed)).unwrap().0 != Phase::Stripes {
        assert!(Instant::now() < deadline, "the pass did not reach the stripes");
        driver.turn(engine, &loaded.scrubber.caller, Instant::now(), &mut found);
    }
    let stopped = engine.scrub().cursor.load(Relaxed);
    drop(driver);
    let mut driver = Scrubber::new(engine.region.fixed);
    let first = driver.turn(engine, &loaded.scrubber.caller, Instant::now(), &mut found);
    assert!(first.steps >= 1 && engine.scrub().cursor.load(Relaxed) != stopped);
    loop {
        let turn = driver.turn(
            engine,
            &loaded.scrubber.caller,
            Instant::now() + Duration::from_secs(10),
            &mut found,
        );
        if turn.ended {
            break;
        }
        assert!(Instant::now() < deadline, "the pass did not end");
    }
    assert!(found.is_empty(), "{:#?}", found);
    let block = engine.scrub();
    assert_eq!((block.pass.load(Relaxed), block.passes.load(Relaxed)), (pass, pass));
}

#[test]
fn a_cursor_that_names_no_step_starts_a_new_pass() {
    let (region, loaded, mut driver) = quiet("scrub-restart");
    let engine = &region.engine;
    let pass = engine.scrub().pass.load(Relaxed);
    engine.scrub().cursor.store(cursor(Phase::Groups, engine.groups() as u64 + 5), Relaxed);
    let mut found = Vec::new();
    driver.turn(engine, &loaded.scrubber.caller, Instant::now(), &mut found);
    assert_eq!(engine.scrub().pass.load(Relaxed), pass + 1);
    assert_eq!(driver.counts.restarts, 1);
    assert!(found.is_empty(), "{:#?}", found);
}
