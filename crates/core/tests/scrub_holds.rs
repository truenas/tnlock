// SPDX-License-Identifier: LGPL-3.0-or-later
//! The scrub holds a stripe no longer than a listing holds it. tnl_forall
//! reads a group's files under the stripe's lock, as a step of the scrub
//! checks them. Each test prints the longest hold of each. No break times
//! out during a test, so that no listing applies a timeout first.

mod common;
use common::*;
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::scrub::Scrubber;

/// A break timeout that no test reaches.
const NO_TIMEOUT_MS: u32 = 3_600_000;

/// How long tnl_forall took to read the group of file bucket `bucket`,
/// from its call to its first callback. That covers its lock, its read of
/// every file of the group, its unlock and its sort.
fn group_listing(engine: &SimEngine, owner: &Who, bucket: u32) -> Duration {
    let mut cursor = Cursor::default();
    cursor.words[0] = bucket as u64;
    let start = Instant::now();
    let mut first = None;
    let flags = LIST_OPENS | LIST_GRANTS | LIST_LOCKS;
    engine.forall(&owner.caller, flags, &mut cursor, &mut |_| {
        first = Some(Instant::now());
        1
    });
    first.map_or(Duration::ZERO, |first| first - start)
}

/// The longest of the group listings of the region's files.
fn longest_listing(engine: &SimEngine, owner: &Who) -> Duration {
    let mut longest = Duration::ZERO;
    for bucket in (0..=engine.layout.file_bucket_mask).step_by(engine.layout.group_buckets as usize)
    {
        let group = bucket..bucket + engine.layout.group_buckets;
        if group
            .clone()
            .any(|each| engine.fbucket(each).load(std::sync::atomic::Ordering::Relaxed) != 0)
        {
            longest = longest.max(group_listing(engine, owner, bucket));
        }
    }
    longest
}

/// The longest hold of `passes` whole passes.
fn scrub_hold(engine: &SimEngine, scrubber: &Who, passes: u32) -> Duration {
    let mut driver = Scrubber::new(engine.region.fixed);
    let mut found = Vec::new();
    for _ in 0..passes {
        found.extend(scrub_pass(engine, &scrubber.caller, &mut driver, Duration::from_secs(10)));
    }
    assert!(found.is_empty(), "{:#?}", found);
    driver.counts.longest_hold
}

#[test]
fn the_scrub_holds_a_file_of_65536_locks_no_longer_than_its_listing() {
    let region = env_cfg("scrub-hold-locks", |cfg| {
        cfg.max_files = 1 << 17;
        cfg.break_timeout_ms = NO_TIMEOUT_MS;
    });
    let engine = &region.engine;
    let (mut owner, scrubber) = (who(engine), who(engine));
    let handle = open(engine, &mut owner, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    for range in 0..65536 {
        assert_eq!(lock(engine, &mut owner, &lk(handle, 1, range * 2, 1, LK_EXCL)).0, TNL_OK);
    }
    let (mut listed, mut held) = (Duration::ZERO, Duration::ZERO);
    for _ in 0..3 {
        listed = listed.max(longest_listing(engine, &owner));
        held = held.max(scrub_hold(engine, &scrubber, 1));
    }
    eprintln!("a file of 65536 locks: the scrub held {:?}, a listing {:?}", held, listed);
    assert!(held <= listed * 2 + Duration::from_millis(1), "{:?} against {:?}", held, listed);
}

#[test]
fn the_scrub_holds_a_busy_region_no_longer_than_its_listings() {
    let region = env_cfg("scrub-hold-busy", |cfg| {
        cfg.max_files = 1 << 16;
        cfg.break_timeout_ms = NO_TIMEOUT_MS;
    });
    let engine = &region.engine;
    let mut owners: Vec<Who> = (0..8).map(|_| who(engine)).collect();
    let scrubber = who(engine);
    // Each of 4000 files gets leases of eight owners, durable opens with
    // paths, and locks. The owners read their events, as servers do.
    for ino in 0..4000u64 {
        for (number, owner) in owners.iter_mut().enumerate() {
            let key = ino * 8 + number as u64 + 1;
            let req = durable(lreq(ino, TNL_READ, SHARE_ALL, key, CACHE_READ_HANDLE), key);
            let path = format!("/share/dir{}/file{}", ino % 50, ino);
            let names = tnl_core::names::Names { path: path.as_bytes(), tag: b"" };
            let (status, res) = open_named(engine, owner, &req, &names);
            assert_eq!(status, TNL_OK);
            assert_eq!(lock(engine, owner, &lk(res.handle, key, key * 16, 8, 0)).0, TNL_OK);
        }
        for owner in &owners {
            events(engine, owner);
        }
    }
    let (mut listed, mut held) = (Duration::ZERO, Duration::ZERO);
    for _ in 0..3 {
        listed = listed.max(longest_listing(engine, &owners[0]));
        held = held.max(scrub_hold(engine, &scrubber, 1));
    }
    eprintln!("a busy region: the scrub held {:?}, a listing {:?}", held, listed);
    assert!(held <= listed * 2 + Duration::from_millis(1), "{:?} against {:?}", held, listed);
}
