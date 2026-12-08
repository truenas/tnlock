// SPDX-License-Identifier: LGPL-3.0-or-later
//! A handle carries the open's slot, its file's slot and the low bits of
//! the open slot's generation, as HANDLE_OPEN_BITS in layout.rs sets out.
//! Every call refuses a handle with TNL_NOT_FOUND when its file slot is
//! forged or another open's, or when its open has gone, and it reads
//! nothing outside the tables. The region's file count fits in a handle.

mod common;
use common::*;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::opens::{gen_agrees, handle_parts, in_use_agrees, make_handle};

use std::sync::atomic::Ordering::Relaxed;
fn lockreq(handle: u64) -> LockReq {
    LockReq { handle, owner: 1, off: 0, len: 10, flags: LK_EXCL, kind: LOCK_WINDOWS, alloc_size: 0 }
}

/// Every call that takes a handle refuses `handle` as naming nothing.
fn refused(engine: &SimEngine, caller: &mut Who, handle: u64, what: &str) {
    assert!(!engine.io_fast(&caller.caller, handle), "{}: the I/O check's fast path passed", what);
    assert_eq!(
        io(engine, caller, handle, 1, 0, 10, false),
        TNL_NOT_FOUND,
        "{}: the I/O check",
        what
    );
    assert_eq!(lock(engine, caller, &lockreq(handle)).0, TNL_NOT_FOUND, "{}: a lock", what);
    assert_eq!(brk(engine, caller, handle, CACHE_READ).0, TNL_NOT_FOUND, "{}: a break", what);
    assert_eq!(close(engine, caller, handle).0, TNL_NOT_FOUND, "{}: a close", what);
}

#[test]
fn a_handle_holds_its_open_file_and_generation() {
    let region = env("hdl-parts");
    let engine = &region.engine;
    let mut caller = who(engine);
    let opened = open(engine, &mut caller, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1;
    let (open_index, file, generation) = handle_parts(opened.handle);
    assert_eq!(engine.my_open(&caller.caller, opened.handle), open_index);
    assert_eq!(engine.open_s(open_index).file.load(Relaxed), file);
    assert_eq!(
        engine.slot_hdr(TABLE_OPEN, open_index).gen.load(std::sync::atomic::Ordering::Relaxed)
            & HANDLE_GEN_MASK,
        generation
    );
    assert_eq!(make_handle(open_index, file, generation), opened.handle);
    // The largest numbers a region can have survive the trip.
    let (max_open, max_file, max_gen) =
        ((1 << HANDLE_OPEN_BITS) - 1, MAX_FILES as u32, HANDLE_GEN_MASK);
    assert_eq!(
        handle_parts(make_handle(max_open, max_file, max_gen)),
        (max_open, max_file, max_gen)
    );
    assert_eq!(close(engine, &mut caller, opened.handle).0, TNL_OK);
}

#[test]
fn a_handle_with_a_forged_or_foreign_file_slot_is_refused() {
    let region = env("hdl-file");
    let engine = &region.engine;
    let mut caller = who(engine);
    let first_handle =
        open(engine, &mut caller, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let second_handle =
        open(engine, &mut caller, &oreq(2, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    let (open_index, first_file, generation) = handle_parts(first_handle);
    let second_file = handle_parts(second_handle).1;
    assert_ne!(first_file, second_file);
    let free = first_file.max(second_file) + 1;
    for (file, what) in [
        (second_file, "another open's file"),
        (free, "a free file slot"),
        (0, "file slot 0"),
        (engine.layout.tables[TABLE_FILE].count, "the first slot past the table"),
        (MAX_FILES as u32, "the last slot a handle can name"),
    ] {
        refused(engine, &mut caller, make_handle(open_index, file, generation), what);
    }
    refused(
        engine,
        &mut caller,
        make_handle(engine.layout.tables[TABLE_OPEN].count, first_file, generation),
        "an open past the table",
    );
    refused(
        engine,
        &mut caller,
        make_handle((1 << HANDLE_OPEN_BITS) - 1, first_file, generation),
        "the last open a handle can name",
    );
    // The real handles still work.
    assert_eq!(io(engine, &mut caller, first_handle, 1, 0, 10, false), TNL_OK);
    assert_eq!(close(engine, &mut caller, first_handle).0, TNL_OK);
    assert_eq!(close(engine, &mut caller, second_handle).0, TNL_OK);
    engine.check().unwrap();
}

#[test]
fn a_stale_handle_is_refused_when_its_slot_comes_back() {
    let region = env("hdl-stale");
    let engine = &region.engine;
    let mut caller = who(engine);
    let old = open(engine, &mut caller, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(close(engine, &mut caller, old).0, TNL_OK);
    refused(engine, &mut caller, old, "a closed handle");
    // The same file opens again, most likely in the same slot.
    let new = open(engine, &mut caller, &oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_ne!(new, old);
    if handle_parts(new).0 == handle_parts(old).0 {
        assert_eq!(handle_parts(new).1, handle_parts(old).1, "the file slot changed");
    }
    assert!(!engine.io_fast(&caller.caller, old), "the fast path passed a closed handle");
    assert_eq!(io(engine, &mut caller, old, 1, 0, 10, false), TNL_NOT_FOUND);
    assert_eq!(close(engine, &mut caller, old).0, TNL_NOT_FOUND);
    assert_eq!(io(engine, &mut caller, new, 1, 0, 10, false), TNL_OK);
    assert_eq!(close(engine, &mut caller, new).0, TNL_OK);
}

#[test]
fn a_region_holds_no_more_files_than_a_handle_can_name() {
    let mut cfg = Config { size: 24, max_files: u32::MAX, ..Config::default() };
    let layout = compute_layout(&cfg);
    assert_eq!(layout.tables[TABLE_FILE].count as u64, MAX_FILES + 1);
    assert!(layout.tables[TABLE_OPEN].count as u64 <= 1 << HANDLE_OPEN_BITS);
    assert!(layout_sound(&layout));
    cfg.max_files = 1 << 20;
    let layout = compute_layout(&cfg);
    assert_eq!(layout.tables[TABLE_FILE].count, (1 << 20) + 1, "the default is not clamped");
}

/// S1.4: an open that fails after its handle was made gives handle 0. The
/// blob is allocated after the handle. `compute_layout` in layout.rs gives
/// the blob table one slot per file the region holds and the open table
/// two, so the blobs run out first.
#[test]
fn an_open_that_fails_after_its_handle_was_made_gives_handle_0() {
    let region = env("late");
    let engine = &region.engine;
    let mut caller = who(engine);
    let req = oreq(1, TNL_READ, SHARE_ALL);
    let mut last = (TNL_OK, OpenRes::default());
    // env() makes a region of 4096 files, and so of 8192 opens.
    for _ in 0..8192 {
        let mut opened = OpenRes::default();
        let status = engine.open(&caller.caller, &mut caller.scratch, &req, &[1u8], &mut opened);
        last = (status, opened);
        if status != TNL_OK {
            break;
        }
    }
    assert_eq!(last.0, -libc::ENOSPC, "the blobs never ran out");
    assert_eq!(last.1.handle, 0, "a failed open left a handle");
    engine.check().unwrap();
}

/// S1.4: a handle keeps only the low bits of its slot's generation. An open
/// that rolls back after its slot was filled leaves the slot free with its
/// owner and file in place. A stale handle whose bits agree with that
/// slot's generation, as after the generation wraps, still fails the I/O
/// check's fast path, which tests the slot's state in the same load.
#[test]
fn a_handle_whose_slot_is_free_fails_the_fast_path() {
    let region = env("hdl-free");
    let engine = &region.engine;
    let mut caller = who(engine);
    let req = oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL);
    let kept = open(engine, &mut caller, &req).1.handle;
    // The blob table fills, so an open with a blob fails after its fill.
    let blob_cache = &engine.cache(caller.caller.ctx).cache_len[TABLE_BLOB];
    let cached = blob_cache.swap(0, Relaxed);
    let (count, table) = (engine.layout.tables[TABLE_BLOB].count, &engine.hdr().tables[TABLE_BLOB]);
    let base = table.high_water.load(Relaxed);
    for slot in base..count {
        engine.slot_hdr(TABLE_BLOB, slot).state.store(SLOT_USED, Relaxed);
    }
    table.high_water.store(count, Relaxed);
    // The open takes the slot at the top of the caller's cache.
    let local = engine.cache(caller.caller.ctx);
    let entry = local.cache[TABLE_OPEN][local.cache_len[TABLE_OPEN].load(Relaxed) as usize - 1]
        .load(Relaxed);
    let (open_index, gen) = ((entry >> 32) as u32, entry as u32);
    let mut opened = OpenRes::default();
    let status = engine.open(&caller.caller, &mut caller.scratch, &req, &[1u8], &mut opened);
    assert_eq!(status, -libc::ENOSPC);
    let header = engine.slot_hdr(TABLE_OPEN, open_index);
    let (freed_gen, freed_state) = header.load_gen_state(Relaxed);
    assert_ne!(freed_state, SLOT_USED, "the open's slot stayed in use");
    assert_eq!(engine.open_s(open_index).file.load(Relaxed), handle_parts(kept).1);
    let stale = make_handle(open_index, handle_parts(kept).1, gen);
    for forged in [SLOT_CACHED, SLOT_FREE] {
        header.store_gen_state(gen.wrapping_add(1 << HANDLE_GEN_BITS), forged, Relaxed);
        assert!(
            !engine.io_fast(&caller.caller, stale),
            "the fast path passed a handle whose slot is {:#x}",
            forged
        );
        assert_eq!(io(engine, &mut caller, stale, 1, 0, 10, false), TNL_NOT_FOUND);
    }
    header.store_gen_state(freed_gen, freed_state, Relaxed);
    for slot in base..count {
        engine.slot_hdr(TABLE_BLOB, slot).state.store(SLOT_FREE, Relaxed);
    }
    table.high_water.store(base, Relaxed);
    blob_cache.store(cached, Relaxed);
    assert!(engine.io_fast(&caller.caller, kept));
    assert_eq!(close(engine, &mut caller, kept).0, TNL_OK);
    engine.check().unwrap();
}

/// The one comparison of an open's generation and state against a handle
/// agrees with a test of each, whatever the generation bits the handle
/// does not hold, the file bits above them, or the state.
#[test]
fn the_combined_generation_and_state_test_matches_the_separate_ones() {
    let gens = [0, 1, HANDLE_GEN_MASK, HANDLE_GEN_MASK + 1, 0x00ab_cdef, u32::MAX - 1, u32::MAX];
    let states = [SLOT_FREE, SLOT_USED, SLOT_CACHED, SLOT_CACHED | SLOT_USED, 2, u32::MAX];
    let files = [0, 1, 0x155_555, MAX_FILES as u32];
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move || next_random(&mut seed) as u32;
    for &slot_gen in gens.iter().chain(&[random(), random(), random()]) {
        for &handle_gen in gens.iter().chain(&[slot_gen, slot_gen ^ 1 << 20, slot_gen ^ 1 << 21]) {
            for &file in &files {
                let handle = make_handle(5, file, handle_gen);
                for &state in &states {
                    assert_eq!(
                        in_use_agrees(pack(slot_gen, state), handle),
                        gen_agrees(slot_gen, handle) && state == SLOT_USED,
                        "generation {:#x}, handle generation {:#x}, file {:#x}, state {:#x}",
                        slot_gen,
                        handle_gen,
                        file,
                        state
                    );
                }
            }
        }
    }
}
