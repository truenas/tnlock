// SPDX-License-Identifier: LGPL-3.0-or-later
//! An operation whose undo outgrows the 64 KiB shared log continues in the
//! log blocks of engine.rs. Children take a few hundred locks on one open
//! and close it, which makes several hundred KB of undo, and are killed at
//! random moments of the close. The ends of the dead must keep every
//! invariant and leak no slot, log blocks included. Other tests forge a
//! block's last entry so that the chain comes back to a block it passed,
//! and a commit or a repair must stop there. One logs a free twice.

mod common;
use common::*;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::engine::{Txn, ENTRY_NEXT_BLOCK, LOG_COMMITTED, LOG_IDLE};
use tnl_core::layout::*;
use tnl_core::refusals::{site, Refusal};
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Scratch};

/// Takes and drops locks forever. `closing` is 1 while it closes.
fn locker(engine: &Engine, seed: u64, scratch: &mut Scratch, closing: &AtomicU32) -> ! {
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut state = seed | 1;
    loop {
        let req = OpenArgs {
            file: FileId { fsid: 6, ino: seed % 8, ..FileId::default() },
            client: Key { hi: seed, lo: 0 },
            access: TNL_READ | TNL_WRITE,
            share: 7,
            ..OpenArgs::default()
        };
        let mut res = OpenRes::default();
        if engine.open(&caller, scratch, &req, &[], &mut res) != TNL_OK {
            continue;
        }
        let count = 300 + next_random(&mut state) % 300;
        for i in 0..count {
            let lock_req = LockReq {
                handle: res.handle,
                owner: res.handle,
                off: i * 16,
                len: 8,
                flags: 0,
                kind: LOCK_WINDOWS,
                alloc_size: 0,
            };
            engine.lock(&caller, scratch, &lock_req, false, &mut 0, &mut LockReq::default());
        }
        // One transaction drops them all.
        closing.store(1, Relaxed);
        engine.close(&caller, scratch, res.handle, &mut CloseRes::default());
        closing.store(0, Relaxed);
    }
}

#[test]
fn operations_past_the_undo_log_survive_kills() {
    let dir = test_dir("undo");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 64, 100), false).unwrap(), false);
    let mut scratch = Scratch::new();
    scratch.gone_cookies.reserve(4096);
    // The map holds one word per child slot and is shared with the children.
    let flags = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(flags, libc::MAP_FAILED);
    let closing = |kid: usize| unsafe { &*(flags as *const AtomicU32).add(kid) };
    let mut seed = 0x6a09e667f3bcc909u64;
    let mut kids = vec![0; 3];
    let mut killed_in_close = 0;
    for round in 0..200u64 {
        let kid = (round % 3) as usize;
        if kids[kid] != 0 {
            // The child of this slot dies in a close at a random moment.
            let start = Instant::now();
            while closing(kid).load(Relaxed) == 0 && start.elapsed() < Duration::from_millis(100) {
                std::hint::spin_loop();
            }
            let wait = Instant::now();
            let delay = next_random(&mut seed) % 200;
            while wait.elapsed() < Duration::from_micros(delay) {
                std::hint::spin_loop();
            }
            killed_in_close += closing(kid).load(Relaxed);
            unsafe {
                libc::kill(kids[kid], libc::SIGKILL);
                libc::waitpid(kids[kid], std::ptr::null_mut(), 0);
            }
        }
        closing(kid).store(0, Relaxed);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            locker(&engine, round + 1, &mut scratch, closing(kid));
        }
        kids[kid] = pid;
    }
    for &kid in &kids {
        unsafe {
            libc::kill(kid, libc::SIGKILL);
            libc::waitpid(kid, std::ptr::null_mut(), 0);
        }
    }
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    engine.sweep(&caller);
    if let Err(message) = engine.check() {
        panic!("{} ({} kills in a close)", message, killed_in_close);
    }
    let blocks = engine.hdr().tables[TABLE_LOG_BLOCK].high_water.load(Relaxed) - 1;
    eprintln!("{} kills in a close, {} log blocks ever needed", killed_in_close, blocks);
    assert!(blocks > 0, "no operation outgrew its undo log");
    unsafe { libc::munmap(flags, 4096) };
}

/// With every log block taken, an operation past its log keeps the rest of
/// its undo in its own process and still completes.
#[test]
fn with_no_log_block_free_an_operation_still_completes() {
    let dir = test_dir("undo-full");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 64, 100), false).unwrap(), false);
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut scratch = Scratch::new();
    let table = &engine.hdr().tables[TABLE_LOG_BLOCK];
    let (base, count) =
        (table.high_water.load(Relaxed), engine.layout.tables[TABLE_LOG_BLOCK].count);
    for slot in base..count {
        engine.slot_hdr(TABLE_LOG_BLOCK, slot).state.store(SLOT_USED, Relaxed);
    }
    table.high_water.store(count, Relaxed);
    let req = OpenArgs {
        file: FileId { fsid: 6, ino: 99, ..FileId::default() },
        access: TNL_READ | TNL_WRITE,
        share: 7,
        ..OpenArgs::default()
    };
    let mut res = OpenRes::default();
    assert_eq!(engine.open(&caller, &mut scratch, &req, &[], &mut res), TNL_OK);
    for i in 0..600 {
        let lock_req = LockReq {
            handle: res.handle,
            owner: res.handle,
            off: i * 16,
            len: 8,
            flags: 0,
            kind: LOCK_WINDOWS,
            alloc_size: 0,
        };
        assert_eq!(
            engine.lock(&caller, &mut scratch, &lock_req, false, &mut 0, &mut LockReq::default()),
            TNL_OK
        );
    }
    assert_eq!(engine.close(&caller, &mut scratch, res.handle, &mut CloseRes::default()), TNL_OK);
    for slot in base..count {
        engine.slot_hdr(TABLE_LOG_BLOCK, slot).state.store(SLOT_FREE, Relaxed);
    }
    table.high_water.store(base, Relaxed);
    if let Err(message) = engine.check() {
        panic!("{}", message);
    }
}

/// Runs `call`, and gives the refusals it counted and the entries it added
/// to context `ctx`'s ring.
fn refusals_of(engine: &SimEngine, ctx: u32, call: impl FnOnce()) -> (u64, Vec<Refusal>) {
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

/// The holder dies in the middle of a transaction. Its Txn has no Drop, so
/// the log stays as a SIGKILL leaves it.
fn die(_txn: Txn<'_, Sim>) {}

fn block_data(engine: &SimEngine, block: u32) -> *mut u8 {
    unsafe {
        std::ptr::addr_of_mut!((*engine.slot_ptr::<LogBlock>(TABLE_LOG_BLOCK, block)).data)
            as *mut u8
    }
}

/// Adds to block `from`'s entries one that names block `to`, as the
/// ENTRY_NEXT_BLOCK entry that ends a full segment does. A block that the
/// chain passed already is named only by a forged entry.
fn link_block(engine: &SimEngine, from: u32, to: u32) {
    let gen = engine.slot_hdr(TABLE_LOG_BLOCK, to).load_gen(Relaxed);
    let data = block_data(engine, from);
    unsafe {
        let len_word = data.sub(LEN_BACK) as *mut u32;
        let len = *len_word as usize;
        let entry = data.add(len);
        *(entry as *mut u32) = ENTRY_NEXT_BLOCK;
        *(entry.add(4) as *mut u32) = TABLE_LOG_BLOCK as u32;
        *(entry.add(8) as *mut u64) = (to as u64) << 32 | gen as u64;
        *len_word = (len + 16) as u32;
    }
}

/// A transaction on file stripe `stripe` whose undo goes on in `blocks` log
/// blocks, and the blocks in chain order. It logs the fields of file slots,
/// each of which lies in its own slot.
fn chained<'e>(
    engine: &'e SimEngine,
    who: &Who,
    stripe: u32,
    blocks: usize,
) -> (Txn<'e, Sim>, Vec<u32>) {
    let log = engine.ctx_log(who.caller.ctx, 0);
    let mut txn = engine.begin(stripe, &who.caller);
    let mut chain = Vec::new();
    let mut file = 1;
    while chain.len() < blocks {
        txn.touch(engine.file(file));
        let tail = unsafe { (*log).tail };
        if tail != 0 && chain.last() != Some(&tail) {
            chain.push(tail);
        }
        file += 1;
    }
    (txn, chain)
}

fn chain_entry(block: u32) -> Refusal {
    Refusal { site: site::NEXT_BLOCK, table: TABLE_LOG_BLOCK as u8, slot: block }
}

fn block_free(engine: &SimEngine, block: u32) -> bool {
    engine.slot_hdr(TABLE_LOG_BLOCK, block).load_state(Relaxed) == SLOT_FREE
}

/// The stack of the thread that commits in
/// `a_block_that_names_itself_ends_the_commit_walk`. A walk that took a
/// frame for each block it followed would run it out long before the
/// thousands of blocks of the test's table.
const SMALL_STACK: usize = 128 * 1024;

/// A block whose last entry names the block itself would keep a commit's
/// walk going round the table. The walk stops where it comes back, counts
/// one refusal (S11.4), and frees the block once. It commits on a small
/// stack, so a walk that recursed once a block would overflow it.
#[test]
fn a_block_that_names_itself_ends_the_commit_walk() {
    let region = env_cfg("undo-self-commit", |cfg| cfg.max_files = 1 << 16);
    let engine = &region.engine;
    let owner = who(engine);
    assert!(engine.layout.tables[TABLE_LOG_BLOCK].count > 2000, "too few log blocks");
    let stripe = engine.file_place(&fid(1)).1;
    let mut block = 0;
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(SMALL_STACK)
                .spawn_scoped(scope, || {
                    let (txn, chain) = chained(engine, &owner, stripe, 1);
                    block = chain[0];
                    link_block(engine, block, block);
                    assert!(txn.done(), "the commit failed");
                })
                .expect("thread");
        });
    });
    assert_eq!((count, entries), (1, vec![chain_entry(block)]));
    assert!(block_free(engine, block), "the block stayed taken");
    engine.check().unwrap();
}

/// Two blocks that name each other make the commit's walk come back to the
/// first. It stops there, counts one refusal and frees each block once.
#[test]
fn a_cycle_of_two_blocks_ends_the_commit_walk() {
    let region = env("undo-cycle-commit");
    let engine = &region.engine;
    let owner = who(engine);
    let stripe = engine.file_place(&fid(1)).1;
    let mut chain = Vec::new();
    let (count, entries) = refusals_of(engine, owner.caller.ctx, || {
        let txn;
        (txn, chain) = chained(engine, &owner, stripe, 2);
        link_block(engine, chain[1], chain[0]);
        assert!(txn.done(), "the commit failed");
    });
    assert_eq!((count, entries), (1, vec![chain_entry(chain[0])]));
    assert!(chain.iter().all(|&block| block_free(engine, block)), "a block stayed taken");
    engine.check().unwrap();
}

/// A holder dies in a transaction whose block names itself. The repair's
/// walk of the log (`log_entries`) stops where it comes back, rolls the
/// entries back once, counts one refusal and frees the block.
#[test]
fn a_block_that_names_itself_ends_the_repair_walk() {
    let region = env("undo-self-repair");
    let engine = &region.engine;
    let holder = who(engine);
    let repairer = who(engine);
    let stripe = engine.file_place(&fid(1)).1;
    let (txn, chain) = chained(engine, &holder, stripe, 1);
    link_block(engine, chain[0], chain[0]);
    die(txn);
    engine.platform.kill(holder.caller.proc_);
    let (count, entries) = refusals_of(engine, repairer.caller.ctx, || {
        assert!(engine.begin(stripe, &repairer.caller).done());
    });
    assert_eq!((count, entries), (1, vec![chain_entry(chain[0])]));
    let log = engine.ctx_log(holder.caller.ctx, 0);
    assert_eq!(unsafe { (*log).state.load(Relaxed) }, LOG_IDLE, "the repair did not end");
    assert!(block_free(engine, chain[0]), "the block stayed taken");
    engine.reap_owner(&repairer.caller, holder.caller.proc_, holder.caller.proc_gen, false);
    engine.check().unwrap();
}

/// A holder dies after its commit mark, with two blocks that name each
/// other. The repair finishes the log, stops its walk where it comes back,
/// counts one refusal and frees each block once.
#[test]
fn a_cycle_of_two_blocks_ends_the_repair_walk() {
    let region = env("undo-cycle-repair");
    let engine = &region.engine;
    let holder = who(engine);
    let repairer = who(engine);
    let stripe = engine.file_place(&fid(1)).1;
    let (txn, chain) = chained(engine, &holder, stripe, 2);
    link_block(engine, chain[1], chain[0]);
    let log = engine.ctx_log(holder.caller.ctx, 0);
    unsafe { (*log).state.store(LOG_COMMITTED, Relaxed) };
    die(txn);
    engine.platform.kill(holder.caller.proc_);
    let (count, entries) = refusals_of(engine, repairer.caller.ctx, || {
        assert!(engine.begin(stripe, &repairer.caller).done());
    });
    assert_eq!((count, entries), (1, vec![chain_entry(chain[0])]));
    assert_eq!(unsafe { (*log).state.load(Relaxed) }, LOG_IDLE, "the repair did not end");
    assert!(chain.iter().all(|&block| block_free(engine, block)), "a block stayed taken");
    engine.reap_owner(&repairer.caller, holder.caller.proc_, holder.caller.proc_gen, false);
    engine.check().unwrap();
}

/// A free that a log names twice, as a forged entry can, frees the lock
/// once, and takes it off the count that the I/O check sees once. The other
/// owner's lock then still refuses a write over its bytes (S7.8; MS-FSA
/// 2.1.4.10).
#[test]
fn a_lock_freed_twice_leaves_the_count_of_the_io_check() {
    let region = env("undo-free-twice");
    let engine = &region.engine;
    let (mut first, mut second) = (who(engine), who(engine));
    let req = oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL);
    let first_handle = open(engine, &mut first, &req).1.handle;
    let second_handle = open(engine, &mut second, &req).1.handle;
    let first_open = engine.my_open(&first.caller, first_handle);
    let file = engine.open_s(first_open).file.load(Relaxed);
    assert_eq!(lock(engine, &mut first, &lk(first_handle, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    let first_lock = engine.file(file).locks.load(Relaxed);
    assert_eq!(lock(engine, &mut second, &lk(second_handle, 2, 100, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(engine.io_locks(file).load(Relaxed), 2);
    // The unlock of the first lock, as `drop_lock` makes it, with its free
    // logged twice.
    let mut txn = engine.begin(engine.file_stripe(file), &first.caller);
    let open_slot = engine.open_s(first_open);
    txn.touch_open(open_slot);
    open_slot.lock_count.store(0, Relaxed);
    engine.unlink_lock(&mut txn, file, first_lock);
    txn.free(TABLE_LOCK, first_lock);
    assert!(txn.done());
    assert_eq!(engine.file(file).lock_count.load(Relaxed), 1);
    assert_eq!(engine.io_locks(file).load(Relaxed), 1, "the I/O check lost a lock");
    assert_eq!(io(engine, &mut first, first_handle, 1, 100, 10, true), TNL_LOCK_CONFLICT);
    engine.check().unwrap();
}
