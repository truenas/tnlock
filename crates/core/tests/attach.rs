// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests attach when every process slot is held by a dead owner and
//! no live process is left to sweep (S1.6, S10.4). The attach ends the
//! dead owners with the cleanup identity. A holder of that identity that
//! dies is ended by a sweep or taken over by the next attach, also when it
//! is killed at random. Processes killed while they attach, end or empty
//! contexts leave no context, event node or queue behind for good.

mod common;
use common::{config, next_random, test_dir, TestDir};
use tnl_core::abi::*;
use tnl_core::alloc::STEP_POP;
use tnl_core::layout::*;
use tnl_core::procs::Claim;
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Platform, Scratch};

use std::sync::atomic::Ordering::Relaxed;
const MAX_PROCS: u32 = 6;
const SHARE_ALL: u32 = TNL_READ | TNL_WRITE | TNL_DELETE;

/// The engine drops before the directory of its region.
struct Region {
    engine: Engine,
    _dir: TestDir,
}

fn region(name: &str) -> Region {
    let dir = test_dir(name);
    let mapping = create_region(&dir.path, &config(4096, MAX_PROCS, 200), false).expect("region");
    Region { engine: Engine::new(mapping, false), _dir: dir }
}

fn fid(ino: u64) -> FileId {
    FileId { fsid: 5, ino, ..FileId::default() }
}

fn oreq(ino: u64, access: u32, share: u32) -> OpenArgs {
    // TNL_DELETE in access stands for DELETE (S3.1).
    let access = (access & 3) | if access & TNL_DELETE != 0 { ACC_DELETE } else { 0 };
    OpenArgs {
        file: fid(ino),
        client: Key::default(),
        lease: Key::default(),
        cookie: 0,
        moves: 0,
        blob_len: 0,
        access,
        share,
        flags: 0,
        want: 0,
        durable_ms: 0,
        epoch: 0,
        break_ms: 0,
        pad: 0,
        alloc_size: 0,
    }
}

/// File 1 is shared by all, and each owner `id` also has files 100 * id +
/// index.
fn owner_file(id: u64, index: u64) -> u64 {
    100 * id + index
}

/// Leaves opens, locks, a waiter and an owned record of owner `id`, as a
/// process that dies without detaching leaves them. Durable opens with
/// read and handle caching become orphans. The rest goes at the owner's
/// end (S1.5, S6.2).
fn leave_state(engine: &Engine, caller: &Caller, other_caller: &Caller, id: u64, open_count: u64) {
    let mut scratch = Scratch::new();
    let mut res = OpenRes::default();
    let mut token = 0;
    let req = oreq(1, TNL_READ | TNL_WRITE, SHARE_ALL);
    if engine.open(caller, &mut scratch, &req, &[], &mut res) == TNL_OK {
        let lock_req = LockReq {
            handle: res.handle,
            owner: id,
            off: id * 100,
            len: 10,
            flags: LK_EXCL,
            kind: LOCK_WINDOWS,
            alloc_size: 0,
        };
        engine.lock(caller, &mut scratch, &lock_req, false, &mut token, &mut LockReq::default());
    }
    for index in 0..open_count {
        let mut req = oreq(owner_file(id, index), TNL_READ | TNL_WRITE, 0);
        if index % 4 == 0 {
            req.share = SHARE_ALL;
            req.flags = OPEN_DURABLE;
            req.cookie = index + 1;
            req.client = Key { hi: id, lo: 0 };
            req.lease = Key { hi: id, lo: index + 1 };
            req.want = CACHE_READ | CACHE_HANDLE;
        }
        if engine.open(caller, &mut scratch, &req, b"blob", &mut res) == TNL_OK && index % 4 == 1 {
            let lock_req = LockReq {
                handle: res.handle,
                owner: res.handle,
                off: 0,
                len: 100,
                flags: LK_EXCL,
                kind: LOCK_WINDOWS,
                alloc_size: 0,
            };
            engine.lock(
                caller,
                &mut scratch,
                &lock_req,
                false,
                &mut token,
                &mut LockReq::default(),
            );
        }
    }
    // For a waiter, another key's open waits for this one's write caching
    // to break (S4.9).
    let mut req = oreq(owner_file(id, 99), TNL_READ, SHARE_ALL);
    req.client = Key { hi: id, lo: 0 };
    req.lease = Key { hi: id, lo: 999 };
    req.want = CACHE_READ | CACHE_WRITE | CACHE_HANDLE;
    if engine.open(caller, &mut scratch, &req, &[], &mut res) == TNL_OK {
        let mut waiter_req = oreq(owner_file(id, 99), TNL_READ, SHARE_ALL);
        waiter_req.client = Key { hi: id, lo: 1 };
        waiter_req.lease = Key { hi: id, lo: 998 };
        waiter_req.want = CACHE_READ;
        engine.open(other_caller, &mut scratch, &waiter_req, &[], &mut res);
    }
    engine.rec_put(caller, 3, &Key { hi: id, lo: 0 }, b"owned", REC_OWNED);
}

/// A child that attaches, leaves state and dies without detaching.
fn dead_owner(engine: &Engine, id: u64, open_count: u64) -> ! {
    engine.identity.store(0, std::sync::atomic::Ordering::Relaxed);
    let Ok((proc, proc_gen)) = engine.proc_attach(unsafe { libc::getpid() }) else {
        unsafe { libc::_exit(3) }
    };
    let (Ok((ctx, ctx_gen)), Ok((other_ctx, other_ctx_gen))) =
        (engine.ctx_attach(proc, proc_gen), engine.ctx_attach(proc, proc_gen))
    else {
        unsafe { libc::_exit(4) }
    };
    leave_state(
        engine,
        &Caller::new(proc, proc_gen, ctx, ctx_gen),
        &Caller::new(proc, proc_gen, other_ctx, other_ctx_gen),
        id,
        open_count,
    );
    unsafe { libc::_exit(0) }
}

fn wait(pid: i32) -> i32 {
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    status
}

fn free_slots(engine: &Engine) -> u32 {
    (1..=MAX_PROCS)
        .filter(|&p| {
            engine.proc_slot(p).state.load(std::sync::atomic::Ordering::Acquire) == PROC_FREE
        })
        .count() as u32
}

/// Fills all but `leave` of the free process slots with dead owners, and
/// takes the owner ids from `next`.
fn fill(engine: &Engine, next: &mut u64, open_count: u64, leave: u32) {
    while free_slots(engine) > leave {
        *next += 1;
        let id = *next;
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            dead_owner(engine, id, open_count);
        }
        assert_eq!(wait(pid), 0, "owner {} could not attach", id);
    }
}

fn state(engine: &Engine, proc: u32) -> u32 {
    engine.proc_slot(proc).state.load(std::sync::atomic::Ordering::Acquire)
}

/// The number of contexts in use, apart from the cleanup identity's.
fn contexts_in_use(engine: &Engine) -> usize {
    let high_water = engine.hdr().tables[TABLE_CTX]
        .high_water
        .load(std::sync::atomic::Ordering::Relaxed)
        .min(engine.layout.tables[TABLE_CTX].count);
    (1..high_water)
        .filter(|&i| {
            i != engine.clean_ctx()
                && engine.ctx_s(i).header.state.load(std::sync::atomic::Ordering::Relaxed)
                    == SLOT_USED
        })
        .count()
}

/// Checks the state after every owner but the caller's has ended. No
/// process slot is held or half attached. No context but the caller's is
/// in use, and check() finds none half attached or ended and no queue
/// damaged. Files keep only orphans, and owned records are gone.
/// Returns the number of orphans.
fn all_ended(engine: &Engine, caller: &Caller, owners: u64, open_count: u64) -> u32 {
    engine.check().unwrap();
    assert_eq!(contexts_in_use(engine), 1, "contexts leaked");
    for proc in 1..=engine.clean_slot() {
        assert!(
            proc == caller.proc_ || state(engine, proc) == PROC_FREE,
            "process slot {} in state {}",
            proc,
            state(engine, proc)
        );
    }
    let mut scratch = Scratch::new();
    let mut file_info = FileInfo::default();
    assert_eq!(
        engine.file_info(caller, &mut scratch, &fid(1), &mut file_info),
        TNL_NOT_FOUND,
        "{:?}",
        file_info
    );
    let mut orphans = 0;
    for id in 1..=owners {
        for index in (0..open_count).chain([99]) {
            match engine.file_info(
                caller,
                &mut scratch,
                &fid(owner_file(id, index)),
                &mut file_info,
            ) {
                TNL_OK => {
                    assert_eq!(
                        (file_info.opens, file_info.orphans, file_info.waiters),
                        (1, 1, 0),
                        "owner {} file {}",
                        id,
                        index
                    );
                    assert_eq!(index % 4, 0, "owner {} file {} is not an orphan's", id, index);
                    orphans += 1;
                }
                status => assert_eq!(status, TNL_NOT_FOUND),
            }
        }
        let mut buf = [0u8; 16];
        let mut len = buf.len() as u32;
        assert_eq!(
            engine.rec_get(caller, 3, &Key { hi: id, lo: 0 }, &mut buf, &mut len),
            TNL_NOT_FOUND,
            "owner {}",
            id
        );
    }
    orphans
}

fn attach(engine: &Engine) -> Caller {
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).expect("attach");
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("context");
    Caller::new(proc, proc_gen, ctx, ctx_gen)
}

#[test]
fn attach_ends_a_full_table_of_dead_owners() {
    let test_region = region("full");
    let engine = &test_region.engine;
    let mut next = 0;
    fill(engine, &mut next, 24, 0);
    assert!((1..=MAX_PROCS).all(|p| state(engine, p) == PROC_ACTIVE));
    // No live process is attached, so this attach must end them itself.
    let caller = attach(engine);
    assert_eq!(all_ended(engine, &caller, next, 24), 6 * next as u32);
}

/// A holder of the cleanup identity dies inside a transaction and in the
/// middle of ending an owner, and leaves that state for its successor.
fn dying_claimer(engine: &Engine, ino: u64) -> ! {
    engine.identity.store(0, std::sync::atomic::Ordering::Relaxed);
    let Claim::Got(caller) = engine.clean_claim(unsafe { libc::getpid() }) else {
        unsafe { libc::_exit(5) }
    };
    // It was ending a dead owner when it died.
    if let Some(proc) = (1..=MAX_PROCS).find(|&proc| {
        state(engine, proc) == PROC_ACTIVE && !engine.platform.proc_alive(engine, proc)
    }) {
        let proc_slot = engine.proc_slot(proc);
        proc_slot.cleaner.store(caller.identity, std::sync::atomic::Ordering::Release);
        proc_slot.state.store(PROC_CLEANING, std::sync::atomic::Ordering::Release);
    }
    // It also changed a file under its stripe lock.
    let (bucket, stripe) = engine.file_place(&fid(ino));
    let mut txn = engine.begin(stripe, &caller);
    let file_slot = engine.file(engine.find_file(0, bucket, &fid(ino)));
    txn.touch(file_slot);
    file_slot.open_count.store(file_slot.open_count.load(Relaxed) + 7, Relaxed);
    unsafe { libc::_exit(0) }
}

/// Runs `dying_claimer` and checks what it left, which is the cleanup slot
/// held by a dead process, a stripe locked and an owner claimed.
fn kill_claimer(engine: &Engine, ino: u64) {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        dying_claimer(engine, ino);
    }
    assert_eq!(wait(pid), 0);
    let clean_slot = engine.clean_slot();
    assert_eq!(state(engine, clean_slot), PROC_ACTIVE);
    assert!(!engine.platform.proc_alive(engine, clean_slot));
    assert_eq!((1..=MAX_PROCS).filter(|&p| state(engine, p) == PROC_CLEANING).count(), 1);
    assert_eq!(engine.stripe(engine.file_place(&fid(ino)).1).lock.holder() & ID_SLOT, clean_slot);
}

#[test]
fn dead_claimer_is_taken_over_by_an_attach() {
    let test_region = region("takeover");
    let engine = &test_region.engine;
    let mut next = 0;
    fill(engine, &mut next, 24, 0);
    kill_claimer(engine, owner_file(1, 0));
    // The next attach finds the cleanup identity's holder dead. It takes its
    // place, undoes its transaction and ends what it was ending.
    let caller = attach(engine);
    assert_eq!(all_ended(engine, &caller, next, 24), 6 * next as u32);
}

#[test]
fn dead_claimer_is_ended_by_a_sweep() {
    let test_region = region("sweep");
    let engine = &test_region.engine;
    let mut next = 0;
    // One slot stays free for a live process that sweeps.
    fill(engine, &mut next, 24, 1);
    let caller = attach(engine);
    kill_claimer(engine, owner_file(2, 0));
    engine.sweep(&caller);
    assert_eq!(all_ended(engine, &caller, next, 24), 6 * next as u32);
}

/// An owner puts and deletes more small records than a cache holds, and
/// detaches. Returns a shard whose list then holds slots, other than the
/// cleanup identity's own shard.
fn fill_other_list(engine: &Engine) -> usize {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        engine.identity.store(0, Relaxed);
        let caller = attach(engine);
        for i in 0..40 {
            assert_eq!(engine.rec_put(&caller, 1, &Key { hi: 9, lo: i }, b"v", 0), TNL_OK);
        }
        for i in 0..40 {
            assert_eq!(engine.rec_del(&caller, 1, &Key { hi: 9, lo: i }), TNL_OK);
        }
        engine.ctx_detach(&caller, caller.ctx, caller.ctx_gen);
        engine.proc_end(&caller, None);
        unsafe { libc::_exit(0) }
    }
    assert_eq!(wait(pid), 0);
    let pools = &engine.hdr().tables[TABLE_RECORDS_SMALL].pools;
    let own = engine.clean_ctx() as usize % SHARDS;
    (0..SHARDS).find(|&shard| shard != own && pools[shard].head.load(Relaxed) != 0).unwrap()
}

/// A holder of the cleanup identity dies while it moves a slot from
/// another shard's list into its cache, after the slot is cached and
/// before the list's step ends. Its successor repairs that list before it
/// drains the cache, so the slot goes back on one list only.
#[test]
fn a_slot_a_dead_claimer_cached_from_another_shard_goes_on_one_list() {
    let test_region = region("takeover-list");
    let engine = &test_region.engine;
    let shard = fill_other_list(engine);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        engine.identity.store(0, Relaxed);
        let Claim::Got(claimer) = engine.clean_claim(unsafe { libc::getpid() }) else {
            unsafe { libc::_exit(5) }
        };
        let pool = &engine.hdr().tables[TABLE_RECORDS_SMALL].pools[shard];
        let slot = pool.head.load(Relaxed);
        let header = engine.slot_hdr(TABLE_RECORDS_SMALL, slot);
        pool.lock.word.store(claimer.identity, Relaxed);
        pool.slot.store(slot, Relaxed);
        pool.ctx.store(claimer.ctx, Relaxed);
        pool.step.store(STEP_POP, Relaxed);
        let entry = (slot as u64) << 32 | header.gen.load(Relaxed) as u64;
        engine.cache(claimer.ctx).cache[TABLE_RECORDS_SMALL][0].store(entry, Relaxed);
        pool.head.store(header.next_free.load(Relaxed), Relaxed);
        header.state.store(SLOT_CACHED, Relaxed);
        unsafe { libc::_exit(0) }
    }
    assert_eq!(wait(pid), 0);
    assert!(!engine.platform.proc_alive(engine, engine.clean_slot()));
    let Claim::Got(caller) = engine.clean_claim(unsafe { libc::getpid() }) else {
        panic!("the dead claimer was not taken over");
    };
    let checked = engine.check();
    engine.clean_release(&caller);
    if let Err(message) = checked {
        panic!("{}", message);
    }
}

#[test]
fn attach_waits_for_a_live_claimer() {
    let test_region = region("wait");
    let engine = &test_region.engine;
    let mut next = 0;
    fill(engine, &mut next, 24, 0);
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // The child holds the cleanup identity a while before it ends the
        // owners.
        let Claim::Got(caller) = engine.clean_claim(unsafe { libc::getpid() }) else {
            unsafe { libc::_exit(5) }
        };
        unsafe { libc::write(fds[1], b"x".as_ptr() as *const libc::c_void, 1) };
        std::thread::sleep(std::time::Duration::from_millis(200));
        engine.sweep(&caller);
        engine.clean_release(&caller);
        unsafe { libc::_exit(0) }
    }
    let mut byte = 0u8;
    unsafe { libc::read(fds[0], &mut byte as *mut u8 as *mut libc::c_void, 1) };
    let start = std::time::Instant::now();
    let caller = attach(engine);
    let waited = start.elapsed();
    assert_eq!(wait(pid), 0);
    assert!(waited >= std::time::Duration::from_millis(150), "waited only {:?}", waited);
    assert_eq!(all_ended(engine, &caller, next, 24), 6 * next as u32);
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
}

#[test]
fn claimers_killed_at_random_moments() {
    let test_region = region("claimkill");
    let engine = &test_region.engine;
    let mut next = 0;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let (mut done, mut held) = (0, 0);
    for _ in 0..60 {
        fill(engine, &mut next, 40, 0);
        next += 1;
        let id = next;
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (fds[0], fds[1]);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::close(read_fd);
                libc::write(write_fd, b"x".as_ptr() as *const libc::c_void, 1);
            }
            dead_owner(engine, id, 40);
        }
        unsafe {
            libc::close(write_fd);
            let mut byte = 0u8;
            libc::read(read_fd, &mut byte as *mut u8 as *mut libc::c_void, 1);
            libc::close(read_fd);
        }
        std::thread::sleep(std::time::Duration::from_micros(next_random(&mut seed) % 1500));
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let status = wait(pid);
        if libc::WIFEXITED(status) {
            assert_eq!(libc::WEXITSTATUS(status), 0, "owner {} could not attach", id);
            done += 1;
        } else if state(engine, engine.clean_slot()) != PROC_FREE {
            held += 1;
        }
    }
    let caller = attach(engine);
    engine.sweep(&caller);
    let orphans = all_ended(engine, &caller, next, 40);
    eprintln!(
        "60 claimers: {} finished, {} killed holding the cleanup identity; {} orphans",
        done, held, orphans
    );
}

/// A child that ends the dead owners it finds, then attaches contexts,
/// fills their queues with breaks and detaches them, until it is killed.
fn context_churn(engine: &Engine, child: u64) -> ! {
    engine.identity.store(0, std::sync::atomic::Ordering::Relaxed);
    let Ok((proc, proc_gen)) = engine.proc_attach(unsafe { libc::getpid() }) else {
        unsafe { libc::_exit(3) }
    };
    let Ok((writer_ctx, writer_ctx_gen)) = engine.ctx_attach(proc, proc_gen) else {
        unsafe { libc::_exit(4) }
    };
    let writer = Caller::new(proc, proc_gen, writer_ctx, writer_ctx_gen);
    let mut scratch = Scratch::new();
    engine.sweep(&writer);
    let mut write_handles = [0u64; 4];
    for (file, handle) in write_handles.iter_mut().enumerate() {
        let mut res = OpenRes::default();
        if engine.open(
            &writer,
            &mut scratch,
            &oreq(1000 * child + file as u64, TNL_READ | TNL_WRITE, SHARE_ALL),
            &[],
            &mut res,
        ) != TNL_OK
        {
            unsafe { libc::_exit(5) };
        }
        *handle = res.handle;
    }
    let mut kept = 0;
    for round in 1u64.. {
        let Ok((ctx, ctx_gen)) = engine.ctx_attach(proc, proc_gen) else {
            unsafe { libc::_exit(6) }
        };
        let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
        for (file, &handle) in write_handles.iter().enumerate() {
            // A fresh key's lease with read caching, broken by a write,
            // leaves an unread event.
            let mut req = oreq(1000 * child + file as u64, TNL_READ, SHARE_ALL);
            req.client = Key { hi: child, lo: 0 };
            req.lease = Key { hi: child, lo: round };
            req.want = CACHE_READ;
            let (mut res, mut token, mut closed) = (OpenRes::default(), 0, CloseRes::default());
            if engine.open(&caller, &mut scratch, &req, &[], &mut res) == TNL_OK {
                engine.brk(&writer, &mut scratch, handle, BREAK_DATA, false, &mut token);
                engine.close(&caller, &mut scratch, res.handle, &mut closed);
            }
        }
        if round % 4 == 0 && kept < 2 {
            kept += 1;
        } else {
            engine.ctx_detach(&caller, ctx, ctx_gen);
        }
    }
    unsafe { libc::_exit(0) }
}

#[test]
fn contexts_killed_at_random_moments() {
    let test_region = region("ctxkill");
    let engine = &test_region.engine;
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for child in 1..=120u64 {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::close(fds[0]);
                libc::write(fds[1], b"x".as_ptr() as *const libc::c_void, 1);
            }
            context_churn(engine, child);
        }
        unsafe {
            libc::close(fds[1]);
            let mut byte = 0u8;
            libc::read(fds[0], &mut byte as *mut u8 as *mut libc::c_void, 1);
            libc::close(fds[0]);
        }
        std::thread::sleep(std::time::Duration::from_micros(next_random(&mut seed) % 3000));
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let status = wait(pid);
        assert!(
            !libc::WIFEXITED(status),
            "child {} failed with {}",
            child,
            libc::WEXITSTATUS(status)
        );
    }
    let caller = attach(engine);
    engine.sweep(&caller);
    all_ended(engine, &caller, 0, 0);
    let (mut scratch, mut file_info) = (Scratch::new(), FileInfo::default());
    for child in 1..=120u64 {
        for file in 0..4 {
            assert_eq!(
                engine.file_info(&caller, &mut scratch, &fid(1000 * child + file), &mut file_info),
                TNL_NOT_FOUND,
                "child {} file {}",
                child,
                file
            );
        }
    }
}

/// The number of event and waiter nodes in use.
fn nodes_in_use(engine: &Engine) -> usize {
    let high_water = engine.hdr().tables[TABLE_WAITER]
        .high_water
        .load(std::sync::atomic::Ordering::Relaxed)
        .min(engine.layout.tables[TABLE_WAITER].count);
    (1..high_water)
        .filter(|&i| {
            engine.slot_hdr(TABLE_WAITER, i).state.load(std::sync::atomic::Ordering::Relaxed)
                == SLOT_USED
        })
        .count()
}

/// Opens through `reader`, each holding a lease with read caching that a write
/// through `writer` breaks. This leaves unread events in `reader`'s queue.
fn queue_breaks(engine: &Engine, reader: &Caller, writer: &Caller, ino: u64, count: u64) {
    let mut scratch = Scratch::new();
    let (mut res, mut write_res, mut token, mut closed) =
        (OpenRes::default(), OpenRes::default(), 0, CloseRes::default());
    assert_eq!(
        engine.open(
            writer,
            &mut scratch,
            &oreq(ino, TNL_READ | TNL_WRITE, SHARE_ALL),
            &[],
            &mut write_res
        ),
        TNL_OK
    );
    for round in 1..=count {
        let mut req = oreq(ino, TNL_READ, SHARE_ALL);
        req.client = Key { hi: 9, lo: 0 };
        req.lease = Key { hi: 9, lo: round };
        req.want = CACHE_READ;
        assert_eq!(engine.open(reader, &mut scratch, &req, &[], &mut res), TNL_OK);
        assert_eq!(
            engine.brk(writer, &mut scratch, write_res.handle, BREAK_DATA, false, &mut token),
            TNL_OK
        );
        // The write is done, so its hold ends (S4.11).
        assert_eq!(engine.break_end(writer, &mut scratch, write_res.handle), TNL_OK);
        assert_eq!(engine.close(reader, &mut scratch, res.handle, &mut closed), TNL_OK);
    }
}

#[test]
fn half_attached_and_half_ended_contexts_are_finished() {
    use std::sync::atomic::Ordering::*;
    let test_region = region("halfctx");
    let engine = &test_region.engine;
    let caller = attach(engine);
    // This child dies right after the claim that starts ctx_attach.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        engine.identity.store(0, Relaxed);
        let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
        let i = (1..engine.clean_ctx()).find(|&i| engine.ctx_s(i).life.load(Relaxed) == 0).unwrap();
        engine.hdr().tables[TABLE_CTX].high_water.fetch_max(i + 1, AcqRel);
        engine.ctx_s(i).life.store(LIFE_ATTACHING | proc as u64 | (proc_gen as u64) << 32, Release);
        unsafe { libc::_exit(0) }
    }
    assert_eq!(wait(pid), 0);
    // This child dies while it drops an ending context's queue, with a node
    // taken off the queue but not freed and the inbox lock held.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        engine.identity.store(0, Relaxed);
        let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
        let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
        let (writer_ctx, writer_ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
        let reader = Caller::new(proc, proc_gen, ctx, ctx_gen);
        queue_breaks(
            engine,
            &reader,
            &Caller::new(proc, proc_gen, writer_ctx, writer_ctx_gen),
            50,
            3,
        );
        let ctx_slot = engine.ctx_s(ctx);
        engine.inbox_lock(0, ctx, reader.identity);
        ctx_slot.life.store(LIFE_ENDING | proc as u64 | (reader.identity as u64) << 32, Release);
        ctx_slot.proc_.store(0, Release);
        let node = ctx_slot.head.load(Relaxed);
        ctx_slot.pending_event.store(
            (node as u64) << 32 | engine.slot_hdr(TABLE_WAITER, node).gen.load(Relaxed) as u64,
            Release,
        );
        ctx_slot.head.store(engine.waiter(node).next.load(Relaxed), Release);
        unsafe { libc::_exit(0) }
    }
    assert_eq!(wait(pid), 0);
    assert_eq!(nodes_in_use(engine), 3);
    engine.sweep(&caller);
    engine.check().unwrap();
    assert_eq!(contexts_in_use(engine), 1);
    assert_eq!(nodes_in_use(engine), 0);
    assert!((1..=engine.clean_slot())
        .all(|proc| proc == caller.proc_ || state(engine, proc) == PROC_FREE));
}

#[test]
fn slots_left_attaching_are_freed() {
    use std::sync::atomic::Ordering::*;
    let test_region = region("halfproc");
    let engine = &test_region.engine;
    let caller = attach(engine);
    // Each child dies between the claim of a slot and its activation, after
    // it took the slot's liveness lock. One claims a slot of its own and
    // the other the cleanup identity's.
    for cleanup in [false, true] {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            engine.identity.store(0, Relaxed);
            let proc = if cleanup {
                engine.clean_slot()
            } else {
                (1..=MAX_PROCS).find(|&proc| state(engine, proc) == PROC_FREE).unwrap()
            };
            assert!(engine.platform.proc_register(engine, proc));
            assert!(engine
                .proc_slot(proc)
                .state
                .compare_exchange(PROC_FREE, PROC_ATTACHING, AcqRel, Relaxed)
                .is_ok());
            unsafe { libc::_exit(0) }
        }
        assert_eq!(wait(pid), 0);
    }
    assert_eq!(
        (1..=engine.clean_slot()).filter(|&proc| state(engine, proc) == PROC_ATTACHING).count(),
        2
    );
    engine.sweep(&caller);
    engine.check().unwrap();
    assert!((1..=engine.clean_slot())
        .all(|proc| proc == caller.proc_ || state(engine, proc) == PROC_FREE));
    // The freed slots take attaches again.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        engine.identity.store(0, Relaxed);
        let ok = engine.proc_attach(unsafe { libc::getpid() }).is_ok();
        unsafe { libc::_exit(if ok { 0 } else { 1 }) }
    }
    assert_eq!(wait(pid), 0);
}

/// S1.5: when the last detach of an owner finds no context free for its
/// clean-up, it returns only after the owner has ended. The owner ends as
/// a dead owner does, through `end_detached` in procs.rs. The child's
/// freed context goes to another owner before its clean-up can take it.
#[test]
fn a_last_detach_without_a_free_context_ends_the_owner() {
    let test_region = region("nofree");
    let engine = &test_region.engine;
    let keep = attach(engine);
    let mut held = vec![];
    while let Ok(attached) = engine.ctx_attach(keep.proc_, keep.proc_gen) {
        held.push(attached);
    }
    let (ctx, ctx_gen) = held.pop().expect("a context to free");
    engine.ctx_detach(&keep, ctx, ctx_gen);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let caller = attach(engine);
        let mut scratch = Scratch::new();
        let mut res = OpenRes::default();
        if engine.open(&caller, &mut scratch, &oreq(1, TNL_READ, SHARE_ALL), &[], &mut res)
            != TNL_OK
        {
            unsafe { libc::_exit(2) }
        }
        engine.ctx_detach(&caller, caller.ctx, caller.ctx_gen);
        if engine.ctx_attach(keep.proc_, keep.proc_gen).is_err()
            || engine.ctx_attach(caller.proc_, caller.proc_gen).is_ok()
        {
            unsafe { libc::_exit(3) }
        }
        engine.platform.proc_unregister(engine, caller.proc_);
        engine.end_detached(caller.proc_, caller.proc_gen, None);
        let (bucket, _) = engine.file_place(&fid(1));
        let ended =
            state(engine, caller.proc_) == PROC_FREE && engine.find_file(0, bucket, &fid(1)) == 0;
        unsafe { libc::_exit(if ended { 0 } else { 4 }) }
    }
    assert_eq!(wait(pid), 0);
}
