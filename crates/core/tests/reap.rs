// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check the ends of dead owners. A process that ends a dead
//! owner first claims it. If that process dies too, the claim must not
//! outlive it, or the dead owner's opens stay for good once another
//! process takes the reaper's slot. One test runs in one process with a
//! platform whose liveness the test sets. Another kills real processes at
//! random while they go through combining. The last checks that a dead
//! owner's context outlives the repair of its stripes.

use std::collections::HashSet;
use std::sync::Mutex;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Platform, Scratch};

mod common;
use common::next_random;

/// The test decides liveness, and a slot lives while it is in the set.
#[derive(Default)]
struct Sim {
    alive: Mutex<HashSet<u32>>,
}

impl Sim {
    fn kill(&self, slot: u32) {
        self.alive.lock().unwrap().remove(&slot);
    }
}

impl Platform for Sim {
    fn now_ms(&self) -> u64 {
        tnl_core::sys::now_ms()
    }
    fn coarse_ms(&self) -> u64 {
        tnl_core::sys::coarse_ms()
    }
    fn proc_alive(&self, _engine: &Engine<Self>, slot: u32) -> bool {
        self.alive.lock().unwrap().contains(&slot)
    }
    fn proc_register(&self, _engine: &Engine<Self>, slot: u32) -> bool {
        self.alive.lock().unwrap().insert(slot)
    }
    fn proc_unregister(&self, _engine: &Engine<Self>, slot: u32) {
        self.alive.lock().unwrap().remove(&slot);
    }
    fn ring(&self, _engine: &Engine<Self>, _ctx: u32, _ctx_gen: u32) -> bool {
        true
    }
}

fn attach(engine: &Engine<Sim>, pid: i32) -> Caller {
    let (proc, proc_gen) = engine.proc_attach(pid).expect("proc");
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    Caller::new(proc, proc_gen, ctx, ctx_gen)
}

/// An owner holds an exclusive open and dies. A first reaper claims its
/// end and dies before it ends anything. A second reaper ends the first,
/// and a new live process gets the first reaper's slot. The dead owner
/// must still be ended, so the second reaper can open the file.
#[test]
fn an_owner_whose_reaper_died_is_still_ended() {
    let dir = common::test_dir("reap-claim");
    let path = &dir.path;
    let cfg = common::config(4096, 16, 200);
    let engine = Engine::with_platform(
        create_region(path, &cfg, false).expect("region"),
        false,
        Sim::default(),
    );
    let mut scratch = Scratch::new();
    let req = OpenArgs {
        file: FileId { fsid: 3, ino: 1, ..FileId::default() },
        access: TNL_READ | TNL_WRITE,
        share: 0,
        ..OpenArgs::default()
    };
    let mut res = OpenRes::default();

    let dead = attach(&engine, 100);
    assert_eq!(engine.open(&dead, &mut scratch, &req, &[], &mut res), TNL_OK);
    let first_reaper = attach(&engine, 200);
    engine.platform.kill(dead.proc_);
    // The first reaper claims the owner as reap_owner does, and then dies.
    let proc_slot = engine.proc_slot(dead.proc_);
    proc_slot.cleaner.store(
        engine.lock_id(first_reaper.proc_, first_reaper.proc_gen),
        std::sync::atomic::Ordering::Release,
    );
    proc_slot.state.store(PROC_CLEANING, std::sync::atomic::Ordering::Release);
    engine.platform.kill(first_reaper.proc_);

    let second_reaper = attach(&engine, 300);
    engine.reap_owner(&second_reaper, first_reaper.proc_, first_reaper.proc_gen, false);
    assert_eq!(
        engine.proc_slot(first_reaper.proc_).state.load(std::sync::atomic::Ordering::Acquire),
        PROC_FREE,
        "the first reaper was not ended"
    );
    // New processes attach until one lives in the first reaper's old slot.
    let mut pid = 400;
    loop {
        let newcomer = attach(&engine, pid);
        pid += 1;
        if newcomer.proc_ == first_reaper.proc_ {
            break;
        }
    }
    engine.sweep(&second_reaper);
    assert_eq!(
        engine.open(&second_reaper, &mut scratch, &req, &[], &mut res),
        TNL_OK,
        "the dead owner's open is still there"
    );
    drop(engine);
}

/// Opens through flat combining, as the library does.
fn combined_open(
    engine: &Engine,
    caller: &Caller,
    scratch: &mut Scratch,
    req: &OpenArgs,
) -> (i32, u64) {
    use tnl_core::mbox::{get, put, FIRST_RESULT, OPCODE_OPEN};
    let stripe = engine.file_place(&req.file).1;
    let mut res = OpenRes::default();
    let mut mailbox_res = None;
    let status = engine.combine(
        caller,
        scratch,
        stripe,
        OPCODE_OPEN,
        &mut |caller, scratch| engine.open(caller, scratch, req, &[], &mut res),
        &|message: &mut Payload| {
            put(&mut message.words, 0, req);
            // The open has no names. Their lengths ride in `pad` and in the
            // word's other half, as the library posts them.
            message.words[tnl_core::mbox::NAMES_WORD] = 0;
        },
        &mut |status: i32, body: &Payload| {
            if status != tnl_core::engine::RUN_BY_POSTER {
                mailbox_res = Some(get::<OpenRes>(&body.words, FIRST_RESULT));
            }
        },
    );
    if let Some(found) = mailbox_res {
        res = found;
    }
    (status, res.handle)
}

/// Closes through flat combining.
fn combined_close(engine: &Engine, caller: &Caller, scratch: &mut Scratch, handle: u64) -> i32 {
    let open_index = engine.my_open(caller, handle);
    if open_index == 0 {
        return TNL_NOT_FOUND;
    }
    let stripe = engine.open_stripe(open_index).unwrap().1;
    let mut res = CloseRes::default();
    engine.combine(
        caller,
        scratch,
        stripe,
        tnl_core::mbox::OPCODE_CLOSE,
        &mut |caller, scratch| engine.close(caller, scratch, handle, &mut res),
        &|message: &mut Payload| message.words[tnl_core::mbox::HANDLE_WORD] = handle,
        &mut |_: i32, _: &Payload| {},
    )
}

/// What the test and its workers share across fork.
#[repr(C)]
struct Shared {
    /// Set when the workers are to stop.
    stop: std::sync::atomic::AtomicU32,
    /// How many workers have stopped.
    stopped: std::sync::atomic::AtomicU32,
}

/// Waits for `stop`, counts the worker in `stopped`, and sleeps until the
/// worker is killed. A worker comes here between requests, so it holds
/// nothing but its own file. One that waits past WAIT_LIMIT ends, which
/// fails the test.
fn stop_here(shared: &Shared) -> ! {
    use std::sync::atomic::Ordering::{Acquire, Release};
    let start = std::time::Instant::now();
    while shared.stop.load(Acquire) == 0 {
        if start.elapsed() > common::WAIT_LIMIT {
            eprintln!("worker {}: no stop came", std::process::id());
            unsafe { libc::_exit(1) };
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    shared.stopped.fetch_add(1, Release);
    loop {
        unsafe { libc::pause() };
    }
}

/// Waits for worker `pid`, which the caller sent SIGKILL, and checks that
/// the kill ended it. A worker never ends by itself, so one that exited or
/// panicked before the kill is a failure the test must report.
fn wait_killed(pid: i32) -> Result<(), String> {
    let mut status = 0;
    if unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        return Err(format!("worker {}: waitpid: {}", pid, std::io::Error::last_os_error()));
    }
    if libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL {
        Ok(())
    } else {
        Err(format!("worker {} ended by itself, with status {:#x}", pid, status))
    }
}

/// Opens one of the two hot files at random, exclusively and through
/// combining, so that the workers killed hold them and those that live end
/// them. The worker stops between requests once `stop` is set.
fn worker(engine: &Engine, seed: u64, shared: &Shared) -> ! {
    use std::sync::atomic::Ordering::Acquire;
    // A worker that finds no free slot holds nothing, so it only stops.
    let Ok((proc, proc_gen)) = engine.proc_attach(unsafe { libc::getpid() }) else {
        stop_here(shared)
    };
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut scratch = Scratch::new();
    let mut random_state = seed | 1;
    // The worker holds a file of its own for life, and its end must free
    // it.
    let mine = OpenArgs {
        file: FileId { fsid: 4, ino: 1000 + unsafe { libc::getpid() } as u64, ..FileId::default() },
        access: TNL_READ | TNL_WRITE,
        share: 0,
        ..OpenArgs::default()
    };
    combined_open(engine, &caller, &mut scratch, &mine);
    loop {
        if shared.stop.load(Acquire) != 0 {
            stop_here(shared);
        }
        let roll = next_random(&mut random_state);
        let req = OpenArgs {
            file: FileId { fsid: 4, ino: roll % 2, ..FileId::default() },
            access: TNL_READ | TNL_WRITE,
            share: 0,
            ..OpenArgs::default()
        };
        let (status, handle) = combined_open(engine, &caller, &mut scratch, &req);
        if status == TNL_OK {
            for _ in 0..(roll >> 8) % 200 {
                std::hint::spin_loop();
            }
            combined_close(engine, &caller, &mut scratch, handle);
        }
    }
}

/// Real processes hammer two files through combining and are killed and
/// replaced at random, so reapers die in the middle of an end and their
/// slots go to new processes. When the survivors stop, every dead owner
/// must be ended. The hot files and each dead one's own file then open
/// exclusively again, and the region passes its check. The window for a
/// stale claim is narrow, so the test above checks that case exactly, and
/// this one is the kill test that goes through combining.
#[test]
fn dead_reapers_hold_nothing_through_combining() {
    use std::sync::atomic::Ordering::{Acquire, Release};
    let rounds = 15;
    for round in 0..rounds {
        let dir = common::test_dir("reap-comb");
        let path = &dir.path;
        // The region has many stripes. An owner's end takes every stripe
        // lock in turn, so a reaper is often killed inside one.
        let cfg = common::config(1 << 16, 16, 200);
        let engine = Engine::new(create_region(path, &cfg, false).expect("region"), false);
        let shared = unsafe {
            &*(libc::mmap(
                std::ptr::null_mut(),
                std::mem::size_of::<Shared>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            ) as *const Shared)
        };
        let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ (round as u64) << 17 ^ std::process::id() as u64;
        // A failed fork returns -1, and kill(-1) would signal every process
        // the test may signal. So a failed fork ends the workers in `kids`
        // and fails the test.
        let spawn = |seed: u64, kids: &[i32]| {
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                worker(&engine, seed, shared);
            }
            if pid < 0 {
                let error = std::io::Error::last_os_error();
                for &kid in kids {
                    unsafe { libc::kill(kid, libc::SIGKILL) };
                }
                panic!("round {}: fork: {}", round, error);
            }
            pid
        };
        let mut kids: Vec<i32> = Vec::new();
        for _ in 0..8 {
            let pid = spawn(next_random(&mut seed), &kids);
            kids.push(pid);
        }
        let mut dead = Vec::new();
        let end = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_micros(
                100 + next_random(&mut seed) % 1500,
            ));
            // The victim leaves `kids` before the next fork, whose failure
            // kills every pid there. Once waited for, the victim's pid may
            // already name another process.
            let victim = kids.swap_remove((next_random(&mut seed) % kids.len() as u64) as usize);
            unsafe { libc::kill(victim, libc::SIGKILL) };
            if let Err(err) = wait_killed(victim) {
                for &kid in &kids {
                    unsafe { libc::kill(kid, libc::SIGKILL) };
                }
                panic!("round {}: {}", round, err);
            }
            dead.push(victim);
            let pid = spawn(next_random(&mut seed), &kids);
            kids.push(pid);
        }
        // Once they stop, the survivors hold only their own files, and the
        // dead owners must be ended. A survivor can still be inside a
        // request, queued on a stripe that a killed combiner holds until the
        // survivor takes it over. So the test waits until each has stopped.
        shared.stop.store(1, Release);
        let stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while (shared.stopped.load(Acquire) as usize) < kids.len() {
            if std::time::Instant::now() > stop_deadline {
                for &victim in &kids {
                    unsafe { libc::kill(victim, libc::SIGKILL) };
                }
                panic!(
                    "round {}: {} of {} workers stopped",
                    round,
                    shared.stopped.load(Acquire),
                    kids.len()
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
        let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
        let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
        let mut scratch = Scratch::new();
        let files: Vec<u64> =
            (0..2).chain(dead.iter().map(|&victim| 1000 + victim as u64)).collect();
        for &ino in &files {
            let req = OpenArgs {
                file: FileId { fsid: 4, ino, ..FileId::default() },
                access: TNL_READ | TNL_WRITE,
                share: 0,
                ..OpenArgs::default()
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                let (status, handle) = combined_open(&engine, &caller, &mut scratch, &req);
                if status == TNL_OK {
                    combined_close(&engine, &caller, &mut scratch, handle);
                    break;
                }
                if std::time::Instant::now() > deadline {
                    for &victim in &kids {
                        unsafe { libc::kill(victim, libc::SIGKILL) };
                    }
                    panic!(
                        "round {}: file {} still held by a dead owner (status {})",
                        round, ino, status
                    );
                }
                engine.sweep(&caller);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        for &victim in &kids {
            unsafe { libc::kill(victim, libc::SIGKILL) };
        }
        for &victim in &kids {
            wait_killed(victim).unwrap_or_else(|err| panic!("round {}: {}", round, err));
        }
        engine.proc_end(&caller, None);
        let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
        let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
        let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
        engine.sweep(&caller);
        engine.proc_end(&caller, None);
        if let Err(err) = engine.check() {
            panic!("round {}: {}", round, err);
        }
        drop(engine);
    }
}

/// A dead owner's context outlives the repair of the stripes its undo log
/// names. A waiter that took a stripe over from the dead holder repairs
/// it from that log. Had the owner's end freed the context first, a new
/// attacher's transaction would overwrite the log, and the dead holder's
/// half-done change would stay.
#[test]
fn a_dead_owners_context_outlives_the_repair_of_its_stripes() {
    use std::sync::atomic::Ordering::Relaxed;
    let env = common::env("reap-ctxlog");
    let engine = &env.engine;
    let holder = common::who(engine); // It dies holding a record stripe.
    let waiter = common::who(engine); // It takes that stripe over.
    let reaper = common::who(engine); // It ends the holder.
    let key = Key { hi: 1, lo: 2 };
    let (bucket, stripe) = engine.rec_place(7, &key);
    let head = engine.rbucket(bucket);
    assert_eq!(head.load(Relaxed), 0);
    {
        // The holder changes the bucket head and dies. A Txn has no Drop,
        // so its log stays active.
        let mut txn = engine.begin(stripe, &holder.caller);
        txn.touch_u32(head);
        head.store(0xdead, Relaxed);
    }
    engine.platform.kill(holder.caller.proc_);
    // The waiter's futex wait timed out and it took the lock over. It has
    // yet to read the stripe's log.
    assert!(engine.stripe(stripe).lock.steal(holder.caller.proc_, waiter.caller.identity));
    let life = &engine.ctx_s(holder.caller.ctx).life;
    let initial_life = life.load(Relaxed);
    let (freed_early, reused) = std::thread::scope(|scope| {
        let reaper_thread = scope.spawn(|| {
            engine.reap_owner(&reaper.caller, holder.caller.proc_, holder.caller.proc_gen, false)
        });
        let start = std::time::Instant::now();
        while life.load(Relaxed) == initial_life {
            assert!(
                start.elapsed().as_secs() < 10,
                "the reaper never reached the holder's context"
            );
            std::thread::yield_now();
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        let freed_early = life.load(Relaxed) == 0;
        // A new attacher commits a record put on another record stripe,
        // and it uses the holder's log if it got the holder's context.
        let attacher = common::who(engine);
        let other_key = (10..10_000u64)
            .map(|i| Key { hi: i, lo: i })
            .find(|k| engine.rec_place(8, k).1 != stripe)
            .expect("a key on another record stripe");
        assert_eq!(engine.rec_put(&attacher.caller, 8, &other_key, b"x", 0), 0);
        let reused = attacher.caller.ctx == holder.caller.ctx;
        // The waiter goes on with the repair.
        engine.recover(
            0,
            stripe,
            holder.caller.identity,
            waiter.caller.identity,
            waiter.caller.shard,
        );
        engine.unlock_stripe(stripe);
        reaper_thread.join().unwrap();
        (freed_early, reused)
    });
    assert!(!freed_early, "the holder's context was freed before its stripe's repair");
    assert!(!reused, "a new attacher got the holder's context before its stripe's repair");
    assert_eq!(head.load(Relaxed), 0, "the dead holder's change was never undone");
    assert_eq!(life.load(Relaxed), 0, "the holder's context was not freed after the repair");
    engine.check().unwrap();
}
