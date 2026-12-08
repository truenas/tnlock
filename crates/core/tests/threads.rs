// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests run contexts of one process in several threads. A waiter
//! must never take a stripe over from another thread of its own process,
//! because the kernel's lock table cannot tell it whether its own process
//! lives.

mod common;
use common::{config, next_random, test_dir};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Scratch};

#[test]
fn waiter_does_not_take_over_own_process() {
    let dir = test_dir("threads");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 16, 200), false).unwrap(), false);
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (first_ctx, first_ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let (second_ctx, second_ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let first_caller = Caller::new(proc, proc_gen, first_ctx, first_ctx_gen);
    let second_caller = Caller::new(proc, proc_gen, second_ctx, second_ctx_gen);
    let file = FileId { fsid: 8, ino: 1, ..FileId::default() };
    let (_, stripe) = engine.file_place(&file);
    let hold = Duration::from_millis(300);
    let (held_for, waited) = std::thread::scope(|thread_scope| {
        let (tx_ready, rx_ready) = std::sync::mpsc::channel();
        let (engine, first_caller) = (&engine, &first_caller);
        let holder = thread_scope.spawn(move || {
            let txn = engine.begin(stripe, first_caller);
            tx_ready.send(()).unwrap();
            let start = Instant::now();
            std::thread::sleep(hold);
            txn.done();
            start.elapsed()
        });
        rx_ready.recv().unwrap();
        let start = Instant::now();
        let req = OpenArgs {
            file,
            client: Key::default(),
            lease: Key::default(),
            cookie: 0,
            moves: 0,
            blob_len: 0,
            access: TNL_WRITE,
            share: 0,
            flags: 0,
            want: 0,
            durable_ms: 0,
            epoch: 0,
            break_ms: 0,
            pad: 0,
            alloc_size: 0,
        };
        let mut scratch = Scratch::new();
        let mut opened = OpenRes::default();
        assert_eq!(engine.open(&second_caller, &mut scratch, &req, &[], &mut opened), TNL_OK);
        let waited = start.elapsed();
        (holder.join().unwrap(), waited)
    });
    assert!(held_for >= hold);
    // The open had to wait for the other thread instead of taking its
    // stripe.
    assert!(waited >= hold - Duration::from_millis(20), "waited only {:?}", waited);
    engine.check().unwrap();
}

/// Runs one thread of the child, which makes exclusive opens, exclusive
/// Windows locks and durable opens, and now and then takes a fresh context.
fn worker(engine: &Engine, proc: u32, proc_gen: u32, seed: u64) {
    let (mut ctx, mut ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let mut scratch = Scratch::new();
    let mut state = seed | 1;
    let req = |ino: u64, access: u32, share: u32| OpenArgs {
        file: FileId { fsid: 8, ino, ..FileId::default() },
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
    };
    let mut count = 0u64;
    loop {
        let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
        let mut opened = OpenRes::default();
        let mut closed = CloseRes::default();
        match next_random(&mut state) % 4 {
            0 => {
                if engine.open(&caller, &mut scratch, &req(1, TNL_WRITE, 0), &[], &mut opened)
                    == TNL_OK
                {
                    engine.close(&caller, &mut scratch, opened.handle, &mut closed);
                }
            }
            1 => {
                if engine.open(
                    &caller,
                    &mut scratch,
                    &req(2, TNL_READ | TNL_WRITE, 7),
                    &[],
                    &mut opened,
                ) == TNL_OK
                {
                    let lock_req = LockReq {
                        handle: opened.handle,
                        owner: opened.handle,
                        off: 0,
                        len: 100,
                        flags: LK_EXCL,
                        kind: LOCK_WINDOWS,
                        alloc_size: 0,
                    };
                    let mut token = 0;
                    if engine.lock(
                        &caller,
                        &mut scratch,
                        &lock_req,
                        false,
                        &mut token,
                        &mut LockReq::default(),
                    ) == TNL_OK
                    {
                        engine.unlock(&caller, &mut scratch, &lock_req);
                    }
                    engine.close(&caller, &mut scratch, opened.handle, &mut closed);
                }
            }
            2 => {
                let mut durable_req = req(3, TNL_READ, 7);
                durable_req.client = Key { hi: seed, lo: 0 };
                durable_req.lease = Key { hi: seed, lo: 1 };
                durable_req.want = 3;
                durable_req.flags = OPEN_DURABLE;
                count += 1;
                durable_req.cookie = (unsafe { libc::getpid() } as u64) << 24 | count;
                if engine.open(&caller, &mut scratch, &durable_req, b"blob", &mut opened) == TNL_OK
                {
                    engine.close(&caller, &mut scratch, opened.handle, &mut closed);
                }
            }
            _ => {
                engine.ctx_detach(&caller, ctx, ctx_gen);
                let (new_ctx, new_ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
                ctx = new_ctx;
                ctx_gen = new_ctx_gen;
            }
        }
    }
}

#[test]
fn many_contexts_killed_then_reaped_by_many_threads() {
    let dir = test_dir("mctx");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 64, 200), false).unwrap(), false);
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for round in 0..12u64 {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
            std::thread::scope(|thread_scope| {
                for thread_index in 0..8u64 {
                    let engine = &engine;
                    thread_scope.spawn(move || {
                        worker(engine, proc, proc_gen, round * 16 + thread_index + 1)
                    });
                }
            });
            unsafe { libc::_exit(0) };
        }
        std::thread::sleep(Duration::from_millis(40 + next_random(&mut seed) % 80));
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
    }
    // Several threads of one process end the dead owners at once.
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    std::thread::scope(|thread_scope| {
        for _ in 0..4 {
            let engine = &engine;
            thread_scope.spawn(move || {
                let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
                let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
                engine.sweep(&caller);
                engine.ctx_detach(&caller, ctx, ctx_gen);
            });
        }
    });
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    engine.sweep(&caller);
    engine.check().unwrap();
    let mut scratch = Scratch::new();
    for ino in 1..4u64 {
        let req = OpenArgs {
            file: FileId { fsid: 8, ino, ..FileId::default() },
            client: Key::default(),
            lease: Key::default(),
            cookie: 0,
            moves: 0,
            blob_len: 0,
            access: TNL_READ | TNL_WRITE | ACC_DELETE,
            share: 0,
            flags: 0,
            want: 0,
            durable_ms: 0,
            epoch: 0,
            break_ms: 0,
            pad: 0,
            alloc_size: 0,
        };
        let mut opened = OpenRes::default();
        assert_eq!(
            engine.open(&caller, &mut scratch, &req, &[], &mut opened),
            TNL_OK,
            "file {}",
            ino
        );
        let mut closed = CloseRes::default();
        assert_eq!(engine.close(&caller, &mut scratch, opened.handle, &mut closed), TNL_OK);
        let mut info = FileInfo::default();
        assert_eq!(
            engine.file_info(
                &caller,
                &mut scratch,
                &FileId { fsid: 8, ino, ..FileId::default() },
                &mut info
            ),
            TNL_NOT_FOUND,
            "file {} keeps state",
            ino
        );
    }
    engine.check().unwrap();
}
