// SPDX-License-Identifier: LGPL-3.0-or-later
//! The region's resident memory must level off under churn. Its RAM is
//! every slot ever touched, because tmpfs keeps the pages. So it must stop
//! at a size that the peak use sets, however many processes come and go.
//! Thousands of process lifetimes, a few at a time, open shared files with
//! leases, locks, blobs and durable cookies, read their events and close
//! half of their opens. Most of them are killed. Their slots flow between
//! contexts through a file's last closer, an event's reader, the parent
//! that reaps the dead and the purger of expired orphans.

mod common;
use common::{config, next_random, test_dir};
use std::os::unix::fs::MetadataExt;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Scratch};

/// Runs one process lifetime and says so on `done` after its calls. With
/// `stay`, it waits to be killed instead of ending.
fn life(engine: &Engine, seed: u64, scratch: &mut Scratch, stay: bool, done: i32) -> ! {
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut state = seed | 1;
    let mut handles = Vec::with_capacity(16);
    for i in 0..12u64 {
        let random = next_random(&mut state);
        let req = OpenArgs {
            file: FileId { fsid: 4, ino: random % 48, ..FileId::default() },
            client: Key { hi: seed, lo: 0 },
            lease: Key { hi: seed, lo: i + 1 },
            cookie: next_random(&mut state) | 1,
            access: TNL_READ | TNL_WRITE,
            share: 7,
            flags: if random & 0x100 != 0 { OPEN_DURABLE } else { 0 },
            want: if random & 0x200 != 0 { 5 } else { 1 },
            durable_ms: 20,
            ..OpenArgs::default()
        };
        let mut res = OpenRes::default();
        if engine.open(&caller, scratch, &req, &[3u8; 40], &mut res) == TNL_OK {
            let lock_req = LockReq {
                handle: res.handle,
                owner: res.handle,
                off: i * 8,
                len: 8,
                flags: 0,
                kind: LOCK_WINDOWS,
                alloc_size: 0,
            };
            engine.lock(&caller, scratch, &lock_req, false, &mut 0, &mut LockReq::default());
            handles.push(res.handle);
        }
    }
    for i in 0..4u64 {
        engine.rec_put(&caller, 3, &Key { hi: seed, lo: i }, b"value", REC_OWNED);
    }
    let mut events = [Event::default(); 16];
    engine.pop_events(ctx, caller.identity, caller.shard, &mut events);
    for open_handle in handles.iter().step_by(2) {
        engine.close(&caller, scratch, *open_handle, &mut CloseRes::default());
    }
    unsafe { libc::write(done, b"d".as_ptr() as *const libc::c_void, 1) };
    if stay {
        loop {
            unsafe { libc::pause() };
        }
    }
    engine.proc_end(&caller, None);
    unsafe { libc::_exit(0) }
}

#[test]
fn resident_memory_levels_off_under_churn() {
    let dir = test_dir("churn");
    let engine =
        Engine::new(create_region(&dir.path, &config(65536, 16, 50), false).unwrap(), false);
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut scratch = Scratch::new();
    scratch.gone_cookies.reserve(4096);
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut kids = std::collections::VecDeque::new();
    let (lives, live, samples) = (3000u64, 4, 20u64);
    let mut curve = Vec::new();
    for number in 0..lives {
        let stay = !next_random(&mut seed).is_multiple_of(3);
        let mut fd = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fd.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe { libc::close(fd[0]) };
            life(&engine, number + 1, &mut scratch, stay, fd[1]);
        }
        unsafe { libc::close(fd[1]) };
        kids.push_back((pid, fd[0]));
        if kids.len() > live {
            let (kid, read_end) = kids.pop_front().unwrap();
            // The oldest child is killed once it has made its calls, if it
            // has not ended by itself.
            let mut byte = 0u8;
            unsafe {
                libc::read(read_end, &mut byte as *mut u8 as *mut libc::c_void, 1);
                libc::close(read_end);
                libc::kill(kid, libc::SIGKILL);
                libc::waitpid(kid, std::ptr::null_mut(), 0);
            }
            // The parent ends the dead, so what they held comes free here.
            engine.sweep(&caller);
        }
        if (number + 1) % (lives / samples) == 0 {
            curve.push(std::fs::metadata(&dir.path).unwrap().blocks() * 512 / 1024);
        }
    }
    for (kid, read_end) in kids {
        unsafe {
            libc::close(read_end);
            libc::kill(kid, libc::SIGKILL);
            libc::waitpid(kid, std::ptr::null_mut(), 0);
        }
    }
    engine.sweep(&caller);
    if let Err(message) = engine.check() {
        panic!("{}", message);
    }
    eprintln!("resident KiB every {} lives: {:?}", lives / samples, curve);
    // The peak use is reached in the first half, so after it memory grows
    // by no more than a page or two per table, 16 pages in all.
    let page_kib = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 / 1024;
    let (mid, end) = (curve[curve.len() / 2], curve[curve.len() - 1]);
    assert!(end <= mid + 16 * page_kib, "resident memory still grows: {:?}", curve);
}
