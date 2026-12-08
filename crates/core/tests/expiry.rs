// SPDX-License-Identifier: LGPL-3.0-or-later
//! S6.3: orphans whose expiry has passed go within a bounded time while
//! processes make calls, even though no call uses their files. Their open,
//! grant, blob, cookie and lock slots go with them.

mod common;
use common::{config, test_dir};
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Scratch};

const FILES: u64 = 200;
const DURABLE_MS: u32 = 300;

/// Slots in use per table.
fn used(engine: &Engine) -> Vec<usize> {
    (0..CACHED_TABLES)
        .map(|table| {
            let high_water = engine.hdr().tables[table]
                .high_water
                .load(Relaxed)
                .min(engine.layout.tables[table].count);
            (1..high_water)
                .filter(|&i| engine.slot_hdr(table, i).state.load(Relaxed) == SLOT_USED)
                .count()
        })
        .collect()
}

#[test]
fn expired_orphans_go_though_no_call_uses_their_files() {
    let dir = test_dir("expiry");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 16, 100), false).unwrap(), false);
    let mut fd = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fd.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // The child takes durable opens with handle leases and locks, which
        // become orphans at its end.
        let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
        let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
        let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
        let mut scratch = Scratch::new();
        for i in 0..FILES {
            let req = OpenArgs {
                file: FileId { fsid: 5, ino: i, ..FileId::default() },
                client: Key { hi: 1, lo: 0 },
                lease: Key { hi: 1, lo: i + 1 },
                cookie: 1000 + i,
                access: TNL_READ | TNL_WRITE,
                share: 7,
                flags: OPEN_DURABLE,
                want: 3,
                durable_ms: DURABLE_MS,
                ..OpenArgs::default()
            };
            let mut res = OpenRes::default();
            assert_eq!(engine.open(&caller, &mut scratch, &req, &[1u8; 40], &mut res), TNL_OK);
            let lock_req = LockReq {
                handle: res.handle,
                owner: res.handle,
                off: 0,
                len: 8,
                flags: 0,
                kind: LOCK_WINDOWS,
                alloc_size: 0,
            };
            assert_eq!(
                engine.lock(
                    &caller,
                    &mut scratch,
                    &lock_req,
                    false,
                    &mut 0,
                    &mut LockReq::default()
                ),
                TNL_OK
            );
        }
        unsafe { libc::write(fd[1], b"d".as_ptr() as *const libc::c_void, 1) };
        loop {
            unsafe { libc::pause() };
        }
    }
    let mut byte = 0u8;
    unsafe {
        libc::read(fd[0], &mut byte as *mut u8 as *mut libc::c_void, 1);
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    // The end of the dead owner makes the orphans and starts their clock.
    engine.sweep(&caller);
    let start = Instant::now();
    let before = used(&engine);
    for table in [TABLE_FILE, TABLE_OPEN, TABLE_GRANT, TABLE_LOCK, TABLE_BLOB, TABLE_COOKIE] {
        assert!(before[table] >= FILES as usize, "table {}: {} slots in use", table, before[table]);
    }
    // The calls touch only other state, and each gives the sweep its chance
    // to run (S1.6).
    let mut gone = None;
    let mut i = 0u64;
    while start.elapsed() < Duration::from_millis(DURABLE_MS as u64 + 3000) {
        engine.rec_put(&caller, 1, &Key { hi: 2, lo: i % 8 }, b"v", 0);
        engine.maybe_sweep(&caller);
        i += 1;
        let now = used(&engine);
        if [TABLE_FILE, TABLE_OPEN, TABLE_GRANT, TABLE_LOCK, TABLE_BLOB, TABLE_COOKIE]
            .iter()
            .all(|&table| now[table] == 0)
        {
            gone = Some(start.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let gone = gone
        .unwrap_or_else(|| panic!("orphans still hold slots: {:?} of {:?}", used(&engine), before));
    eprintln!(
        "{} orphans gone {} ms after their end ({} ms expiry)",
        FILES,
        gone.as_millis(),
        DURABLE_MS
    );
    assert!(gone < Duration::from_millis(DURABLE_MS as u64 + 1000));
    if let Err(message) = engine.check() {
        panic!("{}", message);
    }
}
