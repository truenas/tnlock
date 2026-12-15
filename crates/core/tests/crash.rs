// SPDX-License-Identifier: LGPL-3.0-or-later
//! Most of these tests send SIGKILL at random moments. Forked children
//! hammer a few files with opens, closes, leases, locks and records, or
//! churn the allocator. The parent kills them one after another, then ends
//! the dead owners and checks every invariant, including that no slot of
//! any table leaked.

mod common;
use common::{config, next_random, test_dir};
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::names::Names;
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Scratch};

/// Slices of this make paths that take one, two and three name slots.
static PATH: [u8; 600] = [b'p'; 600];

fn child(engine: &Engine, seed: u64, scratch: &mut Scratch, ops: u64) -> ! {
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut state = seed | 1;
    let mut handles = [0u64; 8];
    for _ in 0..ops {
        let random = next_random(&mut state);
        let index = (random % 8) as usize;
        if handles[index] == 0 {
            let modes =
                [(TNL_READ, 7u32), (TNL_READ | TNL_WRITE, 7), (TNL_WRITE, 0), (TNL_READ, TNL_READ)];
            let (access, share) = modes[((random >> 8) % 4) as usize];
            let mut req = OpenArgs {
                file: FileId { fsid: 1, ino: (random >> 16) % 4, ..FileId::default() },
                client: Key { hi: seed, lo: 0 },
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
            if random & (1 << 30) != 0 {
                req.lease = Key { hi: seed, lo: index as u64 + 1 };
                req.want = [1, 3, 5, 7][((random >> 31) % 4) as usize];
            }
            if random & (1 << 33) != 0 {
                req.flags = OPEN_DURABLE;
                req.cookie = next_random(&mut state) | 1;
            }
            let mut res = OpenRes::default();
            let names = Names {
                path: &PATH[..[0, 30, 300, 600][((random >> 34) % 4) as usize]],
                tag: &PATH[..((random >> 36) % 2 * 16) as usize],
            };
            if engine.open_ext(&caller, scratch, &req, b"0123456789", &[], &names, &mut res)
                == TNL_OK
            {
                handles[index] = res.handle;
            }
        } else if random & 3 == 2 && random & (1 << 37) != 0 {
            let path_len = [0, 30, 300, 600][((random >> 38) % 4) as usize];
            let path = &PATH[..path_len];
            if random & (1 << 40) != 0 {
                engine.set_name(&caller, scratch, handles[index], Some(path), None, 0, &mut 0);
            } else {
                let tag = Some(&PATH[..path_len % 64]);
                engine.set_name(&caller, scratch, handles[index], None, tag, 0, &mut 0);
            }
        } else if random & 3 == 0 {
            let mut closed = CloseRes::default();
            engine.close(&caller, scratch, handles[index], &mut closed);
            handles[index] = 0;
        } else if random & 3 == 1 {
            let lock_req = LockReq {
                handle: handles[index],
                owner: handles[index],
                off: (random >> 20) % 64,
                len: 8,
                flags: ((random >> 40) & 1) as u32,
                kind: if random & (1 << 41) != 0 { LOCK_POSIX } else { LOCK_WINDOWS },
                alloc_size: 0,
            };
            let mut token = 0;
            if engine.lock(&caller, scratch, &lock_req, false, &mut token, &mut LockReq::default())
                == TNL_OK
            {
                engine.unlock(&caller, scratch, &lock_req);
            }
        } else {
            let key = Key { hi: seed, lo: random % 16 };
            engine.rec_put(
                &caller,
                1,
                &key,
                b"value",
                if random & 64 != 0 { REC_OWNED } else { 0 },
            );
            if random & 128 != 0 {
                engine.rec_del(&caller, 1, &key);
            }
        }
    }
    engine.proc_end(&caller, None);
    unsafe { libc::_exit(0) }
}

/// Churns the allocator with batches of records, opens and locks that are
/// larger than a context's cache, so that the cache refills from and
/// spills to the shared lists all the time. The opens take leases, blobs
/// and durable cookies.
fn churn_child(engine: &Engine, seed: u64, scratch: &mut Scratch) -> ! {
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut state = seed | 1;
    let val = [7u8; 1000];
    let mut handles = Vec::with_capacity(64);
    loop {
        let count = 20 + next_random(&mut state) % 24;
        for i in 0..count {
            let len = if next_random(&mut state) & 1 == 0 { 8 } else { val.len() };
            engine.rec_put(&caller, 2, &Key { hi: seed, lo: i }, &val[..len], 0);
        }
        for i in 0..count {
            // Some files are shared by every child, so leases break and
            // make events.
            let req = OpenArgs {
                file: FileId {
                    fsid: 2,
                    ino: if i & 2 == 0 { (seed % 16) * 64 + i } else { 1000 + i % 8 },
                    ..FileId::default()
                },
                client: Key { hi: seed, lo: 1 },
                lease: Key { hi: seed, lo: i + 1 },
                cookie: next_random(&mut state) | 1,
                access: TNL_READ | TNL_WRITE,
                share: 7,
                flags: if i & 1 == 0 { OPEN_DURABLE } else { 0 },
                want: if i & 4 == 0 { 1 } else { 5 },
                durable_ms: 1,
                ..OpenArgs::default()
            };
            let mut res = OpenRes::default();
            let names = Names {
                path: &PATH[..(i as usize % 3) * 250],
                tag: &PATH[..(i as usize % 2) * 40],
            };
            if engine.open_ext(&caller, scratch, &req, &val[..24], &[], &names, &mut res) == TNL_OK
            {
                handles.push(res.handle);
            }
        }
        for &handle in &handles {
            let lock_req = LockReq {
                handle,
                owner: handle,
                off: 0,
                len: 8,
                flags: 0,
                kind: LOCK_WINDOWS,
                alloc_size: 0,
            };
            engine.lock(&caller, scratch, &lock_req, false, &mut 0, &mut LockReq::default());
        }
        for handle in handles.drain(..) {
            engine.close(&caller, scratch, handle, &mut CloseRes::default());
        }
        for i in 0..count {
            engine.rec_del(&caller, 2, &Key { hi: seed, lo: i });
        }
    }
}

#[test]
fn concurrent_owners_keep_invariants() {
    let dir = test_dir("conc");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 64, 100), false).unwrap(), false);
    let mut scratch = Scratch::new();
    scratch.gone_cookies.reserve(4096);
    let mut kids = Vec::new();
    for kid in 0..6u64 {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            child(&engine, kid + 1, &mut scratch, 300_000);
        }
        kids.push(pid);
    }
    for kid in kids {
        let mut status = 0;
        unsafe { libc::waitpid(kid, &mut status, 0) };
        assert_eq!(status, 0);
    }
    if let Err(message) = engine.check() {
        panic!("{}", message);
    }
}

#[test]
fn kill_at_random_moments() {
    let dir = test_dir("crash");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 64, 100), false).unwrap(), false);
    let mut scratch = Scratch::new();
    scratch.gone_cookies.reserve(4096);
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut kids = Vec::new();
    for round in 0..150u64 {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            child(&engine, round + 1, &mut scratch, u64::MAX);
        }
        kids.push(pid);
        if kids.len() >= 4 {
            let i = (next_random(&mut seed) % kids.len() as u64) as usize;
            let victim = kids.swap_remove(i);
            std::thread::sleep(std::time::Duration::from_micros(
                2000 + next_random(&mut seed) % 20000,
            ));
            unsafe {
                libc::kill(victim, libc::SIGKILL);
                libc::waitpid(victim, std::ptr::null_mut(), 0);
            }
        }
    }
    for kid in kids {
        unsafe {
            libc::kill(kid, libc::SIGKILL);
            libc::waitpid(kid, std::ptr::null_mut(), 0);
        }
    }
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    engine.sweep(&caller);
    let files = engine.check().unwrap();
    // Only orphans of durable opens may be left, with their locks (S6.2).
    for ino in 0..4u64 {
        let mut info = FileInfo::default();
        if engine.file_info(
            &caller,
            &mut scratch,
            &FileId { fsid: 1, ino, ..FileId::default() },
            &mut info,
        ) == TNL_OK
        {
            assert_eq!(info.opens, info.orphans, "file {} has live opens of dead owners", ino);
        }
    }
    // After the sweep, an exclusive open wins on every file.
    for ino in 0..4u64 {
        let req = OpenArgs {
            file: FileId { fsid: 1, ino, ..FileId::default() },
            client: Key::default(),
            lease: Key::default(),
            cookie: 0,
            moves: 0,
            blob_len: 0,
            access: TNL_READ | TNL_WRITE,
            share: 0,
            flags: 0,
            want: 0,
            durable_ms: 0,
            epoch: 0,
            break_ms: 0,
            pad: 0,
            alloc_size: 0,
        };
        let mut res = OpenRes::default();
        assert_eq!(engine.open(&caller, &mut scratch, &req, &[], &mut res), TNL_OK, "file {}", ino);
        // The exclusive open purged the orphans and their locks (S6.3).
        let mut info = FileInfo::default();
        assert_eq!(
            engine.file_info(
                &caller,
                &mut scratch,
                &FileId { fsid: 1, ino, ..FileId::default() },
                &mut info
            ),
            TNL_OK
        );
        assert_eq!((info.opens, info.orphans, info.locks), (1, 0, 0), "file {}", ino);
    }
    engine.check().unwrap();
    eprintln!("{} files left after the kills", files);
}

/// Kills land anywhere in a refill, spill or drain of a cache, a free list
/// step or a move of the high-water mark. The ends of the dead owners must
/// leave no slot of any table leaked, which check_slots checks.
#[test]
fn allocator_killed_at_random_moments() {
    let dir = test_dir("alloc");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 64, 100), false).unwrap(), false);
    let mut scratch = Scratch::new();
    scratch.gone_cookies.reserve(4096);
    let mut seed = 0x2545f4914f6cdd1du64;
    let mut kids = Vec::new();
    for round in 0..800u64 {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            churn_child(&engine, round + 1, &mut scratch);
        }
        kids.push(pid);
        if kids.len() >= 3 {
            let i = (next_random(&mut seed) % kids.len() as u64) as usize;
            let victim = kids.swap_remove(i);
            std::thread::sleep(std::time::Duration::from_micros(
                100 + next_random(&mut seed) % 3000,
            ));
            unsafe {
                libc::kill(victim, libc::SIGKILL);
                libc::waitpid(victim, std::ptr::null_mut(), 0);
            }
        }
    }
    for kid in kids {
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
        panic!("{}", message);
    }
}
