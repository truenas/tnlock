// SPDX-License-Identifier: LGPL-3.0-or-later
//! The scrub must find nothing in a region without damage, however busy.
//! Forked children open, close, lock, wait, break, set paths and put
//! records, and are killed at random moments, in the middle of calls. The
//! parent scrubs pass after pass meanwhile, as tnlockd does, and ends the
//! dead owners now and then. No pass may report anything.

mod common;
use common::{config, next_random, test_dir};
use std::time::{Duration, Instant};
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::names::Names;
use tnl_core::req::OpenArgs;
use tnl_core::scrub::{Phase, Scrubber};
use tnl_core::{Caller, Engine, Scratch};

/// Slices of this make paths that take one, two and three name slots.
static PATH: [u8; 600] = [b'p'; 600];

/// Calls until killed. Its files are shared with the other children, so
/// leases break, locks wait and opens meet share modes.
fn child(engine: &Engine, seed: u64) -> ! {
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut scratch = Scratch::new();
    let mut state = seed | 1;
    let mut handles = [0u64; 8];
    let mut events = [Event::default(); 16];
    loop {
        let random = next_random(&mut state);
        let index = (random % 8) as usize;
        if handles[index] == 0 {
            let modes =
                [(TNL_READ, 7u32), (TNL_READ | TNL_WRITE, 7), (TNL_WRITE, 3), (TNL_READ, 1)];
            let (access, share) = modes[((random >> 8) % 4) as usize];
            let mut req = OpenArgs {
                file: FileId {
                    fsid: 1,
                    ino: (random >> 16) % 6,
                    stream: (random >> 44) % 2,
                    ..FileId::default()
                },
                client: Key { hi: seed, lo: 0 },
                access,
                share,
                ..OpenArgs::default()
            };
            if random & (1 << 30) != 0 {
                req.lease = Key { hi: seed, lo: index as u64 + 1 };
                req.want = [1, 3, 5, 7][((random >> 31) % 4) as usize];
            }
            if random & (1 << 33) != 0 {
                req.flags = OPEN_DURABLE;
                req.cookie = next_random(&mut state) | 1;
                req.durable_ms = 50;
            }
            let names = Names {
                path: &PATH[..[0, 30, 300, 600][((random >> 34) % 4) as usize]],
                tag: &PATH[..((random >> 36) % 2 * 16) as usize],
            };
            let mut res = OpenRes::default();
            if engine.open_ext(&caller, &mut scratch, &req, b"0123456789", &[], &names, &mut res)
                == TNL_OK
            {
                handles[index] = res.handle;
            }
        } else if random & 3 == 0 {
            engine.close(&caller, &mut scratch, handles[index], &mut CloseRes::default());
            handles[index] = 0;
        } else if random & 3 == 1 {
            let lock_req = LockReq {
                handle: handles[index],
                owner: handles[index],
                off: (random >> 20) % 64,
                len: 8,
                flags: ((random >> 40) & 1) as u32
                    | if random & (1 << 42) != 0 { LK_WAIT } else { 0 },
                kind: if random & (1 << 41) != 0 { LOCK_POSIX } else { LOCK_WINDOWS },
                alloc_size: 0,
            };
            let mut token = 0;
            if engine.lock(
                &caller,
                &mut scratch,
                &lock_req,
                true,
                &mut token,
                &mut LockReq::default(),
            ) == TNL_OK
            {
                engine.unlock(&caller, &mut scratch, &lock_req);
            }
        } else if random & (1 << 43) != 0 {
            let path = &PATH[..[0, 30, 300, 600][((random >> 38) % 4) as usize]];
            engine.set_name(&caller, &mut scratch, handles[index], Some(path), None, 0, &mut 0);
        } else if random & (1 << 45) != 0 {
            let on = random & (1 << 46) != 0;
            engine.set_delete(&caller, &mut scratch, handles[index], on, false, &mut 0);
        } else {
            let key = Key { hi: seed, lo: random % 16 };
            let value = &PATH[..[8, 500][((random >> 47) % 2) as usize]];
            engine.rec_put(&caller, 1, &key, value, if random & 64 != 0 { REC_OWNED } else { 0 });
            if random & 128 != 0 {
                engine.rec_del(&caller, 1, &key);
            }
        }
        engine.pop_events(ctx, caller.identity, caller.shard, &mut events);
    }
}

/// Scrubs for about `time`, starting a new pass whenever one ends. It
/// gives how many passes ended.
fn scrub_for(
    engine: &Engine,
    caller: &Caller,
    driver: &mut Scrubber,
    found: &mut Vec<tnl_core::findings::Finding>,
    time: Duration,
) -> u64 {
    let end = Instant::now() + time;
    let mut passes = 0;
    while Instant::now() < end {
        let turn = driver.turn(engine, caller, Instant::now() + Duration::from_millis(1), found);
        if turn.ended {
            passes += 1;
        }
        let at = engine.scrub().cursor.load(std::sync::atomic::Ordering::Relaxed);
        if tnl_core::scrub::cursor_parts(at).is_none_or(|(phase, _)| phase == Phase::Idle) {
            engine.scrub_start(tnl_core::sys::wall_s());
        }
        if turn.busy {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    passes
}

#[test]
fn the_scrub_finds_nothing_while_owners_are_killed_mid_call() {
    let dir = test_dir("scrub-churn");
    let engine =
        Engine::new(create_region(&dir.path, &config(4096, 64, 100), false).unwrap(), false);
    let (proc, proc_gen) = engine.proc_attach(unsafe { libc::getpid() }).unwrap();
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).unwrap();
    let caller = Caller::new(proc, proc_gen, ctx, ctx_gen);
    let mut driver = Scrubber::new(engine.region.fixed);
    let mut found = Vec::new();
    let mut seed = 0x51ed_5eed_c0ff_ee11u64;
    let (mut kids, mut passes) = (Vec::new(), 0);
    for round in 0..120u64 {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            child(&engine, round + 1);
        }
        kids.push(pid);
        if kids.len() >= 4 {
            let victim = kids.swap_remove((next_random(&mut seed) % kids.len() as u64) as usize);
            let time = Duration::from_micros(2000 + next_random(&mut seed) % 20000);
            passes += scrub_for(&engine, &caller, &mut driver, &mut found, time);
            unsafe {
                libc::kill(victim, libc::SIGKILL);
                libc::waitpid(victim, std::ptr::null_mut(), 0);
            }
        }
        if round % 8 == 0 {
            engine.maintain(&caller);
        }
    }
    for kid in kids {
        unsafe {
            libc::kill(kid, libc::SIGKILL);
            libc::waitpid(kid, std::ptr::null_mut(), 0);
        }
    }
    engine.maintain(&caller);
    let busy_passes = passes;
    passes += scrub_for(&engine, &caller, &mut driver, &mut found, Duration::from_millis(500));
    eprintln!(
        "{} passes, {} while owners were killed, {} deferrals, longest hold {:?}",
        passes, busy_passes, driver.counts.deferrals, driver.counts.longest_hold
    );
    assert!(found.is_empty(), "{:#?}", found);
    assert!(busy_passes >= 20, "only {} passes ran among the kills", busy_passes);
    engine.check().unwrap();
}
