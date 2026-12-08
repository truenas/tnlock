// SPDX-License-Identifier: LGPL-3.0-or-later
//! Several owners in one process run a random mix of operations, and the
//! invariant check runs after every few of them.

mod common;
use common::*;
use tnl_core::abi::*;

#[test]
fn random_ops_keep_invariants() {
    let region = env("mix");
    let engine = &region.engine;
    let mut callers: Vec<Who> = (0..4).map(|_| who(engine)).collect();
    let mut handles = [[0u64; 8]; 4];
    let mut state = 0x1234_5678_9abc_def1u64;
    for count in 0..200_000u64 {
        let random = next_random(&mut state);
        let caller_index = (random >> 50) as usize % 4;
        let caller = &mut callers[caller_index];
        let handle_index = (random % 8) as usize;
        if handles[caller_index][handle_index] == 0 {
            let modes = [
                (TNL_READ, 7u32),
                (TNL_READ | TNL_WRITE, 7),
                (TNL_WRITE, 0),
                (TNL_READ, TNL_READ),
                (0, 0),
                (TNL_READ | ACC_DELETE, 7),
            ];
            let (access, share) = modes[((random >> 8) % 6) as usize];
            let mut req = oreq((random >> 16) % 4, access, share);
            req.client = Key { hi: caller_index as u64 + 1, lo: 0 };
            if random & (1 << 30) != 0 {
                req.lease = Key { hi: caller_index as u64 + 1, lo: handle_index as u64 + 1 };
                req.want = [1, 3, 5, 7][((random >> 31) % 4) as usize];
            }
            if random & (1 << 33) != 0 {
                req.flags = OPEN_DURABLE;
                req.cookie = next_random(&mut state) | 1;
                if random & (1 << 41) != 0 && random & (1 << 42) != 0 {
                    req.flags |= OPEN_PERSIST;
                    req.durable_ms = 50;
                }
            }
            if random & (1 << 34) != 0 {
                req.flags |= [OPEN_BREAK_READ, OPEN_BREAK_HANDLE, OPEN_RECALL, OPEN_DIR]
                    [((random >> 35) % 4) as usize];
            }
            req.break_ms = [0, 5, 30][((random >> 43) % 3) as usize];
            let mut res = OpenRes::default();
            if engine.open(&caller.caller, &mut caller.scratch, &req, b"0123456789", &mut res)
                == TNL_OK
            {
                handles[caller_index][handle_index] = res.handle;
            }
        } else if random & 7 == 0 {
            let mut closed = CloseRes::default();
            assert_eq!(
                engine.close(
                    &caller.caller,
                    &mut caller.scratch,
                    handles[caller_index][handle_index],
                    &mut closed
                ),
                TNL_OK
            );
            handles[caller_index][handle_index] = 0;
        } else if random & 7 == 1 {
            let mut token = 0;
            match (random >> 20) % 4 {
                0 => {
                    engine.set_delete(
                        &caller.caller,
                        &mut caller.scratch,
                        handles[caller_index][handle_index],
                        random & (1 << 24) != 0,
                        true,
                        &mut token,
                    );
                }
                1 => {
                    let file_id = FileId { fsid: 9, ino: (random >> 26) % 4, ..FileId::default() };
                    let key = Key { hi: (random >> 28) % 4 + 1, lo: 0 };
                    let lease = Key { hi: key.hi, lo: (random >> 30) % 8 + 1 };
                    engine.grant_release(
                        &caller.caller,
                        &mut caller.scratch,
                        &file_id,
                        &key,
                        &lease,
                        [0, 1, 3, 5][((random >> 33) % 4) as usize],
                    );
                }
                _ => {
                    engine.brk(
                        &caller.caller,
                        &mut caller.scratch,
                        handles[caller_index][handle_index],
                        ((random >> 24) % 7 + 1) as u32,
                        true,
                        &mut token,
                    );
                }
            }
        } else if random & 7 == 2 {
            // The owner acks whatever breaks it got.
            let mut out = vec![Event::default(); 16];
            let count = engine.pop_events(
                caller.caller.ctx,
                caller.caller.identity,
                caller.caller.shard,
                &mut out,
            );
            for event in &out[..count] {
                if event.type_ == EV_BREAK && event.flags & EVF_ACK != 0 {
                    engine.break_ack(
                        &caller.caller,
                        &mut caller.scratch,
                        &event.file,
                        event.kind,
                        &event.client,
                        &event.lease,
                        event.to,
                    );
                }
            }
        } else if random & 7 == 3 {
            let len = if random & (1 << 44) != 0 && random & (1 << 40) == 0 { 0 } else { 8 };
            let lock_req = LockReq {
                handle: handles[caller_index][handle_index],
                owner: handles[caller_index][handle_index],
                off: (random >> 20) % 64,
                len,
                flags: ((random >> 40) & 1) as u32,
                kind: if random & (1 << 41) != 0 { LOCK_POSIX } else { LOCK_WINDOWS },
                alloc_size: 0,
            };
            let mut token = 0;
            if engine.lock(
                &caller.caller,
                &mut caller.scratch,
                &lock_req,
                random & (1 << 47) != 0,
                &mut token,
                &mut LockReq::default(),
            ) == TNL_OK
                && random & (1 << 45) != 0
            {
                engine.unlock(&caller.caller, &mut caller.scratch, &lock_req);
            }
            let file_id = FileId { fsid: 9, ino: (random >> 16) % 4, ..FileId::default() };
            engine.lock_test_file(
                &caller.caller,
                &mut caller.scratch,
                &file_id,
                &lock_req,
                &mut LockReq::default(),
            );
        } else if random & 7 == 4
            && random & (1 << 46) != 0
            && random & (1 << 47) != 0
            && random & (1 << 48) != 0
        {
            // An owner ends, and some of its durable opens become orphans
            // (S6.2).
            let (proc, proc_gen) = (caller.caller.proc_, caller.caller.proc_gen);
            let other = callers[(caller_index + 1) % 4].caller;
            engine.reap_owner(&other, proc, proc_gen, true);
            callers[caller_index] = who(engine);
            handles[caller_index] = [0; 8];
        }
        if count % 97 == 0 {
            if let Err(message) = engine.check() {
                panic!("after {} ops (op kind {}): {}", count, random & 7, message);
            }
        }
    }
    engine.check().unwrap();
}
