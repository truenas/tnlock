// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests run the engine over a region in the heap, with a platform
//! that makes no system call, so that Miri can check them in the two lanes
//! of CONTRIBUTING.md. `MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly
//! miri test --offline -p tnl_core --test heap` leaves out the tests that
//! Miri ignores and the parts that need TNL_MIRI_THREADS, which include
//! every part that combines. With TNL_MIRI_THREADS=1 and
//! `-- --include-ignored`, Miri runs them all.

mod common;
use std::time::Duration;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::mbox::{get, put, CLOSE_FILE_WORD, FIRST_RESULT, OPCODE_CLOSE, OPCODE_OPEN};
use tnl_core::names::Names;
use tnl_core::opens::handle_parts;
use tnl_core::req::OpenArgs;
use tnl_core::{Caller, Engine, Platform, Scratch};

/// Every owner lives and no doorbell rings, so the platform makes no system
/// call.
struct Quiet(std::time::Instant);

impl Platform for Quiet {
    fn now_ms(&self) -> u64 {
        self.0.elapsed().as_millis() as u64 + 1
    }
    fn coarse_ms(&self) -> u64 {
        self.now_ms()
    }
    fn proc_alive(&self, _engine: &Engine<Self>, _slot: u32) -> bool {
        true
    }
    fn proc_register(&self, _engine: &Engine<Self>, _slot: u32) -> bool {
        true
    }
    fn proc_unregister(&self, _engine: &Engine<Self>, _slot: u32) {}
    fn ring(&self, _engine: &Engine<Self>, _ctx: u32, _ctx_gen: u32) -> bool {
        true
    }
}

type SimEngine = Engine<Quiet>;

/// An engine over a heap region. Miri runs a thousand times slower, so no
/// run reaches its break timeout.
fn heap_engine(max_files: u32, max_procs: u32) -> SimEngine {
    let cfg = common::config(max_files, max_procs, 3_600_000);
    Engine::with_platform(heap_region(&cfg), true, Quiet(std::time::Instant::now()))
}

fn attach(engine: &SimEngine, pid: i32) -> Caller {
    let (proc, proc_gen) = engine.proc_attach(pid).expect("proc");
    let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    Caller::new(proc, proc_gen, ctx, ctx_gen)
}

fn combined_open(
    engine: &SimEngine,
    caller: &Caller,
    scratch: &mut Scratch,
    req: &OpenArgs,
) -> (i32, u64) {
    let (status, handle, _) = combined_open_by(engine, caller, scratch, req);
    (status, handle)
}

/// Does what combined_open does, and also says whether a combiner ran the open.
fn combined_open_by(
    engine: &SimEngine,
    caller: &Caller,
    scratch: &mut Scratch,
    req: &OpenArgs,
) -> (i32, u64, bool) {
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
    let combined = mailbox_res.is_some();
    if let Some(found) = mailbox_res {
        res = found;
    }
    (status, res.handle, combined)
}

fn combined_close(engine: &SimEngine, caller: &Caller, scratch: &mut Scratch, handle: u64) -> i32 {
    let open_index = engine.my_open(caller, handle);
    let stripe = engine.open_stripe(open_index).unwrap().1;
    let mut res = CloseRes::default();
    engine.combine(
        caller,
        scratch,
        stripe,
        OPCODE_CLOSE,
        &mut |caller, scratch| engine.close(caller, scratch, handle, &mut res),
        &|message: &mut Payload| message.words[tnl_core::mbox::HANDLE_WORD] = handle,
        &mut |_: i32, _: &Payload| {},
    )
}

#[test]
fn a_heap_region_runs_the_engine() {
    let engine = heap_engine(64, 4);
    let (caller_a, caller_b) = (attach(&engine, 1), attach(&engine, 2));
    let (mut scratch_a, mut scratch_b) = (Scratch::new(), Scratch::new());
    let key = Key { hi: 1, lo: 0 };

    // caller_a takes a named, durable lease open, caller_b's write breaks it,
    // and caller_a acks.
    let req_a = OpenArgs {
        file: FileId { fsid: 1, ino: 1, ..FileId::default() },
        client: key,
        lease: Key { hi: 1, lo: 1 },
        access: TNL_READ | TNL_WRITE,
        share: 7,
        flags: OPEN_DURABLE,
        cookie: 5,
        want: 7,
        ..OpenArgs::default()
    };
    let names = Names { path: b"/share/a.txt", tag: b"t" };
    let mut res = OpenRes::default();
    assert_eq!(
        engine.open_ext(&caller_a, &mut scratch_a, &req_a, b"blob", b"owner", &names, &mut res),
        TNL_OK
    );
    let req_b = OpenArgs {
        file: FileId { fsid: 1, ino: 1, ..FileId::default() },
        access: TNL_READ | TNL_WRITE,
        share: 7,
        ..OpenArgs::default()
    };
    let mut res_b = OpenRes::default();
    assert_eq!(engine.open(&caller_b, &mut scratch_b, &req_b, &[], &mut res_b), TNL_BREAK_PENDING);
    // caller_a reads the break as tnl_events does, so that Miri covers
    // pop_events too.
    let mut events = [Event::default(); 4];
    assert_eq!(
        engine.pop_events(caller_a.ctx, caller_a.identity, caller_a.shard, &mut events),
        1,
        "the break was not queued"
    );
    assert_eq!(events[0].type_, EV_BREAK);
    assert_eq!(
        engine.break_ack(&caller_a, &mut scratch_a, &req_a.file, KIND_SMB2, &key, &req_a.lease, 3),
        TNL_OK
    );
    assert_eq!(engine.open(&caller_b, &mut scratch_b, &req_b, &[], &mut res_b), TNL_OK);
    // The checker reads a grant too.
    engine.check().unwrap();

    // Locks and the I/O check run on a file with no grant, because a lock
    // breaks one.
    let plain_req = OpenArgs {
        file: FileId { fsid: 1, ino: 3, ..FileId::default() },
        access: TNL_READ | TNL_WRITE,
        share: 7,
        ..OpenArgs::default()
    };
    let (mut plain_res_a, mut plain_res_b) = (OpenRes::default(), OpenRes::default());
    assert_eq!(engine.open(&caller_a, &mut scratch_a, &plain_req, &[], &mut plain_res_a), TNL_OK);
    assert_eq!(engine.open(&caller_b, &mut scratch_b, &plain_req, &[], &mut plain_res_b), TNL_OK);
    let lock_req = LockReq {
        handle: plain_res_b.handle,
        owner: 9,
        off: 0,
        len: 10,
        flags: LK_EXCL,
        kind: LOCK_WINDOWS,
        alloc_size: 0,
    };
    assert_eq!(
        engine.lock(&caller_b, &mut scratch_b, &lock_req, false, &mut 0, &mut LockReq::default()),
        TNL_OK
    );
    assert_eq!(
        engine.io_check(&caller_a, &mut scratch_a, plain_res_a.handle, 1, 0, 4, false),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(engine.unlock(&caller_b, &mut scratch_b, &lock_req), TNL_OK);
    assert_eq!(
        engine.io_check(&caller_a, &mut scratch_a, plain_res_a.handle, 1, 0, 4, false),
        TNL_OK
    );

    let record_key = Key { hi: 7, lo: 7 };
    assert_eq!(engine.rec_put(&caller_a, 1, &record_key, b"value", REC_OWNED), TNL_OK);
    let (mut buf, mut len) = ([0u8; 16], 0u32);
    assert_eq!(engine.rec_get(&caller_b, 1, &record_key, &mut buf, &mut len), TNL_OK);
    assert_eq!(&buf[..len as usize], b"value");

    // Two threads go through combining on one file. Under Miri this part
    // runs only with TNL_MIRI_THREADS set, in the lane of CONTRIBUTING.md
    // that runs every test.
    std::thread::scope(|scope| {
        if cfg!(miri) && std::env::var_os("TNL_MIRI_THREADS").is_none() {
            return;
        }
        for caller in [caller_a, caller_b] {
            let engine = &engine;
            scope.spawn(move || {
                let mut scratch = Scratch::new();
                let req = OpenArgs {
                    file: FileId { fsid: 1, ino: 2, ..FileId::default() },
                    access: TNL_READ,
                    share: 7,
                    ..OpenArgs::default()
                };
                for _ in 0..8 {
                    let (status, open_handle) = combined_open(engine, &caller, &mut scratch, &req);
                    assert_eq!(status, TNL_OK);
                    assert_eq!(combined_close(engine, &caller, &mut scratch, open_handle), TNL_OK);
                }
            });
        }
    });

    // When caller_a's owner ends, its durable open becomes an orphan, and
    // caller_b reconnects it, gets its blob and owner data back, and gives
    // it new owner data.
    engine.reap_owner(&caller_b, caller_a.proc_, caller_a.proc_gen, true);
    let (mut blob, mut owner_data) = ([0u8; 8], [0u8; 8]);
    let mut reconnected = ReconnectRes { blob_len: 8, owner_len: 8, ..ReconnectRes::default() };
    assert_eq!(
        engine.reconnect(
            &caller_b,
            &mut scratch_b,
            KIND_SMB2,
            &key,
            5,
            Some(b"owner 2"),
            &mut reconnected,
            Some(&mut blob[..]),
            Some(&mut owner_data[..])
        ),
        TNL_OK
    );
    assert_eq!(&blob[..reconnected.blob_len as usize], b"blob");
    assert_eq!(&owner_data[..reconnected.owner_len as usize], b"owner");
    let open_slot = engine.open_s(handle_parts(reconnected.handle).0);
    let blob_slot = engine.open_blob(caller_b.ctx, open_slot).expect("the open has no blob slot");
    assert_eq!(blob_slot.owner_len.load(std::sync::atomic::Ordering::Relaxed), 7);
    assert_eq!(&blob_slot.owner_data.bytes()[..7], b"owner 2");
    let mut closed = CloseRes::default();
    assert_eq!(engine.close(&caller_b, &mut scratch_b, reconnected.handle, &mut closed), TNL_OK);
    assert_eq!(engine.close(&caller_b, &mut scratch_b, res_b.handle, &mut closed), TNL_OK);
    assert_eq!(engine.close(&caller_b, &mut scratch_b, plain_res_b.handle, &mut closed), TNL_OK);
    engine.check().unwrap();
}

/// Another owner's open purges a courtesy orphan, and the event of its end
/// waits for the context that made it (S9.3). Miri checks the references that
/// the purge holds while it takes the event's node.
#[test]
fn a_purge_queues_the_end_of_a_courtesy_orphan() {
    let engine = heap_engine(64, 2);
    let (server, other) = (attach(&engine, 1), attach(&engine, 2));
    let mut scratch = Scratch::new();
    let file = FileId { fsid: 1, ino: 1, ..FileId::default() };
    // OPEN4_SHARE_ACCESS_READ with WANT_NO_DELEG, and OPEN4_SHARE_DENY_WRITE.
    // A delegation would outlive the orphan, and the writer would wait for it.
    let kept = OpenReq {
        file,
        client: Key { hi: 1, lo: 0 },
        cookie: 5,
        flags: OPEN_DURABLE,
        ..OpenReq::nfs4(Nfs4Open { share_access: 0x0401, share_deny: 2 })
    };
    let mut args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&kept, &mut args), TNL_OK);
    let mut opened = OpenRes::default();
    assert_eq!(engine.open(&server, &mut scratch, &args, &[], &mut opened), TNL_OK);
    assert_eq!(engine.orphan_expired(&server, &mut scratch, opened.handle, 0), TNL_OK);
    let write = OpenArgs { file, access: ACC_WRITE_DATA, share: 7, ..OpenArgs::default() };
    assert_eq!(engine.open(&other, &mut scratch, &write, &[], &mut opened), TNL_OK);
    let mut queued = [Event::default(); 4];
    let count = engine.pop_events(server.ctx, server.identity, server.shard, &mut queued);
    let ends = queued[..count].iter().filter(|e| e.type_ == EV_PURGED && e.token == 5).count();
    assert_eq!(ends, 1);
    engine.check().unwrap();
}

/// A close that removes 480 locks outgrows its context's undo log and goes
/// on in a log block through `extend` in engine.rs. Under Miri the block
/// path's length word and entries are then checked too. The close must
/// reach a block.
#[test]
fn a_close_goes_on_in_a_log_block() {
    let engine = heap_engine(512, 2);
    let caller = attach(&engine, 1);
    let mut scratch = Scratch::new();
    let req = OpenArgs {
        file: FileId { fsid: 1, ino: 1, ..FileId::default() },
        access: TNL_READ | TNL_WRITE,
        share: 7,
        ..OpenArgs::default()
    };
    let mut res = OpenRes::default();
    assert_eq!(engine.open(&caller, &mut scratch, &req, &[], &mut res), TNL_OK);
    for i in 0..480u64 {
        let lock_req = LockReq {
            handle: res.handle,
            owner: 1,
            off: i * 2,
            len: 1,
            flags: LK_EXCL,
            kind: LOCK_WINDOWS,
            alloc_size: 0,
        };
        assert_eq!(
            engine.lock(&caller, &mut scratch, &lock_req, false, &mut 0, &mut LockReq::default()),
            TNL_OK
        );
    }
    let block_table = &engine.hdr().tables[TABLE_LOG_BLOCK];
    assert_eq!(
        block_table.high_water.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "a block was used before the close"
    );
    let mut closed = CloseRes::default();
    assert_eq!(engine.close(&caller, &mut scratch, res.handle, &mut closed), TNL_OK);
    assert!(
        block_table.high_water.load(std::sync::atomic::Ordering::Relaxed) > 1,
        "no entry named a log block"
    );
    engine.check().unwrap();
}

/// S11.1: an owner's tag is under a sequence lock, so a reader sees a whole
/// tag or none. A reader that sees a word of a new tag must also see the odd
/// sequence its writer set first, which takes the Release fence in
/// set_owner_tag. x86 keeps stores in order, so only a weaker memory model,
/// such as Miri's, tears a tag without that fence. The test takes no stripe
/// lock, so Miri runs its threads without TNL_MIRI_THREADS.
#[test]
fn an_owner_tag_is_read_whole_while_it_changes() {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    let engine = heap_engine(16, 4);
    let caller = attach(&engine, 1);
    let (proc, proc_gen) = (caller.proc_, caller.proc_gen);
    // Each tag is one byte repeated to the full length, so a torn read has
    // two different bytes rather than being short.
    let tags = *b"abcd";
    let mut out = Vec::new();
    assert_eq!(engine.set_owner_tag(&caller, &[tags[0]; OWNER_TAG_MAX]), TNL_OK);
    assert_eq!(engine.owner_info(proc, proc_gen, &mut out), (1, OWNER_TAG_MAX as u32));
    assert_eq!(out, [tags[0]; OWNER_TAG_MAX]);
    let rounds = if cfg!(miri) { 120 } else { 20_000 };
    let (torn, reads) = (AtomicU32::new(0), AtomicU32::new(0));
    std::thread::scope(|scope| {
        let (engine, torn, reads) = (&engine, &torn, &reads);
        scope.spawn(move || {
            for round in 0..rounds {
                let tag = [tags[round % tags.len()]; OWNER_TAG_MAX];
                assert_eq!(engine.set_owner_tag(&caller, &tag), TNL_OK);
            }
        });
        scope.spawn(move || {
            let mut bytes = Vec::new();
            for _ in 0..rounds {
                bytes.clear();
                // A read that lost each of its tries to the writer gives no tag.
                let (pid, len) = engine.owner_info(proc, proc_gen, &mut bytes);
                if pid == 0 || len == 0 {
                    continue;
                }
                reads.fetch_add(1, Relaxed);
                if bytes.iter().any(|&byte| byte != bytes[0]) {
                    torn.fetch_add(1, Relaxed);
                }
            }
        });
    });
    assert!(reads.load(Relaxed) > 0, "the reader read no tag, so this measured nothing");
    assert_eq!(torn.load(Relaxed), 0, "a reader saw a tag made of two writes");
    engine.check().unwrap();
}

/// Closes through flat combining and hands back a delete's path, as the
/// library does. A combiner leaves the path in the mailbox's data area, or
/// names the file to read it from when the area cannot hold it. It also
/// says whether a combiner ran the close.
fn combined_close_path(
    engine: &SimEngine,
    caller: &Caller,
    scratch: &mut Scratch,
    handle: u64,
) -> (i32, CloseRes, Vec<u8>, bool) {
    let open_index = engine.my_open(caller, handle);
    let stripe = engine.open_stripe(open_index).unwrap().1;
    let mut res = CloseRes::default();
    let (mut mailbox_res, mut mailbox_path) = (None, Vec::new());
    let status = engine.combine(
        caller,
        scratch,
        stripe,
        OPCODE_CLOSE,
        &mut |caller, scratch| engine.close(caller, scratch, handle, &mut res),
        &|message: &mut Payload| message.words[tnl_core::mbox::HANDLE_WORD] = handle,
        &mut |status: i32, body: &Payload| {
            if status != tnl_core::engine::RUN_BY_POSTER {
                let found = get::<CloseRes>(&body.words, FIRST_RESULT);
                let path_len = found.path_len as usize;
                if path_len <= MBOX_DATA {
                    mailbox_path.extend_from_slice(&body.data[..path_len]);
                }
                mailbox_res = Some(found);
            }
        },
    );
    if let Some(found) = mailbox_res.filter(|found| found.path_len as usize > MBOX_DATA) {
        let words = unsafe { &(*(*engine.mbox(caller.ctx)).body.get()).words };
        let file = get::<FileId>(words, CLOSE_FILE_WORD);
        let mut taken = CloseRes::default();
        engine.delete_take(caller, scratch, &file, found.delete_cookie, &mut taken);
        mailbox_path = scratch.path[..taken.path_len as usize].to_vec();
    }
    match mailbox_res {
        Some(found) => (status, found, mailbox_path, true),
        None => {
            let len = (res.path_len as usize).min(scratch.path.len());
            (status, res, scratch.path[..len].to_vec(), false)
        }
    }
}

/// S3.5: the last closer gets the setter's path through a combiner too,
/// and always with that setter's cookie.
#[test]
#[cfg_attr(miri, ignore = "threaded, so the Miri lane runs it only with --include-ignored")]
fn a_delete_path_comes_back_through_combining() {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    let engine = heap_engine(64, 4);
    let deletes = AtomicU32::new(0);
    std::thread::scope(|scope| {
        for pid in 1..=4 {
            let (engine, deletes) = (&engine, &deletes);
            scope.spawn(move || {
                let caller = attach(engine, pid);
                let mut scratch = Scratch::new();
                for round in 0..200u64 {
                    let req = OpenArgs {
                        file: FileId { fsid: 1, ino: 9, ..FileId::default() },
                        access: ACC_READ_DATA | ACC_DELETE,
                        share: 7,
                        cookie: pid as u64 * 1000 + round,
                        ..OpenArgs::default()
                    };
                    let (status, handle) = combined_open(engine, &caller, &mut scratch, &req);
                    if status != TNL_OK {
                        assert_eq!(status, TNL_DELETE_PENDING);
                        continue;
                    }
                    let path = format!("/mnt/tank/{}", req.cookie);
                    assert_eq!(
                        engine.set_name(
                            &caller,
                            &mut scratch,
                            handle,
                            Some(path.as_bytes()),
                            None,
                            0,
                            &mut 0
                        ),
                        TNL_OK
                    );
                    let mut token = 0;
                    assert_eq!(
                        engine.set_delete(&caller, &mut scratch, handle, true, false, &mut token),
                        TNL_OK
                    );
                    let (status, closed, got, _) =
                        combined_close_path(engine, &caller, &mut scratch, handle);
                    assert_eq!(status, TNL_OK);
                    if closed.flags & CLOSE_DELETE != 0 {
                        assert_eq!(got, format!("/mnt/tank/{}", closed.delete_cookie).as_bytes());
                        // A server unlinks the file here and then finishes
                        // (S3.5).
                        assert_eq!(
                            engine.close_finish(
                                &caller,
                                &mut scratch,
                                &req.file,
                                closed.delete_cookie
                            ),
                            TNL_OK
                        );
                        deletes.fetch_add(1, Relaxed);
                    }
                }
            });
        }
    });
    assert!(deletes.load(Relaxed) > 0);
    engine.check().unwrap();
}

/// S3.5: a delete path longer than a mailbox's data area comes back whole
/// through combining. One context holds the file's stripe while a second
/// posts, so the second takes the stripe next and serves the closer's
/// post.
#[test]
#[cfg_attr(miri, ignore = "threaded, so the Miri lane runs it only with --include-ignored")]
fn a_delete_path_longer_than_a_mailbox_comes_back_through_combining() {
    let engine = heap_engine(64, 4);
    let (holder, combiner, closer) = (attach(&engine, 1), attach(&engine, 2), attach(&engine, 3));
    let mut scratch = Scratch::new();
    let file = FileId { fsid: 1, ino: 9, ..FileId::default() };
    let req = OpenArgs {
        file,
        access: ACC_READ_DATA | ACC_DELETE,
        share: 7,
        cookie: 5,
        ..OpenArgs::default()
    };
    let mut res = OpenRes::default();
    assert_eq!(engine.open(&closer, &mut scratch, &req, &[], &mut res), TNL_OK);
    let path = format!("/mnt/tank/{}/f", "d".repeat(6000));
    let named = Some(path.as_bytes());
    assert_eq!(engine.set_name(&closer, &mut scratch, res.handle, named, None, 0, &mut 0), TNL_OK);
    assert_eq!(engine.set_delete(&closer, &mut scratch, res.handle, true, false, &mut 0), TNL_OK);
    let stripe = engine.file_place(&file).1;
    let (status, closed, got, combined) =
        common::served_by_a_combiner(&engine, (&holder, &combiner, &closer), stripe, || {
            combined_close_path(&engine, &closer, &mut scratch, res.handle)
        });
    assert!(combined, "no combiner ran the close");
    assert_eq!((status, closed.flags, got), (TNL_OK, CLOSE_DELETE, path.into_bytes()));
    assert_eq!(engine.close_finish(&closer, &mut scratch, &file, 5), TNL_OK);
    engine.check().unwrap();
}

/// `handle_stripe` reads a file slot's `bucket` with no lock, through any
/// handle that names the slot, a stale one too. One thread reads it through
/// a stale handle while another makes a new file in that slot, so Miri's race
/// check sees the new file's fill. The new file comes from the context that
/// made the stale handle, because another context's cache would give it
/// another slot. Unlike the threaded parts above, it runs under Miri without
/// TNL_MIRI_THREADS, since it does not combine.
#[test]
fn a_stale_handle_reads_its_files_stripe_while_the_slot_is_filled() {
    let engine = heap_engine(64, 4);
    let caller = attach(&engine, 1);
    let mut scratch = Scratch::new();
    // An OpenArgs holds a raw pointer, so each thread builds its own.
    let plain = || OpenArgs {
        file: FileId { fsid: 1, ino: 1, ..FileId::default() },
        access: TNL_READ,
        share: 7,
        ..OpenArgs::default()
    };
    let mut opened = OpenRes::default();
    assert_eq!(engine.open(&caller, &mut scratch, &plain(), &[], &mut opened), TNL_OK);
    let stale = opened.handle;
    let mut closed = CloseRes::default();
    assert_eq!(engine.close(&caller, &mut scratch, stale, &mut closed), TNL_OK);
    let slot = tnl_core::opens::handle_parts(stale).1;
    let engine = &engine;
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut scratch = scratch;
            for round in 0..8 {
                let mut opened = OpenRes::default();
                assert_eq!(engine.open(&caller, &mut scratch, &plain(), &[], &mut opened), TNL_OK);
                let taken = tnl_core::opens::handle_parts(opened.handle).1;
                assert_eq!(taken, slot, "round {} made the file in another slot", round);
                let mut closed = CloseRes::default();
                assert_eq!(engine.close(&caller, &mut scratch, opened.handle, &mut closed), TNL_OK);
            }
        });
        scope.spawn(move || {
            for _ in 0..64 {
                std::hint::black_box(engine.handle_stripe(stale));
            }
        });
    });
    engine.check().unwrap();
}

/// S11.4: stats sum every context's counters through a reference to the
/// whole context slot, while the context's owner runs transactions that
/// write its undo log. Both threads run a fixed number of rounds and never
/// synchronize, so Miri checks every reference against every write of the
/// log.
#[test]
fn stats_read_a_context_while_its_owner_runs_transactions() {
    let engine = heap_engine(64, 4);
    let caller = attach(&engine, 1);
    let rounds = if cfg!(miri) { 4 } else { 1000 };
    let engine = &engine;
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut scratch = Scratch::new();
            let req = OpenArgs {
                file: FileId { fsid: 1, ino: 1, ..FileId::default() },
                access: TNL_READ,
                share: 7,
                ..OpenArgs::default()
            };
            for _ in 0..rounds {
                let mut opened = OpenRes::default();
                assert_eq!(engine.open(&caller, &mut scratch, &req, &[], &mut opened), TNL_OK);
                let mut closed = CloseRes::default();
                assert_eq!(engine.close(&caller, &mut scratch, opened.handle, &mut closed), TNL_OK);
            }
        });
        scope.spawn(move || {
            let mut stats = Stats::default();
            for _ in 0..rounds {
                engine.stats(&mut stats);
                assert_eq!(stats.contexts, 1);
            }
        });
    });
    let mut stats = Stats::default();
    engine.stats(&mut stats);
    assert_eq!((stats.n_opens, stats.n_closes), (rounds, rounds));
    engine.check().unwrap();
}

/// S7.8: the I/O check reads an open's owner and file, and a handle's call
/// reads its file's bucket, all without a lock. Here another open of the
/// file links itself before that open and then fails, because the grant
/// table is full. Its rollback writes both slots back while a second thread
/// checks I/O through the open. The threads never synchronize, so Miri
/// checks each of the rollback's writes against each of those reads.
#[test]
fn an_io_check_reads_an_open_while_a_failed_open_rolls_it_back() {
    let max_files = 64;
    let engine = heap_engine(max_files, 4);
    let (reader, filler) = (attach(&engine, 1), attach(&engine, 2));
    let mut scratch = Scratch::new();
    // An OpenArgs holds a raw pointer, so each thread builds its own.
    let lease_open = |ino: u64, key: u64| OpenArgs {
        file: FileId { fsid: 1, ino, ..FileId::default() },
        client: Key { hi: key, lo: 0 },
        lease: Key { hi: key, lo: key },
        access: TNL_READ,
        share: 7,
        want: CACHE_READ,
        ..OpenArgs::default()
    };
    // Read leases on another file take every grant slot.
    let mut leases = Vec::new();
    for key in 1..=max_files as u64 + 1 {
        let mut opened = OpenRes::default();
        match engine.open(&filler, &mut scratch, &lease_open(2, key), &[], &mut opened) {
            TNL_OK => leases.push(opened.handle),
            status => {
                assert_eq!(status, -libc::ENOSPC);
                break;
            }
        }
    }
    assert!(leases.len() < max_files as usize + 1, "the grant table never filled");
    let plain = OpenArgs {
        file: FileId { fsid: 1, ino: 1, ..FileId::default() },
        access: TNL_READ,
        share: 7,
        ..OpenArgs::default()
    };
    let mut opened = OpenRes::default();
    assert_eq!(engine.open(&reader, &mut scratch, &plain, &[], &mut opened), TNL_OK);
    let handle = opened.handle;
    let stripe = engine.file_place(&plain.file).1;
    let rounds = if cfg!(miri) { 8 } else { 10_000 };
    let engine = &engine;
    std::thread::scope(|scope| {
        scope.spawn(move || {
            for _ in 0..rounds {
                assert!(engine.io_fast(&reader, handle));
                assert_eq!(engine.handle_stripe(handle), Some(stripe));
            }
        });
        scope.spawn(move || {
            let mut scratch = Scratch::new();
            for _ in 0..2 {
                let mut refused = OpenRes::default();
                assert_eq!(
                    engine.open(&filler, &mut scratch, &lease_open(1, 1000), &[], &mut refused),
                    -libc::ENOSPC
                );
            }
        });
    });
    let mut closed = CloseRes::default();
    assert_eq!(engine.close(&reader, &mut scratch, handle, &mut closed), TNL_OK);
    for lease in leases {
        assert_eq!(engine.close(&filler, &mut scratch, lease, &mut closed), TNL_OK);
    }
    engine.check().unwrap();
}

/// How long a turn of a scrub pass here may run, which is long because
/// Miri is slow.
const SCRUB_TURN: Duration = Duration::from_secs(60);

/// tnlockd's scrub runs a whole pass over a loaded region, taking each
/// stripe and inbox in turn, and finds nothing. Under Miri, the pass's
/// references and its reads of slot headers without a lock are checked
/// too.
#[test]
fn a_scrub_pass_finds_nothing_in_a_loaded_region() {
    let engine = heap_engine(64, 4);
    let (owner, other, scrubber) = (attach(&engine, 1), attach(&engine, 2), attach(&engine, 3));
    let mut scratch = Scratch::new();
    let long_path = [b'p'; 300];
    for ino in 1..6u64 {
        let req = OpenArgs {
            file: FileId { fsid: 1, ino, ..FileId::default() },
            client: Key { hi: ino, lo: 0 },
            lease: Key { hi: ino, lo: 1 },
            access: TNL_READ | TNL_WRITE,
            share: 7,
            flags: OPEN_DURABLE,
            cookie: ino,
            want: 7,
            ..OpenArgs::default()
        };
        let names = Names { path: &long_path[..(ino as usize * 60)], tag: b"t" };
        let mut opened = OpenRes::default();
        assert_eq!(engine.open(&owner, &mut scratch, &req, &[], &mut opened), TNL_OK);
        assert_eq!(
            engine.set_name(&owner, &mut scratch, opened.handle, Some(names.path), None, 0, &mut 0),
            TNL_OK
        );
        let lock = LockReq {
            handle: opened.handle,
            owner: 1,
            off: 0,
            len: 10,
            flags: LK_EXCL,
            kind: LOCK_WINDOWS,
            alloc_size: 0,
        };
        assert_eq!(
            engine.lock(&owner, &mut scratch, &lock, false, &mut 0, &mut LockReq::default()),
            TNL_OK
        );
    }
    // A write open breaks the first lease, which queues an event.
    let breaker = OpenArgs {
        file: FileId { fsid: 1, ino: 1, ..FileId::default() },
        access: TNL_READ | TNL_WRITE,
        share: 7,
        ..OpenArgs::default()
    };
    let mut opened = OpenRes::default();
    assert_eq!(engine.open(&other, &mut scratch, &breaker, &[], &mut opened), TNL_BREAK_PENDING);
    assert_eq!(engine.rec_put(&owner, 1, &Key { hi: 9, lo: 9 }, b"value", REC_OWNED), TNL_OK);
    let mut driver = tnl_core::scrub::Scrubber::new(engine.region.fixed);
    assert_eq!(common::scrub_pass(&engine, &scrubber, &mut driver, SCRUB_TURN), vec![]);
    assert_eq!(engine.scrub().passes.load(std::sync::atomic::Ordering::Relaxed), 1);
    engine.check().unwrap();
}

/// The scrub reads slot headers without a lock, and takes each stripe and
/// inbox, while another thread runs transactions on the region. The
/// threads never synchronize, so Miri checks the sweep's loads against the
/// allocator's stores. Under Miri it runs only with TNL_MIRI_THREADS, in
/// the lane of CONTRIBUTING.md that runs every test.
#[test]
fn the_scrub_runs_while_an_owner_runs_transactions() {
    let engine = heap_engine(64, 4);
    let (owner, scrubber) = (attach(&engine, 1), attach(&engine, 2));
    let (rounds, passes) = if cfg!(miri) { (4, 2) } else { (2000, 50) };
    let engine = &engine;
    std::thread::scope(|scope| {
        if cfg!(miri) && std::env::var_os("TNL_MIRI_THREADS").is_none() {
            return;
        }
        scope.spawn(move || {
            let mut scratch = Scratch::new();
            for round in 0..rounds {
                let req = OpenArgs {
                    file: FileId { fsid: 1, ino: round % 8, ..FileId::default() },
                    client: Key { hi: 1, lo: 0 },
                    lease: Key { hi: 1, lo: round % 8 + 1 },
                    access: TNL_READ,
                    share: 7,
                    want: 5,
                    ..OpenArgs::default()
                };
                let mut opened = OpenRes::default();
                assert_eq!(engine.open(&owner, &mut scratch, &req, &[], &mut opened), TNL_OK);
                assert_eq!(engine.rec_put(&owner, 1, &Key { hi: round, lo: 0 }, b"v", 0), TNL_OK);
                let mut closed = CloseRes::default();
                assert_eq!(engine.close(&owner, &mut scratch, opened.handle, &mut closed), TNL_OK);
                assert_eq!(engine.rec_del(&owner, 1, &Key { hi: round, lo: 0 }), TNL_OK);
            }
        });
        scope.spawn(move || {
            let mut driver = tnl_core::scrub::Scrubber::new(engine.region.fixed);
            for _ in 0..passes {
                assert_eq!(common::scrub_pass(engine, &scrubber, &mut driver, SCRUB_TURN), vec![]);
            }
        });
    });
    engine.check().unwrap();
}

/// A context's end moves its generation on and then frees its slot, and the
/// next attach marks the slot in use again. So `ctx_valid` reads the state
/// with Acquire before the generation, and `dead_home` reads the state and
/// the owner before it too. Each round, one thread ends a context that is a
/// lease's home and attaches another into its slot, for an owner that has
/// ended. Then other threads check the old context, with nothing that
/// orders their loads after its stores. Once `ctx_valid` has said that the
/// context ended, it must not take it for a live one again. `dead_home`
/// must never name an owner but the home's, which lives. Miri's weak memory
/// breaks both when the generation is read first. Under Miri it runs only
/// with TNL_MIRI_THREADS, in the lane of CONTRIBUTING.md that runs every
/// test.
#[test]
fn an_ended_context_is_not_taken_for_the_next_one_in_its_slot() {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use tnl_core::refusals::site;
    if cfg!(miri) && std::env::var_os("TNL_MIRI_THREADS").is_none() {
        return;
    }
    let engine = heap_engine(64, 4);
    let reaper = attach(&engine, 1);
    let (proc, proc_gen) = engine.proc_attach(2).expect("proc");
    let ended = attach(&engine, 3);
    engine.reap_owner(&reaper, ended.proc_, ended.proc_gen, true);
    // The lease's open comes from a context that ends at once, so no live
    // open of the lease can take the home when a round's context ends.
    let (first, first_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    let opener = Caller::new(proc, proc_gen, first, first_gen);
    let req = OpenArgs {
        file: FileId { fsid: 1, ino: 1, ..FileId::default() },
        client: Key { hi: 1, lo: 0 },
        lease: Key { hi: 1, lo: 1 },
        access: TNL_READ,
        share: 7,
        want: CACHE_READ,
        ..OpenArgs::default()
    };
    let mut scratch = Scratch::new();
    let mut opened = OpenRes::default();
    assert_eq!(engine.open(&opener, &mut scratch, &req, &[], &mut opened), TNL_OK);
    engine.ctx_detach(&opener, first, first_gen);
    let (bucket, stripe) = engine.file_place(&req.file);
    let file = engine.find_file(0, bucket, &req.file);
    let grant = engine.find_grant(0, stripe, file, &req.client, &req.lease, false);
    let (rounds, valid_checkers, home_checkers, checks) =
        if cfg!(miri) { (10, 8, 3, 8) } else { (500, 2, 2, 16) };
    let engine = &engine;
    for round in 0..rounds {
        let (ctx, ctx_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
        let home = Caller::new(proc, proc_gen, ctx, ctx_gen);
        let mut txn = engine.begin(stripe, &home);
        engine.set_home(&mut txn, grant, ctx, ctx_gen);
        assert!(txn.done());
        let done = AtomicBool::new(false);
        let next = std::thread::scope(|scope| {
            let ender = scope.spawn(|| {
                engine.ctx_detach(&home, ctx, ctx_gen);
                let next = engine.ctx_attach(ended.proc_, ended.proc_gen).expect("ctx");
                done.store(true, Relaxed);
                next
            });
            // A Relaxed load orders nothing, so the checkers that start now
            // have no order with the ender's stores.
            assert!(common::spin_for(|| done.load(Relaxed)), "round {}: no end", round);
            for _ in 0..valid_checkers {
                scope.spawn(|| {
                    let mut seen_end = false;
                    for _ in 0..checks {
                        let valid = engine.ctx_valid(0, site::CHECK, ctx, ctx_gen);
                        assert!(!(seen_end && valid), "round {}: the ended context lives", round);
                        seen_end |= !valid;
                    }
                });
            }
            for _ in 0..home_checkers {
                scope.spawn(|| {
                    for _ in 0..checks {
                        let dead = engine.dead_home(0, engine.grant(grant));
                        assert_eq!(dead, None, "round {}: not the home's owner", round);
                    }
                });
            }
            ender.join().unwrap()
        });
        assert_eq!(next.0, ctx, "round {} took another slot", round);
        let next = Caller::new(ended.proc_, ended.proc_gen, next.0, next.1);
        engine.ctx_detach(&next, next.ctx, next.ctx_gen);
    }
    let (last, last_gen) = engine.ctx_attach(proc, proc_gen).expect("ctx");
    let closer = Caller::new(proc, proc_gen, last, last_gen);
    let mut closed = CloseRes::default();
    assert_eq!(engine.close(&closer, &mut scratch, opened.handle, &mut closed), TNL_OK);
    engine.check().unwrap();
}
