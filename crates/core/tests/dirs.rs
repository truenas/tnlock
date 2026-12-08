// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check directory changes (S4.12) and directory delegations
//! (S4.13). MS-SMB2 3.3.1.4 revokes a directory's read caching when a name
//! in it changes, without waiting for the client. RFC 8881 10.9.2 recalls
//! a directory delegation before a change of the directory's names, and
//! the change waits for the recall.

mod common;
use common::*;
use std::sync::atomic::Ordering::Relaxed;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::{Caller, Scratch};

/// A lease of directory `ino`, as an SMB2 CREATE of a directory asks.
fn dlease(ino: u64, key: u64, want: u32) -> tnl_core::req::OpenArgs {
    let mut req = lreq(ino, TNL_READ, SHARE_ALL, key, want);
    req.flags |= OPEN_DIR;
    req
}

fn begin(engine: &SimEngine, caller: &mut Who, ino: u64, except: Key, what: u32) -> (i32, u64) {
    let mut token = 0;
    let status = engine.dir_change(
        &caller.caller,
        &mut caller.scratch,
        &fid(ino),
        &except,
        what,
        &mut token,
    );
    (status, token)
}

fn end(engine: &SimEngine, caller: &mut Who, ino: u64, except: Key) -> i32 {
    engine.dir_change_end(&caller.caller, &mut caller.scratch, &fid(ino), &except)
}

/// Makes a whole change, from its begin to its end.
fn change(engine: &SimEngine, caller: &mut Who, ino: u64, except: Key, what: u32) -> i32 {
    let status = begin(engine, caller, ino, except, what).0;
    assert_eq!(end(engine, caller, ino, except), TNL_OK);
    status
}

/// Asks for a delegation of directory `ino` for NFS4 client `client_id`, and
/// gives the state granted.
fn deleg(engine: &SimEngine, caller: &mut Who, ino: u64, client_id: u64) -> (i32, u32) {
    let mut granted = 0;
    let status = engine.dir_deleg(
        &caller.caller,
        &mut caller.scratch,
        &fid(ino),
        &nfs_client(client_id),
        0,
        &mut granted,
    );
    (status, granted)
}

fn nfs_client(client_id: u64) -> Key {
    Key { hi: client_id, lo: 0x4e46 }
}

/// DELEGRETURN of client `client_id`'s delegation of directory `ino`.
fn give_back(engine: &SimEngine, caller: &mut Who, ino: u64, client_id: u64) -> i32 {
    engine.grant_release(
        &caller.caller,
        &mut caller.scratch,
        &fid(ino),
        &nfs_client(client_id),
        &nfs_client(client_id),
        0,
    )
}

/// The from state, to state and flags of each break queued for `caller`.
fn got(engine: &SimEngine, caller: &Who) -> Vec<(u32, u32, u32)> {
    breaks(engine, caller).into_iter().map(|b| (b.0, b.1, b.2)).collect()
}

/// The grant slot of client `client_id`'s delegation of directory `ino`, or 0.
fn deleg_slot(engine: &SimEngine, ino: u64, client_id: u64) -> u32 {
    let (bucket, stripe) = engine.file_place(&fid(ino));
    let file = engine.find_file(0, bucket, &fid(ino));
    let client = nfs_client(client_id);
    if file == 0 {
        return 0;
    }
    engine.find_grant(0, stripe, file, &client, &client, true)
}

/// A change breaks every other lease to none, and does not wait. A lease
/// with handle caching needs an ack.
#[test]
fn a_change_breaks_the_directorys_other_leases_to_none() {
    let region = env("dirs-break");
    let engine = &region.engine;
    let (mut first, mut second, mut changer) = (who(engine), who(engine), who(engine));
    let first_open = open(engine, &mut first, &dlease(30, 1, CACHE_READ_HANDLE)).1;
    let second_open = open(engine, &mut second, &dlease(30, 2, CACHE_READ)).1;
    assert_eq!((first_open.granted, second_open.granted), (CACHE_READ_HANDLE, CACHE_READ));
    assert_eq!(change(engine, &mut changer, 30, keys(1).1, DIR_NAMES), TNL_OK);
    assert_eq!(grant(engine, 30, 2).map(|g| (g.0, g.2)), Some((0, false)));
    assert_eq!(grant(engine, 30, 1).map(|g| (g.0, g.2)), Some((CACHE_READ_HANDLE, false)));
    assert_eq!(got(engine, &second), vec![(CACHE_READ, 0, 0)]);
    assert_eq!(change(engine, &mut changer, 30, Key::default(), DIR_ENTRY), TNL_OK);
    let first_lease = grant(engine, 30, 1).expect("the first lease");
    assert_eq!(
        (first_lease.1, first_lease.2),
        (0, true),
        "the first lease breaks to none, with an ack due"
    );
    assert_eq!(got(engine, &first), vec![(CACHE_READ_HANDLE, 0, EVF_ACK)]);
    assert_eq!(close(engine, &mut first, first_open.handle).0, TNL_OK);
    assert_eq!(close(engine, &mut second, second_open.handle).0, TNL_OK);
    engine.check().unwrap();
}

/// MS-FSA 2.1.4.12.2 compares lease keys alone, and MS-SMB2 note 212 has
/// Windows 8 and later use the LeaseKey as the lease's identity. So a
/// matching key of another client is spared too.
#[test]
fn the_exemption_matches_the_lease_key_of_any_client() {
    let region = env("dirs-key");
    let engine = &region.engine;
    let (mut first, mut second, mut changer) = (who(engine), who(engine), who(engine));
    let first_open = open(engine, &mut first, &dlease(31, 4, CACHE_READ)).1;
    let mut req = dlease(31, 4, CACHE_READ);
    req.client = Key { hi: 99, lo: 0 };
    let second_open = open(engine, &mut second, &req).1;
    assert_eq!((first_open.granted, second_open.granted), (CACHE_READ, CACHE_READ));
    assert_eq!(change(engine, &mut changer, 31, keys(4).1, DIR_NAMES), TNL_OK);
    assert!(got(engine, &first).is_empty() && got(engine, &second).is_empty());
    engine.check().unwrap();
}

/// MS-FSA 2.1.4.12, in its BREAK_TO cases: a lease in a break gets a lower
/// target and no second event.
#[test]
fn a_lease_in_a_break_only_goes_lower() {
    let region = env("dirs-lower");
    let engine = &region.engine;
    let (mut holder, mut opener, mut changer) = (who(engine), who(engine), who(engine));
    let opened = open(engine, &mut holder, &dlease(32, 5, CACHE_READ_HANDLE)).1;
    assert_eq!(opened.granted, CACHE_READ_HANDLE);
    let mut req = dlease(32, 6, 0);
    req.share = 0;
    assert_eq!(open(engine, &mut opener, &req).0, TNL_BREAK_PENDING);
    assert_eq!(got(engine, &holder), vec![(CACHE_READ_HANDLE, CACHE_READ, EVF_ACK)]);
    assert_eq!(change(engine, &mut changer, 32, Key::default(), DIR_NAMES), TNL_OK);
    assert_eq!(grant(engine, 32, 5).map(|g| (g.1, g.2)), Some((0, true)));
    assert!(got(engine, &holder).is_empty(), "a second event for one break");
    engine.check().unwrap();
}

/// A lease granted while a change runs breaks when the change ends, since
/// the change's start saw no lease to break.
#[test]
fn a_lease_granted_during_a_change_breaks_at_its_end() {
    let region = env("dirs-during");
    let engine = &region.engine;
    let (mut holder, mut changer) = (who(engine), who(engine));
    assert_eq!(begin(engine, &mut changer, 33, Key::default(), DIR_NAMES).0, TNL_OK);
    let opened = open(engine, &mut holder, &dlease(33, 7, CACHE_READ)).1;
    assert_eq!(opened.granted, CACHE_READ);
    assert_eq!(end(engine, &mut changer, 33, Key::default()), TNL_OK);
    assert_eq!(got(engine, &holder), vec![(CACHE_READ, 0, 0)]);
    engine.check().unwrap();
}

/// RFC 8881 10.9.2: a change of a directory's names recalls the other
/// clients' delegations, and waits until they are returned.
#[test]
fn a_names_change_recalls_a_directory_delegation_and_waits() {
    let region = env("dirs-recall");
    let engine = &region.engine;
    let (mut nfs, mut changer) = (who(engine), who(engine));
    assert_eq!(deleg(engine, &mut nfs, 34, 1), (TNL_OK, CACHE_READ));
    let (status, token) = begin(engine, &mut changer, 34, Key::default(), DIR_NAMES);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(got(engine, &nfs), vec![(CACHE_READ, 0, EVF_ACK)]);
    assert_eq!(begin(engine, &mut changer, 34, Key::default(), DIR_NAMES).0, TNL_BREAK_PENDING);
    assert_eq!(give_back(engine, &mut nfs, 34, 1), TNL_OK);
    assert_eq!(retries(engine, &changer), vec![token]);
    assert_eq!(begin(engine, &mut changer, 34, Key::default(), DIR_NAMES).0, TNL_OK);
    assert_eq!(end(engine, &mut changer, 34, Key::default()), TNL_OK);
    engine.check().unwrap();
}

/// RFC 8881 10.9.2: "Any changes to directory entry attributes will not
/// cause the delegation to be recalled." Nor is the delegation of the
/// client that makes the change.
#[test]
fn an_entry_change_or_the_clients_own_change_recalls_nothing() {
    let region = env("dirs-entry");
    let engine = &region.engine;
    let (mut nfs, mut changer) = (who(engine), who(engine));
    assert_eq!(deleg(engine, &mut nfs, 35, 2), (TNL_OK, CACHE_READ));
    assert_eq!(change(engine, &mut changer, 35, Key::default(), DIR_ENTRY), TNL_OK);
    assert_eq!(change(engine, &mut changer, 35, nfs_client(2), DIR_NAMES), TNL_OK);
    assert!(got(engine, &nfs).is_empty());
    engine.check().unwrap();
}

/// S4.13: no delegation is granted while a change of the stripe runs, so
/// none can miss it. A context's end ends the changes it left running.
#[test]
fn no_delegation_while_a_change_runs() {
    let region = env("dirs-while");
    let engine = &region.engine;
    let (mut nfs, mut changer) = (who(engine), who(engine));
    assert_eq!(begin(engine, &mut changer, 36, Key::default(), DIR_NAMES).0, TNL_OK);
    assert_eq!(deleg(engine, &mut nfs, 36, 3), (TNL_OK, 0));
    engine.check().unwrap();
    assert_eq!(end(engine, &mut changer, 36, Key::default()), TNL_OK);
    assert_eq!(deleg(engine, &mut nfs, 36, 3), (TNL_OK, CACHE_READ));
    let (ctx, ctx_gen) =
        engine.ctx_attach(changer.caller.proc_, changer.caller.proc_gen).expect("ctx");
    let mut other_thread = Who {
        caller: Caller::new(changer.caller.proc_, changer.caller.proc_gen, ctx, ctx_gen),
        scratch: Scratch::new(),
    };
    assert_eq!(begin(engine, &mut other_thread, 37, Key::default(), DIR_NAMES).0, TNL_OK);
    assert_eq!(deleg(engine, &mut nfs, 37, 4), (TNL_OK, 0));
    engine.ctx_detach(&other_thread.caller, ctx, ctx_gen);
    assert_eq!(deleg(engine, &mut nfs, 37, 4), (TNL_OK, CACHE_READ));
    engine.check().unwrap();
}

/// A delete-pending directory gets no delegation, and neither does a bad
/// request.
#[test]
fn a_delete_pending_directory_gets_no_delegation() {
    let region = env("dirs-pending");
    let engine = &region.engine;
    let (mut deleter, mut nfs) = (who(engine), who(engine));
    let mut req = oreq(38, TNL_DELETE, SHARE_ALL);
    req.flags |= OPEN_DIR;
    let handle = open(engine, &mut deleter, &req).1.handle;
    assert_eq!(set_delete(engine, &mut deleter, handle, true).0, TNL_OK);
    assert_eq!(deleg(engine, &mut nfs, 38, 5), (TNL_DELETE_PENDING, 0));
    assert_eq!(set_delete(engine, &mut deleter, handle, false).0, TNL_OK);
    let mut granted = 0;
    let bad = FileId { pad: 1, ..fid(38) };
    assert_eq!(
        engine.dir_deleg(&nfs.caller, &mut nfs.scratch, &bad, &nfs_client(5), 0, &mut granted),
        TNL_INVALID
    );
    assert_eq!(
        engine.dir_deleg(&nfs.caller, &mut nfs.scratch, &fid(38), &Key::default(), 0, &mut granted),
        TNL_INVALID
    );
    assert_eq!(begin(engine, &mut nfs, 38, Key::default(), 0).0, TNL_INVALID);
    assert_eq!(begin(engine, &mut nfs, 38, Key::default(), 4).0, TNL_INVALID);
    assert_eq!(close(engine, &mut deleter, handle).0, TNL_OK);
    engine.check().unwrap();
}

/// S9.4, S4.6: a directory delegation has no opens, so the timeout of its
/// recall queues the timeout's break and drops the grant in one
/// transaction. The unread break waits for a later grant of its key, and
/// the freed slot does not link it. So when another key's grant takes the
/// slot and breaks, the next recall of the key still replaces the break.
#[test]
fn a_recall_that_times_out_leaves_one_unread_break() {
    let region = env_cfg("dirs-timeout", |cfg| cfg.break_timeout_ms = 30);
    let engine = &region.engine;
    let (mut nfs, mut changer) = (who(engine), who(engine));
    assert_eq!(deleg(engine, &mut nfs, 39, 6), (TNL_OK, CACHE_READ));
    let slot = deleg_slot(engine, 39, 6);
    assert_eq!(begin(engine, &mut changer, 39, Key::default(), DIR_NAMES).0, TNL_BREAK_PENDING);
    advance(engine, 60);
    engine.expire(&changer.caller);
    assert_eq!(deleg_slot(engine, 39, 6), 0, "the delegation went at the timeout");
    assert_eq!(engine.grant_unread(slot).load(Relaxed), 0, "a freed grant slot links a break");
    assert_eq!(engine.ctx_s(nfs.caller.ctx).stray_count.load(Relaxed), 1);
    engine.check().unwrap();
    // The changer freed the slot, so its next grant takes it.
    let lease = open(engine, &mut changer, &lreq(40, TNL_READ, SHARE_ALL, 8, CACHE_READ)).1;
    assert_eq!((lease.granted, grant_of(engine, 40, 8, false)), (CACHE_READ, slot));
    let writer = open(engine, &mut nfs, &oreq(40, TNL_READ | TNL_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(brk(engine, &mut nfs, writer, BREAK_DATA).0, TNL_OK);
    assert_eq!(engine.break_end(&nfs.caller, &mut nfs.scratch, writer), TNL_OK);
    assert_eq!(got(engine, &changer), vec![(CACHE_READ, 0, 0)]);
    assert_eq!(end(engine, &mut changer, 39, Key::default()), TNL_OK);
    assert_eq!(deleg(engine, &mut nfs, 39, 6), (TNL_OK, CACHE_READ));
    assert_eq!(begin(engine, &mut changer, 39, Key::default(), DIR_NAMES).0, TNL_BREAK_PENDING);
    assert_eq!(got(engine, &nfs), vec![(CACHE_READ, 0, EVF_ACK)]);
    engine.check().unwrap();
}

/// The transaction of a holder that dies after its commit mark is finished
/// by the next locker of its stripe, as its commit would have finished it
/// (S1.6). That holds for a recall's timeout that drops the delegation.
#[test]
fn a_repaired_timeout_leaves_the_break_to_its_key() {
    let region = env("dirs-repair");
    let engine = &region.engine;
    let (mut nfs, mut changer) = (who(engine), who(engine));
    assert_eq!(deleg(engine, &mut nfs, 39, 7), (TNL_OK, CACHE_READ));
    let slot = deleg_slot(engine, 39, 7);
    assert_eq!(begin(engine, &mut changer, 39, Key::default(), DIR_NAMES).0, TNL_BREAK_PENDING);
    let (bucket, stripe) = engine.file_place(&fid(39));
    let file = engine.find_file(0, bucket, &fid(39));
    // The changer times the recall out and stops after the commit mark, as
    // a death there leaves its transaction.
    let mut txn = engine.begin(stripe, &changer.caller);
    engine.break_timeout(&mut txn, &mut changer.scratch, file, slot);
    let log = engine.ctx_log(changer.caller.log, 0);
    unsafe { (*log).state.store(tnl_core::engine::LOG_COMMITTED, Relaxed) };
    stop(txn);
    engine.recover(
        0,
        stripe,
        changer.caller.identity,
        changer.caller.identity,
        changer.caller.shard,
    );
    engine.unlock_stripe(stripe);
    assert_eq!(deleg_slot(engine, 39, 7), 0, "the delegation went at the timeout");
    assert_eq!(engine.grant_unread(slot).load(Relaxed), 0, "a freed grant slot links a break");
    assert_eq!(engine.ctx_s(nfs.caller.ctx).stray_count.load(Relaxed), 1);
    engine.check().unwrap();
    assert_eq!(got(engine, &nfs), vec![(CACHE_READ, 0, EVF_TIMEOUT)]);
}

/// A transaction stops where it is. Txn has no Drop, so its log stays as a
/// death leaves it.
fn stop(_txn: tnl_core::engine::Txn<'_, Sim>) {}

/// `count` directories that lie in different file stripes.
fn apart(engine: &SimEngine, count: usize) -> Vec<u64> {
    let mut found: Vec<(u64, u32)> = Vec::new();
    for ino in 100.. {
        let stripe = engine.file_place(&fid(ino)).1;
        if found.iter().all(|&(_, other)| other != stripe) {
            found.push((ino, stripe));
            if found.len() == count {
                break;
            }
        }
    }
    found.into_iter().map(|(ino, _)| ino).collect()
}

/// The changes that directory `ino`'s file stripe counts (S4.13).
fn changes(engine: &SimEngine, ino: u64) -> u32 {
    engine.stripe(engine.file_place(&fid(ino)).1).dir_change_count.load(Relaxed)
}

/// Leaves a change of directory `parked` waiting for a recall in the
/// second mark of `changer`'s context, with the first mark free. A change
/// of `first` takes the first mark and ends after the parked one begins.
fn park(engine: &SimEngine, changer: &mut Who, nfs: &mut Who, first: u64, parked: u64) {
    assert_eq!(deleg(engine, nfs, parked, 1), (TNL_OK, CACHE_READ));
    assert_eq!(begin(engine, changer, first, Key::default(), DIR_NAMES).0, TNL_OK);
    let status = begin(engine, changer, parked, Key::default(), DIR_NAMES).0;
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_eq!(end(engine, changer, first, Key::default()), TNL_OK);
}

/// S4.12, S4.13 (RFC 8881 10.9.2): a context keeps two changes running, and
/// a third takes the place of one that waits, never of one that runs. So
/// with a change parked, both directories of a rename count until its
/// end, and neither gets a delegation meanwhile. The parked change counts
/// again on its retry.
#[test]
fn a_rename_beside_a_parked_change_keeps_both_counts() {
    let region = env("dirs-parked");
    let engine = &region.engine;
    let (mut changer, mut nfs) = (who(engine), who(engine));
    let dirs = apart(engine, 4);
    let (first, parked, source, target) = (dirs[0], dirs[1], dirs[2], dirs[3]);
    park(engine, &mut changer, &mut nfs, first, parked);
    assert_eq!(changes(engine, parked), 1);
    assert_eq!(begin(engine, &mut changer, source, Key::default(), DIR_NAMES).0, TNL_OK);
    assert_eq!(begin(engine, &mut changer, target, Key::default(), DIR_NAMES).0, TNL_OK);
    let counts = [source, target, parked].map(|ino| changes(engine, ino));
    assert_eq!(counts, [1, 1, 0], "source, target and parked");
    assert_eq!(deleg(engine, &mut nfs, source, 2), (TNL_OK, 0));
    assert_eq!(deleg(engine, &mut nfs, target, 3), (TNL_OK, 0));
    engine.check().unwrap();
    assert_eq!(end(engine, &mut changer, source, Key::default()), TNL_OK);
    assert_eq!(end(engine, &mut changer, target, Key::default()), TNL_OK);
    let status = begin(engine, &mut changer, parked, Key::default(), DIR_NAMES).0;
    assert_eq!((status, changes(engine, parked)), (TNL_BREAK_PENDING, 1));
    assert_eq!(give_back(engine, &mut nfs, parked, 1), TNL_OK);
    assert_eq!(begin(engine, &mut changer, parked, Key::default(), DIR_NAMES).0, TNL_OK);
    assert_eq!(end(engine, &mut changer, parked, Key::default()), TNL_OK);
    assert_eq!([source, target, parked].map(|ino| changes(engine, ino)), [0, 0, 0]);
    engine.check().unwrap();
}

/// The same, with renames one after another while the change stays
/// parked. Each rename keeps both counts, and the parked change counts
/// again after each.
#[test]
fn renames_one_after_another_beside_a_parked_change_keep_their_counts() {
    let region = env("dirs-parked-seq");
    let engine = &region.engine;
    let (mut changer, mut nfs) = (who(engine), who(engine));
    let dirs = apart(engine, 4);
    let (first, parked, source, target) = (dirs[0], dirs[1], dirs[2], dirs[3]);
    park(engine, &mut changer, &mut nfs, first, parked);
    for round in 0..3 {
        assert_eq!(begin(engine, &mut changer, source, Key::default(), DIR_NAMES).0, TNL_OK);
        assert_eq!(begin(engine, &mut changer, target, Key::default(), DIR_NAMES).0, TNL_OK);
        let counts = [source, target].map(|ino| changes(engine, ino));
        assert_eq!(counts, [1, 1], "round {}", round);
        assert_eq!(deleg(engine, &mut nfs, source, 2), (TNL_OK, 0), "round {}", round);
        assert_eq!(end(engine, &mut changer, source, Key::default()), TNL_OK);
        assert_eq!(end(engine, &mut changer, target, Key::default()), TNL_OK);
        let status = begin(engine, &mut changer, parked, Key::default(), DIR_NAMES).0;
        assert_eq!((status, changes(engine, parked)), (TNL_BREAK_PENDING, 1), "round {}", round);
        engine.check().unwrap();
    }
    assert_eq!(end(engine, &mut changer, parked, Key::default()), TNL_OK);
    engine.check().unwrap();
}

/// S4.12: while both of a context's changes run, a third gets TNL_BUSY and
/// changes nothing, so it breaks no lease. Once one of them ends, it goes
/// on.
#[test]
fn a_third_change_beside_two_running_ones_is_refused() {
    let region = env("dirs-third");
    let engine = &region.engine;
    let (mut changer, mut holder) = (who(engine), who(engine));
    let dirs = apart(engine, 3);
    let lease = open(engine, &mut holder, &dlease(dirs[2], 9, CACHE_READ)).1;
    assert_eq!(lease.granted, CACHE_READ);
    for &ino in &dirs[..2] {
        assert_eq!(begin(engine, &mut changer, ino, Key::default(), DIR_NAMES).0, TNL_OK);
    }
    assert_eq!(begin(engine, &mut changer, dirs[2], Key::default(), DIR_NAMES).0, TNL_BUSY);
    assert_eq!([0, 1, 2].map(|i| changes(engine, dirs[i])), [1, 1, 0]);
    assert_eq!(grant(engine, dirs[2], 9).map(|g| g.0), Some(CACHE_READ));
    engine.check().unwrap();
    assert_eq!(end(engine, &mut changer, dirs[0], Key::default()), TNL_OK);
    assert_eq!(change(engine, &mut changer, dirs[2], Key::default(), DIR_NAMES), TNL_OK);
    assert_eq!(got(engine, &holder), vec![(CACHE_READ, 0, 0)]);
    assert_eq!(end(engine, &mut changer, dirs[1], Key::default()), TNL_OK);
    engine.check().unwrap();
}

/// Fills the event table for `caller` by emptying its cache of nodes and
/// taking every node past the high-water mark. The closure it returns
/// undoes that.
fn fill_nodes<'a>(engine: &'a SimEngine, caller: &Who) -> impl FnOnce() + 'a {
    let cache_len = &engine.cache(caller.caller.ctx).cache_len[TABLE_WAITER];
    let cached = cache_len.swap(0, Relaxed);
    let (count, table) =
        (engine.layout.tables[TABLE_WAITER].count, &engine.hdr().tables[TABLE_WAITER]);
    let base = table.high_water.load(Relaxed);
    for slot in base..count {
        engine.slot_hdr(TABLE_WAITER, slot).state.store(SLOT_USED, Relaxed);
    }
    table.high_water.store(count, Relaxed);
    move || {
        for slot in base..count {
            engine.slot_hdr(TABLE_WAITER, slot).state.store(SLOT_FREE, Relaxed);
        }
        table.high_water.store(base, Relaxed);
        cache_len.store(cached, Relaxed);
    }
}

/// S4.12 (MS-SMB2 3.3.1.4): the end of a change breaks the leases granted
/// while it ran. The open that granted such a lease kept an event node for
/// that break, so the end goes through with the event table full. A lease
/// that goes before the end frees its node.
#[test]
fn a_change_ends_with_the_event_table_full() {
    let region = env("dirs-full-end");
    let engine = &region.engine;
    let (mut holder, mut leaver, mut changer) = (who(engine), who(engine), who(engine));
    assert_eq!(begin(engine, &mut changer, 41, Key::default(), DIR_NAMES).0, TNL_OK);
    let kept = open(engine, &mut holder, &dlease(41, 10, CACHE_READ_HANDLE)).1;
    assert_eq!(kept.granted, CACHE_READ_HANDLE);
    let gone = open(engine, &mut leaver, &dlease(41, 11, CACHE_READ)).1;
    assert_eq!(gone.granted, CACHE_READ);
    assert_eq!(close(engine, &mut leaver, gone.handle).0, TNL_OK);
    engine.check().unwrap();
    let restore = fill_nodes(engine, &changer);
    assert_eq!(end(engine, &mut changer, 41, Key::default()), TNL_OK);
    restore();
    assert_eq!(got(engine, &holder), vec![(CACHE_READ_HANDLE, 0, EVF_ACK)]);
    assert!(got(engine, &leaver).is_empty());
    engine.check().unwrap();
}

/// S4.13, S4.4 (RFC 8881 10.4): no delegation is granted beside an open of
/// another key with delete access, which would have it recalled (S4.3). An
/// SMB2 open of the directory with DELETE may remove it at its close.
#[test]
fn no_delegation_beside_an_open_with_delete_access() {
    let region = env("dirs-delete-open");
    let engine = &region.engine;
    let (mut smb, mut nfs) = (who(engine), who(engine));
    let mut req = oreq(42, TNL_READ | TNL_DELETE, SHARE_ALL);
    req.flags |= OPEN_DIR;
    let handle = open(engine, &mut smb, &req).1.handle;
    assert_eq!(deleg(engine, &mut nfs, 42, 12), (TNL_OK, 0));
    assert_eq!(close(engine, &mut smb, handle).0, TNL_OK);
    assert_eq!(deleg(engine, &mut nfs, 42, 12), (TNL_OK, CACHE_READ));
    engine.check().unwrap();
}

/// S3.5, S4.13 (RFC 8881 10.9.2): a delete that a close hands over drops
/// the delegations of the directory, and the holder of each gets the break
/// to 0 marked as a timeout, so that the server can tell its client. S4.4
/// keeps a delegation from forming beside the open that deletes, so the
/// test places one there.
#[test]
fn a_dropped_delegation_tells_its_holder() {
    let region = env("dirs-dropped");
    let engine = &region.engine;
    let (mut smb, nfs) = (who(engine), who(engine));
    let mut req = oreq(43, TNL_DELETE, SHARE_ALL);
    req.flags |= OPEN_DIR | OPEN_DELETE_ON_CLOSE;
    req.cookie = 5;
    let handle = open(engine, &mut smb, &req).1.handle;
    let (bucket, stripe) = engine.file_place(&fid(43));
    let file = engine.find_file(0, bucket, &fid(43));
    let client = nfs_client(13);
    let mut txn = engine.begin(stripe, &nfs.caller);
    let grant = engine.new_grant(
        &mut txn,
        file,
        &nfs.caller,
        &client,
        &client,
        CACHE_READ,
        GRANT_FLAG_RECALL | GRANT_FLAG_DIR,
        0,
        0,
    );
    engine.dir_grants(&mut txn, stripe, true);
    assert!(txn.done() && grant != 0);
    let (status, closed) = close(engine, &mut smb, handle);
    assert_eq!((status, closed.flags), (TNL_OK, CLOSE_DELETE));
    assert_eq!(deleg_slot(engine, 43, 13), 0);
    assert_eq!(got(engine, &nfs), vec![(CACHE_READ, 0, EVF_TIMEOUT)]);
    assert_eq!(finish(engine, &mut smb, 43, 5), TNL_OK);
    engine.check().unwrap();
}
