// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check the byte-range lock rules of SPEC.md S7. They cover
//! Windows and POSIX ranges, an owner's own locks, unlock order, breaks at
//! lock time, conflict descriptions and the I/O check.

mod common;
use common::*;
use tnl_core::abi::*;

use std::sync::atomic::Ordering::Relaxed;
const READ_WRITE: u32 = TNL_READ | TNL_WRITE;

/// S7.2 (MS-FSA 2.1.4.10): a zero-length Windows lock overlaps only a range
/// that holds both the byte before its offset and the byte at it.
#[test]
fn windows_zero_length_locks() {
    let region = env("zero");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (handle_a, handle_b) = (
        open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle,
        open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle,
    );
    // A zero-length lock at 10 overlaps a range that holds 9 and 10.
    assert_eq!(lock(engine, &mut owner_b, &lk(handle_b, 2, 10, 0, LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 5, 10, LK_EXCL)).0, TNL_LOCK_CONFLICT);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 10, 5, LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    // Two zero-length locks never overlap, and one at offset 0 overlaps
    // nothing.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 10, 0, LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle_b, 2, 0, 0, LK_EXCL)).0, TNL_OK);
    // Inside another owner's exclusive range, a zero-length lock conflicts.
    let (handle_a2, handle_b2) = (
        open(engine, &mut owner_a, &oreq(2, READ_WRITE, SHARE_ALL)).1.handle,
        open(engine, &mut owner_b, &oreq(2, READ_WRITE, SHARE_ALL)).1.handle,
    );
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a2, 5, 0, 100, LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle_b2, 6, 50, 0, 0)).0, TNL_LOCK_CONFLICT);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle_b2, 6, 100, 0, 0)).0, TNL_OK);
    // An exclusive zero-length lock stops I/O that holds both bytes around
    // it.
    assert_eq!(lock(engine, &mut owner_b, &lk(handle_b2, 6, 200, 0, LK_EXCL)).0, TNL_OK);
    assert_eq!(io(engine, &mut owner_a, handle_a2, 5, 199, 2, false), TNL_LOCK_CONFLICT);
    assert_eq!(io(engine, &mut owner_a, handle_a2, 5, 200, 2, true), TNL_OK);
    engine.check().unwrap();
}

/// S7.2 (MS-FSA 2.1.5.8, RFC 8881 18.10.3): a Windows range may reach the
/// last byte but not wrap past it. A POSIX range needs a length, and a
/// length of UINT64_MAX runs to the end.
#[test]
fn range_ends() {
    let region = env("ends");
    let engine = &region.engine;
    let mut owner_a = who(engine);
    let handle = open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    // A Windows range's last byte is off + len - 1.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle, 1, u64::MAX, 1, LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle, 2, 2, u64::MAX, 0)).0, TNL_RANGE);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle, 2, 1, u64::MAX, 0)).0, TNL_LOCK_CONFLICT);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle, 2, 0, u64::MAX, 0)).0, TNL_OK);
    // A POSIX length of 0 is invalid, and off + len must not pass 2^64 - 1.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle, 3, 5, 0, LK_POSIX)).0, TNL_INVALID);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle, 3, 1 << 63, 1 << 63, LK_POSIX)).0, TNL_RANGE);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle, 3, 0, 1, LK_POSIX | LK_MINE)).0, TNL_INVALID);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle, 3, 5, 0, LK_POSIX)), TNL_INVALID);
    // A length of UINT64_MAX runs to the end and meets the lock on the last
    // byte.
    assert_eq!(
        lock(engine, &mut owner_a, &lk(handle, 3, 100, u64::MAX, LK_POSIX | LK_EXCL)).0,
        TNL_LOCK_CONFLICT
    );
    let (_, res) = open(engine, &mut owner_a, &oreq(2, READ_WRITE, SHARE_ALL));
    assert_eq!(
        lock(engine, &mut owner_a, &lk(res.handle, 3, 100, u64::MAX, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(lock(engine, &mut owner_a, &lk(res.handle, 4, u64::MAX, 1, 0)).0, TNL_LOCK_CONFLICT);
    // A range error through another process's handle gives not found
    // (S7.9).
    let mut owner_b = who(engine);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle, 2, 2, u64::MAX, 0)).0, TNL_NOT_FOUND);
    engine.check().unwrap();
}

/// S7.3, S7.5 (MS-FSA 2.1.4.10, RFC 8881 9.3): an owner's exclusive Windows
/// lock conflicts with its own locks, while its shared lock may stack on
/// its own exclusive one. POSIX locks of one owner never conflict.
#[test]
fn own_shared_and_exclusive_locks() {
    let region = env("own");
    let engine = &region.engine;
    let mut owner = who(engine);
    let handle = open(engine, &mut owner, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    // An owner's exclusive lock over its own shared one conflicts.
    assert_eq!(lock(engine, &mut owner, &lk(handle, 1, 0, 10, 0)).0, TNL_OK);
    let (status, _, conflict) = lock(engine, &mut owner, &lk(handle, 1, 5, 5, LK_EXCL));
    assert_eq!((status, conflict), (TNL_LOCK_CONFLICT, lk(0, 1, 0, 10, LK_MINE)));
    // Over the owner's own exclusive lock, a shared lock is fine and an
    // exclusive one is not.
    assert_eq!(lock(engine, &mut owner, &lk(handle, 2, 20, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner, &lk(handle, 2, 20, 10, 0)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner, &lk(handle, 2, 25, 1, LK_EXCL)).0, TNL_LOCK_CONFLICT);
    // POSIX locks of one owner never conflict (S7.5).
    assert_eq!(lock(engine, &mut owner, &lk(handle, 3, 40, 10, LK_POSIX)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner, &lk(handle, 3, 45, 10, LK_POSIX | LK_EXCL)).0, TNL_OK);
    engine.check().unwrap();
}

/// S7.4 (MS-FSA 2.1.5.9): an unlock of a range with an exclusive and a
/// shared entry takes the exclusive one first. Entries stack, and each
/// unlock takes one.
#[test]
fn unlock_takes_the_exclusive_entry() {
    let region = env("unlock");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (handle_a, handle_b) = (
        open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle,
        open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle,
    );
    // With an exclusive and then a shared entry on one range, one unlock
    // takes the exclusive entry, so others may read but not write.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, 0)).0, TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 0, 10, false), TNL_LOCK_CONFLICT);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, 0)), TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 0, 10, false), TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 0, 10, true), TNL_LOCK_CONFLICT);
    // Entries stack, and each unlock takes one.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, 0)).0, TNL_OK);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, 0)), TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 0, 10, true), TNL_LOCK_CONFLICT);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, 0)), TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 0, 10, true), TNL_OK);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, 0)), TNL_NOT_LOCKED);
    // A zero-length entry unlocks by its own off and len.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 7, 0, LK_EXCL)).0, TNL_OK);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle_a, 1, 7, 1, 0)), TNL_NOT_LOCKED);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle_a, 1, 7, 0, 0)), TNL_OK);
    assert_eq!(info(engine, &mut owner_a, 1).unwrap().locks, 0);
    engine.check().unwrap();
}

/// S7.6, S4.9 (MS-FSA 2.1.5.8, MS-SMB2 3.3.1.4, RFC 8881 18.10.4): a lock
/// first breaks the caching of other keys. It waits for a delegation's
/// recall and for a grant with write caching, but not for a lease that
/// loses only read or handle caching. The locker's own key breaks nothing.
#[test]
fn a_lock_breaks_grants_first() {
    let region = env("lkbrk");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    // Read caching breaks to none without an ack, and the lock goes on.
    open(engine, &mut owner_a, &lreq(1, TNL_READ, SHARE_ALL, 1, CACHE_READ));
    let handle_b = open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut owner_b, &lk(handle_b, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ, 0, 0, 2)]);
    // Read and handle caching breaks to none with an ack. The locker
    // still does not wait.
    open(engine, &mut owner_a, &lreq(2, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE));
    let handle_b = open(engine, &mut owner_b, &oreq(2, READ_WRITE, SHARE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut owner_b, &lk(handle_b, 1, 0, 10, 0)).0, TNL_OK);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ_HANDLE, 0, EVF_ACK, 2)]);
    // A delegation is recalled first, so the locker waits and no lock is
    // taken.
    open(engine, &mut owner_a, &rreq(3, TNL_READ, SHARE_ALL, 7, CACHE_READ));
    let handle_b = open(engine, &mut owner_b, &oreq(3, TNL_READ, SHARE_ALL)).1.handle;
    let (status, token, _) = lock(engine, &mut owner_b, &lk(handle_b, 1, 0, 10, 0));
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(token, 0);
    assert_eq!(info(engine, &mut owner_b, 3).unwrap().locks, 0);
    assert_eq!(breaks(engine, &owner_a), vec![(CACHE_READ, 0, EVF_ACK, 2)]);
    assert_eq!(ack(engine, &mut owner_a, 3, 7, 0), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![token]);
    assert_eq!(lock(engine, &mut owner_b, &lk(handle_b, 1, 0, 10, 0)).0, TNL_OK);
    // The locker's own key breaks nothing.
    let handle_a =
        open(engine, &mut owner_a, &lreq(4, READ_WRITE, SHARE_ALL, 1, CACHE_ALL)).1.handle;
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, LK_EXCL)).0, TNL_OK);
    assert!(breaks(engine, &owner_a).is_empty());
    assert_eq!(grant(engine, 4, 1).map(|g| g.0), Some(CACHE_ALL));
    // The locker waits for a grant with write caching.
    let attribute_handle = open(engine, &mut owner_b, &oreq(4, 0, 0)).1.handle;
    assert_eq!(
        lock(engine, &mut owner_b, &lk(attribute_handle, 9, 20, 10, 0)).0,
        TNL_BREAK_PENDING
    );
    engine.check().unwrap();
}

/// S7.1, S7.7 (RFC 8881 18.10.2, 18.11.4): a lock's kind is Windows or
/// POSIX. LK_POSIX marks the lock slots and LK_MINE is an output, so
/// neither is a request flag.
#[test]
fn lock_kinds() {
    let region = env("kinds");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let handle_a = open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let handle_b = open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let base = lk(handle_a, 1, 0, 10, LK_EXCL);
    for bad in [
        LockReq { kind: 0, ..base },
        LockReq { kind: 3, ..base },
        LockReq { flags: LK_EXCL | LK_POSIX, ..base },
        LockReq { flags: LK_EXCL | LK_MINE, ..base },
    ] {
        assert_eq!(lock(engine, &mut owner_a, &bad).0, TNL_INVALID, "{:?}", bad);
        assert_eq!(unlock(engine, &mut owner_a, &bad), TNL_INVALID, "{:?}", bad);
        let mut out = LockReq::default();
        assert_eq!(
            engine.lock_test(&owner_a.caller, &mut owner_a.scratch, &bad, &mut out),
            TNL_INVALID
        );
        assert_eq!(
            engine.lock_test_file(&owner_a.caller, &mut owner_a.scratch, &fid(1), &bad, &mut out),
            TNL_INVALID
        );
    }
    // A conflict describes a POSIX lock by its kind, with LK_POSIX not in
    // its flags.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, LK_POSIX | LK_EXCL)).0, TNL_OK);
    let (status, _, conflict) = lock(engine, &mut owner_b, &lk(handle_b, 2, 5, 1, 0));
    assert_eq!((status, conflict.flags, conflict.kind), (TNL_LOCK_CONFLICT, LK_EXCL, LOCK_POSIX));
    engine.check().unwrap();
}

#[test]
fn conflict_descriptions() {
    let region = env("lktest");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b, mut owner_c) = (who(engine), who(engine), who(engine));
    let (handle_a, handle_b) = (
        open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle,
        open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle,
    );
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 11, 0, 10, LK_EXCL)).0, TNL_OK);
    // tnl_lock describes the conflict, and sets TNL_LK_MINE when the lock
    // is the caller's own process's.
    let (status, _, conflict) = lock(engine, &mut owner_b, &lk(handle_b, 12, 5, 1, 0));
    assert_eq!((status, conflict), (TNL_LOCK_CONFLICT, lk(0, 11, 0, 10, LK_EXCL)));
    let (status, _, conflict) = lock(engine, &mut owner_a, &lk(handle_a, 13, 5, 1, 0));
    assert_eq!((status, conflict), (TNL_LOCK_CONFLICT, lk(0, 11, 0, 10, LK_EXCL | LK_MINE)));
    let mut out = LockReq::default();
    assert_eq!(
        engine.lock_test(
            &owner_a.caller,
            &mut owner_a.scratch,
            &lk(handle_a, 13, 5, 1, 0),
            &mut out
        ),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(out, lk(0, 11, 0, 10, LK_EXCL | LK_MINE));
    // tnl_lock_test_file needs no open.
    let file_id = fid(1);
    assert_eq!(
        engine.lock_test_file(
            &owner_c.caller,
            &mut owner_c.scratch,
            &file_id,
            &lk(0, 99, 5, 1, LK_POSIX),
            &mut out
        ),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(out, lk(0, 11, 0, 10, LK_EXCL));
    assert_eq!(
        engine.lock_test_file(
            &owner_c.caller,
            &mut owner_c.scratch,
            &file_id,
            &lk(0, 99, 10, 5, LK_POSIX),
            &mut out
        ),
        TNL_OK
    );
    assert_eq!(
        engine.lock_test_file(
            &owner_c.caller,
            &mut owner_c.scratch,
            &file_id,
            &lk(0, 99, 0, 0, LK_POSIX),
            &mut out
        ),
        TNL_INVALID
    );
    assert_eq!(
        engine.lock_test_file(
            &owner_c.caller,
            &mut owner_c.scratch,
            &file_id,
            &lk(0, 99, 2, u64::MAX, 0),
            &mut out
        ),
        TNL_RANGE
    );
    // The test is made for the caller's process and the given owner.
    assert_eq!(
        engine.lock_test_file(
            &owner_a.caller,
            &mut owner_a.scratch,
            &file_id,
            &lk(0, 11, 0, 1, LK_EXCL),
            &mut out
        ),
        TNL_LOCK_CONFLICT
    );
    assert_eq!(
        engine.lock_test_file(
            &owner_a.caller,
            &mut owner_a.scratch,
            &file_id,
            &lk(0, 11, 0, 1, 0),
            &mut out
        ),
        TNL_OK
    );
    // A file without state has no locks, and the test gives it no state.
    assert_eq!(
        engine.lock_test_file(
            &owner_c.caller,
            &mut owner_c.scratch,
            &fid(2),
            &lk(0, 99, 0, 5, LK_EXCL),
            &mut out
        ),
        TNL_OK
    );
    assert!(info(engine, &mut owner_c, 2).is_none());
    engine.check().unwrap();
}

/// S7.8 (MS-FSA 2.1.4.10, MS-SMB2 2.2.26.1): the I/O check meets each lock
/// as its kind and mode say. A shared Windows lock stops every owner's
/// writes, and a shared POSIX lock stops only other owners' writes. Only
/// the owner of an exclusive lock reads and writes its range.
#[test]
fn io_check() {
    let region = env("io");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let (handle_a, handle_b) = (
        open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle,
        open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle,
    );
    // An owner's shared Windows lock stops its own writes but not its
    // reads.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 10, 0)).0, TNL_OK);
    assert_eq!(io(engine, &mut owner_a, handle_a, 1, 0, 10, true), TNL_LOCK_CONFLICT);
    assert_eq!(io(engine, &mut owner_a, handle_a, 1, 0, 10, false), TNL_OK);
    // It also stops other owners' writes.
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 5, 1, false), TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 5, 1, true), TNL_LOCK_CONFLICT);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 10, 5, true), TNL_OK);
    // A shared POSIX lock stops only other owners' writes.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 3, 20, 10, LK_POSIX)).0, TNL_OK);
    assert_eq!(io(engine, &mut owner_a, handle_a, 3, 20, 10, true), TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 25, 1, true), TNL_LOCK_CONFLICT);
    // The owner of an exclusive lock reads and writes, and other owners do
    // neither.
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 4, 40, 10, LK_EXCL)).0, TNL_OK);
    assert_eq!(io(engine, &mut owner_a, handle_a, 4, 40, 10, true), TNL_OK);
    assert_eq!(io(engine, &mut owner_a, handle_a, 5, 40, 10, false), TNL_LOCK_CONFLICT);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 45, 1, false), TNL_LOCK_CONFLICT);
    // Zero bytes touch no lock, and nothing past byte 2^64 - 1 is checked.
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, 45, 0, true), TNL_OK);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 6, u64::MAX, 1, LK_EXCL)).0, TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, u64::MAX - 1, 5, false), TNL_LOCK_CONFLICT);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, u64::MAX - 3, 3, false), TNL_OK);
    assert_eq!(io(engine, &mut owner_b, handle_b, 2, u64::MAX, u64::MAX, false), TNL_LOCK_CONFLICT);
    assert_eq!(io(engine, &mut owner_b, handle_a, 2, 0, 1, false), TNL_NOT_FOUND);
    engine.check().unwrap();
}

/// S7.8: the I/O check reads no lock-free count that an uncommitted
/// unlock has already lowered. Here the unlock rolls back, so an I/O check
/// made while it ran must wait and then see the lock. An I/O check after an
/// unlock that commits passes.
#[test]
fn an_unlock_shows_to_the_io_check_when_it_commits() {
    let region = env("io-unlock");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let handle_a = open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let handle_b = open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let lock_a = lk(handle_a, handle_a, 0, 100, LK_EXCL);
    assert_eq!(lock(engine, &mut owner_a, &lock_a).0, TNL_OK);
    assert!(!engine.io_fast(&owner_b.caller, handle_b), "the fast path passed a locked file");
    // owner_a's unlock runs but does not commit yet.
    let open_index = engine.my_open(&owner_a.caller, handle_a);
    let file = engine.open_s(open_index).file.load(Relaxed);
    let stripe = engine.file_place(&engine.file(file).id.get()).1;
    let mut txn = engine.begin(stripe, &owner_a.caller);
    engine.unlink_lock(&mut txn, file, engine.file(file).locks.load(Relaxed));
    assert!(
        !engine.io_fast(&owner_b.caller, handle_b),
        "the fast path passed a lock whose unlock had not committed"
    );
    std::thread::scope(|scope| {
        let caller_b = owner_b.caller;
        let waiter = scope.spawn(move || {
            let mut scratch = tnl_core::Scratch::new();
            engine.io_check(&caller_b, &mut scratch, handle_b, handle_b, 0, 10, true)
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!waiter.is_finished(), "the I/O check did not wait for the unlock");
        txn.set_failed(true);
        assert!(!txn.done());
        assert_eq!(
            waiter.join().unwrap(),
            TNL_LOCK_CONFLICT,
            "the I/O check missed the lock the unlock left"
        );
    });
    assert_eq!(io(engine, &mut owner_b, handle_b, handle_b, 0, 10, true), TNL_LOCK_CONFLICT);
    assert_eq!(unlock(engine, &mut owner_a, &lock_a), TNL_OK);
    assert!(engine.io_fast(&owner_b.caller, handle_b), "the committed unlock did not show");
    assert_eq!(io(engine, &mut owner_b, handle_b, handle_b, 0, 10, true), TNL_OK);
    engine.check().unwrap();
}

/// S7.6, S4.7, S5.1, S9.3: a call that must wait for a break gets
/// TNL_BREAK_PENDING whether or not its caller gave a place for the token,
/// and either way its context is told when to retry, as a lock that waits
/// for a lock (LK_WAIT) is.
#[test]
fn a_wait_without_a_token_still_hears_when_to_retry() {
    let region = env("lock-notoken");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let mut token = 0;
    // In each case owner_a's grant must break first, and owner_b gives no place
    // for the token.
    let mut waits =
        |ino: u64, lease: u32, access: u32, call: &dyn Fn(&mut Who, u64, &mut u64) -> i32| {
            open(engine, &mut owner_a, &lreq(ino, TNL_READ, SHARE_ALL, ino, lease));
            let (status, res) = open(engine, &mut owner_b, &oreq(ino, access, SHARE_ALL));
            assert_eq!(status, TNL_OK, "file {ino}");
            let handle_b = res.handle;
            assert_eq!(call(&mut owner_b, handle_b, &mut token), TNL_BREAK_PENDING);
            let target = breaks(engine, &owner_a)[0].1;
            assert_eq!(ack(engine, &mut owner_a, ino, ino, target), TNL_OK);
            assert_eq!(
                retries(engine, &owner_b).len(),
                1,
                "the waiting context of file {ino} was not told to retry"
            );
            assert_eq!(call(&mut owner_b, handle_b, &mut token), TNL_OK);
        };
    waits(1, CACHE_ALL, 0, &|owner, handle, token| {
        engine.lock(
            &owner.caller,
            &mut owner.scratch,
            &lk(handle, 1, 0, 10, LK_EXCL),
            false,
            token,
            &mut LockReq::default(),
        )
    });
    waits(2, CACHE_ALL, 0, &|owner, handle, token| {
        engine.brk(&owner.caller, &mut owner.scratch, handle, BREAK_DATA, false, token)
    });
    waits(3, CACHE_READ_HANDLE, TNL_READ | TNL_DELETE, &|owner, handle, token| {
        engine.set_delete(&owner.caller, &mut owner.scratch, handle, true, false, token)
    });
    engine.check().unwrap();
}

/// S9.3: a context's waits on one file share a token, and one
/// TNL_EV_RETRY serves them all. When they retry, the one that must still
/// wait gets a new token, and its retry comes in turn.
#[test]
fn one_retry_serves_every_wait_with_the_token() {
    let region = env("lock-shared-token");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let handle_a = open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let handle_b = open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let (lock_low, lock_high) =
        (lk(handle_a, 1, 0, 10, LK_EXCL), lk(handle_a, 1, 100, 10, LK_EXCL));
    assert_eq!(lock(engine, &mut owner_a, &lock_low).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_a, &lock_high).0, TNL_OK);
    let (wait_low, wait_high) =
        (lk(handle_b, 2, 0, 10, LK_EXCL | LK_WAIT), lk(handle_b, 2, 100, 10, LK_EXCL | LK_WAIT));
    let (status_low, token_low, _) = lock(engine, &mut owner_b, &wait_low);
    let (status_high, token_high, _) = lock(engine, &mut owner_b, &wait_high);
    assert_eq!((status_low, status_high), (TNL_BREAK_PENDING, TNL_BREAK_PENDING));
    assert_eq!(token_low, token_high, "two waits on one file have two tokens");
    assert_eq!(unlock(engine, &mut owner_a, &lock_low), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![token_low]);
    // The retry serves both waits.
    assert_eq!(lock(engine, &mut owner_b, &wait_low).0, TNL_OK);
    let (status, new_token, _) = lock(engine, &mut owner_b, &wait_high);
    assert_eq!(status, TNL_BREAK_PENDING);
    assert_ne!(new_token, token_low);
    assert_eq!(unlock(engine, &mut owner_a, &lock_high), TNL_OK);
    assert_eq!(retries(engine, &owner_b), vec![new_token]);
    assert_eq!(lock(engine, &mut owner_b, &wait_high).0, TNL_OK);
    engine.check().unwrap();
}

/// S7.2, S7.5 at the top of the range: byte 2^64-1 is held only by a lock
/// to the end. A lock that stops one byte short of it, as an unlock or a
/// merge can leave, must not read back as one to the end.
#[test]
fn a_range_one_byte_short_of_the_end_stays_short() {
    let region = env("lock-top");
    let engine = &region.engine;
    let (mut owner_a, mut owner_b) = (who(engine), who(engine));
    let handle_a = open(engine, &mut owner_a, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let handle_b = open(engine, &mut owner_b, &oreq(1, READ_WRITE, SHARE_ALL)).1.handle;
    let top = lk(handle_b, 2, u64::MAX, u64::MAX, LK_POSIX | LK_EXCL);
    // An unlock of the last byte leaves [0, 2^64-1).
    assert_eq!(
        lock(engine, &mut owner_a, &lk(handle_a, 1, 0, u64::MAX, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(
        unlock(engine, &mut owner_a, &lk(handle_a, 1, u64::MAX, u64::MAX, LK_POSIX)),
        TNL_OK
    );
    assert_eq!(lock(engine, &mut owner_b, &top).0, TNL_OK, "the unlock removed nothing");
    assert_eq!(
        lock(engine, &mut owner_b, &lk(handle_b, 2, u64::MAX - 1, 1, LK_POSIX | LK_EXCL)).0,
        TNL_LOCK_CONFLICT
    );
    assert_eq!(
        lock(engine, &mut owner_b, &lk(handle_b, 2, 0, 1, LK_POSIX | LK_EXCL)).0,
        TNL_LOCK_CONFLICT
    );
    assert_eq!(unlock(engine, &mut owner_b, &top), TNL_OK);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle_a, 1, 0, u64::MAX, LK_POSIX)), TNL_OK);
    // Two abutting locks merge to the same range.
    assert_eq!(
        lock(engine, &mut owner_a, &lk(handle_a, 1, 0, 1 << 63, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(
        lock(engine, &mut owner_a, &lk(handle_a, 1, 1 << 63, (1 << 63) - 1, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(lock(engine, &mut owner_b, &top).0, TNL_OK, "the merge took the last byte");
    assert_eq!(
        lock(engine, &mut owner_b, &lk(handle_b, 2, 1 << 62, 1, LK_POSIX | LK_EXCL)).0,
        TNL_LOCK_CONFLICT
    );
    // A lock inside merges again, and the last byte stays free.
    assert_eq!(unlock(engine, &mut owner_b, &top), TNL_OK);
    assert_eq!(lock(engine, &mut owner_a, &lk(handle_a, 1, 5, 10, LK_POSIX | LK_EXCL)).0, TNL_OK);
    assert_eq!(lock(engine, &mut owner_b, &top).0, TNL_OK);
    assert_eq!(unlock(engine, &mut owner_b, &top), TNL_OK);
    // A lock to the end takes the last byte.
    assert_eq!(
        lock(engine, &mut owner_a, &lk(handle_a, 1, 7, u64::MAX, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    assert_eq!(lock(engine, &mut owner_b, &top).0, TNL_LOCK_CONFLICT);
    assert_eq!(unlock(engine, &mut owner_a, &lk(handle_a, 1, 0, u64::MAX, LK_POSIX)), TNL_OK);
    assert_eq!(
        lock(engine, &mut owner_b, &lk(handle_b, 2, 0, u64::MAX, LK_POSIX | LK_EXCL)).0,
        TNL_OK
    );
    engine.check().unwrap();
}
