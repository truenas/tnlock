// SPDX-License-Identifier: MIT
//! Tests of the crate against the built library (tests/client.sh). Each
//! test makes a region of its own with `serve`, so the owner of this
//! process in it ends when the test's last context drops.

use std::ffi::{c_char, c_int, CString};
use std::ops::ControlFlow;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::thread::sleep;
use std::time::{Duration, Instant};
use tnlock_client::*;

extern "C" {
    // tnl_shutdown is in tnlock_private.h, and the library exports it for
    // its tools and tests.
    fn tnl_shutdown(path: *const c_char) -> c_int;
}

/// RequestedOplockLevel for a lease (MS-SMB2 2.2.13).
const LEASE: u32 = 0xff;
/// OPEN4_SHARE_ACCESS_* and OPEN4_SHARE_DENY_* (RFC 8881 18.16.3).
const NFS_READ: u32 = 1;
const NFS_WRITE: u32 = 2;
const NFS_DENY_NONE: u32 = 0;
const NFS_DENY_READ: u32 = 1;
const NFS_DENY_WRITE: u32 = 2;
/// OPEN4_SHARE_ACCESS_WANT_NO_DELEG.
const NO_DELEG: u32 = 0x0400;

/// A region in a directory of its own with mode 0700 (S10.5). Dropping it
/// removes both.
struct Region {
    dir: PathBuf,
}

impl Region {
    fn new() -> Region {
        static REGIONS_MADE: AtomicU32 = AtomicU32::new(0);
        let number = REGIONS_MADE.fetch_add(1, Relaxed);
        let dir = PathBuf::from(format!("/dev/shm/tnl-client-{}-{number}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).expect("region directory");
        let region = Region { dir };
        let cfg = Config { max_files: 4096, max_procs: 8, ..Config::default() };
        serve(region.path(), &cfg).expect("serve");
        region
    }

    fn path(&self) -> PathBuf {
        self.dir.join("region")
    }

    fn attach(&self) -> Ctx {
        Ctx::attach(self.path()).expect("attach")
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        let region_path = CString::new(self.path().into_os_string().into_encoded_bytes()).unwrap();
        unsafe { tnl_shutdown(region_path.as_ptr()) };
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn file(ino: u64) -> FileId {
    FileId { fsid: 1, ino, ..FileId::default() }
}

fn key(hi: u64, lo: u64) -> Key {
    Key { hi, lo }
}

fn smb2(file_id: FileId, client: Key, access: u32, share: u32) -> Open<'static> {
    Open {
        client,
        ..Open::new(Kind::Smb2(Smb2Open { access, share, ..Smb2Open::default() }), file_id)
    }
}

/// The events that come within a second, as many as there are.
fn events(ctx: &mut Ctx) -> Vec<Event> {
    let mut buf = [Event::default(); 8];
    let count = ctx.events(&mut buf, 1000).expect("events");
    buf[..count].to_vec()
}

#[test]
fn share_modes_and_locks_refuse_what_the_rules_refuse() {
    let region = Region::new();
    let mut ctx = region.attach();
    let file_id = file(1);
    let writer = ctx
        .open(&smb2(file_id, key(1, 1), ACC_READ_DATA | ACC_WRITE_DATA, TNL_READ))
        .expect("first open");
    // The first open writes and does not share writing (S3.4).
    let err =
        ctx.open(&smb2(file_id, key(2, 2), ACC_WRITE_DATA, TNL_READ | TNL_WRITE)).unwrap_err();
    assert!(matches!(err, Error::SharingViolation), "{err}");
    assert_eq!(err.code(), TNL_SHARING_VIOLATION);
    let reader =
        ctx.open(&smb2(file_id, key(2, 2), ACC_READ_DATA, TNL_READ | TNL_WRITE)).expect("reader");

    let held = LockReq {
        handle: writer.handle,
        owner: 0xa,
        len: 100,
        flags: LK_EXCL,
        kind: LOCK_WINDOWS,
        ..LockReq::default()
    };
    ctx.lock(&held).expect("lock");
    // Another owner's read of the locked bytes meets the lock, and so does
    // that owner's own lock (S7.7, S7.8).
    let err = ctx.io_check(reader.handle, 0xb, 10, 20, false).unwrap_err();
    assert!(matches!(err, Error::LockConflict { .. }), "{err}");
    let want = LockReq { handle: reader.handle, owner: 0xb, off: 50, len: 10, ..held };
    match ctx.lock(&want) {
        Err(Error::LockConflict { conflict: Some(blocking) }) => {
            assert_eq!((blocking.owner, blocking.off, blocking.len), (0xa, 0, 100));
        }
        other => panic!("a conflict with the held lock, not {other:?}"),
    }
    ctx.unlock(&held).expect("unlock");
    assert!(matches!(ctx.unlock(&held), Err(Error::NotLocked)));
    ctx.io_check(reader.handle, 0xb, 10, 20, false).expect("a read once unlocked");
    // S7.1: an unknown lock kind is invalid.
    let err = ctx.lock(&LockReq { kind: 99, ..held }).unwrap_err();
    assert_eq!(err.code(), TNL_INVALID);

    assert_eq!(ctx.close(writer.handle).expect("close"), None);
    assert_eq!(ctx.close(reader.handle).expect("close"), None);
    assert!(matches!(ctx.close(reader.handle), Err(Error::NotFound)));
}

/// S7.7 (RFC 8881 18.10.3): a lock with `LK_WAIT` that waits for another
/// lock describes it, so that an NFS server can answer NFS4ERR_DENIED. A
/// lock that waits for a delegation's recall has no lock to describe.
#[test]
fn a_waiting_lock_describes_the_lock_in_its_way() {
    let region = Region::new();
    let (mut holder, mut waiter) = (region.attach(), region.attach());
    let nfs = |client: Key, ino: u64, access: u32| Open {
        client,
        ..Open::new(
            Kind::Nfs4(Nfs4Open { share_access: access, share_deny: NFS_DENY_NONE }),
            file(ino),
        )
    };
    let both = NFS_READ | NFS_WRITE | NO_DELEG;
    let held_open = holder.open(&nfs(key(1, 0), 110, both)).expect("holder's open");
    let waiting_open = waiter.open(&nfs(key(2, 0), 110, both)).expect("waiter's open");
    let held = LockReq {
        handle: held_open.handle,
        owner: 0xa,
        len: 100,
        flags: LK_EXCL,
        kind: LOCK_POSIX,
        ..LockReq::default()
    };
    holder.lock(&held).expect("lock");
    let wanted = LockReq {
        handle: waiting_open.handle,
        owner: 0xb,
        off: 50,
        len: 10,
        flags: LK_EXCL | LK_WAIT,
        ..held
    };
    let token = match waiter.lock(&wanted) {
        Err(Error::BreakPending { token, conflict: Some(lock), .. }) => {
            assert_eq!((lock.owner, lock.off, lock.len, lock.kind), (0xa, 0, 100, LOCK_POSIX));
            assert_ne!(lock.flags & LK_EXCL, 0);
            token
        }
        other => panic!("a wait that describes the held lock, not {other:?}"),
    };
    assert_ne!(token, 0);
    holder.unlock(&held).expect("unlock");
    assert!(events(&mut waiter).iter().any(|e| e.type_ == EV_RETRY && e.token == token));
    waiter.lock(&wanted).expect("the lock after the unlock");

    // A read delegation of another client is recalled before a lock (S7.6).
    let delegated = holder.open(&nfs(key(1, 0), 111, NFS_READ)).expect("delegation");
    assert_eq!(delegated.granted, CACHE_READ);
    let reader = waiter.open(&nfs(key(2, 0), 111, NFS_READ | NO_DELEG)).expect("reader");
    let recalling = LockReq { handle: reader.handle, off: 0, ..wanted };
    let err = waiter.lock(&recalling).unwrap_err();
    assert!(matches!(err, Error::BreakPending { conflict: None, .. }), "{err}");
    waiter.close(reader.handle).expect("close");
    holder.close(delegated.handle).expect("close");
    waiter.close(waiting_open.handle).expect("close");
    holder.close(held_open.handle).expect("close");
}

/// S3.6: an NFS4 OPEN of the same open-owner changes the open in place,
/// and OPEN_DOWNGRADE takes bits away (RFC 8881 9.7, 9.9, 18.18.3).
#[test]
fn an_nfs_open_is_upgraded_and_downgraded_in_place() {
    let region = Region::new();
    let mut ctx = region.attach();
    let file_id = file(4);
    // The opens ask for no delegation, which would cover the deny and make
    // the writer wait.
    let nfs = |access, deny| Open {
        client: key(7, 0),
        ..Open::new(
            Kind::Nfs4(Nfs4Open { share_access: access | NO_DELEG, share_deny: deny }),
            file_id,
        )
    };
    let nfs_open = ctx.open(&nfs(NFS_READ, NFS_DENY_NONE)).expect("open");
    let upgraded = ctx
        .open_upgrade(nfs_open.handle, 0, NFS_WRITE | NO_DELEG, NFS_DENY_WRITE)
        .expect("upgrade");
    assert_eq!(upgraded.handle, nfs_open.handle);
    let err =
        ctx.open(&smb2(file_id, key(2, 2), ACC_WRITE_DATA, TNL_READ | TNL_WRITE)).unwrap_err();
    assert!(matches!(err, Error::SharingViolation), "{err}");
    // The open's own deny of write meets a new OPEN that writes.
    let err = ctx.open_upgrade(nfs_open.handle, 0, NFS_WRITE, NFS_DENY_READ).unwrap_err();
    assert!(matches!(err, Error::SharingViolation), "{err}");
    let err = ctx.open_downgrade(nfs_open.handle, NFS_READ | NFS_WRITE, NFS_DENY_READ).unwrap_err();
    assert!(matches!(err, Error::Invalid), "{err}");
    ctx.open_downgrade(nfs_open.handle, NFS_READ, NFS_DENY_NONE).expect("downgrade");
    let writer =
        ctx.open(&smb2(file_id, key(2, 2), ACC_WRITE_DATA, TNL_READ | TNL_WRITE)).expect("writer");
    ctx.close(writer.handle).expect("close");
    ctx.close(nfs_open.handle).expect("close");
}

#[test]
fn a_lease_break_comes_as_an_event_and_its_ack_lets_the_open_through() {
    let region = Region::new();
    let (mut holder, mut opener) = (region.attach(), region.attach());
    let file_id = file(2);
    let full_caching = CACHE_READ | CACHE_WRITE | CACHE_HANDLE;
    let mut req =
        smb2(file_id, key(1, 1), ACC_READ_DATA | ACC_WRITE_DATA, TNL_READ | TNL_WRITE | TNL_DELETE);
    if let Kind::Smb2(smb2_open) = &mut req.kind {
        (smb2_open.oplock, smb2_open.lease_state, smb2_open.key) =
            (LEASE, full_caching, key(1, 0x1e));
    }
    let held = holder.open(&req).expect("lease open");
    assert_eq!(held.granted, full_caching);

    let mut req = smb2(file_id, key(2, 2), ACC_READ_DATA, TNL_READ | TNL_WRITE | TNL_DELETE);
    if let Kind::Smb2(smb2_open) = &mut req.kind {
        (smb2_open.oplock, smb2_open.lease_state, smb2_open.key) =
            (LEASE, CACHE_READ, key(2, 0x2e));
    }
    // Write caching must go first, and nothing is recorded meanwhile.
    let token = match opener.open(&req) {
        Err(Error::BreakPending { token, .. }) => token,
        other => panic!("a pending break, not {other:?}"),
    };
    assert_ne!(token, 0);

    // The holder's descriptor wakes for the break (S9.1).
    assert!(holder.event_fd().expect("descriptor").try_clone_to_owned().is_ok());
    let queued = events(&mut holder);
    let break_event = queued.iter().find(|e| e.type_ == EV_BREAK).expect("a break event");
    assert_eq!(
        (break_event.from, break_event.to, break_event.kind),
        (full_caching, CACHE_READ | CACHE_HANDLE, KIND_SMB2)
    );
    assert_ne!(break_event.flags & EVF_ACK, 0, "more than read caching needs an ack");
    holder.ack(break_event, break_event.to).expect("ack");
    assert!(matches!(holder.ack(break_event, break_event.to), Err(Error::NotBreaking)));

    // The opener's retry is due, and its open goes through (S9.3).
    let queued = events(&mut opener);
    assert!(queued.iter().any(|e| e.type_ == EV_RETRY && e.token == token), "{queued:?}");
    let got = opener.open(&req).expect("open after the ack");
    assert_eq!(got.granted, CACHE_READ);

    opener.close(got.handle).expect("close");
    holder.close(held.handle).expect("close");
}

#[test]
fn the_last_close_hands_over_the_delete_with_the_setters_path() {
    let region = Region::new();
    let mut ctx = region.attach();
    let file_id = file(3);
    let path = b"/mnt/tank/report.txt";
    let mut req =
        smb2(file_id, key(1, 1), ACC_READ_DATA | ACC_DELETE, TNL_READ | TNL_WRITE | TNL_DELETE);
    (req.flags, req.cookie, req.path) = (OPEN_DELETE_ON_CLOSE, 0x5001, path);
    let setter = ctx.open(&req).expect("delete on close");
    // A Windows open holds the delete back. An NFS4 one would not (S3.5).
    let req = smb2(file_id, key(2, 2), ACC_READ_DATA, TNL_READ | TNL_WRITE | TNL_DELETE);
    let other = ctx.open(&req).expect("SMB2 open");

    // S3.5: the setter's close makes the file delete pending.
    assert_eq!(ctx.close(setter.handle).expect("close"), None);
    assert!(matches!(ctx.open(&req), Err(Error::DeletePending)));
    let delete = ctx.close(other.handle).expect("last close").expect("a delete");
    assert_eq!((delete.cookie, delete.path.as_slice()), (0x5001, &path[..]));
    // No open reaches the file until the finish, after the unlink.
    assert!(matches!(ctx.open(&req), Err(Error::DeletePending)));
    ctx.close_finish(&file_id, delete.cookie).expect("finish");
    let again = ctx.open(&req).expect("the name is free");
    ctx.close(again.handle).expect("close");
}

/// S3.5 (MS-FSA 2.1.5.5 phase 1): a directory that the server found not
/// empty at the close of its delete-on-close open does not become delete
/// pending.
#[test]
fn a_directory_that_is_not_empty_stays_at_its_close() {
    let region = Region::new();
    let mut ctx = region.attach();
    let dir_id = file(4);
    let mut req = smb2(dir_id, key(1, 1), ACC_DELETE, TNL_READ | TNL_WRITE | TNL_DELETE);
    (req.flags, req.cookie) = (OPEN_DELETE_ON_CLOSE | OPEN_DIR, 0x5002);
    let opened = ctx.open(&req).expect("delete on close");
    assert_eq!(ctx.close_flags(opened.handle, CLOSE_NOT_EMPTY).expect("close"), None);
    let opened = ctx.open(&req).expect("not delete pending");
    let delete = ctx.close_flags(opened.handle, 0).expect("close").expect("a delete");
    assert_eq!(delete.cookie, 0x5002);
    ctx.close_finish(&dir_id, delete.cookie).expect("finish");
}

/// S6.2 (MS-SMB2 3.3.7.1, 3.3.5.6), S4.9 (MS-SMB2 3.3.5.16): a durable open
/// with handle caching becomes an orphan at the loss of its connection,
/// while its process goes on, and a reconnect takes it back. Another open
/// closes. A cancelled wait gets no retry.
#[test]
fn a_durable_open_becomes_an_orphan_while_its_process_goes_on() {
    let region = Region::new();
    let (mut server, mut other) = (region.attach(), region.attach());
    let file_id = file(5);
    let client = key(5, 5);
    let share = TNL_READ | TNL_WRITE | TNL_DELETE;
    let mut req = smb2(file_id, client, ACC_READ_DATA | ACC_WRITE_DATA, share);
    if let Kind::Smb2(smb2_open) = &mut req.kind {
        (smb2_open.oplock, smb2_open.lease_state, smb2_open.key) =
            (LEASE, CACHE_READ | CACHE_HANDLE, key(5, 0x5e));
    }
    (req.flags, req.cookie) = (OPEN_DURABLE, 0x5005);
    let opened = server.open(&req).expect("durable open");
    let both = CLOSE_ORPHAN | CLOSE_ORPHAN_ANY;
    assert!(matches!(server.close_orphan(opened.handle, both), Err(Error::Invalid)));
    assert_eq!(server.close_orphan(opened.handle, CLOSE_ORPHAN).expect("orphan"), Closed::Orphaned);
    assert_eq!(other.file_info(&file_id).expect("info").orphans, 1);
    let back = server.reconnect(KIND_SMB2, &client, 0x5005, None).expect("reconnect");
    assert_eq!(back.granted, CACHE_READ | CACHE_HANDLE);
    let plain = smb2(file(6), key(6, 6), ACC_READ_DATA, share);
    let opened = server.open(&plain).expect("open");
    assert_eq!(
        server.close_orphan(opened.handle, CLOSE_ORPHAN_ANY).expect("close"),
        Closed::Closed(None)
    );
    // A share conflict waits for the lease's handle caching to break, and
    // the wait is cancelled.
    let exclusive = smb2(file_id, key(7, 7), ACC_READ_DATA, 0);
    assert!(matches!(other.open(&exclusive), Err(Error::BreakPending { .. })));
    other.wait_cancel(&file_id).expect("cancel");
    assert!(matches!(other.wait_cancel(&file_id), Err(Error::NotFound)));
    server.close(back.handle).expect("close");
    assert!(events(&mut other).iter().all(|e| e.type_ != EV_RETRY));
}

/// S3.5: each close that hands over a delete gets its own file's path,
/// however the closes on one stripe combine. A combiner serves other
/// contexts' closes after its own, so its own path must be kept first.
#[test]
fn each_delete_close_gets_its_own_files_path() {
    let region = Region::new();
    let workers: Vec<_> = (0..8u64)
        .map(|thread_number| {
            let path = region.path();
            std::thread::spawn(move || {
                let mut ctx = Ctx::attach(path).expect("attach");
                for i in 0..3000u64 {
                    let ino = 10_000 + thread_number * 100_000 + i % 64;
                    let name = format!("/mnt/tank/{thread_number}/{i}");
                    let mut req = smb2(file(ino), key(thread_number, 1), ACC_DELETE, TNL_DELETE);
                    (req.flags, req.cookie, req.path) =
                        (OPEN_DELETE_ON_CLOSE, i + 1, name.as_bytes());
                    let handle = ctx.open(&req).expect("open").handle;
                    let delete = ctx.close(handle).expect("close").expect("a delete");
                    assert_eq!((delete.cookie, delete.path.as_slice()), (i + 1, name.as_bytes()));
                    ctx.close_finish(&file(ino), delete.cookie).expect("finish");
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().expect("a worker");
    }
}

/// S6.6: a server keeps the open of a client whose lease ran out for as long
/// as it says, and hears when that open is gone.
#[test]
fn a_server_hears_when_an_open_it_kept_is_gone() {
    let region = Region::new();
    let mut ctx = region.attach();
    let (client, file_id) = (key(4, 4), file(9));
    let kind = Kind::Nfs4(Nfs4Open { share_access: NFS_READ, share_deny: NFS_DENY_NONE });
    let mut req = Open { client, cookie: 6, ..Open::new(kind, file_id) };
    req.flags = OPEN_DURABLE;
    let kept = ctx.open(&req).expect("durable open");
    ctx.orphan_expired(kept.handle, 100).expect("the open is kept");
    // The open's own `durable_ms` is a minute.
    let deadline = Instant::now() + Duration::from_secs(10);
    let gone = loop {
        if let Some(event) = events(&mut ctx).into_iter().find(|e| e.type_ == EV_PURGED) {
            break event;
        }
        assert!(Instant::now() < deadline, "the open outlived its time");
        sleep(Duration::from_millis(10));
    };
    assert_eq!((gone.file, gone.client, gone.token), (file_id, client, 6));
}

#[test]
fn a_durable_open_outlives_its_owner_and_comes_back() {
    let region = Region::new();
    let file_id = file(4);
    let client = key(4, 4);
    let mut req = Open {
        client,
        cookie: 5,
        blob: b"record",
        owner_data: b"request 3",
        ..Open::new(
            Kind::Nfs4(Nfs4Open { share_access: NFS_READ, share_deny: NFS_DENY_NONE }),
            file_id,
        )
    };
    req.flags = OPEN_DURABLE | OPEN_PERSIST;
    // This is the only context of this process in the region, so dropping
    // it ends the owner. The durable open stays an orphan (S1.5, S6.2).
    region.attach().open(&req).expect("durable open");

    let mut ctx = region.attach();
    assert_eq!(ctx.file_info(&file_id).expect("info").orphans, 1);
    let kept = ctx.orphan_get(KIND_NFS4, &client, 5).expect("orphan");
    assert_eq!(
        (kept.blob.as_slice(), kept.owner_data.as_slice()),
        (&b"record"[..], &b"request 3"[..])
    );
    // A cookie names an open only within its protocol (S6.1).
    assert!(matches!(ctx.reconnect(KIND_SMB2, &client, 5, None), Err(Error::NotFound)));
    // The reconnect gives the open new owner data, and its result holds the
    // orphan's (S6.4).
    let back = ctx.reconnect(KIND_NFS4, &client, 5, Some(b"request 4")).expect("reconnect");
    assert_eq!(
        (back.file, back.blob.as_slice(), back.owner_data.as_slice()),
        (file_id, &b"record"[..], &b"request 3"[..])
    );
    assert_eq!(ctx.file_info(&file_id).expect("info").orphans, 0);
    // Dropping the context ends the owner again, and the orphan keeps the
    // new owner data.
    drop(ctx);
    let mut ctx = region.attach();
    assert_eq!(ctx.orphan_get(KIND_NFS4, &client, 5).expect("orphan").owner_data, b"request 4");
    let back = ctx.reconnect(KIND_NFS4, &client, 5, None).expect("reconnect");
    ctx.close(back.handle).expect("close");
}

#[test]
fn records_keep_values_by_key_and_by_file() {
    let region = Region::new();
    let mut ctx = region.attach();
    let record_key = key(7, 7);
    ctx.rec_put(1, &record_key, b"value", 0).expect("put");
    assert_eq!(ctx.rec_get(1, &record_key).expect("get"), b"value");
    assert!(matches!(ctx.rec_put(1, &record_key, b"again", REC_CREATE), Err(Error::Exists)));
    ctx.rec_put_file(1, &file(9), b"by file", REC_OWNED).expect("put by file");
    assert_eq!(ctx.rec_get_file(1, &file(9)).expect("get by file"), b"by file");
    ctx.rec_del(1, &record_key).expect("del");
    assert!(matches!(ctx.rec_get(1, &record_key), Err(Error::NotFound)));
    ctx.rec_del_file(1, &file(9)).expect("del by file");
}

#[test]
fn listings_show_opens_locks_records_and_processes() {
    let region = Region::new();
    let mut ctx = region.attach();
    ctx.set_tag(b"smb").expect("tag");
    let mut handles = Vec::new();
    for ino in [10, 11] {
        let mut req = smb2(file(ino), key(1, 1), ACC_READ_DATA, TNL_READ);
        (req.path, req.tag, req.owner_data) = (b"/mnt/tank/listed", b"alice", b"slot 7");
        handles.push(ctx.open(&req).expect("open").handle);
    }
    let lock_req = LockReq {
        handle: handles[0],
        owner: 0xa,
        len: 10,
        flags: LK_EXCL,
        kind: LOCK_WINDOWS,
        ..LockReq::default()
    };
    ctx.lock(&lock_req).expect("lock");
    ctx.rec_put(NS_SESSION, &key(0, 0x5e55), b"session", REC_OWNED).expect("record");

    let (mut files, mut opens, mut locks) = (0, 0, 0);
    ctx.forall(LIST_OPENS | LIST_LOCKS, None, |view| {
        files += 1;
        for open_view in view.opens() {
            assert_eq!(
                (open_view.path(), open_view.tag(), open_view.owner_tag(), open_view.owner_data()),
                (&b"/mnt/tank/listed"[..], &b"alice"[..], &b"smb"[..], &b"slot 7"[..])
            );
            assert_eq!(open_view.access, ACC_READ_DATA);
            opens += 1;
        }
        locks += view.locks().count();
        ControlFlow::Continue(())
    })
    .expect("forall");
    assert_eq!((files, opens, locks), (2, 2, 1));

    // A walk stops when its closure says so.
    let mut seen = 0;
    ctx.forall(0, None, |_| {
        seen += 1;
        ControlFlow::Break(())
    })
    .expect("stopped walk");
    assert_eq!(seen, 1);

    let mut mine = 0;
    ctx.proc_forall(|process| {
        if process.flags & PI_SELF != 0 {
            assert_eq!(
                (process.pid as u32, process.owner_tag()),
                (std::process::id(), &b"smb"[..])
            );
            mine += 1;
        }
        ControlFlow::Continue(())
    })
    .expect("processes");
    assert_eq!(mine, 1);
    let mut values = Vec::new();
    ctx.rec_forall(NS_SESSION, None, |record| {
        values.push(record.val().to_vec());
        ControlFlow::Continue(())
    })
    .expect("records");
    assert_eq!(values, [b"session".to_vec()]);
    let mut count = 0;
    ctx.file_locks(&file(10), |lock_view| {
        assert_eq!((lock_view.owner, lock_view.len), (0xa, 10));
        count += 1;
        ControlFlow::Continue(())
    })
    .expect("locks");
    assert_eq!(count, 1);

    for open_handle in handles {
        ctx.close(open_handle).expect("close");
    }
}

#[test]
fn a_panic_in_a_walk_reaches_the_caller_and_the_context_still_works() {
    let region = Region::new();
    let mut ctx = region.attach();
    let handle =
        ctx.open(&smb2(file(20), key(1, 1), ACC_READ_DATA, TNL_READ)).expect("open").handle;
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = ctx.forall(0, None, |_| panic!("in the walk"));
    }));
    assert!(caught.is_err());
    let mut count = 0;
    ctx.forall(0, None, |_| {
        count += 1;
        ControlFlow::Continue(())
    })
    .expect("a walk after the panic");
    assert_eq!(count, 1);
    ctx.close(handle).expect("close");
}

#[test]
fn a_context_moves_to_another_thread() {
    let region = Region::new();
    let mut ctx = region.attach();
    let handle =
        ctx.open(&smb2(file(30), key(1, 1), ACC_READ_DATA, TNL_READ)).expect("open").handle;
    // S1.2 and S1.4: one thread at a time uses a context, and the handle
    // belongs to the process.
    let mut ctx = std::thread::spawn(move || {
        ctx.io_check(handle, 1, 0, 1, false).expect("check on another thread");
        ctx
    })
    .join()
    .expect("thread");
    ctx.close(handle).expect("close");
}

#[test]
fn a_stream_hash_names_one_stream() {
    assert_eq!(stream_hash(b"x:$DATA"), stream_hash(b"x:$DATA"));
    assert_ne!(stream_hash(b"x:$DATA"), stream_hash(b"y:$DATA"));
}

/// S3.8 (RFC 8881 9, MS-FSA 2.1.5.1.1): a server reserves a name before it
/// makes it. Another thread's open of the name waits for the creator's
/// open, and then meets its share modes.
#[test]
fn an_open_of_a_name_in_creation_waits_for_the_creator() {
    let region = Region::new();
    let (mut creator, mut opener) = (region.attach(), region.attach());
    let dir = file(40);
    let reserved = name_key(&dir, "Résumé.txt".as_bytes(), NAME_CASELESS);
    assert_eq!(reserved, name_key(&dir, "RÉSUMÉ.TXT".as_bytes(), NAME_CASELESS));
    creator.create_begin(reserved).expect("reserve");
    let mut req = smb2(file(41), key(2, 2), ACC_READ_DATA | ACC_WRITE_DATA, TNL_READ | TNL_WRITE);
    req.name_key = reserved;
    let Err(Error::BreakPending { token, .. }) = opener.open(&req) else {
        panic!("the open did not wait for the creator");
    };
    let mut create_req = smb2(file(41), key(1, 1), ACC_READ_DATA | ACC_WRITE_DATA, TNL_READ);
    (create_req.flags, create_req.name_key) = (OPEN_CREATED, reserved);
    let made = creator.open(&create_req).expect("the creator's open");
    assert!(events(&mut opener).iter().any(|e| e.type_ == EV_RETRY && e.token == token));
    assert!(matches!(opener.open(&req), Err(Error::SharingViolation)));
    assert!(matches!(creator.create_end(reserved), Err(Error::NotFound)), "the open ended it");
    creator.close(made.handle).expect("close");
}

/// S4.12 (MS-SMB2 3.3.1.4): a change in a directory breaks its other
/// leases to none, and spares the lease whose key the change names.
#[test]
fn a_change_in_a_directory_breaks_its_other_leases() {
    let region = Region::new();
    let (mut other, mut changer) = (region.attach(), region.attach());
    let dir = file(50);
    let lease = |client: Key, key_number: u64| Open {
        flags: OPEN_DIR,
        client,
        ..Open::new(
            Kind::Smb2(Smb2Open {
                access: ACC_READ_DATA,
                share: TNL_READ | TNL_WRITE | TNL_DELETE,
                oplock: 0xff,
                key: key(key_number, key_number),
                lease_state: CACHE_READ,
                ..Smb2Open::default()
            }),
            dir,
        )
    };
    let other_lease = other.open(&lease(key(1, 1), 7)).expect("other's lease");
    let own_lease = changer.open(&lease(key(2, 2), 8)).expect("changer's lease");
    assert_eq!((other_lease.granted, own_lease.granted), (CACHE_READ, CACHE_READ));
    changer.dir_change(&dir, Some(&key(8, 8)), DIR_NAMES).expect("change");
    changer.dir_change_end(&dir, Some(&key(8, 8))).expect("end");
    assert!(events(&mut other).iter().any(|e| e.type_ == EV_BREAK && e.to == 0));
    let mut buf = [Event::default(); 4];
    assert_eq!(changer.events(&mut buf, 0).expect("events"), 0, "the changer's own lease broke");
    other.close(other_lease.handle).expect("close");
    changer.close(own_lease.handle).expect("close");
}

/// S3.9 (MS-FSA 2.1.4.2): before a directory's rename, the handle caching
/// of a lease below breaks, and the rename waits until it is back. A moved
/// path counts at its new place.
#[test]
fn opens_below_a_directory_break_and_count() {
    let region = Region::new();
    let (mut holder, mut renamer) = (region.attach(), region.attach());
    let lease = Open {
        client: key(1, 1),
        path: b"/s/d/a",
        ..Open::new(
            Kind::Smb2(Smb2Open {
                access: ACC_READ_DATA,
                share: TNL_READ | TNL_WRITE | TNL_DELETE,
                oplock: 0xff,
                key: key(1, 1),
                lease_state: CACHE_READ | CACHE_HANDLE,
                ..Smb2Open::default()
            }),
            file(60),
        )
    };
    let leased = holder.open(&lease).expect("holder's lease");
    assert_eq!(leased.granted, CACHE_READ | CACHE_HANDLE);
    let Err(Error::BreakPending { token, .. }) = renamer.open_below(b"/s/d", BELOW_BREAK) else {
        panic!("the check did not wait for the ack");
    };
    assert!(events(&mut holder).iter().any(|e| e.type_ == EV_BREAK && e.to == CACHE_READ));
    holder.close(leased.handle).expect("close");
    assert!(events(&mut renamer).iter().any(|e| e.type_ == EV_RETRY && e.token == token));
    assert_eq!(renamer.open_below(b"/s/d", BELOW_BREAK).expect("count"), 0);
    let other_open = holder
        .open(&Open { path: b"/s/d/b", ..smb2(file(61), key(1, 1), ACC_READ_DATA, TNL_READ) })
        .expect("open");
    assert_eq!(renamer.open_below(b"/s/d", 0).expect("count"), 1);
    renamer.path_moved(None, b"/s/d", b"/s/e", 0).expect("move");
    assert_eq!(renamer.open_below(b"/s/d", 0).expect("count"), 0);
    assert_eq!(renamer.open_below(b"/S/E", NAME_CASELESS).expect("count"), 1);
    holder.close(other_open.handle).expect("close");
}

/// S11.1: an open whose path the server looked up before a move gets
/// `Error::Moved`, and one looked up after opens. S3.9: a move into a
/// directory that another context holds waits for the hold.
#[test]
fn a_move_refuses_old_paths_and_waits_for_holds() {
    let region = Region::new();
    let (mut opener, mut renamer) = (region.attach(), region.attach());
    let seen = opener.moves();
    assert_ne!(seen, 0);
    renamer.path_moved(None, b"/s/m", b"/s/n", 0).expect("move");
    let req =
        Open { path: b"/s/m/f", moves: seen, ..smb2(file(80), key(1, 1), ACC_READ_DATA, TNL_READ) };
    assert!(matches!(opener.open(&req), Err(Error::Moved)));
    let moved = Open { path: b"/s/n/f", moves: opener.moves(), ..req };
    let opened = opener.open(&moved).expect("open after the lookup");
    assert!(matches!(opener.open_set_path(opened.handle, b"/s/m/g", seen), Err(Error::Moved)));
    let again = opener.moves();
    opener.open_set_path(opened.handle, b"/s/n/g", again).expect("path");
    assert_eq!(renamer.open_below(b"/s/p", BELOW_HOLD).expect("hold"), 0);
    let Err(Error::BreakPending { token, .. }) = opener.path_moving(&file(81), b"/s/p/h") else {
        panic!("the move did not wait for the hold");
    };
    renamer.open_below_end().expect("end");
    assert!(events(&mut opener).iter().any(|e| e.type_ == EV_RETRY && e.token == token));
    opener.path_moving(&file(81), b"/s/p/h").expect("announce");
    opener.path_moving(&file(81), b"").expect("end the announcement");
    opener.close(opened.handle).expect("close");
}

/// S3.9 (MS-FSA 2.1.5.15.12): a rename's hold makes another context's new
/// Windows open below the directory wait until the move ends the hold.
#[test]
fn a_rename_hold_makes_windows_opens_below_wait() {
    let region = Region::new();
    let (mut opener, mut renamer) = (region.attach(), region.attach());
    assert_eq!(renamer.open_below(b"/s/h", BELOW_HOLD).expect("hold"), 0);
    let req = Open { path: b"/s/h/f", ..smb2(file(70), key(1, 1), ACC_READ_DATA, TNL_READ) };
    let Err(Error::BreakPending { token, .. }) = opener.open(&req) else {
        panic!("the open did not wait for the rename");
    };
    renamer.path_moved(None, b"/s/h", b"/s/i", 0).expect("move");
    assert!(events(&mut opener).iter().any(|e| e.type_ == EV_RETRY && e.token == token));
    let moved = Open { path: b"/s/i/f", ..req };
    let opened = opener.open(&moved).expect("open after the rename");
    assert!(matches!(renamer.open_below_end(), Err(Error::NotFound)));
    opener.close(opened.handle).expect("close");
}

/// S3.9 (MS-FSA 2.1.5.15.12): a path set below a directory that another
/// context holds waits for the rename, as an open does. After the rename
/// the old lookup's path gets `Error::Moved`. A Windows open keeps a path,
/// so an empty one is invalid.
#[test]
fn a_path_set_below_a_held_directory_waits_for_the_rename() {
    let region = Region::new();
    let (mut opener, mut renamer) = (region.attach(), region.attach());
    let opened = opener.open(&smb2(file(90), key(1, 1), ACC_READ_DATA, TNL_READ)).expect("open");
    assert_eq!(renamer.open_below(b"/s/q", BELOW_HOLD).expect("hold"), 0);
    let seen = opener.moves();
    let Err(Error::BreakPending { token, .. }) =
        opener.open_set_path(opened.handle, b"/s/q/f", seen)
    else {
        panic!("the path went below the held directory");
    };
    assert_eq!(renamer.open_below(b"/s/q", 0).expect("count"), 0);
    renamer.path_moved(None, b"/s/q", b"/s/r", 0).expect("move");
    assert!(events(&mut opener).iter().any(|e| e.type_ == EV_RETRY && e.token == token));
    let old = opener.open_set_path(opened.handle, b"/s/q/f", seen);
    assert!(matches!(old, Err(Error::Moved)));
    let again = opener.moves();
    opener.open_set_path(opened.handle, b"/s/r/f", again).expect("path");
    assert!(matches!(opener.open_set_path(opened.handle, b"", 0), Err(Error::Invalid)));
    opener.close(opened.handle).expect("close");
}

/// S11.1: a path of up to `PATH_MAX` bytes is kept whole, and a delete
/// hands it back whole (S3.5). A longer one keeps its longest part that
/// ends at a `/`. A listing shows no path for it, and a hold still counts
/// it (S3.9). A hold of a directory past `PATH_MAX` is invalid.
#[test]
fn paths_past_path_max_are_cut() {
    fn deleting(ino: u64, path: &[u8]) -> Open<'_> {
        Open {
            path,
            flags: OPEN_DELETE_ON_CLOSE,
            ..smb2(file(ino), key(1, 1), ACC_READ_DATA | ACC_DELETE, TNL_READ | TNL_DELETE)
        }
    }
    let region = Region::new();
    let (mut opener, mut renamer) = (region.attach(), region.attach());
    let dir = format!("/s/{}", "d".repeat(4997));
    let whole = format!("{}/{}", dir, "f".repeat(8192 - dir.len() - 1));
    let longer = format!("{}/x/{}", dir, "g".repeat(4000));
    let kept = opener.open(&deleting(100, whole.as_bytes())).expect("open at PATH_MAX");
    let cut = opener.open(&deleting(101, longer.as_bytes())).expect("open past PATH_MAX");
    for (ino, path) in [(100, whole.as_bytes()), (101, &b""[..])] {
        let mut listed = Vec::new();
        opener
            .file_opens(&file(ino), |open_view| {
                listed.push(open_view.path().to_vec());
                ControlFlow::Continue(())
            })
            .expect("listing");
        assert_eq!(listed, [path], "file {ino}");
    }
    assert_eq!(renamer.open_below(dir.as_bytes(), 0).expect("count"), 2);
    let past = format!("{}/x/{}", dir, "g".repeat(8192 - dir.len()));
    assert!(matches!(renamer.open_below(past.as_bytes(), 0), Err(Error::Invalid)));
    let delete = opener.close(kept.handle).expect("close").expect("a delete");
    assert_eq!(delete.path, whole.as_bytes());
    opener.close_finish(&file(100), 0).expect("finish");
    let delete = opener.close(cut.handle).expect("close").expect("a delete");
    assert_eq!(delete.path, b"");
    opener.close_finish(&file(101), 0).expect("finish");
    assert_eq!(PATH_MAX, 8192);
}
