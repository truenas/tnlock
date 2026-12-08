// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check where a file and its streams sit. A stream goes in a
//! bucket of its file's group, which a hash keyed with the region's secret
//! picks. The group lies under the file's stripe. So a client cannot stack
//! a file's streams in one chain, and every check that needs all of a
//! file's streams walks the group under one stripe lock.

mod common;
use common::*;
use std::collections::HashSet;
use tnl_core::abi::*;
use tnl_core::req::OpenArgs;

/// Returns `count` streams of file `ino` that each sit in a bucket of their
/// own, apart from the file's bucket.
fn streams_apart(engine: &SimEngine, ino: u64, count: usize) -> Vec<u64> {
    let mut used = HashSet::from([engine.file_place(&fid(ino)).0]);
    (1u64..)
        .filter(|&s| used.insert(engine.file_place(&FileId { stream: s, ..fid(ino) }).0))
        .take(count)
        .collect()
}

fn stream(ino: u64, id: u64, access: u32, share: u32) -> OpenArgs {
    let mut req = oreq(ino, access, share);
    req.file.stream = id;
    req
}

#[test]
fn a_files_streams_spread_over_its_group_under_its_stripe() {
    let region = env("wk-spread");
    let engine = &region.engine;
    let (own, stripe) = engine.file_place(&fid(1));
    let mut seen = HashSet::new();
    for stream_id in 1..=256u64 {
        let (bucket, stream_stripe) = engine.file_place(&FileId { stream: stream_id, ..fid(1) });
        assert_eq!(stream_stripe, stripe, "stream {stream_id} is under the file's stripe");
        assert!(engine.group(own).contains(&bucket), "stream {stream_id} is in the file's group");
        seen.insert(bucket);
    }
    // Unless the hash is broken, 256 streams fill at least half of the 16
    // buckets.
    assert_eq!(engine.layout.group_buckets, 16);
    assert!(seen.len() >= 8, "{} buckets", seen.len());
}

/// S3.4 step 2 (MS-FSA 2.1.5.1.2.1): a delete open of the file meets the
/// opens of its streams, and a stream open meets the file's delete open,
/// wherever in the group they are.
#[test]
fn a_delete_open_and_stream_opens_meet_across_the_group() {
    let region = env("wk-delete");
    let engine = &region.engine;
    let (mut stream_opener, mut deleter) = (who(engine), who(engine));
    let ids = streams_apart(engine, 2, 2);
    let local_req = OpenReq {
        file: fid(2),
        ..OpenReq::local(LocalOpen { access: TNL_DELETE, ..LocalOpen::default() })
    };
    let mut delete_args = OpenArgs::default();
    assert_eq!(tnl_core::req::open_args(&local_req, &mut delete_args), TNL_OK);
    let handle = open(engine, &mut stream_opener, &stream(2, ids[0], TNL_READ, TNL_READ)).1.handle;
    assert_eq!(open(engine, &mut deleter, &delete_args).0, TNL_SHARING_VIOLATION);
    assert_eq!(close(engine, &mut stream_opener, handle).0, TNL_OK);
    assert_eq!(open(engine, &mut deleter, &delete_args).0, TNL_OK);
    assert_eq!(
        open(engine, &mut stream_opener, &stream(2, ids[1], TNL_READ, TNL_READ)).0,
        TNL_SHARING_VIOLATION
    );
    engine.check().unwrap();
}

/// S2.2: a file's counts, and its row in a listing, take in the opens of
/// its streams from every bucket of its group.
#[test]
fn a_files_counts_take_in_its_streams_across_the_group() {
    let region = env("wk-count");
    let engine = &region.engine;
    let mut caller = who(engine);
    let ids = streams_apart(engine, 3, 2);
    for &id in &ids {
        assert_eq!(open(engine, &mut caller, &stream(3, id, TNL_READ, SHARE_ALL)).0, TNL_OK);
    }
    assert_eq!(info(engine, &mut caller, 3).expect("the file's counts").stream_opens, 2);
    assert_eq!(open(engine, &mut caller, &oreq(3, TNL_READ, SHARE_ALL)).0, TNL_OK);
    let (mut cursor, mut row) = (Cursor::default(), None);
    let status = engine.forall(&caller.caller, 0, &mut cursor, &mut |entry| {
        if entry.file == fid(3) {
            row = Some(entry.info.stream_opens);
        }
        0
    });
    assert_eq!((status, row), (TNL_OK, Some(2)));
    engine.check().unwrap();
}

/// S10.7: the stream cap counts a file's streams in every bucket of its
/// group.
#[test]
fn the_stream_cap_counts_streams_across_the_group() {
    let region = env_cfg("wk-cap", |c| c.file_streams = 3);
    let engine = &region.engine;
    let mut caller = who(engine);
    let ids = streams_apart(engine, 4, 4);
    for &id in &ids[..3] {
        assert_eq!(open(engine, &mut caller, &stream(4, id, TNL_READ, SHARE_ALL)).0, TNL_OK);
    }
    assert_eq!(open(engine, &mut caller, &stream(4, ids[3], TNL_READ, SHARE_ALL)).0, TNL_RESOURCES);
}

/// Each region draws its own secret, so where streams and grants go
/// differs from region to region.
#[test]
fn each_region_keys_its_hashes_with_a_secret_of_its_own() {
    let (first_region, second_region) = (env("wk-sec1"), env("wk-sec2"));
    assert_ne!(first_region.engine.secret, second_region.engine.secret);
}

/// A stripe's buckets lie together, and every bucket is under one stripe.
#[test]
fn a_stripe_holds_its_buckets_together() {
    let region = env("wk-stripes");
    let engine = &region.engine;
    let mut count = 0;
    for stripe in 0..engine.layout.file_stripes {
        for bucket in engine.stripe_buckets(stripe) {
            assert_eq!(engine.bucket_stripe(bucket), stripe);
            count += 1;
        }
    }
    assert_eq!(count, engine.layout.file_bucket_mask + 1);
}

/// S3.5 (MS-FSA 2.1.5.5 phase 3): a delete-pending file waits for the
/// opens of its streams, in any bucket of its group. The last of them
/// hands over the file's delete with the setter's cookie, and the file's
/// state goes at the finish. Meanwhile the file and its streams take no
/// open (S5.3).
#[test]
fn a_delete_pending_file_waits_for_its_streams_opens() {
    let region = env("wk-wait");
    let engine = &region.engine;
    let mut caller = who(engine);
    let ids = streams_apart(engine, 5, 2);
    let mut delete_req = oreq(5, TNL_DELETE, SHARE_ALL);
    delete_req.flags = OPEN_DELETE_ON_CLOSE;
    delete_req.cookie = 77;
    let base = open(engine, &mut caller, &delete_req).1.handle;
    let first_stream = open(engine, &mut caller, &stream(5, ids[0], TNL_READ, SHARE_ALL)).1.handle;
    let second_stream = open(engine, &mut caller, &stream(5, ids[1], TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(close(engine, &mut caller, base).1.flags, 0);
    let file_info = info(engine, &mut caller, 5).expect("the file keeps its delete");
    assert_eq!(
        (file_info.flags, file_info.opens, file_info.stream_opens),
        (FILE_DELETE_PENDING, 0, 2)
    );
    assert_eq!(open(engine, &mut caller, &oreq(5, TNL_READ, SHARE_ALL)).0, TNL_DELETE_PENDING);
    assert_eq!(
        open(engine, &mut caller, &stream(5, ids[0], TNL_READ, SHARE_ALL)).0,
        TNL_DELETE_PENDING
    );
    assert_eq!(close(engine, &mut caller, first_stream).1.flags, 0);
    let (status, closed) = close(engine, &mut caller, second_stream);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE_FILE, 77));
    // The file is deleting, which its stream 0 names, until the finish.
    assert_eq!(info(engine, &mut caller, 5).unwrap().flags, FILE_DELETE_PENDING);
    assert_eq!(finish(engine, &mut caller, 5, 77), TNL_OK);
    assert!(info(engine, &mut caller, 5).is_none(), "the file's state went");
    engine.check().unwrap();
}

/// MS-FSA 2.1.5.5 phase 3: deleting the file deletes its streams, so the
/// file's delete covers a stream's own (S3.5).
#[test]
fn a_files_delete_covers_its_streams_own() {
    let region = env("wk-cover");
    let engine = &region.engine;
    let mut caller = who(engine);
    let id = streams_apart(engine, 6, 1)[0];
    let mut delete_req = oreq(6, TNL_DELETE, SHARE_ALL);
    delete_req.flags = OPEN_DELETE_ON_CLOSE;
    delete_req.cookie = 1;
    let base = open(engine, &mut caller, &delete_req).1.handle;
    let mut req = stream(6, id, TNL_DELETE, SHARE_ALL);
    req.flags = OPEN_DELETE_ON_CLOSE;
    req.cookie = 2;
    let stream_handle = open(engine, &mut caller, &req).1.handle;
    assert_eq!(close(engine, &mut caller, base).1.flags, 0);
    let (status, closed) = close(engine, &mut caller, stream_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE_FILE, 1));
    assert_eq!(finish(engine, &mut caller, 6, 1), TNL_OK);
    // Without a delete on the file, the stream's own close hands over its
    // own delete.
    let mut req = stream(6, id, TNL_DELETE, SHARE_ALL);
    req.flags = OPEN_DELETE_ON_CLOSE;
    req.cookie = 3;
    let stream_handle = open(engine, &mut caller, &req).1.handle;
    let (status, closed) = close(engine, &mut caller, stream_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE, 3));
    engine.check().unwrap();
}

/// S3.5, S6.3: a stream's last open may go some way other than a close,
/// and here it goes as a purged orphan. The purge hands the file's delete
/// to the registered context, as the close of that open would hand it to
/// its closer with TNL_CLOSE_DELETE_FILE.
#[test]
fn a_purged_last_stream_open_hands_over_its_files_delete() {
    let region = env("wk-purge");
    let engine = &region.engine;
    let (mut owner, mut deleter) = (who(engine), who(engine));
    assert_eq!(engine.delete_ctx(&deleter.caller, true), TNL_OK);
    let id = streams_apart(engine, 7, 1)[0];
    let mut req = lreq(7, TNL_READ, SHARE_ALL, 3, CACHE_READ_HANDLE);
    req.file.stream = id;
    req.flags = OPEN_DURABLE | OPEN_PERSIST;
    req.cookie = 9;
    assert_eq!(open(engine, &mut owner, &req).0, TNL_OK);
    engine.reap_owner(&deleter.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    let mut delete_req = oreq(7, TNL_DELETE, SHARE_ALL);
    (delete_req.flags, delete_req.cookie) = (OPEN_DELETE_ON_CLOSE, 5);
    let handle = open(engine, &mut deleter, &delete_req).1.handle;
    assert_eq!(
        close(engine, &mut deleter, handle).1.flags,
        0,
        "the stream's orphan holds the delete"
    );
    assert_eq!(info(engine, &mut deleter, 7).unwrap().flags, FILE_DELETE_PENDING);
    assert_eq!(
        engine.purge_orphan(&deleter.caller, &mut deleter.scratch, KIND_SMB2, &keys(3).0, 9),
        TNL_OK
    );
    let queued = events(engine, &deleter);
    assert_eq!(queued.len(), 1, "the purge passed the file's delete on");
    assert_eq!((queued[0].type_, queued[0].file, queued[0].token), (EV_DELETE, fid(7), 5));
    assert_eq!(open(engine, &mut deleter, &oreq(7, TNL_READ, SHARE_ALL)).0, TNL_DELETE_PENDING);
    assert_eq!(finish(engine, &mut deleter, 7, 5), TNL_OK);
    assert!(info(engine, &mut deleter, 7).is_none(), "the file's state went");
    engine.check().unwrap();
}

/// MS-FSA 2.1.5.5 phase 3: when a purge takes a delete-pending file's own
/// last open, the file keeps its delete while its streams have opens
/// (S3.5).
#[test]
fn a_purge_of_a_files_last_open_leaves_its_delete_to_its_streams() {
    let region = env("wk-keep");
    let engine = &region.engine;
    let (mut owner, mut other) = (who(engine), who(engine));
    let id = streams_apart(engine, 8, 1)[0];
    let mut req = lreq(8, TNL_DELETE, SHARE_ALL, 4, CACHE_READ_HANDLE);
    req.flags = OPEN_DURABLE | OPEN_PERSIST;
    req.cookie = 6;
    let handle = open(engine, &mut owner, &req).1.handle;
    let stream_handle = open(engine, &mut other, &stream(8, id, TNL_READ, SHARE_ALL)).1.handle;
    assert_eq!(set_delete(engine, &mut owner, handle, true).0, TNL_OK);
    engine.reap_owner(&other.caller, owner.caller.proc_, owner.caller.proc_gen, true);
    assert_eq!(
        engine.purge_orphan(&other.caller, &mut other.scratch, KIND_SMB2, &keys(4).0, 6),
        TNL_OK
    );
    assert_eq!(info(engine, &mut other, 8).unwrap().flags, FILE_DELETE_PENDING);
    let (status, closed) = close(engine, &mut other, stream_handle);
    assert_eq!((status, closed.flags, closed.delete_cookie), (TNL_OK, CLOSE_DELETE_FILE, 6));
    engine.check().unwrap();
}
