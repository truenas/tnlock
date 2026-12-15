// SPDX-License-Identifier: LGPL-3.0-or-later
//! A combiner runs only the requests that the library posts, which are
//! opens, closes, locks and unlocks (mbox.rs). Each test posts a request
//! while another context holds the file's stripe, so that the combiner,
//! not the poster, runs it.

mod common;
use common::*;
use tnl_core::abi::*;
use tnl_core::layout::*;
use tnl_core::mbox::{get, put, FIRST_RESULT, MBOX_WORDS, NAMES_WORD, OPCODE_CLOSE, OPCODE_OPEN};
use tnl_core::{Caller, Scratch};

/// What a combiner left in a posted mailbox.
struct Served {
    status: i32,
    words: [u64; MBOX_WORDS],
}

/// The contexts of a post. One holds the stripe, one combines and one posts.
struct Roles {
    holder: Caller,
    combiner: Caller,
    poster: Caller,
}

fn roles(engine: &SimEngine) -> Roles {
    Roles { holder: who(engine).caller, combiner: who(engine).caller, poster: who(engine).caller }
}

/// Posts request `opcode`, which `encode` writes, on stripe `stripe`, so
/// that the combiner serves it. It returns what the combiner left, or None
/// if the poster ran the request itself.
fn served(
    engine: &SimEngine,
    roles: &Roles,
    stripe: u32,
    opcode: u32,
    encode: &dyn Fn(&mut Payload),
) -> Option<Served> {
    let Roles { holder, combiner, poster } = roles;
    served_by_a_combiner(engine, (holder, combiner, poster), stripe, || {
        let mut scratch = Scratch::new();
        let mut found = None;
        let status = engine.combine(
            poster,
            &mut scratch,
            stripe,
            opcode,
            &mut |_: &Caller, _: &mut Scratch| TNL_OK,
            encode,
            &mut |status: i32, body: &Payload| {
                found = Some(Served { status, words: body.words });
            },
        );
        found.inspect(|served| assert_eq!(served.status, status))
    })
}

/// An opcode that the library never posts is refused, whatever its number,
/// since a peer can write any word of its own mailbox.
#[test]
fn a_combiner_refuses_an_opcode_that_nothing_posts() {
    let region = env("mbox-opcode");
    let engine = &region.engine;
    let roles = roles(engine);
    let stripe = engine.file_place(&oreq(1, TNL_READ, 7).file).1;
    let posted =
        [OPCODE_OPEN, OPCODE_CLOSE, tnl_core::mbox::OPCODE_LOCK, tnl_core::mbox::OPCODE_UNLOCK];
    for opcode in (0..=32).filter(|opcode| !posted.contains(opcode)) {
        let found = served(engine, &roles, stripe, opcode, &|message: &mut Payload| {
            message.words = [0; MBOX_WORDS];
        })
        .unwrap_or_else(|| panic!("no combiner ran opcode {}", opcode));
        assert_eq!(found.status, -libc::EINVAL, "opcode {}", opcode);
    }
    engine.check().unwrap();
}

/// Posts an open of file `ino` with a blob of `blob_len` bytes, and
/// returns what the combiner answered.
fn posted_open(engine: &SimEngine, roles: &Roles, ino: u64, blob_len: usize) -> (i32, OpenRes) {
    let mut req = oreq(ino, TNL_READ, 7);
    req.blob_len = blob_len as u32;
    let stripe = engine.file_place(&req.file).1;
    let found = served(engine, roles, stripe, OPCODE_OPEN, &|message: &mut Payload| {
        put(&mut message.words, 0, &req);
        message.words[NAMES_WORD] = 0;
        message.data[..blob_len.min(MBOX_DATA)].fill(7);
    })
    .expect("no combiner ran the open");
    (found.status, get::<OpenRes>(&found.words, FIRST_RESULT))
}

/// Posts an open of file `ino` with a blob, a path, a tag and `owner_len`
/// bytes of owner data, laid out as tnl_open posts them (imp.rs).
fn posted_open_with_owner_data(
    engine: &SimEngine,
    roles: &Roles,
    ino: u64,
    owner_len: usize,
) -> (i32, OpenRes) {
    let mut req = oreq(ino, TNL_READ, 7);
    let (blob, path, tag): (&[u8], &[u8], &[u8]) = (b"record", b"/share/posted", b"tag");
    req.blob_len = blob.len() as u32;
    let stripe = engine.file_place(&req.file).1;
    let found = served(engine, roles, stripe, OPCODE_OPEN, &|message: &mut Payload| {
        put(&mut message.words, 0, &req);
        message.words[NAMES_WORD] =
            lens_pack(path.len(), tag.len()) as u64 | (owner_len as u64) << 32;
        let names_end = blob.len() + path.len() + tag.len();
        message.data[..blob.len()].copy_from_slice(blob);
        message.data[blob.len()..blob.len() + path.len()].copy_from_slice(path);
        message.data[blob.len() + path.len()..names_end].copy_from_slice(tag);
        message.data[names_end..names_end + owner_len].fill(9);
    })
    .expect("no combiner ran the open");
    (found.status, get::<OpenRes>(&found.words, FIRST_RESULT))
}

/// S6.5: a combiner stores the owner data that follows a posted open's blob,
/// path and tag, and listings show it whole. Owner data past OWNER_DATA_MAX
/// gets the engine's refusal.
#[test]
fn a_posted_open_keeps_its_owner_data() {
    let region = env("mbox-owner");
    let engine = &region.engine;
    let roles = roles(engine);
    let (status, res) = posted_open_with_owner_data(engine, &roles, 5, OWNER_DATA_MAX);
    assert_eq!(status, TNL_OK);
    assert_ne!(res.handle, 0);
    let bytes = |datum: &Datum| {
        unsafe { std::slice::from_raw_parts(datum.data as *const u8, datum.len as usize) }.to_vec()
    };
    let mut shown = None;
    let status = engine.file_list(&roles.holder, &fid(5), LIST_OPENS, &mut |list| {
        let open = unsafe { &*list.opens };
        shown = Some((bytes(&open.path), bytes(&open.tag), bytes(&open.owner_data)));
        0
    });
    assert_eq!(status, TNL_OK);
    assert_eq!(shown, Some((b"/share/posted".to_vec(), b"tag".to_vec(), vec![9; OWNER_DATA_MAX])));
    let (status, res) = posted_open_with_owner_data(engine, &roles, 6, OWNER_DATA_MAX + 1);
    assert_eq!((status, res.handle), (TNL_INVALID, 0));
    engine.check().unwrap();
}

/// A blob past BLOB_MAX that fits the mailbox's data area reaches the
/// engine whole, and the engine refuses it as it refuses the same open
/// made directly. A blob past the data area is refused too.
#[test]
fn a_posted_open_with_too_long_a_blob_gets_the_engines_refusal() {
    let region = env("mbox-blob");
    let engine = &region.engine;
    let roles = roles(engine);
    let mut direct = who(engine);
    let mut req = oreq(1, TNL_READ, 7);
    req.blob_len = (BLOB_MAX + 1) as u32;
    let mut res = OpenRes::default();
    let blob = [7u8; BLOB_MAX + 1];
    let status = engine.open_ext(
        &direct.caller,
        &mut direct.scratch,
        &req,
        &blob,
        &[],
        &tnl_core::names::Names::NONE,
        &mut res,
    );
    assert_eq!(status, TNL_INVALID, "the engine took a blob past BLOB_MAX");

    let (status, res) = posted_open(engine, &roles, 2, BLOB_MAX + 1);
    assert_eq!((status, res.handle), (TNL_INVALID, 0));
    let (status, res) = posted_open(engine, &roles, 3, MBOX_DATA + 1);
    assert_eq!((status, res.handle), (TNL_INVALID, 0));
    // As a control, a blob of BLOB_MAX bytes is taken whole.
    let (status, res) = posted_open(engine, &roles, 4, BLOB_MAX);
    assert_eq!(status, TNL_OK);
    assert_ne!(res.handle, 0);
    engine.check().unwrap();
}
