// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check stream ids (S2.1), name keys (S3.8) and the keys of
//! rename holds and announced moves (S3.9). The region stores the keys, so
//! the way the library puts a key's message together must not change the
//! bytes it hashes. Each reference function here builds its message in a
//! Vec, a name at a time, and hashes it whole with XXH3-64.

mod common;
use tnl_core::abi::{FileId, NAME_CASELESS};
use tnl_core::below::names_key;
use tnl_core::creates::name_key;
use tnl_core::hash::{nonzero, stream_hash, xxh3_64, Message, STACK_BYTES};
use tnl_core::moves::move_key;

/// The rounds of random inputs.
const ROUNDS: u64 = 40_000;

/// Pieces of text besides ASCII: letters whose upper case is longer,
/// shorter or as long, letters without case, and bytes that are not UTF-8,
/// among them an overlong encoding of `/`.
const PIECES: &[&[u8]] = &[
    "é".as_bytes(),
    "ß".as_bytes(),
    "ΐ".as_bytes(),
    "ﬃ".as_bytes(),
    "ı".as_bytes(),
    "ſ".as_bytes(),
    "ǅ".as_bytes(),
    "ς".as_bytes(),
    "ж".as_bytes(),
    "中".as_bytes(),
    "😀".as_bytes(),
    b"\x80",
    b"\xc3",
    b"\xff",
    b"\xc0\xaf",
    b"\xe2\x82",
    b"\xed\xa0\x80",
];

/// The fold of TNL_NAME_CASELESS. Each character goes to upper case, and
/// bytes that are not UTF-8 stay as they are.
fn fold(text: &[u8]) -> Vec<u8> {
    let mut folded = Vec::new();
    for chunk in text.utf8_chunks() {
        for upper in chunk.valid().chars().flat_map(char::to_uppercase) {
            folded.extend_from_slice(upper.encode_utf8(&mut [0; 4]).as_bytes());
        }
        folded.extend_from_slice(chunk.invalid());
    }
    folded
}

fn reference_name_key(parent: &FileId, name: &[u8], flags: u32) -> u64 {
    if flags & !NAME_CASELESS != 0 || parent.pad != 0 {
        return 0;
    }
    let mut message = Vec::new();
    for word in [parent.fsid, parent.ino, parent.gen as u64, parent.stream] {
        message.extend_from_slice(&word.to_le_bytes());
    }
    if flags & NAME_CASELESS == 0 {
        message.extend_from_slice(name);
    } else {
        message.extend_from_slice(&fold(name));
    }
    xxh3_64(&message).max(1)
}

fn reference_names_key(path: &[u8], count: u32, caseless: bool) -> u64 {
    let mut message = b"tnlock rename hold".to_vec();
    message.push(caseless as u8);
    for (i, name) in path.split(|&b| b == b'/').take(count as usize).enumerate() {
        if i > 0 {
            message.push(b'/');
        }
        if caseless {
            message.extend_from_slice(&fold(name));
        } else {
            message.extend_from_slice(name);
        }
    }
    xxh3_64(&message).max(1)
}

fn reference_move_key(file: &FileId) -> u64 {
    let mut message = b"tnlock move".to_vec();
    for word in [file.fsid, file.ino, file.gen as u64] {
        message.extend_from_slice(&word.to_le_bytes());
    }
    xxh3_64(&message).max(1)
}

/// A xorshift generator with a fixed seed, so that a failure repeats.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        common::next_random(&mut self.0)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    /// At least `len` bytes, mostly printable ASCII, with many slashes and
    /// some of PIECES.
    fn text(&mut self, len: usize) -> Vec<u8> {
        let mut text = Vec::with_capacity(len + 4);
        while text.len() < len {
            match self.below(8) {
                0 => text.push(b'/'),
                1 => text.extend_from_slice(PIECES[self.below(PIECES.len())]),
                _ => text.push(b' ' + self.below(95) as u8),
            }
        }
        text
    }
}

#[test]
fn keys_match_their_reference_forms_over_random_inputs() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    // A name key's message passes the stack with a name past 224 bytes, and
    // a hold's with names past 237 bytes.
    let mut long_texts = 0;
    for round in 0..ROUNDS {
        let wanted = if round % 20 == 0 { random.below(3000) } else { random.below(320) };
        let text = random.text(wanted);
        let len = text.len();
        long_texts += (len > 237) as u32;
        let parent = FileId {
            fsid: random.next(),
            ino: random.next(),
            gen: random.next() as u32,
            pad: (round % 50 == 0) as u32,
            stream: if round % 4 == 0 { random.next() } else { 0 },
        };
        for flags in [0, NAME_CASELESS, 2, NAME_CASELESS | 4] {
            assert_eq!(
                name_key(&parent, &text, flags),
                reference_name_key(&parent, &text, flags),
                "round {round}, flags {flags}, a name of {len} bytes"
            );
        }
        let names = text.iter().filter(|&&b| b == b'/').count() as u32 + 1;
        let drawn = random.below(names as usize + 2) as u32;
        for count in [0, 1, 2, 3, drawn, names - 1, names, names + 1, u32::MAX] {
            for caseless in [false, true] {
                assert_eq!(
                    names_key(&text, count, caseless),
                    reference_names_key(&text, count, caseless),
                    "round {round}, count {count}, caseless {caseless}, a path of {len} bytes"
                );
            }
        }
        assert_eq!(move_key(&parent), reference_move_key(&parent), "round {round}");
    }
    assert!(long_texts > ROUNDS as u32 / 10, "only {long_texts} long texts");
}

/// Values that the C library's XXH3_64bits gives for the bytes that the
/// reference functions build, so that the code and its reference cannot
/// change together. The long name passes the stack.
#[test]
fn keys_of_fixed_inputs_keep_their_values() {
    let parent = FileId { fsid: 1, ino: 77, gen: 3, pad: 0, stream: 0 };
    let caseless = |name: &str| name_key(&parent, name.as_bytes(), NAME_CASELESS);
    assert_eq!(name_key(&parent, b"Quarterly Report 2026 Q4 final d", 0), 0x2b90_07ab_f55e_fb45);
    assert_eq!(caseless("Résumé été.docx"), 0xe337_f321_c64f_9de7);
    assert_eq!(caseless(&"Ä".repeat(150)), 0x09d8_c92b_62e7_8389);
    assert_eq!(names_key(b"/mnt/tank/share/projects/q4", 4, false), 0xdf77_9be1_878d_0f91);
    assert_eq!(names_key("/mnt/tank/Données/été/x".as_bytes(), 5, true), 0x1fb6_33ea_261c_1c71);
    assert_eq!(move_key(&parent), 0xb7e8_2a50_d8f9_6b4f);
}

/// A message put together in pieces hashes as its bytes do in one piece.
/// The pieces fill the stack, cross its end or start past it, and an empty
/// piece follows each.
#[test]
fn a_message_in_pieces_hashes_as_its_bytes_in_one_piece() {
    let bytes: Vec<u8> = (0..3 * STACK_BYTES as u32).map(|i| (i % 251) as u8).collect();
    let lens = [0, 1, STACK_BYTES - 1, STACK_BYTES, STACK_BYTES + 1, bytes.len()];
    for len in lens {
        for step in [1, 7, 64, STACK_BYTES - 1, STACK_BYTES, STACK_BYTES + 1] {
            let mut message = Message::default();
            for piece in bytes[..len].chunks(step) {
                message.put(piece);
                message.put(&[]);
            }
            assert_eq!(message.hash(), xxh3_64(&bytes[..len]), "{len} bytes in pieces of {step}");
        }
    }
}

/// S2.1: a stream's id is the XXH3-64 of its name. These values are what the
/// C library's XXH3_64bits gives. The empty name is the default data stream
/// `::$DATA`, which is the file itself.
#[test]
fn a_stream_id_is_the_hash_of_its_name() {
    assert_eq!(stream_hash(&(0..15).collect::<Vec<u8>>()), 0x55ec_edc2_b87b_b042);
    assert_eq!(stream_hash(b"123456789"), 0x72dc_b18b_67a1_7dff);
    assert_eq!(stream_hash(b"AFP_AfpInfo"), 0xadc7_1818_8c62_479b);
    assert_eq!(stream_hash(b""), 0);
    assert_ne!(stream_hash(b"\0"), 0);
}

#[test]
fn a_hash_of_zero_is_not_the_file_itself() {
    assert_eq!(nonzero(0), u64::MAX);
    assert_eq!(nonzero(7), 7);
}

/// The length and each byte change the id, so no two of these collide.
#[test]
fn every_length_and_byte_changes_the_stream_id() {
    let mut seen = std::collections::HashSet::new();
    let mut buf = Vec::new();
    for len in 0..=40u8 {
        assert!(seen.insert(stream_hash(&buf)), "len {}", len);
        let mut flip = buf.clone();
        if let Some(byte) = flip.last_mut() {
            *byte ^= 1;
            assert!(seen.insert(stream_hash(&flip)), "flip at len {}", len);
        }
        buf.push(len);
    }
}
