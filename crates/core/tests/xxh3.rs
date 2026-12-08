// SPDX-License-Identifier: LGPL-3.0-or-later
//! XXH3-64 must give what the reference `XXH3_64bits` gives for every
//! input. The values here came from the C library, libxxhash 0.8.3, over
//! the first bytes of the buffer that `reference_bytes` makes. Each test
//! hashes them from every start within 16 bytes of a buffer, since a hash
//! may read its input in loads wider than a byte.

use tnl_core::hash::xxh3_64;

/// The longest input that the reference values cover.
const REFERENCE_BYTES: usize = 100_003;

/// The starts that each test hashes the bytes from.
const STARTS: usize = 16;

/// The buffer whose first bytes the reference values hash. Each byte is the
/// top byte of a step of a 64-bit linear congruential generator.
fn reference_bytes() -> Vec<u8> {
    let mut state = 0x0123_4567_89ab_cdefu64;
    (0..REFERENCE_BYTES)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        })
        .collect()
}

/// A buffer that holds `bytes` from byte `start` on.
fn placed_at(bytes: &[u8], start: usize) -> Vec<u8> {
    let mut buffer = vec![0xa5; start];
    buffer.extend_from_slice(bytes);
    buffer
}

/// The digest of a run of hashes. Each folds in by an xor and a multiply by
/// an odd number, so a change to any one of them changes it.
fn digest(hashes: impl Iterator<Item = u64>) -> u64 {
    hashes.fold(0, |digest, hash| (digest ^ hash).wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

/// The first and the last length of each class, the longest input, and
/// one length past two blocks of 1024 bytes.
#[test]
fn the_edges_of_each_length_class_hash_as_the_reference_does() {
    let bytes = reference_bytes();
    let edges = [
        (0, 0x2d06_8005_38d3_94c2),
        (1, 0x32cd_626f_54ba_457e),
        (3, 0x4b1e_e215_62e4_323d),
        (4, 0x9ed4_7e71_ebdd_1970),
        (8, 0x8368_b17a_687a_c5be),
        (9, 0x07fd_feff_3737_644c),
        (16, 0xe4cd_9812_2157_9c6f),
        (17, 0xdf49_16f5_27f9_0f58),
        (128, 0xe1c4_50ee_5fbe_2ac5),
        (129, 0xc9c2_c4d9_e2a6_ebc8),
        (240, 0x790c_5975_7187_12bb),
        (241, 0x8c73_e567_7b5b_bf3d),
        (1024, 0xd1e2_3a58_8641_df5c),
        (2048, 0x8f19_1c89_a8f6_cfcd),
        (REFERENCE_BYTES, 0x972d_f9e5_1b8d_7f6c),
    ];
    for start in 0..STARTS {
        let buffer = placed_at(&bytes, start);
        for (len, expected) in edges {
            let input = &buffer[start..start + len];
            assert_eq!(xxh3_64(input), expected, "{len} bytes from {start}");
        }
    }
}

/// Every length from 0 to 1024, in a digest for each class, and five
/// lengths that cross the block of 1024 bytes several times.
#[test]
fn every_length_to_1024_and_past_it_hashes_as_the_reference_does() {
    let bytes = reference_bytes();
    let classes = [
        (0..=0, 0x3422_9e1b_637d_2bea),
        (1..=3, 0x7b71_fe1e_cd05_d6f4),
        (4..=8, 0x3dd7_ac9f_f1d9_4e10),
        (9..=16, 0xe3f8_0e13_cecf_b4f6),
        (17..=128, 0x090a_9a9f_ce97_b493),
        (129..=240, 0xb426_0d3a_a4b3_39ff),
        (241..=1024, 0xe452_2aa4_32df_41c2),
    ];
    let long = [2048, 4096, 10_000, 65_536, REFERENCE_BYTES];
    for start in 0..STARTS {
        let buffer = placed_at(&bytes, start);
        let hash = |len: usize| xxh3_64(&buffer[start..start + len]);
        for (lengths, expected) in classes.clone() {
            let found = digest(lengths.clone().map(hash));
            assert_eq!(found, expected, "lengths {lengths:?} from {start}");
        }
        let found = digest(long.iter().map(|&len| hash(len)));
        assert_eq!(found, 0x48e7_3525_e3b1_3103, "lengths {long:?} from {start}");
    }
}
