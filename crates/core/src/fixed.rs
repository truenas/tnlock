// SPDX-License-Identifier: LGPL-3.0-or-later
//! The fixed block of a region (S10.9) holds the fields of its header that
//! its creator writes once, before the magic word, and that each attach
//! reads. The header keeps them with a checksum, and the region's last
//! section keeps a second copy with its own. An attach takes the header's
//! copy if its checksum agrees, or else the end copy, with a warning, and
//! refuses a region whose copies both fail. Only the creator writes the
//! copies, and then only tnlockd's repair (`Engine::fixed_rewrite`).

use crate::engine::Engine;
use crate::layout::*;
use crate::platform::Platform;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The fixed block holds the format, the daemon flag, the id, the layout,
/// the secret and the creation time. The magic word and the live fields
/// are not in it.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Fixed {
    pub version: u32,
    pub daemon: u32,
    pub uid: u64,
    pub layout: Layout,
    pub secret: u64,
    pub created: u64,
}

/// The 8-byte words of a fixed block.
pub const FIXED_WORDS: usize = std::mem::size_of::<Fixed>() / std::mem::size_of::<u64>();

// The words of a fixed block are its fields, with no padding, so its bytes
// and its checksum hold nothing else.
const _: () = assert!(
    std::mem::size_of::<Fixed>()
        == 2 * std::mem::size_of::<u32>()
            + 3 * std::mem::size_of::<u64>()
            + std::mem::size_of::<Layout>()
        && std::mem::size_of::<Fixed>().is_multiple_of(std::mem::size_of::<u64>())
);

/// The bytes at the end of a region that hold the second copy of its
/// fixed block, and that no table reaches (compute_layout). An attach finds
/// them from the region's size, without the header's layout.
pub const FIXED_COPY_SECTION: u64 = SECTION;

/// The region offset of the second copy of the fixed block, in a region of
/// `len` bytes. Its words are the block's, then the checksum.
pub fn fixed_copy_at(len: usize) -> usize {
    len - FIXED_COPY_SECTION as usize
}

/// Which copy of a region's fixed block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockCopy {
    /// The fields in the header, with `fixed_checksum`.
    Header,
    /// The copy in the region's last section.
    End,
}

/// A copy of the fixed block as read, and whether its checksum agrees.
#[derive(Clone, Copy, Debug)]
pub struct CheckedBlock {
    pub fixed: Fixed,
    pub checksum: u64,
    pub sound: bool,
}

impl Fixed {
    /// The XXH3-64 of the block's bytes.
    pub fn checksum(&self) -> u64 {
        // The block is plain integers with no padding, so each of its bytes
        // is a field's.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                self as *const Fixed as *const u8,
                std::mem::size_of::<Fixed>(),
            )
        };
        crate::hash::xxh3_64(bytes)
    }

    fn from_words(words: &[u64; FIXED_WORDS]) -> Fixed {
        // Any bits make a block, since its fields are plain integers.
        unsafe { std::mem::transmute_copy(words) }
    }

    fn words(&self) -> [u64; FIXED_WORDS] {
        unsafe { std::mem::transmute_copy(self) }
    }
}

/// Where each word of the fixed block lies in Header. The version, the
/// daemon flag, the id and the layout lie together. `secret` and `created`
/// lie apart, with live fields between them.
const fn fixed_in_header() -> [usize; FIXED_WORDS] {
    let mut at = [0; FIXED_WORDS];
    let mut word = 0;
    while word < FIXED_WORDS - 2 {
        at[word] = std::mem::offset_of!(Header, version) + word * std::mem::size_of::<u64>();
        word += 1;
    }
    at[FIXED_WORDS - 2] = std::mem::offset_of!(Header, secret);
    at[FIXED_WORDS - 1] = std::mem::offset_of!(Header, created);
    at
}

const FIXED_IN_HEADER: [usize; FIXED_WORDS] = fixed_in_header();

// The header holds the block's first fields in its order, from `version`
// to the end of `layout`, then `secret` and `created`.
const _: () = assert!(
    std::mem::offset_of!(Header, version) % std::mem::size_of::<u64>() == 0
        && std::mem::offset_of!(Header, daemon) - std::mem::offset_of!(Header, version)
            == std::mem::offset_of!(Fixed, daemon)
        && std::mem::offset_of!(Header, uid) - std::mem::offset_of!(Header, version)
            == std::mem::offset_of!(Fixed, uid)
        && std::mem::offset_of!(Header, layout) - std::mem::offset_of!(Header, version)
            == std::mem::offset_of!(Fixed, layout)
        && std::mem::offset_of!(Fixed, secret) == (FIXED_WORDS - 2) * std::mem::size_of::<u64>()
        && std::mem::offset_of!(Fixed, created) == (FIXED_WORDS - 1) * std::mem::size_of::<u64>()
        && std::mem::offset_of!(Header, layout) + std::mem::size_of::<Layout>()
            == std::mem::offset_of!(Header, secret)
);

/// The word at region offset `at`, loaded alone. A copy of the fixed block
/// is read and rewritten a word at a time, so that a reader that races
/// tnlockd's rewrite gets whole words, and the checksum catches the mix.
///
/// # Safety
///
/// `at` is 8-aligned and lies, with its 8 bytes, in the region at `base`.
unsafe fn region_word<'a>(base: *const u8, at: usize) -> &'a AtomicU64 {
    unsafe { &*(base.add(at) as *const AtomicU64) }
}

/// Copy `copy` of the fixed block of the region of `len` bytes at `base`,
/// and its checksum. `len` reaches past the header and the end section.
///
/// # Safety
///
/// The region is mapped, `len` bytes long, and its magic word was loaded
/// with Acquire.
pub unsafe fn read_block(base: *const u8, len: usize, copy: BlockCopy) -> CheckedBlock {
    let mut words = [0u64; FIXED_WORDS];
    let checksum = match copy {
        BlockCopy::Header => {
            for (word, &at) in words.iter_mut().zip(FIXED_IN_HEADER.iter()) {
                *word = unsafe { region_word(base, at) }.load(Relaxed);
            }
            unsafe { region_word(base, std::mem::offset_of!(Header, fixed_checksum)) }.load(Relaxed)
        }
        BlockCopy::End => {
            let start = fixed_copy_at(len);
            for (index, word) in words.iter_mut().enumerate() {
                *word = unsafe { region_word(base, start + index * std::mem::size_of::<u64>()) }
                    .load(Relaxed);
            }
            unsafe { region_word(base, start + FIXED_WORDS * std::mem::size_of::<u64>()) }
                .load(Relaxed)
        }
    };
    checked(&words, checksum)
}

/// The block of `words`, checked against `checksum`.
fn checked(words: &[u64; FIXED_WORDS], checksum: u64) -> CheckedBlock {
    let fixed = Fixed::from_words(words);
    CheckedBlock { fixed, checksum, sound: fixed.checksum() == checksum }
}

/// Writes `fixed` and its checksum as copy `copy`, a word at a time. Only
/// a region's creator and tnlockd's repair write a copy.
///
/// # Safety
///
/// As for `read_block`.
pub unsafe fn write_block(base: *mut u8, len: usize, copy: BlockCopy, fixed: &Fixed) {
    let words = fixed.words();
    match copy {
        BlockCopy::Header => {
            for (&word, &at) in words.iter().zip(FIXED_IN_HEADER.iter()) {
                unsafe { region_word(base, at) }.store(word, Relaxed);
            }
            unsafe { region_word(base, std::mem::offset_of!(Header, fixed_checksum)) }
                .store(fixed.checksum(), Relaxed);
        }
        BlockCopy::End => {
            let start = fixed_copy_at(len);
            for (index, &word) in words.iter().enumerate() {
                unsafe { region_word(base, start + index * std::mem::size_of::<u64>()) }
                    .store(word, Relaxed);
            }
            unsafe { region_word(base, start + FIXED_WORDS * std::mem::size_of::<u64>()) }
                .store(fixed.checksum(), Relaxed);
        }
    }
}

/// The fixed block of a region whose header's copy and end copy read as
/// `header` and `end`. It is the header's copy if its checksum agrees, and
/// else the end copy if its does, with a warning. With neither, a header
/// of another format gives `other_format`, which is what a region of another
/// build gives, and a header of this format gives -EUCLEAN, with a warning
/// that names the damage.
fn adopt_block(
    header: CheckedBlock,
    end: Option<CheckedBlock>,
    other_format: i32,
) -> Result<Fixed, i32> {
    if header.sound {
        return Ok(header.fixed);
    }
    if let Some(end) = end.filter(|end| end.sound) {
        crate::sys::warn(format_args!(
            "tnlock: the fixed block in a region's header fails its checksum; this process \
             uses the copy at the region's end"
        ));
        return Ok(end.fixed);
    }
    if header.fixed.version != FORMAT {
        return Err(other_format);
    }
    crate::sys::warn(format_args!(
        "tnlock: both copies of a region's fixed block fail their checksums; the region is \
         refused"
    ));
    Err(-libc::EUCLEAN)
}

/// The fixed block of the mapped region of `len` bytes at `base`, as
/// `adopt_block` picks it.
///
/// # Safety
///
/// As for `read_block`, with `len` at least the header's size.
pub(crate) unsafe fn mapped_block(
    base: *const u8,
    len: usize,
    other_format: i32,
) -> Result<Fixed, i32> {
    let header = unsafe { read_block(base, len, BlockCopy::Header) };
    if header.sound {
        return Ok(header.fixed);
    }
    let end = has_end_copy(len).then(|| unsafe { read_block(base, len, BlockCopy::End) });
    adopt_block(header, end, other_format)
}

/// Does a region of `len` bytes have room for an end copy past its header?
fn has_end_copy(len: usize) -> bool {
    len >= std::mem::size_of::<Header>() + FIXED_COPY_SECTION as usize
}

/// The fixed block of the region in file `fd` of `size` bytes, read with
/// pread from the copy that `adopt_block` picks. It is None if the file
/// holds no region header, or no copy whose checksum agrees.
pub fn fixed_in_file(fd: i32, size: u64) -> Option<Fixed> {
    let read = |at: u64, buf: &mut [u8]| {
        let got =
            unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), at as i64) };
        got == buf.len() as isize
    };
    let word = |bytes: &[u8], at: usize| {
        u64::from_ne_bytes(bytes[at..at + std::mem::size_of::<u64>()].try_into().unwrap())
    };
    let mut head = vec![0u8; std::mem::size_of::<Header>()];
    if !read(0, &mut head) || word(&head, std::mem::offset_of!(Header, magic)) != MAGIC {
        return None;
    }
    let mut words = [0u64; FIXED_WORDS];
    for (value, &at) in words.iter_mut().zip(FIXED_IN_HEADER.iter()) {
        *value = word(&head, at);
    }
    let header = checked(&words, word(&head, std::mem::offset_of!(Header, fixed_checksum)));
    let mut end = None;
    let mut tail = vec![0u8; (FIXED_WORDS + 1) * std::mem::size_of::<u64>()];
    if !header.sound
        && has_end_copy(size as usize)
        && read(fixed_copy_at(size as usize) as u64, &mut tail)
    {
        for (index, value) in words.iter_mut().enumerate() {
            *value = word(&tail, index * std::mem::size_of::<u64>());
        }
        end = Some(checked(&words, word(&tail, FIXED_WORDS * std::mem::size_of::<u64>())));
    }
    adopt_block(header, end, -libc::ENOENT).ok()
}

impl<P: Platform> Engine<P> {
    /// Copy `copy` of the region's fixed block as it reads now, and whether
    /// its checksum agrees. tnlockd compares both copies with the block it
    /// keeps.
    pub fn fixed_read(&self, copy: BlockCopy) -> CheckedBlock {
        unsafe { read_block(self.region.base, self.region.len, copy) }
    }

    /// Writes `fixed`, with its checksum, over copy `copy`. Only tnlockd
    /// calls it, to repair a copy from a block whose checksum it verified.
    /// The block never changes after creation, so that repair is safe.
    pub fn fixed_rewrite(&self, copy: BlockCopy, fixed: &Fixed) {
        unsafe { write_block(self.region.base, self.region.len, copy, fixed) }
    }
}
