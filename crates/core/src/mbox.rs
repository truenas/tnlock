// SPDX-License-Identifier: LGPL-3.0-or-later
//! A caller writes a mailbox request, and a combiner runs it. The library
//! posts only opens, closes, locks and unlocks (imp.rs), so a combiner runs
//! those four and refuses any other opcode.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch};
use crate::layout::Mbox;
use crate::names::Names;
use crate::platform::Platform;
use crate::req::OpenArgs;
use std::sync::atomic::Ordering::Relaxed;

pub const OPCODE_OPEN: u32 = 1;
pub const OPCODE_CLOSE: u32 = 2;
pub const OPCODE_LOCK: u32 = 7;
pub const OPCODE_UNLOCK: u32 = 8;

/// Result words start here, and argument words come before. An open has
/// the most arguments (OpenArgs, 16 words).
pub const FIRST_RESULT: usize = 16;
pub const MBOX_WORDS: usize = 32;
const _: () = assert!(
    std::mem::size_of::<crate::layout::Payload>() == MBOX_WORDS * 8 + crate::layout::MBOX_DATA
);
const _: () = assert!(std::mem::size_of::<OpenArgs>() <= FIRST_RESULT * 8);
const _: () = assert!(FIRST_RESULT * 8 + std::mem::size_of::<OpenRes>() <= MBOX_WORDS * 8);
const _: () = assert!((FIRST_RESULT + 1) * 8 + std::mem::size_of::<LockReq>() <= MBOX_WORDS * 8);

/// The word of a posted open that carries the lengths of its names and of
/// its owner data. It is OpenArgs's `pad` and the 4 bytes after it, which
/// `alloc_size`'s alignment leaves free. Its low 32 bits hold the names'
/// lengths as `pad` does, and its high 32 bits the owner data's length.
pub const NAMES_WORD: usize = std::mem::offset_of!(OpenArgs, pad) / 8;
const _: () = assert!(
    std::mem::offset_of!(OpenArgs, pad) % 8 == 0
        && std::mem::offset_of!(OpenArgs, alloc_size) == std::mem::offset_of!(OpenArgs, pad) + 8
);

/// The word of a close's handle.
pub const HANDLE_WORD: usize = 0;
/// The words of a served close, after its CloseRes, that name the file whose
/// delete path did not fit the data area.
pub const CLOSE_FILE_WORD: usize = FIRST_RESULT + std::mem::size_of::<CloseRes>() / 8;
const _: () = assert!(CLOSE_FILE_WORD * 8 + std::mem::size_of::<FileId>() <= MBOX_WORDS * 8);
/// The word that says whether a lock wants a retry token, after the LockReq.
pub const LOCK_WANT_TOKEN_WORD: usize = std::mem::size_of::<LockReq>() / 8;

#[inline]
pub fn put<T: Copy>(words: &mut [u64; MBOX_WORDS], index: usize, value: &T) {
    debug_assert!(index * 8 + std::mem::size_of::<T>() <= MBOX_WORDS * 8);
    unsafe {
        std::ptr::write_unaligned((words.as_mut_ptr() as *mut u8).add(index * 8) as *mut T, *value)
    }
}

#[inline]
pub fn get<T: Copy>(words: &[u64; MBOX_WORDS], index: usize) -> T {
    debug_assert!(index * 8 + std::mem::size_of::<T>() <= MBOX_WORDS * 8);
    unsafe { std::ptr::read_unaligned((words.as_ptr() as *const u8).add(index * 8) as *const T) }
}

/// Names file `file` in a served close's words, when the data area cannot
/// hold the path of the delete that the close handed to the poster.
#[cold]
#[inline(never)]
fn name_delete_file(mbox_words: &mut [u64; MBOX_WORDS], file: &FileId) {
    put(mbox_words, CLOSE_FILE_WORD, file);
}

/// Runs the request posted in mailbox `mbox`. The poster still reads and
/// writes the mailbox's `state` and `waiting` meanwhile, so the only `&mut`
/// this takes is to the body.
///
/// # Safety
///
/// `mbox` is a mailbox in `engine`'s region, posted for a stripe this thread
/// holds. Its body belongs to this thread until it marks the request done.
pub unsafe fn execute<P: Platform>(
    engine: &Engine<P>,
    caller: &Caller,
    scratch: &mut Scratch,
    mbox: *mut Mbox,
) {
    let (opcode, body) = unsafe { ((*mbox).opcode.load(Relaxed), &mut *(*mbox).body.get()) };
    let (mbox_words, data) = (&mut body.words, &mut body.data);
    let status = match opcode {
        OPCODE_OPEN => {
            let mut req: OpenArgs = get(mbox_words, 0);
            // The path, the tag and the owner data follow the blob, and
            // NAMES_WORD carries their lengths.
            let (blob_len, path_len, tag_len, owner_len) = (
                req.blob_len as usize,
                crate::layout::lens_path(req.pad) as usize,
                crate::layout::lens_tag(req.pad) as usize,
                (mbox_words[NAMES_WORD] >> 32) as usize,
            );
            req.pad = 0;
            let mut result = OpenRes::default();
            // Only the data area bounds the blob, the path and the owner data
            // here, so that the engine's own checks refuse a blob past
            // BLOB_MAX and owner data past OWNER_DATA_MAX. The engine does
            // not bound a tag, so this checks it as tnl_open does before it
            // posts (imp.rs).
            let status = if tag_len > TAG_MAX
                || blob_len > data.len()
                || path_len + tag_len > data.len() - blob_len
                || owner_len > data.len() - blob_len - path_len - tag_len
            {
                TNL_INVALID
            } else {
                let names_end = blob_len + path_len + tag_len;
                let names = Names {
                    path: &data[blob_len..blob_len + path_len],
                    tag: &data[blob_len + path_len..names_end],
                };
                engine.open_ext(
                    caller,
                    scratch,
                    &req,
                    &data[..blob_len],
                    &data[names_end..names_end + owner_len],
                    &names,
                    &mut result,
                )
            };
            put(mbox_words, FIRST_RESULT, &result);
            status
        }
        OPCODE_CLOSE => {
            // The combiner's own close may have left its path in `path`, for
            // its caller to read after the session.
            std::mem::swap(&mut scratch.path, &mut scratch.served);
            let mut result = CloseRes::default();
            let status = engine.close(caller, scratch, mbox_words[HANDLE_WORD], &mut result);
            // The setter's path comes back in the data area. One too long for
            // it stays with the file, whose delete the close handed to the
            // poster's process, and the poster reads it there.
            let size = (result.path_len as usize).min(scratch.path.len());
            if size <= data.len() {
                data[..size].copy_from_slice(&scratch.path[..size]);
            } else {
                name_delete_file(mbox_words, &scratch.delete_file);
            }
            std::mem::swap(&mut scratch.path, &mut scratch.served);
            put(mbox_words, FIRST_RESULT, &result);
            status
        }
        OPCODE_LOCK => {
            let req: LockReq = get(mbox_words, 0);
            let mut token = 0u64;
            let mut conflict = LockReq::default();
            let status = engine.lock(
                caller,
                scratch,
                &req,
                mbox_words[LOCK_WANT_TOKEN_WORD] != 0,
                &mut token,
                &mut conflict,
            );
            mbox_words[FIRST_RESULT] = token;
            // Only a conflict or a wait writes the mailbox's next cache
            // line. A wait behind a lock describes that lock there (S7.7).
            // A wait for a break leaves it zeroed.
            if status == TNL_LOCK_CONFLICT || status == TNL_BREAK_PENDING {
                put(mbox_words, FIRST_RESULT + 1, &conflict);
            }
            status
        }
        OPCODE_UNLOCK => {
            let req: LockReq = get(mbox_words, 0);
            engine.unlock(caller, scratch, &req)
        }
        _ => -libc::EINVAL,
    };
    unsafe { (*mbox).result.store(status, Relaxed) };
}
