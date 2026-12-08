// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnl_stream_hash (S2.1) is the XXH3-64 of a stream's name, with the
//! default secret and a seed of 0, which the twox-hash crate computes. A
//! hash of 0 becomes u64::MAX, since stream 0 is the file itself. Name keys
//! (S3.8), rename holds and announced moves (S3.9) hash their messages the
//! same way.

use std::mem::MaybeUninit;
use twox_hash::XxHash3_64;

/// The bytes of a message that fit on the stack. A name key's message is a
/// file id of 32 bytes and the name, so a name of up to 224 bytes fits.
pub const STACK_BYTES: usize = 256;

/// XXH3-64 of `bytes`, which is what the reference `XXH3_64bits` gives
/// (tests/xxh3.rs).
pub fn xxh3_64(bytes: &[u8]) -> u64 {
    XxHash3_64::oneshot(bytes)
}

/// A message put together in pieces for a key. It stays on the stack while
/// it fits, so that a key costs no allocation.
pub struct Message {
    stack: [MaybeUninit<u8>; STACK_BYTES],
    len: usize,
    heap: Vec<u8>,
}

impl Default for Message {
    /// An empty message. Its stack is left unset, since every key would pay
    /// for zeroing it.
    #[inline]
    fn default() -> Message {
        Message { stack: [MaybeUninit::uninit(); STACK_BYTES], len: 0, heap: Vec::new() }
    }
}

impl Message {
    /// Adds `bytes` at the end of the message.
    #[inline]
    pub fn put(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        if end <= STACK_BYTES {
            self.stack[self.len..end].write_copy_of_slice(bytes);
        } else {
            self.spill(bytes);
        }
        self.len = end;
    }

    /// The message while it fits on the stack.
    #[inline]
    fn stacked(&self) -> &[u8] {
        // While the message fits, `put` has written every byte below `len`.
        unsafe { self.stack[..self.len].assume_init_ref() }
    }

    /// Adds `bytes` to a message that no longer fits on the stack. The
    /// first spill moves the message to the heap, where it stays, with room
    /// for twice its length so that the pieces of a long fold seldom move it
    /// again.
    #[cold]
    #[inline(never)]
    fn spill(&mut self, bytes: &[u8]) {
        if self.heap.is_empty() {
            let mut heap = Vec::with_capacity(2 * (self.len + bytes.len()));
            heap.extend_from_slice(self.stacked());
            self.heap = heap;
        }
        self.heap.extend_from_slice(bytes);
    }

    /// XXH3-64 of the message.
    #[inline]
    pub fn hash(&self) -> u64 {
        if self.len <= STACK_BYTES {
            xxh3_64(self.stacked())
        } else {
            xxh3_64(&self.heap)
        }
    }
}

/// Turns a hash into a stream id. Stream 0 is the file itself, so a hash
/// of 0 becomes u64::MAX.
#[inline]
pub fn nonzero(hash: u64) -> u64 {
    if hash == 0 {
        u64::MAX
    } else {
        hash
    }
}

/// A stream's id from its canonical name (S2.1). The empty name is the
/// file's default data stream (`::$DATA`), so it gives 0, the file itself.
/// Any other name gives its hash, never 0.
pub fn stream_hash(name: &[u8]) -> u64 {
    if name.is_empty() {
        return 0;
    }
    nonzero(xxh3_64(name))
}
