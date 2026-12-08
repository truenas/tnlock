// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module keeps the names and tags of opens and owners (S11.1). An
//! open's path and tag live in its slot when they fit in 112 bytes
//! (NAME_INLINE). Longer ones go in a chain of TABLE_NAME slots. Either way
//! they change in the file's transaction, like any slot. An owner's tag
//! lives in its process slot under a sequence lock, and only that process
//! writes it.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch, Txn, RETRIES, SEQ_TRIES};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::{fence, Ordering::*};

/// The most slots a chain takes, with a path and a tag at their maxima. A
/// walk stops there, so a corrupt link cannot make it loop.
const CHAIN_MAX: usize = (PATH_MAX + TAG_MAX).div_ceil(NAME_DATA);

/// The part of path `path` that is stored (S11.1). A path past PATH_MAX
/// keeps its longest part that ends at a `/` and fits, since a part cut
/// inside a name would name another file. It keeps nothing when no `/`
/// fits.
#[inline]
pub fn stored_part(path: &[u8]) -> &[u8] {
    if path.len() <= PATH_MAX {
        return path;
    }
    let kept = path[..PATH_MAX].iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
    &path[..kept]
}

/// The path and tag of an open request (S11.1).
#[derive(Clone, Copy, Default)]
pub struct Names<'a> {
    pub path: &'a [u8],
    pub tag: &'a [u8],
}

impl Names<'_> {
    pub const NONE: Names<'static> = Names { path: &[], tag: &[] };

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.path.is_empty() && self.tag.is_empty()
    }
}

impl<P: Platform> Engine<P> {
    /// Name slot `index`, which other processes share. Its scalars are atomics
    /// and its bytes are `Wide`. They are written under the stripe lock of
    /// the open that holds the name.
    #[inline]
    pub fn name_s(&self, index: u32) -> &NameSlot {
        unsafe { &*self.slot_ptr::<NameSlot>(TABLE_NAME, index) }
    }

    /// Makes a new chain holding `path`, then `tag`. It returns 0 if the
    /// table is full, and the transaction then fails. The slots are new, so
    /// they need no undo images.
    pub fn name_new(&self, txn: &mut Txn<'_, P>, path: &[u8], tag: &[u8]) -> u32 {
        let first = txn.alloc(TABLE_NAME);
        if first == 0 {
            return 0;
        }
        let name_slot = self.name_s(first);
        name_slot.next.store(0, Relaxed);
        name_slot.len.store(lens_pack(path.len(), tag.len()), Relaxed);
        let (mut current, mut at) = (first, 0usize);
        for part in [path, tag] {
            let mut src = part;
            while !src.is_empty() {
                if at == NAME_DATA {
                    let next = txn.alloc(TABLE_NAME);
                    if next == 0 {
                        return 0;
                    }
                    self.name_s(current).next.store(next, Relaxed);
                    let name_slot = self.name_s(next);
                    name_slot.next.store(0, Relaxed);
                    name_slot.len.store(0, Relaxed);
                    (current, at) = (next, 0);
                }
                let len = src.len().min(NAME_DATA - at);
                self.name_s(current).data.write_at(at, &src[..len]);
                at += len;
                src = &src[len..];
            }
        }
        first
    }

    /// Makes a chain holding `path` alone, for a delete pending (S3.5). It
    /// returns 0 for an empty path or when the table is full. Unlike
    /// name_new, a full table does not fail the transaction. The delete
    /// goes on without its path.
    pub fn name_soft(&self, txn: &mut Txn<'_, P>, path: &[u8]) -> u32 {
        let need = path.len().div_ceil(NAME_DATA);
        if need == 0 || need > CHAIN_MAX {
            return 0;
        }
        let was = txn.failed();
        let mut got = [0u32; CHAIN_MAX];
        for i in 0..need {
            got[i] = txn.alloc(TABLE_NAME);
            if got[i] == 0 {
                for &slot in &got[..i] {
                    txn.free(TABLE_NAME, slot);
                }
                txn.set_failed(was);
                return 0;
            }
        }
        for (i, part) in path.chunks(NAME_DATA).enumerate() {
            let name_slot = self.name_s(got[i]);
            name_slot.next.store(if i + 1 < need { got[i + 1] } else { 0 }, Relaxed);
            name_slot.len.store(if i == 0 { path.len() as u32 } else { 0 }, Relaxed);
            name_slot.data.write_at(0, part);
        }
        got[0]
    }

    /// Puts file `file`'s delete path in `out`, and returns its length (S3.5).
    /// Context `log` counts a refusal, here and in the reads below.
    pub fn delete_path_read(&self, log: u32, file: u32, out: &mut Vec<u8>) -> u32 {
        self.chain_path_read(log, self.file(file).delete_path.load(Relaxed), out)
    }

    /// Puts the path of chain `chain` in `out`, and returns its length.
    pub fn chain_path_read(&self, log: u32, chain: u32, out: &mut Vec<u8>) -> u32 {
        out.clear();
        if !self.link_ok(log, site::CHAIN_READ, TABLE_NAME, chain) {
            return 0;
        }
        let len = lens_path(self.name_s(chain).len.load(Relaxed)).min(PATH_MAX as u32) as usize;
        self.chain_read(log, chain, len, out);
        len as u32
    }

    /// Returns open `open`'s path without its tag, as the name of its file.
    /// A cut path names no file, so it gives none (S11.1).
    pub fn open_path(&self, log: u32, open: u32) -> Vec<u8> {
        let mut path = Vec::new();
        if !self.path_cut(open) {
            let (path_len, _) = self.names_read(log, open, &mut path);
            path.truncate(path_len as usize);
        }
        path
    }

    /// Is open `open`'s path cut (S11.1)?
    #[inline]
    pub fn path_cut(&self, open: u32) -> bool {
        self.open_s(open).name_lens.load(Relaxed) & LENS_CUT != 0
    }

    /// Frees chain `chain` at the commit.
    pub fn name_free(&self, txn: &mut Txn<'_, P>, mut chain: u32) {
        for _ in 0..CHAIN_MAX {
            if !txn.link_ok(site::NAME_FREE, TABLE_NAME, chain) {
                break;
            }
            let next = self.name_s(chain).next.load(Relaxed);
            txn.free(TABLE_NAME, chain);
            chain = next;
        }
    }

    /// Appends the `len` bytes of chain `chain` to `out`. A torn chain reads as
    /// zeros, never as another open's bytes.
    fn chain_read(&self, log: u32, mut chain: u32, len: usize, out: &mut Vec<u8>) {
        let mut left = len;
        for _ in 0..CHAIN_MAX {
            if left == 0 || !self.link_ok(log, site::CHAIN_READ, TABLE_NAME, chain) {
                break;
            }
            let name_slot = self.name_s(chain);
            let count = left.min(NAME_DATA);
            out.extend_from_slice(&name_slot.data.bytes()[..count]);
            left -= count;
            chain = name_slot.next.load(Relaxed);
        }
        out.resize(out.len() + left, 0);
    }

    /// The TABLE_NAME chain of open `open`'s names, or 0 if they are inline or
    /// there are none.
    #[inline]
    pub fn names_chain(&self, open: u32) -> u32 {
        let open_slot = self.open_s(open);
        let len = name_path_len(open_slot.name_lens.load(Relaxed))
            + lens_tag(open_slot.name_lens.load(Relaxed));
        if len as usize > NAME_INLINE {
            u32::from_ne_bytes(open_slot.names.bytes()[..4].try_into().unwrap())
        } else {
            0
        }
    }

    /// Appends open `open`'s path and tag to `out`, and returns their lengths.
    /// Context `log` counts a refusal.
    pub fn names_read(&self, log: u32, open: u32, out: &mut Vec<u8>) -> (u32, u32) {
        let open_slot = self.open_s(open);
        let (path_len, tag_len) = (
            name_path_len(open_slot.name_lens.load(Relaxed)).min(PATH_MAX as u32),
            lens_tag(open_slot.name_lens.load(Relaxed)).min(TAG_MAX as u32),
        );
        let len = (path_len + tag_len) as usize;
        if len <= NAME_INLINE {
            out.extend_from_slice(&open_slot.names.bytes()[..len]);
        } else {
            self.chain_read(log, self.names_chain(open), len, out);
        }
        (path_len, tag_len)
    }

    /// Gives open `open` these names, inline if they fit and in a new chain if
    /// not. A path past PATH_MAX keeps its stored part, marked as cut. It
    /// returns false if the table is full, and the transaction then fails.
    /// The caller logged the fields first, or the open is new.
    #[inline]
    pub fn names_set(&self, txn: &mut Txn<'_, P>, open: u32, path: &[u8], tag: &[u8]) -> bool {
        let len = path.len() + tag.len();
        if len > NAME_INLINE {
            return self.names_chained(txn, open, path, tag);
        }
        let open_slot = self.open_s(open);
        open_slot.names.write_at(0, path);
        if !tag.is_empty() {
            open_slot.names.write_at(path.len(), tag);
        }
        open_slot.name_lens.store(lens_pack(path.len(), tag.len()), Relaxed);
        true
    }

    #[cold]
    #[inline(never)]
    fn names_chained(&self, txn: &mut Txn<'_, P>, open: u32, path: &[u8], tag: &[u8]) -> bool {
        let stored = stored_part(path);
        if stored.len() < path.len() {
            let ok = self.names_set(txn, open, stored, tag);
            if ok && !stored.is_empty() {
                self.mark_cut(open);
            }
            return ok;
        }
        let chain = self.name_new(txn, path, tag);
        if chain == 0 {
            return false;
        }
        let open_slot = self.open_s(open);
        open_slot.names.write_at(0, &chain.to_ne_bytes());
        open_slot.name_lens.store(lens_pack(path.len(), tag.len()), Relaxed);
        true
    }

    /// Marks open `open`'s path as cut (S11.1). The caller logged its
    /// `name_lens`, or the open is new.
    fn mark_cut(&self, open: u32) {
        let open_slot = self.open_s(open);
        open_slot.name_lens.store(open_slot.name_lens.load(Relaxed) | LENS_CUT, Relaxed);
    }

    /// Gives open `open` these names in place of its own, and frees the chain
    /// its own used. With `cut`, the path is a cut one already (S11.1). It
    /// returns false if the table is full, and the transaction then fails.
    pub fn names_put(
        &self,
        txn: &mut Txn<'_, P>,
        open: u32,
        path: &[u8],
        tag: &[u8],
        cut: bool,
    ) -> bool {
        let old = self.names_chain(open);
        let open_slot = self.open_s(open);
        txn.touch_u32(&open_slot.name_lens);
        txn.touch_bytes(&open_slot.names);
        let ok = self.names_set(txn, open, path, tag);
        if ok && cut && !path.is_empty() {
            self.mark_cut(open);
        }
        if ok && old != 0 {
            self.name_free(txn, old);
        }
        ok
    }

    /// tnl_open_set_path and tnl_open_set_tag (S11.1) replace an open's
    /// `path` or `tag` in one transaction. A path looked up before a move
    /// since `moves` gets TNL_MOVED, as an open's does. A Windows open's path
    /// below a directory that another context holds gets TNL_BREAK_PENDING
    /// and a `token`, as its open would (S3.9). Both checks take the whole
    /// path, and the open keeps the path's stored part.
    #[allow(clippy::too_many_arguments)]
    pub fn set_name(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        path: Option<&[u8]>,
        tag: Option<&[u8]>,
        moves: u64,
        token: &mut u64,
    ) -> i32 {
        *token = 0;
        if tag.is_some_and(|t| t.len() > TAG_MAX) {
            return TNL_INVALID;
        }
        for _ in 0..RETRIES {
            let Some((mut txn, open, _)) = self.lock_open(caller, handle) else {
                return TNL_NOT_FOUND;
            };
            if let Some(path) = path {
                // A `moves` of 0 wraps to the largest count, which no stamp
                // reaches.
                if self.stripe(txn.stripe).moved.load(Relaxed) > moves.wrapping_sub(1)
                    && self.moved_since(moves, path)
                {
                    txn.done();
                    return TNL_MOVED;
                }
                // S3.9: a hold counts only the Windows opens that have a path,
                // so a Windows open keeps one, and a path that stores nothing
                // is refused. The check runs under the open's stripe lock. So
                // a hold's walk either visits the stripe after this and counts
                // the new path, or visited it before and left the mark that
                // this reads (below.rs).
                let stores_none = stored_part(path).is_empty();
                if (stores_none || self.stripe(txn.stripe).rename_hold_count.load(Relaxed) != 0)
                    && self.open_s(open).open_state.load(Relaxed)
                        & (OPEN_STATE_NFS4 | OPEN_STATE_LOCAL | OPEN_STATE_POSIX)
                        == 0
                {
                    if stores_none {
                        txn.done();
                        return TNL_INVALID;
                    }
                    if let Some(key) = self.rename_over(caller, path) {
                        txn.done();
                        if let Some(status) = self.rename_wait(caller, scratch, key, token) {
                            return status;
                        }
                        continue;
                    }
                }
            }
            let mut buf = Vec::new();
            let (path_len, _) = self.names_read(txn.log(), open, &mut buf);
            let (old_path, old_tag) = buf.split_at(path_len as usize);
            // A new tag keeps a cut path's mark.
            let cut = path.is_none() && self.path_cut(open);
            self.names_put(&mut txn, open, path.unwrap_or(old_path), tag.unwrap_or(old_tag), cut);
            return self.end_txn(txn, caller, scratch, TNL_OK);
        }
        -libc::EAGAIN
    }

    /// tnl_set_tag (S11.1) sets the tag of the caller's owner.
    pub fn set_owner_tag(&self, caller: &Caller, tag: &[u8]) -> i32 {
        if tag.len() > OWNER_TAG_MAX {
            return TNL_INVALID;
        }
        if caller.proc_ == 0 || caller.proc_ > self.layout.max_procs {
            return -libc::EINVAL;
        }
        let proc_slot = self.proc_slot(caller.proc_);
        // The threads of this process take turns. Other processes only read.
        let mut seq = proc_slot.tag_seq.load(Relaxed);
        loop {
            if seq & 1 != 0 {
                std::hint::spin_loop();
                seq = proc_slot.tag_seq.load(Relaxed);
                continue;
            }
            match proc_slot.tag_seq.compare_exchange_weak(
                seq,
                seq.wrapping_add(1),
                Acquire,
                Relaxed,
            ) {
                Ok(_) => break,
                Err(seen) => seq = seen,
            }
        }
        // A reader that sees a new tag word must also see the odd sequence.
        fence(Release);
        let mut bytes = [0u8; 32];
        bytes[..tag.len()].copy_from_slice(tag);
        for (i, word) in proc_slot.tag.iter().enumerate() {
            word.store(u64::from_ne_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap()), Relaxed);
        }
        proc_slot.tag_len.store(tag.len() as u32, Relaxed);
        proc_slot.tag_seq.store(seq.wrapping_add(2), Release);
        TNL_OK
    }

    /// The pid and tag length of owner (proc, proc_gen), with the tag appended
    /// to `out`. It is (0, 0) if slot proc does not hold that owner. A writer
    /// that died partway through leaves no tag.
    pub fn owner_info(&self, proc: u32, proc_gen: u32, out: &mut Vec<u8>) -> (i32, u32) {
        if proc == 0 || proc > self.layout.max_procs {
            return (0, 0);
        }
        let proc_slot = self.proc_slot(proc);
        if proc_slot.gen.load(Acquire) != proc_gen || proc_slot.state.load(Acquire) == PROC_FREE {
            return (0, 0);
        }
        let pid = proc_slot.pid.load(Relaxed);
        for _ in 0..SEQ_TRIES {
            let seq = proc_slot.tag_seq.load(Acquire);
            if seq & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let len = (proc_slot.tag_len.load(Relaxed) as usize).min(OWNER_TAG_MAX);
            let mut bytes = [0u8; 32];
            for (i, word) in proc_slot.tag.iter().enumerate() {
                bytes[i * 8..i * 8 + 8].copy_from_slice(&word.load(Relaxed).to_ne_bytes());
            }
            fence(Acquire);
            if proc_slot.tag_seq.load(Relaxed) == seq {
                out.extend_from_slice(&bytes[..len]);
                return (pid, len as u32);
            }
        }
        (pid, 0)
    }
}
