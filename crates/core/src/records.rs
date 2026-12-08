// SPDX-License-Identifier: LGPL-3.0-or-later
//! Records (S8) map (ns, key) to a value, in slots of two sizes. A key is
//! a `Key` or a file (`RecKey`), and a lookup compares all of it.

use crate::abi::*;
use crate::engine::{Caller, Engine, Txn};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::*;

/// A record's key (S8.1). It holds a `Key`'s words then zeros, or a file's
/// words with `kind` REC_KIND_FILE. A lookup compares all of it.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct RecKey {
    pub words: [u64; ID_WORDS],
    pub kind: u32,
}

pub const REC_KIND_KEY: u32 = 0;
pub const REC_KIND_FILE: u32 = 1;

impl RecKey {
    #[inline]
    pub fn of_key(key: &Key) -> RecKey {
        RecKey { words: [key.hi, key.lo, 0, 0], kind: REC_KIND_KEY }
    }

    #[inline]
    pub fn of_file(file_id: &FileId) -> RecKey {
        RecKey { words: file_id.words(), kind: REC_KIND_FILE }
    }

    /// The tnl_key of a record keyed by one, or zero for a file's record.
    pub fn key(&self) -> Key {
        if self.kind == REC_KIND_KEY {
            Key { hi: self.words[0], lo: self.words[1] }
        } else {
            Key::default()
        }
    }

    /// The file of a record keyed by one, or zero for a key's record.
    pub fn file(&self) -> FileId {
        if self.kind == REC_KIND_FILE {
            FileId::from_words(self.words)
        } else {
            FileId::default()
        }
    }
}

/// What a record may be keyed by.
pub trait RecKeyed {
    fn rec_key(&self) -> RecKey;
}

impl RecKeyed for Key {
    fn rec_key(&self) -> RecKey {
        RecKey::of_key(self)
    }
}

impl RecKeyed for FileId {
    fn rec_key(&self) -> RecKey {
        RecKey::of_file(self)
    }
}

impl RecKeyed for RecKey {
    fn rec_key(&self) -> RecKey {
        *self
    }
}

/// The bit of a record chain link that says its slot is in TABLE_RECORDS_LARGE.
const LINK_LARGE: u32 = 0x8000_0000;

impl<P: Platform> Engine<P> {
    /// How many value bytes a slot of record table `table` holds, which is
    /// RECS_MAX for TABLE_RECORDS_SMALL and REC_MAX for TABLE_RECORDS_LARGE.
    /// Rounding to 64 bytes gives a TABLE_RECORDS_LARGE slot more room than a
    /// value may take. A stored length is clamped to this count.
    #[inline]
    pub fn rec_cap(&self, table: usize) -> usize {
        (self.layout.tables[table].size as usize)
            .saturating_sub(std::mem::size_of::<RecHdr>())
            .min(REC_MAX)
    }

    #[inline]
    pub(crate) fn rec_val(&self, table: usize, index: u32) -> *mut u8 {
        // The pointer comes from the slot's pointer, since one made from a
        // reference to the header would cover only the header.
        unsafe { self.slot_ptr::<u8>(table, index).add(std::mem::size_of::<RecHdr>()) }
    }

    /// The table and slot of a record, and those of its chain predecessor.
    /// Each record call inlines it, and holds the record's stripe.
    #[inline(always)]
    fn rec_find(&self, bucket: u32, namespace: u32, key: &RecKey) -> (usize, u32, usize, u32) {
        let head = self.rbucket(bucket).load(Relaxed);
        let (mut prev_table, mut prev_index) = (0usize, 0u32);
        let mut link = head;
        // A chain is region data, so its walk is bounded. It follows no
        // link out of the tables. Slot 0, the reserved one, is in them. It
        // follows no more links than there are slots, so a loop ends. Each
        // bound costs one compare a step.
        let mut left = self.rec_steps;
        while link != 0 {
            let (table, index) = Self::rec_ref(link);
            if index >= self.counts[table] {
                break;
            }
            let record = self.rec(table, index);
            if record.namespace.load(Relaxed) == namespace
                && record.key.get() == key.words
                && record.kind.load(Relaxed) == key.kind
            {
                return (table, index, prev_table, prev_index);
            }
            prev_table = table;
            prev_index = index;
            link = record.next.load(Relaxed);
            left -= 1;
            if left == 0 {
                break;
            }
        }
        // A walk that ends on a link stopped at a slot out of its table, or
        // at the bound that only a chain that loops reaches. It records the
        // refusal after the loop, so that the loop makes no call, and without
        // the transaction, which `rec_get` would then copy for `done`.
        if link != 0 {
            self.rec_refused(namespace, key, link);
        }
        (0, 0, 0, 0)
    }

    /// A refusal of link `link` in the chain of record (namespace, key). It
    /// counts for the context that holds the record's stripe, the caller's,
    /// as the stripe's log word names it (Engine::begin).
    #[cold]
    #[inline(never)]
    fn rec_refused(&self, namespace: u32, key: &RecKey, link: u32) {
        let (table, index) = Self::rec_ref(link);
        let stripe = self.rec_place(namespace, key).1;
        self.refused(self.stripe(stripe).log.load(Relaxed) >> 1, site::REC_FIND, table, index);
    }

    /// A chain link names a slot of either table. The high bit means the
    /// large table.
    #[inline]
    pub(crate) fn rec_ref(link: u32) -> (usize, u32) {
        if link & LINK_LARGE != 0 {
            (TABLE_RECORDS_LARGE, link & !LINK_LARGE)
        } else {
            (TABLE_RECORDS_SMALL, link)
        }
    }

    #[inline]
    fn rec_link(table: usize, index: u32) -> u32 {
        if table == TABLE_RECORDS_LARGE {
            index | LINK_LARGE
        } else {
            index
        }
    }

    fn rec_unlink(
        &self,
        txn: &mut Txn<'_, P>,
        bucket: u32,
        table: usize,
        index: u32,
        prev_table: usize,
        prev_index: u32,
    ) {
        let next = self.rec(table, index).next.load(Relaxed);
        if prev_index == 0 {
            let head = self.rbucket(bucket);
            txn.touch_u32(head);
            head.store(next, Release);
        } else {
            let prev = self.rec(prev_table, prev_index);
            txn.touch(prev);
            prev.next.store(next, Relaxed);
        }
        txn.free(table, index);
    }

    pub fn rec_put<K: RecKeyed + ?Sized>(
        &self,
        caller: &Caller,
        namespace: u32,
        key: &K,
        value: &[u8],
        flags: u32,
    ) -> i32 {
        if value.len() > REC_MAX || flags & !(REC_CREATE | REC_OWNED | REC_DURABLE) != 0 {
            return TNL_INVALID;
        }
        let key = &key.rec_key();
        let (bucket, stripe) = self.rec_place(namespace, key);
        let mut txn = self.begin(stripe, caller);
        let (table, index, prev_table, prev_index) = self.rec_find(bucket, namespace, key);
        if index != 0 && flags & REC_CREATE != 0 {
            txn.done();
            return TNL_EXISTS;
        }
        // A replace takes a new slot too, since the size class may change.
        let new_table =
            if value.len() <= RECS_MAX { TABLE_RECORDS_SMALL } else { TABLE_RECORDS_LARGE };
        let new_index = txn.alloc(new_table);
        if new_index == 0 {
            txn.done();
            return -libc::ENOSPC;
        }
        {
            let record = self.rec(new_table, new_index);
            record.key.set(key.words);
            record.kind.store(key.kind, Relaxed);
            record.namespace.store(namespace, Relaxed);
            record.len.store(value.len() as u32, Relaxed);
            if flags & REC_OWNED != 0 {
                record.owner.store(caller.proc_, Relaxed);
                record.owner_gen.store(caller.proc_gen, Relaxed);
            } else {
                record.owner.store(0, Relaxed);
                record.owner_gen.store(0, Relaxed);
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    value.as_ptr(),
                    self.rec_val(new_table, new_index),
                    value.len(),
                )
            };
        }
        if index != 0 {
            // The new record takes the old one's place in the chain.
            let record = self.rec(new_table, new_index);
            record.next.store(self.rec(table, index).next.load(Relaxed), Relaxed);
            if prev_index == 0 {
                let head = self.rbucket(bucket);
                txn.touch_u32(head);
                head.store(Self::rec_link(new_table, new_index), Release);
            } else {
                let prev = self.rec(prev_table, prev_index);
                txn.touch(prev);
                prev.next.store(Self::rec_link(new_table, new_index), Relaxed);
            }
            txn.free(table, index);
        } else {
            let head = self.rbucket(bucket);
            txn.touch_u32(head);
            self.rec(new_table, new_index).next.store(head.load(Relaxed), Relaxed);
            head.store(Self::rec_link(new_table, new_index), Release);
        }
        if !txn.done() {
            return -libc::ENOSPC;
        }
        if flags & REC_DURABLE != 0 {
            return crate::backend::rec_put(namespace, key, value);
        }
        TNL_OK
    }

    pub fn rec_get<K: RecKeyed + ?Sized>(
        &self,
        caller: &Caller,
        namespace: u32,
        key: &K,
        buf: &mut [u8],
        len: &mut u32,
    ) -> i32 {
        let key = &key.rec_key();
        let (bucket, stripe) = self.rec_place(namespace, key);
        let txn = self.begin(stripe, caller);
        let (table, index, _, _) = self.rec_find(bucket, namespace, key);
        let status = if index == 0 {
            TNL_NOT_FOUND
        } else {
            let record = self.rec(table, index);
            let value_len = (record.len.load(Relaxed) as usize).min(self.rec_cap(table));
            if value_len > buf.len() {
                *len = value_len as u32;
                TNL_TOO_BIG
            } else {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        self.rec_val(table, index),
                        buf.as_mut_ptr(),
                        value_len,
                    )
                };
                *len = value_len as u32;
                TNL_OK
            }
        };
        txn.done();
        status
    }

    pub fn rec_del<K: RecKeyed + ?Sized>(&self, caller: &Caller, namespace: u32, key: &K) -> i32 {
        let key = &key.rec_key();
        let (bucket, stripe) = self.rec_place(namespace, key);
        let mut txn = self.begin(stripe, caller);
        let (table, index, prev_table, prev_index) = self.rec_find(bucket, namespace, key);
        if index == 0 {
            txn.done();
            return TNL_NOT_FOUND;
        }
        self.rec_unlink(&mut txn, bucket, table, index, prev_table, prev_index);
        txn.done();
        crate::backend::rec_gone(namespace, key);
        TNL_OK
    }

    /// Drops the records owned by an ended owner (S8.2).
    pub fn rec_reap(&self, caller: &Caller, proc: u32, proc_gen: u32) {
        for table in [TABLE_RECORDS_SMALL, TABLE_RECORDS_LARGE] {
            for i in 1..self.scan_end(table) {
                let record = self.rec(table, i);
                if record.header.load_state(Relaxed) != SLOT_USED
                    || record.owner.load(Relaxed) != proc
                    || record.owner_gen.load(Relaxed) != proc_gen
                {
                    continue;
                }
                let (namespace, key) = (record.namespace.load(Relaxed), record.rec_key());
                let (bucket, stripe) = self.rec_place(namespace, &key);
                let mut txn = self.begin(stripe, caller);
                let (found_table, found_index, prev_table, prev_index) =
                    self.rec_find(bucket, namespace, &key);
                if found_index != 0
                    && found_table == table
                    && found_index == i
                    && self.rec(table, i).owner.load(Relaxed) == proc
                    && self.rec(table, i).owner_gen.load(Relaxed) == proc_gen
                {
                    self.rec_unlink(&mut txn, bucket, table, i, prev_table, prev_index);
                }
                txn.done();
            }
        }
    }
}
