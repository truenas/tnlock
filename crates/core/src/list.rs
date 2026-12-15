// SPDX-License-Identifier: LGPL-3.0-or-later
//! A listing (S11.2, S11.3) copies a bucket's files, or records, into
//! buffers under their stripe lock. The callback gets them with no lock
//! held, so it may call the engine itself.
//!
//! Within a bucket, files are sorted by id and records by key, on every
//! word of it. A cursor remembers a place in that order. `words[0]` holds
//! the bucket and `words[1..5]` the id or key. `words[0]` also carries
//! GIVEN once an entry of that bucket has been given out, and a record
//! key's kind above that. `words[5..8]` are spare.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch, RETRIES, RUN_BY_POSTER};
use crate::layout::*;
use crate::opens::make_handle;
use crate::platform::Platform;
use crate::procs::life_owner;
use crate::records::{RecKey, REC_KIND_FILE};
use crate::refusals::site;
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::Ordering::*;

/// One file read under its lock, and where its entries start in the
/// listing's vectors.
struct Row {
    id: FileId,
    info: FileInfo,
    delete_cookie: u64,
    opens: usize,
    grants: usize,
    locks: usize,
}

/// The buffers of a listing of files. Entries hold the offsets of their
/// paths, tags and owner tags in `bytes` until `fix` makes them pointers.
#[derive(Default)]
pub struct Listing {
    rows: Vec<Row>,
    opens: Vec<OpenInfo>,
    /// The offsets of each open's path, tag, owner tag and owner data.
    open_name_offsets: Vec<[usize; 4]>,
    grants: Vec<GrantInfo>,
    locks: Vec<LockInfo>,
    lock_tag_offsets: Vec<usize>,
    bytes: Vec<u8>,
    /// Maps owner (proc, proc_gen) to its pid and its owner tag's offset and
    /// length.
    owners: HashMap<(u32, u32), (i32, usize, u32)>,
}

impl Listing {
    fn clear(&mut self) {
        self.rows.clear();
        self.opens.clear();
        self.open_name_offsets.clear();
        self.grants.clear();
        self.locks.clear();
        self.lock_tag_offsets.clear();
        self.bytes.clear();
        self.owners.clear();
    }

    /// Counts each file's streams' opens (S2.2). A group holds a file and
    /// its streams together (file_place), so its rows have them all.
    fn count_streams(&mut self) {
        for i in 0..self.rows.len() {
            let id = self.rows[i].id;
            if id.stream == 0 {
                let same = |r: &Row| r.id.stream != 0 && r.id.same_file(&id);
                self.rows[i].info.stream_opens =
                    self.rows.iter().filter(|r| same(r)).map(|r| r.info.opens).sum();
            }
        }
    }

    fn fix(&mut self) {
        let base = self.bytes.as_ptr();
        for (open, offset) in self.opens.iter_mut().zip(&self.open_name_offsets) {
            unsafe {
                open.path.data = base.add(offset[0]) as *const c_void;
                open.tag.data = base.add(offset[1]) as *const c_void;
                open.owner_tag.data = base.add(offset[2]) as *const c_void;
                open.owner_data.data = base.add(offset[3]) as *const c_void;
            }
        }
        for (lock, &offset) in self.locks.iter_mut().zip(&self.lock_tag_offsets) {
            lock.owner_tag.data = unsafe { base.add(offset) } as *const c_void;
        }
    }

    fn file_list(&self, index: usize, flags: u32) -> FileList {
        let row = &self.rows[index];
        let at = |on: bool, p: *const u8| if on { p } else { std::ptr::null() };
        FileList {
            file: row.id,
            info: row.info,
            delete_cookie: row.delete_cookie,
            opens: at(flags & LIST_OPENS != 0, self.opens[row.opens..].as_ptr() as *const u8)
                as *const OpenInfo,
            grants: at(flags & LIST_GRANTS != 0, self.grants[row.grants..].as_ptr() as *const u8)
                as *const GrantInfo,
            locks: at(flags & LIST_LOCKS != 0, self.locks[row.locks..].as_ptr() as *const u8)
                as *const LockInfo,
        }
    }
}

const GIVEN: u64 = 1 << 32;
/// The bit of a cursor's `words[0]` where a record key's kind starts, above
/// GIVEN.
const REC_KIND_SHIFT: u32 = GIVEN.trailing_zeros() + 1;

/// A cursor's words after the entry with id or key words `id_words` was given.
/// They are `bucket_word`, which holds the bucket and its marks, then
/// `id_words`, then zeros.
fn given(bucket_word: u64, id_words: [u64; ID_WORDS]) -> [u64; 8] {
    let mut words = [0; 8];
    words[0] = bucket_word;
    words[1..1 + ID_WORDS].copy_from_slice(&id_words);
    words
}

/// The id or key words of the entry a cursor last gave.
fn given_words(cursor: &Cursor) -> [u64; ID_WORDS] {
    let mut id_words = [0; ID_WORDS];
    id_words.copy_from_slice(&cursor.words[1..1 + ID_WORDS]);
    id_words
}

/// A record read under its lock. `value` and `owner_tag` are offsets into the
/// listing's bytes.
struct RecRow {
    key: RecKey,
    len: u32,
    value: usize,
    owned: bool,
    pid: i32,
    owner_tag: usize,
    owner_tag_len: u32,
}

impl<P: Platform> Engine<P> {
    /// Owner (proc, proc_gen)'s pid and tag, read once per listing.
    fn owner_cached(&self, proc: u32, proc_gen: u32, listing: &mut Listing) -> (i32, usize, u32) {
        if let Some(&cached) = listing.owners.get(&(proc, proc_gen)) {
            return cached;
        }
        let offset = listing.bytes.len();
        let (pid, tag_len) = self.owner_info(proc, proc_gen, &mut listing.bytes);
        listing.owners.insert((proc, proc_gen), (pid, offset, tag_len));
        (pid, offset, tag_len)
    }

    /// A dead owner of a live open of file `file`. It is ended before the file
    /// is read.
    pub(crate) fn dead_owner(&self, caller: &Caller, file: u32) -> Option<(u32, u32)> {
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while self.step_ok(caller.log, site::DEAD_OWNER, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN == 0 {
                let (proc, proc_gen) =
                    (open_slot.owner.load(Relaxed), open_slot.owner_gen.load(Relaxed));
                if (proc, proc_gen) != (caller.proc_, caller.proc_gen)
                    && !self.owner_alive(proc, proc_gen)
                {
                    return Some((proc, proc_gen));
                }
            }
            open = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        None
    }

    fn snap_open(&self, caller: &Caller, id: &FileId, open: u32, listing: &mut Listing, now: u64) {
        let open_slot = self.open_s(open);
        let orphan = open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0;
        let (proc, proc_gen) = (open_slot.owner.load(Relaxed), open_slot.owner_gen.load(Relaxed));
        let mut info = if orphan { OI_ORPHAN } else { 0 };
        let open_flags = open_slot.flags.load(Relaxed) as u32;
        let state = open_slot.open_state.load(Relaxed);
        let kind = if state & OPEN_STATE_NFS4 != 0 {
            KIND_NFS4
        } else if state & OPEN_STATE_LOCAL != 0 {
            KIND_LOCAL
        } else {
            KIND_SMB2
        };
        if !orphan && (proc, proc_gen) == (caller.proc_, caller.proc_gen) {
            info |= OI_MINE;
        }
        let (mut granted, mut epoch, mut break_to) = (0, 0, 0);
        if let Some((_, grant_slot)) = self.open_grant(caller.log, open_slot) {
            (granted, epoch) = (grant_slot.state.load(Relaxed), grant_slot.epoch.load(Relaxed));
            if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                info |= OI_BREAKING;
                break_to = grant_slot.break_to.load(Relaxed);
            }
        }
        let durable_ms = crate::files::orphan_life(open_slot.durable_ms.load(Relaxed));
        let start = listing.bytes.len();
        let (mut path_len, tag_len) = self.names_read(caller.log, open, &mut listing.bytes);
        // S11.1: a cut path names no file, so the listing shows none.
        if self.path_cut(open) {
            listing.bytes.drain(start..start + path_len as usize);
            path_len = 0;
        }
        // tnlock_iter.h promises a NUL after the path's bytes.
        listing.bytes.insert(start + path_len as usize, 0);
        let (pid, owner_tag_offset, owner_tag_len) =
            if orphan { (0, start, 0) } else { self.owner_cached(proc, proc_gen, listing) };
        let open_slot = self.open_s(open);
        // S11.2: the owner data, which an orphan keeps too (S6.5).
        let owner_data_offset = listing.bytes.len();
        let owner_data_len = self.open_blob(caller.log, open_slot).map_or(0, |blob_slot| {
            let len = (blob_slot.owner_len.load(Relaxed) as usize).min(OWNER_DATA_MAX);
            listing.bytes.extend_from_slice(&blob_slot.owner_data.bytes()[..len]);
            len
        });
        listing.open_name_offsets.push([
            start,
            start + path_len as usize + 1,
            owner_tag_offset,
            owner_data_offset,
        ]);
        listing.opens.push(OpenInfo {
            file: *id,
            client: open_slot.client.get(),
            lease: open_slot.lease.get(),
            cookie: open_slot.cookie.load(Relaxed),
            id: make_handle(open, open_slot.file.load(Relaxed), open_slot.header.load_gen(Relaxed)),
            opened: open_slot.opened.load(Relaxed) as u64,
            expires_ms: if orphan {
                (open_slot.orphan_since.load(Relaxed) + durable_ms as u64).saturating_sub(now)
            } else {
                0
            },
            path: Datum { len: path_len as u64, ..Datum::default() },
            tag: Datum { len: tag_len as u64, ..Datum::default() },
            owner_tag: Datum { len: owner_tag_len as u64, ..Datum::default() },
            access: open_slot.header.aux.load(Relaxed),
            share: open_slot.share.load(Relaxed) as u32,
            // TNL_OPEN_ALLOC, TNL_OPEN_IO and TNL_OPEN_POSIX are kept in the
            // state byte.
            flags: (open_flags
                | if state & OPEN_STATE_ALLOC != 0 { OPEN_ALLOC } else { 0 }
                | if state & OPEN_STATE_IO != 0 { OPEN_IO } else { 0 }
                | if state & OPEN_STATE_POSIX != 0 { OPEN_POSIX } else { 0 })
                & OPEN_PUBLIC,
            info,
            granted,
            epoch,
            break_to,
            pid,
            durable_ms,
            kind,
            owner_data: Datum { len: owner_data_len as u64, ..Datum::default() },
        });
    }

    fn snap_grant(&self, log: u32, id: &FileId, grant: u32, listing: &mut Listing, now: u64) {
        let grant_slot = self.grant(grant);
        let breaking = grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0;
        let mut pid = 0;
        let home = grant_slot.home.load(Relaxed);
        if self.ctx_valid(log, site::SNAP_GRANT, home, grant_slot.home_gen.load(Relaxed)) {
            let ctx_slot = self.ctx_s(home);
            let (proc, proc_gen) = (ctx_slot.proc_.load(Relaxed), ctx_slot.proc_gen.load(Relaxed));
            if proc != 0
                && proc <= self.layout.max_procs
                && self.proc_slot(proc).gen.load(Relaxed) == proc_gen
            {
                pid = self.proc_slot(proc).pid.load(Relaxed);
            }
        }
        let mut flags = if breaking { GI_BREAKING } else { 0 };
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0 {
            flags |= GI_DELEG;
        }
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_OPLOCK != 0 {
            flags |= GI_OPLOCK;
        }
        // An orphan grant's break, if any, is held until it expires (S4.6).
        let until = if grant_slot.flags.load(Relaxed) & GRANT_FLAG_ORPHAN != 0 {
            flags |= GI_ORPHAN;
            self.grant_expiry(grant_slot)
        } else if breaking {
            grant_slot.deadline.load(Relaxed)
        } else {
            0
        };
        listing.grants.push(GrantInfo {
            file: *id,
            client: grant_slot.client.get(),
            lease: grant_slot.lease.get(),
            state: grant_slot.state.load(Relaxed),
            epoch: grant_slot.epoch.load(Relaxed),
            break_to: if breaking { grant_slot.break_to.load(Relaxed) } else { 0 },
            flags,
            opens: grant_slot.open_count.load(Relaxed),
            pid,
            timeout_ms: until.saturating_sub(now),
        });
    }

    fn snap_lock(&self, caller: &Caller, id: &FileId, lock: u32, listing: &mut Listing) {
        let lock_slot = self.lock_s(lock);
        let (proc, proc_gen) = (lock_slot.proc_.load(Relaxed), lock_slot.proc_gen.load(Relaxed));
        let (pid, owner_tag_offset, owner_tag_len) = if proc == 0 {
            (0, listing.bytes.len(), 0)
        } else {
            self.owner_cached(proc, proc_gen, listing)
        };
        let lock_slot = self.lock_s(lock);
        let mine = proc != 0 && (proc, proc_gen) == (caller.proc_, caller.proc_gen);
        listing.lock_tag_offsets.push(owner_tag_offset);
        listing.locks.push(LockInfo {
            file: *id,
            owner: lock_slot.owner.load(Relaxed),
            off: lock_slot.offset.load(Relaxed),
            len: lock_slot.len.load(Relaxed),
            open: lock_slot.handle.load(Relaxed),
            owner_tag: Datum { len: owner_tag_len as u64, ..Datum::default() },
            flags: lock_slot.flags.load(Relaxed) & LK_EXCL | if mine { LK_MINE } else { 0 },
            pid,
            kind: if lock_slot.flags.load(Relaxed) & LK_POSIX != 0 {
                LOCK_POSIX
            } else {
                LOCK_WINDOWS
            },
            pad: 0,
        });
    }

    /// Reads file `file` into the listing. The caller holds its stripe lock.
    fn snap_file(&self, caller: &Caller, file: u32, flags: u32, listing: &mut Listing, now: u64) {
        let file_slot = self.file(file);
        let id = file_slot.id.get();
        let mut row = Row {
            id,
            info: FileInfo {
                opens: file_slot.open_count.load(Relaxed),
                orphans: file_slot.orphan_count.load(Relaxed),
                grants: file_slot.grant_count.load(Relaxed),
                locks: file_slot.lock_count.load(Relaxed),
                waiters: file_slot.waiter_count.load(Relaxed),
                flags: file_slot.flags.load(Relaxed) & FILE_DELETE_PENDING,
                stream_opens: 0,
                pad: 0,
            },
            delete_cookie: if file_slot.flags.load(Relaxed) & FILE_DELETE_PENDING != 0 {
                file_slot.delete_cookie.load(Relaxed)
            } else {
                0
            },
            opens: listing.opens.len(),
            grants: listing.grants.len(),
            locks: listing.locks.len(),
        };
        if flags & LIST_OPENS != 0 {
            let mut open = self.file(file).opens.load(Relaxed);
            while self.step_ok(
                caller.log,
                site::SNAP_FILE,
                TABLE_OPEN,
                open,
                (listing.opens.len() - row.opens) as u32,
            ) {
                self.snap_open(caller, &id, open, listing, now);
                open = self.open_s(open).next.load(Relaxed);
            }
            row.info.opens = (listing.opens.len() - row.opens) as u32;
        }
        if flags & LIST_GRANTS != 0 {
            let mut grant = self.file(file).grants.load(Relaxed);
            while self.step_ok(
                caller.log,
                site::SNAP_FILE,
                TABLE_GRANT,
                grant,
                (listing.grants.len() - row.grants) as u32,
            ) {
                self.snap_grant(caller.log, &id, grant, listing, now);
                grant = self.grant(grant).next.load(Relaxed);
            }
            row.info.grants = (listing.grants.len() - row.grants) as u32;
        }
        if flags & LIST_LOCKS != 0 {
            let mut lock = self.file(file).locks.load(Relaxed);
            while self.step_ok(
                caller.log,
                site::SNAP_FILE,
                TABLE_LOCK,
                lock,
                (listing.locks.len() - row.locks) as u32,
            ) {
                self.snap_lock(caller, &id, lock, listing);
                lock = self.lock_s(lock).next.load(Relaxed);
            }
            row.info.locks = (listing.locks.len() - row.locks) as u32;
        }
        listing.rows.push(row);
    }

    /// Reads the files of the group of bucket `bucket`, or only `only`, under
    /// their stripe lock. A group holds a file and its streams together
    /// (file_place). It first applies what is due and ends dead owners in
    /// the way.
    fn snap_files(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        bucket: u32,
        only: Option<&FileId>,
        flags: u32,
        listing: &mut Listing,
    ) -> i32 {
        let stripe = self.bucket_stripe(bucket);
        for _ in 0..RETRIES {
            listing.clear();
            let now = self.platform.now_ms();
            let mut txn = self.begin(stripe, caller);
            let mut dead = None;
            'group: for group_bucket in self.group(bucket) {
                let mut file = self.fbucket(group_bucket).load(Relaxed);
                let mut file_steps = 0;
                while txn.step_ok(site::SNAP_FILES, TABLE_FILE, file, file_steps) {
                    file_steps += 1;
                    let next = self.file(file).next.load(Relaxed);
                    if only.is_none_or(|id| self.file(file).id.get() == *id) {
                        self.prune(&mut txn, scratch, file);
                        if !self.maybe_drop_file(&mut txn, file) {
                            dead = self.dead_owner(caller, file);
                            if dead.is_some() {
                                break 'group;
                            }
                            // A name's reservation is not a file (S3.8).
                            if self.file(file).id.get().pad == 0 {
                                self.snap_file(caller, file, flags, listing, now);
                            }
                        }
                    }
                    file = next;
                }
            }
            let ok = txn.done();
            self.flush(caller, scratch);
            if let Some((proc, proc_gen)) = dead {
                if !self.reap(caller, proc, proc_gen) {
                    return RUN_BY_POSTER;
                }
                // Another process may be ending the owner, so this one
                // yields to it.
                std::thread::yield_now();
                continue;
            }
            if !ok {
                return -libc::ENOSPC;
            }
            listing.count_streams();
            listing.fix();
            return TNL_OK;
        }
        -libc::EAGAIN
    }

    /// tnl_forall (S11.2).
    pub fn forall(
        &self,
        caller: &Caller,
        flags: u32,
        cursor: &mut Cursor,
        callback: &mut dyn FnMut(&FileList) -> i32,
    ) -> i32 {
        if flags & !(LIST_OPENS | LIST_GRANTS | LIST_LOCKS) != 0 {
            return TNL_INVALID;
        }
        self.maybe_sweep(caller);
        let bucket_count = self.layout.file_bucket_mask as u64 + 1;
        let (mut listing, mut scratch) = (Listing::default(), Scratch::new());
        // The walk goes a group at a time, so that a file and its streams
        // come in one read.
        while (cursor.words[0] as u32 as u64) < bucket_count {
            let bucket = self.group(cursor.words[0] as u32).start;
            if self.group(bucket).any(|group_bucket| self.fbucket(group_bucket).load(Acquire) != 0)
            {
                let status =
                    self.snap_files(caller, &mut scratch, bucket, None, flags, &mut listing);
                if status != TNL_OK {
                    return status;
                }
                let skip = (cursor.words[0] & GIVEN != 0).then_some(given_words(cursor));
                let mut order: Vec<usize> = (0..listing.rows.len()).collect();
                order.sort_by_key(|&i| listing.rows[i].id.words());
                for i in order {
                    let id_words = listing.rows[i].id.words();
                    if skip.is_some_and(|last| id_words <= last) {
                        continue;
                    }
                    let result = callback(&listing.file_list(i, flags));
                    cursor.words = given(bucket as u64 | GIVEN, id_words);
                    if result != 0 {
                        return result;
                    }
                }
            }
            cursor.words = [self.group(bucket).end as u64, 0, 0, 0, 0, 0, 0, 0];
        }
        TNL_OK
    }

    /// Reads one file at one instant, for tnl_file_opens and tnl_file_locks.
    pub fn file_list(
        &self,
        caller: &Caller,
        id: &FileId,
        flags: u32,
        callback: &mut dyn FnMut(&FileList) -> i32,
    ) -> i32 {
        self.maybe_sweep(caller);
        let (bucket, _) = self.file_place(id);
        let (mut listing, mut scratch) = (Listing::default(), Scratch::new());
        let status = self.snap_files(caller, &mut scratch, bucket, Some(id), flags, &mut listing);
        if status != TNL_OK {
            return status;
        }
        if listing.rows.is_empty() {
            return TNL_NOT_FOUND;
        }
        callback(&listing.file_list(0, flags))
    }

    /// Reads namespace `namespace`'s records of bucket `bucket` under their
    /// lock, after ending the dead owners of owned ones.
    fn snap_recs(
        &self,
        caller: &Caller,
        bucket: u32,
        namespace: u32,
        rows: &mut Vec<RecRow>,
        bytes: &mut Vec<u8>,
    ) -> i32 {
        let stripe = self.layout.file_stripes
            + self.layout.cookie_stripes
            + (bucket & (self.layout.record_stripes - 1));
        for _ in 0..RETRIES {
            rows.clear();
            bytes.clear();
            let mut txn = self.begin(stripe, caller);
            let mut dead = None;
            let mut link = self.rbucket(bucket).load(Relaxed);
            let mut record_steps = 0;
            while link != 0 {
                let (table, index) = Self::rec_ref(link);
                if !self.valid_idx(table, index) || record_steps >= self.rec_steps {
                    txn.note(site::SNAP_RECS, table, index);
                    break;
                }
                record_steps += 1;
                let record = self.rec(table, index);
                link = record.next.load(Relaxed);
                if record.namespace.load(Relaxed) != namespace {
                    continue;
                }
                let (proc, proc_gen) = (record.owner.load(Relaxed), record.owner_gen.load(Relaxed));
                if proc != 0
                    && (proc, proc_gen) != (caller.proc_, caller.proc_gen)
                    && !self.owner_alive(proc, proc_gen)
                {
                    dead = Some((proc, proc_gen));
                    break;
                }
                let record = self.rec(table, index);
                let mut len = record.len.load(Relaxed) as usize;
                if len > self.rec_cap(table) {
                    txn.note(site::SNAP_RECS, table, index);
                    len = self.rec_cap(table);
                }
                let value = bytes.len();
                bytes.extend_from_slice(unsafe {
                    std::slice::from_raw_parts(self.rec_val(table, index), len)
                });
                let owner_tag_offset = bytes.len();
                let (pid, owner_tag_len) =
                    if proc != 0 { self.owner_info(proc, proc_gen, bytes) } else { (0, 0) };
                rows.push(RecRow {
                    key: record.rec_key(),
                    len: len as u32,
                    value,
                    owned: proc != 0,
                    pid,
                    owner_tag: owner_tag_offset,
                    owner_tag_len,
                });
            }
            txn.done();
            if let Some((proc, proc_gen)) = dead {
                if !self.reap(caller, proc, proc_gen) {
                    return RUN_BY_POSTER;
                }
                std::thread::yield_now();
                continue;
            }
            return TNL_OK;
        }
        -libc::EAGAIN
    }

    /// tnl_rec_forall (S11.3).
    pub fn rec_forall(
        &self,
        caller: &Caller,
        namespace: u32,
        cursor: &mut Cursor,
        callback: &mut dyn FnMut(&RecInfo) -> i32,
    ) -> i32 {
        self.maybe_sweep(caller);
        let bucket_count = self.layout.record_bucket_mask as u64 + 1;
        let (mut rows, mut bytes) = (Vec::new(), Vec::new());
        while (cursor.words[0] as u32 as u64) < bucket_count {
            let bucket = cursor.words[0] as u32;
            if self.rbucket(bucket).load(Acquire) != 0 {
                let status = self.snap_recs(caller, bucket, namespace, &mut rows, &mut bytes);
                if status != TNL_OK {
                    return status;
                }
                rows.sort_by_key(|row| (row.key.kind, row.key.words));
                let skip = (cursor.words[0] & GIVEN != 0)
                    .then_some(((cursor.words[0] >> REC_KIND_SHIFT) as u32, given_words(cursor)));
                for row in &rows {
                    if skip.is_some_and(|last| (row.key.kind, row.key.words) <= last) {
                        continue;
                    }
                    let info = RecInfo {
                        key: row.key.key(),
                        file: row.key.file(),
                        ns: namespace,
                        flags: if row.owned { REC_OWNED } else { 0 }
                            | if row.key.kind == REC_KIND_FILE { REC_FILE } else { 0 },
                        val: Datum {
                            data: unsafe { bytes.as_ptr().add(row.value) } as *const c_void,
                            len: row.len as u64,
                        },
                        owner_tag: Datum {
                            data: unsafe { bytes.as_ptr().add(row.owner_tag) } as *const c_void,
                            len: row.owner_tag_len as u64,
                        },
                        pid: row.pid,
                        pad: 0,
                    };
                    let status = callback(&info);
                    let key_words = row.key.words;
                    cursor.words = given(
                        bucket as u64 | GIVEN | (row.key.kind as u64) << REC_KIND_SHIFT,
                        key_words,
                    );
                    if status != 0 {
                        return status;
                    }
                }
            }
            cursor.words = [bucket as u64 + 1, 0, 0, 0, 0, 0, 0, 0];
        }
        TNL_OK
    }

    /// tnl_proc_forall (S11.2) lists the attached owners.
    pub fn proc_forall(&self, caller: &Caller, callback: &mut dyn FnMut(&ProcInfo) -> i32) -> i32 {
        self.maybe_sweep(caller);
        let mut ctx_counts: HashMap<(u32, u32), u32> = HashMap::new();
        for i in 1..self.scan_end(TABLE_CTX) {
            let life = self.ctx_s(i).life.load(Acquire);
            if i != self.clean_ctx() && life & LIFE_KIND == LIFE_IN_USE {
                if let Some(owner) = life_owner(life) {
                    *ctx_counts.entry(owner).or_default() += 1;
                }
            }
        }
        let mut tag = Vec::with_capacity(OWNER_TAG_MAX);
        for proc in 1..=self.layout.max_procs {
            let proc_slot = self.proc_slot(proc);
            if proc_slot.state.load(Acquire) != PROC_ACTIVE {
                continue;
            }
            let proc_gen = proc_slot.gen.load(Acquire);
            tag.clear();
            let (pid, tag_len) = self.owner_info(proc, proc_gen, &mut tag);
            let info = ProcInfo {
                pid,
                contexts: ctx_counts.get(&(proc, proc_gen)).copied().unwrap_or(0),
                flags: if (proc, proc_gen) == (caller.proc_, caller.proc_gen) {
                    PI_SELF
                } else {
                    0
                },
                pad: 0,
                owner_tag: Datum { data: tag.as_ptr() as *const c_void, len: tag_len as u64 },
                attached: proc_slot.attached.load(Relaxed),
            };
            let result = callback(&info);
            if result != 0 {
                return result;
            }
        }
        TNL_OK
    }
}
