// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module counts the opens below a directory (S3.9) and moves the
//! stored paths after a rename (S11.1). Both compare the paths that
//! servers stored with their opens, so both walk the files of each stripe
//! under its lock. A move of one file's paths walks that file's stripe
//! alone.
//!
//! A rename's hold makes new Windows opens below the directory wait from
//! the count until the rename is done, and so does a path set on a Windows
//! open. The hold is in the header's table before the walk starts, and the
//! walk marks each stripe under its lock. An open or a path set reads its
//! stripe's mark in its own transaction. So it either took the lock before
//! the walk's visit, and the walk counts its path, or it took the lock
//! after, and it sees the mark. A hold also waits for a move that another
//! context announced into the directory (moves.rs).

use crate::abi::*;
use crate::creates::fold_upper;
use crate::engine::{ctx_word, Caller, Engine, Scratch, Txn, RETRIES, RUN_BY_POSTER, SEQ_TRIES};
use crate::grants::{what_target, Brk};
use crate::hash::Message;
use crate::layout::*;
use crate::moves::{move_key, MOVES_STRIPE};
use crate::names::stored_part;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::{fence, Ordering::*};

/// Where directory `dir` ends in path `path`, if `path` is `dir` or a path
/// below it. The result is `path.len()` or the index of a `/`. With `caseless`,
/// names compare as TNL_NAME_CASELESS folds them (S3.8).
pub fn path_at(dir: &[u8], path: &[u8], caseless: bool) -> Option<usize> {
    let trimmed = dir.strip_suffix(b"/").unwrap_or(dir);
    let len = trimmed.len();
    if caseless && !(trimmed.is_ascii() && path[..path.len().min(len + 1)].is_ascii()) {
        return folded_at(trimmed, path);
    }
    let same = path.len() >= len
        && if caseless {
            path[..len].eq_ignore_ascii_case(trimmed)
        } else {
            path[..len] == *trimmed
        };
    (same && (path.len() == len || path[len] == b'/')).then_some(len)
}

/// path_at for names that are not all ASCII, which folds one name at a
/// time. No character folds to a `/`, so this compares as a fold of whole
/// paths would.
#[cold]
#[inline(never)]
fn folded_at(dir: &[u8], path: &[u8]) -> Option<usize> {
    let (mut folded_dir, mut folded_path) = (Vec::new(), Vec::new());
    let mut names = dir.split(|&x| x == b'/').peekable();
    let mut at = 0;
    while let Some(name) = names.next() {
        let end = path[at..].iter().position(|&x| x == b'/').map_or(path.len(), |k| at + k);
        folded_dir.clear();
        folded_path.clear();
        fold_upper(name, |x| folded_dir.extend_from_slice(x));
        fold_upper(&path[at..end], |x| folded_path.extend_from_slice(x));
        if folded_dir != folded_path {
            return None;
        }
        if names.peek().is_none() {
            return Some(end);
        }
        if end == path.len() {
            return None;
        }
        at = end + 1;
    }
    None
}

/// How many names `path` has. A name is what lies between slashes, so
/// "/s/d" has three: "", "s" and "d".
pub(crate) fn names_in(path: &[u8]) -> u32 {
    let trimmed = path.strip_suffix(b"/").unwrap_or(path);
    trimmed.iter().filter(|&&b| b == b'/').count() as u32 + 1
}

/// The key of the first `count` names of `path`, folded as TNL_NAME_CASELESS
/// folds them with `caseless`. A rename hold has the key of its whole
/// directory. The tag keeps these keys apart from name keys (S3.8), since
/// a hold reserves its key.
pub fn names_key(path: &[u8], count: u32, caseless: bool) -> u64 {
    const TAG: &[u8] = b"tnlock rename hold";
    // The first `count` names end at the count-th slash, or at the end of a
    // path that has fewer.
    let mut end = if count == 0 { 0 } else { path.len() };
    let mut slashes = 0;
    for (at, &byte) in path.iter().enumerate() {
        if byte == b'/' {
            slashes += 1;
            if slashes == count as usize {
                end = at;
                break;
            }
        }
    }
    let mut message = Message::default();
    message.put(TAG);
    message.put(&[caseless as u8]);
    // A slash folds to itself and is never part of another character, so
    // one fold of the names and their slashes gives the bytes that a fold of
    // each name would.
    if caseless {
        fold_upper(&path[..end], |x| message.put(x));
    } else {
        message.put(&path[..end]);
    }
    message.hash().max(1)
}

/// The key of the hold of directory `dir`, and its number of names.
fn dir_key(dir: &[u8], caseless: bool) -> (u64, u32) {
    let count = names_in(dir);
    (names_key(dir, count, caseless), count)
}

/// Changes hold entry `entry`'s fields while its sequence is odd. A writer
/// that died leaves the sequence odd, and the next one makes it even.
fn rename_write(entry: &RenameHold, change: impl FnOnce()) {
    let seq = entry.seq.load(Relaxed) | 1;
    entry.seq.store(seq, Relaxed);
    fence(Release);
    change();
    entry.seq.store(seq.wrapping_add(1), Release);
}

/// The target of a grant below a directory that is renamed. Handle caching
/// goes, and a batch oplock with it (MS-FSA 2.1.4.2). RFC 8881 10.4.4
/// recalls a delegation there only where open files deny the rename, and
/// NFS4 opens deny none (S3.9).
fn below_target(state: u32, grant_flags: u32) -> u32 {
    if grant_flags & GRANT_FLAG_RECALL != 0 {
        state
    } else {
        what_target(state, grant_flags, BREAK_NAME)
    }
}

impl<P: Platform> Engine<P> {
    /// Counts the opens of file `file` strictly below directory `dir`, and the
    /// Windows ones among them (S3.9).
    fn opens_below(
        &self,
        log: u32,
        file: u32,
        dir: &[u8],
        caseless: bool,
        buf: &mut Vec<u8>,
    ) -> (u64, u64) {
        let (mut all, mut windows) = (0, 0);
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while self.step_ok(log, site::OPENS_BELOW, TABLE_OPEN, open, open_steps) {
            open_steps += 1;
            let open_slot = self.open_s(open);
            let lens = open_slot.name_lens.load(Relaxed);
            if name_path_len(lens) != 0 {
                buf.clear();
                let (path_len, _) = self.names_read(log, open, buf);
                let path = &buf[..path_len as usize];
                // S11.1: the open is somewhere below its cut path, so a
                // directory deeper than the cut may hold it too.
                if path_at(dir, path, caseless).is_some_and(|i| i < path.len())
                    || lens & LENS_CUT != 0 && path_at(path, dir, caseless).is_some()
                {
                    all += 1;
                    if open_slot.open_state.load(Relaxed)
                        & (OPEN_STATE_NFS4 | OPEN_STATE_LOCAL | OPEN_STATE_POSIX)
                        == 0
                    {
                        windows += 1;
                    }
                }
            }
            open = open_slot.next.load(Relaxed);
        }
        (all, windows)
    }

    /// tnl_open_below (S3.9; MS-FSA 2.1.4.2) counts the Windows opens, live
    /// or orphan, below directory `dir`. With BELOW_BREAK the handle caching
    /// there breaks first, and the call gives TNL_BREAK_PENDING until the
    /// acks are in.
    pub fn open_below(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        dir: &[u8],
        flags: u32,
        count: &mut u64,
        token: &mut u64,
    ) -> i32 {
        (*count, *token) = (0, 0);
        // Stored paths stop at PATH_MAX, so below a longer directory a count
        // could not tell the opens in it from those beside it (S11.1).
        if dir.is_empty()
            || dir.len() > PATH_MAX
            || flags & !(NAME_CASELESS | BELOW_BREAK | BELOW_HOLD) != 0
        {
            return TNL_INVALID;
        }
        let caseless = flags & NAME_CASELESS != 0;
        for _ in 0..RETRIES {
            *count = 0;
            let hold = if flags & BELOW_HOLD != 0 {
                match self.rename_begin(caller, scratch, dir, caseless, token) {
                    Ok(held) => held,
                    Err(status) => return status,
                }
            } else {
                None
            };
            let walked = self.below_walk(caller, scratch, dir, flags, hold, count, token);
            // A hold ends while acks are due, so no open waits as long as a
            // break may take.
            if walked != Ok(TNL_OK) {
                if let Some(index) = hold {
                    self.rename_end(caller, scratch, index, true);
                }
            }
            match walked {
                Ok(status) => return status,
                // MS-FSA 2.1.5.15.12 and its note 186: the count and the rename
                // are one step. So a hold waits for a move announced into the
                // directory, and the rename starts again after it.
                Err(key) => {
                    *count = 0;
                    if let Some(status) = self.rename_wait(caller, scratch, key, token) {
                        return status;
                    }
                }
            }
        }
        -libc::EAGAIN
    }

    /// open_below's walk of the stripes. With `hold` it visits every stripe,
    /// empty ones too, and marks each. Err gives the reservation of a move
    /// that another context announced into the directory.
    #[allow(clippy::too_many_arguments)]
    fn below_walk(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        dir: &[u8],
        flags: u32,
        hold: Option<usize>,
        count: &mut u64,
        token: &mut u64,
    ) -> Result<i32, u64> {
        let caseless = flags & NAME_CASELESS != 0;
        let none = Key::default();
        let mut buf = Vec::new();
        let mut wait = false;
        for stripe in 0..self.layout.file_stripes {
            if hold.is_none()
                && self.stripe_buckets(stripe).all(|bucket| self.fbucket(bucket).load(Acquire) == 0)
            {
                continue;
            }
            let mut done = false;
            for _ in 0..RETRIES {
                let mut txn = self.begin(stripe, caller);
                if let Some(index) = hold {
                    self.rename_mark(&mut txn, index, stripe);
                    if stripe == MOVES_STRIPE {
                        let moving = self.moving_into(&mut txn, caller, dir, caseless, &mut buf);
                        if let Some(key) = moving {
                            txn.done();
                            self.flush(caller, scratch);
                            return Err(key);
                        }
                    }
                }
                let (mut found, mut dead) = (0, None);
                'files: for bucket in self.stripe_buckets(stripe) {
                    let mut file = self.fbucket(bucket).load(Relaxed);
                    let mut file_steps = 0;
                    while txn.step_ok(site::BELOW_WALK, TABLE_FILE, file, file_steps) {
                        file_steps += 1;
                        let next = self.file(file).next.load(Relaxed);
                        // A name's reservation is not a file (S3.8).
                        if self.file(file).id.get().pad == 0
                            && self.opens_below(txn.log(), file, dir, caseless, &mut buf).0 != 0
                        {
                            self.prune(&mut txn, scratch, file);
                            if flags & BELOW_BREAK != 0
                                && self.file(file).grant_count.load(Relaxed) != 0
                            {
                                match self.break_others(
                                    &mut txn,
                                    scratch,
                                    file,
                                    &none,
                                    &none,
                                    false,
                                    true,
                                    true,
                                    None,
                                    below_target,
                                ) {
                                    Brk::Wait if !wait => {
                                        *token = self.add_waiter(&mut txn, caller, file);
                                        wait = true;
                                    }
                                    Brk::Reap(proc, proc_gen) => {
                                        dead = Some((proc, proc_gen));
                                        break 'files;
                                    }
                                    _ => {}
                                }
                            }
                            found += self.opens_below(txn.log(), file, dir, caseless, &mut buf).1;
                        }
                        file = next;
                    }
                }
                let ok = txn.done();
                self.flush(caller, scratch);
                if !ok {
                    *token = 0;
                    return Ok(-libc::ENOSPC);
                }
                if let Some((proc, proc_gen)) = dead {
                    if !self.reap(caller, proc, proc_gen) {
                        return Ok(RUN_BY_POSTER);
                    }
                    continue;
                }
                *count += found;
                done = true;
                break;
            }
            if !done {
                return Ok(-libc::EAGAIN);
            }
        }
        Ok(if wait { TNL_BREAK_PENDING } else { TNL_OK })
    }

    /// tnl_path_moved (S11.1): the opens at path `old`, and those below it,
    /// move to the same place under `new`, as do the paths that delete
    /// pending keeps (S3.5). With `file_id`, only the paths of that file and
    /// its streams move, and the walk is of their stripe alone. Either path
    /// may pass PATH_MAX. The ring keeps the key of the whole of `old`, which
    /// TNL_MOVED compares with an open's whole path.
    pub fn path_moved(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: Option<&FileId>,
        old: &[u8],
        new: &[u8],
        flags: u32,
    ) -> i32 {
        if old.is_empty()
            || flags & !NAME_CASELESS != 0
            || file_id.is_some_and(|file| file.pad != 0)
        {
            return TNL_INVALID;
        }
        let new = new.strip_suffix(b"/").unwrap_or(new);
        let caseless = flags & NAME_CASELESS != 0;
        let rename = Move { old, new, caseless };
        let stripes = match file_id {
            Some(id) => {
                let stripe = self.file_place(id).1;
                stripe..stripe + 1
            }
            None => 0..self.layout.file_stripes,
        };
        let (mut buf, mut new_path) = (Vec::new(), Vec::new());
        let mut status = TNL_OK;
        // The move is in the ring before any stripe shows its number.
        let mut number = 0;
        if stripes.start != MOVES_STRIPE {
            let txn = self.begin(MOVES_STRIPE, caller);
            number = self.move_record(&txn, old, caseless);
            txn.done();
        }
        // An empty stripe is stamped too, since an open looked up before the
        // move may come to it.
        for stripe in stripes {
            let mut txn = self.begin(stripe, caller);
            if stripe == MOVES_STRIPE {
                number = self.move_record(&txn, old, caseless);
            }
            self.move_stamp(&mut txn, stripe, number);
            let buckets = match file_id {
                Some(id) => self.group(self.file_place(id).0),
                None => self.stripe_buckets(stripe),
            };
            for bucket in buckets {
                let mut file = self.fbucket(bucket).load(Relaxed);
                let mut file_steps = 0;
                while txn.step_ok(site::PATH_MOVED, TABLE_FILE, file, file_steps) {
                    file_steps += 1;
                    let id = self.file(file).id.get();
                    if id.pad == 0
                        && file_id
                            .is_none_or(|x| (x.fsid, x.ino, x.gen) == (id.fsid, id.ino, id.gen))
                    {
                        self.move_file(&mut txn, file, &rename, &mut buf, &mut new_path);
                    }
                    file = self.file(file).next.load(Relaxed);
                }
            }
            if !txn.done() {
                status = -libc::ENOSPC;
            }
            self.flush(caller, scratch);
        }
        // The paths are in their new place before the waiters retry.
        self.moving_end(caller, scratch, caller.ctx, caller.ctx_gen, file_id.map(move_key));
        if file_id.is_none() {
            self.renames_end(caller, scratch, caller.ctx, caller.ctx_gen, Some(old), true);
        }
        status
    }

    /// Begins context `caller`'s hold of directory `dir` (S3.9), and gives the
    /// index of its entry. The context reserves the directory's key first,
    /// so a second rename of the directory waits for the first, and held
    /// opens wait for that reservation. With every entry taken the rename
    /// goes on without a hold.
    fn rename_begin(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        dir: &[u8],
        caseless: bool,
        token: &mut u64,
    ) -> Result<Option<usize>, i32> {
        let (key, names) = dir_key(dir, caseless);
        // A context renames one thing at a time, so its earlier hold and its
        // earlier announcement end.
        self.renames_end(caller, scratch, caller.ctx, caller.ctx_gen, None, true);
        self.moving_end(caller, scratch, caller.ctx, caller.ctx_gen, None);
        match self.create_begin(caller, scratch, key, token) {
            TNL_OK => {}
            status => return Err(status),
        }
        let caller_ctx = ctx_word(caller.ctx, caller.ctx_gen);
        for (i, entry) in self.hdr().renames.iter().enumerate() {
            if entry.owner.load(Relaxed) == 0
                && entry.owner.compare_exchange(0, caller_ctx, AcqRel, Relaxed).is_ok()
            {
                rename_write(entry, || {
                    entry.names.store(names, Relaxed);
                    entry.key.store(key, Relaxed);
                    entry.flags.store(if caseless { NAME_CASELESS } else { 0 }, Relaxed);
                    entry.marked.store(0, Relaxed);
                });
                return Ok(Some(i));
            }
        }
        self.create_end(caller, scratch, key);
        Ok(None)
    }

    /// Counts hold `index` in stripe `stripe`, once. The mark and the count
    /// change in one transaction, so a holder's death leaves both or neither.
    fn rename_mark(&self, txn: &mut Txn<'_, P>, index: usize, stripe: u32) {
        let entry = &self.hdr().renames[index];
        if entry.marked.load(Relaxed) > stripe {
            return;
        }
        let stripe_count = &self.stripe(stripe).rename_hold_count;
        txn.touch_u32(stripe_count);
        stripe_count.store(stripe_count.load(Relaxed) + 1, Relaxed);
        txn.touch_u32(&entry.marked);
        entry.marked.store(stripe + 1, Relaxed);
    }

    /// Ends hold `index`. The stripes stop counting it last to first, so the
    /// stripes below `marked` still count it if the ender dies. The entry
    /// goes before the reservation, so an open that the reservation's end
    /// wakes finds no hold. With `own` the caller is the holder and ends the
    /// reservation, and otherwise the holder's end does (S3.8).
    fn rename_end(&self, caller: &Caller, scratch: &mut Scratch, index: usize, own: bool) {
        let entry = &self.hdr().renames[index];
        for _ in 0..=self.layout.file_stripes {
            let marked = entry.marked.load(Relaxed);
            if marked == 0 {
                break;
            }
            let stripe = marked - 1;
            let mut txn = self.begin(stripe, caller);
            // Taking the lock undoes a dead holder's open transaction, which
            // may have been this stripe's mark.
            if entry.marked.load(Relaxed) == marked {
                let stripe_count = &self.stripe(stripe).rename_hold_count;
                txn.touch_u32(stripe_count);
                stripe_count.store(stripe_count.load(Relaxed).saturating_sub(1), Relaxed);
                txn.touch_u32(&entry.marked);
                entry.marked.store(stripe, Relaxed);
            }
            txn.done();
            self.flush(caller, scratch);
        }
        let key = entry.key.load(Relaxed);
        rename_write(entry, || {
            entry.key.store(0, Relaxed);
            entry.names.store(0, Relaxed);
            entry.flags.store(0, Relaxed);
        });
        entry.owner.store(0, Release);
        if own && key != 0 {
            self.create_end(caller, scratch, key);
        }
    }

    /// Ends the holds of context (ctx, ctx_gen), or only the one of directory
    /// `dir`. It tells whether it ended any.
    pub(crate) fn renames_end(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        ctx: u32,
        ctx_gen: u32,
        dir: Option<&[u8]>,
        own: bool,
    ) -> bool {
        let who = ctx_word(ctx, ctx_gen);
        let mut any = false;
        for i in 0..MAX_RENAME_HOLDS {
            let entry = &self.hdr().renames[i];
            // The hold's key folds the directory by the hold's flags, not by
            // the caller's.
            if entry.owner.load(Acquire) == who
                && dir.is_none_or(|dir| {
                    entry.key.load(Relaxed)
                        == dir_key(dir, entry.flags.load(Relaxed) & NAME_CASELESS != 0).0
                })
            {
                self.rename_end(caller, scratch, i, own);
                any = true;
            }
        }
        any
    }

    /// Waits for the hold or the announced move whose reservation is `key`
    /// (S3.9). None means it is gone, and the caller runs its request again.
    pub fn rename_wait(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        key: u64,
        token: &mut u64,
    ) -> Option<i32> {
        // The wait locks another stripe, which a combiner must not do. Its
        // poster runs the request again itself.
        if self.held_now(caller) != u32::MAX {
            return Some(RUN_BY_POSTER);
        }
        match self.reserved_wait(caller, scratch, key, token) {
            TNL_OK => None,
            status => Some(status),
        }
    }

    /// tnl_open_below_end (S3.9) ends the caller's hold.
    pub fn open_below_end(&self, caller: &Caller, scratch: &mut Scratch) -> i32 {
        if self.renames_end(caller, scratch, caller.ctx, caller.ctx_gen, None, true) {
            TNL_OK
        } else {
            TNL_NOT_FOUND
        }
    }

    /// Ends the holds of context (ctx, ctx_gen) as it ends. Its reservations
    /// end after this (S3.8).
    pub fn below_end_ctx(&self, caller: &Caller, ctx: u32, ctx_gen: u32) {
        let mut scratch = Scratch::new();
        self.renames_end(caller, &mut scratch, ctx, ctx_gen, None, false);
    }

    /// The key of a hold of another context than `caller` that path `path` is
    /// below (S3.9). A Windows open calls it in its transaction when its stripe
    /// counts a hold. An entry whose sequence is odd is being made, and no
    /// stripe counts it yet, or it is ending.
    #[cold]
    #[inline(never)]
    pub fn rename_over(&self, caller: &Caller, path: &[u8]) -> Option<u64> {
        let caller_ctx = ctx_word(caller.ctx, caller.ctx_gen);
        let total = names_in(path);
        for entry in &self.hdr().renames {
            for _ in 0..SEQ_TRIES {
                let seq = entry.seq.load(Acquire);
                if seq & 1 != 0 {
                    break;
                }
                let (owner, key) = (entry.owner.load(Relaxed), entry.key.load(Relaxed));
                let (names, flags) = (entry.names.load(Relaxed), entry.flags.load(Relaxed));
                fence(Acquire);
                if entry.seq.load(Relaxed) != seq {
                    continue;
                }
                if owner != 0
                    && owner != caller_ctx
                    && key != 0
                    && total > names
                    && names_key(path, names, flags & NAME_CASELESS != 0) == key
                {
                    return Some(key);
                }
                break;
            }
        }
        None
    }

    /// Does path_moved's work for the opens and the delete path of file `file`.
    fn move_file(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        rename: &Move,
        buf: &mut Vec<u8>,
        new_path: &mut Vec<u8>,
    ) {
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while txn.step_ok(site::MOVE_FILE, TABLE_OPEN, open, open_steps) {
            open_steps += 1;
            let open_slot = self.open_s(open);
            let lens = open_slot.name_lens.load(Relaxed);
            if name_path_len(lens) != 0 {
                buf.clear();
                let (path_len, tag_len) = self.names_read(txn.log(), open, buf);
                let (path, tag) = buf.split_at(path_len as usize);
                if let Some(cut) = rename.to(path, new_path) {
                    let cut = cut || lens & LENS_CUT != 0;
                    self.names_put(txn, open, new_path, &tag[..tag_len as usize], cut);
                }
            }
            open = open_slot.next.load(Relaxed);
        }
        let file_slot = self.file(file);
        if file_slot.delete_path.load(Relaxed) != 0 {
            let len = self.delete_path_read(txn.log(), file, buf) as usize;
            if let Some(cut) = rename.to(&buf[..len], new_path) {
                // A cut path would name a directory, so the delete keeps none
                // (S3.5).
                if cut {
                    new_path.clear();
                }
                txn.touch(file_slot);
                self.name_free(txn, file_slot.delete_path.load(Relaxed));
                file_slot.delete_path.store(self.name_soft(txn, new_path), Relaxed);
            }
        }
    }
}

/// A rename's move of paths (tnl_path_moved).
struct Move<'a> {
    old: &'a [u8],
    new: &'a [u8],
    caseless: bool,
}

impl Move<'_> {
    /// Puts in `new_path` the stored part of where path `path` moves to, if
    /// it moves, and tells whether the move cut it (S11.1).
    fn to(&self, path: &[u8], new_path: &mut Vec<u8>) -> Option<bool> {
        let dir_end = path_at(self.old, path, self.caseless)?;
        new_path.clear();
        new_path.extend_from_slice(self.new);
        new_path.extend_from_slice(&path[dir_end..]);
        let (whole, kept) = (new_path.len(), stored_part(new_path).len());
        new_path.truncate(kept);
        Some(kept != 0 && kept < whole)
    }
}
