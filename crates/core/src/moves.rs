// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module keeps what a rename leaves besides the paths it moves (S3.9,
//! S11.1). The ring of recent moves, the count and the announced moves
//! change under the lock of the moves stripe, MOVES_STRIPE.
//!
//! Each tnl_path_moved() takes the next move number, records the old path
//! in the ring, and stamps each stripe it visits with its number. A server
//! reads the count before the lookup that gives an open's path. An open
//! whose stripe has a stamp at or past that count, and whose path is at or
//! below the old path of such a move, gets TNL_MOVED, since its lookup may
//! have found a name that the move took away.
//!
//! A mover records the ring entry and raises the count with Release after
//! it. It then stamps each stripe under that stripe's lock, in the
//! transaction that moves the paths there. An open checks under its file's
//! stripe lock. If it took the lock before the move's visit, the move moves
//! its path. If it took it after, it sees the stamp, and through the lock
//! the ring entry. A lookup that found the old name ran before the rename,
//! and so before the mover took its number. So the count that the server
//! read with Acquire before the lookup is at most that number.
//!
//! Before its rename(2) a server announces the move (tnl_path_moving). The
//! announcer looks at the rename holds in the header's table and records
//! the move in one transaction on the moves stripe. A hold is in that table
//! before its walk, and the walk looks at the announced moves when it
//! visits the moves stripe, which it does first. So either the walk comes
//! after the announcement and sees it, or the announcer comes after the
//! walk's visit and sees the hold. The one that sees the other records
//! nothing or ends its hold, and waits for the other to end. An
//! announcement ends only after its move has changed every path, so a walk
//! that no longer finds it sees the changed paths.

use crate::abi::*;
use crate::below::{names_in, names_key, path_at};
use crate::creates::rsv_id;
use crate::engine::{ctx_word, Caller, Engine, Scratch, Txn, RETRIES, SEQ_TRIES};
use crate::hash::Message;
use crate::layout::*;
use crate::names::stored_part;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::{fence, Ordering::*};

/// The file stripe whose lock keeps the ring, the count and the announced
/// moves. Every rename hold's walk visits it first.
pub const MOVES_STRIPE: u32 = 0;

/// The key that an announced move of file `file` reserves (S3.8), the same
/// for the file and its streams. The tag keeps it apart from name keys and
/// from the keys of rename holds.
pub fn move_key(file: &FileId) -> u64 {
    const TAG: &[u8] = b"tnlock move";
    let mut message = Message::default();
    message.put(TAG);
    for word in [file.fsid, file.ino, file.gen as u64] {
        message.put(&word.to_le_bytes());
    }
    message.hash().max(1)
}

/// Ring entry `entry`'s number, names, key and flags, or None while a
/// writer keeps it odd.
fn read_moved(entry: &MovedPath) -> Option<(u64, u32, u64, u32)> {
    for _ in 0..SEQ_TRIES {
        let seq = entry.seq.load(Acquire);
        if seq & 1 != 0 {
            std::hint::spin_loop();
            continue;
        }
        let fields = (
            entry.number.load(Relaxed),
            entry.names.load(Relaxed),
            entry.key.load(Relaxed),
            entry.flags.load(Relaxed),
        );
        fence(Acquire);
        if entry.seq.load(Relaxed) == seq {
            return Some(fields);
        }
    }
    None
}

/// Logs announced move `entry` in `txn`.
fn touch_announced<P: Platform>(txn: &mut Txn<'_, P>, entry: &Announced) {
    txn.touch_raw(entry as *const Announced as *const u8, std::mem::size_of::<Announced>());
}

impl<P: Platform> Engine<P> {
    /// tnl_moves (S11.1) gives the number that the next move takes. It is
    /// never 0.
    #[inline]
    pub fn moves(&self) -> u64 {
        self.hdr().moves.load(Acquire)
    }

    /// Takes the next move number and records old path `old` in the ring. The
    /// caller holds MOVES_STRIPE in `txn`.
    pub(crate) fn move_record(&self, txn: &Txn<'_, P>, old: &[u8], caseless: bool) -> u64 {
        debug_assert_eq!(txn.stripe, MOVES_STRIPE);
        let header = self.hdr();
        let number = header.moves.load(Relaxed);
        let names = names_in(old);
        let key = names_key(old, names, caseless);
        let entry = &header.moved[(number % MOVE_RING as u64) as usize];
        // A writer that died leaves the sequence odd, and this one makes it
        // even.
        let seq = entry.seq.load(Relaxed) | 1;
        entry.seq.store(seq, Relaxed);
        fence(Release);
        entry.number.store(number, Relaxed);
        entry.names.store(names, Relaxed);
        entry.key.store(key, Relaxed);
        entry.flags.store(if caseless { NAME_CASELESS } else { 0 }, Relaxed);
        entry.seq.store(seq.wrapping_add(1), Release);
        // No undo log covers the count. A count that went back would give
        // this number to a later move, which a server may have read as past.
        header.moves.store(number + 1, Release);
        number
    }

    /// Stamps stripe `stripe` with move `number`, in its transaction `txn`.
    pub(crate) fn move_stamp(&self, txn: &mut Txn<'_, P>, stripe: u32, number: u64) {
        let stamp = &self.stripe(stripe).moved;
        // Moves can visit a stripe out of their order, and the stamp keeps
        // the newest.
        if stamp.load(Relaxed) < number {
            txn.touch_u64(stamp);
            stamp.store(number, Relaxed);
        }
    }

    /// Is path `path` at or below the old path of a move numbered `moves` or
    /// later (S11.1)? It is too when the ring no longer holds every such
    /// move, or a writer keeps an entry odd, since the caller then only
    /// looks the path up again.
    #[cold]
    #[inline(never)]
    pub fn moved_since(&self, moves: u64, path: &[u8]) -> bool {
        if path.is_empty() {
            return false;
        }
        let total = names_in(path);
        for entry in &self.hdr().moved {
            let Some((number, names, key, flags)) = read_moved(entry) else {
                return true;
            };
            if number < moves {
                continue;
            }
            // This entry took the place of move number - MOVE_RING, which
            // may be past `moves` too.
            if number - moves >= MOVE_RING as u64 {
                return true;
            }
            if total >= names && names_key(path, names, flags & NAME_CASELESS != 0) == key {
                return true;
            }
        }
        false
    }

    /// tnl_path_moving (S3.9): context `caller` announces that it moves file
    /// `file` to path `new`, before its rename. An empty `new` ends the
    /// caller's announcement of `file`, after a rename that failed. The
    /// check against holds takes the whole of `new`, and the announcement
    /// keeps its stored part (S11.1).
    pub fn path_moving(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file: &FileId,
        new: &[u8],
        token: &mut u64,
    ) -> i32 {
        *token = 0;
        // A stored part that is empty would tell a later hold nothing of
        // where the move goes.
        if file.pad != 0 || !new.is_empty() && stored_part(new).is_empty() {
            return TNL_INVALID;
        }
        let key = move_key(file);
        if new.is_empty() {
            return if self.moving_end(caller, scratch, caller.ctx, caller.ctx_gen, Some(key)) {
                TNL_OK
            } else {
                TNL_NOT_FOUND
            };
        }
        // A context announces one move at a time.
        self.moving_end(caller, scratch, caller.ctx, caller.ctx_gen, None);
        for _ in 0..RETRIES {
            // A second move of the file waits for the first.
            let status = self.create_begin(caller, scratch, key, token);
            let wait = match status {
                TNL_OK => match self.moving_record(caller, scratch, key, new) {
                    Ok(()) => return TNL_OK,
                    Err(wait) => {
                        self.create_end(caller, scratch, key);
                        match wait {
                            Some(wait) => Some(wait),
                            None => return -libc::ENOSPC,
                        }
                    }
                },
                TNL_BREAK_PENDING => None,
                status => return status,
            };
            // The caller records nothing while it waits, and its own holds
            // end, so two renames into each other's directories do not wait
            // for each other.
            self.renames_end(caller, scratch, caller.ctx, caller.ctx_gen, None, true);
            match wait {
                None => return TNL_BREAK_PENDING,
                Some(wait) => {
                    if let Some(status) = self.rename_wait(caller, scratch, wait, token) {
                        return status;
                    }
                }
            }
        }
        -libc::EAGAIN
    }

    /// Records context `caller`'s move to path `new` under its reservation
    /// `key`, unless a hold of another context counted the directory that
    /// `new` is below. Err gives the key of the reservation to wait for, or
    /// None when a table is full.
    fn moving_record(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        key: u64,
        new: &[u8],
    ) -> Result<(), Option<u64>> {
        let mut txn = self.begin(MOVES_STRIPE, caller);
        if let Some(hold) = self.rename_over(caller, new) {
            txn.done();
            return Err(Some(hold));
        }
        let header = self.hdr();
        let Some(entry) = header.announced.iter().find(|entry| entry.owner.load(Relaxed) == 0)
        else {
            // The move waits for an announced one to end.
            let busy = header.announced[0].key.load(Relaxed);
            txn.done();
            return Err(Some(busy));
        };
        let stored = stored_part(new);
        let chain = self.name_new(&mut txn, stored, &[]);
        if chain != 0 {
            touch_announced(&mut txn, entry);
            entry.owner.store(ctx_word(caller.ctx, caller.ctx_gen), Relaxed);
            entry.key.store(key, Relaxed);
            entry.to.store(chain, Relaxed);
            entry.cut.store((stored.len() < new.len()) as u32, Relaxed);
        }
        let ok = txn.done();
        self.flush(caller, scratch);
        if ok {
            Ok(())
        } else {
            Err(None)
        }
    }

    /// Clears announced move `entry`.
    fn moving_clear(&self, txn: &mut Txn<'_, P>, entry: &Announced) {
        touch_announced(txn, entry);
        self.name_free(txn, entry.to.load(Relaxed));
        entry.owner.store(0, Relaxed);
        entry.key.store(0, Relaxed);
        entry.to.store(0, Relaxed);
        entry.cut.store(0, Relaxed);
    }

    /// Ends the move that context (ctx, ctx_gen) announced, or only one whose
    /// key is `key`. It tells whether it ended one. The waiters retry once
    /// the caller's reservation ends, and those of another context's when
    /// that context ends.
    pub(crate) fn moving_end(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        ctx: u32,
        ctx_gen: u32,
        key: Option<u64>,
    ) -> bool {
        let who = ctx_word(ctx, ctx_gen);
        let announced = &self.hdr().announced;
        // A context records its own moves, so its look without the lock
        // misses none of them. Another context's end takes the lock.
        if (ctx, ctx_gen) == (caller.ctx, caller.ctx_gen)
            && !announced.iter().any(|entry| entry.owner.load(Relaxed) == who)
        {
            return false;
        }
        let mut txn = self.begin(MOVES_STRIPE, caller);
        let mut ended = Vec::new();
        for entry in announced {
            if entry.owner.load(Relaxed) == who
                && key.is_none_or(|key| entry.key.load(Relaxed) == key)
            {
                ended.push(entry.key.load(Relaxed));
                self.moving_clear(&mut txn, entry);
            }
        }
        let ok = txn.done();
        self.flush(caller, scratch);
        if (ctx, ctx_gen) == (caller.ctx, caller.ctx_gen) {
            for &key in &ended {
                self.create_end(caller, scratch, key);
            }
        }
        ok && !ended.is_empty()
    }

    /// The key of a move that another context announced to a path below
    /// directory `dir` (S3.9). A hold's walk calls it in its transaction on
    /// the moves stripe, `txn`. Moves of contexts that ended go.
    pub(crate) fn moving_into(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        dir: &[u8],
        caseless: bool,
        buf: &mut Vec<u8>,
    ) -> Option<u64> {
        debug_assert_eq!(txn.stripe, MOVES_STRIPE);
        let me = ctx_word(caller.ctx, caller.ctx_gen);
        for entry in &self.hdr().announced {
            let owner = entry.owner.load(Relaxed);
            if owner == 0 || owner == me {
                continue;
            }
            if !self.ctx_valid(txn.log(), site::MOVING_INTO, owner as u32, (owner >> 32) as u32) {
                self.moving_clear(txn, entry);
                continue;
            }
            let len = self.chain_path_read(txn.log(), entry.to.load(Relaxed), buf) as usize;
            let to = &buf[..len];
            // S11.1: a move to a cut path goes somewhere below the cut, so a
            // directory deeper than the cut may be where it goes.
            if path_at(dir, to, caseless).is_some_and(|end| end < to.len())
                || entry.cut.load(Relaxed) != 0 && path_at(to, dir, caseless).is_some()
            {
                return Some(entry.key.load(Relaxed));
            }
        }
        None
    }

    /// S3.9: a close by the announcer of an open of the moved file ends the
    /// announcement. The library calls it before such a close. It tells
    /// whether the context has an announced move after it.
    #[cold]
    #[inline(never)]
    pub fn moving_closing(&self, caller: &Caller, scratch: &mut Scratch, handle: u64) -> bool {
        if let Some((txn, _, file)) = self.lock_open(caller, handle) {
            let id = self.file(file).id.get();
            txn.done();
            self.moving_end(caller, scratch, caller.ctx, caller.ctx_gen, Some(move_key(&id)));
        }
        let who = ctx_word(caller.ctx, caller.ctx_gen);
        self.hdr().announced.iter().any(|entry| entry.owner.load(Relaxed) == who)
    }

    /// Ends the move that context (ctx, ctx_gen) announced, as the context
    /// ends. Its reservations end after this (S3.8).
    pub fn moving_end_ctx(&self, caller: &Caller, ctx: u32, ctx_gen: u32) {
        let mut scratch = Scratch::new();
        self.moving_end(caller, &mut scratch, ctx, ctx_gen, None);
    }

    /// S3.9: each announced move belongs to a live context, holds its path,
    /// and has its key reserved by that context. A free entry is clear.
    pub fn check_moves(&self) -> Result<(), String> {
        for (i, entry) in self.hdr().announced.iter().enumerate() {
            let (owner, key, to) =
                (entry.owner.load(Relaxed), entry.key.load(Relaxed), entry.to.load(Relaxed));
            if owner == 0 {
                if (key, to, entry.cut.load(Relaxed)) != (0, 0, 0) {
                    return Err(format!("announced move {}: free with key {:#x}", i, key));
                }
                continue;
            }
            let (ctx, ctx_gen) = (owner as u32, (owner >> 32) as u32);
            let id = rsv_id(key);
            let reservation = self.find_file(0, self.file_place(&id).0, &id);
            if !self.ctx_valid(0, site::CHECK, ctx, ctx_gen)
                || !self.valid_idx(TABLE_NAME, to)
                || reservation == 0
                || self.file(reservation).flags.load(Relaxed) & FILE_RESERVED == 0
                || self.file(reservation).holder.load(Relaxed) != ctx
            {
                return Err(format!(
                    "announced move {}: owner {:#x}, path {}, key {:#x} not held",
                    i, owner, to, key
                ));
            }
        }
        Ok(())
    }
}
