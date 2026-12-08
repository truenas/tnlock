// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module keeps the name reservations of creates (S3.8). RFC 8881 9
//! asks for "operations that atomically open or create files", and MS-FSA
//! 2.1.5.1.1 makes a new file and its first open in one operation. A server
//! makes the name before it can open the file, since the file id needs the
//! inode. So it reserves the name first, and an open of the name from
//! another context waits until the creator's open is made.
//!
//! A reservation is a file slot whose id has `pad` 1, which no file's id
//! has (S2.1), so it never meets a file. Its waiters are the slot's
//! waiters. Each stripe counts the reservations in its buckets, so an open
//! with a name key takes a lock only when its stripe has some.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch, Txn, RETRIES, RUN_BY_POSTER};
use crate::hash::Message;
use crate::layout::*;
use crate::opens::Step;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::*;

/// The id of the reservation of name key `key`.
pub(crate) fn rsv_id(key: u64) -> FileId {
    FileId { ino: key, pad: 1, ..FileId::default() }
}

/// What a caller finds at a name's reservation.
enum Found {
    /// There is no reservation, or the lookup ended one whose context is
    /// gone.
    Free,
    /// The caller's context holds it.
    Mine,
    /// Another live context holds it.
    Held,
    /// The holder's owner died. Its end frees the name.
    Dead(u32, u32),
}

impl<P: Platform> Engine<P> {
    /// Who holds reservation slot `file`, as context `caller` sees it.
    fn rsv_found(&self, txn: &mut Txn<'_, P>, caller: &Caller, file: u32) -> Found {
        let file_slot = self.file(file);
        if file_slot.flags.load(Relaxed) & FILE_RESERVED == 0 {
            return Found::Free;
        }
        let (ctx, ctx_gen) = (file_slot.holder.load(Relaxed), file_slot.holder_gen.load(Relaxed));
        if (ctx, ctx_gen) == (caller.ctx, caller.ctx_gen) {
            return Found::Mine;
        }
        // A context's end frees its names first, so this is only a repair.
        if !self.ctx_valid(txn.log(), site::RESERVATION_HOLDER, ctx, ctx_gen) {
            self.reserve_end(txn, file);
            return Found::Free;
        }
        let ctx_slot = self.ctx_s(ctx);
        let (proc, proc_gen) = (ctx_slot.proc_.load(Acquire), ctx_slot.proc_gen.load(Relaxed));
        if proc != 0
            && (proc, proc_gen) != (caller.proc_, caller.proc_gen)
            && !self.owner_alive(proc, proc_gen)
        {
            return Found::Dead(proc, proc_gen);
        }
        Found::Held
    }

    fn reserved_by(&self, file: u32, caller: &Caller) -> bool {
        let file_slot = self.file(file);
        file_slot.flags.load(Relaxed) & FILE_RESERVED != 0
            && file_slot.holder.load(Relaxed) == caller.ctx
            && file_slot.holder_gen.load(Relaxed) == caller.ctx_gen
    }

    /// tnl_create_begin (S3.8): context `caller` reserves `key`, or waits for
    /// the context that holds it.
    pub fn create_begin(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        key: u64,
        token: &mut u64,
    ) -> i32 {
        *token = 0;
        if key == 0 {
            return TNL_INVALID;
        }
        for _ in 0..RETRIES {
            let step = self.create_begin_once(caller, scratch, key, token);
            if let Some(status) = self.after_step(caller, scratch, step, token) {
                return status;
            }
        }
        -libc::EAGAIN
    }

    fn create_begin_once(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        key: u64,
        token: &mut u64,
    ) -> Step {
        let id = rsv_id(key);
        let (bucket, stripe) = self.file_place(&id);
        let mut txn = self.begin(stripe, caller);
        let file = self.find_file(txn.log(), bucket, &id);
        let found = if file != 0 { self.rsv_found(&mut txn, caller, file) } else { Found::Free };
        let status = match found {
            Found::Mine => TNL_OK,
            Found::Held => {
                *token = self.add_waiter(&mut txn, caller, file);
                TNL_BREAK_PENDING
            }
            Found::Dead(proc, proc_gen) => {
                txn.done();
                return Step::Reap(proc, proc_gen);
            }
            Found::Free => {
                // rsv_found may have ended the reservation of a context that
                // was gone, and dropped its slot with it.
                let mut file = self.find_file(txn.log(), bucket, &id);
                if file == 0 {
                    file = self.create_file(&mut txn, bucket, &id);
                }
                if file == 0 {
                    -libc::ENOSPC
                } else {
                    self.reserve(&mut txn, caller, stripe, file);
                    TNL_OK
                }
            }
        };
        Step::Done(self.end_txn(txn, caller, scratch, status))
    }

    /// Reserves slot `file` of stripe `stripe` for context `caller`.
    fn reserve(&self, txn: &mut Txn<'_, P>, caller: &Caller, stripe: u32, file: u32) {
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.flags.store(file_slot.flags.load(Relaxed) | FILE_RESERVED, Relaxed);
        file_slot.holder.store(caller.ctx, Relaxed);
        file_slot.holder_gen.store(caller.ctx_gen, Relaxed);
        let stripe_count = &self.stripe(stripe).reserved_count;
        txn.touch_u32(stripe_count);
        stripe_count.store(stripe_count.load(Relaxed) + 1, Release);
        let ctx_count = &self.ctx_s(caller.ctx).reserved_count;
        ctx_count.store(ctx_count.load(Relaxed) + 1, Relaxed);
    }

    /// tnl_create_end (S3.8): context `caller` gives up its reservation of
    /// `key`, and the waiters retry.
    pub fn create_end(&self, caller: &Caller, scratch: &mut Scratch, key: u64) -> i32 {
        if key == 0 {
            return TNL_INVALID;
        }
        let id = rsv_id(key);
        let (bucket, stripe) = self.file_place(&id);
        let mut txn = self.begin(stripe, caller);
        let file = self.find_file(txn.log(), bucket, &id);
        let mine = file != 0 && self.reserved_by(file, caller);
        if mine {
            self.reserve_end(&mut txn, file);
        }
        let status = self.end_txn(txn, caller, scratch, if mine { TNL_OK } else { TNL_NOT_FOUND });
        if status == TNL_OK {
            let ctx_count = &self.ctx_s(caller.ctx).reserved_count;
            ctx_count.store(ctx_count.load(Relaxed).saturating_sub(1), Relaxed);
        }
        status
    }

    /// Ends the reservation in slot `file`. Its waiters retry, and the slot
    /// goes.
    fn reserve_end(&self, txn: &mut Txn<'_, P>, file: u32) {
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.flags.store(file_slot.flags.load(Relaxed) & !FILE_RESERVED, Relaxed);
        let stripe_count = &self.stripe(self.file_stripe(file)).reserved_count;
        txn.touch_u32(stripe_count);
        stripe_count.store(stripe_count.load(Relaxed).saturating_sub(1), Release);
        self.wake_waiters(txn, file);
        self.maybe_drop_file(txn, file);
    }

    /// S3.8: an open whose name key is `key` waits while another context
    /// holds the key, and gets TNL_BREAK_PENDING.
    #[inline]
    pub fn reserved_wait(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        key: u64,
        token: &mut u64,
    ) -> i32 {
        let id = rsv_id(key);
        let (bucket, stripe) = self.file_place(&id);
        if self.stripe(stripe).reserved_count.load(Acquire) == 0 {
            return TNL_OK;
        }
        self.reserved_wait_slow(caller, scratch, bucket, stripe, &id, token)
    }

    #[cold]
    #[inline(never)]
    fn reserved_wait_slow(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        bucket: u32,
        stripe: u32,
        id: &FileId,
        token: &mut u64,
    ) -> i32 {
        for _ in 0..RETRIES {
            let mut txn = self.begin(stripe, caller);
            let file = self.find_file(txn.log(), bucket, id);
            let found =
                if file != 0 { self.rsv_found(&mut txn, caller, file) } else { Found::Free };
            let status = match found {
                Found::Free | Found::Mine => TNL_OK,
                Found::Held => {
                    *token = self.add_waiter(&mut txn, caller, file);
                    TNL_BREAK_PENDING
                }
                Found::Dead(proc, proc_gen) => {
                    txn.done();
                    if !self.reap(caller, proc, proc_gen) {
                        return RUN_BY_POSTER;
                    }
                    continue;
                }
            };
            return self.end_txn(txn, caller, scratch, status);
        }
        -libc::EAGAIN
    }

    /// Frees each name that context (ctx, ctx_gen) holds reserved, as the
    /// context ends (S3.8).
    pub fn ctx_names_end(&self, caller: &Caller, ctx: u32, ctx_gen: u32) {
        let ctx_count = &self.ctx_s(ctx).reserved_count;
        if ctx_count.load(Relaxed) == 0 {
            return;
        }
        let mut scratch = Scratch::new();
        for stripe in 0..self.layout.file_stripes {
            if self.stripe(stripe).reserved_count.load(Acquire) == 0 {
                continue;
            }
            let mut txn = self.begin(stripe, caller);
            for bucket in self.stripe_buckets(stripe) {
                let mut file = self.fbucket(bucket).load(Relaxed);
                let mut file_steps = 0;
                while txn.step_ok(site::CTX_NAMES_END, TABLE_FILE, file, file_steps) {
                    file_steps += 1;
                    let file_slot = self.file(file);
                    let next = file_slot.next.load(Relaxed);
                    if file_slot.flags.load(Relaxed) & FILE_RESERVED != 0
                        && file_slot.holder.load(Relaxed) == ctx
                        && file_slot.holder_gen.load(Relaxed) == ctx_gen
                    {
                        self.reserve_end(&mut txn, file);
                    }
                    file = next;
                }
            }
            txn.done();
            self.flush(caller, &mut scratch);
        }
        ctx_count.store(0, Relaxed);
    }
}

/// tnl_name_key (S3.8) gives the key of `name` in directory `parent`, or 0
/// for a flag it does not know or an id that names no file (S2.1).
///
/// With NAME_CASELESS each character goes to upper case first, as ZFS
/// compares names on a case-insensitive dataset. The standard library's
/// mapping can join more names than ZFS's does, which costs only a wait.
/// Bytes that are not UTF-8 stay as they are.
pub fn name_key(parent: &FileId, name: &[u8], flags: u32) -> u64 {
    if flags & !NAME_CASELESS != 0 || parent.pad != 0 {
        return 0;
    }
    let mut message = Message::default();
    for word in [parent.fsid, parent.ino, parent.gen as u64, parent.stream] {
        message.put(&word.to_le_bytes());
    }
    if flags & NAME_CASELESS == 0 {
        message.put(name);
    } else {
        fold_upper(name, |x| message.put(x));
    }
    message.hash().max(1)
}

/// Gives `put` the bytes of `text` with each character in upper case, as
/// TNL_NAME_CASELESS folds names and paths. Bytes that are not UTF-8 stay
/// as they are.
#[inline]
pub fn fold_upper(text: &[u8], mut put: impl FnMut(&[u8])) {
    if text.is_ascii() {
        upper_ascii(text, &mut put);
        return;
    }
    for chunk in text.utf8_chunks() {
        let valid = chunk.valid();
        if valid.is_ascii() {
            upper_ascii(valid.as_bytes(), &mut put);
        } else {
            for upper in valid.chars().flat_map(char::to_uppercase) {
                put(upper.encode_utf8(&mut [0; 4]).as_bytes());
            }
        }
        put(chunk.invalid());
    }
}

/// The bytes `upper_ascii` folds at a time, in a buffer on the stack.
const FOLD_CHUNK: usize = 64;

/// Gives `put` the ASCII bytes `text` in upper case, a buffer at a time. An
/// ASCII letter's upper case is its ASCII upper case, so this folds as
/// `to_uppercase` does.
fn upper_ascii(text: &[u8], put: &mut impl FnMut(&[u8])) {
    let mut buf = [0u8; FOLD_CHUNK];
    for piece in text.chunks(FOLD_CHUNK) {
        let upper = &mut buf[..piece.len()];
        upper.copy_from_slice(piece);
        upper.make_ascii_uppercase();
        put(upper);
    }
}
