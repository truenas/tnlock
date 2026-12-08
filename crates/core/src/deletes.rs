// SPDX-License-Identifier: LGPL-3.0-or-later
//! A delete at close takes two steps (S3.5). MS-FSA 2.1.5.5 removes a
//! file's name inside its last close. tnlock touches no file (S1.7), so
//! the closer unlinks after tnl_close() returns, and the file stays
//! deleting until its tnl_close_finish(). Meanwhile it is delete pending,
//! so no open reaches a file whose name is going. If the closer's owner
//! ends first, the delete passes to the context that tnl_delete_ctx()
//! registered, which gets TNL_EV_DELETE. An orphan that ends, or an open
//! whose owner ends, closes with no closer. Its delete passes on in the
//! same way.

use crate::abi::*;
use crate::engine::{ctx_word, Caller, Engine, Scratch, Txn};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::*;

impl<P: Platform> Engine<P> {
    /// The file whose delete a close hands over once it leaves file `file`
    /// no Windows open, and the close flag for it (S3.5). It is (0, 0) when
    /// there is none. A stream's last Windows open hands over its file's
    /// delete, which covers its own. A stream's own delete waits for every
    /// open of the stream, and a file's waits for the Windows opens of its
    /// streams (MS-FSA 2.1.5.5 phase 3, own_delete_due).
    pub fn delete_due(&self, log: u32, file: u32) -> (u32, u32) {
        let flags = self.file(file).flags.load(Relaxed);
        // A deleting file's delete is handed over already.
        if flags & FILE_DELETING != 0 {
            return (0, 0);
        }
        let base_file = if flags & FILE_STREAM != 0 { self.base_due(log, file) } else { 0 };
        if base_file != 0 {
            (base_file, CLOSE_DELETE_FILE)
        } else if flags & FILE_DELETE_PENDING != 0 && self.own_delete_due(log, file) {
            (file, CLOSE_DELETE)
        } else {
            (0, 0)
        }
    }

    /// Is delete-pending file `file`'s own delete due, now that it has no
    /// Windows open? A stream's waits for its every open, since MS-FSA
    /// 2.1.5.5 phase 2 removes a stream only when "Open.File.OpenList does
    /// not contain any Opens on Open.Stream", and POSIX-FSA 2.1.4.2 changes
    /// phase 3 alone. A file's waits for the Windows opens of its streams.
    pub fn own_delete_due(&self, log: u32, file: u32) -> bool {
        let file_slot = self.file(file);
        if file_slot.flags.load(Relaxed) & FILE_STREAM != 0 {
            file_slot.open_count.load(Relaxed) == 0
        } else {
            !self.streams_open(log, file)
        }
    }

    /// Is the delete of file `file`, or of the file that stream `file` is a
    /// stream of, handed over already? Then it is the taker's to finish, and
    /// nothing replaces it (S3.5, S5.1). The caller's stripe lock covers
    /// both files. Context `log` counts a refusal.
    pub fn handed_over(&self, log: u32, file: u32) -> bool {
        if self.file(file).flags.load(Relaxed) & FILE_DELETING != 0 {
            return true;
        }
        let id = self.file(file).id.get();
        if id.stream == 0 {
            return false;
        }
        let base_file = self.base_file(log, &id);
        base_file != 0 && self.file(base_file).flags.load(Relaxed) & FILE_DELETING != 0
    }

    /// The close of file `file`'s last Windows open hands file `to_delete`'s
    /// delete, which delete_due gave, to process (proc, proc_gen). The
    /// grants that no open holds go, which includes recall grants without
    /// opens. POSIX opens keep theirs on the unlinked file (POSIX-FSA
    /// 2.1.4.2). The file stays delete pending and deleting until that
    /// process finishes it (MS-FSA 2.1.5.5). `closer` says that the close
    /// has a closer, which a full event table may fail (drop_grants).
    #[allow(clippy::too_many_arguments)]
    pub fn delete_handover(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        to_delete: u32,
        proc: u32,
        proc_gen: u32,
        closer: bool,
    ) {
        if to_delete != file && self.file(file).flags.load(Relaxed) & FILE_DELETE_PENDING != 0 {
            // The file's delete covers the stream's own.
            self.delete_clear(txn, file);
            let unheld = self.file(file).open_count.load(Relaxed) != 0;
            self.drop_grants(txn, file, unheld, closer);
        }
        let unheld = self.file(to_delete).open_count.load(Relaxed) != 0;
        self.drop_grants(txn, to_delete, unheld, closer);
        let file_slot = self.file(to_delete);
        txn.touch(file_slot);
        file_slot.flags.store(file_slot.flags.load(Relaxed) | FILE_DELETING, Relaxed);
        file_slot.holder.store(proc, Relaxed);
        file_slot.holder_gen.store(proc_gen, Relaxed);
        if self.proc_ok(proc) {
            self.proc_slot(proc).deleting_count.fetch_add(1, Relaxed);
        }
    }

    /// Is `proc` a process slot of the table? A file's `holder` is region
    /// data, so it is bounded before it names a slot.
    fn proc_ok(&self, proc: u32) -> bool {
        proc >= 1 && proc <= self.layout.max_procs
    }

    /// Is file `file` deleting with `cookie`, for process (proc, proc_gen) to
    /// finish?
    fn deleting_by(&self, file: u32, cookie: u64, proc: u32, proc_gen: u32) -> bool {
        let file_slot = self.file(file);
        file_slot.flags.load(Relaxed) & FILE_DELETING != 0
            && file_slot.delete_cookie.load(Relaxed) == cookie
            && file_slot.holder.load(Relaxed) == proc
            && file_slot.holder_gen.load(Relaxed) == proc_gen
    }

    /// Ends file `file`'s delete. The file stops being delete pending, and its
    /// state goes if nothing else holds it. The holder's deleting_count is
    /// not in the undo log, so it changes only after the commit
    /// (close_finish, pass_deletes).
    fn delete_end(&self, txn: &mut Txn<'_, P>, file: u32) {
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.flags.store(file_slot.flags.load(Relaxed) & !FILE_DELETING, Relaxed);
        self.delete_clear(txn, file);
        self.maybe_drop_file(txn, file);
    }

    /// tnl_close_finish (S3.5) says that the caller's process made, or gave
    /// up, the unlink of the delete that a close handed it.
    pub fn close_finish(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: &FileId,
        cookie: u64,
    ) -> i32 {
        let (bucket, stripe) = self.file_place(file_id);
        let mut txn = self.begin(stripe, caller);
        let file = self.find_file(txn.log(), bucket, file_id);
        let status = if file != 0 && self.deleting_by(file, cookie, caller.proc_, caller.proc_gen) {
            self.delete_end(&mut txn, file);
            TNL_OK
        } else {
            TNL_NOT_FOUND
        };
        let status = self.end_txn(txn, caller, scratch, status);
        if status == TNL_OK {
            // A death between the commit and this leaves the count one too
            // high, which costs the owner's end a walk that finds nothing.
            // Hand-overs under other stripes add to the count meanwhile, so
            // it is lowered in one step that stops at 0.
            let deleting_count = &self.proc_slot(caller.proc_).deleting_count;
            let _ = deleting_count.try_update(Relaxed, Relaxed, |count| count.checked_sub(1));
        }
        status
    }

    /// tnl_delete_take (S3.5) gives the caller's process a delete that
    /// passed to it, in the form a close hands one over. The path goes to
    /// `scratch.path`.
    pub fn delete_take(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: &FileId,
        cookie: u64,
        out: &mut CloseRes,
    ) -> i32 {
        *out = CloseRes::default();
        let (bucket, stripe) = self.file_place(file_id);
        let txn = self.begin(stripe, caller);
        let file = self.find_file(txn.log(), bucket, file_id);
        let status = if file != 0 && self.deleting_by(file, cookie, caller.proc_, caller.proc_gen) {
            out.flags = CLOSE_DELETE;
            out.delete_cookie = cookie;
            out.path_len = self.delete_path_read(txn.log(), file, &mut scratch.path);
            TNL_OK
        } else {
            TNL_NOT_FOUND
        };
        txn.done();
        status
    }

    /// With tnl_delete_ctx (S3.5) the caller's context takes, or stops
    /// taking, the deletes of closers whose owners end.
    pub fn delete_ctx(&self, caller: &Caller, on: bool) -> i32 {
        if on {
            self.hdr().deleter.store(ctx_word(caller.ctx, caller.ctx_gen), Release);
        } else {
            self.deleter_off(caller, caller.ctx, caller.ctx_gen);
        }
        TNL_OK
    }

    /// Context (ctx, ctx_gen) stops taking deletes, if it takes them. A
    /// hand-over that found it before then may still be on its way. That
    /// hand-over holds its file's stripe lock until it has added to the
    /// owner's deleting_count. So taking every file stripe once waits for
    /// it, and the owner's end then finds every delete passed to the context
    /// (S3.5).
    pub(crate) fn deleter_off(&self, caller: &Caller, ctx: u32, ctx_gen: u32) {
        let deleter = ctx_word(ctx, ctx_gen);
        if self.hdr().deleter.compare_exchange(deleter, 0, AcqRel, Relaxed).is_err() {
            return;
        }
        for stripe in 0..self.layout.file_stripes {
            self.begin(stripe, caller).done();
        }
    }

    /// Owner (proc, proc_gen) ends. If its context still takes deletes, it
    /// stops before the owner's deletes pass on (S3.5). A dead owner needs
    /// this too. Its reaper's claim makes it count as alive, so deleter_ctx
    /// takes its context until the reaper marks the context ending.
    pub(crate) fn deleter_end(&self, caller: &Caller, proc: u32, proc_gen: u32) {
        let deleter = self.hdr().deleter.load(Acquire);
        let (ctx, ctx_gen) = (deleter as u32, (deleter >> 32) as u32);
        if deleter == 0 || !self.ctx_valid(caller.log, site::DELETER, ctx, ctx_gen) {
            return;
        }
        let ctx_slot = self.ctx_s(ctx);
        if (ctx_slot.proc_.load(Relaxed), ctx_slot.proc_gen.load(Relaxed)) == (proc, proc_gen) {
            self.deleter_off(caller, ctx, ctx_gen);
        }
    }

    /// The registered deleter's context and process, if its owner lives
    /// and is not (proc, proc_gen). Context `log` counts a refusal.
    fn deleter_ctx(&self, log: u32, proc: u32, proc_gen: u32) -> Option<(u32, u32, u32, u32)> {
        let deleter = self.hdr().deleter.load(Acquire);
        let (ctx, ctx_gen) = (deleter as u32, (deleter >> 32) as u32);
        if deleter == 0 || !self.ctx_valid(log, site::DELETER, ctx, ctx_gen) {
            return None;
        }
        let ctx_slot = self.ctx_s(ctx);
        let (deleter_proc, deleter_gen) =
            (ctx_slot.proc_.load(Relaxed), ctx_slot.proc_gen.load(Relaxed));
        if deleter_proc == 0
            || (deleter_proc, deleter_gen) == (proc, proc_gen)
            || !self.owner_alive(deleter_proc, deleter_gen)
        {
            return None;
        }
        Some((ctx, ctx_gen, deleter_proc, deleter_gen))
    }

    /// The owner (proc, proc_gen) ended with deletes to finish. Each passes to
    /// the registered deleter, with TNL_EV_DELETE, or ends (S3.5). No delete
    /// passes to the owner any more (deleter_off), so neither the look at its
    /// count nor the store of 0 misses one. The store comes after the whole
    /// walk, so a cleaner that dies in the walk leaves the count for the next
    /// end.
    pub fn pass_deletes(&self, caller: &Caller, scratch: &mut Scratch, proc: u32, proc_gen: u32) {
        if !self.proc_ok(proc) {
            return;
        }
        if self.proc_slot(proc).deleting_count.load(Relaxed) == 0 {
            self.platform.deletes_passed(self, proc);
            return;
        }
        // Only the file stripes have buckets.
        for stripe in 0..self.layout.file_stripes {
            let mut txn = self.begin(stripe, caller);
            for bucket in self.stripe_buckets(stripe) {
                let mut file = self.fbucket(bucket).load(Relaxed);
                let mut file_steps = 0;
                while txn.step_ok(site::PASS_DELETES, TABLE_FILE, file, file_steps) {
                    file_steps += 1;
                    let next = self.file(file).next.load(Relaxed);
                    let file_slot = self.file(file);
                    if file_slot.flags.load(Relaxed) & FILE_DELETING != 0
                        && file_slot.holder.load(Relaxed) == proc
                        && file_slot.holder_gen.load(Relaxed) == proc_gen
                    {
                        self.pass_delete(&mut txn, file, proc, proc_gen);
                    }
                    file = next;
                }
            }
            txn.done();
            self.flush(caller, scratch);
        }
        self.platform.deletes_passed(self, proc);
        self.proc_slot(proc).deleting_count.store(0, Relaxed);
    }

    fn pass_delete(&self, txn: &mut Txn<'_, P>, file_index: u32, proc: u32, proc_gen: u32) {
        let Some((ctx, ctx_gen, deleter_proc, deleter_gen)) =
            self.deleter_ctx(txn.log(), proc, proc_gen)
        else {
            self.delete_end(txn, file_index);
            return;
        };
        // When the waiter table is full, this delete ends and the transaction
        // still commits. A rollback would also undo the stripe's other
        // deletes, which would then stay deleting under a dead holder (S3.5).
        if !self.queue_delete(txn, file_index, ctx, ctx_gen) {
            self.delete_end(txn, file_index);
            return;
        }
        let file_slot = self.file(file_index);
        txn.touch(file_slot);
        file_slot.holder.store(deleter_proc, Relaxed);
        file_slot.holder_gen.store(deleter_gen, Relaxed);
        if self.proc_ok(deleter_proc) {
            self.proc_slot(deleter_proc).deleting_count.fetch_add(1, Relaxed);
        }
    }

    /// Queues TNL_EV_DELETE of file `file`'s delete for context (ctx,
    /// ctx_gen), to go at the commit. It returns false when the waiter table
    /// has no node for it, and leaves the transaction able to commit.
    fn queue_delete(&self, txn: &mut Txn<'_, P>, file: u32, ctx: u32, ctx_gen: u32) -> bool {
        let failed = txn.failed();
        let node = txn.alloc(TABLE_WAITER);
        if node == 0 {
            txn.set_failed(failed);
            return false;
        }
        let file_slot = self.file(file);
        let node_slot = self.waiter(node);
        node_slot.file.store(file, Relaxed);
        node_slot.prev.store(0, Relaxed);
        node_slot.next.store(0, Relaxed);
        node_slot.ctx.store(ctx, Relaxed);
        node_slot.ctx_gen.store(ctx_gen, Relaxed);
        node_slot.kind.store(NODE_PENDING, Relaxed);
        node_slot.event.set(Event {
            type_: EV_DELETE,
            token: file_slot.delete_cookie.load(Relaxed),
            file: file_slot.id.get(),
            ..Event::default()
        });
        txn.queue_event(node);
        true
    }

    /// File `file`'s last Windows open closed with no closer to take its
    /// delete, as an orphan that ended or as an open whose owner (proc,
    /// proc_gen) ended (S1.5, S6.3). An orphan has owner 0. The delete that
    /// tnl_close() would hand back passes to the registered deleter, as a
    /// dead closer's does, but never to the ending owner. With no deleter,
    /// or no node for its event, the delete pending goes instead. The
    /// transaction still commits then, so the open's end stands.
    #[cold]
    #[inline(never)]
    pub fn pass_on(&self, txn: &mut Txn<'_, P>, file: u32, proc: u32, proc_gen: u32) {
        let (to_delete, _) = self.delete_due(txn.log(), file);
        if to_delete == 0 {
            return;
        }
        let Some((ctx, ctx_gen, deleter_proc, deleter_gen)) =
            self.deleter_ctx(txn.log(), proc, proc_gen)
        else {
            self.after_last_open(txn, file);
            return;
        };
        if !self.queue_delete(txn, to_delete, ctx, ctx_gen) {
            self.after_last_open(txn, file);
            return;
        }
        self.delete_handover(txn, file, to_delete, deleter_proc, deleter_gen, false);
    }
}
