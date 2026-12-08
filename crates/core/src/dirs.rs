// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module handles directory changes (S4.12) and directory delegations
//! (S4.13). MS-SMB2 3.3.1.4 revokes a directory's read caching before a
//! name in it or an entry's metadata changes, without waiting for the
//! client. RFC 8881 10.9.2 recalls a directory delegation before a change
//! of the directory's names or attributes, and the change waits for the
//! recall.
//!
//! A change counts itself in its file stripe from its first call to its
//! end. A change that waits counts too, until a third change takes its
//! place (dir_mark). The change raises that count before it looks for
//! grants, and a grant raises the stripe's count of directory grants
//! before it reads the change count. Both steps are sequentially
//! consistent, so either the change sees the grant or the grant sees the
//! change. A delegation that sees a change is not granted. A lease that
//! sees one keeps a spare node for its break at the change's end (S4.12).

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch, Txn, RETRIES, RUN_BY_POSTER};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::{AtomicU32, Ordering::*};

/// How `dir_mark` found the mark of a change.
#[derive(Clone, Copy)]
enum Marked {
    /// It took a free mark, or a waiting change's.
    New,
    /// The stripe's mark was there, for a change that waits, and this call
    /// is that change's retry.
    Waiting,
    /// The stripe's mark was there, for a change that runs, which this call
    /// shares.
    Running,
}

impl<P: Platform> Engine<P> {
    /// Counts a directory lease or delegation of stripe `stripe` in or out.
    pub fn dir_grants(&self, txn: &mut Txn<'_, P>, stripe: u32, up: bool) {
        let stripe_count = &self.stripe(stripe).dir_grant_count;
        txn.touch_u32(stripe_count);
        let old = stripe_count.load(Relaxed);
        stripe_count.store(if up { old + 1 } else { old.saturating_sub(1) }, SeqCst);
    }

    /// Marks a change of context `caller` as running in stripe `stripe`. It
    /// gives the mark and how the call found it, or None when both marks
    /// hold running changes. S4.12: a third change takes the place of one
    /// that waits, which begins all its changes again on its retry. One that
    /// runs keeps its place, or a delegation could be granted during it
    /// (RFC 8881 10.9.2).
    fn dir_mark(&self, caller: &Caller, stripe: u32) -> Option<(&AtomicU32, Marked)> {
        let marks = &self.ctx_s(caller.ctx).dir_changes;
        if let Some(mark) =
            marks.iter().find(|mark| mark.load(Relaxed) & !MARK_WAITING == stripe + 1)
        {
            let found = if mark.load(Relaxed) & MARK_WAITING != 0 {
                Marked::Waiting
            } else {
                Marked::Running
            };
            return Some((mark, found));
        }
        let mark = marks
            .iter()
            .find(|mark| mark.load(Relaxed) == 0)
            .or_else(|| marks.iter().find(|mark| mark.load(Relaxed) & MARK_WAITING != 0))?;
        self.dir_unmark_one(mark);
        mark.store(stripe + 1, Release);
        self.stripe(stripe).dir_change_count.fetch_add(1, SeqCst);
        Some((mark, Marked::New))
    }

    /// Settles mark `mark` of a change in stripe `stripe` after a call that
    /// returned `status` (S4.12). A change that waits may give way to a
    /// third change. A call that failed leaves no change of its own
    /// running. A mark that a running change shares stays as it is.
    fn dir_settle(&self, mark: &AtomicU32, stripe: u32, found: Marked, status: i32) {
        match (status, found) {
            (_, Marked::Running) => {}
            (TNL_OK, Marked::New) => {}
            (TNL_OK, Marked::Waiting) => mark.store(stripe + 1, Release),
            (TNL_BREAK_PENDING, _) => mark.store((stripe + 1) | MARK_WAITING, Release),
            _ => self.dir_unmark_one(mark),
        }
    }

    fn dir_unmark_one(&self, mark: &AtomicU32) {
        let marked = mark.swap(0, AcqRel) & !MARK_WAITING;
        if marked == 0 || marked > self.layout.file_stripes {
            return;
        }
        let stripe_count = &self.stripe(marked - 1).dir_change_count;
        let mut count = stripe_count.load(Relaxed);
        while count != 0 {
            match stripe_count.compare_exchange_weak(count, count - 1, SeqCst, Relaxed) {
                Ok(_) => break,
                Err(seen) => count = seen,
            }
        }
    }

    /// Ends the directory changes of context `ctx` when the context ends.
    pub fn dir_unmark_ctx(&self, ctx: u32) {
        for mark in &self.ctx_s(ctx).dir_changes {
            self.dir_unmark_one(mark);
        }
    }

    /// A server calls tnl_dir_change (S4.12) before a change of directory
    /// `dir`.
    pub fn dir_change(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        dir: &FileId,
        except: &Key,
        what: u32,
        token: &mut u64,
    ) -> i32 {
        *token = 0;
        if dir.pad != 0 || what == 0 || what & !(DIR_NAMES | DIR_ENTRY) != 0 {
            return TNL_INVALID;
        }
        let (bucket, stripe) = self.file_place(dir);
        let Some((mark, found)) = self.dir_mark(caller, stripe) else {
            return TNL_BUSY;
        };
        let status = if self.stripe(stripe).dir_grant_count.load(SeqCst) == 0 {
            TNL_OK
        } else {
            self.dir_change_slow(caller, scratch, bucket, stripe, dir, except, what, token)
        };
        self.dir_settle(mark, stripe, found, status);
        status
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn dir_change_slow(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        bucket: u32,
        stripe: u32,
        dir: &FileId,
        except: &Key,
        what: u32,
        token: &mut u64,
    ) -> i32 {
        for _ in 0..RETRIES {
            let mut txn = self.begin(stripe, caller);
            let file = self.find_file(txn.log(), bucket, dir);
            let (mut wait, mut dead) = (false, None);
            if file != 0 {
                let mut grant = self.file(file).grants.load(Relaxed);
                let mut grant_steps = 0;
                while txn.step_ok(site::DIR_CHANGE, TABLE_GRANT, grant, grant_steps) {
                    grant_steps += 1;
                    let grant_slot = self.grant(grant);
                    let next = grant_slot.next.load(Relaxed);
                    let recall = grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0;
                    // RFC 8881 10.9.2: an entry's attributes recall no
                    // directory delegation.
                    let hit = !recall || what & DIR_NAMES != 0;
                    if hit
                        && !self.dir_exempt(grant_slot, except)
                        && grant_slot.state.load(Relaxed) & (CACHE_READ | CACHE_HANDLE) != 0
                    {
                        self.break_grant(&mut txn, file, grant, 0);
                        if recall {
                            dead = self.dead_home(txn.log(), self.grant(grant));
                            if dead.is_some() {
                                break;
                            }
                            wait = true;
                        }
                    }
                    grant = next;
                }
            }
            if let Some((proc, proc_gen)) = dead {
                txn.done();
                self.flush(caller, scratch);
                if !self.reap(caller, proc, proc_gen) {
                    return RUN_BY_POSTER;
                }
                continue;
            }
            if wait {
                *token = self.add_waiter(&mut txn, caller, file);
            }
            return self.end_txn(
                txn,
                caller,
                scratch,
                if wait { TNL_BREAK_PENDING } else { TNL_OK },
            );
        }
        -libc::EAGAIN
    }

    /// MS-FSA 2.1.4.12.2 compares keys alone, and an empty key matches
    /// nothing. An NFS4 client's delegation has its client's key.
    fn dir_exempt(&self, grant_slot: &GrantSlot, except: &Key) -> bool {
        !except.is_zero() && grant_slot.lease.get() == *except
    }

    /// A server calls tnl_dir_change_end (S4.12) after the change of
    /// directory `dir`. Leases granted while the change ran break here.
    pub fn dir_change_end(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        dir: &FileId,
        except: &Key,
    ) -> i32 {
        if dir.pad != 0 {
            return TNL_INVALID;
        }
        let (bucket, stripe) = self.file_place(dir);
        let marks = &self.ctx_s(caller.ctx).dir_changes;
        if let Some(mark) =
            marks.iter().find(|mark| mark.load(Relaxed) & !MARK_WAITING == stripe + 1)
        {
            self.dir_unmark_one(mark);
        }
        if self.stripe(stripe).dir_grant_count.load(SeqCst) == 0 {
            return TNL_OK;
        }
        self.dir_end_slow(caller, scratch, bucket, stripe, dir, except)
    }

    #[cold]
    #[inline(never)]
    fn dir_end_slow(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        bucket: u32,
        stripe: u32,
        dir: &FileId,
        except: &Key,
    ) -> i32 {
        let mut txn = self.begin(stripe, caller);
        let file = self.find_file(txn.log(), bucket, dir);
        if file != 0 {
            // With no change left in the stripe, no end needs the spares.
            let release = self.stripe(stripe).dir_change_count.load(SeqCst) == 0;
            let mut grant = self.file(file).grants.load(Relaxed);
            let mut grant_steps = 0;
            while txn.step_ok(site::DIR_END, TABLE_GRANT, grant, grant_steps) {
                grant_steps += 1;
                let grant_slot = self.grant(grant);
                let next = grant_slot.next.load(Relaxed);
                if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL == 0
                    && !self.dir_exempt(grant_slot, except)
                    && grant_slot.state.load(Relaxed) & (CACHE_READ | CACHE_HANDLE) != 0
                {
                    // MS-SMB2 3.3.1.4: the lease must break. A lease granted
                    // while the change ran has a spare node for the event.
                    if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                        self.break_grant(&mut txn, file, grant, 0);
                    } else {
                        self.start_break_from(&mut txn, file, grant, 0, true);
                    }
                }
                if release && self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_SPARE != 0 {
                    self.spare_release(&mut txn, file, grant);
                }
                grant = next;
            }
        }
        self.end_txn(txn, caller, scratch, TNL_OK)
    }

    /// Keeps a spare node in directory `file` for the break of lease `grant`
    /// at the end of a change that runs in its stripe, and marks the lease
    /// with GRANT_FLAG_SPARE (S4.12). With the table full the transaction
    /// fails, as for any node it needs.
    #[cold]
    #[inline(never)]
    pub fn spare_keep(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) {
        let node = txn.alloc(TABLE_WAITER);
        if node == 0 {
            return;
        }
        let (file_slot, node_slot) = (self.file(file), self.waiter(node));
        let head = file_slot.spares.load(Relaxed);
        node_slot.file.store(file, Relaxed);
        node_slot.prev.store(0, Relaxed);
        node_slot.next.store(head, Relaxed);
        node_slot.ctx.store(0, Relaxed);
        node_slot.ctx_gen.store(0, Relaxed);
        node_slot.kind.store(NODE_SPARE, Relaxed);
        if txn.link_ok(site::DIR_SPARES, TABLE_WAITER, head) {
            let head_slot = self.waiter(head);
            txn.touch(head_slot);
            head_slot.prev.store(node, Relaxed);
        }
        txn.touch_u32(&file_slot.spares);
        file_slot.spares.store(node, Relaxed);
        let grant_slot = self.grant(grant);
        txn.touch(grant_slot);
        grant_slot.flags.store(grant_slot.flags.load(Relaxed) | GRANT_FLAG_SPARE, Relaxed);
    }

    /// Takes the spare node that directory `file` keeps for lease `grant`
    /// out of its list, ready to be written in this transaction, and clears
    /// the lease's GRANT_FLAG_SPARE. It gives 0 if the list is empty or
    /// broken.
    pub fn spare_take(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) -> u32 {
        let grant_slot = self.grant(grant);
        txn.touch(grant_slot);
        grant_slot.flags.store(grant_slot.flags.load(Relaxed) & !GRANT_FLAG_SPARE, Relaxed);
        let file_slot = self.file(file);
        let node = file_slot.spares.load(Relaxed);
        if !txn.link_ok(site::DIR_SPARES, TABLE_WAITER, node) {
            return 0;
        }
        let node_slot = self.waiter(node);
        txn.touch(node_slot);
        let next = node_slot.next.load(Relaxed);
        if txn.link_ok(site::DIR_SPARES, TABLE_WAITER, next) {
            let next_slot = self.waiter(next);
            txn.touch(next_slot);
            next_slot.prev.store(0, Relaxed);
        }
        txn.touch_u32(&file_slot.spares);
        file_slot.spares.store(next, Relaxed);
        node
    }

    /// Directory grant `grant` goes. Its stripe counts one fewer, and its
    /// spare node goes with it (S4.12).
    #[inline(never)]
    pub fn dir_grant_gone(&self, txn: &mut Txn<'_, P>, grant: u32) {
        self.dir_grants(txn, txn.stripe, false);
        if self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_SPARE != 0 {
            self.spare_release(txn, self.grant(grant).file.load(Relaxed), grant);
        }
    }

    /// Frees the spare node that directory `file` keeps for lease `grant`,
    /// which needs it no more.
    pub fn spare_release(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) {
        let node = self.spare_take(txn, file, grant);
        if node != 0 {
            txn.free(TABLE_WAITER, node);
        }
    }

    /// tnl_dir_deleg (S4.13) grants NFS4 client `client` a read delegation
    /// of directory `dir` without an open, as GET_DIR_DELEGATION asks. It
    /// grants nothing while a change of a directory in the same stripe runs,
    /// or beside an open that would recall it.
    pub fn dir_deleg(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        dir: &FileId,
        client: &Key,
        break_ms: u32,
        granted: &mut u32,
    ) -> i32 {
        *granted = 0;
        if dir.pad != 0 || dir.stream != 0 || client.is_zero() {
            return TNL_INVALID;
        }
        let (bucket, stripe) = self.file_place(dir);
        let mut txn = self.begin(stripe, caller);
        let mut file = self.find_file(txn.log(), bucket, dir);
        let status = 'grant: {
            if file != 0 && self.file(file).flags.load(Relaxed) & FILE_DELETE_PENDING != 0 {
                break 'grant TNL_DELETE_PENDING;
            }
            if file != 0 {
                let grant = self.find_grant(txn.log(), stripe, file, client, client, true);
                if grant != 0 {
                    *granted = self.grant(grant).state.load(Relaxed);
                    break 'grant TNL_OK;
                }
                // S4.4 grants a recall grant nothing beside an open of another
                // key that writes, deletes or denies reads, which S4.3 would
                // have it recalled by. RFC 8881 10.9.2 recalls a directory's
                // delegation when another client removes the directory.
                if self.recall_kept_back(txn.log(), file, client, client) {
                    break 'grant TNL_OK;
                }
            }
            // The lease count goes up before the change count is read, as
            // the module's comment explains.
            self.dir_grants(&mut txn, stripe, true);
            if self.stripe(stripe).dir_change_count.load(SeqCst) != 0 {
                self.dir_grants(&mut txn, stripe, false);
                break 'grant TNL_OK;
            }
            if file == 0 {
                file = self.create_file(&mut txn, bucket, dir);
                if file == 0 {
                    break 'grant -libc::ENOSPC;
                }
            }
            let grant_flags = GRANT_FLAG_RECALL | GRANT_FLAG_DIR;
            let mut limit = CACHE_READ;
            if self.file(file).hold_count.load(Relaxed) != 0 {
                limit = self.hold_limit(txn.log(), file, client, client, true, grant_flags, limit);
            }
            if limit == 0 {
                self.dir_grants(&mut txn, stripe, false);
                break 'grant TNL_OK;
            }
            if self.new_grant(
                &mut txn,
                file,
                caller,
                client,
                client,
                limit,
                grant_flags,
                0,
                break_ms,
            ) == 0
            {
                break 'grant -libc::ENOSPC;
            }
            *granted = limit;
            TNL_OK
        };
        if file != 0 {
            self.maybe_drop_file(&mut txn, file);
        }
        let status = self.end_txn(txn, caller, scratch, status);
        if status != TNL_OK {
            *granted = 0;
        }
        status
    }
}
