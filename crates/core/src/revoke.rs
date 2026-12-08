// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnl_fsid_revoke (S11.6) revokes the grants and orphans of every file
//! and stream of one filesystem. It walks the file table a bucket at a
//! time, under each bucket's stripe lock, as listings do. There is no
//! index by fsid.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch, Txn, RETRIES, RUN_BY_POSTER};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::site;
use std::sync::atomic::Ordering::*;

impl<P: Platform> Engine<P> {
    pub fn fsid_revoke(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        fsid: u64,
        flags: u32,
        out: &mut RevokeRes,
    ) -> i32 {
        *out = RevokeRes::default();
        if flags == 0 || flags & !(REVOKE_GRANTS | REVOKE_ORPHANS) != 0 {
            return TNL_INVALID;
        }
        self.maybe_sweep(caller);
        // S11.6: the call goes through every bucket, whatever one of them
        // returns. What the others did stays, and a second call does the
        // rest. RUN_BY_POSTER returns at once, since it means a combiner hands
        // the call back to its poster.
        let mut first = TNL_OK;
        for bucket in 0..=self.layout.file_bucket_mask {
            // An empty bucket needs no lock. A file made in it after this
            // load is a new one.
            if self.fbucket(bucket).load(Acquire) != 0 {
                let status = self.revoke_bucket(caller, scratch, bucket, fsid, flags, out);
                if status == RUN_BY_POSTER {
                    return status;
                }
                if first == TNL_OK {
                    first = status;
                }
            }
        }
        first
    }

    /// Revokes bucket `bucket`'s files of `fsid`. It first ends the dead owners
    /// of their opens (S1.6), which makes their durable opens orphans (S6.2).
    fn revoke_bucket(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        bucket: u32,
        fsid: u64,
        flags: u32,
        out: &mut RevokeRes,
    ) -> i32 {
        let stripe = self.bucket_stripe(bucket);
        for _ in 0..RETRIES {
            let mut txn = self.begin(stripe, caller);
            let mut dead = None;
            let (mut file, mut steps) = (self.fbucket(bucket).load(Relaxed), 0);
            while dead.is_none() && txn.step_ok(site::REVOKE_BUCKET, TABLE_FILE, file, steps) {
                steps += 1;
                if self.file(file).id.get().fsid == fsid {
                    dead = self.dead_owner(caller, file);
                }
                file = self.file(file).next.load(Relaxed);
            }
            if let Some((proc, proc_gen)) = dead {
                txn.done();
                self.flush(caller, scratch);
                if !self.reap(caller, proc, proc_gen) {
                    return RUN_BY_POSTER;
                }
                std::thread::yield_now();
                continue;
            }
            let mut did = RevokeRes::default();
            let (mut file, mut steps) = (self.fbucket(bucket).load(Relaxed), 0);
            while txn.step_ok(site::REVOKE_BUCKET, TABLE_FILE, file, steps) {
                steps += 1;
                let next = self.file(file).next.load(Relaxed);
                if self.file(file).id.get().fsid == fsid {
                    self.prune(&mut txn, scratch, file);
                    if flags & REVOKE_ORPHANS != 0 {
                        did.orphans += self.purge_orphans(&mut txn, scratch, file);
                    }
                    if flags & REVOKE_GRANTS != 0 {
                        did.grants += self.break_all(&mut txn, file);
                    }
                    self.maybe_drop_file(&mut txn, file);
                }
                file = next;
            }
            let ok = txn.done();
            self.flush(caller, scratch);
            if !ok {
                return -libc::ENOSPC;
            }
            out.grants += did.grants;
            out.orphans += did.orphans;
            return TNL_OK;
        }
        -libc::EAGAIN
    }

    /// Purges file `file`'s orphans and its orphan grants (S6.8). Unlike
    /// tnl_purge_orphan (S11.5), it applies no delete on close and hands no
    /// delete over, since the file's id may now name restored or received
    /// data, which a deleter would unlink (S11.6).
    fn purge_orphans(&self, txn: &mut Txn<'_, P>, scratch: &mut Scratch, file: u32) -> u64 {
        let mut purged = self.drop_orphan_grants(txn, file);
        let (mut open, mut steps) = (self.file(file).opens.load(Relaxed), 0);
        while self.file(file).orphan_count.load(Relaxed) > 0
            && txn.step_ok(site::PURGE_ORPHANS, TABLE_OPEN, open, steps)
        {
            steps += 1;
            let open_slot = self.open_s(open);
            let next = open_slot.next.load(Relaxed);
            if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0 {
                self.remove_open(txn, scratch, file, open);
                self.after_last_open(txn, file);
                purged += 1;
            }
            open = next;
        }
        purged
    }

    /// Drops file `file`'s orphan grants (S6.8), and wakes the waiters if any
    /// went.
    fn drop_orphan_grants(&self, txn: &mut Txn<'_, P>, file: u32) -> u64 {
        let mut dropped = 0;
        let (mut grant, mut steps) = (self.file(file).grants.load(Relaxed), 0);
        while self.file(file).orphan_grant_count.load(Relaxed) > 0
            && txn.step_ok(site::DROP_ORPHAN_GRANTS, TABLE_GRANT, grant, steps)
        {
            steps += 1;
            let next = self.grant(grant).next.load(Relaxed);
            if self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_ORPHAN != 0 {
                self.drop_grant(txn, file, grant);
                dropped += 1;
            }
            grant = next;
        }
        if dropped > 0 {
            self.wake_waiters(txn, file);
        }
        dropped
    }

    /// Breaks every grant of file `file` to none (S4.3), or lowers the target
    /// of a break under way to none. It does not wait for acks. An orphan
    /// grant goes instead, since no one can ack its break (S6.8).
    fn break_all(&self, txn: &mut Txn<'_, P>, file: u32) -> u64 {
        let mut revoked = self.drop_orphan_grants(txn, file);
        let (mut grant, mut steps) = (self.file(file).grants.load(Relaxed), 0);
        while txn.step_ok(site::BREAK_ALL, TABLE_GRANT, grant, steps) {
            steps += 1;
            let grant_slot = self.grant(grant);
            let next = grant_slot.next.load(Relaxed);
            let held = if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                grant_slot.break_to.load(Relaxed)
            } else {
                grant_slot.state.load(Relaxed)
            };
            if held != 0 {
                self.break_grant(txn, file, grant, 0);
                revoked += 1;
            }
            grant = next;
        }
        if revoked > 0 {
            // A break that needed no ack is over, so waiters may go (S9.3).
            self.wake_waiters(txn, file);
        }
        revoked
    }
}
