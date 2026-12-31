// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module keeps file entries and the opens, grants, locks and waiters
//! that hang off them.

use crate::abi::*;
use crate::engine::{Caller, Engine, Scratch, Txn};
use crate::layout::*;
use crate::platform::Platform;
use crate::refusals::{site, Site};
use std::sync::atomic::Ordering::*;

/// S3.2, S3.3: do two opens conflict by share mode (MS-FSA 2.1.5.1.2.2)?
#[inline]
pub fn share_conflict(
    first_access: u32,
    first_share: u32,
    second_access: u32,
    second_share: u32,
) -> bool {
    first_access != 0
        && second_access != 0
        && ((first_access & !second_share) | (second_access & !first_share)) != 0
}

/// Does orphan `open_slot` stay through the conflicts that purge other orphans
/// (S6.3)? A persistent open's orphan does, but a courtesy orphan does not
/// (S6.6).
#[inline]
pub fn persists(open_slot: &OpenSlot) -> bool {
    open_slot.flags.load(Relaxed) as u32 & OPEN_PERSIST != 0
        && open_slot.open_state.load(Relaxed) & OPEN_STATE_COURTESY == 0
}

/// How long an orphan lasts when its open's `durable_ms` is 0 (S6.3).
pub const DEFAULT_DURABLE_MS: u32 = 60000;

/// How long an orphan lasts, in milliseconds (S6.3).
#[inline]
pub fn orphan_life(durable_ms: u32) -> u32 {
    if durable_ms == 0 {
        DEFAULT_DURABLE_MS
    } else {
        durable_ms
    }
}

/// How long orphan `open_slot` lasts, in milliseconds. A courtesy orphan
/// has a life of its own (S6.6), and any other has its open's (S6.3).
#[inline]
pub fn open_life(open_slot: &OpenSlot) -> u32 {
    if open_slot.open_state.load(Relaxed) & OPEN_STATE_COURTESY != 0 {
        orphan_life(open_slot.io_len.load(Relaxed) as u32)
    } else {
        orphan_life(open_slot.durable_ms.load(Relaxed))
    }
}

impl<P: Platform> Engine<P> {
    /// Finds a file in its bucket, or 0 if it has no state. Context `log`
    /// counts a refusal (Caller::log).
    #[inline]
    pub fn find_file(&self, log: u32, bucket: u32, id: &FileId) -> u32 {
        let mut file = self.fbucket(bucket).load(Relaxed);
        let mut steps = 0;
        // The chain is region data, so each link is checked against the
        // table and the walk is bounded by the table's size.
        while self.valid_idx(TABLE_FILE, file) && steps < self.counts[TABLE_FILE] {
            let file_slot = self.file(file);
            if file_slot.id.get() == *id {
                return file;
            }
            file = file_slot.next.load(Relaxed);
            steps += 1;
        }
        self.link_refused(log, site::FIND_FILE, TABLE_FILE, file);
        0
    }

    // The open path makes a file at every first open. The I/O open, a name's
    // reservation and a directory delegation call it too, and with several
    // callers the compiler would not inline it without this attribute.
    #[inline(always)]
    pub fn create_file(&self, txn: &mut Txn<'_, P>, bucket: u32, id: &FileId) -> u32 {
        let file = txn.alloc(TABLE_FILE);
        if file == 0 {
            return 0;
        }
        let file_slot = self.file(file);
        // Only the body is zeroed. The header holds the generation the slot
        // must keep, and `aux`, which is set below. The fill leaves out
        // `bucket`, because `file_stripe` reads it with no lock through any
        // handle that names this slot, a stale one too, and a byte fill
        // would race that read. Until the store below, such a reader gets
        // the last file's bucket, and checks again under the lock.
        const HEADER_SIZE: usize = std::mem::size_of::<SlotHdr>();
        const BUCKET_AT: usize = std::mem::offset_of!(FileSlot, bucket);
        // The gap ends at the next field, so a wider `bucket` fails here
        // rather than having its upper half zeroed.
        const AFTER_BUCKET: usize = std::mem::offset_of!(FileSlot, opens);
        const _: () = assert!(
            HEADER_SIZE < BUCKET_AT
                && AFTER_BUCKET == BUCKET_AT + std::mem::size_of::<u32>()
                && AFTER_BUCKET < <FileSlot as Journalled>::END
        );
        unsafe {
            let slot = self.file_ptr(file) as *mut u8;
            std::ptr::write_bytes(slot.add(HEADER_SIZE), 0, BUCKET_AT - HEADER_SIZE);
            std::ptr::write_bytes(
                slot.add(AFTER_BUCKET),
                0,
                <FileSlot as Journalled>::END - AFTER_BUCKET,
            );
        }
        file_slot.header.aux.store(0, Relaxed);
        file_slot.bucket.store(bucket, Relaxed);
        file_slot.id.set(*id);
        if id.stream != 0 {
            file_slot.flags.store(FILE_STREAM, Relaxed);
        }
        let head = self.fbucket(bucket);
        txn.touch_u32(head);
        file_slot.next.store(head.load(Relaxed), Relaxed);
        head.store(file, Release);
        file
    }

    /// Counts the opens, live and orphan, of the streams of file `id` (stream
    /// 0) in the group of bucket `bucket`, whose stripe the caller holds
    /// (S2.2). A file's streams are in its group (file_place). Due expiries
    /// apply first. Err names an owner that died.
    pub fn stream_opens(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        caller: &Caller,
        bucket: u32,
        id: &FileId,
    ) -> Result<u32, (u32, u32)> {
        let mut count = 0;
        for group_bucket in self.group(bucket) {
            let mut file = self.fbucket(group_bucket).load(Relaxed);
            let mut steps = 0;
            while txn.step_ok(site::STREAM_OPENS, TABLE_FILE, file, steps) {
                steps += 1;
                let (next, file_id) =
                    (self.file(file).next.load(Relaxed), self.file(file).id.get());
                if file_id.stream != 0 && file_id.same_file(id) {
                    self.prune(txn, scratch, file);
                    if !self.maybe_drop_file(txn, file) {
                        if let Some(owner) = self.dead_owner(caller, file) {
                            return Err(owner);
                        }
                        count += self.file(file).open_count.load(Relaxed);
                    }
                }
                file = next;
            }
        }
        Ok(count)
    }

    /// Drops the file entry once it has no open, waiter, grant or hold
    /// (S2.2). A delete-pending file stays while its delete waits for the
    /// Windows opens of its streams (MS-FSA 2.1.5.5 phase 3, POSIX-FSA
    /// 2.1.4.2) or for its finish (S3.5). Whatever ends that wait clears
    /// delete pending first. A name's reservation stays until it ends (S3.8).
    pub fn maybe_drop_file(&self, txn: &mut Txn<'_, P>, file: u32) -> bool {
        let file_slot = self.file(file);
        if file_slot.open_count.load(Relaxed) != 0
            || file_slot.waiter_count.load(Relaxed) != 0
            || file_slot.opens.load(Relaxed) != 0
            || file_slot.waiters.load(Relaxed) != 0
            || file_slot.grants.load(Relaxed) != 0
            || file_slot.flags.load(Relaxed) & (FILE_DELETE_PENDING | FILE_RESERVED) != 0
            || file_slot.holds.load(Relaxed) != 0
        {
            return false;
        }
        // These are read out before another slot is taken, so that one
        // reference into the table is live at a time. `bucket` is region
        // data, so it is masked like every index from the region.
        let (next, bucket) = (
            file_slot.next.load(Relaxed),
            file_slot.bucket.load(Relaxed) & self.layout.file_bucket_mask,
        );
        let head = self.fbucket(bucket);
        let mut prev = 0u32;
        let mut current = head.load(Relaxed);
        let mut steps = 0;
        while current != file && txn.step_ok(site::MAYBE_DROP_FILE, TABLE_FILE, current, steps) {
            prev = current;
            current = self.file(current).next.load(Relaxed);
            steps += 1;
        }
        // If the walk did not find the file, or a link is out of place, the
        // file stays.
        if current != file {
            if current == 0 {
                txn.note(site::MAYBE_DROP_FILE, TABLE_FILE, file);
            }
            return false;
        }
        if prev == 0 {
            txn.touch_u32(head);
            head.store(next, Release);
        } else {
            let prev_slot = self.file(prev);
            txn.touch(prev_slot);
            prev_slot.next.store(next, Relaxed);
        }
        // A delete path lives only while its file is delete pending, and the
        // test above keeps such a file, so none is left to free here.
        // Engine::check counts them.
        txn.free(TABLE_FILE, file);
        true
    }

    // ---- events

    /// Queues TNL_EV_BREAK for the grant's home context. The node is
    /// allocated in the transaction, so a full table fails the whole
    /// transaction (S10.4). False says that no context could take the
    /// event, since the grant's opens are all orphans and its home ended.
    pub fn ev_break(
        &self,
        txn: &mut Txn<'_, P>,
        grant: u32,
        file: u32,
        from: u32,
        to: u32,
        flags: u32,
    ) -> bool {
        self.ev_break_from(txn, grant, file, from, to, flags, false)
    }

    /// Does what ev_break does. With `spare`, the node is the one that the
    /// file keeps for the grant's break, if it keeps one (S4.12).
    #[allow(clippy::too_many_arguments)]
    pub fn ev_break_from(
        &self,
        txn: &mut Txn<'_, P>,
        grant: u32,
        file: u32,
        from: u32,
        to: u32,
        flags: u32,
        spare: bool,
    ) -> bool {
        let grant_slot = self.grant(grant);
        let (home, home_gen) = (grant_slot.home.load(Relaxed), grant_slot.home_gen.load(Relaxed));
        let home_lives = self.ctx_valid(txn.log(), site::BREAK_HOME, home, home_gen);
        if !home_lives || grant_slot.flags.load(Relaxed) & GRANT_FLAG_HOME_NO_OPEN != 0 {
            // The context of a live open of the key takes over from a home
            // that ended or holds no live open (S4.4). With none, a home that
            // lives keeps the break.
            match self.live_home(txn.log(), file, grant, 0) {
                Some((ctx, ctx_gen)) => self.set_home(txn, grant, ctx, ctx_gen),
                None if home_lives => {}
                None => return false,
            }
        }
        let grant_slot = self.grant(grant);
        let node = if spare && grant_slot.flags.load(Relaxed) & GRANT_FLAG_SPARE != 0 {
            match self.spare_take(txn, file, grant) {
                0 => txn.alloc(TABLE_WAITER),
                node => node,
            }
        } else {
            txn.alloc(TABLE_WAITER)
        };
        if node == 0 {
            return true;
        }
        let node_slot = self.waiter(node);
        // A break node names its grant, not its file (unread.rs).
        node_slot.file.store(grant, Relaxed);
        node_slot.prev.store(0, Relaxed);
        node_slot.next.store(0, Relaxed);
        node_slot.ctx.store(grant_slot.home.load(Relaxed), Relaxed);
        node_slot.ctx_gen.store(grant_slot.home_gen.load(Relaxed), Relaxed);
        node_slot.kind.store(NODE_PENDING, Relaxed);
        node_slot.event.set(Event {
            type_: EV_BREAK,
            flags,
            from,
            to,
            epoch: grant_slot.epoch.load(Relaxed),
            kind: if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0 {
                KIND_NFS4
            } else {
                KIND_SMB2
            },
            token: 0,
            file: self.file(file).id.get(),
            client: grant_slot.client.get(),
            lease: grant_slot.lease.get(),
        });
        txn.queue_event(node);
        true
    }

    /// Queues `event` of file `file` for context (ctx, ctx_gen), to go at the
    /// commit. It returns false when the waiter table has no node for it, and
    /// leaves the transaction able to commit.
    pub fn event_or_drop(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        ctx: u32,
        ctx_gen: u32,
        event: Event,
    ) -> bool {
        let failed = txn.failed();
        let node = txn.alloc(TABLE_WAITER);
        if node == 0 {
            txn.set_failed(failed);
            return false;
        }
        let node_slot = self.waiter(node);
        node_slot.file.store(file, Relaxed);
        node_slot.prev.store(0, Relaxed);
        node_slot.next.store(0, Relaxed);
        node_slot.ctx.store(ctx, Relaxed);
        node_slot.ctx_gen.store(ctx_gen, Relaxed);
        node_slot.kind.store(NODE_PENDING, Relaxed);
        node_slot.event.set(event);
        txn.queue_event(node);
        true
    }

    /// Tells the context that made courtesy orphan `open_slot` of file `file`
    /// that it ends (S9.3). A full table drops the event (S9.4).
    #[cold]
    #[inline(never)]
    fn courtesy_ends(&self, txn: &mut Txn<'_, P>, file: u32, open_slot: &OpenSlot) {
        let event = Event {
            type_: EV_PURGED,
            token: open_slot.cookie.load(Relaxed),
            file: self.file(file).id.get(),
            client: open_slot.client.get(),
            ..Event::default()
        };
        let (ctx, ctx_gen) = (open_slot.ctx.load(Relaxed), open_slot.ctx_gen.load(Relaxed));
        self.event_or_drop(txn, file, ctx, ctx_gen, event);
    }

    // ---- waiters

    /// Registers the caller for TNL_EV_RETRY on the file (S9.3). A context
    /// already waiting there gets the same token, so waiters stay bounded.
    pub fn add_waiter(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &crate::engine::Caller,
        file: u32,
    ) -> u64 {
        let file_slot = self.file(file);
        let mut waiter = file_slot.waiters.load(Relaxed);
        let mut waiter_steps = 0;
        while txn.step_ok(site::ADD_WAITER, TABLE_WAITER, waiter, waiter_steps) {
            let waiter_slot = self.waiter(waiter);
            if waiter_slot.ctx.load(Relaxed) == caller.ctx
                && waiter_slot.ctx_gen.load(Relaxed) == caller.ctx_gen
            {
                return waiter_slot.event.get().token;
            }
            waiter = waiter_slot.next.load(Relaxed);
            waiter_steps += 1;
        }
        let waiter = txn.alloc(TABLE_WAITER);
        if waiter == 0 {
            return 0;
        }
        // The waiter's slot in the high half lets tnl_token_wait find it.
        let token =
            (waiter as u64) << 32 | self.hdr().token_seq.fetch_add(1, Relaxed) as u32 as u64;
        let waiter_slot = self.waiter(waiter);
        waiter_slot.file.store(file, Relaxed);
        waiter_slot.ctx.store(caller.ctx, Relaxed);
        waiter_slot.ctx_gen.store(caller.ctx_gen, Relaxed);
        waiter_slot.kind.store(NODE_WAITER, Relaxed);
        waiter_slot.event.set(Event {
            type_: EV_RETRY,
            token,
            file: file_slot.id.get(),
            ..Default::default()
        });
        waiter_slot.prev.store(0, Relaxed);
        let head = file_slot.waiters.load(Relaxed);
        waiter_slot.next.store(head, Relaxed);
        // The head is a region word, and this writes through it. So it is
        // bounded first, as unlink_waiter bounds the links it follows.
        if self.valid_idx(TABLE_WAITER, head) {
            let head_slot = self.waiter(head);
            txn.touch(head_slot);
            head_slot.prev.store(waiter, Relaxed);
        }
        txn.touch(file_slot);
        file_slot.waiters.store(waiter, Relaxed);
        file_slot.waiter_count.store(file_slot.waiter_count.load(Relaxed) + 1, Relaxed);
        token
    }

    pub fn unlink_waiter(&self, txn: &mut Txn<'_, P>, file: u32, waiter: u32) {
        let file_slot = self.file(file);
        let waiter_slot = self.waiter(waiter);
        let (prev, next) = (waiter_slot.prev.load(Relaxed), waiter_slot.next.load(Relaxed));
        // A link out of its table is never followed. It reads as 0, which
        // for `prev` means the head.
        if txn.link_ok(site::UNLINK_WAITER, TABLE_WAITER, prev) {
            let prev_slot = self.waiter(prev);
            txn.touch(prev_slot);
            prev_slot.next.store(next, Relaxed);
        } else {
            txn.touch(file_slot);
            file_slot.waiters.store(next, Relaxed);
        }
        if txn.link_ok(site::UNLINK_WAITER, TABLE_WAITER, next) {
            let next_slot = self.waiter(next);
            txn.touch(next_slot);
            next_slot.prev.store(prev, Relaxed);
        }
        txn.touch(file_slot);
        file_slot.waiter_count.store(file_slot.waiter_count.load(Relaxed) - 1, Relaxed);
        txn.free(TABLE_WAITER, waiter);
    }

    /// Each waiter of the file becomes a TNL_EV_RETRY event at the commit.
    pub fn wake_waiters(&self, txn: &mut Txn<'_, P>, file: u32) {
        let file_slot = self.file(file);
        if file_slot.waiters.load(Relaxed) == 0 {
            return;
        }
        if file_slot.holds.load(Relaxed) != 0 {
            self.hold_start(txn, file);
        }
        txn.touch(file_slot);
        let mut waiter = file_slot.waiters.load(Relaxed);
        let mut waiter_steps = 0;
        while txn.step_ok(site::WAKE_WAITERS, TABLE_WAITER, waiter, waiter_steps) {
            waiter_steps += 1;
            let next = self.waiter(waiter).next.load(Relaxed);
            txn.queue_event(waiter);
            waiter = next;
        }
        file_slot.waiters.store(0, Relaxed);
        file_slot.waiter_count.store(0, Relaxed);
    }

    // ---- grants

    /// The grant of key (client, lease) on file `file` of stripe `stripe`,
    /// or 0. Context `log` counts a refusal.
    pub fn find_grant(
        &self,
        log: u32,
        stripe: u32,
        file: u32,
        client: &Key,
        lease: &Key,
        recall: bool,
    ) -> u32 {
        let bucket = self.grant_bucket(stripe, file, client, lease);
        let mut grant = self.gbucket(bucket).load(Relaxed);
        let mut grant_steps = 0;
        while self.step_ok(log, site::FIND_GRANT, TABLE_GRANT, grant, grant_steps) {
            grant_steps += 1;
            let grant_slot = self.grant(grant);
            if grant_slot.file.load(Relaxed) == file
                && crate::grants::key_is(grant_slot, client, lease, recall)
            {
                return grant;
            }
            grant = grant_slot.home_next.load(Relaxed);
        }
        0
    }

    /// Makes a new grant (S4.4). `epoch` is the request's. A grant of
    /// something starts one above it, and a grant of nothing keeps it.
    /// MS-SMB2 3.3.5.9.11: the epoch goes up if the object store grants. A
    /// `break_ms` of 0 means the region's timeout, read when a break
    /// starts (S4.6). It is forced inline, since LLVM leaves a function with
    /// a second caller (dir_deleg) out of line, and the open path pays more
    /// for the call than for the copy.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub fn new_grant(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        caller: &crate::engine::Caller,
        client: &Key,
        lease: &Key,
        state: u32,
        grant_flags: u32,
        epoch: u32,
        break_ms: u32,
    ) -> u32 {
        let grant = txn.alloc(TABLE_GRANT);
        if grant == 0 {
            return 0;
        }
        // `unread` is left as it is, since a break checks the node a link
        // names (unread.rs). The unread break of the grant before it in this
        // slot waits in the chains for a new grant of the key (S9.4).
        let file_slot = self.file(file);
        let grant_slot = self.grant(grant);
        grant_slot.file.store(file, Relaxed);
        grant_slot.client.set(*client);
        grant_slot.lease.set(*lease);
        if state != 0 {
            self.unquiet(file);
        }
        grant_slot.state.store(state, Relaxed);
        grant_slot
            .epoch
            .store(if state != 0 { epoch.wrapping_add(1).max(1) } else { epoch }, Relaxed);
        grant_slot.break_to.store(0, Relaxed);
        grant_slot.sent.store(0, Relaxed);
        grant_slot.break_ms.store(break_ms, Relaxed);
        grant_slot.attaches_before.store(self.hdr().attaches.load(Acquire), Relaxed);
        grant_slot.orphan_since.store(0, Relaxed);
        grant_slot.durable_ms.store(0, Relaxed);
        grant_slot.flags.store(grant_flags, Relaxed);
        grant_slot.deadline.store(0, Relaxed);
        grant_slot.home.store(caller.ctx, Relaxed);
        grant_slot.home_gen.store(caller.ctx_gen, Relaxed);
        self.home_count(txn.log(), caller.ctx, caller.ctx_gen, true);
        grant_slot.open_count.store(0, Relaxed);
        grant_slot.prev.store(0, Relaxed);
        let head_grant = file_slot.grants.load(Relaxed);
        grant_slot.next.store(head_grant, Relaxed);
        if txn.link_ok(site::NEW_GRANT, TABLE_GRANT, head_grant) {
            let head_slot = self.grant(head_grant);
            txn.touch(head_slot);
            head_slot.prev.store(grant, Relaxed);
        }
        let bucket = self.grant_bucket(txn.stripe, file, client, lease);
        let head = self.gbucket(bucket);
        txn.touch_u32(head);
        grant_slot.home_next.store(head.load(Relaxed), Relaxed);
        head.store(grant, Release);
        txn.touch(file_slot);
        file_slot.grants.store(grant, Relaxed);
        file_slot.grant_count.store(file_slot.grant_count.load(Relaxed) + 1, Relaxed);
        if state & CACHE_WRITE != 0 {
            file_slot
                .write_grant_count
                .store(file_slot.write_grant_count.load(Relaxed) + 1, Relaxed);
        }
        if grant_flags & GRANT_FLAG_RECALL != 0 {
            file_slot.recall_count.store(file_slot.recall_count.load(Relaxed) + 1, Relaxed);
        }
        grant
    }

    #[inline(always)]
    pub fn drop_grant(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32) {
        let file_slot = self.file(file);
        let grant_slot = self.grant(grant);
        let (prev_grant, next_grant) =
            (grant_slot.prev.load(Relaxed), grant_slot.next.load(Relaxed));
        if txn.link_ok(site::DROP_GRANT, TABLE_GRANT, prev_grant) {
            let prev_slot = self.grant(prev_grant);
            txn.touch(prev_slot);
            prev_slot.next.store(next_grant, Relaxed);
        } else {
            txn.touch(file_slot);
            file_slot.grants.store(next_grant, Relaxed);
        }
        if txn.link_ok(site::DROP_GRANT, TABLE_GRANT, next_grant) {
            let next_slot = self.grant(next_grant);
            txn.touch(next_slot);
            next_slot.prev.store(prev_grant, Relaxed);
        }
        let bucket =
            self.grant_bucket(txn.stripe, file, &grant_slot.client.get(), &grant_slot.lease.get());
        let head = self.gbucket(bucket);
        let mut prev = 0u32;
        let mut current = head.load(Relaxed);
        // `home_next` is a region word. It is bounded before it becomes a
        // pointer, and the walk is bounded, so a cycle ends it. A walk that
        // ends early leaves `current != grant` and unlinks nothing, as for a
        // chain without `grant`.
        let mut chain_steps = 0;
        while txn.link_ok(site::DROP_GRANT_BUCKET, TABLE_GRANT, current)
            && current != grant
            && txn.steps_ok(site::DROP_GRANT_BUCKET, TABLE_GRANT, current, chain_steps)
        {
            prev = current;
            current = self.grant(current).home_next.load(Relaxed);
            chain_steps += 1;
        }
        if current == grant {
            if prev == 0 {
                txn.touch_u32(head);
                head.store(grant_slot.home_next.load(Relaxed), Release);
            } else {
                let prev_slot = self.grant(prev);
                txn.touch(prev_slot);
                prev_slot.home_next.store(grant_slot.home_next.load(Relaxed), Relaxed);
            }
        } else if current == 0 {
            txn.note(site::DROP_GRANT_BUCKET, TABLE_GRANT, grant);
        }
        txn.touch(file_slot);
        file_slot.grant_count.store(file_slot.grant_count.load(Relaxed) - 1, Relaxed);
        if grant_slot.state.load(Relaxed) & CACHE_WRITE != 0 {
            file_slot
                .write_grant_count
                .store(file_slot.write_grant_count.load(Relaxed) - 1, Relaxed);
        }
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0 {
            file_slot.recall_count.store(file_slot.recall_count.load(Relaxed) - 1, Relaxed);
        }
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
            file_slot.breaking_count.store(file_slot.breaking_count.load(Relaxed) - 1, Relaxed);
        }
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_ORPHAN != 0 {
            file_slot
                .orphan_grant_count
                .store(file_slot.orphan_grant_count.load(Relaxed) - 1, Relaxed);
        }
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_DIR != 0 {
            self.dir_grant_gone(txn, grant);
        }
        let (home, home_gen) = (grant_slot.home.load(Relaxed), grant_slot.home_gen.load(Relaxed));
        self.home_count(txn.log(), home, home_gen, false);
        // An unread break of the grant waits for a later grant of its key.
        if self.grant_unread(grant).load(Relaxed) != 0 {
            self.unread_orphan(txn.log(), grant, txn.identity);
        }
        txn.free(TABLE_GRANT, grant);
    }

    /// Updates the hint of how many grants have context `ctx` as home.
    /// Context `log` counts a refusal.
    #[inline]
    pub fn home_count(&self, log: u32, ctx: u32, ctx_gen: u32, up: bool) {
        if !self.ctx_valid(log, site::HOME_COUNT, ctx, ctx_gen) {
            return;
        }
        let homed_count = &self.ctx_s(ctx).homed_count;
        if up {
            homed_count.fetch_add(1, Relaxed);
        } else {
            let _ = homed_count.try_update(Relaxed, Relaxed, |v| v.checked_sub(1));
        }
    }

    pub fn set_home(&self, txn: &mut Txn<'_, P>, grant: u32, ctx: u32, ctx_gen: u32) {
        let grant_slot = self.grant(grant);
        if grant_slot.home.load(Relaxed) == ctx && grant_slot.home_gen.load(Relaxed) == ctx_gen {
            return;
        }
        txn.touch(grant_slot);
        let (home, home_gen) = (grant_slot.home.load(Relaxed), grant_slot.home_gen.load(Relaxed));
        self.home_count(txn.log(), home, home_gen, false);
        grant_slot.home.store(ctx, Relaxed);
        grant_slot.home_gen.store(ctx_gen, Relaxed);
        self.home_count(txn.log(), ctx, ctx_gen, true);
        // A caller that picks a home without an open notes it after this.
        grant_slot.flags.store(grant_slot.flags.load(Relaxed) & !GRANT_FLAG_HOME_NO_OPEN, Relaxed);
    }

    /// Notes whether the live home of grant `grant` holds a live open of it
    /// (GRANT_FLAG_HOME_NO_OPEN).
    pub fn note_home_open(&self, txn: &mut Txn<'_, P>, grant: u32, holds: bool) {
        let grant_slot = self.grant(grant);
        let flags = grant_slot.flags.load(Relaxed);
        let noted =
            if holds { flags & !GRANT_FLAG_HOME_NO_OPEN } else { flags | GRANT_FLAG_HOME_NO_OPEN };
        if noted != flags {
            txn.touch(grant_slot);
            grant_slot.flags.store(noted, Relaxed);
        }
    }

    /// A new home for grant `grant`, which is the context of a live open of it
    /// other than `skip`. Context `log` counts a refusal.
    pub fn live_home(&self, log: u32, file: u32, grant: u32, skip: u32) -> Option<(u32, u32)> {
        self.live_open_ctx(log, site::LIVE_HOME, file, grant, |ctx, _| ctx != skip)
    }

    /// Can context (ctx, ctx_gen) stay the home of grant `grant`? That takes
    /// a live open of the grant made through it, as `live_home` asks of a new
    /// home. Context `log` counts a refusal at `site`.
    pub fn home_holds_open(
        &self,
        log: u32,
        site: Site,
        file: u32,
        grant: u32,
        ctx: u32,
        ctx_gen: u32,
    ) -> bool {
        self.live_open_ctx(log, site, file, grant, |open_ctx, open_gen| {
            (open_ctx, open_gen) == (ctx, ctx_gen)
        })
        .is_some()
    }

    /// The context of a live open of grant `grant` that `wanted` takes. MS-SMB2
    /// 3.3.4.7 looks for the connection that a lease break goes on among the
    /// lease's opens, so such a context can pass a break on. Context `log`
    /// counts a refusal at `site`.
    fn live_open_ctx(
        &self,
        log: u32,
        site: Site,
        file: u32,
        grant: u32,
        wanted: impl Fn(u32, u32) -> bool,
    ) -> Option<(u32, u32)> {
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while self.step_ok(log, site, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            let (ctx, ctx_gen) = (open_slot.ctx.load(Relaxed), open_slot.ctx_gen.load(Relaxed));
            if open_slot.grant.load(Relaxed) == grant
                && open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN == 0
                && wanted(ctx, ctx_gen)
                && self.ctx_valid(log, site, ctx, ctx_gen)
                && self
                    .owner_alive(open_slot.owner.load(Relaxed), open_slot.owner_gen.load(Relaxed))
            {
                return Some((ctx, ctx_gen));
            }
            open = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        None
    }

    /// Sets a grant's state, keeping the file's count of grants that hold
    /// write caching, and its quiet word.
    pub fn grant_set_state(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, state: u32) {
        let file_slot = self.file(file);
        let grant_slot = self.grant(grant);
        if state != 0 {
            self.unquiet(file);
        }
        txn.touch(grant_slot);
        let had = grant_slot.state.load(Relaxed) & CACHE_WRITE != 0;
        let has = state & CACHE_WRITE != 0;
        if had != has {
            txn.touch(file_slot);
            if has {
                file_slot
                    .write_grant_count
                    .store(file_slot.write_grant_count.load(Relaxed) + 1, Relaxed);
            } else {
                file_slot
                    .write_grant_count
                    .store(file_slot.write_grant_count.load(Relaxed) - 1, Relaxed);
            }
        }
        grant_slot.state.store(state, Relaxed);
    }

    // ---- opens

    #[inline]
    pub fn count_open(file_slot: &FileSlot, access: u32, share: u32, add: bool) {
        if access == 0 {
            return;
        }
        for bit_index in 0..ACCESS_KINDS {
            let bit = 1u32 << bit_index;
            if access & bit != 0 {
                if add {
                    file_slot.with_access[bit_index]
                        .store(file_slot.with_access[bit_index].load(Relaxed) + 1, Relaxed)
                } else {
                    file_slot.with_access[bit_index]
                        .store(file_slot.with_access[bit_index].load(Relaxed) - 1, Relaxed)
                }
            }
            if share & bit == 0 {
                if add {
                    file_slot.not_sharing[bit_index]
                        .store(file_slot.not_sharing[bit_index].load(Relaxed) + 1, Relaxed)
                } else {
                    file_slot.not_sharing[bit_index]
                        .store(file_slot.not_sharing[bit_index].load(Relaxed) - 1, Relaxed)
                }
            }
        }
    }

    /// Could an open with access `access` and share `share` conflict with an
    /// open of the file (S3.2)?
    #[inline]
    pub fn may_conflict(file_slot: &FileSlot, access: u32, share: u32) -> bool {
        if access == 0 {
            return false;
        }
        for bit_index in 0..ACCESS_KINDS {
            let bit = 1u32 << bit_index;
            if share & bit == 0 && file_slot.with_access[bit_index].load(Relaxed) != 0 {
                return true;
            }
            if access & bit != 0 && file_slot.not_sharing[bit_index].load(Relaxed) != 0 {
                return true;
            }
        }
        false
    }

    // Like create_file, this is on the open path at every open.
    #[inline(always)]
    pub fn link_open(&self, txn: &mut Txn<'_, P>, file: u32, open: u32) {
        let file_slot = self.file(file);
        let open_slot = self.open_s(open);
        open_slot.prev.store(0, Relaxed);
        let head_open = file_slot.opens.load(Relaxed);
        open_slot.next.store(head_open, Relaxed);
        if txn.link_ok(site::LINK_OPEN, TABLE_OPEN, head_open) {
            let head_slot = self.open_s(head_open);
            txn.touch_open(head_slot);
            head_slot.prev.store(open, Relaxed);
        }
        txn.touch(file_slot);
        file_slot.opens.store(open, Relaxed);
        file_slot.open_count.store(file_slot.open_count.load(Relaxed) + 1, Relaxed);
        Self::count_open(
            file_slot,
            open_slot.access.load(Relaxed) as u32,
            open_slot.share.load(Relaxed) as u32,
            true,
        );
    }

    fn unlink_open(&self, txn: &mut Txn<'_, P>, file: u32, open: u32) {
        let file_slot = self.file(file);
        let open_slot = self.open_s(open);
        let (prev, next) = (open_slot.prev.load(Relaxed), open_slot.next.load(Relaxed));
        if txn.link_ok(site::UNLINK_OPEN, TABLE_OPEN, prev) {
            let prev_slot = self.open_s(prev);
            txn.touch_open(prev_slot);
            prev_slot.next.store(next, Relaxed);
        } else {
            txn.touch(file_slot);
            file_slot.opens.store(next, Relaxed);
        }
        if txn.link_ok(site::UNLINK_OPEN, TABLE_OPEN, next) {
            let next_slot = self.open_s(next);
            txn.touch_open(next_slot);
            next_slot.prev.store(prev, Relaxed);
        }
        txn.touch(file_slot);
        file_slot.open_count.store(file_slot.open_count.load(Relaxed) - 1, Relaxed);
        let open_state = open_slot.open_state.load(Relaxed);
        if open_state & OPEN_STATE_ORPHAN != 0 {
            file_slot.orphan_count.store(file_slot.orphan_count.load(Relaxed) - 1, Relaxed);
        }
        if open_state & OPEN_STATE_IO != 0 {
            file_slot.io_open_count.store(file_slot.io_open_count.load(Relaxed) - 1, Relaxed);
        }
        if open_state & OPEN_STATE_HOLD != 0 {
            file_slot.hold_count.store(file_slot.hold_count.load(Relaxed) - 1, Relaxed);
        }
        // The next open of this slot reads `io_offset` as its break hold
        // (S4.11), so it must find 0 there.
        if open_state & (OPEN_STATE_IO | OPEN_STATE_HOLD) != 0
            && open_slot.io_offset.load(Relaxed) != 0
        {
            txn.touch_u64(&open_slot.io_offset);
            open_slot.io_offset.store(0, Relaxed);
        }
        Self::count_open(
            file_slot,
            open_slot.access.load(Relaxed) as u32,
            open_slot.share.load(Relaxed) as u32,
            false,
        );
    }

    /// Gives the locks taken through open `open` to process (proc, proc_gen).
    pub fn retag_locks(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        open: u32,
        proc: u32,
        proc_gen: u32,
    ) {
        if self.open_s(open).lock_count.load(Relaxed) == 0 {
            return;
        }
        let mut lock = self.file(file).locks.load(Relaxed);
        let mut lock_steps = 0;
        while txn.step_ok(site::RETAG_LOCKS, TABLE_LOCK, lock, lock_steps) {
            let lock_slot = self.lock_s(lock);
            if lock_slot.open.load(Relaxed) == open {
                txn.touch(lock_slot);
                lock_slot.proc_.store(proc, Relaxed);
                lock_slot.proc_gen.store(proc_gen, Relaxed);
            }
            lock = lock_slot.next.load(Relaxed);
            lock_steps += 1;
        }
    }

    /// Removes every lock taken through open `open` (S7.10). It returns true
    /// if any went.
    pub fn drop_open_locks(&self, txn: &mut Txn<'_, P>, file: u32, open: u32) -> bool {
        let open_slot = self.open_s(open);
        if open_slot.lock_count.load(Relaxed) == 0 {
            return false;
        }
        let file_slot = self.file(file);
        let mut lock = file_slot.locks.load(Relaxed);
        let mut any = false;
        let mut lock_steps = 0;
        while txn.step_ok(site::DROP_OPEN_LOCKS, TABLE_LOCK, lock, lock_steps) {
            lock_steps += 1;
            let next = self.lock_s(lock).next.load(Relaxed);
            if self.lock_s(lock).open.load(Relaxed) == open {
                self.unlink_lock(txn, file, lock);
                any = true;
            }
            lock = next;
        }
        txn.touch_open(open_slot);
        open_slot.lock_count.store(0, Relaxed);
        any
    }

    /// Takes an open out of its file, with its locks, grant reference,
    /// blob, names and cookie. Waiters get TNL_EV_RETRY. The file entry
    /// stays.
    pub fn remove_open(&self, txn: &mut Txn<'_, P>, scratch: &mut Scratch, file: u32, open: u32) {
        self.drop_open_locks(txn, file, open);
        self.unlink_open(txn, file, open);
        let open_slot = self.open_s(open);
        // `grant` and `blob` are region words, and grant_unref writes
        // through the grant. So both are bounded before they become
        // pointers, as in `orphans` below.
        if let Some((grant, _)) = self.open_grant(txn.log(), open_slot) {
            self.grant_unref(
                txn,
                file,
                grant,
                open,
                open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN == 0,
            );
        }
        let blob = open_slot.blob.load(Relaxed);
        if txn.link_ok(site::REMOVE_OPEN, TABLE_BLOB, blob) {
            txn.free(TABLE_BLOB, blob);
        }
        if open_slot.name_lens.load(Relaxed) != 0 {
            let chain = self.names_chain(open);
            if chain != 0 {
                self.name_free(txn, chain);
            }
        }
        let open_slot = self.open_s(open);
        // Only a purge or an expiry removes an orphan (S6.3).
        let open_state = open_slot.open_state.load(Relaxed);
        if open_state & OPEN_STATE_ORPHAN != 0 {
            txn.count(COUNT_PURGED);
            if open_state & OPEN_STATE_COURTESY != 0 {
                self.courtesy_ends(txn, file, open_slot);
            }
        } else {
            txn.count(COUNT_CLOSES);
        }
        if open_slot.flags.load(Relaxed) as u32 & OPEN_DURABLE != 0 {
            scratch.gone_cookies.push((open_slot.client.get(), open_slot.cookie.load(Relaxed)));
            crate::backend::durable_gone(&open_slot.client.get(), open_slot.cookie.load(Relaxed));
        }
        // The free waits for the commit, so the open is marked gone at once.
        txn.touch_open(open_slot);
        open_slot.file.store(0, Relaxed);
        open_slot.store_owner(0, 0, Relaxed);
        txn.free(TABLE_OPEN, open);
        self.wake_waiters(txn, file);
    }

    /// Does `open` become an orphan at its owner's end (S6.2; MS-SMB2 3.3.7.1)?
    /// Context `log` counts a refusal.
    pub fn orphans(&self, log: u32, open: u32) -> bool {
        let open_slot = self.open_s(open);
        let flags = open_slot.flags.load(Relaxed) as u32;
        if flags & OPEN_DURABLE == 0 {
            return false;
        }
        if flags & OPEN_PERSIST != 0 {
            return true;
        }
        let grant = open_slot.grant.load(Relaxed);
        if !self.link_ok(log, site::ORPHANS, TABLE_GRANT, grant) {
            return false;
        }
        // MS-SMB2 3.3.7.1: the grant holds handle caching and is Held,
        // which means not in a break that waits for an ack.
        let grant_slot = self.grant(grant);
        grant_slot.state.load(Relaxed) & CACHE_HANDLE != 0
            && grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING == 0
    }

    /// The owner of open `open` ended (S1.5). The open becomes an orphan if
    /// `orphans` says so (S6.2). If not, it closes as tnl_close() would.
    pub fn end_open(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        file: u32,
        open: u32,
        now: u64,
    ) {
        if self.orphans(txn.log(), open) {
            self.make_orphan(txn, file, open, now, false);
        } else {
            self.close_abandoned(txn, scratch, file, open);
        }
    }

    /// Closes open `open`, which has no closer. It is an orphan that expires
    /// or is purged, or an open whose owner ended (S1.5, S6.3). MS-SMB2
    /// closes such an open as 3.3.4.17 does, from its scavenger (3.3.6.2) or
    /// at a lost connection (3.3.7.1). So its delete on close applies
    /// (MS-FSA 2.1.5.5 phase 1), and a delete that the close would hand back
    /// passes to the registered deleter (S3.5).
    pub fn close_abandoned(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        file: u32,
        open: u32,
    ) {
        let open_slot = self.open_s(open);
        let (proc, proc_gen) = open_slot.load_owner(Relaxed);
        if open_slot.flags.load(Relaxed) as u32 & OPEN_DELETE_ON_CLOSE != 0 {
            let cookie = open_slot.cookie.load(Relaxed);
            self.close_delete_on_close(txn, scratch, file, open, cookie);
        } else {
            self.remove_open(txn, scratch, file, open);
        }
        let file_slot = self.file(file);
        // POSIX-FSA 2.1.4.2: POSIX opens left behind hold back no removal of
        // a name. A stream's own delete still waits for them (delete_due).
        if file_slot.flags.load(Relaxed) & (FILE_DELETE_PENDING | FILE_STREAM) != 0
            && (file_slot.open_count.load(Relaxed) == 0 || !self.windows_open(txn.log(), file))
        {
            self.pass_on(txn, file, proc, proc_gen);
        }
    }

    /// Makes open `open` an orphan with its locks (S6.2), or a courtesy orphan
    /// that any conflict purges (S6.6). Its life counts from `now`.
    pub fn make_orphan(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        open: u32,
        now: u64,
        courtesy: bool,
    ) {
        // The orphan keeps its locks (S6.2). Process 0 marks them. Its
        // owner's change will not come, so its hold ends (S4.11).
        self.retag_locks(txn, file, open, 0, 0);
        self.hold_open_end(txn, file, open);
        let open_slot = self.open_s(open);
        txn.touch_open(open_slot);
        let mark =
            if courtesy { OPEN_STATE_ORPHAN | OPEN_STATE_COURTESY } else { OPEN_STATE_ORPHAN };
        open_slot.open_state.store(open_slot.open_state.load(Relaxed) | mark, Relaxed);
        open_slot.store_owner(0, 0, Relaxed);
        open_slot.orphan_since.store(now, Relaxed);
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.orphan_count.store(file_slot.orphan_count.load(Relaxed) + 1, Relaxed);
        self.set_deadline(txn, file, now + open_life(open_slot) as u64);
        txn.count(COUNT_ORPHANED);
        crate::backend::durable_orphaned(&open_slot.client.get(), open_slot.cookie.load(Relaxed));
        if let Some((grant, grant_slot)) = self.open_grant(txn.log(), open_slot) {
            if open_slot.ctx.load(Relaxed) == grant_slot.home.load(Relaxed)
                && open_slot.ctx_gen.load(Relaxed) == grant_slot.home_gen.load(Relaxed)
            {
                self.home_lost_open(txn, file, grant);
            }
        }
        // What waiters wait for may have changed. S9.3 allows extra retries.
        self.wake_waiters(txn, file);
    }

    /// Keeps recall grant `grant`, whose home ended without opens, as an orphan
    /// grant from `now` (S6.8). A break in progress stays and is held (S4.6).
    pub fn orphan_grant(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, now: u64) {
        self.set_home(txn, grant, 0, 0);
        let grant_slot = self.grant(grant);
        txn.touch(grant_slot);
        grant_slot.flags.store(grant_slot.flags.load(Relaxed) | GRANT_FLAG_ORPHAN, Relaxed);
        grant_slot.orphan_since.store(now, Relaxed);
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.orphan_grant_count.store(file_slot.orphan_grant_count.load(Relaxed) + 1, Relaxed);
        self.set_deadline(txn, file, now + grant_slot.durable_ms.load(Relaxed) as u64);
    }

    /// An open of its key takes orphan grant `grant` back (S6.8). Its context
    /// becomes the home, and a break in progress starts again there, as
    /// after a reconnect (S6.4).
    pub fn adopt_grant(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, ctx: u32, ctx_gen: u32) {
        let grant_slot = self.grant(grant);
        txn.touch(grant_slot);
        grant_slot.flags.store(grant_slot.flags.load(Relaxed) & !GRANT_FLAG_ORPHAN, Relaxed);
        // The reclaim counts as making the grant (S6.7), as a reconnect does
        // for an open.
        grant_slot.attaches_before.store(self.hdr().attaches.load(Acquire), Relaxed);
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.orphan_grant_count.store(file_slot.orphan_grant_count.load(Relaxed) - 1, Relaxed);
        self.set_home(txn, grant, ctx, ctx_gen);
        if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
            self.resend_break(txn, file, grant);
            self.restart_break(txn, file, grant);
        }
    }

    /// The time at which orphan grant `grant_slot` expires (S6.8).
    #[inline]
    pub fn grant_expiry(&self, grant_slot: &GrantSlot) -> u64 {
        grant_slot.orphan_since.load(Relaxed) + grant_slot.durable_ms.load(Relaxed) as u64
    }

    /// Counts the streams with state (S2.2) of the file that stream `id` is
    /// one of, for the cap of S10.7. They are in the group of its bucket
    /// `bucket`. Due expiries apply first, and a stream they leave without
    /// state goes, as in `stream_opens`.
    pub fn streams_of(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        bucket: u32,
        id: &FileId,
    ) -> u32 {
        let mut count = 0;
        for group_bucket in self.group(bucket) {
            let (mut file, mut steps) = (self.fbucket(group_bucket).load(Relaxed), 0);
            while txn.step_ok(site::STREAMS_OF, TABLE_FILE, file, steps) {
                steps += 1;
                let (next, file_id) =
                    (self.file(file).next.load(Relaxed), self.file(file).id.get());
                if file_id.stream != 0 && file_id.same_file(id) {
                    self.prune(txn, scratch, file);
                    if !self.maybe_drop_file(txn, file) {
                        count += 1;
                    }
                }
                file = next;
            }
        }
        count
    }

    /// Ends the delete pending that a close would hand over (delete_due) when
    /// no one takes the delete, which happens at a revoke's purge (S11.6) and
    /// when a close with no closer cannot pass it to a deleter (S3.5). It
    /// acts once file `file` has no Windows open left. A file whose streams
    /// still have Windows opens keeps its delete pending for them. A stream
    /// keeps its own while it has any open. The last Windows open of a stream
    /// ends its file's.
    pub fn after_last_open(&self, txn: &mut Txn<'_, P>, file: u32) {
        let file_slot = self.file(file);
        let flags = file_slot.flags.load(Relaxed);
        if file_slot.open_count.load(Relaxed) != 0
            && (flags & (FILE_DELETE_PENDING | FILE_STREAM) == 0
                || self.windows_open(txn.log(), file))
        {
            return;
        }
        if flags & (FILE_DELETE_PENDING | FILE_DELETING) == FILE_DELETE_PENDING
            && self.own_delete_due(txn.log(), file)
        {
            self.delete_clear(txn, file);
        }
        if flags & FILE_STREAM != 0 {
            let base_file = self.base_due(txn.log(), file);
            if base_file != 0 {
                self.delete_clear(txn, base_file);
                self.maybe_drop_file(txn, base_file);
            }
        }
    }

    /// Does file `file` have a Windows open, live or orphan, which is an SMB2
    /// open without TNL_OPEN_POSIX? Only those hold back the removal of a
    /// name (POSIX-FSA 2.1.4.2). A stream's own delete waits for every open
    /// (own_delete_due). Context `log` counts a refusal.
    #[cold]
    #[inline(never)]
    pub fn windows_open(&self, log: u32, file: u32) -> bool {
        let mut open = self.file(file).opens.load(Relaxed);
        let mut steps = 0;
        while self.step_ok(log, site::WINDOWS_OPEN, TABLE_OPEN, open, steps) {
            steps += 1;
            let open_slot = self.open_s(open);
            if open_slot.open_state.load(Relaxed)
                & (OPEN_STATE_NFS4 | OPEN_STATE_LOCAL | OPEN_STATE_POSIX)
                == 0
            {
                return true;
            }
            open = open_slot.next.load(Relaxed);
        }
        false
    }

    /// Do the streams of file `file`, a file itself, have Windows opens, live
    /// or orphan? They are in its group, under the caller's stripe lock
    /// (file_place). Context `log` counts a refusal.
    #[cold]
    #[inline(never)]
    pub fn streams_open(&self, log: u32, file: u32) -> bool {
        let id = self.file(file).id.get();
        for group_bucket in self.group(self.file_place(&id).0) {
            let mut other = self.fbucket(group_bucket).load(Relaxed);
            let mut steps = 0;
            while self.step_ok(log, site::STREAMS_OPEN, TABLE_FILE, other, steps) {
                steps += 1;
                let other_slot = self.file(other);
                let other_id = other_slot.id.get();
                if other_id.stream != 0
                    && other_id.same_file(&id)
                    && other_slot.open_count.load(Relaxed) != 0
                    && self.windows_open(log, other)
                {
                    return true;
                }
                other = other_slot.next.load(Relaxed);
            }
        }
        false
    }

    /// Stream `file` has no Windows open left. This returns its file if that
    /// file is delete pending, not deleting, and has no Windows open of its
    /// own or of a stream, or 0 if not. MS-FSA 2.1.5.5 phase 3 removes the
    /// name when no open of the file through it remains, and POSIX-FSA
    /// 2.1.4.2 counts only the Windows opens there. Context `log` counts a
    /// refusal.
    #[cold]
    #[inline(never)]
    pub fn base_due(&self, log: u32, file: u32) -> u32 {
        let base = FileId { stream: 0, ..self.file(file).id.get() };
        let base_file = self.find_file(log, self.file_place(&base).0, &base);
        if base_file == 0 {
            return 0;
        }
        let base_slot = self.file(base_file);
        if base_slot.flags.load(Relaxed) & (FILE_DELETE_PENDING | FILE_DELETING)
            == FILE_DELETE_PENDING
            && !self.windows_open(log, base_file)
            && !self.streams_open(log, base_file)
        {
            base_file
        } else {
            0
        }
    }

    /// Makes file `file` delete pending, with the setter's cookie and path
    /// (S3.5, S5.1). A setter after another replaces both.
    pub fn delete_set(&self, txn: &mut Txn<'_, P>, file: u32, cookie: u64, path: &[u8]) {
        let file_slot = self.file(file);
        txn.touch(file_slot);
        let old = file_slot.delete_path.load(Relaxed);
        if old != 0 {
            self.name_free(txn, old);
        }
        file_slot.delete_path.store(self.name_soft(txn, path), Relaxed);
        file_slot.flags.store(file_slot.flags.load(Relaxed) | FILE_DELETE_PENDING, Relaxed);
        file_slot.delete_cookie.store(cookie, Relaxed);
    }

    /// Ends file `file`'s delete pending, and frees the path it kept.
    pub fn delete_clear(&self, txn: &mut Txn<'_, P>, file: u32) {
        let file_slot = self.file(file);
        txn.touch(file_slot);
        let delete_path = file_slot.delete_path.load(Relaxed);
        if delete_path != 0 {
            self.name_free(txn, delete_path);
            file_slot.delete_path.store(0, Relaxed);
        }
        file_slot.flags.store(file_slot.flags.load(Relaxed) & !FILE_DELETE_PENDING, Relaxed);
    }

    /// Moves file `file`'s deadline to `deadline` if that is earlier, and its
    /// stripe's too, which the expiry pass reads (S4.6, S6.3). Call it
    /// under the file's stripe lock, in its transaction.
    pub fn set_deadline(&self, txn: &mut Txn<'_, P>, file: u32, deadline: u64) {
        let file_slot = self.file(file);
        if file_slot.deadline.load(Relaxed) == 0 || deadline < file_slot.deadline.load(Relaxed) {
            txn.touch(file_slot);
            file_slot.deadline.store(deadline, Relaxed);
        }
        let stripe_deadline = self.exp(txn.stripe);
        let current = stripe_deadline.load(Relaxed);
        if current == 0 || deadline < current {
            txn.touch_u64(stripe_deadline);
            stripe_deadline.store(deadline, Relaxed);
        }
    }

    /// Applies the break timeouts and orphan expiries due on files that no
    /// call uses (S4.6, S6.3). The sweep calls it. It visits each file
    /// stripe whose earliest deadline has passed, under that stripe's
    /// lock. A stripe's files are those of its buckets. The earliest
    /// deadline left among them becomes the stripe's.
    #[cold]
    pub fn expire(&self, caller: &Caller) {
        let now = self.platform.now_ms();
        let mut scratch = Scratch::new();
        for stripe in 0..self.layout.file_stripes {
            let earliest = self.exp(stripe).load(Relaxed);
            if earliest == 0 || earliest > now {
                continue;
            }
            let mut txn = self.begin(stripe, caller);
            let mut next = 0u64;
            for bucket in self.stripe_buckets(stripe) {
                let mut file = self.fbucket(bucket).load(Relaxed);
                let mut file_steps = 0;
                while txn.step_ok(site::EXPIRE, TABLE_FILE, file, file_steps) {
                    let next_file = self.file(file).next.load(Relaxed);
                    if self.file(file).deadline.load(Relaxed) != 0 {
                        self.prune(&mut txn, &mut scratch, file);
                        let deadline = self.file(file).deadline.load(Relaxed);
                        if !self.maybe_drop_file(&mut txn, file)
                            && deadline != 0
                            && (next == 0 || deadline < next)
                        {
                            next = deadline;
                        }
                    }
                    file = next_file;
                    file_steps += 1;
                }
            }
            let stripe_deadline = self.exp(stripe);
            txn.touch_u64(stripe_deadline);
            stripe_deadline.store(next, Relaxed);
            txn.done();
            self.flush(caller, &mut scratch);
        }
    }

    /// Applies the break timeouts and orphan expiries due (S4.6, S6.3).
    pub fn prune(&self, txn: &mut Txn<'_, P>, scratch: &mut Scratch, file: u32) {
        let file_slot = self.file(file);
        if file_slot.deadline.load(Relaxed) == 0 {
            return;
        }
        let now = self.platform.now_ms();
        if now < file_slot.deadline.load(Relaxed) {
            return;
        }
        let mut next_deadline = 0u64;
        let mut grant = file_slot.grants.load(Relaxed);
        let mut grant_steps = 0;
        while txn.step_ok(site::PRUNE, TABLE_GRANT, grant, grant_steps) {
            let grant_slot = self.grant(grant);
            let next_grant = grant_slot.next.load(Relaxed);
            let orphan = grant_slot.flags.load(Relaxed) & GRANT_FLAG_ORPHAN != 0;
            if orphan && now >= self.grant_expiry(grant_slot) {
                // No reclaim came in its time (S6.8).
                self.drop_grant(txn, file, grant);
                self.wake_waiters(txn, file);
            } else {
                if orphan && (next_deadline == 0 || self.grant_expiry(grant_slot) < next_deadline) {
                    next_deadline = self.grant_expiry(grant_slot);
                }
                if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                    if now >= grant_slot.deadline.load(Relaxed) {
                        match self.recall_held(txn.log(), file, grant, now) {
                            // S4.6: the recall waits for a reconnect or for
                            // the orphans to expire.
                            Some(deadline) => {
                                txn.touch(grant_slot);
                                grant_slot.deadline.store(deadline, Relaxed);
                                if next_deadline == 0 || deadline < next_deadline {
                                    next_deadline = deadline;
                                }
                            }
                            None => self.break_timeout(txn, scratch, file, grant),
                        }
                    } else if next_deadline == 0
                        || grant_slot.deadline.load(Relaxed) < next_deadline
                    {
                        next_deadline = grant_slot.deadline.load(Relaxed);
                    }
                }
            }
            grant = next_grant;
            grant_steps += 1;
        }
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while txn.step_ok(site::PRUNE, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            let next_open = open_slot.next.load(Relaxed);
            if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0 {
                let deadline = open_slot.orphan_since.load(Relaxed) + open_life(open_slot) as u64;
                if now >= deadline {
                    self.close_abandoned(txn, scratch, file, open);
                } else if next_deadline == 0 || deadline < next_deadline {
                    next_deadline = deadline;
                }
            }
            open = next_open;
            open_steps += 1;
        }
        if self.file(file).holds.load(Relaxed) != 0 {
            next_deadline = self.prune_holds(txn, file, now, next_deadline);
        }
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.deadline.store(next_deadline, Relaxed);
    }

    // ---- byte-range lock list

    pub fn unlink_lock(&self, txn: &mut Txn<'_, P>, file: u32, lock: u32) {
        let file_slot = self.file(file);
        let lock_slot = self.lock_s(lock);
        let (prev, next) = (lock_slot.prev.load(Relaxed), lock_slot.next.load(Relaxed));
        if txn.link_ok(site::UNLINK_LOCK, TABLE_LOCK, prev) {
            let prev_slot = self.lock_s(prev);
            txn.touch(prev_slot);
            prev_slot.next.store(next, Relaxed);
        } else {
            txn.touch(file_slot);
            file_slot.locks.store(next, Relaxed);
        }
        if txn.link_ok(site::UNLINK_LOCK, TABLE_LOCK, next) {
            let next_slot = self.lock_s(next);
            txn.touch(next_slot);
            next_slot.prev.store(prev, Relaxed);
        }
        txn.touch(file_slot);
        let lock_count = file_slot.lock_count.load(Relaxed);
        file_slot.lock_count.store(lock_count.saturating_sub(1), Release);
        // The I/O check sees the lock go at the free, when this commits.
        txn.free(TABLE_LOCK, lock);
    }

    /// Links a new lock at the head. Unlock needs the newest first (S7.4).
    pub fn link_lock(&self, txn: &mut Txn<'_, P>, file: u32, lock: u32) {
        let file_slot = self.file(file);
        let lock_slot = self.lock_s(lock);
        lock_slot.prev.store(0, Relaxed);
        let head_lock = file_slot.locks.load(Relaxed);
        lock_slot.next.store(head_lock, Relaxed);
        if txn.link_ok(site::LINK_LOCK, TABLE_LOCK, head_lock) {
            let head_slot = self.lock_s(head_lock);
            txn.touch(head_slot);
            head_slot.prev.store(lock, Relaxed);
        }
        txn.touch(file_slot);
        file_slot.locks.store(lock, Relaxed);
        let lock_count = file_slot.lock_count.load(Relaxed);
        file_slot.lock_count.store(lock_count.saturating_add(1), Release);
        // The I/O check sees the lock at once. A rollback leaves the count
        // high. That is safe, and `io_check_slow` (brl.rs) repairs it.
        let aux = &file_slot.header.aux;
        aux.store(aux.load(Relaxed).saturating_add(1), Release);
    }
}
