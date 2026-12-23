// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module handles opens (S3.4, S3.5), reconnects (S6.4), file info
//! and the durable cookie index.

use crate::abi::*;
use crate::engine::{valid_state, Caller, Engine, Scratch, Txn, RETRIES};
use crate::files::{orphan_life, persists, share_conflict};
use crate::grants::{
    classify, handle_break_target, open_target, read_write_handle_lease, share_target, wait_state,
    Brk, ATTR_RIGHTS, STAT_OPLOCK,
};
use crate::holds::Hold;
use crate::layout::*;
use crate::names::Names;
use crate::platform::Platform;
use crate::refusals::site;
use crate::req::{KindArgs, OpenArgs};
use std::sync::atomic::Ordering::*;

pub enum Step {
    Done(i32),
    Reap(u32, u32),
    /// A rename holds the open's path (S3.9). It waits for the hold's
    /// reservation of this key to end.
    Renaming(u64),
}

/// What an open keeps for its servers (S6.5): the blob, and the owner data.
/// The open path takes the two by reference as one argument, which is one
/// register where the blob alone took two.
#[derive(Clone, Copy, Default)]
pub struct Kept<'a> {
    pub blob: &'a [u8],
    pub owner_data: &'a [u8],
}

impl Kept<'_> {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.blob.is_empty() && self.owner_data.is_empty()
    }
}

/// The open_state bits that give an open's protocol. An SMB2 open has neither,
/// an NFS4 open has OPEN_STATE_NFS4 and a LOCAL open has OPEN_STATE_LOCAL.
pub const KIND_BITS: u8 = OPEN_STATE_NFS4 | OPEN_STATE_LOCAL;

/// The open_state bits of protocol `kind` (KIND_*), or None for no protocol.
pub fn kind_bits(kind: u32) -> Option<u8> {
    match kind {
        KIND_SMB2 => Some(0),
        KIND_NFS4 => Some(OPEN_STATE_NFS4),
        KIND_LOCAL => Some(OPEN_STATE_LOCAL),
        _ => None,
    }
}

/// How far OPEN_KIND_NFS4 and OPEN_KIND_LOCAL move to their open_state bits.
const KIND_SHIFT: u32 = OPEN_KIND_NFS4.trailing_zeros() - OPEN_STATE_NFS4.trailing_zeros();

/// The open_state bits of request `args`'s protocol.
#[inline]
fn req_kind_bits(args: &KindArgs) -> u8 {
    ((args.flags & (OPEN_KIND_NFS4 | OPEN_KIND_LOCAL)) >> KIND_SHIFT) as u8
}

/// The context of an SMB2 request, which takes a lease break of its client
/// that no other context can (Engine::lost_break).
fn requester(caller: &Caller, args: &KindArgs) -> Option<(u32, u32)> {
    (req_kind_bits(args) == 0).then_some((caller.ctx, caller.ctx_gen))
}

/// The share-mode bits for read, write and delete access (S3.1).
const RWD_BITS: u32 = TNL_READ | TNL_WRITE | TNL_DELETE;

/// S3.1: share-mode bits `kept_bits` of an open with flags `flags` that
/// truncates, with the access the truncation adds. MS-FSA 2.1.5.1.2 adds
/// DELETE to a supersede's access, and FILE_WRITE_DATA to an overwrite's.
/// RFC 8881 18.30.3 makes a truncation of any other kind a write. Few opens
/// truncate, and out of line this costs the others no instruction.
#[cold]
#[inline(never)]
fn truncated_bits(kept_bits: u32, flags: u32) -> u32 {
    kept_bits | if flags & OPEN_SUPERSEDE != 0 { TNL_DELETE } else { TNL_WRITE }
}

/// An open's access as the rules see it (S3.1, S3.3). `access_bits` holds the
/// share-mode bits, `classes` the classes and `mask` the NT access mask as
/// asked. The open steps take it beside the request, so the request is never
/// copied.
#[derive(Clone, Copy)]
struct Acc {
    access_bits: u32,
    /// The share-mode bits the open keeps. They are `access_bits` without the
    /// write access that a truncation adds (S3.1).
    kept_bits: u32,
    classes: u32,
    mask: u32,
}

/// The handle of open slot `open` of file slot `file` at generation `gen`. To
/// callers it is an opaque non-zero u64 (layout.rs HANDLE_OPEN_BITS).
#[inline]
pub fn make_handle(open: u32, file: u32, gen: u32) -> u64 {
    ((file as u64) << (HANDLE_OPEN_BITS + HANDLE_GEN_BITS))
        | (((gen & HANDLE_GEN_MASK) as u64) << HANDLE_OPEN_BITS)
        | open as u64
}

/// A handle's open slot, file slot and generation bits, unchecked.
#[inline]
pub fn handle_parts(handle: u64) -> (u32, u32, u32) {
    (
        (handle & ((1 << HANDLE_OPEN_BITS) - 1)) as u32,
        (handle >> (HANDLE_OPEN_BITS + HANDLE_GEN_BITS)) as u32,
        (handle >> HANDLE_OPEN_BITS) as u32 & HANDLE_GEN_MASK,
    )
}

/// Does slot generation `gen` agree with the generation bits of handle
/// `handle`? It takes one exclusive-or and one masked test, with no shift of
/// `gen`.
#[inline]
pub fn gen_agrees(gen: u32, handle: u64) -> bool {
    (gen ^ (handle >> HANDLE_OPEN_BITS) as u32) & HANDLE_GEN_MASK == 0
}

/// Is a slot whose generation and state are `word` (`pack`) in use, at a
/// generation that agrees with the generation bits of handle `handle`? It
/// is `gen_agrees` and a test of the state in one comparison.
#[inline]
pub fn in_use_agrees(word: u64, handle: u64) -> bool {
    // The exclusive-or leaves the generations' difference in the low half and
    // the state in the high half. The rotation moves the difference in the
    // bits the handle holds to the top, and the bits it does not hold to the
    // bottom, where the shift drops them. What is left equals SLOT_USED only
    // when the state is in use and the held bits agree. A separate test of the
    // state would need a 64-bit constant.
    let diff = word ^ (handle >> HANDLE_OPEN_BITS) as u32 as u64;
    diff.rotate_right(HANDLE_GEN_BITS) >> (u32::BITS - HANDLE_GEN_BITS) == SLOT_USED as u64
}

impl<P: Platform> Engine<P> {
    /// The open named by `handle`, if the caller's process owns it (S1.4)
    /// and the handle's file slot is that open's. The open slot is bounded
    /// before a load, and slot 0 of the open table is never in use.
    ///
    /// It needs no lock. It reads the slot's atomics and its file, which
    /// does not change while the open lives. It never reads the slot whole,
    /// because its stripe's holder may be writing it.
    #[inline]
    pub fn my_open(&self, caller: &Caller, handle: u64) -> u32 {
        // The file slot is only compared, never read, so it needs no bounds check.
        let (open, file, _) = handle_parts(handle);
        if open >= self.open_slots {
            return 0;
        }
        let open_slot = self.open_ptr(open);
        if !in_use_agrees(unsafe { (*open_slot).header.gen_state().load(Acquire) }, handle)
            || unsafe { OpenSlot::owner_pair(open_slot) }.load(Relaxed) != caller.owner_pair()
            || unsafe { (*open_slot).file.load(Relaxed) } != file
        {
            return 0;
        }
        open
    }

    /// The stripe of the file a handle names, read without a lock. It is a
    /// hint that the caller checks again under the stripe's lock (my_open).
    /// It is None if the file slot is out of the table.
    #[inline]
    pub fn handle_stripe(&self, handle: u64) -> Option<u32> {
        let file = handle_parts(handle).1;
        if file >= self.file_slots {
            return None;
        }
        Some(self.file_stripe(file))
    }

    /// The stripe of file `file`, read without a lock from the atomic `bucket`,
    /// not from the id. Any bucket is in range once masked.
    ///
    /// The id is a `Wide<FileId>`, four words that `create_file` writes after
    /// zeroing the body. A reader with no lock can see it half written, and
    /// lock a stripe that does not guard `file`. The bucket is one atomic,
    /// which the zeroing leaves out, written once before the commit that
    /// publishes the file. So it reads as the slot's last file's value or the
    /// new one, never as a mix. The last file's value names the wrong stripe.
    /// So a caller that reached `file` through a slot that may have been
    /// freed must check that slot's generation too.
    #[inline]
    pub fn file_stripe(&self, file: u32) -> u32 {
        unsafe {
            ((*self.file_ptr(file)).bucket.load(Relaxed) & self.layout.file_bucket_mask)
                >> self.layout.file_bucket_shift
        }
    }

    /// The file of open `open` and its stripe, read without a lock, as a hint
    /// that the caller checks again under the stripe's lock. It reads the two
    /// fields alone, not the slots, which their holders may be writing.
    #[inline]
    pub fn open_stripe(&self, open: u32) -> Option<(u32, u32)> {
        let file = unsafe { (*self.open_ptr(open)).file.load(Relaxed) };
        if !self.valid_idx(TABLE_FILE, file) {
            return None;
        }
        Some((file, self.file_stripe(file)))
    }

    /// Locks the stripe of the handle's file and checks the handle under it.
    /// The handle names the file, so finding the stripe needs no look at the
    /// open. A handle that names nothing costs a wasted lock, and gets None.
    pub fn lock_open<'a>(&'a self, caller: &Caller, handle: u64) -> Option<(Txn<'a, P>, u32, u32)> {
        let stripe = self.handle_stripe(handle)?;
        // A call that serves a posted request holds that request's stripe,
        // and must not take a second file stripe. Both are level 0, so they
        // share one undo log, and the second transaction's `done` would set
        // that log idle under the first. The poster read the stripe from the
        // same handle. The two differ only if the handle's file slot was
        // freed and reused for a file on another stripe in between. Then the
        // handle is stale, and gets None.
        let held_stripe = self.held_now(caller);
        if held_stripe != u32::MAX && held_stripe != stripe {
            return None;
        }
        let txn = self.begin(stripe, caller);
        let open = self.my_open(caller, handle);
        if open == 0 {
            txn.done();
            return None;
        }
        Some((txn, open, handle_parts(handle).1))
    }

    /// Removes the index entries of the durable cookies collected under a
    /// file's lock, if their opens are gone. It does not matter whether the
    /// transaction committed or rolled back. After a rollback the open is
    /// back, and its entry stays. A combiner's transaction commits later, at
    /// held_commit, so its entries wait for flush_held after that.
    pub fn flush(&self, caller: &Caller, scratch: &mut Scratch) {
        if !scratch.gone_cookies.is_empty()
            && (caller.log == 0 || self.held_word(caller.log).load(Relaxed) == u32::MAX)
        {
            self.flush_held(caller, scratch);
        }
    }

    /// Does what flush does, after a combiner's commit.
    pub fn flush_held(&self, caller: &Caller, scratch: &mut Scratch) {
        while let Some((client, cookie)) = scratch.gone_cookies.pop() {
            self.cookie_remove(caller, &client, cookie);
        }
    }

    pub fn open(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        args: &OpenArgs,
        blob: &[u8],
        res: &mut OpenRes,
    ) -> i32 {
        self.open_ext(caller, scratch, args, blob, &[], &Names::NONE, res)
    }

    /// tnl_open with owner data (S6.5), and with a path and a tag (S11.1),
    /// which the caller has checked against their maxima, for an open given
    /// by value.
    #[allow(clippy::too_many_arguments)]
    pub fn open_ext(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        args: &OpenArgs,
        blob: &[u8],
        owner_data: &[u8],
        names: &Names<'_>,
        res: &mut OpenRes,
    ) -> i32 {
        let (req, kind_args) = args.split();
        self.open_req(caller, scratch, &req, &kind_args, &Kept { blob, owner_data }, names, res)
    }

    /// tnl_open of request `req`, with the kind's part `args` that req.rs made
    /// (S3.0), and the blob and owner data `kept`. The request is read in
    /// place. It is its own argument, so that the compiler knows nothing else
    /// writes it.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    pub fn open_req(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        req: &OpenReq,
        args: &KindArgs,
        kept: &Kept<'_>,
        names: &Names<'_>,
        res: &mut OpenRes,
    ) -> i32 {
        *res = OpenRes::default();
        if args.access & !ACC_VALID != 0
            || args.share & !RWD_BITS != 0
            || args.flags & !OPEN_FLAGS != 0
            || kept.blob.len() > BLOB_MAX
            || kept.owner_data.len() > OWNER_DATA_MAX
        {
            return TNL_INVALID;
        }
        // S4.1: without a lease, `want` is ignored, even an invalid one.
        if !args.lease.is_zero() && !valid_state(args.want) {
            return TNL_INVALID;
        }
        let durable = args.flags & OPEN_DURABLE != 0;
        if durable && req.cookie == 0 || args.flags & OPEN_PERSIST != 0 && !durable {
            return TNL_INVALID;
        }
        if args.flags & OPEN_DELETE_ON_CLOSE != 0 && args.access & ACC_DELETE == 0 {
            return TNL_ACCESS_DENIED;
        }
        // S3.1, S3.3: the rules see the share-mode bits and the classes. They
        // go beside the request, not into a copy of it.
        let (kept_bits, classes) = classify(args.access);
        // S3.1: share modes see a truncation's added right. The open keeps
        // the access it was granted.
        let access_bits = if args.flags & OPEN_BREAK_READ != 0 {
            truncated_bits(kept_bits, args.flags)
        } else {
            kept_bits
        };
        let access = Acc { access_bits, kept_bits, classes, mask: args.access };
        if args.flags & OPEN_IO != 0 {
            return self.io_open(caller, scratch, req, args, access, kept, names, res);
        }
        for _ in 0..RETRIES {
            let step = 'step: {
                if durable {
                    let kind_bits = req_kind_bits(args);
                    if let Some(step) =
                        self.cookie_check(caller, scratch, &req.client, req.cookie, kind_bits)
                    {
                        break 'step step;
                    }
                }
                let step =
                    self.open_once(caller, scratch, req, args, access, kept, res, durable, names);
                self.flush(caller, scratch);
                step
            };
            if let Some(status) = self.after_step(caller, scratch, step, &mut res.token) {
                return status;
            }
        }
        -libc::EAGAIN
    }

    /// What a call's retry loop does after step `step`. A step that is done
    /// gives the call's result. Otherwise a dead owner ends (S1.6), or the
    /// call waits for a rename's hold (S3.9) and writes the wait's token to
    /// `token`. None then runs the step again.
    #[inline(always)]
    pub(crate) fn after_step(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        step: Step,
        token: &mut u64,
    ) -> Option<i32> {
        match step {
            Step::Done(status) => Some(status),
            Step::Reap(proc, proc_gen) => {
                (!self.reap(caller, proc, proc_gen)).then_some(crate::engine::RUN_BY_POSTER)
            }
            Step::Renaming(key) => self.rename_wait(caller, scratch, key, token),
        }
    }

    #[inline]
    fn same_key(grant_slot: &GrantSlot, req: &OpenReq, args: &KindArgs) -> bool {
        crate::grants::key_is(grant_slot, &req.client, &args.lease, args.flags & OPEN_RECALL != 0)
    }

    /// Did the purges of S3.4 steps 2 to 4 leave file `file` refusing the
    /// request as the check of step 2 would? A purged orphan closes as
    /// tnl_close() would (S6.3), so its delete on close can make the file
    /// delete pending, and its end can hand the delete over. Only a deleting
    /// file refuses an I/O open (S3.7).
    #[inline]
    fn purge_deleted(&self, file: u32, args: &KindArgs) -> bool {
        let refused = if args.flags & OPEN_IO != 0 { FILE_DELETING } else { FILE_DELETE_PENDING };
        self.file(file).flags.load(Relaxed) & refused != 0
    }

    /// S3.4 step 3 (S6.3): purges the orphans whose share modes conflict with
    /// the request, whose grant it would break to a state without handle
    /// caching, or whose lease break no context could take (break_unsent). A
    /// persistent orphan is kept. If it holds another key's lease with read,
    /// write and handle caching, the lease breaks and the request waits.
    /// Otherwise a request that conflicts with it, or would break its grant,
    /// gets TNL_UNAVAILABLE (MS-SMB2 <302>, RFC 8881 8.4.2.1), and so does
    /// any SMB2 request when the orphan is an SMB2 open (MS-SMB2 3.3.5.9). A
    /// request whose purges leave the file delete pending gets
    /// TNL_DELETE_PENDING first.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn open_purge(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        scratch: &mut Scratch,
        file: u32,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
    ) -> i32 {
        let (mut hold, mut unavailable) = (false, false);
        let smb2 = req_kind_bits(args) == 0;
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while txn.step_ok(site::OPEN_PURGE, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            let next = open_slot.next.load(Relaxed);
            if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0 {
                let open_grant = self.open_grant(txn.log(), open_slot);
                // MS-FSA 2.1.4.12.2: an operation breaks no oplock of its own
                // key. So a share conflict with an orphan of the requester's
                // key is left to step 4, which refuses the open and keeps it.
                let own =
                    open_grant.is_some_and(|(_, grant_slot)| Self::same_key(grant_slot, req, args));
                let conflict = !own
                    && share_conflict(
                        open_slot.access.load(Relaxed) as u32,
                        open_slot.share.load(Relaxed) as u32,
                        access.access_bits,
                        args.share,
                    );
                // A grant in a break is judged on its old state (S6.3).
                let (breaks, keeps_handle) = match open_grant {
                    Some((_, grant_slot)) if !Self::same_key(grant_slot, req, args) => {
                        let state = grant_slot.state.load(Relaxed);
                        let target = open_target(
                            state,
                            grant_slot.flags.load(Relaxed),
                            access.access_bits,
                            args.share,
                            args.flags,
                            access.classes,
                        );
                        (target != state, target & CACHE_HANDLE != 0)
                    }
                    _ => (false, false),
                };
                // MS-SMB2 3.3.4.6: an oplock break that cannot be sent closes
                // the open, even a persistent one.
                let persist = persists(open_slot)
                    && !open_grant.is_some_and(|(_, grant_slot)| {
                        grant_slot.flags.load(Relaxed) & GRANT_FLAG_OPLOCK != 0
                    });
                // MS-SMB2 3.3.5.9: an SMB 3.x create of a name that has a
                // persistent open with no connection SHOULD fail with
                // STATUS_FILE_NOT_AVAILABLE.
                let waits_for_reconnect = smb2
                    && persists(open_slot)
                    && open_slot.open_state.load(Relaxed) & KIND_BITS == 0;
                if !persist {
                    // MS-SMB2 3.3.4.7 closes a durable open with no
                    // connection only when the new lease state lacks handle
                    // caching. A break that keeps it comes in step 5, unless
                    // no context can take it. Windows servers then close the
                    // open (S6.3).
                    if conflict
                        || breaks && !keeps_handle
                        || breaks
                            && open_grant.is_some_and(|(grant, _)| {
                                let ctx = requester(caller, args);
                                self.break_unsent(txn.log(), file, grant, &req.client, ctx)
                            })
                    {
                        self.close_abandoned(txn, scratch, file, open);
                    } else {
                        unavailable |= waits_for_reconnect;
                    }
                } else if open_grant.is_some_and(|(_, grant_slot)| {
                    read_write_handle_lease(grant_slot) && !Self::same_key(grant_slot, req, args)
                }) {
                    // MS-SMB2 <302>: another key's lease with read, write and
                    // handle caching breaks, and a request that conflicts
                    // with it waits. A lease that only needs a break, with no
                    // share conflict, is broken in steps 5 and 6.
                    hold |= conflict;
                } else if conflict || breaks || waits_for_reconnect {
                    unavailable = true;
                }
            }
            open = next;
            open_steps += 1;
        }
        if self.purge_deleted(file, args) {
            return TNL_DELETE_PENDING;
        }
        if unavailable {
            return TNL_UNAVAILABLE;
        }
        if hold {
            let mut open = self.file(file).opens.load(Relaxed);
            let mut open_steps = 0;
            while txn.step_ok(site::OPEN_PURGE, TABLE_OPEN, open, open_steps) {
                let open_slot = self.open_s(open);
                if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN != 0
                    && persists(open_slot)
                    && share_conflict(
                        open_slot.access.load(Relaxed) as u32,
                        open_slot.share.load(Relaxed) as u32,
                        access.access_bits,
                        args.share,
                    )
                {
                    if let Some((grant, grant_slot)) = self.open_grant(txn.log(), open_slot) {
                        if !self.break_grant(txn, file, grant, share_target(grant_slot)) {
                            self.lost_break(txn, file, grant, &req.client, requester(caller, args));
                        }
                    }
                }
                open = open_slot.next.load(Relaxed);
                open_steps += 1;
            }
            return TNL_BREAK_PENDING;
        }
        TNL_OK
    }

    /// S3.4 step 4: finds the opens that conflict with the request by share
    /// mode (S3.2). With one, the request breaks as `sharing_breaks` says,
    /// and the delegation of each conflicting open is recalled. RFC 8881
    /// 10.4: the server "must recall the delegation before deciding whether
    /// the OPEN from the other client may be granted". The request waits
    /// for those breaks, and its retry checks again. With none to wait for,
    /// it is a sharing violation.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn open_share(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        scratch: &mut Scratch,
        file: u32,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
    ) -> Step {
        let mut any = false;
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while txn.step_ok(site::OPEN_SHARE, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            if share_conflict(
                open_slot.access.load(Relaxed) as u32,
                open_slot.share.load(Relaxed) as u32,
                access.access_bits,
                args.share,
            ) {
                any = true;
                let (proc, proc_gen) =
                    (open_slot.owner.load(Relaxed), open_slot.owner_gen.load(Relaxed));
                if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN == 0
                    && !self.owner_alive(proc, proc_gen)
                {
                    return Step::Reap(proc, proc_gen);
                }
            }
            open = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        if !any {
            return Step::Done(TNL_OK);
        }
        let mut wait = match self.sharing_breaks(txn, caller, scratch, file, req, args, access) {
            Ok(wait) => wait,
            Err(step) => return step,
        };
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while txn.step_ok(site::OPEN_SHARE, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            if share_conflict(
                open_slot.access.load(Relaxed) as u32,
                open_slot.share.load(Relaxed) as u32,
                access.access_bits,
                args.share,
            ) {
                if let Some((grant, grant_slot)) = self.open_grant(txn.log(), open_slot) {
                    if grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0
                        && grant_slot.state.load(Relaxed) != 0
                        && !Self::same_key(grant_slot, req, args)
                    {
                        self.break_grant(txn, file, grant, 0);
                        if let Some((proc, proc_gen)) = self.dead_home(txn.log(), grant_slot) {
                            return Step::Reap(proc, proc_gen);
                        }
                        wait = true;
                    }
                }
            }
            open = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        Step::Done(if wait { TNL_BREAK_PENDING } else { TNL_SHARING_VIOLATION })
    }

    /// MS-FSA 2.1.5.1.2: a check that fails with STATUS_SHARING_VIOLATION
    /// breaks the handle caching of every other key (OPEN_BREAK_H) and checks
    /// again, and a batch oplock breaks before the checks. An orphan cannot
    /// ack, so the orphans whose grant loses handle caching go, but for
    /// persistent ones (S6.3; MS-SMB2 3.3.4.6, 3.3.4.7). The lease of a
    /// persistent orphan breaks, and the request waits for its reconnect or
    /// its timeout, as MS-SMB2 3.3.4.7 takes no further action for it. Ok
    /// says whether the request waits for a break (S4.9). Err is the step's
    /// result.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn sharing_breaks(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        scratch: &mut Scratch,
        file: u32,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
    ) -> Result<bool, Step> {
        if self.file(file).grant_count.load(Relaxed) == 0 {
            return Ok(false);
        }
        let target_of = |state: u32, grant_flags: u32| {
            handle_break_target(
                state,
                grant_flags,
                access.access_bits,
                args.share,
                args.flags,
                access.classes,
            )
        };
        let wait = match self.break_others(
            txn,
            scratch,
            file,
            &req.client,
            &args.lease,
            args.flags & OPEN_RECALL != 0,
            true,
            true,
            requester(caller, args),
            target_of,
        ) {
            Brk::Go => false,
            Brk::Wait => true,
            Brk::Unavailable => return Err(Step::Done(TNL_UNAVAILABLE)),
            Brk::Reap(proc, proc_gen) => return Err(Step::Reap(proc, proc_gen)),
        };
        if self.purge_deleted(file, args) {
            return Err(Step::Done(TNL_DELETE_PENDING));
        }
        Ok(wait)
    }

    /// S3.4 step 2: the request conflicts with an open of another stream of
    /// its file `file`. MS-FSA 2.1.5.1.2 meets an access check that fails
    /// with STATUS_SHARING_VIOLATION as it meets a sharing check that does,
    /// so the grants of `file` break as `sharing_breaks` says before the
    /// request fails. A wait is registered as `pending` registers it, and the
    /// caller ends the transaction.
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn stream_refused(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        scratch: &mut Scratch,
        file: u32,
        res: &mut OpenRes,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
    ) -> Step {
        if file == 0 {
            return Step::Done(TNL_SHARING_VIOLATION);
        }
        match self.sharing_breaks(txn, caller, scratch, file, req, args, access) {
            Ok(true) => {
                let token = self.add_waiter(txn, caller, file);
                self.hold_wait(txn, caller, file, &Self::request_hold(req, args, access));
                if token == 0 {
                    return Step::Done(-libc::ENOSPC);
                }
                res.token = token;
                res.wait_ms = self.wait_ms(file);
                Step::Done(TNL_BREAK_PENDING)
            }
            Ok(false) => Step::Done(TNL_SHARING_VIOLATION),
            Err(step) => step,
        }
    }

    /// Ends transaction `txn` of a request that a step refused, or made
    /// wait, and gives the step's result. A wait whose transaction fails
    /// registered nothing, and gets -ENOSPC.
    #[cold]
    #[inline(never)]
    fn end_refused(txn: Txn<'_, P>, res: &mut OpenRes, step: Step) -> Step {
        if !txn.done() && matches!(step, Step::Done(TNL_BREAK_PENDING)) {
            *res = OpenRes::default();
            return Step::Done(-libc::ENOSPC);
        }
        step
    }

    #[allow(clippy::too_many_arguments)]
    fn open_once(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
        kept: &Kept<'_>,
        res: &mut OpenRes,
        durable: bool,
        names: &Names<'_>,
    ) -> Step {
        let (bucket, stripe) = self.file_place(&req.file);
        let mut txn = self.begin(stripe, caller);
        // S11.1: a move numbered at or past `moves` may have taken the name
        // that the server's lookup found. A `moves` of 0 wraps to the largest
        // count, which no stamp reaches.
        if self.stripe(stripe).moved.load(Relaxed) > req.moves.wrapping_sub(1)
            && self.moved_since(req.moves, names.path)
        {
            txn.done();
            return Step::Done(TNL_MOVED);
        }
        // S3.9: a Windows open below a directory that a rename holds waits
        // until the rename is done. Other opens never count below a
        // directory, so they never wait.
        if args.flags & (OPEN_KIND_NFS4 | OPEN_KIND_LOCAL | OPEN_POSIX) == 0
            && !names.path.is_empty()
            && self.stripe(stripe).rename_hold_count.load(Relaxed) != 0
        {
            if let Some(key) = self.rename_over(caller, names.path) {
                txn.done();
                return Step::Renaming(key);
            }
        }
        let mut file = self.find_file(txn.log(), bucket, &req.file);
        // Step 2 refuses a stream while its file is delete pending (S5.3).
        if req.file.stream != 0 && self.base_pending(&mut txn, scratch, &req.file) {
            txn.done();
            return Step::Done(TNL_DELETE_PENDING);
        }
        if file != 0 {
            self.prune(&mut txn, scratch, file);
            if self.file(file).hold_count.load(Relaxed) != 0 {
                self.hold_retry(&mut txn, caller, file);
            }
            // Step 2: a delete-pending file takes no open (S5.3, MS-FSA
            // 2.1.1.4).
            if self.file(file).flags.load(Relaxed) & FILE_DELETE_PENDING != 0 {
                txn.done();
                return Step::Done(TNL_DELETE_PENDING);
            }
        }
        // Step 2 also checks the file's other streams (MS-FSA 2.1.5.1.2.1).
        if let Err(step) = self
            .stream_delete_conflict(&mut txn, scratch, caller, bucket, file, res, req, args, access)
        {
            return Self::end_refused(txn, res, step);
        }
        if file != 0 {
            // An oplock's key belongs to one open (S4.1). If the key has a
            // grant here, another open has it, and the two would never break
            // each other.
            if args.flags & OPEN_OPLOCK != 0
                && self.file(file).grant_count.load(Relaxed) > 0
                && self.find_grant(txn.log(), stripe, file, &req.client, &args.lease, false) != 0
            {
                txn.done();
                return Step::Done(TNL_INVALID);
            }
            // Step 3 deals with the orphans in the way.
            if self.file(file).orphan_count.load(Relaxed) > 0 {
                match self.open_purge(&mut txn, caller, scratch, file, req, args, access) {
                    TNL_OK => {}
                    TNL_BREAK_PENDING => {
                        return self.pending(txn, caller, file, res, req, args, access)
                    }
                    status => {
                        txn.done();
                        return Step::Done(status);
                    }
                }
            }
            // Step 4 checks the share modes.
            if Self::may_conflict(self.file(file), access.access_bits, args.share) {
                match self.open_share(&mut txn, caller, scratch, file, req, args, access) {
                    Step::Done(TNL_OK) => {}
                    Step::Done(TNL_BREAK_PENDING) => {
                        return self.pending(txn, caller, file, res, req, args, access)
                    }
                    step => {
                        txn.done();
                        return step;
                    }
                }
            }
            // Steps 5 and 6 are skipped when no rule of S4.3 can apply. The
            // grant counts are read only when there are grants, since
            // recall_count is on the slot's third cache line. A break in
            // progress may have begun with write caching (S4.9).
            let file_slot = self.file(file);
            let any = || {
                if access.classes & STAT_OPLOCK != 0 && args.flags & OPEN_BREAK_READ == 0 {
                    file_slot.recall_count.load(Relaxed) > 0
                        && file_slot.write_grant_count.load(Relaxed) > 0
                } else {
                    args.flags & (OPEN_BREAK_READ | OPEN_BREAK_HANDLE) != 0
                        || file_slot.write_grant_count.load(Relaxed) > 0
                        || file_slot.breaking_count.load(Relaxed) > 0
                        || file_slot.recall_count.load(Relaxed) > 0
                }
            };
            if file_slot.grant_count.load(Relaxed) > 0 && any() {
                match self.open_breaks(&mut txn, caller, scratch, file, req, args, access) {
                    Brk::Go => {}
                    Brk::Unavailable => {
                        txn.done();
                        return Step::Done(TNL_UNAVAILABLE);
                    }
                    Brk::Wait => return self.pending(txn, caller, file, res, req, args, access),
                    Brk::Reap(proc, proc_gen) => {
                        txn.done();
                        return Step::Reap(proc, proc_gen);
                    }
                }
            }
        }
        // Step 7 records the open.
        let fresh = file == 0;
        // The grant that the key has. Nothing below adds or ends a grant
        // before the open joins it. A LOCAL open joins none (S3.0).
        let found = if fresh || args.lease.is_zero() || args.flags & OPEN_KIND_LOCAL != 0 {
            0
        } else {
            self.find_grant(
                txn.log(),
                stripe,
                file,
                &req.client,
                &args.lease,
                args.flags & OPEN_RECALL != 0,
            )
        };
        // A lease with the key of an oplock would join the oplock, and the
        // two would never break each other (S4.1).
        if found != 0
            && args.flags & OPEN_OPLOCK == 0
            && self.grant(found).flags.load(Relaxed) & GRANT_FLAG_OPLOCK != 0
        {
            txn.done();
            return Step::Done(TNL_INVALID);
        }
        if fresh {
            // S10.7 caps the number of a file's streams with state.
            if req.file.stream != 0
                && self.streams_of(&mut txn, scratch, bucket, &req.file) >= self.layout.file_streams
            {
                txn.done();
                return Step::Done(TNL_RESOURCES);
            }
            file = self.create_file(&mut txn, bucket, &req.file);
            if file == 0 {
                txn.done();
                return Step::Done(-libc::ENOSPC);
            }
        }
        let open = txn.alloc(TABLE_OPEN);
        if open == 0 {
            txn.done();
            return Step::Done(-libc::ENOSPC);
        }
        let gen = self.open_s(open).header.load_gen(Relaxed);
        let before = self.file(file).open_count.load(Relaxed);
        // The kind's flag moves down to its open_state bit.
        const _: () = assert!(
            OPEN_KIND_NFS4 >> KIND_SHIFT == OPEN_STATE_NFS4 as u32
                && OPEN_KIND_LOCAL >> KIND_SHIFT == OPEN_STATE_LOCAL as u32
        );
        /// How far TNL_OPEN_ALLOC, which the flags byte cannot hold, moves to
        /// OPEN_STATE_ALLOC.
        const ALLOC_SHIFT: u32 = OPEN_ALLOC.trailing_zeros() - OPEN_STATE_ALLOC.trailing_zeros();
        const _: () = assert!(OPEN_ALLOC >> ALLOC_SHIFT == OPEN_STATE_ALLOC as u32);
        /// How far TNL_OPEN_POSIX moves to OPEN_STATE_POSIX.
        const POSIX_SHIFT: u32 = OPEN_POSIX.trailing_zeros() - OPEN_STATE_POSIX.trailing_zeros();
        const _: () = assert!(OPEN_POSIX >> POSIX_SHIFT == OPEN_STATE_POSIX as u32);
        let kind = (args.flags >> KIND_SHIFT) as u8 & (OPEN_STATE_NFS4 | OPEN_STATE_LOCAL)
            | (args.flags >> ALLOC_SHIFT) as u8 & OPEN_STATE_ALLOC
            | (args.flags >> POSIX_SHIFT) as u8 & OPEN_STATE_POSIX;
        self.fill_open(open, file, caller, req, access, args.share, args.flags, kind, &args.lease);
        self.link_open(&mut txn, file, open);
        // S4.11: a delete open holds until it closes.
        if args.flags & OPEN_BREAK_HANDLE != 0 {
            self.hold_open(&mut txn, file, open);
        }
        // The key of a LOCAL open only spares its client's delegation (S3.0).
        if !args.lease.is_zero() && args.flags & OPEN_KIND_LOCAL == 0 {
            let (mut grant, mut limit) = if fresh {
                // On a new file, only a directory limits the grant (S4.4).
                (0, if args.flags & OPEN_DIR != 0 { args.want & !CACHE_WRITE } else { args.want })
            } else {
                (found, self.grant_limit(txn.log(), file, found, open, req, args, before))
            };
            // An oplock has handle caching only with write caching, as a
            // batch oplock does. Once the limits take write caching away, it
            // is Level II (S4.4). MS-SMB2 3.3.5.9: a batch or exclusive
            // oplock that cannot be granted falls back to Level II.
            if args.flags & OPEN_OPLOCK != 0 && limit & CACHE_WRITE == 0 {
                limit &= !CACHE_HANDLE;
            }
            if args.flags & (OPEN_DIR | OPEN_WANT_EXACT) != 0 {
                limit = Self::limit_rare(args, limit);
            }
            if grant == 0 {
                const _: () = assert!(OPEN_DIR == GRANT_FLAG_DIR);
                let grant_flags = if args.flags & OPEN_RECALL != 0 { GRANT_FLAG_RECALL } else { 0 }
                    | if args.flags & OPEN_OPLOCK != 0 { GRANT_FLAG_OPLOCK } else { 0 }
                    | args.flags & OPEN_DIR;
                grant = self.new_grant(
                    &mut txn,
                    file,
                    caller,
                    &req.client,
                    &args.lease,
                    limit,
                    grant_flags,
                    args.epoch,
                    req.break_ms,
                );
                if grant == 0 {
                    txn.done();
                    return Step::Done(-libc::ENOSPC);
                }
                if grant_flags & GRANT_FLAG_DIR != 0 {
                    self.dir_grants(&mut txn, stripe, true);
                }
            } else {
                // A grant gets no union of states, and no promotion during a
                // break (S4.4, MS-SMB2 3.3.5.9.8). MS-SMB2 3.3.5.9 asks again
                // for a lease without write caching, then without handle
                // caching, so it takes the limited state when that state
                // holds more than it has. So do an oplock and a recall grant
                // (RFC 8881 18.16.3).
                let grant_slot = self.grant(grant);
                let state = grant_slot.state.load(Relaxed);
                if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING == 0
                    && limit != state
                    && limit & state == state
                {
                    self.grant_set_state(&mut txn, file, grant, limit);
                    let grant_slot = self.grant(grant);
                    grant_slot.epoch.store(grant_slot.epoch.load(Relaxed).wrapping_add(1), Relaxed);
                }
                let grant_slot = self.grant(grant);
                if grant_slot.flags.load(Relaxed) & GRANT_FLAG_ORPHAN != 0 {
                    // This open is a reclaim (S6.8; RFC 8881 10.2.1).
                    self.adopt_grant(&mut txn, file, grant, caller.ctx, caller.ctx_gen);
                } else if grant_slot.flags.load(Relaxed) & GRANT_FLAG_HOME_NO_OPEN != 0
                    || !self.ctx_valid(
                        txn.log(),
                        site::OPEN_ONCE,
                        grant_slot.home.load(Relaxed),
                        grant_slot.home_gen.load(Relaxed),
                    )
                {
                    self.take_home(&mut txn, file, grant, caller);
                }
            }
            let grant_slot = self.grant(grant);
            txn.touch(grant_slot);
            grant_slot.open_count.store(grant_slot.open_count.load(Relaxed) + 1, Relaxed);
            if args.flags & (OPEN_PERSIST | OPEN_RECALL) == OPEN_PERSIST | OPEN_RECALL {
                // Its client may reclaim it after the owner ends (S6.8).
                grant_slot
                    .flags
                    .store(grant_slot.flags.load(Relaxed) | GRANT_FLAG_PERSIST, Relaxed);
                let durable_ms =
                    grant_slot.durable_ms.load(Relaxed).max(orphan_life(req.durable_ms));
                grant_slot.durable_ms.store(durable_ms, Relaxed);
            }
            self.open_s(open).grant.store(grant, Relaxed);
            res.granted = grant_slot.state.load(Relaxed);
            res.epoch = grant_slot.epoch.load(Relaxed);
            if grant_slot.flags.load(Relaxed) & (GRANT_FLAG_BREAKING | GRANT_FLAG_DIR) != 0 {
                self.granted_rare(&mut txn, grant, res);
            }
        }
        res.handle = make_handle(open, file, gen);
        // From here a failure clears the result. No handle survives one (S1.4).
        if !kept.is_empty() {
            let new_blob = txn.alloc(TABLE_BLOB);
            if new_blob == 0 {
                txn.done();
                *res = OpenRes::default();
                return Step::Done(-libc::ENOSPC);
            }
            let blob_slot = self.blob(new_blob);
            blob_slot.len.store(kept.blob.len() as u32, Relaxed);
            blob_slot.owner_len.store(kept.owner_data.len() as u32, Relaxed);
            if !kept.blob.is_empty() {
                blob_slot.data.write_at(0, kept.blob);
            }
            if !kept.owner_data.is_empty() {
                blob_slot.owner_data.write_at(0, kept.owner_data);
            }
            self.open_s(open).blob.store(new_blob, Relaxed);
        }
        if !names.is_empty() && !self.names_set(&mut txn, open, names.path, names.tag) {
            txn.done();
            *res = OpenRes::default();
            return Step::Done(-libc::ENOSPC);
        }
        if durable {
            let result =
                self.cookie_insert(caller, &req.client, req.cookie, open, gen, req_kind_bits(args));
            if result != TNL_OK {
                txn.abort();
                if crate::engine::held() != stripe {
                    self.unlock_stripe(stripe);
                }
                *res = OpenRes::default();
                return Step::Done(result);
            }
            crate::backend::durable_opened(&req.client, req.cookie, kept.blob, kept.owner_data);
        }
        if !txn.done() {
            // The transaction rolled back, so the cookie entry made above
            // names an open that is gone.
            if durable {
                scratch.gone_cookies.push((req.client, req.cookie));
            }
            *res = OpenRes::default();
            return Step::Done(-libc::ENOSPC);
        }
        self.count(caller, COUNT_OPENS);
        Step::Done(TNL_OK)
    }

    /// S4.4: an open by `caller` joins grant `grant`, whose home has ended or
    /// holds no live open of it. The caller's context becomes the home, and
    /// gets a break in progress again so that it can ack it, as after a
    /// reconnect (S6.4). A home that opens the key again holds an open again.
    #[cold]
    #[inline(never)]
    fn take_home(&self, txn: &mut Txn<'_, P>, file: u32, grant: u32, caller: &Caller) {
        let grant_slot = self.grant(grant);
        if grant_slot.home.load(Relaxed) == caller.ctx
            && grant_slot.home_gen.load(Relaxed) == caller.ctx_gen
        {
            self.note_home_open(txn, grant, true);
            return;
        }
        self.set_home(txn, grant, caller.ctx, caller.ctx_gen);
        if self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
            self.resend_break(txn, file, grant);
        }
    }

    /// The result of a grant in a break, and the spare of a directory lease
    /// granted while a change runs in its stripe (S4.12). The change's end
    /// breaks that lease (MS-SMB2 3.3.1.4), and the spare keeps that end
    /// from failing for want of a node. The grant counts in
    /// `dir_grant_count` before the change count is read, as dirs.rs
    /// explains, so either the change sees the lease at its start or this
    /// sees the change.
    #[cold]
    #[inline(never)]
    fn granted_rare(&self, txn: &mut Txn<'_, P>, grant: u32, res: &mut OpenRes) {
        let grant_slot = self.grant(grant);
        let grant_flags = grant_slot.flags.load(Relaxed);
        if grant_flags & GRANT_FLAG_BREAKING != 0 {
            res.flags = OPEN_RES_BREAKING;
        } else if grant_flags & (GRANT_FLAG_DIR | GRANT_FLAG_RECALL | GRANT_FLAG_SPARE)
            == GRANT_FLAG_DIR
            && grant_slot.state.load(Relaxed) & (CACHE_READ | CACHE_HANDLE) != 0
            && self.stripe(txn.stripe).dir_change_count.load(SeqCst) != 0
        {
            self.spare_keep(txn, grant_slot.file.load(Relaxed), grant);
        }
    }

    /// S3.4 step 7: fills new open `open` of file `file`. Its grant, blob and
    /// names come after.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn fill_open(
        &self,
        open: u32,
        file: u32,
        caller: &Caller,
        req: &OpenReq,
        access: Acc,
        share: u32,
        flags: u32,
        open_state: u8,
        lease: &Key,
    ) {
        let open_slot = self.open_s(open);
        open_slot.store_owner(caller.proc_, caller.proc_gen, Relaxed);
        open_slot.file.store(file, Relaxed);
        open_slot.grant.store(0, Relaxed);
        open_slot.blob.store(0, Relaxed);
        // The end of grace orders the open by this count, since the cached
        // second below ties with every attach in that second (S6.7).
        open_slot.attaches_before.store(self.hdr().attaches.load(Acquire), Relaxed);
        open_slot.access.store(access.kept_bits as u8, Relaxed);
        open_slot.share.store(share as u8, Relaxed);
        open_slot.flags.store(flags as u8, Relaxed);
        open_slot.open_state.store(open_state, Relaxed);
        open_slot.durable_ms.store(req.durable_ms, Relaxed);
        open_slot.orphan_since.store(0, Relaxed);
        open_slot.client.set(req.client);
        open_slot.lease.set(*lease);
        open_slot.cookie.store(req.cookie, Relaxed);
        open_slot.lock_count.store(0, Relaxed);
        open_slot.ctx.store(caller.ctx, Relaxed);
        open_slot.ctx_gen.store(caller.ctx_gen, Relaxed);
        open_slot.name_lens.store(0, Relaxed);
        // The open time is the time the sweeps refresh, so an open reads no
        // clock (S11.2).
        open_slot.opened.store(self.hdr().now_s.load(Relaxed) as u32, Relaxed);
        open_slot.header.aux.store(access.mask, Relaxed);
    }

    /// Runs S3.4 steps 5 and 6 (S4.3, S4.9).
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn open_breaks(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        scratch: &mut Scratch,
        file: u32,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
    ) -> Brk {
        let target_of = |state: u32, grant_flags: u32| {
            open_target(
                state,
                grant_flags,
                access.access_bits,
                args.share,
                args.flags,
                access.classes,
            )
        };
        // Step 3 has dealt with the orphan opens, so only orphan grants can
        // block here, and the break pass purges nothing.
        if self.file(file).orphan_grant_count.load(Relaxed) > 0
            && self.orphan_grant_blocks(
                txn.log(),
                file,
                &req.client,
                &args.lease,
                args.flags & OPEN_RECALL != 0,
                target_of,
            )
        {
            return Brk::Unavailable;
        }
        self.break_others(
            txn,
            scratch,
            file,
            &req.client,
            &args.lease,
            args.flags & OPEN_RECALL != 0,
            args.flags & OPEN_BREAK_HANDLE != 0,
            false,
            requester(caller, args),
            target_of,
        )
    }

    /// S4.4: what key K's grant may hold after this open `open`. `grant` is K's
    /// grant, or 0 for none yet. `before` counts the file's opens before this.
    /// Context `log` counts a refusal.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn grant_limit(
        &self,
        log: u32,
        file: u32,
        grant: u32,
        open: u32,
        req: &OpenReq,
        args: &KindArgs,
        before: u32,
    ) -> u32 {
        let file_slot = self.file(file);
        let (mine, own_breaking, own_write, recall) = if grant != 0 {
            let grant_slot = self.grant(grant);
            (
                grant_slot.open_count.load(Relaxed),
                (grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0) as u32,
                (grant_slot.state.load(Relaxed) & CACHE_WRITE != 0) as u32,
                grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0,
            )
        } else {
            (0, 0, 0, args.flags & OPEN_RECALL != 0)
        };
        let mut limit = args.want;
        // K gets write caching only if no other key has a grant, and every
        // other open is K's or has only READ_ATTRIBUTES, WRITE_ATTRIBUTES
        // and SYNCHRONIZE (MS-FSA 2.1.5.18.1, as Windows applies it). A
        // directory never gets write caching (MS-SMB2 3.3.5.9.11).
        if limit & CACHE_WRITE != 0
            && file_slot.grant_count.load(Relaxed) != (grant != 0) as u32
            && self.other_grant_held(log, file, grant)
            || args.flags & OPEN_DIR != 0
            || (limit & CACHE_WRITE != 0
                && before != mine
                && self.blocks_write(log, file, grant, open, recall))
        {
            limit &= !CACHE_WRITE;
        }
        // K gets no shared grant next to byte-range locks that start below
        // the allocation size (MS-FSA 2.1.5.18). For a recall grant, or
        // without OPEN_ALLOC, any lock counts.
        if limit & CACHE_WRITE == 0
            && file_slot.lock_count.load(Relaxed) != 0
            && (recall
                || args.flags & OPEN_ALLOC == 0
                || self.lock_below(log, file, args.alloc_size))
        {
            limit = 0;
        }
        // K gets no more than the holds of other keys allow (S4.11; MS-FSA
        // 2.1.4.12.1, RFC 8881 18.30.4).
        if file_slot.hold_count.load(Relaxed) != 0 && limit != 0 {
            let grant_flags = if grant != 0 {
                self.grant(grant).flags.load(Relaxed)
            } else {
                (if recall { GRANT_FLAG_RECALL } else { 0 })
                    | if args.flags & OPEN_OPLOCK != 0 { GRANT_FLAG_OPLOCK } else { 0 }
            };
            limit =
                self.hold_limit(log, file, &req.client, &args.lease, recall, grant_flags, limit);
        }
        // K gets nothing while another key holds write caching, or is in a
        // break that began with it, or is a recall grant in a break (MS-FSA
        // 2.1.5.18.1, 2.1.5.18.2). Another lease's break from read and
        // handle caching keeps nothing back (2.1.4.13).
        if file_slot.write_grant_count.load(Relaxed) != own_write {
            limit = 0;
        } else if file_slot.breaking_count.load(Relaxed) != own_breaking && limit != 0 {
            limit = self.breaking_limit(log, file, grant, limit);
        }
        // An oplock without write caching is Level II (open_once), which
        // MS-FSA 2.1.5.18.2 grants beside no other key's handle caching. Nor
        // does it grant read and handle caching beside Level II.
        if limit != 0
            && file_slot.grant_count.load(Relaxed) != (grant != 0) as u32
            && (args.flags & OPEN_OPLOCK != 0 || limit & CACHE_HANDLE != 0)
        {
            limit = self.level_two_limit(log, file, grant, args.flags & OPEN_OPLOCK != 0, limit);
        }
        // A recall grant gets read caching only if no other key writes,
        // deletes or denies reads (RFC 8881 10.4).
        if recall && limit != 0 && self.recall_kept_back(log, file, &req.client, &args.lease) {
            limit = 0;
        }
        limit
    }

    /// S4.4: what file `file`'s grants in a break, of other keys than
    /// `grant`, leave of `limit`. A recall grant in a break leaves nothing,
    /// and so does a break that began with write caching (MS-FSA 2.1.5.18.1,
    /// 2.1.5.18.2). Context `log` counts a refusal.
    #[cold]
    #[inline(never)]
    fn breaking_limit(&self, log: u32, file: u32, grant: u32, limit: u32) -> u32 {
        let mut other = self.file(file).grants.load(Relaxed);
        let mut steps = 0;
        while self.step_ok(log, site::BREAKING_LIMIT, TABLE_GRANT, other, steps) {
            steps += 1;
            let grant_slot = self.grant(other);
            let grant_flags = grant_slot.flags.load(Relaxed);
            if other != grant
                && grant_flags & GRANT_FLAG_BREAKING != 0
                && (grant_flags & GRANT_FLAG_RECALL != 0
                    || wait_state(grant_slot) & CACHE_WRITE != 0)
            {
                return 0;
            }
            other = grant_slot.next.load(Relaxed);
        }
        limit
    }

    /// MS-FSA 2.1.5.18.2: what file `file`'s grants of other keys than
    /// `grant` leave of `limit`. An oplock gets nothing beside handle
    /// caching, and a lease loses handle caching beside a Level II oplock.
    /// Context `log` counts a refusal.
    #[cold]
    #[inline(never)]
    fn level_two_limit(&self, log: u32, file: u32, grant: u32, oplock: bool, limit: u32) -> u32 {
        let mut other = self.file(file).grants.load(Relaxed);
        let mut steps = 0;
        while self.step_ok(log, site::LEVEL_TWO_LIMIT, TABLE_GRANT, other, steps) {
            steps += 1;
            let grant_slot = self.grant(other);
            let state = grant_slot.state.load(Relaxed);
            if other != grant {
                if oplock && state & CACHE_HANDLE != 0 {
                    return 0;
                }
                if !oplock
                    && grant_slot.flags.load(Relaxed) & GRANT_FLAG_OPLOCK != 0
                    && state == CACHE_READ
                {
                    return limit & !CACHE_HANDLE;
                }
            }
            other = grant_slot.next.load(Relaxed);
        }
        limit
    }

    /// Applies the limits of S4.4 that few opens need. A directory gets no
    /// oplock (MS-FSA 2.1.5.18). WANT_WRITE_DELEG gets read and write
    /// caching or nothing (RFC 8881 18.16.3).
    #[cold]
    #[inline(never)]
    fn limit_rare(args: &KindArgs, limit: u32) -> u32 {
        if args.flags & (OPEN_OPLOCK | OPEN_DIR) == OPEN_OPLOCK | OPEN_DIR
            || args.flags & OPEN_WANT_EXACT != 0 && limit != args.want
        {
            0
        } else {
            limit
        }
    }

    /// The file that stream `id` is a stream of, or 0. A file and its streams
    /// are in one group of buckets, so they share a stripe (file_place).
    /// Context `log` counts a refusal.
    pub fn base_file(&self, log: u32, id: &FileId) -> u32 {
        let base = FileId { stream: 0, ..*id };
        // The file has a bucket of its own in the stream's group.
        self.find_file(log, self.file_place(&base).0, &base)
    }

    /// S5.3: is the file of stream `id` delete pending? Then its name is
    /// marked deleted, and no stream takes a new open through it (MS-FSA
    /// 2.1.1.4, Link.IsDeleted).
    #[cold]
    #[inline(never)]
    fn base_pending(&self, txn: &mut Txn<'_, P>, scratch: &mut Scratch, id: &FileId) -> bool {
        let mut base_file = self.base_file(txn.log(), id);
        if base_file != 0 && self.file(base_file).deadline.load(Relaxed) != 0 {
            // Expired orphans and timed-out breaks go first (S6.3).
            self.prune(txn, scratch, base_file);
            base_file = self.base_file(txn.log(), id);
        }
        base_file != 0 && self.file(base_file).flags.load(Relaxed) & FILE_DELETE_PENDING != 0
    }

    /// S4.4: does a grant other than `grant` hold anything? A grant at 0, such
    /// as the lease of an attribute open that got nothing, does not keep write
    /// caching away (S3.3). Context `log` counts a refusal.
    fn other_grant_held(&self, log: u32, file: u32, grant: u32) -> bool {
        let mut other = self.file(file).grants.load(Relaxed);
        let mut steps = 0;
        while self.step_ok(log, site::OTHER_GRANT_HELD, TABLE_GRANT, other, steps) {
            steps += 1;
            let grant_slot = self.grant(other);
            if other != grant && grant_slot.state.load(Relaxed) != 0 {
                return true;
            }
            other = grant_slot.next.load(Relaxed);
        }
        false
    }

    /// MS-FSA 2.1.5.1.2.1: deleting stream 0 deletes the whole file. So a
    /// request with delete access on stream 0 conflicts with an open of
    /// another stream that does not share delete and has read, write or
    /// delete access. A request on another stream that does not share
    /// delete and has read, write or delete access conflicts with an open
    /// of stream 0 that has delete access. A file's streams are in its group
    /// of buckets (file_place), so the caller's stripe lock covers them.
    /// `file` is the slot of the request's own file, or 0. Err is the step's
    /// result, which the caller gives once it ends the transaction
    /// (`end_refused`).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn stream_delete_conflict(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        caller: &Caller,
        bucket: u32,
        file: u32,
        res: &mut OpenRes,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
    ) -> Result<(), Step> {
        let base = req.file.stream == 0;
        if base && access.access_bits & TNL_DELETE == 0
            || !base && (args.share & TNL_DELETE != 0 || access.access_bits & RWD_BITS == 0)
        {
            return Ok(());
        }
        self.stream_delete_walk(txn, scratch, caller, bucket, file, res, req, args, access)
    }

    /// The walk of `stream_delete_conflict`, for the requests that need it.
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn stream_delete_walk(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        caller: &Caller,
        bucket: u32,
        own_file: u32,
        res: &mut OpenRes,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
    ) -> Result<(), Step> {
        let data = RWD_BITS;
        let id = &req.file;
        let base = id.stream == 0;
        // The file and its streams are in the group of `bucket` (file_place).
        for group_bucket in self.group(bucket) {
            let mut file = self.fbucket(group_bucket).load(Relaxed);
            let mut file_steps = 0;
            while txn.step_ok(site::STREAM_DELETE, TABLE_FILE, file, file_steps) {
                file_steps += 1;
                let (next, file_id) =
                    (self.file(file).next.load(Relaxed), self.file(file).id.get());
                if file_id.same_file(id) && (file_id.stream == 0) != base {
                    // base_pending pruned a stream's file in this transaction.
                    // A second prune could end an orphan that fell due since,
                    // whose close could hand over the file's delete after
                    // base_pending found none (S5.3).
                    if base {
                        self.prune(txn, scratch, file);
                    }
                    let mut open = self.file(file).opens.load(Relaxed);
                    let mut steps = 0;
                    while txn.step_ok(site::STREAM_DELETE, TABLE_OPEN, open, steps) {
                        steps += 1;
                        let open_slot = self.open_s(open);
                        let open_access = open_slot.access.load(Relaxed) as u32;
                        let open_share = open_slot.share.load(Relaxed) as u32;
                        let hit = if base {
                            open_share & TNL_DELETE == 0 && open_access & data != 0
                        } else {
                            open_access & TNL_DELETE != 0
                        };
                        if hit {
                            return Err(match self.dead_owner(caller, file) {
                                Some((proc, proc_gen)) => Step::Reap(proc, proc_gen),
                                None => self.stream_refused(
                                    txn, caller, scratch, own_file, res, req, args, access,
                                ),
                            });
                        }
                        open = open_slot.next.load(Relaxed);
                    }
                }
                file = next;
            }
        }
        Ok(())
    }

    /// S4.4: does a byte-range lock of the file start below `size`? Context
    /// `log` counts a refusal.
    #[cold]
    #[inline(never)]
    fn lock_below(&self, log: u32, file: u32, size: u64) -> bool {
        let mut lock = self.file(file).locks.load(Relaxed);
        let mut lock_steps = 0;
        while self.step_ok(log, site::LOCK_BELOW, TABLE_LOCK, lock, lock_steps) {
            let lock_slot = self.lock_s(lock);
            if lock_slot.offset.load(Relaxed) < size {
                return true;
            }
            lock = lock_slot.next.load(Relaxed);
            lock_steps += 1;
        }
        false
    }

    /// S4.4: does an open other than `open` and K's keep write caching away?
    /// An open with only READ_ATTRIBUTES, WRITE_ATTRIBUTES and SYNCHRONIZE
    /// does not. An open with READ_CONTROL does, though it breaks no lease
    /// (S3.3). For a recall grant, every open does (RFC 8881 18.16.4).
    /// Context `log` counts a refusal.
    #[cold]
    #[inline(never)]
    fn blocks_write(&self, log: u32, file: u32, grant: u32, open: u32, recall: bool) -> bool {
        let mut other = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while self.step_ok(log, site::BLOCKS_WRITE, TABLE_OPEN, other, open_steps) {
            let open_slot = self.open_s(other);
            if other != open
                && (grant == 0 || open_slot.grant.load(Relaxed) != grant)
                && (recall || open_slot.header.aux.load(Relaxed) & !ATTR_RIGHTS != 0)
            {
                return true;
            }
            other = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        false
    }

    /// S4.4 (RFC 8881 10.4): does an open of a key other than (client,
    /// lease) write, delete or deny reads, so that a recall grant of that key
    /// gets no read caching? The file's counts answer first, and only a file
    /// that may have such an open is walked. Context `log` counts a refusal.
    #[inline]
    pub fn recall_kept_back(&self, log: u32, file: u32, client: &Key, lease: &Key) -> bool {
        let file_slot = self.file(file);
        (file_slot.with_access[WRITE_INDEX].load(Relaxed) != 0
            || file_slot.with_access[DELETE_INDEX].load(Relaxed) != 0
            || file_slot.not_sharing[READ_INDEX].load(Relaxed) != 0)
            && self.recall_blocked(log, file, client, lease)
    }

    /// The walk of `recall_kept_back`. An open with no read, write or delete
    /// access denies nothing (S3.2).
    #[cold]
    #[inline(never)]
    fn recall_blocked(&self, log: u32, file: u32, client: &Key, lease: &Key) -> bool {
        let mut open = self.file(file).opens.load(Relaxed);
        let mut open_steps = 0;
        while self.step_ok(log, site::RECALL_BLOCKED, TABLE_OPEN, open, open_steps) {
            let open_slot = self.open_s(open);
            let other = lease.is_zero()
                || open_slot.lease.get() != *lease
                || open_slot.client.get() != *client;
            if other
                && open_slot.access.load(Relaxed) != 0
                && (open_slot.access.load(Relaxed) as u32 & (TNL_WRITE | TNL_DELETE) != 0
                    || open_slot.share.load(Relaxed) as u32 & TNL_READ == 0)
            {
                return true;
            }
            open = open_slot.next.load(Relaxed);
            open_steps += 1;
        }
        false
    }

    /// Registers the caller as a waiter and returns TNL_BREAK_PENDING (S9.3).
    /// The wait holds as the request breaks (S4.11; MS-FSA 2.1.4.12.1).
    #[allow(clippy::too_many_arguments)]
    fn pending(
        &self,
        mut txn: Txn<'_, P>,
        caller: &Caller,
        file: u32,
        res: &mut OpenRes,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
    ) -> Step {
        let token = self.add_waiter(&mut txn, caller, file);
        self.hold_wait(&mut txn, caller, file, &Self::request_hold(req, args, access));
        let wait = self.wait_ms(file);
        if !txn.done() || token == 0 {
            return Step::Done(-libc::ENOSPC);
        }
        res.token = token;
        res.wait_ms = wait;
        Step::Done(TNL_BREAK_PENDING)
    }

    /// The hold of a request that waits for the breaks of an open (S4.11).
    fn request_hold(req: &OpenReq, args: &KindArgs, access: Acc) -> Hold {
        Hold {
            request_kind: REQUEST_OPEN,
            request_bits: access.access_bits,
            share: args.share,
            flags: args.flags,
            classes: access.classes,
            client: req.client,
            lease: args.lease,
            recall: args.flags & OPEN_RECALL != 0,
        }
    }

    /// S4.9: the milliseconds until file `file`'s next deadline, which is a
    /// break timeout or an orphan's expiry. It is at least 1, or 0 when the
    /// file has none. The caller holds the file's stripe lock.
    pub fn wait_ms(&self, file: u32) -> u32 {
        match self.file(file).deadline.load(Relaxed) {
            0 => 0,
            deadline => {
                deadline.saturating_sub(self.platform.now_ms()).clamp(1, u32::MAX as u64) as u32
            }
        }
    }

    /// tnl_token_wait (S4.9) gives `wait_ms` for the wait that `token`
    /// names, which must be one of the caller's context.
    pub fn token_wait(&self, caller: &Caller, token: u64, wait_ms: &mut u32) -> i32 {
        *wait_ms = 0;
        let waiter = (token >> 32) as u32;
        if !self.valid_idx(TABLE_WAITER, waiter) {
            return TNL_NOT_FOUND;
        }
        let file = self.waiter(waiter).file.load(Relaxed);
        if !self.link_ok(caller.log, site::TOKEN_WAIT, TABLE_FILE, file) {
            return TNL_NOT_FOUND;
        }
        let txn = self.begin(self.file_stripe(file), caller);
        // The slot may have moved on since the reads above.
        let waiter_slot = self.waiter(waiter);
        let status = if waiter_slot.header.load_state(Relaxed) == SLOT_USED
            && waiter_slot.kind.load(Relaxed) == NODE_WAITER
            && waiter_slot.file.load(Relaxed) == file
            && waiter_slot.ctx.load(Relaxed) == caller.ctx
            && waiter_slot.ctx_gen.load(Relaxed) == caller.ctx_gen
            && waiter_slot.event.get().token == token
        {
            *wait_ms = self.wait_ms(file);
            TNL_OK
        } else {
            TNL_NOT_FOUND
        };
        txn.done();
        status
    }

    /// tnl_open_upgrade (S3.6; RFC 8881 9.7, 9.9).
    #[allow(clippy::too_many_arguments)]
    pub fn open_upgrade(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        flags: u32,
        share_access: u32,
        share_deny: u32,
        res: &mut OpenRes,
    ) -> i32 {
        *res = OpenRes::default();
        if flags & !OPEN_TRUNCATE != 0 {
            return TNL_INVALID;
        }
        for _ in 0..RETRIES {
            let step =
                self.upgrade_once(caller, scratch, handle, flags, share_access, share_deny, res);
            self.flush(caller, scratch);
            if let Some(status) = self.after_step(caller, scratch, step, &mut res.token) {
                return status;
            }
        }
        -libc::EAGAIN
    }

    /// Runs steps 2 to 6 of S3.4 for the new OPEN's bits, then makes the
    /// union. RFC 8881 9.7: the check counts the open-owner's own opens. RFC
    /// 8881 9.9: the one open then has the access and deny bits of both
    /// OPENs.
    #[allow(clippy::too_many_arguments)]
    fn upgrade_once(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        flags: u32,
        share_access: u32,
        share_deny: u32,
        res: &mut OpenRes,
    ) -> Step {
        let Some((mut txn, open, file)) = self.lock_open(caller, handle) else {
            return Step::Done(TNL_NOT_FOUND);
        };
        let open_slot = self.open_s(open);
        let req = OpenReq {
            file: self.file(file).id.get(),
            client: open_slot.client.get(),
            ..OpenReq::default()
        };
        let mut args = KindArgs::default();
        let status = if open_slot.open_state.load(Relaxed) & KIND_BITS != OPEN_STATE_NFS4 {
            TNL_INVALID
        } else {
            crate::req::nfs4_upgrade(&req.client, flags, share_access, share_deny, &mut args)
        };
        if status != TNL_OK {
            txn.done();
            return Step::Done(status);
        }
        let (kept_bits, classes) = classify(args.access);
        let access_bits = if args.flags & OPEN_BREAK_READ != 0 {
            truncated_bits(kept_bits, args.flags)
        } else {
            kept_bits
        };
        let access = Acc { access_bits, kept_bits, classes, mask: args.access };
        let bucket = self.file_place(&req.file).0;
        self.prune(&mut txn, scratch, file);
        if self.file(file).hold_count.load(Relaxed) != 0 {
            self.hold_retry(&mut txn, caller, file);
        }
        // Step 2 refuses a delete-pending file. MS-FSA 2.1.1.4 allows no
        // new open of a stream through a name marked deleted (S5.3).
        if self.file(file).flags.load(Relaxed) & FILE_DELETE_PENDING != 0
            || req.file.stream != 0 && self.base_pending(&mut txn, scratch, &req.file)
        {
            txn.done();
            return Step::Done(TNL_DELETE_PENDING);
        }
        if let Err(step) = self.stream_delete_conflict(
            &mut txn, scratch, caller, bucket, file, res, &req, &args, access,
        ) {
            return Self::end_refused(txn, res, step);
        }
        // Step 3 deals with the orphans in the way.
        if self.file(file).orphan_count.load(Relaxed) > 0 {
            match self.open_purge(&mut txn, caller, scratch, file, &req, &args, access) {
                TNL_OK => {}
                TNL_BREAK_PENDING => {
                    return self.pending(txn, caller, file, res, &req, &args, access)
                }
                status => {
                    txn.done();
                    return Step::Done(status);
                }
            }
        }
        // Step 4 checks the share modes. RFC 8881 9.7: the open-owner's own
        // open counts. Its bits are in the file's counts, and its grant has
        // the requester's key, so it covers nothing.
        if Self::may_conflict(self.file(file), access.access_bits, args.share) {
            match self.open_share(&mut txn, caller, scratch, file, &req, &args, access) {
                Step::Done(TNL_OK) => {}
                Step::Done(TNL_BREAK_PENDING) => {
                    return self.pending(txn, caller, file, res, &req, &args, access)
                }
                step => {
                    txn.done();
                    return step;
                }
            }
        }
        // Steps 5 and 6 break the grants of other keys.
        if self.file(file).grant_count.load(Relaxed) > 0 {
            match self.open_breaks(&mut txn, caller, scratch, file, &req, &args, access) {
                Brk::Go => {}
                Brk::Unavailable => {
                    txn.done();
                    return Step::Done(TNL_UNAVAILABLE);
                }
                Brk::Wait => return self.pending(txn, caller, file, res, &req, &args, access),
                Brk::Reap(proc, proc_gen) => {
                    txn.done();
                    return Step::Reap(proc, proc_gen);
                }
            }
        }
        let open_slot = self.open_s(open);
        let (old_access, old_share) =
            (open_slot.access.load(Relaxed) as u32, open_slot.share.load(Relaxed) as u32);
        self.set_bits(
            &mut txn,
            file,
            open,
            old_access | access.kept_bits,
            old_share & args.share,
            open_slot.header.aux.load(Relaxed) | access.mask,
        );
        // The delegation changes as at step 7 for a second open of the
        // client (S4.4; RFC 8881 18.16.3). An OPEN never lowers it.
        if let Some((grant, grant_slot)) = self.open_grant(txn.log(), open_slot) {
            let mut limit = self.grant_limit(
                txn.log(),
                file,
                grant,
                open,
                &req,
                &args,
                self.file(file).open_count.load(Relaxed),
            );
            if args.flags & OPEN_WANT_EXACT != 0 {
                limit = Self::limit_rare(&args, limit);
            }
            let state = grant_slot.state.load(Relaxed);
            if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING == 0
                && limit != state
                && limit & state == state
            {
                self.grant_set_state(&mut txn, file, grant, limit);
                grant_slot.epoch.store(grant_slot.epoch.load(Relaxed).wrapping_add(1), Relaxed);
            }
            res.granted = grant_slot.state.load(Relaxed);
            res.epoch = grant_slot.epoch.load(Relaxed);
            if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                res.flags = OPEN_RES_BREAKING;
            }
        }
        res.handle = handle;
        if !txn.done() {
            *res = OpenRes::default();
            return Step::Done(-libc::ENOSPC);
        }
        Step::Done(TNL_OK)
    }

    /// tnl_open of an I/O open (S3.7; RFC 8881 9.1.2).
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn io_open(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
        kept: &Kept<'_>,
        names: &Names<'_>,
        res: &mut OpenRes,
    ) -> i32 {
        if !kept.is_empty() {
            return TNL_INVALID;
        }
        for _ in 0..RETRIES {
            let step = self.io_open_once(caller, scratch, req, args, access, names, res);
            self.flush(caller, scratch);
            if let Some(status) = self.after_step(caller, scratch, step, &mut res.token) {
                return status;
            }
        }
        -libc::EAGAIN
    }

    /// Runs S3.4 for an I/O open. Delete pending does not refuse it, since
    /// only a deleting file does (S3.7). The Windows locks over its bytes are
    /// checked before any break (RFC 8881 9.1.2). It gets no grant.
    #[allow(clippy::too_many_arguments)]
    fn io_open_once(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        req: &OpenReq,
        args: &KindArgs,
        access: Acc,
        names: &Names<'_>,
        res: &mut OpenRes,
    ) -> Step {
        let (bucket, stripe) = self.file_place(&req.file);
        let mut txn = self.begin(stripe, caller);
        // S11.1, as for any open.
        if self.stripe(stripe).moved.load(Relaxed) > req.moves.wrapping_sub(1)
            && self.moved_since(req.moves, names.path)
        {
            txn.done();
            return Step::Done(TNL_MOVED);
        }
        let mut file = self.find_file(txn.log(), bucket, &req.file);
        if file != 0 {
            self.prune(&mut txn, scratch, file);
            // S3.7: a deleting file's name is going (S3.5).
            if self.file(file).flags.load(Relaxed) & FILE_DELETING != 0 {
                txn.done();
                return Step::Done(TNL_DELETE_PENDING);
            }
            if self.file(file).hold_count.load(Relaxed) != 0 {
                self.hold_retry(&mut txn, caller, file);
            }
            // Step 3 deals with the orphans in the way.
            if self.file(file).orphan_count.load(Relaxed) > 0 {
                match self.open_purge(&mut txn, caller, scratch, file, req, args, access) {
                    TNL_OK => {}
                    TNL_BREAK_PENDING => {
                        return self.pending(txn, caller, file, res, req, args, access)
                    }
                    status => {
                        txn.done();
                        return Step::Done(status);
                    }
                }
            }
            // Step 4 checks the share modes.
            if Self::may_conflict(self.file(file), access.access_bits, args.share) {
                match self.open_share(&mut txn, caller, scratch, file, req, args, access) {
                    Step::Done(TNL_OK) => {}
                    Step::Done(TNL_BREAK_PENDING) => {
                        return self.pending(txn, caller, file, res, req, args, access)
                    }
                    step => {
                        txn.done();
                        return step;
                    }
                }
            }
            // RFC 8881 9.1.2: a mandatory lock over the bytes refuses the
            // I/O. Only Windows locks are mandatory to it (S7.8).
            if args.io_len != 0 && self.file(file).locks.load(Relaxed) != 0 {
                let lock = self.io_lock_hit(
                    &mut txn,
                    file,
                    args.io_off,
                    args.io_len,
                    access.access_bits & TNL_WRITE != 0,
                );
                if lock != 0 {
                    // The lock's owner is read under the stripe lock, before
                    // another process can free the slot.
                    let dead = self.dead_lock_owner(lock);
                    txn.done();
                    return match dead {
                        Some((proc, proc_gen)) => Step::Reap(proc, proc_gen),
                        None => Step::Done(TNL_LOCK_CONFLICT),
                    };
                }
            }
            // Steps 5 and 6 break the grants of other keys.
            if self.file(file).grant_count.load(Relaxed) > 0 {
                match self.open_breaks(&mut txn, caller, scratch, file, req, args, access) {
                    Brk::Go => {}
                    Brk::Unavailable => {
                        txn.done();
                        return Step::Done(TNL_UNAVAILABLE);
                    }
                    Brk::Wait => return self.pending(txn, caller, file, res, req, args, access),
                    Brk::Reap(proc, proc_gen) => {
                        txn.done();
                        return Step::Reap(proc, proc_gen);
                    }
                }
            }
        }
        // Step 7 records the open, without a grant.
        if file == 0 {
            if req.file.stream != 0
                && self.streams_of(&mut txn, scratch, bucket, &req.file) >= self.layout.file_streams
            {
                txn.done();
                return Step::Done(TNL_RESOURCES);
            }
            file = self.create_file(&mut txn, bucket, &req.file);
            if file == 0 {
                txn.done();
                return Step::Done(-libc::ENOSPC);
            }
        }
        let open = txn.alloc(TABLE_OPEN);
        if open == 0 {
            txn.done();
            return Step::Done(-libc::ENOSPC);
        }
        let gen = self.open_s(open).header.load_gen(Relaxed);
        self.fill_open(
            open,
            file,
            caller,
            req,
            access,
            args.share,
            0,
            OPEN_STATE_LOCAL | OPEN_STATE_IO,
            &Key::default(),
        );
        let open_slot = self.open_s(open);
        open_slot.io_offset.store(args.io_off, Relaxed);
        open_slot.io_len.store(args.io_len, Relaxed);
        self.link_open(&mut txn, file, open);
        let file_slot = self.file(file);
        file_slot.io_open_count.store(file_slot.io_open_count.load(Relaxed) + 1, Relaxed);
        // S4.11: a write holds until it is done.
        if access.access_bits & TNL_WRITE != 0 {
            self.hold_open(&mut txn, file, open);
        }
        if !names.is_empty() && !self.names_set(&mut txn, open, names.path, names.tag) {
            txn.done();
            return Step::Done(-libc::ENOSPC);
        }
        if !txn.done() {
            return Step::Done(-libc::ENOSPC);
        }
        res.handle = make_handle(open, file, gen);
        self.count(caller, COUNT_OPENS);
        Step::Done(TNL_OK)
    }

    /// tnl_open_downgrade (S3.6; RFC 8881 18.18.3). Fewer bits conflict
    /// with nothing new, so nothing is checked but the bits.
    pub fn open_downgrade(
        &self,
        caller: &Caller,
        handle: u64,
        share_access: u32,
        share_deny: u32,
    ) -> i32 {
        let Some((mut txn, open, file)) = self.lock_open(caller, handle) else {
            return TNL_NOT_FOUND;
        };
        let open_slot = self.open_s(open);
        let (old_access, old_share) =
            (open_slot.access.load(Relaxed) as u32, open_slot.share.load(Relaxed) as u32);
        let mut args = KindArgs::default();
        let mut status = if open_slot.open_state.load(Relaxed) & KIND_BITS != OPEN_STATE_NFS4 {
            TNL_INVALID
        } else {
            crate::req::nfs4_downgrade(&open_slot.client.get(), share_access, share_deny, &mut args)
        };
        let new_access = classify(args.access).0;
        if status == TNL_OK && (new_access & !old_access != 0 || old_share & !args.share != 0) {
            status = TNL_INVALID;
        }
        if status == TNL_OK && (new_access, args.share) != (old_access, old_share) {
            self.set_bits(&mut txn, file, open, new_access, args.share, args.access);
            self.wake_waiters(&mut txn, file);
        }
        if !txn.done() {
            return -libc::ENOSPC;
        }
        status
    }

    /// Gives open `open` of file `file` new share-mode bits and NT access mask,
    /// and moves the file's counts with them (S3.2).
    fn set_bits(
        &self,
        txn: &mut Txn<'_, P>,
        file: u32,
        open: u32,
        access: u32,
        share: u32,
        mask: u32,
    ) {
        let (file_slot, open_slot) = (self.file(file), self.open_s(open));
        txn.touch(file_slot);
        Self::count_open(
            file_slot,
            open_slot.access.load(Relaxed) as u32,
            open_slot.share.load(Relaxed) as u32,
            false,
        );
        Self::count_open(file_slot, access, share, true);
        txn.touch_open(open_slot);
        open_slot.access.store(access as u8, Relaxed);
        open_slot.share.store(share as u8, Relaxed);
        // The mask is in the slot's header, which touch_open leaves out.
        txn.touch_u32(&open_slot.header.aux);
        open_slot.header.aux.store(mask, Relaxed);
    }

    /// tnl_close (S3.5, S7.10, MS-FSA 2.1.5.5 phases 1 to 3). The path of
    /// a delete it hands back is in `scratch.path`.
    pub fn close(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        out: &mut CloseRes,
    ) -> i32 {
        self.close_with(caller, scratch, handle, 0, out)
    }

    /// tnl_close_flags with TNL_CLOSE_NOT_EMPTY, after the server found the
    /// directory that `handle` opened not empty. MS-FSA 2.1.5.5 phase 1 marks
    /// a directory deleted only "If (Open.Stream.StreamType is DataStream or
    /// Open.File.DirectoryList is empty)", so the open's delete on close
    /// sets nothing (S3.5). An open that is not of a directory itself, made
    /// with TNL_OPEN_DIR, gives TNL_INVALID.
    #[cold]
    #[inline(never)]
    pub fn close_not_empty(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        out: &mut CloseRes,
    ) -> i32 {
        self.close_with(caller, scratch, handle, CLOSE_NOT_EMPTY, out)
    }

    /// tnl_close_flags with TNL_CLOSE_ORPHAN or TNL_CLOSE_ORPHAN_ANY, and
    /// maybe TNL_CLOSE_NOT_EMPTY. The open's connection or session ended
    /// while its process lives on. A durable open becomes an orphan as S6.2
    /// says, with TNL_CLOSE_ORPHANED in `out`. Any other open closes as
    /// close() or close_not_empty() does. The caller checked the flags.
    #[cold]
    #[inline(never)]
    pub fn close_orphan(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        flags: u32,
        out: &mut CloseRes,
    ) -> i32 {
        self.close_with(caller, scratch, handle, flags, out)
    }

    #[inline(always)]
    fn close_with(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        flags: u32,
        out: &mut CloseRes,
    ) -> i32 {
        *out = CloseRes::default();
        let Some((mut txn, open, file)) = self.lock_open(caller, handle) else {
            return TNL_NOT_FOUND;
        };
        let not_empty = flags & CLOSE_NOT_EMPTY != 0;
        if not_empty
            && (self.open_s(open).flags.load(Relaxed) as u32 & OPEN_DIR == 0
                || self.file(file).flags.load(Relaxed) & FILE_STREAM != 0)
        {
            txn.done();
            return TNL_INVALID;
        }
        self.prune(&mut txn, scratch, file);
        if flags & (CLOSE_ORPHAN | CLOSE_ORPHAN_ANY) != 0 && self.close_orphans(&txn, open, flags) {
            self.make_orphan(&mut txn, file, open, self.platform.now_ms(), false);
            out.flags = CLOSE_ORPHANED;
            let status = self.end_txn(txn, caller, scratch, TNL_OK);
            if status != TNL_OK {
                *out = CloseRes::default();
            }
            return status;
        }
        let (delete_on_close, cookie) = {
            let open_slot = self.open_s(open);
            (
                open_slot.flags.load(Relaxed) as u32 & OPEN_DELETE_ON_CLOSE != 0 && !not_empty,
                open_slot.cookie.load(Relaxed),
            )
        };
        if delete_on_close {
            self.close_delete_on_close(&mut txn, scratch, file, open, cookie);
        } else {
            self.remove_open(&mut txn, scratch, file, open);
        }
        let file_slot = self.file(file);
        // POSIX-FSA 2.1.4.2: POSIX opens left behind hold back no removal of
        // a name. A stream's own delete still waits for them (delete_due).
        if file_slot.flags.load(Relaxed) & (FILE_DELETE_PENDING | FILE_STREAM) != 0
            && (file_slot.open_count.load(Relaxed) == 0 || !self.windows_open(txn.log(), file))
        {
            self.last_close(&mut txn, caller, scratch, file, out);
        }
        self.maybe_drop_file(&mut txn, file);
        let status = self.end_txn(txn, caller, scratch, TNL_OK);
        if status != TNL_OK {
            // The transaction rolled back, delete pending with it, so the
            // result has no flags (S1.4).
            *out = CloseRes::default();
        }
        status
    }

    /// S6.2: does open `open` become an orphan at a close with `flags`? A
    /// durable open does at a LOGOFF (TNL_CLOSE_ORPHAN_ANY; MS-SMB2 3.3.5.6),
    /// and at a lost connection (TNL_CLOSE_ORPHAN) as at its owner's end
    /// (3.3.7.1).
    #[cold]
    fn close_orphans(&self, txn: &Txn<'_, P>, open: u32, flags: u32) -> bool {
        if flags & CLOSE_ORPHAN_ANY != 0 {
            self.open_s(open).flags.load(Relaxed) as u32 & OPEN_DURABLE != 0
        } else {
            self.orphans(txn.log(), open)
        }
    }

    /// S3.5: hands over the delete that is due at a close that leaves a
    /// delete-pending file, or a stream, no Windows open (delete_due). A file
    /// waits for the Windows opens of its streams, and the last of those
    /// hands over the file's delete (MS-FSA 2.1.5.5 phase 3). A stream's own
    /// delete waits for every open of the stream (phase 2).
    #[cold]
    #[inline(never)]
    fn last_close(
        &self,
        txn: &mut Txn<'_, P>,
        caller: &Caller,
        scratch: &mut Scratch,
        file: u32,
        out: &mut CloseRes,
    ) {
        let (to_delete, flag) = self.delete_due(txn.log(), file);
        if to_delete == 0 {
            return;
        }
        out.flags = flag;
        out.delete_cookie = self.file(to_delete).delete_cookie.load(Relaxed);
        out.path_len = self.delete_path_read(txn.log(), to_delete, &mut scratch.path);
        scratch.delete_file = self.file(to_delete).id.get();
        self.delete_handover(txn, file, to_delete, caller.proc_, caller.proc_gen, true);
    }

    /// tnl_orphan_expired (S6.6; RFC 8881 8.4.3): the client of open
    /// `handle` let its lease expire, and its server keeps the client's
    /// state until another client needs it. The open becomes a courtesy
    /// orphan, which lasts `life_ms`.
    pub fn orphan_expired(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        handle: u64,
        life_ms: u32,
    ) -> i32 {
        let Some((mut txn, open, file)) = self.lock_open(caller, handle) else {
            return TNL_NOT_FOUND;
        };
        let open_slot = self.open_s(open);
        if open_slot.flags.load(Relaxed) as u32 & OPEN_DURABLE == 0
            || open_slot.open_state.load(Relaxed) & OPEN_STATE_NFS4 == 0
        {
            txn.done();
            return TNL_INVALID;
        }
        // A rollback leaves this word as it is, and it means nothing without
        // OPEN_STATE_COURTESY.
        open_slot.io_len.store(life_ms as u64, Relaxed);
        self.make_orphan(&mut txn, file, open, self.platform.now_ms(), true);
        // S9.3: this context gets the event of the orphan's end. It takes its
        // place only now, since make_orphan asks which context held the open.
        let open_slot = self.open_s(open);
        open_slot.ctx.store(caller.ctx, Relaxed);
        open_slot.ctx_gen.store(caller.ctx_gen, Relaxed);
        self.end_txn(txn, caller, scratch, TNL_OK)
    }

    /// Removes an open with delete on close, which makes its file delete
    /// pending with the open's cookie and path (S3.5). The path goes with
    /// the open, so it is read first. A delete handed over already stays
    /// its taker's, since POSIX-FSA 2.1.4.2 removed the name at that close.
    #[cold]
    #[inline(never)]
    pub fn close_delete_on_close(
        &self,
        txn: &mut Txn<'_, P>,
        scratch: &mut Scratch,
        file: u32,
        open: u32,
        cookie: u64,
    ) {
        if self.handed_over(txn.log(), file) {
            self.remove_open(txn, scratch, file, open);
            return;
        }
        let path = self.open_path(txn.log(), open);
        self.remove_open(txn, scratch, file, open);
        self.delete_set(txn, file, cookie, &path);
    }

    /// Finds and locks the orphan of (kind, client, cookie), for reconnect,
    /// orphan_get and purge_orphan. Ok gives the file stripe's transaction,
    /// the open, its generation and the file. Err is the call's result when
    /// the cookie names no orphan, or names a live open (S6.4).
    pub(crate) fn lock_orphan(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        kind_bits: u8,
        client: &Key,
        cookie: u64,
    ) -> Result<(Txn<'_, P>, u32, u32, u32), i32> {
        for _ in 0..RETRIES {
            let Some((open, gen)) = self.cookie_find(caller, client, cookie, kind_bits) else {
                return Err(TNL_NOT_FOUND);
            };
            let file = self.open_s(open).file.load(Relaxed);
            if !self.link_ok(caller.log, site::LOCK_ORPHAN, TABLE_FILE, file) {
                std::thread::yield_now();
                continue;
            }
            let stripe = self.file_stripe(file);
            let mut txn = self.begin(stripe, caller);
            let valid = |engine: &Engine<P>| {
                let open_slot = engine.open_s(open);
                open_slot.header.gen_state().load(Relaxed) == pack(gen, SLOT_USED)
                    && open_slot.file.load(Relaxed) == file
                    && open_slot.client.get() == *client
                    && open_slot.cookie.load(Relaxed) == cookie
                    && open_slot.flags.load(Relaxed) as u32 & OPEN_DURABLE != 0
                    && open_slot.open_state.load(Relaxed) & KIND_BITS == kind_bits
            };
            if !valid(self) {
                txn.done();
                self.flush(caller, scratch);
                continue;
            }
            self.prune(&mut txn, scratch, file);
            if !valid(self) {
                self.maybe_drop_file(&mut txn, file);
                txn.done();
                self.flush(caller, scratch);
                return Err(TNL_NOT_FOUND);
            }
            let open_slot = self.open_s(open);
            if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN == 0 {
                let (proc, proc_gen) =
                    (open_slot.owner.load(Relaxed), open_slot.owner_gen.load(Relaxed));
                txn.done();
                self.flush(caller, scratch);
                if !self.owner_alive(proc, proc_gen) {
                    if !self.reap(caller, proc, proc_gen) {
                        return Err(crate::engine::RUN_BY_POSTER);
                    }
                    continue;
                }
                return Err(TNL_EXISTS);
            }
            return Ok((txn, open, gen, file));
        }
        Err(-libc::EAGAIN)
    }

    /// S6.4: does an SMB2 reconnect of orphan `open` fail with TNL_NOT_FOUND?
    /// It does when the orphan is not persistent and its grant lacks handle
    /// caching. MS-SMB2 3.3.5.9.7 fails it when "Open.Lease.LeaseState does
    /// not contain SMB2_LEASE_HANDLE_CACHING", or with no lease and an oplock
    /// other than batch, and 3.3.5.9.12 does the same. Context `log` counts a
    /// refusal. `kind_bits` gives the reconnect's protocol.
    fn reconnect_refused(&self, log: u32, open: u32, kind_bits: u8) -> bool {
        let open_slot = self.open_s(open);
        kind_bits == 0
            && !persists(open_slot)
            && !self
                .open_grant(log, open_slot)
                .is_some_and(|(_, grant_slot)| grant_slot.state.load(Relaxed) & CACHE_HANDLE != 0)
    }

    /// tnl_reconnect (S6.4, MS-SMB2 3.3.5.9.7). With `new_owner_data`, the
    /// open keeps it in place of the orphan's owner data (S6.5), and `res`
    /// still gets the orphan's.
    #[allow(clippy::too_many_arguments)]
    pub fn reconnect(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        kind: u32,
        client: &Key,
        cookie: u64,
        new_owner_data: Option<&[u8]>,
        res: &mut ReconnectRes,
        blob: Option<&mut [u8]>,
        owner_data: Option<&mut [u8]>,
    ) -> i32 {
        let Some(bits) = kind_bits(kind) else {
            return TNL_INVALID;
        };
        if new_owner_data.is_some_and(|data| data.len() > OWNER_DATA_MAX) {
            return TNL_INVALID;
        }
        let (capacity, owner_capacity) = (res.blob_len as usize, res.owner_len as usize);
        let (mut txn, open, gen, file) =
            match self.lock_orphan(caller, scratch, bits, client, cookie) {
                Ok(locked) => locked,
                Err(status) => return status,
            };
        if self.reconnect_refused(txn.log(), open, bits) {
            txn.done();
            self.flush(caller, scratch);
            return TNL_NOT_FOUND;
        }
        let open_slot = self.open_s(open);
        let (blob_len, owner_len) = self.stored_lens(txn.log(), open_slot);
        if blob.is_some() && capacity < blob_len
            || owner_data.is_some() && owner_capacity < owner_len
        {
            res.blob_len = blob_len as u32;
            res.owner_len = owner_len as u32;
            txn.done();
            self.flush(caller, scratch);
            return TNL_TOO_BIG;
        }
        // New owner data for an orphan without a blob slot needs a slot. It
        // is taken before anything changes, so a full table leaves the orphan
        // as it was.
        let new_slot = if new_owner_data.is_some_and(|data| !data.is_empty())
            && self.open_blob(txn.log(), open_slot).is_none()
        {
            let slot = txn.alloc(TABLE_BLOB);
            if slot == 0 {
                txn.done();
                self.flush(caller, scratch);
                return -libc::ENOSPC;
            }
            slot
        } else {
            0
        };
        txn.touch_open(open_slot);
        open_slot.open_state.store(
            open_slot.open_state.load(Relaxed) & !(OPEN_STATE_ORPHAN | OPEN_STATE_COURTESY),
            Relaxed,
        );
        // The reclaim counts as making the open, so the end of grace keeps it
        // if it becomes an orphan again (S6.7).
        open_slot.attaches_before.store(self.hdr().attaches.load(Acquire), Relaxed);
        open_slot.store_owner(caller.proc_, caller.proc_gen, Release);
        open_slot.ctx.store(caller.ctx, Relaxed);
        open_slot.ctx_gen.store(caller.ctx_gen, Relaxed);
        // Its locks come back to the caller's process (S6.4).
        self.retag_locks(&mut txn, file, open, caller.proc_, caller.proc_gen);
        let file_slot = self.file(file);
        txn.touch(file_slot);
        file_slot.orphan_count.store(file_slot.orphan_count.load(Relaxed) - 1, Relaxed);
        res.granted = 0;
        res.epoch = 0;
        res.break_to = 0;
        res.flags = 0;
        let open_slot = self.open_s(open);
        if let Some((grant, grant_slot)) = self.open_grant(txn.log(), open_slot) {
            // MS-SMB2 3.3.4.7 sends one notification per break, and looks for
            // its connection among the lease's opens. So a home that still
            // holds a live open of the grant keeps the grant and its break.
            let (home, home_gen) =
                (grant_slot.home.load(Relaxed), grant_slot.home_gen.load(Relaxed));
            let moved =
                !self.home_holds_open(txn.log(), site::RECONNECT, file, grant, home, home_gen);
            if moved {
                self.set_home(&mut txn, grant, caller.ctx, caller.ctx_gen);
            } else {
                self.note_home_open(&mut txn, grant, true);
            }
            res.granted = grant_slot.state.load(Relaxed);
            res.epoch = grant_slot.epoch.load(Relaxed);
            if grant_slot.flags.load(Relaxed) & GRANT_FLAG_BREAKING != 0 {
                res.flags = RECONNECT_BREAKING;
                res.break_to = grant_slot.sent.load(Relaxed);
                // A new home gets the notification that its old home never
                // sent (MS-SMB2 3.3.5.9.12).
                if moved {
                    self.resend_break(&mut txn, file, grant);
                }
                self.restart_break(&mut txn, file, grant);
            }
        }
        res.file = file_slot.id.get();
        res.handle = make_handle(open, file, gen);
        res.blob_len = blob_len as u32;
        res.owner_len = owner_len as u32;
        self.copy_stored(txn.log(), open_slot, (blob_len, owner_len), blob, owner_data);
        if let Some(data) = new_owner_data {
            self.replace_owner_data(&mut txn, open, new_slot, blob_len, data);
        }
        crate::backend::durable_reconnected(client, cookie, new_owner_data);
        txn.count(COUNT_RECLAIMED);
        self.end_txn(txn, caller, scratch, TNL_OK)
    }

    /// Open `open` keeps `data` as its owner data from now on (S6.5), and its
    /// blob of `blob_len` bytes stays. `new_slot` is the slot that the
    /// transaction took for an open that had none, or 0. An open left with
    /// neither a blob nor owner data gives up its slot, as an open made with
    /// neither takes none. The caller logged the open (touch_open).
    fn replace_owner_data(
        &self,
        txn: &mut Txn<'_, P>,
        open: u32,
        new_slot: u32,
        blob_len: usize,
        data: &[u8],
    ) {
        let open_slot = self.open_s(open);
        if new_slot != 0 {
            // The transaction made the slot, so its bytes need no undo images.
            let blob_slot = self.blob(new_slot);
            blob_slot.len.store(0, Relaxed);
            blob_slot.owner_len.store(data.len() as u32, Relaxed);
            blob_slot.owner_data.write_at(0, data);
            open_slot.blob.store(new_slot, Relaxed);
            return;
        }
        let Some(blob_slot) = self.open_blob(txn.log(), open_slot) else {
            return;
        };
        if data.is_empty() && blob_len == 0 {
            txn.free(TABLE_BLOB, open_slot.blob.load(Relaxed));
            open_slot.blob.store(0, Relaxed);
            return;
        }
        txn.touch_u32(&blob_slot.owner_len);
        blob_slot.owner_len.store(data.len() as u32, Relaxed);
        if !data.is_empty() {
            txn.touch_bytes(&blob_slot.owner_data);
            blob_slot.owner_data.write_at(0, data);
        }
    }

    /// The lengths of the blob and the owner data of open `open_slot`, 0 for
    /// none. A region word could say more than the slot holds, so each
    /// length is cut at its maximum. Context `log` counts a refusal.
    fn stored_lens(&self, log: u32, open_slot: &OpenSlot) -> (usize, usize) {
        self.open_blob(log, open_slot).map_or((0, 0), |blob_slot| {
            (
                (blob_slot.len.load(Relaxed) as usize).min(BLOB_MAX),
                (blob_slot.owner_len.load(Relaxed) as usize).min(OWNER_DATA_MAX),
            )
        })
    }

    /// Copies the blob and the owner data of open `open_slot`, of the lengths
    /// that `stored_lens` gave, into the buffers given, which hold them.
    fn copy_stored(
        &self,
        log: u32,
        open_slot: &OpenSlot,
        (blob_len, owner_len): (usize, usize),
        blob: Option<&mut [u8]>,
        owner_data: Option<&mut [u8]>,
    ) {
        if blob_len == 0 && owner_len == 0 {
            return;
        }
        let Some(blob_slot) = self.open_blob(log, open_slot) else {
            return;
        };
        if let Some(out) = blob {
            out[..blob_len].copy_from_slice(&blob_slot.data.bytes()[..blob_len]);
        }
        if let Some(out) = owner_data {
            out[..owner_len].copy_from_slice(&blob_slot.owner_data.bytes()[..owner_len]);
        }
    }

    /// tnl_orphan_get (S6.4) gives the blob and the owner data of the orphan
    /// that `reconnect` would take, and the orphan stays. A server checks the
    /// user who made the open from them first, since another user's
    /// reconnect fails and leaves the open (MS-SMB2 3.3.5.9.7).
    #[allow(clippy::too_many_arguments)]
    pub fn orphan_get(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        kind: u32,
        client: &Key,
        cookie: u64,
        blob: Option<&mut [u8]>,
        len: &mut u32,
        owner_data: Option<&mut [u8]>,
        owner_len: &mut u32,
    ) -> i32 {
        let Some(bits) = kind_bits(kind) else {
            return TNL_INVALID;
        };
        let (txn, open, _, _) = match self.lock_orphan(caller, scratch, bits, client, cookie) {
            Ok(locked) => locked,
            Err(status) => return status,
        };
        if self.reconnect_refused(txn.log(), open, bits) {
            txn.done();
            self.flush(caller, scratch);
            return TNL_NOT_FOUND;
        }
        let open_slot = self.open_s(open);
        let (blob_len, owner_data_len) = self.stored_lens(txn.log(), open_slot);
        let status = if blob.as_ref().is_some_and(|out| out.len() < blob_len)
            || owner_data.as_ref().is_some_and(|out| out.len() < owner_data_len)
        {
            TNL_TOO_BIG
        } else {
            self.copy_stored(txn.log(), open_slot, (blob_len, owner_data_len), blob, owner_data);
            TNL_OK
        };
        *len = blob_len as u32;
        *owner_len = owner_data_len as u32;
        txn.done();
        self.flush(caller, scratch);
        status
    }

    /// tnl_file_info_get (S2.2). A file itself (stream 0) with opens on its
    /// streams has an answer even without state of its own.
    pub fn file_info(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        file_id: &FileId,
        out: &mut FileInfo,
    ) -> i32 {
        *out = FileInfo::default();
        let (bucket, stripe) = self.file_place(file_id);
        for _ in 0..RETRIES {
            let mut txn = self.begin(stripe, caller);
            let mut file = self.find_file(txn.log(), bucket, file_id);
            if file != 0 {
                self.prune(&mut txn, scratch, file);
                if self.maybe_drop_file(&mut txn, file) {
                    file = 0;
                }
            }
            let mut dead = if file != 0 { self.dead_owner(caller, file) } else { None };
            let mut streams = 0;
            if dead.is_none() && file_id.stream == 0 {
                match self.stream_opens(&mut txn, scratch, caller, bucket, file_id) {
                    Ok(count) => streams = count,
                    Err(owner) => dead = Some(owner),
                }
            }
            if let Some((proc, proc_gen)) = dead {
                txn.done();
                self.flush(caller, scratch);
                if !self.reap(caller, proc, proc_gen) {
                    return crate::engine::RUN_BY_POSTER;
                }
                continue;
            }
            let status = if file == 0 && streams == 0 {
                TNL_NOT_FOUND
            } else {
                if file != 0 {
                    let file_slot = self.file(file);
                    *out = FileInfo {
                        opens: file_slot.open_count.load(Relaxed),
                        orphans: file_slot.orphan_count.load(Relaxed),
                        grants: file_slot.grant_count.load(Relaxed),
                        locks: file_slot.lock_count.load(Relaxed),
                        waiters: file_slot.waiter_count.load(Relaxed),
                        flags: file_slot.flags.load(Relaxed) & FILE_DELETE_PENDING,
                        ..FileInfo::default()
                    };
                }
                out.stream_opens = streams;
                TNL_OK
            };
            txn.done();
            self.flush(caller, scratch);
            return status;
        }
        -libc::EAGAIN
    }

    // ---- The durable cookie index. Its entries are hints, and each use
    // checks them against the open.

    /// The open that cookie entry `entry` names, if it is still the durable
    /// open the entry was made for. If not, the entry is stale. The error is
    /// then the entry's open link if that link is past the table, and 0
    /// otherwise. The caller records such a link as a refusal on its path
    /// that drops the entry.
    fn cookie_open(&self, entry: &CookieSlot) -> Result<u32, u32> {
        let open = entry.open.load(Relaxed);
        if !self.valid_idx(TABLE_OPEN, open) {
            return Err(open);
        }
        let open_slot = self.open_s(open);
        if open_slot.header.gen_state().load(Acquire)
            == pack(entry.open_gen.load(Relaxed), SLOT_USED)
            && open_slot.client.get() == entry.client.get()
            && open_slot.cookie.load(Relaxed) == entry.cookie.load(Relaxed)
            && open_slot.flags.load(Relaxed) as u32 & OPEN_DURABLE != 0
        {
            Ok(open)
        } else {
            Err(0)
        }
    }

    /// Walks a cookie chain and returns the live entry of (client, cookie).
    /// It drops every stale entry on the way, whoever's it is, so no later
    /// lookup names an entry whose remover died after the close committed.
    fn cookie_walk(
        &self,
        txn: &mut Txn<'_, P>,
        bucket: u32,
        client: &Key,
        cookie: u64,
        kind_bits: u8,
    ) -> Option<(u32, u32)> {
        let head = self.cbucket(bucket);
        let mut prev = 0u32;
        let mut entry = head.load(Relaxed);
        let mut found = None;
        let mut cookie_steps = 0;
        while self.valid_idx(TABLE_COOKIE, entry) && cookie_steps < self.counts[TABLE_COOKIE] {
            let entry_slot = self.cookie_s(entry);
            let next = entry_slot.next.load(Relaxed);
            let live = self.cookie_open(entry_slot);
            if let Ok(open) = live {
                // A cookie names a durable open only within its protocol
                // (S6.1).
                if entry_slot.cookie.load(Relaxed) == cookie
                    && entry_slot.client.get() == *client
                    && self.open_s(open).open_state.load(Relaxed) & KIND_BITS == kind_bits
                {
                    found = Some((open, entry_slot.open_gen.load(Relaxed)));
                }
                prev = entry;
            } else {
                if let Err(link @ 1..) = live {
                    txn.note(site::COOKIE_OPEN, TABLE_OPEN, link);
                }
                if prev == 0 {
                    txn.touch_u32(head);
                    head.store(next, Release);
                } else {
                    let prev_slot = self.cookie_s(prev);
                    txn.touch(prev_slot);
                    prev_slot.next.store(next, Relaxed);
                }
                txn.free(TABLE_COOKIE, entry);
            }
            entry = next;
            cookie_steps += 1;
        }
        txn.link_refused(site::COOKIE_WALK, TABLE_COOKIE, entry);
        found
    }

    pub fn cookie_find(
        &self,
        caller: &Caller,
        client: &Key,
        cookie: u64,
        kind_bits: u8,
    ) -> Option<(u32, u32)> {
        let (bucket, stripe) = self.cookie_place(client, cookie);
        let mut txn = self.begin(stripe, caller);
        let found = self.cookie_walk(&mut txn, bucket, client, cookie, kind_bits);
        txn.done();
        found
    }

    /// S3.4 step 1, S6.1: does a durable open or unexpired orphan hold the
    /// cookie? The step given ends the open, or ends the dead owner of the
    /// open that holds the cookie before the open runs again. None lets the
    /// open go on.
    fn cookie_check(
        &self,
        caller: &Caller,
        scratch: &mut Scratch,
        client: &Key,
        cookie: u64,
        kind_bits: u8,
    ) -> Option<Step> {
        const EXISTS: Option<Step> = Some(Step::Done(TNL_EXISTS));
        // An empty chain holds no such cookie, so the check skips the lock
        // and the walk. The walk in cookie_insert, under the lock, catches a
        // racing insert.
        if self.cbucket(self.cookie_place(client, cookie).0).load(Acquire) == 0 {
            return None;
        }
        let (open, gen) = self.cookie_find(caller, client, cookie, kind_bits)?;
        let open_slot = self.open_s(open);
        if open_slot.open_state.load(Relaxed) & OPEN_STATE_ORPHAN == 0 {
            let (proc, proc_gen) = open_slot.load_owner(Relaxed);
            if open_slot.header.load_gen(Relaxed) == gen && !self.owner_alive(proc, proc_gen) {
                return Some(Step::Reap(proc, proc_gen));
            }
            return EXISTS;
        }
        // The open is an orphan, which may have expired (S6.3).
        let file = open_slot.file.load(Relaxed);
        if !self.link_ok(caller.log, site::COOKIE_CHECK, TABLE_FILE, file) {
            return EXISTS;
        }
        let stripe = self.file_stripe(file);
        let held_stripe = crate::engine::held();
        if held_stripe != u32::MAX && held_stripe != stripe {
            // The orphan's file is on another stripe, which a combiner on
            // this one must not take.
            return Some(Step::Done(crate::engine::RUN_BY_POSTER));
        }
        let mut txn = self.begin(stripe, caller);
        // The slot may have been freed and reused since cookie_find. Then
        // `file` is the new occupant's file, and a prune would work on an
        // unrelated file. So the slot is tested before the prune, and again
        // after. The prune applies the expiry (S6.3), so the second test
        // sees it.
        if self.open_s(open).header.gen_state().load(Relaxed) != pack(gen, SLOT_USED) {
            txn.done();
            self.flush(caller, scratch);
            return None;
        }
        self.prune(&mut txn, scratch, file);
        let gone = self.open_s(open).header.gen_state().load(Relaxed) != pack(gen, SLOT_USED);
        if gone {
            self.maybe_drop_file(&mut txn, file);
        }
        txn.done();
        self.flush(caller, scratch);
        if gone {
            None
        } else {
            EXISTS
        }
    }

    fn cookie_insert(
        &self,
        caller: &Caller,
        client: &Key,
        cookie: u64,
        open: u32,
        gen: u32,
        kind_bits: u8,
    ) -> i32 {
        let (bucket, stripe) = self.cookie_place(client, cookie);
        let mut txn = self.begin(stripe, caller);
        if self.cookie_walk(&mut txn, bucket, client, cookie, kind_bits).is_some() {
            txn.done();
            return TNL_EXISTS;
        }
        let entry = txn.alloc(TABLE_COOKIE);
        if entry == 0 {
            txn.done();
            return -libc::ENOSPC;
        }
        let head = self.cbucket(bucket);
        let entry_slot = self.cookie_s(entry);
        entry_slot.client.set(*client);
        entry_slot.cookie.store(cookie, Relaxed);
        entry_slot.open.store(open, Relaxed);
        entry_slot.open_gen.store(gen, Relaxed);
        txn.touch_u32(head);
        entry_slot.next.store(head.load(Relaxed), Relaxed);
        head.store(entry, Release);
        if txn.done() {
            TNL_OK
        } else {
            -libc::ENOSPC
        }
    }

    /// Drops the index entries of (client, cookie) whose open is gone,
    /// with every other stale entry in their chain.
    pub fn cookie_remove(&self, caller: &Caller, client: &Key, cookie: u64) {
        let (bucket, stripe) = self.cookie_place(client, cookie);
        let mut txn = self.begin(stripe, caller);
        let head = self.cbucket(bucket);
        let mut prev = 0u32;
        let mut entry = head.load(Relaxed);
        let mut cookie_steps = 0;
        // The walk records its refusals with `caller`, past its loop or on the
        // path that drops an entry, which makes calls anyway. A note in `txn`
        // would make the compiler copy the transaction from `begin` piece by
        // piece.
        while self.valid_idx(TABLE_COOKIE, entry) && cookie_steps < self.counts[TABLE_COOKIE] {
            let entry_slot = self.cookie_s(entry);
            let next = entry_slot.next.load(Relaxed);
            let live = self.cookie_open(entry_slot);
            if live.is_ok() {
                prev = entry;
            } else {
                if let Err(link) = live {
                    self.link_refused(caller.log, site::COOKIE_OPEN, TABLE_OPEN, link);
                }
                if prev == 0 {
                    txn.touch_u32(head);
                    head.store(next, Release);
                } else {
                    let prev_slot = self.cookie_s(prev);
                    txn.touch(prev_slot);
                    prev_slot.next.store(next, Relaxed);
                }
                txn.free(TABLE_COOKIE, entry);
            }
            entry = next;
            cookie_steps += 1;
        }
        self.link_refused(caller.log, site::COOKIE_REMOVE, TABLE_COOKIE, entry);
        txn.done();
    }
}
