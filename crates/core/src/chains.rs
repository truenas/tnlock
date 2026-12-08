// SPDX-License-Identifier: LGPL-3.0-or-later
//! The checks that the test checker (check.rs) and tnlockd's scrub
//! (scrub.rs) share, but for those of a group of file buckets
//! (file_checks.rs). Each looks at one place under the lock that covers
//! it: a whole file stripe, a range of cookie or record buckets, or one
//! context's inbox. A walk finds a loop by Brent's method within about
//! twice the chain's length. The checks change nothing, and put what they
//! find in `out`.

use crate::abi::*;
use crate::engine::Engine;
use crate::file_checks::Seen;
use crate::findings::*;
use crate::layout::*;
use crate::platform::Platform;
use std::sync::atomic::Ordering::*;

/// A walk along a chain, which finds a loop by Brent's method. Every
/// power of two steps the walk leaves a mark at the slot it is at, and the
/// chain loops once the walk comes back to its mark.
pub(crate) struct Walk {
    mark: u32,
    power: u32,
    length: u32,
    from: u32,
}

pub(crate) enum Step {
    At(u32),
    End,
    /// The walk came back to this slot.
    Loop(u32),
    /// Slot `from`, or the head when `from` is 0, links `link`, which is
    /// past its table.
    Out {
        from: u32,
        link: u32,
    },
}

impl Walk {
    pub(crate) fn new() -> Walk {
        Walk { mark: 0, power: 1, length: 0, from: 0 }
    }

    /// Moves on to `link`, the link of the slot the walk is at, or the
    /// head. `in_range` says whether the link names a slot of its table.
    pub(crate) fn to(&mut self, link: u32, in_range: bool) -> Step {
        if link == 0 {
            return Step::End;
        }
        if !in_range {
            return Step::Out { from: self.from, link };
        }
        if self.length == self.power {
            self.mark = self.from;
            self.power = self.power.saturating_mul(2);
            self.length = 0;
        }
        if link == self.mark {
            return Step::Loop(link);
        }
        self.length += 1;
        self.from = link;
        Step::At(link)
    }
}

/// Scratch space for the checks, kept between calls so that a walk
/// allocates little once it has grown.
#[derive(Default)]
pub struct Tally {
    pub(crate) files: Vec<u32>,
    pub(crate) members: Vec<u32>,
    pub(crate) opens: Vec<u32>,
    /// The grant of each open that has one, sorted.
    pub(crate) open_grants: Vec<u32>,
    /// Each open of the file with the locks that name it, by open.
    pub(crate) open_locks: Vec<(u32, u32)>,
    pub(crate) names: Vec<u8>,
    pub(crate) group: Vec<Seen>,
    /// A queue's unread breaks in its order.
    pub(crate) breaks: Vec<Unread>,
    /// The same, by the digest of their keys.
    pub(crate) by_key: Vec<(u64, u32)>,
    /// The nodes of the unread breaks, sorted.
    pub(crate) queued: Vec<u32>,
    /// The nodes in the chains of stray breaks, with their generations.
    pub(crate) chained: Vec<(u32, u32)>,
    /// The queue's count of stray breaks.
    pub(crate) stray_count: u32,
}

/// An unread break of a queue (S9.4), with its grant and the key that
/// names the grant.
#[derive(Clone, Copy)]
pub(crate) struct Unread {
    node: u32,
    gen: u32,
    grant: u32,
    file: FileId,
    client: Key,
    lease: Key,
    kind: u32,
}

/// The words of an unread break's key: its file, client, lease and kind.
const KEY_WORDS: usize = ID_WORDS + 5;

impl Unread {
    fn key_words(&self) -> [u64; KEY_WORDS] {
        let [fsid, ino, gen, stream] = self.file.words();
        let (client, lease) = (self.client, self.lease);
        [fsid, ino, gen, stream, client.hi, client.lo, lease.hi, lease.lo, self.kind as u64]
    }

    /// The XXH3-64 of the key's words.
    fn key_digest(&self) -> u64 {
        const WORD: usize = std::mem::size_of::<u64>();
        let mut bytes = [0u8; KEY_WORDS * WORD];
        for (chunk, word) in bytes.as_chunks_mut::<WORD>().0.iter_mut().zip(self.key_words()) {
            *chunk = word.to_ne_bytes();
        }
        crate::hash::xxh3_64(&bytes)
    }
}

/// The cookie or record buckets that one step of the scrub checks. They
/// are all under one stripe.
pub const SIDE_RANGE: u32 = 64;

/// A chain that `check_chain` walks, and what its findings name.
#[derive(Clone, Copy)]
pub(crate) struct Chain {
    /// The chain's name in findings.
    pub(crate) what: &'static str,
    pub(crate) head: u32,
    /// What holds the head, as a finding's table and slot. It is a slot of a
    /// table, or a place from AT_STRIPE up.
    pub(crate) holder: (u8, u32),
    /// The stripe and the file that each finding names.
    pub(crate) stripe: u32,
    pub(crate) file: Option<FileId>,
    /// Whether a slot's problem shows as the chain's loop, when the chain
    /// loops. A chain that loops comes back to a slot through another link
    /// than its own, which can read as a problem before the walk sees the
    /// loop.
    pub(crate) loop_first: bool,
}

impl<P: Platform> Engine<P> {
    /// The bucket groups of the file table, each the place of one step.
    pub fn groups(&self) -> u32 {
        (self.layout.file_bucket_mask + 1) / self.layout.group_buckets
    }

    /// A finding at slot `slot` of table `table`, with its generation.
    pub(crate) fn at_slot(
        &self,
        check: Check,
        what: &'static str,
        table: usize,
        slot: u32,
    ) -> Finding {
        let gen = if table == TABLE_CTX {
            self.ctx_s(slot).header.gen.load(Relaxed)
        } else {
            self.slot_hdr(table, slot).load_gen(Relaxed)
        };
        Finding::new(check, what, table as u8, slot).gen(gen)
    }

    /// A finding at place `place`, a table and a slot, as `Chain::holder`
    /// names it.
    fn at_place(&self, check: Check, what: &'static str, place: (u8, u32)) -> Finding {
        let (table, slot) = place;
        if (table as usize) < TABLES {
            self.at_slot(check, what, table as usize, slot)
        } else {
            Finding::new(check, what, table, slot)
        }
    }

    /// Where a chain from `head` through `next` comes back to itself, if it
    /// does before it ends.
    pub(crate) fn loops(
        &self,
        head: u32,
        in_range: impl Fn(u32) -> bool,
        next: impl Fn(u32) -> u32,
    ) -> Option<u32> {
        let mut walk = Walk::new();
        let mut link = head;
        loop {
            match walk.to(link, in_range(link)) {
                Step::At(slot) => link = next(slot),
                Step::Loop(slot) => return Some(slot),
                Step::End | Step::Out { .. } => return None,
            }
        }
    }

    /// Walks `chain` and checks each slot on it with `check`, which gives
    /// the finding of a problem, or takes the slot and gives None. `place`
    /// gives the table and the slot that a link names, and `next` a slot's
    /// link to the next. It returns false, with one finding in `out`, if a
    /// link is past its table, the chain loops, or a slot has a problem.
    pub(crate) fn check_chain(
        &self,
        chain: &Chain,
        place: impl Fn(u32) -> (usize, u32),
        next: impl Fn(u32) -> u32,
        mut check: impl FnMut(u32, &mut Vec<Finding>) -> Option<Finding>,
        out: &mut Vec<Finding>,
    ) -> bool {
        let in_range = |link: u32| {
            let (table, index) = place(link);
            index < self.counts[table]
        };
        let at = |check: Check, link: u32| {
            let (table, index) = place(link);
            self.at_slot(check, chain.what, table, index)
        };
        let mut walk = Walk::new();
        let mut link = chain.head;
        let finding = loop {
            match walk.to(link, in_range(link)) {
                Step::End => return true,
                Step::At(slot) => match check(slot, out) {
                    None => link = next(slot),
                    Some(problem) => {
                        let looped = if chain.loop_first {
                            self.loops(chain.head, in_range, &next)
                        } else {
                            None
                        };
                        break match looped {
                            Some(slot) => at(Check::Loop, slot),
                            None => problem,
                        };
                    }
                },
                Step::Loop(slot) => break at(Check::Loop, slot),
                Step::Out { from, link } => {
                    let finding = if from == 0 {
                        self.at_place(Check::Link, chain.what, chain.holder)
                    } else {
                        at(Check::Link, from)
                    };
                    let (table, index) = place(link);
                    break finding.values(self.counts[table] as u64, index as u64);
                }
            }
        };
        let finding = finding.stripe(chain.stripe);
        out.push(match chain.file {
            Some(id) => finding.file(id),
            None => finding,
        });
        false
    }

    /// Checks the counts of file stripe `stripe` against its files, and its
    /// grant hash chains. The caller holds the stripe. A broken file chain
    /// leaves the counts unchecked, since a group's check reports it.
    pub fn check_stripe(&self, stripe: u32, out: &mut Vec<Finding>) {
        let at =
            |what: &'static str| Finding::new(Check::Count, what, AT_STRIPE, stripe).stripe(stripe);
        let (mut reserved, mut dir_grants, mut earliest, mut sound) = (0u32, 0u32, 0u64, true);
        for bucket in self.stripe_buckets(stripe) {
            let mut walk = Walk::new();
            let mut link = self.fbucket(bucket).load(Relaxed);
            loop {
                match walk.to(link, link < self.counts[TABLE_FILE]) {
                    Step::End => break,
                    Step::Loop(_) | Step::Out { .. } => {
                        sound = false;
                        break;
                    }
                    Step::At(file) => {
                        let file_slot = self.file(file);
                        reserved += (file_slot.flags.load(Relaxed) & FILE_RESERVED != 0) as u32;
                        let deadline = file_slot.deadline.load(Relaxed);
                        if deadline != 0 && (earliest == 0 || deadline < earliest) {
                            earliest = deadline;
                        }
                        match self.count_dir_grants(file) {
                            Some(count) => dir_grants += count,
                            None => sound = false,
                        }
                        link = file_slot.next.load(Relaxed);
                    }
                }
            }
        }
        let stripe_slot = self.stripe(stripe);
        if sound {
            // S3.8: a low count would let an open pass a reserved name.
            let counted = stripe_slot.reserved_count.load(Relaxed);
            if counted != reserved {
                out.push(at("reserved_count").values(reserved as u64, counted as u64));
            }
            // S4.12: a low count would let a change skip a directory's
            // leases.
            let counted = stripe_slot.dir_grant_count.load(Relaxed);
            if counted != dir_grants {
                out.push(at("dir_grant_count").values(dir_grants as u64, counted as u64));
            }
            // S4.6, S6.3: the expiry pass skips a stripe whose word has not
            // passed, so a later word, or none, delays a timeout or expiry
            // that no call applies. An earlier word only costs a walk.
            let word = self.exp(stripe).load(Relaxed);
            if earliest != 0 && (word == 0 || word > earliest) {
                let finding = Finding::new(Check::Deadline, "deadline word", AT_STRIPE, stripe);
                out.push(finding.stripe(stripe).values(earliest, word));
            }
        }
        // S3.9: a low count would let a Windows open pass a rename hold. A
        // hold's mark of this stripe changes only under this stripe's lock.
        let held = self
            .hdr()
            .renames
            .iter()
            .filter(|hold| hold.owner.load(Acquire) != 0 && hold.marked.load(Relaxed) > stripe)
            .count() as u32;
        let counted = stripe_slot.rename_hold_count.load(Relaxed);
        if counted != held {
            out.push(at("rename_hold_count").values(held as u64, counted as u64));
        }
        let first = stripe * self.layout.grant_buckets;
        for bucket in first..first + self.layout.grant_buckets {
            self.grant_chain(stripe, bucket, out);
        }
    }

    /// The directory grants of file `file` (GRANT_FLAG_DIR), or None if its
    /// grant list is broken.
    fn count_dir_grants(&self, file: u32) -> Option<u32> {
        let mut walk = Walk::new();
        let mut link = self.file(file).grants.load(Relaxed);
        let mut count = 0;
        loop {
            match walk.to(link, link < self.counts[TABLE_GRANT]) {
                Step::End => return Some(count),
                Step::Loop(_) | Step::Out { .. } => return None,
                Step::At(grant) => {
                    count += (self.grant(grant).flags.load(Relaxed) & GRANT_FLAG_DIR != 0) as u32;
                    link = self.grant(grant).next.load(Relaxed);
                }
            }
        }
    }

    /// Checks the chain of grant bucket `bucket` of file stripe `stripe`.
    /// Each grant on it is in use, and its file and key hash to the bucket.
    fn grant_chain(&self, stripe: u32, bucket: u32, out: &mut Vec<Finding>) {
        let chain = Chain {
            what: "grant hash chain",
            head: self.gbucket(bucket).load(Relaxed),
            holder: (AT_GRANT_BUCKET, bucket),
            stripe,
            file: None,
            loop_first: true,
        };
        let check = |grant: u32, _: &mut Vec<Finding>| {
            let grant_slot = self.grant(grant);
            let state = grant_slot.header.load_state(Relaxed);
            let file = grant_slot.file.load(Relaxed);
            let (check, what, expected, found) = if state != SLOT_USED {
                (Check::State, "grant hash chain", SLOT_USED as u64, state as u64)
            } else if !self.valid_idx(TABLE_FILE, file) {
                (Check::Link, "grant's file", self.counts[TABLE_FILE] as u64, file as u64)
            } else {
                let (client, lease) = (grant_slot.client.get(), grant_slot.lease.get());
                let hashed = self.grant_bucket(stripe, file, &client, &lease);
                if hashed == bucket && self.file_stripe(file) == stripe {
                    return None;
                }
                (Check::Place, "grant's key", bucket as u64, hashed as u64)
            };
            Some(self.at_slot(check, what, TABLE_GRANT, grant).values(expected, found))
        };
        let next = |grant: u32| self.grant(grant).home_next.load(Relaxed);
        self.check_chain(&chain, |link| (TABLE_GRANT, link), next, check, out);
    }

    /// The steps that cover the cookie buckets, or with `records` the
    /// record buckets, SIDE_RANGE buckets of one stripe each.
    pub fn side_steps(&self, records: bool) -> u32 {
        let (buckets, stripes) = self.side_sizes(records);
        stripes * (buckets / stripes).div_ceil(SIDE_RANGE)
    }

    fn side_sizes(&self, records: bool) -> (u32, u32) {
        if records {
            (self.layout.record_bucket_mask + 1, self.layout.record_stripes)
        } else {
            (self.layout.cookie_bucket_mask + 1, self.layout.cookie_stripes)
        }
    }

    /// The stripe of side step `step`, which its caller holds.
    pub fn side_stripe(&self, records: bool, step: u32) -> u32 {
        let (buckets, stripes) = self.side_sizes(records);
        let local = step / (buckets / stripes).div_ceil(SIDE_RANGE);
        let first = self.layout.file_stripes + if records { self.layout.cookie_stripes } else { 0 };
        first + local
    }

    /// The buckets of side step `step`. A side stripe's buckets are those
    /// equal to it modulo the stripes (`cookie_place`, `rec_place`).
    pub(crate) fn side_buckets(&self, records: bool, step: u32) -> impl Iterator<Item = u32> {
        let (buckets, stripes) = self.side_sizes(records);
        let rows = buckets / stripes;
        let per_stripe = rows.div_ceil(SIDE_RANGE);
        let (local, part) = (step / per_stripe, step % per_stripe);
        (part * SIDE_RANGE..((part + 1) * SIDE_RANGE).min(rows))
            .map(move |row| local + row * stripes)
    }

    /// Checks the cookie buckets, or with `records` the record buckets, of
    /// side step `step`: their chains, their slots' states and places, and
    /// the records' lengths. It reads no value. The caller holds the
    /// step's stripe (`side_stripe`).
    pub fn check_side(&self, records: bool, step: u32, out: &mut Vec<Finding>) {
        let stripe = self.side_stripe(records, step);
        for bucket in self.side_buckets(records, step) {
            if records {
                self.record_chain(stripe, bucket, out);
            } else {
                self.cookie_chain(stripe, bucket, out);
            }
        }
    }

    /// Checks the chain of cookie bucket `bucket`. An entry whose open has
    /// gone is stale, and a later walk drops it (opens.rs `cookie_walk`).
    fn cookie_chain(&self, stripe: u32, bucket: u32, out: &mut Vec<Finding>) {
        let chain = Chain {
            what: "cookies",
            head: self.cbucket(bucket).load(Relaxed),
            holder: (AT_COOKIE_BUCKET, bucket),
            stripe,
            file: None,
            loop_first: true,
        };
        let check = |entry: u32, out: &mut Vec<Finding>| {
            let entry_slot = self.cookie_s(entry);
            let state = entry_slot.header.load_state(Relaxed);
            let (client, cookie) = (entry_slot.client.get(), entry_slot.cookie.load(Relaxed));
            let open = entry_slot.open.load(Relaxed);
            let hashed = self.cookie_place(&client, cookie).0;
            let (check, what, expected, found) = if state != SLOT_USED {
                (Check::State, "cookies", SLOT_USED as u64, state as u64)
            } else if hashed != bucket {
                (Check::Place, "cookie's key", bucket as u64, hashed as u64)
            } else if open >= self.counts[TABLE_OPEN] {
                (Check::Link, "cookie's open", self.counts[TABLE_OPEN] as u64, open as u64)
            } else {
                self.cookie_open_key(stripe, entry, open, out);
                return None;
            };
            Some(self.at_slot(check, what, TABLE_COOKIE, entry).values(expected, found))
        };
        let next = |entry: u32| self.cookie_s(entry).next.load(Relaxed);
        self.check_chain(&chain, |link| (TABLE_COOKIE, link), next, check, out);
    }

    /// Checks that the open of cookie entry `entry`, when it has the
    /// generation the entry names, has the entry's client and cookie. The
    /// open is under another lock, so this counts only once two passes find
    /// it. The reads follow those of opens.rs `cookie_open`.
    fn cookie_open_key(&self, stripe: u32, entry: u32, open: u32, out: &mut Vec<Finding>) {
        if open == 0 {
            return;
        }
        let entry_slot = self.cookie_s(entry);
        let open_slot = self.open_s(open);
        let open_gen = entry_slot.open_gen.load(Relaxed);
        if open_slot.header.gen_state().load(Acquire) == pack(open_gen, SLOT_USED)
            && (open_slot.client.get() != entry_slot.client.get()
                || open_slot.cookie.load(Relaxed) != entry_slot.cookie.load(Relaxed))
        {
            let finding = self.at_slot(
                Check::Cross,
                "a cookie whose open has another key",
                TABLE_COOKIE,
                entry,
            );
            out.push(
                finding
                    .stripe(stripe)
                    .values(open_gen as u64, (open as u64) << 32 | open_gen as u64),
            );
        }
    }

    /// Checks the chain of record bucket `bucket`. A link names a slot of
    /// either record table (records.rs `rec_ref`).
    fn record_chain(&self, stripe: u32, bucket: u32, out: &mut Vec<Finding>) {
        let chain = Chain {
            what: "records",
            head: self.rbucket(bucket).load(Relaxed),
            holder: (AT_RECORD_BUCKET, bucket),
            stripe,
            file: None,
            loop_first: true,
        };
        let check = |link: u32, _: &mut Vec<Finding>| {
            let (table, index) = Self::rec_ref(link);
            let record = self.rec(table, index);
            let state = record.header.load_state(Relaxed);
            let len = record.len.load(Relaxed) as usize;
            let (check, what, expected, found) = if state != SLOT_USED {
                (Check::State, "records", SLOT_USED as u64, state as u64)
            } else {
                let hashed = self.rec_place(record.namespace.load(Relaxed), &record.rec_key()).0;
                if hashed != bucket {
                    (Check::Place, "record's key", bucket as u64, hashed as u64)
                } else if len > self.rec_cap(table) {
                    (Check::Length, "record's length", self.rec_cap(table) as u64, len as u64)
                } else {
                    return None;
                }
            };
            Some(self.at_slot(check, what, table, index).values(expected, found))
        };
        let next = |link: u32| {
            let (table, index) = Self::rec_ref(link);
            self.rec(table, index).next.load(Relaxed)
        };
        self.check_chain(&chain, Self::rec_ref, next, check, out);
    }

    /// Checks context `ctx`'s inbox: its queue, and its index of unread
    /// breaks (S9.4, unread.rs). Each node in the chains of unread breaks is
    /// an unread break of the queue, and `stray_count` counts them. A later
    /// break of a grant must find its unread break, so either the grant
    /// links it, or it is in the chains, but never both. A queue holds at
    /// most one unread break of a grant. The caller holds the inbox's lock.
    pub fn check_inbox(&self, ctx: u32, tally: &mut Tally, out: &mut Vec<Finding>) {
        if self.inbox_read(ctx, tally, out) {
            self.inbox_judge(ctx, tally, out);
        }
    }

    /// The part of `check_inbox` under the inbox's lock. It walks the queue
    /// and the chains of stray breaks into `tally`, and returns false, with
    /// a finding, if one is broken.
    pub(crate) fn inbox_read(&self, ctx: u32, tally: &mut Tally, out: &mut Vec<Finding>) -> bool {
        let ctx_slot = self.ctx_s(ctx);
        if ctx_slot.header.state.load(Relaxed) != SLOT_USED {
            return false;
        }
        let node_place = |link: u32| (TABLE_WAITER, link);
        tally.breaks.clear();
        let queue = Chain {
            what: "queue",
            head: ctx_slot.head.load(Relaxed),
            holder: (TABLE_CTX as u8, ctx),
            stripe: NO_STRIPE,
            file: None,
            loop_first: true,
        };
        let check = |node: u32, _: &mut Vec<Finding>| {
            let node_slot = self.waiter(node);
            let (gen, state) = node_slot.header.load_gen_state(Relaxed);
            if state != SLOT_USED {
                let finding = self.at_slot(Check::State, "queue", TABLE_WAITER, node);
                return Some(finding.values(SLOT_USED as u64, state as u64));
            }
            let event = node_slot.event.get();
            if node_slot.kind.load(Relaxed) == NODE_QUEUED && event.type_ == EV_BREAK {
                tally.breaks.push(Unread {
                    node,
                    gen,
                    grant: node_slot.file.load(Relaxed),
                    file: event.file,
                    client: event.client,
                    lease: event.lease,
                    kind: event.kind,
                });
            }
            None
        };
        let next = |node: u32| self.waiter(node).next.load(Relaxed);
        if !self.check_chain(&queue, node_place, next, check, out) {
            return false;
        }
        tally.chained.clear();
        for head in ctx_slot.stray_breaks.iter() {
            let chain = Chain { what: "stray breaks", head: head.load(Relaxed), ..queue };
            let check = |node: u32, _: &mut Vec<Finding>| {
                let gen = self.slot_hdr(TABLE_WAITER, node).load_gen(Relaxed);
                tally.chained.push((node, gen));
                None
            };
            let prev = |node: u32| self.waiter(node).prev.load(Relaxed);
            if !self.check_chain(&chain, node_place, prev, check, out) {
                return false;
            }
        }
        tally.stray_count = ctx_slot.stray_count.load(Relaxed);
        true
    }

    /// The part of `check_inbox` that needs no lock, since it judges what
    /// `inbox_read` copied, and the reads of grants cross to other locks
    /// anyway. It keeps the inbox's lock short.
    pub(crate) fn inbox_judge(&self, ctx: u32, tally: &mut Tally, out: &mut Vec<Finding>) {
        // S4.1: a key names a grant only within its protocol. The digests
        // sort the breaks, so that two of one key lie together.
        tally.by_key.clear();
        for (index, unread) in tally.breaks.iter().enumerate() {
            tally.by_key.push((unread.key_digest(), index as u32));
        }
        tally.by_key.sort_unstable();
        for pair in tally.by_key.windows(2) {
            let (first, second) =
                (&tally.breaks[pair[0].1 as usize], &tally.breaks[pair[1].1 as usize]);
            if pair[0].0 == pair[1].0 && first.key_words() == second.key_words() {
                let later = if first.node > second.node { first } else { second };
                let finding = Finding::new(
                    Check::Rule,
                    "two unread breaks of one grant",
                    TABLE_WAITER as u8,
                    later.node,
                );
                out.push(finding.gen(later.gen));
            }
        }
        tally.queued.clear();
        tally.queued.extend(tally.breaks.iter().map(|unread| unread.node));
        tally.queued.sort_unstable();
        tally.chained.sort_unstable();
        for (index, &(node, gen)) in tally.chained.iter().enumerate() {
            let what = if tally.queued.binary_search(&node).is_err() {
                "a chain of stray breaks that holds no unread break of the queue"
            } else if index > 0 && tally.chained[index - 1].0 == node {
                "a node in two chains of stray breaks"
            } else {
                continue;
            };
            out.push(Finding::new(Check::Rule, what, TABLE_WAITER as u8, node).gen(gen));
            return;
        }
        if tally.chained.len() as u32 != tally.stray_count {
            let finding = self.at_slot(Check::Count, "stray_count", TABLE_CTX, ctx);
            out.push(finding.values(tally.chained.len() as u64, tally.stray_count as u64));
        }
        // A grant's link to its unread break is under its home's inbox lock,
        // which may be another context's, so these count only once two
        // passes find them.
        for unread in &tally.breaks {
            let (node, node_gen, grant) = (unread.node, unread.gen, unread.grant);
            let linked = self.valid_idx(TABLE_GRANT, grant)
                && self.grant_unread(grant).load(Relaxed) == node;
            let chained =
                tally.chained.binary_search_by_key(&node, |&(chained, _)| chained).is_ok();
            if linked == chained {
                let what = if linked {
                    "an unread break that its grant links and a chain holds"
                } else {
                    "an unread break where no later break looks"
                };
                let finding = Finding::new(Check::Cross, what, TABLE_WAITER as u8, node);
                out.push(finding.gen(node_gen).values(node_gen as u64, grant as u64));
            }
            if linked {
                let grant_slot = self.grant(grant);
                let file = grant_slot.file.load(Relaxed);
                if grant_slot.header.load_state(Relaxed) != SLOT_USED
                    || grant_slot.client.get() != unread.client
                    || grant_slot.lease.get() != unread.lease
                    || (grant_slot.flags.load(Relaxed) & GRANT_FLAG_RECALL != 0)
                        != (unread.kind == KIND_NFS4)
                    || !self.valid_idx(TABLE_FILE, file)
                    || self.file(file).id.get() != unread.file
                {
                    let what = "a grant that links an unread break of another grant";
                    let gen = self.slot_hdr(TABLE_GRANT, grant).load_gen(Relaxed);
                    out.push(
                        self.at_slot(Check::Cross, what, TABLE_GRANT, grant)
                            .values(gen as u64, (node as u64) << 32 | node_gen as u64),
                    );
                }
            }
        }
    }
}
