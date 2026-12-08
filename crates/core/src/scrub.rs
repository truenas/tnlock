// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnlockd's scrub (docs/ARCHITECTURE.DAEMON.md, "The scrub"). A pass
//! checks the whole region a step at a time: the fixed block and the
//! layout, the slot headers of every table, each group of file buckets,
//! each whole file stripe, the cookie and record buckets, and each
//! context's inbox. Where the pass stands is in the header's scrub block,
//! so a tnlockd that restarts goes on from there. A step that takes a lock
//! takes one, through `begin` for a stripe, and holds it no longer than a
//! listing or the expiry pass holds it. A busy lock defers the step. The
//! scrub reports, and repairs only a copy of the fixed block, from the
//! copy that tnlockd keeps.

use crate::chains::Tally;
use crate::engine::{Caller, Engine};
use crate::findings::*;
use crate::layout::*;
use crate::platform::Platform;
use std::collections::HashMap;
use std::sync::atomic::Ordering::*;
use std::time::{Duration, Instant};

/// A cursor holds its phase above this bit and its index below.
pub const PHASE_SHIFT: u32 = 48;
const INDEX_MASK: u64 = (1 << PHASE_SHIFT) - 1;
/// A header sweep's index holds the table above this bit and the slot
/// below.
const TABLE_SHIFT: u32 = 32;

/// The slot headers that one step of the sweep reads.
pub const HEADER_SLICE: u32 = 1024;
/// The deferrals of a busy step before it waits for its lock.
pub const DEFERRALS: u32 = 3;

/// The parts of a pass, in order, after Idle. A zeroed block is idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Between passes.
    Idle,
    Fixed,
    Headers,
    Groups,
    Stripes,
    Cookies,
    Records,
    Inboxes,
}

const PHASES: [Phase; 8] = [
    Phase::Idle,
    Phase::Fixed,
    Phase::Headers,
    Phase::Groups,
    Phase::Stripes,
    Phase::Cookies,
    Phase::Records,
    Phase::Inboxes,
];

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Fixed => "fixed_block",
            Phase::Headers => "headers",
            Phase::Groups => "groups",
            Phase::Stripes => "stripes",
            Phase::Cookies => "cookies",
            Phase::Records => "records",
            Phase::Inboxes => "inboxes",
            Phase::Idle => "idle",
        }
    }
}

/// The cursor of step `index` of phase `phase`.
pub fn cursor(phase: Phase, index: u64) -> u64 {
    (phase as u64) << PHASE_SHIFT | index
}

/// The phase and index of cursor `at`, or None for no step of a pass.
pub fn cursor_parts(at: u64) -> Option<(Phase, u64)> {
    PHASES.get((at >> PHASE_SHIFT) as usize).map(|&phase| (phase, at & INDEX_MASK))
}

/// What one call of `scrub_step` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The step ran, and held its lock this long.
    Ran(Duration),
    /// The step's lock was busy, so the step waits. The lock is a stripe
    /// (AT_STRIPE) or an inbox (AT_INBOX), and `holder` is its word.
    Busy { place: u8, slot: u32, holder: u32 },
    /// The step ran, and its pass ended. It held its lock this long.
    Ended(Duration),
    /// No pass is under way.
    Idle,
    /// The cursor named no step, so a new pass started.
    Restarted,
}

/// Whether a step whose lock is busy waits for it.
#[derive(Clone, Copy, Debug)]
pub enum Take {
    /// It defers, and takes the lock only when it is free.
    IfFree,
    /// It waits until then for the lock's holder to let it go, and takes
    /// at once a lock that a dead holder left.
    Until(Instant),
}

impl<P: Platform> Engine<P> {
    pub fn scrub(&self) -> &ScrubBlock {
        &self.hdr().scrub
    }

    /// Starts a pass at its first step, with the next pass number.
    pub fn scrub_start(&self, now_s: u64) {
        let block = self.scrub();
        block.pass.store(block.pass.load(Relaxed).wrapping_add(1), Relaxed);
        block.started_s.store(now_s, Relaxed);
        block.running.store(0, Relaxed);
        block.cursor.store(cursor(Phase::Fixed, 0), Relaxed);
    }

    /// The step that a tnlockd died in, from the mark it left. The mark
    /// goes, and the cursor moves past that step, so a page that kills the
    /// scrub is passed over once.
    pub fn scrub_crashed(&self) -> Option<u64> {
        let block = self.scrub();
        let running = block.running.load(Relaxed);
        if running == 0 {
            return None;
        }
        let at = running - 1;
        block.running.store(0, Relaxed);
        if block.cursor.load(Relaxed) == at {
            block.cursor.store(self.after(at), Relaxed);
        }
        Some(at)
    }

    /// Moves the cursor past its step, which the scrub gives up on.
    pub fn scrub_skip(&self) {
        let block = self.scrub();
        block.cursor.store(self.after(block.cursor.load(Relaxed)), Relaxed);
    }

    /// How far step `at` is into its phase, as (done, total), for status.
    pub fn scrub_progress(&self, at: u64) -> (u64, u64) {
        let Some((phase, index)) = cursor_parts(at) else {
            return (0, 0);
        };
        match phase {
            Phase::Headers => {
                let table = (index >> TABLE_SHIFT) as usize;
                (table as u64, TABLES as u64)
            }
            Phase::Groups => (index, self.groups() as u64),
            Phase::Stripes => (index, self.layout.file_stripes as u64),
            Phase::Cookies => (index, self.side_steps(false) as u64),
            Phase::Records => (index, self.side_steps(true) as u64),
            Phase::Inboxes => (index, self.high_water(TABLE_CTX) as u64),
            Phase::Fixed | Phase::Idle => (0, 1),
        }
    }

    /// The step after step `at`.
    fn after(&self, at: u64) -> u64 {
        let Some((phase, index)) = cursor_parts(at) else {
            return cursor(Phase::Idle, 0);
        };
        let next = index + 1;
        match phase {
            Phase::Fixed => cursor(Phase::Headers, 1),
            Phase::Headers => {
                let table = (index >> TABLE_SHIFT) as usize;
                let slot = (index as u32).saturating_add(HEADER_SLICE);
                if table < TABLES && slot < self.high_water(table) {
                    cursor(Phase::Headers, (table as u64) << TABLE_SHIFT | slot as u64)
                } else if table + 1 < TABLES {
                    cursor(Phase::Headers, ((table + 1) as u64) << TABLE_SHIFT | 1)
                } else {
                    cursor(Phase::Groups, 0)
                }
            }
            Phase::Groups if next < self.groups() as u64 => cursor(Phase::Groups, next),
            Phase::Groups => cursor(Phase::Stripes, 0),
            Phase::Stripes if next < self.layout.file_stripes as u64 => {
                cursor(Phase::Stripes, next)
            }
            Phase::Stripes => cursor(Phase::Cookies, 0),
            Phase::Cookies if next < self.side_steps(false) as u64 => cursor(Phase::Cookies, next),
            Phase::Cookies => cursor(Phase::Records, 0),
            Phase::Records if next < self.side_steps(true) as u64 => cursor(Phase::Records, next),
            Phase::Records => cursor(Phase::Inboxes, 1),
            Phase::Inboxes if next < self.high_water(TABLE_CTX) as u64 => {
                cursor(Phase::Inboxes, next)
            }
            Phase::Inboxes | Phase::Idle => cursor(Phase::Idle, 0),
        }
    }

    /// Table `table`'s high-water mark, read with Acquire, so that the
    /// sweep reads no slot past it. Touching a page of a memfd past it
    /// would allocate the page.
    fn high_water(&self, table: usize) -> u32 {
        self.hdr().tables[table].high_water.load(Acquire).min(self.counts[table])
    }

    /// Is step `at` one that the cursor can hold?
    fn step_valid(&self, at: u64) -> bool {
        let Some((phase, index)) = cursor_parts(at) else {
            return false;
        };
        match phase {
            Phase::Fixed => index == 0,
            Phase::Headers => ((index >> TABLE_SHIFT) as usize) < TABLES && index as u32 != 0,
            Phase::Groups => index < self.groups() as u64,
            Phase::Stripes => index < self.layout.file_stripes as u64,
            Phase::Cookies => index < self.side_steps(false) as u64,
            Phase::Records => index < self.side_steps(true) as u64,
            Phase::Inboxes => index != 0 && index < self.counts[TABLE_CTX] as u64,
            Phase::Idle => true,
        }
    }

    /// Runs the step at the cursor, and moves the cursor on unless the
    /// step's lock was busy. `kept` is the fixed block that tnlockd keeps.
    /// The step marks itself running in the scrub block while it runs.
    pub fn scrub_step(
        &self,
        caller: &Caller,
        kept: &Fixed,
        take: Take,
        tally: &mut Tally,
        out: &mut Vec<Finding>,
    ) -> Step {
        let block = self.scrub();
        let at = block.cursor.load(Relaxed);
        if !self.step_valid(at) {
            self.scrub_start(crate::sys::wall_s());
            return Step::Restarted;
        }
        let Some((phase, index)) = cursor_parts(at) else {
            return Step::Idle;
        };
        if phase == Phase::Idle {
            return Step::Idle;
        }
        block.running.store(at + 1, Relaxed);
        let step = match phase {
            Phase::Fixed => {
                self.check_fixed(kept, out);
                Step::Ran(Duration::ZERO)
            }
            Phase::Headers => {
                self.sweep_headers((index >> TABLE_SHIFT) as usize, index as u32, out);
                Step::Ran(Duration::ZERO)
            }
            Phase::Groups => self.group_step(caller, index as u32, take, tally, out),
            Phase::Stripes => self.stripe_step(caller, index as u32, take, out),
            Phase::Cookies => self.side_step(caller, false, index as u32, take, out),
            Phase::Records => self.side_step(caller, true, index as u32, take, out),
            Phase::Inboxes => self.inbox_step(caller, index as u32, take, tally, out),
            Phase::Idle => Step::Idle,
        };
        block.running.store(0, Relaxed);
        if let Step::Busy { .. } = step {
            return step;
        }
        let next = self.after(at);
        block.cursor.store(next, Relaxed);
        if cursor_parts(next).is_some_and(|(phase, _)| phase == Phase::Idle) {
            block.passes.store(block.passes.load(Relaxed) + 1, Relaxed);
            block.ended_s.store(crate::sys::wall_s(), Relaxed);
            let held = if let Step::Ran(held) = step { held } else { Duration::ZERO };
            return Step::Ended(held);
        }
        step
    }

    /// Takes stripe `stripe` as `take` says, runs `check` under it, and
    /// gives the time it held the stripe. A busy stripe gives Busy.
    fn under_stripe(&self, caller: &Caller, stripe: u32, take: Take, check: impl FnOnce()) -> Step {
        let stripe_slot = self.stripe(stripe);
        let busy = |word: u32| Step::Busy { place: AT_STRIPE, slot: stripe, holder: word };
        match take {
            Take::IfFree => {
                let word = stripe_slot.lock.word.load(Relaxed);
                if word != 0 || stripe_slot.pending_mask.load(Relaxed) != 0 {
                    return busy(word);
                }
            }
            Take::Until(until) => {
                if let Some(word) = self.wait_free(&stripe_slot.lock, until) {
                    return busy(word);
                }
            }
        }
        // `begin` repairs the stripe first if a dead holder left it.
        let txn = self.begin(stripe, caller);
        let taken = Instant::now();
        check();
        let held = taken.elapsed();
        txn.done();
        Step::Ran(held)
    }

    /// Waits until `until` for `lock` to be free, or held by a dead holder.
    /// It gives the word of a live holder that kept it past then.
    fn wait_free(&self, lock: &crate::lock::RLock, until: Instant) -> Option<u32> {
        let word = lock.word.load(Relaxed);
        if word == 0 || !crate::lock::Liveness::holder_alive(self, word) {
            return None;
        }
        let mut spins = 0u32;
        loop {
            let word = lock.word.load(Relaxed);
            if word == 0 {
                return None;
            }
            if Instant::now() >= until {
                return Some(word);
            }
            spins += 1;
            if spins.is_multiple_of(crate::lock::YIELD_CHECK_SPINS) {
                std::thread::yield_now();
            } else {
                crate::sys::cpu_relax();
            }
        }
    }

    fn group_step(
        &self,
        caller: &Caller,
        group: u32,
        take: Take,
        tally: &mut Tally,
        out: &mut Vec<Finding>,
    ) -> Step {
        let first = group * self.layout.group_buckets;
        if (first..first + self.layout.group_buckets)
            .all(|bucket| self.fbucket(bucket).load(Acquire) == 0)
        {
            return Step::Ran(Duration::ZERO);
        }
        self.under_stripe(caller, self.bucket_stripe(first), take, || {
            self.check_group(group, tally, out);
        })
    }

    fn stripe_step(
        &self,
        caller: &Caller,
        stripe: u32,
        take: Take,
        out: &mut Vec<Finding>,
    ) -> Step {
        if self.stripe_empty(stripe) {
            return Step::Ran(Duration::ZERO);
        }
        self.under_stripe(caller, stripe, take, || self.check_stripe(stripe, out))
    }

    /// Does file stripe `stripe` read, without its lock, as holding nothing
    /// and counting nothing? Its walk then has nothing to compare.
    fn stripe_empty(&self, stripe: u32) -> bool {
        let stripe_slot = self.stripe(stripe);
        let first_grant = stripe * self.layout.grant_buckets;
        self.stripe_buckets(stripe).all(|bucket| self.fbucket(bucket).load(Acquire) == 0)
            && (first_grant..first_grant + self.layout.grant_buckets)
                .all(|bucket| self.gbucket(bucket).load(Acquire) == 0)
            && stripe_slot.reserved_count.load(Relaxed) == 0
            && stripe_slot.dir_grant_count.load(Relaxed) == 0
            && stripe_slot.rename_hold_count.load(Relaxed) == 0
            && self.exp(stripe).load(Relaxed) == 0
            && !self.hdr().renames.iter().any(|hold| hold.marked.load(Relaxed) > stripe)
    }

    fn side_step(
        &self,
        caller: &Caller,
        records: bool,
        step: u32,
        take: Take,
        out: &mut Vec<Finding>,
    ) -> Step {
        if self.side_empty(records, step) {
            return Step::Ran(Duration::ZERO);
        }
        self.under_stripe(caller, self.side_stripe(records, step), take, || {
            self.check_side(records, step, out)
        })
    }

    fn inbox_step(
        &self,
        caller: &Caller,
        ctx: u32,
        take: Take,
        tally: &mut Tally,
        out: &mut Vec<Finding>,
    ) -> Step {
        let ctx_slot = self.ctx_s(ctx);
        // A context slot's state is read alone (SlotHdr).
        if ctx_slot.header.state.load(Relaxed) != SLOT_USED {
            return Step::Ran(Duration::ZERO);
        }
        let busy = |word: u32| Step::Busy { place: AT_INBOX, slot: ctx, holder: word };
        match take {
            Take::IfFree => {
                let word = ctx_slot.lock.word.load(Relaxed);
                if word != 0 {
                    return busy(word);
                }
            }
            Take::Until(until) => {
                if let Some(word) = self.wait_free(&ctx_slot.lock, until) {
                    return busy(word);
                }
            }
        }
        // Taking the lock from a dead holder repairs the queue first.
        self.inbox_lock(caller.log, ctx, caller.identity);
        let taken = Instant::now();
        let sound = self.inbox_read(ctx, tally, out);
        let held = taken.elapsed();
        ctx_slot.lock.unlock();
        if sound {
            self.inbox_judge(ctx, tally, out);
        }
        Step::Ran(held)
    }

    /// Reads slot headers `from` to `from + HEADER_SLICE` of table `table`,
    /// below its high-water mark, without a lock. A slot's state is free, in
    /// use, cached, or being put on a shard's list (alloc.rs), and a free
    /// slot's link names a slot below the mark. A stray write into a free
    /// slot, which no stripe covers, shows here.
    pub fn sweep_headers(&self, table: usize, from: u32, out: &mut Vec<Finding>) {
        if table >= TABLES {
            return;
        }
        let end = self.high_water(table).min(from.saturating_add(HEADER_SLICE));
        for slot in from.max(1)..end {
            let header = self.slot_hdr(table, slot);
            if table == TABLE_CTX {
                // A context slot has no 8-byte access (SlotHdr).
                let state = header.state.load(Relaxed);
                if state != SLOT_FREE && state != SLOT_USED {
                    let finding =
                        Finding::new(Check::State, "context slot's state", table as u8, slot);
                    out.push(
                        finding
                            .gen(header.gen.load(Relaxed))
                            .values(SLOT_USED as u64, state as u64),
                    );
                }
                continue;
            }
            let (gen, state) = header.load_gen_state(Acquire);
            let pushing = state & !SLOT_PUSHING < SHARDS as u32 && state & SLOT_PUSHING != 0;
            if state == SLOT_FREE {
                let link = header.next_free.load(Relaxed);
                // Each link that a list writes names a slot below the mark,
                // which only rises.
                if link != 0
                    && link >= self.high_water(table)
                    && header.load_gen_state(Acquire) == (gen, state)
                {
                    let finding = Finding::new(Check::State, "free slot's link", table as u8, slot);
                    out.push(finding.gen(gen).values(self.high_water(table) as u64, link as u64));
                }
            } else if state != SLOT_USED && state != SLOT_CACHED && !pushing {
                let finding = Finding::new(Check::State, "slot's state", table as u8, slot);
                out.push(finding.gen(gen).values(SLOT_USED as u64, state as u64));
            }
        }
    }

    /// Compares both copies of the fixed block with `kept`, the block that
    /// tnlockd verified when it attached (S10.9). A header copy whose
    /// layout differs gives a layout finding, and any other difference a
    /// finding of the copy. The header's layout must also be sound
    /// (`layout_sound`).
    pub fn check_fixed(&self, kept: &Fixed, out: &mut Vec<Finding>) {
        for (slot, copy) in [(0, BlockCopy::Header), (1, BlockCopy::End)] {
            let read = self.fixed_read(copy);
            if read.fixed == *kept && read.sound {
                continue;
            }
            let finding = if copy == BlockCopy::Header && read.fixed.layout != kept.layout {
                Finding::new(Check::Layout, "header copy's layout", AT_BLOCK, slot)
                    .values(kept.layout.total, read.fixed.layout.total)
            } else {
                let what = if copy == BlockCopy::Header { "header copy" } else { "end copy" };
                Finding::new(Check::Fixed, what, AT_BLOCK, slot)
                    .values(kept.checksum(), read.checksum)
            };
            out.push(finding);
        }
        let header = self.fixed_read(BlockCopy::Header);
        if header.fixed == *kept && !layout_sound(&header.fixed.layout) {
            out.push(Finding::new(Check::Layout, "unsound layout", AT_BLOCK, 0));
        }
    }
}

/// What the driver counts across passes, for tnlockd's status.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScrubCounts {
    pub steps: u64,
    pub deferrals: u64,
    pub stuck: u64,
    /// The steps passed over because their lock was found stuck.
    pub stuck_skips: u64,
    pub repairs: u64,
    pub restarts: u64,
    /// The longest a step held a lock.
    pub longest_hold: Duration,
}

/// What one turn did.
#[derive(Clone, Copy, Debug, Default)]
pub struct Turn {
    pub steps: u32,
    /// A step met a busy lock.
    pub busy: bool,
    pub ended: bool,
    pub idle: bool,
}

/// The driver of the scrub, which tnlockd keeps and gives turns. It runs
/// steps, defers a busy one up to DEFERRALS times before it waits for its
/// lock, reports a lock that one live holder keeps too long, holds back a
/// finding across locks until two passes find it, and repairs a copy of
/// the fixed block from `kept`.
pub struct Scrubber {
    /// The fixed block as tnlockd verified it.
    pub kept: Fixed,
    /// Whether a copy that differs from `kept` is written back.
    pub repair: bool,
    /// How long one live holder may keep a lock before a finding.
    pub stuck_after: Duration,
    pub counts: ScrubCounts,
    tally: Tally,
    found: Vec<Finding>,
    /// Findings across locks, by key with generation and values, and the
    /// pass that last found each.
    unconfirmed: HashMap<(FindingKey, u32, u64, u64), u64>,
    /// The step that met a busy lock, its deferrals, and the holder last
    /// seen with the time it was first seen.
    deferred: Option<(u64, u32, u32, Instant)>,
    /// The locks found stuck in this pass, as (place, slot, holder). A later
    /// step that meets one of them with the same holder is passed over at
    /// once.
    stuck: Vec<(u8, u32, u32)>,
}

impl Scrubber {
    pub fn new(kept: Fixed) -> Scrubber {
        Scrubber {
            kept,
            repair: true,
            stuck_after: Duration::from_secs(10),
            counts: ScrubCounts::default(),
            tally: Tally::default(),
            found: Vec::new(),
            unconfirmed: HashMap::new(),
            deferred: None,
            stuck: Vec::new(),
        }
    }

    /// Runs steps until `until`, the end of the pass, or a busy lock that
    /// it defers. The findings go to `out`.
    pub fn turn<P: Platform>(
        &mut self,
        engine: &Engine<P>,
        caller: &Caller,
        until: Instant,
        out: &mut Vec<Finding>,
    ) -> Turn {
        let mut turn = Turn::default();
        loop {
            let at = engine.scrub().cursor.load(Relaxed);
            let take = match self.deferred {
                Some((step, deferrals, _, _)) if step == at && deferrals >= DEFERRALS => {
                    Take::Until(until)
                }
                _ => Take::IfFree,
            };
            let step =
                engine.scrub_step(caller, &self.kept, take, &mut self.tally, &mut self.found);
            match step {
                Step::Ran(held) => {
                    self.deferred = None;
                    self.counts.steps += 1;
                    self.counts.longest_hold = self.counts.longest_hold.max(held);
                    turn.steps += 1;
                    self.sift(engine, out);
                }
                Step::Busy { place, slot, holder }
                    if self.stuck.contains(&(place, slot, holder)) =>
                {
                    self.counts.stuck_skips += 1;
                    engine.scrub_skip();
                }
                Step::Busy { place, slot, holder } => {
                    self.counts.deferrals += 1;
                    turn.busy = true;
                    self.defer(engine, at, place, slot, holder, out);
                    return turn;
                }
                Step::Ended(held) => {
                    self.counts.steps += 1;
                    self.counts.longest_hold = self.counts.longest_hold.max(held);
                    self.sift(engine, out);
                    let pass = engine.scrub().pass.load(Relaxed);
                    self.unconfirmed.retain(|_, &mut seen| seen == pass);
                    self.stuck.clear();
                    turn.ended = true;
                    return turn;
                }
                Step::Idle => {
                    turn.idle = true;
                    return turn;
                }
                Step::Restarted => {
                    self.counts.restarts += 1;
                    self.stuck.clear();
                }
            }
            if Instant::now() >= until {
                return turn;
            }
        }
    }

    /// Counts a deferral of step `at`, whose lock `place` `slot` holder
    /// `holder` keeps. When one live holder has kept it past `stuck_after`,
    /// a finding names the lock, the holder and the time, and the pass
    /// passes the step over.
    fn defer<P: Platform>(
        &mut self,
        engine: &Engine<P>,
        at: u64,
        place: u8,
        slot: u32,
        holder: u32,
        out: &mut Vec<Finding>,
    ) {
        let now = Instant::now();
        let (deferrals, since) = match self.deferred {
            Some((step, deferrals, seen, since)) if step == at && seen == holder => {
                (deferrals + 1, since)
            }
            Some((step, deferrals, _, _)) if step == at => (deferrals + 1, now),
            _ => (1, now),
        };
        self.deferred = Some((at, deferrals, holder, since));
        if holder != 0 && now.duration_since(since) >= self.stuck_after {
            let proc = holder & ID_SLOT;
            let pid = if (1..=engine.clean_slot()).contains(&proc) {
                engine.proc_slot(proc).pid.load(Relaxed) as u32
            } else {
                0
            };
            let stripe = if place == AT_STRIPE { slot } else { NO_STRIPE };
            let finding = Finding::new(Check::Stuck, "held by one live holder", place, slot)
                .stripe(stripe)
                .values(
                    now.duration_since(since).as_millis() as u64,
                    (pid as u64) << 32 | holder as u64,
                );
            out.push(finding);
            self.counts.stuck += 1;
            self.stuck.push((place, slot, holder));
            self.deferred = None;
            engine.scrub_skip();
        }
    }

    /// Passes the step's findings on, holds back one across locks until a
    /// second pass finds it, and repairs a copy of the fixed block.
    fn sift<P: Platform>(&mut self, engine: &Engine<P>, out: &mut Vec<Finding>) {
        let pass = engine.scrub().pass.load(Relaxed);
        for finding in self.found.drain(..) {
            if finding.needs_confirming() {
                let key = (finding.key(), finding.gen, finding.expected, finding.found);
                if self.unconfirmed.insert(key, pass) != Some(pass.wrapping_sub(1)) {
                    continue;
                }
            }
            if self.repair && finding.table == AT_BLOCK {
                let copy = if finding.slot == 0 { BlockCopy::Header } else { BlockCopy::End };
                engine.fixed_rewrite(copy, &self.kept);
                self.counts.repairs += 1;
            }
            out.push(finding);
        }
    }
}

impl<P: Platform> Engine<P> {
    /// Does side step `step` read, without its lock, as all empty buckets?
    fn side_empty(&self, records: bool, step: u32) -> bool {
        self.side_buckets(records, step).all(|bucket| {
            if records {
                self.rbucket(bucket).load(Acquire) == 0
            } else {
                self.cbucket(bucket).load(Acquire) == 0
            }
        })
    }
}
