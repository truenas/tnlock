// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnlockd's side of the scrub (docs/ARCHITECTURE.DAEMON.md, "The
//! scrub"). tnlockd gives the engine's scrub (tnl_core::scrub) a turn when
//! it has nothing else to do. This file paces the turns, logs what they
//! find within limits, keeps the findings that are still open, and answers
//! `tnlockctl scrub`. It also logs the refusals that calls record in their
//! contexts' rings (S11.4).

use crate::json::{self, Obj};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{fence, Ordering::*};
use std::time::{Duration, Instant};
use tnl_core::findings::*;
use tnl_core::layout::TABLE_NAMES;
use tnl_core::refusals::{site_name, Refusal, Site};
use tnl_core::scrub::{cursor_parts, Phase, Scrubber};
use tnl_core::{Caller, Engine};

/// The first turn's budget, and its bounds. A turn that met a busy lock
/// halves the budget, and one that met none doubles it.
const BUDGET_START: Duration = Duration::from_micros(1000);
const BUDGET_MIN: Duration = Duration::from_micros(250);
const BUDGET_MAX: Duration = Duration::from_micros(2000);
/// How long tnlockd goes back to its other work and to `poll()` between
/// two turns of a pass under way.
const BETWEEN_TURNS: Duration = Duration::from_millis(20);
/// Under load the scrub still takes a step this often.
const STEP_EVERY: Duration = Duration::from_secs(1);
/// The lines that one check logs in a window, and the window.
const LINES_PER_WINDOW: u32 = 10;
const WINDOW: Duration = Duration::from_secs(60);
/// The findings logged last that are remembered, so that none of them is
/// logged again.
const RECENT: usize = 1024;
/// How often the rings of refusals are read.
const RINGS_EVERY: Duration = Duration::from_secs(1);
/// The most open findings that an answer lists.
const LISTED_MAX: usize = 1024;

/// When passes run, and when a lock counts as stuck.
#[derive(Clone, Copy, Debug)]
pub struct Pacing {
    /// The first pass starts this long after tnlockd starts.
    pub first_after: Duration,
    /// A pass starts at most this often.
    pub every: Duration,
    /// A lock that one live holder keeps this long is reported.
    pub stuck_after: Duration,
}

impl Pacing {
    pub const DAEMON: Pacing = Pacing {
        first_after: Duration::from_secs(60),
        every: Duration::from_secs(15 * 60),
        stuck_after: Duration::from_secs(10),
    };
    /// The pacing that tests ask for with TNL_TEST_SCRUB in tnlockd's
    /// environment.
    pub const TEST: Pacing = Pacing {
        first_after: Duration::ZERO,
        every: Duration::from_secs(1),
        stuck_after: Duration::from_secs(1),
    };
}

/// A finding still open, and the pass that last found it.
struct Open {
    finding: Finding,
    pass: u64,
}

/// A window of log lines, with its start and the lines in it.
#[derive(Clone, Copy)]
struct Lines {
    since: Instant,
    count: u32,
}

impl Lines {
    /// Takes a line if the window has room, and starts a new window once
    /// the old one has passed.
    fn take(&mut self, now: Instant) -> bool {
        if now.duration_since(self.since) >= WINDOW {
            *self = Lines { since: now, count: 0 };
        }
        self.count = self.count.saturating_add(1);
        self.count <= LINES_PER_WINDOW
    }
}

pub struct Scrub {
    /// The config's switch, `[tnlock] scrub`.
    on: bool,
    pacing: Pacing,
    driver: Scrubber,
    budget: Duration,
    started: Instant,
    last_step: Instant,
    lines: [Lines; CHECKS.len()],
    recent: VecDeque<(FindingKey, u32)>,
    recent_set: HashSet<(FindingKey, u32)>,
    logged: u64,
    suppressed: u64,
    open: HashMap<FindingKey, Open>,
    this_pass: [u64; CHECKS.len()],
    last_pass: [u64; CHECKS.len()],
    since_start: [u64; CHECKS.len()],
    crash_skips: u64,
    ring_seen: Vec<u64>,
    rings_read: Option<Instant>,
    ring_lines: HashMap<Site, Lines>,
    refusals_logged: u64,
    refusals_suppressed: u64,
    refusals_lost: u64,
}

/// A line of tnlockd's log.
fn log(line: std::fmt::Arguments) {
    eprintln!("tnlockd: {}", line);
}

impl Scrub {
    /// The scrub of tnlockd's region. Its copy of the fixed block is the one
    /// that tnlockd's attach verified, from the header or else from the
    /// end copy (S10.9), whether tnlockd made the region or found it.
    pub fn new(engine: &Engine, on: bool, pacing: Pacing) -> Scrub {
        let now = Instant::now();
        let mut driver = Scrubber::new(engine.region.fixed);
        driver.stuck_after = pacing.stuck_after;
        let mut scrub = Scrub {
            on,
            pacing,
            driver,
            budget: BUDGET_START,
            started: now,
            last_step: now,
            lines: [Lines { since: now, count: 0 }; CHECKS.len()],
            recent: VecDeque::new(),
            recent_set: HashSet::new(),
            logged: 0,
            suppressed: 0,
            open: HashMap::new(),
            this_pass: [0; CHECKS.len()],
            last_pass: [0; CHECKS.len()],
            since_start: [0; CHECKS.len()],
            crash_skips: 0,
            ring_seen: Vec::new(),
            rings_read: None,
            ring_lines: HashMap::new(),
            refusals_logged: 0,
            refusals_suppressed: 0,
            refusals_lost: 0,
        };
        // The last tnlockd wrote the scrub's block, and its lock on
        // PATH.lock, which this one holds now, ended with it. Nothing else
        // orders its stores before the loads of the block.
        fence(Acquire);
        if !on {
            log(format_args!("scrub: off, as the config file says"));
            return scrub;
        }
        if let Some(at) = engine.scrub_crashed() {
            let (phase, index) = cursor_parts(at).unwrap_or((Phase::Idle, 0));
            log(format_args!(
                "scrub: the last tnlockd died in step {} {} of pass {}, perhaps on a page with a \
                 memory error; the step is passed over once",
                phase.name(),
                index,
                engine.scrub().pass.load(Relaxed)
            ));
            scrub.crash_skips += 1;
        }
        scrub
    }

    /// Whether a pass is under way and may run.
    fn running(&self, engine: &Engine) -> bool {
        let block = engine.scrub();
        self.on
            && block.paused.load(Relaxed) == 0
            && cursor_parts(block.cursor.load(Relaxed))
                .is_some_and(|(phase, _)| phase != Phase::Idle)
    }

    /// The wall clock time in seconds when the next pass may start.
    fn next_pass_s(&self, engine: &Engine) -> u64 {
        let started = engine.scrub().started_s.load(Relaxed);
        if started == 0 {
            0
        } else {
            started + self.pacing.every.as_secs()
        }
    }

    /// Gives the scrub a turn, at most one every BETWEEN_TURNS. `busy` says
    /// that tnlockd has other work, and then the scrub takes one step only
    /// if it took none for a second.
    pub fn turn(&mut self, engine: &Engine, caller: &Caller, busy: bool) {
        if !self.on || engine.scrub().paused.load(Relaxed) != 0 {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.started) < self.pacing.first_after {
            return;
        }
        let since = now.duration_since(self.last_step);
        if since < BETWEEN_TURNS || busy && since < STEP_EVERY {
            return;
        }
        if !self.running(engine) {
            let wall = tnl_core::sys::wall_s();
            if wall < self.next_pass_s(engine) {
                return;
            }
            engine.scrub_start(wall);
            self.this_pass = [0; CHECKS.len()];
        }
        let budget = if busy { Duration::ZERO } else { self.budget };
        let mut found = Vec::new();
        let turn = self.driver.turn(engine, caller, now + budget, &mut found);
        self.last_step = Instant::now();
        self.budget = if turn.busy {
            (self.budget / 2).max(BUDGET_MIN)
        } else {
            (self.budget * 2).min(BUDGET_MAX)
        };
        let pass = engine.scrub().pass.load(Relaxed);
        for finding in found {
            self.record(finding, pass);
        }
        if turn.ended {
            self.pass_ended(engine, pass);
        }
    }

    /// How long tnlockd may wait in poll before the scrub's next turn, or
    /// None while it has none to take.
    pub fn timeout_ms(&self, engine: &Engine) -> Option<i32> {
        if !self.on || engine.scrub().paused.load(Relaxed) != 0 {
            return None;
        }
        let first = self.pacing.first_after.saturating_sub(self.started.elapsed());
        if !first.is_zero() {
            return Some(first.as_millis().min(i32::MAX as u128) as i32 + 1);
        }
        if self.running(engine) {
            let wait = BETWEEN_TURNS.saturating_sub(self.last_step.elapsed());
            return Some(wait.as_millis() as i32 + 1);
        }
        let wait_s = self.next_pass_s(engine).saturating_sub(tnl_core::sys::wall_s());
        Some((wait_s * 1000).min(i32::MAX as u64) as i32)
    }

    /// Counts a finding, keeps it while it is open, and logs it if it is
    /// new. A finding is new unless the same place has it open at the same
    /// generation.
    fn record(&mut self, finding: Finding, pass: u64) {
        let check = finding.check.index();
        self.this_pass[check] += 1;
        let key = finding.key();
        if let Some(open) = self.open.get_mut(&key) {
            if open.finding.gen == finding.gen {
                open.pass = pass;
                return;
            }
        }
        self.since_start[check] += 1;
        let line = describe(&finding);
        // Each repair of the fixed block is logged, since it writes the
        // region.
        let repair = finding.table == AT_BLOCK;
        let seen = (key, finding.gen);
        self.open.insert(key, Open { finding, pass });
        if !repair && self.recent_set.contains(&seen) {
            self.suppressed += 1;
            return;
        }
        if self.recent.len() >= RECENT {
            if let Some(oldest) = self.recent.pop_front() {
                self.recent_set.remove(&oldest);
            }
        }
        self.recent.push_back(seen);
        self.recent_set.insert(seen);
        if !repair && !self.lines[check].take(Instant::now()) {
            self.suppressed += 1;
            return;
        }
        self.logged += 1;
        log(format_args!("scrub: {}", line));
    }

    /// Ends a pass. The findings that it did not find again have healed,
    /// and a line sums the pass up.
    fn pass_ended(&mut self, engine: &Engine, pass: u64) {
        self.open.retain(|_, open| open.pass == pass);
        self.last_pass = self.this_pass;
        let block = engine.scrub();
        let took = block.ended_s.load(Relaxed).saturating_sub(block.started_s.load(Relaxed));
        let found: u64 = self.this_pass.iter().sum();
        log(format_args!(
            "scrub: pass {} done in {} s: {} findings{}, {} lines held back, {} deferrals, \
             longest hold {} us",
            pass,
            took,
            found,
            by_check(&self.this_pass),
            self.suppressed,
            self.driver.counts.deferrals,
            self.driver.counts.longest_hold.as_micros()
        ));
    }

    /// Logs the refusals that calls recorded since the last read (S11.4),
    /// within the limits of the findings, at most once a second.
    pub fn read_rings(&mut self, engine: &Engine) {
        let now = Instant::now();
        if self.rings_read.is_some_and(|read| now.duration_since(read) < RINGS_EVERY) {
            return;
        }
        self.rings_read = Some(now);
        let mut entries: Vec<(u32, Refusal)> = Vec::new();
        let lost = engine.refusals_all(&mut self.ring_seen, &mut entries);
        for (ctx, refusal) in entries {
            let lines =
                self.ring_lines.entry(refusal.site).or_insert(Lines { since: now, count: 0 });
            if !lines.take(now) {
                self.refusals_suppressed += 1;
                continue;
            }
            self.refusals_logged += 1;
            let table = TABLE_NAMES.get(refusal.table as usize).copied().unwrap_or("unknown");
            log(format_args!(
                "refusal in context {}: {} (table {} slot {})",
                ctx,
                site_name(refusal.site),
                table,
                refusal.slot
            ));
        }
        if lost != 0 {
            self.refusals_lost += lost;
            log(format_args!("{} refusals were replaced before tnlockd read them", lost));
        }
    }

    /// Handles `tnlockctl scrub pause`, `resume` or `restart`. The pause is
    /// a flag in the region, so a restarted tnlockd keeps it. A restart
    /// starts a new pass at once.
    pub fn control(&mut self, engine: &Engine, what: &str) -> Result<(), String> {
        if !self.on {
            return Err("the scrub is off in the config file".into());
        }
        let block = engine.scrub();
        match what {
            "pause" => block.paused.store(1, Relaxed),
            "resume" => block.paused.store(0, Relaxed),
            "restart" => {
                engine.scrub_start(tnl_core::sys::wall_s());
                self.this_pass = [0; CHECKS.len()];
            }
            _ => return Err(format!("unknown scrub action {:?}", what)),
        }
        Ok(())
    }

    /// The answer to {"op":"scrub"}. `refused` is the library's count of
    /// refusals (S11.4).
    pub fn status(&self, engine: &Engine, refused: u64) -> String {
        let block = engine.scrub();
        let at = block.cursor.load(Relaxed);
        let (phase, _) = cursor_parts(at).unwrap_or((Phase::Idle, 0));
        let (done, total) = engine.scrub_progress(at);
        let state = if !self.on {
            "off"
        } else if block.paused.load(Relaxed) != 0 {
            "paused"
        } else if phase == Phase::Idle {
            "waiting"
        } else {
            "running"
        };
        let mut object = Obj::new();
        object
            .bool("ok", true)
            .str("state", state)
            .num("pass", block.pass.load(Relaxed))
            .num("passes", block.passes.load(Relaxed))
            .str("phase", phase.name())
            .num("done", done)
            .num("steps", total)
            .num("started", block.started_s.load(Relaxed))
            .num("ended", block.ended_s.load(Relaxed));
        if state == "waiting" {
            let wait_s = self.next_pass_s(engine).saturating_sub(tnl_core::sys::wall_s());
            object.num("next_pass_in_s", wait_s);
        }
        let mut open: Vec<&Open> = self.open.values().collect();
        open.sort_by_key(|open| open.finding.key());
        let listed: Vec<String> =
            open.iter().take(LISTED_MAX).map(|open| finding_json(&open.finding)).collect();
        let counts = self.driver.counts;
        object
            .raw("this_pass", &counts_json(&self.this_pass))
            .raw("last_pass", &counts_json(&self.last_pass))
            .raw("since_start", &counts_json(&self.since_start))
            .num("open_count", self.open.len())
            .raw("open", &json::array(&listed))
            .num("logged", self.logged)
            .num("suppressed", self.suppressed)
            .num("deferrals", counts.deferrals)
            .num("crash_skips", self.crash_skips)
            .num("stuck", counts.stuck)
            .num("repairs", counts.repairs)
            .num("longest_hold_us", counts.longest_hold.as_micros())
            .num("refused", refused)
            .num("refusals_logged", self.refusals_logged)
            .num("refusals_suppressed", self.refusals_suppressed)
            .num("refusals_lost", self.refusals_lost)
            .done()
    }
}

/// " (count 2, loop 1)" for counts by check, or nothing when all are 0.
fn by_check(counts: &[u64; CHECKS.len()]) -> String {
    let parts: Vec<String> = CHECKS
        .iter()
        .filter(|check| counts[check.index()] != 0)
        .map(|check| format!("{} {}", check.name(), counts[check.index()]))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

fn counts_json(counts: &[u64; CHECKS.len()]) -> String {
    let mut object = Obj::new();
    for check in CHECKS {
        if counts[check.index()] != 0 {
            object.num(check.name(), counts[check.index()]);
        }
    }
    object.done()
}

fn finding_json(finding: &Finding) -> String {
    let mut object = Obj::new();
    object
        .str("check", finding.check.name())
        .str("what", finding.what)
        .str("place", place_name(finding.table))
        .num("slot", finding.slot)
        .num("gen", finding.gen);
    if finding.stripe != NO_STRIPE {
        object.num("stripe", finding.stripe);
    }
    object.num("expected", finding.expected).num("found", finding.found);
    if let Some(file) = finding.file {
        let mut file_object = Obj::new();
        crate::ops::file_obj(&mut file_object, &file);
        object.raw("file", &file_object.done());
    }
    if !finding.path.is_empty() {
        object.bytes("path", &finding.path);
    }
    object.done()
}

/// A finding as a log line. A stuck lock names the holder's pid and the
/// time, and a repair of the fixed block says so.
fn describe(finding: &Finding) -> String {
    match finding.check {
        Check::Stuck => format!(
            "stuck_lock: {} {} held by pid {} (identity {}) for {} ms",
            place_name(finding.table),
            finding.slot,
            finding.found >> 32,
            finding.found as u32,
            finding.expected
        ),
        Check::Fixed | Check::Layout if finding.table == AT_BLOCK => {
            format!("{}; rewritten from tnlockd's copy", finding)
        }
        _ => finding.to_string(),
    }
}
