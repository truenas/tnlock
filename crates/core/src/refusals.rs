// SPDX-License-Identifier: LGPL-3.0-or-later
//! Refusals (S11.4). The engine bounds each index and walk that it reads
//! from the region, and steps over a value that fails. Each such refusal
//! counts for the caller's context (COUNT_REFUSED), and goes into its
//! context slot's ring (layout.rs `Refusals`) as a site, a table and a
//! slot. A process such as tnlockd reads the rings (`refusals_all`).
//!
//! Only cold branches record, and no walk makes a call in its loop to do
//! it. A walk in a transaction notes its refusals for the transaction's end
//! to record (`Txn::note`). Other walks record the link they stopped at once
//! they leave their loop (`link_refused`). A link of 0 names no slot, so it
//! ends a walk with no refusal. An index from the caller, such as a
//! handle's, is the caller's mistake, not damage, and is no refusal either.

use crate::engine::{Engine, Txn};
use crate::layout::*;
use crate::platform::Platform;
use std::sync::atomic::{fence, Ordering::*};

/// The check that refused a value, one number per check.
pub type Site = u16;

macro_rules! sites {
    ($($site:ident = $number:literal, $name:literal;)*) => {
        /// The sites, each named after its function.
        pub mod site {
            use super::Site;
            $(pub const $site: Site = $number;)*
        }

        /// The name of `site` for a log, or "unknown".
        pub fn site_name(site: Site) -> &'static str {
            match site {
                $($number => $name,)*
                _ => "unknown",
            }
        }

        /// Every site, in number order.
        pub const SITES: &[Site] = &[$(site::$site),*];
    };
}

// A site names a check by its function and the value it bounds. The table
// and slot of an entry say what failed. A slot at or past its table's count
// is a link out of the table. A slot within it is where a walk stopped, for
// a chain that loops or does not hold what it must.
sites! {
    // files.rs
    FIND_FILE = 1, "find_file: a bucket's files";
    STREAM_OPENS = 2, "stream_opens: a group's files";
    MAYBE_DROP_FILE = 3, "maybe_drop_file: a bucket's files";
    BREAK_HOME = 4, "ev_break_from: a grant's home";
    ADD_WAITER = 5, "add_waiter: a file's waiters";
    UNLINK_WAITER = 6, "unlink_waiter: a waiter's links";
    WAKE_WAITERS = 7, "wake_waiters: a file's waiters";
    FIND_GRANT = 8, "find_grant: a grant bucket's grants";
    NEW_GRANT = 9, "new_grant: a file's first grant";
    DROP_GRANT = 10, "drop_grant: a grant's links";
    DROP_GRANT_BUCKET = 11, "drop_grant: a grant bucket's grants";
    HOME_COUNT = 12, "home_count: a grant's home";
    LIVE_HOME = 13, "live_home, home_lost_open: a file's opens and their contexts";
    LINK_OPEN = 14, "link_open: a file's first open";
    UNLINK_OPEN = 15, "unlink_open: an open's links";
    RETAG_LOCKS = 16, "retag_locks: a file's locks";
    DROP_OPEN_LOCKS = 17, "drop_open_locks: a file's locks";
    REMOVE_OPEN = 18, "remove_open: an open's blob";
    ORPHANS = 19, "orphans: an open's grant";
    STREAMS_OF = 20, "streams_of: a group's files";
    WINDOWS_OPEN = 21, "windows_open: a file's opens";
    STREAMS_OPEN = 22, "streams_open: a group's files";
    EXPIRE = 23, "expire: a stripe's files";
    PRUNE = 24, "prune: a file's grants and opens";
    UNLINK_LOCK = 25, "unlink_lock: a lock's links";
    LINK_LOCK = 26, "link_lock: a file's first lock";
    // engine.rs
    OPEN_GRANT = 27, "open_grant: an open's grant";
    OPEN_BLOB = 28, "open_blob: an open's blob";
    LOCK_GONE = 29, "lock_gone: a lock's file";
    RECOVER = 30, "recover: a stripe's undo log";
    UNDO_ENTRY = 31, "recover_log, next_block: an undo entry";
    EXTEND = 32, "extend: a log block from the cache";
    RESUME = 33, "resume_in: an undo log's last block";
    ALLOC = 34, "alloc, alloc_slow: a slot from the cache";
    // opens.rs
    OPEN_PURGE = 35, "open_purge: a file's opens";
    OPEN_SHARE = 36, "open_share: a file's opens";
    OPEN_ONCE = 37, "open_once: a grant's home";
    OTHER_GRANT_HELD = 38, "other_grant_held: a file's grants";
    STREAM_DELETE = 39, "stream_delete_walk: a group's files and their opens";
    LOCK_BELOW = 40, "lock_below: a file's locks";
    BLOCKS_WRITE = 41, "blocks_write: a file's opens";
    RECALL_BLOCKED = 42, "recall_blocked: a file's opens";
    TOKEN_WAIT = 43, "token_wait: a waiter's file";
    LOCK_ORPHAN = 44, "lock_orphan: an orphan's file";
    COOKIE_OPEN = 45, "cookie_open: a cookie's open";
    COOKIE_WALK = 46, "cookie_walk: a cookie bucket's entries";
    COOKIE_CHECK = 47, "cookie_check: an orphan's file";
    COOKIE_REMOVE = 48, "cookie_remove: a cookie bucket's entries";
    // grants.rs
    RECALL_HELD = 49, "recall_held: a file's opens";
    BREAK_TIMEOUT = 50, "break_timeout: a file's opens";
    GRANT_UNREF = 51, "grant_unref: a grant's home";
    STALE_RECALL = 52, "stale_recall: a grant's home";
    DEAD_HOME = 53, "dead_home: a grant's home";
    PERSIST_BLOCKS = 54, "persist_blocks: a file's opens";
    ORPHAN_GRANT_BLOCKS = 55, "orphan_grant_blocks: a file's grants";
    BREAK_OTHERS = 56, "break_others: a file's opens and grants";
    DROP_GRANTS = 57, "drop_grants: a file's grants";
    DROP_UNHELD = 58, "drop_unheld: a file's grants";
    // brl.rs
    COURTESY_LOCK = 59, "courtesy_lock: a lock's open";
    FIND_CONFLICT = 60, "find_conflict: a file's locks";
    DROP_LOCK = 61, "drop_lock: a lock's open";
    POSIX_CUT = 62, "posix_cut, split_past_cap: a file's locks and their opens";
    POSIX_LOCK = 63, "posix_lock: a file's locks";
    UNLOCK = 64, "unlock: a file's locks";
    IO_LOCK_HIT = 65, "io_lock_hit: a file's locks";
    POSIX_OPEN_LOCK = 66, "posix_open_lock: a lock's open";
    IO_HELD = 67, "io_held: a file's opens";
    IO_CHECK = 68, "io_check_slow: a file's locks";
    // holds.rs
    HOLD_LIMIT = 69, "hold_limit: a file's opens and holds";
    HOLD_WAIT = 70, "hold_wait: a file's holds";
    HOLD_START = 71, "hold_start: a file's holds";
    HOLD_RETRY = 72, "hold_retry: a file's holds";
    PRUNE_HOLDS = 73, "prune_holds: a file's holds";
    UNLINK_HOLD = 74, "unlink_hold: a hold's links";
    // dirs.rs
    DIR_CHANGE = 75, "dir_change_slow: a directory's grants";
    DIR_END = 76, "dir_end_slow: a directory's grants";
    // list.rs and records.rs
    DEAD_OWNER = 77, "dead_owner: a file's opens";
    SNAP_GRANT = 78, "snap_grant: a grant's home";
    SNAP_FILE = 79, "snap_file: a file's opens, grants and locks";
    SNAP_FILES = 80, "snap_files: a group's files";
    SNAP_RECS = 81, "snap_recs: a record bucket's records";
    REC_FIND = 82, "rec_find: a record bucket's records";
    // procs.rs
    CTX_DETACH = 83, "ctx_detach: the caller's context";
    REHOME = 84, "rehome: a grant's file";
    ON_LIST = 85, "on_list: a file's waiters or holds";
    END_STATE = 86, "end_state: an open's or a waiter's file";
    WAITER_GONE = 87, "waiter_gone: a waiter's context";
    // revoke.rs
    REVOKE_BUCKET = 88, "revoke_bucket: a bucket's files";
    PURGE_ORPHANS = 89, "purge_orphans: a file's opens";
    DROP_ORPHAN_GRANTS = 90, "drop_orphan_grants: a file's grants";
    BREAK_ALL = 91, "break_all: a file's grants";
    // names.rs, creates.rs and deletes.rs
    CHAIN_READ = 92, "chain_read, chain_path_read: a name chain";
    NAME_FREE = 93, "name_free: a name chain";
    RESERVATION_HOLDER = 94, "rsv_found: a reservation's holder";
    CTX_NAMES_END = 95, "ctx_names_end: a stripe's files";
    DELETER = 96, "deleter_ctx, deleter_end: the deleter's context";
    PASS_DELETES = 97, "pass_deletes: a stripe's files";
    // below.rs and moves.rs
    OPENS_BELOW = 98, "opens_below: a file's opens";
    BELOW_WALK = 99, "below_walk: a stripe's files";
    PATH_MOVED = 100, "path_moved: a stripe's files";
    MOVE_FILE = 101, "move_file: a file's opens";
    MOVING_INTO = 102, "moving_into: an announced move's context";
    CHECK = 103, "check_marks, check_moves: a rename hold's or an announced move's context";
    // events.rs and unread.rs
    INBOX_REPAIR = 104, "inbox_repair: a context's queue";
    DELIVER_NODE = 105, "deliver_node: an event, its context and its queue";
    POP_EVENTS = 106, "pop_events: a context's queue";
    PEND_FREE = 107, "pend_free: a context's event being taken";
    DROP_QUEUE = 108, "drop_queue: a context's queue";
    UNREAD = 109, "unread.rs: an unread break, its grant and its chain";
    // combine.rs, stats.rs, bell.rs and alloc.rs
    SERVE = 110, "serve_for, run_posted: a posted request's context";
    GRACE_END = 111, "grace_end: an orphan's or an orphan grant's file";
    BELL = 112, "ring, trim: a context to ring";
    POOL_REPAIR = 113, "pool_repair: a free list's step";
    FREE_LOGGED = 114, "free_logged_slow: a committed free";
    CACHE_SPILL = 115, "cache_spill: a slot from the cache";
    POOL_TAKE = 116, "pool_take: a free list's head";
    CACHE_DRAIN = 117, "cache_drain: a slot in the cache";
    // engine.rs
    NEXT_BLOCK = 118, "next_block: an undo log's chain of blocks";
    // opens.rs
    RECONNECT = 119, "reconnect: a file's opens and their contexts";
    // dirs.rs
    DIR_SPARES = 120, "spare_keep, spare_take: a directory's spare nodes";
    // opens.rs
    LEVEL_TWO_LIMIT = 121, "level_two_limit: a file's grants";
    // stats.rs
    PURGE_ORPHAN = 122, "purge_orphan: the context that made a courtesy orphan";
    // grants.rs
    MARK_QUIET = 123, "mark_quiet: a file's grants";
    LOST_BREAK = 124, "lost_break: the requester's context and a file's opens";
    // holds.rs
    WAIT_CANCEL = 125, "wait_cancel: a file's waiters and holds";
    // opens.rs
    BREAKING_LIMIT = 126, "breaking_limit: a file's grants";
    // grants.rs
    UNSENT_BREAK = 127, "break_unsent: a grant's home and the requester's context";
}

/// One refusal, as a ring holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub site: Site,
    /// The table (TABLE_*) of the slot.
    pub table: u8,
    /// The slot, or the index past the table that a link held.
    pub slot: u32,
}

/// Where an entry keeps its site, its table and its lap. The lap is the
/// low byte of the entry's number divided by REFUSAL_RING, so an entry and
/// the one that replaces it differ there.
const SITE_SHIFT: u32 = 48;
const TABLE_SHIFT: u32 = 40;
const LAP_SHIFT: u32 = 32;

/// The lap of entry `number`.
fn lap(number: u64) -> u8 {
    (number / REFUSAL_RING as u64) as u8
}

impl Refusal {
    pub(crate) fn pack(self, number: u64) -> u64 {
        (self.site as u64) << SITE_SHIFT
            | (self.table as u64) << TABLE_SHIFT
            | (lap(number) as u64) << LAP_SHIFT
            | self.slot as u64
    }

    pub(crate) fn unpack(entry: u64) -> (Refusal, u8) {
        let refusal = Refusal {
            site: (entry >> SITE_SHIFT) as Site,
            table: (entry >> TABLE_SHIFT) as u8,
            slot: entry as u32,
        };
        (refusal, (entry >> LAP_SHIFT) as u8)
    }
}

/// What a read of a ring found besides its entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingRead {
    /// The entries written by the end of the read, where the next read
    /// starts.
    pub written: u64,
    /// The entries after the read's start that newer ones replaced first.
    pub lost: u64,
}

impl<P: Platform> Engine<P> {
    /// Counts a refusal at `site` of slot `slot` of table `table` for
    /// context `log`, which is the caller's (Caller::log), and puts it in
    /// that context slot's ring. Without a context it counts in the
    /// region's totals alone. Only the thread that runs the context's
    /// transactions writes its ring, as for its counters.
    #[cold]
    #[inline(never)]
    pub fn refused(&self, log: u32, site: Site, table: usize, slot: u32) {
        if !self.valid_idx(TABLE_CTX, log) {
            self.count_cx(0, COUNT_REFUSED);
            return;
        }
        self.count_cx(log, COUNT_REFUSED);
        let refusals = &self.cache(log).refusals;
        let written = refusals.written.load(Relaxed);
        let entry = Refusal { site, table: table as u8, slot }.pack(written);
        // A reader that loads this entry and then the count, after an
        // Acquire fence, finds the count at `written` or past it, and so
        // knows the entry may have replaced the one it wanted
        // (`refusals_since`).
        fence(Release);
        refusals.ring[written as usize % REFUSAL_RING].store(entry, Relaxed);
        refusals.written.store(written + 1, Release);
    }

    /// Counts `count` refusals for context `log` that have no entry in its
    /// ring, those a transaction noted past the ones it keeps.
    #[cold]
    #[inline(never)]
    pub(crate) fn refused_unrecorded(&self, log: u32, count: u32) {
        let log = if self.valid_idx(TABLE_CTX, log) { log } else { 0 };
        self.count_cx_by(log, COUNT_REFUSED, count as u64);
    }

    /// Is `index` a slot of table `table`? A link of 0 names none. An index
    /// past the table is refused at `site`, for context `log`.
    #[inline(always)]
    pub fn link_ok(&self, log: u32, site: Site, table: usize, index: u32) -> bool {
        if index == 0 {
            return false;
        }
        if index < self.counts[table] {
            return true;
        }
        self.refused(log, site, table, index);
        false
    }

    /// Is `index` the next slot of a walk of table `table` that has taken
    /// `steps` steps? A link of 0 ends the walk. A link past the table, or a
    /// step past the table's count, which only a chain that loops takes, is
    /// refused at `site` for context `log`, and ends it too.
    #[inline(always)]
    pub fn step_ok(&self, log: u32, site: Site, table: usize, index: u32, steps: u32) -> bool {
        if index == 0 {
            return false;
        }
        if index < self.counts[table] && steps < self.counts[table] {
            return true;
        }
        self.refused(log, site, table, index);
        false
    }

    /// Has a walk of table `table` that has taken `steps` steps room for one
    /// more, at slot `index`? A walk longer than the table, which only a
    /// chain that loops takes, is refused at `site` for context `log`. It
    /// is `step_ok`'s bound alone, for a walk that tests its link apart.
    #[inline(always)]
    pub fn steps_ok(&self, log: u32, site: Site, table: usize, index: u32, steps: u32) -> bool {
        if steps < self.counts[table] {
            return true;
        }
        self.refused(log, site, table, index);
        false
    }

    /// Counts a refusal of link `link` of table `table` at `site` for context
    /// `log`, unless the link is 0, which names no slot. A hot walk that tests
    /// its links with `valid_idx`, and its steps against the table's count,
    /// calls it after its loop with the link it stopped at, so that the loop
    /// makes no call.
    #[inline(always)]
    pub fn link_refused(&self, log: u32, site: Site, table: usize, link: u32) {
        if link != 0 {
            self.refused(log, site, table, link);
        }
    }

    /// Adds to `out` the refusals of context slot `ctx` from number `since`
    /// on, oldest first, as a reader in any process sees them. Each entry
    /// is whole. Those after `since` that newer ones replaced before the
    /// read are counted as lost instead.
    pub fn refusals_since(&self, ctx: u32, since: u64, out: &mut Vec<Refusal>) -> RingRead {
        if ctx >= self.counts[TABLE_CTX] {
            return RingRead::default();
        }
        let refusals = &self.cache(ctx).refusals;
        let ring = REFUSAL_RING as u64;
        let written = refusals.written.load(Acquire);
        let since = since.min(written);
        let start = since.max(written.saturating_sub(ring));
        let mut entries = [0u64; REFUSAL_RING];
        for number in start..written {
            entries[(number - start) as usize] =
                refusals.ring[(number % ring) as usize].load(Relaxed);
        }
        // The writer may have gone on meanwhile. The entries it finished
        // replaced numbers below `after - ring`, so those are left out. The
        // one it may be writing replaces number `after - ring`, which then
        // shows the next lap.
        fence(Acquire);
        let after = refusals.written.load(Relaxed);
        let mut kept = 0;
        for number in start.max(after.saturating_sub(ring))..written {
            let (refusal, entry_lap) = Refusal::unpack(entries[(number - start) as usize]);
            if entry_lap == lap(number) {
                out.push(refusal);
                kept += 1;
            }
        }
        RingRead { written, lost: written - since - kept }
    }

    /// Reads the rings of every context slot that has been in use, and of
    /// the cleanup identity's, as `refusals_since` does. `seen` holds,
    /// for each context slot, where the last read of its ring ended. It
    /// grows to fit, and moves on to where this read ended. The entries
    /// come with their context slot, and the result is the entries lost.
    pub fn refusals_all(&self, seen: &mut Vec<u64>, out: &mut Vec<(u32, Refusal)>) -> u64 {
        let high_water =
            self.hdr().tables[TABLE_CTX].high_water.load(Acquire).min(self.counts[TABLE_CTX]);
        let clean = self.clean_ctx();
        if seen.len() < self.counts[TABLE_CTX] as usize {
            seen.resize(self.counts[TABLE_CTX] as usize, 0);
        }
        let mut lost = 0;
        let mut found = Vec::new();
        for ctx in (1..high_water).chain((clean >= high_water).then_some(clean)) {
            found.clear();
            let read = self.refusals_since(ctx, seen[ctx as usize], &mut found);
            seen[ctx as usize] = read.written;
            lost += read.lost;
            out.extend(found.iter().map(|&refusal| (ctx, refusal)));
        }
        lost
    }
}

impl<P: Platform> Txn<'_, P> {
    /// Counts and records a refusal for the context whose log this
    /// transaction uses, as `Engine::refused` does. It is for the
    /// transaction's own cold paths, and a walk notes instead (`note`).
    #[cold]
    #[inline(never)]
    pub fn refused(&self, site: Site, table: usize, slot: u32) {
        self.engine.refused(self.log(), site, table, slot);
    }

    /// `Engine::link_ok`, with the refusal noted for the transaction's end.
    #[inline(always)]
    pub fn link_ok(&mut self, site: Site, table: usize, index: u32) -> bool {
        if index == 0 {
            return false;
        }
        if index < self.engine.counts[table] {
            return true;
        }
        self.note(site, table, index);
        false
    }

    /// `Engine::step_ok`, with the refusal noted for the transaction's end.
    #[inline(always)]
    pub fn step_ok(&mut self, site: Site, table: usize, index: u32, steps: u32) -> bool {
        if index == 0 {
            return false;
        }
        if index < self.engine.counts[table] && steps < self.engine.counts[table] {
            return true;
        }
        self.note(site, table, index);
        false
    }

    /// `Engine::steps_ok`, with the refusal noted for the transaction's end.
    #[inline(always)]
    pub fn steps_ok(&mut self, site: Site, table: usize, index: u32, steps: u32) -> bool {
        if steps < self.engine.counts[table] {
            return true;
        }
        self.note(site, table, index);
        false
    }

    /// `Engine::link_refused`, with the refusal noted for the transaction's
    /// end.
    #[inline(always)]
    pub fn link_refused(&mut self, site: Site, table: usize, link: u32) {
        if link != 0 {
            self.note(site, table, link);
        }
    }
}
