// SPDX-License-Identifier: LGPL-3.0-or-later
//! What the checks of the region find (file_checks.rs, chains.rs,
//! scrub.rs). The test checker fails on a finding, and tnlockd's scrub
//! logs and counts them. Nothing here repairs.

use crate::abi::FileId;
use crate::layout::{TABLES, TABLE_NAMES};

/// The checks, one number each. Logs, rate limits and counts go by check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Check {
    /// A chain that loops.
    Loop,
    /// A link past its table.
    Link,
    /// A slot on a chain that is not in use, or a slot header with a state
    /// or a free link that no slot can have.
    State,
    /// A slot in a bucket that its key does not hash to.
    Place,
    /// A link back to the slot before, or to the owner, that is wrong.
    BackLink,
    /// A count that differs from what it counts.
    Count,
    /// A file, open, grant, lock or event that breaks a rule of SPEC.md.
    Rule,
    /// A link across two locks, or to an owner that may have ended. It
    /// counts only once two passes find it with the same generations.
    Cross,
    /// A stripe's deadline word later than a deadline of its files.
    Deadline,
    /// A record's length past its slot.
    Length,
    /// The header's layout, unsound or not the kept block's.
    Layout,
    /// A copy of the fixed block that differs from the kept block.
    Fixed,
    /// A lock that one live holder has kept past the scrub's limit.
    Stuck,
}

/// Every check, in number order.
pub const CHECKS: [Check; 13] = [
    Check::Loop,
    Check::Link,
    Check::State,
    Check::Place,
    Check::BackLink,
    Check::Count,
    Check::Rule,
    Check::Cross,
    Check::Deadline,
    Check::Length,
    Check::Layout,
    Check::Fixed,
    Check::Stuck,
];

impl Check {
    /// The check's name in logs and answers.
    pub fn name(self) -> &'static str {
        match self {
            Check::Loop => "loop",
            Check::Link => "link",
            Check::State => "state",
            Check::Place => "place",
            Check::BackLink => "back_link",
            Check::Count => "count",
            Check::Rule => "rule",
            Check::Cross => "cross",
            Check::Deadline => "deadline",
            Check::Length => "length",
            Check::Layout => "layout",
            Check::Fixed => "fixed_block",
            Check::Stuck => "stuck_lock",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

/// A finding's place that is not a slot. Places from TABLES up name these.
pub const AT_STRIPE: u8 = TABLES as u8;
pub const AT_FILE_BUCKET: u8 = AT_STRIPE + 1;
pub const AT_GRANT_BUCKET: u8 = AT_STRIPE + 2;
pub const AT_COOKIE_BUCKET: u8 = AT_STRIPE + 3;
pub const AT_RECORD_BUCKET: u8 = AT_STRIPE + 4;
/// The fixed block's copy in the header (slot 0) or at the region's end
/// (slot 1).
pub const AT_BLOCK: u8 = AT_STRIPE + 5;
/// A context's inbox lock, by its context slot.
pub const AT_INBOX: u8 = AT_STRIPE + 6;

/// A stripe of none, for a finding that no stripe covers.
pub const NO_STRIPE: u32 = u32::MAX;

/// The name of place `table` in logs and answers.
pub fn place_name(table: u8) -> &'static str {
    match table {
        AT_STRIPE => "stripe",
        AT_FILE_BUCKET => "file_bucket",
        AT_GRANT_BUCKET => "grant_bucket",
        AT_COOKIE_BUCKET => "cookie_bucket",
        AT_RECORD_BUCKET => "record_bucket",
        AT_BLOCK => "fixed_block",
        AT_INBOX => "inbox",
        table if (table as usize) < TABLES => TABLE_NAMES[table as usize],
        _ => "unknown",
    }
}

/// One finding. It names its check, its place (a slot of a table with its
/// generation, or a place from AT_STRIPE up), the stripe that covers it,
/// the value expected and the value found, and the file if it has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub check: Check,
    /// What the check looked at, such as "open_count" or a rule.
    pub what: &'static str,
    pub table: u8,
    pub slot: u32,
    pub gen: u32,
    pub stripe: u32,
    pub expected: u64,
    pub found: u64,
    pub file: Option<FileId>,
    /// A stored path of one of the file's opens, if one has a path.
    pub path: Vec<u8>,
}

/// A finding's place, which keys it in tnlockd. A finding heals when its
/// slot's generation moves on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FindingKey {
    pub check: Check,
    pub what: &'static str,
    pub table: u8,
    pub slot: u32,
    pub stripe: u32,
}

impl Finding {
    pub fn new(check: Check, what: &'static str, table: u8, slot: u32) -> Finding {
        Finding {
            check,
            what,
            table,
            slot,
            gen: 0,
            stripe: NO_STRIPE,
            expected: 0,
            found: 0,
            file: None,
            path: Vec::new(),
        }
    }

    pub fn gen(mut self, gen: u32) -> Finding {
        self.gen = gen;
        self
    }

    pub fn stripe(mut self, stripe: u32) -> Finding {
        self.stripe = stripe;
        self
    }

    pub fn values(mut self, expected: u64, found: u64) -> Finding {
        self.expected = expected;
        self.found = found;
        self
    }

    pub fn file(mut self, file: FileId) -> Finding {
        self.file = Some(file);
        self
    }

    pub fn key(&self) -> FindingKey {
        FindingKey {
            check: self.check,
            what: self.what,
            table: self.table,
            slot: self.slot,
            stripe: self.stripe,
        }
    }

    /// Does the finding cross locks, so that it counts only once two passes
    /// find it with the same generations?
    pub fn needs_confirming(&self) -> bool {
        self.check == Check::Cross
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "{} {}: {} {}",
            self.check.name(),
            self.what,
            place_name(self.table),
            self.slot
        )?;
        if (self.table as usize) < TABLES {
            write!(out, " gen {}", self.gen)?;
        }
        if self.stripe != NO_STRIPE {
            write!(out, " stripe {}", self.stripe)?;
        }
        write!(out, ", expected {} found {}", self.expected, self.found)?;
        if let Some(file) = self.file {
            write!(out, ", file {}:{}:{}:{}", file.fsid, file.ino, file.gen, file.stream)?;
            if file.pad != 0 {
                write!(out, " pad {}", file.pad)?;
            }
        }
        if !self.path.is_empty() {
            write!(out, ", path {}", String::from_utf8_lossy(&self.path).escape_debug())?;
        }
        Ok(())
    }
}
