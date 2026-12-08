// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnlockd's watch on datasets (ARCHITECTURE.DAEMON.md, Watching
//! datasets). When the mount table shows that an fsid's last mount went
//! (datasets.rs), it revokes the fsid's grants and orphans
//! (tnl_fsid_revoke, SPEC S11.6). Only fsids with state are revoked. Each
//! revoke is logged, and a failed one is tried again. A rollback or a
//! receive keeps a dataset mounted, so whoever runs one revokes after it
//! (tnlockctl revoke).

use crate::datasets::{fsid_str, Counts, Tally};
use crate::ops::{Server, STEP};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tnl_core::abi::*;

const REVOKE_BOTH: u32 = REVOKE_GRANTS | REVOKE_ORPHANS;

/// An fsid whose last mount went, to revoke if it has state.
pub struct Pend {
    name: Vec<u8>,
    /// Failed revokes so far, and when to try again.
    tries: u32,
    due: Option<Instant>,
}

/// How many times a revoke is tried. The wait between tries starts at a
/// second and doubles.
pub const TRIES: u32 = 6;

/// The fsids to revoke once a walk tells which have state, and the
/// revokes that failed, to be tried again.
#[derive(Default)]
pub struct Revokes {
    pend: BTreeMap<u64, Pend>,
}

impl Revokes {
    /// Adds fsid `fsid` of dataset `name`, whose last mount went. An fsid
    /// already pending stays as it is.
    pub fn add(&mut self, fsid: u64, name: &[u8]) {
        self.pend.entry(fsid).or_insert_with(|| Pend { name: name.to_vec(), tries: 0, due: None });
    }

    pub fn is_empty(&self) -> bool {
        self.pend.is_empty()
    }

    pub fn due(&self, now: Instant) -> bool {
        self.pend.values().any(|p| p.due.is_none_or(|d| d <= now))
    }

    /// When the next one waiting to be tried again is due.
    pub fn next(&self) -> Option<Instant> {
        self.pend.values().filter_map(|p| p.due).min()
    }

    /// Settles the due fsids with `state` from a walk made since they were
    /// added. An fsid without state needs nothing. An fsid that `mounted`
    /// finds mounted again is left alone. `revoke` revokes the rest. A
    /// failed revoke is tried again later, up to TRIES times. It returns the
    /// lines to log.
    pub fn settle(
        &mut self,
        state: &BTreeMap<u64, Counts>,
        now: Instant,
        mounted: &mut dyn FnMut(u64) -> bool,
        revoke: &mut dyn FnMut(u64) -> Result<RevokeRes, i32>,
    ) -> Vec<String> {
        let mut log = Vec::new();
        let due: Vec<u64> = self
            .pend
            .iter()
            .filter(|(_, pending)| pending.due.is_none_or(|d| d <= now))
            .map(|(&fsid, _)| fsid)
            .collect();
        for fsid in due {
            let pending = self.pend.get_mut(&fsid).unwrap();
            let what = format!("dataset {} fsid {}", shown(&pending.name), fsid_str(fsid));
            if !state.get(&fsid).is_some_and(|c| c.files > 0) {
                self.pend.remove(&fsid);
                continue;
            }
            if mounted(fsid) {
                log.push(format!("tnlockd: {} is mounted again: not revoked", what));
                self.pend.remove(&fsid);
                continue;
            }
            match revoke(fsid) {
                Ok(revoked) => {
                    log.push(format!(
                        "tnlockd: revoke on unmount: {}: {} grants, {} orphans",
                        what, revoked.grants, revoked.orphans
                    ));
                    self.pend.remove(&fsid);
                }
                Err(status) => {
                    pending.tries += 1;
                    let err = crate::api::strerror(status);
                    if pending.tries >= TRIES {
                        log.push(format!(
                            "tnlockd: WARNING: revoke on unmount of {} failed {} times ({}): \
                             given up",
                            what, pending.tries, err
                        ));
                        self.pend.remove(&fsid);
                    } else {
                        let wait = Duration::from_secs(1 << (pending.tries - 1));
                        log.push(format!(
                            "tnlockd: revoke on unmount of {} failed ({}): again in {} s",
                            what,
                            err,
                            wait.as_secs()
                        ));
                        pending.due = Some(now + wait);
                    }
                }
            }
        }
        log
    }
}

pub struct Watch {
    on: bool,
    revokes: Revokes,
    /// The walk that tells which pending fsids have state.
    walk: Option<Tally>,
}

fn shown(name: &[u8]) -> String {
    if name.is_empty() {
        "-".into()
    } else {
        String::from_utf8_lossy(name).into_owned()
    }
}

impl Watch {
    /// With `on` false, it watches nothing.
    pub fn new(on: bool) -> Watch {
        Watch { on, revokes: Revokes::default(), walk: None }
    }

    /// Takes the fsids whose last mount went, to revoke if they have state.
    pub fn unmounted(&mut self, gone: BTreeMap<u64, Vec<u8>>) {
        if !self.on {
            return;
        }
        for (fsid, name) in gone {
            self.revokes.add(fsid, &name);
        }
    }

    /// Milliseconds until a revoke that failed is tried again, if any.
    pub fn timeout_ms(&self) -> Option<i32> {
        self.revokes
            .next()
            .map(|i| i.saturating_duration_since(Instant::now()).as_millis() as i32 + 1)
    }

    /// Takes one turn. It walks the next slice, and once the walk is done,
    /// makes the revokes it allows. It returns true while a walk is under
    /// way.
    pub fn step(&mut self, server: &Server) -> bool {
        if !self.on {
            return false;
        }
        if self.walk.is_none() && self.revokes.due(Instant::now()) {
            self.walk = Some(Tally::new());
        }
        let Some(tally) = self.walk.as_mut() else {
            return false;
        };
        match tally.step(server.ctx, STEP) {
            Ok(false) => return true,
            Ok(true) => {
                let tally = self.walk.take().unwrap();
                let names = server.names;
                let log = self.revokes.settle(
                    &tally.by,
                    Instant::now(),
                    &mut |f| names.borrow_mut().mounted(f),
                    &mut |f| server.ctx.fsid_revoke(f, REVOKE_BOTH),
                );
                for line in log {
                    eprintln!("{}", line);
                }
            }
            Err(err) => {
                eprintln!("tnlockd: walk for the watch: {}", crate::api::strerror(err));
                self.walk = None;
            }
        }
        false
    }
}
