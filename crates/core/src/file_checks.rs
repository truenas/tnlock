// SPDX-License-Identifier: LGPL-3.0-or-later
//! The checks of a group of file buckets, which the test checker
//! (check.rs) and tnlockd's scrub (scrub.rs) share: the bucket chains,
//! where each file is, the lists of each file with their back-links, and
//! its counts. The caller holds the group's stripe. A broken chain gives one
//! finding, and the checks that would count its members are left out, so
//! that one fault gives one finding.

use crate::abi::*;
use crate::chains::{Chain, Step, Tally, Walk};
use crate::engine::Engine;
use crate::findings::*;
use crate::layout::*;
use crate::platform::Platform;
use std::sync::atomic::Ordering::Relaxed;

/// What a member of a file's list holds of its links.
struct Member {
    state: u32,
    owner: u32,
    prev: u32,
    next: u32,
}

/// The names of a file's list in findings.
struct ListNames {
    list: &'static str,
    owner: &'static str,
    prev: &'static str,
}

const OPENS: ListNames = ListNames { list: "opens", owner: "open's file", prev: "open's prev" };
const GRANTS: ListNames = ListNames { list: "grants", owner: "grant's file", prev: "grant's prev" };
const LOCKS: ListNames = ListNames { list: "locks", owner: "lock's file", prev: "lock's prev" };
const WAITERS: ListNames =
    ListNames { list: "waiters", owner: "waiter's file", prev: "waiter's prev" };
const HOLDS: ListNames = ListNames { list: "holds", owner: "hold's file", prev: "hold's prev" };
const SPARES: ListNames = ListNames { list: "spares", owner: "spare's file", prev: "spare's prev" };

/// What the check of a file found that the group's checks use.
#[derive(Clone, Copy)]
pub(crate) struct Seen {
    file: u32,
    id: FileId,
    flags: u32,
    /// The opens were walked whole.
    opens_sound: bool,
    /// It has an open, live or orphan.
    opened: bool,
}

/// The counts that a walk of a file's opens makes.
#[derive(Default)]
struct OpenCounts {
    opens: u32,
    orphans: u32,
    io_opens: u32,
    holds: u32,
    with_access: [u32; ACCESS_KINDS],
    not_sharing: [u32; ACCESS_KINDS],
    windows: bool,
}

/// The counts that a walk of a file's grants makes.
#[derive(Default)]
struct GrantCounts {
    grants: u32,
    caching: u32,
    write_grants: u32,
    recalls: u32,
    breaking: u32,
    orphan_grants: u32,
    spares: u32,
}

impl<P: Platform> Engine<P> {
    /// Checks the files of bucket group `group`: the bucket chains, where
    /// each file is, its lists with their back-links, and its counts. These
    /// are levels 1 to 3 of the scrub. The caller holds the group's stripe,
    /// or nothing else runs. It returns how many files it checked.
    pub fn check_group(&self, group: u32, tally: &mut Tally, out: &mut Vec<Finding>) -> usize {
        let first = group * self.layout.group_buckets;
        let stripe = self.bucket_stripe(first);
        let first_finding = out.len();
        tally.group.clear();
        for bucket in first..first + self.layout.group_buckets {
            let mut files = std::mem::take(&mut tally.files);
            files.clear();
            if self.bucket_chain(stripe, bucket, &mut files, out) {
                for &file in &files {
                    let seen = self.check_file(stripe, file, tally, out);
                    tally.group.push(seen);
                }
            }
            tally.files = files;
        }
        self.check_delete_waits(stripe, tally, out);
        self.add_paths(tally, &mut out[first_finding..]);
        tally.group.len()
    }

    /// Walks the chain of file bucket `bucket` into `files`. Each slot on it
    /// is a file in use, whose id hashes to the bucket and whose `bucket`
    /// names it. It returns false, with a finding, if not.
    fn bucket_chain(
        &self,
        stripe: u32,
        bucket: u32,
        files: &mut Vec<u32>,
        out: &mut Vec<Finding>,
    ) -> bool {
        let chain = Chain {
            what: "files",
            head: self.fbucket(bucket).load(Relaxed),
            holder: (AT_FILE_BUCKET, bucket),
            stripe,
            file: None,
            loop_first: true,
        };
        let check = |file: u32, _: &mut Vec<Finding>| {
            let file_slot = self.file(file);
            let state = file_slot.header.load_state(Relaxed);
            if state != SLOT_USED {
                let finding = self.at_slot(Check::State, "file's state", TABLE_FILE, file);
                return Some(finding.values(SLOT_USED as u64, state as u64));
            }
            let id = file_slot.id.get();
            let hashed = self.file_place(&id).0;
            let named = file_slot.bucket.load(Relaxed);
            let (what, found) = if hashed != bucket {
                ("file's id", hashed)
            } else if named != bucket {
                ("file's bucket", named)
            } else {
                files.push(file);
                return None;
            };
            let finding = self.at_slot(Check::Place, what, TABLE_FILE, file);
            Some(finding.values(bucket as u64, found as u64).file(id))
        };
        let next = |file: u32| self.file(file).next.load(Relaxed);
        self.check_chain(&chain, |link| (TABLE_FILE, link), next, check, out)
    }

    /// Walks list `names` of file `file`, slots of table `table` from `head`.
    /// Each member is in use, names the file and names the member before it.
    /// The members go to `members`. It returns false, with one finding, if
    /// the list is broken.
    #[allow(clippy::too_many_arguments)]
    fn walk_list(
        &self,
        file: u32,
        stripe: u32,
        names: &ListNames,
        table: usize,
        head: u32,
        links: impl Fn(u32) -> Member,
        members: &mut Vec<u32>,
        out: &mut Vec<Finding>,
    ) -> bool {
        members.clear();
        let chain = Chain {
            what: names.list,
            head,
            holder: (TABLE_FILE as u8, file),
            stripe,
            file: Some(self.file(file).id.get()),
            loop_first: true,
        };
        let mut prev = 0u32;
        let check = |slot: u32, _: &mut Vec<Finding>| {
            let member = links(slot);
            let (check, what, expected, found) = if member.state != SLOT_USED {
                (Check::State, names.list, SLOT_USED, member.state)
            } else if member.owner != file {
                (Check::BackLink, names.owner, file, member.owner)
            } else if member.prev != prev {
                (Check::BackLink, names.prev, prev, member.prev)
            } else {
                members.push(slot);
                prev = slot;
                return None;
            };
            let finding = self.at_slot(check, what, table, slot);
            Some(finding.values(expected as u64, found as u64))
        };
        self.check_chain(&chain, |link| (table, link), |slot| links(slot).next, check, out)
    }

    /// Walks a name chain (TABLE_NAME) from `head`, which slot `owner` of
    /// table `table` holds, as an open keeps its long names and a file its
    /// delete's path. It returns false, with a finding, if a link is past
    /// the table, the chain loops, or a slot is not in use.
    #[allow(clippy::too_many_arguments)]
    fn name_chain(
        &self,
        what: &'static str,
        head: u32,
        table: usize,
        owner: u32,
        stripe: u32,
        id: FileId,
        out: &mut Vec<Finding>,
    ) -> bool {
        let chain = Chain {
            what,
            head,
            holder: (table as u8, owner),
            stripe,
            file: Some(id),
            loop_first: false,
        };
        let check = |slot: u32, _: &mut Vec<Finding>| {
            let state = self.slot_hdr(TABLE_NAME, slot).load_state(Relaxed);
            (state != SLOT_USED).then(|| {
                let finding = self.at_slot(Check::State, what, TABLE_NAME, slot);
                finding.values(SLOT_USED as u64, state as u64)
            })
        };
        let next = |slot: u32| self.name_s(slot).next.load(Relaxed);
        self.check_chain(&chain, |link| (TABLE_NAME, link), next, check, out)
    }

    /// Checks file `file`, whose bucket chain was sound: its lists, their
    /// back-links, its counts and its rules. Each list is walked once.
    fn check_file(
        &self,
        stripe: u32,
        file: u32,
        tally: &mut Tally,
        out: &mut Vec<Finding>,
    ) -> Seen {
        let file_slot = self.file(file);
        let id = file_slot.id.get();
        let at = |check: Check, what: &'static str, table: usize, slot: u32| {
            self.at_slot(check, what, table, slot).stripe(stripe).file(id)
        };
        let flags = file_slot.flags.load(Relaxed);

        let mut opens = std::mem::take(&mut tally.opens);
        let opens_sound = self.walk_list(
            file,
            stripe,
            &OPENS,
            TABLE_OPEN,
            file_slot.opens.load(Relaxed),
            |open| {
                let open_slot = self.open_s(open);
                Member {
                    state: open_slot.header.load_state(Relaxed),
                    owner: open_slot.file.load(Relaxed),
                    prev: open_slot.prev.load(Relaxed),
                    next: open_slot.next.load(Relaxed),
                }
            },
            &mut opens,
            out,
        );
        let mut counts = OpenCounts::default();
        tally.open_grants.clear();
        tally.open_locks.clear();
        if opens_sound {
            for &open in &opens {
                self.check_open(stripe, file, open, &mut counts, tally, out);
            }
            tally.open_grants.sort_unstable();
            tally.open_locks.sort_unstable();
            let counted = [
                ("open_count", counts.opens, file_slot.open_count.load(Relaxed)),
                ("orphan_count", counts.orphans, file_slot.orphan_count.load(Relaxed)),
                ("io_open_count", counts.io_opens, file_slot.io_open_count.load(Relaxed)),
                (
                    "with_access read",
                    counts.with_access[0],
                    file_slot.with_access[READ_INDEX].load(Relaxed),
                ),
                (
                    "with_access write",
                    counts.with_access[1],
                    file_slot.with_access[WRITE_INDEX].load(Relaxed),
                ),
                (
                    "with_access delete",
                    counts.with_access[2],
                    file_slot.with_access[DELETE_INDEX].load(Relaxed),
                ),
                (
                    "not_sharing read",
                    counts.not_sharing[0],
                    file_slot.not_sharing[READ_INDEX].load(Relaxed),
                ),
                (
                    "not_sharing write",
                    counts.not_sharing[1],
                    file_slot.not_sharing[WRITE_INDEX].load(Relaxed),
                ),
                (
                    "not_sharing delete",
                    counts.not_sharing[2],
                    file_slot.not_sharing[DELETE_INDEX].load(Relaxed),
                ),
            ];
            for (what, expected, found) in counted {
                if expected != found {
                    out.push(
                        at(Check::Count, what, TABLE_FILE, file)
                            .values(expected as u64, found as u64),
                    );
                }
            }
            // S3.5: a deleting file waits for its finish, with no Windows
            // open.
            if flags & FILE_DELETING != 0 && (flags & FILE_DELETE_PENDING == 0 || counts.windows) {
                out.push(
                    at(
                        Check::Rule,
                        "deleting, but not delete pending without Windows opens",
                        TABLE_FILE,
                        file,
                    )
                    .values(0, flags as u64),
                );
            }
        }
        // A stream's slot has the stream flag, and no other has it.
        if (id.stream != 0) != (flags & FILE_STREAM != 0) {
            out.push(
                at(Check::Rule, "stream flag", TABLE_FILE, file).values(id.stream, flags as u64),
            );
        }
        // S3.5: an owner's end passes on every delete it holds, and nothing
        // finishes a delete left with an owner that has ended.
        let (holder, holder_gen) =
            (file_slot.holder.load(Relaxed), file_slot.holder_gen.load(Relaxed));
        if flags & FILE_DELETING != 0
            && (holder == 0
                || holder > self.layout.max_procs
                || self.proc_slot(holder).gen.load(Relaxed) != holder_gen
                || self.proc_slot(holder).state.load(Relaxed) == PROC_FREE)
        {
            out.push(
                at(Check::Cross, "deleting for an owner that has ended", TABLE_FILE, file)
                    .values(holder_gen as u64, (holder as u64) << 32 | holder_gen as u64),
            );
        }
        // S3.8: a slot whose id no file has is a name's reservation. It
        // stays reserved until it goes, holds no state of a file, and
        // belongs to a live context.
        if (id.pad != 0) != (flags & FILE_RESERVED != 0)
            || flags & FILE_RESERVED != 0
                && (file_slot.opens.load(Relaxed) != 0
                    || file_slot.grants.load(Relaxed) != 0
                    || file_slot.locks.load(Relaxed) != 0
                    || file_slot.holds.load(Relaxed) != 0
                    || flags & FILE_DELETE_PENDING != 0)
        {
            out.push(
                at(
                    Check::Rule,
                    "a reservation with state of a file, or a file reserved",
                    TABLE_FILE,
                    file,
                )
                .values(id.pad as u64, flags as u64),
            );
        }
        if flags & FILE_RESERVED != 0 && !self.ctx_live(holder, holder_gen) {
            out.push(
                at(Check::Cross, "reserved by a context that has ended", TABLE_FILE, file)
                    .values(holder_gen as u64, (holder as u64) << 32 | holder_gen as u64),
            );
        }
        let delete_path = file_slot.delete_path.load(Relaxed);
        if delete_path != 0 {
            self.name_chain("delete path", delete_path, TABLE_FILE, file, stripe, id, out);
        }

        let spare_grants = self.check_grants(stripe, file, opens_sound, tally, out);
        let locks_sound = self.check_locks(stripe, file, opens_sound, tally, out);
        if opens_sound && locks_sound {
            // S7.10: a close removes an open's locks only while the open
            // counts some.
            for &open in &opens {
                let held = match tally.open_locks.binary_search_by_key(&open, |&(each, _)| each) {
                    Ok(at_open) => tally.open_locks[at_open].1,
                    Err(_) => 0,
                };
                let counted = self.open_s(open).lock_count.load(Relaxed);
                if held != counted {
                    out.push(
                        at(Check::Count, "open's lock_count", TABLE_OPEN, open)
                            .values(held as u64, counted as u64),
                    );
                }
            }
        }

        let mut members = std::mem::take(&mut tally.members);
        let waiters_sound = self.walk_list(
            file,
            stripe,
            &WAITERS,
            TABLE_WAITER,
            file_slot.waiters.load(Relaxed),
            |node| self.node_links(node),
            &mut members,
            out,
        );
        if waiters_sound && members.len() as u32 != file_slot.waiter_count.load(Relaxed) {
            out.push(
                at(Check::Count, "waiter_count", TABLE_FILE, file)
                    .values(members.len() as u64, file_slot.waiter_count.load(Relaxed) as u64),
            );
        }
        let holds_sound = self.walk_list(
            file,
            stripe,
            &HOLDS,
            TABLE_WAITER,
            file_slot.holds.load(Relaxed),
            |node| self.node_links(node),
            &mut members,
            out,
        );
        if holds_sound {
            for &node in &members {
                let kind = self.waiter(node).kind.load(Relaxed);
                if kind != NODE_HOLD {
                    out.push(
                        at(Check::Rule, "a hold that is no hold node", TABLE_WAITER, node)
                            .values(NODE_HOLD as u64, kind as u64),
                    );
                }
            }
        }
        // S4.11: the file counts the opens that hold and its waits' holds.
        if opens_sound && holds_sound {
            let holds = counts.holds + members.len() as u32;
            if holds != file_slot.hold_count.load(Relaxed) {
                out.push(
                    at(Check::Count, "hold_count", TABLE_FILE, file)
                        .values(holds as u64, file_slot.hold_count.load(Relaxed) as u64),
                );
            }
        }
        // S4.12: a directory keeps one spare node for each lease marked so.
        let spares_sound = self.walk_list(
            file,
            stripe,
            &SPARES,
            TABLE_WAITER,
            file_slot.spares.load(Relaxed),
            |node| self.node_links(node),
            &mut members,
            out,
        );
        if spares_sound {
            for &node in &members {
                let kind = self.waiter(node).kind.load(Relaxed);
                if kind != NODE_SPARE {
                    out.push(
                        at(Check::Rule, "a spare that is no spare node", TABLE_WAITER, node)
                            .values(NODE_SPARE as u64, kind as u64),
                    );
                }
            }
            if let Some(marked) = spare_grants {
                if marked != members.len() as u32 {
                    out.push(
                        at(Check::Count, "spares", TABLE_FILE, file)
                            .values(marked as u64, members.len() as u64),
                    );
                }
            }
        }
        tally.members = members;
        tally.opens = opens;
        Seen { file, id, flags, opens_sound, opened: counts.opens != 0 }
    }

    /// The links of waiter, hold or spare node `node`.
    fn node_links(&self, node: u32) -> Member {
        let node_slot = self.waiter(node);
        Member {
            state: node_slot.header.load_state(Relaxed),
            owner: node_slot.file.load(Relaxed),
            prev: node_slot.prev.load(Relaxed),
            next: node_slot.next.load(Relaxed),
        }
    }

    /// Is context (ctx, gen) in use? It reads as `ctx_valid` does, state
    /// first, with no refusal counted for a context past the table.
    fn ctx_live(&self, ctx: u32, gen: u32) -> bool {
        self.valid_idx(TABLE_CTX, ctx)
            && self.ctx_s(ctx).header.state.load(std::sync::atomic::Ordering::Acquire) == SLOT_USED
            && self.ctx_s(ctx).header.gen.load(Relaxed) == gen
    }

    /// Counts open `open` of file `file` into `counts`, and checks its
    /// rules, its names and its grant.
    fn check_open(
        &self,
        stripe: u32,
        file: u32,
        open: u32,
        counts: &mut OpenCounts,
        tally: &mut Tally,
        out: &mut Vec<Finding>,
    ) {
        let open_slot = self.open_s(open);
        let id = self.file(file).id.get();
        let at = |check: Check, what: &'static str| {
            self.at_slot(check, what, TABLE_OPEN, open).stripe(stripe).file(id)
        };
        let open_state = open_slot.open_state.load(Relaxed);
        counts.opens += 1;
        counts.orphans += (open_state & OPEN_STATE_ORPHAN != 0) as u32;
        if open_state & (OPEN_STATE_NFS4 | OPEN_STATE_LOCAL | OPEN_STATE_POSIX) == 0 {
            counts.windows = true;
        }
        // S3.7: an I/O open is never durable, so it is never an orphan, and
        // it has no grant.
        if open_state & OPEN_STATE_IO != 0 {
            counts.io_opens += 1;
            if open_state & OPEN_STATE_ORPHAN != 0 || open_slot.grant.load(Relaxed) != 0 {
                out.push(
                    at(Check::Rule, "an I/O open that is an orphan or has a grant")
                        .values(0, open_state as u64),
                );
            }
        }
        let access = open_slot.access.load(Relaxed) as u32;
        if access != 0 {
            let share = open_slot.share.load(Relaxed) as u32;
            for bit in 0..ACCESS_KINDS {
                counts.with_access[bit] += (access & (1 << bit) != 0) as u32;
                counts.not_sharing[bit] += (share & (1 << bit) == 0) as u32;
            }
        }
        // S4.11: an orphan holds nothing, and only an open that holds keeps
        // the bits of a break hold.
        if open_state & OPEN_STATE_HOLD != 0 {
            counts.holds += 1;
            if open_state & OPEN_STATE_ORPHAN != 0 {
                out.push(at(Check::Rule, "an orphan that holds").values(0, open_state as u64));
            }
        } else if open_state & OPEN_STATE_IO == 0 && open_slot.io_offset.load(Relaxed) != 0 {
            out.push(
                at(Check::Rule, "break hold bits on an open that does not hold")
                    .values(0, open_slot.io_offset.load(Relaxed)),
            );
        }
        let chain = self.names_chain(open);
        let names_sound =
            chain == 0 || self.name_chain("open's names", chain, TABLE_OPEN, open, stripe, id, out);
        // S11.1: a cut path ends at a `/`, so it names a directory above the
        // open and never a file.
        if names_sound && self.path_cut(open) {
            tally.names.clear();
            let (path_len, _) = self.names_read(0, open, &mut tally.names);
            if tally.names[..path_len as usize].last() != Some(&b'/') {
                out.push(at(Check::Rule, "a cut path that ends inside a name").values(
                    b'/' as u64,
                    tally.names[..path_len as usize].last().copied().unwrap_or(0) as u64,
                ));
            }
        }
        let grant = open_slot.grant.load(Relaxed);
        if grant != 0 {
            if grant >= self.counts[TABLE_GRANT] {
                out.push(
                    at(Check::Link, "open's grant")
                        .values(self.counts[TABLE_GRANT] as u64, grant as u64),
                );
            } else {
                let grant_slot = self.grant(grant);
                if grant_slot.file.load(Relaxed) != file
                    || grant_slot.lease.get() != open_slot.lease.get()
                    || grant_slot.client.get() != open_slot.client.get()
                {
                    out.push(
                        at(Check::Rule, "an open that names a grant of another key")
                            .values(file as u64, grant_slot.file.load(Relaxed) as u64),
                    );
                }
                tally.open_grants.push(grant);
            }
        }
        tally.open_locks.push((open, 0));
    }

    /// Checks the grants of file `file`: their list, their counts, their
    /// states and their places in the grant hash chains. It gives the
    /// number of leases marked GRANT_FLAG_SPARE, or None if the list is
    /// broken.
    fn check_grants(
        &self,
        stripe: u32,
        file: u32,
        opens_sound: bool,
        tally: &mut Tally,
        out: &mut Vec<Finding>,
    ) -> Option<u32> {
        let file_slot = self.file(file);
        let id = file_slot.id.get();
        let at = |check: Check, what: &'static str, table: usize, slot: u32| {
            self.at_slot(check, what, table, slot).stripe(stripe).file(id)
        };
        let mut grants = std::mem::take(&mut tally.members);
        let sound = self.walk_list(
            file,
            stripe,
            &GRANTS,
            TABLE_GRANT,
            file_slot.grants.load(Relaxed),
            |grant| {
                let grant_slot = self.grant(grant);
                Member {
                    state: grant_slot.header.load_state(Relaxed),
                    owner: grant_slot.file.load(Relaxed),
                    prev: grant_slot.prev.load(Relaxed),
                    next: grant_slot.next.load(Relaxed),
                }
            },
            &mut grants,
            out,
        );
        if !sound {
            tally.members = grants;
            return None;
        }
        let mut counts = GrantCounts::default();
        for &grant in &grants {
            let grant_slot = self.grant(grant);
            let (state, grant_flags) =
                (grant_slot.state.load(Relaxed), grant_slot.flags.load(Relaxed));
            counts.grants += 1;
            counts.caching += (state != 0) as u32;
            counts.write_grants += (state & CACHE_WRITE != 0) as u32;
            counts.recalls += (grant_flags & GRANT_FLAG_RECALL != 0) as u32;
            counts.breaking += (grant_flags & GRANT_FLAG_BREAKING != 0) as u32;
            counts.orphan_grants += (grant_flags & GRANT_FLAG_ORPHAN != 0) as u32;
            counts.spares += (grant_flags & GRANT_FLAG_SPARE != 0) as u32;
            // S6.8: only a recall grant is persistent, and an orphan grant
            // has no opens and no home. The file's deadline comes no later
            // than its expiry.
            if grant_flags & GRANT_FLAG_PERSIST != 0
                && (grant_flags & GRANT_FLAG_RECALL == 0
                    || grant_slot.durable_ms.load(Relaxed) == 0)
                || grant_flags & GRANT_FLAG_ORPHAN != 0
                    && (grant_flags & GRANT_FLAG_PERSIST == 0
                        || grant_slot.open_count.load(Relaxed) != 0
                        || grant_slot.home.load(Relaxed) != 0
                        || file_slot.deadline.load(Relaxed) == 0
                        || file_slot.deadline.load(Relaxed) > self.grant_expiry(grant_slot))
            {
                out.push(
                    at(Check::Rule, "a bad orphan grant", TABLE_GRANT, grant)
                        .values(0, grant_flags as u64),
                );
            }
            if opens_sound {
                let start = tally.open_grants.partition_point(|&each| each < grant);
                let end = tally.open_grants.partition_point(|&each| each <= grant);
                let users = (end - start) as u32;
                if users != grant_slot.open_count.load(Relaxed) {
                    out.push(
                        at(Check::Count, "grant's open_count", TABLE_GRANT, grant)
                            .values(users as u64, grant_slot.open_count.load(Relaxed) as u64),
                    );
                } else if users == 0
                    && (grant_flags & GRANT_FLAG_RECALL == 0
                        || (state == 0 && grant_flags & GRANT_FLAG_BREAKING == 0))
                {
                    // S4.8: without opens, only a recall grant that holds
                    // something or is in a break stays.
                    out.push(
                        at(Check::Rule, "a grant without opens", TABLE_GRANT, grant)
                            .values(0, grant_flags as u64),
                    );
                }
            }
            // In a break, break_to is within sent, sent is within state, and
            // break_to is below state (S4.3, S4.5).
            let (break_to, sent) =
                (grant_slot.break_to.load(Relaxed), grant_slot.sent.load(Relaxed));
            if grant_flags & GRANT_FLAG_BREAKING != 0
                && (break_to & !sent != 0 || sent & !state != 0 || break_to == state)
            {
                out.push(
                    at(
                        Check::Rule,
                        "a break whose target is not within what it sent and holds",
                        TABLE_GRANT,
                        grant,
                    )
                    .values(state as u64, (break_to as u64) << 32 | sent as u64),
                );
            }
            // A break keeps the state that it began from, which holds the
            // state, since acks only lower it. Out of a break there is none
            // (S4.9).
            let began = (grant_flags & GRANT_FROM_MASK) >> GRANT_FROM_SHIFT;
            if grant_flags & GRANT_FLAG_BREAKING != 0 && state & !began != 0
                || grant_flags & GRANT_FLAG_BREAKING == 0 && began != 0
            {
                out.push(
                    at(Check::Rule, "a break's first state that does not hold", TABLE_GRANT, grant)
                        .values(state as u64, began as u64),
                );
            }
            let recall = grant_flags & GRANT_FLAG_RECALL != 0;
            let (client, lease) = (grant_slot.client.get(), grant_slot.lease.get());
            if self.grant_hashed(stripe, file, grant, &client, &lease, recall) == Some(false) {
                let bucket = self.grant_bucket(stripe, file, &client, &lease);
                out.push(
                    at(Check::Place, "grant not in its hash chain", TABLE_GRANT, grant)
                        .values(bucket as u64, 0),
                );
            }
        }
        let counted = [
            ("grant_count", counts.grants, file_slot.grant_count.load(Relaxed)),
            ("write_grant_count", counts.write_grants, file_slot.write_grant_count.load(Relaxed)),
            ("recall_count", counts.recalls, file_slot.recall_count.load(Relaxed)),
            ("breaking_count", counts.breaking, file_slot.breaking_count.load(Relaxed)),
            (
                "orphan_grant_count",
                counts.orphan_grants,
                file_slot.orphan_grant_count.load(Relaxed),
            ),
        ];
        for (what, expected, found) in counted {
            if expected != found {
                out.push(
                    at(Check::Count, what, TABLE_FILE, file).values(expected as u64, found as u64),
                );
            }
        }
        // A break without a hold skips the lock only on a file with neither
        // (S4.7).
        let holds = file_slot.holds.load(Relaxed);
        if file_slot.quiet.load(Relaxed) != 0 && (counts.caching != 0 || holds != 0) {
            out.push(
                at(Check::Rule, "a quiet file with caching or a wait hold", TABLE_FILE, file)
                    .values(counts.caching as u64, holds as u64),
            );
        }
        tally.members = grants;
        Some(counts.spares)
    }

    /// Is grant `grant` of file `file` in the hash chain of its key
    /// (find_grant)? None if that chain is broken, which the walk of the
    /// whole stripe reports.
    fn grant_hashed(
        &self,
        stripe: u32,
        file: u32,
        grant: u32,
        client: &Key,
        lease: &Key,
        recall: bool,
    ) -> Option<bool> {
        let count = self.counts[TABLE_GRANT];
        let mut walk = Walk::new();
        let mut link = self.gbucket(self.grant_bucket(stripe, file, client, lease)).load(Relaxed);
        let mut found = false;
        loop {
            match walk.to(link, link < count) {
                Step::End => return Some(found),
                Step::Loop(_) | Step::Out { .. } => return None,
                Step::At(slot) => {
                    let grant_slot = self.grant(slot);
                    // find_grant takes the first grant of the key.
                    if !found
                        && grant_slot.file.load(Relaxed) == file
                        && crate::grants::key_is(grant_slot, client, lease, recall)
                    {
                        if slot != grant {
                            return Some(false);
                        }
                        found = true;
                    }
                    link = grant_slot.home_next.load(Relaxed);
                }
            }
        }
    }

    /// Checks the locks of file `file`: their list, their opens and their
    /// counts. The opens' counts of locks go to `tally.open_locks`. It
    /// returns false if the list is broken.
    fn check_locks(
        &self,
        stripe: u32,
        file: u32,
        opens_sound: bool,
        tally: &mut Tally,
        out: &mut Vec<Finding>,
    ) -> bool {
        let file_slot = self.file(file);
        let id = file_slot.id.get();
        let at = |check: Check, what: &'static str, table: usize, slot: u32| {
            self.at_slot(check, what, table, slot).stripe(stripe).file(id)
        };
        let mut locks = std::mem::take(&mut tally.members);
        let sound = self.walk_list(
            file,
            stripe,
            &LOCKS,
            TABLE_LOCK,
            file_slot.locks.load(Relaxed),
            |lock| {
                let lock_slot = self.lock_s(lock);
                Member {
                    state: lock_slot.header.load_state(Relaxed),
                    owner: lock_slot.file.load(Relaxed),
                    prev: lock_slot.prev.load(Relaxed),
                    next: lock_slot.next.load(Relaxed),
                }
            },
            &mut locks,
            out,
        );
        if !sound {
            tally.members = locks;
            return false;
        }
        let mut all_sound = true;
        for &lock in &locks {
            let lock_open = self.lock_s(lock).open.load(Relaxed);
            if !self.valid_idx(TABLE_OPEN, lock_open) {
                out.push(
                    at(Check::Link, "lock's open", TABLE_LOCK, lock)
                        .values(self.counts[TABLE_OPEN] as u64, lock_open as u64),
                );
                all_sound = false;
                continue;
            }
            match tally.open_locks.binary_search_by_key(&lock_open, |&(open, _)| open) {
                Ok(at_open) => tally.open_locks[at_open].1 += 1,
                // A lock of an open that is not one of the file's opens.
                Err(_) if opens_sound => {
                    let open_slot = self.open_s(lock_open);
                    out.push(
                        at(
                            Check::Rule,
                            "a lock through an open that is not the file's",
                            TABLE_LOCK,
                            lock,
                        )
                        .values(file as u64, open_slot.file.load(Relaxed) as u64),
                    );
                    all_sound = false;
                }
                Err(_) => {}
            }
        }
        let lock_count = locks.len() as u32;
        // The I/O check sees at least the committed locks (S7.8).
        let seen = file_slot.header.aux.load(Relaxed);
        if seen < lock_count {
            out.push(
                at(Check::Count, "locks the I/O check sees", TABLE_FILE, file)
                    .values(lock_count as u64, seen as u64),
            );
        }
        if lock_count != file_slot.lock_count.load(Relaxed) {
            out.push(
                at(Check::Count, "lock_count", TABLE_FILE, file)
                    .values(lock_count as u64, file_slot.lock_count.load(Relaxed) as u64),
            );
        }
        // S10.7: every lock and every split is refused past the cap.
        if lock_count > self.layout.file_locks {
            out.push(
                at(Check::Rule, "more locks than the cap", TABLE_FILE, file)
                    .values(self.layout.file_locks as u64, lock_count as u64),
            );
        }
        tally.members = locks;
        all_sound
    }

    /// MS-FSA 2.1.5.5 ends a delete pending at a close. Phase 2 removes a
    /// stream at the close of its last open. Phase 3, as POSIX-FSA 2.1.4.2
    /// changes it, removes a file's name at a close that leaves no Windows
    /// open of the file or of its streams. A POSIX or LOCAL open may set
    /// delete pending, which needs only DELETE access (MS-FSA 2.1.5.15.3),
    /// and its own close then ends it. So a delete-pending stream waits
    /// while it has an open, and a file while it or one of its streams has
    /// one. With no open left, nothing would end the wait. A file and its
    /// streams are in one group, which `tally.group` holds.
    fn check_delete_waits(&self, stripe: u32, tally: &Tally, out: &mut Vec<Finding>) {
        for seen in &tally.group {
            if seen.flags & (FILE_DELETE_PENDING | FILE_DELETING) != FILE_DELETE_PENDING
                || !seen.opens_sound
                || seen.opened
            {
                continue;
            }
            let waits = if seen.flags & FILE_STREAM != 0 {
                Some(false)
            } else {
                let streams = tally.group.iter().filter(|other| {
                    other.id.stream != 0 && other.id.same_file(&seen.id) && other.file != seen.file
                });
                let mut waits = Some(false);
                for stream in streams {
                    if !stream.opens_sound {
                        waits = None;
                        break;
                    }
                    if stream.opened {
                        waits = Some(true);
                    }
                }
                waits
            };
            if waits == Some(false) {
                let finding = self.at_slot(
                    Check::Rule,
                    "delete pending with no open to wait for",
                    TABLE_FILE,
                    seen.file,
                );
                out.push(finding.stripe(stripe).file(seen.id).values(0, seen.flags as u64));
            }
        }
    }

    /// Gives each finding about a file of the group the stored path of one
    /// of the file's opens, when its opens were walked whole.
    fn add_paths(&self, tally: &mut Tally, findings: &mut [Finding]) {
        let mut last: Option<(FileId, Vec<u8>)> = None;
        for finding in findings {
            let Some(id) = finding.file else {
                continue;
            };
            if last.as_ref().is_none_or(|(last_id, _)| *last_id != id) {
                let seen = tally.group.iter().find(|seen| seen.id == id).copied();
                let path = match seen {
                    Some(seen) if seen.opens_sound => self.a_path(seen.file, tally),
                    _ => Vec::new(),
                };
                last = Some((id, path));
            }
            if let Some((_, path)) = &last {
                finding.path.clone_from(path);
            }
        }
    }

    /// A stored path of an open of file `file`, which no cut marks, or none.
    fn a_path(&self, file: u32, tally: &mut Tally) -> Vec<u8> {
        let count = self.counts[TABLE_OPEN];
        let mut walk = Walk::new();
        let mut link = self.file(file).opens.load(Relaxed);
        while let Step::At(open) = walk.to(link, link < count) {
            let open_slot = self.open_s(open);
            let lens = open_slot.name_lens.load(Relaxed);
            let chain = self.names_chain(open);
            if name_path_len(lens) != 0
                && lens & LENS_CUT == 0
                && (chain == 0
                    || self.name_chain(
                        "open's names",
                        chain,
                        TABLE_OPEN,
                        open,
                        NO_STRIPE,
                        FileId::default(),
                        &mut Vec::new(),
                    ))
            {
                tally.names.clear();
                let (path_len, _) = self.names_read(0, open, &mut tally.names);
                return tally.names[..path_len as usize].to_vec();
            }
            link = open_slot.next.load(Relaxed);
        }
        Vec::new()
    }
}
