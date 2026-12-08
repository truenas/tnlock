// SPDX-License-Identifier: LGPL-3.0-or-later
//! The requests tnlockd answers, each a JSON object. They are status,
//! opens, locks, records, stats, datasets, resolve, purge_orphan and
//! revoke, and tnlockd answers scrub itself (scrub.rs). When no daemon
//! answers, tnlockctl runs the same code in its own process, except revoke
//! and scrub. A listing's structs are read in its callback, where their
//! pointers are valid (S11.2).

use crate::api::{bytes, strerror, variant, Ctx};
use crate::datasets::{fsid_parse, fsid_str, Names, Tally};
use crate::json::{self, hex, Obj, Value};
use std::cell::RefCell;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use tnl_core::abi::*;

pub struct Server<'a> {
    pub ctx: &'a Ctx,
    pub region: &'a Path,
    /// tnlockd's pid, or None when tnlockctl answers itself.
    pub daemon: Option<i32>,
    /// The region's id when tnlockd keeps it as a memfd, handed out on a
    /// socket at `region`, or None for a region file.
    pub memfd: Option<u64>,
    /// The datasets of fsids.
    pub names: &'a RefCell<Names>,
}

pub const PAGE_ROWS: usize = 1000;
const PAGE_ROWS_MAX: usize = 100_000;

pub fn error(message: &str) -> String {
    Obj::new().bool("ok", false).str("error", message).done()
}

/// The error answer for a call that gave `status`, a TNL_* result or
/// -errno.
pub fn status_error(what: &str, status: i32) -> String {
    error(&format!("{}: {}", what, strerror(status)))
}

/// The message that refuses a shutdown while other processes are attached.
pub fn attached(pids: &[i32]) -> String {
    format!("{} processes are attached (pids {:?}); stop them, or use --force", pids.len(), pids)
}

/// Grant states and share modes as letters ("RWH", "RWD"), and "" for none.
pub fn cache_str(state: u32) -> String {
    [(CACHE_READ, 'R'), (CACHE_WRITE, 'W'), (CACHE_HANDLE, 'H')]
        .iter()
        .filter(|(b, _)| state & b != 0)
        .map(|&(_, c)| c)
        .collect()
}

pub fn share_str(share: u32) -> String {
    [(TNL_READ, 'R'), (TNL_WRITE, 'W'), (TNL_DELETE, 'D')]
        .iter()
        .filter(|(b, _)| share & b != 0)
        .map(|&(_, c)| c)
        .collect()
}

pub fn key_str(key: &Key) -> String {
    format!("{:016x}{:016x}", key.hi, key.lo)
}

/// The hex digits of a key, two u64 words.
const KEY_DIGITS: usize = 32;

/// Parses a key from 32 hex digits, high word first. Only ASCII digits
/// pass, since a string of 32 bytes but fewer characters would be split
/// inside a character, which panics.
pub fn key_parse(text: &str) -> Option<Key> {
    if text.len() != KEY_DIGITS || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(Key {
        hi: u64::from_str_radix(&text[..KEY_DIGITS / 2], 16).ok()?,
        lo: u64::from_str_radix(&text[KEY_DIGITS / 2..], 16).ok()?,
    })
}

fn open_flags(flags: u32) -> String {
    let names = [
        (OPEN_DELETE_ON_CLOSE, "delete_on_close"),
        (OPEN_DURABLE, "durable"),
        (OPEN_TRUNCATE, "truncate"),
        (OPEN_DIR, "dir"),
        (OPEN_PERSIST, "persist"),
        (OPEN_ALLOC, "alloc"),
        (OPEN_IO, "io"),
        (OPEN_POSIX, "posix"),
    ];
    let items: Vec<String> =
        names.iter().filter(|(b, _)| flags & b != 0).map(|(_, n)| format!("\"{}\"", n)).collect();
    json::array(&items)
}

/// The protocol of an open (S3.0).
fn kind_str(kind: u32) -> &'static str {
    match kind {
        KIND_SMB2 => "smb2",
        KIND_NFS4 => "nfs4",
        KIND_LOCAL => "local",
        _ => "?",
    }
}

/// Adds a file's id with every field (S2.1).
pub fn file_obj(object: &mut Obj, file_id: &FileId) {
    object
        .num("fsid", file_id.fsid)
        .num("ino", file_id.ino)
        .num("gen", file_id.gen)
        .num("stream", file_id.stream);
}

fn open_json(open: &OpenInfo) -> String {
    let mut object = Obj::new();
    file_obj(&mut object, &open.file);
    object.bytes("path", unsafe { bytes(&open.path) });
    if open.tag.len > 0 {
        object.bytes("tag", unsafe { bytes(&open.tag) });
    }
    if open.owner_tag.len > 0 {
        object.bytes("owner_tag", unsafe { bytes(&open.owner_tag) });
    }
    object
        .num("pid", open.pid)
        .num("id", open.id)
        .str("client", &key_str(&open.client))
        .str("lease", &key_str(&open.lease))
        .num("cookie", open.cookie)
        .num("access", open.access)
        .str("share", &share_str(open.share))
        .str("kind", kind_str(open.kind))
        .raw("flags", &open_flags(open.flags))
        .bool("orphan", open.info & OI_ORPHAN != 0)
        .bool("mine", open.info & OI_MINE != 0)
        .str("granted", &cache_str(open.granted))
        .num("epoch", open.epoch)
        .bool("breaking", open.info & OI_BREAKING != 0);
    if open.info & OI_BREAKING != 0 {
        object.str("break_to", &cache_str(open.break_to));
    }
    if open.info & OI_ORPHAN != 0 {
        object.num("expires_ms", open.expires_ms).num("durable_ms", open.durable_ms);
    }
    object.num("opened", open.opened).done()
}

fn lock_json(lock: &LockInfo, path: &[u8]) -> String {
    let mut object = Obj::new();
    file_obj(&mut object, &lock.file);
    object
        .bytes("path", path)
        .num("off", lock.off)
        .num("len", lock.len)
        .bool("exclusive", lock.flags & LK_EXCL != 0)
        .bool("posix", lock.kind == LOCK_POSIX)
        .num("owner", lock.owner)
        .num("open", lock.open)
        .num("pid", lock.pid);
    if lock.owner_tag.len > 0 {
        object.bytes("owner_tag", unsafe { bytes(&lock.owner_tag) });
    }
    object.done()
}

/// The cursor of a request. It must be exactly the words `cursor_str` gives
/// out. Any other length is refused.
fn cursor_of(req: &Value) -> Result<Cursor, String> {
    let mut cursor = Cursor::default();
    if let Some(text) = req.get("cursor").and_then(|v| v.as_str()) {
        let data = json::unhex(text)
            .filter(|data| data.len() == std::mem::size_of::<Cursor>())
            .ok_or("bad cursor")?;
        for (word, chunk) in cursor.words.iter_mut().zip(data.as_chunks().0) {
            *word = u64::from_be_bytes(*chunk);
        }
    }
    Ok(cursor)
}

fn cursor_str(cursor: &Cursor) -> String {
    let mut data = Vec::with_capacity(std::mem::size_of::<Cursor>());
    for word in cursor.words {
        data.extend_from_slice(&word.to_be_bytes());
    }
    hex(&data)
}

fn limit_of(req: &Value) -> usize {
    req.get("limit")
        .and_then(|v| v.as_u64())
        .map_or(PAGE_ROWS, |n| (n as usize).clamp(1, PAGE_ROWS_MAX))
}

/// One page of a walk, with the fields of JSON text in `leading` first and
/// then `items` under `key`. If the walk stopped because the callback
/// returned 1, the cursor of the next page comes too. Otherwise the cursor
/// is null.
fn page(
    leading: &[(&str, String)],
    key: &str,
    items: &[String],
    status: i32,
    cursor: &Cursor,
) -> String {
    match status {
        0 | 1 => {
            let mut object = Obj::new();
            object.bool("ok", true);
            for (name, value) in leading {
                object.raw(name, value);
            }
            object.raw(key, &json::array(items));
            if status == 1 {
                object.str("cursor", &cursor_str(cursor));
            } else {
                object.null("cursor");
            }
            object.done()
        }
        err => status_error("walk", err),
    }
}

fn opens(server: &Server, req: &Value) -> String {
    let mut cursor = match cursor_of(req) {
        Ok(given) => given,
        Err(err) => return error(&err),
    };
    let (limit, only_orphans) =
        (limit_of(req), req.get("orphans").and_then(|v| v.as_bool()).unwrap_or(false));
    let mut items = Vec::new();
    let status = server.ctx.forall(LIST_OPENS, &mut cursor, &mut |listing| {
        for i in 0..listing.info.opens as usize {
            let open = unsafe { &*listing.opens.add(i) };
            if !only_orphans || open.info & OI_ORPHAN != 0 {
                items.push(open_json(open));
            }
        }
        (items.len() >= limit) as i32
    });
    page(&[], "opens", &items, status, &cursor)
}

fn locks(server: &Server, req: &Value) -> String {
    let mut cursor = match cursor_of(req) {
        Ok(given) => given,
        Err(err) => return error(&err),
    };
    let limit = limit_of(req);
    let mut items = Vec::new();
    let status = server.ctx.forall(LIST_OPENS | LIST_LOCKS, &mut cursor, &mut |listing| {
        let opens =
            unsafe { std::slice::from_raw_parts(listing.opens, listing.info.opens as usize) };
        for i in 0..listing.info.locks as usize {
            let lock = unsafe { &*listing.locks.add(i) };
            let path = opens
                .iter()
                .find(|o| o.id == lock.open)
                .map_or(&[][..], |o| unsafe { bytes(&o.path) });
            items.push(lock_json(lock, path));
        }
        (items.len() >= limit) as i32
    });
    page(&[], "locks", &items, status, &cursor)
}

pub fn ns_of(value: Option<&Value>) -> Option<u32> {
    match value {
        None => Some(NS_SESSION),
        Some(Value::Str(text)) => match text.as_str() {
            "session" => Some(NS_SESSION),
            "share" => Some(NS_SHARE),
            number => number.parse().ok(),
        },
        Some(value) => value.as_u64().and_then(|number| u32::try_from(number).ok()),
    }
}

fn records(server: &Server, req: &Value) -> String {
    let mut cursor = match cursor_of(req) {
        Ok(given) => given,
        Err(err) => return error(&err),
    };
    let Some(ns) = ns_of(req.get("ns")) else {
        return error("bad ns");
    };
    let limit = limit_of(req);
    let mut items = Vec::new();
    let status = server.ctx.rec_forall(ns, &mut cursor, &mut |record| {
        let mut object = Obj::new();
        // The exact key is a 16-byte one or a file's id.
        if record.flags & REC_FILE != 0 {
            let mut file_object = Obj::new();
            file_obj(&mut file_object, &record.file);
            object.raw("file", &file_object.done());
        } else {
            object.str("key", &key_str(&record.key));
        }
        let value = unsafe { bytes(&record.val) };
        // A value that is JSON goes in as JSON (S11.3). It is written again
        // on one line, since the white space in its text may hold line
        // breaks. Any other value goes in as `bytes` writes it.
        match std::str::from_utf8(value).ok().and_then(|t| json::parse(t).ok()) {
            Some(parsed) => object.raw("value", &parsed.to_string()),
            None => object.bytes("value", value),
        };
        object.bool("owned", record.flags & REC_OWNED != 0);
        if record.flags & REC_OWNED != 0 {
            object.num("pid", record.pid);
        }
        if record.owner_tag.len > 0 {
            object.bytes("owner_tag", unsafe { bytes(&record.owner_tag) });
        }
        items.push(object.done());
        (items.len() >= limit) as i32
    });
    page(&[("ns", ns.to_string())], "records", &items, status, &cursor)
}

fn procs(server: &Server) -> Result<Vec<String>, i32> {
    let mut items = Vec::new();
    let status = server.ctx.proc_forall(&mut |info| {
        let mut object = Obj::new();
        object.num("pid", info.pid).num("contexts", info.contexts).num("attached", info.attached);
        if info.owner_tag.len > 0 {
            object.bytes("tag", unsafe { bytes(&info.owner_tag) });
        }
        object.bool("self", info.flags & PI_SELF != 0);
        items.push(object.done());
        0
    });
    if status == 0 {
        Ok(items)
    } else {
        Err(status)
    }
}

fn status(server: &Server) -> String {
    let snapshot = match server.ctx.stats() {
        Ok(snapshot) => snapshot,
        Err(err) => return status_error("stats", err),
    };
    let procs = match procs(server) {
        Ok(rows) => rows,
        Err(err) => return status_error("processes", err),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut object = Obj::new();
    object
        .bool("ok", true)
        .bytes("region", server.region.as_os_str().as_bytes())
        .str("variant", &variant());
    match server.memfd {
        Some(id) => object.str("mode", "memfd").str("id", &format!("{:016x}", id)),
        None => object.str("mode", "file"),
    };
    match server.daemon {
        Some(pid) => object.num("daemon", pid),
        None => object.null("daemon"),
    };
    object
        .num("created", snapshot.created)
        .num("uptime_s", now.saturating_sub(snapshot.created))
        .num("bytes", snapshot.bytes)
        .raw("procs", &json::array(&procs))
        .num("files", snapshot.files)
        .num("opens", snapshot.opens)
        .num("orphans", snapshot.orphans)
        .num("breaks", snapshot.breaks)
        .num("locks", snapshot.locks)
        .num("records", snapshot.records)
        .num("waiters", snapshot.waiters)
        .done()
}

fn stats(server: &Server) -> String {
    let snapshot = match server.ctx.stats() {
        Ok(snapshot) => snapshot,
        Err(err) => return status_error("stats", err),
    };
    let tables: Vec<String> = snapshot.tables[..(snapshot.ntables as usize).min(STATS_TABLES)]
        .iter()
        .map(|table| {
            let name_len = table.name.iter().position(|&c| c == 0).unwrap_or(table.name.len());
            Obj::new()
                .bytes("name", &table.name[..name_len])
                .num("capacity", table.capacity)
                .num("used", table.used)
                .num("high", table.high)
                .num("slot_size", table.slot_size)
                .done()
        })
        .collect();
    let mut grants = Obj::new();
    for state in [
        0,
        CACHE_READ,
        CACHE_READ | CACHE_HANDLE,
        CACHE_READ | CACHE_WRITE,
        CACHE_READ | CACHE_WRITE | CACHE_HANDLE,
    ] {
        let name = if state == 0 { "0".to_string() } else { cache_str(state) };
        grants.num(&name, snapshot.grants[state as usize]);
    }
    let totals = Obj::new()
        .num("opens", snapshot.n_opens)
        .num("closes", snapshot.n_closes)
        .num("breaks", snapshot.n_breaks)
        .num("acks", snapshot.n_acks)
        .num("timeouts", snapshot.n_timeouts)
        .num("orphaned", snapshot.n_orphaned)
        .num("reclaimed", snapshot.n_reclaimed)
        .num("purged", snapshot.n_purged)
        .num("reaped", snapshot.n_reaped)
        .num("ring_fails", snapshot.n_ring_fails)
        .num("refused", snapshot.n_refused)
        .done();
    Obj::new()
        .bool("ok", true)
        .num("created", snapshot.created)
        .num("bytes", snapshot.bytes)
        .raw("tables", &json::array(&tables))
        .num("files", snapshot.files)
        .num("opens", snapshot.opens)
        .num("orphans", snapshot.orphans)
        .raw("grants", &grants.done())
        .num("breaks", snapshot.breaks)
        .num("waiters", snapshot.waiters)
        .num("locks", snapshot.locks)
        .num("records", snapshot.records)
        .num("procs", snapshot.procs)
        .num("contexts", snapshot.contexts)
        .raw("totals", &totals)
        .done()
}

/// Answers {"op":"purge_orphan","kind":K,"client":C,"cookie":N} with
/// tnl_purge_orphan(). tnlockd passes `who`, which describes the peer it
/// checked, and each purge is logged with it.
pub fn purge(server: &Server, req: &Value, who: Option<&str>) -> String {
    let named = req.get("kind").and_then(|v| v.as_str());
    let kind = match named {
        Some("smb2") => Some(KIND_SMB2),
        Some("nfs4") => Some(KIND_NFS4),
        Some("local") => Some(KIND_LOCAL),
        _ => None,
    };
    let client = req.get("client").and_then(|v| v.as_str()).and_then(key_parse);
    let cookie = req
        .get("cookie")
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())));
    let (Some(kind), Some(client), Some(cookie)) = (kind, client, cookie) else {
        return error(
            "purge_orphan needs kind (smb2, nfs4 or local), client (32 hex digits) and cookie",
        );
    };
    let status = server.ctx.purge_orphan(kind, &client, cookie);
    if let Some(who) = who {
        eprintln!(
            "tnlockd: purge_orphan by {}: kind {} client {} cookie {}: {}",
            who,
            named.unwrap_or_default(),
            key_str(&client),
            cookie,
            if status == 0 { "purged".to_string() } else { strerror(status) }
        );
    }
    match status {
        0 => Obj::new().bool("ok", true).done(),
        err => status_error("purge_orphan", err),
    }
}

/// Adds an fsid's dataset and mount point, as Names::name gives them, each
/// null when it is unknown.
fn dataset_obj(object: &mut Obj, name: Option<&(Vec<u8>, Option<Vec<u8>>)>) {
    match name {
        Some((dataset, Some(mount))) => object.bytes("dataset", dataset).bytes("mount", mount),
        Some((dataset, None)) => object.bytes("dataset", dataset).null("mount"),
        None => object.null("dataset").null("mount"),
    };
}

/// Answers {"op":"datasets"}. For each fsid with state, it gives the
/// dataset, the mount point and the counts of `tally`, which is a finished
/// walk. The dataset and the mount are null if the fsid is unknown. The
/// mount is null once the fsid is unmounted. Named fsids come first,
/// sorted by name.
pub fn datasets_answer(server: &Server, tally: &Tally) -> String {
    let mut names = server.names.borrow_mut();
    let mut rows: Vec<(Vec<u8>, String)> = Vec::with_capacity(tally.by.len());
    for (&fsid, counts) in &tally.by {
        let mut object = Obj::new();
        let name = names.name(fsid);
        dataset_obj(&mut object, name.as_ref());
        object
            .str("fsid", &fsid_str(fsid))
            .num("files", counts.files)
            .num("opens", counts.opens)
            .num("orphans", counts.orphans)
            .num("leases", counts.leases)
            .num("oplocks", counts.oplocks)
            .num("delegations", counts.delegations)
            .num("locks", counts.locks)
            .num("breaks", counts.breaks);
        let key = name.map_or_else(
            || [b"\xff".to_vec(), fsid_str(fsid).into_bytes()].concat(),
            |(dataset, _)| dataset,
        );
        rows.push((key, object.done()));
    }
    rows.sort();
    let items: Vec<String> = rows.into_iter().map(|(_, object)| object).collect();
    Obj::new().bool("ok", true).raw("datasets", &json::array(&items)).done()
}

/// Walks everything at once. tnlockd walks in slices instead, STEP files
/// at a time between its other work.
fn datasets(server: &Server) -> String {
    let mut tally = Tally::new();
    match tally.step(server.ctx, usize::MAX) {
        Ok(_) => datasets_answer(server, &tally),
        Err(err) => status_error("walk", err),
    }
}

/// How many files a slice of tnlockd's walk for datasets reads.
pub const STEP: usize = 4096;

/// An fsid in a request, as hex digits in a string (as answers give it) or
/// as a number.
fn fsid_of(value: &Value) -> Option<u64> {
    value.as_str().and_then(fsid_parse).or_else(|| value.as_u64())
}

/// {"op":"resolve","dataset":NAME} gives the dataset's fsids. These are the
/// fsids of its mounts now, or else those it had while this process
/// looked.
/// {"op":"resolve","fsid":F} gives the fsid's dataset and mount point.
fn resolve(server: &Server, req: &Value) -> String {
    let mut names = server.names.borrow_mut();
    if let Some(dataset) = req.get("dataset").and_then(|found| found.as_str()) {
        let found: Vec<String> = names
            .fsids(dataset.as_bytes())
            .into_iter()
            .map(|fsid| format!("\"{}\"", fsid_str(fsid)))
            .collect();
        return Obj::new()
            .bool("ok", true)
            .str("dataset", dataset)
            .raw("fsids", &json::array(&found))
            .done();
    }
    let Some(fsid) = req.get("fsid").and_then(fsid_of) else {
        return error("resolve needs dataset or fsid");
    };
    let mut object = Obj::new();
    object.bool("ok", true).str("fsid", &fsid_str(fsid));
    dataset_obj(&mut object, names.name(fsid).as_ref());
    object.done()
}

/// Answers {"op":"revoke","dataset":NAME} or {"op":"revoke","fsid":F}. Set
/// "grants" or "orphans" true for one of them only. Naming neither means
/// both. It calls tnl_fsid_revoke() for each fsid of the dataset (S11.6).
/// Only tnlockd calls this, for a peer it checked. `who` describes that
/// peer for the log.
pub fn revoke(server: &Server, req: &Value, who: &str) -> String {
    // A named flag must be a boolean. If it were read as absent,
    // {"grants":1} would purge the orphans too.
    let want = |flag: &str| match req.get(flag) {
        None => Ok(None),
        Some(found) => found.as_bool().map(Some).ok_or(()),
    };
    let (Ok(grants), Ok(orphans)) = (want("grants"), want("orphans")) else {
        return error("revoke: grants and orphans are true or false");
    };
    let flags = match (grants, orphans) {
        (None, None) => REVOKE_GRANTS | REVOKE_ORPHANS,
        (grants, orphans) => {
            (if grants == Some(true) { REVOKE_GRANTS } else { 0 })
                | (if orphans == Some(true) { REVOKE_ORPHANS } else { 0 })
        }
    };
    if flags == 0 {
        return error("revoke needs grants, orphans or both");
    }
    let mut names = server.names.borrow_mut();
    let (name, fsids) = match (req.get("dataset").and_then(|found| found.as_str()), req.get("fsid"))
    {
        (Some(dataset), None) => {
            let found = names.fsids(dataset.as_bytes());
            if found.is_empty() {
                return error(&format!(
                    "no dataset {:?} is mounted, or was while tnlockd looked",
                    dataset
                ));
            }
            (Some(dataset.as_bytes().to_vec()), found)
        }
        (None, Some(fsid)) => match fsid_of(fsid) {
            Some(fsid) => (names.name(fsid).map(|(dataset, _)| dataset), vec![fsid]),
            None => return error("bad fsid: 1 to 16 hex digits"),
        },
        _ => return error("revoke needs dataset or fsid, one of them"),
    };
    drop(names);
    let shown = name
        .as_deref()
        .map_or_else(|| "-".to_string(), |dataset| String::from_utf8_lossy(dataset).into_owned());
    let (mut items, mut total_grants, mut total_orphans) = (Vec::new(), 0, 0);
    for fsid in fsids {
        match server.ctx.fsid_revoke(fsid, flags) {
            Ok(revoked) => {
                eprintln!(
                    "tnlockd: revoke by {}: dataset {} fsid {}: {} grants, {} orphans",
                    who,
                    shown,
                    fsid_str(fsid),
                    revoked.grants,
                    revoked.orphans
                );
                let mut object = Obj::new();
                match &name {
                    Some(dataset) => object.bytes("dataset", dataset),
                    None => object.null("dataset"),
                };
                items.push(
                    object
                        .str("fsid", &fsid_str(fsid))
                        .num("grants", revoked.grants)
                        .num("orphans", revoked.orphans)
                        .done(),
                );
                total_grants += revoked.grants;
                total_orphans += revoked.orphans;
            }
            Err(err) => {
                eprintln!(
                    "tnlockd: revoke by {}: dataset {} fsid {}: {}",
                    who,
                    shown,
                    fsid_str(fsid),
                    strerror(err)
                );
                return status_error(&format!("revoke of fsid {}", fsid_str(fsid)), err);
            }
        }
    }
    Obj::new()
        .bool("ok", true)
        .raw("revoked", &json::array(&items))
        .num("grants", total_grants)
        .num("orphans", total_orphans)
        .done()
}

/// Answers one request line with one JSON line (without the newline).
pub fn handle(server: &Server, line: &str) -> String {
    match json::parse(line) {
        Ok(req) => answer(server, &req),
        Err(err) => error(&format!("bad request: {}", err)),
    }
}

pub fn answer(server: &Server, req: &Value) -> String {
    match req.get("op").and_then(|v| v.as_str()).unwrap_or("") {
        "status" => status(server),
        "opens" => opens(server, req),
        "locks" => locks(server, req),
        "records" => records(server, req),
        "stats" => stats(server),
        "datasets" => datasets(server),
        "resolve" => resolve(server, req),
        // tnlockd answers purge_orphan itself, for a peer it checked. This
        // is tnlockctl's own answer, with no daemon.
        "purge_orphan" => purge(server, req, None),
        // tnlockd answers revoke itself, for a peer it checked (revoke above).
        "revoke" => error("revoke goes through tnlockd's socket only"),
        // The scrub runs in tnlockd, which answers for it.
        "scrub" => error("the scrub runs in tnlockd, and no daemon answered"),
        op => error(&format!("unknown op {:?}", op)),
    }
}
