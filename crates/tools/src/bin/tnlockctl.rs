// SPDX-License-Identifier: LGPL-3.0-or-later
//! tnlockctl shows what a tnlock region holds, as tables or JSON. It asks
//! tnlockd on its socket, or reads the region itself when no daemon
//! answers (docs/ARCHITECTURE.DAEMON.md).

use std::cell::RefCell;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use tnl_tools::api::{self, strerror, Ctx};
use tnl_tools::datasets::{fsid_parse, fsid_str, Names, FSID_DIGITS};
use tnl_tools::json::{self, Obj, Value};
use tnl_tools::ops::{self, Server};
use tnl_tools::{die, maps, DEFAULT_REGION};

const USAGE: &str = "usage: tnlockctl [--region PATH] [--socket PATH] [--json] COMMAND
commands:
  status                    the region, its processes and counts
  opens [--orphans]         opens, with paths, tags and grants
  locks                     byte-range locks
  records [--ns NS]         records of a namespace: session (default), share or a number
  stats                     tables, counts and counters
  stats --by-dataset        files, opens, orphans, grants, locks and breaks by dataset
  purge-orphan KIND CLIENT COOKIE
                            purge the orphan (KIND and CLIENT as opens shows them)
  revoke DATASET|FSID [--grants | --orphans]
                            break every grant and purge every orphan of a dataset
                            (or of an fsid: 16 hex digits, or 0x and up to 16),
                            through tnlockd only
  shutdown [--force]        remove the region, and stop tnlockd for good if it runs;
                            refused while other processes are attached
  scrub [pause | resume | restart]
                            the state of tnlockd's scrub and what it found, or
                            pause it, resume it or start a new pass,
                            through tnlockd only
opens, locks, records and stats --by-dataset keep one dataset's items with
--dataset NAME or --fsid HEX after the command";

/// How long tnlockctl waits for an answer from tnlockd.
const ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Where requests go, to tnlockd or to the library in this process.
enum Via {
    Daemon(BufReader<UnixStream>),
    Lib(Ctx),
}

struct Conn {
    via: Via,
    region: PathBuf,
    /// The dataset names for this process's own answers, when no daemon
    /// answers.
    names: RefCell<Names>,
}

impl Conn {
    /// A connection to the daemon on `socket`, or the error of the connect.
    fn daemon(region: &Path, socket: &Path) -> std::io::Result<Conn> {
        let stream = UnixStream::connect(socket)?;
        // A daemon that hangs fails the command, rather than hanging the shell.
        let _ = stream.set_read_timeout(Some(ANSWER_TIMEOUT));
        Ok(Conn {
            via: Via::Daemon(BufReader::new(stream)),
            region: region.to_path_buf(),
            names: Default::default(),
        })
    }

    fn open(region: &Path, socket: &Path) -> Conn {
        if let Ok(connection) = Conn::daemon(region, socket) {
            return connection;
        }
        no_daemon_for_memfd(region, socket);
        match Ctx::attach(region) {
            Ok(ctx) => {
                Conn { via: Via::Lib(ctx), region: region.to_path_buf(), names: Default::default() }
            }
            Err(err) => die(&format!(
                "no daemon on {} and {}: {}",
                socket.display(),
                region.display(),
                strerror(err)
            )),
        }
    }

    fn ask(&mut self, req: &str) -> Value {
        let line = match &mut self.via {
            Via::Daemon(reader) => {
                let mut stream = reader.get_ref();
                if stream.write_all(req.as_bytes()).and_then(|_| stream.write_all(b"\n")).is_err() {
                    die("the daemon went away");
                }
                let mut text = String::new();
                if reader.read_line(&mut text).unwrap_or(0) == 0 {
                    die("the daemon went away");
                }
                text
            }
            Via::Lib(ctx) => ops::handle(
                &Server {
                    ctx,
                    region: &self.region,
                    daemon: None,
                    memfd: None,
                    names: &self.names,
                },
                req,
            ),
        };
        let answer =
            json::parse(line.trim()).unwrap_or_else(|e| die(&format!("bad answer: {}", e)));
        if answer.get("ok").and_then(|b| b.as_bool()) != Some(true) {
            die(answer.get("error").and_then(|e| e.as_str()).unwrap_or("failed"));
        }
        answer
    }

    /// Every page of a listing, with all the items under `key` together.
    fn all(&mut self, op: &str, key: &str, extra: &[(&str, String)]) -> (Value, Vec<Value>) {
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut request = Obj::new();
            request.str("op", op);
            for (name, value) in extra {
                request.raw(name, value);
            }
            if let Some(text) = &cursor {
                request.str("cursor", text);
            }
            let value = self.ask(&request.done());
            items.extend(value.get(key).map(|x| x.as_arr().to_vec()).unwrap_or_default());
            match value.get("cursor").and_then(|text| text.as_str()) {
                Some(text) => cursor = Some(text.to_string()),
                None => return (value, items),
            }
        }
    }
}

/// Dies if `region` is the handout socket of a memfd region (S10.6). With
/// no daemon answering on `socket`, there is no file to read or remove.
fn no_daemon_for_memfd(region: &Path, socket: &Path) {
    use std::os::unix::fs::FileTypeExt;
    if std::fs::symlink_metadata(region).is_ok_and(|m| m.file_type().is_socket()) {
        die(&format!(
            "no daemon answers on {}, and {} is tnlockd's handout socket: a \
             memfd region is reached through tnlockd",
            socket.display(),
            region.display()
        ));
    }
}

/// A field for a table cell. Strings go bare, hex ones get 0x, and others
/// show as JSON. Anything that could end the row or steer the terminal,
/// such as a newline in a file name or an escape sequence, shows as an
/// escape.
fn cell(item: &Value, name: &str) -> String {
    match item.get(name) {
        Some(Value::Str(text)) => shown(text),
        Some(value) => value.to_string(),
        None => match item.get(&format!("{}_hex", name)).and_then(|value| value.as_str()) {
            Some(digits) => format!("0x{}", digits),
            None => String::new(),
        },
    }
}

/// `text` with a backslash doubled and json::hidden characters as \n, \r, \t
/// or \u{..}.
fn shown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if json::hidden(character) => {
                out.push_str(&format!("\\u{{{:04x}}}", character as u32))
            }
            character => out.push(character),
        }
    }
    out
}

fn table(head: &[&str], rows: Vec<Vec<String>>) {
    let mut widths: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for row in &rows {
        for (i, text) in row.iter().enumerate() {
            widths[i] = widths[i].max(text.chars().count());
        }
    }
    let line = |cells: Vec<String>| {
        let last = cells.len() - 1;
        let mut out = String::new();
        for (i, text) in cells.into_iter().enumerate() {
            if i == last {
                out.push_str(&text);
            } else {
                out.push_str(&format!("{:<1$}  ", text, widths[i]));
            }
        }
        println!("{}", out.trim_end());
    };
    line(head.iter().map(|h| h.to_string()).collect());
    for row in rows {
        line(row);
    }
}

fn when(item: &Value, name: &str) -> String {
    let seconds = item.get(name).and_then(|x| x.as_u64()).unwrap_or(0) as libc::time_t;
    let mut local_time: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&seconds, &mut local_time) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        local_time.tm_year + 1900,
        local_time.tm_mon + 1,
        local_time.tm_mday,
        local_time.tm_hour,
        local_time.tm_min,
        local_time.tm_sec
    )
}

/// Removes the region (S10.2). Unless forced, this is refused while other
/// processes are attached. A daemon that answers does it, counting all but
/// itself, and then exits for good. Otherwise this process does it.
fn shutdown(region: &Path, socket: &Path, force: bool, as_json: bool) {
    let bytes = region.as_os_str().as_bytes();
    if let Ok(mut connection) = Conn::daemon(region, socket) {
        connection.ask(
            &Obj::new().str("op", "shutdown").bytes("region", bytes).bool("force", force).done(),
        );
    } else {
        no_daemon_for_memfd(region, socket);
        let others = match Ctx::attach(region) {
            Ok(connection) => {
                // End dead owners first, so only the living count.
                connection.maintain();
                connection
                    .others()
                    .unwrap_or_else(|e| die(&format!("{}: {}", region.display(), strerror(e))))
            }
            // This library cannot attach the file, as with a region of
            // another format or one that others have access to. The
            // processes that map the file count. tnl_shutdown says whether
            // it is a region.
            Err(_) => maps::region_file(region)
                .map_or_else(Vec::new, |(p, dev)| maps::mappers(&p, dev, false)),
        };
        if !others.is_empty() && !force {
            die(&ops::attached(&others));
        }
        match api::shutdown(region) {
            0 => {}
            status if status == -libc::ENOENT => {
                die(&format!("{}: no tnlock region there", region.display()))
            }
            status => die(&format!("tnl_shutdown {}: {}", region.display(), strerror(status))),
        }
    }
    if as_json {
        println!("{}", Obj::new().bool("ok", true).bytes("removed", bytes).done());
    } else {
        println!("removed {}", region.display());
    }
}

/// An fsid on the command line is 16 hex digits, or 0x and 1 to 16.
/// Anything else names a dataset.
fn fsid_arg(text: &str) -> Option<u64> {
    if text.starts_with("0x") {
        return Some(fsid_parse(text).unwrap_or_else(|| die(&format!("bad fsid {}", text))));
    }
    (text.len() == FSID_DIGITS).then(|| fsid_parse(text)).flatten()
}

/// Breaks every grant and purges every orphan of a dataset or fsid (S11.6),
/// or does only one of the two. Only tnlockd does it. With no daemon,
/// nothing is revoked.
fn revoke(region: &Path, socket: &Path, rest: &[String], as_json: bool) {
    let Some(target) = rest.get(1).filter(|target| !target.starts_with("--")) else { die(USAGE) };
    let mut connection = Conn::daemon(region, socket).unwrap_or_else(|err| {
        die(&format!(
            "revoke goes through tnlockd, and none answers on {}: {}",
            socket.display(),
            err
        ))
    });
    let mut request = Obj::new();
    request.str("op", "revoke");
    match fsid_arg(target) {
        Some(fsid) => request.str("fsid", &fsid_str(fsid)),
        None => request.str("dataset", target),
    };
    for name in ["grants", "orphans"] {
        if rest.iter().any(|a| *a == format!("--{}", name)) {
            request.bool(name, true);
        }
    }
    let answer = connection.ask(&request.done());
    if as_json {
        println!("{}", answer);
        return;
    }
    for item in answer.get("revoked").map(|item| item.as_arr().to_vec()).unwrap_or_default() {
        let fsid = cell(&item, "fsid");
        println!(
            "revoked {} (fsid {}): {} grants, {} orphans",
            named(&item, "dataset", &fsid),
            fsid,
            cell(&item, "grants"),
            cell(&item, "orphans")
        );
    }
}

/// Shows tnlockd's scrub, or pauses, resumes or restarts it first. The
/// scrub runs in tnlockd, so with no daemon there is nothing to show.
fn scrub(region: &Path, socket: &Path, rest: &[String], as_json: bool) {
    let action = match rest.get(1).map(String::as_str) {
        None => None,
        Some(action @ ("pause" | "resume" | "restart")) => Some(action),
        Some(_) => die(USAGE),
    };
    let mut connection = Conn::daemon(region, socket).unwrap_or_else(|err| {
        die(&format!(
            "the scrub runs in tnlockd, and none answers on {}: {}",
            socket.display(),
            err
        ))
    });
    let mut request = Obj::new();
    request.str("op", "scrub");
    if let Some(action) = action {
        request.str("do", action);
    }
    let answer = connection.ask(&request.done());
    if as_json {
        println!("{}", answer);
    } else {
        print_scrub(&answer);
    }
}

/// Counts by check as "count 2, loop 1", or "none".
fn by_check(counts: Option<&Value>) -> String {
    match counts {
        Some(Value::Obj(fields)) if !fields.is_empty() => fields
            .iter()
            .map(|(check, count)| format!("{} {}", check, count))
            .collect::<Vec<_>>()
            .join(", "),
        _ => "none".into(),
    }
}

fn print_scrub(answer: &Value) {
    let state = cell(answer, "state");
    let mut line = format!("scrub      {}", state);
    if state != "off" {
        line.push_str(&format!(", pass {}", cell(answer, "pass")));
    }
    if state == "running" || state == "paused" {
        line.push_str(&format!(
            ", {} {} of {}",
            cell(answer, "phase"),
            cell(answer, "done"),
            cell(answer, "steps")
        ));
    }
    if let Some(wait) = answer.get("next_pass_in_s") {
        line.push_str(&format!(", next pass in {} s", wait));
    }
    println!("{}", line);
    println!(
        "passes     {} done, the last ended {}",
        cell(answer, "passes"),
        if num(answer, "ended") == 0 { "never".into() } else { when(answer, "ended") }
    );
    println!("this pass  {}", by_check(answer.get("this_pass")));
    println!("last pass  {}", by_check(answer.get("last_pass")));
    println!("all        {}", by_check(answer.get("since_start")));
    println!(
        "log        {} lines, {} held back",
        cell(answer, "logged"),
        cell(answer, "suppressed")
    );
    println!(
        "locks      {} deferrals, {} stuck, {} crash skips, longest hold {} us",
        cell(answer, "deferrals"),
        cell(answer, "stuck"),
        cell(answer, "crash_skips"),
        cell(answer, "longest_hold_us")
    );
    println!("repairs    {} of the fixed block", cell(answer, "repairs"));
    println!(
        "refused    {} by calls, {} logged, {} held back, {} lost",
        cell(answer, "refused"),
        cell(answer, "refusals_logged"),
        cell(answer, "refusals_suppressed"),
        cell(answer, "refusals_lost")
    );
    let open = answer.get("open").map(|items| items.as_arr().to_vec()).unwrap_or_default();
    println!();
    println!("{} open findings", cell(answer, "open_count"));
    if open.is_empty() {
        return;
    }
    table(
        &["CHECK", "WHAT", "PLACE", "GEN", "STRIPE", "EXPECTED", "FOUND", "FILE", "PATH"],
        open.iter()
            .map(|item| {
                let file = item.get("file").map_or_else(|| "-".into(), file_cell);
                vec![
                    cell(item, "check"),
                    cell(item, "what"),
                    format!("{} {}", cell(item, "place"), cell(item, "slot")),
                    cell(item, "gen"),
                    named(item, "stripe", "-"),
                    cell(item, "expected"),
                    cell(item, "found"),
                    file,
                    named(item, "path", "-"),
                ]
            })
            .collect(),
    );
}

/// A number of an answer, or 0.
fn num(item: &Value, name: &str) -> u64 {
    item.get(name).and_then(|value| value.as_u64()).unwrap_or(0)
}

/// The fsids whose items to keep, from --dataset NAME or --fsid HEX after
/// the command. A resolve request gives a dataset's fsids. A result of
/// None keeps every item.
fn only_fsids(connection: &mut Conn, rest: &[String]) -> Option<Vec<u64>> {
    let arg = |wanted: &str| {
        rest.iter()
            .position(|a| a == wanted)
            .map(|i| rest.get(i + 1).cloned().unwrap_or_else(|| die(USAGE)))
    };
    match (arg("--dataset"), arg("--fsid")) {
        (None, None) => None,
        (Some(_), Some(_)) => die("--dataset or --fsid, not both"),
        (None, Some(digits)) => {
            Some(vec![fsid_parse(&digits).unwrap_or_else(|| die(&format!("bad fsid {}", digits)))])
        }
        (Some(dataset), None) => {
            let answer =
                connection.ask(&Obj::new().str("op", "resolve").str("dataset", &dataset).done());
            let wanted: Vec<u64> = answer
                .get("fsids")
                .map(|list| {
                    list.as_arr().iter().filter_map(|s| s.as_str().and_then(fsid_parse)).collect()
                })
                .unwrap_or_default();
            if wanted.is_empty() {
                die(&format!("no dataset {} is mounted, or was while tnlockd looked", dataset));
            }
            Some(wanted)
        }
    }
}

/// The fsid of a listing's item. That is the fsid of an open's or lock's
/// file, a record's file key or a dataset row. A record with a 16-byte key
/// has none.
fn item_fsid(item: &Value) -> Option<u64> {
    let file = item.get("file").unwrap_or(item);
    file.get("fsid").and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(fsid_parse)))
}

/// A name that may be null. A null one shows as `none`, and any other as a
/// cell.
fn named(item: &Value, name: &str, none: &str) -> String {
    match item.get(name) {
        None | Some(Value::Null) if item.get(&format!("{}_hex", name)).is_none() => {
            none.to_string()
        }
        _ => cell(item, name),
    }
}

fn print_datasets(rows: &[Value]) {
    let head = [
        "DATASET", "MOUNT", "FSID", "FILES", "OPENS", "ORPHANS", "LEASES", "OPLOCKS", "DELEGS",
        "LOCKS", "BREAKS",
    ];
    table(
        &head,
        rows.iter()
            .map(|row| {
                let fsid = cell(row, "fsid");
                let mut cells = vec![named(row, "dataset", &fsid), named(row, "mount", "-"), fsid];
                cells.extend(
                    [
                        "files",
                        "opens",
                        "orphans",
                        "leases",
                        "oplocks",
                        "delegations",
                        "locks",
                        "breaks",
                    ]
                    .map(|k| cell(row, k)),
                );
                cells
            })
            .collect(),
    );
}

fn main() {
    // A closed pipe ends the program quietly, as with other tools.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let mut region = OsString::from(DEFAULT_REGION);
    let (mut socket, mut as_json, mut rest) = (None, false, Vec::new());
    // A path's value is taken as it is. Any other argument must be UTF-8.
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let arg = arg.into_string().unwrap_or_else(|_| die(USAGE));
        match arg.as_str() {
            "--region" => region = args.next().unwrap_or_else(|| die(USAGE)),
            "--socket" => socket = Some(PathBuf::from(args.next().unwrap_or_else(|| die(USAGE)))),
            "--json" => as_json = true,
            "-h" | "--help" => {
                println!("{}", USAGE);
                return;
            }
            _ => rest.push(arg),
        }
    }
    let region = PathBuf::from(region);
    let socket = socket.unwrap_or_else(|| tnl_tools::socket_of(&region));
    let Some(command) = rest.first().cloned() else {
        eprintln!("{}", USAGE);
        std::process::exit(2)
    };
    let flag = |f: &str| rest.iter().any(|arg| arg == f);
    if command == "shutdown" {
        return shutdown(&region, &socket, flag("--force"), as_json);
    }
    if command == "revoke" {
        return revoke(&region, &socket, &rest, as_json);
    }
    if command == "scrub" {
        return scrub(&region, &socket, &rest, as_json);
    }
    let mut connection = Conn::open(&region, &socket);
    let only = only_fsids(&mut connection, &rest);
    let keep = |value: &Value| {
        only.as_ref().is_none_or(|o| item_fsid(value).is_some_and(|f| o.contains(&f)))
    };
    let (key, head, items) = match command.as_str() {
        "stats" if flag("--by-dataset") => {
            let value = connection.ask(&Obj::new().str("op", "datasets").done());
            let rows: Vec<Value> = value
                .get("datasets")
                .map(|x| x.as_arr().to_vec())
                .unwrap_or_default()
                .into_iter()
                .filter(keep)
                .collect();
            if as_json {
                println!(
                    "{}",
                    Obj::new()
                        .bool("ok", true)
                        .raw("datasets", &Value::Arr(rows).to_string())
                        .done()
                );
            } else {
                print_datasets(&rows);
            }
            return;
        }
        "status" | "stats" => {
            let value = connection.ask(&Obj::new().str("op", &command).done());
            if as_json {
                println!("{}", value);
            } else if command == "status" {
                print_status(&value);
            } else {
                print_stats(&value);
            }
            return;
        }
        "purge-orphan" => {
            let (Some(kind), Some(client), Some(cookie)) = (rest.get(1), rest.get(2), rest.get(3))
            else {
                die(USAGE)
            };
            let value = connection.ask(
                &Obj::new()
                    .str("op", "purge_orphan")
                    .str("kind", kind)
                    .str("client", client)
                    .str("cookie", cookie)
                    .done(),
            );
            if as_json {
                println!("{}", value);
            } else {
                println!("purged");
            }
            return;
        }
        "opens" => {
            let extra = [("orphans", flag("--orphans").to_string())];
            let (_, items) = connection.all("opens", "opens", &extra);
            (
                "opens",
                vec![
                    "PID", "ID", "ACCESS", "SHARE", "GRANT", "STATE", "OPENED", "TAG", "OWNER",
                    "PATH",
                ],
                items,
            )
        }
        "locks" => {
            let (_, items) = connection.all("locks", "locks", &[]);
            ("locks", vec!["PID", "OPEN", "OWNER", "OFFSET", "LENGTH", "TYPE", "PATH"], items)
        }
        "records" => {
            let ns = rest
                .iter()
                .position(|arg| arg == "--ns")
                .and_then(|i| rest.get(i + 1))
                .cloned()
                .unwrap_or_else(|| "session".into());
            let mut quoted = String::new();
            json::str_to(&mut quoted, &ns);
            let (_, items) = connection.all("records", "records", &[("ns", quoted)]);
            ("records", vec!["KEY", "PID", "OWNER", "VALUE"], items)
        }
        _ => die(USAGE),
    };
    let items: Vec<Value> = items.into_iter().filter(keep).collect();
    if as_json {
        println!("{}", Obj::new().bool("ok", true).raw(key, &Value::Arr(items).to_string()).done());
        return;
    }
    let rows = items
        .iter()
        .map(|value| match key {
            "opens" => {
                let state = if value.get("orphan").and_then(|b| b.as_bool()) == Some(true) {
                    format!(
                        "orphan {}s",
                        value.get("expires_ms").and_then(|x| x.as_u64()).unwrap_or(0) / 1000
                    )
                } else if value.get("breaking").and_then(|b| b.as_bool()) == Some(true) {
                    format!("break>{}", cell(value, "break_to"))
                } else {
                    "live".into()
                };
                let access =
                    format!("0x{:06x}", value.get("access").and_then(|x| x.as_u64()).unwrap_or(0));
                vec![
                    cell(value, "pid"),
                    cell(value, "id"),
                    access,
                    cell(value, "share"),
                    cell(value, "granted"),
                    state,
                    when(value, "opened"),
                    cell(value, "tag"),
                    cell(value, "owner_tag"),
                    cell(value, "path"),
                ]
            }
            "locks" => {
                let lock_type = format!(
                    "{}{}",
                    if value.get("posix").and_then(|b| b.as_bool()) == Some(true) {
                        "posix "
                    } else {
                        ""
                    },
                    if value.get("exclusive").and_then(|b| b.as_bool()) == Some(true) {
                        "excl"
                    } else {
                        "shared"
                    }
                );
                vec![
                    cell(value, "pid"),
                    cell(value, "open"),
                    cell(value, "owner"),
                    cell(value, "off"),
                    cell(value, "len"),
                    lock_type,
                    cell(value, "path"),
                ]
            }
            _ => vec![
                rec_key(value),
                cell(value, "pid"),
                cell(value, "owner_tag"),
                cell(value, "value"),
            ],
        })
        .collect();
    table(&head, rows);
}

/// A record's key cell. That is its 16-byte key, or its file.
fn rec_key(item: &Value) -> String {
    item.get("file").map_or_else(|| cell(item, "key"), file_cell)
}

/// A file id's cell, as fsid:ino:gen:stream.
fn file_cell(file: &Value) -> String {
    ["fsid", "ino", "gen", "stream"].map(|field| cell(file, field)).join(":")
}

fn print_status(answer: &Value) {
    println!("region   {} ({})", cell(answer, "region"), cell(answer, "variant"));
    if cell(answer, "mode") == "memfd" {
        println!("memfd    id {}, handed out on the socket above", cell(answer, "id"));
    }
    match answer.get("daemon").and_then(|d| d.as_u64()) {
        Some(pid) => println!("daemon   pid {}", pid),
        None => println!("daemon   none answered; read by tnlockctl"),
    }
    println!(
        "created  {} (up {} s), {} bytes",
        when(answer, "created"),
        cell(answer, "uptime_s"),
        cell(answer, "bytes")
    );
    println!(
        "state    {} files, {} opens, {} orphans, {} locks, {} records, {} breaks, {} waiters",
        cell(answer, "files"),
        cell(answer, "opens"),
        cell(answer, "orphans"),
        cell(answer, "locks"),
        cell(answer, "records"),
        cell(answer, "breaks"),
        cell(answer, "waiters")
    );
    let procs = answer.get("procs").map(|p| p.as_arr().to_vec()).unwrap_or_default();
    println!();
    table(
        &["PID", "CONTEXTS", "ATTACHED", "TAG"],
        procs
            .iter()
            .map(|p| vec![cell(p, "pid"), cell(p, "contexts"), when(p, "attached"), cell(p, "tag")])
            .collect(),
    );
}

fn print_stats(answer: &Value) {
    let tables = answer.get("tables").map(|t| t.as_arr().to_vec()).unwrap_or_default();
    table(
        &["TABLE", "CAPACITY", "USED", "HIGH", "SLOT"],
        tables
            .iter()
            .map(|table| {
                vec![
                    cell(table, "name"),
                    cell(table, "capacity"),
                    cell(table, "used"),
                    cell(table, "high"),
                    cell(table, "slot_size"),
                ]
            })
            .collect(),
    );
    println!();
    for name in
        ["files", "opens", "orphans", "breaks", "waiters", "locks", "records", "procs", "contexts"]
    {
        println!("{:<12}{}", name, cell(answer, name));
    }
    if let Some(Value::Obj(grants)) = answer.get("grants") {
        println!(
            "{:<12}{}",
            "grants",
            grants
                .iter()
                .map(|(s, value)| format!("{}={}", s, value))
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    if let Some(Value::Obj(totals)) = answer.get("totals") {
        println!();
        for (name, value) in totals {
            println!("{:<12}{}", name, value);
        }
    }
}
