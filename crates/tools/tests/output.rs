// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests that tnlockd answers one JSON object per line and tnlockctl prints
//! one table row per item, whatever the region holds. A record value whose
//! JSON spans lines, or a file name with a newline or terminal controls,
//! adds no line, no row and nothing a terminal acts on.

use std::path::Path;
use std::process::Command;
use tnl_core::abi::*;
use tnl_tools::api::{self, Ctx};
use tnl_tools::json::{self, Value};
use tnl_tools::ops::{self, Server};

const TNLOCKCTL: &str = env!("CARGO_BIN_EXE_tnlockctl");

/// A private directory under /dev/shm, gone at the end.
struct Dir(String);

impl Dir {
    fn new(name: &str) -> Dir {
        let mut template = format!("/dev/shm/tnl-{}-XXXXXX\0", name).into_bytes();
        assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
        Dir(String::from_utf8_lossy(&template[..template.len() - 1]).into_owned())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether a terminal shows `text` as it is, with no control, separator or
/// reordering mark.
fn plain(text: &str) -> bool {
    !text.chars().any(json::hidden)
}

/// Each TNL_* result has a name of its own, so tnlockctl shows none as a
/// bare number.
#[test]
fn every_result_has_its_own_name() {
    let names: std::collections::HashSet<String> = (TNL_OK..=TNL_BUSY).map(api::strerror).collect();
    assert_eq!(names.len(), (TNL_BUSY - TNL_OK + 1) as usize, "{:?}", names);
    assert!(!names.iter().any(|name| name.starts_with("result ")), "{:?}", names);
    assert_eq!(
        [TNL_RESOURCES, TNL_MOVED, TNL_BUSY].map(api::strerror),
        ["resources", "moved", "busy"]
    );
    assert_eq!(api::strerror(TNL_BUSY + 1), format!("result {}", TNL_BUSY + 1));
    let text = std::io::Error::from_raw_os_error(libc::EAGAIN).to_string();
    assert_eq!(api::strerror(-libc::EAGAIN), text);
}

#[test]
fn json_strings_escape_what_a_terminal_acts_on() {
    let text = "a\u{7}b\u{7f}c\u{85}d\u{202e}e\u{2028}f\u{1b}[2J";
    let mut escaped = String::new();
    json::str_to(&mut escaped, text);
    assert_eq!(escaped, r#""a\u0007b\u007fc\u0085d\u202ee\u2028f\u001b[2J""#);
    assert_eq!(json::parse(&escaped).unwrap().as_str(), Some(text));
    // A quote or a backslash left as it is would end the string early or
    // escape the character after it.
    let mut quoted = String::new();
    json::str_to(&mut quoted, "a\"b\\c");
    assert_eq!(quoted, r#""a\"b\\c""#);
    // A value prints as JSON on one line, whatever white space it came with.
    let value = json::parse("{\"k\" :\n[1,\r\n\t\"x\\ny\" , {} ]\n}").unwrap();
    assert_eq!(value.to_string(), r#"{"k":[1,"x\ny",{}]}"#);
    assert_eq!(json::parse(&value.to_string()).unwrap(), value);
}

#[test]
fn an_answer_is_one_line_and_a_row_one_item() {
    let dir = Dir::new("out");
    let region = format!("{}/r", dir.0);
    let cfg = Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files: 1024,
        max_procs: 8,
        ..Default::default()
    };
    assert_eq!(api::serve(&region, &cfg), 0);
    let ctx = Ctx::attach(&region).unwrap();
    // The value is JSON over three lines, and the middle one passes for an
    // answer of its own.
    let value = "[0,\n{\"ok\":true,\"opens\":[]}\n,0]";
    let key = Key { hi: 1, lo: 1 };
    let status = unsafe {
        tnl_tools::direct::tnl_rec_put(ctx.raw(), NS_SESSION, &key, Datum::of(value.as_bytes()), 0)
    };
    assert_eq!(status, TNL_OK);
    // The file name has a line that passes for a row, and terminal
    // controls.
    let path = "/share/a\n4242  1  0x000001  RWD          live  /etc/shadow\u{1b}[2J\u{202e}";
    let mut req = OpenReq::smb2(Smb2Open {
        access: ACC_READ_DATA,
        share: TNL_READ | TNL_WRITE | TNL_DELETE,
        ..Smb2Open::default()
    });
    req.file = FileId { fsid: 7, ino: 1, ..FileId::default() };
    req.path = Datum::of(path.as_bytes());
    let mut res = OpenRes::default();
    assert_eq!(unsafe { tnl_tools::direct::tnl_open(ctx.raw(), &req, &mut res) }, TNL_OK);

    let names = std::cell::RefCell::new(tnl_tools::datasets::Names::new());
    let server =
        Server { ctx: &ctx, region: Path::new(&region), daemon: None, memfd: None, names: &names };
    let text = ops::handle(&server, r#"{"op":"records","ns":"session"}"#);
    assert!(plain(&text), "{}", text);
    let reply = json::parse(&text).unwrap();
    let recs = reply.get("records").unwrap().as_arr();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].get("value"), json::parse(value).ok().as_ref());
    let text = ops::handle(&server, r#"{"op":"opens"}"#);
    assert!(plain(&text), "{}", text);
    let reply = json::parse(&text).unwrap();
    assert_eq!(
        reply.get("opens").unwrap().as_arr()[0].get("path").and_then(Value::as_str),
        Some(path)
    );

    // No daemon runs, so tnlockctl answers by itself here.
    let table = |args: &[&str]| {
        let output =
            Command::new(TNLOCKCTL).arg("--region").arg(&region).args(args).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    };
    let listing = table(&["opens"]);
    assert_eq!(listing.lines().count(), 2, "{}", listing);
    assert!(listing.lines().all(plain), "{}", listing);
    assert!(listing.contains("/share/a\\n4242  1"), "{}", listing);
    let listing = table(&["records"]);
    assert_eq!(listing.lines().count(), 2, "{}", listing);
    let listing = table(&["--json", "opens"]);
    assert_eq!(listing.lines().count(), 1, "{}", listing);
    assert!(plain(listing.trim_end()), "{}", listing);
    drop(ctx);
    assert_eq!(api::shutdown(&region), 0);
}

/// A listing longer than its page goes on from the cursor it gave, and a
/// cursor of another length is refused, not read past its end.
#[test]
fn a_listing_pages_with_its_cursor() {
    let dir = Dir::new("page");
    let region = format!("{}/r", dir.0);
    let cfg = Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files: 1024,
        max_procs: 8,
        ..Default::default()
    };
    assert_eq!(api::serve(&region, &cfg), 0);
    let ctx = Ctx::attach(&region).unwrap();
    for ino in 1..=5u64 {
        let mut open_req = OpenReq::smb2(Smb2Open {
            access: ACC_READ_DATA,
            share: TNL_READ | TNL_WRITE | TNL_DELETE,
            ..Smb2Open::default()
        });
        open_req.file = FileId { fsid: 7, ino, ..FileId::default() };
        let mut res = OpenRes::default();
        assert_eq!(unsafe { tnl_tools::direct::tnl_open(ctx.raw(), &open_req, &mut res) }, TNL_OK);
    }
    let names = std::cell::RefCell::new(tnl_tools::datasets::Names::new());
    let server =
        Server { ctx: &ctx, region: Path::new(&region), daemon: None, memfd: None, names: &names };
    let (mut seen, mut pages, mut cursor) = (Vec::new(), 0, None::<String>);
    loop {
        let req = match &cursor {
            Some(token) => format!(r#"{{"op":"opens","limit":2,"cursor":"{}"}}"#, token),
            None => r#"{"op":"opens","limit":2}"#.to_string(),
        };
        let reply = json::parse(&ops::handle(&server, &req)).unwrap();
        assert_eq!(reply.get("ok").and_then(Value::as_bool), Some(true), "{:?}", reply);
        for open in reply.get("opens").unwrap().as_arr() {
            seen.push(open.get("ino").and_then(Value::as_u64).unwrap());
        }
        pages += 1;
        match reply.get("cursor").and_then(Value::as_str) {
            Some(token) => cursor = Some(token.to_string()),
            None => break,
        }
        assert!(pages < 10, "the walk does not end");
    }
    seen.sort();
    assert_eq!(seen, vec![1, 2, 3, 4, 5]);
    assert!(pages >= 3, "{} pages", pages);
    for bad in ["00".repeat(32), "00".repeat(8), "zz".to_string()] {
        let text = ops::handle(&server, &format!(r#"{{"op":"opens","cursor":"{}"}}"#, bad));
        let reply = json::parse(&text).unwrap();
        assert_eq!(reply.get("ok").and_then(Value::as_bool), Some(false), "{}: {}", bad, text);
    }
    drop(ctx);
    assert_eq!(api::shutdown(&region), 0);
}
