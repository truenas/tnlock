// SPDX-License-Identifier: LGPL-3.0-or-later
//! Finds the processes that map a region, from /proc/<pid>/maps. A line
//! names the mapped file's device and inode, and its path as that process
//! sees it. A file removed since has " (deleted)" after its path. tnlockd
//! makes no new region while processes map a removed one, or a memfd one
//! (ARCHITECTURE.DAEMON.md). Paths are bytes, which need not be UTF-8.

use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// The path of `region` as /proc names it, with its directory's links
/// resolved, and the device. It is None if there is no directory.
pub fn region_file(region: &Path) -> Option<(Vec<u8>, u64)> {
    let bytes = region.as_os_str().as_bytes();
    let slash = bytes.iter().rposition(|&byte| byte == b'/')?;
    let dir = if slash == 0 { &b"/"[..] } else { &bytes[..slash] };
    let dir = std::fs::canonicalize(Path::new(std::ffi::OsStr::from_bytes(dir))).ok()?;
    let dev = std::fs::metadata(&dir).ok()?.dev();
    let mut path = dir.into_os_string().into_vec();
    if path.last() != Some(&b'/') {
        path.push(b'/');
    }
    path.extend_from_slice(&bytes[slash + 1..]);
    Some((path, dev))
}

/// The pids in /proc, except this process's.
pub fn pids() -> Vec<i32> {
    let own_pid = std::process::id() as i32;
    let mut others: Vec<i32> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|&p| p != own_pid)
        .collect();
    others.sort_unstable();
    others
}

/// `path` as a maps line shows it. The kernel writes a newline in a path as
/// \012, and every other byte as it is.
pub fn as_listed(path: &[u8]) -> Vec<u8> {
    let mut listed = Vec::with_capacity(path.len());
    for &byte in path {
        if byte == b'\n' {
            listed.extend_from_slice(b"\\012");
        } else {
            listed.push(byte);
        }
    }
    listed
}

/// The lines of process `pid`'s maps file, or none if it cannot be read.
pub fn lines_of(pid: i32) -> Vec<Vec<u8>> {
    std::fs::read(format!("/proc/{}/maps", pid))
        .unwrap_or_default()
        .split(|&byte| byte == b'\n')
        .map(|line| line.to_vec())
        .collect()
}

/// The pids, other than this process's, that map the file at `path` on
/// `dev`. That is the file there now, or with `removed` a file removed
/// from there. A process that this one may not inspect is not seen.
pub fn mappers(path: &[u8], dev: u64, removed: bool) -> Vec<i32> {
    let mut want = as_listed(path);
    if removed {
        want.extend_from_slice(b" (deleted)");
    }
    let dev = (libc::major(dev), libc::minor(dev));
    pids()
        .into_iter()
        .filter(|&pid| {
            lines_of(pid)
                .iter()
                .filter_map(|line| parse(line))
                .any(|x| x.path == want.as_slice() && x.dev == dev)
        })
        .collect()
}

/// One line of a maps file.
pub struct Mapping<'a> {
    /// "start-end", as /proc/<pid>/map_files names it.
    pub range: &'a str,
    /// The mapped file's device (major, minor) and inode.
    pub dev: (u32, u32),
    pub ino: u64,
    pub path: &'a [u8],
}

/// The fields of a maps line before the path (show_vma_header_prefix in
/// fs/proc/task_mmu.c).
const FIELDS: usize = 5;
/// The index of a maps line's device field.
const DEV_FIELD: usize = 3;
/// The index of a maps line's inode field.
const INODE_FIELD: usize = 4;

/// Parses a line "start-end perms offset major:minor inode path". The
/// fields before the path are ASCII.
pub fn parse(line: &[u8]) -> Option<Mapping<'_>> {
    let mut rest = line;
    let mut fields = [""; FIELDS];
    for field in fields.iter_mut() {
        let start = rest.iter().position(|&byte| byte != b' ')?;
        rest = &rest[start..];
        let end = rest.iter().position(|&byte| byte == b' ')?;
        *field = std::str::from_utf8(&rest[..end]).ok()?;
        rest = &rest[end + 1..];
    }
    let (major, minor) = fields[DEV_FIELD].split_once(':')?;
    let hex_number = |s: &str| u32::from_str_radix(s, 16).ok();
    let path_start = rest.iter().position(|&byte| byte != b' ').unwrap_or(rest.len());
    Some(Mapping {
        range: fields[0],
        dev: (hex_number(major)?, hex_number(minor)?),
        ino: fields[INODE_FIELD].parse().ok()?,
        path: &rest[path_start..],
    })
}
