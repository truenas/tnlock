// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests that tnl_shutdown (S10.2) removes a region and nothing else. A
//! region of another format version goes, which lets tnlockctl shutdown
//! clear one that tnl_serve refused (docs/ARCHITECTURE.DAEMON.md). A file
//! that only starts like a region stays. tnlockctl counts the processes
//! that map a region it cannot attach.

use std::os::unix::fs::OpenOptionsExt;
use tnl_core::abi::Config;
use tnl_core::layout::{Header, FORMAT, MAGIC};
use tnl_tools::api;

const TNLOCKCTL: &str = env!("CARGO_BIN_EXE_tnlockctl");

fn put(path: &str, bytes: &[u8]) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

/// A private directory under /dev/shm, gone at the end.
struct Dir(String);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A region header of another format version.
fn other_version() -> Vec<u8> {
    let mut header = vec![0u8; 4096];
    header[..8].copy_from_slice(&MAGIC.to_ne_bytes());
    let offset = std::mem::offset_of!(Header, version);
    header[offset..offset + 4].copy_from_slice(&FORMAT.wrapping_add(1).to_ne_bytes());
    header
}

#[test]
fn shutdown_removes_regions_only() {
    let mut template = *b"/dev/shm/tnl-shut-XXXXXX\0";
    assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
    let dir = Dir(String::from_utf8_lossy(&template[..template.len() - 1]).into_owned());
    let path = format!("{}/r", dir.0);
    let cfg = Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files: 1024,
        max_procs: 8,
        ..Default::default()
    };
    let exists = || std::fs::symlink_metadata(&path).is_ok();

    // As a control, a region of this format goes.
    assert_eq!(api::serve(&path, &cfg), 0);
    assert_eq!(api::shutdown(&path), 0);
    assert!(!exists());

    // A region of another format version is not served, but it is removed.
    put(&path, &other_version());
    assert_eq!(api::serve(&path, &cfg), -libc::EEXIST);
    assert_eq!(api::shutdown(&path), 0);
    assert!(!exists());

    // A file with the magic but too short for a header stays, and so does
    // one with no magic at all.
    put(&path, &MAGIC.to_ne_bytes());
    assert_eq!(api::shutdown(&path), -libc::ENOENT);
    assert!(exists());
    put(&path, &[0x5a; 4096]);
    assert_eq!(api::shutdown(&path), -libc::ENOENT);
    assert_eq!(std::fs::read(&path).unwrap(), vec![0x5a; 4096]);
}

/// When tnlockctl shutdown runs with no daemon on a region of another
/// format version, which no attach reaches, the processes that map the
/// file count as attached ones. A file that is no region stays.
#[test]
fn ctl_counts_the_mappers_of_another_format() {
    let mut template = *b"/dev/shm/tnl-ctlshut-XXXXXX\0";
    assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
    let dir = Dir(String::from_utf8_lossy(&template[..template.len() - 1]).into_owned());
    let path = format!("{}/r", dir.0);
    let ctl = |args: &[&str]| {
        let output = std::process::Command::new(TNLOCKCTL)
            .arg("--region")
            .arg(&path)
            .args(args)
            .output()
            .unwrap();
        (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    put(&path, &other_version());
    let file = std::fs::File::open(&path).unwrap();
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_SHARED,
            std::os::fd::AsRawFd::as_raw_fd(&file),
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    let (ok, err) = ctl(&["shutdown"]);
    assert!(!ok && err.contains(&std::process::id().to_string()), "{}", err);
    assert!(std::fs::symlink_metadata(&path).is_ok());
    unsafe { libc::munmap(mapping, 4096) };
    let (ok, err) = ctl(&["shutdown"]);
    assert!(ok, "{}", err);
    assert!(std::fs::symlink_metadata(&path).is_err());
    put(&path, b"no region");
    let (ok, err) = ctl(&["shutdown"]);
    assert!(!ok && err.contains("no tnlock region"), "{}", err);
    assert!(std::fs::symlink_metadata(&path).is_ok());
}
