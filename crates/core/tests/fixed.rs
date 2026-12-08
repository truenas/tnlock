// SPDX-License-Identifier: LGPL-3.0-or-later
//! These tests check the two copies of a region's fixed block (S10.9). An
//! attach takes the header's copy if its checksum agrees, or else the copy
//! at the region's end, with one warning. It refuses a region whose copies
//! both fail. tnlockd's repair writes a copy back. Each attach runs in a
//! forked child whose stderr the test reads, since the warning goes to
//! stderr.

mod common;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use tnl_core::abi::Config;
use tnl_core::layout::*;
use tnl_core::Engine;

fn cfg() -> Config {
    common::config(1024, 16, 200)
}

/// What a child's stderr says when a header's copy fails and the end copy
/// is used.
const FALLBACK: &str = "the fixed block in a region's header fails its checksum";
/// What it says when both copies fail.
const BOTH: &str = "both copies of a region's fixed block fail their checksums";

/// Runs `body` in a forked child with its stderr on a pipe. Returns the
/// child's exit status and what it wrote to stderr. A child that does not
/// end within WAIT_LIMIT is killed, and the test fails.
fn in_child(body: impl FnOnce() -> i32) -> (i32, String) {
    let mut pipe = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::dup2(pipe[1], 2);
            libc::close(pipe[0]);
            libc::close(pipe[1]);
            libc::_exit(body());
        }
    }
    unsafe { libc::close(pipe[1]) };
    let mut said = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = std::time::Instant::now() + common::WAIT_LIMIT;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let mut poll_fd = libc::pollfd { fd: pipe[0], events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut poll_fd, 1, left.as_millis() as i32) } == 0 {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
            panic!("the child did not end: {}", String::from_utf8_lossy(&said));
        }
        let got = unsafe { libc::read(pipe[0], buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if got <= 0 {
            break;
        }
        said.extend_from_slice(&buf[..got as usize]);
    }
    unsafe { libc::close(pipe[0]) };
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status), "the child died of signal {}", libc::WTERMSIG(status));
    (libc::WEXITSTATUS(status), String::from_utf8_lossy(&said).into_owned())
}

/// How many lines of `said` contain `what`.
fn lines(said: &str, what: &str) -> usize {
    said.lines().filter(|line| line.contains(what)).count()
}

/// The region offset of a word of the header's copy, the secret's.
const SECRET_AT: usize = std::mem::offset_of!(Header, secret);

/// Flips one bit of the region's word at `at`, as a stray write or a memory
/// fault could.
fn flip(region: &Region, at: usize) {
    let word = unsafe { &*(region.base.add(at) as *const AtomicU64) };
    word.fetch_xor(1 << 17, Relaxed);
}

/// The region offset of the end copy's word that holds the id.
fn end_uid_at(region: &Region) -> usize {
    fixed_copy_at(region.len) + std::mem::offset_of!(Fixed, uid)
}

#[test]
fn a_damaged_header_copy_maps_from_the_end_copy_with_one_warning() {
    let dir = common::test_dir("fixed-header");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    let good = region.fixed;
    flip(&region, SECRET_AT);
    let (status, said) = in_child(|| {
        let Ok(mapped) = map_region(path) else {
            return 1;
        };
        if mapped.fixed != good {
            return 2;
        }
        let engine = Engine::new(mapped, false);
        if engine.secret != good.secret || engine.layout != good.layout {
            return 3;
        }
        0
    });
    assert_eq!(status, 0, "the attach did not take the end copy: {}", said);
    assert_eq!(lines(&said, FALLBACK), 1, "not one warning: {:?}", said);
}

#[test]
fn a_damaged_end_copy_maps_silently_and_reads_as_unsound() {
    let dir = common::test_dir("fixed-end");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    let good = region.fixed;
    flip(&region, end_uid_at(&region));
    let (status, said) = in_child(|| {
        let Ok(mapped) = map_region(path) else {
            return 1;
        };
        if mapped.fixed != good {
            return 2;
        }
        let engine = Engine::new(mapped, false);
        let (header, end) =
            (engine.fixed_read(BlockCopy::Header), engine.fixed_read(BlockCopy::End));
        if !header.sound || header.fixed != good || end.sound {
            return 3;
        }
        0
    });
    assert_eq!(status, 0, "{}", said);
    assert_eq!(said, "", "the attach said something");
}

#[test]
fn damage_to_both_copies_refuses_the_attach() {
    let dir = common::test_dir("fixed-both");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    flip(&region, SECRET_AT);
    flip(&region, end_uid_at(&region));
    let (status, said) = in_child(|| match map_region(path) {
        Err(err) if err == -libc::EUCLEAN => 0,
        Err(_) => 1,
        Ok(_) => 2,
    });
    assert_eq!(status, 0, "the attach was not refused with -EUCLEAN: {}", said);
    assert_eq!(lines(&said, BOTH), 1, "no warning names the damage: {:?}", said);
    // A read of the file, as tnl_serve's, finds no region of this format.
    let fd = unsafe {
        libc::open(std::ffi::CString::new(path.clone()).unwrap().as_ptr(), libc::O_RDONLY)
    };
    assert!(fd >= 0);
    let (status, _) = in_child(|| fixed_in_file(fd, region.len as u64).is_none() as i32);
    assert_eq!(status, 1, "a read of the file took a damaged copy");
    unsafe { libc::close(fd) };
}

/// The file read that tnl_serve and tnlockd make takes the end copy when
/// the header's fails, as an attach does.
#[test]
fn a_read_of_the_file_takes_the_end_copy() {
    let dir = common::test_dir("fixed-file");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    let good = region.fixed;
    flip(&region, SECRET_AT);
    let fd = unsafe {
        libc::open(std::ffi::CString::new(path.clone()).unwrap().as_ptr(), libc::O_RDONLY)
    };
    assert!(fd >= 0);
    let (status, said) = in_child(|| (fixed_in_file(fd, region.len as u64) != Some(good)) as i32);
    assert_eq!(status, 0, "the read did not take the end copy");
    assert_eq!(lines(&said, FALLBACK), 1, "not one warning: {:?}", said);
    unsafe { libc::close(fd) };
}

/// A region in a memfd, as tnlockd hands out, maps by the same rule.
#[test]
fn a_memfd_region_maps_by_the_same_rule() {
    let (fd, id) = memfd_region(&cfg()).expect("memfd region");
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut stat) }, 0);
    let size = stat.st_size as u64;
    let region = map_region_fd(fd, id, size).expect("map");
    let good = region.fixed;
    flip(&region, SECRET_AT);
    let (status, said) = in_child(|| match map_region_fd(fd, id, size) {
        Ok(mapped) if mapped.fixed == good => 0,
        Ok(_) => 1,
        Err(_) => 2,
    });
    assert_eq!(status, 0, "{}", said);
    assert_eq!(lines(&said, FALLBACK), 1, "not one warning: {:?}", said);
    flip(&region, end_uid_at(&region));
    let (status, said) = in_child(|| match map_region_fd(fd, id, size) {
        Err(err) if err == -libc::EUCLEAN => 0,
        _ => 1,
    });
    assert_eq!(status, 0, "the attach was not refused with -EUCLEAN: {}", said);
    unsafe { libc::close(fd) };
}

/// tnlockd's repair writes a copy back from a block it verified, and the
/// copy then verifies.
#[test]
fn a_rewritten_copy_verifies() {
    let dir = common::test_dir("fixed-rewrite");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    let good = region.fixed;
    let engine = Engine::new(region, false);
    for copy in [BlockCopy::Header, BlockCopy::End] {
        let at = match copy {
            BlockCopy::Header => SECRET_AT,
            BlockCopy::End => end_uid_at(&engine.region),
        };
        flip(&engine.region, at);
        assert!(!engine.fixed_read(copy).sound, "{:?}: the damage went unseen", copy);
        engine.fixed_rewrite(copy, &good);
        let read = engine.fixed_read(copy);
        assert!(read.sound && read.fixed == good, "{:?}: the rewritten copy fails", copy);
        assert_eq!(read.checksum, good.checksum());
    }
    let (status, said) = in_child(|| match map_region(path) {
        Ok(mapped) if mapped.fixed == good => 0,
        _ => 1,
    });
    assert_eq!((status, said.as_str()), (0, ""), "the repaired region does not map quietly");
}

/// An attach that reads the header's copy while a repair has written only
/// part of it finds a mix of two blocks, which fails the checksum. It takes
/// the end copy.
#[test]
fn a_half_written_copy_fails_its_checksum_and_the_end_copy_is_used() {
    let dir = common::test_dir("fixed-half");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    let good = region.fixed;
    let other = Fixed { created: good.created + 1, ..good };
    // The repair wrote `other` and its checksum, and has yet to reach the
    // word of `created`, which still holds the old one.
    unsafe { write_block(region.base, region.len, BlockCopy::Header, &other) };
    let created_at = std::mem::offset_of!(Header, created);
    unsafe { &*(region.base.add(created_at) as *const AtomicU64) }.store(good.created, Relaxed);
    let (status, said) = in_child(|| match map_region(path) {
        Ok(mapped) if mapped.fixed == good => 0,
        Ok(mapped) if mapped.fixed == other => 1,
        _ => 2,
    });
    assert_eq!(status, 0, "the attach took the half-written copy: {}", said);
    assert_eq!(lines(&said, FALLBACK), 1, "not one warning: {:?}", said);
}

/// Attaches race a repair that writes the header's copy over and over,
/// with one block and then another. Each attach takes a whole block, the
/// header's or the end copy's, never a mix of words.
#[test]
fn attaches_that_race_a_rewrite_take_whole_blocks() {
    let dir = common::test_dir("fixed-race");
    let path = &dir.path;
    let region = create_region(path, &cfg(), false).expect("region");
    let good = region.fixed;
    let other = Fixed { created: good.created + 1, secret: good.secret ^ 1, ..good };
    let (status, said) = in_child(|| {
        let stop = AtomicBool::new(false);
        let region = &region;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Relaxed) {
                    for fixed in [&other, &good] {
                        unsafe { write_block(region.base, region.len, BlockCopy::Header, fixed) };
                    }
                }
            });
            let mut bad = 0;
            for _ in 0..2000 {
                match map_region(path) {
                    Ok(mapped) if mapped.fixed == good || mapped.fixed == other => {}
                    _ => bad += 1,
                }
            }
            stop.store(true, Relaxed);
            bad
        })
    });
    assert_eq!(status, 0, "{} attaches took no whole block", status);
    // Some attaches met a half-written copy, unless the repair never
    // overlapped one, and those took the end copy with a warning.
    let fell_back = lines(&said, FALLBACK);
    assert_eq!(said.lines().count(), fell_back, "other output: {:?}", said);
}
