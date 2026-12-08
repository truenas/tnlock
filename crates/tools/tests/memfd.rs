// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests of tnlockd's memfd region, piece by piece (ARCHITECTURE.DAEMON.md,
//! "The handout"). They cover how it is made and sealed, its read-only
//! description, how a tnlockd without it finds it in the processes that
//! hold or map it, and whom the handout serves. Helpers are this test
//! binary run again.

mod common;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use tnl_core::abi::Config;
use tnl_core::handout;
use tnl_tools::handouts::{peer_unit, unit_of, Giver};
use tnl_tools::memfd;

fn cfg() -> Config {
    Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files: 1024,
        max_procs: 8,
        ..Default::default()
    }
}

/// Whether a mapping can be reopened through /proc/<pid>/map_files. The
/// kernel refuses that open without CAP_SYS_ADMIN, even for a mapping of
/// this process's own, so one of ours answers for a peer's.
fn map_files_opens() -> bool {
    let Ok(entries) = std::fs::read_dir("/proc/self/map_files") else {
        return false;
    };
    entries.flatten().any(|e| std::fs::File::open(e.path()).is_ok())
}

/// A memfd name no other test or daemon uses.
fn name(what: &str) -> String {
    format!("tnlock:test-{}-{}", what, std::process::id())
}

/// A private directory under /dev/shm, gone at the end.
struct Dir(String);

impl Dir {
    fn new() -> Dir {
        let mut template = *b"/dev/shm/tnl-memfd-XXXXXX\0";
        assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) }.is_null());
        Dir(String::from_utf8_lossy(&template[..template.len() - 1]).into_owned())
    }

    fn fd(&self) -> i32 {
        let path = std::ffi::CString::new(self.0.clone()).unwrap();
        let fd = unsafe {
            libc::open(path.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
        };
        assert!(fd >= 0);
        fd
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A helper process with `fd` as its descriptor 3, killed at the end.
struct Helper(Child);

impl Helper {
    fn start(what: &str, fd: i32) -> Helper {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "helper", "--include-ignored", "--test-threads=1", "--nocapture"])
            .env("TNL_MEMFD_HELPER", what)
            .stdout(Stdio::piped());
        unsafe {
            // dup2() onto the same descriptor changes nothing, so a region
            // memfd that already is 3 needs its close-on-exec flag
            // (MFD_CLOEXEC) cleared.
            cmd.pre_exec(move || {
                if fd >= 0 && (libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0) {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut helper = Helper(cmd.spawn().unwrap());
        let out = helper.0.stdout.take().unwrap();
        common::read_until(out, &format!("helper {}", what), |said| said.contains("ready"));
        helper
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs as the helper that TNL_MEMFD_HELPER names. "hold" keeps descriptor
/// 3, "map" maps it and closes it, and "ask DIR NAME FLAGS" asks the
/// handout socket and says what came. Then it prints "ready" and waits to
/// be killed.
#[test]
#[ignore = "a role that another test runs"]
fn helper() {
    let Ok(what) = std::env::var("TNL_MEMFD_HELPER") else {
        return;
    };
    let say = |text: String| {
        // Write straight to the descriptor, because the harness captures
        // println!.
        let text = format!("{}\nready\n", text);
        unsafe { libc::write(1, text.as_ptr() as *const libc::c_void, text.len()) };
    };
    let words: Vec<&str> = what.split(' ').collect();
    match words[0] {
        "hold" => say(String::new()),
        "map" => {
            let mut file_stat: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(3, &mut file_stat) }, 0);
            let mapping = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    file_stat.st_size as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    3,
                    0,
                )
            };
            assert_ne!(mapping, libc::MAP_FAILED);
            unsafe { libc::close(3) };
            say(String::new());
        }
        "ask" => {
            let dir_path = std::ffi::CString::new(words[1]).unwrap();
            let dir = unsafe {
                libc::open(dir_path.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            };
            let base = std::ffi::CString::new(words[2]).unwrap();
            let mut fds = Vec::new();
            let line = match handout::ask_at(dir, &base, words[3].parse().unwrap(), &mut fds) {
                Ok(reply) => {
                    let mapping = unsafe {
                        libc::mmap(
                            std::ptr::null_mut(),
                            reply.size as usize,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_SHARED,
                            fds[0],
                            0,
                        )
                    };
                    format!(
                        "rc 0 id {:x} flags {} writable {}",
                        reply.id,
                        reply.flags,
                        mapping != libc::MAP_FAILED
                    )
                }
                Err(err) => format!("rc {}", err),
            };
            say(line);
            std::process::exit(0);
        }
        _ => panic!("no helper {}", what),
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[test]
fn a_region_is_made_sealed_and_read_only_where_asked() {
    let (fd, region) = memfd::create(&cfg(), name("made")).unwrap();
    assert_eq!(memfd::check(fd), Ok(region));
    let mut file_stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut file_stat) }, 0);
    assert_eq!(file_stat.st_mode & 0o7777, 0o600);
    assert_eq!(file_stat.st_size as u64, region.size);
    // No holder cuts or grows it under the others, or changes the seals.
    let eperm = |status: i32| {
        status != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    };
    assert!(eperm(unsafe { libc::ftruncate(fd, 4096) }));
    assert!(eperm(unsafe { libc::ftruncate(fd, region.size as i64 * 2) }));
    assert!(eperm(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_WRITE) }));
    // A read-only description is the same region, and is never mapped
    // writable.
    let read_only_fd = memfd::read_only(fd).unwrap();
    assert_eq!(memfd::check(read_only_fd), Ok(region));
    let write_map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            read_only_fd,
            0,
        )
    };
    assert_eq!(write_map, libc::MAP_FAILED);
    let read_map = unsafe {
        libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_SHARED, read_only_fd, 0)
    };
    assert_ne!(read_map, libc::MAP_FAILED);
    assert_ne!(unsafe { libc::mprotect(read_map, 4096, libc::PROT_READ | libc::PROT_WRITE) }, 0);
    // Each region has an id of its own.
    let (fd2, region2) = memfd::create(&cfg(), name("made")).unwrap();
    assert_ne!(region2.id, region.id);
    // What is no region is refused.
    let other = unsafe { libc::memfd_create(c"tnlock".as_ptr(), libc::MFD_CLOEXEC) };
    assert_eq!(unsafe { libc::ftruncate(other, region.size as i64) }, 0);
    assert!(memfd::check(other).is_err());
    for descriptor in [fd, read_only_fd, fd2, other] {
        unsafe { libc::close(descriptor) };
    }
}

#[test]
fn a_region_others_hold_or_map_is_found_and_taken() {
    let memfd_name = name("held");
    let (fd, region) = memfd::create(&cfg(), &memfd_name).unwrap();
    let held = Helper::start("hold", fd);
    let mapped = Helper::start("map", fd);
    let pid = |holder: &Helper| holder.0.id() as i32;
    let seen = memfd::holders(&memfd_name);
    assert!(seen.iter().all(|holder| holder.key == region.key));
    let by = |p: i32| seen.iter().find(|holder| holder.pid == p).cloned();
    let holder = by(pid(&held)).expect("the holder is not seen");
    assert_eq!(holder.fd, Some(3));
    let mapper = by(pid(&mapped)).expect("the mapper is not seen");
    assert!(mapper.fd.is_none() && mapper.range.is_some());
    // The holder's descriptor comes back through pidfd_getfd, which a
    // parent has over its child.
    let got = memfd::take(&holder).unwrap();
    assert_eq!(memfd::check(got), Ok(region));
    unsafe { libc::close(got) };
    // The mapper's only route is /proc/<pid>/map_files, and that open
    // needs CAP_SYS_ADMIN. Both outcomes are asserted against the
    // privilege, so neither branch passes for the wrong reason.
    match memfd::take(&mapper) {
        Ok(got) => {
            assert!(map_files_opens(), "map_files opened without the privilege for it");
            assert_eq!(memfd::check(got), Ok(region));
            unsafe { libc::close(got) };
        }
        Err(err) => {
            assert!(!map_files_opens(), "map_files refused with the privilege for it: {}", err);
            assert!(err.starts_with("map_files: "), "{}", err);
        }
    }
    drop((held, mapped));
    unsafe { libc::close(fd) };
}

#[test]
fn a_unit_is_the_first_cgroup_component_that_is_no_slice() {
    assert_eq!(unit_of("/system.slice/app.service"), Some("app.service"));
    assert_eq!(unit_of("/system.slice/app.service/payload"), Some("app.service"));
    assert_eq!(unit_of("/user.slice/user-0.slice/session-3.scope"), Some("session-3.scope"));
    assert_eq!(unit_of("/"), None);
    // This process's own unit comes through a pidfd.
    let mut sockets = [0i32; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                sockets.as_mut_ptr(),
            )
        },
        0
    );
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let own =
        unit_of(cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap()).map(str::to_string);
    assert_eq!(peer_unit(sockets[0]).ok(), own);
    unsafe {
        libc::close(sockets[0]);
        libc::close(sockets[1]);
    }
}

#[test]
fn the_handout_serves_whom_the_policy_allows() {
    let dir = Dir::new();
    let (fd, region) = memfd::create(&cfg(), name("served")).unwrap();
    let read_only_fd = memfd::read_only(fd).unwrap();
    let listener = handout::listen_at(dir.fd(), c"region").unwrap();
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let own =
        unit_of(cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap()).unwrap().to_string();
    // Each case is one turn, with its units and flags and what the helper
    // must say.
    let cases = [
        (vec![], 0, format!("rc 0 id {:x} flags 0 writable true", region.id)),
        (vec![own.clone()], 0, format!("rc 0 id {:x} flags 0 writable true", region.id)),
        (vec![own.clone()], 1, format!("rc 0 id {:x} flags 1 writable false", region.id)),
        (vec!["app.service".to_string()], 0, format!("rc {}", -libc::EACCES)),
    ];
    for (units, flags, want) in cases {
        let giver = Giver {
            read_write: fd,
            read_only: read_only_fd,
            id: region.id,
            size: region.size,
            units,
        };
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "helper", "--include-ignored", "--test-threads=1", "--nocapture"])
            .env("TNL_MEMFD_HELPER", format!("ask {} region {}", dir.0, flags))
            .stdout(Stdio::piped());
        let child = cmd.spawn().unwrap();
        let pid = child.id();
        let conn = unsafe {
            libc::accept4(listener, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC)
        };
        assert!(conn >= 0);
        let log = giver.serve(conn);
        let out = child.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(&want), "said {:?}, want {:?}", said, want);
        // Every attach is logged, with the pid, the unit and the access.
        assert!(
            log.contains(&format!("pid {} ", pid)) && log.contains(&format!("unit {}", own)),
            "{}",
            log
        );
        if want.starts_with("rc 0") {
            assert!(
                log.starts_with("attach ")
                    && log.contains(if flags == 1 { "read-only" } else { "read-write" }),
                "{}",
                log
            );
        } else {
            assert!(
                log.starts_with("refused ")
                    && log.ends_with(&format!("unit {} is not allowed", own)),
                "{}",
                log
            );
        }
    }
    for descriptor in [listener, read_only_fd, fd] {
        unsafe { libc::close(descriptor) };
    }
}
