// SPDX-License-Identifier: MIT
//! The basic flow of a file server, as examples/c/basic.c has it, in Rust
//! through tnlock-client. It attaches, opens a file by its name with
//! share modes, takes a byte-range lock, checks reads and writes against
//! the locks, unlocks, closes and detaches. Two SMB2 clients use one file.
//!
//! usage: example_rust REGION DIR
//!
//! REGION is the socket that tnlockd hands the region out on,
//! /run/tnlock/region on TrueNAS. DIR is a directory for the file.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::process::ExitCode;
use tnlock_client::{
    name_key, Ctx, Error, FileId, Key, Kind, LockReq, Open, Smb2Open, ACC_READ_DATA,
    ACC_WRITE_DATA, LK_EXCL, LOCK_WINDOWS, TNL_DELETE, TNL_READ, TNL_WRITE,
};

/// The id of an open file (S2.1), made as examples/c/example.h makes it.
/// The fsid is statfs's f_fsid and never st_dev. A filesystem without
/// generations, such as tmpfs, refuses the ioctl, and the generation is 0.
fn file_id(file: &File) -> io::Result<FileId> {
    let fd = file.as_raw_fd();
    let mut fs_stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(fd, &mut fs_stat) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let fsid = unsafe { std::mem::transmute::<libc::fsid_t, [u32; 2]>(fs_stat.f_fsid) };
    let mut gen: u32 = 0;
    if unsafe { libc::ioctl(fd, libc::FS_IOC_GETVERSION, &mut gen as *mut u32) } < 0 {
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOTTY | libc::EINVAL | libc::EOPNOTSUPP)) {
            return Err(err);
        }
    }
    let ino = file.metadata()?.ino();
    Ok(FileId { fsid: fsid[0] as u64 | (fsid[1] as u64) << 32, ino, gen, ..Default::default() })
}

/// The clients' ClientGuids.
const CLIENT1: Key = Key { hi: 0x1111, lo: 1 };
const CLIENT2: Key = Key { hi: 0x2222, lo: 2 };
/// The file's name in DIR.
const NAME: &str = "rust.dat";
/// Each open's lock owner is its persistent file id, which survives a
/// durable reconnect (S7.1).
const OWNER1: u64 = 0x101;
const OWNER2: u64 = 0x202;

/// Client 1 locks and writes LOCK_LEN bytes from 0, and client 2 reads
/// READ_LEN bytes from READ_OFF, inside them.
const LOCK_LEN: u64 = 100;
const READ_OFF: u64 = 10;
const READ_LEN: u64 = 20;

/// What the server's lookup of the file gave: its id and path, the key of
/// its name (S3.8), and the count of moves read before the lookup (S11.1).
struct Found<'a> {
    file: FileId,
    path: &'a [u8],
    name_key: u64,
    moves: u64,
}

/// An SMB2 open by `client` of the file that `found` names.
fn smb2<'a>(found: &Found<'a>, client: Key, access: u32, share: u32) -> Open<'a> {
    let args = Smb2Open { access, share, ..Smb2Open::default() };
    Open {
        client,
        path: found.path,
        name_key: found.name_key,
        moves: found.moves,
        ..Open::new(Kind::Smb2(args), found.file)
    }
}

fn run(region: &str, dir: &str) -> Result<(), String> {
    let dir = std::fs::canonicalize(dir).map_err(|e| format!("{dir}: {e}"))?;
    let path = dir.join(NAME);
    let file_err = |e: io::Error| format!("{}: {e}", path.display());

    // A server attaches once, and again for each thread that needs a
    // context of its own. ENOENT or ECONNREFUSED means that no tnlockd
    // serves REGION.
    let mut ctx = Ctx::attach(region).map_err(|e| format!("{region}: {e}"))?;

    // The file is there before the clients come.
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .map_err(file_err)?;

    // An open of a file that the server found by name passes the name's
    // key, so that it waits while another context creates that name
    // (S3.8). On a dataset whose lookups ignore case, every server passes
    // NAME_CASELESS.
    let dir_id = File::open(&dir)
        .and_then(|dir_file| file_id(&dir_file))
        .map_err(|e| format!("{}: {e}", dir.display()))?;

    // The server reads the count of moves before it looks the name up. If a
    // rename takes the path after the lookup, the open gives Error::Moved,
    // and the server looks the name up again (S11.1). It opens the file
    // itself, a descriptor for each client, since tnlock does no I/O on the
    // files it keeps state for (S1.7).
    let moves = ctx.moves();
    let file1 = OpenOptions::new().read(true).write(true).open(&path).map_err(file_err)?;
    let file2 = File::open(&path).map_err(file_err)?;
    let found = Found {
        file: file_id(&file1).map_err(file_err)?,
        path: path.as_os_str().as_bytes(),
        name_key: name_key(&dir_id, NAME.as_bytes(), 0),
        moves,
    };

    // Client 1 reads and writes, and lets others only read. Listings show
    // the path, the last close hands it to a delete (S3.5), and
    // Ctx::open_below compares it (S3.9).
    let open1 = ctx
        .open(&smb2(&found, CLIENT1, ACC_READ_DATA | ACC_WRITE_DATA, TNL_READ))
        .map_err(|e| format!("client 1's open: {e}"))?;

    // Client 2 asks to write, which client 1 does not share. A share
    // conflict first breaks the handle caching of every other key, and
    // gives Error::BreakPending while those breaks are due (S3.4). Client 1
    // holds no lease or oplock, so the server fails the create at once with
    // STATUS_SHARING_VIOLATION (MS-FSA 2.1.5.1.2.2).
    match ctx.open(&smb2(&found, CLIENT2, ACC_WRITE_DATA, TNL_READ | TNL_WRITE | TNL_DELETE)) {
        Err(Error::SharingViolation) => {
            println!("client 2 may not write while client 1 has the file open")
        }
        other => return Err(format!("client 2's open to write: {other:?}")),
    }

    // To read, client 2 must share writing, since client 1 writes.
    let open2 = ctx
        .open(&smb2(&found, CLIENT2, ACC_READ_DATA, TNL_READ | TNL_WRITE))
        .map_err(|e| format!("client 2's open to read: {e}"))?;

    // Client 1 locks its bytes. A Windows lock binds every read and write
    // of other owners (S7.8).
    let lock1 = LockReq {
        handle: open1.handle,
        owner: OWNER1,
        off: 0,
        len: LOCK_LEN,
        flags: LK_EXCL,
        kind: LOCK_WINDOWS,
        ..LockReq::default()
    };
    ctx.lock(&lock1).map_err(|e| format!("client 1's lock: {e}"))?;

    // The server checks each read and write before it does it. This read
    // of client 2's meets client 1's lock. The server fails it with
    // STATUS_FILE_LOCK_CONFLICT (MS-FSA 2.1.5.3).
    match ctx.io_check(open2.handle, OWNER2, READ_OFF, READ_LEN, false) {
        Err(Error::LockConflict { .. }) => println!(
            "client 2 may not read bytes {} to {} while client 1 locks them",
            READ_OFF,
            READ_OFF + READ_LEN - 1
        ),
        other => return Err(format!("client 2's read: {other:?}")),
    }

    // Client 2's lock fails at once, since it has no LK_WAIT. The server
    // answers STATUS_LOCK_NOT_GRANTED (MS-FSA 2.1.5.8). The lock in the
    // way comes back, as an NFS4 denial reports it.
    let lock2 = LockReq {
        handle: open2.handle,
        owner: OWNER2,
        off: 50,
        len: 10,
        kind: LOCK_WINDOWS,
        ..LockReq::default()
    };
    match ctx.lock(&lock2) {
        Err(Error::LockConflict { conflict: Some(blocker) }) => println!(
            "client 2's lock meets owner {:#x}'s lock of {} bytes at {}",
            blocker.owner, blocker.len, blocker.off
        ),
        other => return Err(format!("client 2's lock: {other:?}")),
    }

    // Client 1 writes inside its own lock.
    let buf = [b'x'; LOCK_LEN as usize];
    ctx.io_check(open1.handle, OWNER1, 0, buf.len() as u64, true)
        .map_err(|e| format!("client 1's write: {e}"))?;
    file1.write_all_at(&buf, 0).map_err(file_err)?;

    // An unlock names the range and owner of the lock it removes.
    ctx.unlock(&lock1).map_err(|e| format!("client 1's unlock: {e}"))?;

    // With the lock gone, client 2's read goes through.
    ctx.io_check(open2.handle, OWNER2, READ_OFF, READ_LEN, false)
        .map_err(|e| format!("client 2's read: {e}"))?;
    let mut got = [0u8; READ_LEN as usize];
    file2.read_exact_at(&mut got, READ_OFF).map_err(file_err)?;
    println!(
        "client 2 reads bytes {} to {} once client 1 unlocks",
        READ_OFF,
        READ_OFF + READ_LEN - 1
    );

    // A close drops the open's share modes and its locks (S7.10).
    ctx.close(open1.handle).map_err(|e| format!("client 1's close: {e}"))?;
    ctx.close(open2.handle).map_err(|e| format!("client 2's close: {e}"))?;
    // Dropping the context detaches. The last detach of a process ends
    // its owner (S1.5).
    drop(ctx);
    std::fs::remove_file(&path).map_err(file_err)?;
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: example_rust REGION DIR");
        return ExitCode::from(2);
    }
    match run(&args[1], &args[2]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("example_rust: {err}");
            ExitCode::FAILURE
        }
    }
}
