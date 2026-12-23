# Architecture

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

tnlock keeps the state that the processes of a node must share when they
serve or use the same files. That state is opens and share modes,
caching grants, byte-range locks, delete pending and durable opens. The
grants are SMB leases and oplocks, directory leases and NFS delegations.
tnlock is built for a variety of consumers, each with the semantics it
needs. An open is SMB-style, NFS-style or a plain local open. The rules
apply between opens of every kind. They are in `SPEC.md`. The C ABI is
`include/tnlock.h`, with the listing calls in `include/tnlock_iter.h`.
This repository is the Rust implementation.

## Shape

- A library, not a daemon on the call path. Every call runs in the
  caller's process, on a region of shared memory that all servers on the
  node map. A service, `tnlockd`, creates the region at boot, keeps it
  tidy and answers queries about it (ARCHITECTURE.DAEMON.md).
- Many small stripe locks, flat combining on busy stripes, and reads
  without locks for the most frequent checks.
- Undo logs and liveness checks. Any process can die at any instruction,
  and the others repair after it.
- Events, such as breaks and retries, come through an inbox per context
  and a pollable fd.

## The region's mapping

Each process maps the region between two guards (SPEC S10.8,
`layout.rs` `map_fd`):

```
  low addresses                                       high addresses
  +-----------+--------------------------------+-------------------+
  | guard     | the region, MAP_SHARED         | guard             |
  | PROT_NONE | starts at a 2 MiB boundary     | PROT_NONE, from   |
  | 2 MiB     |                                | the region's last |
  |           |                                | page to 2 MiB     |
  |           |                                | past the next     |
  |           |                                | 2 MiB boundary    |
  +-----------+--------------------------------+-------------------+
```

`map_fd` reserves the whole span first, as an anonymous `PROT_NONE`
mapping. It maps the region over the middle of it with `MAP_FIXED`, and
unmaps the slack outside the guards. One unmap takes the region and its
guards together. The guards hold no pages, and `MAP_NORESERVE` keeps
them out of the overcommit count. Each mapping costs 4 MiB or more of
address space and up to three more system calls. A call costs nothing
more.

Write protection (S10.8) is off by default. `write_protect = yes` in
`/etc/tnlock.conf` turns it on wherever the CPU and the kernel have
protection keys. With it on, each mapping is also tagged with the
process's protection key once it is mapped, locked, and built or checked
(`protect.rs` `tag`). The rule for region code is that it runs only
inside a window. One missed window crashes a server that has protection
on:

- Every C entry point that touches the region opens a `Window`
  (`protect.rs`) before its first access. The window gives the thread
  the right to write the region, and takes it away when the call
  returns. A thread outside a call may read the region but not write
  it.
- A listing suspends its window around each callback, since a
  callback is server code. A call that the callback makes opens a
  window of its own.
- The fast paths of `tnl_io_check` and of `tnl_break` with
  `TNL_BREAK_NO_HOLD`, and `tnl_moves`, only read. They open no
  window, and only make sure that the thread may read, since a thread
  made before the key was taken, and a signal handler, start with no
  access.
- `tnl_attach` reads the config before it opens its window, so the
  window already knows the key.

With protection off, a window costs a load of the key and a branch at
each end. The library has no thread of its own, and its fork handlers
touch only process memory, so no region code runs outside a call. A
signal handler runs with the kernel's default rights, so it cannot
write the region either, until it makes a call.

## File identity

A file is `{fsid, ino, gen, pad, stream}` (`tnl_fileid`, SPEC S2.1),
with `pad` 0. tnlock compares every field, `pad` too. Ids that differ
anywhere are different files. A server folds nothing into them. A file's
streams sit in its group of hash buckets, under its stripe lock
(ARCHITECTURE.DB.md), so tnlock counts their opens on the file itself
(`stream_opens`, SPEC S2.2).

- `fsid` is `f_fsid` of `statfs()` on the file's filesystem, as one
  64-bit value, with `val[0]` low and `val[1]` high. It is never
  `dev_t`. A `dev_t` is given out at mount time, and it changes across
  reboots and imports. Persistent handles and NFS reclaim need the same
  id after a reboot or a failover.
- `ino` is the inode (object) number.
- `gen` is the inode generation, from statx `STATX_GEN`. With it, a
  recycled inode number is a new file. It never meets the old file's
  opens, orphans, grants, locks, records or delete pending. It has 32
  bits because ZFS gives out exactly 32. `i_generation` is a
  `(uint32_t)` of ZFS's 64-bit attribute. statx and `FS_IOC_GETVERSION`
  return that value, and ZFS's NFS file handles carry 32 bits of it.
- `stream` is 0 for the file itself, else `tnl_stream_hash()` of the
  stream's canonical name (SPEC S2.1). The unnamed stream is the file
  itself, however a client names it, as `name::$DATA` or
  `dir:$I30:$INDEX_ALLOCATION` (MS-FSA 2.1.1.5, 2.1.5.1). So
  `tnl_stream_hash()` of the empty name is 0 as well.

On ZFS, `f_fsid` is the dataset's fsid guid. It is a random 56-bit
value, chosen when the dataset is created and stored on disk
(`zfs_vfsops.c` sets `statp->f_fsid` from `dmu_objset_fsid_guid()`). It
stays the same across reboots, export and import, and failover.

The one exception is a collision. A dataset can be loaded whose fsid
guid matches that of a dataset already loaded, for example a replica
received onto the same system. ZFS then replaces that guid in memory
with a fresh random value (`dsl_dataset.c`, `unique_insert()`, logged as
"ds_fsid_guid changed"). The value can then differ from one boot to the
next. State kept under the old value matches nothing, and never another
file. A durable or persistent reconnect of that dataset, or an NFS
reclaim, fails cleanly. The orphan's file id that `tnl_reconnect()`
returns is not the file the server opened. The old orphans expire. Live
state is not affected, because it does not outlive the boot.

A server caches `dev_t` to `f_fsid` within a boot, since `dev_t` is
stable while a filesystem is mounted. So a new filesystem costs one
`fstatfs()`, not one per open.

A rollback or a receive is the opposite case. It brings files back with
the same ids and other contents, and the dataset stays mounted and keeps
its fsid. Once the rollback or receive completes, the service that ran
it revokes the dataset with `tnlockctl revoke` or the JSON revoke
request. tnlockd then calls `tnl_fsid_revoke()` (SPEC S11.6) for
the dataset's fsid. That breaks every grant on the dataset to none, and
purges its orphans. So no client keeps caching the old contents, or
reclaims a handle on them. tnlockd revokes on its own only when the
fsid's last mount goes. That is an unmount, a destroy or an export, or a
snapshot's automount that expires (ARCHITECTURE.DAEMON.md, Watching
datasets).

## Limits

A region holds at most 2,097,151 (2^21 - 1) files with state at once.
Each stream counts as a file. A region holds at most 4,194,302 opens,
twice that. The open table has 2 x `max_files` + 1 slots, and slot 0 is
never used (`layout.rs` `compute_layout`). `max_files` (`tnl_config`,
`tnlockd --max-files`) defaults to 1,048,576. It is clamped to between
64 and the maximum. A full table gives `-ENOSPC` (SPEC S10.4).

The limit comes from the handle. A handle is 64 bits. It holds the
file's slot (21 bits), the low 21 bits of its open slot's generation,
and the open slot (22 bits).
With the file's slot in the handle, a call that takes a handle goes to
the file and its stripe without reading the open first.

The limit is in the code, and it can be removed at a cost:

- A handle without the file's slot, with 32 bits of generation and 32 of
  open slot, puts no limit on the files. It gives up what the file's
  slot gains. Byte-range lock and unlock lose about 8% of their
  throughput at one client. The I/O check of every read and write runs
  about 7% more instructions, and an open and close about 1.5% more. The
  7% is about half a cycle a call. In throughput, that is within the
  noise of code placement.
- Fewer generation bits move the limit at no cost in speed. Each bit
  added to the file slot takes two from the generation, because the open
  slot needs one bit more than the file slot. 24 bits of file slot leave
  15 of generation, for 16,777,215 files. The generation is what catches
  a server that uses a handle after closing it. With 15 bits, a closed
  handle is accepted again once the same process has reused its slot for
  the same file a multiple of 32,768 times. With 21 bits, as now, the
  multiple is 2,097,152.
- **2,097,152 is not a margin.** S1.4 says that after 2^21 closes of one
  slot, a closed handle can name a later open in that slot of the same
  process and file, so a server must not use a handle after its close.
  The per-context slot cache is last in, first out. `cache_put` stores
  at `n`, and `Txn::alloc` takes from `n - 1`. So a process with one
  open outstanding reuses the same slot every time, and a loop of opens
  and closes of one file wraps the 21 bits in about a second. The handle
  then comes back bit-identical. A server that still uses it after
  closing it reaches whichever open holds the slot at that time, and
  `tnl_io_check` answers for that open. Nothing has shipped, so the
  split is still free to change, at the costs of the two options above.
  A third option is not used here. It takes the file out of the handle,
  and mirrors the file's lock count into every open.

## Documents

| Document | Status | Content |
|---|---|---|
| ../SPEC.md | the contract | the rules S1 to S11, the workloads of the benchmark |
| SPEC-ALIGNMENT.md | reference | each rule and the MS-FSA, MS-SMB2 and RFC 8881 sections it follows |
| GAPS.md | review | what is covered, and what is missing |
| ARCHITECTURE.DB.md | built, and a proposal | tables, keys, indexes and sizes, and how the design compares with other stores |
| ARCHITECTURE.CONCURRENCY.md | built | stripe locks, combining, reads without locks, measured scaling |
| ARCHITECTURE.RECOVERY.md | built | transactions, undo logs, liveness, the end of an owner, damage |
| ARCHITECTURE.SECURITY.md | built | who may reach the region, what keeps everyone else out, guards and write protection |
| ARCHITECTURE.EVENTS.md | built | breaks, waiters, tokens, the doorbell |
| ARCHITECTURE.DAEMON.md | built | `tnlockd` (the region's keeper) and `tnlockctl`, listings, stats, the scrub |
| ARCHITECTURE.DIRS.md | built, and a proposal | directory leases and delegations, opens below a directory, and checks without locks |
| ARCHITECTURE.API.md | built, and a proposal | the C API, and how a server loads the library |
| ARCHITECTURE.SMB.md | built, and a proposal | how an SMB2 server uses tnlock, operation by operation |
| ARCHITECTURE.NFS.md | built, and a proposal | how an NFSv4.1 or v4.2 server uses tnlock, and what it needs beyond SMB |
| ARCHITECTURE.DURABLE.md | partly built | orphans, reconnect, NFS reclaim, HA export |
| ARCHITECTURE.ENGINE.md | partly built | the engine's seams (storage, change hook, time, liveness, events) |
| ARCHITECTURE.DIAGRAMS.md | built | processes, the region, a call, a death, breaks across protocols |

## Order of work

1. The rules aligned with MS-FSA, MS-SMB2 and RFC 8881
   (SPEC-ALIGNMENT.md), and the trims found by profiling. In progress.
2. The proposed API and tables (API, DB, DIRS, SMB, NFS), after the
   decisions below, measured against step 1. Partly built.
3. An SMB server and an NFS server on the new API.

## Decisions

1. One region per node, with the dataset GUID in the file key (DB 10.1).
2. SMB1 opens use plain share bits. tnlock has no SMB1 DOS or FCB share
   modes (SMB 6.1).
3. The first SMB server on tnlock has durable handles. HA export and
   import, and persistent (CA) handles, are not in it (SMB 6.2). A
   server keeps its own code as a fallback for when the library is
   missing. That code is the server's, and not part of tnlock (SMB 6.3).
4. NFS READ and WRITE honour SMB byte-range locks (SPEC S7.8; NFS 5.1).
   NFS4 opens are POSIX opens, so none of them counts as open below a
   directory (DIRS 7.3; SPEC S3.9).
5. Directory leases break on the MS-SMB2 3.3.1.4 list. That list is an
   entry added, deleted or renamed, and a change to the metadata of
   entries (DIRS 7.1; SPEC S4.12).
6. Swap: each attaching process locks the pages it touches
   (`mlock2(MLOCK_ONFAULT)`, best effort) (SECURITY 4).
7. Engine: per-owner open lists, so ending an owner does not scan the
   open table (DB 10.4). Opens stay 128 B, with the tag in a side chunk.
   Lock lists stay lists. A directory's rename walks the stripes for the
   opens below it (DB 10.2, 10.3, 10.5; DIRS 7.2; SPEC S3.9).

Two of these are built otherwise. The last detach of an owner finds its
opens in lists that its contexts keep in the process. But the end of a
dead owner still scans the open table (ARCHITECTURE.RECOVERY.md section
3). And an open slot is 256 B, with the open's path and tag in its
second half.

Still open is the HA export form, either a stream from the hooks or a
scan (DURABLE 7.2). It comes after the first branch.
