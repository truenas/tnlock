# What the library covers, and what it does not

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

The rules it implements are in `../SPEC.md`. `SPEC-ALIGNMENT.md` lists
the protocol sections each rule follows. Each gap below cites the
sections it misses.

## Covered

- Opens of three kinds, each in its protocol's own terms (S3.0): an SMB2
  CREATE, an NFSv4.1 or v4.2 OPEN, and a LOCAL open that denies nothing,
  for local programs, object stores and NFS4 REMOVE and RENAME. Their
  share modes and share reservations meet across processes and protocols
  (S3). Attribute opens follow the rule per grant kind (S3.3).
- Caching grants: SMB2 leases by lease key, SMB2 oplocks, and NFS4
  delegations asked for by the WANT bits (S3.0, S4). Leases and oplocks
  follow the MS-FSA rules for oplocks but for the gaps below. Break
  targets, acks, epochs, a break timeout per grant, `TNL_EV_RETRY` for
  the waiter, the waiter's deadline (`wait_ms`, `tnl_token_wait`), and
  DELEGRETURN through `tnl_grant_release`.
- Byte-range locks of two kinds, Windows and POSIX, with the I/O check
  on the read and write path (S7). Windows locks bind every open's
  I/O. POSIX locks bind an SMB2 open's I/O and are advisory to NFS4 and
  LOCAL I/O (S7.8). One taken through an SMB2 POSIX open binds no I/O.
  A blocking lock describes the lock it waits for (S7.7), as an NFS4
  LOCK denial needs.
- Delete pending, with the setter's cookie and path handed to the
  server that closes the file's last Windows open, or a stream's last
  open of any kind (S3.5, S5). When that
  open is an orphan that ends, or an open whose owner ends, its delete
  on close applies, and the delete goes to the context that
  `tnl_delete_ctx()` registered (S1.5, S6.3). A delete-pending file
  takes no new open of its streams (S5.3; MS-FSA 2.1.1.4).
- Creates: a server reserves a name before it makes it, and an open of
  the name from another context waits for the creator's open (S3.8).
- Directory leases and NFS4 directory delegations: a change in a
  directory breaks its other leases and recalls its other clients'
  delegations when the server that makes it calls `tnl_dir_change()`,
  as SMB and NFS servers do for the changes S4.12 lists (S4.12, S4.13). A
  change from outside them breaks nothing (see the integration gaps
  below). Delegations are recall-only, without CB_NOTIFY, as in Linux
  6.19.
- Durable opens: orphans that keep share modes, grant, locks and
  blob, `tnl_reconnect`, expiry, persistent orphans and
  `TNL_UNAVAILABLE` (S6). `tnl_purge_orphan` purges one by (kind,
  client, cookie) (S11.5). That is what an SMB3 app instance id needs
  when the old open is an orphan (MS-SMB2 3.3.5.9.13).
- Events and the doorbell (S9), records (S8) and listings (S11.2,
  S11.3). The stats (S11.4) and `tnl_fsid_revoke` (S11.6) are private
  (`include/tnlock_private.h`). The service that runs a rollback or a
  receive calls `tnlockctl revoke` once that completes.

The conformance suite (`tests/c/conform_*.c`) checks each of these
between real processes, through the C ABI.

## Gaps

Protocol rules a server cannot get from the library yet:

- A move of a directory below a cut path (S11.1) leaves the cut path
  where it was, though the open may have moved with the directory. A
  hold of the directory's new place then misses the open, which MS-FSA
  2.1.5.15.12 refuses (S3.9).
  Deferred.
- A directory whose path is longer than `TNL_PATH_MAX` cannot be held
  (S3.9), so its rename goes on with no check for open files below it,
  which MS-FSA 2.1.5.15.12 requires.
  Deferred.
- After a reboot or a failover no NFS state is left, since the region
  lives in memory. So during an NFS server's grace period (S6.7) an
  SMB open or lock can take what an NFS client then reclaims (RFC 8881
  8.4.2.1).
  A limit.
- No call grants a delegation of a file without an open
  (WANT_DELEGATION, RFC 8881 18.49), and CLAIM_DELEGATE_PREV is not
  supported. Both are optional (RFC 8881 18.16.3, 10.2.1).
  Deferred.
- Delete pending is kept per file, not per link. So a delete-pending
  file takes no open through any of its hard links, where MS-FSA 2.1.1.4
  and 2.1.5.5 phase 3 mark and remove one link (S3.5, S5.3).
  Deferred: it needs the names that docs/ARCHITECTURE.API.md proposes.
- Any SMB2 create of a file id with the persistent orphan of an SMB2 open
  gets `TNL_UNAVAILABLE` (S3.4 step 3), whatever its dialect and name.
  The SHOULD of MS-SMB2 3.3.5.9 covers SMB 3.x creates of the orphan's
  Open.FileName.
  Deferred: it shows only once an SMB server makes persistent handles.
- An attribute open that truncates breaks other keys' grants as a
  truncation does (S3.3), where the OPEN case of MS-FSA 2.1.4.12 returns
  first for attribute-only access.
  A limit: a truncation must take the caches of the old data away.
- Write caching and a batch oplock ignore other opens with only
  READ_ATTRIBUTES, WRITE_ATTRIBUTES and SYNCHRONIZE (S4.4), where MS-FSA
  2.1.5.18 and 2.1.5.18.1 count every open of the stream.
  A limit.
- An ack of read and handle caching to a lease whose break target fell
  to none breaks the lease to read caching, and the ack of that breaks
  it to none, while the waiters wait on (S4.5, S4.9). The case
  (READ_CACHING|WRITE_CACHING|HANDLE_CACHING|EXCLUSIVE|
  BREAK_TO_NO_CACHING) of MS-FSA 2.1.5.19 grants read and handle
  caching there and releases the waiters, which 2.1.4.12.1 resumes.
  Windows servers send these breaks.
- A non-persistent orphan whose lease break times out is purged (S6.3).
  MS-SMB2 3.3.6.5 sets the lease to NONE and closes no open, and 3.3.6.2
  keeps the open until its timer.
  Deferred.
- A break of a lease whose opens are all orphans and whose home ended
  reaches another context of the lease's client only when that context
  makes the call that breaks it (S4.4, S6.3). MS-SMB2 3.3.4.7 sends it
  on any connection of the ClientGuid. Otherwise a non-persistent
  orphan of the lease is purged, as when the send fails.
  A limit: tnlock keeps no table of a client's contexts.
- A non-persistent orphan whose lease break no context can take is
  purged at once (S3.4 step 3, S6.3). MS-SMB2 3.3.4.7 completes that
  break with NONE and closes no open, so MS-FSA 2.1.5.18.1 refuses write
  caching to the next open while the orphan stays.
  Windows servers close the open.
- `tnl_name_key` folds case but not Unicode normalization. On a dataset
  with ZFS `normalization` set, two spellings of one name get two keys,
  so an open of one does not wait for a create of the other (S3.8; RFC
  8881 9, MS-FSA 2.1.5.1.1).
  Plan: fold the normalization forms in `tnl_name_key` as well.

Security and robustness:

- An I/O check walks every lock of its file. The cap of S10.7 bounds
  that at 65536 by default, since every lock and every split counts
  against it, but a file with many stacked locks still makes each of
  its checks slow.
  Plan: an index of a file's locks by offset, so that a check visits
  only the locks that overlap it.
- `durable_ms` and `break_ms` have no cap: up to 49.7 days.
  Plan: a cap in `tnl_config`.
- A crashed server's core dump holds the region (no MADV_DONTDUMP).
  Plan: `MADV_DONTDUMP` on the mapping.

Integration gaps, outside the protocol rules:

- Only a process that attached is seen. The state is advisory between
  participants: a local write, `rsync`, iSCSI or a `zfs recv` breaks
  no grant and sees no lock. Byte-range locks are not mirrored into
  POSIX record locks, and grants are not mirrored into kernel leases
  (`F_SETLEASE`). The only record lock the library takes is on the
  region file, for liveness (`crates/core/src/sys.rs`).
  A limit.
- So an in-kernel NFS server cannot call it. An NFS server in user
  space can, and its opens then break SMB oplocks and leases. `nfsd`
  would need an upcall.
  A limit.
- Valgrind's memcheck runs over `tests/mp` (`VALGRIND=1`), but nothing
  runs it over the conformance suite or the stress programs.
  Plan: run it over both.
- `tests/mp/mp_guard`, scribbling the front half of the region, can
  fault in `tnl_close`, through `remove_open`, at address 0 through a
  `FileSlot` pointer. It happens rarely, and is not diagnosed.
  Plan: diagnose it.
- No durable backend, only its hooks (ARCHITECTURE.ENGINE.md).
  Deferred: it comes with the HA export (ARCHITECTURE.DURABLE.md).
- tnlockd sees a process that maps a removed region only if it may read
  that process's `/proc/<pid>/maps` and the process maps the region at
  the same path. A server that calls `tnl_serve()` itself makes a new
  region beside a removed one.
  A limit.
- Under Yama's `ptrace_scope` 3 no process can fetch another's
  doorbell. Rings between processes then fail, and events wait for
  `tnl_events()`.
  A limit.
