# Architecture: durable state

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: orphans, reconnect, persistent orphans, courtesy orphans, grace
and orphan grants are rules (SPEC S6, aligned with MS-SMB2 and RFC
8881). The rest is design.

This document says what survives the end of a process, a server restart
and an HA failover.

## 1. Orphans (as built)

- An open with `TNL_OPEN_DURABLE` and a cookie becomes an orphan when
  its owner ends, if its grant holds handle caching and is not in a
  break, or if the open is persistent. Otherwise it closes (SPEC S6.2).
  `tnl_close_flags()` makes one open an orphan while its process goes
  on. With `TNL_CLOSE_ORPHAN` it applies the same test, for the loss of
  the open's connection (MS-SMB2 3.3.7.1). With `TNL_CLOSE_ORPHAN_ANY`
  any durable open becomes an orphan, for a LOGOFF (MS-SMB2 3.3.5.6).
  Its `durable_ms` then counts from the call.
  MS-SMB2 3.3.7.1 keeps a durable open with a lease or a batch oplock
  only while its OplockState is Held. `tnl_orphan_expired()` makes a
  durable NFS4 open a courtesy orphan at once, whatever its grant
  (S6.6). An orphan keeps its share modes, its grant (frozen), its
  byte-range locks, its blob (up to 1 KiB), its owner data (up to 64
  bytes) and its cookie. It has no handle.
- An orphan goes (SPEC S6.3) when a conflicting open purges it, or when
  an operation would break its grant to a state without handle caching,
  since it cannot ack. MS-SMB2 3.3.4.7 closes a durable open with no
  connection only then. A break that keeps handle caching keeps the
  orphan while a context can take the break. It goes to the context
  whose call breaks the lease, when that call has the lease's client
  key, as 3.3.4.7 sends it on a connection of the lease's ClientGuid.
  The operation then waits for the ack, or for the reconnect. With no
  such context, a persistent orphan's lease stays in its break, and
  waits for its reconnect. Any other orphan of the lease is purged at
  once, as Windows servers close such an open, and the operation goes
  on (S6.3). The orphan also goes when a timeout takes its handle
  caching, or when `durable_ms` passes after its owner's end or the
  call that made it an orphan. A courtesy orphan has a life of its own
  in place of that.
  `tnl_purge_orphan()`, `tnl_fsid_revoke()` and `tnl_grace_end()`
  purge one too (S11.5, S11.6, S6.7).
  `tnl_reconnect(kind, client, cookie, new_owner_data)` also ends it.
  The call gives the orphan to the caller with a new
  handle, its grant, its locks (same owner values), its blob and its
  owner data. New owner data, when the caller gives it, replaces the
  orphan's from then on. A break in progress comes back with the
  reconnect. The grant's home moves to the caller only when the old home
  has ended or holds no live open of the grant, and only a new home gets
  the break again (S6.4; MS-SMB2 3.3.4.7, 3.3.5.9.12). A persistent
  orphan can be in a break, and so can an orphan whose break keeps
  handle caching. So can any orphan after `tnl_fsid_revoke()` with
  `TNL_REVOKE_GRANTS` alone, which breaks the grant without a purge. A
  non-persistent orphan then goes at the timeout (S11.6, S6.3).
- An orphan that goes closes as `tnl_close()` would (SPEC S6.3). MS-SMB2
  closes a durable open that expires, or that a break leaves without a
  connection (3.3.6.2, 3.3.4.6, 3.3.4.7), as 3.3.4.17 does, and that
  close applies its delete on close (MS-FSA 2.1.5.5 phase 1). So does a
  lost connection's close of its other opens (3.3.7.1), which is an
  owner's end (S1.5). A clean disconnect closes the client's opens with
  `tnl_close()`.
- When such a close takes the last Windows open of a delete-pending
  file, or of its streams, or the last open of a delete-pending stream,
  no closer is there to take the delete. It goes to the context that
  `tnl_delete_ctx()` registered, as a delete does when a closer's owner
  ends before its finish (S3.5). That context gets `TNL_EV_DELETE` with
  the file and the delete cookie, takes the path with
  `tnl_delete_take()`, unlinks and calls `tnl_close_finish()`. The file
  takes no open meanwhile. It happens in the transaction that ends the
  open, so the event comes at its commit and a rollback undoes both.
  With no registered context, or a full waiter table, the delete drops.
  `tnl_fsid_revoke()` drops it too, since it follows a rollback or a
  receive that keeps the file ids, and a deleter would unlink the
  restored or received data (S11.6).
- The cookie index (client, cookie) finds the orphan on any file. Its
  entries are hints, checked against the open slot. A crash can leave
  only a stale entry. The next walk of its chain drops it. A lookup,
  insert or removal of any key in that bucket walks the chain.
- `crates/core/src/backend.rs` is the one place where durable state
  changes: opened, orphaned, reconnected, gone, and durable records.
  Its hooks do nothing today. A backend would also load the durable
  opens as orphans at `tnl_serve()`, so clients can reconnect after a
  full restart.

## 2. SMB

- Durable handles (DHnQ, and DH2Q without the persistent flag) use
  `TNL_OPEN_DURABLE`. The cookie is the persistent file id, and the blob
  is the server's record of the open. The server reconnects with
  `tnl_reconnect`.
- Persistent handles (CA shares) use `TNL_OPEN_PERSIST` (SPEC S3.4 step
  3, S6.3, S7.6). Conflicts do not purge their orphans, unless the grant
  is an oplock. An oplock break that cannot be sent closes the open
  (MS-SMB2 3.3.4.6). An SMB2 create of the file gets `TNL_UNAVAILABLE`
  (STATUS_FILE_NOT_AVAILABLE) while the orphan waits for its reconnect,
  whether it conflicts with the orphan or not, as MS-SMB2 3.3.5.9
  advises. The one exception is an orphan with another key's lease with
  read, write and handle caching, which note <302> breaks. An open or a
  lock that conflicts with that orphan, or would break its lease, waits
  for the lease to break. It waits for the break timeout at most, and
  the server sets `break_ms` to 60 or 180 s (MS-SMB2 <248>). An NFS4 or
  LOCAL open, or a lock, that conflicts with any other persistent
  orphan, or would break its grant, gets `TNL_UNAVAILABLE`. Once the
  break of such a lease has timed out, the lease is at 0. An SMB2 create
  then gets `TNL_UNAVAILABLE`, and a lock that only broke the lease goes
  on (SPEC S3.4 step 3, S7.6). A lock still meets the orphan's locks
  (S6.2). A persistent reconnect whose persistent file id is not found
  looks the open up by its CreateGuid (MS-SMB2 3.3.5.9.12). tnlock finds
  an orphan by its cookie only, so the server keeps that map.
- App instance ids (MS-SMB2 3.3.5.9.13). An open of another ClientGuid
  with the same AppInstanceId, path and share closes the old open,
  orphan or live, if the new user's maximal access to the file includes
  GENERIC_READ. For an orphan, the server calls
  `tnl_purge_orphan(ctx, kind, client, cookie)` (SPEC S11.5). A live
  open is closed by the process that serves it.
- Resilient handles stay in an SMB server (ARCHITECTURE.SMB.md section
  3). It may answer FSCTL_LMR_REQUEST_RESILIENCY with
  STATUS_NOT_SUPPORTED, as MS-SMB2 3.3.5.15.9 allows.

## 3. NFS

- An NFS server makes every open durable with `TNL_OPEN_PERSIST`.
  `client` is a key it makes from the client's client_owner4 (co_ownerid
  and co_verifier). `cookie` is its id for the open-owner and file, kept
  in its stable record. Its `durable_ms` covers a restart and the grace
  period after it. An orphan's clock starts when the old process ends
  (SPEC S6.3). The grace period starts when the new one starts, and
  lasts at least one lease period (RFC 8881 8.4.2.1). When the server
  process restarts, its state stays as orphans, and a client reclaims
  with `tnl_reconnect`. A reclaim carries no stateid, and the client may
  come back with a new client ID. An OPEN with CLAIM_PREVIOUS names only
  the open-owner and the file's filehandle (RFC 8881 8.4.2, 9.11,
  18.16.3). The client_owner4 stays the same when the server restarts
  (RFC 8881 18.35.4). So the server finds `client` and `cookie` again
  from the reclaim and its record. The orphan's locks come back with
  their `owner` values (SPEC S6.4), so the server's lock-owner ids stay
  the same across its restarts, made from what its record keeps. A
  delegation that the client kept after its last CLOSE stays as an
  orphan grant (SPEC S6.8). Its reclaim is a new open of the client,
  which takes the delegation back. A client that claims less than
  tnlock holds gets the grant lowered to its claim with
  `tnl_grant_release()` (SPEC S4.10). A claimed delegation that
  `granted` does not cover goes out with its recall field set (RFC 8881
  18.16.3). A reclaim of state that tnlock no longer holds, as after a
  reboot, is a new open only when the server's stable record shows that
  state still valid. Otherwise it gets NFS4ERR_NO_GRACE, since another
  client may have taken conflicting state meanwhile (RFC 8881 8.4.3,
  10.2.1). A conflicting SMB or NFS open gets `TNL_UNAVAILABLE` at
  once, instead of taking the file during grace. That is NFS4ERR_GRACE
  for NFS (RFC 8881 8.4.2.1), and STATUS_FILE_NOT_AVAILABLE for SMB.
- `TNL_UNAVAILABLE` covers an open or a lock that conflicts with a
  persistent orphan by share mode, or would break its grant or an orphan
  grant (SPEC S3.4, S6.8, S7.6). An SMB2 create of a file with the
  persistent orphan of an SMB2 open gets it even without a conflict
  (SPEC S3.4 step 3). During grace, tnlock may give a
  non-reclaim request `TNL_LOCK_CONFLICT` or `TNL_BREAK_PENDING`
  instead. An NFS server then answers NFS4ERR_GRACE itself, since the
  result does not say whether an orphan's lock or delegation caused it.
  It also answers NFS4ERR_GRACE to every non-reclaim OPEN or LOCK from a
  client that has not sent a global RECLAIM_COMPLETE (RFC 8881 8.4.2.1,
  18.51.3). An OPEN of CLAIM_DELEGATE_CUR or CLAIM_DELEG_CUR_FH is no
  such OPEN. RFC 8881 18.16.3 lets it through during grace, and 10.2.1
  says that the server "MUST allow them when made within the grace
  period" for a reclaimed delegation.
- The end of grace: `tnl_grace_end(ctx, TNL_KIND_NFS4, &n)` purges the
  NFS4 orphans and orphan grants whose opens and delegations were made
  before the calling process attached, which no client reclaimed (SPEC
  S6.7, S6.8). It ends an earlier instance first if no one ended it yet,
  and it judges an orphan by when its open was made, so an earlier
  instance's orphans go however late its end came. Courtesy orphans that
  the new instance makes stay. A reclaimed open brings back all its locks.
  The server unlocks those that its client did not reclaim, with the
  lock listing `tnl_file_locks`. A client's global RECLAIM_COMPLETE
  makes the rest of its state non-reclaimable (RFC 8881 18.51.3). The
  server may purge that client's orphans then, with
  `tnl_purge_orphan()`, and end the orphan grants its record names with
  `tnl_grant_release()` to 0.
- The list of clients that may reclaim is an NFS server's own stable
  record (RFC 8881 8.4.2.1, 8.4.3). tnlock does not keep it.
- A client that restarts sends EXCHANGE_ID with a new verifier. Once
  CREATE_SESSION confirms the new client ID, the old instance's opens
  and locks should go at once. Its delegations go too, unless the server
  supports CLAIM_DELEGATE_PREV or CLAIM_DELEG_PREV_FH (RFC 8881 18.35.4,
  10.2.1). The server closes or purges them (`tnl_purge_orphan()` for an
  orphan). It releases the delegations with `tnl_grant_release()`.
- Lease expiry of a client. The server revokes, with `tnl_close` of the
  client's opens and `tnl_grant_release` of its delegations. Or it keeps
  each open as a courtesy orphan, with `tnl_orphan_expired` (SPEC S6.6).
  That call says how long the orphan lasts, since a server may keep a
  quiet client for days while `durable_ms` covers its own restart. The
  server gets `TNL_EV_PURGED` when the orphan ends (SPEC S9.3).
  The client's delegations outlive its opens (SPEC S4.8), and RFC 8881
  10.2.1 lets the server free them at lease expiry too. A conflicting
  open, a conflicting lock, a conflicting `tnl_io_check`, or any break
  that would need its ack purges a courtesy orphan with all its locks,
  even of a persistent open. A lock test does not count its locks. RFC
  8881 8.4.3 says its locks "MUST be revoked as necessary so as to avoid
  interfering with such conflicting requests".
  An SMB durable orphan gives way to the same conflicts, except I/O
  checks and locks that break no grant (SPEC S6.2). A conflicting open
  or lock breaks its grant first. It cannot ack, so a break that takes
  handle caching purges it, and one that keeps handle caching waits for
  its reconnect or its timeout (SPEC S6.3, S7.6; MS-SMB2 3.3.4.7). A
  persistent orphan keeps blocking until reconnect or expiry, unless
  its grant is an oplock (SPEC S6.3).

## 4. A node restart (single node)

The region lives in memory, so a reboot loses it. SMB clients reopen.
NFS clients reclaim in the grace period of their server's new
instance. No orphan is left to hold SMB off during that grace period
(GAPS.md).

## 5. HA pairs

- Orphans are kept under their file's `tnl_fileid`, whose `fsid` is the
  dataset's `f_fsid`. That is the same on both controllers and after a
  reboot (docs/README.md, File identity). If ZFS replaced a dataset's
  fsid guid at load, the dataset's orphans match nothing. Reconnects
  fail, and the orphans expire.

- An HA pair can keep a copy of every durable SMB handle on the standby
  controller, so that its handles outlive a failover.
- With tnlock that takes two calls. The first exports a durable open
  (its record, below), fed from the `backend.rs` hooks on the active
  side. The second imports one. It creates the orphan on the new active
  controller before clients reconnect.

## 6. The durable record

An export or import carries these fields for one durable open:

- FileKey
- client and cookie
- its kind, access, share and flags
- the name's path and parent
- lease key, and the grant's kind, state, epoch and `break_ms`
- `durable_ms`
- blob
- owner data
- tag
- its byte-range locks (owner, offset, length, kind, flags)

The open's path and tag are stored today (SPEC S11.1). The name's parent
comes with the proposal (ARCHITECTURE.DB.md NAME).

## 7. Open questions

1. Settled. A persistent orphan is purged at the first of these: its
   expiry (SPEC S6.3), `tnl_purge_orphan()` or `tnl_fsid_revoke()`
   (S11.5, S11.6), or `tnl_grace_end()` (S6.7). One whose grant is
   an oplock goes as other orphans do (S6.3). A courtesy orphan gives
   way to every conflict, even when its open is persistent (S6.6).
2. The export and import calls for an HA pair. Should they be a stream
   of records from the hooks, or a scan when the standby asks?
