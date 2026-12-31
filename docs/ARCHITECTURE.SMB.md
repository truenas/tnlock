# Architecture: SMB servers

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: the tnlock calls that section 2 names are built, except those
marked proposed (SPEC S3.0, `TNL_KIND_SMB2`). A server's use of them is
a proposal.

This document says how an SMB2 server keeps its share modes, leases,
oplocks, byte-range locks, delete pending and durable opens in tnlock.
Section 2 lists the calls by the SMB2 operation that makes them.

## 1. Where to cut

Cut at the operation, not at the record. A store of records under the
server's own share-mode logic would still lock and read a record at each
step of that logic. It would also leave out the servers of other
protocols.

- One `tnl_open()` makes the share check, the oplock and lease checks,
  the grant and the open of a CREATE.
- One `tnl_close()` makes the close, the delete decision and the release
  of the open's grant and locks. `tnl_close_finish()` follows the
  unlink.
- No server code runs under a tnlock lock. Each step that would hold a
  record locked becomes one call or a listing.

## 2. Calls by operation

Every call names a file by its `tnl_fileid`, made as docs/README.md
(File identity) says. The id holds `f_fsid` of the file's filesystem
(never the device number), the inode and its generation. For a stream it
also holds `tnl_stream_hash()` of the server's stored name of the
stream.

| SMB2 operation | tnlock |
|---|---|
| CREATE (MS-SMB2 3.3.5.9) | `tnl_open()` of `TNL_KIND_SMB2` (SPEC S3.0). It passes the granted DesiredAccess and the ShareAccess. It passes the RequestedOplockLevel with the lease key and state, or with the open's own key for an oplock. The access is what MS-FSA grants. An open that supersedes an existing stream has DELETE. One that overwrites it, or adds a stream to an existing file, has FILE_WRITE_DATA (MS-FSA 2.1.5.1.2). Share modes see these rights. The share has the bits that MS-SMB2 3.3.5.9 (ForceSharedDelete, RestrictExclusiveOpens) and MS-FSA 2.1.5.1.2 and 2.1.5.1.2.2 add. The server sets `TNL_OPEN_TRUNCATE` for SUPERSEDE, OVERWRITE and OVERWRITE_IF, and `TNL_OPEN_SUPERSEDE` too for SUPERSEDE, so that share modes see its DELETE rather than a write (SPEC S3.1). It passes the name's path. A V2 lease passes the client's Epoch and LeaseState as sent, and the server answers with tnlock's `granted` and `epoch`. A new lease granted a state starts one above the Epoch. An existing one is promoted to what it can have of the state asked for, when that holds more than it has, since MS-SMB2 3.3.5.9 asks again without write caching and then without handle caching (SPEC S4.4). For a directory the server passes `TNL_OPEN_DIR`. Its lease then counts as a directory lease, which `tnl_dir_change()` breaks (SPEC S4.12), and gets no write caching (S4.4). Without the flag the lease does not count, and a change in the directory may leave it unbroken. A directory gets no oplock, since MS-FSA 2.1.5.18 fails an oplock request on a directory (SPEC S4.4). A server that drops such a request before the call saves a grant of state 0 per directory open. A stream open needs no `tnl_open()` of its base file. tnlock refuses it while the file is delete pending (SPEC S5.3), and holds a delete-pending file until the opens of its streams close (S3.5). `TNL_DELETE_PENDING` is STATUS_DELETE_PENDING, and `TNL_UNAVAILABLE` is STATUS_FILE_NOT_AVAILABLE. A create of a file with the persistent orphan of an SMB2 open gets it whether it conflicts with the orphan or not, as MS-SMB2 3.3.5.9 advises, unless the orphan holds another key's lease with read, write and handle caching (SPEC S3.4 step 3). A CREATE with the SMB3 POSIX create context passes `TNL_OPEN_POSIX` (POSIX-FSA 2.1.1.3). Such an open holds back no delete (SPEC S3.5). The server reads `tnl_moves()` before it looks the name up, and passes it in `moves`. `TNL_MOVED` means that a rename took the name after the lookup, so the server reads the count again and looks the name up again (SPEC S11.1). A rename's count sees only the opens that have a path (SPEC S3.9). So when the server learns a Windows open's path only after `tnl_open()`, it sets it with `tnl_open_set_path()` before it answers the create (MS-SMB2 3.3.5.9). `TNL_BREAK_PENDING` from that call means that another client's rename holds a directory above the path, and the server defers the create until `TNL_EV_RETRY`. Then `TNL_MOVED` means that the rename went ahead, and the server looks the name up again. |
| A CREATE that waits for a break | `TNL_BREAK_PENDING`, then `TNL_EV_RETRY` with the token. |
| A change in a directory (MS-SMB2 3.3.1.4) | `tnl_dir_change()` before the change and `tnl_dir_change_end()` after it, with the parent's id and the changing handle's ParentLeaseKey (SPEC S4.12). The first call's `what` is `TNL_DIR_NAMES` or `TNL_DIR_ENTRY`, as ARCHITECTURE.DIRS.md section 2 lists the changes. The first call comes after the steps that can defer the request. `TNL_BREAK_PENDING` from it says that an NFS4 directory delegation is being recalled, and the server defers the request as for any break until `TNL_EV_RETRY`. `TNL_BUSY` says that two changes of the server's context still run, so the server ends one of them before it calls again (SPEC S4.12). A set-info of FileAllocationInformation is a change too, since MS-FSA 2.1.5.15.1 breaks the parent. |
| The open(2) that may create the file | First `tnl_create_begin()` with the name's `tnl_name_key()` (SPEC S3.8). On a dataset whose lookups ignore case, every server passes `TNL_NAME_CASELESS`. `TNL_BREAK_PENDING` defers the create as a break does. If the open(2) made the file, the `tnl_open()` that follows passes `TNL_OPEN_CREATED` with the key, which ends the reservation. If it made none, or that open fails, `tnl_create_end()` ends it. Every other `tnl_open()` of a name passes its key, so it waits while another context creates that name. MS-FSA 2.1.5.1.1 makes the file and its first open in one operation. |
| CLOSE (MS-SMB2 3.3.5.10) | `tnl_close()`, the unlink, then `tnl_close_finish()` with the file and the result's cookie. For a directory opened with delete on close, the server checks at the close that it is empty, and closes with `tnl_close_flags()` and `TNL_CLOSE_NOT_EMPTY` when it is not, since MS-FSA 2.1.5.5 phase 1 marks only an empty directory deleted (SPEC S3.5). Until the finish the file takes no open, since MS-FSA 2.1.5.5 removes the name inside the close (SPEC S3.5). A process of the server that lives as long as the server registers a context with `tnl_delete_ctx()`, and finishes the deletes that no other process takes: it gets `TNL_EV_DELETE`, takes the path with `tnl_delete_take()`, unlinks and finishes. A directory it removes only if it is empty, as rmdir(2) does, since no server checked it at a close with no closer (SPEC S3.5). Those are the deletes of processes that end before their finish, and the deletes of closes with no closer. An orphan that expires or is purged, and the opens of a process that ends, close as `tnl_close()` would, delete on close included (SPEC S1.5, S6.3; MS-SMB2 3.3.4.17). When one was a file's last Windows open, or the last open of a delete-pending stream, its delete comes to that context. `TNL_CLOSE_DELETE` deletes the name or the stream the handle opened. `TNL_CLOSE_DELETE_FILE` comes at the close of a stream's last Windows open when its file waits to be deleted, and the server deletes the whole file by the path in the result (SPEC S3.5; MS-FSA 2.1.5.5 phase 3). |
| SET_INFO of FileDispositionInformation (MS-FSA 2.1.5.15.3) | `tnl_set_delete()`. tnlock keeps the setter's open cookie and path for the delete (SPEC S5.1, S3.5), and the server keeps anything else it needs to delete the file (section 3). It first breaks the handle caching of other keys (MS-FSA 2.1.4.12). `TNL_BREAK_PENDING` defers the set-info. |
| QUERY_INFO of DeletePending, and a check for other opens of a file | `tnl_file_info_get()`. |
| A break to send (MS-SMB2 3.3.4.6, 3.3.4.7) | `TNL_EV_BREAK` on the context's fd, in the server's event loop. When the server cannot send a break to its client, it acks it with 0 (MS-SMB2 3.3.4.6, 3.3.4.7). A lease break of a persistent open waits for the reconnect or the timeout instead. |
| OPLOCK_BREAK acknowledgment (MS-SMB2 3.3.5.22) | `tnl_break_ack()`. `TNL_NOT_BREAKING` maps to STATUS_UNSUCCESSFUL for a lease (MS-SMB2 3.3.5.22.2) and to STATUS_INVALID_DEVICE_STATE for an oplock (MS-SMB2 3.3.5.22.1). `TNL_INVALID` means the ack named a state above the target sent. It maps to STATUS_REQUEST_NOT_ACCEPTED for a lease (MS-SMB2 3.3.5.22.2). An oplock ack above the level sent ends at none (MS-SMB2 3.3.5.22.1, MS-FSA 2.1.5.19), so the server acks 0 for it. The timeout is in tnlock. After `break_ms` the break ends at none, with `TNL_EVF_TIMEOUT`. `break_ms` is 35 s by default. For a persistent handle it is 60 or 180 s with a lease (MS-SMB2 <248>), and 60 s with an oplock (<247>). |
| A write, a size change, a rename, a hard link or a security change (MS-FSA 2.1.4.12) | `tnl_break()`. It takes `TNL_BREAK_DATA` for writes, size changes and FSCTL_SET_ZERO_DATA, and `TNL_BREAK_NAME` for renames, hard links and short names. `TNL_BREAK_SECURITY` is for security changes, which break no oplock (MS-FSA 2.1.4.12). `TNL_BREAK_ATTR` is for times and attributes, and recalls NFS delegations only. When the write, rename or new security descriptor is done, the server calls `tnl_break_end()` with the same handle. Until then the break holds, and no other key gets back what it took (SPEC S4.11; MS-FSA 2.1.4.12). A close ends it too. |
| The lease table (MS-SMB2 3.3.1.11) | Grants in tnlock. The server keeps its LeaseTable, which ties a (ClientGuid, lease key) to one file (MS-SMB2 3.3.5.9.8). |
| A walk of a file's opens and grants | `tnl_file_opens()`. |
| SET_INFO of FileRenameInformation (MS-FSA 2.1.5.15.12) | `tnl_open_below()` with `TNL_BELOW_BREAK` and `TNL_BELOW_HOLD` before every rename of a directory. A count above 0 is STATUS_ACCESS_DENIED, after `tnl_open_below_end()` (SPEC S3.9; MS-FSA 2.1.5.15.12). `TNL_BREAK_PENDING` defers the rename until `TNL_EV_RETRY`. On a dataset where lookups ignore case the server adds `TNL_NAME_CASELESS`. Until the rename is done, another client's new Windows open below the directory gets `TNL_BREAK_PENDING`, and the server defers it as for a break. After the check, and before the rename of a file too, the server announces the move with `tnl_path_moving()`, the file's id and the new path. `TNL_BREAK_PENDING` from either call means that another client's rename holds the destination's directory, or moves something into the directory being renamed. The server defers the rename until `TNL_EV_RETRY` and then starts it again from the check (SPEC S3.9; MS-FSA 2.1.5.15.12, note 186). |
| Listings for administrators | `tnl_forall()`, `tnl_file_opens()`, `tnl_file_locks()`. |
| The end of a rename | `tnl_path_moved()` after the rename, with the file's id for a file and NULL for a directory, so every process's opens keep the right path (SPEC S11.1). It ends the announcement of `tnl_path_moving()`, and for a directory the hold of `tnl_open_below()`. A rename that fails ends the announcement with `tnl_path_moving()` of an empty path, and the hold with `tnl_open_below_end()`. `tnl_file_opens()` lists the processes with opens of the file, for a server that tells each of them the new name. |
| A rename into a directory | Before rename(2), the server opens the destination directory with `tnl_open()` of `TNL_KIND_SMB2`, with FILE_ADD_FILE access (FILE_ADD_SUBDIRECTORY to move a directory) and a share of read, write and delete, as MS-FSA 2.1.5.15.12 opens it. Both rights are write access for share modes (SPEC S3.1), so an open there that shares no write refuses it. `TNL_SHARING_VIOLATION` is STATUS_SHARING_VIOLATION. `TNL_BREAK_PENDING` waits while the handle caching of other keys breaks (SPEC S3.4). The server closes the open after the rename. |
| A rename onto an existing name (ReplaceIfExists) | Before rename(2), the server opens the target with `tnl_open()` of `TNL_KIND_SMB2`: DELETE access, a share of 0, no oplock, and `TNL_OPEN_TRUNCATE`. MS-FSA 2.1.5.15.12 breaks the target's oplocks as for an end-of-file change, which is what a truncation breaks. `TNL_BREAK_PENDING` waits for those breaks. `TNL_SHARING_VIOLATION` is STATUS_ACCESS_DENIED: "If there was not an oplock to be broken and TargetLink.File.OpenList contains an Open ..., the operation MUST be failed with STATUS_ACCESS_DENIED". An open with no read, write or delete access shares nothing with the target open (SPEC S3.2), so the server also checks with `tnl_file_info_get()` that the target has no other open, and that its streams have none. Then it renames, and closes the target open after. While that open lasts, no open with read, write or delete access can reach the target, so none writes to the file the rename removes. |
| A check for open streams or locks on a file | `tnl_file_info_get()` of the file itself. Its `stream_opens` counts the opens of the file's streams, and its `locks` counts the locks. |
| LOCK (MS-SMB2 3.3.5.14) | `tnl_lock()` of kind `TNL_LOCK_WINDOWS`, `tnl_unlock()`, `tnl_lock_test()`. An SMB3 POSIX open's LOCK is of kind `TNL_LOCK_POSIX`, with the open's own id as the owner, so that its locks replace and split each other as open file description locks do (POSIX-FSA 2.1.4.4). Such a lock binds no read or write (SPEC S7.8; POSIX-FSA 2.1.3.2), while a POSIX lock of a Windows open binds as S7.8 says. A lock first breaks other keys' grants, as a write does (SPEC S7.6; MS-FSA 2.1.5.8). The server can pass `TNL_LK_ALLOC` and the stream's allocation size. A lock at or beyond that size then breaks no lease or oplock (MS-FSA 2.1.5.8). `TNL_LOCK_CONFLICT` is STATUS_LOCK_NOT_GRANTED, `TNL_RANGE` is STATUS_INVALID_LOCK_RANGE, and `TNL_NOT_LOCKED` is STATUS_RANGE_NOT_LOCKED (MS-FSA 2.1.5.8, 2.1.5.9). `TNL_UNAVAILABLE` says that a disconnected persistent open, or a delegation kept for a reclaim, holds the file (SPEC S6.8, S7.6). The server answers it with STATUS_LOCK_NOT_GRANTED, as a conflict, since MS-SMB2 names no status for it. `TNL_BREAK_PENDING` without `TNL_LK_WAIT` means that the lock waits for a break, or for an NFS READ or WRITE with a special stateid over its bytes (SPEC S3.7, S7.6). The server keeps the request pending until `TNL_EV_RETRY`, as for a lease break, and tries again. The server takes an SMB2 LOCK array a range at a time and, when one fails, unlocks the ones before it, which is all MS-SMB2 3.3.5.14.2 asks. Windows does the same, so another client may see part of the set meanwhile. |
| READ and WRITE (MS-SMB2 3.3.5.12, 3.3.5.13), and the FSCTLs that read or write | `tnl_io_check()`, with the open's lock owner (SPEC S7.1). A read checks the range the client asked for, before it is cut at the end of file (MS-FSA 2.1.5.3). MS-FSA checks other operations the same way. FSCTL_SET_ZERO_DATA, FSCTL_FILE_LEVEL_TRIM and FSCTL_OFFLOAD_WRITE are checked as writes, and FSCTL_OFFLOAD_READ as a read (2.1.5.10.39, 2.1.5.10.6, 2.1.5.10.21, 2.1.5.10.20). FSCTL_DUPLICATE_EXTENTS_TO_FILE is a read of the source and a write of the target (2.1.5.10.4, SHOULD). MS-SMB2 checks a server-side copy the same way (3.3.5.15.6, SHOULD). `TNL_LOCK_CONFLICT` is STATUS_FILE_LOCK_CONFLICT. |
| A LOCK that may wait (MS-SMB2 3.3.5.14.2) | `TNL_LK_WAIT` and `TNL_EV_RETRY`. |
| CANCEL (MS-SMB2 3.3.5.16) of a CREATE or a LOCK that waits | `tnl_wait_cancel()` with the file, since the server never retries the request. The waits of the context on the file and their holds end at once, and the breaks go on (SPEC S4.9, S4.11; MS-FSA 2.1.5.20). The waits of a context on a file share one token, so the server retries its other requests that wait there. The server does the same for the requests that wait on a connection that it loses. |
| The expiry of a durable open (MS-SMB2 3.3.6.2) | Inside tnlock. An expired orphan closes as `tnl_close()` would, and a delete that it was the last to hold back comes to the context that the server registered with `tnl_delete_ctx()` (SPEC S6.3). |
| A durable disconnect and reconnect (MS-SMB2 3.3.5.9.7, 3.3.7.1) | Orphans and `tnl_reconnect(TNL_KIND_SMB2, ...)` (ARCHITECTURE.DURABLE.md). Before it, the server reads the open's blob with `tnl_orphan_get()` and checks DurableOwner from it, as MS-SMB2 3.3.5.9.7 fails another user's reconnect and keeps the open. When a connection is lost while its process goes on, the server closes each of its durable opens with `tnl_close_flags()` and `TNL_CLOSE_ORPHAN`. At a LOGOFF it uses `TNL_CLOSE_ORPHAN_ANY` (SPEC S6.2; MS-SMB2 3.3.7.1, 3.3.5.6). `TNL_CLOSE_ORPHANED` in the result says that the open became an orphan. Without it the open closed, as one in a break not yet acked does at the loss of a connection, and the server drops its own record of the open too. Otherwise that record would outlive the open that tnlock closed, and the reconnect would fail. tnlock purges an orphan when it conflicts, or when its grant would break to a state without handle caching (SPEC S6.3; MS-SMB2 3.3.4.7). The break of an orphan's lease that keeps handle caching goes to the context whose call breaks it, when that call has the lease's ClientGuid as its client key. With no such call, an orphan that is not persistent is purged too, as Windows servers close it, and its reconnect fails (SPEC S6.3; MS-SMB2 3.3.5.9.7). |

## 3. What stays in the server

- The deferred-open queue and interim responses. They wait for
  `TNL_EV_RETRY`.
- SMB2 break notifications and their acks, the lease version, and the
  LeaseTable (MS-SMB2 3.3.1.11).
- Anything else the server needs to delete a file, its own tables of
  sessions and opens, lock sequence numbers, any mapping of locks to
  fcntl locks, and kernel leases.
- Which opens are durable (MS-SMB2 3.3.7.1), with the break check of
  section 2.
- Counting and limiting what one client or user holds, such as its opens
  and locks. tnlock counts nothing per client (SPEC S10.7).
- Replay by CreateGuid, which opens may ask for a durable handle,
  ForceLevel2Oplock, scale-out shares, locks on a directory, and
  directory change notifications (MS-FSA 2.1.4.1, 2.1.5.11).
- The checks that need the file system (SPEC S1.7, S3.5). The server
  refuses delete pending on a directory that is not empty with
  STATUS_DIRECTORY_NOT_EMPTY (MS-FSA 2.1.5.15.3), and checks a directory
  at the close of its open with delete on close (MS-FSA 2.1.5.5 phase
  1). It refuses a create in a delete-pending directory with
  STATUS_DELETE_PENDING (MS-FSA 2.1.5.1). It finds that the parent is
  delete pending with `tnl_file_info_get()`.
- Delete pending by name rather than by file: hard links,
  STATUS_CANNOT_DELETE, and FILE_DISPOSITION_POSIX_SEMANTICS. tnlock's
  delete pending is per file (SPEC S3.5).
- Resilient handles. A server may answer FSCTL_LMR_REQUEST_RESILIENCY
  with STATUS_NOT_SUPPORTED, as MS-SMB2 3.3.5.15.9 allows. tnlock's open
  cannot become durable after it is made, and a non-persistent orphan
  needs handle caching and goes at its first break (SPEC S6.2, S6.3),
  while MS-SMB2 keeps a resilient open whatever its grant (3.3.7.1).

## 4. Loading the library

A server in C carries the public headers, `tnlock.h` and `tnlock_iter.h`
for its listings, and a wrapper that `dlopen()`s the library
(ARCHITECTURE.API.md). It then builds without the library, and can keep
its own code for this state for when the library is missing. That
fallback is the server's code, not part of tnlock. This repository does
not specify it, test it or depend on it. tnlock sees only the processes
that attach to its region (GAPS.md). So a server on its own code shares
no state with the callers of tnlock.

A server attaches through tnlockd's handout socket by default. One that
makes a region file itself does so with `tnl_serve()`, which is why
`tnl_serve()` stays public. `tnl_shutdown()` and `tnl_maintain()` belong
to tnlockd and are private (`include/tnlock_private.h`), and the wrapper
resolves neither. Bytes pass as `tnl_datum` (the open request, the
close's result, the listings and ten calls). Stream ids are 64 bits, and
`tnl_stream_hash()` returns a `uint64_t`, the XXH3-64 of the name (SPEC
S2.1).

## 5. Tests

A server keeps its own code for A/B runs, and as the fallback of
section 4. It runs the SMB2 test suites for leases, oplocks, directory
leases, byte-range locks, share modes, delete on close, streams,
renames, durable handles and replay, on its own code and on tnlock. A
result that differs is checked against MS-SMB2 and MS-FSA before it
counts as a regression. A promotion takes what it can have of the state
asked for (MS-SMB2 3.3.5.9), and a supersede or an overwrite meets the
share modes of MS-FSA 2.1.5.1.2 (section 2), so results there may differ
from the server's own code.

## 6. Decisions

1. SMB1 opens use plain share bits. tnlock has no DOS or FCB share
   modes.
2. The first server on tnlock has durable handles, since Windows clients
   ask for them on most opens. HA export and import, and persistent
   handles, come after it.
3. A server keeps its own code as the fallback of section 4. That code
   is the server's and not part of tnlock.

## 7. Open questions

1. Whether a create beside a disconnected persistent open pends or gets
   STATUS_FILE_NOT_AVAILABLE when that open's lease has read and handle
   caching. MS-SMB2 <302> does not say, and S3.4 answers
   `TNL_UNAVAILABLE`. It matters once a server makes persistent handles.
2. How Windows Server promotes a lease that cannot have the whole state
   asked for (S4.4). A test against Windows Server would show it.
