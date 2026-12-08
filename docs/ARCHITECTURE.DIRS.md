# Architecture: directories

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: sections 2 and 3 are built (SPEC S3.9, S4.12, S4.13, S11.1). The
reads without a lock of section 4 are a proposal. This document covers
directory leases and delegations, and the checks for open files that
SMB and NFS servers make on name operations.

## 1. What tnlock knows about directories

- A directory with an open is a FILE like any file. Its grants are SMB2
  directory leases, with read caching or read and handle caching and
  never write caching, and NFS4 directory delegations, which only read.
- An open stores the path that its server gives (SPEC S11.1). The check
  for opens below a directory compares those paths, and a rename moves
  them.
- tnlock never reads the file system.

## 2. Directory leases and delegations

A change in directory P runs between two calls (SPEC S4.12). The server
calls `tnl_dir_change(P, except, what)` before the change and
`tnl_dir_change_end(P, except)` after it.

- Every SMB2 lease of P that holds read or handle caching breaks to
  none, at both calls, without a wait (MS-SMB2 3.3.1.4). The second call
  catches a lease that was granted while the change ran.
- For a change of P's names or attributes (`TNL_DIR_NAMES`), every NFS4
  directory delegation of P is recalled, and the first call returns
  `TNL_BREAK_PENDING` until each is returned or revoked (RFC 8881
  10.9.2). A change of an entry's attributes (`TNL_DIR_ENTRY`) recalls
  none.
- The lease or delegation whose key is `except` keeps its state. For an
  SMB server that key is the ParentLeaseKey of the open that makes the
  change, and MS-FSA 2.1.4.12.2 compares the keys alone. For an NFS
  server it is the key of the client that makes the change, whose own
  delegation RFC 8881 10.9.2 does not recall.

| Change | P | what |
|---|---|---|
| Create of a name | the new name's parent | names |
| Overwrite at open (SUPERSEDE, OVERWRITE, OVERWRITE_IF) | the name's parent | entry |
| Delete at close, around the unlink | the name's parent | names |
| Rename | the old parent and the new one, two changes | names |
| Hard link | the new link's parent | names |
| Set-info or SETATTR of a directory | the directory itself | names |
| Set-info or SETATTR of an entry's attributes, times, size or allocation | the entry's parent | entry |
| Set-info of FileValidDataLengthInformation | the entry's parent | entry |
| Flush | the name's parent | entry |
| Close of a handle that wrote | the name's parent | entry |

MS-SMB2 3.3.1.4 revokes a directory's read caching before a name in it
is added, deleted or renamed, and before an entry's timestamps,
attributes or sizes change, as an overwrite at open changes them. MS-FSA
2.1.4.12 breaks the parent's read and write caching for an operation
with PARENT_OBJECT, and its note <42> lists the operations that Windows
8 and Windows Server 2012 check so: an open, a flush, a close,
FSCTL_SET_ENCRYPTION, and a set-info of basic, allocation, end-of-file,
rename, link, short-name or valid data length information.

NFS4 directory delegations come from `tnl_dir_deleg(P, client)`, which
GET_DIR_DELEGATION maps to (S4.13). None is granted beside an open of
another key that writes, deletes or denies reads, which would recall it
(S4.4). A delete of P that a close hands over drops P's delegations, and
their holders get the break marked as a timeout (S3.5; RFC 8881
10.9.2). They are recall-only, as in Linux 6.19, with no CB_NOTIFY. No
delegation is granted while a change runs in P's file stripe. Each
change counts itself in its stripe from its first call to its second,
with three exceptions (SPEC S4.12, S4.13). A context keeps two changes,
and a third takes the place of one that waits, which stops counting
until its retry. A call that fails leaves no count of its
own. A context's end ends its changes. A third change never takes the
place of one that runs, so a rename keeps both counts. While both of a
context's changes run, a third gets `TNL_BUSY`. A change raises its
stripe's count of changes before it looks for delegations, and a grant
raises the stripe's count of delegations before it looks at the
changes. Both steps are sequentially consistent, so one of the two
always sees the other.

The end breaks each lease that was granted while the change ran
(MS-SMB2 3.3.1.4), so it must not fail for want of an event node. The
open that grants a directory lease read or handle caching while a change
runs in the stripe keeps a node for that lease's break, on the
directory's list of spares, and marks the lease. The end's break of a
marked lease takes its node. A lease that goes frees its node, and so
does an end that leaves no change running in the stripe.

A directory without leases or delegations takes no lock in either
call, since each file stripe counts them. Each call then costs one load
of that count and one update of the stripe's count of changes.
Otherwise the call takes P's stripe lock and breaks the grants, and
events go to their home contexts. A break that takes away handle
caching needs an ack (S4.3).

The breaks that wait on SMB2 leases are not this call's. Before a rename
or a delete of a directory, a share conflict breaks the handle caching
of other keys as for any open (S3.4). Before a rename into a directory,
an SMB server opens the destination directory with FILE_ADD_FILE access
and a share of read, write and delete, as MS-FSA 2.1.5.15.12 opens it.
That open conflicts only with opens that share no write there, and
refuses while one remains. Before a rename of a directory,
`tnl_open_below()` breaks handle caching below it (section 3).

Opens of the directory itself follow the normal rules (SPEC S3.4,
S4.3). A rename or delete open of the directory that conflicts by share
mode breaks the handle caching of other keys, and waits for it (S3.4
step 4). A LOCAL delete open breaks handle caching in any case (S4.3).

## 3. Open files below a directory

`tnl_open_below(dir, flags, &count, &token)` counts the Windows opens,
live or orphan, below the directory at path `dir` (SPEC S3.9). It walks
the files of every stripe under the stripe's lock, and compares the
paths that servers stored with their opens.

- Only Windows opens count: SMB2 opens without `TNL_OPEN_POSIX`
  (POSIX-FSA 2.1.3.1). NFS4 and LOCAL opens are POSIX opens.
- With `TNL_BELOW_BREAK` it first breaks the handle caching and the
  batch oplocks of every file with an open below, of any kind (MS-FSA
  2.1.4.2; MS-SMB2 3.3.1.4, "The parent directory is being renamed").
  It purges the orphans there that hold handle caching and are not
  persistent (MS-SMB2 3.3.4.7). It recalls no delegation, since RFC 8881
  10.4.4 recalls one below a renamed directory only where open files
  deny the rename. It returns `TNL_BREAK_PENDING` while acks are due,
  and counts again on the retry, as NTFS does (MS-FSA note 186).
  Clients that only cache handles below close them on the break.
- `TNL_NAME_CASELESS` folds case as `tnl_name_key` does.

Renames:

- An SMB server, before every rename of a directory:
  `tnl_open_below(old, TNL_BELOW_BREAK | TNL_BELOW_HOLD)`. While the
  count is not 0 it calls `tnl_open_below_end()` and refuses with
  STATUS_ACCESS_DENIED (MS-FSA 2.1.5.15.12). So the check always covers
  the opens of every process.
- An NFS server, before a RENAME of a directory: the same call. It
  ignores the count, since POSIX allows that rename.
- The hold makes a new Windows open below the directory wait from the
  count until the rename is done, so the count and the rename act as one
  step. A path set below the directory on a Windows open
  (`tnl_open_set_path()`) waits too. POSIX, NFS4 and LOCAL opens never
  wait.
- Before any rename(2), the server announces the move with
  `tnl_path_moving(file, new)`. A move into a held directory waits for
  the hold, and a hold waits for a move announced into its directory.
  The one that waits starts its rename again after the retry, so no
  open comes below a held directory after its count (SPEC S3.9).
- After any rename, the server that made it calls `tnl_path_moved(file,
  old, new)`. It passes the file's id for a file, which takes that
  file's stripe alone, and NULL for a directory, which walks every
  stripe and then ends the hold. The stored paths of every process's
  opens, and the path of a delete pending, follow the name (SPEC
  S11.1). It ends the announcement too. A rename that fails ends the
  announcement with `tnl_path_moving()` of an empty path, and the hold
  with `tnl_open_below_end()`.
- An open whose lookup came before a rename and whose `tnl_open()`
  comes after it would keep the old path. So servers read
  `tnl_moves()` before each lookup and pass it with the open, which
  then gets `TNL_MOVED`, and the server looks the path up again (SPEC
  S11.1).
- Renames on the box itself (a shell, an app) bypass tnlock. They leave
  the stored paths at their old places.

## 4. Other checks without a lock

| Check | Caller | How |
|---|---|---|
| Is the parent delete pending (create in it) | an SMB create (SPEC S3.5) | `tnl_file_info_get()` of the parent |
| Does a base file have open streams | an SMB rename or delete of a base file | `tnl_file_info_get()` of the base file: `stream_opens` (SPEC S2.2) |
| Any opens, grants or locks at all | a server's fast path for an open, getinfo DeletePending | FILE counters |
| Is this I/O allowed | every READ and WRITE | `tnl_io_check()`, lock count first |

Proposed: all of them read under the FILE's seqlock and retry if it
moved (ARCHITECTURE.DB.md). Today `tnl_io_check()` reads the lock count
without a lock, and `tnl_file_info_get()` takes the file's stripe lock.

## 5. Paths

- A path is absolute on the node and `/`-separated, without a trailing
  `/`, `.` or `..`. SMB and NFS servers must give the same bytes for
  one name, apart from case. On a dataset with
  `casesensitivity=insensitive` or `mixed`, both pass
  `TNL_NAME_CASELESS`, and tnlock folds case as `tnl_name_key` does.
- A stream's open stores its base file's path. The stream is in the
  FileKey.
- An SMB server builds the path from the share's path and the name
  relative to it. An NFS server builds it from the export's path and
  the path it keeps from LOOKUPs. An NFS open by file handle passes no
  path, so it is never below a directory.

## 6. Cost

These are estimates, not measured yet.

| Operation | tnlock |
|---|---|
| Change in a directory without a lease or delegation | per call, one load and one update of the stripe's count of changes, without a lock |
| Change in a directory with leases | one stripe lock, one event per lease |
| Directory rename check | a walk of every stripe's files, one stripe lock at a time |
| Paths after a rename | the file's stripe, or for a directory a walk of every stripe |
| Create: is the parent delete pending | one lock-free probe (proposed) |
| A name's first open and last close | one load at the open, for a Windows open with a path (SPEC S3.9), and one load and one compare for an open that passes `moves` (S11.1) |

## 7. Decisions

1. Directory leases break on the MS-SMB2 3.3.1.4 list in section 2.
2. Opens below a directory are found by a walk at its rename, not by
   counts per directory. Counts would cost an update per level of the
   path at a name's first open and its last close.
3. NFS4 opens are POSIX opens. They never count below a directory, and
   delegations there are not recalled (RFC 8881 10.4.4).
4. NFS4 directory delegations are recall-only, as in Linux 6.19.
