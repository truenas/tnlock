# Architecture: the C API

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: the calls of section 1 are built (`include/tnlock.h`,
`include/tnlock_iter.h`, SPEC.md). Section 2 is the proposal. It covers
what an SMB server (ARCHITECTURE.SMB.md), an NFS server
(ARCHITECTURE.NFS.md) and directories (ARCHITECTURE.DIRS.md) need.
Nothing has shipped, so the headers and SPEC.md change when the proposal
is agreed. There is no compatibility to keep.

## 1. Today

| Group | Calls |
|---|---|
| Life cycle | `tnl_serve`, `tnl_attach`, `tnl_detach`, `tnl_name`, `tnl_info` |
| Opens | `tnl_open`, `tnl_open_upgrade`, `tnl_open_downgrade`, `tnl_name_key`, `tnl_create_begin`, `tnl_create_end`, `tnl_dir_change`, `tnl_dir_change_end`, `tnl_dir_deleg`, `tnl_open_below`, `tnl_open_below_end`, `tnl_path_moving`, `tnl_close`, `tnl_close_flags`, `tnl_close_finish`, `tnl_delete_ctx`, `tnl_delete_take`, `tnl_set_delete`, `tnl_reconnect`, `tnl_orphan_get`, `tnl_orphan_expired`, `tnl_grace_end`, `tnl_file_info_get` |
| Grants | `tnl_break_ack`, `tnl_break`, `tnl_break_read`, `tnl_break_end`, `tnl_grant_release`, `tnl_break_extend`, `tnl_token_wait`, `tnl_wait_cancel` |
| Byte-range locks | `tnl_lock`, `tnl_unlock`, `tnl_lock_test`, `tnl_lock_test_file`, `tnl_io_check` |
| Files | `tnl_fileid` (`fsid`, `ino`, `gen`, `pad`, `stream`), `tnl_stream_hash` |
| Records | `tnl_rec_put`, `tnl_rec_get`, `tnl_rec_del`, and the same with `_file` for records keyed by a file |
| Events | `tnl_event_fd`, `tnl_events` |
| Names and tags (S11.1) | the `path` and `tag` datums of `tnl_open_req`, `tnl_open_set_path`, `tnl_path_moved`, `tnl_open_set_tag`, `tnl_set_tag`, and `tnl_moves` with the `moves` of `tnl_open_req` |
| Listings (S11.2, S11.3) | `tnl_forall`, `tnl_file_opens`, `tnl_file_locks`, `tnl_rec_forall`, `tnl_proc_forall` |
| Housekeeping (S11.5) | `tnl_purge_orphan` |

The listings are declared in `include/tnlock_iter.h`, and the rest above
in `include/tnlock.h`. `tnl_shutdown` (S10.2), `tnl_maintain` (S11.5),
`tnl_fsid_revoke` (S11.6), `tnl_stats_get` (S11.4) and `tnl_config_file`
(S10.8) are exported for tnlockd, tnlockctl and the test programs. They
are declared in `include/tnlock_private.h`, outside the ABI (`ABI.md`),
and no server calls them. A server that makes its own region file keeps
`tnl_serve` public.

A result of 0 is success. A positive value is a protocol outcome
(`TNL_SHARING_VIOLATION`, `TNL_DELETE_PENDING`, `TNL_BREAK_PENDING`,
`TNL_LOCK_CONFLICT`, `TNL_NOT_BREAKING`, `TNL_UNAVAILABLE` ...). A
negative value is `-errno`.

### The request of an open

An open says whose rules it follows (SPEC S3.0), in that protocol's own
terms. tnlock turns it into one model:

| `kind` | The request | What the server passes |
|---|---|---|
| `TNL_KIND_SMB2` | an SMB2 CREATE | the DesiredAccess as granted, and the ShareAccess. The RequestedOplockLevel, with the lease key, LeaseState and epoch of a lease, or a key of the open's own for an oplock |
| `TNL_KIND_NFS4` | an NFSv4.1 or v4.2 OPEN | `share_access` and `share_deny` of OPEN4args, WANT bits included. A key of the client's client_owner4, as `client` |
| `TNL_KIND_LOCAL` | an open that denies nothing and caches nothing | the read, write and delete access of what the caller is about to do: an object store's request, a local process, an NFS4 REMOVE or RENAME. With `TNL_OPEN_IO`, the bytes of an NFS4 READ, WRITE or SETATTR with a special stateid (S3.7) |

Some flags belong to no protocol, and are common to every kind. They are
durable, persistent, directory, truncating, delete on close, and created
(`TNL_OPEN_CREATED`, S3.8). The allocation size flag (`TNL_OPEN_ALLOC`)
is a common flag too. But only an SMB2 open may set it, since the size
is in `args.smb2` (S3.0). Only an SMB2 open passes `TNL_OPEN_POSIX` (S3.0).
Only a LOCAL open passes `TNL_OPEN_IO` (S3.7). The header names no
protocol constant, because each server has its own. A lock says its
kind the same way, `TNL_LOCK_WINDOWS` or `TNL_LOCK_POSIX` (S7.1). The
kind of the open that an I/O check goes through decides which locks
bind it (S7.8). `tnl_break()` names what the operation changes: data, a
name, the security, or other attributes (S4.7). With `TNL_BREAK_NO_HOLD`
it makes no hold (S4.7).

The translation from each protocol's terms is in tnlock
(`crates/core/src/req.rs`), with its tests (`crates/core/tests/req.rs`,
`tests/c/conform_kind.c`). Oplocks break by the MS-FSA rules for oplocks
(S4.3; MS-FSA 2.1.4.12), not by the lease rules. The lease rules
would leave states such as read and handle caching, which no oplock
level has.

### Where the calls come from

Following MS-FSA, MS-SMB2 and RFC 8881 gives the API these parts:

- `tnl_break()`, for writes, size changes, renames, and security and
  attribute changes
- `tnl_grant_release()` (DELEGRETURN)
- `tnl_lock_test_file()` (LOCKT without an open)
- a retry token on `tnl_set_delete()`, which breaks handle caching first
- the conflict description from `tnl_lock()`
- `TNL_OPEN_DIR` and `TNL_OPEN_PERSIST`
- the request's epoch and break timeout
- the break-in-progress flags of `tnl_open_res` and `tnl_reconnect_res`
- `TNL_EVF_TIMEOUT`
- recorded attribute opens

S11 serves `tnlockd` and `tnlockctl` (ARCHITECTURE.DAEMON.md). It gives
a path and a tag per open, an owner's tag, listings, stats, a sweep on
demand and the purge of an orphan. A listing reads each file under the
file's lock. It hands what it read to a callback outside every lock,
with a cursor to page it.

The file id is `{fsid, ino, gen, pad, stream}`, and tnlock compares
every field (S2.1; docs/README.md, File identity). The caller folds
nothing into it.

The header's version is 1. Nothing has been released, and nothing
outside this repository calls the library. So the version stays 1 until
a release (`ABI.md`).

## 2. Proposed changes

### Opens

The request has room for these, each in the member of its protocol or
among the common flags:

- Built already: `alloc_size` (`TNL_OPEN_ALLOC`, `TNL_LK_ALLOC`; SPEC
  S4.4, S7.6). Locks at or beyond it keep no shared grant away and break
  no lease (MS-FSA 2.1.5.18, 2.1.5.8).
- Built already: `TNL_OPEN_POSIX` (SPEC S3.0, S3.5). It marks an SMB3
  POSIX open, which holds back no delete (POSIX-FSA 2.1.4.2).
- Built already: `name_key` and `TNL_OPEN_CREATED` (SPEC S3.8). The flag
  says the open created the name, and ends the creator's reservation.

### New and changed calls

| Call | Purpose |
|---|---|
| `int tnl_set_event_ctx(ctx)` | this context gets every event of its owner |
| `tnl_set_delete()` per name | delete pending per name, for a file with hard links (docs/GAPS.md). The built call sets it per file, with the setter's cookie and path (S5.1, S3.5) |
| lock count per handle | for NFS4ERR_LOCKS_HELD at CLOSE (RFC 8881 9.8) |
| `int tnl_file_info_get(ctx, file, uint64_t name, info)` | adds delete pending of `name`, the union of grant states, access and share. The count of open streams is built (`stream_opens`, S2.2). |
| `int tnl_grant_get(ctx, file, client, lease, info)` | state, epoch, break target |
| `int tnl_watch(ctx, file, uint64_t *token)` | `TNL_EV_RETRY` at the next change of the file |

Built already from this proposal: the owner's and the open's tags
(`tnl_set_tag`, `tnl_open_set_tag`), the purge of an orphan
(`tnl_purge_orphan`), the end of a context's waits on a file
(`tnl_wait_cancel`, S4.9), the setter's path in the result of the last close
(S3.5), and listings whose callback may call tnlock. So is
the I/O check that binds NFS4 I/O by Windows locks only, which the
open's kind decides (S7.8). So is the I/O open (`TNL_OPEN_IO`, S3.7),
for NFS I/O with a special stateid, in place of file-id forms of
`tnl_io_check` and `tnl_break`. So are the directory change calls
(`tnl_dir_change`, `tnl_dir_change_end`, S4.12), directory delegations
(`tnl_dir_deleg`, S4.13), the check for opens below a directory
(`tnl_open_below`, `tnl_open_below_end`, S3.9), the announcement of a
move before its rename (`tnl_path_moving`, S3.9), and the move of
stored paths after a rename (`tnl_path_moved`, `tnl_moves`, S11.1). A
break with `TNL_BREAK_NAME`, an open of a target it replaces, a change
at each parent, the announcement and the move of paths cover a
rename.

The courtesy orphan of an NFS client whose lease expired is built too,
as `tnl_orphan_expired(ctx, handle, life_ms)` (S6.6). It gives way, with
its locks, to any conflicting open, lock, I/O check or break (RFC 8881
8.4.3). When it ends, `ctx` gets `TNL_EV_PURGED` (S9.3). So is the end
of grace built, as `tnl_grace_end(ctx, kind, &purged)` (S6.7). It purges
the orphans and orphan grants of protocol `kind` that were there when
the caller's process attached (RFC 8881 8.4.2.1).

This proposal leaves unchanged the break, wait and timeout rules of SPEC
S4, byte-range locks (S7), events, `tnl_reconnect` and records. The
exception of a directory change compares the parent lease key with each
grant's lease key alone (MS-FSA 2.1.4.12.2).

## 3. The headers and the library

- `include/tnlock.h` and `include/tnlock_iter.h` are checked against the
  Rust `#[repr(C)]` types by static size asserts, as
  `crates/abi/src/lib.rs` does today.
- An attach fails on a region whose format differs from the library's.
  The format is a digest of the source of the engine and of `tnl_abi`
  (`crates/core/build.rs`). So the programs on a node must run one build
  of the library. That is a safety check, not a version scheme.

## 4. Distribution

- A server in C can carry the public headers, `include/tnlock.h` and
  `include/tnlock_iter.h`, in its own tree, the second for its listings.
  It also has a wrapper that `dlopen()`s the library and resolves the
  calls. It then builds without the library, and can fall back to its
  own code when the library is missing. That fallback is the server's
  own code, outside tnlock (ARCHITECTURE.SMB.md section 4).
- The library is its own package, under the GNU Lesser General Public
  License, version 3 or later (`COPYING.LESSER`). A server in Rust
  links it through `crates/client` (`tnlock-client`), a safe API over
  the C calls, which is MIT (`LICENSE`). So every server on a node runs
  the one installed engine.
- One copy per node, shared by all servers. A service, `tnlockd`,
  creates the region at boot as a memfd, and hands it out on a socket
  (SPEC S10.6). The servers only attach, so a restart of one does not
  drop the others' state. `tnl_serve` makes a region file instead, for
  `tnlockd --region` and for a server that makes its own region
  (ARCHITECTURE.SMB.md section 4).
