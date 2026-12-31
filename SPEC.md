# tnlock: shared open, lease and lock state

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

## Purpose

The processes that serve or use the same files on one host must see the
same share modes, caching grants, byte-range locks, delete-pending state
and durable opens. tnlock is that shared layer. It is built for a
variety of consumers. Each one opens files with the semantics it needs.
An SMB-style open follows MS-SMB2 and MS-FSA, with SMB leases and
oplocks. An NFS-style open follows RFC 8881, with NFS delegations. A
LOCAL open denies nothing and caches nothing (S3.0). The rules below
apply between opens of every kind.

## Requirements

**Speed.** tnlock is as fast as TDB with robust mutexes on a mapped
file, or faster. That holds per operation, and for throughput at every
client count from 1 to 112. It must not collapse when all clients use
one file. The CPU time of an operation counts too, so a design that
burns idle cores to win latency must show that cost.

**License.** The library, `tnlockd` and `tnlockctl` are under the GNU
Lesser General Public License, version 3 or later. The public headers
`tnlock.h` and `tnlock_iter.h`, the `tnl_abi` and `tnlock-client` crates
and the examples are under the MIT license, so that any program can
build them in. Work from this document and the public protocol documents
MS-SMB2, MS-FSA, POSIX-FSA and RFC 8881. Copy or translate no code from
another implementation. Every program uses tnlock through the public
headers, or through a documented wire or memory protocol.

**Scale.** tnlock serves hundreds of attached processes, since a server
may run one process per client. It also serves many threads in one
process, and it scales across two NUMA nodes.

**Backends.** Durable state, such as durable opens and durable records,
can later go to a store outside the region. Keep the points where
durable state changes in one place, so that a backend can see each
change.

The API does not need to look like any other store. Only the behaviour
below and the speed bar matter.

## Variants

A variant is one shared library that exports every function of the
public headers and the private calls that tnlockd, tnlockctl and the
tests use. There are two architectures.

- In a **direct** variant, the state is in a shared memory region, and
  callers run each operation in their own process under fine-grained
  locks in the region.
- In a **broker** variant, a daemon owns the state, and callers send
  requests over shared memory rings or another fast transport and wait
  for the reply.

This repository builds one library, a direct variant with flat combining
on busy stripes. Its `tnl_info()` returns 0, which means that
`tnl_serve()` runs no daemon. `TNL_INFO_DAEMON` is for a broker variant,
which this repository does not build.

## Rules

Each rule below has a number, such as S3.4, by which the code and the
tests cite it.

## S1 Processes and contexts

### S1.1 Contexts

A process attaches with `tnl_attach()` and gets a context. A process may
attach several contexts, for example one per thread. All contexts of a
process share one owner identity.

### S1.2 One thread at a time

One thread at a time uses a context.

### S1.3 Forked children

In a forked child, every call on an inherited context returns `-ESTALE`
except `tnl_detach()`, which only frees local memory. The child can call
`tnl_attach()` and `tnl_shutdown()` whatever its parent's other threads
were doing when it forked.

### S1.4 Handles

A handle is a non-zero `uint64_t` that names an open. Every context of
the owning process may use it. Other processes get `TNL_NOT_FOUND` for
it.

A `tnl_open()` or `tnl_reconnect()` that returns anything but `TNL_OK`
gives handle 0. A `tnl_close()` that fails gives no flags. Both rules
hold whatever the result structs held before the call. `tnl_open()` with
no result struct returns `-EINVAL`, because the handle comes back only
there. A call given handle 0, or a handle that names no open, gets
`TNL_NOT_FOUND`.

A handle keeps only the low 21 bits of its open's slot generation, which
moves on at each close. After 2^21 closes of one slot, a closed handle
can name a later open in that slot of the same process and file. So a
server must not use a handle after its close.

### S1.5 The end of an owner

An owner ends when its last context detaches or when its process dies.
The last `tnl_detach()` returns after the owner has ended.

The owner's non-durable opens then close as with `tnl_close()`, since
MS-SMB2 3.3.7.1 closes the opens of a lost connection as 3.3.4.17 does.
So `TNL_OPEN_DELETE_ON_CLOSE` applies (MS-FSA 2.1.5.5 phase 1). None of
these closes returns `TNL_CLOSE_DELETE`. A delete that one of them would
hand over passes instead to the context that `tnl_delete_ctx()`
registered, or the file's delete pending goes (S3.5).

The owner's durable opens become orphans with their locks, or close in
the same way (S6.2). Its recall grants without opens go (S4.8), except
those that a persistent open had (S6.8). Its `TNL_REC_OWNED` records and
its waiters go.

A server that ends a client cleanly first closes the client's opens with
`tnl_close()`.

### S1.6 Dead processes

Other processes must not depend on the dead process to clean up. An
operation that conflicts only with state of a dead owner succeeds at
most 1 second after the death. While processes make calls, tnlock also
notices each death within 1 second, even if no one touches the dead
owner's state.

A variant may count calls for this instead of reading the clock, so that
its calls read no clock on their fast path. A death is then noticed
within 1 second of the 16th call that a context makes after it. For I/O
checks (S7.8), it is the 1024th call. A daemon's housekeeping (S11.5)
gives the time bound whatever the calls.

### S1.7 No I/O on the files

The library does no I/O on the files that its callers serve. It never
stats, opens, reads, writes or locks a path such as `/mnt/tank/foo`. The
caller gives it what it needs, which is the file's id (S2.1), and its
path and tag as bytes to store (S11.1). Work that needs the filesystem
belongs in tnlockd or in the server.

## S2 Files

### S2.1 File ids

A file is a `tnl_fileid`, whose fields are `fsid`, `ino`, `gen`, `pad`
and `stream`. Ids that differ in any field are different files. Every
field is compared, and nothing is folded. A caller must not fold either,
since a fold can make two files one.

`pad` is 0. Every call that takes an id whose `pad` is not 0 returns
`TNL_INVALID`, except `tnl_name_key()`, which returns a key and gives 0
for such an id (S3.8). So an id that is left partly unset fails instead
of naming another file.

`fsid` is `f_fsid` of `statfs()` on the file's filesystem, as one 64-bit
value with `val[0]` low and `val[1]` high. It stays the same across
reboots and failovers, which durable state needs. A `dev_t` is never
used, since it is given out at mount time.

`ino` is the inode number, which is the object number on ZFS.

`gen` is the inode's generation, which statx gives with `STATX_GEN`. The
`FS_IOC_GETVERSION` ioctl gives the same value on ZFS. It has 32 bits,
as ZFS gives it. It is 0 where the filesystem has none. A server must
pass it, so that a recycled inode number is a different file. That file
never meets the old file's opens, orphans, grants, locks, records or
delete pending.

`stream` is 0 for the file itself. For a stream, it is
`tnl_stream_hash(name)` of the stream's name. That hash is XXH3-64, the
64-bit hash of xxHash (`XXH3_64bits`), of the bytes given, with its
default secret and a seed of 0. A result of 0 becomes
0xFFFFFFFFFFFFFFFF. The empty name gives 0, which is the file itself. A
name such as `file::$DATA` has an empty StreamName (MS-FSA 2.1.5.1),
which names the default data stream. That is the unnamed stream, whose
operations "affect the file as a whole" (MS-FSA 1.1). A NULL name reads
as the empty one. As with the reference `XXH3_64bits`, the 15 bytes 00
to 0e give 0x55ECEDC2B87BB042, and `"123456789"` gives
0x72DCB18B67A17DFF.

The server hashes its canonical name of the stream in UTF-8, without the
leading `:` or the `:$DATA` suffix. It hashes the name as it stored it,
and not as a client spelled it, since SMB stream names are
case-insensitive. The value is part of durable state, so it never
changes.

Two streams of one file whose names collide are one file to tnlock, so
their state merges. Merging adds conflicts and never hides one. The one
exception is a delete, which the server guards by deleting only the path
that the delete names (S3.5). At 64 bits an accidental collision is
negligible. XXH3-64 has no secret key, so a collision can be crafted
with little work. A crafted collision adds conflicts, as an accidental
one does.

### S2.2 When a file has state

A file has state while it has opens (live or orphan), waiters, holds
(S4.11) or recall grants (S4.8). It also has state while it is delete
pending and its streams have opens, and while it is deleting (S3.5).

`tnl_file_info_get()` returns `TNL_NOT_FOUND` for a file without state,
with one exception. For a file itself (stream 0), `stream_opens` counts
the opens of its streams, live and orphan, where its streams are the ids
that differ from it in `stream` alone. A file whose streams have opens
gets `TNL_OK` even without state of its own.

## S3 Opens and share modes

### S3.0 Kinds of open

`kind` says which protocol's request the union `u` holds. It is
`TNL_KIND_SMB2`, `TNL_KIND_NFS4` or `TNL_KIND_LOCAL`. Any other value
gives `TNL_INVALID`, and so does a `flags` bit outside `TNL_OPEN_*` or a
`pad` of the kind's member that is not 0.

tnlock turns each kind into one open of the model that the rules below
use. The model has an access, which is an NT access mask (S3.1), a
share, a grant that is asked for with a key and a state (S4), and the
flags. The rules then see no protocol, so they apply between opens of
different kinds. Beyond this mapping, the kind decides that POSIX locks
are advisory to the I/O of NFS4 and LOCAL opens (S7.8). Listings show
the kind (S11.2).

#### SMB2 opens

For an SMB2 open (MS-SMB2 2.2.13), `access` and `share` are the open's
(S3.1). `oplock` is the RequestedOplockLevel, which asks for a grant as
follows.

- 0x00 asks for no grant.
- 0x01, Level II, asks for an oplock grant with read caching.
- 0x08, exclusive, asks for an oplock grant with read and write caching.
- 0x09, batch, asks for an oplock grant with read, write and handle
  caching.
- 0xff asks for a lease grant keyed by `key`, of state `lease_state`,
  with epoch `epoch` (S4.4).

An oplock is keyed by `key`, a key that the server gives this open
alone. A zero key, a lease state that S4.2 refuses, or another level
gives `TNL_INVALID`.

`TNL_OPEN_POSIX` marks an open with the SMB3 POSIX create context, which
is a POSIX open (POSIX-FSA 2.1.1.3). Such an open holds back no delete
(S3.5). Another kind with `TNL_OPEN_POSIX` gives `TNL_INVALID`, since
every NFS4 and LOCAL open is a POSIX open already.

#### NFS4 opens

For an NFS4 open (RFC 8881 18.16), `share_access` and `share_deny` are
as OPEN4args has them. Access READ is READ_DATA, and access WRITE is
WRITE_DATA and APPEND_DATA. An access of 0 gives `TNL_INVALID` (RFC 8881
9.7).

The open shares read unless the deny has READ. It shares write and
delete unless the deny has WRITE. A deny of WRITE covers delete too,
because a server should not remove a name that was opened with it (RFC
8881 18.25.4).

The grant is a recall grant (S4.3) keyed by (`client`, `client`). So
every NFS4 open of one client shares one recall grant per file, and the
client's own opens never recall it.

The WANT bits of `share_access` ask for the grant's state (RFC 8881
18.16.3).

- READ_DELEG asks for read caching.
- WRITE_DELEG and ANY_DELEG ask for read and write caching.
- NO_DELEG and CANCEL ask for 0.
- With no WANT bits, an open with WRITE asks for read and write caching,
  and any other open asks for read caching.

WRITE_DELEG gets read and write caching or 0, and never read caching
alone. RFC 8881 18.16.3 says that the bits mean that "the client wants
an OPEN_DELEGATE_READ, OPEN_DELEGATE_WRITE, or any delegation", so only
ANY_DELEG may get a read delegation. A client that holds a read
delegation and asks for WRITE_DELEG keeps its read delegation when S4.4
grants no write caching, since an OPEN never lowers a grant. RFC 8881
18.16.3 calls that request an "atomic upgrade", so the server answers it
with the reason WND4_NOT_SUPP_UPGRADE.

A WANT value above CANCEL, an unknown bit, a zero `client` or
`TNL_OPEN_ALLOC` gives `TNL_INVALID`.

#### LOCAL opens

For a LOCAL open, `access` is made of three bits.

- `TNL_READ` is READ_DATA.
- `TNL_WRITE` is WRITE_DATA and APPEND_DATA.
- `TNL_DELETE` is DELETE.

An access of 0 is READ_ATTRIBUTES alone, which makes an attribute open
(S3.3). The open shares read, write and delete, and it gets no grant.

`client` may be the key of the NFS4 client that the open serves, which
is the `client` of that client's NFS4 opens. Then the open breaks no
delegation of that client. Neither does a `tnl_break()` or a lock
through it, and its hold does not hold back that client's delegation
(S4.11). With a `client` of 0, or one that names no NFS4 client, the
open spares no delegation.

RFC 8881 18.30.4 recalls for a SETATTR a delegation "that is held by a
client other than the one doing the SETATTR". Its section 10.4.4 also
names REMOVE and RENAME, and does not say whether they recall the
delegation of the client that sends them. That client knows of its own
change, so a recall would tell it nothing. A server that wants to recall
that delegation too passes a `client` of 0.

A LOCAL open with `TNL_DELETE` is a delete open, which breaks handle
caching before the name goes (S4.3). It serves a protocol that removes
or renames a name without an open of its own, such as an NFS4 REMOVE or
an object store's DELETE. A LOCAL open with `TNL_OPEN_IO` is an I/O
open, for one read or write without an open (S3.7). Other bits, a `pad`
that is not 0, or `TNL_OPEN_ALLOC` give `TNL_INVALID`. So does
`TNL_OPEN_IO` for another kind.

#### Truncation and allocation size

`TNL_OPEN_TRUNCATE` says that the open truncates the file. Such an open
is an SMB2 SUPERSEDE, OVERWRITE or OVERWRITE_IF, an NFS4 OPEN that sets
the size to 0, or an object store's PUT (S3.3). An SMB2 SUPERSEDE passes
`TNL_OPEN_SUPERSEDE` too (S3.1). That flag without `TNL_OPEN_TRUNCATE`,
or on another kind, gives `TNL_INVALID`.

`TNL_OPEN_ALLOC` says that `args.smb2.alloc_size` holds the stream's
allocation size as the open leaves it (S4.4). That size is 0 after a
truncation, and never below the end of file.

#### The granted state

The result's `granted` is the state of the grant. An oplock's state is 0
for none, read caching for Level II, read and write caching for
exclusive, or read, write and handle caching for batch. A recall grant's
state is 0 for none, read caching for a read delegation, or read and
write caching for a write delegation.

### S3.1 Access and share

An SMB2 open's `access` is the NT access mask that the open was granted
(MS-SMB2 2.2.13.1.1), with generic rights mapped and MAXIMUM_ALLOWED
resolved. It is the object store's GrantedAccess plus the rights that
MS-FSA 2.1.5.1.2 adds, which are DELETE for a supersede, and
FILE_WRITE_DATA for an overwrite or for a new stream of an existing
file. It uses only the `TNL_ACC_*` bits (`TNL_ACC_VALID`). Its `share`
uses only `TNL_READ`, `TNL_WRITE` and `TNL_DELETE`, which are
FILE_SHARE_READ, FILE_SHARE_WRITE and FILE_SHARE_DELETE. Other bits give
`TNL_INVALID`. The other kinds' access and share are as S3.0 makes them.

Share modes see three rights of the access (MS-FSA 2.1.5.1.2.2). Read
access is READ_DATA or EXECUTE, write access is WRITE_DATA or
APPEND_DATA, and delete access is DELETE.

An open with `TNL_OPEN_TRUNCATE` also has write access for share modes,
whatever its kind, since a truncation writes. RFC 8881 18.30.3 says that
a size change "is incompatible with a share reservation that specifies
OPEN4_SHARE_DENY_WRITE". An SMB2 supersede (`TNL_OPEN_SUPERSEDE`) has
delete access instead, since MS-FSA 2.1.5.1.2 adds DELETE to a
supersede's access and FILE_WRITE_DATA only to an overwrite's. The open
keeps the access that it was granted.

`TNL_OPEN_DIR` says that the file is a directory (S4.4). S4.4 reads it
from each request, since the file does not keep it.

### S3.2 Share conflicts

Two opens conflict if both have read, write or delete access, and one of
them has such an access that the other does not share. In terms of bits,
two such opens `one` and `other` conflict if
`(one.rwd & ~other.share) | (other.rwd & ~one.share)` is not zero, where
`rwd` is the read, write and delete access of S3.1. This applies between
any two opens, whether they are of different processes, of the same
process, or with the same caching key.

### S3.3 Attribute opens

An attribute open breaks no lease or oplock of its kind (MS-FSA
2.1.4.12, the OPEN case), unless it truncates. For a lease or a recall
grant, an attribute open is one whose access has no right but
READ_ATTRIBUTES, WRITE_ATTRIBUTES, READ_CONTROL and SYNCHRONIZE. For an
oplock grant, it is one that also lacks READ_CONTROL. So READ_EA,
WRITE_EA, WRITE_DAC, WRITE_OWNER, DELETE_CHILD and SYSTEM_SECURITY break
grants as data rights do. But they take no part in share modes (S3.2).

An attribute open is recorded, gets a handle and is closed like any
open. It counts as an open (S3.5, S4.4, S5.3; MS-FSA 2.1.1.3). One with
READ_CONTROL keeps write caching away (S4.4), and one without it does
not.

Whatever state it asks for, only one rule of S4.3 applies to an
attribute open that does not truncate. A recall grant of another key
that holds write caching breaks to 0, since any open by another client
conflicts with an NFS write delegation (RFC 8881 18.16.4). For the size
and the change attribute, RFC 8881 18.7.4 would allow a CB_GETATTR
instead.

An open that truncates (`TNL_OPEN_TRUNCATE`) is a write, whatever access
it asks for (MS-FSA 2.1.5.1.2). It breaks the grants of other keys as
S4.3 says for a truncation, which takes read and write caching to none
(MS-FSA 2.1.4.12). An attribute open that truncates breaks them in the
same way. Here tnlock departs from the OPEN case of MS-FSA 2.1.4.12,
which returns before its breaks for an open with attribute access alone.
tnlock breaks anyway, because a truncation must take away the caches of
the old data. An open that truncates waits as S4.9 says
(`TNL_BREAK_PENDING`), for example when a break takes away write
caching. It gets its own grant at step 7 of S3.4, after the breaks.

### S3.4 The steps of an open

`tnl_open()` takes the seven steps below, in this order. The access that
they use is the read, write and delete access of S3.1. A step that
returns `TNL_BREAK_PENDING` records no open. Its result gives a token.
The caller retries after a `TNL_EV_RETRY` event with that token, or
after the break timeout (S4.6).

#### Step 1. Validation

The step validates the request as S3.0, S3.1, S4.2 and S6.1 say.

#### Step 2. Delete pending and other streams

If the file is delete pending, the open returns `TNL_DELETE_PENDING`
(S5.3).

The step then checks the file's other streams, since deleting the
primary stream deletes the whole file (MS-FSA 2.1.5.1.2.1). A request
with delete access on stream 0 conflicts with an open of another stream
that does not share delete and has read, write or delete access. A
request on another stream that does not share delete and has read, write
or delete access conflicts with an open of stream 0 that has delete
access.

Either conflict fails the access check of MS-FSA 2.1.5.1.2.1 with
STATUS_SHARING_VIOLATION, which 2.1.5.1.2 meets as it meets a failed
sharing check. So the grants of the request's own file break as step 4
breaks the grants that hold handle caching. The request gets
`TNL_BREAK_PENDING` if it must wait for one of these breaks (S4.9), and
`TNL_SHARING_VIOLATION` if not.

#### Step 3. Orphans

The step purges the orphans (S6.3) that conflict with the request by
share mode, and those whose grant the request would break to a state
without handle caching. MS-SMB2 3.3.4.7 closes a durable open with no
connection only when the new lease state lacks handle caching. A break
that keeps handle caching comes in step 5, and S6.3 says where it goes.
When S6.3 finds no context for the break of an orphan's lease, the step
purges the orphan instead.

A share conflict leaves an orphan whose grant has the requester's key,
since an operation breaks no oplock of its own key (MS-FSA 2.1.4.12.2).
Step 4 then refuses the request, and the orphan stays.

The step purges an orphan of a `TNL_OPEN_PERSIST` open only if its grant
is an oplock, because an oplock break that cannot be sent closes the
open (MS-SMB2 3.3.4.6). Every other persistent orphan stays.

MS-SMB2 3.3.5.9 covers an SMB 3.x create without a reconnect context
that names a file with an open whose "IsPersistent is TRUE" and whose
"Connection is NULL". The server "SHOULD fail the request with
STATUS_FILE_NOT_AVAILABLE". So a request of `TNL_KIND_SMB2` on a file
with the persistent orphan of an SMB2 open gets `TNL_UNAVAILABLE`,
whether it conflicts with the orphan or not. The orphan's client takes
it back with `tnl_reconnect()` (S6.4).

Note <302> of that section tells what Windows does instead.

> If Open.ClientGuid is not equal to the ClientGuid of the connection
> that received this request, Open.Lease.LeaseState is equal to RWH, or
> Open.OplockLevel is equal to SMB2_OPLOCK_LEVEL_BATCH, Windows-based
> servers will attempt to break the lease/oplock and return
> STATUS_PENDING to process the create request asynchronously.
> Otherwise, if Open.Lease.LeaseState does not include
> SMB2_LEASE_HANDLE_CACHING and Open.OplockLevel is not equal to
> SMB2_OPLOCK_LEVEL_BATCH, Windows-based servers return
> STATUS_FILE_NOT_AVAILABLE.

tnlock keeps one case of it. An orphan whose grant is another key's
lease with read, write and handle caching refuses no request by itself.
If the request conflicts with the orphan by share mode, the lease breaks
(S4.3), and the request gets `TNL_BREAK_PENDING`. A request that would
only break the lease breaks it in steps 5 and 6. A batch oplock is
purged instead, by 3.3.4.6.

Otherwise a persistent orphan refuses only a request that conflicts with
it by share mode, or that would break its grant of another key. A lease
of another key with read, write and handle caching then breaks, as
above. Any other grant gives `TNL_UNAVAILABLE`. That follows RFC 8881
8.4.2.1, which answers such a request with NFS4ERR_GRACE, since no
conflicting state may be granted before the reclaims.

When one persistent orphan calls for `TNL_UNAVAILABLE` and another calls
for a wait, `TNL_UNAVAILABLE` wins, and no grant breaks. The orphans
that the step purged stay purged, whatever it returns. A purged orphan
closes as with `tnl_close()` (S6.3). If the purges leave the file in a
state that step 2 refuses, the request gets `TNL_DELETE_PENDING`, and no
grant breaks.

#### Step 4. Share modes

The step finds the opens that conflict with the request by share mode
(S3.2). If the owner of a conflicting live open has died, that owner
ends first (S1.6), and the open starts over.

If there are conflicting opens, the sharing check of MS-FSA 2.1.5.1.2
fails. That text breaks a batch oplock before its checks. On a failed
check, it breaks the handle caching of every other key (OPEN_BREAK_H)
and checks again. RFC 8881 10.4 says that the server "must recall the
delegation before deciding whether the OPEN from the other client may be
granted". So when there are conflicting opens, the step does three
things.

- Every grant of another key that holds handle caching breaks, whether
  it is the grant of a conflicting open or not. A lease breaks to
  `state & ~TNL_CACHE_HANDLE`, and a batch oplock breaks as S4.3 breaks
  it for this open. An orphan whose grant breaks in this way is purged,
  unless it is persistent (S6.3; MS-SMB2 3.3.4.6, 3.3.4.7). The lease of
  a persistent orphan waits in its break for a reconnect or for its
  timeout, since MS-SMB2 3.3.4.7 takes no further action for a
  persistent open whose break it cannot send. Grants of the requester's
  own key stay.
- The recall grant of each conflicting open of another key breaks to 0,
  if it is not at 0 already.
- If the request must wait for one of these breaks (S4.9), the open
  returns `TNL_BREAK_PENDING`, and the retry checks again. Otherwise it
  returns `TNL_SHARING_VIOLATION`. If the purges leave the file in a
  state that step 2 refuses, it returns `TNL_DELETE_PENDING` instead.

#### Step 5. Breaks

For each grant of another key, the request computes its target state for
that grant (S4.3). For a grant in a break, the target comes from the
grant's state before the break. If the target is below that state for an
orphan grant (S6.8), the open returns `TNL_UNAVAILABLE`, and nothing
breaks, as in step 3. Otherwise each grant whose target is below that
state breaks to the target. A grant that is already in a break has its
break target lowered instead (S4.3).

#### Step 6. Waits

If the request must wait for one of these grants (S4.9), the open
returns `TNL_BREAK_PENDING`. The other breaks go on without the request.
A break without an ack takes effect at once. A break with an ack ends at
the ack or at the timeout.

#### Step 7. The open and its grant

A lease request whose key is the key of an oplock grant returns
`TNL_INVALID` here (S4.1). Otherwise the step records the open, grants
caching (S4.4), stores the blob and the owner data (S6.5), indexes the
durable cookie (S6), and returns `TNL_OK`.

### S3.5 Close and delete on close

`TNL_OPEN_DELETE_ON_CLOSE` needs DELETE in `access`, or `tnl_open()`
returns `TNL_ACCESS_DENIED`. `tnl_close()` removes the open, the locks
taken through it (S7.10) and its durable cookie. A close sends
`TNL_EV_RETRY` to the waiters on the file.

#### Delete on close

If the open had `TNL_OPEN_DELETE_ON_CLOSE`, the file becomes delete
pending, with this open's cookie and path (S11.1) as the delete cookie
and the delete path. A delete that a close has handed over already, of
the file or of the file that it is a stream of, stays as it is.
POSIX-FSA 2.1.4.2 removed the name at that close, so the delete is for
the one that took it to finish (S5.1).

MS-FSA 2.1.5.5 phase 1 marks a directory deleted only "If
(Open.Stream.StreamType is DataStream or Open.File.DirectoryList is
empty)". tnlock reads no directory (S1.7). So a server that finds the
directory not empty at the close of its open with
`TNL_OPEN_DELETE_ON_CLOSE` closes the open with `tnl_close_flags()` and
`TNL_CLOSE_NOT_EMPTY`. The file does not become delete pending by that
close. The close is otherwise a `tnl_close()`, and a delete pending that
another open set stays. The flag applies only to the open of a directory
itself, which is stream 0 opened with `TNL_OPEN_DIR`. It may come with
`TNL_CLOSE_ORPHAN` or `TNL_CLOSE_ORPHAN_ANY` (S6.2), and it then applies
if the open closes. On another open, or with a flag that the call does
not know, the close gives `TNL_INVALID`, and the handle stays open.

#### The last Windows open

If the file is delete pending and no Windows open, live or orphan,
remains, the result has `TNL_CLOSE_DELETE`, the delete cookie and the
delete path. The delete of a stream waits for more, as the section on
streams below says.

A Windows open is an SMB2 open without `TNL_OPEN_POSIX`. POSIX-FSA
2.1.4.2 removes the name once no Windows open of it remains. POSIX opens
stay open on the unlinked file. NFS4 and LOCAL opens hold a file and not
a name, so they are POSIX opens too. RFC 8881 18.25.4 says that the
server "SHOULD delete the file's directory entry" of a file that is open
without a deny of write.

The caller then deletes the file, so that whichever server closes last
can do it. Before it unlinks the path, it checks by the fsid, ino and
gen that the path still names the file, since a rename and a new file of
the old name may have come between. tnlock touches no file itself
(S1.7). When the open that set delete pending had no path, or the name
table was full when it was set, the result has no delete path, and the
caller deletes the file by its own name for it.

The file's grants that no open holds go, recall grants included. The
grants of the POSIX opens that are left behind stay. The open has
DELETE, so it recalled the recall grants of other keys when it was made
(S4.3), and no recall grant is granted beside it (S4.4, S4.13). RFC 8881
10.9.2 says "If another client removes the directory for which a
delegation has been granted, the server will recall the delegation".

A recall grant that goes here goes at once. Its home gets `TNL_EV_BREAK`
from its state to 0 with `TNL_EVF_TIMEOUT`, as at a recall that timed
out (S4.6), and its server tells the client that the delegation is gone.
When the region's event table is full, the close gets `-ENOSPC`. A close
with no closer must end, so it drops the event instead (S9.4).

#### Streams

For a file itself (stream 0), the Windows opens of its streams count as
its own. MS-FSA 2.1.5.5 phase 3 removes the name only if "there does not
exist an ExistingOpen in Open.File.OpenList that has ExistingOpen.Link
equal to Open.Link", and that list holds the opens of every stream.
Until they go, the file stays delete pending with no Windows opens of
its own, and it takes no new open (S5.3).

A stream's own delete waits for every open of the stream, POSIX ones
included. MS-FSA 2.1.5.5 phase 2 removes a stream only when
"Open.File.OpenList does not contain any Opens on Open.Stream", and
POSIX-FSA 2.1.4.2 changes phase 3 alone. So the close that leaves a
delete-pending stream with no open has `TNL_CLOSE_DELETE`. Until then
the stream stays delete pending, and it takes no new open (S5.3).

The close of a stream's last Windows open hands over its file's delete
when the file is delete pending and has no other Windows open, of its
own or of a stream. The result then has `TNL_CLOSE_DELETE_FILE`, with
the file's delete cookie and path. The caller deletes the whole file as
above, and that covers a delete pending of the stream itself. The file's
state goes.

#### The finish

A close that hands over a delete leaves the file deleting. MS-FSA
2.1.5.5 removes the name inside the close, so no new open may reach the
file between the close and the unlink. The POSIX opens that are left
behind go on, and the file outlives the finish while they last.

Until the caller calls `tnl_close_finish(file, cookie)` after the
unlink, with the result's cookie, the file stays delete pending and
takes no open, not even an I/O open (S5.3, S3.7). `file` is the id of
the file that the caller deletes, which is the closed open's file, or
its stream 0 for `TNL_CLOSE_DELETE_FILE`. The finish ends the file's
state whether the unlink was made or not, since a file that is still
there is no longer delete pending. A finish from another process, or for
a file that is not deleting with that cookie, gives `TNL_NOT_FOUND`.

#### Deletes that pass on

If the closer's owner ends before the finish, the delete passes to the
context that `tnl_delete_ctx()` registered, if that context's owner
lives. That context gets `TNL_EV_DELETE`, with the file, and with the
cookie in `token`. `tnl_delete_take(file, cookie, &res)` gives it the
delete path, and it finishes as the closer would have.

A close with no closer is the close of an orphan that ends (S6.3), or of
an open whose owner ends (S1.5). Such a close passes its delete on in
the same way, in one step with the open's end. It leaves the file
deleting, as a close that hands the delete over does. A context of the
ending owner takes no delete. With no such context, or with the region's
event table full, the file's delete pending goes.

A close with no closer has no server to say whether a directory is
empty. It applies the open's `TNL_OPEN_DELETE_ON_CLOSE` as for a file,
since a directory that a client opened to delete is mostly empty, and a
directory that is left behind would stay for good. The context that
takes the delete removes the directory only if it is still empty, as
rmdir(2) does, and it finishes the delete either way. Until the finish,
the directory takes no new open, even if it is not empty. While other
Windows opens of the directory remain, it takes none until the last of
them closes. The server of that last close removes the directory in the
same way.

A context stops taking deletes when it detaches, or when
`tnl_delete_ctx()` turns it off. When its owner ends, it stops before
the owner's deletes pass on. A delete that passed to it before then is
its owner's to finish, and it passes on at that owner's end as a
closer's delete does. So no delete stays with an owner that has ended.

#### Checks that the server makes

The checks that need the file system stay with the server (S1.7). Before
`tnl_set_delete()` makes a directory delete pending, an SMB server
checks that the directory is empty, and it refuses with
STATUS_DIRECTORY_NOT_EMPTY if it is not (MS-FSA 2.1.5.15.3). At the
close of a directory's open with `TNL_OPEN_DELETE_ON_CLOSE`, it checks
again, and it passes `TNL_CLOSE_NOT_EMPTY` when the directory is not
empty (MS-FSA 2.1.5.5 phase 1). MS-FSA 2.1.5.1 fails an open whose path
passes a delete-pending directory with STATUS_DELETE_PENDING. So the
server checks the parent of each name that it creates with
`tnl_file_info_get()` (S2.2).

### S3.6 NFS4 upgrades and downgrades

`tnl_open_upgrade()` and `tnl_open_downgrade()` change an open of
`TNL_KIND_NFS4` in place. RFC 8881 9.9 says that an OPEN by an
open-owner that has the file open leaves "one open file", with "the
union of the access and deny bits for all of the OPEN requests
completed". OPEN_DOWNGRADE then takes bits away (RFC 8881 18.18.3). The
handle stays, and so do the locks taken through it (S7.10), its grant,
its cookie and its blob. A handle of another kind gives `TNL_INVALID`.

An upgrade takes the new OPEN's `share_access` and `share_deny`, which
S3.0 maps, and `TNL_OPEN_TRUNCATE` if that OPEN truncates. Another flag
gives `TNL_INVALID`. Steps 2 to 6 of S3.4 run for the new OPEN's bits,
as for a new open of the same client. The open's own bits count there as
another open's. So a new OPEN that conflicts with them gets
`TNL_SHARING_VIOLATION`, since no grant of another key covers them. RFC
8881 9.7 has the check use "all current opens, including those for the
open-owner making the new OPEN request". A step that returns changes
nothing. Otherwise the open takes the union, and its client's recall
grant is granted as at step 7 for a second open of the key (S4.4). The
result is that of `tnl_open()`, with the same handle.

A downgrade takes OPEN_DOWNGRADE's `share_access` without its WANT bits,
and its `share_deny`, and sets the open to them. Each must be a subset
of the open's, and the access must not be 0, or the result is
`TNL_INVALID`. No rule refuses a downgrade, since it adds nothing that
could conflict. RFC 8881 18.18.3 says that "it is not possible for the
OPEN_DOWNGRADE request to be denied because of conflicting share
reservations". A downgrade breaks no grant. The waiters on the file get
`TNL_EV_RETRY`, as at a close (S3.5), since the bits that held them back
may be gone.

### S3.7 I/O opens

An I/O open is a LOCAL open with `TNL_OPEN_IO`. It stands for one read,
write or size change that comes with no open of its own, such as an NFS4
READ, WRITE or SETATTR with a special stateid (RFC 8881 8.2.3). The
server closes it when the I/O is done.

`args.local.off` and `args.local.len` give the bytes that the I/O reads
or writes. A size change writes the bytes between the old and the new
end of file (RFC 8881 9.1.2). The access is `TNL_READ`, `TNL_WRITE` or
both.

`TNL_DELETE`, an access of 0, a blob, owner data, a cookie, or any of
`TNL_OPEN_DURABLE`, `TNL_OPEN_PERSIST`, `TNL_OPEN_DELETE_ON_CLOSE`,
`TNL_OPEN_DIR` and `TNL_OPEN_TRUNCATE` gives `TNL_INVALID`. So does an
`off` or a `len` that is not 0 without `TNL_OPEN_IO`.

`tnl_open()` runs S3.4 for an I/O open with the changes below.

Step 2 does not refuse an I/O open on a delete-pending file, since it is
I/O on a file that still exists (S5.3). It does refuse one on a deleting
file, whose name is going (S3.5).

After step 4, a Windows lock over its bytes that would bind its I/O
(S7.8) gives `TNL_LOCK_CONFLICT`, and nothing breaks. POSIX locks are
advisory to it. RFC 8881 9.1.2 says that "if there is a conflicting
share reservation or mandatory byte-range lock held on the file, the
server MUST refuse to service the READ or WRITE operation".

A write breaks the grants of other keys as `tnl_break()` with
`TNL_BREAK_DATA` does (S4.7). A read breaks them as an open with read
access does (S4.3). So a read recalls a write delegation, and a write
recalls every delegation (RFC 8881 18.22.4, 18.32.4). `client` is the
NFS4 client that sends the I/O, or 0, and its own delegation is not
recalled. RFC 8881 10.4.1 says that the server "can use the client ID
associated with the current session to determine if the operation has
been done by the holder of the delegation (in which case, no recall is
necessary)".

An I/O open gets no grant.

Until it closes, an I/O open holds its bytes. A new Windows lock over
them waits if the open writes, or if the lock is exclusive (S7.6). RFC
8881 9.1.2 says that "A lock may not be granted while a READ or WRITE
operation using one of the special stateids is being performed and the
scope of the lock to be granted would conflict". The open's access keeps
out the deny modes and delegations that conflict with the I/O (S3.2,
S4.4). The hold is not a lock, so lock tests, listings and I/O checks do
not see it.

### S3.8 Creates

RFC 8881 9 says that "it is necessary to provide operations that
atomically open or create files". MS-FSA 2.1.5.1.1 makes a new file and
its first open in one operation. A server makes the name first and opens
the file after, since the file id needs the inode (S2.1). Between the
two, another open of the name must not reach the file. So the server
reserves the name before it makes it.

`tnl_name_key(parent, name, flags)` is the name's key, which is an
XXH3-64 hash (S2.1) of the directory's id and the name. The key is
never 0. A parent whose `pad` is not 0, or a flag that the call does not
know, gives 0 instead. A key of 0 checks nothing.

Every server must get one key for one name. So on a dataset where any
lookup ignores case, every server passes `TNL_NAME_CASELESS` for every
name, and tnlock puts each character in upper case before it hashes. Two
names whose keys collide wait for each other. XXH3-64 has no secret key,
so such a collision can be crafted with little work.

`tnl_create_begin(key, &token)` reserves the name for the calling
context. A server's threads have contexts of their own (S1.1), so they
wait for each other too. A key that another context holds gives
`TNL_BREAK_PENDING`, and the call waits for that reservation to end.

`tnl_open()` with `name_key` set waits in the same way while another
context holds that key, and it records nothing. A server passes the key
with every open of a file that it found by name, the LOCAL opens of a
REMOVE or a RENAME included. A `name_key` of 0 checks nothing.

The creator's `tnl_open()` of the new file, with `TNL_OPEN_CREATED` and
the key, ends the reservation once the open is made. So a waiter retries
against the creator's share modes and grant. When the create makes no
file, or that open fails, `tnl_create_end(key)` ends the reservation.

A reservation also ends with its context. A waiter that finds the
holder's owner dead ends that owner first (S1.5).

Waiters get `TNL_EV_RETRY` when the reservation ends. The event's `file`
has the key in `ino` and a `pad` of 1, which no file has. Listings do
not show reservations.

### S3.9 Opens below a directory

MS-FSA 2.1.5.15.12 refuses a directory's rename with
STATUS_ACCESS_DENIED while a file below it is open. MS-FSA 2.1.4.2 first
breaks the batch oplocks and the handle caching of each file with an
open below. POSIX-FSA 2.1.3.1 leaves POSIX opens out of that check.

#### Counting the opens below

`tnl_open_below(dir, flags, &count, &token)` gives in `count` the number
of Windows opens, live or orphan, whose stored path (S11.1) is below the
path `dir`. A path is below `dir` when it starts with `dir` and a `/`
follows. POSIX opens, NFS4 opens and LOCAL opens are not counted (S3.0).
An open without a path is never below.

An open whose path was cut (S11.1) is somewhere below the cut. So it is
below `dir` when `dir` is at or above the cut, and also when `dir` is
deeper than the cut. A `dir` longer than `TNL_PATH_MAX` gives
`TNL_INVALID`, since every open below it has a cut path, and a count
could not tell those opens from the ones beside `dir`.

MS-FSA 2.1.4.2 finds any open of a file below the directory. MS-SMB2
3.3.5.9 gives each open its PathName as it makes the open. A count sees
only the opens that have a stored path. So a server passes the path of
every Windows open, with `tnl_open()`, or with `tnl_open_set_path()`
before it answers the create. A Windows open's path is never removed. An
empty path set on such an open gives `TNL_INVALID` and changes nothing.

`TNL_NAME_CASELESS` compares names as `tnl_name_key()` folds them
(S3.8). A server on a dataset where lookups ignore case passes it.

#### Breaks before a rename

With `TNL_BELOW_BREAK`, every grant of a file with an open below, of any
kind, first goes to its target for a rename (S4.3). A lease loses handle
caching, and a batch oplock goes to none. NFS4 delegations stay, since
RFC 8881 10.4.4 recalls a delegation below a renamed directory only
where open files deny the rename, and NFS4 opens deny none. An orphan
whose grant breaks there goes, unless it is persistent (S6.3; MS-SMB2
3.3.4.7). While any ack is due, the call returns `TNL_BREAK_PENDING`
with a token. It counts again when the server retries, as NTFS does
(MS-FSA note 186).

#### Holds

MS-FSA 2.1.5.15.12 makes the count and the rename one step. With
`TNL_BELOW_HOLD`, the caller's context holds `dir` before it counts.
Until the hold ends, a new Windows open from another context whose whole
path is below `dir` gets `TNL_BREAK_PENDING`, and it retries after
`TNL_EV_RETRY`. So does `tnl_open_set_path(handle, path, moves, &token)`
of such a path on a Windows open, which records nothing. After the
rename, the retry gets `TNL_MOVED` (S11.1), and the server looks the
name up again. So every Windows open below either counts or waits for
the rename. The holder's own opens and path sets never wait. POSIX, NFS4
and LOCAL opens never wait, since they never count.

The hold reserves a key made from `dir` (S3.8). So a second hold of the
same directory waits for the first, and so does a hold of a directory
whose key collides with it. The hold ends at `tnl_path_moved()` of `dir`
with no file, at `tnl_open_below_end()`, and at the context's end. A
context renames one thing at a time, so its next `TNL_BELOW_HOLD` call
ends its hold and its announced move. The hold also ends when the call
returns anything but `TNL_OK`, so that no open waits while acks are due.
When 64 holds run already, the call counts without one.

#### Announced moves

A move into a held directory would put opens below it after the count.
So a server announces each move before its rename(2), with
`tnl_path_moving(file, new_path, &token)`. When another context's hold
has a directory that `new_path` is below, the call records nothing, ends
the caller's own hold, and gives `TNL_BREAK_PENDING`. The server waits
for `TNL_EV_RETRY` and starts its rename again.

A hold that finds a move announced by another context to a path below
its directory ends with `TNL_BREAK_PENDING`, and the retry comes when
the announcement ends. The server then starts its rename again and
counts again, as NTFS counts again after a wait (MS-FSA 2.1.5.15.12,
note 186). A hold waits for every move into its directory, whether the
moved file has a Windows open or not. Until the rename, an open of the
file can still come by its old path, which no hold covers, and the move
then carries that open below the directory.

The call checks the whole of `new_path` against the holds. The
announcement keeps the part of the path that an open would keep (S11.1).
A hold meets a move to a cut path as it counts an open with one, so it
also meets the move when its directory is deeper than the cut. A
`new_path` that keeps nothing gives `TNL_INVALID`.

A context announces one move at a time. A second move of the same file
waits for the first, and so does a move of a file whose key collides
with it (S3.8). The announcement ends at `tnl_path_moved()` of the file,
or of a directory with no file. It also ends at `tnl_path_moving()` with
an empty `new_path` after a rename that failed, at the caller's
`tnl_close()` of an open of the file, at the context's next announcement
or hold, and at the context's end. Its waiters then get `TNL_EV_RETRY`.
A call that waits holds no hold and no announcement, so renames into
each other's directories do not wait for each other. When 64 moves are
announced already, the call waits for one to end.

#### How servers use it

An SMB server calls `tnl_open_below()` with `TNL_BELOW_BREAK` and
`TNL_BELOW_HOLD` before every rename of a directory. While `count` is
not 0, it ends the hold and refuses the rename. Otherwise it announces
the move, renames, and ends both with `tnl_path_moved()`. If the rename
fails, it ends them with `tnl_path_moving()` of an empty path and with
`tnl_open_below_end()`.

An NFS server does the same before a RENAME of a directory, but it
ignores `count`, since POSIX allows that rename. The SMB leases below
still break, as MS-SMB2 3.3.1.4 requires. Both servers announce the
rename of a file too.

`tnl_open_below()` walks the files of every stripe under the stripe's
lock, so its cost grows with the files that have state. It is meant for
renames of directories. With a hold, it visits every stripe, empty ones
too. An open costs one load more only when it is a Windows open with a
path. A path set costs one load more while no hold runs.

## S4 Caching grants

### S4.1 Grant keys

The key of a grant is its protocol, its 16-byte `client` and the 16-byte
key of S3.0. A key names a grant only within its protocol, SMB2 or NFS4.
So an SMB2 client that sends an NFS4 client's key gets a grant of its
own, and it breaks the NFS4 client's grant as any other key would.

A zero key means no grant, and `granted` is 0. That is the case for an
SMB2 open with oplock level 0. tnlock reads no `key`, `lease_state` or
`epoch` of such an SMB2 open, so a `lease_state` that S4.2 refuses gives
no error.

A LOCAL open gets no grant, and its `granted` is 0. Its `client` is its
key only for the breaks and holds of S3.0. So it never counts as an open
of that client's delegation, and it is never the delegation's home
(S4.4).

A file has at most one grant per key. Opens with the same key share the
grant and never break it. An oplock's key is its open's own (S3.0). So
an oplock request whose key already has a grant on the file returns
`TNL_INVALID`, since the two opens would never break each other. A lease
request whose key is the key of an oplock grant on the file returns
`TNL_INVALID` for the same reason. MS-SMB2 3.3.5.9.8 looks for a lease
only among the leases of the client, so a lease never finds an oplock.
MS-FSA 2.1.4.12.2 matches an open that has no oplock key only with
itself.

### S4.2 Grant states

The valid states are 0 (no caching), read caching, read and handle
caching, read and write caching, and read, write and handle caching. A
lease must ask for one of them, or the result is `TNL_INVALID` (S3.0).

### S4.3 Breaks

An open computes a target state for each grant of another key on the
file, from the open's access and share. For a lease or a recall grant,
these rules apply.

- If the grant holds write caching, the target is its state without
  write caching (`state & ~TNL_CACHE_WRITE`).
- If the open truncates (`TNL_OPEN_TRUNCATE`), the target is 0.
- If the open is a delete open (S3.0), the target is the grant's state
  without handle caching (`state & ~TNL_CACHE_HANDLE`).
- If the grant is a recall grant, the target is 0 when the access has
  `TNL_WRITE` or `TNL_DELETE`, when the share lacks `TNL_READ`, when the
  open truncates or is a delete open, or when the grant holds write
  caching (RFC 8881 18.16.4, 10.4.4).

Delete access counts because the holder of a read delegation may make
DENY_WRITE opens that the server never sees (RFC 8881 10.4). Under S3.0
such an open does not share delete, so an open with delete access would
conflict with them.

The target is the intersection of the rules that apply. A target with
handle caching but without read caching becomes 0.

For an oplock grant (MS-FSA 2.1.4.12, the OPEN and SET_INFORMATION
cases), an open breaks exclusive and batch to read caching, which is
Level II (BreakToTwo). It leaves Level II as it is. Two kinds of open
break further. An open that truncates breaks any oplock to 0
(BreakToNone). A delete open breaks batch, which is read, write and
handle caching, to 0, as a rename does.

An attribute open (S3.3) computes a target only when it truncates, or
for a recall grant that holds write caching. An overwrite or a supersede
truncates the file whatever its access (MS-FSA 2.1.5.1.2, 2.1.4.12).

So leases lose read caching to writes, truncations, size changes and
byte-range locks (MS-SMB2 3.3.1.4). They lose handle caching to renames
and deletes (MS-FSA 2.1.4.12, the SET_INFORMATION case). Oplocks go to
Level II when an open of another key opens the file, and to none when
the file is written. Recall grants are recalled by the conflicts of RFC
8881 (S3.3, S4.7).

If the target is below the grant's state, the grant breaks as follows.

- The break needs an ack if it removes write or handle caching, or if
  the grant is a recall grant. The grant is then in a break until the
  ack (S4.5) or the timeout (S4.6).
- A break without an ack sets the grant's state to the target at once.
- Each break raises the grant's epoch by 1. A break that an ack starts
  keeps the epoch (S4.5).
- A break sends `TNL_EV_BREAK` to the grant's home context (S4.4), with
  the state that it breaks from, the state that it breaks to, the
  grant's epoch, and `TNL_EVF_ACK` if an ack is needed.
- If the grant is already in a break, its break target becomes the
  intersection of the two targets, and no event is sent now. The ack
  finds the rest (S4.5).

The last rule holds for every operation that breaks (S3.4, S4.7, S5.1,
S7.6; MS-FSA 2.1.4.12, the BREAK_TO cases).

### S4.4 Grant at open

At step 7 of S3.4, an open with a key gets its grant as this rule says.
The state that the open asks for is first limited, and the limited state
then makes a new grant or changes the grant that the key has.

#### Limits on the state

Write caching is granted only if three things hold.

- Every other open of the file, live or orphan, has the request's key,
  or has no right but READ_ATTRIBUTES, WRITE_ATTRIBUTES and SYNCHRONIZE.
- No other key has a grant on the file whose state is not 0 (S3.3).
- The file is not a directory (`TNL_OPEN_DIR`).

Here tnlock departs from MS-FSA 2.1.5.18.1, which counts every other
open, those with only these rights too. READ_CONTROL counts, though an
open with READ_CONTROL that is made later breaks no lease (S3.3). For a
recall grant, every other open counts, since with a write delegation
"any open by a different client will conflict" (RFC 8881 18.16.4).

If the state limited so far lacks write caching, it becomes 0 while the
file has a byte-range lock of any owner that starts below `alloc_size`.
MS-FSA 2.1.5.18 with <195> and <196> gives no shared grant next to locks
over the allocated data. Without `TNL_OPEN_ALLOC`, and for a recall
grant (RFC 8881 18.10.4), every lock counts. A state with write caching
is still granted.

Nothing is granted while a grant of another key holds write caching.
Nothing is granted either while a grant of another key is in a break
that began from a state with write caching, or while a recall grant of
another key is in a break. MS-FSA 2.1.5.18.2 grants no shared oplock
while the stream's oplock state is EXCLUSIVE, and 2.1.5.18.1 grants no
exclusive one while a break runs. A break that an ack starts again
counts from the state that the first break began from (S4.5).

A break of a lease that holds read and handle caching, and no write
caching, keeps no other key from read caching, or from read and handle
caching. MS-FSA 2.1.4.13 gives a stream whose read and handle leases
are all in such a break the state
(READ_CACHING|HANDLE_CACHING|BREAK_TO_READ_CACHING) or
(READ_CACHING|HANDLE_CACHING|BREAK_TO_NO_CACHING). 2.1.5.18.2 lists both
states among those in which it grants READ_CACHING and
(READ_CACHING|HANDLE_CACHING). The test at the start of 2.1.5.18.2
refuses any state with a BREAK_TO flag, which contradicts those lists.
tnlock follows the lists.

MS-FSA 2.1.5.18.2 grants Level II only while the stream's oplock state
is no oplock, Level II or read caching. It grants read and handle
caching only while the stream holds no Level II. So an oplock gets
nothing while a grant of another key holds handle caching, since an
oplock without write caching is Level II. A lease gets no handle caching
while another key holds a Level II oplock.

No state goes above what each hold of another key allows (S4.11).

For a recall grant, read caching is granted only if no open of another
key with read, write or delete access has `TNL_WRITE` or `TNL_DELETE` in
its access, or lacks `TNL_READ` in its share (RFC 8881 10.4). Delete
access counts as in S4.3. An open without read, write or delete access
denies nothing (S3.2; MS-FSA 2.1.5.1.2.2), so it does not count.

For an oplock grant, a state without write caching loses handle caching,
since no oplock level has handle caching without write caching. So a
batch request beside another open gets Level II (MS-SMB2 3.3.5.9). On a
directory, an oplock grant gets 0. MS-FSA 2.1.5.18 fails an oplock
request on a directory with STATUS_INVALID_PARAMETER, and the retry at
Level II that MS-SMB2 3.3.5.9 makes fails in the same way.

With WRITE_DELEG (S3.0), a limited state other than read and write
caching becomes 0.

#### A new grant

If the key has no grant on the file, the open creates one with the
limited state. Its epoch is the request's `epoch`, plus 1 if the limited
state is not 0. MS-SMB2 3.3.5.9.11 sets a new lease's epoch to the
request's, and it "MUST increment Lease.Epoch by 1" only "if the object
store succeeds" in granting the lease. A grant of nothing keeps the
client's epoch. The new grant's kind is the one that S3.0 names, which
is a lease, an oplock or a recall grant. Its break timeout is the
request's `break_ms`, where 0 means `break_timeout_ms`. Its home is the
calling context.

#### A grant that the key has

If the key has a grant, the grant's state stays if the grant is in a
break, or if the limited state is not a superset of the grant's state
(MS-SMB2 3.3.5.9.8). Otherwise the state becomes the limited state, and
the epoch goes up by 1 if the state changed, as at a grant (MS-SMB2
3.3.5.9.11).

When the state asked for cannot be had, MS-SMB2 3.3.5.9 asks again for a
lease without write caching, and then without handle caching. So a lease
takes what it can have when that holds more than it has. An oplock falls
back to Level II (MS-SMB2 3.3.5.9). WANT_ANY_DELEG is met by a read
delegation (RFC 8881 18.16.3).

If the grant's home context has ended, or holds no live open of the
grant, the calling context becomes its home. The result has
`TNL_OPEN_RES_BREAKING` while the grant is in a break.

#### The home of a grant

A grant's home is the context of a live open of the grant whenever a
live context holds one. MS-SMB2 3.3.4.7 looks among the lease's opens
for the connection that a lease break goes on, so a break then reaches a
context that can pass it on.

The home can end by a detach or by its owner's end, or it can lose its
last live open of the grant to a close or to an orphan (S6.2, S6.6). If
a live open with the grant's key remains, the context of one such open
then becomes the home. A break that finds the home ended, or holding no
live open, moves it in the same way. When no live open with the grant's
key remains, a home that lives stays the home. A home that has ended
then moves to another context of its owner, if the owner lives on, as
for a recall grant without opens (S4.8). Whenever the home moves, the
new home gets a break in progress again, as the same event (S6.4).

A lease break that finds no live open of the lease, and a home that has
ended, goes to the context of the caller of the operation that breaks,
if the caller has the lease's client key. MS-SMB2 3.3.4.7 sends a lease
break "using the first available connection" whose ClientGuid is the
lease's. That context becomes the home, noted as holding no open (S6.3).

The result has the grant's state and epoch.

### S4.5 Break acks

`tnl_break_ack(file, kind, client, lease, state)` acknowledges a break.
`kind` is the grant's protocol, as the break event gives it (S9.3).
Another `kind` gives `TNL_INVALID`.

- With no grant, the call returns `TNL_NOT_FOUND`.
- With a grant that is not in a break, it returns `TNL_NOT_BREAKING`
  (MS-SMB2 3.3.5.22.2).
- A `state` that is not a subset of the target that was sent gives
  `TNL_INVALID`.

Otherwise the grant's state becomes `state`. If the file is a stream
whose own delete is pending, the break target loses handle caching.
MS-FSA 2.1.5.19 tests Open.Stream.IsDeleted, which 2.1.5.15.3 sets for a
named stream alone. If the state is still above the break target,
because the target was lowered (S4.3), the grant breaks again, as the
next paragraph says. Otherwise the break ends. Either way, the waiters
on the file get `TNL_EV_RETRY`, and their holds keep the grant at its
target until they retry (S4.11).

The new break goes from the state to the break target by the rules of
S4.3 (MS-FSA 2.1.5.19). A lease whose state has handle caching breaks
to its state without handle caching instead, and the next ack takes it
on to the target. So a lease that acks read and handle caching while
its target is 0 breaks to read caching, and its ack of read caching
then breaks it to 0 with no ack. Windows servers send these two breaks.
MS-FSA 2.1.5.19 grants read and handle caching at that ack instead
(GAPS.md). The new break keeps the grant's epoch. MS-SMB2 3.3.4.7 <249>
says that Windows does not raise Lease.Epoch when, at an ack, "the
server sends another Lease Break Notification to further downgrade the
lease state". The new break's timeout (S4.6) starts when it does. It
still counts as the break that the first one began, so the operations
that wait for the first break wait for it too (S4.9).

### S4.6 Break timeout

If a break has no ack after the grant's break timeout (S4.4), which is
35000 ms by default, the grant's state becomes 0 and the break ends
(MS-SMB2 3.3.6.1, 3.3.6.5; RFC 8881 10.4.5). The waiters on the file get
`TNL_EV_RETRY`. The home context gets `TNL_EV_BREAK` from the state to
0, with the grant's epoch, and with `TNL_EVF_TIMEOUT` but not
`TNL_EVF_ACK`. A timeout does not raise the epoch. A later ack gets
`TNL_NOT_BREAKING`. A waiter that gets no `TNL_EV_RETRY` retries after
the timeout. A variant may apply timeouts lazily (S6.3).

A recall grant whose opens are all persistent orphans does not time out,
since no one can flush its client's cache, and the client's reclaim
"must be granted those resources" (RFC 8881 10.2.1). Its break waits for
a reconnect, which starts the timeout again (S6.4), or for the orphans
to expire (S6.3). The break of an orphan grant does not time out either.
It waits for an open of the grant's key, which starts the timeout again,
or for the grant's expiry (S6.8).

`tnl_break_extend(file, client, lease, ms)` lets a recall run until `ms`
from now, if that is later than its deadline, while its client flushes.
RFC 8881 10.2 says that "the server may extend the usual time allowed
for a recall", though not without bound. The call finds recall grants
only, so a lease or an oplock gives `TNL_NOT_FOUND`. A grant that is not
in a break gives `TNL_NOT_BREAKING`, and an `ms` of 0 gives
`TNL_INVALID`.

### S4.7 Breaks for an operation

`tnl_break(handle, what, &token)` breaks the grants of other keys for an
operation through `handle`. `handle` may be any open of the caller's
process, attribute opens included. `what` says what the operation does.

`TNL_BREAK_DATA` stands for a write, a size change, zeroing or punching
a range, or a copy or clone into the file. Grants that hold read or
write caching break to 0. The Level II oplock of the handle's own key
breaks to 0 too, since the BreakToNone of MS-FSA 2.1.4.12 breaks every
Level II oplock with no test of its key. Only a lease keeps its caching
for its own key there (2.1.4.12.2).

`TNL_BREAK_NAME` stands for a rename, a hard link or a short-name
change. Leases that hold handle caching break to
`state & ~TNL_CACHE_HANDLE`. A batch oplock breaks to 0 (MS-FSA
2.1.4.12, FileRenameInformation). Recall grants break to 0.

`TNL_BREAK_SECURITY` stands for a change of the security descriptor, the
ACL, the owner or the mode. Leases that hold handle caching break to
`state & ~TNL_CACHE_HANDLE`. Recall grants break to 0 (RFC 8881
18.30.4). Oplocks do not break (MS-FSA 2.1.4.12, SET_SECURITY).

`TNL_BREAK_ATTR` stands for a change of attributes or times. Recall
grants break to 0. Leases and oplocks do not break.

Acks follow S4.3. The result is `TNL_BREAK_PENDING` with a token if the
caller must wait (S4.9), and `TNL_OK` otherwise. Either way the call
holds the grants at their targets until `tnl_break_end(handle)` or the
handle's close (S4.11). `what` may combine the bits. Other bits, or 0,
give `TNL_INVALID`, whatever the handle. So does the handle of an I/O
open, which broke the grants as it opened (S3.7).

`TNL_BREAK_NO_HOLD` may join the bits. The call then makes no hold. It
does what the call without the flag and then `tnl_break_end(handle)`
do, but the holds of earlier calls through the handle stay. So a grant
that comes after the call does not break for that change. A call that
waits still holds as a wait (S4.11). The flag alone, with no change
named, gives `TNL_INVALID`.
`tnl_break_read(handle, &token)` is `tnl_break()` with `TNL_BREAK_DATA`.

Orphans whose grant the call would break are purged (S6.3), except
persistent ones, which are treated as in step 3 of S3.4. If the call
would break a persistent orphan's grant other than a lease with read,
write and handle caching, or an orphan grant (S6.8), it returns
`TNL_UNAVAILABLE`, and nothing breaks. Such a lease breaks, and the
caller waits.

### S4.8 When a grant goes

A lease or an oplock grant goes when its key has no open, live or
orphan, on the file. A recall grant stays without opens until its state
is 0, by an ack, a release or a timeout, or until its home's owner ends
(RFC 8881 10.4). A recall grant that a persistent open had then stays as
an orphan grant (S6.8). The waiters on the file get `TNL_EV_RETRY` when
a grant goes.

### S4.9 Who waits

Whether a break needs an ack (S4.3) and whether the operation waits are
separate questions, which MS-FSA 2.1.4.12 calls AcknowledgeRequired and
NeedToWait. An operation waits for a grant's break, with
`TNL_BREAK_PENDING`, when its target for the grant is below the grant's
state and one of the three cases below holds. The grant's state here is
its state before any break in progress. When an ack starts the break
again (S4.5), that state is the one that the first break began from,
until the break ends. MS-FSA 2.1.4.12 makes the operation wait "until
the oplock break is acknowledged". At an ack that leads to a new break,
2.1.5.19 ends the ack's operation before it releases the waiters, so they
go on waiting.

- The state has write caching, and the target has not.
- The state has handle caching, the target has not, and the operation is
  a share conflict (S3.4 steps 2 to 4), a delete open, `tnl_break()`
  with `TNL_BREAK_NAME` or `TNL_BREAK_SECURITY`, or `tnl_set_delete()`
  (S5.1).
- The grant is a recall grant (RFC 8881 10.2).

Otherwise the operation goes on while the break runs. That holds even
when the break needs an ack, for example a break from read and handle
caching to 0 by a write or an overwrite (MS-SMB2 3.3.1.4).

A wait ends with `TNL_EV_RETRY`, or at the file's next deadline, which
is a break timeout or an orphan's expiry that a retry then applies.
`tnl_open()` gives the ms until that deadline in `wait_ms`, at least 1,
or 0 when there is none. `tnl_token_wait(token, &ms)` gives the same for
any token of the caller's context, and `TNL_NOT_FOUND` for a token that
no longer waits. So a server that waits on its event descriptor alone
arms a timer, and it retries when the timer fires.

`tnl_wait_cancel(file)` ends the waits of the caller's context on
`file`, for a request that its client cancelled (MS-SMB2 3.3.5.16) or
that a lost connection ends (3.3.7.1). MS-FSA 2.1.5.20 fails such an
operation with STATUS_CANCELED, and it never resumes. So the context
gets no `TNL_EV_RETRY` for those waits after the call, and their hold
ends (S4.11). An event that was queued before the call may still come
(S9.3). The breaks that the request started go on, since 2.1.5.20 undoes
none of them. The waits of a context on a file share one token (S9.3).
So a server whose context has another request waiting on the file
retries that request after the call. The call returns `TNL_NOT_FOUND`
when the context had no wait and no wait hold on the file.

### S4.10 Release of a recall grant

`tnl_grant_release(file, client, lease, state)` lowers a recall grant at
any time. It is for an NFS DELEGRETURN, with `state` 0 (RFC 8881 18.6),
or for an atomic downgrade of a write delegation to a read one, with
`state` read caching (RFC 8881 18.16.3). The key is an NFS4 key (S4.1),
so it never names a lease or an oplock, which SMB clients lower only by
acks (MS-SMB2 3.3.1.4).

With no such grant, the call returns `TNL_NOT_FOUND`. A `state` that is
not a subset of the grant's state gives `TNL_INVALID`. If the grant is
in a break, the release is an ack (S4.5) of `state` limited to the
target that was sent. Otherwise the grant's state becomes `state`, and
the waiters on the file get `TNL_EV_RETRY`. The epoch stays. At 0 the
grant goes, unless its key has opens (S4.8).

### S4.11 Holds

A hold keeps a file's grants low while an operation that broke them is
not done yet. It has the key of the request that made it, and the target
that the request's breaks gave each kind of grant (S4.3, S4.7). While it
lasts, S4.4 grants or promotes no grant of another key above that
target. Two things make a hold.

The first is a break that a change follows. MS-FSA 2.1.4.12 breaks
oplocks before the operation goes on. RFC 8881 18.30.4 says that a
SETATTR "cannot proceed to actually change an attribute until each such
delegation is returned or revoked", and 18.9.4 says the same of LINK.
tnlock breaks, and the server changes the file after the call. So
`tnl_break()` holds until `tnl_break_end(handle)`, or until the close of
the handle that it went through. With `TNL_BREAK_NO_HOLD` it makes no
such hold (S4.7). A delete open (S3.0) and an I/O open
that writes (S3.7) hold until they close, so that the rename, unlink or
write that they serve meets no new grant that it would have broken.

The second is a wait for a break (S4.9). MS-FSA 2.1.4.12.1 says that a
request that broke an oplock "MUST resume from the point where it broke
the oplock". tnlock's waiter retries the whole call instead. So its wait
holds until its context next calls `tnl_open()`, `tnl_open_upgrade()`,
`tnl_lock()`, `tnl_break()` or `tnl_set_delete()` on the file, or until
`break_timeout_ms` passes. No grant that the retry would break again is
made before the retry. A request that is cancelled is never retried, so
`tnl_wait_cancel()` ends its hold at once (S4.9). A wait for a lock
(S7.6) holds nothing.

A hold of the caller's own key limits nothing for the caller. A file
keeps its state while it has holds (S2.2). Listings do not show holds.

### S4.12 Directory changes

MS-SMB2 3.3.1.4 has the object store revoke a directory's read caching
before a name in the directory is added, deleted or renamed, and before
an entry's timestamps, attributes or sizes change. The store does not
wait for the acknowledgment. RFC 8881 10.9.2 recalls a directory
delegation before a change of the directory's entries or attributes, and
the change waits for the recall. A change of an entry's attributes
recalls none.

A server calls `tnl_dir_change(dir, except, what, &token)` before a
change in directory `dir`. `what` is `TNL_DIR_NAMES` for a name that is
added, removed or renamed, or for the directory's own attributes. It is
`TNL_DIR_ENTRY` for an entry's attributes, times or size.

`tnl_dir_change()` breaks every lease of `dir` that holds read or handle
caching to none, and it does not wait. With `TNL_DIR_NAMES` it also
recalls the directory delegations of `dir` (S4.13). While any recall is
due, it returns `TNL_BREAK_PENDING` with a token, and the server makes
the change only after a retry returns `TNL_OK`.

When the call returns `TNL_OK`, the change runs. The server makes the
change and then calls `tnl_dir_change_end(dir, except)`, whether the
change was made or not, as after a rename(2) that failed.

When the call returns `TNL_BREAK_PENDING`, the change waits, and the
server calls `tnl_dir_change()` again after `TNL_EV_RETRY`. A request
that waits begins all its changes again on its retry, so a rename calls
it for both directories again. A server that gives up a waiting change
calls `tnl_dir_change_end()` for it. Until then the waiting change
counts in its stripe (S4.13), unless the context ends or a third change
takes its place.

Any other result leaves no change of that call running, and the server
makes none.

The server calls `tnl_dir_change()` after the steps that can make the
request wait, such as an open or a name reservation (S3.8). It makes the
change and calls `tnl_dir_change_end()` right after the call that
returns `TNL_OK`. A context keeps two changes running, which covers a
rename. A third change takes the place of one that waits. While both of
the context's changes run, a third gets `TNL_BUSY`, and nothing changes.
The server then ends a change of its own first, and calls again.

`tnl_dir_change_end()` breaks the leases of `dir` that were granted
while the change ran. MS-SMB2 3.3.1.4 requires that break, so the end
must not fail for want of an event node. An open that grants a lease of
`dir` read or handle caching, or raises a lease to them, while a change
runs in the directory's file stripe, keeps a node of the region's event
table for that lease's break. Such an open gets `-ENOSPC` when the table
has none. A lease keeps one node. The node goes when the lease breaks at
an end, when the lease goes, or at an end that leaves no change running
in the stripe.

The lease or delegation whose key equals `except` keeps its state.
MS-FSA 2.1.4.12.2 compares an operation's ParentOplockKey with the
directory's key alone. An empty key matches nothing. So `except` is the
ParentLeaseKey of the SMB2 open that makes the change. RFC 8881 10.9.2
recalls nothing from the client that makes a change, so for an NFS4
change `except` is that client's key. Around the unlink of a handed-over
delete, the open that makes the change is the closing open, since MS-FSA
2.1.5.5 phase 8 breaks the parent with the close's Open. A NULL or zero
`except` spares nothing.

A grant in a break gets the lower target and no second event (S4.3). A
lease that loses handle caching acks as for any break (S4.5).

The changes are those of MS-SMB2 3.3.1.4, whichever protocol makes them,
and those that MS-FSA note <42> adds. For an SMB server they are a
create, an overwrite at open, a delete at close, a rename at both
parents, a hard link, a set-info of attributes, times, size, allocation
or valid data length, a flush, and the close of a handle that wrote. For
an NFS server they are CREATE, an OPEN that creates, REMOVE, RENAME at
both parents, LINK, a SETATTR of a directory or of an entry, the unlink
of a delete that a CLOSE hands over (S3.5), and the CLOSE of an open
that wrote.

A change in a directory without leases or delegations takes no lock.
Each call updates its file stripe's count of changes, and it reads the
stripe's count of leases and delegations.

### S4.13 Directory delegations

`tnl_dir_deleg(dir, client, break_ms, &granted)` grants NFS4 client
`client` a read delegation of directory `dir` without an open, as
GET_DIR_DELEGATION asks (RFC 8881 18.39).

The delegation is a recall grant keyed by (`client`, `client`), so the
client's own changes never recall it (S4.12). It is recall-only, since
tnlock sends no CB_NOTIFY. RFC 8881 10.9.2 makes notifications something
that a client asks for.

`granted` is `TNL_CACHE_READ`, or 0 while a change runs in the
directory's file stripe or a hold keeps the grant back (S4.11). It is 0
too while an open of another key writes, deletes or denies reads, since
S4.4 grants a recall grant nothing beside such an open, which would
recall it (S4.3). An SMB2 open of the directory with delete access may
remove the directory at its close. RFC 8881 10.9.2 says "If another
client removes the directory for which a delegation has been granted,
the server will recall the delegation". A grant of 0 is no error, since
a server may always refuse a directory delegation (RFC 8881 18.39.3). A
delete-pending directory gives `TNL_DELETE_PENDING`.

A change counts itself in its file stripe from `tnl_dir_change()` to
`tnl_dir_change_end()`, so no delegation is granted that the change
could miss. A context that ends stops its changes. A waiting change
whose place a third change takes stops counting until its retry (S4.12).
A call that fails leaves no count of its own.

DELEGRETURN is `tnl_grant_release(dir, client, client, 0)` (S4.10). A
recall that times out revokes the delegation, as for a file (S4.6). A
delete that a close hands over drops the delegations of the directory,
and their homes get `TNL_EV_BREAK` with `TNL_EVF_TIMEOUT` (S3.5).

## S5 Delete pending

### S5.1 Setting delete pending

`tnl_set_delete(handle, 1, &token)` needs DELETE in the open's access,
or it returns `TNL_ACCESS_DENIED`. It first breaks the grants of other
keys as a delete open would (S4.3; MS-FSA 2.1.4.12, RFC 8881 10.4.4). A
lease loses handle caching, and a recall grant goes to 0. An oplock does
not break. The caller's open has DELETE, so it took write caching from
every other key, and an oplock can only be Level II by then. MS-FSA
breaks none for FileDispositionInformation.

A persistent orphan's grant, or an orphan grant, is treated as S4.7
treats it, so the result can be `TNL_UNAVAILABLE`. If the caller must
wait (S4.9), the result is `TNL_BREAK_PENDING` with a token, and nothing
is set. Otherwise the file becomes delete pending, with the open's
cookie and path as the delete cookie and path (S3.5). A later setter's
cookie and path replace them.

On a file whose delete a close has handed over (S3.5), or on one of its
streams, the call changes nothing and returns `TNL_OK`. When the call's
own breaks purge an orphan whose close hands the delete over (S6.3), it
sets nothing either, and it returns `TNL_OK`. The caller's open is then
a POSIX open that is left behind, since no Windows open remains.
POSIX-FSA 2.1.4.2 removed the name at that close, from the file's links
and from its directory. MS-FSA 2.1.5.15.3 then sets IsDeleted on a link
that is gone, or on a stream of the deleted file, and returns
STATUS_SUCCESS. The delete cookie stays the closer's, so its
`tnl_close_finish()` still ends the delete.

### S5.2 Clearing delete pending

`tnl_set_delete(handle, 0, NULL)` ends delete pending, whoever set it.
It needs DELETE too, and it breaks nothing. On a file whose delete a
close has handed over, or on one of its streams, it changes nothing and
returns `TNL_OK`, as in S5.1. MS-FSA 2.1.5.15.3 clears IsDeleted on the
link or the stream, and that brings back no name that POSIX-FSA 2.1.4.2
removed. The file stays delete pending until the finish (S3.5).

### S5.3 Opens of a delete-pending file

While a file is delete pending, every `tnl_open()` on it returns
`TNL_DELETE_PENDING`, attribute opens included. While the file itself
(stream 0) is delete pending, so does every open of one of its streams.
The name is marked deleted, and MS-FSA 2.1.1.4 allows no new open of a
stream through it (Link.IsDeleted). `tnl_reconnect()` still works, and
so does an I/O open (S3.7).

## S6 Durable opens and orphans

### S6.1 Durable and persistent opens

`TNL_OPEN_DURABLE` needs a non-zero `cookie`. `TNL_OPEN_PERSIST` needs
`TNL_OPEN_DURABLE`. An open that breaks either rule gets `TNL_INVALID`.
A cookie is unique among the durable opens and orphans of one protocol
and `client`, on any file. A durable open whose cookie is in use among
them gets `TNL_EXISTS`.

### S6.2 Orphans

When its owner ends, a durable open becomes an orphan if its grant holds
handle caching and is not in a break, or if it has `TNL_OPEN_PERSIST`.
MS-SMB2 3.3.7.1 keeps a lease open only while its "OplockState is equal
to Held", and it keeps a batch oplock open in the same way. A break that
needs an ack sets that state to Breaking (3.3.4.6, 3.3.4.7). Any other
durable open closes as in S1.5.

An open can also become an orphan while its owner lives on, when its
connection or its session ends. `tnl_close_flags()` with
`TNL_CLOSE_ORPHAN` makes a durable open an orphan by the rule above,
since MS-SMB2 3.3.7.1 keeps the opens of a lost connection by that rule.
With `TNL_CLOSE_ORPHAN_ANY`, a durable open becomes an orphan whatever
its grant. MS-SMB2 3.3.5.6 keeps every open of a session at a LOGOFF if
"Open.IsDurable is TRUE". So the server tells a LOGOFF from a lost
connection. With either flag, any other open closes as with
`tnl_close()`, and the result may hand a delete over (S3.5). The two
flags together give `TNL_INVALID`, and the handle stays open.

An open that becomes an orphan this way has `TNL_CLOSE_ORPHANED` in the
result. Its `durable_ms` counts from the call, since MS-SMB2 3.3.5.6 and
3.3.7.1 set "DurableOpenScavengerTimeout" from the current time. It
keeps its locks, its holds end (S4.11), its grant's home moves as S4.4
says, and the waiters on the file get `TNL_EV_RETRY`. The owner and its
other opens go on.

An orphan keeps its share modes, its grant (frozen), its byte-range
locks, its blob, its owner data and its cookie. It has no handle. Its
locks conflict as before (S7.3, S7.8) until it is purged.

A lock of another key purges a non-persistent orphan whose grant holds
caching first, since S7.6 breaks that grant (S6.3). So such an orphan's
locks hold back only I/O checks, locks of its own key, and locks with
`TNL_LK_ALLOC` that start at or beyond `alloc_size`. Locks of that last
kind break no lease or oplock (S7.6). An orphan whose grant holds
nothing, which `TNL_CLOSE_ORPHAN_ANY` and S6.3 can leave, holds back
every lock over its locks until it expires or is purged. MS-SMB2
3.3.6.2 keeps such an open until its timer. A break of the orphan's
grant that is in progress stays in progress until an ack, or until the
timeout (S4.6).

### S6.3 Purges

A purge closes an orphan with its locks, as `tnl_close()` closes an
open. An orphan is purged in five cases.

- A new open conflicts with it by share mode (step 3 of S3.4).
- An operation would break its grant to a state without handle caching
  (S3.4 steps 2 to 4, S4.7, S5.1, S7.6).
- An operation would break its lease, and no context can take the
  break, as below.
- Its grant loses handle caching at a timeout (S4.6).
- Its `durable_ms` has passed since tnlock noticed that its owner ended
  (S1.6). `durable_ms` comes from the open request, and 0 means 60000. A
  courtesy orphan has a life of its own instead (S6.6).

In the second case, MS-SMB2 3.3.4.7 closes a durable open with no
connection when "The new lease state indicated by the object store does
not contain SMB2_LEASE_HANDLE_CACHING". MS-SMB2 3.3.4.6 closes one whose
oplock break cannot be sent. For a grant in a break, the target comes
from the grant's state before the break, and the orphan is purged if
that target differs from that state and lacks handle caching.

A break whose target keeps handle caching keeps the orphan. MS-SMB2
3.3.6.2 says that "The server MUST guarantee that the open is not closed
before the timer expires". MS-SMB2 3.3.4.7 sends the lease break to the
client on any of its connections: "The server MUST look up all the
connections in ConnectionList where Connection.ClientGuid matches the
provided ClientGuid." So the break goes to the grant's home as S4.4
says. That is the context of a live open of the lease, or a home that
lives, or else the context of the operation's caller when the caller
has the lease's client key. The operation then waits for the break or
goes on as S4.9 says. A reconnect gets the break and can ack it (S6.4).
The break's timeout takes handle caching away, which purges the orphan.

With none of those contexts, the lease break cannot be sent. For a
persistent open, MS-SMB2 3.3.4.7 then "MUST take no further action". So
the lease of a persistent orphan stays in its break until a reconnect
acks it, or until the timeout (S4.6). Any other orphan of the lease is
purged at once, as for a share conflict, and the operation goes on. An
open makes these purges in step 3 of S3.4. Windows servers close such
an open. 3.3.4.7 instead completes the break with "NONE" as the new
lease state and closes no open (GAPS.md). A lease that still has an
open, whose owner ended before tnlock noticed (S1.6), gets the state 0
at once, as at an ack of 0 (S4.5). An oplock break that cannot be sent
purges the orphan too, as the second case above says (MS-SMB2 3.3.4.6).

A variant may apply expiry and break timeouts (S4.6) lazily. They must
have taken effect by the time any call uses the file or the cookie,
`tnl_file_info_get()` included. While processes make calls, they must
also take effect within 1 second after they fall due, even if no call
uses the file. A variant that counts calls, as S1.6 allows, applies them
within 1 second of the 16th call that a context makes after that.

Of these cases, only expiry purges an orphan of a `TNL_OPEN_PERSIST`
open, unless its grant is an oplock. An operation that would break that
oplock purges the orphan too, as for other orphans, since an oplock
break that cannot be sent closes the open (MS-SMB2 3.3.4.6). A
conflicting open or lock waits for a lease with read, write and handle
caching to break, or it gets `TNL_UNAVAILABLE` (S3.4 step 3, S7.6). An
SMB2 open of a file with the persistent orphan of an SMB2 open gets
`TNL_UNAVAILABLE` even without a conflict (S3.4 step 3).

`tnl_purge_orphan()` and `tnl_fsid_revoke()` purge an orphan too (S11.5,
S11.6), and so does `tnl_grace_end()` (S6.7). A courtesy orphan gives
way to every conflict above, even when it is the orphan of a persistent
open (S6.6).

MS-SMB2 closes a durable open that expires (3.3.6.2), or that a break
leaves without a connection (3.3.4.6, 3.3.4.7), as 3.3.4.17 does. So a
purge applies the orphan's `TNL_OPEN_DELETE_ON_CLOSE` with its cookie
and path (MS-FSA 2.1.5.5 phase 1). The purge's close may hand a delete
over (S3.5), as the last Windows open of the file or of its streams, or
as the last open of a delete-pending stream. The delete then passes to
the context that `tnl_delete_ctx()` registered, or the file's delete
pending goes. Only `tnl_fsid_revoke()` purges without the delete on
close and without a hand-over (S11.6).

### S6.4 Reconnects

`tnl_reconnect(kind, client, cookie, new_owner_data)` finds the orphan
by its protocol (`TNL_KIND_*`), `client` and `cookie`, on any file. An
unknown `kind` gives `TNL_INVALID`.

`tnl_orphan_get(kind, client, cookie, blob, &len, owner_data, &owner_len)`
finds the same orphan, copies its blob and its owner data (S6.5) as
`tnl_rec_get()` copies a value (S8.3), and leaves it an orphan. A NULL
`owner_len` asks for no owner data. A server checks from them the user
who made the open before it reconnects, since MS-SMB2 3.3.5.9.7 fails
another user's reconnect with STATUS_ACCESS_DENIED and keeps the open.

The reconnect returns a new handle owned by the caller, the file id, the
grant state and epoch, the blob and the owner data. A `new_owner_data`
that is not NULL replaces the owner data from then on. The result still
gives the orphan's owner data. Owner data past `TNL_OWNER_DATA_MAX`, or
a NULL pointer with a length, gives `TNL_INVALID` and leaves the orphan
as it was.

MS-SMB2 3.3.4.7 sends one notification per break, and it looks for a
connection among the lease's opens (Lease.LeaseOpens). So a home that
holds a live open of the grant stays its home. If the home has ended, or
holds no live open of the grant, the calling context becomes its home,
as S4.4 says. The orphan's locks go to the caller's process with the
same `owner` values, taken through the new handle.

If the grant is in a break, the result has `TNL_RECONNECT_BREAKING`, and
`break_to` holds the target that was sent. A new home then gets that
`TNL_EV_BREAK` again, with the same from, to and epoch, and with
`TNL_EVF_ACK`, since MS-SMB2 3.3.5.9.12 sends a notification that was
never sent. A home that keeps the grant got the event already, and it
gets no second one. Either way the break's timeout (S4.6) starts again
at the reconnect.

With no orphan, or an expired one, the reconnect returns
`TNL_NOT_FOUND`. So does an SMB2 reconnect of an orphan that is not
persistent and whose grant lacks handle caching, and the orphan stays
as it was. MS-SMB2 3.3.5.9.7 fails the reconnect with
STATUS_OBJECT_NAME_NOT_FOUND when "Open.IsDurable is TRUE and
Open.Lease.LeaseState does not contain SMB2_LEASE_HANDLE_CACHING", and
when the open has no lease and its oplock is not a batch oplock, which
is the one oplock with handle caching (S4.4). 3.3.5.9.12 has the same
tests for a durable v2 reconnect, the first of them a SHOULD. 3.3.5.9.7
makes these tests before the user check, so `tnl_orphan_get()` gives
`TNL_NOT_FOUND` for such an orphan too.

A live open with that cookie gives `TNL_EXISTS`. A `blob` smaller than
the orphan's blob gives `TNL_TOO_BIG`, and so does an `owner_data`
smaller than its owner data. `blob_len` and `owner_len`
then give the sizes stored, as in S8.3, and the orphan stays as it was.
With a NULL `blob`, the reconnect goes ahead, and `blob_len` gives the
blob's size. A NULL `owner_data` works in the same way with `owner_len`.

### S6.5 Blobs and owner data

Any open may carry a blob of up to `TNL_BLOB_MAX` bytes, for example a
server's open record. It may also carry owner data of up to
`TNL_OWNER_DATA_MAX` bytes. The owner data holds the process's own state
for the open, for example the request that made it. A longer blob or
owner data, or a NULL pointer with a length, gives `TNL_INVALID`.

`tnl_reconnect()` and `tnl_orphan_get()` return both (S6.4). A reconnect
may replace the owner data, for example with the request that took the
open back (S6.4). Listings show the owner data (S11.2), so that a
process that restarts finds its state for each orphan that it left.

### S6.6 Courtesy orphans

When an NFS4 client's lease expires, its server may keep the client's
state, but a conflicting request must not wait for it (RFC 8881 8.4.3).
`tnl_orphan_expired(handle, life_ms)` makes the open an orphan now, as
its owner's end would (S6.2), whatever its grant.

A courtesy orphan gives way to every conflict, even when it is the
orphan of a persistent open. An open that its share modes refuse (S3.4
steps 3 and 4), an operation that would break its grant (S6.3), and a
lock or an I/O check that meets one of its locks (S7.3, S7.8) purge it
with all its locks, as RFC 8881 8.4.3 revokes every lock of a stateid. A
lock test does not count its locks (S7.7).

The orphan expires `life_ms` after the call, where 0 means 60000. The
open's `durable_ms` covers a restart of the server, which takes minutes,
but a server may keep a client that went quiet for days. When the client
comes back, `tnl_reconnect()` takes the open back (S6.4), and
`durable_ms` is the open's life again.

The context that makes the call gets `TNL_EV_PURGED` when the orphan is
purged or expires (S9.3).

Only a durable NFS4 open of the caller's process can become a courtesy
orphan. Another open gives `TNL_INVALID`, and a handle that names no
open gives `TNL_NOT_FOUND`.

### S6.7 Grace

A server that restarts gives its clients a grace period to reclaim their
state, and it grants nothing meanwhile that could conflict with that
state (RFC 8881 8.4.2.1). A persistent orphan holds its state through
the period (S6.3). `tnl_grace_end(kind, &n)` ends the period for
protocol `kind`.

The call first ends the owners that died (S1.6), so that an earlier
instance of the server whose death no one saw yet has orphans by then.
In a region that tnlockd serves, tnlockd's sweeps end them.

The call then purges every orphan and orphan grant (S6.8) of that
protocol whose open or grant was made before the caller's process
attached, since no client reclaimed it. It returns their number. A
courtesy orphan (S6.6) goes only if it was an orphan by then, so
courtesy orphans made since then stay. Orphans of opens made since then
stay too. An open that `tnl_reconnect()` takes back (S6.4), and an
orphan grant that an open of its key takes back (S6.8), count as made at
that time.

The rule fits a protocol that one process serves at a time, as an NFS
server may serve NFS4. For a protocol that many processes serve, as an
SMB server may serve SMB2, the call would also purge the persistent
orphans of a process that died after the caller attached.

An unknown `kind` gives `TNL_INVALID`.

### S6.8 Orphan grants

A delegation outlives its opens (S4.8). After a restart of the server,
its client reclaims it with an OPEN of claim type CLAIM_PREVIOUS, and
then it closes that open (RFC 8881 10.2.1). So a recall grant that a
`TNL_OPEN_PERSIST` open had stays when its home ends and it has no opens
and no new home (S4.4). It becomes an orphan grant, which has no home.
It keeps its state and any break in progress. Its life is the longest
`durable_ms` of those opens, where 0 means 60000, from the end of its
home.

An operation of another key that would break it gets `TNL_UNAVAILABLE`,
and nothing breaks (S3.4 step 5, S4.7, S5.1, S7.6), since RFC 8881
8.4.2.1 lets no conflicting state be granted before the reclaims. Its
break in progress waits (S4.6).

An open of its key takes it back. The open's context becomes its home,
and a break in progress is sent there again, with its timeout started
again, as after a reconnect (S6.4). An ack or a release of its key works
as for any recall grant (S4.5, S4.10).

It goes at the end of its life, at `tnl_grace_end()` (S6.7) and at
`tnl_fsid_revoke()` (S11.6). The waiters on the file then get
`TNL_EV_RETRY`.

## S7 Byte-range locks

### S7.1 Lock owners and kinds

A lock belongs to the owning process and `owner` together, and it is
taken through a handle. SMB passes as `owner` a per-open value that
survives a durable reconnect, the persistent file id, which gives
per-open owners. NFS passes its lock-owner id.

A lock's `kind` is `TNL_LOCK_WINDOWS` for an SMB2 LOCK, or
`TNL_LOCK_POSIX` for an NFS4 LOCK or a POSIX fcntl lock. Its `flags` use
only `TNL_LK_EXCL`, `TNL_LK_WAIT` and `TNL_LK_ALLOC`. Other values give
`TNL_INVALID`. `TNL_LK_ALLOC` says that `alloc_size` holds the stream's
allocation size, which is never below its end of file (S7.6).

### S7.2 Ranges

Ranges follow MS-FSA 2.1.4.10 and 2.1.5.8, and RFC 8881 18.10.3.

A Windows lock with `len > 0` holds the bytes `off` to `off + len - 1`.
If `off + len - 1` overflows 64 bits, the result is `TNL_RANGE`, so
`off + len` may be 2^64. `len == UINT64_MAX` has no special meaning.

A Windows lock with `len == 0` holds no byte. At `off == 0` it overlaps
nothing. At `off > 0` it overlaps every range that holds both `off - 1`
and `off`.

A POSIX lock holds `[off, off + len)`, and `len == UINT64_MAX` means to
the end. `len == 0` gives `TNL_INVALID`. An fcntl length of 0 means to
the end, and a server maps it to `UINT64_MAX`. An NFS4 LOCK of length 0
is NFS4ERR_INVAL (RFC 8881 18.10.3). If `off + len` overflows 64 bits
for any other `len`, the result is `TNL_RANGE`.

Two locks of any kinds overlap when they hold a common byte, or by the
zero-length rule. Two zero-length locks never overlap.

### S7.3 Lock conflicts

A held lock and a request conflict if their ranges overlap, one of them
is exclusive, and their owners differ. For Windows locks of the same
owner, an exclusive request also conflicts with an overlapping lock,
shared or exclusive (MS-FSA 2.1.4.10).

### S7.4 Windows locks stack

Windows locks stack, so each lock adds an entry. `tnl_unlock()` looks at
the entries of the same owner and handle with exactly the same `off` and
`len`. It removes the exclusive one if there is one, and the newest one
otherwise (MS-FSA 2.1.5.9). The request's `TNL_LK_EXCL` does not matter.
If several entries are exclusive, as zero-length locks can be, the
newest of them goes. With no such entry, the call returns
`TNL_NOT_LOCKED`.

### S7.5 POSIX locks of one owner

POSIX locks of one owner never conflict with each other. A lock replaces
the owner's POSIX locks in its range, splitting them. Then it merges
with the owner's adjacent or overlapping locks of the same type that
were taken through the same handle. Locks of other handles keep their
handle, so a close (S7.10) removes only the ranges taken through it.

An unlock removes the owner's POSIX locks in its range, splitting them.
It returns `TNL_OK` even if nothing was locked. A split past the cap of
S10.7 gets `TNL_RESOURCES` instead, and it changes nothing.

A split or a merge can leave the range `[0, 2^64 - 1)`. That range has
no `(off, len)` of its own, since its length would read as to the end.
It is held and listed as `[0, 1)` and `[1, 2^64 - 1)`.

### S7.6 Taking a lock

A lock first breaks the grants of other keys as `tnl_break()` with
`TNL_BREAK_DATA` does, and it breaks the Level II oplock of its own
handle's key with them (S4.7; MS-FSA 2.1.5.8, 2.1.4.12, MS-SMB2 3.3.1.4,
RFC 8881 18.10.4). With `TNL_LK_ALLOC`, a lock that starts at or beyond
`alloc_size` breaks only recall grants (MS-FSA 2.1.5.8 and <81>; RFC
8881 18.10.4).

If the break would reach the grant of a `TNL_OPEN_PERSIST` orphan of
another key, and that grant is not an oplock, the lock waits only for a
lease with read, write and handle caching, as an open does (S3.4 step
3). Any other such grant gives `TNL_UNAVAILABLE`. So does an orphan
grant of another key that the break would reach (S6.8). If the caller
must wait (S4.9), the result is `TNL_BREAK_PENDING` with a token, and no
lock is taken.

A Windows lock also waits in this way for an I/O open that holds its
bytes (S3.7), with or without `TNL_LK_WAIT`. The caller then gets
`TNL_EV_RETRY` when that open closes.

Once the breaks and any wait for an I/O open are done, a conflict
without `TNL_LK_WAIT` gives `TNL_LOCK_CONFLICT`. With `TNL_LK_WAIT`, the
result is `TNL_BREAK_PENDING` with a token, and the caller gets
`TNL_EV_RETRY` when a lock on the file goes away. Either wait works in
the same way with a NULL token (S9.3).

### S7.7 Lock tests

`tnl_lock_test()` returns `TNL_OK`, or `TNL_LOCK_CONFLICT` and a
description of one conflicting lock, which is the newest such lock. The
description has `off`, `len`, `kind`, `flags` and `owner`, and its
`handle` is 0. `flags` has `TNL_LK_MINE` when the lock belongs to the
calling process. NFS reports the owner in LOCKT and LOCK denials.

`tnl_lock_test_file(file, req)` does the same without an open, for the
owner that the calling process and `req->owner` make, since NFS LOCKT
needs no open (RFC 8881 18.11.4). A file without state has no locks, so
the result is `TNL_OK`.

`tnl_lock()` fills the same description when its `conflict` argument is
not NULL and it returns `TNL_LOCK_CONFLICT`. It fills it too when it
returns `TNL_BREAK_PENDING` because a lock conflicts and the request has
`TNL_LK_WAIT`. So an NFS server can answer NFS4ERR_DENIED with the
conflict for a blocking lock (RFC 8881 18.10.3). A wait for a break
leaves the description zeroed, with its `kind` 0, and the server then
answers NFS4ERR_DELAY.

### S7.8 I/O checks

`tnl_io_check(handle, owner, off, len, write)` checks the bytes `off` to
`off + len - 1`. It checks none if `len` is 0, and none past byte
2^64 - 1. It returns `TNL_LOCK_CONFLICT` in three cases, and `TNL_OK`
otherwise.

- An overlapping lock of another owner is exclusive.
- The check is for a write (`write`), and an overlapping shared Windows
  lock of any owner exists, the caller's included (MS-FSA 2.1.4.10;
  MS-SMB2 2.2.26.1).
- The check is for a write, and an overlapping shared POSIX lock of
  another owner exists.

Through an NFS4 or a LOCAL open (S3.0), POSIX locks are not checked. NFS
locks are advisory to NFS I/O. A POSIX lock taken through an SMB2 POSIX
open (`TNL_OPEN_POSIX`) binds no I/O at all. POSIX-FSA 2.1.3.2 makes a
lock owned by a POSIX open advisory to every read and write, and such an
open takes POSIX locks (POSIX-FSA 2.1.4.4). A POSIX open that takes
Windows locks keeps them binding.

Windows applications rely on their locks binding every reader and
writer. This check is on every server's read and write path, so it must
be cheap, most of all for a file without locks.

### S7.9 Unknown handles

A lock or a test with an unknown handle gives `TNL_NOT_FOUND`. The
checks that give `TNL_INVALID` (S7.1, S7.2) come before that one, and
the check that gives `TNL_RANGE` comes after it.

### S7.10 Locks at a close

A close removes every lock taken through the handle.

## S8 Records

### S8.1 Keys and values

Records map a namespace `ns` and a key to a value of up to `TNL_REC_MAX`
bytes. A longer value gives `TNL_INVALID`. A key is a 16-byte `tnl_key`,
or a file.

`tnl_rec_put_file()`, `tnl_rec_get_file()` and `tnl_rec_del_file()` work
as `tnl_rec_put()`, `tnl_rec_get()` and `tnl_rec_del()` do, but on
records keyed by a whole `tnl_fileid` (S2.1). A record keyed by a file
never matches one keyed by a `tnl_key`, in any namespace.

Any process may read, replace or delete any record. A key of zeros and
an empty value are allowed.

### S8.2 Put flags

`tnl_rec_put()` takes three flags. Other bits give `TNL_INVALID`.

- With `TNL_REC_CREATE`, a put of a record that exists gives
  `TNL_EXISTS`.
- With `TNL_REC_OWNED`, the record goes when the writing owner ends. A
  put without it makes the record unowned.
- With `TNL_REC_DURABLE`, the record reaches the backend before the call
  returns. Without a backend, the flag has no effect.

### S8.3 Reading a record

For `tnl_rec_get()`, `*len` is the buffer size on entry and the value
size on return. A buffer that is too small gives `TNL_TOO_BIG`. A record
that does not exist gives `TNL_NOT_FOUND`.

### S8.4 Deleting a record

`tnl_rec_del()` gives `TNL_NOT_FOUND` if the record does not exist.

## S9 Events

### S9.1 The event descriptor

`tnl_event_fd()` returns a file descriptor that is readable while the
context has events. This holds whatever the credentials of the thread
whose call queued them, if that call's process holds root (S10.5).

### S9.2 Reading events

`tnl_events(ctx, events, max, timeout_ms)` returns the number of events,
at least 1 unless the timeout passed, or `-errno`. A `timeout_ms` of 0
does not wait, and -1 waits forever.

### S9.3 Kinds of event

`TNL_EV_BREAK` goes to the grant's home context. Its `kind` is the
grant's protocol, which an ack names (S4.5). Its `flags` has
`TNL_EVF_ACK` when an ack is needed, and `TNL_EVF_TIMEOUT` when a
timeout ended the break (S4.6).

`TNL_EV_RETRY` goes to the context that got `TNL_BREAK_PENDING`, with
its token and file. A context's waits on one file share one token. So
one `TNL_EV_RETRY` serves every request of that context that has the
token, and the context retries each of them. A request that must wait
again gets a new token. A call given no place for its token (NULL) waits
all the same. Its context gets the `TNL_EV_RETRY`, and it knows the
event by the file. A retry can fail again. Spurious `TNL_EV_RETRY`
events are allowed.

`TNL_EV_DELETE` goes to the context that `tnl_delete_ctx()` registered.
It goes when a closer's owner ends before it finished a delete, and when
a close with no closer, of an orphan or of an ending owner's open, would
hand a delete over (S3.5). Its `file` is the file to delete, and its
`token` is the delete cookie.

`TNL_EV_PURGED` goes to the context that made an open a courtesy orphan
(S6.6), when that orphan is purged or expires (S6.3). Its `file` and
`client` are the orphan's, and its `token` is the orphan's cookie. So
the server learns at once that a client it kept has lost state, and it
can let go of the file. A `tnl_purge_orphan()` by the same process sends
no such event, since that process knows of its own purge.

### S9.4 No lost events

No event is lost while its context lives, with three exceptions.

- A close with no closer must end. So when the region's event table is
  full, it drops the `TNL_EV_BREAK` of a recall grant that its delete
  hand-over takes away (S3.5).
- A purge must go on too. So a full event table drops the
  `TNL_EV_PURGED` of the orphan. The server then learns that the orphan
  is gone when `tnl_reconnect()` does not find it.
- A later `TNL_EV_BREAK` of the same grant replaces in place a
  `TNL_EV_BREAK` that the context has not read yet. The later event
  carries the current from, to, epoch and flags.

The same grant means the same key on the same file (S4.1). So a break of
a new grant of that key replaces the unread break of the grant before
it. Only a break to the same context replaces one. A break sent to a new
home (S4.4, S6.4) leaves the old home's unread event as it is. A context
that does not read its events then holds at most one break event per
grant, so breaks cannot fill the region's event table. A context that
makes courtesy orphans must read its events, since each one that is
purged or expires adds an event.

Events for an owner that ended are dropped.

## S10 Life cycle

### S10.1 Creating the region

`tnl_serve(path, cfg)` creates the state at `path` if there is none. A
region that is there already with the same layout is left as it is, and
the call returns 0. The same layout means this format, and the same
config once defaults are applied. Any other file there gives `-EEXIST`.

The config's `size` says how many bytes of it the caller has. A `size`
of 0 stands for the first 24 bytes, which end before the caps of S10.7.
A `flags` bit or a `pad` that is not 0 gives `-EINVAL`. A `size` over
4096, or a set byte past the fields that the library knows, gives
`-E2BIG`. So a field or flag that a later version adds is never dropped
unseen.

Of concurrent calls, one creates the region. If the region's directory
is missing, the call creates it with mode 0700 whatever the umask. It
creates only that last component, inside its parent checked as S10.5
says, and it checks the directory again once it is open. A directory
that exists keeps its mode. The region's directory gives `-EPERM` when
S10.5 refuses it, because a user other than root and the caller owns it,
or because it gives any access to its group or others. A parent that
fails S10.5 gives `-EPERM` too.

With `TNL_INFO_DAEMON`, the call then runs the daemon until
`tnl_shutdown(path)` or SIGTERM, and it returns 0. Without it, the call
returns 0 once the region exists.

### S10.2 Shutdown

`tnl_shutdown(path)` stops the daemon or removes the region. It removes
no other file. A file at `path` that is not a region, of this format or
of another version of it, stays, and the call gives `-ENOENT`. No link
in the last component of `path` is followed. Contexts make no files
(S10.5).

### S10.3 Attaching

`tnl_attach(path, &ctx)` fails with `-ENOENT`, or with another `-errno`,
if `path` has no state. A region file at `path` is mapped as it is. A
region file of another format counts as no state, so it gives `-ENOENT`
too. A socket there is asked for the region (S10.6).

### S10.4 Full tables

A full table gives `-ENOSPC`, and that includes a table that holds names
(S11.1). The tables are sized from the config. A variant may bound
`max_files`. The direct variant holds at most 2^21 - 1 files, since its
handles carry the file's slot, and it clamps a larger value.

Each context of the direct variant keeps up to 16 free slots of every
table but the contexts' table, in a cache that no other context takes
from. So a call can get `-ENOSPC` while `tnl_stats_get()` shows a
table's `used` below its `capacity` (S11.4), by as many as 16 slots for
each other context. A context's cache goes back to its table when the
context ends.

### S10.5 Access

Only root and the caller's user may reach the region. Any other local
process can neither read it nor change it, nor take its liveness locks,
nor reach a context's doorbell. Every server runs as root.

`path` is absolute. `tnl_serve()`, `tnl_attach()` and `tnl_shutdown()`
return `-EPERM` if a user other than root and the caller could change
the region's directory or any directory above it. Every directory above
must be writable by no one else, or sticky with the next component owned
by root or the caller. So a private directory under /dev/shm is fine,
and /dev/shm itself is not. The region's own directory must be owned by
root or the caller, and it must grant its group and others no access, as
the region file does. The path is bytes, which need not be UTF-8.

`tnl_attach()` returns `-EPERM` for a region file that is not a regular
file with one link, that is owned by a user other than root and the
caller, or that grants any access to its group or others. No link in the
last component of the path is followed.

`tnl_serve()` creates the region with mode 0600 whatever the umask.

A context's doorbell is an eventfd of its process, which its slot names,
and not a file. A call that queues an event for a context of another
process rings that doorbell. It uses a descriptor that it fetched once
with `pidfd_getfd()`, which needs root (CAP_SYS_PTRACE). The call writes
to that descriptor only if it is that context's eventfd. A thread that
runs as a client's user fetches with its process's root uid, and its
credentials are as before when the call returns.

A process with no root uid cannot ring other processes, and tnlock says
so on stderr once per process. Its events are queued all the same. A
context that waits in `tnl_events()` finds them within a second. The
next ring by another process is not held back.

### S10.6 Handout

Where the region is a memfd, the daemon hands it out through a socket at
`path`.

`tnl_attach()` checks the socket as S10.5 checks a region file, with a
socket in place of a regular file. Then it sends one request. It gets
`-ECONNREFUSED` if no daemon listens, and `-ETIMEDOUT` if the daemon
does not answer within 10 s. It gets the daemon's status if the daemon
refuses. It gets `-EPROTO` if what comes back is not a sealed region of
this format with the id that the daemon named.

The process keeps the descriptor until it exits, since closing it would
drop its liveness lock (S1.6). A later attach of the same socket in the
process uses the descriptor again without a request. So does a forked
child, with a liveness lock of its own.

`tnl_serve()` and `tnl_shutdown()` deal with region files only. On a
socket, `tnl_shutdown()` gives `-ENOENT` and removes nothing.

### S10.7 Caps

A file holds at most `file_locks` byte-range locks, which is 65536 by
default. It has at most `file_streams` streams with state (S2.2), which
is 4096 by default. A lock or an open past a cap gets `TNL_RESOURCES`
and changes nothing.

The lock cap bounds every lock request and every split. A POSIX lock
that splits a lock of its owner adds two locks, the split piece and
itself, unless the lock that it splits has its type and handle and
merges back with it. So the count after the split decides. An unlock
that splits a POSIX lock adds one lock (S7.5). Past the cap it gets
`TNL_RESOURCES`, and with the lock table full it gets `-ENOSPC`. Either
way it changes nothing. RFC 8881 18.12.4 lets LOCKU refuse a range that
is not exactly a lock, with NFS4ERR_LOCK_RANGE.

A trim, which leaves one piece of a lock, keeps that piece in the lock's
own slot. So a trim takes no slot and is never refused, and neither is
an unlock that takes whole locks away. The one exception is a piece
`[0, 2^64 - 1)`, which takes two locks (S7.5) and so counts as a split.
A lock can always be let go whole.

tnlock counts nothing per owner, client or user. Counting and limiting
what one client or user holds is the job of the server that calls
tnlock, such as an SMB or NFS server. The server refuses a request past
its own limit before it calls tnlock. A server that sets no limit lets
one client fill a table, and other requests then get `-ENOSPC` (S10.4).

### S10.8 Protection of the region

The protection limits the damage from a stray write. It is no boundary
between processes, since code in a process can give its own threads the
right to write.

#### Guards

Every process maps the region at a 2 MiB boundary, with an inaccessible
guard of at least 2 MiB on each side. The guards are no part of the
region's file, and they use no memory. A read or write that runs off
either end of the region, or into it from a neighbouring mapping, faults
with SIGSEGV. When the address space for the guards cannot be reserved,
the mapping fails with the `-errno` of the reservation, usually
`-ENOMEM`. So does the call that maps, such as `tnl_attach()` or
`tnl_serve()`. No region is mapped without guards.

#### Write protection

Write protection is off by default. A process turns it on with its
config file, wherever the CPU and the kernel have protection keys. A
process with it takes one key and tags each region that it maps with
that key. A thread of the process may then write the region only during
a tnlock call, and it may read the region at any time. A write from
other code of the process, a listing's callback included, faults before
it lands, with SIGSEGV and `si_code` `SEGV_PKUERR`. tnlock installs no
signal handler, so the server's own handling of SIGSEGV decides what
follows. Other processes repair after the death of such a process as
after any other death (S1.6). A forked child keeps the key and its
parent's rights. tnlock uses the keys of x86-64 only.

#### The config file

The library reads `/etc/tnlock.conf` once per process, at its first
`tnl_attach()`, before it maps the region. It reads the file as Python's
`configparser` reads an INI file. `write_protect = yes` in section
`[tnlock]` turns write protection on. `write_protect = no` leaves it
off. The value is a `configparser` boolean. A missing file, section or
option leaves protection off, and nothing is said.

The file is ignored, with one warning on stderr that names it, in five
cases. They are a link in its path, a file that is not a regular file
owned by root, a file that its group or others may write, a file that
cannot be read or parsed, and a `write_protect` that is no boolean.
Protection then stays off. The owner and the mode that count are those
of the descriptor that the library opened. tnlockd reads only `scrub`
there (S11.7), once at its start, by the same rules. tnlockctl reads no
config. Both run without write protection.

#### Processes without protection

A process without protection runs as before. Where its config file says
`write_protect = yes`, it says why on stderr, once. The reasons are a
CPU or kernel without protection keys, no free key, a region that could
not be tagged, and an architecture whose keys tnlock does not use.

### S10.9 The fixed block

The fields of the region's header that its creator writes once are its
fixed block. They are the format, whether a daemon made the region, the
region's id, the layout, the random secret and the creation time. The
header keeps them with a checksum, which is an XXH3-64 of the block. The
region's last 4096 bytes keep a second copy with its own checksum. The
creator writes both copies before it publishes the region.

A process reads the block once, when it maps the region, and it keeps
what it read until it detaches.

- It takes the header's copy if that copy's checksum agrees.
- Otherwise it takes the copy at the region's end if that copy's
  checksum agrees, and it says so on stderr, once for that mapping.
- Otherwise the call that maps, such as `tnl_attach()`, gives `-EUCLEAN`
  and names the damage on stderr. A header of another format is refused
  as S10.3 and S10.6 say.

So damage to either copy misleads no process that maps the region later,
and none that is attached already. `tnl_serve()` and tnlockd read the
block of a region file by the same rule. No library call writes either
copy after the region is made. tnlockd may write a damaged copy back
from a block whose checksum agrees.

## S11 Listings and stats

### S11.1 Names and tags

`tnl_open()` stores a path and a tag with the open that it records.
`path` is the server's name for the file, in UTF-8 by convention. Up to
`TNL_PATH_MAX` bytes of it are stored, which is 8192. That is twice
Linux's PATH_MAX, because a server opens a file by its name in a
directory whose own path may take up to PATH_MAX. A server whose files
another server may close last stores each file's absolute path, so that
the path of a delete (S3.5) means the same to both.

`tag` is the caller's opaque tag for the open, of up to `TNL_TAG_MAX`
bytes. A length of 0 stores none. A longer tag, or a NULL pointer with a
length, gives `TNL_INVALID`.

`tnl_open_set_path()` and `tnl_open_set_tag()` replace the path and the
tag. A length of 0 removes one, except a Windows open's path, where it
gives `TNL_INVALID` (S3.9). The calls need a handle of the caller's
process (S1.4), and they break or wake nothing. Names change atomically
with the open, so a crash leaves the old one or the new one. They go
with the open at its close or purge. They stay with an orphan, and they
pass to the reconnected open (S6.4).

`tnl_set_tag()` sets the tag of the caller's owner (S1.1), of up to
`TNL_OWNER_TAG_MAX` bytes. Listings show it with the owner's opens,
locks and owned records. It goes with the owner. An orphan has no owner,
so a listing shows it with no owner tag and pid 0.

#### Renames

`tnl_path_moved(file, old, new, flags)` keeps stored paths right after a
rename. Every open whose path is `old` or below it (S3.9) gets the same
place under `new`, whichever process holds it, and so does the path that
a delete pending keeps (S3.5). With `file`, only that file's opens and
its streams' opens move, which takes one stripe.

A server calls `tnl_path_moved()` after each rename that it makes, with
the file for a file and with NULL for a directory. The call then ends
the caller's announced move of the file, or with NULL its announced move
and its hold of `old` (S3.9). `TNL_NAME_CASELESS` compares as in S3.9.
The part of a path below `old` keeps its own bytes. Either path may be
longer than `TNL_PATH_MAX`. The `TNL_MOVED` check below compares the
whole of `old`.

#### Cut paths

An open's path that is longer than `TNL_PATH_MAX`, whether it is given
to `tnl_open()` or `tnl_open_set_path()` or made by a move, keeps its
longest part that ends at a `/` and fits. The path is then marked as
cut. A part cut inside a name would name another file. A path with no
`/` in its first `TNL_PATH_MAX` bytes keeps nothing, and the open has no
path. Set on a Windows open, such a path gives `TNL_INVALID`, as an
empty one does (S3.9).

A cut path names a directory that the open is somewhere below, so a hold
still counts the open (S3.9). It names no file, so listings show no path
for the open, and no delete takes it (S3.5). A later move moves a cut
path as it moves any other, and it keeps the mark. A path set with
`tnl_open_set_path()` that fits ends the mark. A delete's path that a
move would push past `TNL_PATH_MAX` is removed.

The checks of an open's path or of a path set take the whole path, and
not its stored part. They are the `TNL_MOVED` check below and a Windows
open's wait for a hold (S3.9). They count the path's names in 32 bits,
so a path of 4 GiB or more, given to any call, gives `TNL_INVALID`.

#### Lookups that race a rename

A rename can come between a server's lookup of a path and its
`tnl_open()`, which would then store the path that the rename took away.
A later rename of a directory above the new path would miss the open. It
would break no handle caching of the open's lease (MS-SMB2 3.3.1.4), and
a hold would not count the open (S3.9; MS-FSA 2.1.5.15.12).

So `tnl_moves(ctx)` gives the region's count of moves, which is never 0.
A server reads it before the lookup that gives an open's path, and it
passes the count in `moves`. Each `tnl_path_moved()` raises the count,
and the region remembers the old paths of the last 32 moves. An open
whose `moves` is not 0 gets `TNL_MOVED`, and records nothing, when a
move made since the count was read may have taken its path. That is when
its path is that move's `old` or below it, or when the region no longer
remembers every such move. The server then reads the count again and
looks the path up again. This holds for opens of every kind. A `moves`
of 0 checks nothing.

`tnl_open_set_path()` takes `moves` and checks its path in the same way,
and it waits for a hold as S3.9 says. An open that passes `moves` costs
one load and one compare more while no move is newer than its count.

### S11.2 Listings

`tnl_forall(ctx, flags, cursor, callback, arg)` calls `callback` once
for each file with state (S2.2). The callback gets the file's counts as
`tnl_file_info_get()` gives them, and its delete cookie. As `flags`
asks, it also gets the file's opens, live and orphan (`TNL_LIST_OPENS`),
its grants (`TNL_LIST_GRANTS`) and its locks (`TNL_LIST_LOCKS`). Other
bits give `TNL_INVALID`.

An open shows its path and tag, its owner data (S6.5), its owner's tag
and pid, its kind (S3.0), its access, share and flags, and its key and
cookie. It shows its key's grant state, epoch and break target, whether
it is an orphan, and when an orphan expires. It shows its open time in
seconds since the Unix epoch, from a clock that a variant may refresh
only as often as the checks of S1.6 run.

A lock shows its range, kind, flags, owner value and process, and the id
of the open that it was taken through.

A grant shows whether it is a lease, an oplock or a recall grant, and
whether it is an orphan grant (`TNL_GI_*`). An orphan grant shows when
it expires (S6.8).

Each file is read at one instant, under its lock, into a buffer of the
call. The callback runs with no lock held. It may call tnlock, with this
context too, but it must not detach the context. A callback returns 0 to
go on. Any other value stops the walk, and the call returns that value.
A walk that ends returns `TNL_OK`.

A walk sees once each file that has state from the walk's start to its
end. A file that gains or loses state meanwhile may be missed. A walk
that its callback stopped resumes after the last file that the callback
got, when the call is made again with the same `cursor`. A zeroed
`cursor` starts a walk.

`tnl_file_opens()` and `tnl_file_locks()` call back once per open or
lock of one file, read at one instant. A file without state gives
`TNL_NOT_FOUND`. `tnl_proc_forall()` calls back once per attached owner,
with its pid, tag, contexts and attach time.

Listings first look for dead owners as S1.6 does. So the opens, locks
and owned records of an owner that died leave the listings, or show as
orphans, at most 1 second after its death.

### S11.3 Record listings

`tnl_rec_forall(ctx, ns, cursor, callback, arg)` calls back once per
record of namespace `ns`, each read whole under its lock. A record comes
with its exact key. A record keyed by a `tnl_key` has the key in `key`.
A record keyed by a file has `TNL_REC_FILE`, the file in `file`, and
`key` zero. A `TNL_REC_OWNED` record also comes with the owner's pid and
tag. Walks and cursors work as in S11.2.

By convention, `TNL_NS_SESSION` holds one record per client session, and
`TNL_NS_SHARE` holds one per share connection. They are keyed by the
server's ids, with UTF-8 JSON objects as values. tnlock does not look at
them. Namespaces from `TNL_NS_RESERVED` up are kept for such
conventions.

### S11.4 Stats

`tnl_stats_get(ctx, &st)`, with `st.size` set to the size of `st`, fills
three groups.

- Per table, the capacity, the slots in use, the high-water mark and the
  slot size.
- The counts now, read without locks, of files, live opens, orphans,
  grants by state, grants in a break, waiters, locks, records, attached
  owners and contexts.
- Counters since the region was made, of opens recorded, opens closed by
  `tnl_close()` or an owner's end, breaks started, acked and timed out,
  orphans made, reconnected and purged (expiry included), dead owners
  ended by others, doorbell rings that failed, and refusals
  (`n_refused`).

The counters are kept per context slot and summed when they are read, so
they add no contention. A slot keeps its counts from one context to the
next, and the region's totals keep the counts made with no context. So
no counter goes down between two reads, and a crash loses no count.

A refusal is a value of the region that a call found damaged and stepped
over, such as a link past its table, a chain that loops, or a file
missing from its bucket's chain. The call goes on as if the value named
nothing, and it counts the refusal. A value from the caller, such as a
handle that names no open, is no refusal.

Each context also keeps its latest 16 refusals in its slot, each as the
check that refused, the table and the slot. Another process, such as
tnlockd, can read them. The refusals of a transaction count when it
ends, whether it commits or rolls back, and the ring gets the first four
of them. A region without damage counts none.

### S11.5 Housekeeping

`tnl_maintain(ctx)` looks for dead owners now (S1.6). It applies the
break timeouts (S4.6) and orphan expiries (S6.3) that are due, on every
file. It returns the time in ms until the next timeout or expiry that it
knows of, at most 1000, or `-errno`. A daemon that calls it at least
every 250 ms keeps S1.6 and S6.3 when no other process makes calls.

`tnl_purge_orphan(ctx, kind, client, cookie)` purges the orphan that
`tnl_reconnect()` would find, which closes it as with `tnl_close()`
(S6.3). MS-SMB2 3.3.5.9.13 closes the old open of an application
instance as 3.3.4.17 does. The call purges a persistent orphan too. The
waiters on the file get `TNL_EV_RETRY`. With no such orphan, the call
returns `TNL_NOT_FOUND`. A live open with that cookie gives
`TNL_EXISTS`.

### S11.6 Revoke

`tnl_fsid_revoke(ctx, fsid, flags, &res)` acts on every file and stream
whose id has that `fsid` (S2.1). It is for when a filesystem's contents
change under ids that stay. No server calls it. The service that runs a
rollback or a receive calls it through `tnlockctl revoke` once that
completes. tnlockd calls it when the fsid's last mount goes, by an
unmount, a destroy or an export.

With `TNL_REVOKE_ORPHANS`, every orphan, persistent ones too, is purged
as `tnl_purge_orphan()` purges one (S11.5). Every orphan grant goes too
(S6.8). This purge drops the orphans' deletes, with no delete on close
and no hand-over (S3.5), since the ids may now name restored or received
data.

With `TNL_REVOKE_GRANTS`, every grant is broken to none as a conflicting
open breaks it (S4.3). Its home gets an event with the exact file id,
and the event needs an ack where S4.3 says so. A break already under way
has its target lowered to none (S4.3, S4.5). The call does not wait for
acks, and the rules of acks and timeouts then apply (S4.5, S4.6). So an
open that conflicts still waits for the ack. No one acks the grant of an
orphan, so that grant ends at its timeout (S6.3). An orphan grant goes
at once, since its break would wait (S6.8).

Orphans go first when both flags are given. Other bits, or none, give
`TNL_INVALID`.

`res`, which may be NULL, gets two counts. The first is the number of
grants whose break the call started, whose target it lowered, or that it
dropped. The second is the number of orphans and orphan grants that it
purged.

A part of the walk that fails with a full table (`-ENOSPC`) stops no
other part. The call goes on and returns the first error, and `res`
counts what it did. What it did stays, and calling again does the rest.
A revoke may be repeated, and a second one over done work finds nothing
to count.

Live opens, their share modes, delete pending and byte-range locks stay,
so handles stay valid. Records stay too. They are the server's, to keep
or delete by its own rules (S8).

Like a listing (S11.2), the call first ends dead owners (S1.6), so their
durable opens are orphans by then. It walks the file table a bucket at a
time, under each bucket's stripe lock. There is no index by fsid, and
nothing is added to the paths of other calls. A break finds its grant's
unread event (S9.4) in constant time. A grant made after the walk passed
its file is a grant on the new contents.

### S11.7 Scrub

tnlockd checks its region in the background for the damage that calls
step over (S11.4). It looks for chains that loop or leave their table,
for slots in the wrong state or bucket, and for back-links and counts
that do not match. It also looks for a stripe's deadline later than its
files' deadlines, for a lock that one live holder keeps, and for a copy
of the fixed block that differs from the block that tnlockd verified
when it attached (S10.9).

The scrub reports what it finds in tnlockd's log, within limits, and in
`tnlockctl scrub`. It changes no state, except that it writes back a
copy of the fixed block that differs, from tnlockd's own copy.

It reads under the lock that covers what it reads, or it reads atomics
with no lock. A step holds a lock no longer than a listing (S11.2) or
the expiry of timeouts (S11.5) holds it. A finding that crosses locks,
or that depends on whether a process lives, counts only when two passes
find it with the same generations.

It runs only when tnlockd has nothing else to do. Its first pass starts
a minute after tnlockd starts, and a pass starts at most every 15
minutes. A tnlockd that restarts goes on with the pass that was under
way.

`scrub = no` in section `[tnlock]` of the config file (S10.8) turns it
off. `tnlockctl scrub pause`, `resume` and `restart` pause it, resume it
and start a new pass. A pause outlives a restart of tnlockd.

## Benchmarks

The benchmark loads one library and runs a number of client processes or
threads, each with its own context. These are its workloads.

| Name | Each client does, in a loop |
|---|---|
| `pair` | `tnl_open` of an SMB2 CREATE (own file, read and write access, sharing read, write and delete, a lease asking for read, write and handle caching with its own key, durable, 300-byte blob) then `tnl_close`. This is one SMB open and close with a lease and a durable handle. |
| `hot` | `tnl_open` + `tnl_close` of one file that all clients share (an SMB2 CREATE, read access, sharing read, write and delete, no lease). |
| `hotlease` | as `hot`, each client with its own lease key, asking for read caching. |
| `lock` | `tnl_lock` + `tnl_unlock` (exclusive, Windows, own 4 KiB range) on one file that all clients share. |
| `io` | `tnl_io_check` (read, 64 KiB) on an open file without locks. |
| `rec` | `tnl_rec_put` + `tnl_rec_get` + `tnl_rec_del` (300 bytes, own keys). |
| `named` | `tnl_moves`, then `tnl_name_key` of the file's 26-byte name in the client's own directory, then the open and close of `pair` with that key, the moves and a 64-byte path. This is what a server does for an SMB2 CREATE of an existing file by name (S3.8, S11.1). |

The client counts are 1, 4, 14, 28, 56 and 112. The harness reports
operations per second and latency percentiles. Per operation, it also
reports the CPU time, instructions and cycles of all processes, the
daemon's included.

The speed baseline is a library that makes the same calls on libtdb,
opened with robust mutexes on a mapped file. Each of its operations is
one chain-locked read-modify-write, which is TDB at its best. The
baseline libraries link libtdb and are built outside this repository.
