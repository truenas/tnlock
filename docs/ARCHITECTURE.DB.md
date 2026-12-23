# Architecture: the database

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

This document covers what tnlock stores, and how it is keyed, indexed
and sized. The tables as built are in `crates/core/src/layout.rs`. The
proposal for SMB and NFS servers (ARCHITECTURE.API.md) adds to them,
marked "new".

## 1. Principles

- One region per node, in shared memory, mapped by every process that
  uses tnlock. No daemon sits on the call path.
- Slot tables, not records. A file is a FILE slot with lists of OPEN,
  GRANT, LOCK and waiter slots (new: NAME slots). It has counters that
  answer the common questions without walking the lists. An open or a
  close changes a few cache lines, not a whole record.
- Links are 32-bit slot indexes, so each process can map the region at
  any address. Every slot has a generation. A handle carries the low 21
  bits of its open slot's generation. So a stale handle names a reused
  slot only once those bits wrap (docs/README.md, Limits).
- tnlock stores what decides conflicts. Protocol state (sessions,
  stateids, seqids) stays in the servers, or is stored as opaque bytes
  (tags, blobs, records).
- Only the durable subset outlives the node (ARCHITECTURE.DURABLE.md).

## 2. Keys

| Key | Fields | Bytes | Used by |
|---|---|---|---|
| FileKey | `f_fsid`, inode, generation (32 bits), pad (32 bits, 0), stream id (64 bits, XXH3-64 of the name, or 0 for the file) | 32 | FILE, GRANT, file-keyed records, the durable copy |
| Object | `f_fsid`, inode, generation: the FileKey without its pad and stream | 20 | group of hash buckets, stripe lock |
| Name | 64-bit hash of the directory's id and the name (`tnl_name_key`, S3.8), or of a directory's path for a rename hold (S3.9), never 0 | 8 | a reservation, which is a FILE slot with the key in `ino` and `pad` 1 (new: NAME) |
| Grant key | (client, lease), 16 bytes each | 32 | GRANT |
| Cookie | (client, cookie) | 24 | COOKIE |

- A file is keyed by (fsid, ino, gen, pad, stream), 32 bytes, with every
  field compared (SPEC S2.1; docs/README.md, File identity). A key of
  (dev, ino), with the rest folded in by the caller, would not do.
  `st_dev` changes at a remount and differs between nodes, and a fold
  can make two files one. `f_fsid` is the dataset's fsid guid on ZFS.
- The generation tells a reused inode number from the file that had it.
  On TrueNAS, statx returns 32 bits of it (`STATX_GEN`). An NFS server
  has it in its file handle. Snapshots have their own fsid.
- Placement hashes the FileKey without its pad and stream (`hash_file`)
  to a bucket. A file sits in that bucket, and its streams in the 16
  buckets of its group, picked by a hash of the stream id keyed with the
  region's secret (`file_place`). So a client cannot stack a file's
  streams in one chain, and a file and its streams share a stripe lock.
  A check that covers a file and its streams then walks the group under
  one lock: the count of its streams' opens (`stream_opens`, SPEC S2.2),
  the stream cap (S10.7), and the DELETE check across streams (S3.4 step
  2). Deleting a file deletes its streams, so MS-FSA 2.1.5.1.2.1 checks
  a DELETE open of the file against the share modes of the opens of
  every stream. A new open of a stream looks up its file in the file's
  own bucket while the file is delete pending (`base_pending`, SPEC
  S5.3). Ids are still compared whole.
- On a dataset where any lookup ignores case, every server passes
  `TNL_NAME_CASELESS`, and tnlock puts each character in upper case
  before it hashes a name (S3.8). So SMB and NFS servers get one key
  for one name. The path stored with an open (S11.1) is absolute and
  `/`-separated. Both servers give the same bytes for one name, apart
  from case (ARCHITECTURE.DIRS.md section 5).
- One region holds all datasets. The dataset is the first part of the
  key, not a database of its own (section 10).

## 3. Region layout (as built)

| Part | Count (defaults: `max_files` 1M, `max_procs` 4096) | Slot size |
|---|---|---|
| Header | 1: magic `TNLOCK01`, format, region id, the layout, the secret that keys where streams and grants are placed, retry token counter, last sweep time, creation time, the wall clock as sweeps and attaches last read it, the count of attaches (S6.7), the counts made with no context (S11.4), each table's free lists and high-water mark, the context that takes the deletes of closers that ended (S3.5), 64 rename holds (S3.9), the count of moves and the last 32 moves' old paths (S11.1), 64 announced moves (S3.9), the checksum of the fixed block (S10.9), and last tnlockd's scrub block (S11.7) | |
| PROC | `max_procs` + 2 (slot 0 unused, and the last for the cleanup identity, `crates/core/src/procs.rs`) | 128 B, with the attach time and number (S6.7) and the owner's tag (S11.1) under a sequence lock |
| Stripes | file stripes: the file buckets / 64, within 64 to 4096 (4096 at the default). Cookie stripes: the cookie buckets / 256, within 16 to 1024. Record stripes: the same for the record buckets | 576 B: lock word, holder's log, 64 combining slots and their bitmap, the counts of the rename holds that mark it (S3.9), its reserved names (S3.8), its files' directory leases and delegations (S4.12) and the directory changes that run in it (S4.13), and then the number of the last move that visited it (S11.1). That number comes last, so that the combining slots keep their place on the lock's cache line |
| Buckets | files: power of two >= `max_files`. Grants: 64 per file stripe. Cookies: power of two >= 2 x `max_files`. Records: power of two >= `max_files` | 4 B heads |
| Deadlines | one per file stripe | 8 B: the earliest break timeout, orphan or orphan grant expiry, or end of a hold (S4.11) of its files |
| FILE | `max_files`, at most 2^21 - 1 (docs/README.md, "Limits") | 192 B |
| OPEN | 2 x `max_files` | 256 B: the fields, then a path and tag up to 112 B (S11.1), then the bytes of an I/O open (S3.7) |
| GRANT, LOCK | `max_files` each | 128 B |
| WAITER/EVENT | 2 x `max_files` + 4096 | 192 B |
| BLOB | `max_files` | 1088 B (1 KiB data) |
| COOKIE | 2 x `max_files` | 64 B |
| RECORD | small (value <= 440 B): `max_files`. Large (<= 4 KiB): `max_files` / 16 + 256 | 72 B header + value: 512 B small, 4224 B large |
| LOG BLOCK | `max_files` / 32 + 64 | 64 KiB: the continuation of an undo log that filled |
| NAME | `max_files` | 256 B: a path and tag too long for the open slot (S11.1), or the path of a delete pending (S3.5), 232 B of them per slot, in a chain. A path of 8 KiB and a tag take 36 slots |
| CTX | 2 x `max_procs` + 1 (the last for the cleanup identity) | 140 KiB: life word, event queue, bell, two 64 KiB undo logs, a slot cache, the context's counters and its ring of refusals (one page, S11.4), a combining mailbox, an index of unread breaks, the count of the names it reserves (S3.8), and the stripes of the two directory changes it may run, each marked while its change waits for a recall (S4.12) |
| End copy | 1, after the last table | 4 KiB: the second copy of the fixed block, and its checksum (S10.9) |

The fixed block is the part of the header that the creator writes once
and each attach reads: the format, the daemon flag, the region's id,
the layout, the secret and the creation time. Its checksum comes after
the header's live fields, so that none of them moves to another cache
line. tnlockd's scrub block follows the checksum on a cache line of its
own. The header fits in 14 sections of 4 KiB, and the block's second
copy takes the region's last section, so that no table moves. An
attach finds the copy from the region's size, without the header's
layout. Each process keeps the block it adopted, and calls read only
the header's live fields.

A context's ring of refusals holds its latest 16 refusals (S11.4), one
8-byte word each: the check's site, the table, the low byte of the
entry's lap around the ring, and the slot. Its count of entries
written is a word of its own. The context's thread fills an entry and
then publishes the count with a Release store. A reader in another
process loads the count with Acquire, reads the entries, and loads the
count again after an Acquire fence. Entries that the writer replaced
meanwhile are those below the second count less 16, and the one it may
be writing shows the next lap, so the reader drops them and returns
whole entries only (`crates/core/src/refusals.rs`).

Each table also has a slot 0, which is never used. The file is sparse.
Only slots ever touched take memory, because tmpfs keeps a page once it
is touched. So free slots are reused before new ones
(ARCHITECTURE.CONCURRENCY.md section 4). Every slot table has a
high-water mark, and each but CTX has 64 free lists. There is one list
per shard of contexts, each with its lock and the journal of its step in
progress. Each context caches up to 16 free slots of each table but CTX
(ARCHITECTURE.CONCURRENCY.md section 4). A context is claimed by a CAS
on its life word instead (ARCHITECTURE.RECOVERY.md section 3).

Where a context's undo logs and slot cache fall within their pages
affects the speed of the lock path. A load whose address matches an
earlier store's in the low 12 bits can stall behind it (4K aliasing).
So the CTX slot's chains of unread breaks take a whole page (4 KiB),
and they and their count come after the logs and the cache. Measure a
change that moves the logs or the cache within their pages.

## 4. Tables

### FILE: one per FileKey with state (192 B)

| Field | Purpose |
|---|---|
| key, chain link, bucket, flags | the hash chain of its bucket. The flags mark delete pending, a stream's slot, deleting (S3.5) and a reservation (S3.8). The file keeps no directory flag, since S4.4 reads `TNL_OPEN_DIR` from each request (S3.1) |
| list heads: opens, grants, locks, waiters, holds; new: names | |
| open_count, orphan_count | its opens, orphans included, and its orphans |
| orphan_grant_count | its orphan grants (S6.8) |
| acc | opens with each data-access bit (read, write, delete) |
| not_sharing | data-access opens that lack each share bit (read, write, delete) |
| grant_count, write_grant_count, recall_count, breaking_count | "does this open break anything" in O(1) |
| lock_count | its locks, as its transactions see them |
| header.aux (atomic) | the locks the I/O check sees, read without the lock by `tnl_io_check`. A new lock raises it at once. A lock that goes lowers it at its commit |
| quiet (atomic) | 1 while no grant has caching and the file has no wait holds, read without the lock by `tnl_break` with `TNL_BREAK_NO_HOLD`. A grant that gets caching and a wait's hold set it to 0 at once. Only a locked break without a hold sets it to 1 |
| deadline | the earliest break timeout, orphan or orphan grant expiry, or end of a hold |
| new: seq | seqlock for reads without the lock (ARCHITECTURE.CONCURRENCY.md) |
| lock_count (also) | while it is not 0, only a state with write caching is granted. With `TNL_OPEN_ALLOC`, only locks below the allocation size count (SPEC S4.4) |
| io_open_count | its I/O opens (S3.7), whose bytes new Windows locks wait for |
| hold_count | its holds (S4.11), which are the opens that hold and the holds of waits on the `holds` list |
| new: windows_lock_count | Windows locks, for the NFS (advisory) I/O check. Today the slow path walks the lock list |
| delete_cookie, delete_path | who set delete pending, and the setter's path in a chain of the NAME table of section 3 (S3.5). New: they move to NAME |
| holder, holder_gen | the process that finishes a delete while the file is deleting (S3.5), or the context that holds a reservation (S3.8) |
| spares | a directory's list of nodes kept for the breaks that the ends of its changes send to leases granted while they ran (S4.12), one for each lease marked so. It is outside undo images, so a change logs it |

A change in a directory reads its file stripe's count of directory
leases and delegations, and takes no lock while that is 0 (S4.12). So a
FILE keeps no count of the grants that the change breaks.

A FILE lives while it has an open (live or orphan), a waiter, a hold or
a recall grant, while it is delete pending and its streams have opens,
and while it is deleting (SPEC S2.2), or (new) while it has a NAME. A
name's reservation is a FILE slot too, whose id has the key in `ino`
and a `pad` of 1, which no file has. It lives until the reservation
ends (S3.8).

Attribute opens are opens, and they count in `open_count`. One with
READ_CONTROL keeps other keys from getting write caching. One with no
right but READ_ATTRIBUTES, WRITE_ATTRIBUTES and SYNCHRONIZE does not.
The exception is a recall grant. Every open keeps it from getting write
caching (SPEC S3.3, S4.4; MS-FSA 2.1.5.18.1 as Windows applies it; RFC
8881 18.16.4).

### OPEN: one per open (256 B)

| Field | Purpose |
|---|---|
| handle (not stored) | the file slot, the low 21 bits of the open slot's generation, and the open slot |
| owner, owner_gen, ctx, ctx_gen, list_pos | the owning process and context, and the process's own index of its opens |
| file, prev, next | the file's open list |
| access | read, write and delete bits, and the NT access mask in the slot header's spare word, for S4.4's check of other opens' rights, for holds and for listings |
| share | read, write and delete bits |
| flags | delete on close, durable, break read (a truncation), break handle, recall, directory, persist, oplock |
| open_state | live or orphan, courtesy orphan (S6.6), the kind (NFS4 or LOCAL, neither bit for SMB2), POSIX (S3.0), I/O open (S3.7), holds grants (S4.11), and `TNL_OPEN_ALLOC`, which the flags byte cannot hold |
| client, lease, grant | the caching key and its GRANT |
| cookie, durable_ms, orphan_since | durable identity and orphan clock |
| blob | the blob and the owner data (S6.5), in a BLOB slot that keeps both lengths |
| attaches_before | the count of attaches when it was made or last taken back, which the end of grace compares with the caller's attach number (S6.7) |
| lock_count | locks taken through it |
| name_lens, names | its path and tag (S11.1), in the slot's second half or in a chain of NAME slots named there. A bit of `name_lens` marks a cut path |
| opened | the open time in seconds (for listings) |
| io_offset, io_len | the bytes of an I/O open (S3.7). Another open keeps the break kinds of its hold in `io_offset` (S4.11), and a courtesy orphan its life in `io_len` (S6.6) |

A close that hands over a delete removes the open. The file, not the
open, stays deleting until `tnl_close_finish()` (S3.5).

### GRANT: one per (file, client, lease) in use (128 B)

A grant lives while its key has opens on the file. A recall grant also
lives without them, until it is returned or recalled (SPEC S4.8). One
that a persistent open had stays as an orphan grant when its home's
owner ends (S6.8). Its fields are the file, list links, a chain link
(hashed inside the file's stripe), client, lease, state (read, handle
and write caching) and epoch (S4.4). Next come the break target
(lowered by later breaks), and the target that the last break event
carried (acks are checked against it). Its flags say recall, breaking,
oplock, persistent, orphan and directory. Two more mark a spare node
kept for its break (S4.12), and a home that holds no live open of the
grant (S4.4). Then come the break deadline, its own break timeout (from
the open request), the home context, the count of its opens and the
count of attaches when it was made or last taken back (S6.7). An orphan
grant keeps when it became one and its life (S6.8). Last comes its
unread break event (`unread`, ARCHITECTURE.EVENTS.md section 4). The
holds of waits keep a grant at its target after an ack (S4.5, S4.11).
So the grant keeps no hold of its own. A grant's protocol is its recall
flag, since a recall grant is NFS4's (S4.1). A grant holds an SMB
lease, an oplock (a lease key per open) or a directory lease, or an NFS
delegation of a file or a directory (a recall grant, S4.13). A change in a
directory spares the grant whose key is the `except` key that the
server passes, such as the ParentLeaseKey of the open that makes the
change (S4.12). So a grant keeps no parent lease key.

### NAME (new): one per (file, name) in use (128 B)

This is not the NAME table of section 3, which holds an open's path and
tag. A NAME would keep delete pending per name, for a file with hard
links, which docs/GAPS.md lists. Today the FILE keeps
delete pending, its cookie and path, and the deleting state (S3.5).
Listings and directory renames use the paths stored with opens (S11.1,
S3.9).

| Field | Purpose |
|---|---|
| file, next | the file's name list |
| name | the name's key (`tnl_name_key`, S3.8) |
| parent | FileKey of the directory that holds the name |
| path, path_len | the path bytes (DATA chunk), which a delete hands over (S3.5) |
| live, posix | live opens through this name, and POSIX opens counted apart |
| dstate | none, delete pending, deleting |
| delete cookie | who set delete pending (S3.5) |

The directory lease break at the delete spares the parent lease key of
the closing open, which that open holds. So a NAME keeps no parent lease
key (ARCHITECTURE.DIRS.md section 2; MS-FSA 2.1.5.5 phase 8). A NAME
lives while it has live opens or delete pending. Only names whose key a
server passes (`name_key`, S3.8) exist. An SMB server passes one for
every open, and an NFS server one for each open by name.

### LOCK: one per byte-range lock (128 B)

A LOCK holds the file, list links, the open, the owning process and
generation, and flags (exclusive, POSIX). It also holds the owner id
(for SMB the open's persistent id, for NFS the lock-owner id), the
handle, offset, length, and the last byte held. The last byte is
`off + len - 1`, or 2^64 - 1 for a POSIX lock to the end (SPEC S7.2). It
is kept so that the conflict scan compares two numbers per lock. New:
each file's list is in offset order, so POSIX split and merge, and the
conflict scan, stop early.

### WAITER/EVENT (192 B)

Waiters and events are one node type. As a waiter, a node hangs on a
file's list. It stands for the retry of a call that got
`TNL_BREAK_PENDING`, such as an open or a lock, or (new) a watch. When
it is woken, it becomes a `TNL_EV_RETRY` event on its context's queue,
without allocating. Breaks, passed deletes (`TNL_EV_DELETE`, S3.5) and
the ends of courtesy orphans (`TNL_EV_PURGED`, S9.3) are event nodes
too. A wait's hold (S4.11) is a node on the file's list
of holds. A spare is a node on a directory's list, kept for the break
of a lease granted while a change ran (S4.12). A node's states are
waiter, pending (it waits for its transaction to commit), queued, hold
and spare.

### Side tables

| Table | Key | Content |
|---|---|---|
| COOKIE (64 B) | (client, cookie) | the durable open or orphan (a hint, checked against the slot), for `tnl_reconnect` |
| PROC (128 B) | slot | state, generation, pid, cleaner, liveness cache, end time, attach time and number, owner tag (32 B, under a sequence lock), the count of the deletes it has yet to finish (S3.5). New: event context |
| CTX (140 KiB) | slot | life word, event queue, bell, homed-grant count, undo logs, slot cache, counters and the ring of refusals (S11.4), combining mailbox, index of unread breaks (S9.4), reserved names (S3.8), directory changes (S4.12) |
| RECORD | (namespace, a 16 B key or a file id) | values up to 4 KiB, owned or durable (SPEC S8) |
| BLOB; new: DATA | slot | a length and bytes in 1 KiB chunks (new: 256 B, 1 KiB and 4 KiB) |

## 5. Indexes and lock order

- FILE: bucket = hash(Object), and a stream's bucket in the group of
  16 around it (above). A stripe lock covers 64 neighbouring buckets for
  a `max_files` from 2,049 to 262,144, and 256 at the default
  `max_files` (ARCHITECTURE.CONCURRENCY.md section 1). Each file stripe
  keeps the earliest deadline of its files (break timeouts, orphan and
  orphan grant expiries, ends of holds). So the sweep finds the stripes
  due without a scan of the files (S6.3).
- GRANT: hash(file, client, lease), keyed with the region's secret,
  inside the file's stripe.
- COOKIE: hash(client, cookie), with its own stripes.
- RECORD: hash(namespace, key), with its own stripes.
- Lock order: file stripe, then cookie stripe. Inbox locks come after
  either. Record stripes stand alone. No operation holds two file
  stripes. The free lists' locks are leaves.
- No index by client, owner or dataset. An SMB server's opens end with
  its process. An NFS server holds the handles of each client, and ends
  them itself. A dead process's opens are found by a scan of the open
  table, as today.

## 6. Life cycles

- Open: live until its owner closes it, until `tnl_orphan_expired()`
  makes it a courtesy orphan (S6.6), or until its owner ends. At that
  end, a persistent open becomes an orphan. So does a durable one whose
  grant holds handle caching and is not in a break. Any other open
  closes (SPEC S6.2).
- Orphan: purged by a conflicting open (SPEC S6.3), expired after
  `durable_ms` or a courtesy orphan's own life (S6.6), or reconnected
  (`tnl_reconnect`). `tnl_purge_orphan()`,
  `tnl_fsid_revoke()` and `tnl_grace_end()` purge one too (S11.5, S11.6,
  S6.7). A conflict purges no persistent orphan unless its grant is an
  oplock, or it is a courtesy orphan (S6.6). Instead, if the orphan's
  grant is another key's lease with read, write and handle caching, the
  conflicting open or lock waits for it to break. Otherwise the open or
  lock gets `TNL_UNAVAILABLE`. An SMB2 open of a file with the
  persistent orphan of an SMB2 open gets it even without a conflict,
  unless that orphan holds such a lease (S3.4 step 3).
- Close that deletes: the close removes the open, and the file stays
  deleting and delete pending until the closer's `tnl_close_finish()`.
  So no open reaches the file before the unlink. If the closer's owner
  ends first, the delete passes to the context that `tnl_delete_ctx()`
  registered (S3.5).
- Grant: lives while its key has an open of the file. A recall grant
  also lives without opens, until its state is 0 or its owner ends (SPEC
  S4.8). One that a persistent open had then stays as an orphan grant,
  until an open of its key takes it back, its life ends, or
  `tnl_grace_end()` or `tnl_fsid_revoke()` drops it (S6.8).
- NAME (new): lives while it has live opens or delete pending.
- FILE: lives while it has opens, waiters, holds or recall grants, while
  it is delete pending and its streams have opens, and while it is
  deleting (S2.2), or (new) while it has names. A reservation lives
  until it ends (S3.8).

## 7. Size

| Opens, each on its own file with a grant | with three 128 B slots (384 B each) | today and proposed (576 B each) | proposed, with a NAME and a 256 B path |
|---|---|---|---|
| 100,000 | 37 MiB | 55 MiB | 92 MiB |
| 1,000,000 | 366 MiB | 549 MiB | 916 MiB |

The first column of sizes has each of the three slots at 128 B. Today an
open on its own file with a grant takes a FILE (192 B), an OPEN (256 B)
and a GRANT (128 B), which is 576 B. Add 12 MiB per 100,000 locks, and
1152 B per open with a blob or owner data.

## 8. What each protocol stores

| | SMB server | NFS server |
|---|---|---|
| FileKey | (dataset, inode, generation, stream hash) | from the file handle, stream 0 |
| OPEN | one per CREATE | one per open stateid (open-owner, file) |
| access, share | NT mask, and FILE_SHARE_* | READ_DATA, and WRITE_DATA with APPEND_DATA. Share is read, write and delete minus the deny. A deny of WRITE removes delete too (`req.rs`) |
| name key (S3.8) | every open | opens by name (CLAIM_NULL, CLAIM_DELEGATE_CUR; RFC 8881 18.16.3) and the LOCAL opens of a REMOVE or a RENAME, and none for the claims by file handle (CLAIM_FH, CLAIM_DELEG_CUR_FH). CLAIM_DELEGATE_PREV and CLAIM_DELEG_PREV_FH are not supported (`include/tnlock.h`) |
| client, lease | ClientGuid, and the lease key, or a key per open for oplocks | a key of the client_owner4, and the same key again (one delegation per client and file) |
| cookie | persistent file id | its id for the open-owner and file, kept in its stable record, since a reclaim carries no stateid |
| GRANT | leases (read, write and handle caching), oplocks, directory leases (read and handle caching) | read and write delegations, and read delegations of directories (S4.13), as recall grants |
| LOCK | Windows (stacking), owner = persistent id | POSIX, owner = lock-owner id |
| tag, blob | its own record of the open, and the durable record | none |
| PROC tag | an id of its process | none |
| end of a client | its process ends | lease expiry, when the server closes (revoke) or orphans (courtesy) its opens |

One file can carry an SMB open whose lease has read and handle caching,
an NFS open with a read delegation and an NFS lock, all at once. The
share-mode rule, the break rules and the I/O check apply across them.

## 9. Other stores

tnlock is a key-value store whose values are locks: opens, share modes,
grants and byte-range locks. It lives in shared memory and runs in each
caller's process. The table compares it with stores that solve nearby
problems. The notes after it say what tnlock shares with each, and
where it differs.

| Store | Runs in | Data | Index | Concurrency | A writer that dies | Durable |
|---|---|---|---|---|---|---|
| tnlock | each caller, on shared memory | typed slots, linked by index | hash buckets with chains | a lock per stripe, combining when busy, I/O checks without locks | the next locker rolls back its undo log | no, hooks only |
| TDB | each caller, on a mapped file | key and value blobs | hash chains | a lock per chain | its lock is freed, and a store outside a transaction is not undone | optional |
| LMDB | each caller, on a mapped file | key and value blobs | B+tree | one writer, readers without locks (MVCC) | the old tree stays valid (copy-on-write) | yes |
| Berkeley DB | each caller, on shared regions | key and value blobs | B+tree, hash or queue | page locks from a lock manager | `failchk` frees its locks and aborts its transactions | yes, with a log |
| RocksDB, LevelDB | one process | key and value blobs | LSM tree | many writers through one log | the log is replayed at restart | yes |
| Redis, memcached | a server | values in memory | hash table | one thread (Redis), many (memcached) | the server holds all the state | Redis, as an option |
| FoundationDB | a cluster | key and value blobs | ordered, split by range | optimistic: a conflict aborts and the client retries | its transaction aborts | yes |

### TDB

TDB is the nearest relative. Both are a hash table in one shared
mapping, with a lock per chain or stripe, used from each caller's
process. They differ in three ways.

- A TDB value is one blob per key. A store that keeps all of a file's
  opens under the file's key reads, edits and writes back that blob on
  every open and close. A tnlock change touches only the slots it needs.
- TDB frees a dead writer's lock, but outside a transaction nothing
  undoes its half-made change. tnlock rolls the change back from the
  writer's undo log (ARCHITECTURE.RECOVERY.md).
- TDB stores whatever the caller gives it. tnlock applies the protocol
  rules itself (SPEC.md), so two servers cannot disagree about a
  conflict.

### Berkeley DB

Berkeley DB's environment is the closest in shape. Its regions live in
shared memory that every process maps. They hold a lock manager, a log
and a buffer pool, and `DB_ENV->failchk()` finds the processes that
died inside the library. tnlock has the same parts on a smaller scale:
shared slot tables, a liveness check through record locks, and an undo
log per context.

The difference is what is locked. Berkeley DB locks the pages and
records of a database for its transactions. In tnlock the locks are the
data, with the protocol rules that decide their conflicts. Its log is
undo only, since the live state is volatile and ends with the node.

### RocksDB and LevelDB

These are log-structured merge trees. A write goes to a log and to a
table in memory, and compaction merges sorted files on disk in the
background. They suit durable data larger than memory, written fast by
the threads of one process. tnlock's data is small, lives only in
memory, and is shared by many processes at once. It needs no compaction
and has no write amplification. A crash needs no replay, since the state
ends with the node.

### Redis and memcached

Both keep their data in memory, as tnlock does, but in a server that
clients reach over a socket. Each call then pays a round trip and two
context switches, and the server's threads set the limit on a hot key.
tnlock runs each call in the caller's process, and combines the calls
on a busy stripe instead (ARCHITECTURE.CONCURRENCY.md).

memcached's slab allocator is close to tnlock's slot tables. Every slot
of a kind has one size, so an allocation takes a slot off a list and
nothing fragments. Redis's keyspace notifications resemble tnlock's
events, but tnlock sends each break to the context that holds the grant.

### FoundationDB

FoundationDB is a distributed, ordered store with strictly serializable
transactions. A transaction reads at a version, and commits only if
nothing it read has changed. Otherwise the client retries. That fits
work where conflicts are rare. In tnlock a conflict is the answer the
caller asks for. A sharing violation, a break or a lock conflict is a
result, not a retry. So tnlock locks each stripe for the whole call.

### Distributed lock managers

A distributed lock manager, such as the VMS cluster's or Linux's DLM for
GFS2 and OCFS2, is the closest in function. Its locks have modes. A
holder gets a blocking callback when another node wants a mode that
conflicts, and a lock can carry a small value block. tnlock's grants and
breaks are the same idea in the protocols' terms. A lease, an oplock or
a delegation is a mode, and a break is the blocking callback. A DLM
spans a cluster and works by messages. tnlock is one node's shared
memory, where a grant or a break is a few stores under a stripe lock.

### LMDB

LMDB is a copy-on-write B+tree in one map. It has one writer at a time,
readers without locks (MVCC through a reader table), and commits that
switch between two meta pages. Its core fits read-mostly data. Every
tnlock call writes, from every core at once.

Take:

1. Readers never write shared memory. LMDB readers only write their own
   reader slot. tnlock's readers are loads only. They are the fast path
   of `tnl_io_check`, the new seqlock reads and the directory probes.
   Keep every new reader that way.
2. Page locality. A B+tree keeps a key's data in one page. tnlock
   spreads a file over its tables. An open of a cold file touches FILE,
   OPEN, GRANT and (new) NAME slots, in four tables and four TLB
   entries. Allocating a stripe's slots from pages that the stripe owns
   would keep a file's slots together. Measure first. It matters when
   the working set leaves the cache (many files, many clients).
3. Sorted duplicates (`MDB_DUPSORT`): a file's locks in offset order,
   and a tree past some count (question 3 below).
4. Two copies of the header with a version, so that a header update
   (sweep time, layout) is atomic without the undo log.
5. LMDB maps read-only by default, so a stray write in the application
   cannot corrupt the database. tnlock maps read-write into the SMB and
   NFS servers. Its form of this is built (SPEC S10.8). Where the CPU
   and the kernel have protection keys, a process tags the region with a
   key (`pkey_mprotect`), and its threads may write it only inside a
   tnlock call (docs/README.md, "The region's mapping"). Intel has the
   keys since Skylake-SP and AMD since Zen 3.

Do not take:

- One writer at a time, with copy-on-write paths. Every change copies
  the path from the root to a leaf, and all writers queue on one lock.
  tnlock's stripe locks let calls on different files run at once, on
  every core (ARCHITECTURE.CONCURRENCY.md section 1).
- Synchronous commits. The live state is volatile on purpose, and only
  the durable copy goes to storage. A journal that commits each durable
  open to storage costs many times what the open itself costs.
- MVCC snapshots. A seqlock gives a consistent read of a FILE at less
  cost. A listing reads one bucket at a time under its stripe lock. So
  it blocks only that stripe, and only briefly.

### References

- TDB: <https://tdb.samba.org/>.
- LMDB: Howard Chu, "MDB: A Memory-Mapped Database and Backend for
  OpenLDAP", LDAPCon 2011; <http://www.lmdb.tech/doc/>.
- Berkeley DB: Michael A. Olson, Keith Bostic and Margo Seltzer,
  "Berkeley DB", USENIX Annual Technical Conference, FREENIX track,
  1999.
- LSM trees: Patrick O'Neil, Edward Cheng, Dieter Gawlick and Elizabeth
  O'Neil, "The Log-Structured Merge-Tree (LSM-Tree)", Acta Informatica
  33(4), 1996. RocksDB: <https://github.com/facebook/rocksdb/wiki>.
- Redis: <https://redis.io/docs/>. memcached: <https://memcached.org/>.
  Slabs: Jeff Bonwick, "The Slab Allocator: An Object-Caching Kernel
  Memory Allocator", USENIX Summer 1994.
- FoundationDB: Jingyu Zhou and others, "FoundationDB: A Distributed
  Unbundled Transactional Key Value Store", SIGMOD 2021.
- Lock managers: Nancy P. Kronenberg, Henry M. Levy and William D.
  Strecker, "VAXclusters: A Closely-Coupled Distributed System", ACM
  Transactions on Computer Systems 4(2), 1986. Linux: `fs/dlm` in the
  kernel.
- Flat combining: Danny Hendler, Itai Incze, Nir Shavit and Moran
  Tzafrir, "Flat Combining and the Synchronization-Parallelism
  Tradeoff", SPAA 2010.

## 10. Open questions

Decided (docs/README.md, Decisions):

1. One region per node, with the dataset in the key. A region per
   dataset gives nothing the key prefix does not. It costs a context and
   an event fd per dataset in every process. A rollback or a receive is
   followed by a revoke of the dataset's fsid. tnlockd also revokes an
   fsid whose last mount goes (docs/README.md, File identity).
2. The OPEN tag in a side chunk (128 B opens plus 64 B), not inline.
   Built otherwise: the open slot is 256 B. The path and tag sit inline
   in its second half, or in NAME slots past 112 B (section 3).
3. Lock lists stay lists. An interval tree comes only if a workload
   needs it.
4. Per-owner open lists, instead of the scan of the open table. Built
   for the last detach only. The lists are in the
   process's memory, so a dead owner's end still scans
   (ARCHITECTURE.RECOVERY.md section 3).
5. No counts of the names below each directory. A directory's rename
   walks the stripes' files instead (SPEC S3.9). So an open costs one
   load more, and only when it is a Windows open with a path.
