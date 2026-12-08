# Architecture: diagrams

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: the diagrams show what is built. That includes the rules aligned
with MS-FSA, MS-SMB2 and RFC 8881, and the access checks of S10.5. The
text is in the other ARCHITECTURE documents, and the rules are in
SPEC.md.

## 1. Processes and the region

```
  SMB clients              NFS clients             other clients
      |                        |                         |
      v                        v                         v
 +---------+ +---------+  +--------------+        +--------------+
 |   SMB   | |   SMB   |  |  NFS server  |        | other server |
 | +tnlock | | +tnlock |  |   +tnlock    |        |   +tnlock    |
 +----+----+ +----+----+  +------+-------+        +------+-------+
      |  tnl_* calls run in the caller's process:        |
      |  no daemon and no IPC on the call path           |
      v           v              v                       v
 +---------------------------------------------------------------+
 | region: tnlockd's memfd, handed out on a socket such as       |
 | /run/tnlock/region, or a file in a private directory; mapped  |
 | by every server process; only root and its owner reach it     |
 | (ARCHITECTURE.SECURITY.md)                                    |
 |  opens and share modes, grants (leases, oplocks,              |
 |  delegations), byte-range locks, delete pending, orphans,     |
 |  records, stripe locks, combining slots, per-context undo     |
 |  logs, mailboxes and inboxes, per-process liveness bytes      |
 +---------------------------------------------------------------+

  Files and directories: each server -> kernel VFS -> ZFS.
  The region holds no file data and no directory tree.
```

- tnlockd creates the region at boot. By default it is a memfd, which
  tnlockd hands out on a socket (SPEC S10.6). With `--region` it is a
  file made with `tnl_serve`, for tests and development. Servers attach
  with `tnl_attach` on the socket's or the file's path
  (ARCHITECTURE.DAEMON.md).
- The region is in memory only. It survives a restart of any server,
  but not a reboot.

## 2. Inside the region

```
 +- header: format, config, sweep time ----------------------------+
 |                                                                 |
 | file stripes (each guards 256 hash buckets at the default size) |
 |   bucket -> FILE -+- OPEN -> OPEN -> ...   share modes, owner   |
 |                   +- GRANT                 client, lease key,   |
 |                   |                        caching state, home  |
 |                   +- LOCK -> LOCK -> ...   byte ranges          |
 |                   +- WAITER -> ...         opens, locks waiting |
 |                                                                 |
 | cookie stripes:  (client, cookie) -> durable open or orphan     |
 | record stripes:  (namespace, key) -> record                     |
 |                                                                 |
 | contexts (one or more per process)                              |
 |   two undo logs of 64 KiB, mailbox (combining), free-slot       |
 |   cache, event inbox with an index of unread breaks, bell (an   |
 |   eventfd of the owner's process, fetched by ringers)           |
 |                                                                 |
 | process slots                                                   |
 |   liveness: a POSIX write lock on byte 2^40 + slot              |
 +-----------------------------------------------------------------+
```

## 3. One call: tnl_open

```
 caller (any server process)
   | tnl_open(ctx, req, res): an SMB2, NFS4 or LOCAL request,
   | turned into the engine's open (crates/core/src/req.rs)
   v
 stripe lock free, nothing posted? --yes--> take the lock (plain path)
   | no                                          |
   v                                             |
 write the request into own mailbox,             |
 post it in a stripe slot; the lock holder       |
 runs it (in batches of up to 64) ---------------+
                                                 v
                 one transaction (crates/core/src/engine.rs)
                   - copy bytes to the undo log before each change
                   - rules: share modes, breaks (SPEC S3, S4)
                   - change hook: empty (Native)
                   - commit mark: events go to their inboxes,
                     bells ring
                                                 v
 result: TNL_OK and a handle, TNL_SHARING_VIOLATION,
         or TNL_BREAK_PENDING and a token (a waiter on the file)
```

## 4. A process dies

```
 process P holds file stripe S and dies during a transaction
   |
   +-- a caller waits on S: spin, yield, futex sleep (at most 50 ms)
   |     then F_GETLK on P's liveness byte, or after 5 ms of yielding:
   |     no lock, so P is dead
   |     the caller takes S over and repairs it:
   |       before P's commit mark: roll P's undo log back
   |       after it: finish P's frees and deliver its events
   |
   +-- the sweep (at most every 250 ms, run from normal calls, or by
         an attach that finds every process slot taken)
         finds P dead and ends owner P (crates/core/src/procs.rs):
           1. repair the locks that P held
           2. close P's opens that are not durable, as tnl_close()
              does, and pass their deletes on (SPEC S1.5)
           3. P's persistent opens, and its durable ones whose grant
              holds handle caching and is not in a break, become
              orphans with their grants and locks; the other durable
              opens close (SPEC S6.2)
           4. drop P's waiters, owned records, contexts and doorbells,
              and recall grants without opens, but for those that a
              persistent open had, which stay as orphan grants (SPEC S6.8)
```

## 5. Break: an NFS open against an SMB lease

```
 Windows client   SMB (lease holder)    tnlock region   NFS server   NFS client
                                                            |<- OPEN (write) -|
                                         |<- tnl_open(write)|
             lease with read, write and handle caching: write caching must go,
             target read and handle caching, needs an ack
                                         |- BREAK_PENDING ->|
                                                            |- NFS4ERR_DELAY ->|
       |<- LEASE_BREAK -|<- TNL_EV_BREAK (inbox, bell) -|
         (client flushes dirty data)
       |- BREAK_ACK --->|-- tnl_break_ack(read, handle)->|
                                         |- TNL_EV_RETRY -->|
                                                            |<- OPEN (retry) --|
                                         |<- tnl_open(write)|
                                         |- TNL_OK -------->|- OPEN OK ------->|
```

## 6. Break: an SMB open against an NFS delegation

```
 NFS client   NFS server (delegation holder)   tnlock region   SMB    Windows client
                                                          |<- CREATE (write) -|
                                     |<- tnl_open(write) -|
              recall grant, open with write access: target 0, needs an ack
                                     |- BREAK_PENDING --->|- interim reply -->|
   |<- CB_RECALL --|<- TNL_EV_BREAK -|
   |- DELEGRETURN ->|- tnl_grant_release(0) ->|
                                     |- TNL_EV_RETRY ---->|
                                     |<- tnl_open(write) -|
                                     |- TNL_OK ---------->|- CREATE OK ------>|
```

What breaks what, against every grant of another key (SPEC S4.3,
S4.7, S4.9, S7.6):

| Trigger | SMB lease | NFS delegation (recall grant) |
|---|---|---|
| Another open | write caching goes, with an ack, and the opener waits | a write delegation is recalled, and the opener waits |
| An open with write or delete access, or without read sharing | as above | a read delegation is recalled too |
| A share conflict | handle caching goes from every lease of another key, with an ack, and the opener waits | the delegations of the conflicting opens are recalled, and the opener waits |
| A write, size change or byte-range lock (`tnl_break` DATA, `tnl_lock`) | read caching goes. A lease with read and handle caching breaks to 0 with an ack, and the writer does not wait | recalled, and the writer waits |
| A rename, a delete, delete pending or a security change (a LOCAL open with `TNL_DELETE`, `tnl_break` NAME or SECURITY, `tnl_set_delete`) | handle caching goes, with an ack, and the caller waits | recalled |
| An attribute change (`tnl_break` ATTR) or an attribute open | no break | recalled (an attribute open recalls only a write delegation) |

SMB oplocks break by the MS-FSA rules for oplocks instead
(`grants.rs` `oplock_open_target`, `what_target`). Another open takes
exclusive and batch to Level II. A write or a lock takes any level to
none, the Level II of its own handle's key included (SPEC S4.7, S7.6).
A rename takes batch to none, and a security change breaks no oplock.

A later break of a grant in a break lowers its target instead of
sending a second event. If the holder never acks, the break ends at 0
after the grant's break timeout, with `TNL_EVF_TIMEOUT` (SPEC S4.6).
The waiter then retries.
