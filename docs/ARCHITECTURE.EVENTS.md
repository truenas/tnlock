# Architecture: events and waiting

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: as built, with the proposed additions marked. This document
covers how breaks reach the holder of a grant, and how a caller that got
`TNL_BREAK_PENDING` learns when to retry.

## 1. One node type

Waiters, holds and events are one node type, in one table of 2 x
`max_files` + 4096 nodes. So nothing is capped per context. Only a full
table limits them. The operation that needs a node then fails with
`-ENOSPC`, and changes nothing. A node is in one of five states: a
waiter on a file's list, a wait's hold on the file's list of holds (SPEC
S4.11), an event pending its transaction's commit, an event queued on
its context, or a spare on a directory's list, kept for a break that
the end of a directory change sends (SPEC S4.12).

## 2. Breaks

- A break allocates its `TNL_EV_BREAK` node inside its transaction. It
  addresses the node to the grant's home context, which at first is the
  context that created the grant.
- A grant's home is the context of a live open of the grant whenever a
  live context holds one (SPEC S4.4). When a grant's home context ends,
  the home moves to the context of a live open of the grant's key.
  Otherwise it moves to another context of the same owner, while that
  owner lives. A break in progress is sent again there, as the same
  event, with the target that was sent. The context's end makes the
  move (`procs.rs` `rehome`).
- When the home's last live open of the grant closes or becomes an
  orphan while other opens remain, the home moves the same way, and a
  break in progress is sent again there (`grants.rs` `home_lost_open`).
  A close checks this only when the closing open's context is the home,
  so most closes pay nothing for it. With no live open's context to take
  it, a home that lives stays, and the grant notes that it holds no open
  (`GRANT_FLAG_HOME_NO_OPEN`).
- An open of the key that finds the home ended, or noted as holding no
  open, takes the home over. A break that finds the same moves the home
  to a live open's context. With no such context, a break to an ended
  home is dropped (SPEC S9.4), and a recall grant without opens goes
  with its owner. One that a persistent open had stays instead, as an
  orphan grant with no home and its break in progress. An open of its
  key takes it back, and that open's context gets the break again (SPEC
  S6.8). A reconnect moves the home only when the old home has ended or
  holds no live open of the grant, and sends a break in progress again
  only then (SPEC S6.4).
- A lowered break target sends no event. The ack finds it, and a new
  break (and event) follows (SPEC S4.3, S4.5). A timeout ends the break
  at 0, and sends TNL_EV_BREAK with TNL_EVF_TIMEOUT (SPEC S4.6).
- Proposed: an owner can name one of its contexts as its event context.
  Every grant and waiter of the owner then has that home. So an NFS
  server reads all of its breaks and retries from one fd, instead of one
  per thread.
- `tnl_dir_change()` breaks a directory's leases and sends their events
  with no waiter, because the change does not wait for those acks (SPEC
  S4.12). A recall of the directory's delegations does make the change
  wait, with a waiter as section 3 says.

## 3. Waiters and tokens

- `TNL_BREAK_PENDING` puts a waiter node on the file's list. It comes
  from an open (`tnl_open()`, `tnl_open_upgrade()`), a `tnl_break()`, a
  `tnl_set_delete()` or a lock that waits for a break. It also comes
  from a lock with `TNL_LK_WAIT` that waits for another lock (SPEC
  S7.6), which the result describes (S7.7), and from a Windows lock that
  waits for an I/O open to close (S3.7). A `tnl_dir_change()` waits for
  the recall of a directory delegation (S4.12), and a `tnl_open_below()`
  waits for acks (S3.9). The node already holds its `TNL_EV_RETRY` event
  (token and file). So a wake moves it from the file's list to the
  context's queue without allocating.
- A wait for a name that another context has reserved puts its waiter
  on the list of the reservation, which is a file slot whose id has
  `pad` 1 (SPEC S3.8). Such a wait comes from `tnl_create_begin()` and
  from an open with that `name_key`. A rename's hold of a directory is a
  reservation too, so a second hold of the directory, and a new Windows
  open or a path set below it, wait the same way (S3.9). An announced
  move reserves a key made from its file, so a second move of the file
  waits on it. A move into a held directory waits on the hold
  (`tnl_path_moving`, S3.9).
- An open, a `tnl_break()`, a `tnl_set_delete()` or a lock that waits
  for a break also puts a hold node on the file's list of holds, one per
  context and file (SPEC S4.11). Until the context calls on the file
  again, or until `break_timeout_ms` has passed since the waiters woke,
  the hold keeps the grants of other keys from rising above the targets
  of the request's breaks.
- A context has at most one waiter per file. Further `TNL_BREAK_PENDING`
  results there return the same token, and that token's retry serves
  them all.
- Every waiter of a file wakes at once (`files.rs` `wake_waiters`). That
  happens at an ack, a timeout or a release (SPEC S4.5, S4.6, S4.10),
  and when a grant goes (SPEC S4.8). It also happens when an open of the
  file closes, becomes an orphan or is downgraded (S3.6), when a lock of
  the file goes away, and when a name's reservation ends (S3.8). So an
  open's waiter can wake for a lock, and a lock's waiter for an open.
  Spurious retries are allowed (SPEC S9.3).
- `tnl_wait_cancel(file)` removes the calling context's waiters of the
  file, and their holds (SPEC S4.9, S4.11). A server calls it for a
  request that it never retries, such as a cancelled blocking lock or a
  cancelled deferred open.
- Proposed: `tnl_watch(file)` adds a waiter that wakes at the next
  change of the file's state.

## 4. Delivery

- Each event is a log entry of its transaction. At the commit, still
  under the stripe lock, it goes on its context's queue, under the
  context's inbox lock. Then the context's doorbell rings.
- If the sender dies after the commit mark, the repair that finishes its
  commit delivers what is left. It checks the queue, so nothing is
  queued twice. So a committed event is never lost while its context
  lives, and an event for a context that is gone is freed (SPEC S9.4).
- Whoever takes an inbox lock over from a dead holder walks its queue
  again, to repair the tail. Detach and owner end free a context's
  queued events. A reader or a drop takes each node off the queue before
  it frees it, and names it in the context meanwhile. So a successor
  frees it only once.
- A grant links to its unread `TNL_EV_BREAK` node (`GrantSlot::unread`),
  and the node names its grant. So at delivery, a break whose grant has
  an unread break in that queue finds it in one look. It replaces that
  break in place (from, to, epoch, flags), and its own node is freed
  (SPEC S9.4). A node that no grant links to, as when its grant went,
  waits in 1024 chains by key (file, client, lease) in the context's
  slot. A later grant of the key takes it over. A count of
  these nodes keeps every other break from looking there. Reading a
  break unlinks it. A takeover of the inbox lock builds the chains again
  from the queue. A repair replaces or delivers as the dead holder would
  have.

## 5. The doorbell and the event fd

- Each context has an eventfd of its own process
  (`crates/core/src/bell.rs`). Its slot names it by the process id, the
  descriptor's number, and the eventfd's id from `/proc/self/fdinfo`. No
  file is made.
- A ringer in another process fetches it once, with `pidfd_open()` and
  `pidfd_getfd()`, and checks that it is that context's own. It keeps it
  per (region, context, generation), and writes 1 to it. The check has
  three parts. The pid is that of the context's owner, as the context's
  life word and the owner's process slot say. The fetched descriptor's
  eventfd id is the slot's. The slot still names it for that context and
  generation. A write needs no permission, but the fetch needs root
  (ARCHITECTURE.SECURITY.md). A process keeps at most 256 fetched
  doorbells. Past that, the ended contexts' doorbells go first, then all
  of them. A forked child does not use those it inherited. It fetches
  again.
- A bell word saves the write while a ring is unread. A ringer sets its
  low bit after its write went through, in the epoch (the bits above)
  that it read. The owner moves the epoch on when it drains the eventfd.
  A ringer that cannot ring, or dies first, holds back no later ringer.
- `tnl_event_fd()` returns the eventfd, which is readable while events
  wait. A server adds it to its event loop, such as its epoll.
- `tnl_events()` drains the eventfd, moves the bell's epoch on, pops
  events, and rings itself again if events remain.

## 6. Limits

- A context that never calls `tnl_events()` keeps its queued events
  until it detaches (ARCHITECTURE.RECOVERY.md). That is at most one
  break per grant, one retry per file it waits on, and one
  `TNL_EV_DELETE` per file whose delete passed to it (SPEC S3.5, S9.3).
  A context that made courtesy orphans also keeps one `TNL_EV_PURGED`
  for each that ended, which nothing bounds but its reading them.
- A break takes its node in its transaction, even one that replaces an
  unread break at the commit and gives the node back. So a node table
  that is full for other reasons still fails the operation that breaks.
