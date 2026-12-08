# The daemon and the CLI

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

`tnlockd` keeps a node's region, and `tnlockctl` shows what the region
holds. Neither is on the call path. Servers attach to the region, and
run every call in their own process (ARCHITECTURE.md). Both tools are in
`crates/tools/`, and reach the region through the direct library linked
in. tnlockctl uses only the calls of `include/tnlock.h` and
`include/tnlock_iter.h` (S10, S11), and four of
`include/tnlock_private.h`: `tnl_shutdown()`, `tnl_maintain()`,
`tnl_fsid_revoke()` and `tnl_stats_get()` (S10.2, S11.4 to S11.6).
tnlockd also uses the direct library's `attach_fd`, for its own context
on the memfd. It uses parts of `tnl_core` that are not in the ABI as
well. They are the memfd region and its checks (`layout`), the handout
protocol (`handout`), the directory checks of S10.5 (`sys`), and the
scrub with the rings of refusals (`scrub`, `refusals`).

## tnlockd

`tnlockd [--memfd PATH | --region PATH] [--socket PATH]
[--allow-unit UNIT]... [--max-files N] [--max-procs N]
[--break-timeout MS] [--file-locks N] [--file-streams N] [--tag TAG]
[--no-watch] [--config PATH]`. `--file-locks` and `--file-streams` set
the caps of SPEC S10.7. `--config` names the file to read in place of
`/etc/tnlock.conf`, for tests (The scrub, below). An argument that is
not UTF-8 gets the usage message and status 1, unless it is a path's
value. A path is bytes, as the library takes it, so the region's path
and the sockets' need not be UTF-8. The checks of S10.5 apply to them
all the same. The log shows such a path with replacement characters.

By default the region is a memfd that tnlockd hands out on a socket at
`/run/tnlock/region` (`--memfd`, SPEC S10.6). With `--region PATH`, it
is a region file at `PATH`, for tests and development. The JSON socket
is `tnlockd.sock` beside the path, or `--socket PATH`. Its directory is
checked as the region's is (S10.5). So a path in a directory that others
may reach is refused. The socket is bound through that directory's
descriptor.

tnlockd first takes a lock (`flock`) on `PATH.lock`, beside the region,
and holds it until it exits. So a second tnlockd of the path stops at
once, instead of keeping a region of its own. tnlockd also stops at once
if a daemon already answers on the JSON socket.

A memfd region (`crates/tools/src/memfd.rs`):

1. The region it serves is, in this order:
   - the one the service manager passes back from its descriptor store
     (`LISTEN_FDS` for this pid), if it checks out (`memfd::check`). It
     must be a tnlock memfd owned by root or by tnlockd's own user, and
     sealed against shrinking, growing and new seals. Its header must be
     a region of this format that fills it. A descriptor that does not
     check out leaves the store (`FDSTOREREMOVE=1`), for example a
     region of another format after an upgrade. Kept there, it would be
     a region held for good, and the wait below would never end.
   - else the one that processes still hold or map, found by name in
     `/proc/<pid>/fd` and `/proc/<pid>/maps`, and checked the same way.
     It is taken with `pidfd_getfd` (root, or ptrace rights). From a
     process that only maps it, it is opened through
     `/proc/<pid>/map_files`.
   - else a new one (`layout::memfd_region_named`).

   It makes no new region while a process of root or of its own user
   holds or maps a memfd of the region's name. If it cannot take theirs
   (one of another format, two of them, no rights), it waits. It names
   the pids on stderr and in the unit's status, and is not ready. It
   extends the unit's start timeout (`EXTEND_TIMEOUT_USEC`), and looks
   again every second. A memfd of that name that other users' processes
   hold does not count. It stops no takeover, and makes tnlockd wait for
   nobody. Any process can make one, so counting theirs would let any
   local process keep the region from being made or taken.
2. The memfd's name is `tnlock:` and the socket's path, with the links
   of its directory resolved. /proc shows
   `/memfd:tnlock:/run/tnlock/region (deleted)`. So a tnlockd of another
   path, such as a test's, keeps a region of its own, and takes none of
   this one.
3. Unless the region came from the store, its descriptor goes into the
   store. tnlockd sends `FDSTORE=1` and `FDNAME=tnlock-region`, with the
   descriptor (`SCM_RIGHTS`). So a restart of tnlockd gets the same
   region back.
4. tnlockd attaches its own context through the descriptor
   (`attach_fd`), not through its socket.
5. A thread of its own hands the region out on the socket at the path
   (The handout, below). It polls the socket and every connection that
   waits for its request, up to 128 of them, and checks each peer as
   soon as it accepts the connection. A connection has a second to send
   its request, so a peer that sends nothing holds up only itself. A
   peer must be root, or tnlockd's own user (for tests).
   With `--allow-unit`, given once for each unit, the peer must also be
   in one of those systemd units. The check has three steps. The peer's
   pidfd (`SO_PEERPIDFD`) names its cgroup by id (`PIDFD_GET_INFO`). The
   cgroup that `/proc/<pid>/cgroup` names must have that id, else the
   pid was reused or the process moved. The unit is the first component
   of that cgroup's path that is not a slice. Without `--allow-unit`,
   any root process may attach. That is meant for the lab. Each answer
   is logged, as `attach pid P uid U unit X read-write`, as
   `refused pid P uid U unit X: why` for a peer, or as
   `refused pid P uid U unit X read-only: why` for a request. So is a
   connection that sends no request within its second.
6. SIGTERM, SIGINT and SIGHUP detach and exit 0. The region stays in the
   store, and in every process that maps it. On `tnlockctl shutdown`,
   tnlockd takes the region out of the store (`FDSTOREREMOVE=1`) and
   removes the handout socket. It then exits with status 10, which the
   unit does not restart. Processes that map the region keep it until
   they end. A tnlockd that starts meanwhile takes it again (step 1),
   rather than make a second one. If the handout socket goes by other
   means, tnlockd exits with status 1, and the restart gets the region
   back from the store.

A region file (`--region`):

1. `tnl_serve()` makes the region if it is missing, and its directory
   too (mode 0700, S10.1). A region of the same layout stays as it is,
   with all its state. One of another layout or format gives `-EEXIST`,
   and the daemon exits with status 1 (`tnlockctl shutdown` removes it).
   tnlockd makes no region while the region is missing and processes
   still map one removed from its path, as after a forced shutdown while
   servers ran. Those processes would never meet the ones that attach to
   a new region. tnlockd names them (`/proc/<pid>/maps`) on stderr and
   in the unit's status. It is not ready meanwhile, and goes on once
   they have ended.
2. It attaches one context with `tnl_attach()`.
3. SIGTERM, SIGINT and SIGHUP detach and exit 0. The region stays, so a
   restart (`Restart=always`) loses nothing. `tnlockctl shutdown` has
   the daemon remove the region. The daemon then exits with status 10,
   which the unit does not restart. If the region file goes by other
   means, tnlockd exits with status 1, and a restart waits as step 1
   says.

Either way:

- It tags its owner `tnlockd`, or the `--tag` given (its first 32
  bytes). It listens on a unix stream socket in the region's directory,
  which S10.5 keeps to root and the caller. The socket has mode 0600
  from the start, because the mode is set on it before `bind()`.
- It sends `READY=1` to `$NOTIFY_SOCKET` (`Type=notify`, without
  libsystemd).
- Its loop calls `tnl_maintain()` at least every 250 ms. It calls it
  sooner when the next break timeout or orphan expiry is due, but at
  most every 10 ms. So dead owners are ended within S1.6's second, and
  orphans expire on time even when no server makes calls.
- When it has nothing else to do, it scrubs the region (The scrub,
  below).

One thread serves all clients with `poll()`, up to 256 at once. It
closes a connection past that. A request is one JSON object on one line,
and so is its answer. A listing that would be large comes in pages. A
client whose answers pile up unread past 1 MiB is not read until it
reads them, so it holds back only itself. A request longer than 1 MiB
ends its connection. If the control socket goes, tnlockd exits with
status 1, as when the handout socket or the region file goes. Its unit
then starts a tnlockd that binds the socket again.

## The handout

This is how a server gets the region from tnlockd when the region is a
memfd (SPEC S10.6). The messages and the socket calls are in
`crates/core/src/handout.rs`, which the library and tnlockd share.

- The socket is `AF_UNIX` and `SOCK_SEQPACKET`. It is at the path that
  servers pass to `tnl_attach()` (`/run/tnlock/region` by default), in a
  directory only root can reach. Its file is root's, with mode 0600. The
  mode is set on the socket before `bind()` (`listen_at`), so the file
  never has a wider one. It is not an abstract socket, because those
  have no permission check.
- One connection carries one request and one reply, then both sides
  close it. The client gives up after 10 s (`-ETIMEDOUT`). With no
  daemon listening, it gets `-ECONNREFUSED`. It talks only to a server
  whose `SO_PEERCRED` uid is root or its own.
- The server checks the peer as soon as it accepts the connection,
  before it reads anything. The peer's `SO_PEERCRED` uid must be 0 or
  tnlockd's own, else the reply is `-EPERM`. With `--allow-unit`, the
  peer's unit (`SO_PEERPIDFD`) must be one of those, else the reply is
  `-EACCES`. A refused peer gets its reply at once. The server then
  keeps the connection until the peer sends or hangs up, and discards
  what it sent. A close with the peer's request unread would fail the
  peer's read of the reply with `ECONNRESET`. A peer that passes has a
  second to send its request. A request of another kind, or with an
  unknown flag, gets `-EINVAL`. The server logs each answer. The log
  gives the peer's pid, uid and unit, read-write or read-only for a
  request it read, and the reason for a refusal.

Messages are little-endian. They start with the magic `TNLH`
(0x484c4e54) and the protocol version, which is 1.

| Request, 16 bytes | |
|---|---|
| 0 u32 | magic |
| 4 u16 | version |
| 6 u16 | kind: 1 attach |
| 8 u32 | flags: bit 0 read-only |
| 12 u32 | 0 |

| Reply, 40 bytes | |
|---|---|
| 0 u32 | magic |
| 4 u16 | version |
| 6 u16 | kind: 2 region |
| 8 i32 | status: 0, or `-errno` and no descriptor |
| 12 u32 | flags: bit 0 the description is read-only |
| 16 u64 | the region's id: its header's random `uid` |
| 24 u64 | the region's size in bytes |
| 32 u32 | the region's format (a digest, `crates/core/build.rs`) |
| 36 u32 | 0 |

- A reply with status 0 carries exactly one descriptor (`SCM_RIGHTS`).
- Versions. A server answers a request of a version it does not speak
  with `-EPROTONOSUPPORT` and its own version. A client fails with
  `-EPROTO` on a reply of a version it does not speak. A longer message,
  up to 256 bytes, is read and its tail ignored, so a version can gain
  fields at the end. A shorter one, or one past 256 bytes, is
  `-EBADMSG`. A new version changes the number.
- The descriptor is a memfd that tnlockd made once (tnlockd, step 2),
  with `memfd_create("tnlock:" PATH, MFD_CLOEXEC | MFD_ALLOW_SEALING |
  MFD_NOEXEC_SEAL)`. On a kernel that lacks `MFD_NOEXEC_SEAL`, it is
  made without it. Then comes `fchmod(0600)`. A memfd starts 0666, and a
  holder of a read-only description could reopen it read-write through
  `/proc/self/fd`. Then come the size, and the seals `F_SEAL_SHRINK |
  F_SEAL_GROW | F_SEAL_SEAL`. So no holder can cut the mapping under the
  others (SIGBUS), and the region never grows. `MFD_NOEXEC_SEAL` stops
  no executable mapping, and nothing relies on it.
- The library uses the descriptor only if the reply names this format
  and a read-write description. The descriptor must be a regular file of
  the reply's size, sealed against shrinking and growing. Its header
  must be a region of this format, with the reply's id. Else
  `tnl_attach()` gives `-EPROTO`, or `-EUCLEAN` for a header whose
  layout is not sound, or whose fixed block fails its checksum in both
  copies (SPEC S10.9).
- A read-write client gets the daemon's own description. A read-only one
  gets a description that the daemon opened `O_RDONLY` through
  `/proc/self/fd`, and it cannot map that one writable. The library
  always asks for read-write. Read-only is for observers that map the
  state themselves.
- No one closes a descriptor of the region. Closing any of them drops
  all of the process's record locks on it, its liveness lock among them
  (S1.6). So the daemon opens its read-only description once and keeps
  it, and a client keeps the descriptor until it exits. A forked child
  uses the descriptor it inherited, and takes its own liveness lock. It
  sends no request. A process that gets a second descriptor of a region
  it holds keeps both.

## Requests

| Request | Answer |
|---|---|
| `{"op":"status"}` | `region` (or `region_hex`, as for paths below), variant, `mode` (`memfd` with the region's `id`, or `file`), daemon pid, age (`created`, `uptime_s`), size (`bytes`), attached processes (`procs`), counts |
| `{"op":"opens","limit":N,"cursor":C,"orphans":B}` | one page of opens (`tnl_forall()`). `orphans` keeps only orphans |
| `{"op":"locks","limit":N,"cursor":C}` | one page of byte-range locks, each with the path of its open |
| `{"op":"records","ns":NS,"limit":N,"cursor":C}` | one page of records of `session`, `share` or a number (S11.3) |
| `{"op":"stats"}` | `tnl_stats_get()`: tables, counts now, counters since the start |
| `{"op":"datasets"}` | for each fsid with state, its dataset, mount point and counts (Datasets, below) |
| `{"op":"resolve","dataset":NAME}` | the fsids of a dataset (Datasets, below) |
| `{"op":"resolve","fsid":F}` | the dataset and mount point of an fsid |
| `{"op":"purge_orphan","kind":"smb2","client":K,"cookie":N}` | `tnl_purge_orphan()`; `kind` is `smb2`, `nfs4` or `local`. A purge ends the orphan and applies its delete on close (SPEC S6.3). Like `revoke`, it is only for root (or tnlockd's own user), and each one is logged with the peer, refused or done |
| `{"op":"revoke","dataset":NAME}`, or `"fsid":F`; `"grants":B`, `"orphans":B` | `tnl_fsid_revoke()` of each fsid of the dataset (Revoke, below) |
| `{"op":"scrub"}` | the scrub's state, progress and findings (The scrub, below) |
| `{"op":"scrub","do":"pause"}`, or `"resume"` or `"restart"` | does that first, and answers as `{"op":"scrub"}`. Like `revoke`, it is only for root (or tnlockd's own user), and each one is logged with the peer |
| `{"op":"shutdown","region":R,"force":B}`, with `"region_hex"` for a path that is not UTF-8 | refused unless `region` names this daemon's region. Also refused while a process other than the daemon is attached, unless `force`. Otherwise a region file goes (`tnl_shutdown()`), or a memfd leaves the store and its handout socket goes. The answer is `{"ok":true,"removed":R}`, or `removed_hex`, and the daemon exits with status 10. Like `revoke`, it is only for root (or tnlockd's own user), and each one is logged with the peer, refused or done |

Every answer has `"ok"`. A failure has `"ok":false` and `"error"`. A
page holds about `limit` items (default 1000, at most 100000). It is not
exact, because a page ends after a whole file. A page also has
`"cursor"`, a string to send for the next page, or `null` at the end.
Keys (`client`, `lease`, record keys) are 32 hex digits, high word
first. Paths and tags are strings when they are UTF-8. Others go in hex,
under `path_hex`, `tag_hex` and `owner_tag_hex`. A record value that is
JSON goes in as JSON, written again on one line. Other text goes in as a
string, and other bytes as `value_hex`. Strings escape control
characters, the line separators and the marks that reorder text. So no
value can end an answer's line or steer a terminal. Grant states and
share modes are letters (`"RWH"`, `"RWD"`). `access` is the NT access
mask, as a number. `kind` is the open's protocol (S3.0), which is
`smb2`, `nfs4` or `local`. `flags` names the open's flags. They can be
`delete_on_close`, `durable`, `truncate`, `dir`, `persist`, `alloc`,
`io` and `posix`.

```
> {"op":"opens"}
< {"ok":true,"opens":[{"fsid":7,"ino":101,"gen":0,"stream":0,
   "path":"/share/peer1/file.txt","tag":"open1","owner_tag":"peer1",
   "pid":1898138,"id":8,
   "client":"00000000000000010000000000000000",
   "lease":"00000000000000010000000000000065","cookie":0,"access":3,
   "share":"RWD","kind":"smb2","flags":[],"orphan":false,"mine":false,
   "granted":"RWH",
   "epoch":1,"breaking":false,"opened":1795538823}],"cursor":null}
> {"op":"records","ns":"session"}
< {"ok":true,"ns":4293918721,"records":[{"key":"00000000000000010000000000000001",
   "value":{"user":"peer1","client":"10.0.0.1"},"owned":true,"pid":1898138,
   "owner_tag":"peer1"}],"cursor":null}
```

A record keyed by a file has `"file":{"fsid","ino","gen","stream"}` in
place of `"key"`, and tnlockctl shows it as `fsid:ino:gen:stream`. An
orphan has `"orphan":true`, `"pid":0`, no owner tag, and `expires_ms`
and `durable_ms`. An open in a break has `"breaking":true` and
`break_to`. `status` lists processes as
`{"pid","contexts","attached","tag","self"}`. `stats` gives `tables`
(`{"name","capacity","used","high","slot_size"}`), the counts, `grants`
by state, and `totals` (opens, closes, breaks, acks, timeouts, orphaned,
reclaimed, purged, reaped, ring_fails, refused).

## Datasets

For each fsid that has state, `datasets` counts the files with state,
the live opens, the orphans, the grants by kind, the byte-range locks,
and the grants in a break (`breaks`). The kinds are `delegations`
(`TNL_GI_DELEG`), `oplocks` (`TNL_GI_OPLOCK`) and `leases` (neither
flag). `breaks` counts the grants with `TNL_GI_BREAKING`. tnlockd walks
the listing (`tnl_forall()` with `TNL_LIST_GRANTS`) and groups by fsid.
Nothing on any call's path counts by fsid. tnlockd walks 4096 files at a
time, and runs its maintenance and other clients' requests between
slices. The client's later requests wait for the answer. Answers give an
fsid as 16 hex digits, and listings give it as a number, in the file id.
Requests take either a string of 1 to 16 hex digits (`0x` optional), or
a number.

```
> {"op":"datasets"}
< {"ok":true,"datasets":[{"dataset":"tank/smb","mount":"/mnt/tank/smb",
   "fsid":"00a3e1c27b9f4d10","files":3,"opens":2,"orphans":1,"leases":2,
   "oplocks":1,"delegations":0,"locks":1,"breaks":1}]}
```

An fsid's name (`crates/tools/src/datasets.rs`):

- The dataset is the source of the mount whose `statfs()` gives the
  fsid. That is a ZFS dataset's name, or `dataset@snap` for a mounted
  snapshot, which has an fsid of its own. The mount point is that
  mount's. `listmount()` lists the mounts that tnlockd's root reaches,
  and `statmount()` gives each one's unique mount id, parent, root,
  mount point, type, FUSE subtype and source (truenas_ros's `mount`
  module). `statmount()` gives no fsid, so tnlockd walks to each mount
  point (below) and asks `fstatfs()` of the mount it reaches.
- Only mounts of local types are looked at (zfs, tmpfs, ext4, xfs, btrfs
  and the others of an allowlist). Even those are looked at only where
  the kernel's walk of the path to them passes through local mounts
  alone, and ends in them. A statfs or a lookup on NFS, SMB, FUSE, 9p or
  Ceph can hang, and so can a lookup in an autofs mount that no daemon
  answers. tnlockd's loop must not.
- The walk starts in the mount at "/", and follows no mount stacked on
  "/". At each directory below, it enters the mount there of the mount
  it is in, and then each mount stacked on that one. Since Linux 4.11 a
  directory of a mount has one mount on it at most. So the walk to M's
  point stays on M's chain of parents if and only if, for each link from
  P to C on the chain, no mount but C has parent P and a point among the
  directories from P's point to C's, both included. It ends in M if
  nothing is stacked on M. So NFS mounted on `/mnt/tank/a/b` hides a
  dataset mounted at `/mnt/tank/a/b/c` before it, and a mount moved onto
  a directory above another hides that one too, though its mount id is
  older. On a stack of mounts at one point, as `mount --bind P P` makes,
  only the top one is looked at, with the mounts made in it. tnlockd
  checks each link once. A mount whose parent tnlockd has not looked up
  yet is not looked at either, since the parent may be of any type.
- The table can be behind the kernel. A mount's event may be unread, or
  a symbolic link may stand where a renamed directory was. No rule over
  the table sees these, so the probe does not open the mount point
  whole. It walks from "/" one name at a time with `openat2()`, with
  `RESOLVE_NO_XDEV`, `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_MAGICLINKS`.
  At the point of each mount on the chain, it crosses into the mount
  with an `openat2()` of that name without `RESOLVE_NO_XDEV`. `statx()`
  (`AT_STATX_DONT_SYNC`) must then give the unique mount id of the mount
  that the chain has on top there. So the walk looks names up only in
  the chain's mounts. It opens nothing with `O_DIRECTORY`, which would
  trigger an automount where it crosses. A walk that fails (`EXDEV`,
  another mount id, or any other error) records nothing. tnlockd lists
  the whole table, and probes the mount again. If that walk fails too,
  the mount waits for the next change, so a failure that a listing does
  not cure costs no listing at each request. A table that has a mount's
  point outside its parent's point is behind too, after a rename above
  both that it has seen for one of them only, and tnlockd lists it
  before the walk.
- A probe holds a descriptor on each mount it crosses until it steps
  past it, and one on the mount it reaches until `fstatfs()` returns.
  An `umount()` without `MNT_DETACH` in that moment fails with `EBUSY`,
  as it does during any `statfs()` of the mount. So a caller that
  unmounts retries on `EBUSY`. tnlockd keeps no descriptor on a mount
  between probes.
- Where the table is behind, a crossing can still land in a mount that
  the table does not show, such as one stacked on the expected mount.
  The kernel then runs that mount's own checks on its root before the
  mount id refuses it. autofs waits there for a request in progress, and
  NFS may ask its server about its root.
- A bind mount of part of a filesystem (a root other than "/") names its
  fsid only if no mount of the whole one does.
- The unique mount id is a mount's identity. The kernel gives it to no
  other mount while the system runs. A mount shows one filesystem for
  its whole life, so each mount is probed once, when a path first leads
  to it. A probe that finds no fsid is tried again once the mount
  changes in the table. The walk's descriptors are closed at once, so
  none stays on a mount.
- tnlockd lists the table once, when it starts. A fanotify group marked
  on its mount namespace (`FAN_REPORT_MNT`, `FAN_MARK_MNTNS`) then
  reports each mount that comes (`FAN_MNT_ATTACH`) or goes
  (`FAN_MNT_DETACH`). tnlockd looks up a mount that came with
  `statmount()`, and drops one that went. A move comes with both bits,
  and only for the mount that moved. The mounts below it move with it,
  so tnlockd lists the whole table again.
  The group does not block, and tnlockd reads one buffer of events at
  each turn of its loop. When the queue overflows, tnlockd lists the
  whole table again.
- A rename of a directory above a mount point moves the mount, and gives
  no mount event and no `POLLPRI`. So the table may hold an old mount
  point. tnlockd asks `statmount()` for a mount's point each time it
  gives one in an answer. Before a mount's first probe, it asks
  `statmount()` for the mount too. If the mount is not as the table has
  it, because of such a rename or of a move whose event has not come
  yet, tnlockd lists the whole table before the probe.
- Marking a mount namespace needs CAP_SYS_ADMIN, and kernels without
  mount events refuse the group. tnlockd then logs the refusal once, and
  polls `/proc/self/mountinfo` for `POLLPRI`. That says only that the
  table changed, so tnlockd lists the whole table after each change. It
  does not stop over the refusal. The servers need the region whatever
  becomes of the names, and `POLLPRI` misses no change.
- `statmount()` gives a mount point as the kernel's bytes, so one that
  is not UTF-8 names its fsid as any other does. truenas_ros gives the
  root, the type and the source as UTF-8, with a replacement character
  for other bytes. No comparison depends on those bytes. The root is
  compared only with "/", and the type only with the allowlist. A ZFS
  dataset's name is ASCII. Two other sources that differ only in such
  bytes become one name, which stands for the fsids of both.
- A listing that fails or finds no mounts keeps the last table, and the
  next lookup lists again. A `statmount()` that fails for another reason
  than the mount's end changes nothing either, until a listing succeeds.
- `statmount()` gives a source only from Linux 6.14, and a mount made
  without one has none. Such a mount names no dataset. Its fsid is still
  probed, so its unmount is still seen and revokes, and requests still
  take the fsid. tnlockd reads the source from nowhere else, since
  TrueNAS runs a newer kernel.
- A mount keeps the fsid it gave while it is in the table, even once
  something is mounted over it, on a directory above it, or over a mount
  on the path to it, and when it moves. It is gone when it leaves the
  table. A mount first seen covered or hidden, or behind a type not
  looked at, has no path to probe. Its fsid is unknown until the path
  leads to it, and it is probed then.
- Every pair of name and fsid found is kept while tnlockd runs. So a
  dataset unmounted since is still known. `datasets` shows its name with
  `"mount":null`, and `resolve` and `revoke` take the name. An fsid now
  mounted under another name (after `zfs rename`) is the new name's, and
  not the old name's. A rename that keeps the dataset mounted (`zfs
  rename -u`, or a legacy mount) gives no mount event, so the table may
  still give the mount its old name. When `resolve` or `revoke` takes a
  name, tnlockd looks up the mounts that have it again. If none has it
  still, tnlockd lists the table again, which finds a dataset renamed to
  it. A name that this listing finds on no mount is remembered until the
  next mount event or listing, so asking for it again costs no listing
  meanwhile. A dataset renamed to it in place is found after the next
  mount event.
- An fsid that no mount with a source has given while tnlockd ran has
  `"dataset":null`, and tnlockctl shows its 16 hex digits. A name that
  several mounts share (tmpfs) stands for all of their fsids.

## Revoke

`revoke` calls `tnl_fsid_revoke()` (SPEC S11.6) for each fsid of the
dataset, or for the fsid given. A dataset's fsids are those of its
mounts now, else those it had while tnlockd looked. A rollback or a
receive into a dataset keeps it mounted, and brings back files with the
same ids and other contents. The service that runs them sends this
request, or runs `tnlockctl revoke`, once the rollback or receive
completes. tnlockd revokes on its own only when a dataset is unmounted
(Watching datasets, below). By default `revoke` breaks every grant to
none, and purges every orphan. `"grants":true` or `"orphans":true` asks
for that alone. A flag that is not `true` or `false` is refused, and so
is a request whose flags ask for nothing. The first fsid whose revoke
fails ends the request with an error. The fsids before it stay revoked.
The answer has the counts of each fsid, and their sums:

```
> {"op":"revoke","dataset":"tank/smb"}
< {"ok":true,"revoked":[{"dataset":"tank/smb","fsid":"00a3e1c27b9f4d10",
   "grants":2,"orphans":1}],"grants":2,"orphans":1}
```

Revoke destroys state, so only tnlockd does it, and only for a client of
its JSON socket. That socket is root's alone, with mode 0600, in a
directory of mode 0700. tnlockd checks the peer again (root, or its own
user). It logs each refusal of a peer that is not root, and each fsid it
revokes or fails to revoke. A line names the peer's pid, uid and unit
(its pidfd's cgroup, as for the handout). A line for an fsid also names
the dataset and the fsid, and gives the counts or the error:

```
tnlockd: revoke by pid 4242 uid 0 unit app.service: dataset tank/smb fsid 00a3e1c27b9f4d10: 2 grants, 1 orphans
```

## Watching datasets

tnlockd revokes a dataset's state itself, both grants and orphans, once
the dataset's contents cannot be trusted (`crates/tools/src/watch.rs`).
It logs each revoke with its reason. It revokes only fsids that have
state, which a walk of the listing, in slices, tells.

Unmount means an fsid with state that no mount in tnlockd's namespace
gives any more. That covers an export, a destroy, `zfs unmount`, a lazy
unmount and a snapshot's automount that expires, on any local
filesystem. tnlockd probes each mount once, when a path first leads to
it, and the mount keeps that fsid while it is in the table, moved or
covered. So when the table changes, it knows the fsid of every mount
that went. With bind mounts, only the last mount of an fsid to go
revokes it. A remount that tnlockd sees as an unmount and a mount (a
rename, a new mount point) may revoke the dataset. That is safe, because
clients lose their caching and durable handles, not data. An fsid
mounted again before the walk ends is left alone, and the log says so.
A mount over a dataset, or over a mount on its path (a tmpfs, a bind
mount, autofs), is not an unmount, because the dataset's mount is still
in the table. A probe holds the mount for the microseconds of an
`open(O_PATH)`, `statx()` and `fstatfs()`. An unmount without
`MNT_DETACH` in that instant fails with `EBUSY`, and a retry succeeds.

A rollback or a receive into a dataset keeps it mounted, so tnlockd does
not see it. The service that runs it revokes the dataset once it
completes (Revoke, above).

A revoke that fails (`tnl_fsid_revoke()` gives an error) is tried again
after 1, 2, 4, 8 and 16 s, and each failure is logged. After the sixth
failure it is given up, with a warning. `--no-watch` turns the watch
off. tnlockd then still follows the mount table to name datasets, and
revokes only on request.

```
tnlockd: revoke on unmount: dataset tank/smb fsid 00b14c1920109af0: 2 grants, 1 orphans
tnlockd: revoke on unmount of dataset tank/vm fsid c9fce34a6ffb9bcf failed
   (No space left on device (os error 28)): again in 1 s
```

## The scrub

Calls bound every index that they read from the region, and step over a
damaged value (SPEC S11.4). So damage that no call steps over would go
unseen. tnlockd scrubs the region for it in the background
(`crates/core/src/scrub.rs`, and tnlockd's side in
`crates/tools/src/scrub.rs`). The scrub reports, and repairs nothing but
a copy of the fixed block. The remedy for damage is to restart the
services, which makes a new region.

A pass checks these, a step at a time:

- The two copies of the fixed block, against the block that tnlockd
  keeps, and the header's layout (`layout_sound`).
- The slot headers of every table, up to each high-water mark, read
  with no lock. A slot's state must be free, in use, cached, or being
  put on a shard's list. A free slot's link must stay below the mark.
  This catches a stray write into a free slot, which no stripe covers.
- Each group of 16 file buckets, under its stripe's lock. Chains must
  not loop (Brent's method finds a loop within about twice the chain's
  length) or link past their table, and their slots must be in use and
  in the bucket that their id hashes to. The back-links of each file's
  opens, grants, locks, waiters and holds must be right. Each file's
  counts are recomputed from its lists in one walk of each list, and
  its rules are checked, by the same code as the test checker
  (`crates/core/src/file_checks.rs`).
- Each whole file stripe, under its lock, as the expiry pass walks it.
  Its counts of reservations, directory grants and rename holds must
  match, its deadline word must not be later than its files'
  deadlines, and its grant hash chains are checked.
- The cookie and record buckets, 64 at a time under their stripe's lock.
  Their chains, states and places are checked, and each record's
  length, but no value is read.
- Each context's inbox, its queue and its index of unread breaks
  (S9.4), under its lock.

Some checks cross locks, or depend on whether a process lives. They are
a deleting file's holder, a reservation's context, a cookie's open and
an inbox's grant. Such a finding counts only when two passes find it
with the same generations, since in between it can be in flight.

Pacing:

- The scrub runs only when tnlockd has nothing else to do. A turn takes
  steps for its budget, which starts at 1 ms, and tnlockd then goes back
  to `poll()` for 20 ms. A turn that met a busy lock halves the budget,
  down to 0.25 ms, and one that met none doubles it, up to 2 ms. When
  tnlockd stays busy, the scrub still takes a step each second.
- A busy lock, held or with posts pending (combining), defers its step
  to the next turn, up to three times. Then the step waits for the lock
  until the turn's budget ends. A lock that a dead holder left is taken
  at once, through `begin`, which repairs the stripe first.
- The first pass starts 60 seconds after tnlockd starts, and a pass
  starts at most every 15 minutes.
- A step holds a lock no longer than `tnl_forall` holds it for a group,
  or the expiry pass for a stripe. `crates/core/tests/scrub_holds.rs`
  checks that against the listings of a busy region and of a file with
  65536 locks. An inbox's queue and chains are copied under its lock,
  and judged after the unlock.

Where a pass stands is in the header's scrub block (`ScrubBlock` in
`layout.rs`). It holds the pass's number, its next step (phase and
index), the step under way, the passes done, their times, and the pause.
Only tnlockd writes it, so a tnlockd that restarts goes on with the pass
under way. A cursor that names no step starts a new pass, and so does
`tnlockctl scrub restart`. A step marks itself in the block before it
starts, and clears the mark after. A tnlockd that finds the mark logs
that its predecessor died in that step, perhaps on a page with a memory
error, and passes the step over once.

Waiters take a lock over only from a dead holder. So a stray write or a
hung thread that leaves a live identity in a lock word stops that lock
for good. When one live holder keeps a lock that a step waits for longer
than 10 seconds, the scrub reports the lock, the holder's pid and the
time, and passes over that lock's steps for the rest of the pass. It
changes nothing.

tnlockd keeps the fixed block that its own attach verified (S10.9).
That is the header's copy, or the end copy when the header's fails its
checksum. A tnlockd that made the region attaches to it at once, and
one that restarts takes the copy from the region. Each pass compares
both copies in the region with tnlockd's. It writes back one that
differs, and logs that. That is the scrub's only write, and it is safe,
because the block never changes once the region is made.

Reports:

- A finding names its check, what it looked at, its place (a slot with
  its generation, or a stripe, a bucket or a copy of the fixed block),
  the stripe, the value expected and the value found, and the file, with
  a stored path of one of the file's opens.
- Findings are keyed by place. A finding that a later pass finds again
  at the same generation stays open, with no new line. One that a pass
  does not find again has healed, as when its slot's generation moves
  on.
- The log gets one line for each new finding, at most 10 per check a
  minute, and a line per pass. The 1024 findings logged last are not
  logged again. The counts stay exact.
- tnlockd also logs the refusals that calls record in their contexts'
  rings (S11.4), each once, at most 10 per check a minute. It reads the
  rings once a second, whether the scrub runs or not.

```
tnlockd: scrub: count open_count: files 17 gen 4 stripe 29, expected 1 found 2, file 5:12:0:0, path /share/a.txt
tnlockd: scrub: fixed_block header copy: fixed_block 0, expected 9183102 found 4102399; rewritten from tnlockd's copy
tnlockd: scrub: stuck_lock: stripe 12 held by pid 4242 (identity 3) for 10003 ms
tnlockd: scrub: pass 12 done in 41 s: 1 findings (count 1), 0 lines held back, 3 deferrals, longest hold 23 us
tnlockd: refusal in context 5: open_grant: an open's grant (table grants slot 4294967294)
```

`[tnlock] scrub = no` in `/etc/tnlock.conf` turns the scrub off. tnlockd
reads it once, at its start, by the library's rules for that file
(S10.8, `crates/direct/src/settings.rs`). The budgets, intervals, limits
and the threshold of a stuck lock are named constants.
`tnlockctl scrub pause`, `resume` and `restart` act at run time, and
the pause is kept in the region. With `TNL_TEST_SCRUB` in its
environment, tnlockd paces the scrub for tests. Its first pass starts at
once, a pass starts each second, and a lock is stuck after one second.

## tnlockctl

`tnlockctl [--region PATH] [--socket PATH] [--json] COMMAND`. The
commands are `status`, `opens [--orphans]`, `locks`,
`records [--ns NS]`, `stats`, `stats --by-dataset`,
`purge-orphan KIND CLIENT COOKIE`,
`revoke DATASET|FSID [--grants | --orphans]`,
`scrub [pause | resume | restart]` and `shutdown [--force]`.
tnlockctl asks the daemon. When none answers on the socket, it attaches
to a region file and answers the same requests itself, except revoke
and scrub. A memfd region has no file to read. With the handout socket
at the path and no daemon, tnlockctl says so and stops. Listings fetch
every page. Without `--json`, tnlockctl prints tables, a row per item.
A cell shows control characters, line separators and the marks that
reorder text as escapes, such as `\n` and `\u{001b}`.

`opens`, `locks`, `records` and `stats --by-dataset` keep the items of
one dataset with `--dataset NAME` (its fsids from `resolve`), or of one
fsid with `--fsid HEX`. tnlockctl filters, after fetching every page.
`revoke` takes an fsid as 16 hex digits, or as `0x` and up to 16. An
argument that starts with `0x` and is not an fsid is refused. Anything
else is a dataset's name. tnlockctl prints one line for each fsid, such
as `revoked tank/smb (fsid 00a3e1c27b9f4d10): 2 grants, 1 orphans`.

`scrub` goes through tnlockd only, as `revoke` does. It shows the
scrub's state (running, paused, waiting for its next pass, or off), the
pass and how far it is, the findings by check of this pass, the last
pass and all, the lines logged and held back, the deferrals, the stuck
locks and the crash skips, the longest hold, the repairs of the fixed
block, and the library's count of refusals with those logged. A table
of the open findings follows, each with its file and path. `scrub
pause`, `resume` and `restart` act first.

`shutdown` ends the region, once dead owners have ended
(`tnl_maintain()`). It is refused while another process is attached,
unless `--force`. A daemon that answers does it, without counting
itself, and then exits for good (tnlockd, step 6 for a memfd). With no
daemon, tnlockctl removes a region file through the library
(`tnl_shutdown()`, S10.2). For a region file that it cannot attach (of
another format, say), it counts the processes that map the file instead.
A file that is not a region stays. After a forced shutdown, servers
still on the removed region keep it until they end. No daemon makes a
new one before that (tnlockd, step 1 for either kind of region).

## Installation

- `dist/tnlock.conf` (tmpfiles.d) makes `/run/tnlock`, mode 0700, owned
  by root. The handout socket, the JSON socket and the lock file live
  there. Every server is root, and a directory that lets its group in is
  refused (S10.5).
- `dist/tnlock.service` runs `tnlockd` on a memfd as `Type=notify`, with
  `Restart=always`. A drop-in names the units whose processes may
  attach, as `--allow-unit` options in `TNLOCKD_ALLOW`, and orders the
  unit before them (`Before=`). Without it, any root process may attach.
  `FileDescriptorStoreMax=1` gives it the store for the region.
  `FileDescriptorStorePreserve=yes` keeps the region there while the
  unit is stopped, so a stop and a start keep the state too.
  `RestartPreventExitStatus=10` keeps it stopped after
  `tnlockctl shutdown`. No server unit is bound to it (`BindsTo=`,
  `PartOf=`), since that would restart every server with tnlockd. The
  store and step 1 keep one region without it.
- The Debian packages (`debian/`). `libtnlock1` installs the library as
  `/usr/lib/<multiarch>/libtnlock.so.1`, its SONAME
  (`crates/direct/build.rs` takes the 1 from `TNL_ABI_VERSION`).
  `libtnlock-dev` installs the headers `tnlock.h` and `tnlock_iter.h`,
  and the `libtnlock.so` link. `truenas-tnlock` installs tnlockd,
  tnlockctl, their man pages and the two files above. The unit is
  enabled, and started at the first install. An upgrade neither stops
  nor restarts it (`dh_installsystemd --no-stop-on-upgrade` in
  `debian/rules`). TrueNAS upgrades the package only within an OS
  upgrade, which ends in a reboot. So the old tnlockd, and the servers
  that map its region, run on until then. A release whose region format
  differs cannot serve the old region. If its tnlockd starts while
  servers still map the old region, it waits, not ready, until they have
  stopped. So stop the servers before you restart `tnlock.service` on
  such a release.

## Tests

`crates/tools/tests/control.rs` sends tnlockd what it must survive or
refuse. It sends a client key of 32 bytes but fewer characters, and a
revoke flag that is not a boolean. It sends a shutdown without its
region, which is refused. Every shutdown is logged with the peer. A
user that is not root reaches the socket with `CAP_DAC_OVERRIDE`, and
its purge of an orphan is refused. Each purge is logged with the peer,
refused or done. A client sends two seconds of requests and reads none.
The daemon does not grow, and serves another client meanwhile. Last,
the test removes the control socket, and tnlockd exits with status 1.
Both tools exit with status 1 and their usage on an argument that is
not UTF-8, unless it is a path's value.

`crates/tools/tests/paths.rs` puts a region in a directory and under a
name that each hold a byte that is not UTF-8. The region serves, attaches
and shuts down through the C calls, and S10.5 still refuses its
directory once others may reach it. tnlockd keeps it as a file, with its
JSON socket beside it, and hands it out as a memfd on such a socket.
tnlockctl reads it through tnlockd and without one, and shuts it down
both ways. With no daemon, it counts the processes that map such a
path.

`crates/tools/tests/watch.rs` runs under `unshare -m`, as root, and
skips otherwise. tmpfs mounts stand for datasets, with state under their
fsids. An unmount, a lazy unmount and the last of two bind mounts
revoke. The first of the two does not. Another fsid's state stays, and
tnlockd holds nothing on a mount it probed. A tmpfs over a dataset, one
over a pool's root, and an mqueue mount over a parent dataset revoke
nothing. A parent detached with a covered dataset in it revokes that
dataset. Removing the other covers revokes nothing, and unmounting the
datasets after that does. A failed revoke is tried again after 1, 2, 4,
8 and 16 s, and then given up.

`crates/tools/tests/resolver.rs` checks the resolver against made-up
mounts. Each change to the made-up mounts reaches the resolver once as
events that name mounts, and once as a listing of the whole table. No
network type, nothing under or over one, nothing under a mount not
looked up yet, and no pseudo filesystem is probed. A mount that goes
between the listing and its `statmount()` is passed over. Whole mounts
come before bind mounts, and a name is kept once unmounted. The made-up
mounts also add the same covers, and a mount first seen covered, whose
cover is probed in its place. Of a stack of three mounts, only the top
one is probed, and each one taken away uncovers the one below it. A
mount stacked on another, and a mount made in it, are probed. A covered
mount that moves with its parent keeps its fsid. An old name after a
rename does not reach the dataset mounted under the new one. A dataset
renamed in place, with no event, is found by its new name, and its old
name reaches only a dataset mounted under it later. A name on no mount
costs one listing until a mount event. A mount's point comes from
`statmount()`, so it follows a rename of a directory above it, which
gives no event. A mount first probed after such a rename is probed
where it is, and a mount that moved is not probed until a listing
places it. A mount point that is not UTF-8, and a source and a FUSE
subtype with replacement characters, keep every mount. A mount without
a source names nothing, and its unmount is still seen. An empty or
failed listing keeps the last table, and so does a listing whose
`statmount()` fails part way, wherever it fails. A failed `statmount()`
of a mount that an event named changes nothing until a listing
succeeds. Lost events, given as the kernel gives them, list the whole
table. No probe walks into NFS mounted on a directory above a dataset,
or into NFS in a tmpfs mounted there, even once a cover over the
dataset goes. A dataset that a tmpfs on a directory above hides is
probed once the tmpfs goes. `probe_order` offers just the mounts that a
model of the kernel's walk reaches through local mounts, in tables with
`mount --rbind P P`, hidden mounts, a mount moved above a newer one, a
stack on "/" and NFS above a dataset. A walk that misses its mount is
tried again after a listing, and one that keeps missing costs no
listing at each answer. A mount whose point the table has outside its
parent's is probed after a listing, along a chain of current points.

`crates/tools/tests/datasets.rs` checks the resolver against the real
table, where a tmpfs mount's fsid names that mount. A test tnlockd
counts the files that peers open under made-up fsids, by kind of grant,
with an orphan, locks and a break under way. tnlockctl's filters keep
one fsid. Revoke of one fsid purges its orphan and breaks its grants,
counts them, logs the caller, and leaves the other fsid's state as it
was. A user that is not root, or no daemon, cannot revoke. Under
`unshare -m`, as root, a tmpfs is mounted as `tank/ds@snap`, with a
bind mount of part of it. tnlockd holds a fanotify group, and names the
tmpfs by its own mount, not the bind mount. It is still named once
unmounted, and revoke by name still reaches it. There too, the real
fanotify group and `statmount()` follow a tmpfs, a bind mount of part
of it, a tmpfs below it, a tmpfs stacked on that one and the unmounts,
with no listing after the first. The stacked tmpfs is named. A move to
a path that is not UTF-8 lists the table again, which finds the tmpfs
below at its new place. The fsid stays mounted until its last mount
goes. A rename of the directory above a covered tmpfs gives no event,
and the cover is named at its new point. Once the cover goes, the tmpfs
is probed and named at its new point, after one listing. A tnlockd
without CAP_SYS_ADMIN logs once that it polls `/proc/self/mountinfo`,
and holds no fanotify group. It names a tmpfs, and revokes it once
unmounted. autofs mounts whose requests no daemon answers hide a tmpfs
from a directory above it (indirect) and from an inner directory
(direct), and one is stacked on a tmpfs. The test reads the autofs pipe
itself. No request comes within 2 s from tnlockd's start, from a
resolver that takes the mounts in from their events, or from probes
along the chains of mounts that the tmpfs mounts had before, and
tnlockd is ready within them.

`crates/tools/tests/memfd_daemon.rs` runs tnlockd on a memfd in a
private directory. The test stands in for the service manager and its
store. Peers attach through the handout socket with `tnl_attach()`. A
restart gets the same region (by its id) from the store. Without the
store, it gets it from a peer that maps it. With nothing holding it, a
restart makes a new one. While a process holds a memfd of the region's
name that is not a region, none is made. A descriptor in the store that
is not a region leaves it. A peer outside `--allow-unit` is refused and
logged, before it sends its request. An attach behind eight peers that
send nothing is answered at once, and each of those peers is dropped
after its second. A read-only attach cannot map the region writable,
nor make its mapping so. `shutdown` takes the region out of the store,
and tnlockd exits with status 10. A second tnlockd of the path stops at
once.

`crates/tools/tests/memfd.rs` checks the pieces. They are the seals, the
read-only description, finding and taking a region that another process
holds or only maps, the unit of a cgroup, and the handout's answers to
each policy. `crates/tools/tests/handout.rs` runs `tnl_attach()` against
a handout server in the test. A second attach, and a forked child's
attach, ask nothing. Each refusal or wrong reply fails the attach.

`crates/tools/tests/scrub.rs` runs tnlockd with `TNL_TEST_SCRUB` on a
region file. `tnlockctl scrub` shows the state, and pause, resume and
restart work. The pause outlives a restart of tnlockd, and a restart in
the middle of a pass goes on with that pass. A step marked as the one a
tnlockd died in is logged and passed over once. A stripe that the test
process keeps locked is reported with its pid, once. Damage to either
copy of the fixed block, or to both, is written back from tnlockd's
copy, while an attach is refused until then. Each refusal in a ring is
logged once. 1000 damaged files give 1000 findings in the counts and 10
lines in the log. `scrub = no` in the config file turns the scrub off,
and a file that others may write is ignored with one warning. The
engine's side has its own tests in `crates/core/tests/scrub.rs` (one
finding for each kind of damage), `scrub_churn.rs` (no finding while
owners are killed in the middle of calls) and `scrub_holds.rs`.

`crates/tools/tests/daemon.rs` runs the daemon on a region file. It
makes the region and its directory. Peers attach with named opens, locks
and owned records, and `tnlockctl status --json` and the listings show
them. A killed peer's state leaves the listings within a second, and a
restarted daemon keeps the region. `shutdown` is refused while a peer is
attached. Otherwise it removes the region and stops the daemon (status
10). A new daemon makes no region while the peer still maps the removed
one. A region removed by hand stops the daemon with status 1. A second
test checks the JSON socket. Its directory must pass S10.5, `--socket`
included. A file at its name that is not a socket is refused, and stays.
`crates/tools/tests/output.rs` checks that an answer stays one line, and
a table row one item, whatever the region holds.
`crates/tools/tests/shutdown.rs` checks that shutdown removes a region
of any format and no other file. It also checks that tnlockctl counts
the processes that map a region it cannot attach.

The tests that another test runs as a child process, such as the peers
and the roles under `unshare -m`, are ignored in a plain run, where
they would do nothing and count as passes. Their parents run them with
`--include-ignored`. A test that skips checks for want of root says so
on stderr, which the harness does not hide.
