# Architecture: access and trust

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Status: built (SPEC S10.5, S10.8; `crates/core/src/sys.rs`
`region_dir`, `region_file_key`; `crates/core/src/bell.rs`;
`crates/core/src/layout.rs` `create_region`, `map_region_at`, `map_fd`;
`crates/core/src/protect.rs`; `crates/direct/src/config.rs`;
`crates/core/src/handout.rs`; `crates/tools/src/memfd.rs` `check`;
tests/c tests `unprivileged`, `bell_ids`, `protect_config`,
`protect_keys`; `crates/core/tests/bell.rs`, `guards.rs`, `protect.rs`).

## 1. Who is trusted

- Trusted: the processes that attach to the region, and tnlockd, which
  makes the region at boot. All run as root. They share all of the
  state, and any of them can change any of it. tnlock is not a boundary
  between them. One that is taken over has root, and could ptrace the
  others anyway. What tnlock limits is the damage from a bug. Every
  reader bounds what it takes from the region.
- Not trusted: every other local process, whatever its user, including
  the user of an application container. It must not read the state,
  since open records hold paths and client ids. It must not change the
  state, take or test its liveness locks, block the creation of a
  region, or reach a context's doorbell.

## 2. What enforces it

- The region's directory (`region_dir`). The path must be absolute, else
  the call gives `-EINVAL`. Its links are resolved once (`realpath`),
  since `/var/run` is often `/run`. Then every component is opened from
  `/` without following links, and checked. Each directory must belong
  to root or the caller, since another user could change one of theirs.
  A directory that its group or others may write is allowed above the
  region only if it is sticky. So `/dev/shm/<private dir>` passes, and
  `/dev/shm` itself does not. The region's own directory grants its
  group and others nothing, as the region file does. A failed check
  gives `-EPERM`.
- `tnl_serve()` makes a missing region directory (`region_dir_make`,
  S10.1), and so does tnlockd. It makes only the last component, with
  `mkdirat` in its parent's checked descriptor, and with mode 0700
  whatever the umask. The parent passes the same checks first, so a
  parent that others may write must be sticky. The whole path is then
  checked again. A directory that is there already, another user's for
  example, is checked as any other.
- `tnlockd`'s JSON socket (ARCHITECTURE.DAEMON.md) has mode 0600. By
  default it is in the region's directory, so it reaches no one that the
  region does not. Its directory passes the checks above, a `--socket`
  elsewhere included. The socket is made through that directory's
  descriptor (`listen_kind_at`). The look at what is at the name, the
  removal of a stale socket and the `bind()` all use that descriptor. So
  nothing can be swapped in between.
- A region handed out by tnlockd (S10.6, ARCHITECTURE.DAEMON.md "The
  handout") is reached through a socket at the path. The socket is
  checked as a region file is, with a socket in place of a regular file.
  It must be owned by root or the caller, have one link, and grant its
  group and others nothing (`region_socket_key`). The client connects to
  it through the checked directory's descriptor. It talks only to a
  server whose `SO_PEERCRED` uid is root or its own. It maps the
  descriptor only if it is a regular file of the size the server named,
  sealed against shrinking and growing. It keeps the mapping only if the
  header is a region of this format, with the id that the server named.
  The memfd's mode is 0600, so a process that is not root cannot reopen
  a description of it through `/proc`.
- tnlockd hands the region only to a peer whose `SO_PEERCRED` uid is
  root or tnlockd's own (tests run it as another user). With
  `--allow-unit`, the peer must also be a process of one of those
  systemd units. The unit comes from the peer's pidfd (`SO_PEERPIDFD`).
  `PIDFD_GET_INFO` gives its cgroup id, and the cgroup that
  `/proc/<pid>/cgroup` names must have that id. So a reused pid, or a
  process that moved meanwhile, is not let in under another's unit. The
  unit is the first component of that cgroup's path that is not a slice.
  Every attach and refusal is logged with the pid, uid, unit and access.
  A read-only peer gets a description opened `O_RDONLY`. It maps the
  region read-only, and cannot make that mapping writable. It can still
  take read locks on the liveness bytes, which keep an attacher from
  taking those process slots (S1.6). They keep no dead owner alive,
  because a liveness check asks about write locks only. The policy
  limits mistakes, not root. A root process outside it can still take
  the memfd from a server, through `/proc` or ptrace (section 4).
- A tnlockd that starts without the region takes it back only from a
  memfd named for its own handout path (`tnlock:` and the path). It
  takes the descriptor with `pidfd_getfd()`, or opens the mapping
  through `/proc/<pid>/map_files`. The first needs ptrace rights over
  the holder, and the second CAP_SYS_ADMIN. Over a root server, both
  need root. It adopts a memfd, taken or from the service manager's
  store, only if root or its own user owns it (`memfd::check`). The
  memfd must also be sealed against shrinking, growing and new seals,
  and its header must be a region of this format that fills it. Any
  process can make a memfd of that name. One made by another user would
  hand that user a writable mapping of every server's state, so it is
  never adopted. tnlockd makes no region while a process of root or of
  its own user holds or maps a memfd of that name. So the servers never
  split over two regions (ARCHITECTURE.DAEMON.md). A memfd of that name
  that other users' processes hold does not count. It stops no takeover,
  and makes tnlockd wait for nobody. Else any local user could keep the
  region from being made or taken (section 1).
- `tnl_shutdown()` removes only a region (S10.2). That is a regular file
  at the path, not reached through a link, whose header is a region's,
  of this format or another version of it. Its directory must pass the
  checks above. `/etc` fails them, for example, because its group and
  others may read it.
- Every later step of the library works relative to the checked
  directory's descriptor (`openat`, `fstatat`, `renameat`, `unlinkat`).
  So no path is looked up twice, and nothing can be swapped in between.
- The region file (`region_file_key`) must be a regular file with one
  link, owned by root or the caller, with no access bits for its group
  or others. It is opened with `O_NOFOLLOW`, and the descriptor opened
  must be the file checked. It is created under a temporary name in the
  checked directory, given mode 0600 whatever the umask, and renamed
  into place.
- Liveness locks (ARCHITECTURE.RECOVERY.md) need a descriptor of the
  region. Taking one needs a descriptor open for writing, and testing
  one needs any descriptor. Only trusted processes get a descriptor, so
  only they can take or test these locks.
- Doorbells. A doorbell is an eventfd per context, a descriptor of its
  owner's process, and no file (ARCHITECTURE.EVENTS.md section 5).
  Another process gets it only with `pidfd_getfd()`, which needs ptrace
  access to the owner (`PTRACE_MODE_ATTACH_REALCREDS`). With Yama's
  `ptrace_scope` 1, that takes root's CAP_SYS_PTRACE, or being the
  owner's ancestor. So no process that is not root reaches a server's
  doorbell, and every server is root. With `ptrace_scope` 3, no process
  can fetch one, and rings between processes fail.
- Before the fetch, the pid that the context's slot names must be its
  owner's, as the owner's process slot records it. The fetched
  descriptor is checked before it is written to. Its eventfd id must be
  the one that the context's slot names, and the slot must still name it
  for that context. A descriptor number that the owner reused is
  refused, not written to. So is a slot that a bug or another process
  changed (`crates/core/tests/bell.rs`). A slot names no doorbell from
  the context's end on.
- Rings from a thread that runs as a client's user. Such a thread has no
  CAP_SYS_PTRACE in effect, so its fetch fails. It fetches again with
  its process's root uid, for that call. It takes effective uid 0 with
  `setresuid(-1, 0, -1)` on the calling thread only, which is allowed
  while its real or saved uid is root. It then gets back its effective
  uid, filesystem uid and capabilities. Only the first ring of each
  context in a process fetches. Later rings write to the kept
  descriptor, which needs no permission. A process with no root uid
  cannot fetch. tnlock says so on stderr once per process, the ring
  counts as failed (`ring_fails`), and the event stays queued.
  `tnl_events()` polls at most a second at a time. The context's bell
  word is set only after a ring went through, so a failed ring holds
  back no later one.
- The engine keeps one descriptor of the region, the file or the memfd.
  A forked child never closes it, as for the liveness locks. The
  directory's descriptor is closed once the region is mapped.
- Guards (S10.8). Every mapping of the region has an inaccessible guard
  of at least 2 MiB below and above it (`map_fd` in `layout.rs`). So an
  overrun from a neighbouring mapping of a trusted process faults at the
  guard instead of changing the region. So does an overrun of tnlock's
  own off either end. A mapping whose guards cannot be reserved fails.
- Write protection (S10.8). It is off by default. `write_protect = yes`
  in section `[tnlock]` of `/etc/tnlock.conf` turns it on wherever the
  CPU and the kernel have protection keys. A process with it tags its
  mappings with a key. Its threads may write the region only inside a
  tnlock call, and a stray write from the server's own code faults
  before it lands. The file must be root's own and writable by no one
  else, and is reached with no link, so only root can turn protection
  on. A file that fails these checks is ignored with a warning, and
  protection stays off. `docs/README.md`, "The region's mapping", has
  the mechanism.

## 3. Deployment

- Root only: `install -d -m 0700 -o root -g root /run/tnlock`, which
  `dist/tnlock.conf` does through tmpfiles.d. `/run/tnlock/region` is
  tnlockd's handout socket for a memfd region (the default), or a region
  file (`tnlockd --region`). Beside it are the JSON socket
  `tnlockd.sock` and the lock file `region.lock`. There is no group
  setup, because every server is root.
- Tests and benchmarks make a private directory under `/dev/shm`. The C
  ones use `mkdtemp` (`tests/c/shmdir.h`). The engine's tests make one
  at mode 0700 (`crates/core/tests/common.rs`).

## 4. Not covered

- Root can corrupt the state.
- Write protection stops stray writes, not deliberate ones. Any code in
  a server can give its thread the right to write with one instruction.
  It does not cover tnlock's own code either, which writes the region
  inside its calls. Nor does it cover writes that the kernel or a device
  makes for a process.
- A process without write protection can write the region anywhere at
  any time. That is a process whose config does not turn it on, as by
  default, and tnlockd and tnlockctl, which read no `write_protect`. So
  is a process on a CPU or kernel without protection keys, and one on
  arm64, whose keys tnlock does not use. Such a process says nothing of
  it unless its config asks for protection with `write_protect = yes`.
- Swap. The region is a tmpfs file or a memfd, so its pages could be
  swapped where swap is configured. Each attaching process locks the
  pages it touches (`mlock2(MLOCK_ONFAULT)` in `map_region_at` and
  `map_region_fd`). A page stays in memory while any process has it
  locked. It is best effort. A process that has neither CAP_IPC_LOCK nor
  a memlock limit as large as the region goes on without it. Its pages
  are then locked only if another process touched them too. Pages that
  no attached process has touched (state of processes that ended) can be
  swapped.
