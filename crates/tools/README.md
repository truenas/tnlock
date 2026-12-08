# tnl_tools

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

`tnlockd` and `tnlockctl`: the housekeeping daemon and the CLI. Neither
is on the call path of a `tnl_*` operation. `tnlockd` creates the
region, hands its descriptor to servers, ends dead owners, expires
orphans, watches datasets and scrubs the region for damage. `tnlockctl`
asks it questions and tells it to revoke or to pause its scrub.

Both build the direct library's source into the binary, instead of
linking the shared object. So a tool never depends on the installed
`.so`. `docs/ARCHITECTURE.DAEMON.md` is the full description.

## The handout

A server gets the region's memfd from `tnlockd` over a `SOCK_SEQPACKET`
unix socket. Each connection carries one request and one reply:

```
  server (tnl_attach)                      tnlockd
        |                                     |
        |  connect /run/tnlock/region         |
        |------------------------------------>|  SO_PEERCRED: uid 0?
        |                                     |  SO_PEERPIDFD: which
        |  request, 16 bytes                  |  systemd unit?
        |------------------------------------>|
        |                                     |
        |  reply, 40 bytes + the memfd        |
        |<------------------------------------|  logs the answer
        |                                     |
        |  close                              |  close
        v                                     v
   mmap the descriptor
```

The two messages, little-endian, magic `TNLH` and version 1:

```
  request                       reply
  0       magic  "TNLH"         0       magic  "TNLH"
  4   u16 version               4   u16 version
  6   u16 kind = 1 attach       6   u16 kind = 2 region
  8   u32 flags: 0 read-only    8   i32 status: 0 or -errno
  12  u32 zero                  12  u32 flags: 0 read-only
  +---- 16 bytes ----+          16  u64 region id (header uid)
                                24  u64 region size
                                32  u32 format digest
                                36  u32 zero
                                +---- 40 bytes, SCM_RIGHTS ----+
```

A non-zero status comes with no descriptor. The client gives up after
10 s. With nothing listening it gets `-ECONNREFUSED`. The socket's file
is root's with mode 0600, in a directory only root can reach. The mode
is set on the socket before `bind()`, so the file never has a wider one.

## Requests

Every other request goes to the JSON socket, `tnlockd.sock` beside the
region. It is a unix stream socket, not a `SOCK_SEQPACKET` one. A
request is one JSON object on one line, and so is its answer. The
requests are `status`, `opens`, `stats`, `datasets`, `revoke`, `scrub`
and the rest. A connection may carry many requests. `json.rs` is a small
reader and writer of its own, used instead of a dependency. `ops.rs`
holds one function per request.

## Contents

| file | what it holds |
| --- | --- |
| `lib.rs` | the crate's surface |
| `bin/tnlockd.rs` | the daemon: sockets, the housekeeping loop, signals |
| `bin/tnlockctl.rs` | the CLI: one subcommand per request |
| `handouts.rs` | tnlockd's side of the handout, and the peer checks |
| `memfd.rs` | the region as a memfd: made, sealed, checked, found again on restart |
| `ops.rs` | the JSON requests the daemon answers |
| `json.rs` | the JSON reader and writer |
| `api.rs`, `direct.rs` | the `tnl_*` calls, built in from the library's source |
| `datasets.rs` | counts per fsid from a walk of the region, and each fsid's dataset from the mount table |
| `watch.rs` | the watch on datasets that triggers a revoke |
| `scrub.rs` | tnlockd's side of the scrub: its pacing, its log with limits, the findings still open, the answer to `tnlockctl scrub`, and the log of the refusals in the contexts' rings |
| `settings.rs` | the library's `crates/direct/src/settings.rs`, built in, by whose rules tnlockd reads `[tnlock] scrub` from `/etc/tnlock.conf` |
| `maps.rs` | which processes map a region, from `/proc/<pid>/maps` |
| `sd.rs` | the service manager's side: notify and listen-fd, without libsystemd |

## Tests

```
cargo +1.100.0 test --release --offline -p tnl_tools
./build.sh                       # out/tnlockd, out/tnlockctl
```

Most of `tests/` runs the daemon as a child process and talks to it
over real sockets. Two tests take a region from another process. That
needs CAP_SYS_ADMIN for the `/proc/<pid>/map_files` open, or ptrace
rights over the holder for `pidfd_getfd`. Neither test skips without
it. `a_region_others_hold_or_map_is_found_and_taken` expects the region
back when the open is allowed. When it is not, the test expects a
refusal that names map_files. Each branch is checked against the
privilege. As a process that is not root,
`a_restart_without_the_store_takes_the_region_from_a_peer` checks that
tnlockd stays unready. tnlockd must also say which pid holds the region
it cannot take, and make no second region. The suite passes either way.
The tests that mount (`watch.rs`, and part of `datasets.rs`) need root
and skip without it. `scrub.rs` runs tnlockd with `TNL_TEST_SCRUB`, which
paces its scrub for tests, and `--config` on a file of its own. Its test
of the config file needs root, since the file must be root's, and skips
without it.
