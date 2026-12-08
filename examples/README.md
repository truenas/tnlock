# Examples

<!-- SPDX-License-Identifier: MIT -->

Small programs that use libtnlock as file servers do. Each one is
complete, says what happens as it goes, and exits 0 when every result
was the one the rules give.

| Example | What it shows |
|---|---|
| `c/basic.c` | attach, an open by name with share modes, a byte-range lock, I/O checks, unlock, close and detach |
| `c/lease_break.c` | a lease, the break that another server's open causes, the client's write-back and its ack |
| `c/delete_on_close.c` | delete on close, the path handed to whichever server closes last, and a directory that is not empty at its close (SPEC S3.5) |
| `c/status.c` | a listing of processes, sessions, opens and locks, as a status tool shows them |
| `rust/` | the flow of `basic.c` in Rust, through `tnlock-client` |

`c/example.h` holds what the C examples share: a file's id from its
descriptor, and names for results and caching states.

## How a server links and attaches

A server in C includes `<tnlock.h>` and links `-ltnlock`. The package
`libtnlock-dev` installs both. A server in Rust depends on
`tnlock-client` (`crates/client`), which links the same library.
Its build script reads `TNLOCK_LIB_DIR` for a library outside the
linker's paths.

A server attaches to the socket that tnlockd hands the region out on,
`/run/tnlock/region` on TrueNAS. The examples take that path as their
first argument, and a directory for their files as the second. A
process reads `/etc/tnlock.conf` once, at its first attach. There
`write_protect = no` in section `[tnlock]` turns the region's write
protection off (SPEC S10.8).

## Build and run

`./build.sh` builds the examples into `out/example_*`. It links them
against `out/libtnlock.so`, a link to the library under the name
`debian/rules` installs it by.

`examples/run.sh` starts a tnlockd in a private directory, runs every
example against it, and fails if one fails. `examples/run.sh
out/libtnl_null.so` must fail. Without CAP_SYS_PTRACE it skips
`example_lease_break`, whose break rings a doorbell in another process
(SPEC S10.5), and exits 77 if nothing failed. With `TNL_TEST_CONFIG`
naming a config file, the examples read that file instead of
`/etc/tnlock.conf`, through `out/tnl_test_config.so`
(`CONTRIBUTING.md`). To run one example by hand, against a tnlockd you
started:

```sh
out/tnlockd --memfd /dev/shm/tnl-mine/region &
LD_LIBRARY_PATH=out out/example_basic /dev/shm/tnl-mine/region /tmp
```

The region's directory must be private (SPEC S10.5). tnlockd makes it
with mode 0700 if it is missing.
