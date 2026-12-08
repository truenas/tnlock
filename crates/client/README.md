# tnlock-client

<!-- SPDX-License-Identifier: MIT -->

Safe Rust calls into libtnlock, for servers and other programs written
in Rust. It links the installed library, `libtnlock.so`, rather than
compiling the engine in. So every server on a node runs the one engine
that made the region, which an attach checks (the region's format). A
fix to the library ships without a rebuild of the servers.

## Using it

Depend on the crate by path or by git, with `libtnlock-dev` installed
for the linker. `TNLOCK_LIB_DIR` names another directory for it, such
as one holding a link to this tree's build.

```rust
use tnlock_client::{name_key, Ctx, Error, Kind, Open, Smb2Open};

let mut ctx = Ctx::attach("/run/tnlock/region")?;
// Read before the lookup that gives `file` and `path` (SPEC S11.1).
let moves = ctx.moves();
let key = name_key(&parent, name, 0);
let kind = Kind::Smb2(Smb2Open { access, share, ..Smb2Open::default() });
match ctx.open(&Open { client, path, name_key: key, moves, ..Open::new(kind, file) }) {
    Ok(opened) => { /* opened.handle, opened.granted */ }
    Err(Error::BreakPending { token, wait_ms, .. }) => {
        // Park the request until an EV_RETRY event names `token`, or
        // for `wait_ms` if it is not 0.
    }
    Err(Error::Moved) => { /* read ctx.moves() and look the name up again */ }
    Err(e) => { /* answer the client with e's status, e.code() */ }
}
```

- A `Ctx` is one thread's handle on the region. It is `Send` but not
  `Sync`, since any thread may use it but only one at a time (SPEC S1.2).
  So a tokio task can own one. Dropping it detaches.
- No request waits for a break. One that must wait fails with
  `Error::BreakPending` and a token, and the retry comes as an
  `EV_RETRY` event. An async server registers a duplicate of
  `Ctx::event_fd` with its reactor (tokio's `AsyncFd`), and on each wake
  takes the events with `Ctx::events` and a timeout of 0.
  `Ctx::token_wait` gives the deadline for a timer, for the case where a
  break times out instead. A lock with `LK_WAIT` that waits for another
  lock gets that lock's description in the error's `conflict`, which an
  NFS server sends back in LOCK4denied (SPEC S7.7).
- The crate does no I/O on the files the servers serve (SPEC S1.7). The
  server makes each `FileId` from its own stat: statfs's `f_fsid`, the
  inode, and the generation (statx `STATX_GEN`, or the
  `FS_IOC_GETVERSION` ioctl).
- An open of a file that the server found by name passes the name's
  key, so that it waits while another context creates that name (SPEC
  S3.8). It also passes the count of moves that the server read before
  its lookup. A rename that took the path after the lookup then gives
  `Error::Moved` (SPEC S11.1).
- A listing calls a closure with a view of each entry, which lives only
  through the call. The closure returns `ControlFlow::Break` to stop. A
  panic in it stops the walk and comes back to the caller.
- tnlock counts nothing per client or user (SPEC S10.7). A server that
  must limit what one client holds, such as its opens, locks or records,
  counts that itself and refuses the request before it calls the crate.

`examples/rust` is a whole program that uses it.

## Modules

| file | what it holds |
| --- | --- |
| `src/lib.rs` | `Ctx` and its calls, `Open` and `Kind`, `Error`, and the ABI's types and constants, re-exported from `tnl_abi` |
| `src/list.rs` | the listing walks and their views |
| `src/ffi.rs` | the C calls, as the library exports them |
| `build.rs` | links `libtnlock` |

## Checking it

`tests/client.sh [lib.so]` runs `cargo fmt --check`, clippy and the
tests in `tests/client.rs` against a library build,
`out/libtnl_direct.so` by default. It checks the Rust example's
format and lints too. Each test makes a region of its own with `serve`.
The suite must fail on `out/libtnl_null.so`.
