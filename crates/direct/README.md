# tnl_direct

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

The shipped library, `libtnlock.so.1`. It is the C ABI of
`include/tnlock.h`, `include/tnlock_iter.h` and the private
`include/tnlock_private.h`, over the `tnl_core` engine. It exports 65
functions and nothing else. A call runs in the caller's process, so
there is no daemon and no IPC on the call path. Write protection of
the region is on by default where the hardware has protection keys. A
process reads `/etc/tnlock.conf` once, at its first attach, which can
turn it off (SPEC S10.8).

The SONAME comes from `#define TNL_ABI_VERSION` in `include/tnlock.h`,
read by `build.rs`. `ABI.md` says what the version covers.

## A call

```
  caller's thread                        the region
        |                                     |
   tnl_open(ctx, req, res)                    |
        |                                     |
   +----v------------------+                  |
   | imp.rs: check the     |  a null request  |
   | caller's pointers;    |  is -EINVAL, a   |
   | core req.rs turns the |  bad field       |
   | kind's request into   |  TNL_INVALID     |
   | the engine's          |                  |
   +----+------------------+                  |
        |                                     |
        | stripe quiet?                       |
        +---- yes ---> take the lock, run it -+-> commit
        |                                     |
        +---- busy --> post to the mailbox ---+
                       and wait: the lock
                       holder runs it and
                       marks it done
```

Flat combining is the second path. On a busy stripe a caller writes its
request into its context's mailbox. Whichever process holds the lock
runs the queued requests, with the data already in its cache. A queued
request joins the combiner's open transaction on the stripe
(`Txn::nested`, `crates/core/src/engine.rs`). The combiner commits it,
together with the poster's mailbox state, before it runs the next one
(`run_posted`, `crates/core/src/combine.rs`). So a combiner that dies
leaves every request either done or not done. A poster whose request
was done takes the result. A poster whose request was rolled back, or
never run, finds its mailbox still posted and runs the request itself.

## Contents

| file | what it holds |
| --- | --- |
| `lib.rs` | the crate's surface and the safety contract for the C calls |
| `imp.rs` | 47 of the 65 entry points (serve and attach, opens and grants, name reservations, directory changes, deletes, locks, records, events): argument checks, the engine calls, results |
| `list.rs` | 17 more: the S11 calls (names and tags, the count of moves, listings, stats, housekeeping, revoke), the opens below a directory and the announced moves (S3.9) |
| `config.rs` | the last, `tnl_config_file()` for tests, and the one read of `/etc/tnlock.conf` per process (S10.8) |
| `settings.rs` | the rules by which `/etc/tnlock.conf` is read, with truenas_ros's `configfile`: a regular file of root's that others may not write, with no link in its path (S10.8) |

Each entry point that touches the region opens a write window first,
and a listing suspends it around each callback (S10.8,
`docs/ARCHITECTURE.md`, "The region's mapping"). The tools build
`imp.rs` and `list.rs` in too, but not `config.rs`. They read no
`write_protect`, so their windows stay closed. tnlockd builds
`settings.rs` in as well, to read `scrub` by the same rules
(ARCHITECTURE.DAEMON.md, "The scrub").

A listing hands each row to a caller's callback. It copies the caller
and the engine out of the context first. So the callback may make other
calls on that context while the listing runs, but must not detach it
(S11.2).

Every entry point that takes pointers is `unsafe` at the ABI boundary.
It takes the caller's pointers under the contract in the headers. The
two that take none, `tnl_name` and `tnl_info`, are safe functions. The
library makes the checks that the contract allows it to make. It does
not make the others, such as whether a non-null pointer is really
writable.

## Build and check

```
./build.sh                                   # out/libtnl_direct.so
./tests/nm_check.sh out/libtnl_direct.so  # tnl_* exports only
./tests/abi/build.sh && out/abi_test out/libtnl_direct.so
./tests/c/conform_all.sh out/libtnl_direct.so
```

`conform_all.sh` must pass against this library, and fail against
`out/libtnl_null.so`. That library is the control, a stub that answers
everything with success.
