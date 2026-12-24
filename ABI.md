<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->
# ABI contract

This is what a consumer of `libtnlock.so.2` may rely on. The surface is
plain C. It has no callback into the caller's allocator, no C++ and no
variadic functions. C, Rust and other callers are all served the same
way.

What checks each claim:

| Check | What it pins |
| --- | --- |
| `crates/abi/src/lib.rs`, 26 `const assert!` blocks | the Rust `#[repr(C)]` types that the library and `tnlock-client` share, with 26 `size_of` and 49 `offset_of` checks. They are compile-time asserts, so every `cargo build` runs them. |
| `tests/abi/abi_test.c`, 73 `_Static_assert` (24 sizes, 49 offsets) | the same numbers as the C compiler lays them out. They fire when `tests/abi/build.sh` compiles `abi_test`. |
| `out/abi_test`, 42 cases | the boundary at run time: opens, grants, locks, records, events, reconnect, directory changes. |
| `tests/abi/version.sh` | a change of the public headers that breaks a caller raises `TNL_ABI_VERSION`. `tests/abi/version_test.sh` checks that it refuses such a change and lets an added call pass. |
| `tests/nm_check.sh` | every exported symbol begins with `tnl_`, and the exports are the names `debian/libtnlock2.symbols` lists, no more and no fewer. |
| `debian/libtnlock2.symbols`, 65 entries | the export list by name. `debian/rules` sets `DPKG_GENSYMBOLS_CHECK_LEVEL = 4`. So when the library gains or loses a symbol, the Debian build fails until the file records it. |

A claim below that nothing checks is marked NOT ENFORCED.

`build.sh` does not build `abi_test`. `check.sh` in
`.github/workflows/scripts` runs all of these but the Debian build, and
README.md lists the commands.

## Versioning

`TNL_ABI_VERSION` is 2.

A change that breaks a caller raises it. Such a change alters or removes
a call, a type or a constant of the public headers. A call, a type or a
constant that is only added breaks no caller, so it leaves the version
as it is.

No old form is kept. A call changes in place, and the callers in this
repository change with it. They are `tnlockd`, `tnlockctl`,
`tnlock-client`, the examples, the test suites and the benchmarks. A
caller elsewhere is built for one version, and it loads only the library
of that version.

`tests/abi/version.sh` compares the public headers with those of the
commit on master that the branch started from. It fails when a change
broke a caller and the version stayed. It reads only what the headers
declare. So a call that keeps its signature and comes to do something
else needs a raise too, which the check cannot see.

`crates/direct/build.rs` reads `#define TNL_ABI_VERSION` out of
`include/tnlock.h`, and makes the SONAME `libtnlock.so.N` from it. So a
raise always gives a new SONAME. The scripts that build, test and
package the library read the same line. These parts of the tree hold the
number in their names or their text, and a raise changes each of them.

- The files `debian/libtnlockN.*`, and the package `libtnlockN` in
  `debian/control`.
- The version of the crate `tnlock-client`, which is 0.N.0, in its
  `Cargo.toml` and in the lock files of `crates/client` and
  `examples/rust`.
- This document, `README.md`, `crates/README.md`,
  `crates/direct/README.md` and `docs/ARCHITECTURE.DAEMON.md`.

`readelf -d` on the built library shows the SONAME, and
`dpkg-gensymbols -c4` against `debian/libtnlock2.symbols` checks it in
the Debian build.

Two structs carry `size`, `tnl_config` and `tnl_stats`. So the library
can tell how much of the struct the caller has (SPEC S10.1, S11.4).

## The opaque context

`tnl_ctx` is an opaque incomplete type. Its size is not part of the
ABI. Hold it only as a pointer.

`tnl_attach()` allocates it and `tnl_detach()` releases it. The caller
never calls `free()` on it, and never allocates one itself.

## Layout-fixed types

Twenty-one types cross the boundary from the public headers. From
`include/tnlock.h`: `tnl_fileid`, `tnl_key`, `tnl_datum`, `tnl_config`,
`tnl_open_req` with the three members of its union (`struct
tnl_smb2_open`, `struct tnl_nfs4_open`, `struct tnl_local_open`),
`tnl_open_res`, `tnl_close_res`, `tnl_reconnect_res`, `tnl_lock_req`,
`tnl_file_info`, `tnl_event`. From `include/tnlock_iter.h`, which
includes `tnlock.h` and holds the listing calls: `tnl_cursor`,
`tnl_open_info`, `tnl_grant_info`, `tnl_lock_info`, `tnl_file_list`,
`tnl_rec_info`, `tnl_proc_info`. A `tnl_datum` is `len` bytes at `data`,
with a 64-bit length. It carries the blob, path, tag and owner data of
an open request, the path of a close's result, and the path, tags, owner
data and record values of the listings. It also carries the bytes that
`tnl_stream_hash()`, `tnl_name_key()`, `tnl_open_below()`,
`tnl_open_set_path()`, `tnl_path_moved()`, `tnl_path_moving()`,
`tnl_open_set_tag()`, `tnl_set_tag()`, `tnl_rec_put()` and
`tnl_rec_put_file()` take by value. The union of `tnl_open_req` holds
the member that `kind` names. Its size is its largest member's, 48
bytes.

Three more come from `include/tnlock_private.h`: `tnl_revoke_res`,
`tnl_table_stats` and `tnl_stats`. They are not installed, and not part
of this ABI. See "The private header" below.

All are C layout and naturally aligned. A Rust consumer uses
`#[repr(C)]`.

No type holds a bitfield, a `bool` or an enum-typed field. A grep over
the three headers shows this. A yes or no is a `tnl_bool`, which is a
`uint32_t`. `TNL_FALSE` (0) is no, and anything else is yes, `TNL_TRUE`
(1) among them. No parameter is a C `bool` either. The library is Rust,
where a `bool` that holds anything but 0 or 1 is undefined behaviour.
A caller may reach the library through a function pointer type of its
own.

### Padding

This holds for all twenty-four types, public and private:

- **No type has trailing padding.** For each, `sizeof` equals the
  offset of its last field plus that field's size.
- **No type has interior padding either.** For each, `sizeof` equals
  the sum of its fields' sizes, so the compiler inserts nothing. The
  structs keep it so with named `pad` fields. `tnl_fileid` has one
  after its 32-bit `gen`. `tnl_open_req` has four datums and no pad of
  its own. It is 200 bytes, with its union at offset 120 and
  `name_key`, `moves` and `owner_data` after it.

No check in the tree tests this directly. `cc -Wpadded -Werror` over
the three headers shows it, and so does a C program that prints, per
type, `sizeof`, the sum of `sizeof` over every field, and
`offsetof(last) + sizeof(last)`. What does stand is the pair of
assertion sets above. The C offsets and the Rust offsets are pinned to
the same numbers. So a layout difference between a consumer and the
library fails the ABI suite, for every type the sets cover, whether or
not the padding is named. Both sets cover all twenty-four types.

## The error space

Every function returns `int` unless its declaration says otherwise.
`tnl_name()` returns a pointer, `tnl_info()` a `uint32_t`,
`tnl_stream_hash()`, `tnl_name_key()` and `tnl_moves()` a `uint64_t`, and
`tnl_detach()` nothing.

- `0` is success (`TNL_OK`).
- A positive value is a protocol outcome. The set is the first `enum`
  in the header, `TNL_SHARING_VIOLATION` (1) to `TNL_BUSY` (16).
- A negative value is `-errno`.

The two ranges never overlap. So `rc < 0` always means a system
error, and `rc > 0` always means a protocol answer, except for the
calls below.

These calls do not follow this, and say so in the header:

- `tnl_event_fd()` returns a file descriptor, or `-errno`.
- `tnl_events()` returns the number of events it copied, or `-errno`.
- `tnl_maintain()` (private) returns the milliseconds until the next
  deadline it knows of, at most 1000, or `-errno`.
- The walks (`tnl_forall()`, `tnl_file_opens()`, `tnl_file_locks()`,
  `tnl_rec_forall()`, `tnl_proc_forall()`) return the callback's
  non-zero value when it stops them. That value may have either sign.

## Reserved fields

The `pad` fields and `tnl_config.flags` are reserved. **Write zero.**
The input ones are refused when they are not zero:

- `tnl_config.flags` and `tnl_config.pad`: `tnl_serve()` gives
  `-EINVAL`.
- The `pad` fields of an open request (`args.smb2.pad`, `args.local.pad`):
  the call gives `TNL_INVALID` (`crates/core/src/req.rs`).
- `tnl_fileid.pad`: every call that takes an id gives `TNL_INVALID`
  (SPEC S2.1), and `tnl_name_key()` gives a key of 0. If it were
  compared instead, an id whose pad was left unset would name another
  file. Its opens and locks would then miss those of the other servers,
  with no error.
- The other `pad` fields are in output structs, or are not read. The
  `TNL_EV_RETRY` of a name reservation names no file. Its `file` has
  the key in `ino` and a `pad` of 1 (S3.8).

Unknown values elsewhere **are** rejected with `TNL_INVALID`:

- a `kind` of `tnl_open_req` or `tnl_lock_req`, or a `kind` argument,
  that is not one of the constants the call takes;
- `tnl_open_req.flags` outside `TNL_OPEN_*`;
- an SMB2 `access` outside `TNL_ACC_VALID`, a `share` outside
  `TNL_READ | TNL_WRITE | TNL_DELETE`, and an `oplock` level that is not
  0x00, 0x01, 0x08, 0x09 or 0xff;
- NFS4 `share_access` and `share_deny` bits that RFC 8881 does not
  define, and a WANT value above CANCEL;
- a LOCAL `access` outside `TNL_READ | TNL_WRITE | TNL_DELETE`;
- `tnl_lock_req.flags` bits other than `TNL_LK_EXCL`, `TNL_LK_WAIT` and
  `TNL_LK_ALLOC`, the output bit `TNL_LK_MINE` included;
- unknown bits in the flags of `tnl_open_upgrade()`,
  `tnl_close_flags()`, `tnl_open_below()`, `tnl_path_moved()`,
  `tnl_rec_put()`, `tnl_forall()` and the private `tnl_fsid_revoke()`,
  and in the `what` of `tnl_break()` and `tnl_dir_change()`.

`tnl_name_key()` gives a key of 0 for unknown flags.

## Structs that carry their own size

`tnl_config` and `tnl_stats` begin with a `uint32_t size`. Set it to
`sizeof` the struct you compiled against.

- `tnl_config` (input): the library copies `min(size,
  sizeof(tnl_config))` bytes, so a shorter struct from an older build
  works. A `size` of 0 stands for the first 24 bytes, which end before
  the caps of SPEC S10.7. A `size` of 0 never stands for the library's
  own size, since a later version may grow that past what an older
  caller zeroed. Bytes past the fields the library knows must be 0. A
  byte there that is not, or a `size` over 4096, gives `-E2BIG`, as
  Linux's `copy_struct_from_user()` does. So a field that
  a newer caller sets is never dropped unseen. `cfg` itself may be NULL
  for all defaults.
- `tnl_stats` (output): `size` is the buffer's size on entry and the
  bytes filled on return. Nothing is written past it. A `size` below 8
  gives `-EINVAL`. Its last field, `n_refused`, counts the values of
  the region that calls refused (SPEC S11.4). A `size` of 1008, which
  stops short of that field, gets everything else.

## Memory ownership

The library allocates nothing the caller frees, and frees nothing the
caller allocated. The one allocation that crosses the boundary is the
context, paired with `tnl_detach()`.

Pointers in an input struct are borrowed only while the call runs. A
`blob`, `path`, `tag` or `owner_data` the caller passes is copied into
the region before the call returns.

Pointers in a listing row point into a buffer the library owns:
`tnl_open_info.path`, `.tag`, `.owner_tag` and `.owner_data`,
`tnl_lock_info.owner_tag`, `tnl_rec_info.val` and `.owner_tag`,
`tnl_proc_info.owner_tag`, and the `tnl_file_list` arrays. **They are
valid until the callback returns, and no longer.** Copy what you need.
The callback may call into tnlock on the same context while they are
live (S11.2). Doing so does not shorten their life. But the callback
must not detach that context.

`tnl_close_res.path`, which `tnl_close()` and `tnl_delete_take()` fill,
points into the context's own buffer. It is valid until the next call
through that context.

A NULL output pointer is accepted wherever the declaration says so,
and means "do not report this". A NULL input pointer where one is
required gives `-EINVAL`. A NULL `blob`, `path`, `tag` or `owner_data`
with a non-zero length gives `TNL_INVALID`.

`tnl_event_fd()` returns a descriptor the library owns. Poll it. Do not
read it, and do not close it.

## Threading

A context belongs to one thread at a time (S1.2). A thread that needs
a context of its own calls `tnl_attach()` again. All contexts of a
process share one owner identity (S1.1).

Two threads using one context at the same time is forbidden and **NOT
ENFORCED**. The context holds no thread id and nothing checks, so the
library will not detect it.

Separate contexts of one process, and contexts of different processes,
may be used at the same time with no lock of the caller's.

`tnl_detach()` releases that context. Its events go. The grants it is
home of move to another context, if one can take them (S4.4). The
opens and locks made through it belong to the process, and the
process's other contexts may still use them (S1.4). The last detach of
a process ends its owner (S1.5). That detach returns after the owner
has ended.

## Processes

The region is shared between processes by path. A process that dies
without detaching has its state reclaimed by the others within a
second (S1.6).

Only root and the region's owning user can reach it (S10.5).
`tnl_serve()`, `tnl_attach()` and the private `tnl_shutdown()` give
`-EPERM` when a user other than root and the caller could change the
region's directory or any directory above it. They give `-EINVAL` for a
path that is not absolute. A path is bytes, which need not be UTF-8.

## Fork

A `fork()` gives the child no usable context. Every call on an
inherited context returns `-ESTALE`. The one exception is
`tnl_detach()`, which frees the local memory and nothing else (S1.3).

The child attaches contexts of its own. It can call `tnl_attach()` and
`tnl_shutdown()` whatever its parent's other threads were doing when
it forked (S1.3).

The check is a generation counter. The library bumps it in the child
through a `pthread_atfork` handler, and every call compares it. So an
inherited context fails rather than corrupting its parent's state.
The conformance suite (`fork_stale`) and `out/abi_test`
(`fork_stale`) cover it. `out/tnl_fork` covers a fork while
another thread's last detach ends the owner.

## The private header

`include/tnlock_private.h` declares the calls of the daemon, the tools
and the tests: `tnl_shutdown()`, `tnl_maintain()`, `tnl_fsid_revoke()`
with `tnl_revoke_res` and `TNL_REVOKE_*`, `tnl_stats_get()` with
`tnl_stats` and `tnl_table_stats`, and `tnl_config_file()`. The last
names the config file to read in place of `/etc/tnlock.conf`, before
the process's first attach (SPEC S10.8), so that a test never changes
the file every process on the host reads. The header is for `tnlockd`,
`tnlockctl` and the test suites in this source. They ship with the
library and move with it.

- It is **not installed**. `debian/rules` installs `include/tnlock.h`
  and `include/tnlock_iter.h` only, and `debian/libtnlock-dev.install`
  lists those two.
- Its five calls **are** exported from the library, because a tool
  resolves them by name after `dlopen()`. `debian/libtnlock2.symbols`
  lists them.
- Nothing in it is covered by `TNL_ABI_VERSION`. A field may move or
  go without the version changing.
