# The crates

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

The workspace (`../Cargo.toml`) has four crates, and a fifth stands
apart. The library's crates use std, the `libc` crate, the pinned
`twox-hash` crate, for XXH3-64, and `truenas_ros` with only its
`configfile` feature, which reads `/etc/tnlock.conf`. The tools also
use the `mount` and `fanotify` features of `truenas_ros`, for the mount
table. `truenas_ros` brings the `bitflags` crate. All build with Rust
1.100.0 (`../build.sh`).

| Directory | Package | Kind | Builds |
|---|---|---|---|
| `abi/` | `tnl_abi` | library | nothing on its own: the C ABI's types, which the library and the client share |
| `core/` | `tnl_core` | library | nothing on its own: the engine the library and the tools use |
| `direct/` | `tnl_direct` | `cdylib` | `libtnl_direct.so`, installed as `libtnlock.so.1` |
| `tools/` | `tnl_tools` | library and two programs | `tnlockd` and `tnlockctl` |
| `client/` | `tnlock-client` | library, a workspace of its own | nothing on its own: the safe calls Rust servers make into `libtnlock.so` |

```
tnl_abi  <--  tnl_core  <--  tnl_direct   (path dependencies)
   ^             ^
   |             +------  tnl_tools   (a path dependency, and the C
   |                                   calls of direct/src compiled in)
   |
   +------  tnlock-client  -- links -->  libtnlock.so
```

The client links the built library, so it builds after the workspace,
by way of the Rust example (`../build.sh`). `../tests/client.sh`
checks it.

Each crate's README says what is in it:

- [`abi/README.md`](abi/README.md) — the C ABI's constants and
  layouts, and how they are held to the headers.
- [`client/README.md`](client/README.md) — the safe Rust calls: a
  context, errors, events and listings.
- [`core/README.md`](core/README.md) — the engine: the region's shape,
  how a change is made and undone, and what each module holds.
- [`direct/README.md`](direct/README.md) — the shipped library: the C
  ABI, the two paths a call can take, and how to check it.
- [`tools/README.md`](tools/README.md) — `tnlockd` and `tnlockctl`: the
  handout protocol on the wire and the JSON requests.

Two things hold across the workspace:

- `core/build.rs` makes the region format a digest of the engine's
  source and `abi/`'s, so builds of different engine code refuse each
  other's regions.
- `direct/build.rs` reads `#define TNL_ABI_VERSION` from
  `../include/tnlock.h` and sets the SONAME from it. `../ABI.md` says
  what the version covers.

Design documents: `../docs/ARCHITECTURE.md` lists them. The rules the
engine implements are in `../SPEC.md`, cited in the code by section.
