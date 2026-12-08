# tnl_abi

<!-- SPDX-License-Identifier: MIT -->

The C ABI of `include/tnlock.h`, `include/tnlock_iter.h` and
`include/tnlock_private.h` in Rust: its constants and its `#[repr(C)]`
structs. It has no code beyond small helpers on the types, and no
dependencies.

Two crates use it. `tnl_core` re-exports it as `tnl_core::abi`, and the
library implements the C calls with these types. `tnlock-client`
calls the library with the same types, so a Rust server and the library
cannot disagree about a layout.

The types sit in the region too, such as the file id in each file slot.
So `tnl_core`'s build script digests this crate's source into the
region's format, as it does its own (`layout::FORMAT`).

## Checking it

The compile-time asserts at the end of `src/lib.rs` pin each struct's
size and the offsets a mistake would move. `tests/abi/abi_test.c`
asserts the same numbers against the C compiler's layout of the
headers. Change a header, these types and both sets of numbers
together (`ABI.md`).
