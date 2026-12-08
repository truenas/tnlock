// SPDX-License-Identifier: LGPL-3.0-or-later
//! The library's SONAME is `libtnlock.so.N`, N being `TNL_ABI_VERSION` of
//! include/tnlock.h, so a new ABI is a new SONAME (and a new Debian
//! package) by construction. The file cargo writes keeps its name.

fn main() {
    let header = concat!(env!("CARGO_MANIFEST_DIR"), "/../../include/tnlock.h");
    println!("cargo:rerun-if-changed={}", header);
    let text = std::fs::read_to_string(header).expect("include/tnlock.h");
    let version: u32 = text
        .lines()
        .find_map(|l| l.strip_prefix("#define TNL_ABI_VERSION"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .expect("#define TNL_ABI_VERSION in include/tnlock.h");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libtnlock.so.{}", version);
}
