// SPDX-License-Identifier: MIT
//! Links libtnlock. libtnlock-dev installs libtnlock.so where the linker
//! looks. TNLOCK_LIB_DIR names another directory, such as one holding a
//! link to this tree's build (tests/client.sh).

fn main() {
    println!("cargo:rerun-if-env-changed=TNLOCK_LIB_DIR");
    if let Ok(dir) = std::env::var("TNLOCK_LIB_DIR") {
        println!("cargo:rustc-link-search=native={dir}");
    }
    println!("cargo:rustc-link-lib=dylib=tnlock");
}
