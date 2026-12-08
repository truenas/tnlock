// SPDX-License-Identifier: LGPL-3.0-or-later
//! The region's format (layout::FORMAT) is a digest of this crate's source
//! and tnl_abi's. Builds of different engine code then refuse each other's
//! regions. Nobody keeps the number by hand. Sizes and offsets alone would
//! miss a new encoding of a word. The digest cuts each line at its first
//! `//` and makes blank space one space, so a block comment stays in it.

use std::path::{Path, PathBuf};
use twox_hash::XxHash3_64;

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> =
        std::fs::read_dir(dir).expect("src").map(|entry| entry.expect("src").path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// A file's code, with each line cut at its first `//` and blank space made
/// one space.
fn code(text: &str) -> String {
    let words: Vec<&str> = text
        .lines()
        .flat_map(|line| line.split("//").next().unwrap_or("").split_whitespace())
        .collect();
    words.join(" ")
}

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    // XXH3-64 over each file's name and code. tnl_abi's types are in the
    // region too, such as the file id in each file slot.
    let mut message = Vec::new();
    for (src, tag) in [(dir.join("src"), ""), (dir.join("../abi/src"), "abi/")] {
        println!("cargo:rerun-if-changed={}", src.display());
        let mut files = Vec::new();
        sources(&src, &mut files);
        for path in &files {
            let name = format!("{tag}{}", path.strip_prefix(&src).expect("src").to_string_lossy());
            let text = std::fs::read_to_string(path).expect("source");
            message.extend_from_slice(name.as_bytes());
            message.push(0);
            message.extend_from_slice(code(&text).as_bytes());
            message.push(0);
        }
    }
    let out = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("format.rs");
    let digest = XxHash3_64::oneshot(&message);
    let format = ((digest >> 32) ^ digest) as u32;
    std::fs::write(out, format!("pub const FORMAT: u32 = {:#010x};\n", format)).expect("format.rs");
}
