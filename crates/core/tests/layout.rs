// SPDX-License-Identifier: LGPL-3.0-or-later
//! A region's layout is stored in the region, and it alone places and
//! bounds every table, stripe and bucket array and the process slots. An
//! attach adopts the layout only if compute_layout gives it back from the
//! config it implies, so a layout changed anywhere is refused. The layout
//! comes from a copy of the fixed block whose checksum agrees, so these
//! tests write each changed layout with its checksum (fixed.rs).

use tnl_core::abi::*;
use tnl_core::layout::*;

mod common;

#[test]
fn a_layout_changed_anywhere_is_refused() {
    let dir = common::test_dir("layout");
    let path = &dir.path;
    let cfg = common::config(4096, 64, 200);
    let region = create_region(path, &cfg, false).expect("region");
    assert!(map_region(path).is_ok(), "the region as made does not map");
    let good = unsafe { read_block(region.base, region.len, BlockCopy::Header) }.fixed;
    // Only a writer that sets the checksum too, as tnlockd's repair does,
    // gets a changed layout past the checksum.
    let write_layout = |layout: Layout| {
        let fixed = Fixed { layout, ..good };
        unsafe { write_block(region.base, region.len, BlockCopy::Header, &fixed) };
    };
    type Change = (&'static str, Box<dyn Fn(&mut Layout)>);
    let changes: Vec<Change> = vec![
        (
            "a table's count",
            Box::new(|layout: &mut Layout| layout.tables[TABLE_OPEN].count = u32::MAX),
        ),
        (
            "a table's offset",
            Box::new(|layout: &mut Layout| layout.tables[TABLE_FILE].offset = 0x7000_0000_0000),
        ),
        (
            "a table's slot size",
            Box::new(|layout: &mut Layout| layout.tables[TABLE_LOCK].size *= 2),
        ),
        (
            "an overflowing size and count",
            Box::new(|layout: &mut Layout| {
                layout.tables[TABLE_OPEN].size = u32::MAX;
                layout.tables[TABLE_OPEN].count = u32::MAX;
            }),
        ),
        ("the process slots", Box::new(|layout: &mut Layout| layout.procs_offset += 64)),
        ("the process count", Box::new(|layout: &mut Layout| layout.max_procs = 0xffffd)),
        ("the stripes", Box::new(|layout: &mut Layout| layout.stripes_offset += 4096)),
        ("the file stripe count", Box::new(|layout: &mut Layout| layout.file_stripes *= 2)),
        ("the file buckets", Box::new(|layout: &mut Layout| layout.file_buckets_offset += 4096)),
        (
            "the file bucket mask",
            Box::new(|layout: &mut Layout| {
                layout.file_bucket_mask = layout.file_bucket_mask * 2 + 1
            }),
        ),
        (
            "the grant buckets",
            Box::new(|layout: &mut Layout| layout.grant_buckets_offset = layout.total),
        ),
        (
            "the cookie buckets",
            Box::new(|layout: &mut Layout| layout.cookie_buckets_offset -= 4096),
        ),
        (
            "the record buckets",
            Box::new(|layout: &mut Layout| layout.record_buckets_offset += 4096),
        ),
        ("the deadlines", Box::new(|layout: &mut Layout| layout.deadlines_offset = u64::MAX - 7)),
        ("the undo log size", Box::new(|layout: &mut Layout| layout.log_size = 1 << 30)),
    ];
    for (what, change) in &changes {
        let mut layout = good.layout;
        change(&mut layout);
        write_layout(layout);
        match map_region(path) {
            Err(err) => assert_eq!(err, -libc::EUCLEAN, "{}: refused with {}", what, err),
            Ok(_) => panic!("a layout with {} changed was adopted", what),
        }
        write_layout(good.layout);
        assert!(map_region(path).is_ok(), "the layout put back after {} does not map", what);
    }
    drop(region);
}

/// The second copy of the fixed block takes a section after the last
/// table, and no table moves for it. The offsets are written out as
/// numbers, so a change that moves a table or the process slots fails here.
#[test]
fn the_end_copy_moves_no_table() {
    type Expected = (u32, u32, u64, [u64; TABLES]);
    let expected: [Expected; 3] = [
        (
            4096,
            16,
            34639872,
            [
                212992, 1003520, 3104768, 3633152, 4161536, 6524928, 11247616, 11776000, 13877248,
                16048128, 28696576, 29749248,
            ],
        ),
        (
            64,
            4,
            8130560,
            [
                151552, 167936, 204800, 217088, 229376, 1044480, 1122304, 1134592, 1171456,
                2277376, 6668288, 6688768,
            ],
        ),
        (
            100000,
            300,
            667942912,
            [
                4800512, 24002560, 75206656, 88010752, 100814848, 140005376, 255209472, 268013568,
                319217664, 346705920, 555765760, 581369856,
            ],
        ),
    ];
    for (max_files, max_procs, tables_end, offsets) in expected {
        let cfg = Config {
            size: std::mem::size_of::<Config>() as u32,
            max_files,
            max_procs,
            ..Config::default()
        };
        let layout = compute_layout(&cfg);
        let found: Vec<u64> = layout.tables.iter().map(|table| table.offset).collect();
        assert_eq!(found, offsets, "max_files {}: a table moved", max_files);
        assert_eq!(layout.procs_offset, 57344, "max_files {}: the process slots moved", max_files);
        assert_eq!(
            fixed_copy_at(layout.total as usize) as u64,
            tables_end,
            "max_files {}: the end copy is not right after the last table",
            max_files
        );
        assert_eq!(layout.total, tables_end + FIXED_COPY_SECTION);
    }
}
