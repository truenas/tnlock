// SPDX-License-Identifier: LGPL-3.0-or-later
//! The shared region holds a header, process slots, stripes, buckets and
//! slot tables. Undo logs live in context slots. Slot 0 is never used, so 0
//! means "none" in every link, and zeroed memory is empty.

use crate::abi::{
    Config, Event, FileId, Key, BLOB_MAX, ID_WORDS, OWNER_DATA_MAX, OWNER_TAG_MAX, PATH_MAX,
};
pub use crate::fixed::*;
use crate::lock::RLock;
use crate::records::RecKey;
use crate::sys::errno;
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering, Ordering::*};

/// A slot field wider than one atomic. It is read and written under the
/// lock that covers its slot. For a file, open, grant, lock, name or blob
/// field, that is the file's stripe. A cookie field is under the cookie's
/// stripe, and a record field under the record's (engine.rs `cookie_place`,
/// `rec_place`). A waiter's `event` is under its context's inbox lock once
/// the node is queued (events.rs, unread.rs). A new node's `event` is
/// written under the stripe that allocated it, before the commit that
/// publishes the node.
///
/// It cannot be a plain field. The slot is in memory that other processes
/// map, and a `&` to a plain field would forbid them to write it. It cannot
/// be an atomic either, because `FileId`, `Key` and the data arrays are
/// several words wide. So the bytes sit in an `UnsafeCell`, which says that
/// something else may be writing them. The covering lock makes this access
/// the only one.
///
/// The `unsafe` is here rather than at every caller. It claims only that
/// nothing else touches this one field, which the locking rules give. A `&mut`
/// to the whole slot would claim the same for every field, and the rules do not
/// give that, because `header.aux`, `header.gen` and `header.state` are read
/// without a lock by design (docs/ARCHITECTURE.CONCURRENCY.md).
#[repr(transparent)]
pub struct Wide<T: Copy>(UnsafeCell<T>);

impl<T: Copy> Wide<T> {
    /// The value. The caller holds the lock that covers this slot.
    #[inline]
    pub fn get(&self) -> T {
        unsafe { *self.0.get() }
    }
    /// Changes the value through `change`. This is the only correct way to
    /// change one field, because `w.get().field = v` compiles but writes to a
    /// temporary that is dropped at the end of the statement.
    #[inline]
    pub fn update(&self, change: impl FnOnce(&mut T)) {
        let mut value = self.get();
        change(&mut value);
        self.set(value);
    }

    /// Replaces the value. The caller holds the lock that covers this slot.
    #[inline]
    pub fn set(&self, value: T) {
        unsafe { *self.0.get() = value }
    }
    /// The bytes themselves, for a caller that reads or writes part of a
    /// data array rather than the whole field.
    #[inline]
    pub fn as_ptr(&self) -> *mut T {
        self.0.get()
    }
}

/// A byte payload's writes copy through the pointer and form no reference,
/// so a concurrent reader sees torn bytes, never undefined behaviour.
/// Reads hand out a shared slice, which is sound because every write site
/// holds the slot's stripe lock.
impl<const N: usize> Wide<[u8; N]> {
    #[inline]
    pub fn bytes(&self) -> &[u8; N] {
        unsafe { &*self.0.get() }
    }

    /// Copies `src` to offset `at`. Panics if it does not fit.
    #[inline]
    pub fn write_at(&self, at: usize, src: &[u8]) {
        assert!(at + src.len() <= N);
        unsafe {
            std::ptr::copy_nonoverlapping(
                src.as_ptr(),
                (self.0.get() as *mut u8).add(at),
                src.len(),
            )
        }
    }
}

// A region is shared between processes by design. The locking rules, not
// the type, keep one writer at a time.
unsafe impl<T: Copy> Sync for Wide<T> {}
unsafe impl<T: Copy> Send for Wide<T> {}

impl<T: Copy + Default> Default for Wide<T> {
    fn default() -> Self {
        Wide(UnsafeCell::new(T::default()))
    }
}

pub const MAGIC: u64 = 0x544e_4c4f_434b_3031; // "TNLOCK01"

// The region's format, `FORMAT`, is a digest of the engine's source
// (build.rs). The digest cuts each line at its first `//` and makes blank
// space one space, so a block comment stays in it. An attach refuses a
// region of another build's format.
include!(concat!(env!("OUT_DIR"), "/format.rs"));

/// A handle (S1.4) holds the open's slot in its low HANDLE_OPEN_BITS. The
/// next HANDLE_GEN_BITS hold the low bits of the open slot's generation,
/// and the top HANDLE_FILE_BITS hold its file's slot (opens.rs
/// `make_handle`). So the I/O check finds both slots without a load. The
/// tables are sized so the slot numbers fit, with at most MAX_FILES files
/// and twice that many opens.
pub const HANDLE_OPEN_BITS: u32 = 22;
pub const HANDLE_FILE_BITS: u32 = 21;
pub const HANDLE_GEN_BITS: u32 = u64::BITS - HANDLE_OPEN_BITS - HANDLE_FILE_BITS;
pub const HANDLE_GEN_MASK: u32 = (1 << HANDLE_GEN_BITS) - 1;
/// The most files a region holds. `max_files` is clamped to it.
pub const MAX_FILES: u64 = (1 << HANDLE_FILE_BITS) - 1;
// The open table holds 2 * max_files + 1 slots.
const _: () = assert!(2 * MAX_FILES < 1 << HANDLE_OPEN_BITS);
pub const SHARDS: usize = 64;
pub const LOG_SIZE: u32 = 65536;

/// A region's sizes when its config leaves them 0 (tnl_config).
pub const DEFAULT_MAX_FILES: u64 = 1 << 20;
pub const DEFAULT_MAX_PROCS: u64 = 4096;
/// S4.6, MS-SMB2 <248>: Windows waits 35000 ms for an ack.
pub const DEFAULT_BREAK_MS: u32 = 35000;
pub const DEFAULT_FILE_LOCKS: u32 = 65536;
pub const DEFAULT_FILE_STREAMS: u32 = 4096;

/// The fewest files a region holds, so that each file stripe has a bucket.
const MIN_FILES: u64 = 64;
/// The fewest processes a region holds.
const MIN_PROCS: u64 = 4;
/// File buckets per file stripe, and the bounds of the number of file
/// stripes.
const FILE_BUCKETS_PER_STRIPE: u64 = 64;
const FILE_STRIPES_MIN: u64 = 64;
const FILE_STRIPES_MAX: u64 = 4096;
/// The most buckets in a file's group, which holds its streams too.
const GROUP_MAX: u64 = 16;
/// Grant buckets per file stripe.
const GRANT_BUCKETS: u32 = 64;
/// Cookie and record buckets per stripe of their own, and the bounds of
/// the number of those stripes.
const SIDE_BUCKETS_PER_STRIPE: u64 = 256;
const SIDE_STRIPES_MIN: u64 = 16;
const SIDE_STRIPES_MAX: u64 = 1024;
/// Each part of the region starts at a multiple of this. It need not be
/// the page size, since the region is mapped whole.
pub(crate) const SECTION: u64 = 4096;
/// The spare waiter slots, kept for a burst.
const WAITER_SPARES: u64 = 4096;
/// Files per large record slot.
const FILES_PER_LARGE_RECORD: u64 = 16;
/// The spare large record slots.
const LARGE_RECORD_SPARES: u64 = 256;
/// Files per undo log block, which gives each file 2 KiB of undo.
const FILES_PER_LOG_BLOCK: u64 = 32;
/// The spare undo log blocks.
const LOG_BLOCK_SPARES: u64 = 64;
/// A large record slot's size is a multiple of this cache line, so each slot
/// starts on one.
const RECORD_ALIGN: u64 = 64;
/// The bytes of a bucket, which holds the index of its chain's first slot.
const BUCKET_SIZE: u64 = std::mem::size_of::<AtomicU32>() as u64;
/// The liveness lock of process slot `proc` is on byte LIVE_BASE + `proc` of
/// the region file.
pub const LIVE_BASE: u64 = 1 << 40;
/// Lock words and cleaner claims hold an identity. It is a process slot in
/// the low bits, and for the cleanup slot its generation above (procs.rs).
pub const ID_SHIFT: u32 = 20;
pub const ID_SLOT: u32 = (1 << ID_SHIFT) - 1;
pub const ID_GEN: u32 = (1 << (u32::BITS - ID_SHIFT)) - 1;

pub const TABLE_FILE: usize = 0;
pub const TABLE_OPEN: usize = 1;
pub const TABLE_GRANT: usize = 2;
pub const TABLE_LOCK: usize = 3;
pub const TABLE_WAITER: usize = 4;
pub const TABLE_BLOB: usize = 5;
pub const TABLE_COOKIE: usize = 6;
pub const TABLE_RECORDS_SMALL: usize = 7;
pub const TABLE_RECORDS_LARGE: usize = 8;
/// Continuations of undo logs that outgrow their 64 KiB (LogBlock).
pub const TABLE_LOG_BLOCK: usize = 9;
/// Opens' paths and tags (NameSlot, S11.1).
pub const TABLE_NAME: usize = 10;
pub const TABLE_CTX: usize = 11;
pub const TABLES: usize = 12;

/// The tables' names in stats (S11.4).
pub const TABLE_NAMES: [&str; TABLES] = [
    "files",
    "opens",
    "grants",
    "locks",
    "waiters",
    "blobs",
    "cookies",
    "records",
    "records_large",
    "undo_blocks",
    "names",
    "contexts",
];

/// Counters per context, in `CtxLocal::counters`, summed by stats (S11.4).
pub const COUNT_OPENS: usize = 0;
pub const COUNT_CLOSES: usize = 1;
pub const COUNT_BREAKS: usize = 2;
pub const COUNT_ACKS: usize = 3;
pub const COUNT_TIMEOUTS: usize = 4;
pub const COUNT_ORPHANED: usize = 5;
pub const COUNT_RECLAIMED: usize = 6;
pub const COUNT_PURGED: usize = 7;
pub const COUNT_REAPED: usize = 8;
pub const COUNT_RING_FAILS: usize = 9;
/// Values in the region that a call refused and stepped over (refusals.rs).
pub const COUNT_REFUSED: usize = 10;
pub const COUNTERS: usize = 11;

/// The most value bytes a small record slot holds. With its header, the
/// slot is 512 bytes.
pub const RECS_MAX: usize = 440;

/// Free slots a context caches per table. With them, most allocations take
/// no lock and no atomic read-modify-write.
pub const CACHE_SLOTS: usize = 16;
pub const CACHED_TABLES: usize = TABLE_CTX;

/// A context's own words. Only the thread that runs the context's transactions
/// uses `held_stripe` and the slot cache. A drain empties the cache when the
/// context ends or is attached again (alloc.rs `cache_drain`). Stats read
/// `counters` from any process, and ringers read `bell`. Cached slots are
/// `cache[table][..cache_len[table]]`, as `index << 32 | gen`. An entry is
/// valid while its slot has that generation and the state `SLOT_CACHED`
/// (alloc.rs). The block is 4 KiB long, so that the logs and mailbox after it
/// keep their offsets within a 4 KiB page. Moving them by 1 KiB slows the
/// lock path through 4K aliasing.
#[repr(C)]
pub struct CtxLocal {
    pub held_stripe: AtomicU32,
    pub cache_len: [AtomicU32; CACHED_TABLES],
    pub cache: [[AtomicU64; CACHE_SLOTS]; CACHED_TABLES],
    /// The counters (COUNT_*). The context's thread writes them, and stats read
    /// them from any process. They stay in the slot from one context to the
    /// next, so they only grow.
    pub counters: [AtomicU64; COUNTERS],
    pub bell: BellAddr,
    pub refusals: Refusals,
    pub _pad: [u64; 300],
}

/// The entries of a context slot's ring of refusals.
pub const REFUSAL_RING: usize = 16;

/// The latest refusals of a context slot's contexts (refusals.rs). Only the
/// thread that runs the context's transactions writes them, and tnlockd
/// reads them from its own process.
#[repr(C)]
pub struct Refusals {
    /// The entries written so far. Entry `number` is in
    /// `ring[number % REFUSAL_RING]` until entry `number + REFUSAL_RING`
    /// takes its place. The writer fills an entry before its Release store
    /// of this count.
    pub written: AtomicU64,
    pub ring: [AtomicU64; REFUSAL_RING],
}

/// Where a context's doorbell is, an eventfd of its owner's process
/// (bell.rs). The context's attach writes it, and its end clears it.
#[repr(C)]
pub struct BellAddr {
    /// The owner's process id, or 0 for no doorbell.
    pub pid: AtomicU32,
    /// The eventfd's descriptor number in that process.
    pub fd: AtomicU32,
    /// The eventfd's id in that process's /proc/<pid>/fdinfo, which a ringer
    /// checks.
    pub id: AtomicU32,
    pub _pad: u32,
}

const _: () = assert!(std::mem::size_of::<CtxLocal>() == 4096);

/// In every table but contexts, a slot's generation and state are read and
/// written together as one 8-byte word, through `gen_state` and the methods
/// below, because the allocator moves both in one step. Rust's memory model
/// makes atomic accesses of different sizes to the same bytes undefined when
/// they race and one of them writes. Context slots have no 8-byte access, so
/// they use `gen` and `state` alone. So does check.rs, which runs while
/// nothing else does.
#[repr(C, align(8))]
pub struct SlotHdr {
    pub gen: AtomicU32,
    pub state: AtomicU32,
    pub next_free: AtomicU32,
    /// The table's own word, outside undo images. For an open it is the NT
    /// access mask. For a file it counts the locks that the I/O check must
    /// see (FileSlot).
    pub aux: AtomicU32,
}

impl SlotHdr {
    /// The generation and the state as one word (`pack`), so one atomic
    /// step moves both (alloc.rs).
    #[inline]
    pub fn gen_state(&self) -> &AtomicU64 {
        unsafe { &*(self as *const SlotHdr as *const AtomicU64) }
    }

    /// The generation, read with the state in one load.
    #[inline]
    pub fn load_gen(&self, order: Ordering) -> u32 {
        self.gen_state().load(order) as u32
    }

    /// The state, read with the generation in one load.
    #[inline]
    pub fn load_state(&self, order: Ordering) -> u32 {
        (self.gen_state().load(order) >> 32) as u32
    }

    #[inline]
    pub fn load_gen_state(&self, order: Ordering) -> (u32, u32) {
        let word = self.gen_state().load(order);
        (word as u32, (word >> 32) as u32)
    }

    #[inline]
    pub fn store_gen_state(&self, gen: u32, state: u32, order: Ordering) {
        self.gen_state().store(pack(gen, state), order);
    }
}

/// A slot a transaction may log. Undo images leave out its header
/// (`Txn::touch`). The generation and state there are the allocator's.
/// A repair that runs twice must not bring back a generation that the
/// first run moved on (core/tests/recovery.rs).
///
/// # Safety
///
/// The type is `#[repr(C)]` and starts with its `SlotHdr`, field `header`. Its
/// fields end at `END`, past the header and within the type. Those before
/// `START` never change while the slot is in use.
pub unsafe trait Journalled {
    /// Where its logged fields start. It is the end of the header, or past
    /// the fields set only when the slot is made, which need no image
    /// because a transaction that makes a slot is undone by freeing it. A
    /// slot freed in a transaction is not reused before the commit
    /// (Txn::free).
    const START: usize = std::mem::size_of::<SlotHdr>();
    /// Where its fields end. A touch logs from `START` to here, not the
    /// padding after.
    const END: usize;
}

macro_rules! journalled {
    ($($t:ty $(: $end:expr)? $(; from $start:expr)?),* $(,)?) => {$(
        unsafe impl Journalled for $t {
            $(const START: usize = $start;)?
            const END: usize = { let _end = std::mem::size_of::<$t>(); $(let _end = $end;)? _end };
        }
        const _: () = assert!(
            std::mem::offset_of!($t, header) == 0
                && <$t as Journalled>::START >= std::mem::size_of::<SlotHdr>()
                && <$t as Journalled>::END > <$t as Journalled>::START
        );
        const _: () = assert!(<$t as Journalled>::END <= std::mem::size_of::<$t>());
    )*};
}

journalled!(
    // The id is set once, when the slot is made (files.rs create_file).
    FileSlot: std::mem::offset_of!(FileSlot, _pad); from std::mem::offset_of!(FileSlot, next),
    OpenSlot: std::mem::offset_of!(OpenSlot, list_pos),
    GrantSlot: std::mem::offset_of!(GrantSlot, unread),
    LockSlot,
    WaiterSlot: std::mem::offset_of!(WaiterSlot, _pad),
    BlobSlot,
    CookieSlot,
    RecHdr,
    NameSlot,
);

/// A field that some callers load without the lock that covers it, as its
/// offset in its record and the width of those loads. A rollback writes
/// such a field back with one atomic store of that width (engine.rs
/// `restore`). A plain copy would race those loads, and so would an atomic
/// store of another width over the same bytes.
#[derive(Clone, Copy, Debug)]
pub struct Raced {
    pub at: usize,
    pub width: usize,
}

/// The `Raced` of field `$field` of `$record`, which is a `$atomic` and is
/// loaded whole.
macro_rules! raced {
    ($record:ty, $($field:ident).+ : $atomic:ty) => {{
        let _: fn(&$record) -> &$atomic = |record| &record.$($field).+;
        Raced {
            at: std::mem::offset_of!($record, $($field).+),
            width: std::mem::size_of::<$atomic>(),
        }
    }};
}

/// Are `fields` in order and apart, as `restore` walks them?
const fn in_order(fields: &[Raced]) -> bool {
    let mut i = 1;
    while i < fields.len() {
        if fields[i - 1].at + fields[i - 1].width > fields[i].at {
            return false;
        }
        i += 1;
    }
    true
}

impl FileSlot {
    /// `file_stripe` reads `bucket` through any handle.
    pub const RACED: &'static [Raced] = &[raced!(FileSlot, bucket: AtomicU32)];
}

impl OpenSlot {
    /// `my_open` and `io_fast` read the owner pair, which is one word, and
    /// `file`. Stats and the end of grace read the state and stamps first,
    /// and the cookie index reads the flags, cookie and state under the
    /// cookie's lock alone.
    pub const RACED: &'static [Raced] = &[
        Raced {
            at: std::mem::offset_of!(OpenSlot, owner),
            width: std::mem::size_of::<AtomicU64>(),
        },
        raced!(OpenSlot, file: AtomicU32),
        raced!(OpenSlot, attaches_before: AtomicU32),
        raced!(OpenSlot, flags: AtomicU8),
        raced!(OpenSlot, open_state: AtomicU8),
        raced!(OpenSlot, orphan_since: AtomicU64),
        raced!(OpenSlot, cookie: AtomicU64),
    ];
}

impl GrantSlot {
    /// An owner's end, stats and the end of grace read these before they
    /// lock, or without locking.
    pub const RACED: &'static [Raced] = &[
        raced!(GrantSlot, file: AtomicU32),
        raced!(GrantSlot, state: AtomicU32),
        raced!(GrantSlot, flags: AtomicU32),
        raced!(GrantSlot, home: AtomicU32),
        raced!(GrantSlot, home_gen: AtomicU32),
        raced!(GrantSlot, attaches_before: AtomicU32),
    ];
}

impl WaiterSlot {
    /// An owner's end, stats and tnl_token_wait read these before they lock,
    /// and a stale unread link reads them under another stripe's lock.
    pub const RACED: &'static [Raced] = &[
        raced!(WaiterSlot, file: AtomicU32),
        raced!(WaiterSlot, ctx: AtomicU32),
        raced!(WaiterSlot, ctx_gen: AtomicU32),
        raced!(WaiterSlot, kind: AtomicU32),
    ];
}

impl RecHdr {
    /// An owner's end reads these before it locks (`rec_reap`).
    pub const RACED: &'static [Raced] = &[
        raced!(RecHdr, kind: AtomicU32),
        raced!(RecHdr, namespace: AtomicU32),
        raced!(RecHdr, owner: AtomicU32),
        raced!(RecHdr, owner_gen: AtomicU32),
    ];
}

impl CtxSlot {
    /// A poster spins on its mailbox's state, which its combiner logs.
    pub const RACED: &'static [Raced] = &[raced!(CtxSlot, mbox.state: AtomicU32)];
}

impl Stripe {
    /// An open with a name key and a directory change read these to skip
    /// the lock.
    pub const RACED: &'static [Raced] =
        &[raced!(Stripe, reserved_count: AtomicU32), raced!(Stripe, dir_grant_count: AtomicU32)];
}

impl RenameHold {
    /// A hold's end reads `marked` before it locks.
    pub const RACED: &'static [Raced] = &[raced!(RenameHold, marked: AtomicU32)];
}

impl Announced {
    /// An announcer looks for its own moves without the lock.
    pub const RACED: &'static [Raced] = &[raced!(Announced, owner: AtomicU64)];
}

/// A bucket head, which walks read without the lock to skip an empty chain.
const WORD_RACED: [Raced; 1] = [Raced { at: 0, width: std::mem::size_of::<AtomicU32>() }];
/// A stripe's deadline, which the expiry pass reads without the lock.
const DEADLINE_RACED: [Raced; 1] = [Raced { at: 0, width: std::mem::size_of::<AtomicU64>() }];

const _: () = assert!(
    in_order(FileSlot::RACED)
        && in_order(OpenSlot::RACED)
        && in_order(GrantSlot::RACED)
        && in_order(WaiterSlot::RACED)
        && in_order(RecHdr::RACED)
        && in_order(CtxSlot::RACED)
        && in_order(Stripe::RACED)
        && in_order(RenameHold::RACED)
        && in_order(Announced::RACED)
);

/// Records of one type that lie one after another in the region, from
/// `start` to `end`, `size` bytes each, and the fields of each that callers
/// load without the lock.
#[derive(Clone, Copy, Debug)]
pub struct RacedRun {
    pub start: usize,
    pub end: usize,
    pub size: usize,
    pub fields: &'static [Raced],
}

impl Layout {
    /// The run of records that holds region offset `at`, if a transaction
    /// may log a field of them that callers load without the lock.
    pub fn raced_run(&self, at: usize) -> Option<RacedRun> {
        let run = |start: u64, count: u64, size: usize, fields: &'static [Raced]| RacedRun {
            start: start as usize,
            end: start as usize + count as usize * size,
            size,
            fields,
        };
        let table = |table: usize, fields: &'static [Raced]| {
            let table_layout = &self.tables[table];
            run(table_layout.offset, table_layout.count as u64, table_layout.size as usize, fields)
        };
        let stripes = (self.file_stripes + self.cookie_stripes + self.record_stripes) as u64;
        let word = std::mem::size_of::<AtomicU32>();
        [
            table(TABLE_FILE, FileSlot::RACED),
            table(TABLE_OPEN, OpenSlot::RACED),
            table(TABLE_GRANT, GrantSlot::RACED),
            table(TABLE_WAITER, WaiterSlot::RACED),
            table(TABLE_RECORDS_SMALL, RecHdr::RACED),
            table(TABLE_RECORDS_LARGE, RecHdr::RACED),
            table(TABLE_CTX, CtxSlot::RACED),
            run(self.stripes_offset, stripes, std::mem::size_of::<Stripe>(), Stripe::RACED),
            run(
                self.deadlines_offset,
                self.file_stripes as u64,
                std::mem::size_of::<AtomicU64>(),
                &DEADLINE_RACED,
            ),
            run(self.file_buckets_offset, self.file_bucket_mask as u64 + 1, word, &WORD_RACED),
            run(
                self.grant_buckets_offset,
                self.file_stripes as u64 * self.grant_buckets as u64,
                word,
                &WORD_RACED,
            ),
            run(self.cookie_buckets_offset, self.cookie_bucket_mask as u64 + 1, word, &WORD_RACED),
            run(self.record_buckets_offset, self.record_bucket_mask as u64 + 1, word, &WORD_RACED),
            run(
                std::mem::offset_of!(Header, renames) as u64,
                MAX_RENAME_HOLDS as u64,
                std::mem::size_of::<RenameHold>(),
                RenameHold::RACED,
            ),
            run(
                std::mem::offset_of!(Header, announced) as u64,
                MAX_ANNOUNCED as u64,
                std::mem::size_of::<Announced>(),
                Announced::RACED,
            ),
        ]
        .into_iter()
        .find(|raced_run| (raced_run.start..raced_run.end).contains(&at))
    }

    /// Does an undo image of `len` bytes at region offset `off` lie in one
    /// slot, past the generation, state and free-list link that the
    /// allocator writes, or outside the tables? Every image that a
    /// transaction logs does. One of them is an open's access mask, which is
    /// its header's own word (`aux`). A forged image could otherwise write a
    /// generation and state byte by byte, which the allocator changes by
    /// compare-and-swap.
    pub fn image_fits(&self, off: usize, len: usize) -> bool {
        const ALLOCATOR_WORDS: usize = std::mem::offset_of!(SlotHdr, aux);
        let end = off.saturating_add(len);
        len == 0
            || self.tables.iter().all(|table| {
                let (start, size) = (table.offset as usize, table.size as usize);
                if end <= start || off >= start + size * table.count as usize {
                    return true;
                }
                let slot = off.saturating_sub(start) / size * size + start;
                off >= slot + ALLOCATOR_WORDS && end <= slot + size
            })
    }
}

#[inline]
pub const fn pack(gen: u32, state: u32) -> u64 {
    gen as u64 | (state as u64) << 32
}

// `pack` and `Caller::owner_pair` put the first of two 4-byte fields in the low
// half of the word that `SlotHdr::gen_state` and `OpenSlot::owner_pair` read,
// which is where a little-endian machine keeps it.
const _: () = assert!(cfg!(target_endian = "little"));

/// A slot on a shard's free list, or past the table's high-water mark.
pub const SLOT_FREE: u32 = 0;
pub const SLOT_USED: u32 = 1;
/// A slot in a context's cache, whose entry names its generation
/// (alloc.rs).
pub const SLOT_CACHED: u32 = 1 << 31;
/// A slot being put on a shard's free list, as `SLOT_PUSHING | shard`.
pub const SLOT_PUSHING: u32 = 1 << 30;

/// The rights of an open that share modes see, which are read, write and
/// delete access (S3.1).
pub const ACCESS_KINDS: usize = 3;
/// Each access kind's index in a file slot's `with_access` and
/// `not_sharing`, which is the position of its share-mode bit.
pub const READ_INDEX: usize = crate::abi::TNL_READ.trailing_zeros() as usize;
pub const WRITE_INDEX: usize = crate::abi::TNL_WRITE.trailing_zeros() as usize;
pub const DELETE_INDEX: usize = crate::abi::TNL_DELETE.trailing_zeros() as usize;

/// A file with state. The first two cache lines hold what calls read and
/// change. They include the bucket, which gives a handle's call its stripe
/// without hashing the id. The third holds what recalls and deletes need.
#[repr(C, align(64))]
pub struct FileSlot {
    pub header: SlotHdr,
    pub id: Wide<FileId>,
    pub next: AtomicU32,
    pub flags: AtomicU32,
    /// At or before the next break timeout, hold end or orphan expiry, or 0
    /// for none.
    pub deadline: AtomicU64,
    /// Its locks, as its transactions see them. The I/O check (S7.8) reads
    /// `header.aux` instead, without the lock. A new lock raises that count at
    /// once, and a gone one lowers it only at its commit. So it is never
    /// below the committed locks, and crashes leave it above them
    /// (Engine::io_locks).
    pub lock_count: AtomicU32,
    pub open_count: AtomicU32,
    pub orphan_count: AtomicU32,
    pub grant_count: AtomicU32,
    pub waiter_count: AtomicU32,
    pub breaking_count: AtomicU32,
    pub write_grant_count: AtomicU32,
    /// The file's bucket, `file_place(id).0`, set when the file is made.
    pub bucket: AtomicU32,
    pub opens: AtomicU32,
    pub grants: AtomicU32,
    pub locks: AtomicU32,
    pub waiters: AtomicU32,
    /// For each of read, write and delete, the opens with that access and
    /// the opens not sharing it. An open with none of the three, such as an
    /// attribute open, counts in neither (S3.2, S3.3, files.rs `count_open`).
    pub with_access: [AtomicU32; ACCESS_KINDS],
    pub not_sharing: [AtomicU32; ACCESS_KINDS],
    pub delete_cookie: AtomicU64,
    pub recall_count: AtomicU32,
    /// While the file is delete pending, a TABLE_NAME chain with the setter's
    /// path, or 0 (S3.5).
    pub delete_path: AtomicU32,
    /// Its orphan grants (S6.8). `orphan_count` counts only orphan opens.
    pub orphan_grant_count: AtomicU32,
    /// Its I/O opens (S3.7), whose bytes new Windows locks wait for (RFC
    /// 8881 9.1.2). It is on the line that every transaction on the file
    /// logs.
    pub io_open_count: AtomicU32,
    /// Its holds (S4.11). They are the opens with OPEN_STATE_HOLD and the
    /// waits' holds, which are NODE_HOLD nodes in `holds`. S4.4 looks at them
    /// only when the count is not 0.
    pub hold_count: AtomicU32,
    pub holds: AtomicU32,
    /// The process that finishes the delete (FILE_DELETING), or the
    /// context that holds the reservation (FILE_RESERVED), and its
    /// generation.
    pub holder: AtomicU32,
    pub holder_gen: AtomicU32,
    pub _pad: [u32; 2],
    /// 1 while no grant of the file has caching and the file has no wait
    /// holds (S4.11), so that a break without a hold would change nothing
    /// (S4.7). `tnl_break` reads it without the lock (`Engine::break_fast`).
    /// A grant that gets caching and a wait's hold set it to 0 at once
    /// (`Engine::unquiet`). Only a locked break without a hold sets it to 1
    /// (`Engine::mark_quiet`). It is outside undo images, so a rollback
    /// leaves it, and 0 sends a break to the lock.
    pub quiet: AtomicU32,
    /// The first of the NODE_SPARE nodes kept for the breaks of this
    /// directory's leases with GRANT_FLAG_SPARE, linked by `next` and
    /// `prev` (S4.12). It is outside undo images, so a change logs it.
    pub spares: AtomicU32,
}

/// A FileSlot `flags` bit beside FILE_DELETE_PENDING, set when the slot is
/// a stream's (stream != 0). A last close tests both bits at once (S3.5).
pub const FILE_STREAM: u32 = 0x100;
/// A FileSlot `flags` bit, set when a close handed over the file's delete
/// and the process `holder` has yet to finish it (S3.5).
pub const FILE_DELETING: u32 = 0x200;
/// FileSlot `flags` of a name's reservation, whose id has `pad` 1, which
/// no file's id has. The context `holder` holds it (S3.8).
pub const FILE_RESERVED: u32 = 0x400;

pub const OPEN_STATE_ORPHAN: u8 = 1;
/// An SMB2 open made with TNL_OPEN_POSIX (POSIX-FSA 2.1.1.3). Such an open,
/// like every NFS4 and LOCAL open, holds back no delete (S3.5).
pub const OPEN_STATE_POSIX: u8 = 2;
/// The open's kind (S3.0), NFS4 or LOCAL. Neither bit means SMB2. POSIX
/// locks are advisory to the I/O of either (S7.8).
pub const OPEN_STATE_NFS4: u8 = 4;
pub const OPEN_STATE_LOCAL: u8 = 8;
/// The open has TNL_OPEN_ALLOC, which does not fit the byte of `flags`.
/// Listings show it from here (S11.1).
pub const OPEN_STATE_ALLOC: u8 = 16;
/// With OPEN_STATE_ORPHAN, the open is a courtesy orphan. Any conflict purges
/// it, even when the open is persistent (S6.6).
pub const OPEN_STATE_COURTESY: u8 = 32;
/// An I/O open (S3.7). Its bytes are `io_offset` and `io_len`.
pub const OPEN_STATE_IO: u8 = 64;
/// The open holds grants (S4.11) and counts in its file's `hold_count`. It is
/// a delete open, an I/O open that writes, or one with a break hold.
pub const OPEN_STATE_HOLD: u8 = 128;

/// Packed lengths hold the tag's from this bit up, and the path's below it.
const LENS_TAG_SHIFT: u32 = 16;

/// An open's `name_lens` bit, above the path's length, for a path that was
/// cut (S11.1). Such a path ends at a `/`, and names a directory that the
/// open is somewhere below, never the open's file.
pub const LENS_CUT: u32 = 1 << (LENS_TAG_SHIFT - 1);
const _: () = assert!(PATH_MAX < LENS_CUT as usize);

/// A path's and a tag's lengths, packed as an open's `name_lens` and a name
/// chain's first `len` hold them (S11.1).
#[inline]
pub fn lens_pack(path: usize, tag: usize) -> u32 {
    path as u32 | (tag as u32) << LENS_TAG_SHIFT
}

/// The path's length in packed lengths.
#[inline]
pub fn lens_path(packed: u32) -> u32 {
    packed & ((1 << LENS_TAG_SHIFT) - 1)
}

/// The path's length in an open's `name_lens`, which may hold LENS_CUT.
#[inline]
pub fn name_path_len(name_lens: u32) -> u32 {
    lens_path(name_lens & !LENS_CUT)
}

/// The tag's length in packed lengths.
#[inline]
pub fn lens_tag(packed: u32) -> u32 {
    packed >> LENS_TAG_SHIFT
}

#[repr(C, align(64))]
pub struct OpenSlot {
    pub header: SlotHdr,
    pub owner: AtomicU32,
    pub owner_gen: AtomicU32,
    pub file: AtomicU32,
    pub prev: AtomicU32,
    pub next: AtomicU32,
    pub grant: AtomicU32,
    pub blob: AtomicU32,
    /// The header's `attaches` when the open was made, which orders it
    /// against an attach (S6.7).
    pub attaches_before: AtomicU32,
    pub access: AtomicU8,
    pub share: AtomicU8,
    pub flags: AtomicU8,
    pub open_state: AtomicU8,
    /// How long an orphan lives, in ms. 0 means 60000 (S6.3).
    pub durable_ms: AtomicU32,
    pub orphan_since: AtomicU64,
    pub client: Wide<Key>,
    pub lease: Wide<Key>,
    pub cookie: AtomicU64,
    pub lock_count: AtomicU32,
    /// The context that opened or reconnected the open, a home for its grant
    /// (S4.4). For a courtesy orphan, it is the one that made it so (S6.6).
    pub ctx: AtomicU32,
    pub ctx_gen: AtomicU32,
    /// The open time, in seconds since the Unix epoch. The NT access mask
    /// is in `header.aux`.
    pub opened: AtomicU32,
    /// Path bytes | tag bytes << 16 (S11.1), or 0 for no names. LENS_CUT
    /// marks a cut path.
    pub name_lens: AtomicU32,
    /// Position + 1 in the owning process's list. It is a hint that the
    /// process's contexts write and check with no lock between them, so it
    /// is an atomic. Undo images end before it (`Journalled`), since a copy
    /// of its bytes would race those writes, and a rollback would bring back
    /// a stale position.
    pub list_pos: AtomicU32,
    /// The path, then the tag, when they fit. Otherwise the first 4 bytes
    /// hold the index of their TABLE_NAME chain. Only named opens touch it.
    pub names: Wide<[u8; NAME_INLINE]>,
    /// With OPEN_STATE_IO, the bytes the I/O holds (S3.7). They are set when
    /// the open is made and never change, so touch_open leaves them out, as it
    /// does the names. Another open keeps the TNL_BREAK_* bits of its break
    /// hold in `io_offset` instead (S4.11), and a change logs it. A courtesy
    /// orphan keeps its life in `io_len`, in ms with 0 for 60000 (S6.6).
    pub io_offset: AtomicU64,
    pub io_len: AtomicU64,
}

pub const NAME_INLINE: usize = 112;

impl OpenSlot {
    /// `owner` and `owner_gen` of the slot at `ptr` as one word, with the owner
    /// in the low half, so one load compares both. It is taken from the
    /// pointer, so no reference covers the rest of the slot, which its
    /// stripe's holder may be writing.
    ///
    /// Every read without the lock of the open's file stripe takes this whole
    /// word, as `my_open` and `io_fast` do (SlotHdr says why). So does every
    /// write, a rollback's too, which stores the pair back as one word
    /// (`OpenSlot::RACED`). A read under the lock may load the two fields
    /// alone, because every write holds the lock.
    ///
    /// # Safety
    /// `ptr` points at an open slot of a mapped region.
    #[inline]
    pub unsafe fn owner_pair<'a>(ptr: *const OpenSlot) -> &'a AtomicU64 {
        unsafe { &*(std::ptr::addr_of!((*ptr).owner) as *const AtomicU64) }
    }

    /// The owner and its generation, read in one load.
    #[inline]
    pub fn load_owner(&self, order: Ordering) -> (u32, u32) {
        let pair = unsafe { Self::owner_pair(self) }.load(order);
        (pair as u32, (pair >> 32) as u32)
    }

    #[inline]
    pub fn store_owner(&self, proc: u32, proc_gen: u32, order: Ordering) {
        unsafe { Self::owner_pair(self) }.store(proc as u64 | (proc_gen as u64) << 32, order);
    }
}
const _: () = assert!(
    std::mem::offset_of!(OpenSlot, owner) % 8 == 0
        && std::mem::offset_of!(OpenSlot, owner_gen) == std::mem::offset_of!(OpenSlot, owner) + 4
);
// An open's undo image ends at `list_pos`, so `list_pos` must come just
// before the names for the image to hold every other field ahead of them.
const _: () = assert!(
    std::mem::offset_of!(OpenSlot, list_pos) + std::mem::size_of::<u32>()
        == std::mem::offset_of!(OpenSlot, names)
);

pub const GRANT_FLAG_RECALL: u32 = 1;
pub const GRANT_FLAG_BREAKING: u32 = 2;
/// An oplock grant (tnl_abi OPEN_OPLOCK). READ_CONTROL breaks it (S3.3).
pub const GRANT_FLAG_OPLOCK: u32 = 4;
/// A recall grant that a persistent open had. Without opens, it outlives
/// its owner as an orphan grant (S6.8).
pub const GRANT_FLAG_PERSIST: u32 = 8;
/// An orphan grant, which has no opens and no home and is kept for a
/// reclaim (S6.8).
pub const GRANT_FLAG_ORPHAN: u32 = 16;
/// A lease of a directory, which its file stripe counts in `dir_grant_count` so
/// that a change in a directory without leases takes no lock (S4.12).
pub const GRANT_FLAG_DIR: u32 = 32;
/// A directory lease that an open granted or raised while a change ran in
/// its file stripe. Its file keeps a NODE_SPARE node for the break that
/// the change's end sends it (S4.12).
pub const GRANT_FLAG_SPARE: u32 = 64;
/// Its home lives but holds no live open of it, since no live context held
/// one when the home was set or lost its last (S4.4). So the next open of
/// its key takes the home, and a break looks for a live open's context
/// first.
pub const GRANT_FLAG_HOME_NO_OPEN: u32 = 128;
/// The state that a break in progress began from, which an ack that starts
/// the break again keeps (S4.5, S4.9). It is 0 outside a break.
pub const GRANT_FROM_SHIFT: u32 = 8;
pub const GRANT_FROM_MASK: u32 = 7 << GRANT_FROM_SHIFT;

#[repr(C, align(64))]
pub struct GrantSlot {
    pub header: SlotHdr,
    pub file: AtomicU32,
    pub prev: AtomicU32,
    pub next: AtomicU32,
    pub home_next: AtomicU32,
    pub client: Wide<Key>,
    pub lease: Wide<Key>,
    pub state: AtomicU32,
    pub epoch: AtomicU32,
    pub break_to: AtomicU32,
    pub flags: AtomicU32,
    pub deadline: AtomicU64,
    pub home: AtomicU32,
    pub home_gen: AtomicU32,
    pub open_count: AtomicU32,
    /// The target the last TNL_EV_BREAK sent. An ack must be within it
    /// (S4.5, MS-SMB2 3.3.5.22.2). `break_to` may be lower (S4.3).
    pub sent: AtomicU32,
    /// The grant's break timeout in ms, or 0 for the region's (S4.4, S4.6).
    pub break_ms: AtomicU32,
    /// The header's `attaches` when the grant was made, which orders it
    /// against an attach (S6.7).
    pub attaches_before: AtomicU32,
    /// When it became an orphan grant, in the clock of `Platform::now_ms`
    /// (S6.8).
    pub orphan_since: AtomicU64,
    /// With GRANT_FLAG_PERSIST, the longest durable timeout of its persistent
    /// opens in ms (S6.8).
    pub durable_ms: AtomicU32,
    /// The node of its unread TNL_EV_BREAK, if any (S9.4). It is a hint,
    /// set and checked under its home's inbox lock, and outside undo images.
    pub unread: AtomicU32,
}

#[repr(C, align(64))]
pub struct LockSlot {
    pub header: SlotHdr,
    pub file: AtomicU32,
    pub prev: AtomicU32,
    pub next: AtomicU32,
    pub open: AtomicU32,
    pub proc_: AtomicU32,
    pub proc_gen: AtomicU32,
    pub flags: AtomicU32,
    pub _pad: u32,
    pub owner: AtomicU64,
    pub handle: AtomicU64,
    pub offset: AtomicU64,
    pub len: AtomicU64,
    /// The last byte held (S7.2). A zero-length lock leaves it unused.
    pub last: AtomicU64,
}

/// Node states. A node is a waiter on a file, an event pending its commit,
/// a queued event, a wait's hold on a file (S4.11), or a directory's spare
/// for a break (S4.12).
pub const NODE_WAITER: u32 = 1;
pub const NODE_PENDING: u32 = 2;
pub const NODE_QUEUED: u32 = 3;
pub const NODE_HOLD: u32 = 4;
/// A node that a directory keeps for the break of a lease with
/// GRANT_FLAG_SPARE, on its file's `spares` list (S4.12).
pub const NODE_SPARE: u32 = 5;

/// How a NODE_HOLD node's request breaks. REQUEST_OPEN breaks as an open does,
/// by open_target of `request_bits`, `share`, `flags` and `classes`.
/// REQUEST_BREAK breaks as tnl_break does, by what_target of `request_bits`,
/// which holds the TNL_BREAK_* bits.
pub const REQUEST_OPEN: u32 = 1;
pub const REQUEST_BREAK: u32 = 2;

/// Waiters and events share one type, so a woken waiter is its own retry event.
#[repr(C, align(64))]
pub struct WaiterSlot {
    pub header: SlotHdr,
    /// A waiter's file, or a TNL_EV_BREAK node's grant (GrantSlot::unread).
    pub file: AtomicU32,
    /// For a waiter, the file's list. For an event, `next` links the queue
    /// and `prev` the chain of `stray_breaks`.
    pub prev: AtomicU32,
    pub next: AtomicU32,
    pub ctx: AtomicU32,
    pub ctx_gen: AtomicU32,
    pub kind: AtomicU32,
    pub event: Wide<Event>,
    /// A NODE_HOLD node's hold (S4.11). It ends at `until`, in the clock of
    /// Platform::now_ms, or at its context's next call on the file. Its key is
    /// `event.client`, `event.lease` and `recall`, and `request_kind` says how
    /// its request breaks.
    pub until: AtomicU64,
    pub request_kind: AtomicU32,
    pub request_bits: AtomicU32,
    pub share: AtomicU32,
    pub flags: AtomicU32,
    pub classes: AtomicU32,
    pub recall: AtomicU32,
    pub _pad: [u32; 6],
}

/// The blob and the owner data of an open (S6.5). An open with neither has
/// no slot, so it writes no length.
#[repr(C, align(64))]
pub struct BlobSlot {
    pub header: SlotHdr,
    pub len: AtomicU32,
    pub owner_len: AtomicU32,
    pub data: Wide<[u8; BLOB_MAX]>,
    /// After the blob, so that an open with a blob and no owner data writes
    /// the cache lines that it would if this were not here.
    pub owner_data: Wide<[u8; OWNER_DATA_MAX]>,
}

/// An open's path and tag (S11.1). The first slot's `len` is path bytes |
/// tag bytes << 16. The bytes, path then tag, go on through `next`.
#[repr(C, align(64))]
pub struct NameSlot {
    pub header: SlotHdr,
    pub next: AtomicU32,
    pub len: AtomicU32,
    pub data: Wide<[u8; NAME_DATA]>,
}

pub const NAME_DATA: usize = 232;

#[repr(C, align(64))]
pub struct CookieSlot {
    pub header: SlotHdr,
    pub client: Wide<Key>,
    pub cookie: AtomicU64,
    pub open: AtomicU32,
    pub open_gen: AtomicU32,
    pub next: AtomicU32,
    pub _pad: u32,
}

/// The header is not align(64), since 72 bytes would round up to 128.
/// Slots start on a cache line anyway, because a small slot is 512 bytes
/// and a large one a multiple of 64. What a chain walk reads (`next`,
/// `kind`, `namespace` and the key) fills the first 64 bytes. The owner,
/// which only an owner's end reads, takes the next line (rec_find).
#[repr(C)]
pub struct RecHdr {
    pub header: SlotHdr,
    pub next: AtomicU32,
    /// The kind of the record's key (RecKey).
    pub kind: AtomicU32,
    pub namespace: AtomicU32,
    pub len: AtomicU32,
    /// The words of the record's key (RecKey).
    pub key: Wide<[u64; ID_WORDS]>,
    pub owner: AtomicU32,
    pub owner_gen: AtomicU32,
}

impl RecHdr {
    #[inline]
    pub fn rec_key(&self) -> RecKey {
        RecKey { words: self.key.get(), kind: self.kind.load(Relaxed) }
    }
}

#[repr(C, align(64))]
pub struct CtxSlot {
    pub header: SlotHdr,
    pub proc_: AtomicU32,
    pub proc_gen: AtomicU32,
    pub lock: RLock,
    /// The first node of the event queue, and `tail` the last, under `lock`.
    pub head: AtomicU32,
    pub tail: AtomicU32,
    /// The low bit says a ring is unread, so later events need no ring. The
    /// bits above count the owner's drains of its doorbell (events.rs
    /// `ring_with`).
    pub bell: AtomicU32,
    /// The grants homed here, as a hint. 0 means the context's end moves
    /// none.
    pub homed_count: AtomicU32,
    pub local: CtxLocal,
    /// The undo logs, [0] for file stripes and [1] for the others. They are
    /// per context, which keeps them local in cache. The owner writes them
    /// through `Engine::ctx_log` while others hold references to the slot,
    /// so they are in an `UnsafeCell`.
    pub logs: UnsafeCell<[[u64; LOG_SIZE as usize / std::mem::size_of::<u64>()]; 2]>,
    /// The slot's life (LIFE_ATTACHING, LIFE_IN_USE, LIFE_ENDING). It is free,
    /// attaching or in use by an owner, or being ended by a caller. A successor
    /// finishes the end for a caller that died (procs.rs).
    pub life: AtomicU64,
    /// An event node off the queue but not yet freed, as node << 32 | gen.
    pub pending_event: AtomicU64,
    pub mbox: Mbox,
    /// Unread TNL_EV_BREAK nodes that no grant links to
    /// (GrantSlot::unread), as when their grant went. They are keyed by
    /// (file, client, lease) and chained through `prev` under `lock`. A
    /// break of the key replaces one (S9.4).
    pub stray_breaks: [AtomicU32; STRAY_BUCKETS],
    /// The unread breaks in `stray_breaks`, under `lock`. It and
    /// `stray_breaks` come after the undo logs and the slot cache, so that
    /// those keep their places in their pages (ARCHITECTURE.DB.md section 3).
    pub stray_count: AtomicU32,
    /// The names this context holds reserved (S3.8). Its end looks for
    /// them only when this is not 0. It is never low, since a reservation
    /// counts before its commit and stops counting after the commit that
    /// ends it.
    pub reserved_count: AtomicU32,
    /// The file stripe plus 1 of each directory change this context runs,
    /// with MARK_WAITING while the change waits for a recall, or 0 (S4.12,
    /// S4.13). A rename changes two directories.
    pub dir_changes: [AtomicU32; 2],
}

/// The bit of a `dir_changes` mark whose change waits for a recall. Only
/// such a mark gives way to a third change (S4.12).
pub const MARK_WAITING: u32 = 1 << 31;

pub const STRAY_BUCKETS: usize = 1024;

/// A context's life word. The kind is in bits 30 and 31 (these constants), and
/// the owner's process slot in the low bits. The high half holds the owner's
/// generation, or for LIFE_ENDING the identity of the caller that ends it.
pub const LIFE_ATTACHING: u64 = 1 << 30;
pub const LIFE_IN_USE: u64 = 2 << 30;
pub const LIFE_ENDING: u64 = 3 << 30;
pub const LIFE_KIND: u64 = 3 << 30;

pub const MBOX_IDLE: u32 = 0;
pub const MBOX_POSTED: u32 = 1;
pub const MBOX_DONE: u32 = 2;
/// Committed by a combiner that may have died before MBOX_DONE.
pub const MBOX_DONE_PENDING: u32 = 3;

/// A combining request. Its caller posts it, and the stripe's holder runs it.
/// The poster writes the request before its Release store of MBOX_POSTED,
/// and the combiner writes the result before MBOX_DONE. Other contexts
/// hold references to the slot meanwhile, so the words are atomics and the
/// body is in an `UnsafeCell`.
#[repr(C, align(64))]
pub struct Mbox {
    pub state: AtomicU32,
    pub waiting: AtomicU32,
    pub opcode: AtomicU32,
    pub result: AtomicI32,
    pub stripe: AtomicU32,
    pub _pad: [u32; 11],
    pub body: UnsafeCell<Payload>,
}

/// A request's arguments and results. The poster's encoder borrows this
/// alone, not the mailbox, because the combiner of its last request may
/// still be reading `waiting` (combine.rs).
#[repr(C)]
pub struct Payload {
    pub words: [u64; crate::mbox::MBOX_WORDS],
    pub data: [u8; MBOX_DATA],
}

/// The bytes a mailbox carries beside its words, for an open's blob, path
/// and tag, and for the delete path that a close hands back. An open that
/// needs more runs in its caller.
pub const MBOX_DATA: usize = 4096;

pub const PROC_FREE: u32 = 0;
pub const PROC_ATTACHING: u32 = 1;
pub const PROC_ACTIVE: u32 = 2;
pub const PROC_CLEANING: u32 = 3;

/// Slots 1 to `max_procs` are for attached processes, the next one for
/// the cleanup identity (procs.rs).
#[repr(C, align(64))]
pub struct ProcSlot {
    pub state: AtomicU32,
    pub gen: AtomicU32,
    pub pid: AtomicI32,
    /// The identity of the process that ends this owner (procs.rs).
    pub cleaner: AtomicU32,
    pub last_ok: AtomicU64,
    pub ended: AtomicU64,
    /// The attach time, in seconds since the Unix epoch (S11.2).
    pub attached: AtomicU64,
    /// The attach time in the clock of `Platform::now_ms`, which orphans
    /// are stamped with too (S6.7).
    pub attached_ms: AtomicU64,
    /// The header's `attaches` with this attach counted (S6.7).
    pub attach_number: AtomicU32,
    /// The owner's tag (S11.1), under a sequence lock. It is odd during a write.
    pub tag_seq: AtomicU32,
    pub tag_len: AtomicU32,
    pub tag: [AtomicU64; OWNER_TAG_MAX / std::mem::size_of::<u64>()],
    /// The deletes this owner has yet to finish (S3.5). Its end looks for
    /// them only when this is not 0, so too high costs a walk, never a
    /// lost delete.
    pub deleting_count: AtomicU32,
}

#[repr(C, align(64))]
pub struct Stripe {
    pub lock: RLock,
    /// The holder's log as context << 1 | level, for recovery.
    pub log: AtomicU32,
    /// The rename holds that count this stripe (S3.9), under `lock`. A
    /// Windows open with a path reads it in its transaction, from the cache
    /// line that taking the lock brought in.
    pub rename_hold_count: AtomicU32,
    /// For combining, bit `slot` is set while `pending[slot]` holds a posted
    /// (ctx, ctx_gen).
    pub pending_mask: std::sync::atomic::AtomicU64,
    pub pending: [std::sync::atomic::AtomicU64; PENDING_SLOTS],
    /// The names reserved in this stripe's buckets (S3.8), under `lock`.
    /// An open with a name key takes the lock only when it is not 0. It
    /// shares a cache line with the last of `pending`, which few posters
    /// reach, and not with the lock.
    pub reserved_count: AtomicU32,
    /// The directory leases and directory delegations of this stripe's
    /// files (GRANT_FLAG_DIR), under `lock`.
    pub dir_grant_count: AtomicU32,
    /// The directory changes that run in this stripe (S4.13). No directory
    /// delegation is granted while it is not 0.
    pub dir_change_count: AtomicU32,
    /// The number of the last move that visited this stripe (S11.1), under
    /// `lock`. An open reads it in its transaction. It comes after
    /// `pending`, so that the posters' slots keep their place on the lock's
    /// cache line.
    pub moved: AtomicU64,
}

pub const PENDING_SLOTS: usize = 64;

/// The most rename holds that run at once (S3.9).
pub const MAX_RENAME_HOLDS: usize = 64;

/// A rename hold (S3.9). Opens read it without a lock, and `seq` is odd
/// while its fields change.
#[repr(C)]
pub struct RenameHold {
    pub seq: AtomicU32,
    /// How many names the held directory's path has.
    pub names: AtomicU32,
    /// The holding context as index | generation << 32, or 0 when the entry
    /// is free.
    pub owner: AtomicU64,
    /// The directory's key (below.rs `names_key`). The holder reserves it
    /// (S3.8), and held opens wait for that reservation to end.
    pub key: AtomicU64,
    /// NAME_CASELESS, or 0.
    pub flags: AtomicU32,
    /// The stripes below this one count the hold in `rename_hold_count`. Each
    /// changes in the transaction that changes the count.
    pub marked: AtomicU32,
}

/// How many moves the region remembers (S11.1).
pub const MOVE_RING: usize = 32;

/// The most moves announced at once (S3.9).
pub const MAX_ANNOUNCED: usize = 64;

/// A move that a context announced before its rename (S3.9). It changes in
/// transactions on the moves stripe. Holds read it under that lock, and the
/// announcer looks for its own without it.
#[repr(C)]
pub struct Announced {
    /// The announcing context as index | generation << 32, or 0 when the
    /// entry is free.
    pub owner: AtomicU64,
    /// The key the announcer reserves for the moved file (moves.rs
    /// `move_key`). A hold that meets the move waits for its end.
    pub key: AtomicU64,
    /// A TABLE_NAME chain with the stored part of the path the move goes to
    /// (S11.1).
    pub to: AtomicU32,
    /// 1 when `to` is cut, so that the move goes somewhere below it.
    pub cut: AtomicU32,
}

/// The old path of a move (S11.1), keyed as a rename hold keys its
/// directory. Opens read it without a lock, and `seq` is odd while it
/// changes.
#[repr(C)]
pub struct MovedPath {
    pub seq: AtomicU32,
    /// How many names the old path has.
    pub names: AtomicU32,
    /// The move's number, or 0 for an entry never written.
    pub number: AtomicU64,
    pub key: AtomicU64,
    /// NAME_CASELESS, or 0.
    pub flags: AtomicU32,
    pub _pad: u32,
}

#[repr(C)]
pub struct LogHdr {
    pub state: AtomicU32,
    pub len: u32,
    /// The stripe of the transaction, stored before `state` turns active.
    pub stripe: AtomicU32,
    /// Non-zero once entries overflowed into the process (Txn::spill).
    pub spill: u32,
    /// The block that entries go to, or 0 for the log itself (Txn::extend).
    pub tail: u32,
    pub _pad: u32,
}

impl LogHdr {
    /// `stripe`, read by the thread that runs the log's transactions. No other
    /// thread writes it, so a plain read will do, and it folds into a compare.
    #[inline]
    pub fn own_stripe(&self) -> u32 {
        unsafe { *self.stripe.as_ptr() }
    }
}

/// The continuation of an undo log that outgrew its space, a slot of table
/// TABLE_LOG_BLOCK. Its entries follow those of the log or block whose last
/// entry names it (ENTRY_NEXT_BLOCK, engine.rs).
#[repr(C, align(64))]
pub struct LogBlock {
    pub header: SlotHdr,
    pub _pad: [u32; 7],
    pub len: u32,
    pub _pad2: [u32; 4],
    pub data: [u8; BLOCK_DATA],
}

/// The refusals a transaction keeps for its end (engine.rs `Txn::note`). It
/// counts any more.
pub const NOTES: usize = 4;

/// The refusals a transaction has noted, in the last bytes of its undo log,
/// which its entries never reach. Recovery reads none of it.
#[repr(C)]
pub struct LogNotes {
    /// The refusals noted. It is the transaction's own only once it notes
    /// one (`Txn::trouble`).
    pub noted: u32,
    pub _pad: u32,
    /// The first NOTES refusals, packed as a ring entry is (refusals.rs).
    pub notes: [u64; NOTES],
}

/// Where a log's `LogNotes` lie, and so where its entries end.
pub const LOG_NOTES_AT: usize = LOG_SIZE as usize - std::mem::size_of::<LogNotes>();

const _: () = assert!(LOG_NOTES_AT.is_multiple_of(std::mem::align_of::<LogNotes>()));

/// The length of a log's or block's entries lies this far before them, so
/// a transaction finds it from its data pointer alone.
pub const LEN_BACK: usize = 20;
/// The bytes of a log block before its entries, which hold its slot header,
/// its length and padding.
const BLOCK_HEADER: usize = 64;
/// The bytes of a log block's entries.
pub const BLOCK_DATA: usize = LOG_SIZE as usize - BLOCK_HEADER;

const _: () = assert!(
    std::mem::size_of::<LogBlock>() == LOG_SIZE as usize
        && std::mem::offset_of!(LogBlock, data) + BLOCK_DATA == LOG_SIZE as usize
);
const _: () =
    assert!(std::mem::offset_of!(LogBlock, data) - std::mem::offset_of!(LogBlock, len) == LEN_BACK);
const _: () =
    assert!(std::mem::size_of::<LogHdr>() - std::mem::offset_of!(LogHdr, len) == LEN_BACK);

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct TableLay {
    pub offset: u64,
    pub size: u32,
    pub count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Layout {
    pub total: u64,
    pub max_procs: u32,
    pub file_stripes: u32,
    pub cookie_stripes: u32,
    pub record_stripes: u32,
    pub file_bucket_mask: u32,
    /// A file stripe's buckets lie together, so bucket `bucket` is under
    /// stripe `bucket >> file_bucket_shift`.
    pub file_bucket_shift: u32,
    /// The buckets of a group, which hold a file and its streams
    /// (Engine::file_place). It is 16, or a stripe's buckets if fewer.
    pub group_buckets: u32,
    pub grant_buckets: u32,
    pub cookie_bucket_mask: u32,
    pub record_bucket_mask: u32,
    pub break_timeout_ms: u32,
    /// LOG_SIZE, which the engine uses. An attach refuses any other value
    /// (layout_sound).
    pub log_size: u32,
    pub shards: u32,
    pub _pad: u32,
    /// A file's cap of locks, and of streams with state (S10.7).
    pub file_locks: u32,
    pub file_streams: u32,
    pub procs_offset: u64,
    pub stripes_offset: u64,
    pub _pad2: u64,
    pub file_buckets_offset: u64,
    pub grant_buckets_offset: u64,
    pub cookie_buckets_offset: u64,
    pub record_buckets_offset: u64,
    /// Where each file stripe keeps the earliest deadline of its files, or 0
    /// (files.rs).
    pub deadlines_offset: u64,
    pub tables: [TableLay; TABLES],
}

/// One shard's free list of a table, changed only under `lock`. `step` and
/// the words after it record the one step in progress (alloc.rs). So the
/// successor of a holder that died finishes or undoes that step.
#[repr(C, align(64))]
pub struct Pool {
    pub lock: RLock,
    pub head: AtomicU32,
    pub step: AtomicU32,
    pub slot: AtomicU32,
    pub gen: AtomicU32,
    pub ctx: AtomicU32,
}

#[repr(C, align(64))]
pub struct TableDyn {
    pub high_water: AtomicU32,
    /// The lock and step record for moves of `high_water`. Its list is unused.
    pub bump: Pool,
    pub pools: [Pool; SHARDS],
}

#[repr(C, align(64))]
pub struct Header {
    pub magic: AtomicU64,
    pub version: u32,
    pub daemon: u32,
    /// A random id. The handout names the region by it (S10.6), and ringers
    /// key the doorbells they fetched by it.
    pub uid: u64,
    pub layout: Layout,
    /// A random key, so that clients cannot choose stream names or lease
    /// keys that share a hash chain (Engine::file_place, grant_bucket).
    pub secret: u64,
    pub token_seq: AtomicU64,
    /// The last sweep for dead owners (coarse_ms, S1.6).
    pub sweep_ms: AtomicU64,
    /// Seconds since the Unix epoch (S11.4).
    pub created: u64,
    /// The wall clock in seconds, as the last sweep or attach read it.
    /// Opens take their open time from it (S11.2).
    pub now_s: AtomicU64,
    /// The attaches so far, a count that wraps. Opens and grants keep its
    /// value, so tnl_grace_end tells what was made since an attach (S6.7).
    /// It shares the cache line of `now_s`, which opens read anyway.
    pub attaches: AtomicU32,
    /// The counts made with no context at hand (S11.4).
    pub totals: [AtomicU64; COUNTERS],
    pub tables: [TableDyn; TABLES],
    /// The context that takes the deletes of closers that ended
    /// (tnl_delete_ctx, S3.5), as index | generation << 32, or 0.
    pub deleter: AtomicU64,
    /// The rename holds that run (S3.9).
    pub renames: [RenameHold; MAX_RENAME_HOLDS],
    /// The number the next move takes, which is never 0 (S11.1). It,
    /// `moved` and `announced` change under the lock of file stripe 0, the
    /// moves stripe.
    pub moves: AtomicU64,
    /// The latest moves, each at its number modulo MOVE_RING.
    pub moved: [MovedPath; MOVE_RING],
    /// The moves that servers announced before their renames (S3.9).
    pub announced: [Announced; MAX_ANNOUNCED],
    /// The XXH3-64 of the fixed block (`Fixed`) in this header. It comes
    /// after the live fields, so that none of them moves.
    pub fixed_checksum: AtomicU64,
    /// tnlockd's scrub. It comes last, on a cache line of its own.
    pub scrub: ScrubBlock,
}

/// Where tnlockd's scrub stands (scrub.rs). Only tnlockd writes it, so a
/// tnlockd that restarts goes on from there. No call reads it.
#[repr(C, align(64))]
pub struct ScrubBlock {
    /// The pass under way or last run, from 1. It is 0 before the first.
    pub pass: AtomicU64,
    /// The next step, as its phase << PHASE_SHIFT | its index (scrub.rs).
    pub cursor: AtomicU64,
    /// The step under way, as its cursor + 1, or 0 between steps. A
    /// tnlockd that finds it set knows that the last one died in that step.
    pub running: AtomicU64,
    /// The passes that ran to their end.
    pub passes: AtomicU64,
    /// The wall clock in seconds when the pass under way started, and when
    /// the last pass ended.
    pub started_s: AtomicU64,
    pub ended_s: AtomicU64,
    /// Not 0 while `tnlockctl scrub pause` holds.
    pub paused: AtomicU32,
    pub _pad: u32,
}

fn pow2_ge(value: u64) -> u64 {
    value.max(1).next_power_of_two()
}

/// The layout, from the config alone and never the build (R7.2). After the
/// `max_procs` process slots comes one for the cleanup identity (procs.rs),
/// and the contexts end with one for it too. Attach never hands those out.
pub fn compute_layout(cfg: &Config) -> Layout {
    let max_files = if cfg.max_files == 0 { DEFAULT_MAX_FILES } else { cfg.max_files as u64 }
        .clamp(MIN_FILES, MAX_FILES);
    let max_procs = if cfg.max_procs == 0 { DEFAULT_MAX_PROCS } else { cfg.max_procs as u64 }
        .clamp(MIN_PROCS, ID_SLOT as u64 - 2);
    let mut layout = Layout {
        max_procs: max_procs as u32,
        break_timeout_ms: if cfg.break_timeout_ms == 0 {
            DEFAULT_BREAK_MS
        } else {
            cfg.break_timeout_ms
        },
        log_size: LOG_SIZE,
        shards: cfg.shards,
        ..Layout::default()
    };
    let file_buckets = pow2_ge(max_files);
    layout.file_stripes =
        (file_buckets / FILE_BUCKETS_PER_STRIPE).clamp(FILE_STRIPES_MIN, FILE_STRIPES_MAX) as u32;
    layout.file_bucket_mask = (file_buckets - 1) as u32;
    // file_buckets is at least MIN_FILES, so each stripe has at least one
    // bucket.
    let per_stripe = file_buckets / layout.file_stripes as u64;
    layout.file_bucket_shift = per_stripe.trailing_zeros();
    layout.group_buckets = per_stripe.min(GROUP_MAX) as u32;
    layout.grant_buckets = GRANT_BUCKETS;
    let cookie_buckets = pow2_ge(max_files * 2);
    layout.cookie_stripes =
        (cookie_buckets / SIDE_BUCKETS_PER_STRIPE).clamp(SIDE_STRIPES_MIN, SIDE_STRIPES_MAX) as u32;
    layout.cookie_bucket_mask = (cookie_buckets - 1) as u32;
    let record_buckets = pow2_ge(max_files);
    layout.record_stripes =
        (record_buckets / SIDE_BUCKETS_PER_STRIPE).clamp(SIDE_STRIPES_MIN, SIDE_STRIPES_MAX) as u32;
    layout.record_bucket_mask = (record_buckets - 1) as u32;
    layout.file_locks = if cfg.file_locks == 0 { DEFAULT_FILE_LOCKS } else { cfg.file_locks };
    layout.file_streams =
        if cfg.file_streams == 0 { DEFAULT_FILE_STREAMS } else { cfg.file_streams };
    // The tables in TABLE_* order.
    let counts: [u64; TABLES] = [
        max_files,
        max_files * 2,
        max_files,
        max_files,
        // One waiter for each open, and spares for a burst.
        max_files * 2 + WAITER_SPARES,
        max_files,
        max_files * 2,
        max_files,
        // One large record for every 16 files, and spares.
        max_files / FILES_PER_LARGE_RECORD + LARGE_RECORD_SPARES,
        // 2 KiB of undo per file, beyond the two 64 KiB logs of each context.
        max_files / FILES_PER_LOG_BLOCK + LOG_BLOCK_SPARES,
        // Names longer than an open slot holds.
        max_files,
        max_procs * 2 + 1,
    ];
    let sizes: [u64; TABLES] = [
        std::mem::size_of::<FileSlot>() as u64,
        std::mem::size_of::<OpenSlot>() as u64,
        std::mem::size_of::<GrantSlot>() as u64,
        std::mem::size_of::<LockSlot>() as u64,
        std::mem::size_of::<WaiterSlot>() as u64,
        std::mem::size_of::<BlobSlot>() as u64,
        std::mem::size_of::<CookieSlot>() as u64,
        (std::mem::size_of::<RecHdr>() + RECS_MAX) as u64,
        ((std::mem::size_of::<RecHdr>() + crate::abi::REC_MAX) as u64)
            .next_multiple_of(RECORD_ALIGN),
        std::mem::size_of::<LogBlock>() as u64,
        std::mem::size_of::<NameSlot>() as u64,
        std::mem::size_of::<CtxSlot>() as u64,
    ];
    let mut off = (std::mem::size_of::<Header>() as u64).next_multiple_of(SECTION);
    layout.procs_offset = off;
    off =
        (off + (max_procs + 2) * std::mem::size_of::<ProcSlot>() as u64).next_multiple_of(SECTION);
    let stripes = (layout.file_stripes + layout.cookie_stripes + layout.record_stripes) as u64;
    layout.stripes_offset = off;
    off = (off + stripes * std::mem::size_of::<Stripe>() as u64).next_multiple_of(SECTION);
    layout.file_buckets_offset = off;
    off = (off + file_buckets * BUCKET_SIZE).next_multiple_of(SECTION);
    layout.grant_buckets_offset = off;
    off = (off + layout.file_stripes as u64 * layout.grant_buckets as u64 * BUCKET_SIZE)
        .next_multiple_of(SECTION);
    layout.cookie_buckets_offset = off;
    off = (off + cookie_buckets * BUCKET_SIZE).next_multiple_of(SECTION);
    layout.record_buckets_offset = off;
    off = (off + record_buckets * BUCKET_SIZE).next_multiple_of(SECTION);
    layout.deadlines_offset = off;
    off = (off + layout.file_stripes as u64 * std::mem::size_of::<AtomicU64>() as u64)
        .next_multiple_of(SECTION);
    for table in 0..TABLES {
        layout.tables[table] =
            TableLay { offset: off, size: sizes[table] as u32, count: (counts[table] + 1) as u32 };
        off = (off + sizes[table] * (counts[table] + 1)).next_multiple_of(SECTION);
    }
    // The second copy of the fixed block comes after the last table, so
    // that no table moves.
    layout.total = off + FIXED_COPY_SECTION;
    layout
}

pub struct Region {
    pub base: *mut u8,
    pub len: usize,
    /// The fixed block as this process adopted it, from a copy whose
    /// checksum agrees. The engine takes the layout and the secret from it.
    pub fixed: Fixed,
    pub fd: i32,
    /// The fork generation it was mapped in (sys.rs).
    gen: u64,
    /// A region file's descriptor is closed with the region. A memfd's is
    /// kept while the process lives (S10.6).
    close_fd: bool,
    /// The region is in this process's heap (heap_region), not mapped.
    heap: bool,
}

unsafe impl Send for Region {}
unsafe impl Sync for Region {}

impl Drop for Region {
    fn drop(&mut self) {
        if self.heap {
            unsafe {
                std::alloc::dealloc(
                    self.base,
                    std::alloc::Layout::from_size_align(self.len, SECTION as usize).unwrap(),
                )
            };
            return;
        }
        unmap(self.base, self.len);
        // A forked child leaves the descriptors it inherited open, because
        // any close drops all its record locks on the file, its liveness
        // lock too (byte_lock).
        if self.close_fd && self.gen == crate::sys::fork_gen() {
            unsafe { libc::close(self.fd) };
        }
    }
}

/// The inaccessible space on each side of a region's mapping, and the
/// alignment of its start (S10.8). It is a multiple of every page size
/// that amd64 and arm64 use.
pub const GUARD: usize = 2 << 20;

/// The bytes from a region's start to the first 2 MiB boundary at or past
/// its end. The guard above starts after the region's last page and ends
/// GUARD bytes past that boundary, so placing it needs no page size.
fn span(len: usize) -> usize {
    len.next_multiple_of(GUARD)
}

/// A region's mapping with its two guards, which its drop unmaps.
struct Mapped {
    base: *mut u8,
    len: usize,
}

impl Mapped {
    /// Hands the mapping to a Region, whose drop unmaps it.
    fn keep(self) -> *mut u8 {
        let base = self.base;
        std::mem::forget(self);
        base
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        unmap(self.base, self.len);
    }
}

/// Unmaps a region that map_fd mapped, with its guards.
fn unmap(base: *mut u8, len: usize) {
    let low = base as usize - GUARD;
    unsafe { libc::munmap(low as *mut libc::c_void, span(len) + 2 * GUARD) };
}

/// Maps `len` bytes of `fd` at a 2 MiB boundary, with a guard of at least
/// GUARD bytes on each side (S10.8). It reserves room for the guards and
/// the alignment, maps the region over the middle of the reservation, and
/// gives back the rest. A reservation that fails fails the map, since a
/// region without guards would take the overruns of its neighbours.
fn map_fd(fd: i32, len: usize) -> Result<Mapped, i32> {
    let reserved_len = span(len) + 3 * GUARD;
    let reserved = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            reserved_len,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    if reserved == libc::MAP_FAILED {
        return Err(-errno());
    }
    let reserved = reserved as usize;
    let start = (reserved + GUARD).next_multiple_of(GUARD);
    // MAP_FIXED replaces this part of the reservation, which is this
    // process's own, in one step.
    let base = unsafe {
        libc::mmap(
            start as *mut libc::c_void,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_FIXED,
            fd,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        let err = errno();
        unsafe { libc::munmap(reserved as *mut libc::c_void, reserved_len) };
        return Err(-err);
    }
    let (low, high) = (start - GUARD, start + span(len) + GUARD);
    if low > reserved {
        unsafe { libc::munmap(reserved as *mut libc::c_void, low - reserved) };
    }
    if reserved + reserved_len > high {
        unsafe { libc::munmap(high as *mut libc::c_void, reserved + reserved_len - high) };
    }
    Ok(Mapped { base: start as *mut u8, len })
}

/// Builds the region under a temporary name, then renames it, so no one
/// maps a half-built region. Each step uses the checked directory (S10.5).
pub fn create_region(
    path: impl AsRef<std::path::Path>,
    cfg: &Config,
    daemon: bool,
) -> Result<Region, i32> {
    create_region_at(crate::sys::region_dir(path)?, cfg, daemon, false)
}

/// create_region in a checked directory. With `keep`, a region that
/// appeared meanwhile stays, and the result is -EEXIST (tnl_serve, S10.1).
pub fn create_region_at(
    dir: crate::sys::RegionDir,
    cfg: &Config,
    daemon: bool,
    keep: bool,
) -> Result<Region, i32> {
    static TMP_NUMBER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let layout = compute_layout(cfg);
    let number = TMP_NUMBER.fetch_add(1, Relaxed);
    let mut tmp = dir.base.to_bytes().to_vec();
    tmp.extend_from_slice(format!(".tmp.{}.{}", unsafe { libc::getpid() }, number).as_bytes());
    let tmp = std::ffi::CString::new(tmp).unwrap();
    let gen = crate::sys::fork_gen();
    unsafe { libc::unlinkat(dir.fd, tmp.as_ptr(), 0) };
    let fd = unsafe {
        libc::openat(
            dir.fd,
            tmp.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        let err = errno();
        unsafe { libc::close(dir.fd) };
        return Err(-err);
    }
    let undo = |err: i32| {
        unsafe {
            libc::close(fd);
            libc::unlinkat(dir.fd, tmp.as_ptr(), 0);
            libc::close(dir.fd);
        }
        Err(err)
    };
    if unsafe { libc::fchmod(fd, 0o600) } != 0
        || unsafe { libc::ftruncate(fd, layout.total as i64) } != 0
    {
        return undo(-errno());
    }
    let mapped = match map_fd(fd, layout.total as usize) {
        Ok(mapped) => mapped,
        Err(err) => return undo(err),
    };
    let fixed = init_region(mapped.base, &layout, daemon);
    let moved = if keep {
        let status = unsafe {
            libc::renameat2(dir.fd, tmp.as_ptr(), dir.fd, dir.base.as_ptr(), libc::RENAME_NOREPLACE)
        };
        if status != 0 && errno() == libc::EINVAL {
            // RENAME_NOREPLACE is not supported here. A link also fails if
            // the name exists.
            unsafe {
                libc::linkat(dir.fd, tmp.as_ptr(), dir.fd, dir.base.as_ptr(), 0) == 0
                    && libc::unlinkat(dir.fd, tmp.as_ptr(), 0) == 0
            }
        } else {
            status == 0
        }
    } else {
        unsafe { libc::renameat(dir.fd, tmp.as_ptr(), dir.fd, dir.base.as_ptr()) == 0 }
    };
    if !moved {
        let err = errno();
        drop(mapped);
        return undo(-err);
    }
    unsafe { libc::close(dir.fd) };
    let len = layout.total as usize;
    crate::protect::tag(mapped.base, len);
    Ok(Region { base: mapped.keep(), len, fixed, fd, gen, close_fd: true, heap: false })
}

/// Fills the header of a zeroed region, and returns its fixed block. Both
/// copies of the block, with their checksums, are written before the magic
/// word, which goes last. The `&mut` is sound because no other process
/// looks at a region without the magic word, so nothing else reaches these
/// bytes yet.
fn init_region(base: *mut u8, layout: &Layout, daemon: bool) -> Fixed {
    let fixed = Fixed {
        version: FORMAT,
        daemon: daemon as u32,
        uid: crate::sys::random_u64(),
        layout: *layout,
        secret: crate::sys::random_u64(),
        created: crate::sys::wall_s(),
    };
    let len = layout.total as usize;
    unsafe {
        write_block(base, len, BlockCopy::Header, &fixed);
        write_block(base, len, BlockCopy::End, &fixed);
    }
    let header = unsafe { &mut *(base as *mut Header) };
    header.now_s.store(fixed.created, Relaxed);
    header.token_seq.store(1, Relaxed);
    // An open's `moves` of 0 skips its check, so no count reads as 0.
    header.moves.store(1, Relaxed);
    for table_state in header.tables.iter() {
        table_state.high_water.store(1, Relaxed);
    }
    // The cleanup identity's context, the last one, is in use from the start.
    let table_layout = &layout.tables[TABLE_CTX];
    let ctx_slot = unsafe {
        &mut *(base.add(
            table_layout.offset as usize
                + table_layout.size as usize * (table_layout.count as usize - 1),
        ) as *mut CtxSlot)
    };
    ctx_slot.header.state.store(SLOT_USED, Relaxed);
    ctx_slot.local.held_stripe.store(u32::MAX, Relaxed);
    header.magic.store(MAGIC, Release);
    fixed
}

/// A region in this process's heap, for tests where the kernel's mappings,
/// locks and doorbells cannot run (Miri). It goes with an engine in daemon
/// mode and a platform that makes no system calls.
pub fn heap_region(cfg: &Config) -> Region {
    let layout = compute_layout(cfg);
    let len = layout.total as usize;
    let base = unsafe {
        std::alloc::alloc_zeroed(
            std::alloc::Layout::from_size_align(len, SECTION as usize).unwrap(),
        )
    };
    assert!(!base.is_null(), "no memory for a region");
    let fixed = init_region(base, &layout, true);
    Region { base, len, fixed, fd: -1, gen: 0, close_fd: false, heap: true }
}

pub fn map_region(path: impl AsRef<std::path::Path>) -> Result<Region, i32> {
    map_region_at(crate::sys::region_dir(path)?)
}

/// The format version and layout of region file `key` in `dir`, read
/// without a mapping from the copy of its fixed block that `fixed_in_file`
/// picks, or None if the file is no region of this format. It closes a
/// descriptor of the file, which drops this process's record locks on it,
/// so a process attached to the region must not call it.
pub fn region_layout_at(dir: &crate::sys::RegionDir, key: (u64, u64)) -> Option<(u32, Layout)> {
    let fd = unsafe {
        libc::openat(dir.fd, dir.base.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
    };
    if fd < 0 {
        return None;
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let found = if unsafe { libc::fstat(fd, &mut stat) } == 0
        && (stat.st_dev as u64, stat.st_ino as u64) == key
    {
        fixed_in_file(fd, stat.st_size as u64)
    } else {
        None
    };
    unsafe { libc::close(fd) };
    found.map(|fixed| (fixed.version, fixed.layout))
}

/// Maps the region. The file it opens must be the one checked (S10.5). Its
/// fixed block comes from a copy whose checksum agrees (`adopt_block`).
pub fn map_region_at(dir: crate::sys::RegionDir) -> Result<Region, i32> {
    let fail = |err: i32| {
        unsafe { libc::close(dir.fd) };
        Err(err)
    };
    let key = match crate::sys::region_file_key(&dir) {
        Ok(found) => found,
        Err(err) => return fail(err),
    };
    let gen = crate::sys::fork_gen();
    let fd = unsafe {
        libc::openat(dir.fd, dir.base.as_ptr(), libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC)
    };
    if fd < 0 {
        return fail(-errno());
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0
        || (stat.st_dev, stat.st_ino) != key
        || (stat.st_size as usize) < std::mem::size_of::<Header>()
    {
        unsafe { libc::close(fd) };
        return fail(-libc::EPERM);
    }
    let len = stat.st_size as usize;
    let mapped = match map_fd(fd, len) {
        Ok(mapped) => mapped,
        Err(err) => {
            unsafe { libc::close(fd) };
            return fail(err);
        }
    };
    unsafe { libc::close(dir.fd) };
    // Keep touched pages out of swap (ARCHITECTURE.SECURITY.md section 4).
    // It may fail, since without CAP_IPC_LOCK the limit counts the whole mapping.
    unsafe { libc::mlock2(mapped.base as *const libc::c_void, len, libc::MLOCK_ONFAULT) };
    let mut region = Region {
        base: mapped.keep(),
        len,
        fixed: Fixed::default(),
        fd,
        gen,
        close_fd: true,
        heap: false,
    };
    let header = unsafe { &*(region.base as *const Header) };
    if header.magic.load(Acquire) != MAGIC {
        return Err(-libc::ENOENT);
    }
    region.fixed = unsafe { mapped_block(region.base, len, -libc::ENOENT) }?;
    if region.fixed.version != FORMAT || region.fixed.layout.total as usize != len {
        return Err(-libc::ENOENT);
    }
    if !layout_sound(&region.fixed.layout) {
        return Err(-libc::EUCLEAN);
    }
    crate::protect::tag(region.base, len);
    Ok(region)
}

/// The seals a region memfd carries. No one can shrink it under the
/// others' mappings, which would raise SIGBUS in them. It never grows, and
/// its seals never change.
pub const SEALS: i32 = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

/// Makes a region in a memfd, as tnlockd does (ARCHITECTURE.DAEMON.md,
/// "The handout"). The memfd gets mode 0600, is sized once, then sealed. A
/// memfd starts 0666 with MFD_NOEXEC_SEAL and 0777 without it. Returns the
/// descriptor and the region's id. MFD_NOEXEC_SEAL is asked for where the
/// kernel has it, though it guards nothing here.
pub fn memfd_region(cfg: &Config) -> Result<(i32, u64), i32> {
    memfd_region_named(c"tnlock", cfg)
}

/// memfd_region with the memfd named `name`. /proc shows it as
/// "/memfd:NAME (deleted)", which is how tnlockd finds its own again.
pub fn memfd_region_named(name: &std::ffi::CStr, cfg: &Config) -> Result<(i32, u64), i32> {
    let layout = compute_layout(cfg);
    let len = layout.total as usize;
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    let mut fd = unsafe { libc::memfd_create(name.as_ptr(), flags | libc::MFD_NOEXEC_SEAL) };
    if fd < 0 && errno() == libc::EINVAL {
        fd = unsafe { libc::memfd_create(name.as_ptr(), flags) };
    }
    if fd < 0 {
        return Err(-errno());
    }
    let fail = |err: i32| {
        unsafe { libc::close(fd) };
        Err(err)
    };
    if unsafe { libc::fchmod(fd, 0o600) } != 0 || unsafe { libc::ftruncate(fd, len as i64) } != 0 {
        return fail(-errno());
    }
    let mapped = match map_fd(fd, len) {
        Ok(mapped) => mapped,
        Err(err) => return fail(err),
    };
    let id = init_region(mapped.base, &layout, false).uid;
    drop(mapped);
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS) } != 0 {
        return fail(-errno());
    }
    Ok((fd, id))
}

/// Maps the region in memfd `fd`, from the handout (S10.6) or made here. It
/// must be a regular file of `size` bytes, sealed against shrinking and
/// growing, whose fixed block is a region of this format with id `id`.
/// Otherwise the result is -EPROTO. A layout that layout_sound refuses,
/// or a fixed block whose copies both fail their checksums, gives
/// -EUCLEAN. The descriptor stays open when the region goes, because
/// closing any of its descriptors would drop this process's liveness lock
/// (S10.6).
pub fn map_region_fd(fd: i32, id: u64, size: u64) -> Result<Region, i32> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(-errno());
    }
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    let need = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_size as u64 != size
        || (size as usize) < std::mem::size_of::<Header>()
        || seals < 0
        || seals & need != need
    {
        return Err(-libc::EPROTO);
    }
    let len = size as usize;
    let mapped = map_fd(fd, len)?;
    unsafe { libc::mlock2(mapped.base as *const libc::c_void, len, libc::MLOCK_ONFAULT) };
    let gen = crate::sys::fork_gen();
    let mut region = Region {
        base: mapped.keep(),
        len,
        fixed: Fixed::default(),
        fd,
        gen,
        close_fd: false,
        heap: false,
    };
    let header = unsafe { &*(region.base as *const Header) };
    if header.magic.load(Acquire) != MAGIC {
        return Err(-libc::EPROTO);
    }
    region.fixed = unsafe { mapped_block(region.base, len, -libc::EPROTO) }?;
    if region.fixed.version != FORMAT
        || region.fixed.layout.total as usize != len
        || region.fixed.uid != id
    {
        return Err(-libc::EPROTO);
    }
    if !layout_sound(&region.fixed.layout) {
        return Err(-libc::EUCLEAN);
    }
    crate::protect::tag(region.base, len);
    Ok(region)
}

/// Is `layout` the layout compute_layout makes for the config it implies?
///
/// The layout is region data. Whoever made the region wrote it, and every
/// attached process can write it. It alone says where each table, stripe,
/// bucket array and process slot is, and how far it runs (valid_idx,
/// slot_ptr). So a header is adopted only if recomputing it from its own
/// config gives back every offset, count and mask. One whose offsets,
/// counts or masks a peer's bug or a torn write changed is refused rather
/// than followed. `shards`, `break_timeout_ms`, `file_locks` and
/// `file_streams` come from the header unchecked, so a changed one passes.
/// None of them places anything, so the worst it does is a wrong cap or
/// timeout.
pub fn layout_sound(layout: &Layout) -> bool {
    let cfg = Config {
        size: std::mem::size_of::<Config>() as u32,
        max_files: layout.tables[TABLE_FILE].count.wrapping_sub(1),
        max_procs: layout.max_procs,
        shards: layout.shards,
        break_timeout_ms: layout.break_timeout_ms,
        flags: 0,
        file_locks: layout.file_locks,
        file_streams: layout.file_streams,
        pad: 0,
    };
    cfg.max_files != 0
        && cfg.max_procs != 0
        && cfg.break_timeout_ms != 0
        && compute_layout(&cfg) == *layout
}

// Record sizes are part of the layout, which does not depend on the build
// (R7.2). The gate also compares like with like (R8.4).
const _: () = assert!(
    std::mem::size_of::<FileSlot>() == 192 && std::mem::offset_of!(FileSlot, open_count) == 68
);
const _: () = assert!(
    std::mem::offset_of!(FileSlot, bucket) == 92
        && std::mem::offset_of!(FileSlot, recall_count) == 144
);
// A rollback must not bring back a 1 in `quiet` (Engine::mark_quiet).
const _: () = assert!(
    std::mem::offset_of!(FileSlot, quiet) == 184
        && std::mem::offset_of!(FileSlot, quiet) >= <FileSlot as Journalled>::END
);
const _: () = assert!(
    std::mem::offset_of!(FileSlot, delete_cookie) == 136
        && std::mem::offset_of!(FileSlot, delete_path) == 148
        && std::mem::offset_of!(FileSlot, orphan_grant_count) == 152
);
const _: () =
    assert!(std::mem::size_of::<OpenSlot>() == 256 && std::mem::offset_of!(OpenSlot, names) == 128);
// An open reads `attaches` from the cache line of `now_s`. It writes its
// stamp in the slot's first line, with the fields beside it.
const _: () = assert!(
    std::mem::offset_of!(Header, now_s) == 384
        && std::mem::offset_of!(Header, attaches) == 392
        && std::mem::offset_of!(OpenSlot, attaches_before) == 44
);
const _: () = assert!(std::mem::size_of::<GrantSlot>() == 128);
const _: () = assert!(std::mem::size_of::<LockSlot>() == 128);
const _: () = assert!(
    std::mem::size_of::<WaiterSlot>() == 192 && std::mem::offset_of!(WaiterSlot, event) == 40
);
const _: () = assert!(std::mem::size_of::<BlobSlot>() == 1152);
const _: () = assert!(std::mem::size_of::<CookieSlot>() == 64);
const _: () =
    assert!(std::mem::size_of::<RecHdr>() == 72 && std::mem::size_of::<RecHdr>() + RECS_MAX == 512);
// A chain walk reads one cache line (rec_find).
const _: () = assert!(std::mem::offset_of!(RecHdr, key) + 8 * ID_WORDS <= 64);
const _: () = assert!(std::mem::size_of::<ProcSlot>() == 128);
const _: () = assert!(std::mem::size_of::<NameSlot>() == 256);
const _: () = assert!(std::mem::size_of::<Stripe>() == 576);
const _: () = assert!(
    std::mem::offset_of!(Stripe, rename_hold_count) == 12
        && std::mem::offset_of!(Stripe, pending_mask) == 16
        && std::mem::offset_of!(Stripe, moved) == 552
);
const _: () = assert!(std::mem::size_of::<RenameHold>() == 32);
const _: () = assert!(std::mem::size_of::<MovedPath>() == 32);
const _: () = assert!(std::mem::size_of::<Announced>() == 24);
const _: () = assert!(std::mem::size_of::<CtxSlot>() == 143808);
// Each header field keeps its place, and so its cache line, since calls
// write the live ones. So the checksum and the scrub's block come after
// them. The header fits in 14 sections, so the process slots and every
// table after them keep their offsets too (compute_layout).
const _: () = assert!(
    std::mem::offset_of!(Header, magic) == 0
        && std::mem::offset_of!(Header, version) == 8
        && std::mem::offset_of!(Header, daemon) == 12
        && std::mem::offset_of!(Header, uid) == 16
        && std::mem::offset_of!(Header, layout) == 24
        && std::mem::offset_of!(Header, secret) == 352
        && std::mem::offset_of!(Header, token_seq) == 360
        && std::mem::offset_of!(Header, sweep_ms) == 368
        && std::mem::offset_of!(Header, created) == 376
        && std::mem::offset_of!(Header, now_s) == 384
        && std::mem::offset_of!(Header, attaches) == 392
        && std::mem::offset_of!(Header, totals) == 400
        && std::mem::offset_of!(Header, tables) == 512
        && std::mem::offset_of!(Header, deleter) == 51200
        && std::mem::offset_of!(Header, renames) == 51208
        && std::mem::offset_of!(Header, moves) == 53256
        && std::mem::offset_of!(Header, moved) == 53264
        && std::mem::offset_of!(Header, announced) == 54288
        && std::mem::offset_of!(Header, fixed_checksum) == 55824
        && (std::mem::size_of::<Header>() as u64).next_multiple_of(SECTION) == 14 * SECTION
);
// The scrub's block follows the checksum on a line of its own, so that
// tnlockd's writes share no cache line with a field that calls write.
const _: () = assert!(
    std::mem::offset_of!(Header, scrub) == 55872
        && std::mem::size_of::<ScrubBlock>() == 64
        && std::mem::size_of::<Header>() == 55936
);
// A context's ring of refusals takes part of its block's padding, so the
// undo logs and the mailbox after the block keep their page offsets.
const _: () = assert!(
    std::mem::offset_of!(CtxLocal, counters) == 1456
        && std::mem::offset_of!(CtxLocal, refusals) % std::mem::size_of::<u64>() == 0
        && std::mem::offset_of!(CtxLocal, _pad)
            == std::mem::offset_of!(CtxLocal, refusals) + std::mem::size_of::<Refusals>()
);
