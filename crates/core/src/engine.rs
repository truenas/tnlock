// SPDX-License-Identifier: LGPL-3.0-or-later
//! This module gives typed access to the region, and runs transactions
//! under stripe locks with undo logs. The slot allocator is in alloc.rs.
//! A transaction copies an object's bytes into its context's undo log
//! before it changes them, and the stripe names that log. Frees and events
//! wait for the commit. A locker that takes over from a dead holder rolls
//! the log back, or finishes it if the commit mark is set. So a crash
//! leaves the stripe as it was before the operation or after it.

use crate::abi::{FileId, Key, CACHE_HANDLE, CACHE_READ, CACHE_WRITE};
use crate::layout::*;
use crate::lock::Liveness;
use crate::platform::{Native, Platform};
use crate::records::{RecKeyed, REC_KIND_KEY};
use crate::refusals::{site, Refusal, Site};
use std::sync::atomic::{compiler_fence, AtomicU32, AtomicU64, AtomicU8, Ordering::*};

/// The engine over one region. `P` is its platform (platform.rs).
pub struct Engine<P: Platform = Native> {
    pub region: Region,
    pub layout: Layout,
    pub uid: u64,
    /// The region's secret (Header::secret), kept here for the hashes.
    pub secret: u64,
    /// Daemon mode, for tests. Liveness then comes from slot states, so one
    /// process acts as many owners.
    pub daemon: bool,
    /// This process's slot, 0 in daemon mode. While the process ends dead
    /// owners so that it can attach, it is the cleanup identity instead
    /// (procs.rs `clean_claim`). `holder_alive` counts it alive unchecked.
    pub identity: AtomicU32,
    files: *mut FileSlot,
    opens: *mut OpenSlot,
    // The other tables a call reaches by index, as typed pointers. Each
    // table's stride is its slot type's size, and an attach refuses any other
    // layout (layout_sound). So `add(index)` gives the slot that `slot_ptr`
    // computes, without loading the table's offset and stride each time.
    grants: *mut GrantSlot,
    locks: *mut LockSlot,
    waiters: *mut WaiterSlot,
    blobs: *mut BlobSlot,
    cookies: *mut CookieSlot,
    ctxs: *mut CtxSlot,
    pub(crate) open_slots: u32,
    /// The file table's slot count, beside the open table's, so the I/O check
    /// bounds a handle's two slot numbers from one cache line.
    pub(crate) file_slots: u32,
    /// No record chain is longer than both record tables' slots together.
    pub(crate) rec_steps: u32,
    /// Each table's slot count, from the layout. It bounds every index read
    /// from the region (`valid_idx`). An address can scale an index by 4,
    /// the size of these entries, so a lookup by table needs no shift. The
    /// layout's 16-byte entries would need one.
    pub(crate) counts: [u32; TABLES],
    pub platform: P,
}

/// Who calls, with generations. `identity` is the one that takes the locks.
/// `log` names the context whose undo logs and slot cache are used, the
/// caller's or its combiner's.
#[derive(Clone, Copy, Debug, Default)]
pub struct Caller {
    pub proc_: u32,
    pub proc_gen: u32,
    pub ctx: u32,
    pub ctx_gen: u32,
    pub shard: u32,
    pub identity: u32,
    pub log: u32,
}

impl Caller {
    /// `proc_` and `proc_gen` as one word, as OpenSlot::owner_pair has them.
    #[inline]
    pub fn owner_pair(&self) -> u64 {
        self.proc_ as u64 | (self.proc_gen as u64) << 32
    }

    pub fn new(proc_: u32, proc_gen: u32, ctx: u32, ctx_gen: u32) -> Caller {
        // Each context takes its own shard, so one process's threads spread
        // out.
        Caller { proc_, proc_gen, ctx, ctx_gen, shard: ctx, identity: proc_, log: ctx }
    }
}

/// Context `ctx` at generation `ctx_gen` as one word, as the header names
/// the deleter and the owners of rename holds and announced moves.
#[inline]
pub(crate) fn ctx_word(ctx: u32, ctx_gen: u32) -> u64 {
    ctx as u64 | (ctx_gen as u64) << 32
}

/// A combiner cannot finish this request, because it would have to end a
/// dead owner or lock a second file stripe. The poster runs it again
/// itself, with no stripe held (combine.rs `again`).
pub const RUN_BY_POSTER: i32 = -100_001;

/// How many times a call starts over after it ended a dead owner or found
/// its state moved under it. A call that runs out gives -EAGAIN.
pub const RETRIES: u32 = 10000;

/// How many times a reader of a sequence-locked word tries before it takes
/// what it has.
pub const SEQ_TRIES: u32 = 1000;

thread_local! {
    /// The stripe this thread holds as a combiner, or u32::MAX for none.
    pub static HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(u32::MAX) };
    /// This thread's last commit sequence from the change hook (R6), or 0.
    static LAST_SEQ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Undo entries past the end of a full shared log, per log level.
    static SPILL: std::cell::RefCell<[Vec<Spill>; 2]> =
        const { std::cell::RefCell::new([Vec::new(), Vec::new()]) };
}

struct Spill {
    tag: u32,
    word: u32,
    place: u64,
    image: Vec<u8>,
}

pub fn last_seq() -> u64 {
    LAST_SEQ.with(|s| s.get())
}

/// This stays out of line because a cdylib's thread-local costs a call to
/// __tls_get_addr. Inlined, that call would be hoisted onto hot paths that
/// rarely need it.
#[inline(never)]
pub fn held() -> u32 {
    HELD.with(|h| h.get())
}

/// Work for after the lock is released. `gone_cookies` lists the durable
/// cookies (client, cookie) of opens that went, and flush() removes their index
/// entries.
#[derive(Default)]
pub struct Scratch {
    pub gone_cookies: Vec<(Key, u64)>,
    /// The delete path of the last close that handed one back (S3.5).
    /// tnl_close_res points into it until the context's next call.
    pub path: Vec<u8>,
    /// The file whose delete that close handed back. A combiner names it to
    /// a poster whose mailbox cannot hold the path.
    pub delete_file: FileId,
    /// Where a combiner reads the paths of the closes it serves for other
    /// contexts, so that its own close's path in `path` stays.
    pub served: Vec<u8>,
}

/// The cookies a new Scratch holds before its list grows.
const SCRATCH_COOKIES: usize = 4;

impl Scratch {
    pub fn new() -> Scratch {
        Scratch {
            gone_cookies: Vec::with_capacity(SCRATCH_COOKIES),
            path: Vec::new(),
            delete_file: FileId::default(),
            served: Vec::new(),
        }
    }
}

pub const LOG_IDLE: u32 = 0;
pub const LOG_ACTIVE: u32 = 1;
pub const LOG_COMMITTED: u32 = 2;

/// An undo log entry holds a tag, a word, and an offset or a slot as
/// index << 32 | generation. ENTRY_IMAGE adds the bytes, padded to 8.
pub const ENTRY_IMAGE: u32 = 1;
pub const ENTRY_ALLOC: u32 = 2;
pub const ENTRY_FREE: u32 = 3;
pub const ENTRY_EVENT: u32 = 4;
/// The entries go on in the log block that `place` names (index << 32 | gen).
/// It is always its segment's last entry. The value lies far from the
/// others, so the commit's tests of the tag stay plain compares.
pub const ENTRY_NEXT_BLOCK: u32 = 0x100;
/// Where an entry's word lies, after its 4-byte tag.
const ENTRY_WORD_AT: usize = 4;
/// Where an entry's place lies, after its word.
const ENTRY_PLACE_AT: usize = 8;
/// The bytes of an entry before its image, which are its tag, word and place.
const ENTRY_HEADER: usize = 16;
/// An image is padded to a multiple of this, which keeps the next entry's place
/// aligned.
const IMAGE_ALIGN: usize = 8;
/// The length of a 32-bit word's image, such as a link's.
const WORD_IMAGE: usize = std::mem::size_of::<u32>();
/// The length of the image of a file slot's logged fields (`Journalled`).
const FILE_IMAGE: usize = 128;
/// Bytes kept free at the end of the log and of each block for an
/// ENTRY_NEXT_BLOCK entry.
const NEXT_BLOCK_ROOM: usize = ENTRY_HEADER;
/// The bytes of a context's undo log that hold entries, between its header
/// and its notes.
const LOG_ENTRIES: usize = LOG_NOTES_AT - std::mem::size_of::<LogHdr>();
/// How far the entries of a context's undo log may run, which leaves room
/// for an ENTRY_NEXT_BLOCK entry.
const LOG_ROOM: u32 = (LOG_ENTRIES - NEXT_BLOCK_ROOM) as u32;
/// How far the entries of a log block may run, as for LOG_ROOM.
const BLOCK_ROOM: u32 = (BLOCK_DATA - NEXT_BLOCK_ROOM) as u32;
/// How many of the ranges it logged last a transaction remembers, a power of
/// two.
const RECENT_RANGES: usize = 4;
/// Set in `Txn::trouble` when a table was full, so the transaction rolls back.
const TROUBLE_FULL: u8 = 1;
/// Set in `Txn::trouble` once the transaction has noted a refusal, and so
/// its log's `LogNotes` count is its own.
const TROUBLE_NOTED: u8 = 2;
/// A range's key is its offset with its length shifted up this far, above
/// any offset in a region.
const RANGE_LEN_SHIFT: u32 = 48;

/// SplitMix64's output multipliers.
const SPLITMIX_MUL1: u64 = 0xbf58_476d_1ce4_e5b9;
const SPLITMIX_MUL2: u64 = 0x94d0_49bb_1331_11eb;
/// 2^64 divided by the golden ratio, SplitMix64's increment.
const GOLDEN_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
/// xxHash64's second prime.
const XXH_PRIME64_2: u64 = 0xc2b2_ae3d_27d4_eb4f;
/// MurmurHash2's multiplier.
const MURMUR2_MUL: u64 = 0x5bd1_e995;
/// The salt of the hash seed of a record keyed by a `Key` (`rec_place`).
const KEY_RECORD_SALT: u64 = 0xa5a5;
/// The salt of the hash seed of a record keyed by a file.
const FILE_RECORD_SALT: u64 = 0x5a5a;

/// SplitMix64's output function, which mixes a word one-to-one.
#[inline]
pub fn mix64(mut word: u64) -> u64 {
    word ^= word >> 30;
    word = word.wrapping_mul(SPLITMIX_MUL1);
    word ^= word >> 27;
    word = word.wrapping_mul(SPLITMIX_MUL2);
    word ^ (word >> 31)
}

#[inline]
/// A file's hash. It mixes every field but the pad and the stream, each
/// through its own one-to-one map. So a file and its streams share a group
/// of buckets and a stripe (Engine::file_place). Ids are still compared
/// whole.
pub fn hash_file(file: &FileId) -> u64 {
    mix64(
        file.fsid.wrapping_mul(GOLDEN_GAMMA)
            ^ file.ino.rotate_left(23)
            ^ (file.gen as u64).wrapping_mul(XXH_PRIME64_2)
            ^ MURMUR2_MUL,
    )
}

/// A key's hash, mixed with `seed`.
#[inline]
pub fn hash_key(key: &Key, seed: u64) -> u64 {
    mix64(key.hi ^ mix64(key.lo ^ seed.wrapping_mul(GOLDEN_GAMMA)))
}

pub struct Txn<'e, P: Platform = Native> {
    pub engine: &'e Engine<P>,
    pub stripe: u32,
    log: *mut LogHdr,
    /// Where entries go. It is the data of the log or of its tail block,
    /// whose entries may fill `room` bytes. The segment's length word lies
    /// LEN_BACK bytes before the data.
    data: *mut u8,
    room: u32,
    pub shard: u32,
    pub identity: u32,
    /// The context whose undo log and slot cache this transaction uses.
    ctx: u32,
    /// Zero unless the end has more to do than commit (TROUBLE_*), so
    /// `done` tests one byte.
    trouble: u8,
    active: bool,
    held: bool,
    /// The ranges logged last. A rollback needs only a range's first image.
    recent: [usize; RECENT_RANGES],
    ranges_logged: usize,
    /// Entries went to the spill, or may have for a combiner.
    spilled: bool,
}

unsafe impl<P: Platform> Send for Engine<P> {}
unsafe impl<P: Platform> Sync for Engine<P> {}

impl<P: Platform> Liveness for Engine<P> {
    fn holder_alive(&self, id: u32) -> bool {
        // F_GETLK does not see this process's own locks. Daemon mode takes none.
        if self.daemon || id == self.identity.load(Relaxed) {
            return true;
        }
        self.id_alive(id)
    }
    fn coarse_ms(&self) -> u64 {
        self.platform.coarse_ms()
    }
}

impl Engine<Native> {
    pub fn new(region: Region, daemon: bool) -> Engine {
        Engine::with_platform(region, daemon, Native)
    }
}

impl<P: Platform> Engine<P> {
    /// The engine takes the layout, the id and the secret from the fixed
    /// block that the region's mapping adopted, never from the header again.
    pub fn with_platform(region: Region, daemon: bool, platform: P) -> Engine<P> {
        let layout = region.fixed.layout;
        let files =
            unsafe { region.base.add(layout.tables[TABLE_FILE].offset as usize) as *mut FileSlot };
        let opens =
            unsafe { region.base.add(layout.tables[TABLE_OPEN].offset as usize) as *mut OpenSlot };
        let base = region.base;
        let at = |t: usize| unsafe { base.add(layout.tables[t].offset as usize) };
        Engine {
            layout,
            uid: region.fixed.uid,
            secret: region.fixed.secret,
            region,
            daemon,
            identity: AtomicU32::new(0),
            files,
            opens,
            grants: at(TABLE_GRANT) as *mut GrantSlot,
            locks: at(TABLE_LOCK) as *mut LockSlot,
            waiters: at(TABLE_WAITER) as *mut WaiterSlot,
            blobs: at(TABLE_BLOB) as *mut BlobSlot,
            cookies: at(TABLE_COOKIE) as *mut CookieSlot,
            ctxs: at(TABLE_CTX) as *mut CtxSlot,
            open_slots: layout.tables[TABLE_OPEN].count,
            file_slots: layout.tables[TABLE_FILE].count,
            rec_steps: layout.tables[TABLE_RECORDS_SMALL]
                .count
                .saturating_add(layout.tables[TABLE_RECORDS_LARGE].count),
            counts: std::array::from_fn(|t| layout.tables[t].count),
            platform,
        }
    }

    #[inline]
    pub fn hdr(&self) -> &Header {
        unsafe { &*(self.region.base as *const Header) }
    }

    /// Slots 1 to `max_procs`, then the cleanup identity's (procs.rs).
    #[inline]
    pub fn proc_slot(&self, index: u32) -> &ProcSlot {
        debug_assert!(index >= 1 && index <= self.layout.max_procs + 1);
        unsafe {
            &*((self.region.base.add(self.layout.procs_offset as usize) as *const ProcSlot)
                .add(index as usize))
        }
    }

    #[inline]
    pub fn stripe(&self, index: u32) -> &Stripe {
        unsafe {
            &*((self.region.base.add(self.layout.stripes_offset as usize) as *const Stripe)
                .add(index as usize))
        }
    }

    pub fn nstripes(&self) -> u32 {
        self.layout.file_stripes + self.layout.cookie_stripes + self.layout.record_stripes
    }

    /// Slot `index` of table `table` as a pointer, from the layout's offset and
    /// stride. It serves the tables without a typed pointer (records, names,
    /// log blocks), and any slot's header.
    #[inline]
    pub fn slot_ptr<T>(&self, table: usize, index: u32) -> *mut T {
        let table_layout = &self.layout.tables[table];
        debug_assert!(index < table_layout.count);
        unsafe {
            self.region
                .base
                .add(table_layout.offset as usize + table_layout.size as usize * index as usize)
                as *mut T
        }
    }

    #[inline]
    pub fn slot_hdr(&self, table: usize, index: u32) -> &SlotHdr {
        unsafe { &*self.slot_ptr::<SlotHdr>(table, index) }
    }

    #[inline]
    pub fn valid_idx(&self, table: usize, index: u32) -> bool {
        index != 0 && index < self.counts[table]
    }

    /// One past the last slot of table `table` ever handed out, where a scan
    /// of the table stops. The high-water mark is region data, so it is
    /// bounded by the table's count.
    #[inline]
    pub fn scan_end(&self, table: usize) -> u32 {
        self.hdr().tables[table].high_water.load(Relaxed).min(self.counts[table])
    }

    /// Context `ctx`'s combining mailbox, as a pointer. A combiner shares it
    /// while a request is posted (combine.rs).
    #[inline]
    pub fn mbox(&self, ctx: u32) -> *mut Mbox {
        unsafe { std::ptr::addr_of_mut!((*self.ctx_ptr(ctx)).mbox) }
    }

    /// A slot accessor hands out `&`, never `&mut`, because a slot lives in
    /// shared memory that other processes change too. The stripe lock makes a
    /// slot's body exclusive. But other processes read `header.gen`,
    /// `header.state` and `header.aux` with no lock at all
    /// (docs/ARCHITECTURE.CONCURRENCY.md section 3), which a `&mut` forbids. So
    /// scalar fields are atomics and wider ones are `Wide<T>` (layout.rs), and
    /// a shared reference can change a slot under its lock. core/tests/heap.rs
    /// runs the engine under Miri to keep it so.
    ///
    /// Some accessors hand out a raw pointer instead, where a reference would
    /// not cover what they reach. They are `slot_ptr`, `open_ptr`,
    /// `file_ptr`, `ctx_ptr`, `waiter_ptr`, `mbox`, `ctx_log` and
    /// `block_data` here, `seg` and `notes` in `Txn`, `rec_val` (records.rs)
    /// and `Wide::as_ptr`. `tests/lint.sh` refuses only a returned `&mut`, so it
    /// lets them through. They are the allowed exceptions, and each says at
    /// its definition what it is for.
    #[inline]
    pub fn file(&self, index: u32) -> &FileSlot {
        debug_assert!(index < self.layout.tables[TABLE_FILE].count);
        unsafe { &*self.files.add(index as usize) }
    }
    #[inline]
    pub fn open_s(&self, index: u32) -> &OpenSlot {
        unsafe { &*self.open_ptr(index) }
    }
    /// Open slot `index` as a pointer, for reads without its stripe's lock.
    #[inline]
    pub fn open_ptr(&self, index: u32) -> *mut OpenSlot {
        debug_assert!(index < self.open_slots);
        unsafe { self.opens.add(index as usize) }
    }
    /// File slot `index` as a pointer, for reads without its stripe's lock.
    #[inline]
    pub fn file_ptr(&self, index: u32) -> *mut FileSlot {
        debug_assert!(index < self.layout.tables[TABLE_FILE].count);
        unsafe { self.files.add(index as usize) }
    }

    /// The I/O check's fast path (S7.8). True means TNL_OK. It answers only
    /// for a file with no locks, where every range is free, so it reads no
    /// range.
    #[inline(always)]
    pub fn io_fast(&self, caller: &Caller, handle: u64) -> bool {
        // The handle names both slots (opens.rs make_handle), so neither read
        // waits for the other. Each index is first bounded against `open_slots`
        // or `file_slots`. Neither is tested against 0, the reserved slot,
        // because slot 0 is in bounds and the open table's slot 0 is never in
        // use.
        //
        // The answer stands only if the open is in use at the handle's
        // generation, carries the handle's owner and belongs to the handle's
        // file. The handle holds only the low HANDLE_GEN_BITS of the
        // generation (S1.4). So a free slot that a rollback left with its
        // owner and file must fail on its state, which the one load of the
        // generation brings along.
        let open = handle as u32 & ((1 << HANDLE_OPEN_BITS) - 1);
        let file = (handle >> (HANDLE_OPEN_BITS + HANDLE_GEN_BITS)) as u32;
        // Form the addresses first. Read through them only after the bounds check.
        let (open_slot, file_slot) =
            (self.opens.wrapping_add(open as usize), self.files.wrapping_add(file as usize));
        if open >= self.open_slots || file >= self.file_slots {
            return false;
        }
        if unsafe { (*file_slot).header.aux.load(Acquire) } != 0 {
            return false;
        }
        // No reference may cover a slot that others write, so the fields are
        // read one by one.
        unsafe {
            crate::opens::in_use_agrees((*open_slot).header.gen_state().load(Acquire), handle)
                && OpenSlot::owner_pair(open_slot).load(Relaxed) == caller.owner_pair()
                && (*open_slot).file.load(Relaxed) == file
        }
    }

    /// The fast path of `tnl_break` with BREAK_NO_HOLD (S4.7). True means
    /// TNL_OK. It answers only for a quiet file (FileSlot::quiet), where the
    /// break would change nothing. It checks the handle as `io_fast` does,
    /// and refuses an I/O open (S3.7), which the locked path rejects.
    #[inline(always)]
    pub fn break_fast(&self, caller: &Caller, handle: u64) -> bool {
        let open = handle as u32 & ((1 << HANDLE_OPEN_BITS) - 1);
        let file = (handle >> (HANDLE_OPEN_BITS + HANDLE_GEN_BITS)) as u32;
        let (open_slot, file_slot) =
            (self.opens.wrapping_add(open as usize), self.files.wrapping_add(file as usize));
        if open >= self.open_slots || file >= self.file_slots {
            return false;
        }
        if unsafe { (*file_slot).quiet.load(Acquire) } == 0 {
            return false;
        }
        unsafe {
            crate::opens::in_use_agrees((*open_slot).header.gen_state().load(Acquire), handle)
                && OpenSlot::owner_pair(open_slot).load(Relaxed) == caller.owner_pair()
                && (*open_slot).file.load(Relaxed) == file
                && (*open_slot).open_state.load(Relaxed) & OPEN_STATE_IO == 0
        }
    }

    /// Context slot `ctx` as a pointer, from which `ctx_log` and `mbox` reach
    /// the parts in `UnsafeCell`s without a reference.
    #[inline]
    pub fn ctx_ptr(&self, ctx: u32) -> *mut CtxSlot {
        debug_assert!(ctx < self.counts[TABLE_CTX]);
        unsafe { self.ctxs.add(ctx as usize) }
    }

    /// Waiter or event node `node` as a pointer (events.rs).
    #[inline]
    pub fn waiter_ptr(&self, node: u32) -> *mut WaiterSlot {
        debug_assert!(node < self.counts[TABLE_WAITER]);
        unsafe { self.waiters.add(node as usize) }
    }

    /// The count of file `file`'s locks that the I/O check sees
    /// (FileSlot::lock_count).
    #[inline]
    pub fn io_locks(&self, file: u32) -> &AtomicU32 {
        // The reference comes from the slot's pointer, since callers hold it
        // across other accesses to the slot.
        unsafe { &(*self.file_ptr(file)).header.aux }
    }

    /// Grant `grant`'s link to its unread break (GrantSlot::unread). The inbox
    /// lock of the grant's home covers it, not the stripe lock. So it is
    /// reached through a reference to this field alone.
    #[inline]
    pub fn grant_unread(&self, grant: u32) -> &AtomicU32 {
        debug_assert!(grant < self.counts[TABLE_GRANT]);
        unsafe { &(*self.grants.add(grant as usize)).unread }
    }

    /// A lock of file `file` went and its removal committed, so the I/O check
    /// may now see it gone. The file's stripe lock makes this the one writer.
    /// Context `log` counts a refusal.
    #[inline]
    pub fn lock_gone(&self, log: u32, file: u32) {
        if self.link_ok(log, site::LOCK_GONE, TABLE_FILE, file) {
            let counter = self.io_locks(file);
            let count = counter.load(Relaxed);
            if count > 0 {
                counter.store(count - 1, Release);
            }
        }
    }
    #[inline]
    pub fn grant(&self, index: u32) -> &GrantSlot {
        debug_assert!(index < self.counts[TABLE_GRANT]);
        unsafe { &*self.grants.add(index as usize) }
    }
    /// The grant of open slot `open_slot`, with its index, or None if the open
    /// has none. The index is a region word, so it is bounded before it
    /// becomes a pointer. Otherwise a peer's bug or a torn write could
    /// make a pointer out of any value (`tests/bounds.rs`). An index past
    /// the table reads as no grant, which refuses rather than grants, and
    /// counts as a refusal for context `log`.
    #[inline]
    pub fn open_grant(&self, log: u32, open_slot: &OpenSlot) -> Option<(u32, &GrantSlot)> {
        let index = open_slot.grant.load(Relaxed);
        self.link_ok(log, site::OPEN_GRANT, TABLE_GRANT, index).then(|| (index, self.grant(index)))
    }
    /// The blob of open slot `open_slot`, bounded as `open_grant` is. It is
    /// always inlined, since an out-of-line copy would move all the code laid
    /// out after it, the hot entry points too.
    #[inline(always)]
    pub fn open_blob(&self, log: u32, open_slot: &OpenSlot) -> Option<&BlobSlot> {
        let index = open_slot.blob.load(Relaxed);
        self.link_ok(log, site::OPEN_BLOB, TABLE_BLOB, index).then(|| self.blob(index))
    }
    /// A lock slot, shared. Every field is an atomic.
    #[inline]
    pub fn lock_s(&self, index: u32) -> &LockSlot {
        debug_assert!(index < self.counts[TABLE_LOCK]);
        unsafe { &*self.locks.add(index as usize) }
    }
    #[inline]
    pub fn waiter(&self, index: u32) -> &WaiterSlot {
        debug_assert!(index < self.counts[TABLE_WAITER]);
        unsafe { &*self.waiters.add(index as usize) }
    }
    /// A blob slot, shared. Its bytes are `Wide`, written under the lock that
    /// covers the open that names them.
    #[inline]
    pub fn blob(&self, index: u32) -> &BlobSlot {
        debug_assert!(index < self.counts[TABLE_BLOB]);
        unsafe { &*self.blobs.add(index as usize) }
    }
    /// A cookie slot, shared. Its fields are atomics and `Wide`, so the
    /// reference claims nothing about what other processes touch.
    #[inline]
    pub fn cookie_s(&self, index: u32) -> &CookieSlot {
        debug_assert!(index < self.counts[TABLE_COOKIE]);
        unsafe { &*self.cookies.add(index as usize) }
    }
    #[inline]
    pub fn rec(&self, table: usize, index: u32) -> &RecHdr {
        unsafe { &*self.slot_ptr::<RecHdr>(table, index) }
    }
    #[inline]
    /// A context slot, shared. Its owner writes its undo logs, and a combiner
    /// its mailbox's body, while others hold such references. So those are in
    /// `UnsafeCell`s and the other fields are atomics, and the reference
    /// claims nothing about what they write.
    pub fn ctx_s(&self, index: u32) -> &CtxSlot {
        unsafe { &*self.ctx_ptr(index) }
    }

    /// The stripe context `ctx` holds for combining, or u32::MAX for none.
    #[inline]
    pub fn held_word(&self, ctx: u32) -> &AtomicU32 {
        unsafe { &(*self.ctx_ptr(ctx)).local.held_stripe }
    }

    #[inline]
    fn bucket(&self, off: u64, index: u32) -> &AtomicU32 {
        unsafe { &*((self.region.base.add(off as usize) as *const AtomicU32).add(index as usize)) }
    }
    #[inline]
    pub fn fbucket(&self, index: u32) -> &AtomicU32 {
        self.bucket(self.layout.file_buckets_offset, index)
    }
    /// The earliest deadline (break timeout, hold end or orphan expiry) of
    /// the files of file stripe `stripe`, or 0. It is never later than
    /// theirs (files.rs).
    #[inline]
    pub fn exp(&self, stripe: u32) -> &AtomicU64 {
        unsafe {
            &*((self.region.base.add(self.layout.deadlines_offset as usize) as *const AtomicU64)
                .add(stripe as usize))
        }
    }
    #[inline]
    pub fn gbucket(&self, index: u32) -> &AtomicU32 {
        self.bucket(self.layout.grant_buckets_offset, index)
    }
    #[inline]
    pub fn cbucket(&self, index: u32) -> &AtomicU32 {
        self.bucket(self.layout.cookie_buckets_offset, index)
    }
    #[inline]
    pub fn rbucket(&self, index: u32) -> &AtomicU32 {
        self.bucket(self.layout.record_buckets_offset, index)
    }

    /// File bucket and stripe of a file id. A stream goes in one of the
    /// buckets of its file's group, picked by a hash keyed with the
    /// region's secret. So a file and its streams stay under one stripe
    /// lock, and no client can put a file's streams all in one chain.
    #[inline]
    pub fn file_place(&self, file_id: &FileId) -> (u32, u32) {
        let mut bucket = (hash_file(file_id) as u32) & self.layout.file_bucket_mask;
        if file_id.stream != 0 {
            let group_buckets = self.layout.group_buckets;
            bucket = (bucket & !(group_buckets - 1))
                | (mix64(file_id.stream ^ self.secret) as u32 & (group_buckets - 1));
        }
        (bucket, bucket >> self.layout.file_bucket_shift)
    }

    /// The buckets of the group of bucket `bucket`, where a file and its
    /// streams are.
    #[inline]
    pub fn group(&self, bucket: u32) -> std::ops::Range<u32> {
        let first = bucket & !(self.layout.group_buckets - 1);
        first..first + self.layout.group_buckets
    }

    /// The stripe of file bucket `bucket`.
    #[inline]
    pub fn bucket_stripe(&self, bucket: u32) -> u32 {
        bucket >> self.layout.file_bucket_shift
    }

    /// The file buckets under stripe `stripe`.
    pub fn stripe_buckets(&self, stripe: u32) -> std::ops::Range<u32> {
        let first = stripe << self.layout.file_bucket_shift;
        first..first + (1 << self.layout.file_bucket_shift)
    }
    #[inline]
    pub fn cookie_place(&self, client: &Key, cookie: u64) -> (u32, u32) {
        let bucket = (hash_key(client, cookie) as u32) & self.layout.cookie_bucket_mask;
        (bucket, self.layout.file_stripes + (bucket & (self.layout.cookie_stripes - 1)))
    }
    #[inline]
    pub fn rec_place<K: RecKeyed + ?Sized>(&self, namespace: u32, key: &K) -> (u32, u32) {
        let key = key.rec_key();
        let [word0, word1, word2, word3] = key.words;
        // A file's last two words go in too.
        let seed = if key.kind == REC_KIND_KEY {
            namespace as u64 ^ KEY_RECORD_SALT
        } else {
            mix64(
                word2.wrapping_mul(XXH_PRIME64_2)
                    ^ word3.rotate_left(31)
                    ^ namespace as u64
                    ^ FILE_RECORD_SALT,
            )
        };
        let bucket =
            (hash_key(&Key { hi: word0, lo: word1 }, seed) as u32) & self.layout.record_bucket_mask;
        (
            bucket,
            self.layout.file_stripes
                + self.layout.cookie_stripes
                + (bucket & (self.layout.record_stripes - 1)),
        )
    }
    /// A grant's bucket lies in its file's stripe, under that lock. The
    /// region's secret keys the hash, so clients cannot choose keys that
    /// share a bucket.
    #[inline]
    pub fn grant_bucket(&self, file_stripe: u32, file: u32, client: &Key, lease: &Key) -> u32 {
        let hash =
            hash_key(client, lease.hi ^ lease.lo.rotate_left(29) ^ file as u64 ^ self.secret);
        file_stripe * self.layout.grant_buckets + (hash as u32 & (self.layout.grant_buckets - 1))
    }

    // ---- transactions

    /// Context `ctx`'s undo log of level `level`, as a pointer. A transaction
    /// keeps it while other calls take references to the context, which the
    /// logs' `UnsafeCell` allows.
    #[inline]
    pub fn ctx_log(&self, ctx: u32, level: u32) -> *mut LogHdr {
        type LogWords = [u64; LOG_SIZE as usize / std::mem::size_of::<u64>()];
        unsafe {
            let logs = std::cell::UnsafeCell::raw_get(std::ptr::addr_of!((*self.ctx_ptr(ctx)).logs))
                as *mut LogWords;
            logs.add(level as usize) as *mut LogHdr
        }
    }

    #[inline]
    fn level_of(&self, stripe: u32) -> u32 {
        (stripe >= self.layout.file_stripes) as u32
    }

    /// The stripe this call holds for combining, as `begin` reads it, or
    /// u32::MAX for none.
    #[inline]
    pub fn held_now(&self, caller: &Caller) -> u32 {
        if caller.log != 0 {
            self.ctx_s(caller.log).local.held_stripe.load(Relaxed)
        } else {
            held()
        }
    }

    /// Locks a stripe and starts a transaction. On a stripe held for
    /// combining, it joins the combiner's open transaction instead.
    #[inline(always)]
    pub fn begin(&self, stripe: u32, caller: &Caller) -> Txn<'_, P> {
        let stripe_ref = self.stripe(stripe);
        let level = self.level_of(stripe);
        // The held stripe is kept in the context, because a cdylib's
        // thread-locals cost a call to __tls_get_addr.
        let held_stripe = if caller.log != 0 {
            self.ctx_s(caller.log).local.held_stripe.load(Relaxed)
        } else {
            held()
        };
        if held_stripe == stripe {
            let mut txn = self.txn_on(stripe, caller, level);
            txn.held = true;
            let log = unsafe { &*txn.log };
            if log.state.load(Relaxed) == LOG_ACTIVE && log.own_stripe() == stripe {
                txn.active = true;
                txn.resume();
            }
            return txn;
        }
        let dead = stripe_ref.lock.lock(caller.identity, self);
        if dead != 0 {
            self.recover(caller.log, stripe, dead, caller.identity, caller.shard);
        }
        let log_word = (caller.log << 1) | level;
        if stripe_ref.log.load(Relaxed) != log_word {
            stripe_ref.log.store(log_word, Relaxed);
        }
        self.txn_on(stripe, caller, level)
    }

    /// Marks a stripe the caller has locked as held for combining.
    pub fn hold(&self, stripe: u32, caller: &Caller) {
        let stripe_ref = self.stripe(stripe);
        let log_word = (caller.log << 1) | self.level_of(stripe);
        if stripe_ref.log.load(Relaxed) != log_word {
            stripe_ref.log.store(log_word, Relaxed);
        }
        HELD.with(|h| h.set(stripe));
        if caller.log != 0 {
            self.held_word(caller.log).store(stripe, Relaxed);
        }
    }

    pub fn unhold(&self, caller: &Caller) {
        HELD.with(|h| h.set(u32::MAX));
        if caller.log != 0 {
            self.held_word(caller.log).store(u32::MAX, Relaxed);
        }
    }

    pub fn held_commit(&self, stripe: u32, caller: &Caller) {
        let mut txn = self.txn_on(stripe, caller, self.level_of(stripe));
        let log = unsafe { &*txn.log };
        if log.state.load(Relaxed) == LOG_ACTIVE && log.own_stripe() == stripe {
            txn.active = true;
            txn.spilled = log.spill != 0;
            txn.finish();
        }
    }

    pub fn held_touch(&self, stripe: u32, caller: &Caller, word: &AtomicU32) {
        let mut txn = self.txn_on(stripe, caller, self.level_of(stripe));
        let log = unsafe { &*txn.log };
        if log.state.load(Relaxed) == LOG_ACTIVE && log.own_stripe() == stripe {
            txn.active = true;
            txn.resume();
        }
        txn.touch_u32(word);
    }

    #[inline]
    fn txn_on(&self, stripe: u32, caller: &Caller, level: u32) -> Txn<'_, P> {
        let log = self.ctx_log(caller.log, level);
        Txn {
            engine: self,
            stripe,
            log,
            data: unsafe { (log as *mut u8).add(std::mem::size_of::<LogHdr>()) },
            room: LOG_ROOM,
            shard: caller.shard,
            identity: caller.identity,
            ctx: caller.log,
            trouble: 0,
            active: false,
            held: false,
            recent: [usize::MAX; RECENT_RANGES],
            ranges_logged: 0,
            spilled: false,
        }
    }

    /// Repairs a stripe whose lock holder `dead` died, from the holder's log
    /// and the blocks it continues in. A holder that died after it took the
    /// lock and before it named its own log leaves the stripe naming the last
    /// holder's log. That log is skipped if its owner lives, since the owner
    /// may run a transaction on another stripe. Context `log` counts a
    /// refusal.
    pub fn recover(&self, log: u32, stripe: u32, dead: u32, identity: u32, shard: u32) {
        let log_word = self.stripe(stripe).log.load(Acquire);
        let (ctx, level) = (log_word >> 1, log_word & 1);
        if !self.link_ok(log, site::RECOVER, TABLE_CTX, ctx) || !self.owner_gone(ctx, dead) {
            return;
        }
        let undo = self.ctx_log(ctx, level);
        // The spill flag is read only from a log active on this stripe,
        // which no live owner writes.
        if unsafe { (*undo).state.load(Acquire) } == LOG_ACTIVE
            && unsafe { (*undo).stripe.load(Relaxed) } == stripe
            && unsafe { (*undo).spill } != 0
        {
            crate::sys::warn(format_args!(
                "tnlock: stripe {}: a dead holder's operation outgrew its undo \
                 log; only its first part is undone",
                stripe
            ));
        }
        self.recover_log(log, undo, stripe, identity, shard);
    }

    /// Is the owner of context `ctx`'s undo logs gone, so that the taker of a
    /// lock from holder `dead` may repair from them? A context's life word
    /// names its owner while it attaches, is in use and ends. The owner is
    /// `dead`, or an earlier holder that died, whose repair `dead` took over
    /// and left unfinished. A free context has no owner.
    ///
    /// The cleanup identity's context goes from each holder of that identity
    /// to the next, and any process may repair a dead holder's stripes, so it
    /// is not skipped. A live holder's log never reads as active on a stripe
    /// that another holds (Txn::start), and a successor writes the logs only
    /// after every repair from them (procs.rs `cleanup`).
    fn owner_gone(&self, ctx: u32, dead: u32) -> bool {
        if ctx == self.clean_ctx() {
            return true;
        }
        let life = self.ctx_s(ctx).life.load(Acquire);
        let owner = (life & ID_SLOT as u64) as u32;
        life & LIFE_KIND == 0 || owner == dead || !self.holder_alive(owner)
    }

    /// The entries of log block `block`, as a pointer derived from the block's
    /// own. The length word, LEN_BACK bytes before them, is reached from it
    /// too. Undo logs are reached only by pointer, never through a reference
    /// that covers less than they do. So a block has no `&mut` accessor.
    #[inline]
    fn block_data(&self, block: u32) -> *mut u8 {
        unsafe {
            std::ptr::addr_of_mut!((*self.slot_ptr::<LogBlock>(TABLE_LOG_BLOCK, block)).data)
                as *mut u8
        }
    }

    /// The data and length of the log block that ENTRY_NEXT_BLOCK entry `place`
    /// names, if it is in use with that generation and walk `blocks` has not
    /// passed it. A holder that died before it took the block wrote nothing
    /// there. A block past the table, or one passed already, is refused for
    /// context `log`.
    fn next_block(&self, log: u32, place: u64, blocks: &mut Blocks) -> Option<(*mut u8, usize)> {
        let (block, gen) = ((place >> 32) as u32, place as u32);
        if !self.link_ok(log, site::UNDO_ENTRY, TABLE_LOG_BLOCK, block)
            || self.slot_hdr(TABLE_LOG_BLOCK, block).gen_state().load(Acquire)
                != pack(gen, SLOT_USED)
        {
            return None;
        }
        if !blocks.add(block, gen, self.counts[TABLE_LOG_BLOCK]) {
            self.refused(log, site::NEXT_BLOCK, TABLE_LOG_BLOCK, block);
            return None;
        }
        let data = self.block_data(block);
        let len = unsafe { std::ptr::read_volatile(data.sub(LEN_BACK) as *const u32) } as usize;
        Some((data, len.min(BLOCK_DATA)))
    }

    /// The entries of undo log `undo` and of the blocks its chain names, in
    /// order, as (segment data, segment length, offset), and the blocks.
    /// Context `log` counts a refusal.
    fn log_entries(&self, log: u32, undo: *const LogHdr) -> (Entries, Vec<(u32, u32)>) {
        let mut data = unsafe { (undo as *mut u8).add(std::mem::size_of::<LogHdr>()) };
        let mut len = (unsafe { (*undo).len } as usize).min(LOG_ENTRIES);
        let (mut entries, mut blocks) = (Vec::new(), Blocks::default());
        let mut offset = 0usize;
        while offset + ENTRY_HEADER <= len {
            let (tag, word, place) = unsafe {
                (
                    *(data.add(offset) as *const u32),
                    *(data.add(offset + ENTRY_WORD_AT) as *const u32),
                    *(data.add(offset + ENTRY_PLACE_AT) as *const u64),
                )
            };
            entries.push((data, len, offset));
            offset += ENTRY_HEADER;
            if tag == ENTRY_IMAGE {
                offset += (word as usize + IMAGE_ALIGN - 1) & !(IMAGE_ALIGN - 1);
            } else if tag == ENTRY_NEXT_BLOCK {
                match self.next_block(log, place, &mut blocks) {
                    Some((next_data, next_len)) => (data, len, offset) = (next_data, next_len, 0),
                    None => break,
                }
            }
        }
        (entries, blocks.passed)
    }

    /// Does undo entry slot (table, index) name a slot of a table with
    /// caches, as Txn::alloc and Txn::free log them? One that does not is
    /// refused for context `log`.
    fn entry_slot_ok(&self, log: u32, table: usize, index: u32) -> bool {
        if table < CACHED_TABLES && self.valid_idx(table, index) {
            return true;
        }
        self.refused(log, site::UNDO_ENTRY, table, index);
        false
    }

    /// The table and slot that hold region offset `at`, an undo entry in a
    /// context's log or in a log block, for its refusal.
    #[cold]
    fn holder_of(&self, at: usize) -> (usize, u32) {
        for table in [TABLE_CTX, TABLE_LOG_BLOCK] {
            let table_layout = &self.layout.tables[table];
            let start = table_layout.offset as usize;
            let size = table_layout.size as usize;
            if (start..start + size * table_layout.count as usize).contains(&at) {
                return (table, ((at - start) / size) as u32);
            }
        }
        (TABLE_CTX, 0)
    }

    /// The sorted byte ranges of the slots that an active log's transaction
    /// took, if they no longer hold the generation it took them at. An
    /// earlier run of the same undo freed them, and its repairer died before
    /// the log went idle. They may have new owners by now.
    fn moved_on(&self, entries: &[(*mut u8, usize, usize)]) -> Vec<(usize, usize)> {
        let mut gone = Vec::new();
        for &(data, _, offset) in entries {
            let (tag, table, place) = unsafe {
                (
                    *(data.add(offset) as *const u32),
                    *(data.add(offset + ENTRY_WORD_AT) as *const u32) as usize,
                    *(data.add(offset + ENTRY_PLACE_AT) as *const u64),
                )
            };
            let (index, gen) = ((place >> 32) as u32, place as u32);
            // Txn::alloc logs only the tables with caches. A context slot's
            // header has no 8-byte access (SlotHdr).
            if tag == ENTRY_ALLOC
                && table < CACHED_TABLES
                && self.valid_idx(table, index)
                && self.slot_hdr(table, index).gen_state().load(Acquire) != pack(gen, SLOT_USED)
            {
                let table_layout = &self.layout.tables[table];
                let start =
                    table_layout.offset as usize + table_layout.size as usize * index as usize;
                gone.push((start, start + table_layout.size as usize));
            }
        }
        gone.sort_unstable();
        gone
    }

    /// Undoes an active log, newest entry first across its blocks, or
    /// finishes a committed one. Then it frees the blocks, last first. It
    /// is safe to run twice. A walk stops at a block already freed, and
    /// that block's entries were all handled before any block went. Images
    /// leave out slot headers (`Txn::touch`). An image of a slot that the
    /// first run freed is skipped (`moved_on`). So a second run frees
    /// nothing twice and writes over no new owner (core/tests/recovery.rs).
    /// Context `log` counts a refusal of an entry.
    fn recover_log(&self, log: u32, undo: *mut LogHdr, stripe: u32, identity: u32, shard: u32) {
        // The log is read by pointer, since its entries lie past the
        // header, out of a reference's reach (log_entries). The state's
        // Acquire load pairs with Txn::start's Release store, so an active
        // log shows the stripe of the transaction that made it active.
        let state = unsafe { (*undo).state.load(Acquire) };
        if state == LOG_IDLE || unsafe { (*undo).stripe.load(Relaxed) } != stripe {
            return;
        }
        let (entries, blocks) = self.log_entries(log, undo);
        if state == LOG_ACTIVE {
            let gone = self.moved_on(&entries);
            for &(data, len, offset) in entries.iter().rev() {
                unsafe {
                    let tag = *(data.add(offset) as *const u32);
                    let word = *(data.add(offset + ENTRY_WORD_AT) as *const u32);
                    let place = *(data.add(offset + ENTRY_PLACE_AT) as *const u64);
                    match tag {
                        ENTRY_IMAGE => {
                            // Offset and length come from shared memory. A
                            // sum that wraps must not pass the bound.
                            let (off, size) = (place as usize, word as usize);
                            if offset + ENTRY_HEADER + size > len
                                || off.checked_add(size).is_none_or(|end| end > self.region.len)
                                || !self.layout.image_fits(off, size)
                            {
                                let at = data.add(offset) as usize - self.region.base as usize;
                                let (table, slot) = self.holder_of(at);
                                self.refused(log, site::UNDO_ENTRY, table, slot);
                            } else if !covers(&gone, off, size) {
                                self.restore(off, data.add(offset + ENTRY_HEADER), size);
                            }
                        }
                        ENTRY_ALLOC => {
                            let index = (place >> 32) as u32;
                            if self.entry_slot_ok(log, word as usize, index) {
                                self.free_slot(
                                    word as usize,
                                    index,
                                    place as u32,
                                    SLOT_USED,
                                    identity,
                                    shard,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        } else if state == LOG_COMMITTED {
            // The frees and the events the dead holder may not have run go in
            // log order, as at the commit. A free here puts a slot on a shared
            // list, where another process may take it at once. So a break is
            // delivered before the free of the grant it names (unread.rs).
            for &(data, _, offset) in entries.iter() {
                unsafe {
                    let tag = *(data.add(offset) as *const u32);
                    let word = *(data.add(offset + ENTRY_WORD_AT) as *const u32);
                    let place = *(data.add(offset + ENTRY_PLACE_AT) as *const u64);
                    if tag == ENTRY_FREE {
                        let table = word as usize;
                        if self.entry_slot_ok(log, table, (place >> 32) as u32) {
                            self.free_logged(log, table, place, false, || {
                                self.free_logged_slow(log, table, place, false, identity, shard)
                            });
                        }
                    } else if tag == ENTRY_EVENT {
                        self.deliver_node(
                            log,
                            (place >> 32) as u32,
                            place as u32,
                            true,
                            identity,
                            shard,
                        );
                    }
                }
            }
        }
        for &(block, gen) in blocks.iter().rev() {
            self.free_slot(TABLE_LOG_BLOCK, block, gen, SLOT_USED, identity, shard);
        }
        unsafe {
            (*undo).len = 0;
            (*undo).spill = 0;
            (*undo).tail = 0;
            (*undo).state.store(LOG_IDLE, Release);
        }
    }

    /// Writes undo image `image` back over `[off, off + len)` of the region.
    /// It writes only the bytes that differ. So a field that the transaction
    /// left alone sees no write, such as an open's client key, which the
    /// cookie index reads without the open's lock. A field that callers load
    /// without the lock (`Raced`) goes back with one atomic store of the
    /// width they load. Only the lock's holder reads the other bytes, so
    /// they are copied.
    ///
    /// # Safety
    ///
    /// `[off, off + len)` lies in the region, `image` holds `len` bytes, and
    /// the caller holds the lock that covers them.
    #[cold]
    #[inline(never)]
    unsafe fn restore(&self, off: usize, image: *const u8, len: usize) {
        let mut done = 0;
        if let Some(run) = self.layout.raced_run(off).filter(|_| len > 0) {
            // An image lies in one record. The part of a forged one that
            // passes the run's end is copied.
            let within = len.min(run.end - off);
            let records = (off - run.start) / run.size..=(off + within - 1 - run.start) / run.size;
            for record in records {
                for field in run.fields {
                    let start = run.start + record * run.size + field.at;
                    if start + field.width <= off + done || start >= off + within {
                        continue;
                    }
                    unsafe {
                        self.copy_changed(off, image, done, start.saturating_sub(off));
                        self.restore_field(start, field.width, off, image, len);
                    }
                    done = (start + field.width - off).min(within);
                }
            }
        }
        unsafe { self.copy_changed(off, image, done, len) };
    }

    /// Copies bytes `from..to` of image `image` of `[off, off + len)` back,
    /// where the region's differ.
    ///
    /// # Safety
    ///
    /// As for `restore`.
    unsafe fn copy_changed(&self, off: usize, image: *const u8, from: usize, to: usize) {
        for at in from..to {
            unsafe {
                let (target, value) = (self.region.base.add(off + at), *image.add(at));
                if *target != value {
                    *target = value;
                }
            }
        }
    }

    /// Writes back the field of `width` bytes at region offset `start` from
    /// the part of image `image` of `[off, off + len)` that covers it, in one
    /// atomic store. The store is SeqCst, as strong as any of these fields'
    /// writers.
    ///
    /// # Safety
    ///
    /// As for `restore`. The field is aligned to its width, which is 1, 4 or
    /// 8.
    unsafe fn restore_field(
        &self,
        start: usize,
        width: usize,
        off: usize,
        image: *const u8,
        len: usize,
    ) {
        let field = unsafe { self.region.base.add(start) };
        let current = unsafe {
            match width {
                1 => (*(field as *const AtomicU8)).load(Relaxed) as u64,
                4 => (*(field as *const AtomicU32)).load(Relaxed) as u64,
                _ => (*(field as *const AtomicU64)).load(Relaxed),
            }
        };
        let mut bytes = current.to_ne_bytes();
        for at in start.max(off)..(start + width).min(off + len) {
            bytes[at - start] = unsafe { *image.add(at - off) };
        }
        let value = u64::from_ne_bytes(bytes);
        if value == current {
            return;
        }
        unsafe {
            match width {
                1 => (*(field as *const AtomicU8)).store(value as u8, SeqCst),
                4 => (*(field as *const AtomicU32)).store(value as u32, SeqCst),
                _ => (*(field as *const AtomicU64)).store(value, SeqCst),
            }
        }
    }

    pub fn unlock_stripe(&self, stripe: u32) {
        self.stripe(stripe).lock.unlock();
    }

    /// Ends transaction `txn` and the call it serves. It runs `done`, then
    /// removes the cookies of the opens that went (`flush`), and gives
    /// `status`, or -ENOSPC if the transaction rolled back.
    #[inline(always)]
    pub fn end_txn(
        &self,
        txn: Txn<'_, P>,
        caller: &Caller,
        scratch: &mut Scratch,
        status: i32,
    ) -> i32 {
        let ok = txn.done();
        self.flush(caller, scratch);
        if ok {
            status
        } else {
            -libc::ENOSPC
        }
    }
}

/// Undo log entries as (segment data, segment length, offset).
type Entries = Vec<(*mut u8, usize, usize)>;

/// Does `[off, off + len)` lie inside one of the sorted ranges `gone`? Each
/// range is a whole slot, and a repair writes back only an image that lies
/// in one slot or outside the tables (`Layout::image_fits`). So an image is
/// inside the range that starts last at or before it, or outside them all.
fn covers(gone: &[(usize, usize)], off: usize, len: usize) -> bool {
    let index = gone.partition_point(|&(s, _)| s <= off);
    index > 0 && off + len <= gone[index - 1].1
}

/// The log blocks that one walk of an undo log's chain has passed, in
/// order, as (index, generation). Only a forged ENTRY_NEXT_BLOCK entry names
/// a block that the chain passed already, and a walk that followed it would
/// go round with the stripe held. So a walk stops there
/// (`Engine::next_block`). The blocks passed are also a bitmap over the
/// log-block table, made once the chain reaches its second block.
#[derive(Default)]
struct Blocks {
    passed: Vec<(u32, u32)>,
    seen: Vec<u64>,
}

impl Blocks {
    /// Adds block `block` of generation `gen`, of a table of `count`, and
    /// returns true, unless the walk passed it already.
    fn add(&mut self, block: u32, gen: u32, count: u32) -> bool {
        if let [(first, _)] = self.passed[..] {
            self.seen = vec![0; count.div_ceil(u64::BITS) as usize];
            Self::mark(&mut self.seen, first);
        }
        if !self.passed.is_empty() && !Self::mark(&mut self.seen, block) {
            return false;
        }
        self.passed.push((block, gen));
        true
    }

    /// Sets block `block`'s bit in `seen`, and returns whether it was clear.
    fn mark(seen: &mut [u64], block: u32) -> bool {
        let (word, bit) = ((block / u64::BITS) as usize, 1u64 << (block % u64::BITS));
        let clear = seen[word] & bit == 0;
        seen[word] |= bit;
        clear
    }
}

impl<'e, P: Platform> Txn<'e, P> {
    #[inline]
    fn start(&mut self) {
        if !self.active {
            // A context has one log for each level, which every stripe of
            // the level shares. So a second transaction of a level, started
            // while the first is open, would wipe the first's entries.
            debug_assert_eq!(unsafe { (*self.log).state.load(Relaxed) }, LOG_IDLE);
            self.active = true;
            unsafe {
                (*self.log).len = 0;
                (*self.log).stripe.store(self.stripe, Relaxed);
                (*self.log).state.store(LOG_ACTIVE, Release);
            }
            compiler_fence(SeqCst);
            if P::HOOK {
                self.engine.platform.hook_begin(self.engine, self.stripe);
            }
        }
    }

    /// The length word of the segment that entries go to.
    #[inline(always)]
    fn seg(&self) -> *mut u32 {
        unsafe { self.data.sub(LEN_BACK) as *mut u32 }
    }

    #[inline]
    fn put(&mut self, tag: u32, word: u32, place: u64, image: *const u8, image_len: usize) -> bool {
        self.start();
        let len = unsafe { *self.seg() } as usize;
        let need = ENTRY_HEADER + ((image_len + IMAGE_ALIGN - 1) & !(IMAGE_ALIGN - 1));
        if len + need > self.room as usize {
            return self.put_ext(tag, word, place, image, image_len);
        }
        unsafe {
            let entry = self.data.add(len);
            *(entry as *mut u32) = tag;
            *(entry.add(ENTRY_WORD_AT) as *mut u32) = word;
            *(entry.add(ENTRY_PLACE_AT) as *mut u64) = place;
            // A 4-byte word, such as a link, and a file slot's 128 journalled
            // bytes are copied with a fixed size, which compiles to moves
            // instead of a call to memcpy.
            type FileWords = [u64; FILE_IMAGE / std::mem::size_of::<u64>()];
            match image_len {
                0 => {}
                WORD_IMAGE => std::ptr::write_unaligned(
                    entry.add(ENTRY_HEADER) as *mut u32,
                    std::ptr::read_unaligned(image as *const u32),
                ),
                FILE_IMAGE => std::ptr::write_unaligned(
                    entry.add(ENTRY_HEADER) as *mut FileWords,
                    std::ptr::read_unaligned(image as *const FileWords),
                ),
                _ => std::ptr::copy_nonoverlapping(image, entry.add(ENTRY_HEADER), image_len),
            }
            compiler_fence(SeqCst);
            std::ptr::write_volatile(self.seg(), (len + need) as u32);
        }
        compiler_fence(SeqCst);
        if P::HOOK {
            self.engine.platform.hook_entry(self.engine, tag, word, place);
        }
        true
    }

    /// The segment is full. The entry goes to a new log block, or to this
    /// thread's spill if none is free. All entries after it go there too.
    #[cold]
    #[inline(never)]
    fn put_ext(
        &mut self,
        tag: u32,
        word: u32,
        place: u64,
        image: *const u8,
        image_len: usize,
    ) -> bool {
        if !self.spilled && self.extend() {
            return self.put(tag, word, place, image, image_len);
        }
        if !self.spilled {
            crate::sys::warn(format_args!(
                "tnlock: stripe {}: no undo log block free; the rest of this \
                 operation is undone only if its process lives",
                self.stripe
            ));
            self.room = 0;
        }
        self.spill(tag, word, place, image, image_len);
        true
    }

    /// Starts a segment in a log block from the context's cache, which refills
    /// one block at a time. The ENTRY_NEXT_BLOCK entry that names the block
    /// goes in the space kept at the end of the full segment, before the block
    /// leaves the cache. So a death leaves the block either cached, for the
    /// drain to free, or named by the log, for its recovery.
    fn extend(&mut self) -> bool {
        if self.ctx == 0 {
            return false;
        }
        let mut count =
            self.engine.cache(self.ctx).cache_len[TABLE_LOG_BLOCK].load(Relaxed) as usize;
        if count == 0 || count > CACHE_SLOTS {
            if count > CACHE_SLOTS {
                self.refused(site::EXTEND, TABLE_CTX, self.ctx);
            }
            count = self.engine.cache_refill(TABLE_LOG_BLOCK, self.ctx, self.identity, self.shard);
            if count == 0 {
                return false;
            }
        }
        let place = self.engine.cache(self.ctx).cache[TABLE_LOG_BLOCK][count - 1].load(Relaxed);
        let (block, gen) = ((place >> 32) as u32, place as u32);
        // As in `alloc`, the entry is region data and `data` is written
        // through, so the block must be in the table and still cached at the
        // entry's generation. Without a block, the caller spills.
        if !self.engine.valid_idx(TABLE_LOG_BLOCK, block)
            || self.engine.slot_hdr(TABLE_LOG_BLOCK, block).gen_state().load(Relaxed)
                != pack(gen, SLOT_CACHED)
        {
            self.refused(site::EXTEND, TABLE_LOG_BLOCK, block);
            return false;
        }
        let data = self.engine.block_data(block);
        unsafe {
            std::ptr::write_volatile(data.sub(LEN_BACK) as *mut u32, 0);
            // This segment's length word is region data too. `put` bounded it
            // against `room` and came here because the entry did not fit. The
            // ENTRY_NEXT_BLOCK entry goes in the NEXT_BLOCK_ROOM bytes kept
            // past `room`, so a length beyond `room` is corrupt, not full.
            let len = *self.seg() as usize;
            if len > self.room as usize {
                self.refused(site::EXTEND, TABLE_CTX, self.ctx);
                return false;
            }
            let entry = self.data.add(len);
            *(entry as *mut u32) = ENTRY_NEXT_BLOCK;
            *(entry.add(ENTRY_WORD_AT) as *mut u32) = TABLE_LOG_BLOCK as u32;
            *(entry.add(ENTRY_PLACE_AT) as *mut u64) = place;
            compiler_fence(SeqCst);
            std::ptr::write_volatile(self.seg(), (len + NEXT_BLOCK_ROOM) as u32);
        }
        compiler_fence(SeqCst);
        self.engine.slot_hdr(TABLE_LOG_BLOCK, block).store_gen_state(gen, SLOT_USED, Release);
        compiler_fence(SeqCst);
        unsafe {
            self.engine.cache(self.ctx).cache_len[TABLE_LOG_BLOCK].store(count as u32 - 1, Relaxed);
            (*self.log).tail = block;
        }
        self.data = data;
        self.room = BLOCK_ROOM;
        if P::HOOK {
            self.engine.platform.hook_entry(
                self.engine,
                ENTRY_NEXT_BLOCK,
                TABLE_LOG_BLOCK as u32,
                place,
            );
        }
        true
    }

    /// A combiner's open transaction goes on where it stopped. That is its
    /// tail block, or the spill once the spill has begun.
    #[inline]
    fn resume(&mut self) {
        let (tail, spill) = unsafe { ((*self.log).tail, (*self.log).spill) };
        if tail != 0 || spill != 0 {
            self.resume_in(tail);
        }
    }

    #[cold]
    #[inline(never)]
    fn resume_in(&mut self, tail: u32) {
        // It records a refusal at once, since a transaction that `held_touch`
        // resumes has no end to record a note.
        if self.engine.link_ok(self.ctx, site::RESUME, TABLE_LOG_BLOCK, tail) {
            self.data = self.engine.block_data(tail);
            self.room = BLOCK_ROOM;
        }
        self.spilled = unsafe { (*self.log).spill } != 0;
        if self.spilled {
            self.room = 0;
        }
    }

    /// The commit goes on from the log to the blocks of its chain, from the
    /// one that `place` names, a segment at a time. Once every entry is
    /// handled, the blocks go back to the lists, last first. Then the log
    /// takes entries again.
    #[cold]
    #[inline(never)]
    fn finish_blocks(&mut self, mut place: u64) {
        let mut blocks = Blocks::default();
        while place != 0 {
            let Some((data, len)) = self.engine.next_block(self.ctx, place, &mut blocks) else {
                break;
            };
            place = self.finish_seg(data, len);
        }
        for &(block, gen) in blocks.passed.iter().rev() {
            self.engine.free_slot(
                TABLE_LOG_BLOCK,
                block,
                gen,
                SLOT_USED,
                self.identity,
                self.shard,
            );
        }
        unsafe {
            (*self.log).tail = 0;
            self.data = (self.log as *mut u8).add(std::mem::size_of::<LogHdr>());
        }
        self.room = LOG_ROOM;
    }

    /// Logs the current bytes of `[ptr, ptr + len)` before the caller changes
    /// them.
    #[inline]
    pub fn touch_raw(&mut self, ptr: *const u8, len: usize) {
        let off = ptr as usize - self.engine.region.base as usize;
        let range = off ^ (len << RANGE_LEN_SHIFT);
        if self.recent.contains(&range) {
            return;
        }
        if self.put(ENTRY_IMAGE, len as u32, off as u64, ptr, len) {
            self.recent[self.ranges_logged & (RECENT_RANGES - 1)] = range;
            self.ranges_logged += 1;
        }
    }

    /// Logs a slot's fields from `START` to `END` (`Journalled`). That leaves
    /// out its header, the fields set only when it is made, and its padding.
    #[inline]
    pub fn touch<T: Journalled>(&mut self, slot: &T) {
        self.touch_raw(unsafe { (slot as *const T as *const u8).add(T::START) }, T::END - T::START);
    }

    /// Logs an open's fields up to `list_pos` (`Journalled`). That leaves out
    /// its header, `list_pos`, which the library writes with no lock, and the
    /// names and I/O bytes after it. The names change only through names_set,
    /// whose caller logs them first (set_name) or made the open in this
    /// transaction. A change to `io_offset` logs it apart (OpenSlot).
    #[inline]
    pub fn touch_open(&mut self, open_slot: &OpenSlot) {
        self.touch(open_slot);
    }

    #[inline]
    pub fn touch_u32(&mut self, word: &AtomicU32) {
        self.touch_raw(word.as_ptr() as *const u8, std::mem::size_of::<u32>());
    }

    /// Logs a 64-bit word. The length comes from the type, since nothing
    /// else can say how long the field is. An image shorter than its field
    /// would restore only half of it on replay.
    #[inline]
    pub fn touch_u64(&mut self, word: &AtomicU64) {
        self.touch_raw(word.as_ptr() as *const u8, std::mem::size_of::<u64>());
    }

    /// Logs a byte payload. Its length comes from its type.
    #[inline]
    pub fn touch_bytes<const N: usize>(&mut self, payload: &Wide<[u8; N]>) {
        self.touch_raw(payload.as_ptr() as *const u8, N);
    }

    /// A slot of table `table` from the context's cache, or 0 when the table is
    /// full. The slot is logged before its state leaves the cache. So a death
    /// leaves it either in the cache, for the drain to free, or in use and
    /// logged, for the rollback to free. Without a context there is no cache,
    /// and the result is 0.
    pub fn alloc(&mut self, table: usize) -> u32 {
        if table < CACHED_TABLES && self.ctx != 0 {
            let local = self.engine.cache(self.ctx);
            let count = local.cache_len[table].load(Relaxed) as usize;
            if count > 0 && count <= CACHE_SLOTS {
                let entry = local.cache[table][count - 1].load(Relaxed);
                let index = (entry >> 32) as u32;
                // The entry is region data. A peer's bug or a torn write could
                // make it name any slot, and the pointer below is written
                // through. cache_put bounds it going in, and this bounds it
                // coming out. A corrupt cache is left to the slow path. The
                // slot must still be cached with the entry's generation, as
                // `cache_drain` requires of the same entry. An entry that a
                // bug left stale or doubled fails that test. Taken without
                // it, one slot would have two owners.
                if self.engine.valid_idx(table, index) {
                    let header = self.engine.slot_hdr(table, index);
                    if header.gen_state().load(Relaxed) != pack(entry as u32, SLOT_CACHED) {
                        return self.alloc_refused(table, index);
                    }
                    self.put(ENTRY_ALLOC, table as u32, entry, std::ptr::null(), 0);
                    header.store_gen_state(entry as u32, SLOT_USED, Release);
                    let local = self.engine.cache(self.ctx);
                    compiler_fence(SeqCst);
                    local.cache_len[table].store(count as u32 - 1, Relaxed);
                    return index;
                }
                return self.alloc_refused(table, index);
            }
        }
        self.alloc_slow(table)
    }

    /// The cache's last entry names slot `index` of table `table`, which is
    /// out of the table or not cached at the entry's generation. The entry is
    /// refused, and the allocation takes the slow path.
    #[cold]
    #[inline(never)]
    fn alloc_refused(&mut self, table: usize, index: u32) -> u32 {
        self.refused(site::ALLOC, table, index);
        self.alloc_slow(table)
    }

    /// The cache is empty, so this refills it. If it cannot, the table is
    /// full. A count past the cache's size is refused, and refills it too.
    #[cold]
    #[inline(never)]
    fn alloc_slow(&mut self, table: usize) -> u32 {
        if table < CACHED_TABLES
            && self.ctx != 0
            && self.engine.cache(self.ctx).cache_len[table].load(Relaxed) as usize > CACHE_SLOTS
        {
            self.refused(site::ALLOC, TABLE_CTX, self.ctx);
        }
        if table < CACHED_TABLES
            && self.ctx != 0
            && self.engine.cache_refill(table, self.ctx, self.identity, self.shard) != 0
        {
            return self.alloc(table);
        }
        self.trouble |= TROUBLE_FULL;
        0
    }

    /// Has a table been full, so that the transaction rolls back?
    #[inline]
    pub fn failed(&self) -> bool {
        self.trouble & TROUBLE_FULL != 0
    }

    /// Sets whether the transaction rolls back, for a caller that lets an
    /// allocation fail without failing the transaction.
    #[inline]
    pub fn set_failed(&mut self, failed: bool) {
        self.trouble = self.trouble & !TROUBLE_FULL | if failed { TROUBLE_FULL } else { 0 };
    }

    /// Notes a refusal (refusals.rs) at `site` of slot `slot` of table
    /// `table`, for the end to record. A walk notes rather than records
    /// because a call in its loop would cost the loop registers. The notes
    /// go in the log rather than the transaction, which callers move.
    #[inline(always)]
    pub fn note(&mut self, site: Site, table: usize, slot: u32) {
        std::hint::cold_path();
        let notes = self.notes();
        let noted = if self.trouble & TROUBLE_NOTED != 0 { unsafe { (*notes).noted } } else { 0 };
        if (noted as usize) < NOTES {
            let entry = Refusal { site, table: table as u8, slot }.pack(0);
            unsafe { (*notes).notes[noted as usize] = entry };
        }
        unsafe { (*notes).noted = noted.saturating_add(1) };
        self.trouble |= TROUBLE_NOTED;
    }

    /// The refusals noted in this transaction's log, as a pointer. They lie
    /// in the log's last bytes, past its header and out of a reference's
    /// reach.
    #[inline(always)]
    fn notes(&self) -> *mut LogNotes {
        unsafe { (self.log as *mut u8).add(LOG_NOTES_AT) as *mut LogNotes }
    }

    /// Records the refusals noted, as `Engine::refused` does.
    #[cold]
    #[inline(never)]
    fn record_notes(&mut self) {
        if self.trouble & TROUBLE_NOTED == 0 {
            return;
        }
        self.trouble &= !TROUBLE_NOTED;
        let notes = self.notes();
        let noted = unsafe { (*notes).noted };
        for at in 0..(noted as usize).min(NOTES) {
            let (note, _) = Refusal::unpack(unsafe { (*notes).notes[at] });
            self.engine.refused(self.ctx, note.site, note.table as usize, note.slot);
        }
        if noted as usize > NOTES {
            self.engine.refused_unrecorded(self.ctx, noted - NOTES as u32);
        }
    }

    pub fn free(&mut self, table: usize, index: u32) {
        // `index` can come from a region word, such as an open's blob, so it is
        // bounded before it becomes a pointer. Logging nothing leaves the
        // slot in use, which Engine::check reports. The committed free
        // bounds it again (alloc.rs `free_logged`).
        if !self.engine.valid_idx(table, index) {
            return;
        }
        let gen = self.engine.slot_hdr(table, index).load_gen(Relaxed);
        self.put(
            ENTRY_FREE,
            table as u32,
            ((index as u64) << 32) | gen as u64,
            std::ptr::null(),
            0,
        );
    }

    /// Counts one more of counter `counter` (S11.4) for the context whose log
    /// this transaction uses, so a combiner counts the requests it serves.
    /// The count is outside the undo log, so an operation that rolls back
    /// still counts.
    #[inline]
    pub fn count(&self, counter: usize) {
        self.engine.count_cx(self.ctx, counter);
    }

    /// The context whose undo log and slot cache this transaction uses
    /// (Caller::log).
    #[inline(always)]
    pub fn log(&self) -> u32 {
        self.ctx
    }

    /// Node `node` goes to its context's queue at the commit.
    pub fn queue_event(&mut self, node: u32) {
        let gen = self.engine.slot_hdr(TABLE_WAITER, node).load_gen(Relaxed);
        self.put(
            ENTRY_EVENT,
            TABLE_WAITER as u32,
            ((node as u64) << 32) | gen as u64,
            std::ptr::null(),
            0,
        );
    }

    /// Commits. From here a crash finishes the transaction instead of
    /// undoing it. Unlike `done`, it leaves the stripe locked.
    pub fn commit(mut self) {
        if self.trouble != 0 {
            self.record_notes();
        }
        if !self.held {
            self.finish();
        }
    }

    pub(crate) fn finish(&mut self) {
        if !self.active {
            return;
        }
        compiler_fence(SeqCst);
        unsafe { (*self.log).state.store(LOG_COMMITTED, Release) };
        compiler_fence(SeqCst);
        if P::HOOK {
            let seq = self.engine.platform.hook_commit(self.engine);
            LAST_SEQ.with(|s| s.set(seq));
        }
        let data = unsafe { (self.log as *mut u8).add(std::mem::size_of::<LogHdr>()) };
        // The length is clamped as `log_entries` clamps it for a recovering
        // peer, because the word is region data and the walk below reads
        // from `data + offset`.
        let len = (unsafe { (*self.log).len } as usize).min(LOG_ENTRIES);
        let next = self.finish_seg(data, len);
        if next != 0 || unsafe { (*self.log).tail } != 0 {
            self.finish_blocks(next);
        }
        if self.spilled {
            self.finish_spill();
            unsafe { (*self.log).spill = 0 };
        }
        unsafe {
            (*self.log).len = 0;
            (*self.log).state.store(LOG_IDLE, Release);
        }
        self.active = false;
    }

    /// Runs the frees and events of one segment's entries, and returns the
    /// place that its ENTRY_NEXT_BLOCK entry names, or 0. That entry is the
    /// segment's last, so the commit follows a chain in a loop
    /// (`finish_blocks`) rather than by a call for each block.
    #[inline(always)]
    fn finish_seg(&mut self, data: *mut u8, len: usize) -> u64 {
        let mut offset = 0usize;
        while offset + ENTRY_HEADER <= len {
            let (tag, word, place) = unsafe {
                let entry = data.add(offset);
                (
                    *(entry as *const u32),
                    *(entry.add(ENTRY_WORD_AT) as *const u32),
                    *(entry.add(ENTRY_PLACE_AT) as *const u64),
                )
            };
            offset += ENTRY_HEADER;
            if tag == ENTRY_IMAGE {
                offset += (word as usize + IMAGE_ALIGN - 1) & !(IMAGE_ALIGN - 1);
            } else if tag == ENTRY_FREE {
                let table = word as usize;
                self.engine
                    .free_logged(self.ctx, table, place, true, || self.free_slow(table, place));
            } else if tag == ENTRY_EVENT {
                self.deliver(place);
            } else if tag == ENTRY_NEXT_BLOCK {
                return place;
            }
        }
        0
    }

    /// A committed free that the context's cache did not take
    /// (`Engine::free_logged_slow`).
    #[cold]
    #[inline(never)]
    fn free_slow(&self, table: usize, place: u64) -> bool {
        self.engine.free_logged_slow(self.ctx, table, place, true, self.identity, self.shard)
    }

    #[cold]
    #[inline(never)]
    fn deliver(&mut self, place: u64) {
        self.engine.deliver_node(
            self.ctx,
            (place >> 32) as u32,
            place as u32,
            false,
            self.identity,
            self.shard,
        );
    }

    /// An entry past the shared log stays in this thread. The operation still
    /// completes or undoes whole, but a crash undoes only what is in the log.
    #[cold]
    fn spill(&mut self, tag: u32, word: u32, place: u64, image: *const u8, image_len: usize) {
        if !self.spilled {
            self.spilled = true;
        }
        unsafe { (*self.log).spill = 1 };
        let image = if image_len > 0 {
            unsafe { std::slice::from_raw_parts(image, image_len) }.to_vec()
        } else {
            Vec::new()
        };
        let level = self.engine.level_of(self.stripe) as usize;
        SPILL.with(|s| s.borrow_mut()[level].push(Spill { tag, word, place, image }));
        if P::HOOK {
            self.engine.platform.hook_entry(self.engine, tag, word, place);
        }
    }

    #[cold]
    fn finish_spill(&mut self) {
        let level = self.engine.level_of(self.stripe) as usize;
        let entries = SPILL.with(|s| std::mem::take(&mut s.borrow_mut()[level]));
        for entry in &entries {
            if entry.tag == ENTRY_FREE {
                let table = entry.word as usize;
                self.engine.free_logged(self.ctx, table, entry.place, true, || {
                    self.free_slow(table, entry.place)
                });
            } else if entry.tag == ENTRY_EVENT {
                self.engine.deliver_node(
                    self.ctx,
                    (entry.place >> 32) as u32,
                    entry.place as u32,
                    false,
                    self.identity,
                    self.shard,
                );
            }
        }
    }

    /// Undoes the spilled entries, newest first. They come after the log's.
    #[cold]
    fn undo_spill(&mut self) {
        let level = self.engine.level_of(self.stripe) as usize;
        let entries = SPILL.with(|s| std::mem::take(&mut s.borrow_mut()[level]));
        for entry in entries.iter().rev() {
            if entry.tag == ENTRY_IMAGE {
                if (entry.place as usize)
                    .checked_add(entry.image.len())
                    .is_some_and(|end| end <= self.engine.region.len)
                {
                    unsafe {
                        self.engine.restore(
                            entry.place as usize,
                            entry.image.as_ptr(),
                            entry.image.len(),
                        )
                    };
                }
            } else if entry.tag == ENTRY_ALLOC {
                self.engine.free_slot(
                    entry.word as usize,
                    (entry.place >> 32) as u32,
                    entry.place as u32,
                    SLOT_USED,
                    self.identity,
                    self.shard,
                );
            }
        }
    }

    fn rollback(&mut self) {
        if self.spilled {
            self.undo_spill();
        }
        self.engine.recover_log(self.ctx, self.log, self.stripe, self.identity, self.shard);
        if P::HOOK {
            self.engine.platform.hook_abort(self.engine);
        }
    }

    pub fn abort(mut self) {
        if self.trouble != 0 {
            self.record_notes();
        }
        if self.active {
            self.rollback();
            self.active = false;
        }
        if self.held {
            self.held = false;
        }
    }

    /// True when this transaction runs inside the combiner's transaction on
    /// its stripe (`begin`). Its changes are then in flight. `done` does not
    /// commit them, and the whole transaction may still roll back. So a
    /// repair that the undo log does not cover must not act on what it reads.
    #[inline]
    pub fn nested(&self) -> bool {
        self.held
    }

    /// True once this transaction has logged a change.
    #[inline]
    pub fn logged(&self) -> bool {
        self.active
    }

    /// Commits and unlocks. If a table was full, it rolls back, unlocks and
    /// returns false instead. Inside a combiner's transaction it neither
    /// commits nor unlocks, but a failure still rolls back. It stays out of
    /// line, since inlined it moves its callers' transactions out of memory.
    #[inline(never)]
    pub fn done(mut self) -> bool {
        if self.trouble != 0 {
            return self.done_troubled();
        }
        if !self.held {
            self.finish();
            self.engine.unlock_stripe(self.stripe);
        }
        true
    }

    /// `done` for a transaction that noted a refusal or found a table full.
    #[cold]
    #[inline(never)]
    fn done_troubled(&mut self) -> bool {
        self.record_notes();
        let ok = !self.failed();
        if self.held {
            if !ok && self.active {
                self.rollback();
            }
            return ok;
        }
        if ok {
            self.finish();
        } else if self.active {
            self.rollback();
            self.active = false;
        }
        self.engine.unlock_stripe(self.stripe);
        ok
    }
}

/// Is `state` a grant state of S4.2? Those are no caching, and read caching
/// alone or with handle caching, write caching or both.
pub fn valid_state(state: u32) -> bool {
    const READ_HANDLE: u32 = CACHE_READ | CACHE_HANDLE;
    const READ_WRITE: u32 = CACHE_READ | CACHE_WRITE;
    const READ_HANDLE_WRITE: u32 = CACHE_READ | CACHE_HANDLE | CACHE_WRITE;
    matches!(state, 0 | CACHE_READ | READ_HANDLE | READ_WRITE | READ_HANDLE_WRITE)
}
