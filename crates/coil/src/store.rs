use crate::alloc::Allocator;
use crate::changes::{ChangeSet, SlotChange};
use crate::cidx::IndexFile;
use crate::code::CodeStore;
use crate::codec::{
    ACCOUNT_MAX, AccountValue, ENTRY_MAX, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, Locator, PAGE_SIZE,
    decode_account, decode_word, encode_account, encode_entry, encode_word, key32, push_u32, put_u32,
};
use crate::extents::{Extents, Kernel};
use crate::hands::{Edit, Fold, Order, Stored, Target, edit_run, parts_of, runs_of, share};
use crate::hot::{HotAccount, HotCache};
use crate::lens::{Find, Lens, Sight, Stripe, stripes};
use crate::loan::{Leaves, settle};
use crate::lull::{Lull, Reading};
use crate::io::{
    CORRUPT_BASE, CORRUPT_CODE, CORRUPT_META, CORRUPT_RECORD, CORRUPT_SEGMENT, CORRUPT_WAL, Error, File, READ, Stats, WRITE, io, read_full,
    sync_directory, write_all,
};
use crate::packer::{self, Code};
use crate::page;
use crate::pool::{Pool, lane_token, page_token};
use crate::record::{self, FLAG_ACCOUNT, FLAG_NEW, FLAG_OLD, KIND_APPLY, KIND_UNWIND, Reader, Section, starts_of};
use crate::segment::{self, ExtentBuilder, Placed, Segment, Spill, Sweep};
use crate::job::{self, Job, Written};
use crate::map::{self, Mark, Pin};
use crate::snapshot::{CheckpointHook, CheckpointState, Layer, Snapshot as ReadSnapshot};
use crate::values;
use crate::view::{Cursor, Miss, READAHEAD, StoreRead};
use crate::wal::{self, SEGMENT_HEADER, Wal};
use sys::numbers::{EIO, O_DIRECT};
use pagemap::number::BASE_BIT;
use std::collections::VecDeque;
use std::sync::Arc;
use sysraw::{HugeArena, PageBacking};
use u256::U256;

use ::record::blob::blob_push;
pub(crate) use ::record::blob::{SlotIter, blob_entry, merge_blob};
pub use ::record::coded::{code_key, coded_len, coded_push, key_code};
pub(crate) use ::record::coded::{coded_entry, coded_search, pack, unpack};

pub use ::record::manifest::{BlockInfo, MAX_BITS, SMALL_MAX_BYTES, SMALL_MAX_SLOTS, blob_home, put_segment};
use ::record::manifest::{self, Manifest};
pub const DEMOTE_BYTES: u64 = 720;
pub const FILL_TARGET: u64 = 2949;
pub const FILL_GROW: u64 = 3072;
pub const FILL_SHRINK: u64 = 1024;
pub const SMALL_FILL_TARGET: u64 = 2376;
pub const SMALL_FILL_GROW: u64 = 2458;
pub const STEP_BYTES: u64 = 128;
pub const POOLED_PAGES: u64 = 1024;
const SLOT_LEAST_BYTES: u64 = 40;
const REPLAY_HANDS: usize = 8;
const CODE_HANDS: usize = 8;
const HURRY: u64 = 16;
const AHEAD: u64 = 512;
const PORTION: u64 = 32;
const EXTENTS_AHEAD: usize = 32;
const PAGES_AHEAD: u32 = 384;
pub const SCRATCH_PAGES: usize = 257;
pub const MAX_STRIDE: u64 = 4096;
pub use crate::job::{FAULT_COMMITTED, FAULT_FOLDED, FAULT_NONE, FAULT_PAGES, FAULT_RECORD, FAULT_STALE, FAULT_TABLE, FAULT_UNSYNCED, FAULTS};

pub const META_MAGIC: u64 = map::MAGIC;
pub(crate) const ZERO_KEY: [u8; 32] = [0u8; 32];

const PIECES_EACH: usize = 4;
const GRAIN: usize = 1024;
const FETCHES: usize = 3;
const SPARE_FRAMES: usize = 2048;
const LEAST_SPARES: usize = 16;
const DIRTY_PAGES: usize = 1 << 16;
const CHECKPOINTS_AHEAD: usize = 4;

#[derive(Clone, Copy)]
pub struct Config {
    pub pool_pages: usize,
    pub ring_entries: u32,
    pub backing: PageBacking,
    pub direct_io: bool,
    pub account_bits: u8,
    pub small_bits: u8,
    pub hot_account_sets: usize,
    pub hot_slot_sets: usize,
    pub undo_blocks: usize,
    pub wal_segment_bytes: u64,
    pub sync_every_block: bool,
    pub checkpoint_dirty_pages: usize,
    pub checkpoint_blocks: u64,
    pub checkpoint_spread: u32,
    pub fold_bytes: u64,
    pub spare_bytes: u64,
    pub older_generation: bool,
    pub code_sample: usize,
}

fn most_dirty(frames: usize, threshold: usize) -> usize {
    let half = frames / 2;
    if threshold == 0 { half } else { (threshold * CHECKPOINTS_AHEAD).min(half) }
}

pub fn checkpoint_bytes(pool_bytes: usize, threshold: usize) -> usize {
    let threshold = if threshold == 0 { DIRTY_PAGES } else { threshold };
    most_dirty(pool_bytes / PAGE_SIZE, threshold) * PAGE_SIZE
}

impl Config {
    fn uncached(&self) -> i64 {
        if self.direct_io { O_DIRECT } else { 0 }
    }

    pub fn new() -> Config {
        Config {
            pool_pages: 1 << 18,
            ring_entries: 256,
            backing: PageBacking::Transparent,
            direct_io: true,
            account_bits: 16,
            small_bits: 12,
            hot_account_sets: 1 << 15,
            hot_slot_sets: 1 << 18,
            undo_blocks: 2048,
            wal_segment_bytes: 256 << 20,
            sync_every_block: false,
            checkpoint_dirty_pages: DIRTY_PAGES,
            checkpoint_blocks: 0,
            checkpoint_spread: 50,
            fold_bytes: 0,
            spare_bytes: 1 << 20,
            older_generation: false,
            code_sample: packer::SAMPLE,
        }
    }
}

#[derive(Clone, Copy)]
struct UndoEntry {
    skipped: u16,
    seq: u64,
    offset: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Landing {
    pub records: usize,
    pub number: u64,
}

#[derive(Clone, Copy)]
struct Awaited {
    hash: [u8; 32],
    offset: u64,
    lane: usize,
}

enum Sought<T> {
    Away(u64),
    Held(T),
}

pub struct Store {
    config: Config,
    prefix: Vec<u8>,
    pub(crate) pool: Pool,
    scratch: HugeArena,
    alloc: Allocator,
    spill: Spill,
    accounts: Segment,
    small: Segment,
    account_bytes: u64,
    small_bytes: u64,
    code: CodeStore,
    wal: Wal,
    wal_first: u64,
    hot: HotCache,
    values: Option<std::thread::JoinHandle<Result<(HotCache, u64), Error>>>,
    extents: Option<Extents>,
    pages: File,
    code_file: File,
    base: Option<Layer>,
    lsn: u64,
    durable: (u64, u64),
    mark: Mark,
    store_id: u64,
    wal_floor: u64,
    fell_back: bool,
    last_freeze: u64,
    blocks_since_checkpoint: u64,
    head: BlockInfo,
    undo: VecDeque<UndoEntry>,
    record: Vec<u8>,
    other: Vec<u8>,
    overflow: Vec<u64>,
    awaited: Vec<Awaited>,
    awaiting: u64,
    poisoned: bool,
    background: Option<Background>,
    lull: std::sync::Arc<Lull>,
    lent: Option<std::sync::Arc<Lens>>,
    spares_kept: usize,
    stocked: usize,
    hands: usize,
    grain: usize,
    lends: bool,
    stripes: Vec<Stripe>,
    late: Vec<Find>,
    relaid: Option<Vec<[u8; 32]>>,
    relaid_segments: u64,
    account_mark: u64,
    small_mark: u64,
    sweep: Sweep,
    scrub: crate::scrub::ScrubCursor,
    open_nanos: [u64; 3],
    checkpoint_hook: Option<CheckpointHook>,
}

struct Background {
    handle: std::thread::JoinHandle<Written>,
    hurry: Arc<std::sync::atomic::AtomicBool>,
    count: usize,
    epoch: u32,
    keep: u64,
    durable: (u64, u64),
}

pub struct WalHandle {
    prefix: Vec<u8>,
    seq: u64,
    tail: wal::Tail,
}

impl WalHandle {
    pub fn sync(&self) -> Result<(), Error> {
        self.tail.wait()?;
        let mut seq = self.seq;
        loop {
            let Some(file) = wal::open_segment(self.prefix.as_slice(), seq, READ)? else { return Ok(()) };
            file.sync()?;
            seq += 1;
        }
    }
}


impl Drop for Store {
    fn drop(&mut self) {
        if let Some(job) = self.background.take() {
            job.hurry.store(true, std::sync::atomic::Ordering::Release);
            let _ = job.handle.join();
        }
    }
}

fn need<T>(value: Option<T>, code: u32) -> Result<T, Error> {
    value.ok_or(Error::Corrupt(code))
}

fn push_slot(out: &mut Vec<u8>, key: &[u8; 32], old: U256, new: U256) {
    out.extend_from_slice(key.as_slice());
    for value in [old, new] {
        let mut word = [0u8; 32];
        let len = encode_word(value, &mut word).min(32);
        record::push_short(out, word.split_at(len).0);
    }
}

fn read_mark(prefix: &[u8], suffix: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let Some(file) = File::open(prefix, suffix, READ)? else { return Ok(None) };
    let mut bytes = vec![0u8; 65];
    let got = read_full(file.0, bytes.as_mut_slice(), 0)?;
    bytes.truncate(got);
    Ok(Some(bytes))
}

fn named(prefix: &[u8], code: u32) -> Result<Option<u64>, Error> {
    match read_mark(prefix, b".meta")? {
        Some(bytes) if manifest::old_format(bytes.as_slice()) => Err(Error::OldStoreSyncOrImportAgain),
        Some(bytes) if bytes.len() > 0 => map::decode_meta(bytes.as_slice()).map(Some).ok_or(Error::Corrupt(code)),
        _ => Ok(None),
    }
}

fn newest(prefix: &[u8], code: u32) -> Result<(u64, map::Newest, u64), Error> {
    let id = named(prefix, code)?.ok_or(Error::Missing)?;
    let newest = need(map::newest(prefix, id)?, code)?;
    let code_len = need(manifest::code_len(newest.meta.as_slice()), code)?;
    Ok((id, newest, code_len))
}

pub fn grow_bytes(pages: u64) -> u64 {
    match pages {
        1 => 3650,
        2 | 3 => 3277 * pages,
        _ => FILL_GROW * pages,
    }
}

fn target_bytes(pages: u64) -> u64 {
    match pages {
        1 => 3500,
        2 | 3 => 3150 * pages,
        _ => FILL_TARGET * pages,
    }
}

pub fn ideal_size(bytes: u64) -> u8 {
    let mut size = segment::fitting(bytes / 3500);
    while size < segment::LARGEST - 1 && bytes > target_bytes(segment::pages(size)) {
        size += 1;
    }
    size
}

pub fn global_size(bytes: u64, target: u64, least: u8) -> u8 {
    let size = segment::fitting(bytes.div_ceil(target));
    if size < least { least } else { size }
}

pub fn room_for(size: u8, spare: u8) -> u8 {
    let order = segment::order(size);
    if segment::pages(size) > POOLED_PAGES && order + spare <= MAX_BITS { order + spare } else { order }
}

fn copy_segment(base: &[u8], prefix: &[u8], seq: u64) -> Result<bool, Error> {
    let Some(from) = wal::open_segment(base, seq, READ)? else { return Ok(false) };
    let to = File::made(prefix, wal::segment_name(seq).as_slice())?;
    let mut chunk = vec![0u8; 1 << 20];
    let mut at = 0u64;
    loop {
        let got = read_full(from.0, chunk.as_mut_slice(), at)?;
        let bytes = chunk.get(0..got).ok_or(Error::Io(EIO))?;
        if bytes.is_empty() {
            to.cut(at)?;
            return Ok(true);
        }
        write_all(to.0, bytes, at)?;
        at += got as u64;
    }
}

pub(crate) fn misshapen(extent: &Segment, bytes: u64) -> bool {
    let pages = extent.buckets();
    bytes <= DEMOTE_BYTES || !extent.settled() || bytes > grow_bytes(pages) || (pages > 1 && bytes < FILL_SHRINK * pages)
}

impl Store {
    pub fn open(prefix: &[u8], config: Config) -> Result<Store, Error> {
        if read_mark(prefix, b".base")?.is_some() {
            return Err(Error::Corrupt(CORRUPT_BASE));
        }
        let id = named(prefix, CORRUPT_META)?.ok_or(Error::Missing)?;
        Store::open_with(prefix, config, Some(id), None)
    }

    pub fn create(prefix: &[u8], config: Config) -> Result<Store, Error> {
        if read_mark(prefix, b".meta")?.is_some_and(|bytes| !bytes.is_empty()) {
            return Err(Error::Exists);
        }
        Store::open_with(prefix, config, None, None)
    }

    pub fn index_code(prefix: &[u8]) -> Result<u64, Error> {
        let (_, _, code_len) = newest(prefix, CORRUPT_META)?;
        let file = need(File::open(prefix, b".code", READ)?, CORRUPT_CODE)?;
        crate::code::index_file(file.0, code_len, prefix)
    }

    fn found_overlay(base: &[u8], prefix: &[u8], id: u64, pin: &Pin) -> Result<(), Error> {
        let pages = need(File::open(base, b".pages", READ)?, CORRUPT_BASE)?;
        let recovered = map::recover(base, id, pages.0, -1, true, false)?;
        drop(pages);
        if recovered.mark.seq != pin.seq || recovered.mark.sum != pin.sum || recovered.meta.len() < manifest::META_FIXED {
            return Err(Error::Corrupt(CORRUPT_BASE));
        }
        let own = map::fresh_id();
        map::first_table(prefix, own, &recovered.shared.live, BASE_BIT)?;
        let mut blob = recovered.meta;
        let mut seq = need(manifest::overlay(blob.as_mut_slice()), CORRUPT_BASE)?;
        map::first_record(prefix, own, recovered.mark.lsn, 1, 0, blob.as_slice())?;
        io(sys::file::ftruncate(File::made(prefix, b".pages")?.0, 0))?;
        while copy_segment(base, prefix, seq)? {
            seq = seq.checked_add(1).ok_or(Error::Corrupt(CORRUPT_BASE))?;
        }
        File::write(prefix, b".base", map::encode_pin(pin).as_slice())?;
        sync_directory(prefix)?;
        File::write(prefix, b".meta", map::encode_meta(own).as_slice())?;
        sync_directory(prefix)
    }

    pub fn open_overlay(base: &[u8], prefix: &[u8], config: Config) -> Result<Store, Error> {
        let (id, newest, code_len) = newest(base, CORRUPT_BASE)?;
        if read_mark(base, b".base")?.is_some() {
            return Err(Error::Corrupt(CORRUPT_BASE));
        }
        let pin = Pin { store: id, epoch: newest.epoch, seq: newest.seq, lsn: newest.lsn, end: newest.end, sum: newest.sum };
        if named(prefix, CORRUPT_META)?.is_none() {
            Store::found_overlay(base, prefix, id, &pin)?;
        }
        let bytes = read_mark(prefix, b".base")?.ok_or(Error::Exists)?;
        let found = need(map::decode_pin(bytes.as_slice()), CORRUPT_BASE)?;
        if (found.store, found.seq, found.lsn, found.sum) != (pin.store, pin.seq, pin.lsn, pin.sum) {
            return Err(Error::Corrupt(CORRUPT_BASE));
        }
        let layer = Layer::open(base, code_len, READ | config.uncached())?;
        let own = need(named(prefix, CORRUPT_META)?, CORRUPT_BASE)?;
        Store::open_with(prefix, config, Some(own), Some(layer))
    }

    fn open_with(prefix: &[u8], config: Config, named: Option<u64>, base: Option<Layer>) -> Result<Store, Error> {
        let pages = File::open(prefix, b".pages", WRITE | config.uncached())?.ok_or(Error::Missing)?;
        let code_file = File::made(prefix, b".code")?;
        let base_pages = base.as_ref().map_or(-1, |base| base.pages.0);
        let scratch = io(HugeArena::starting_at(SCRATCH_PAGES * PAGE_SIZE, config.backing))?;
        if config.account_bits > MAX_BITS || config.small_bits > MAX_BITS {
            return Err(Error::TooLarge);
        }
        let store_id = named.unwrap_or_else(map::fresh_id);
        let recovered = match named {
            Some(id) => map::recover(prefix, id, pages.0, base_pages, false, config.older_generation)?,
            None => {
                io(sys::file::ftruncate(pages.0, 0))?;
                map::create(prefix, store_id, pages.0, base_pages)?
            }
        };
        let (mark, fell_back) = (recovered.mark, recovered.fell_back);
        let saved = match named {
            Some(_) => need(manifest::decode(recovered.meta.as_slice(), mark.seq, mark.lsn), CORRUPT_META)?,
            None => Manifest::empty(),
        };
        let wal = match named {
            Some(_) => need(Wal::open(prefix, saved.wal_first, config.wal_segment_bytes)?, CORRUPT_WAL)?,
            None => {
                let wal = Wal::create(prefix, saved.wal_first, config.wal_segment_bytes)?;
                (saved.wal_first + 1..).take_while(|stale| wal::remove_segment(prefix, *stale)).for_each(drop);
                wal
            }
        };
        let older = recovered.kept_from.as_ref().and_then(|older| manifest::wal_first(older.as_slice()));
        let wal_floor = older.map_or(0, |first| first.min(saved.wal_first));
        let Manifest { head, accounts: (accounts, account_bytes), small: (small, small_bytes), code_len, wal_first, alloc } = saved;
        let opened_files = sys::time::monotonic_nanos();
        let own_index = IndexFile::open(prefix, WRITE)?;
        let code_base = base.as_ref().map(Layer::code_base).transpose()?;
        let code = CodeStore::open_to_append(code_file.0, code_len, own_index, code_base, config.code_sample)?;
        let code_done = sys::time::monotonic_nanos();
        let pool = Pool::new(Arc::new(recovered.shared), config.pool_pages, config.ring_entries, config.backing)?;
        let pool_done = sys::time::monotonic_nanos();
        let mut store = Store {
            config,
            prefix: prefix.to_vec(),
            pool,
            scratch,
            alloc,
            spill: Spill::new(),
            accounts,
            small,
            account_bytes,
            small_bytes,
            code,
            wal,
            wal_first,
            hot: HotCache::new(1, 1),
            values: None,
            extents: None,
            pages,
            code_file,
            base,
            lsn: mark.lsn,
            durable: (wal_first, SEGMENT_HEADER),
            mark,
            store_id,
            wal_floor,
            fell_back,
            last_freeze: 0,
            blocks_since_checkpoint: 0,
            head,
            undo: VecDeque::with_capacity(config.undo_blocks),
            record: Vec::new(),
            other: Vec::new(),
            overflow: Vec::new(),
            awaited: Vec::new(),
            awaiting: 0,
            poisoned: false,
            background: None,
            lull: Lull::new(),
            lent: None,
            spares_kept: SPARE_FRAMES,
            stocked: 0,
            hands: 1,
            grain: GRAIN,
            lends: false,
            stripes: stripes(),
            late: Vec::new(),
            relaid: None,
            relaid_segments: 0,
            account_mark: account_bytes,
            small_mark: small_bytes,
            sweep: Sweep::new(),
            scrub: crate::scrub::ScrubCursor::new(),
            open_nanos: [code_done - opened_files, pool_done - code_done, 0],
            checkpoint_hook: None,
        };
        if named.is_none() {
            store.accounts = store.format(page::KIND_ACCOUNT, 1 << config.account_bits)?;
            store.small = store.format(page::KIND_SMALL, 1 << config.small_bits)?;
            store.checkpoint_inner(FAULT_NONE)?;
            sync_directory(prefix)?;
            File::write(prefix, b".meta", map::encode_meta(store_id).as_slice())?;
            sync_directory(prefix)?;
        } else {
            store.hands = std::thread::available_parallelism().map_or(1, |count| count.get()).min(REPLAY_HANDS);
            store.replay()?;
            store.hands = 1;
        }
        let sets = (config.hot_account_sets, config.hot_slot_sets);
        match values::take(prefix)? {
            Some(file) => {
                let stamp = store.stamp();
                let load = move || values::load(file, &stamp, sets);
                store.values = Some(std::thread::Builder::new().name("values".to_string()).spawn(load).map_err(|_| Error::Io(EIO))?);
            }
            None => store.hot = HotCache::new(sets.0, sets.1),
        }
        store.open_nanos[2] = sys::time::monotonic_nanos() - pool_done;
        Ok(store)
    }

    pub fn set_checkpoint_hook(&mut self, hook: Option<CheckpointHook>) {
        self.checkpoint_hook = hook;
    }

    fn checkpoint_state(&self, seq: u64, lsn: u64) -> CheckpointState {
        CheckpointState { lsn, seq, accounts: self.accounts, small: self.small, code_len: self.code.len() }
    }

    pub fn snapshot(&self) -> Result<(ReadSnapshot, CheckpointState), Error> {
        self.check_fault()?;
        if self.background.is_some() || self.lsn != self.mark.lsn {
            return Err(Error::Unsettled);
        }
        let base = self.base.as_ref().map(|base| Layer::open(base.prefix.as_slice(), base.code_len, READ)).transpose()?;
        let reader = ReadSnapshot::open(self.prefix.as_slice(), base, self.code.len(), Arc::clone(self.pool.shared()))?;
        let state = self.checkpoint_state(self.mark.seq, self.mark.lsn);
        Ok((reader, state))
    }

    pub fn fell_back(&self) -> bool {
        self.fell_back
    }

    pub fn shared(&self) -> &Arc<map::Shared> {
        self.pool.shared()
    }

    pub fn audit(&self) -> map::Audit {
        self.pool.shared().audit()
    }

    pub fn generation(&self) -> Mark {
        self.mark
    }

    pub fn stats(&self) -> Stats {
        self.pool.stats
    }

    pub fn open_nanos(&self) -> [u64; 3] {
        self.open_nanos
    }

    pub fn scrub_step<V: FnMut(&[u8; 32], &[u8; 32], &[([u8; 32], U256)], crate::scrub::Part)>(
        &mut self,
        max_pages: u64,
        extent_cap: u64,
        mut visit: V,
    ) -> Result<crate::scrub::ScrubStep, Error> {
        self.check_fault()?;
        let scratch = unsafe { self.scratch.as_mut_slice() };
        let room = scratch.get_mut(0..SCRATCH_PAGES * PAGE_SIZE).ok_or(Error::TooLarge)?;
        crate::scrub::step(&mut self.pool, room, self.accounts, self.small, &mut self.scrub, max_pages, extent_cap, visit)
    }

    pub fn global_segments(&self) -> (Segment, Segment) {
        (self.accounts, self.small)
    }

    #[cfg(test)]
    pub(crate) fn weights(&self) -> (u64, u64) {
        (self.account_bytes, self.small_bytes)
    }

    pub fn scrub_passes(&self) -> u64 {
        self.scrub.passes
    }

    pub fn scrub_cursor(&self) -> ([u8; 32], u64) {
        (self.scrub.next, self.scrub.passes)
    }

    pub fn set_scrub_cursor(&mut self, next: [u8; 32], passes: u64) {
        self.scrub.next = next;
        self.scrub.passes = passes;
        self.scrub.big = None;
    }

    pub fn record_relaid(&mut self, on: bool) {
        self.relaid = if on { Some(Vec::new()) } else { None };
    }

    pub fn take_relaid(&mut self) -> (Vec<[u8; 32]>, u64) {
        (self.relaid.as_mut().map(std::mem::take).unwrap_or_default(), std::mem::take(&mut self.relaid_segments))
    }

    pub fn reset_stats(&mut self) {
        self.pool.stats = Stats::default();
    }

    pub fn lsn(&self) -> u64 {
        self.lsn
    }

    pub fn head(&self) -> BlockInfo {
        self.head
    }

    pub fn wal_position(&self) -> (u64, u64) {
        (self.wal.seq(), self.wal.offset())
    }

    pub fn durable_wal_position(&self) -> (u64, u64) {
        self.durable
    }

    fn undo_spans(&self) -> impl Iterator<Item = u64> + '_ {
        self.undo.iter().rev().map(|entry| entry.skipped as u64 + 1)
    }

    pub fn unwindable_blocks(&self) -> u64 {
        self.undo_spans().sum()
    }

    pub fn landing(&self, target: u64) -> Option<Landing> {
        let mut landing = Landing { records: 0, number: self.head.number };
        for span in self.undo_spans() {
            if landing.number <= target {
                break;
            }
            landing = Landing { records: landing.records + 1, number: landing.number.checked_sub(span)? };
        }
        Some(landing).filter(|landing| landing.number <= target)
    }

    pub fn account_buckets(&self) -> u64 {
        self.accounts.buckets()
    }

    pub fn small_buckets(&self) -> u64 {
        self.small.buckets()
    }

    pub fn allocated_pages(&self) -> Option<u64> {
        self.alloc.allocated_pages()
    }

    pub fn dirty_pages(&self) -> usize {
        self.pool.dirty_pages()
    }

    #[inline(always)]
    pub fn is_faulted(&self) -> bool {
        self.pool.is_faulted()
    }

    #[inline(always)]
    pub fn check_fault(&self) -> Result<(), Error> {
        self.pool.check_fault()
    }

    #[cold]
    #[inline(never)]
    pub fn trip_fault(&self) {
        self.pool.trip_fault();
    }

    fn live(&self) -> Result<(), Error> {
        self.check_fault()?;
        if self.poisoned { Err(Error::Poisoned) } else { self.whole() }
    }

    fn whole(&self) -> Result<(), Error> {
        self.check_fault()?;
        if self.lent.is_some() { Err(Error::Lent) } else { Ok(()) }
    }

    fn spares(&self) -> usize {
        self.spares_kept.min(self.pool.frames() / 8)
    }

    fn stamp(&self) -> values::Stamp {
        let mut stamp = [0u8; 64];
        for (at, word) in [self.store_id, self.mark.sum, self.mark.seq, self.lsn].into_iter().enumerate() {
            stamp[at * 8..at * 8 + 8].copy_from_slice(word.to_le_bytes().as_slice());
        }
        stamp[32..].copy_from_slice(self.head.hash.as_slice());
        stamp
    }

    pub fn save_values(&mut self) -> Result<u64, Error> {
        self.checkpoint()?;
        self.settle_values()?;
        self.settle_late()?;
        values::save(self.prefix.as_slice(), &self.stamp(), &self.hot).inspect_err(|_| values::remove(self.prefix.as_slice()))
    }

    fn settle_values(&mut self) -> Result<(), Error> {
        if let Some(values) = self.values.take() {
            match values.join().map_err(|_| Error::Poisoned)? {
                Ok((hot, restored)) => (self.hot, self.pool.stats.hot_restored) = (hot, restored),
                Err(_) => {
                    self.hot = HotCache::new(self.config.hot_account_sets, self.config.hot_slot_sets);
                    self.pool.stats.hot_refused += 1;
                }
            }
        }
        Ok(())
    }

    pub fn lend(&mut self) -> Option<std::sync::Arc<Lens>> {
        if self.live().is_err() {
            return None;
        }
        if self.values.as_ref().is_some_and(|values| values.is_finished()) {
            self.settle_values().ok()?;
        }
        self.settle_late().ok()?;
        let spares = self.spares();
        if spares < LEAST_SPARES {
            return None;
        }
        let index = self.pool.lend(spares, spares.min(SPARE_FRAMES) / 2)?;
        self.stocked = self.pool.spares();
        self.lends = true;
        let lens = std::sync::Arc::new(Lens {
            index,
            hot: std::mem::replace(&mut self.hot, HotCache::new(1, 1)),
            accounts: self.accounts,
            small: self.small,
            stripes: std::mem::take(&mut self.stripes),
            stirred: std::sync::atomic::AtomicU64::new(0),
        });
        self.lent = Some(std::sync::Arc::clone(&lens));
        Some(lens)
    }

    pub fn keep_spares(&mut self, frames: usize) {
        self.spares_kept = frames.max(SPARE_FRAMES);
    }

    pub fn lent(&self) -> Option<std::sync::Arc<Lens>> {
        self.lent.clone()
    }

    pub fn starving(&self) -> bool {
        self.lent.is_some() && self.pool.spares() * 8 <= self.stocked
    }

    pub fn recall(&mut self) -> Result<(), Error> {
        let lens = match self.lent.take() {
            Some(lens) => lens,
            None => return Ok(()),
        };
        match std::sync::Arc::try_unwrap(lens) {
            Ok(lens) => {
                self.gather(&lens);
                let tally = lens.tally();
                self.pool.stats.hot_account_hits += tally.accounts;
                self.pool.stats.hot_slot_hits += tally.slots;
                self.hot = lens.hot;
                self.stripes = lens.stripes;
                drop(lens.index);
                self.poisoned |= !self.pool.recall();
                self.live()
            }
            Err(lens) => {
                self.lent = Some(lens);
                Err(Error::Lent)
            }
        }
    }

    fn gather(&mut self, lens: &Lens) {
        let from = self.late.len();
        if lens.gather(&mut self.late) {
            for at in from..self.late.len() {
                if let Some(find) = self.late.get(at).copied() {
                    self.note(&find);
                }
            }
        }
    }

    fn note(&mut self, find: &Find) {
        let misses = match find {
            Find::Account { .. } => &mut self.pool.stats.hot_account_misses,
            Find::Slot { .. } => &mut self.pool.stats.hot_slot_misses,
        };
        *misses += 1;
        self.pool.stats.page_hits += 1;
    }

    fn settle_late(&mut self) -> Result<(), Error> {
        let settled = self.hot.put_finds(if self.late.len() < self.grain { 1 } else { self.hands }, self.late.as_slice());
        self.late.clear();
        settled
    }

    fn sight(&self) -> Sight<'_> {
        match &self.lent {
            Some(lens) => lens.sight(),
            None => Sight { hot: &self.hot, reader: self.reader() },
        }
    }

    fn look<T>(&mut self, seen: Result<(T, Option<Find>), Miss>, hits: fn(&mut Stats) -> &mut u64) -> Result<Sought<T>, Error> {
        let (value, find) = match seen {
            Ok(seen) => seen,
            Err(Miss::Need(page)) => return Ok(Sought::Away(page)),
            Err(Miss::Corrupt) => return self.check_fault().and(Err(Error::Corrupt(CORRUPT_SEGMENT))),
        };
        match find {
            None => *hits(&mut self.pool.stats) += 1,
            Some(find) => {
                self.note(&find);
                if self.lent.is_some() {
                    self.late.push(find);
                } else {
                    self.hot.put_find(&find);
                }
            }
        }
        Ok(Sought::Held(value))
    }

    fn seek_account(&mut self, address: &[u8; 20]) -> Result<Sought<Option<AccountValue>>, Error> {
        self.look(self.sight().account(address), |stats| &mut stats.hot_account_hits)
    }

    fn seek_slot(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<Sought<U256>, Error> {
        self.look(self.sight().slot(address, slot), |stats| &mut stats.hot_slot_hits)
    }

    pub fn hold_extents(&mut self, round: std::time::Duration) {
        let mut files = vec![self.pages.0, self.code_file.0];
        files.extend(self.base.iter().flat_map(|base| [base.pages.0, base.code.0]));
        self.extents = Extents::start(Kernel, files, round);
    }

    pub fn extents_held(&self) -> u64 {
        self.extents.as_ref().map_or(0, Extents::held)
    }

    pub fn undo_ring(&self) -> usize {
        self.config.undo_blocks
    }

    fn undo_push(&mut self, entry: UndoEntry) {
        self.undo.push_back(entry);
        while self.undo.len() > self.config.undo_blocks {
            self.undo.pop_front();
        }
    }

    pub fn extent_hashed(&mut self, key: &[u8; 32]) -> Result<Option<(Segment, u64)>, Error> {
        let locator = settle(self, |reader| reader.located(key))?;
        Ok(locator.extent_segment().map(|segment| (segment, locator.bytes)))
    }

    pub fn storage_home(&mut self, key: &[u8; 32]) -> Result<u8, Error> {
        Ok(settle(self, |reader| reader.located(key))?.kind)
    }

    pub fn account(&mut self, address: &[u8; 20]) -> Result<Option<AccountValue>, Error> {
        loop {
            match self.seek_account(address)? {
                Sought::Held(value) => return Ok(value),
                Sought::Away(page) => self.bring(&[page])?,
            }
        }
    }

    pub fn storage(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<U256, Error> {
        loop {
            match self.seek_slot(address, slot)? {
                Sought::Held(value) => return Ok(value),
                Sought::Away(page) => self.bring(&[page])?,
            }
        }
    }

    pub fn poke_account(&mut self, address: &[u8; 20]) -> Result<Option<Option<AccountValue>>, Error> {
        match self.seek_account(address)? {
            Sought::Held(value) => Ok(Some(value)),
            Sought::Away(page) => {
                self.awaiting = self.start(page)?;
                Ok(None)
            }
        }
    }

    pub fn poke_storage(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<Option<U256>, Error> {
        match self.seek_slot(address, slot)? {
            Sought::Held(value) => Ok(Some(value)),
            Sought::Away(page) => {
                self.awaiting = self.start(page)?;
                let neighbour = U256::from_be_bytes(slot).overflowing_add(U256::ONE).0.to_be_bytes();
                if let Err(Miss::Need(page)) = self.sight().slot(address, &neighbour) {
                    self.start(page)?;
                }
                Ok(None)
            }
        }
    }

    fn start(&mut self, page: u64) -> Result<u64, Error> {
        match self.pool.prefetch(page) {
            Ok(()) => Ok(page_token(page)),
            Err(Error::PoolFull) => Ok(0),
            Err(error) => Err(error),
        }
    }

    pub fn code(&mut self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<bool, Error> {
        self.check_fault()?;
        self.pool.stats.code_reads += 1;
        self.code.get(hash, out)
    }

    pub fn poke_code(&mut self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<Option<bool>, Error> {
        self.check_fault()?;
        if let Some(at) = self.awaited.iter().position(|awaited| awaited.hash == *hash) {
            let &Awaited { offset, lane, .. } = self.awaited.get(at).ok_or(Error::Corrupt(CORRUPT_CODE))?;
            let Some(bytes) = self.pool.landed_code(lane) else {
                self.awaiting = lane_token(lane);
                return Ok(None);
            };
            let whole = self.code.accept(hash, offset, bytes, out)?;
            self.pool.free_code(lane);
            self.awaited.swap_remove(at);
            return Ok(Some(whole));
        }
        let Some(offset) = self.code.locate(hash) else { return Ok(Some(false)) };
        self.pool.stats.code_reads += 1;
        let fd = self.code.source(offset);
        let mut lane = self.pool.start_code(fd, offset)?;
        if lane.is_none() {
            let pool = &self.pool;
            if let Some(at) = self.awaited.iter().position(|awaited| pool.landed_code(awaited.lane).is_some()) {
                self.pool.free_code(self.awaited.swap_remove(at).lane);
                lane = self.pool.start_code(fd, offset)?;
            }
        }
        self.awaiting = lane.map_or(0, lane_token);
        self.awaited.extend(lane.map(|lane| Awaited { hash: *hash, offset, lane }));
        Ok(None)
    }

    pub fn reader(&self) -> StoreRead<'_> {
        StoreRead::new(self.pool.view(), self.accounts, self.small)
    }

    pub fn fault_reads(&mut self, count: u32) {
        self.pool.fault_reads(count);
    }

    pub fn awaiting(&self) -> u64 {
        self.awaiting
    }

    pub fn landed_since(&self, seen: &mut u64, out: &mut Vec<u64>) -> bool {
        self.pool.landed_since(seen, out)
    }

    pub fn reads_completed(&self) -> u64 {
        self.pool.stats.page_reads + self.pool.stats.code_fills
    }

    fn look_all<I: Sync, T: Send>(&mut self, hands: usize, items: &[I], cached: impl Fn(&HotCache, &I) -> Option<T> + Sync, look: impl Fn(&StoreRead<'_>, &I) -> Result<T, Miss> + Sync) -> Result<Vec<T>, Error> {
        let hands = if items.len() < self.grain { 1 } else { hands };
        let each = items.len().div_ceil(hands * PIECES_EACH).max(1);
        let mut found: Vec<Option<T>> = items.iter().map(|_| None).collect();
        loop {
            let (read, hot) = (self.reader(), &self.hot);
            let runs = found.chunks_mut(each).zip(items.chunks(each)).collect();
            let missed = share(hands, runs, |(found, items): (&mut [Option<T>], &[I])| {
                let mut missed = Vec::new();
                for (found, item) in found.iter_mut().zip(items).filter(|(found, _)| found.is_none()) {
                    match cached(hot, item).map_or_else(|| look(&read, item), Ok) {
                        Ok(value) => *found = Some(value),
                        Err(Miss::Need(page)) => missed.push(page),
                        Err(Miss::Corrupt) => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
                    }
                }
                Ok(missed)
            })?;
            let missed = missed.into_iter().collect::<Result<Vec<_>, Error>>()?.concat();
            if missed.is_empty() {
                return Ok(found.into_iter().flatten().collect());
            }
            self.bring(missed.as_slice())?;
        }
    }

    fn build_record(&mut self, hands: usize, block: &BlockInfo, changes: &ChangeSet, out: &mut Vec<u8>) -> Result<(Vec<Order>, bool), Error> {
        for address in changes.renewed.iter() {
            if self.storage_home(&keccak::keccak256_20(address))? != LOCATOR_NONE {
                return Err(Error::InvalidChange);
            }
        }
        record::begin(out, block.number, &block.hash, &block.parent_hash);
        let mut codes = 0u32;
        for change in changes.codes.iter() {
            if !self.code.contains(&change.hash)? {
                out.extend_from_slice(change.hash.as_slice());
                push_u32(out, change.len as u32);
                let body = changes.code_bytes.get(change.start..change.start + change.len).ok_or(Error::InvalidChange)?;
                out.extend_from_slice(body);
                codes += 1;
            }
        }
        let parts = parts_of(changes);
        let held = self.look_all(hands, parts.as_slice(), |_, _| None, |read, part| read.account(&part.key))?;
        let mut wanted: Vec<(&SlotChange, Locator)> = Vec::with_capacity(changes.slots.len());
        for (part, held) in parts.iter().zip(held.iter()).filter(|(part, _)| !part.deletes()) {
            let locator = held.map_or(Locator::none(), |(_, locator)| locator);
            wanted.extend(part.slots.iter().map(|slot| (slot, locator)));
        }
        let olds = self.look_all(
            hands,
            wanted.as_slice(),
            |hot, (slot, _)| if slot.plain { hot.slot(&slot.address, &slot.slot) } else { None },
            |read, (slot, locator)| read.slot(locator, &slot.account_key, &slot.slot_key),
        )?;
        let (mut olds, mut orders, mut expanded) = (olds.into_iter(), Vec::with_capacity(parts.len()), false);
        for (part, held) in parts.iter().zip(held) {
            let start = out.len();
            let before = held.map(|(value, _)| value);
            let after = part.change.map_or(before, |change| change.value);
            let flags = if before == after { 0 } else { FLAG_ACCOUNT | if before.is_some() { FLAG_OLD } else { 0 } | if after.is_some() { FLAG_NEW } else { 0 } };
            out.extend_from_slice(part.key.as_slice());
            out.push(flags);
            for value in [before, after].iter().flatten().filter(|_| flags != 0) {
                let mut encoded = [0u8; ACCOUNT_MAX];
                let len = encode_account(value, &Locator::none(), &mut encoded);
                record::push_short(out, need(encoded.get(..len), CORRUPT_RECORD)?);
            }
            let count_at = out.len();
            push_u32(out, 0);
            let mut count = 0u32;
            if !part.deletes() {
                for change in part.slots {
                    let old = need(olds.next(), CORRUPT_RECORD)?;
                    if old == change.value {
                        continue;
                    }
                    if after.is_none() {
                        return Err(Error::OrphanStorage);
                    }
                    push_slot(out, &change.slot_key, old, change.value);
                    count += 1;
                }
            } else if part.slots.iter().any(|change| !change.value.is_zero()) {
                return Err(Error::InvalidChange);
            } else if held.is_some_and(|(_, locator)| locator.kind != LOCATOR_NONE) {
                self.scan_storage(&part.key, &ZERO_KEY, None, &mut |key, old| {
                    push_slot(out, key, old, U256::ZERO);
                    count += 1;
                    true
                })?;
                expanded = true;
            }
            if flags == 0 && count == 0 {
                out.truncate(start);
            } else {
                put_u32(out.as_mut_slice(), count_at, count);
                orders.push(Order { start, address: part.address, held });
            }
        }
        record::set_counts(out, codes, orders.len() as u32);
        Ok((orders, expanded))
    }

    fn format(&mut self, kind: u8, buckets: u64) -> Result<Segment, Error> {
        let size = segment::fitting(buckets.min(self.pool.frames() as u64 / 4));
        ExtentBuilder::begin(&mut self.alloc, kind, size, room_for(size, 2), 0)?.finish(&mut self.pool)
    }

    pub fn code_layers(&self) -> (usize, u64, u64) {
        self.code.layers()
    }

    fn release(&mut self, old: Segment) -> Result<(), Error> {
        for &id in self.overflow.iter() {
            self.pool.discard(id)?;
            self.alloc.free(id, 0).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        }
        self.overflow.clear();
        self.pool.discard_range(old.base, old.buckets())?;
        self.alloc.free(old.base, old.room).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        if !old.settled() {
            let before = old.older();
            self.pool.discard_range(before.base, before.buckets())?;
            if before.base != old.base {
                self.alloc.free(before.base, old.from_room).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
            }
        }
        Ok(())
    }

    fn clear(&mut self, old: Segment) -> Result<(), Error> {
        self.overflow.clear();
        if !old.settled() {
            self.chains(&old)?;
        }
        self.release(old)
    }

    fn chains(&mut self, segment: &Segment) -> Result<(), Error> {
        self.overflow.clear();
        for (layout, first, end) in segment.spans() {
            let pages: Vec<u64> = (layout.base + first..layout.base + end).collect();
            for run in pages.chunks(READAHEAD as usize) {
                self.ask(run)?;
                for id in run {
                    let mut next = *id;
                    while next != 0 {
                        let frame = self.pool.fetch(next)?;
                        next = page::next(self.pool.page(frame));
                        self.overflow.extend((next != 0).then_some(next));
                    }
                }
            }
        }
        Ok(())
    }

    fn take_out(&mut self, extent: &Segment) -> Result<Fold, Error> {
        self.chains(extent)?;
        let (mut cursor, mut merged, mut count) = (Cursor::new(&ZERO_KEY), Vec::new(), 0usize);
        settle(self, |reader| {
            reader.scan_segment(extent, &mut cursor, None, |key, bytes, index| {
                blob_push(&mut merged, key.as_slice(), page::value_at(bytes, index));
                count += 1;
                Ok(true)
            })
        })?;
        need(Fold::of(merged, count), CORRUPT_SEGMENT)
    }

    fn house(&mut self, fold: Fold, lsn: u64) -> Result<(Locator, Vec<u8>), Error> {
        Ok(match fold.home {
            LOCATOR_NONE => (Locator::none(), Vec::new()),
            LOCATOR_INLINE => (Locator::inline(), fold.coded),
            LOCATOR_SMALL => (Locator::small(), fold.coded),
            _ => (self.lay(fold.merged.as_slice(), fold.count, lsn)?, Vec::new()),
        })
    }

    fn lay(&mut self, merged: &[u8], count: usize, lsn: u64) -> Result<Locator, Error> {
        let size = ideal_size((merged.len() + 3 * count) as u64);
        let mut builder = ExtentBuilder::begin(&mut self.alloc, page::KIND_SLOT, size, room_for(size, 1), lsn)?;
        let mut at = 0usize;
        while at < merged.len() {
            let (key, value, next) = need(blob_entry(merged, at), CORRUPT_SEGMENT)?;
            builder.push(&mut self.pool, &mut self.alloc, &key32(key), value)?;
            at = next;
        }
        let bytes = builder.entry_bytes;
        Ok(Locator::extent(&builder.finish(&mut self.pool)?, bytes))
    }

    fn sweep(&mut self, segment: &mut Segment, bytes: &mut u64, grown: u64, lsn: u64) -> Result<(), Error> {
        let mut steps = 1 + grown / STEP_BYTES;
        if *bytes > FILL_GROW * segment.buckets() {
            steps *= HURRY;
        }
        let ahead = AHEAD.min(self.pool.frames() as u64 / 8);
        let mut done = 0u64;
        while steps > 0 && !segment.settled() {
            if done % PORTION == 0 {
                self.summon(segment, steps.min(ahead));
                self.whole_chains(segment, steps.min(PORTION))?;
            }
            let shorter = segment::advance(&mut self.pool, &mut self.alloc, &mut self.sweep, segment, lsn)?;
            *bytes = bytes.wrapping_sub(shorter as u64);
            steps -= 1;
            done += 1;
        }
        self.summon(segment, done.min(ahead));
        Ok(())
    }

    fn whole_chains(&mut self, segment: &Segment, steps: u64) -> Result<(), Error> {
        let (first, count) = segment.coming(steps).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let mut wanted: Vec<u64> = (first..first + count).collect();
        while !wanted.is_empty() {
            let mut behind = Vec::new();
            for id in wanted {
                let frame = self.pool.fetch(id)?;
                let next = page::next(self.pool.page(frame));
                if next != 0 {
                    if self.pool.prefetch(next).is_err() {
                        return Ok(());
                    }
                    behind.push(next);
                }
            }
            wanted = behind;
        }
        Ok(())
    }

    fn summon(&mut self, segment: &Segment, steps: u64) {
        if let Some((first, count)) = segment.coming(steps) {
            self.ask_with_chains(first, count);
        }
    }

    fn ask_with_chains(&mut self, first: u64, count: u64) {
        for id in first..first + count {
            let mut wanted = id;
            while let Some(frame) = if wanted == 0 { None } else { self.pool.standing(wanted) } {
                wanted = page::next(self.pool.page(frame));
            }
            if wanted != 0 && self.pool.prefetch(wanted).is_err() {
                return;
            }
        }
    }

    fn shape(&mut self, account_key: &[u8; 32], mut extent: Segment, mut bytes: u64, before: u64, lsn: u64) -> Result<(Locator, Vec<u8>), Error> {
        if !misshapen(&extent, bytes) {
            return Ok((Locator::extent(&extent, bytes), Vec::new()));
        }
        if bytes == 0 {
            self.clear(extent)?;
            return Ok((Locator::none(), Vec::new()));
        }
        if bytes <= DEMOTE_BYTES {
            let fold = self.take_out(&extent)?;
            if fold.home != LOCATOR_EXTENT {
                self.release(extent)?;
                return self.house(fold, lsn);
            }
        }
        if extent.settled() {
            let size = ideal_size(bytes);
            if size == extent.size {
                return Ok((Locator::extent(&extent, bytes), Vec::new()));
            }
            segment::grow(&mut extent, &mut self.alloc, size, room_for(size, 1)).ok_or(Error::Full)?;
        }
        let grown = bytes.saturating_sub(before);
        self.sweep(&mut extent, &mut bytes, grown, lsn)?;
        let size = ideal_size(bytes);
        if extent.settled() && bytes > grow_bytes(extent.buckets()) && size != extent.size {
            if let Some(relaid) = self.relaid.as_mut() {
                relaid.push(*account_key);
            }
            segment::grow(&mut extent, &mut self.alloc, size, room_for(size, 1)).ok_or(Error::Full)?;
        }
        Ok((Locator::extent(&extent, bytes), Vec::new()))
    }

    pub fn most_slots(&mut self, account: &[u8; 32]) -> Result<u64, Error> {
        Ok(settle(self, |reader| reader.located(account))?.bytes / SLOT_LEAST_BYTES)
    }

    fn tend(&mut self, mut segment: Segment, mut bytes: u64, mark: u64, grow: u64, target: u64, lsn: u64) -> Result<(Segment, u64), Error> {
        if segment.settled() && bytes > grow * segment.buckets() && segment.size < segment::LARGEST {
            let size = global_size(bytes, target, segment.size + 1);
            segment::grow(&mut segment, &mut self.alloc, size, room_for(size, 2)).ok_or(Error::Full)?;
        }
        if !segment.settled() {
            let grown = bytes.saturating_sub(mark);
            self.sweep(&mut segment, &mut bytes, grown, lsn)?;
            if segment.settled() {
                self.relaid_segments += 1;
            }
        }
        Ok((segment, bytes))
    }

    fn maintain(&mut self, lsn: u64) -> Result<(), Error> {
        (self.accounts, self.account_bytes) = self.tend(self.accounts, self.account_bytes, self.account_mark, FILL_GROW, FILL_TARGET, lsn)?;
        self.account_mark = self.account_bytes;
        (self.small, self.small_bytes) = self.tend(self.small, self.small_bytes, self.small_mark, SMALL_FILL_GROW, SMALL_FILL_TARGET, lsn)?;
        self.small_mark = self.small_bytes;
        Ok(())
    }

    fn apply_codes(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        let (mut reader, count, _) = need(record::sections(bytes), CORRUPT_RECORD)?;
        let mut codes: Vec<Code<'_>> = Vec::new();
        for _ in 0..count {
            codes.push(need(record::read_code(&mut reader), CORRUPT_RECORD)?);
        }
        self.pool.stats.code_writes += self.code.put(CODE_HANDS, &codes)?;
        Ok(reader.at())
    }

    fn edit_all(&mut self, hands: usize, targets: &mut [Target], mut edits: Vec<Edit<'_>>, lsn: u64) -> Result<(), Error> {
        let mut crowded: Vec<Edit<'_>> = Vec::new();
        for _ in 0..FETCHES {
            let least = if hands < 2 { edits.len() } else { self.grain.max(edits.len() / (hands * PIECES_EACH)) };
            let (index, seen) = (self.pool.sole(), &*targets);
            let edited = share(hands, runs_of(seen, edits.as_slice(), least), |run| edit_run(index, seen, run, lsn))?;
            edits = Vec::new();
            let mut away: Vec<u64> = Vec::new();
            for run in edited {
                let run = run?;
                run.frames.into_iter().for_each(|frame| self.pool.mark_dirty(frame));
                for (at, grown) in run.grown {
                    let target = need(targets.get_mut(at), CORRUPT_RECORD)?;
                    target.bytes = target.bytes.wrapping_add_signed(grown);
                }
                crowded.extend(run.crowded);
                for (edit, page) in run.away {
                    edits.push(edit);
                    away.push(page);
                }
            }
            if edits.is_empty() {
                break;
            }
            self.bring(away.as_slice())?;
        }
        for edit in crowded.into_iter().chain(edits) {
            self.edit(need(targets.get_mut(edit.target), CORRUPT_RECORD)?, &edit, lsn)?;
        }
        Ok(())
    }

    fn edit(&mut self, target: &mut Target, edit: &Edit<'_>, lsn: u64) -> Result<(), Error> {
        let Store { pool, alloc, spill, .. } = self;
        let grown = loop {
            match segment::edit(pool.sole(), &target.segment, edit.key, edit.value, lsn)? {
                Placed::Away(page) => pool.fetch(page).map(|_| ())?,
                Placed::Absent => break 0,
                Placed::Done { frame, grown } => {
                    pool.mark_dirty(frame);
                    break grown;
                }
                Placed::Crowded => break match edit.value {
                    Some(value) => segment::split(pool, alloc, spill, &target.segment, edit.key, value, lsn)?,
                    None => segment::unlink(pool, alloc, &target.segment, edit.key, lsn)?,
                },
            }
        };
        target.bytes = target.bytes.wrapping_add_signed(grown);
        Ok(())
    }

    fn apply(&mut self, record: &[u8], orders: &[Order], hands: usize, lsn: u64) -> Result<Vec<Stored>, Error> {
        self.apply_codes(record)?;
        let mut sections: Vec<Section<'_>> = Vec::with_capacity(orders.len());
        let (mut targets, mut edits, mut folds): (Vec<Target>, Vec<Edit<'_>>, Vec<(usize, u8)>) = (Vec::new(), Vec::new(), Vec::new());
        for (at, order) in orders.iter().enumerate() {
            let section = need(Section::read(&mut Reader::new(record, order.start)), CORRUPT_RECORD)?;
            self.scrub.touched(&section.key);
            let locator = order.locator();
            if section.slots.left > 0 && locator.kind == LOCATOR_EXTENT {
                let mut slots = SlotIter { reader: section.slots.reader, left: section.slots.left, failed: false };
                while let Some((key, new)) = slots.next() {
                    edits.push(Edit { target: targets.len(), key: need(key.first_chunk(), CORRUPT_RECORD)?, value: (!new.is_empty()).then_some(new) });
                }
                if slots.failed {
                    return Err(Error::Corrupt(CORRUPT_RECORD));
                }
                targets.push(Target { segment: locator.segment(), bytes: locator.bytes });
            } else if section.slots.left > 0 || locator.kind == LOCATOR_INLINE {
                folds.push((at, locator.kind));
            }
            sections.push(section);
        }
        self.edit_all(hands, targets.as_mut_slice(), edits, lsn)?;
        let mut folds = self.look_all(hands, folds.as_slice(), |_, _| None, |read, (at, home)| {
            let section = sections.get(*at).ok_or(Miss::Corrupt)?;
            Fold::read(read, &section.key, *home, &section.slots)
        })?.into_iter();
        let bent: Vec<Segment> = targets.iter().filter(|target| misshapen(&target.segment, target.bytes)).map(|target| target.segment).collect();
        let mut coming = bent.iter();
        coming.by_ref().take(EXTENTS_AHEAD).for_each(|extent| self.look_over(extent));
        let (mut targets, mut homes) = (targets.into_iter(), Vec::with_capacity(orders.len()));
        for (section, order) in sections.iter().zip(orders) {
            let old = order.locator();
            let (locator, coded) = if section.slots.left > 0 && old.kind == LOCATOR_EXTENT {
                let Target { segment, bytes, .. } = need(targets.next(), CORRUPT_RECORD)?;
                if misshapen(&segment, bytes) {
                    self.pool.drain(0)?;
                    coming.by_ref().take(1).for_each(|extent| self.look_over(extent));
                }
                self.shape(&section.key, segment, bytes, old.bytes, lsn)?
            } else if section.slots.left > 0 || old.kind == LOCATOR_INLINE {
                self.house(need(folds.next(), CORRUPT_RECORD)?, lsn)?
            } else {
                (old, Vec::new())
            };
            if section.deletes() && locator.kind != LOCATOR_NONE {
                return Err(Error::Corrupt(CORRUPT_RECORD));
            }
            if locator.moved(&old) {
                if let Some(relaid) = self.relaid.as_mut() {
                    relaid.push(section.key);
                }
            }
            homes.push((locator, coded));
        }
        let mut target = [Target { segment: self.small, bytes: self.small_bytes }];
        let edits = sections.iter().zip(orders).zip(homes.iter()).filter_map(|((section, order), (locator, coded))| {
            let value = if locator.kind == LOCATOR_SMALL { Some(coded.as_slice()).filter(|coded| !coded.is_empty()) } else { None };
            (value.is_some() || (order.locator().kind == LOCATOR_SMALL && locator.kind != LOCATOR_SMALL)).then_some(Edit { target: 0, key: &section.key, value })
        }).collect();
        self.edit_all(hands, target.as_mut_slice(), edits, lsn)?;
        [Target { bytes: self.small_bytes, .. }] = target;
        let (mut stored, mut entries, mut ends): (Vec<Stored>, Vec<u8>, Vec<usize>) = (Vec::with_capacity(orders.len()), Vec::new(), Vec::with_capacity(orders.len()));
        for ((section, order), (locator, coded)) in sections.iter().zip(orders).zip(homes.iter()) {
            let value = match (section.new, order.held) {
                (Some(new), _) => Some(need(decode_account(new), CORRUPT_RECORD)?.0),
                (None, _) if section.deletes() => None,
                (None, Some((value, _))) => Some(value),
                (None, None) => return Err(Error::Corrupt(CORRUPT_RECORD)),
            };
            let after = value.map(|value| (value, *locator));
            if let Some((value, locator)) = after.filter(|_| !coded.is_empty() || after != order.held) {
                let blob = if locator.kind == LOCATOR_INLINE { coded.as_slice() } else { &[] };
                let mut encoded = [0u8; ENTRY_MAX];
                let len = need(encode_entry(&value, &locator, blob, &mut encoded), CORRUPT_SEGMENT)?;
                entries.extend_from_slice(need(encoded.get(..len), CORRUPT_SEGMENT)?);
            }
            ends.push(entries.len());
            stored.push(after);
        }
        let mut target = [Target { segment: self.accounts, bytes: self.account_bytes }];
        let (mut edits, mut from) = (Vec::with_capacity(orders.len()), 0usize);
        for ((section, after), end) in sections.iter().zip(stored.iter()).zip(ends) {
            if end > from || after.is_none() {
                edits.push(Edit { target: 0, key: &section.key, value: entries.get(from..end).filter(|entry| !entry.is_empty()) });
            }
            from = end;
        }
        self.edit_all(hands, target.as_mut_slice(), edits, lsn)?;
        [Target { bytes: self.account_bytes, .. }] = target;
        self.maintain(lsn)?;
        Ok(stored)
    }

    fn look_over(&mut self, extent: &Segment) {
        if self.pool.reads_inflight() >= PAGES_AHEAD {
        } else if extent.settled() {
            let count = PORTION.min(extent.buckets());
            self.ask_with_chains(extent.base + extent.buckets() - count, count);
        } else {
            self.summon(extent, PORTION);
        }
    }

    fn apply_again(&mut self, bytes: &[u8], lsn: u64) -> Result<(), Error> {
        let record = record::whole(bytes);
        let starts = need(starts_of(bytes), CORRUPT_RECORD)?;
        let held = self.look_all(self.hands, starts.as_slice(), |_, _| None, |read, start| read.account(record.get(*start..).and_then(|key| key.first_chunk()).ok_or(Miss::Corrupt)?))?;
        let orders: Vec<Order> = starts.iter().zip(held).map(|(start, held)| Order { start: *start, address: [0u8; 20], held }).collect();
        self.apply(record, orders.as_slice(), self.hands, lsn).map(|_| ())
    }

    fn adopt(&mut self, bytes: &[u8]) {
        let number = record::block(bytes);
        if record::kind(bytes) == KIND_APPLY {
            self.head = BlockInfo { number, hash: key32(record::hash(bytes)), parent_hash: key32(record::parent(bytes)) };
        } else {
            self.head = BlockInfo {
                number: number.saturating_sub(1 + record::skipped(bytes) as u64),
                hash: key32(record::parent(bytes)),
                parent_hash: ZERO_KEY,
            };
        }
        self.lsn = record::lsn(bytes);
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(u64, u64), Error> {
        let position = self.wal.append(bytes)?;
        self.pool.stats.wal_bytes += bytes.len() as u64;
        if self.config.sync_every_block {
            self.sync()?;
        }
        Ok(position)
    }

    fn after_block(&mut self) -> Result<(), Error> {
        self.blocks_since_checkpoint += 1;
        if self.checkpoint_idle() || self.pool.dirty_pages() >= self.dirty_ceiling() {
            self.background_finish()?;
        }
        let by_blocks = self.config.checkpoint_blocks > 0 && self.blocks_since_checkpoint >= self.config.checkpoint_blocks;
        let by_pages = self.config.checkpoint_dirty_pages > 0 && self.pool.dirty_pages() >= self.config.checkpoint_dirty_pages;
        if self.background.is_none() && (by_blocks || by_pages) {
            self.background_start(FAULT_NONE)?;
        }
        Ok(())
    }

    fn cache_changes(&mut self, hands: usize, changes: &ChangeSet, orders: &[Order], stored: Vec<Stored>, record: &[u8]) -> Result<(), Error> {
        let mut finds: Vec<Find> = Vec::with_capacity(orders.len() + changes.slots.len());
        for (order, stored) in orders.iter().zip(stored) {
            let key = *need(record.get(order.start..).and_then(|key| key.first_chunk()), CORRUPT_RECORD)?;
            let locator = stored.map_or(Locator::none(), |(_, locator)| locator);
            finds.push(Find::Account { address: order.address, account: HotAccount { key, value: stored.map(|(value, _)| value), locator: Some(locator) } });
        }
        finds.extend(changes.slots.iter().map(|change| Find::Slot { address: change.address, slot: change.slot, value: change.value }));
        self.hot.put_finds(if finds.len() < self.grain { 1 } else { hands }, finds.as_slice())
    }

    pub fn share_strides(&mut self, hands: usize, grain: usize) {
        self.hands = hands.max(1);
        self.grain = grain.max(1);
    }

    fn commit_inner(&mut self, skipped: u16, block: &BlockInfo, changes: &ChangeSet, out: &mut Vec<u8>) -> Result<u64, Error> {
        let entered = sys::time::monotonic_nanos();
        self.settle_values()?;
        self.settle_late()?;
        let began = sys::time::monotonic_nanos();
        let hands = if skipped == 0 { 1 } else { self.hands };
        let (orders, expanded) = self.build_record(hands, block, changes, out)?;
        if out.len() > record::RECORD_HEADER + record::MAX_BODY {
            return Err(Error::TooLarge);
        }
        let lsn = self.lsn.checked_add(1).ok_or(Error::Full)?;
        record::set_skipped(out.as_mut_slice(), skipped);
        record::finish(out, KIND_APPLY, lsn);
        self.poisoned = true;
        let (seq, offset) = self.append(out.as_slice())?;
        let recorded = sys::time::monotonic_nanos();
        let stored = self.apply(out.as_slice(), orders.as_slice(), hands, lsn)?;
        self.pool.stats.ready_nanos += began - entered;
        self.pool.stats.record_nanos += recorded - began;
        self.pool.stats.apply_nanos += sys::time::monotonic_nanos() - recorded;
        self.adopt(out.as_slice());
        self.undo_push(UndoEntry { skipped, seq, offset });
        if !expanded && changes.accounts.iter().all(|change| change.plain) && changes.slots.iter().all(|change| change.plain) {
            self.cache_changes(hands, changes, orders.as_slice(), stored, out.as_slice())?;
        } else {
            self.hot.clear();
        }
        self.after_block()?;
        if self.lends {
            self.pool.stock(self.spares());
        }
        self.poisoned = false;
        Ok(lsn)
    }

    pub fn commit(&mut self, block: &BlockInfo, changes: &mut ChangeSet) -> Result<u64, Error> {
        self.commit_span(0, block, changes)
    }

    pub fn commit_stride(&mut self, block: &BlockInfo, changes: &mut ChangeSet) -> Result<u64, Error> {
        let span = block.number.saturating_sub(self.head.number);
        if span < 2 || span > MAX_STRIDE || block.parent_hash != self.head.hash {
            return Err(Error::InvalidChange);
        }
        let lsn = self.commit_span((span - 1) as u16, block, changes)?;
        if let Some(background) = &self.background {
            background.hurry.store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(lsn)
    }

    fn commit_span(&mut self, skipped: u16, block: &BlockInfo, changes: &mut ChangeSet) -> Result<u64, Error> {
        self.live()?;
        changes.seal().ok_or(Error::InvalidChange)?;
        let mut out = std::mem::take(&mut self.record);
        let result = self.commit_inner(skipped, block, changes, &mut out);
        self.record = out;
        result
    }

    fn unwind_inner(&mut self, original: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<BlockInfo, Error> {
        let &entry = self.undo.back().ok_or(Error::NothingToUnwind)?;
        self.settle_values()?;
        if !self.wal.read(entry.seq, entry.offset, original)? || record::kind(original.as_slice()) != KIND_APPLY {
            return Err(Error::Corrupt(CORRUPT_WAL));
        }
        need(record::invert(original.as_slice(), out), CORRUPT_WAL)?;
        let lsn = self.lsn.checked_add(1).ok_or(Error::Full)?;
        record::finish(out, KIND_UNWIND, lsn);
        self.poisoned = true;
        self.append(out.as_slice())?;
        self.apply_again(out.as_slice(), lsn)?;
        self.adopt(out.as_slice());
        self.undo.pop_back();
        self.late.clear();
        self.hot.clear();
        self.after_block()?;
        self.poisoned = false;
        Ok(BlockInfo {
            number: record::block(original.as_slice()),
            hash: key32(record::hash(original.as_slice())),
            parent_hash: key32(record::parent(original.as_slice())),
        })
    }

    pub fn unwind(&mut self) -> Result<BlockInfo, Error> {
        self.live()?;
        let mut original = std::mem::take(&mut self.other);
        let mut out = std::mem::take(&mut self.record);
        let result = self.unwind_inner(&mut original, &mut out);
        self.other = original;
        self.record = out;
        result
    }

    pub fn last_record(&self) -> &[u8] {
        self.record.as_slice()
    }

    pub fn record_back(&mut self, back: usize, out: &mut Vec<u8>) -> Result<bool, Error> {
        self.live()?;
        let Some(&entry) = self.undo.iter().rev().nth(back) else { return Ok(false) };
        Ok(self.wal.read(entry.seq, entry.offset, out)? && record::kind(out.as_slice()) == KIND_APPLY)
    }

    pub fn undo_changes(&mut self, blocks: usize, changes: &mut ChangeSet) -> Result<(), Error> {
        self.live()?;
        changes.clear();
        if blocks > self.undo.len() {
            return Err(Error::NothingToUnwind);
        }
        let mut record: Vec<u8> = Vec::new();
        for &entry in self.undo.iter().rev().take(blocks) {
            if !self.wal.read(entry.seq, entry.offset, &mut record)? || record::kind(record.as_slice()) != KIND_APPLY {
                return Err(Error::Corrupt(CORRUPT_WAL));
            }
            let mut sound = true;
            let read = record::olds(record.as_slice(), |trie, path, old| {
                if *trie != record::ACCOUNT_TRIE {
                    match decode_word(old) {
                        Some(value) => changes.set_slot_hashed(trie, path, value),
                        None => sound = false,
                    }
                } else if old.is_empty() {
                    changes.delete_account_hashed(path);
                } else {
                    match decode_account(old) {
                        Some((value, _)) => changes.set_account_hashed(path, &value),
                        None => sound = false,
                    }
                }
            });
            if read.is_none() || !sound {
                return Err(Error::Corrupt(CORRUPT_WAL));
            }
        }
        Ok(())
    }

    pub fn sync(&mut self) -> Result<(), Error> {
        self.check_fault()?;
        let written = self.wal.written_fd()?;
        io(sys::file::fsync(written)).inspect_err(|_| self.poisoned = true)?;
        self.durable = (self.wal.seq(), self.wal.offset());
        Ok(())
    }

    fn replay_segment(&mut self, fd: i32, seq: u64, state: &mut (u64, u64, u64, bool), bytes: &mut Vec<u8>) -> Result<(), Error> {
        let mut offset = SEGMENT_HEADER;
        io(sys::file::fsync(fd))?;
        loop {
            if !wal::read_record(fd, offset, bytes)? {
                return Ok(());
            }
            let lsn = record::lsn(bytes.as_slice());
            if state.2 == 0 {
                if lsn > self.mark.lsn.saturating_add(1) {
                    return Err(Error::Corrupt(CORRUPT_WAL));
                }
            } else if lsn != state.2 {
                state.3 = true;
                return Ok(());
            }
            state.2 = lsn.checked_add(1).ok_or(Error::Corrupt(CORRUPT_WAL))?;
            if record::kind(bytes.as_slice()) == KIND_APPLY {
                self.undo_push(UndoEntry { skipped: record::skipped(bytes.as_slice()), seq, offset });
            } else {
                self.undo.pop_back();
            }
            if lsn > self.lsn {
                self.apply_again(bytes.as_slice(), lsn)?;
                self.adopt(bytes.as_slice());
                if self.config.checkpoint_dirty_pages > 0 && self.pool.dirty_pages() >= self.config.checkpoint_dirty_pages {
                    self.checkpoint_inner(FAULT_NONE)?;
                }
            }
            offset += bytes.len() as u64;
            state.0 = seq;
            state.1 = offset;
        }
    }

    fn replay(&mut self) -> Result<(), Error> {
        let mut state = (self.wal_first, SEGMENT_HEADER, 0u64, false);
        let mut bytes = std::mem::take(&mut self.other);
        let mut seq = self.wal_first;
        loop {
            let Some(file) = wal::open_segment(self.prefix.as_slice(), seq, READ)? else { break };
            self.replay_segment(file.0, seq, &mut state, &mut bytes)?;
            if state.3 {
                break;
            }
            seq = seq.checked_add(1).ok_or(Error::Corrupt(CORRUPT_WAL))?;
        }
        self.other = bytes;
        if state.2 != 0 && state.2 - 1 < self.mark.lsn {
            return Err(Error::Corrupt(CORRUPT_WAL));
        }
        let mut stale = state.0.checked_add(1).ok_or(Error::Corrupt(CORRUPT_WAL))?;
        while wal::remove_segment(self.prefix.as_slice(), stale) {
            stale = stale.checked_add(1).ok_or(Error::Corrupt(CORRUPT_WAL))?;
        }
        stale = self.wal_floor;
        while stale > 1 && wal::remove_segment(self.prefix.as_slice(), stale - 1) {
            stale -= 1;
        }
        self.wal.settle(state.0, state.1)?;
        self.durable = (state.0, state.1);
        Ok(())
    }

    fn encode_meta(&self, out: &mut Vec<u8>, seq: u64, wal_first: u64) -> Result<(), Error> {
        manifest::encode(out, seq, self.lsn, &self.head, (&self.accounts, self.account_bytes), (&self.small, self.small_bytes), self.code.len(), wal_first, &self.alloc)
            .ok_or(Error::TooLarge)
    }

    fn background_start(&mut self, fault: u8) -> Result<(), Error> {
        self.check_fault()?;
        let began = sys::time::monotonic_nanos();
        let durable = (self.wal.seq(), self.wal.offset());
        let seq = self.mark.seq.checked_add(1).ok_or(Error::Full)?;
        let keep = self.undo.front().map_or(durable.0, |oldest| oldest.seq.min(durable.0));
        if !self.alloc.freeze() {
            return Err(Error::Corrupt(CORRUPT_META));
        }
        let mut meta = Vec::new();
        if let Err(error) = self.encode_meta(&mut meta, seq, keep) {
            self.alloc.unfreeze();
            return Err(error);
        }
        let drops = self.alloc.leaving().to_vec();
        let (epoch, frozen) = self.pool.freeze_dirty();
        let count = frozen.len();
        let shared = Arc::clone(self.pool.shared());
        let hook = self.checkpoint_hook.clone();
        let state = if hook.is_some() { Some(self.checkpoint_state(seq, self.lsn)) } else { None };
        let spread = if self.last_freeze == 0 { 0 } else { (began - self.last_freeze) / 100 * self.config.checkpoint_spread as u64 };
        self.last_freeze = began;
        let hurry = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let job = Job {
            shared,
            prefix: self.prefix.clone(),
            store: self.store_id,
            mark: self.mark,
            lsn: self.lsn,
            fold_bytes: self.config.fold_bytes,
            spare_bytes: self.config.spare_bytes,
            frozen,
            drops,
            meta,
            fault,
            wal_seq: durable.0,
            wal_first: self.wal_first,
            wal_tail: self.wal.tail(),
            code: self.code.fd(),
            index: self.code.take_index(),
            spread_nanos: spread,
            lull: Arc::clone(&self.lull),
            hurry: Arc::clone(&hurry),
            hook,
            state,
        };
        let started = std::thread::Builder::new().name("checkpoint".to_string()).spawn(move || job::write(job));
        let Ok(handle) = started else {
            self.alloc.unfreeze();
            self.pool.thawed();
            return Err(Error::Io(EIO));
        };
        self.background = Some(Background { handle, hurry, count, epoch, keep, durable });
        self.blocks_since_checkpoint = 0;
        self.pool.stats.start_nanos += sys::time::monotonic_nanos() - began;
        Ok(())
    }

    fn background_finish(&mut self) -> Result<(), Error> {
        let Some(background) = self.background.take() else { return Ok(()) };
        let began = sys::time::monotonic_nanos();
        background.hurry.store(true, std::sync::atomic::Ordering::Release);
        let Ok(written) = background.handle.join() else {
            self.poisoned = true;
            return Err(Error::Io(EIO));
        };
        self.pool.stats.checkpoint_join_nanos += sys::time::monotonic_nanos() - began;
        self.pool.thawed();
        if let Some(update) = written.index {
            if let Err(error) = self.code.return_index(update, written.indexed) {
                self.poisoned = true;
                return Err(error);
            }
        }
        self.pool.stats.checkpoint_syncs += written.tally.syncs;
        self.pool.stats.checkpoint_reused += written.tally.reused;
        self.pool.stats.folds += written.tally.folds;
        if let Err(error) = written.result {
            self.poisoned = true;
            return Err(error);
        }
        self.pool.clean_before(background.epoch);
        if self.alloc.settle().is_none() {
            self.poisoned = true;
            return Err(Error::Corrupt(CORRUPT_META));
        }
        self.pool.stats.checkpoint_pages += background.count as u64;
        self.pool.stats.page_writes += background.count as u64;
        self.mark = written.mark;
        if background.durable > self.durable {
            self.durable = background.durable;
        }
        self.wal_first = background.keep;
        self.pool.stats.checkpoints += 1;
        self.pool.stats.background_checkpoint_nanos += written.nanos;
        Ok(())
    }

    pub fn wal_handle(&self) -> WalHandle {
        WalHandle { prefix: self.prefix.clone(), seq: self.wal.seq(), tail: self.wal.tail() }
    }

    fn dirty_ceiling(&self) -> usize {
        most_dirty(self.pool.frames(), self.config.checkpoint_dirty_pages)
    }

    pub fn lull(&self) -> std::sync::Arc<Lull> {
        std::sync::Arc::clone(&self.lull)
    }

    pub fn read_undisturbed(&self) -> Option<Reading> {
        let crowded = self.background.is_some() && self.pool.dirty_pages() >= self.dirty_ceiling() / 4 * 3;
        if crowded { None } else { Some(self.lull.read()) }
    }

    pub fn checkpoint_idle(&self) -> bool {
        self.background.as_ref().is_none_or(|background| background.handle.is_finished())
    }

    pub fn checkpoint_settle(&mut self) -> Result<(), Error> {
        self.check_fault()?;
        self.background_finish()
    }

    pub fn checkpoint_background(&mut self, fault: u8) -> Result<(), Error> {
        self.live()?;
        self.background_finish()?;
        self.background_start(fault).inspect_err(|_| self.poisoned = true)
    }

    pub fn checkpointing(&self) -> bool {
        self.background.is_some()
    }

    fn checkpoint_inner(&mut self, fault: u8) -> Result<(), Error> {
        self.background_finish()?;
        self.background_start(fault)?;
        self.background_finish()
    }

    pub fn checkpoint(&mut self) -> Result<(), Error> {
        self.live()?;
        self.checkpoint_inner(FAULT_NONE).inspect_err(|_| self.poisoned = true)
    }

    pub fn checkpoint_interrupted(&mut self, fault: u8) -> Result<(), Error> {
        self.live()?;
        self.poisoned = true;
        self.checkpoint_inner(fault)
    }
}

impl Leaves for Store {
    fn read(&self, work: &mut dyn FnMut(&StoreRead<'_>)) -> Result<(), Error> {
        self.check_fault()?;
        work(&self.reader());
        self.check_fault()
    }

    fn ask(&mut self, pages: &[u64]) -> Result<(), Error> {
        for page in pages {
            match self.pool.prefetch(*page) {
                Ok(()) => {}
                Err(Error::PoolFull) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn bring(&mut self, pages: &[u64]) -> Result<(), Error> {
        if pages.len() > 1 {
            self.ask(pages)?;
        }
        for page in pages {
            self.pool.fetch(*page)?;
        }
        Ok(())
    }

    fn prefetch_poll(&mut self, wait: bool) -> Result<usize, Error> {
        self.pool.drain((wait && self.pool.reads_inflight() > 0) as u32)?;
        Ok(self.pool.reads_inflight() as usize)
    }

    fn reads_inflight(&self) -> u32 {
        self.pool.reads_inflight()
    }

    fn landings(&self) -> u64 {
        self.pool.landings()
    }
}
