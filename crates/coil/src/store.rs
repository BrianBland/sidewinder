use crate::alloc::Allocator;
use crate::changes::{ChangeSet, SlotChange};
use crate::cidx::IndexFile;
use crate::code::CodeStore;
use crate::codec::{
    ACCOUNT_MAX, AccountValue, ENTRY_MAX, Home, PAGE_SIZE, decode_account, decode_word, encode_account, encode_entry, encode_word,
    key32, push_u32, put_u32,
};
use crate::extents::{Extents, Kernel};
use crate::filter;
use crate::hands::{Edit, Fold, Order, Stored, edit_run, parts_of, runs_of, share};
use crate::hot::{HotAccount, HotCache};
use crate::lens::{Find, Lens, Sight, Stripe, stripes};
use crate::loan::{Leaves, settle};
use crate::lull::{Lull, Reading};
use crate::io::{
    CORRUPT_BASE, CORRUPT_CODE, CORRUPT_META, CORRUPT_RECORD, CORRUPT_SEGMENT, CORRUPT_WAL, Error, File, READ, Stats, WRITE, io, read_full,
    sync_directory, write_all,
};
use crate::packer::{self, Code};
use crate::pool::{Frames, Pool, lane_token, page_token};
use crate::record::{self, FLAG_ACCOUNT, FLAG_NEW, FLAG_OLD, KIND_APPLY, KIND_UNWIND, Reader, Section, starts_of};
use crate::job::{self, Job, Written};
use crate::map::{self, Layout, Mark, Pin};
use crate::roster::{ACCOUNTS, FLOOR, Group, MOST_LEAVES, Node, Roster};
use crate::shape::{Shaper, used};
use crate::snapshot::{CheckpointHook, CheckpointState, Layer, Snapshot as ReadSnapshot};
use crate::values;
use crate::view::{Answer, Away, Cursor, Miss, StoreRead};
use crate::wal::{self, SEGMENT_HEADER, Wal};
use keyed::HashMap;
use sys::numbers::{EIO, O_DIRECT};
use pagemap::number::BASE_BIT;
use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use sysraw::{HugeArena, PageBacking};
use u256::U256;

use ::record::blob::blob_push;
pub(crate) use ::record::blob::{SlotIter, blob_entry, merge_blob};
pub use ::record::coded::{code_key, coded_len, coded_push, key_code};
pub(crate) use ::record::coded::{coded_entry, coded_search, pack, unpack};

pub use ::record::manifest::BlockInfo;
use ::record::manifest::{self, Manifest};
const DEMOTE_BYTES: usize = 1200;
const RETIRED_PAGES: usize = 512;
const LEAST_GROUP: usize = 4;
pub const FILTER_PAGES: usize = 16;
const LIST_BYTES: u64 = 22;
const PAGES_A_FILTER: u64 = 36;
const FILTER_READS: usize = 8;
const FILTER_STEPS: usize = 4 * MOST_LEAVES / FILTER_READS;
const MOST_ASKED: usize = 4096;
const FILTERS_AT_ONCE: u32 = 384;
const REPLAY_HANDS: usize = 8;
const CODE_HANDS: usize = 8;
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
    pub group_pages: usize,
    pub filter_pages: usize,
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
    pub aside: fn(),
}

fn most_dirty(frames: usize, threshold: usize) -> usize {
    let half = frames / 2;
    if threshold == 0 { half } else { (threshold * CHECKPOINTS_AHEAD).min(half) }
}

pub fn checkpoint_bytes(pool_bytes: usize, threshold: usize) -> usize {
    let threshold = if threshold == 0 { DIRTY_PAGES } else { threshold };
    most_dirty(pool_bytes / PAGE_SIZE, threshold) * PAGE_SIZE
}

pub fn filters_bytes(pages: u64) -> u64 {
    (pages / PAGES_A_FILTER).saturating_mul(PAGE_SIZE as u64)
}

pub fn lists_bytes(pages: u64) -> u64 {
    pages.saturating_mul(LIST_BYTES)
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
            group_pages: MOST_LEAVES,
            filter_pages: FILTER_PAGES,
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
            aside: || {},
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
    Away(Away),
    Held(T),
}

type SlotName = ([u8; 20], [u8; 32]);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    LetIn,
    NotHeld,
}

#[derive(Default)]
struct Owed {
    groups: BTreeSet<(u32, u64)>,
    steps: usize,
}

pub struct Store {
    config: Config,
    prefix: Vec<u8>,
    pub(crate) pool: Pool,
    scratch: HugeArena,
    alloc: Allocator,
    roster: Roster,
    saved: Roster,
    vacant: Vec<u32>,
    retired: Vec<(Node, u64)>,
    evicted: u64,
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
    asked: HashMap<SlotName, Asked>,
    owed: Owed,
    scrub: crate::scrub::ScrubCursor,
    open_nanos: [u64; 3],
    checkpoint_hook: Option<CheckpointHook>,
}

enum Work {
    Kept(Home),
    Shrunk(u32),
    Folded,
    Gone(u32),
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
        map::first_table(prefix, own, &Layout { live: &recovered.shared.live, roster: &recovered.roster }, BASE_BIT)?;
        let mut blob = recovered.meta;
        let mut seq = need(manifest::overlay(&mut blob), CORRUPT_BASE)?;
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
        if config.group_pages < LEAST_GROUP || config.group_pages > MOST_LEAVES {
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
        let Manifest { head, code_len, wal_first } = saved;
        let opened_files = sys::time::monotonic_nanos();
        let own_index = IndexFile::open(prefix, WRITE)?;
        let code_base = base.as_ref().map(Layer::code_base).transpose()?;
        let code = CodeStore::open_to_append(code_file.0, code_len, own_index, code_base, config.code_sample)?;
        let code_done = sys::time::monotonic_nanos();
        let pool = Pool::new(Arc::new(recovered.shared), Frames::split(config.pool_pages, recovered.claims.filters), config.ring_entries, config.backing)?;
        let pool_done = sys::time::monotonic_nanos();
        let mut store = Store {
            config,
            prefix: prefix.to_vec(),
            pool,
            scratch,
            alloc: Allocator::new(recovered.claims.next, recovered.claims.free, recovered.claims.leftover),
            saved: recovered.roster.clone(),
            roster: recovered.roster,
            vacant: recovered.claims.vacant,
            retired: Vec::new(),
            evicted: 0,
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
            asked: HashMap::default(),
            owed: Owed::default(),
            scrub: crate::scrub::ScrubCursor::new(),
            open_nanos: [code_done - opened_files, pool_done - code_done, 0],
            checkpoint_hook: None,
        };
        if named.is_none() {
            store.shaper(0).start(ACCOUNTS)?;
            store.vacant = (1..FLOOR as u32).rev().collect();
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
        CheckpointState { lsn, seq, roster: self.roster.clone(), code_len: self.code.len() }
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
        Stats { filters_held: self.pool.filters_held() as u64, ..self.pool.stats }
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
        crate::scrub::step(&mut self.pool, room, &self.roster, &mut self.scrub, max_pages, extent_cap, visit)
    }

    pub fn roster(&self) -> &Roster {
        &self.roster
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

    pub fn reset_stats(&mut self) {
        self.pool.stats = Stats::default();
    }

    pub fn wake(&self) -> Result<(), Error> {
        self.pool.wake()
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

    pub fn allocated_pages(&self) -> u64 {
        self.alloc.allocated()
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
        self.spares_kept.min(self.pool.data_frames() / 8)
    }

    fn stamp(&self) -> values::Stamp {
        let mut stamp = [0u8; 64];
        let words = [self.store_id, self.mark.sum, self.mark.seq, self.lsn].map(u64::to_le_bytes);
        let bytes = words.as_flattened().iter().chain(self.head.hash.iter());
        stamp.iter_mut().zip(bytes).for_each(|(room, byte)| *room = *byte);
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
            roster: self.roster.clone(),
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
        if let Find::Slot { address, slot, answer } = find {
            let asked = if self.asked.is_empty() { None } else { self.asked.remove(&(*address, *slot)) };
            let stats = &mut self.pool.stats;
            match (answer, asked) {
                (Answer::Denied, asked) => {
                    stats.filter_denials += 1;
                    stats.filter_asks += asked.is_none() as u64;
                }
                (Answer::Page(value), Some(Asked::LetIn)) => stats.filter_wasted += value.is_zero() as u64,
                (Answer::Page(_) | Answer::Entry(_), _) => {}
            }
        }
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
            Err(miss) => {
                self.check_fault()?;
                return miss.pages().map(Sought::Away).ok_or(Error::Corrupt(CORRUPT_SEGMENT));
            }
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
        let seen = self.sight().account(address);
        if let Err(Miss::Passed { storage, head, .. }) = seen {
            self.let_through(storage, head);
        }
        self.look(seen, |stats| &mut stats.hot_account_hits)
    }

    fn seek_slot(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<Sought<U256>, Error> {
        let seen = self.sight().slot(address, slot);
        match seen {
            Err(Miss::Passed { storage, head, .. }) => {
                self.count_ask((*address, *slot), Asked::LetIn);
                self.let_through(storage, head);
            }
            Err(Miss::Either { .. }) => self.count_ask((*address, *slot), Asked::NotHeld),
            Ok(_) | Err(Miss::Need(_) | Miss::Corrupt) => {}
        }
        self.look(seen, |stats| &mut stats.hot_slot_hits)
    }

    fn let_through(&mut self, storage: u32, head: u64) {
        if let Some(group) = self.roster.group(storage, head).filter(|group| self.owes(group)) {
            self.owed.groups.insert((storage, group.start()));
        }
    }

    fn owes(&self, group: &Group) -> bool {
        let crowded = |frame: usize| filter::is_crowded(self.pool.page(frame));
        group.len() >= self.config.filter_pages && (group.filter() == 0 || self.pool.standing(group.filter() as u64).is_some_and(crowded))
    }

    fn count_ask(&mut self, name: SlotName, asked: Asked) {
        if self.asked.len() >= MOST_ASKED {
            self.asked.clear();
        }
        if self.asked.insert(name, asked).is_none() {
            self.pool.stats.filter_asks += 1;
            self.pool.stats.filter_misses += (asked == Asked::NotHeld) as u64;
        }
    }

    pub fn load_filters(&mut self) -> Result<(), Error> {
        self.check_fault()?;
        for storage in ACCOUNTS..self.roster.numbers() {
            for group in self.roster.groups(storage) {
                if self.pool.reads_inflight() >= FILTERS_AT_ONCE {
                    self.pool.drain(FILTERS_AT_ONCE / 4)?;
                }
                match group.filter() {
                    0 => self.owed.groups.extend((group.len() >= self.config.filter_pages).then_some((storage, group.start()))),
                    filter => self.pool.preload_filter(filter as u64)?,
                }
            }
        }
        while self.pool.reads_inflight() > 0 {
            self.pool.drain(1)?;
        }
        Ok(())
    }

    pub fn filters_owed(&self) -> bool {
        !self.owed.groups.is_empty()
    }

    pub fn filter_step(&mut self) -> Result<(), Error> {
        self.check_fault()?;
        self.pool.drain(0)?;
        let may_mend = self.lent.is_none() && self.pool.reads_inflight() == 0;
        match self.owed.groups.first().copied().filter(|_| may_mend) {
            Some((storage, start)) => self.mend_filter(storage, start),
            None => Ok(()),
        }
    }

    fn mend_filter(&mut self, storage: u32, start: u64) -> Result<(), Error> {
        let group = self.roster.group(storage, start).filter(|group| self.owes(group) && group.len() * 4 <= self.pool.data_frames()).cloned();
        let away: Vec<u64> = group.iter().flat_map(Group::pages).map(u64::from).filter(|page| self.pool.standing(*page).is_none()).take(FILTER_READS).collect();
        self.owed.steps += 1;
        if !away.is_empty() && self.owed.steps < FILTER_STEPS {
            return self.ask(away.as_slice());
        }
        self.owed.groups.pop_first();
        self.owed.steps = 0;
        match group.filter(|_| away.is_empty()).map(|group| self.shaper(self.lsn).build_filter(storage, &group)) {
            None | Some(Ok(()) | Err(Error::PoolFull)) => Ok(()),
            Some(Err(error)) => Err(error),
        }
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

    pub fn storage_home(&mut self, key: &[u8; 32]) -> Result<Home, Error> {
        settle(self, |reader| reader.home(key))
    }

    fn has_slots(&mut self, key: &[u8; 32]) -> Result<bool, Error> {
        let mut found = false;
        self.scan_storage(key, &ZERO_KEY, None, &mut |_, _| {
            found = true;
            false
        })?;
        Ok(found)
    }

    pub fn account(&mut self, address: &[u8; 20]) -> Result<Option<AccountValue>, Error> {
        loop {
            match self.seek_account(address)? {
                Sought::Held(value) => return Ok(value),
                Sought::Away(away) => self.bring(&[away.page])?,
            }
        }
    }

    pub fn storage(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<U256, Error> {
        loop {
            match self.seek_slot(address, slot)? {
                Sought::Held(value) => return Ok(value),
                Sought::Away(away) => {
                    self.ask(away.filter.as_slice())?;
                    self.bring(&[away.page])?;
                }
            }
        }
    }

    pub fn poke_account(&mut self, address: &[u8; 20]) -> Result<Option<Option<AccountValue>>, Error> {
        match self.seek_account(address)? {
            Sought::Held(value) => Ok(Some(value)),
            Sought::Away(away) => {
                self.reach(&away)?;
                Ok(None)
            }
        }
    }

    pub fn poke_storage(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<Option<U256>, Error> {
        match self.seek_slot(address, slot)? {
            Sought::Held(value) => Ok(Some(value)),
            Sought::Away(away) => {
                self.reach(&away)?;
                let neighbour = U256::from_be_bytes(slot).overflowing_add(U256::ONE).0.to_be_bytes();
                if let Some(away) = self.sight().slot(address, &neighbour).err().and_then(Miss::pages) {
                    self.start(away.page)?;
                }
                Ok(None)
            }
        }
    }

    fn reach(&mut self, away: &Away) -> Result<(), Error> {
        self.awaiting = self.start(away.page)?;
        away.filter.map_or(Ok(0), |filter| self.start(filter)).map(|_| ())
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
        StoreRead::new(self.pool.view(), &self.roster)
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
                        Err(miss) => missed.extend(miss.pages().ok_or(Error::Corrupt(CORRUPT_SEGMENT))?.both()),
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
            if self.has_slots(&keccak::keccak256_20(address))? {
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
        let mut wanted: Vec<(&SlotChange, Home)> = Vec::with_capacity(changes.slots.len());
        for (part, held) in parts.iter().zip(held.iter()).filter(|(part, _)| !part.deletes()) {
            let home = held.map_or(Home::Empty, |(_, home)| home);
            wanted.extend(part.slots.iter().map(|slot| (slot, home)));
        }
        let olds = self.look_all(
            hands,
            wanted.as_slice(),
            |hot, (slot, _)| if slot.plain { hot.slot(&slot.address, &slot.slot) } else { None },
            |read, (slot, home)| read.slot_to_change(*home, &slot.account_key, &slot.slot_key),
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
                let len = encode_account(value, Home::Empty, &mut encoded);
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
            } else if held.is_some_and(|(_, home)| home != Home::Empty) {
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

    pub fn code_layers(&self) -> (usize, u64, u64) {
        self.code.layers()
    }

    fn shaper(&mut self, lsn: u64) -> Shaper<'_> {
        let Store { pool, alloc, roster, vacant, evicted, owed, config, .. } = self;
        Shaper { pool, alloc, roster, vacant, evicted, owed: &mut owed.groups, most: config.group_pages, filtered: config.filter_pages, lsn }
    }

    fn vacate(&mut self, storage: u32) -> Result<(), Error> {
        self.retired.push((need(self.roster.vacate(storage), CORRUPT_SEGMENT)?, 0));
        self.vacant.push(storage);
        Ok(())
    }

    fn house(&mut self, fold: Fold, lsn: u64) -> Result<(Home, Vec<u8>), Error> {
        Ok(match fold {
            Fold::Empty => (Home::Empty, Vec::new()),
            Fold::Packed(coded) => (Home::Inline, coded),
            Fold::Spread(merged) => (Home::Stored(self.shaper(lsn).build(merged.as_slice())?), Vec::new()),
        })
    }

    fn lodge(&mut self, storage: u32) -> Result<(Home, Vec<u8>), Error> {
        let stays = (Home::Stored(storage), Vec::new());
        let (mut pages, mut room) = (Vec::new(), DEMOTE_BYTES);
        for group in self.roster.groups(storage) {
            let first = need(group.pages().next(), CORRUPT_SEGMENT)? as u64;
            match room.checked_sub(used(&self.pool, first)) {
                Some(left) if group.len() == 1 => room = left,
                Some(_) | None => return Ok(stays),
            }
            pages.push(first);
        }
        self.bring(pages.as_slice())?;
        let (mut merged, mut count) = (Vec::new(), 0usize);
        settle(self, |reader| {
            merged.clear();
            count = 0;
            reader.scan(storage, &mut Cursor::new(&ZERO_KEY), None, |key, entry| {
                let mut word = [0u8; 32];
                let len = encode_word(entry.word().ok_or(Miss::Corrupt)?, &mut word);
                blob_push(&mut merged, key.as_slice(), word.get(..len).ok_or(Miss::Corrupt)?);
                count += 1;
                Ok(true)
            })
        })?;
        let packed = match need(Fold::of(merged, count), CORRUPT_SEGMENT)? {
            Fold::Empty => (Home::Empty, Vec::new()),
            Fold::Packed(coded) => (Home::Inline, coded),
            Fold::Spread(_) => return Ok(stays),
        };
        self.vacate(storage)?;
        Ok(packed)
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

    fn edit_all(&mut self, hands: usize, mut edits: Vec<Edit<'_>>, lsn: u64) -> Result<(), Error> {
        let (mut crowded, mut thin): (Vec<Edit<'_>>, Vec<Edit<'_>>) = (Vec::new(), Vec::new());
        for _ in 0..FETCHES {
            if edits.is_empty() {
                break;
            }
            let least = if hands < 2 { edits.len() } else { self.grain.max(edits.len() / (hands * PIECES_EACH)) };
            let (index, roster) = (self.pool.sole(), &self.roster);
            let edited = share(hands, runs_of(roster, edits.as_slice(), least), |run| edit_run(index, roster, run, lsn))?;
            edits = Vec::new();
            let mut away: Vec<u64> = Vec::new();
            for run in edited {
                let run = run?;
                run.frames.into_iter().for_each(|frame| self.pool.mark_dirty(frame));
                crowded.extend(run.crowded);
                thin.extend(run.thin);
                edits.extend(run.away);
                away.extend(run.missing);
            }
            self.bring(away.as_slice())?;
        }
        crowded.extend(edits);
        crowded.sort_unstable_by_key(|edit| (edit.storage, edit.key));
        thin.sort_unstable_by_key(|edit| (edit.storage, edit.key));
        self.reshape(crowded.as_slice(), thin.as_slice(), lsn)
    }

    fn reshape(&mut self, crowded: &[Edit<'_>], thin: &[Edit<'_>], lsn: u64) -> Result<(), Error> {
        let (shaper, mut wanted) = (self.shaper(lsn), Vec::new());
        for edit in crowded.iter().chain(thin) {
            wanted.extend(shaper.wanted(edit)?);
        }
        self.ask(wanted.as_slice())?;
        let mut shaper = self.shaper(lsn);
        for run in crowded.chunk_by(|one, next| one.storage == next.storage) {
            shaper.fit(run)?;
        }
        thin.iter().try_for_each(|edit| shaper.join(edit))
    }

    fn apply_slots(&mut self, sections: &[Section<'_>], orders: &[Order], hands: usize, lsn: u64) -> Result<Vec<(Home, Vec<u8>)>, Error> {
        let (mut edits, mut folds, mut plans): (Vec<Edit<'_>>, Vec<(usize, Home)>, Vec<Work>) = (Vec::new(), Vec::new(), Vec::with_capacity(orders.len()));
        for (at, (section, order)) in sections.iter().zip(orders).enumerate() {
            let home = order.home();
            plans.push(match home {
                Home::Stored(storage) if section.deletes() => Work::Gone(storage),
                Home::Stored(storage) if section.slots.left > 0 => {
                    let from = edits.len();
                    let mut slots = SlotIter { reader: section.slots.reader, left: section.slots.left, failed: false };
                    while let Some((key, new)) = slots.next() {
                        edits.push(Edit { storage, key: need(key.first_chunk(), CORRUPT_RECORD)?, value: (!new.is_empty()).then_some(new) });
                    }
                    if slots.failed {
                        return Err(Error::Corrupt(CORRUPT_RECORD));
                    }
                    if edits.iter().skip(from).any(|edit| edit.value.is_none()) { Work::Shrunk(storage) } else { Work::Kept(home) }
                }
                Home::Stored(_) => Work::Kept(home),
                Home::Empty if section.slots.left == 0 => Work::Kept(home),
                Home::Empty | Home::Inline => {
                    folds.push((at, home));
                    Work::Folded
                }
            });
        }
        self.edit_all(hands, edits, lsn)?;
        let mut folds = self.look_all(hands, folds.as_slice(), |_, _| None, |read, (at, home)| {
            let section = sections.get(*at).ok_or(Miss::Corrupt)?;
            Fold::read(read, &section.key, *home, &section.slots)
        })?.into_iter();
        let mut homes = Vec::with_capacity(orders.len());
        for (work, section) in plans.into_iter().zip(sections) {
            let (home, coded) = match work {
                Work::Kept(home) => (home, Vec::new()),
                Work::Shrunk(storage) => self.lodge(storage)?,
                Work::Folded => self.house(need(folds.next(), CORRUPT_RECORD)?, lsn)?,
                Work::Gone(storage) => {
                    self.vacate(storage)?;
                    (Home::Empty, Vec::new())
                }
            };
            if section.deletes() && home != Home::Empty {
                return Err(Error::Corrupt(CORRUPT_RECORD));
            }
            homes.push((home, coded));
        }
        Ok(homes)
    }

    fn apply(&mut self, record: &[u8], orders: &[Order], hands: usize, lsn: u64) -> Result<Vec<Stored>, Error> {
        self.apply_codes(record)?;
        let mut sections: Vec<Section<'_>> = Vec::with_capacity(orders.len());
        for order in orders {
            let section = need(Section::read(&mut Reader::new(record, order.start)), CORRUPT_RECORD)?;
            self.scrub.touched(&section.key);
            sections.push(section);
        }
        let homes = self.apply_slots(sections.as_slice(), orders, hands, lsn)?;
        let (mut stored, mut entries, mut ends): (Vec<Stored>, Vec<u8>, Vec<usize>) = (Vec::with_capacity(orders.len()), Vec::new(), Vec::with_capacity(orders.len()));
        for ((section, order), (home, coded)) in sections.iter().zip(orders).zip(homes.iter()) {
            let value = match (section.new, order.held) {
                (Some(new), _) => Some(need(decode_account(new), CORRUPT_RECORD)?.0),
                (None, _) if section.deletes() => None,
                (None, Some((value, _))) => Some(value),
                (None, None) => return Err(Error::Corrupt(CORRUPT_RECORD)),
            };
            let after = value.map(|value| (value, *home));
            if let Some((value, home)) = after.filter(|_| !coded.is_empty() || after != order.held) {
                let mut encoded = [0u8; ENTRY_MAX];
                let len = need(encode_entry(&value, home, coded.as_slice(), &mut encoded), CORRUPT_SEGMENT)?;
                entries.extend_from_slice(need(encoded.get(..len), CORRUPT_SEGMENT)?);
            }
            ends.push(entries.len());
            stored.push(after);
        }
        let (mut edits, mut from) = (Vec::with_capacity(orders.len()), 0usize);
        for ((section, after), end) in sections.iter().zip(stored.iter()).zip(ends) {
            if end > from || after.is_none() {
                edits.push(Edit { storage: ACCOUNTS, key: &section.key, value: entries.get(from..end).filter(|entry| !entry.is_empty()) });
            }
            from = end;
        }
        self.edit_all(hands, edits, lsn)?;
        let mut retired = std::mem::take(&mut self.retired);
        self.shaper(lsn).retire(&mut retired, RETIRED_PAGES)?;
        self.retired = retired;
        Ok(stored)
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
            let home = stored.map_or(Home::Empty, |(_, home)| home);
            finds.push(Find::Account { address: order.address, account: HotAccount { key, value: stored.map(|(value, _)| value), home: Some(home) } });
        }
        finds.extend(changes.slots.iter().map(|change| Find::Slot { address: change.address, slot: change.slot, answer: Answer::Page(change.value) }));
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
        let evicted = self.evicted;
        let stored = self.apply(out.as_slice(), orders.as_slice(), hands, lsn)?;
        self.pool.stats.ready_nanos += began - entered;
        self.pool.stats.record_nanos += recorded - began;
        self.pool.stats.apply_nanos += sys::time::monotonic_nanos() - recorded;
        self.adopt(out.as_slice());
        self.undo_push(UndoEntry { skipped, seq, offset });
        if !expanded && evicted == self.evicted && changes.accounts.iter().all(|change| change.plain) && changes.slots.iter().all(|change| change.plain) {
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
        manifest::encode(&mut meta, seq, self.lsn, &Manifest { head: self.head, code_len: self.code.len(), wal_first: keep });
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
            before: std::mem::replace(&mut self.saved, self.roster.clone()),
            roster: self.roster.clone(),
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
        let aside = self.config.aside;
        let started = std::thread::Builder::new().name("checkpoint".to_string()).spawn(move || {
            aside();
            job::write(job)
        });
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
        self.alloc.settle();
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
        most_dirty(self.pool.data_frames(), self.config.checkpoint_dirty_pages)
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
                Err(Error::PoolFull) => break,
                Err(error) => return Err(error),
            }
        }
        self.pool.submit()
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
