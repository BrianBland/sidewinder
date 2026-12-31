use crate::alloc::Allocator;
use crate::approach::{GROUP, Place, approach};
use crate::changes::ChangeSet;
use crate::code::{CodeStore, IndexUpdate};
use crate::codec::{
    AccountValue, ENTRY_MAX, INLINE_MAX, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, Locator, PAGE_SIZE, compare,
    decode_account, decode_word, encode_entry, encode_word, inline_blob, key32, packed_blob, push_u32, put_u32,
};
use crate::extents::{Extents, Kernel};
use crate::hands::{Cut, Editor, Halt, Order, Piece, Progress, Scribe, Section, Tally, cut_at, goes_on, join, share, starts_of};
use crate::hot::{HotAccount, HotCache};
use crate::lens::{Find, Lens, Stripe, stripes};
use crate::lull::{Lull, Reading};
use crate::io::{
    CORRUPT_BASE, CORRUPT_CODE, CORRUPT_META, CORRUPT_PAGE, CORRUPT_RECORD, CORRUPT_SEGMENT, CORRUPT_WAL, Error, Stats, io, path, read_full,
    sync_directory, write_all,
};
use crate::page;
use crate::pool::{Pool, lane_token, page_token};
use crate::record::{self, KIND_APPLY, KIND_UNWIND, Reader};
use crate::segment::{self, ExtentBuilder, ExtentWriter, Probe, Segment, Spill, Sweep};
use crate::sieve::{ACCOUNTS, Filter, Scan, Sieve, SieveImage, SieveStats, Sift, Sower, Ticket, belongs, tries_for};
use crate::job::{self, Job, Written};
use crate::map::{self, Pin, Shared, lock};
use crate::snapshot::{CheckpointHook, CheckpointState, Snapshot as ReadSnapshot};
use crate::view::{Miss, Reach};
use crate::wal::{self, SEGMENT_HEADER, Wal};
use sys::numbers::{AT_FDCWD, EINVAL, EIO, ENOENT, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDONLY, O_RDWR};
use pagemap::free::FreeMap;
use pagemap::number::BASE_BIT;
use std::sync::Arc;
use sysraw::{HugeArena, PageBacking};
use u256::U256;

use ::record::blob::blob_push;
pub(crate) use ::record::blob::{SlotIter, blob_entry, merge_blob};
pub use ::record::coded::{code_key, coded_len, coded_push, key_code};
pub(crate) use ::record::coded::{coded_entry, coded_search, pack, unpack};

pub use ::record::manifest::{BlockInfo, MAX_BITS, SMALL_MAX_BYTES, SMALL_MAX_SLOTS, blob_home, put_segment};
use ::record::manifest;
pub const DEMOTE_BYTES: u64 = 720;
pub const FILL_TARGET: u64 = 2949;
pub const FILL_GROW: u64 = 3072;
pub const FILL_SHRINK: u64 = 1024;
pub const SMALL_FILL_TARGET: u64 = 2376;
pub const SMALL_FILL_GROW: u64 = 2458;
pub const STEP_BYTES: u64 = 128;
pub const POOLED_PAGES: u64 = 1024;
const ACCOUNT_LEAST_BYTES: u64 = 48;
const SLOT_LEAST_BYTES: u64 = 40;
const POOLED_SHARE: u64 = 64;
const TOGETHER_BYTES: usize = 4096;
const REPLAY_HANDS: usize = 8;
const HURRY: u64 = 16;
const AHEAD: u64 = 512;
const PORTION: u64 = 32;
const MEND_PAGES: usize = 256;
const SAMPLES: u64 = 64;
const LEAST_SEEN: usize = 16;
const PAGES_SAMPLED: u64 = 4096;
const ORDERS_AHEAD: usize = 64;
const PAGES_AHEAD: u32 = 384;
pub const SCRATCH_PAGES: usize = 257;
pub const MAX_STRIDE: u64 = 4096;
pub use crate::job::{FAULT_COMMITTED, FAULT_FIXES, FAULT_FOLDED, FAULT_NONE, FAULT_PAGES, FAULT_RECORD, FAULT_STALE, FAULT_TABLE, FAULT_UNSYNCED, FAULTS, Pace};

pub const META_MAGIC: u64 = map::MAGIC;
pub(crate) const ZERO_KEY: [u8; 32] = [0u8; 32];

const PIECES_EACH: usize = 4;
const GRAIN: usize = 1024;
const WIDE_GRAINS: usize = 4;
const FETCHES: usize = 3;
const SLOT_BYTES: usize = 48;
const SPARE_FRAMES: usize = 2048;
const LEAST_SPARES: usize = 16;
const DIRTY_PAGES: usize = 1 << 16;
const CHECKPOINTS_AHEAD: usize = 4;

#[derive(Clone, Copy)]
pub struct Config {
    pub pool_pages: usize,
    pub ring_entries: u32,
    pub backing: PageBacking,
    pub till: bool,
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
    pub checkpoint_background: bool,
    pub background_fault: u8,
    pub checkpoint_pace: Pace,
    pub checkpoint_spread: u32,
    pub fold_bytes: u64,
    pub spare_bytes: u64,
    pub older_generation: bool,
    pub sieve_bytes: usize,
    pub sieve_heat: u32,
    pub sieve_economy: bool,
    pub sieve_stream: bool,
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
    pub fn new() -> Config {
        Config {
            pool_pages: 1 << 18,
            ring_entries: 256,
            backing: PageBacking::Huge1G,
            till: false,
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
            checkpoint_background: false,
            background_fault: FAULT_NONE,
            checkpoint_pace: job::UNPACED,
            checkpoint_spread: 50,
            fold_bytes: 0,
            spare_bytes: 1 << 20,
            older_generation: false,
            sieve_bytes: 0,
            sieve_heat: 32,
            sieve_economy: false,
            sieve_stream: false,
        }
    }
}

#[derive(Clone, Copy)]
struct UndoEntry {
    stride: bool,
    seq: u64,
    offset: u64,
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

#[derive(Clone, Copy)]
struct Pending {
    account_key: [u8; 32],
    slot_key: [u8; 32],
    slot: bool,
    tries: u8,
    grow: u16,
}

struct Files {
    pages: i32,
    code: i32,
    base_pages: i32,
    base_code: i32,
}

struct Layer {
    prefix: Vec<u8>,
    pages: i32,
    code: i32,
    code_len: u64,
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = sys::file::close(self.pages);
        let _ = sys::file::close(self.code);
        if self.base_pages >= 0 {
            let _ = sys::file::close(self.base_pages);
        }
        if self.base_code >= 0 {
            let _ = sys::file::close(self.base_code);
        }
    }
}

pub struct Store {
    config: Config,
    prefix: Vec<u8>,
    base_prefix: Option<Vec<u8>>,
    pool: Pool,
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
    extents: Option<Extents>,
    files: Files,
    lsn: u64,
    durable: (u64, u64),
    checkpoint_lsn: u64,
    checkpoint_seq: u64,
    store_id: u64,
    epoch: u64,
    generation_end: u64,
    generation_records: u64,
    table_bytes: u64,
    wal_floor: u64,
    fell_back: bool,
    last_freeze: u64,
    blocks_since_checkpoint: u64,
    head: BlockInfo,
    undo: Vec<UndoEntry>,
    undo_head: usize,
    undo_len: usize,
    record: Vec<u8>,
    other: Vec<u8>,
    blob: Vec<u8>,
    merged: Vec<u8>,
    coded: Vec<u8>,
    fresh: bool,
    overflow: Vec<u64>,
    pending: Vec<Pending>,
    awaited: Vec<Awaited>,
    awaiting: u64,
    poisoned: bool,
    background: Option<Background>,
    hold: std::sync::Arc<std::sync::atomic::AtomicBool>,
    lull: std::sync::Arc<Lull>,
    pub(crate) sieve: Sieve,
    sieve_job: Option<Sift>,
    pub(crate) sieve_open: Vec<Scan>,
    sieve_scrub: bool,
    sieve_scrub_accounts: Option<([u8; 32], u64, Sower)>,
    sieve_scrub_extent: Option<([u8; 32], Sower)>,
    lent: Option<std::sync::Arc<Lens>>,
    spares_kept: usize,
    stocked: usize,
    hands: usize,
    grain: usize,
    lends: bool,
    stripes: Vec<Stripe>,
    finds: Vec<Find>,
    late: Vec<Find>,
    touches: Option<Vec<([u8; 32], Option<[u8; 32]>)>>,
    relaid: Option<Vec<[u8; 32]>>,
    relaid_segments: u64,
    account_mark: u64,
    small_mark: u64,
    sweep: Sweep,
    scrub: crate::scrub::ScrubCursor,
    open_nanos: [u64; 4],
    checkpoint_hook: Option<CheckpointHook>,
}

struct Background {
    handle: Option<std::thread::JoinHandle<Written>>,
    written: Option<Written>,
    done: Arc<std::sync::atomic::AtomicBool>,
    hurry: Arc<std::sync::atomic::AtomicBool>,
    unpaced: Arc<std::sync::atomic::AtomicBool>,
    count: usize,
    epoch: u32,
    seq: u64,
    lsn: u64,
    keep: u64,
    durable: (u64, u64),
    inline: bool,
}

pub(crate) fn run_of(ids: &[u64], most: usize) -> usize {
    let Some(&first) = ids.first() else { return 0 };
    let most = most.min(ids.len());
    ids.iter().take(most).enumerate().skip(1).find(|&(at, &id)| id != first.wrapping_add(at as u64)).map_or(most, |(at, _)| at)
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
            match wal::open_segment(self.prefix.as_slice(), seq)? {
                Some(fd) => {
                    let synced = io(sys::file::fsync(fd));
                    let _ = sys::file::close(fd);
                    synced?;
                }
                None => return Ok(()),
            }
            seq += 1;
        }
    }
}


impl Drop for Store {
    fn drop(&mut self) {
        if let Some(job) = self.sieve_job.take() {
            job.stop();
            let _ = job.join();
        }
        if let Some(job) = self.background.take() {
            if let Some(handle) = job.handle {
                job.unpaced.store(true, std::sync::atomic::Ordering::Release);
                job.hurry.store(true, std::sync::atomic::Ordering::Release);
                let _ = handle.join();
            }
        }
    }
}

fn need<T>(value: Option<T>, code: u32) -> Result<T, Error> {
    match value {
        Some(value) => Ok(value),
        None => Err(Error::Corrupt(code)),
    }
}

fn open_file(prefix: &[u8], suffix: &[u8], direct: bool) -> Result<i32, Error> {
    let name = path(prefix, suffix);
    let flags = O_RDWR | O_CREAT | O_CLOEXEC;
    if direct {
        match sysraw::file::openat(AT_FDCWD, name.as_slice(), flags | O_DIRECT, 0o644) {
            Ok(fd) => return Ok(fd),
            Err(errno) => {
                if errno.0 != EINVAL {
                    return Err(Error::Io(errno.0));
                }
            }
        }
    }
    io(sys::file::openat(AT_FDCWD, name.as_slice(), flags, 0o644))
}

fn open_read(prefix: &[u8], suffix: &[u8], direct: bool) -> Result<Option<i32>, Error> {
    let name = path(prefix, suffix);
    if direct {
        match sysraw::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC | O_DIRECT, 0) {
            Ok(fd) => return Ok(Some(fd)),
            Err(errno) => {
                if errno.0 == ENOENT {
                    return Ok(None);
                }
                if errno.0 != EINVAL {
                    return Err(Error::Io(errno.0));
                }
            }
        }
    }
    match sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => Ok(Some(fd)),
        Err(errno) => {
            if errno.0 == ENOENT {
                Ok(None)
            } else {
                Err(Error::Io(errno.0))
            }
        }
    }
}

fn read_whole(prefix: &[u8], suffix: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let fd = match open_read(prefix, suffix, false)? {
        Some(fd) => fd,
        None => return Ok(None),
    };
    let mut out = Vec::new();
    let mut chunk = [0u8; 65];
    loop {
        match read_full(fd, chunk.as_mut_slice(), out.len() as u64) {
            Ok(0) => break,
            Ok(got) => {
                let bytes = chunk.get(0..got).ok_or(Error::Io(EIO))?;
                out.extend_from_slice(bytes);
                if out.len() > 64 { break; }
            }
            Err(error) => {
                let _ = sys::file::close(fd);
                return Err(error);
            }
        }
    }
    let _ = sys::file::close(fd);
    Ok(Some(out))
}

fn write_whole(prefix: &[u8], suffix: &[u8], bytes: &[u8]) -> Result<(), Error> {
    let fd = open_file(prefix, suffix, false)?;
    let result = match io(sys::file::ftruncate(fd, 0)) {
        Ok(()) => match write_all(fd, bytes, 0) {
            Ok(()) => io(sys::file::fsync(fd)),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    let _ = sys::file::close(fd);
    result
}

fn has_meta(prefix: &[u8]) -> Result<bool, Error> {
    match read_whole(prefix, b".meta".as_slice())? {
        Some(bytes) => Ok(bytes.len() > 0),
        None => Ok(false),
    }
}

fn current(bytes: &[u8]) -> Result<(), Error> {
    if manifest::old_format(bytes) { Err(Error::OldStoreSyncOrImportAgain) } else { Ok(()) }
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
    let from = match wal::open_segment_with(base, seq, O_RDONLY)? {
        Some(fd) => fd,
        None => return Ok(false),
    };
    let name = wal::segment_path(prefix, seq);
    let to = match sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644) {
        Ok(fd) => fd,
        Err(errno) => {
            let _ = sys::file::close(from);
            return Err(Error::Io(errno.0));
        }
    };
    let mut chunk = Vec::new();
    chunk.resize(1 << 20, 0u8);
    let mut at = 0u64;
    let result = loop {
        match read_full(from, chunk.as_mut_slice(), at) {
            Ok(0) => break match io(sys::file::ftruncate(to, at)) {
                Ok(()) => io(sys::file::fsync(to)),
                Err(error) => Err(error),
            },
            Ok(got) => {
                let Some(bytes) = chunk.get(0..got) else { break Err(Error::Io(EIO)) };
                if let Err(error) = write_all(to, bytes, at) {
                    break Err(error);
                }
                at += got as u64;
            }
            Err(error) => break Err(error),
        }
    };
    let _ = sys::file::close(from);
    let _ = sys::file::close(to);
    match result {
        Ok(()) => Ok(true),
        Err(error) => Err(error),
    }
}

pub(crate) fn blob_find<'a>(blob: &'a [u8], slot_key: &[u8; 32]) -> Result<Option<&'a [u8]>, Error> {
    need(coded_search(blob, slot_key), CORRUPT_SEGMENT)
}

fn roomy(count: u64) -> u64 {
    count + count / 8 + 64
}

pub(crate) fn misshapen(extent: &Segment, bytes: u64) -> bool {
    let pages = extent.buckets();
    bytes <= DEMOTE_BYTES || !extent.settled() || bytes > grow_bytes(pages) || (pages > 1 && bytes < FILL_SHRINK * pages)
}

impl Store {
    pub fn open(prefix: &[u8], config: Config) -> Result<Store, Error> {
        if read_whole(prefix, b".base".as_slice())?.is_some() {
            return Err(Error::Corrupt(CORRUPT_BASE));
        }
        match read_whole(prefix, b".meta".as_slice())? {
            Some(bytes) if bytes.len() > 0 => current(bytes.as_slice())?,
            _ => return Err(Error::Missing),
        }
        Store::open_with(prefix, config, None)
    }

    pub fn create(prefix: &[u8], config: Config) -> Result<Store, Error> {
        if has_meta(prefix)? {
            return Err(Error::Exists);
        }
        Store::open_with(prefix, config, None)
    }

    pub fn index_code(prefix: &[u8]) -> Result<u64, Error> {
        let source = match read_whole(prefix, b".meta".as_slice())? {
            Some(bytes) => bytes,
            None => return Err(Error::Missing),
        };
        current(source.as_slice())?;
        let id = need(map::decode_meta(source.as_slice()), CORRUPT_META)?;
        let newest = need(map::newest(prefix, id)?, CORRUPT_META)?;
        let code_len = need(manifest::code_len(newest.meta.as_slice()), CORRUPT_META)?;
        let fd = need(open_read(prefix, b".code".as_slice(), false)?, CORRUPT_CODE)?;
        let result = crate::code::index_file(fd, code_len, path(prefix, b".cidx".as_slice()).as_slice());
        let _ = sys::file::close(fd);
        result
    }

    fn found_overlay(base: &[u8], prefix: &[u8], id: u64, pin: &Pin) -> Result<(), Error> {
        let pages = need(open_read(base, b".pages".as_slice(), false)?, CORRUPT_BASE)?;
        let recovered = map::recover(base, id, pages, -1, true, false);
        let _ = sys::file::close(pages);
        let recovered = recovered?;
        if recovered.seq != pin.seq || recovered.newest_sum != pin.sum || recovered.meta.len() < manifest::META_FIXED {
            return Err(Error::Corrupt(CORRUPT_BASE));
        }
        let own = map::fresh_id();
        map::create(prefix, own, &recovered.shared.live, BASE_BIT)?;
        let mut blob = recovered.meta;
        let mut seq = need(manifest::overlay(blob.as_mut_slice()), CORRUPT_BASE)?;
        map::first_record(prefix, own, recovered.lsn, 1, 0, blob.as_slice())?;
        let top = open_file(prefix, b".pages".as_slice(), false)?;
        let emptied = io(sys::file::ftruncate(top, 0));
        let _ = sys::file::close(top);
        emptied?;
        while copy_segment(base, prefix, seq)? {
            seq = seq.checked_add(1).ok_or(Error::Corrupt(CORRUPT_BASE))?;
        }
        write_whole(prefix, b".base".as_slice(), map::encode_pin(pin).as_slice())?;
        sync_directory(prefix)?;
        write_whole(prefix, b".meta".as_slice(), map::encode_meta(own).as_slice())?;
        sync_directory(prefix)
    }

    pub fn open_overlay(base: &[u8], prefix: &[u8], config: Config) -> Result<Store, Error> {
        let source = match read_whole(base, b".meta".as_slice())? {
            Some(bytes) => bytes,
            None => return Err(Error::Missing),
        };
        current(source.as_slice())?;
        let id = need(map::decode_meta(source.as_slice()), CORRUPT_BASE)?;
        if read_whole(base, b".base".as_slice())?.is_some() {
            return Err(Error::Corrupt(CORRUPT_BASE));
        }
        let newest = need(map::newest(base, id)?, CORRUPT_BASE)?;
        let code_len = need(manifest::code_len(newest.meta.as_slice()), CORRUPT_BASE)?;
        let pin = Pin { store: id, epoch: newest.epoch, seq: newest.seq, lsn: newest.lsn, end: newest.end, sum: newest.sum };
        let pinned = read_whole(prefix, b".base".as_slice())?;
        if has_meta(prefix)? {
            match pinned {
                None => return Err(Error::Exists),
                Some(bytes) => match map::decode_pin(bytes.as_slice()) {
                    Some(found) if found.store == pin.store && found.seq == pin.seq && found.lsn == pin.lsn && found.sum == pin.sum => {}
                    _ => return Err(Error::Corrupt(CORRUPT_BASE)),
                },
            }
        } else {
            Store::found_overlay(base, prefix, id, &pin)?;
        }
        let pages = need(open_read(base, b".pages".as_slice(), config.direct_io)?, CORRUPT_BASE)?;
        let code = match open_read(base, b".code".as_slice(), false) {
            Ok(Some(fd)) => fd,
            Ok(None) => {
                let _ = sys::file::close(pages);
                return Err(Error::Corrupt(CORRUPT_BASE));
            }
            Err(error) => {
                let _ = sys::file::close(pages);
                return Err(error);
            }
        };
        let layer = Layer { prefix: base.to_vec(), pages, code, code_len };
        Store::open_with(prefix, config, Some(layer))
    }

    fn open_with(prefix: &[u8], config: Config, layer: Option<Layer>) -> Result<Store, Error> {
        let mut files = Files { pages: -1, code: -1, base_pages: -1, base_code: -1 };
        let mut layer_code = 0u64;
        let mut layer_index: Option<Vec<u8>> = None;
        let mut base_prefix: Option<Vec<u8>> = None;
        if let Some(layer) = layer {
            files.base_pages = layer.pages;
            files.base_code = layer.code;
            layer_code = layer.code_len;
            layer_index = Some(path(layer.prefix.as_slice(), b".cidx".as_slice()));
            base_prefix = Some(layer.prefix);
        }
        files.pages = open_file(prefix, b".pages".as_slice(), config.direct_io)?;
        files.code = open_file(prefix, b".code".as_slice(), false)?;
        let scratch = io(HugeArena::starting_at(SCRATCH_PAGES * PAGE_SIZE, config.backing))?;
        let named = match read_whole(prefix, b".meta".as_slice())? {
            Some(bytes) if bytes.len() > 0 => {
                current(bytes.as_slice())?;
                Some(need(map::decode_meta(bytes.as_slice()), CORRUPT_META)?)
            }
            _ => None,
        };
        if named.is_none() && files.base_pages >= 0 {
            return Err(Error::Corrupt(CORRUPT_BASE));
        }
        let mut alloc = Allocator::new();
        if config.account_bits > MAX_BITS || config.small_bits > MAX_BITS {
            return Err(Error::TooLarge);
        }
        let mut accounts = Segment::new(0, segment::fitting(1u64 << config.account_bits), page::KIND_ACCOUNT);
        let mut small = Segment::new(0, segment::fitting(1u64 << config.small_bits), page::KIND_SMALL);
        let mut head = BlockInfo { number: 0, hash: ZERO_KEY, parent_hash: ZERO_KEY };
        let mut account_bytes = 0u64;
        let mut small_bytes = 0u64;
        let mut code_len = 0u64;
        let mut wal_first = 1u64;
        let mut wal_floor = 0u64;
        let mut lsn = 0u64;
        let mut checkpoint_seq = 0u64;
        let mut epoch = 0u64;
        let mut generation_end = 0u64;
        let mut generation_records = 0u64;
        let mut table_bytes = 0u64;
        let mut fell_back = false;
        let fresh = named.is_none();
        let wal;
        let store_id;
        let shared;
        match named {
            Some(id) => {
                let recovered = map::recover(prefix, id, files.pages, files.base_pages, false, config.older_generation)?;
                let bytes = recovered.meta.as_slice();
                let saved = need(manifest::decode(bytes, recovered.seq, recovered.lsn), CORRUPT_META)?;
                checkpoint_seq = recovered.seq;
                lsn = recovered.lsn;
                head = saved.head;
                (accounts, account_bytes) = saved.accounts;
                (small, small_bytes) = saved.small;
                code_len = saved.code_len;
                wal_first = saved.wal_first;
                alloc = saved.alloc;
                if let Some(older) = &recovered.kept_from {
                    if let Some(first) = manifest::wal_first(older.as_slice()) {
                        wal_floor = first.min(wal_first);
                    }
                }
                wal = need(Wal::open(prefix, wal_first, config.wal_segment_bytes)?, CORRUPT_WAL)?;
                store_id = id;
                epoch = recovered.epoch;
                generation_end = recovered.end;
                generation_records = recovered.records;
                table_bytes = recovered.table_bytes;
                fell_back = recovered.fell_back;
                shared = Arc::new(recovered.shared);
            }
            None => {
                io(sys::file::ftruncate(files.pages, 0))?;
                store_id = map::fresh_id();
                let live = map::Live::new()?;
                table_bytes = map::create(prefix, store_id, &live, 0)?;
                let mut free = FreeMap::new();
                free.extend(1);
                shared = Arc::new(Shared::new(live, free, Vec::new(), files.pages, files.base_pages));
                wal = Wal::create(prefix, 1, config.wal_segment_bytes)?;
                let mut stale = 2u64;
                while wal::remove_segment(prefix, stale) {
                    stale += 1;
                }
            }
        }
        let own_index = path(prefix, b".cidx".as_slice());
        let base_index = match &layer_index {
            Some(name) => Some(name.as_slice()),
            None => None,
        };
        let opened_files = sys::time::monotonic_nanos();
        let code = CodeStore::open_layered(files.code, code_len, files.base_code, layer_code, Some(own_index.as_slice()), base_index)?;
        let code_done = sys::time::monotonic_nanos();
        let pool = Pool::new(shared, config.pool_pages, config.ring_entries, config.backing, config.till)?;
        let pool_done = sys::time::monotonic_nanos();
        let layer_done = pool_done;
        let mut owned = Vec::new();
        owned.extend_from_slice(prefix);
        let mut store = Store {
            config,
            prefix: owned,
            base_prefix,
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
            hot: HotCache::new(config.hot_account_sets, config.hot_slot_sets),
            extents: None,
            files,
            lsn,
            durable: (wal_first, SEGMENT_HEADER),
            checkpoint_lsn: lsn,
            checkpoint_seq,
            store_id,
            epoch,
            generation_end,
            generation_records,
            table_bytes,
            wal_floor,
            fell_back,
            last_freeze: 0,
            blocks_since_checkpoint: 0,
            head,
            undo: Vec::new(),
            undo_head: 0,
            undo_len: 0,
            record: Vec::new(),
            other: Vec::new(),
            blob: Vec::new(),
            merged: Vec::new(),
            coded: Vec::new(),
            fresh: false,
            overflow: Vec::new(),
            pending: Vec::new(),
            awaited: Vec::new(),
            awaiting: 0,
            poisoned: false,
            background: None,
            hold: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            lull: Lull::new(),
            sieve_job: None,
            sieve_open: Vec::new(),
            sieve_scrub: false,
            sieve_scrub_accounts: None,
            sieve_scrub_extent: None,
            sieve: Sieve::new(config.sieve_bytes, config.sieve_heat),
            lent: None,
            spares_kept: SPARE_FRAMES,
            stocked: 0,
            hands: 1,
            grain: GRAIN,
            lends: false,
            stripes: stripes(),
            finds: Vec::new(),
            late: Vec::new(),
            touches: None,
            relaid: None,
            relaid_segments: 0,
            account_mark: account_bytes,
            small_mark: small_bytes,
            sweep: Sweep::new(),
            scrub: crate::scrub::ScrubCursor::new(),
            open_nanos: [code_done - opened_files, pool_done - code_done, layer_done - pool_done, 0],
            checkpoint_hook: None,
        };
        store.undo.resize(if config.undo_blocks == 0 { 1 } else { config.undo_blocks }, UndoEntry { stride: false, seq: 0, offset: 0 });
        if fresh {
            store.accounts = store.format(page::KIND_ACCOUNT, accounts.size)?;
            store.small = store.format(page::KIND_SMALL, small.size)?;
            store.checkpoint_inner(FAULT_NONE)?;
            sync_directory(prefix)?;
            write_whole(prefix, b".meta".as_slice(), map::encode_meta(store_id).as_slice())?;
            sync_directory(prefix)?;
        } else {
            store.hands = std::thread::available_parallelism().map_or(1, |count| count.get()).min(REPLAY_HANDS);
            store.replay()?;
            store.hands = 1;
        }
        store.open_nanos[3] = sys::time::monotonic_nanos() - layer_done;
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
        if self.background.is_some() || self.lsn != self.checkpoint_lsn {
            return Err(Error::Unsettled);
        }
        let base = match &self.base_prefix {
            Some(base) => Some(base.as_slice()),
            None => None,
        };
        let reader = ReadSnapshot::open(self.prefix.as_slice(), base, self.code.len(), self.code.base_len(), Arc::clone(self.pool.shared()))?;
        let state = self.checkpoint_state(self.checkpoint_seq, self.checkpoint_lsn);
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

    pub fn generation(&self) -> (u64, u64, u64, u64) {
        (self.epoch, self.checkpoint_seq, self.generation_records, self.generation_end)
    }

    pub fn stats(&self) -> Stats {
        self.pool.stats
    }

    pub fn open_nanos(&self) -> [u64; 4] {
        self.open_nanos
    }

    pub fn scrub_step<V: FnMut(&[u8; 32], &[u8; 32], &[([u8; 32], U256)], u8)>(
        &mut self,
        max_pages: u64,
        extent_cap: u64,
        mut visit: V,
    ) -> Result<crate::scrub::ScrubStep, Error> {
        self.check_fault()?;
        use crate::scrub::{PART_ABORT, PART_MORE};
        if self.sieve_scrub && self.sieve_scrub_accounts.is_none() && self.sieve.needs(&ACCOUNTS) {
            let bytes = self.sieve.bytes_for(roomy(self.account_bytes / ACCOUNT_LEAST_BYTES));
            if self.sieve.admits(&ACCOUNTS, bytes) {
                self.sieve.scan(&ACCOUNTS);
                self.sieve_scrub_accounts = Some((self.scrub.next, self.scrub.passes, Sower::new(Filter::of_bytes(bytes))));
            } else {
                self.sieve.refuse(&ACCOUNTS);
            }
        }
        let mut feed = self.sieve_scrub_accounts.take();
        let sieve = &mut self.sieve;
        let pending = &mut self.sieve_scrub_extent;
        let enabled = self.sieve_scrub;
        let scratch = unsafe { self.scratch.as_mut_slice() };
        let room = scratch.get_mut(0..SCRATCH_PAGES * PAGE_SIZE).ok_or(Error::TooLarge)?;
        let step = crate::scrub::step(&mut self.pool, room, self.accounts, self.small, &mut self.scrub, max_pages, extent_cap,
            |key| {
                if let Some((_, _, sower)) = feed.as_mut() {
                    sower.sow(Ticket::of(key));
                }
            },
            |key, root, slots, part, bytes, first| {
                if enabled {
                    if first {
                        *pending = None;
                        if sieve.needs(key) && bytes > 0 {
                            let bytes = sieve.bytes_for(roomy(bytes / SLOT_LEAST_BYTES));
                            if sieve.admits(key, bytes) {
                                *pending = Some((*key, Sower::new(Filter::of_bytes(bytes))));
                            } else {
                                sieve.refuse(key);
                            }
                        }
                    }
                    if let Some((owner, mut sower)) = pending.take() {
                        if owner == *key && part != PART_ABORT {
                            for (slot, _) in slots.iter() {
                                sower.sow(Ticket::of(slot));
                            }
                            if part == PART_MORE {
                                *pending = Some((owner, sower));
                            } else if let Some(filter) = sower.finish() {
                                if sieve.admits(key, filter.bytes()) {
                                    sieve.replace(key, filter);
                                    sieve.stats.scan_scrubbed += 1;
                                }
                            } else {
                                sieve.cancel(key);
                            }
                        }
                    }
                }
                visit(key, root, slots, part);
            })?;
        if let Some((start, pass, mut sower)) = feed {
            if self.sieve.scanning(&ACCOUNTS) {
                for ticket in self.sieve.noted(&ACCOUNTS) {
                    sower.sow(ticket);
                }
                if self.scrub.passes > pass && (self.scrub.next >= start || self.scrub.passes > pass + 1) {
                    self.sieve.scanned(&ACCOUNTS);
                    if let Some(filter) = sower.finish() {
                        if self.sieve.admits(&ACCOUNTS, filter.bytes()) {
                            self.sieve.replace(&ACCOUNTS, filter);
                            self.sieve.stats.scan_scrubbed += 1;
                        }
                    } else {
                        self.sieve.cancel(&ACCOUNTS);
                    }
                } else {
                    self.sieve_scrub_accounts = Some((start, pass, sower));
                }
            }
        }
        Ok(step)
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
        self.sieve_scrub_extent = None;
        if self.sieve_scrub_accounts.take().is_some() {
            self.sieve.scanned(&ACCOUNTS);
        }
    }

    pub fn record_relaid(&mut self, on: bool) {
        self.relaid = if on { Some(Vec::new()) } else { None };
    }

    pub fn take_relaid(&mut self) -> (Vec<[u8; 32]>, u64) {
        let keys = match self.relaid.as_mut() {
            Some(keys) => std::mem::take(keys),
            None => Vec::new(),
        };
        (keys, std::mem::replace(&mut self.relaid_segments, 0))
    }

    pub fn take_read_max_ticks(&mut self) -> (u64, u64) {
        let device = std::mem::replace(&mut self.pool.stats.read_max_ticks, 0);
        let lag = std::mem::replace(&mut self.pool.stats.read_lag_max_ticks, 0);
        (device, lag)
    }

    pub fn reset_stats(&mut self) {
        self.pool.stats = Stats::new();
    }

    pub fn lsn(&self) -> u64 {
        self.lsn
    }

    pub fn checkpoint_lsn(&self) -> u64 {
        self.checkpoint_lsn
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

    pub fn unwindable_blocks(&self) -> usize {
        let mut count = 0;
        while count < self.undo_len {
            let at = (self.undo_head + self.undo_len - count - 1) % self.undo.len();
            match self.undo.get(at) {
                Some(entry) if entry.stride => break,
                Some(_) => count += 1,
                None => {
                    self.trip_fault();
                    break;
                }
            }
        }
        count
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

    pub fn lend(&mut self) -> Option<std::sync::Arc<Lens>> {
        if self.live().is_err() {
            return None;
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
            filters: self.sieve.lend(),
            answering: self.sieve.answering,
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
                self.sieve.recall(lens.filters);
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
        if !lens.gather(&mut self.finds) {
            return;
        }
        for find in self.finds.iter() {
            let touch = match find {
                Find::Account { account, .. } => {
                    self.pool.stats.hot_account_misses += 1;
                    (account.key, None)
                }
                Find::Slot { account_key, slot_key, sieved, .. } => {
                    self.sieve.stats.answered += *sieved as u64;
                    self.pool.stats.hot_slot_misses += !*sieved as u64;
                    (*account_key, Some(*slot_key))
                }
            };
            if let Some(touches) = self.touches.as_mut() {
                touches.push(touch);
            }
        }
        self.late.append(&mut self.finds);
    }

    fn settle_late(&mut self) -> Result<(), Error> {
        let settled = self.hot.put_finds(if self.late.len() < self.grain { 1 } else { self.hands }, self.late.as_slice());
        self.late.clear();
        settled
    }

    fn known_account(&self, address: &[u8; 20]) -> Option<HotAccount> {
        match &self.lent {
            Some(lens) => lens.hot.account(address),
            None => self.hot.account(address),
        }
    }

    fn known_slot(&self, address: &[u8; 20], slot: &[u8; 32]) -> Option<U256> {
        match &self.lent {
            Some(lens) => lens.hot.slot(address, slot),
            None => self.hot.slot(address, slot),
        }
    }

    fn keep_slot(&mut self, address: &[u8; 20], slot: &[u8; 32], value: U256, account_key: &[u8; 32], slot_key: &[u8; 32]) {
        if self.lent.is_some() {
            self.late.push(Find::Slot { address: *address, slot: *slot, value, account_key: *account_key, slot_key: *slot_key, sieved: false });
        } else if self.hot.put_slot(address, slot, value).is_err() {
            self.trip_fault();
        }
    }

    fn ruled_out(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32], home: Option<Segment>) -> bool {
        if self.is_faulted() {
            return false;
        }
        let absent = match &self.lent {
            Some(lens) => lens.rules_out(account_key, slot_key, home),
            None => {
                let pool = &self.pool;
                self.sieve.absent(account_key, slot_key, || home.is_none_or(|segment| segment.page_of(slot_key).is_some_and(|id| pool.standing(id).is_none())))
            }
        };
        self.sieve.stats.answered += absent as u64;
        absent
    }

    pub fn hold_extents(&mut self, round: std::time::Duration) {
        let files = vec![self.files.base_pages, self.files.pages, self.files.base_code, self.files.code];
        self.extents = Extents::start(Kernel, files, round);
    }

    pub fn extents_held(&self) -> u64 {
        self.extents.as_ref().map_or(0, Extents::held)
    }

    pub fn undo_ring(&self) -> usize {
        self.undo.len()
    }

    fn undo_push(&mut self, entry: UndoEntry) -> Result<(), Error> {
        if self.config.undo_blocks == 0 {
            return Ok(());
        }
        let capacity = self.undo.len();
        if capacity == 0 {
            return Err(Error::Corrupt(CORRUPT_WAL));
        }
        if self.undo_len == capacity {
            self.undo_head = (self.undo_head + 1) % capacity;
            self.undo_len -= 1;
        }
        let at = (self.undo_head + self.undo_len) % capacity;
        let slot = self.undo.get_mut(at).ok_or(Error::Corrupt(CORRUPT_WAL))?;
        *slot = entry;
        self.undo_len += 1;
        Ok(())
    }

    fn undo_top(&self) -> Option<UndoEntry> {
        if self.undo_len == 0 {
            return None;
        }
        match self.undo.get((self.undo_head + self.undo_len - 1) % self.undo.len()) {
            Some(&entry) => Some(entry),
            None => {
                self.trip_fault();
                None
            }
        }
    }

    fn undo_pop(&mut self) {
        if self.undo_len > 0 {
            self.undo_len -= 1;
        }
    }

    pub fn extent_hashed(&mut self, key: &[u8; 32]) -> Result<Option<(Segment, u64)>, Error> {
        Ok(match self.read_account(key)? {
            Some((_, locator)) if locator.kind == LOCATOR_EXTENT => Some((locator.segment(), locator.bytes)),
            _ => None,
        })
    }

    fn read_account(&mut self, key: &[u8; 32]) -> Result<Option<(AccountValue, Locator)>, Error> {
        let accounts = self.accounts;
        match segment::find(&mut self.pool, &accounts, key)? {
            Some((frame, index)) => {
                let bytes = page::value_at(self.pool.page(frame), index);
                Ok(Some(need(decode_account(bytes), CORRUPT_SEGMENT)?))
            }
            None => Ok(None),
        }
    }

    fn cache_account(&mut self, address: &[u8; 20], key: &[u8; 32]) -> Result<Option<AccountValue>, Error> {
        let stored = self.read_account(key)?;
        let (value, locator) = match stored {
            Some((value, locator)) => (Some(value), locator),
            None => (None, Locator::none()),
        };
        self.keep_account(address, HotAccount { key: *key, value, locator: Some(locator) });
        Ok(value)
    }

    fn keep_account(&mut self, address: &[u8; 20], account: HotAccount) {
        if self.lent.is_some() {
            self.late.push(Find::Account { address: *address, account });
        } else if self.hot.put_account(address, account).is_err() {
            self.trip_fault();
        }
    }

    fn warm_sieve(&mut self, account_key: &[u8; 32]) {
        let sieved = match &self.lent {
            Some(lens) => lens.filters.contains_key(account_key),
            None => false,
        };
        if !sieved {
            self.sieve.warm(account_key);
        }
    }

    pub fn missed_account(&mut self) {
        self.warm_sieve(&ACCOUNTS);
    }

    pub fn missed_slot(&mut self, address: &[u8; 20]) {
        let (key, _) = self.located(address);
        self.warm_sieve(&key);
    }

    fn located(&self, address: &[u8; 20]) -> ([u8; 32], Option<Locator>) {
        match self.known_account(address) {
            Some(account) => (account.key, account.locator),
            None => (keccak::keccak256_20(address), None),
        }
    }

    fn read_located(&mut self, locator: Option<Locator>, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Error> {
        match locator {
            Some(locator) => self.read_slot(&locator, account_key, slot_key),
            None => self.storage_hashed(account_key, slot_key),
        }
    }

    fn read_slot(&mut self, locator: &Locator, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Error> {
        if locator.kind == LOCATOR_NONE {
            return Ok(U256::ZERO);
        }
        if locator.kind == LOCATOR_INLINE || locator.kind == LOCATOR_SMALL {
            let home = self.home(locator.kind);
            if locator.kind == LOCATOR_INLINE {
                self.pool.stats.inline_slot_reads += 1;
            } else {
                self.pool.stats.small_slot_reads += 1;
            }
            return match segment::find(&mut self.pool, &home, account_key)? {
                Some((frame, index)) => {
                    let blob = need(packed_blob(locator.kind, page::value_at(self.pool.page(frame), index)), CORRUPT_SEGMENT)?;
                    match blob_find(blob, slot_key)? {
                        Some(value) => need(decode_word(value), CORRUPT_SEGMENT),
                        None => Ok(U256::ZERO),
                    }
                }
                None => Err(Error::Corrupt(CORRUPT_SEGMENT)),
            };
        }
        if locator.kind != LOCATOR_EXTENT {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        let extent = locator.segment();
        self.pool.stats.extent_slot_reads += 1;
        match segment::find(&mut self.pool, &extent, slot_key)? {
            Some((frame, index)) => need(decode_word(page::value_at(self.pool.page(frame), index)), CORRUPT_SEGMENT),
            None => Ok(U256::ZERO),
        }
    }

    fn home(&self, kind: u8) -> Segment {
        if kind == LOCATOR_INLINE { self.accounts } else { self.small }
    }

    fn for_each_slot<F: FnMut(&[u8; 32], &[u8]) -> bool>(
        &mut self,
        locator: &Locator,
        account_key: &[u8; 32],
        start: &[u8; 32],
        end: Option<&[u8; 32]>,
        mut visit: F,
    ) -> Result<(), Error> {
        if locator.kind == LOCATOR_SMALL || locator.kind == LOCATOR_INLINE {
            let home = self.home(locator.kind);
            let (frame, index) = need(segment::find(&mut self.pool, &home, account_key)?, CORRUPT_SEGMENT)?;
            let blob = need(packed_blob(locator.kind, page::value_at(self.pool.page(frame), index)), CORRUPT_SEGMENT)?;
            let mut at = 0usize;
            while at < blob.len() {
                let (_, key, value, next) = need(coded_entry(blob, at), CORRUPT_SEGMENT)?;
                at = next;
                if compare(key, start.as_slice()) < 0 {
                    continue;
                }
                if let Some(end) = end {
                    if compare(key, end.as_slice()) >= 0 {
                        break;
                    }
                }
                if !visit(&key32(key), value) {
                    break;
                }
            }
        } else if locator.kind == LOCATOR_EXTENT {
            let extent = locator.segment();
            self.overflow.clear();
            segment::scan(&mut self.pool, &extent, start, end, &mut self.overflow, visit)?;
        } else if locator.kind != LOCATOR_NONE {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        Ok(())
    }

    pub fn storage_home(&mut self, key: &[u8; 32]) -> Result<u8, Error> {
        Ok(self.read_account(key)?.map_or(LOCATOR_NONE, |(_, locator)| locator.kind))
    }

    pub fn account_hashed(&mut self, key: &[u8; 32]) -> Result<Option<AccountValue>, Error> {
        match self.read_account(key)? {
            Some((value, _)) => Ok(Some(value)),
            None => Ok(None),
        }
    }

    pub fn storage_hashed(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Error> {
        match self.read_account(account_key)? {
            Some((_, locator)) => self.read_slot(&locator, account_key, slot_key),
            None => Ok(U256::ZERO),
        }
    }

    pub fn account(&mut self, address: &[u8; 20]) -> Result<Option<AccountValue>, Error> {
        self.check_fault()?;
        if let Some(account) = self.known_account(address) {
            self.pool.stats.hot_account_hits += 1;
            return Ok(account.value);
        }
        self.pool.stats.hot_account_misses += 1;
        let key = keccak::keccak256_20(address);
        if let Some(touches) = self.touches.as_mut() {
            touches.push((key, None));
        }
        self.cache_account(address, &key)
    }

    pub fn storage(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<U256, Error> {
        self.check_fault()?;
        if let Some(value) = self.known_slot(address, slot) {
            self.pool.stats.hot_slot_hits += 1;
            return Ok(value);
        }
        self.pool.stats.hot_slot_misses += 1;
        let (account_key, locator) = self.located(address);
        let slot_key = keccak::keccak256_32(slot);
        if let Some(touches) = self.touches.as_mut() {
            touches.push((account_key, Some(slot_key)));
        }
        if self.ruled_out(&account_key, &slot_key, locator.and_then(|locator| locator.extent_segment())) {
            self.keep_slot(address, slot, U256::ZERO, &account_key, &slot_key);
            return Ok(U256::ZERO);
        }
        let value = self.read_located(locator, &account_key, &slot_key)?;
        self.keep_slot(address, slot, value, &account_key, &slot_key);
        Ok(value)
    }

    pub fn warm_account(&mut self, address: &[u8; 20], key: &[u8; 32], value: Option<AccountValue>) {
        if self.lent.is_none() && self.hot.account(address).is_none() && self.hot.put_account(address, HotAccount { key: *key, value, locator: None }).is_err() {
            self.trip_fault();
        }
    }

    pub fn warm_slot(&mut self, address: &[u8; 20], slot: &[u8; 32], value: U256) {
        if self.lent.is_none() && self.hot.slot(address, slot).is_none() && self.hot.put_slot(address, slot, value).is_err() {
            self.trip_fault();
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
            let &awaited = self.awaited.get(at).ok_or(Error::Corrupt(CORRUPT_CODE))?;
            let whole = match self.pool.landed_code(awaited.lane) {
                Some(bytes) => self.code.accept(hash, awaited.offset, bytes, out),
                None => {
                    self.awaiting = lane_token(awaited.lane);
                    return Ok(None);
                }
            };
            self.pool.free_code(awaited.lane);
            let last = self.awaited.pop().ok_or(Error::Corrupt(CORRUPT_CODE))?;
            if at < self.awaited.len() {
                *self.awaited.get_mut(at).ok_or(Error::Corrupt(CORRUPT_CODE))? = last;
            }
            return if whole { Ok(Some(true)) } else { Ok(Some(self.code.get(hash, out)?)) };
        }
        let offset = match self.code.locate(hash) {
            Some(offset) => offset,
            None => return Ok(Some(false)),
        };
        self.pool.stats.code_reads += 1;
        let fd = self.code.source(offset);
        let mut lane = self.pool.start_code(fd, offset)?;
        if lane.is_none() {
            let pool = &self.pool;
            if let Some(at) = self.awaited.iter().position(|awaited| pool.landed_code(awaited.lane).is_some()) {
                let entry_lane = self.awaited.get(at).ok_or(Error::Corrupt(CORRUPT_CODE))?.lane;
                self.pool.free_code(entry_lane);
                let last = self.awaited.pop().ok_or(Error::Corrupt(CORRUPT_CODE))?;
                if at < self.awaited.len() {
                    *self.awaited.get_mut(at).ok_or(Error::Corrupt(CORRUPT_CODE))? = last;
                }
                lane = self.pool.start_code(fd, offset)?;
            }
        }
        self.awaiting = 0;
        if let Some(lane) = lane {
            self.awaited.push(Awaited { hash: *hash, offset, lane });
            self.awaiting = lane_token(lane);
        }
        Ok(None)
    }

    pub fn code_len(&self, hash: &[u8; 32]) -> Result<Option<usize>, Error> {
        self.check_fault()?;
        self.code.code_len(hash)
    }

    pub fn scan_accounts<F: FnMut(&[u8; 32], &AccountValue) -> bool>(
        &mut self,
        start: &[u8; 32],
        end: Option<&[u8; 32]>,
        mut visit: F,
    ) -> Result<(), Error> {
        let accounts = self.accounts;
        let mut bad = false;
        self.overflow.clear();
        segment::scan(&mut self.pool, &accounts, start, end, &mut self.overflow, |key, bytes| match decode_account(bytes) {
            Some((value, _)) => visit(key, &value),
            None => {
                bad = true;
                false
            }
        })?;
        if bad { Err(Error::Corrupt(CORRUPT_SEGMENT)) } else { Ok(()) }
    }

    pub fn load_page(&mut self, page: u64) -> Result<(), Error> {
        self.pool.fetch(page).map(|_| ())
    }

    pub fn reader(&self) -> crate::view::StoreRead<'_> {
        crate::view::StoreRead::new(self.pool.view(), self.accounts, self.small)
    }

    pub fn scan_storage<F: FnMut(&[u8; 32], U256) -> bool>(
        &mut self,
        account_key: &[u8; 32],
        start: &[u8; 32],
        end: Option<&[u8; 32]>,
        mut visit: F,
    ) -> Result<(), Error> {
        let locator = match self.read_account(account_key)? {
            Some((_, locator)) => locator,
            None => return Ok(()),
        };
        let mut bad = false;
        self.for_each_slot(&locator, account_key, start, end, |key, bytes| match decode_word(bytes) {
            Some(value) => visit(key, value),
            None => {
                bad = true;
                false
            }
        })?;
        if bad { Err(Error::Corrupt(CORRUPT_SEGMENT)) } else { Ok(()) }
    }

    pub fn pin_account_page(&mut self, key: &[u8; 32], pinned: bool) -> Result<(), Error> {
        let id = self.accounts.page_of(key).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        self.pool.set_sticky(id, pinned)
    }

    fn seek_account(&mut self, key: &[u8; 32]) -> Result<Sought<Option<(AccountValue, Locator)>>, Error> {
        let accounts = self.accounts;
        let held = match segment::probe(&mut self.pool, &accounts, key)? {
            Probe::Need(page) => return Ok(Sought::Away(page)),
            Probe::Absent => None,
            Probe::Found(frame, index) => Some(need(decode_account(page::value_at(self.pool.page(frame), index)), CORRUPT_SEGMENT)?),
        };
        Ok(Sought::Held(held))
    }

    fn seek_slot(&mut self, located: Option<Locator>, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<Sought<U256>, Error> {
        let locator = match located {
            Some(locator) => locator,
            None => match self.seek_account(account_key)? {
                Sought::Away(page) => return Ok(Sought::Away(page)),
                Sought::Held(Some((_, locator))) => locator,
                Sought::Held(None) => Locator::none(),
            },
        };
        if locator.kind == LOCATOR_NONE {
            return Ok(Sought::Held(U256::ZERO));
        }
        let packed = locator.kind == LOCATOR_INLINE || locator.kind == LOCATOR_SMALL;
        if !packed && locator.kind != LOCATOR_EXTENT {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        let (target, key) = if packed { (self.home(locator.kind), account_key) } else { (locator.segment(), slot_key) };
        let found = match segment::probe(&mut self.pool, &target, key)? {
            Probe::Need(page) => return Ok(Sought::Away(page)),
            Probe::Absent if packed => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
            Probe::Absent => None,
            Probe::Found(frame, index) => {
                let bytes = page::value_at(self.pool.page(frame), index);
                if packed { blob_find(need(packed_blob(locator.kind, bytes), CORRUPT_SEGMENT)?, slot_key)? } else { Some(bytes) }
            }
        };
        let value = match found {
            Some(bytes) => need(decode_word(bytes), CORRUPT_SEGMENT)?,
            None => U256::ZERO,
        };
        Ok(Sought::Held(value))
    }

    fn needed_page(&mut self, item: &Pending) -> Result<Option<u64>, Error> {
        let locator = match self.seek_account(&item.account_key)? {
            Sought::Away(page) => return Ok(Some(page)),
            Sought::Held(Some((_, locator))) if item.slot => locator,
            Sought::Held(None) if item.slot => Locator::none(),
            Sought::Held(_) => return Ok(None),
        };
        if locator.kind == LOCATOR_NONE || locator.kind == LOCATOR_INLINE {
            let room = if item.grow == 0 || locator.kind == LOCATOR_NONE { INLINE_MAX } else { INLINE_MAX - self.inline_len(&item.account_key)? };
            if item.grow as usize <= room {
                return Ok(None);
            }
        }
        let (target, key) = if locator.kind != LOCATOR_EXTENT {
            (self.small, item.account_key)
        } else {
            (locator.segment(), item.slot_key)
        };
        match segment::probe(&mut self.pool, &target, &key)? {
            Probe::Need(id) => Ok(Some(id)),
            _ => Ok(None),
        }
    }

    fn defer(&mut self, item: Pending, page: u64, follow: bool) -> Result<(), Error> {
        self.awaiting = 0;
        match self.pool.prefetch(page) {
            Ok(()) => self.awaiting = page_token(page),
            Err(Error::PoolFull) => return Ok(()),
            Err(error) => return Err(error),
        }
        if !follow {
            return Ok(());
        }
        self.pending.push(Pending { account_key: item.account_key, slot_key: item.slot_key, slot: item.slot, tries: 1, grow: item.grow });
        Ok(())
    }

    pub fn try_account(&mut self, address: &[u8; 20]) -> Result<Option<Option<AccountValue>>, Error> {
        self.account_or_start(address, true)
    }

    pub fn poke_account(&mut self, address: &[u8; 20]) -> Result<Option<Option<AccountValue>>, Error> {
        self.account_or_start(address, false)
    }

    pub fn try_storage(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<Option<U256>, Error> {
        self.storage_or_start(address, slot, true)
    }

    pub fn fault_reads(&mut self, count: u32) {
        self.pool.fault_reads(count);
    }

    pub fn record_touches(&mut self, on: bool) {
        self.touches = if on { Some(Vec::new()) } else { None };
    }

    pub fn take_touches(&mut self, out: &mut Vec<([u8; 32], Option<[u8; 32]>)>) {
        if let Some(lens) = self.lent.take() {
            self.gather(&lens);
            self.lent = Some(lens);
        }
        if let Some(touches) = self.touches.as_mut() {
            out.append(touches);
        }
    }

    pub fn poke_storage(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Result<Option<U256>, Error> {
        self.storage_or_start(address, slot, false)
    }

    pub fn awaiting(&self) -> u64 {
        self.awaiting
    }

    pub fn landings(&self) -> u64 {
        self.pool.landings()
    }

    pub fn landed_since(&self, seen: &mut u64, out: &mut Vec<u64>) -> bool {
        self.pool.landed_since(seen, out)
    }

    pub fn reads_completed(&self) -> u64 {
        self.pool.stats.page_reads + self.pool.stats.code_fills
    }

    fn account_or_start(&mut self, address: &[u8; 20], follow: bool) -> Result<Option<Option<AccountValue>>, Error> {
        self.check_fault()?;
        if let Some(account) = self.known_account(address) {
            self.pool.stats.hot_account_hits += 1;
            return Ok(Some(account.value));
        }
        let key = keccak::keccak256_20(address);
        if let Some(touches) = self.touches.as_mut() {
            touches.push((key, None));
        }
        if self.ruled_out(&ACCOUNTS, &key, Some(self.accounts)) {
            self.keep_account(address, HotAccount { key, value: None, locator: Some(Locator::none()) });
            return Ok(Some(None));
        }
        let (value, locator) = match self.seek_account(&key)? {
            Sought::Away(page) => {
                self.defer(Pending { account_key: key, slot_key: ZERO_KEY, slot: false, tries: 0, grow: 0 }, page, follow)?;
                return Ok(None);
            }
            Sought::Held(Some((value, locator))) => (Some(value), locator),
            Sought::Held(None) => (None, Locator::none()),
        };
        self.pool.stats.hot_account_misses += 1;
        self.pool.stats.page_hits += 1;
        self.keep_account(address, HotAccount { key, value, locator: Some(locator) });
        Ok(Some(value))
    }

    fn storage_or_start(&mut self, address: &[u8; 20], slot: &[u8; 32], follow: bool) -> Result<Option<U256>, Error> {
        self.check_fault()?;
        if let Some(value) = self.known_slot(address, slot) {
            self.pool.stats.hot_slot_hits += 1;
            return Ok(Some(value));
        }
        let (account_key, locator) = self.located(address);
        let slot_key = keccak::keccak256_32(slot);
        if let Some(touches) = self.touches.as_mut() {
            touches.push((account_key, Some(slot_key)));
        }
        if self.ruled_out(&account_key, &slot_key, locator.and_then(|locator| locator.extent_segment())) {
            self.keep_slot(address, slot, U256::ZERO, &account_key, &slot_key);
            return Ok(Some(U256::ZERO));
        }
        match self.seek_slot(locator, &account_key, &slot_key)? {
            Sought::Away(page) => {
                self.defer(Pending { account_key, slot_key, slot: true, tries: 0, grow: 0 }, page, follow)?;
                Ok(None)
            }
            Sought::Held(value) => {
                self.pool.stats.hot_slot_misses += 1;
                self.pool.stats.page_hits += 1;
                self.keep_slot(address, slot, value, &account_key, &slot_key);
                Ok(Some(value))
            }
        }
    }

    fn advance(&mut self, item: &mut Pending) -> Result<bool, Error> {
        let wanted = match self.needed_page(item)? {
            Some(id) => id,
            None => return Ok(true),
        };
        if self.pool.loading(wanted) {
            return Ok(false);
        }
        if item.tries >= 4 {
            return Ok(true);
        }
        match self.pool.prefetch(wanted) {
            Ok(()) => {
                item.tries += 1;
                Ok(false)
            }
            Err(Error::PoolFull) => Ok(true),
            Err(error) => Err(error),
        }
    }

    fn enqueue(&mut self, mut item: Pending) -> Result<(), Error> {
        if !self.advance(&mut item)? {
            self.pending.push(item);
        }
        Ok(())
    }

    pub fn prefetch_account(&mut self, key: &[u8; 32]) -> Result<(), Error> {
        self.enqueue(Pending { account_key: *key, slot_key: ZERO_KEY, slot: false, tries: 0, grow: 0 })
    }

    pub fn prefetch_slot(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<(), Error> {
        self.enqueue(Pending { account_key: *account_key, slot_key: *slot_key, slot: true, tries: 0, grow: 0 })
    }

    pub fn prefetch_changes(&mut self, changes: &mut ChangeSet) -> Result<(), Error> {
        changes.seal().ok_or(Error::InvalidChange)?;
        self.hot.approach_slots(changes.slots.as_slice());
        let accounts = changes.accounts.as_slice();
        let mut places = [Place::Away; GROUP];
        let mut wants: Vec<(Segment, [u8; 32])> = Vec::with_capacity(GROUP);
        let mut askers: Vec<Pending> = Vec::with_capacity(GROUP);
        let mut locators: Vec<Option<Locator>> = Vec::with_capacity(accounts.len());
        let mut rooms: Vec<usize> = Vec::with_capacity(accounts.len());
        for group in accounts.chunks(GROUP) {
            wants.clear();
            wants.extend(group.iter().map(|change| (self.accounts, change.key)));
            approach(&self.pool, wants.as_slice(), &mut places);
            for (change, place) in group.iter().zip(places.iter()) {
                let mut room = INLINE_MAX;
                let locator = match place {
                    Place::Found(frame, index) => {
                        let bytes = page::value_at(self.pool.page(*frame), *index);
                        let locator = need(decode_account(bytes), CORRUPT_SEGMENT)?.1;
                        if locator.kind == LOCATOR_INLINE {
                            room = INLINE_MAX.saturating_sub(need(inline_blob(bytes), CORRUPT_SEGMENT)?.len());
                        }
                        Some(locator)
                    }
                    Place::Absent => Some(Locator::none()),
                    Place::Away => {
                        self.prefetch_account(&change.key)?;
                        None
                    }
                };
                rooms.push(room);
                locators.push(locator);
            }
        }
        wants.clear();
        let mut at = 0usize;
        let mut asked = [0u8; 32];
        let mut word = [0u8; 32];
        let mut grow = 0usize;
        let slots = changes.slots.as_slice();
        for (index, change) in slots.iter().enumerate() {
            let first = index.checked_sub(1).and_then(|prev| slots.get(prev)).is_none_or(|prev| prev.account_key != change.account_key);
            if first {
                let tail = slots.get(index..).ok_or(Error::InvalidChange)?;
                grow = tail.iter().take_while(|other| other.account_key == change.account_key).map(|other| coded_len(&other.slot_key, encode_word(other.value, &mut word))).sum();
            }
            while accounts.get(at).is_some_and(|account| compare(account.key.as_slice(), change.account_key.as_slice()) < 0) {
                at += 1;
            }
            let (locator, room) = if accounts.get(at).is_some_and(|account| account.key == change.account_key) {
                let locator = *locators.get(at).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
                let room = *rooms.get(at).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
                (locator, room)
            } else {
                (None, INLINE_MAX)
            };
            let (segment, key) = match locator {
                None => {
                    let grow = if first { grow.min(u16::MAX as usize) as u16 } else { 0 };
                    self.enqueue(Pending { account_key: change.account_key, slot_key: change.slot_key, slot: true, tries: 0, grow })?;
                    continue;
                }
                Some(locator) if locator.kind == LOCATOR_EXTENT => (locator.segment(), change.slot_key),
                Some(Locator { kind: LOCATOR_SMALL, .. }) if asked != change.account_key => {
                    asked = change.account_key;
                    (self.small, change.account_key)
                }
                Some(locator) if locator.kind != LOCATOR_SMALL && first && grow > room => (self.small, change.account_key),
                Some(_) => continue,
            };
            wants.push((segment, key));
            askers.push(Pending { account_key: change.account_key, slot_key: change.slot_key, slot: true, tries: 0, grow: 0 });
            if wants.len() == GROUP {
                self.ask(&mut wants, &mut askers, &mut places)?;
            }
        }
        self.ask(&mut wants, &mut askers, &mut places)
    }

    fn ask(&mut self, wants: &mut Vec<(Segment, [u8; 32])>, askers: &mut Vec<Pending>, places: &mut [Place; GROUP]) -> Result<(), Error> {
        if wants.len() != askers.len() || askers.len() > GROUP {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        approach(&self.pool, wants.as_slice(), places);
        for (asker, place) in askers.iter().zip(places.iter()) {
            if *place == Place::Away {
                self.enqueue(*asker)?;
            }
        }
        wants.clear();
        askers.clear();
        Ok(())
    }

    pub fn start_page(&mut self, page: u64) -> Result<bool, Error> {
        match self.pool.prefetch(page) {
            Ok(()) => Ok(true),
            Err(Error::PoolFull) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn range_gaps(&self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<(Vec<u64>, bool), Error> {
        let mut gaps: Vec<u64> = Vec::new();
        match self.reader().range_gaps(account_key, start, end, limit, &mut gaps) {
            Ok(()) => Ok((gaps, true)),
            Err(Miss::Need(page)) => Ok((vec![page], false)),
            Err(Miss::Corrupt) => Err(Error::Corrupt(CORRUPT_SEGMENT)),
        }
    }

    fn prefetch_pages(&mut self, pages: &[u64]) -> Result<(), Error> {
        for page in pages {
            match self.pool.prefetch(*page) {
                Ok(()) => {}
                Err(Error::PoolFull) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub fn prefetch_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<u64, Error> {
        if let Some(account_key) = account_key {
            self.read_account(account_key)?;
        }
        let (gaps, _) = self.range_gaps(account_key, start, end, limit)?;
        self.prefetch_pages(gaps.as_slice())?;
        Ok(gaps.len() as u64)
    }

    pub fn reach_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<Reach, Error> {
        let (gaps, open) = self.range_gaps(account_key, start, end, limit)?;
        self.prefetch_pages(gaps.as_slice())?;
        Ok(match gaps.first() {
            None => Reach::Whole,
            Some(page) if open => Reach::Waits(*page),
            Some(page) => Reach::Shut(*page),
        })
    }

    pub fn range_resident(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, Error> {
        Ok(self.range_gaps(account_key, start, end, limit)?.0.is_empty())
    }

    pub fn reads_inflight(&self) -> u32 {
        self.pool.reads_inflight()
    }

    pub fn prefetch_poll(&mut self, wait: bool) -> Result<usize, Error> {
        let wait_for = if wait && self.pool.reads_inflight() > 0 { 1 } else { 0 };
        self.pool.drain(wait_for)?;
        if self.pending.len() == 0 {
            return Ok(self.pool.reads_inflight() as usize);
        }
        let mut index = 0usize;
        while let Some(&entry) = self.pending.get(index) {
            let mut item = entry;
            if self.advance(&mut item)? {
                let last = self.pending.pop().ok_or(Error::Corrupt(CORRUPT_PAGE))?;
                if index < self.pending.len() {
                    *self.pending.get_mut(index).ok_or(Error::Corrupt(CORRUPT_PAGE))? = last;
                }
            } else {
                *self.pending.get_mut(index).ok_or(Error::Corrupt(CORRUPT_PAGE))? = item;
                index += 1;
            }
        }
        self.pool.drain(0)?;
        Ok(self.pending.len() + self.pool.reads_inflight() as usize)
    }

    pub fn get_accounts(&mut self, keys: &[[u8; 32]], out: &mut [Option<AccountValue>]) -> Result<(), Error> {
        self.check_fault()?;
        if out.len() < keys.len() {
            return Err(Error::InvalidChange);
        }
        for key in keys.iter() {
            self.prefetch_account(key)?;
        }
        while self.prefetch_poll(true)? > 0 {}
        for (key, slot) in keys.iter().zip(out.iter_mut()) {
            *slot = self.account_hashed(key)?;
        }
        Ok(())
    }

    pub fn get_slots(&mut self, keys: &[([u8; 32], [u8; 32])], out: &mut [U256]) -> Result<(), Error> {
        self.check_fault()?;
        if out.len() < keys.len() {
            return Err(Error::InvalidChange);
        }
        for (account, slot) in keys.iter() {
            self.prefetch_slot(account, slot)?;
        }
        while self.prefetch_poll(true)? > 0 {}
        for ((account, slot), target) in keys.iter().zip(out.iter_mut()) {
            *target = self.storage_hashed(account, slot)?;
        }
        Ok(())
    }

    fn build_record(&mut self, hands: usize, block: &BlockInfo, changes: &ChangeSet, out: &mut Vec<u8>) -> Result<(Vec<usize>, bool), Error> {
        for address in changes.renewed.iter() {
            if let Some((_, locator)) = self.read_account(&keccak::keccak256_20(address))? {
                if locator.kind != LOCATOR_NONE {
                    return Err(Error::InvalidChange);
                }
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
        let (accounts, slots) = (changes.accounts.as_slice(), changes.slots.as_slice());
        let weight = accounts.len() + slots.len();
        let count = (weight / self.grain).clamp(1, hands * PIECES_EACH);
        let mut from = Cut { account: 0, slot: 0 };
        let mut pieces: Vec<Piece> = Vec::with_capacity(count);
        for piece in 1..=count {
            let to = if piece == count { Cut { account: accounts.len(), slot: slots.len() } } else { cut_at(accounts, slots, weight * piece / count)? };
            pieces.push(Piece::new(if piece == 1 { std::mem::take(out) } else { Vec::new() }, from, to));
            from = to;
        }
        loop {
            let scribe = Scribe { read: self.reader(), hot: &self.hot, accounts, slots };
            let written = share(hands, pieces, |mut piece| {
                let halt = if piece.finished() { None } else { scribe.write(&mut piece).err() };
                (piece, halt)
            })?;
            let mut halts = Vec::new();
            pieces = Vec::with_capacity(count);
            for (piece, halt) in written {
                pieces.push(piece);
                halts.extend(halt);
            }
            if halts.is_empty() {
                break;
            }
            let mut away = Vec::with_capacity(halts.len());
            for halt in halts {
                match halt {
                    Halt::Need(page) => away.push(page),
                    Halt::Span(account) => {
                        self.prefetch_range(Some(&account), &ZERO_KEY, None, u64::MAX)?;
                        while self.pool.reads_inflight() > 0 {
                            self.prefetch_poll(true)?;
                        }
                    }
                    Halt::Failed(error) => return Err(error),
                }
            }
            self.fetch_all(&mut away)?;
        }
        let (starts, expanded) = join(pieces, out)?;
        record::set_counts(out, codes, starts.len() as u32);
        Ok((starts, expanded))
    }

    fn format(&mut self, kind: u8, size: u8) -> Result<Segment, Error> {
        let scratch = unsafe { self.scratch.as_mut_slice() };
        let shared = Arc::clone(self.pool.shared());
        let mut writer = ExtentWriter::begin(&mut self.alloc, &shared, kind, size, room_for(size, 2), 0, scratch.len())?;
        let finished = writer.finish(scratch);
        self.absorb(&writer)?;
        let fresh = finished?;
        self.pool.stats.direct_writes += writer.written_pages;
        Ok(fresh)
    }

    fn absorb(&mut self, writer: &ExtentWriter) -> Result<(), Error> {
        for &(first, slot, count) in writer.spans.iter() {
            self.pool.shared().lay(first, slot, count, writer.lsn)?;
            self.pool.discard_range(first, count)?;
        }
        Ok(())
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
            segment::scan(&mut self.pool, &old, &ZERO_KEY, None, &mut self.overflow, |_, _| true)?;
        }
        self.release(old)
    }

    fn pooled(&self, size: u8) -> bool {
        let pages = segment::pages(size);
        pages <= POOLED_PAGES && pages * POOLED_SHARE <= self.pool.frames() as u64
    }

    fn lay(&mut self, count: u64, lsn: u64) -> Result<(Segment, u64), Error> {
        let size = ideal_size(self.merged.len() as u64 + 3 * count);
        let room = room_for(size, 1);
        let mut at = 0usize;
        if self.pooled(size) {
            let mut builder = ExtentBuilder::begin(&mut self.alloc, page::KIND_SLOT, size, room, lsn)?;
            while at < self.merged.len() {
                let (key, value, next) = need(blob_entry(self.merged.as_slice(), at), CORRUPT_SEGMENT)?;
                builder.push(&mut self.pool, &mut self.alloc, &key32(key), value)?;
                at = next;
            }
            let bytes = builder.entry_bytes;
            return Ok((builder.finish(&mut self.pool)?, bytes));
        }
        let scratch = unsafe { self.scratch.as_mut_slice() };
        let shared = Arc::clone(self.pool.shared());
        let mut writer = ExtentWriter::begin(&mut self.alloc, &shared, page::KIND_SLOT, size, room, lsn, scratch.len())?;
        while at < self.merged.len() {
            let (key, value, next) = need(blob_entry(self.merged.as_slice(), at), CORRUPT_SEGMENT)?;
            if let Err(error) = writer.push(&mut self.alloc, scratch, &key32(key), value) {
                self.absorb(&writer)?;
                return Err(error);
            }
            at = next;
        }
        let finished = writer.finish(scratch);
        self.absorb(&writer)?;
        let extent = finished?;
        self.pool.stats.direct_writes += writer.written_pages;
        self.pool.stats.overflow_pages += writer.overflow_pages;
        Ok((extent, writer.entry_bytes))
    }

    fn relay(&mut self, account_key: &[u8; 32], bytes: u64, old: Segment, lsn: u64) -> Result<(Segment, u64), Error> {
        let mut sower = self.sower(account_key, bytes / SLOT_LEAST_BYTES);
        self.merged.clear();
        self.overflow.clear();
        let mut count = 0u64;
        {
            let merged = &mut self.merged;
            let sower = &mut sower;
            let count = &mut count;
            segment::scan(&mut self.pool, &old, &ZERO_KEY, None, &mut self.overflow, |key, value| {
                if let Some(sower) = sower.as_mut() {
                    sower.sow(Ticket::of(key));
                }
                blob_push(merged, key.as_slice(), value);
                *count += 1;
                true
            })?;
        }
        let fresh = self.lay(count, lsn)?;
        self.pool.stats.rebuilds += 1;
        self.release(old)?;
        match sower.and_then(Sower::finish) {
            Some(filter) => self.sieve.replace(account_key, filter),
            None => self.sieve.cancel(account_key),
        }
        Ok(fresh)
    }

    fn small_store(&mut self, account_key: &[u8; 32], lsn: u64) -> Result<(), Error> {
        let small = self.small;
        let result = segment::put(
            &mut self.pool,
            &mut self.alloc,
            &mut self.spill,
            &small,
            account_key,
            self.coded.as_slice(),
            lsn,
        )?;
        self.small_bytes = self.small_bytes + result.added as u64 - result.removed as u64;
        Ok(())
    }

    fn old_blob(&mut self, locator: &Locator, account_key: &[u8; 32]) -> Result<(), Error> {
        self.blob.clear();
        if locator.kind == LOCATOR_SMALL || locator.kind == LOCATOR_INLINE {
            let home = self.home(locator.kind);
            let (frame, index) = need(segment::find(&mut self.pool, &home, account_key)?, CORRUPT_SEGMENT)?;
            let coded = need(packed_blob(locator.kind, page::value_at(self.pool.page(frame), index)), CORRUPT_SEGMENT)?;
            need(unpack(coded, &mut self.blob), CORRUPT_SEGMENT)?;
        }
        Ok(())
    }

    fn settle_blob(&mut self, account_key: &[u8; 32], was: u8, count: usize, lsn: u64) -> Result<Option<Locator>, Error> {
        self.coded.clear();
        need(pack(self.merged.as_slice(), &mut self.coded), CORRUPT_SEGMENT)?;
        let home = blob_home(count, self.coded.len());
        if home == LOCATOR_INLINE {
            if was == LOCATOR_SMALL {
                self.small_drop(account_key, lsn)?;
            }
            self.fresh = true;
            return Ok(Some(Locator::inline()));
        }
        if home == LOCATOR_SMALL {
            self.small_store(account_key, lsn)?;
            return Ok(Some(Locator::small()));
        }
        Ok(None)
    }

    fn inline_len(&mut self, account_key: &[u8; 32]) -> Result<usize, Error> {
        let accounts = self.accounts;
        let (frame, index) = need(segment::find(&mut self.pool, &accounts, account_key)?, CORRUPT_SEGMENT)?;
        Ok(need(inline_blob(page::value_at(self.pool.page(frame), index)), CORRUPT_SEGMENT)?.len())
    }

    fn keep_blob(&mut self, account_key: &[u8; 32]) -> Result<(), Error> {
        let accounts = self.accounts;
        let (frame, index) = need(segment::find(&mut self.pool, &accounts, account_key)?, CORRUPT_SEGMENT)?;
        let blob = need(inline_blob(page::value_at(self.pool.page(frame), index)), CORRUPT_SEGMENT)?;
        self.coded.clear();
        self.coded.extend_from_slice(blob);
        Ok(())
    }

    fn small_drop(&mut self, account_key: &[u8; 32], lsn: u64) -> Result<(), Error> {
        let small = self.small;
        if let Some(removed) = segment::delete(&mut self.pool, &mut self.alloc, &small, account_key, lsn)? {
            self.small_bytes -= removed as u64;
        }
        Ok(())
    }

    fn change_slot(&mut self, account_key: &[u8; 32], extent: &Segment, slot_key: &[u8; 32], new: &[u8], bytes: &mut u64, lsn: u64) -> Result<(), Error> {
        if new.is_empty() {
            if let Some(removed) = segment::delete(&mut self.pool, &mut self.alloc, extent, slot_key, lsn)? {
                *bytes = bytes.wrapping_sub(removed as u64);
            }
        } else {
            let result = segment::put(&mut self.pool, &mut self.alloc, &mut self.spill, extent, slot_key, new, lsn)?;
            *bytes = bytes.wrapping_add(result.added as u64).wrapping_sub(result.removed as u64);
            self.sieve.insert(account_key, slot_key, !result.existed);
        }
        Ok(())
    }

    fn sweep(&mut self, owner: Option<&[u8; 32]>, segment: &mut Segment, bytes: &mut u64, grown: u64, lsn: u64) -> Result<(), Error> {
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
            let step = segment::advance(&mut self.pool, &mut self.alloc, &mut self.sweep, segment, lsn)?;
            *bytes = bytes.wrapping_sub(step.shorter as u64);
            steps -= 1;
            done += 1;
            let Some(owner) = owner else { continue };
            let sweep = &self.sweep;
            self.sieve.moved(owner, |take| sweep.each(segment, take))?;
            if step.done {
                self.sieve.arrive(owner);
            }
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

    fn widen(&mut self, owner: &[u8; 32], segment: &mut Segment, size: u8, spare: u8, most: u64) -> Result<(), Error> {
        let keys = if self.sieve.wants(owner) && !self.sieve.scanning(owner) { Some(self.keys_about(segment, most)?) } else { None };
        segment::grow(segment, &mut self.alloc, size, room_for(size, spare)).ok_or(Error::Full)?;
        let filter = keys.and_then(|keys| self.filter_for(owner, keys));
        self.sieve.ride(owner, filter);
        Ok(())
    }

    fn filter_for(&mut self, owner: &[u8; 32], keys: u64) -> Option<Filter> {
        let bytes = self.sieve.bytes_for(roomy(keys));
        self.sieve.admits(owner, bytes).then(|| Filter::of_bytes(bytes))
    }

    fn shape(&mut self, account_key: &[u8; 32], mut extent: Segment, mut bytes: u64, before: u64, lsn: u64) -> Result<Locator, Error> {
        if !misshapen(&extent, bytes) {
            return Ok(Locator::extent(&extent, bytes));
        }
        if bytes == 0 {
            self.clear(extent)?;
            return Ok(Locator::none());
        }
        if bytes <= DEMOTE_BYTES {
            self.merged.clear();
            self.overflow.clear();
            let merged = &mut self.merged;
            let mut count = 0usize;
            segment::scan(&mut self.pool, &extent, &ZERO_KEY, None, &mut self.overflow, |key, value| {
                blob_push(merged, key.as_slice(), value);
                count += 1;
                true
            })?;
            if let Some(home) = self.settle_blob(account_key, LOCATOR_EXTENT, count, lsn)? {
                self.release(extent)?;
                return Ok(home);
            }
        }
        if extent.settled() {
            let size = ideal_size(bytes);
            if size == extent.size {
                return Ok(Locator::extent(&extent, bytes));
            }
            if self.pooled(size) && self.pooled(extent.size) {
                let (fresh, bytes) = self.relay(account_key, bytes, extent, lsn)?;
                return Ok(Locator::extent(&fresh, bytes));
            }
            self.widen(account_key, &mut extent, size, 1, bytes / SLOT_LEAST_BYTES)?;
        }
        let grown = bytes.saturating_sub(before);
        self.sweep(Some(account_key), &mut extent, &mut bytes, grown, lsn)?;
        let size = ideal_size(bytes);
        if extent.settled() && bytes > grow_bytes(extent.buckets()) && size != extent.size {
            if let Some(relaid) = self.relaid.as_mut() {
                relaid.push(*account_key);
            }
            self.widen(account_key, &mut extent, size, 1, bytes / SLOT_LEAST_BYTES)?;
        }
        Ok(Locator::extent(&extent, bytes))
    }

    fn apply_slots(&mut self, account_key: &[u8; 32], locator: Locator, slots: SlotIter, lsn: u64) -> Result<Locator, Error> {
        if locator.kind == LOCATOR_EXTENT {
            let extent = locator.segment();
            let mut bytes = locator.bytes;
            let mut iter = slots;
            while let Some((slot_key, new)) = iter.next() {
                self.change_slot(account_key, &extent, &key32(slot_key), new, &mut bytes, lsn)?;
            }
            return self.shape(account_key, extent, bytes, locator.bytes, lsn);
        }
        if locator.kind != LOCATOR_NONE && locator.kind != LOCATOR_INLINE && locator.kind != LOCATOR_SMALL {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        self.old_blob(&locator, account_key)?;
        let mut iter = slots;
        let count = need(merge_blob(self.blob.as_slice(), &mut iter, &mut self.merged), CORRUPT_SEGMENT)?;
        if iter.failed {
            return Err(Error::Corrupt(CORRUPT_RECORD));
        }
        if count == 0 {
            if locator.kind == LOCATOR_SMALL {
                self.small_drop(account_key, lsn)?;
            }
            return Ok(Locator::none());
        }
        if let Some(home) = self.settle_blob(account_key, locator.kind, count, lsn)? {
            return Ok(home);
        }
        let (extent, bytes) = self.lay(count as u64, lsn)?;
        if locator.kind == LOCATOR_SMALL {
            self.small_drop(account_key, lsn)?;
        }
        Ok(Locator::extent(&extent, bytes))
    }

    fn apply_rest(&mut self, account_key: &[u8; 32], extent: Segment, mut bytes: u64, before: u64, rest: &[usize], record: &[u8], lsn: u64) -> Result<Locator, Error> {
        for at in rest {
            let mut slot = SlotIter { reader: Reader::new(record, *at), left: 1, failed: false };
            let (slot_key, new) = need(slot.next(), CORRUPT_RECORD)?;
            self.change_slot(account_key, &extent, &key32(slot_key), new, &mut bytes, lsn)?;
        }
        self.shape(account_key, extent, bytes, before, lsn)
    }

    fn apply_section(&mut self, record: &[u8], reader: &mut Reader, progress: Progress, lsn: u64) -> Result<(), Error> {
        let section = need(Section::read(reader), CORRUPT_RECORD)?;
        let key = section.key;
        self.scrub.touched(&key);
        let count = section.slots.left;
        let mut rest = section.slots;
        while rest.next().is_some() {}
        if rest.failed {
            return Err(Error::Corrupt(CORRUPT_RECORD));
        }
        *reader = rest.reader;
        let current = self.read_account(&key)?;
        let deleting = section.deletes();
        let (mut value, old_locator) = match current {
            Some(pair) => pair,
            None => (AccountValue::empty(), Locator::none()),
        };
        match section.new {
            Some(bytes) => value = need(decode_account(bytes), CORRUPT_RECORD)?.0,
            None => {
                if current.is_none() && !deleting {
                    return Err(Error::Corrupt(CORRUPT_RECORD));
                }
            }
        }
        self.fresh = matches!(progress, Progress::Packed);
        let locator = match progress {
            Progress::Packed => Locator::inline(),
            Progress::Located(locator) => locator,
            Progress::Slots { bytes, rest, .. } => self.apply_rest(&key, old_locator.segment(), bytes, old_locator.bytes, rest.as_slice(), record, lsn)?,
            Progress::Whole if count > 0 => self.apply_slots(&key, old_locator, section.slots, lsn)?,
            Progress::Whole => old_locator,
        };
        if let Some(relaid) = self.relaid.as_mut() {
            if locator.moved(&old_locator) {
                relaid.push(key);
            }
        }
        if locator.kind != LOCATOR_EXTENT {
            self.sieve.drop_account(&key);
        }
        let accounts = self.accounts;
        if deleting {
            if locator.kind != LOCATOR_NONE {
                return Err(Error::Corrupt(CORRUPT_RECORD));
            }
            if let Some(removed) = segment::delete(&mut self.pool, &mut self.alloc, &accounts, &key, lsn)? {
                self.account_bytes -= removed as u64;
            }
            return Ok(());
        }
        if let Some((old_value, _)) = current {
            if old_value == value && locator == old_locator && !self.fresh {
                return Ok(());
            }
        }
        if locator.kind == LOCATOR_INLINE && !self.fresh {
            self.keep_blob(&key)?;
        }
        let mut encoded = [0u8; ENTRY_MAX];
        let len = encode_entry(&value, &locator, self.coded.as_slice(), &mut encoded).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let slice = encoded.get(0..len).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let result =
            segment::put(&mut self.pool, &mut self.alloc, &mut self.spill, &accounts, &key, slice, lsn)?;
        self.account_bytes = self.account_bytes + result.added as u64 - result.removed as u64;
        self.sieve.insert(&ACCOUNTS, &key, !result.existed);
        Ok(())
    }

    pub fn most_slots(&mut self, account: &[u8; 32]) -> Result<u64, Error> {
        Ok(self.read_account(account)?.map_or(0, |(_, locator)| locator.bytes / SLOT_LEAST_BYTES))
    }

    fn sower(&mut self, account: &[u8; 32], count: u64) -> Option<Sower> {
        if self.sieve.wants(account) { self.filter_for(account, count).map(Sower::new) } else { None }
    }

    fn tend(&mut self, owner: Option<&[u8; 32]>, mut segment: Segment, mut bytes: u64, mark: u64, grow: u64, target: u64, lsn: u64) -> Result<(Segment, u64), Error> {
        if segment.settled() && bytes > grow * segment.buckets() && segment.size < segment::LARGEST {
            let size = global_size(bytes, target, segment.size + 1);
            match owner {
                Some(owner) => self.widen(owner, &mut segment, size, 2, bytes / ACCOUNT_LEAST_BYTES)?,
                None => segment::grow(&mut segment, &mut self.alloc, size, room_for(size, 2)).ok_or(Error::Full)?,
            }
        }
        if !segment.settled() {
            let grown = bytes.saturating_sub(mark);
            self.sweep(owner, &mut segment, &mut bytes, grown, lsn)?;
            if segment.settled() {
                self.relaid_segments += 1;
            }
        }
        Ok((segment, bytes))
    }

    fn maintain(&mut self, lsn: u64) -> Result<(), Error> {
        (self.accounts, self.account_bytes) = self.tend(Some(&ACCOUNTS), self.accounts, self.account_bytes, self.account_mark, FILL_GROW, FILL_TARGET, lsn)?;
        self.account_mark = self.account_bytes;
        (self.small, self.small_bytes) = self.tend(None, self.small, self.small_bytes, self.small_mark, SMALL_FILL_GROW, SMALL_FILL_TARGET, lsn)?;
        self.small_mark = self.small_bytes;
        Ok(())
    }

    fn apply_codes(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        let (mut reader, codes, _) = need(record::sections(bytes), CORRUPT_RECORD)?;
        for _ in 0..codes {
            let (hash, body) = need(record::read_code(&mut reader), CORRUPT_RECORD)?;
            if self.code.put(&hash, body)? {
                self.pool.stats.code_writes += 1;
            }
        }
        Ok(reader.at())
    }

    fn gather_in(&mut self, tally: &Tally) {
        for frame in tally.frames.iter() {
            self.pool.mark_dirty(*frame as usize);
        }
        for sown in tally.sown.iter() {
            self.sieve.insert(&sown.account, &sown.key, sown.fresh);
        }
        if let Some(relaid) = self.relaid.as_mut() {
            relaid.extend_from_slice(tally.relaid.as_slice());
        }
        self.account_bytes = self.account_bytes.wrapping_add_signed(tally.account_bytes);
        self.small_bytes = self.small_bytes.wrapping_add_signed(tally.small_bytes);
    }

    fn editor<'a>(&'a self, record: &'a [u8], lsn: u64) -> Editor<'a> {
        Editor { index: self.pool.sole(), read: self.reader(), sieve: &self.sieve, accounts: self.accounts, small: self.small, record, lsn }
    }

    fn apply_wide(&mut self, record: &[u8], start: usize, lsn: u64) -> Result<Option<Progress>, Error> {
        let section = need(Section::read(&mut Reader::new(record, start)), CORRUPT_RECORD)?;
        let locator = match self.read_account(&section.key)? {
            Some((_, locator)) if locator.kind == LOCATOR_EXTENT && !section.deletes() => locator,
            _ => return Ok(Some(Progress::Whole)),
        };
        let extent = locator.segment();
        let mut runs: Vec<(Reader, u32)> = Vec::new();
        let (mut iter, mut last) = (section.slots, u64::MAX);
        loop {
            let reader = iter.reader;
            let bucket = match iter.next() {
                Some((key, _)) => extent.page_of(&key32(key)).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?,
                None => break,
            };
            match runs.last_mut() {
                Some((_, count)) if (*count as usize) < self.grain || bucket == last => *count += 1,
                _ => runs.push((reader, 1)),
            }
            last = bucket;
        }
        let editor = self.editor(record, lsn);
        let edited = share(self.hands, runs, |(reader, left)| {
            let (mut tally, mut count, mut rest) = (Tally::new(), 1u64 << 63, Vec::new());
            editor.extent(&mut tally, &section.key, &extent, &mut count, &mut rest, &mut SlotIter { reader, left, failed: false }).map(|()| (tally, count, rest))
        })?;
        let (mut count, mut left) = (locator.bytes, Vec::new());
        for run in edited {
            let (tally, moved, rest) = run?;
            self.gather_in(&tally);
            count = count.wrapping_add(moved ^ 1 << 63);
            left.extend_from_slice(rest.as_slice());
        }
        self.fresh = false;
        let shaped = self.apply_rest(&section.key, extent, count, locator.bytes, left.as_slice(), record, lsn)?;
        if shaped.kind != LOCATOR_EXTENT {
            self.sieve.drop_account(&section.key);
        }
        if shaped.kind == LOCATOR_INLINE {
            self.apply_section(record, &mut Reader::new(record, start), Progress::Packed, lsn)?;
            return Ok(None);
        }
        Ok(Some(Progress::Located(shaped)))
    }

    fn runs_of(&self, record: &[u8], orders: Vec<Order>, least: usize) -> Result<Vec<Vec<Order>>, Error> {
        let mut runs: Vec<Vec<Order>> = Vec::new();
        let (mut last, mut began) = ((None, None), 0usize);
        for order in orders {
            let key = key32(record.get(order.start..order.start + 32).ok_or(Error::Corrupt(CORRUPT_RECORD))?);
            let bucket = (self.accounts.page_of(&key), self.small.page_of(&key));
            if runs.is_empty() || (order.start - began >= least.max(self.grain * SLOT_BYTES) && bucket.0 != last.0 && bucket.1 != last.1) {
                runs.push(Vec::new());
                began = order.start;
            }
            if let Some(run) = runs.last_mut() {
                run.push(order);
            }
            last = bucket;
        }
        Ok(runs)
    }

    fn fetch_all(&mut self, pages: &mut Vec<u64>) -> Result<(), Error> {
        pages.sort_unstable();
        pages.dedup();
        for page in pages.iter() {
            match self.pool.prefetch(*page) {
                Err(Error::PoolFull) => break,
                started => started?,
            }
        }
        for page in pages.iter() {
            let _ = self.pool.fetch(*page)?;
        }
        Ok(())
    }

    fn apply_shared(&mut self, record: &[u8], starts: &[usize], lsn: u64) -> Result<(), Error> {
        let from = self.apply_codes(record)?;
        let end = starts.last().map_or(from, |last| *last);
        let least = (end - from) / (self.hands * PIECES_EACH);
        let mut orders: Vec<Order> = Vec::with_capacity(starts.len());
        for (index, start) in starts.iter().enumerate() {
            let key = key32(record.get(*start..*start + 32).ok_or(Error::Corrupt(CORRUPT_RECORD))?);
            self.scrub.touched(&key);
            let next = starts.get(index + 1).map_or(record.len(), |next| *next);
            let wide = next.saturating_sub(*start) >= WIDE_GRAINS * self.grain * SLOT_BYTES;
            let progress = if wide { self.apply_wide(record, *start, lsn)? } else { Some(Progress::Whole) };
            if let Some(progress) = progress {
                orders.push(Order { start: *start, progress });
            }
        }
        let mut left: Vec<Order> = Vec::new();
        for round in 0..FETCHES + 1 {
            let runs = self.runs_of(record, orders, least)?;
            let editor = self.editor(record, lsn);
            let edited = share(self.hands, runs, |orders| {
                let mut tally = Tally::new();
                for order in orders {
                    editor.section(&mut tally, order)?;
                }
                Ok(tally)
            })?;
            let mut away: Vec<u64> = Vec::new();
            for tally in edited {
                let mut tally: Tally = tally?;
                self.gather_in(&tally);
                left.append(&mut tally.left);
                away.append(&mut tally.away);
            }
            if away.is_empty() || round == FETCHES {
                break;
            }
            self.fetch_all(&mut away)?;
            (orders, left) = left.into_iter().partition(|order| matches!(order.progress, Progress::Whole));
        }
        let (mut asked, mut followed) = (0usize, 0usize);
        for at in 0..left.len() {
            self.pool.drain(0)?;
            while asked < left.len().min(at + ORDERS_AHEAD) && self.pool.reads_inflight() < PAGES_AHEAD {
                let order = left.get(asked).ok_or(Error::Corrupt(CORRUPT_RECORD))?;
                self.look_over(&order.progress);
                asked += 1;
            }
            while followed < asked.min(at + ORDERS_AHEAD / 2) {
                let order = left.get(followed).ok_or(Error::Corrupt(CORRUPT_RECORD))?;
                self.look_over(&order.progress);
                followed += 1;
            }
            let order = left.get_mut(at).ok_or(Error::Corrupt(CORRUPT_RECORD))?;
            let start = order.start;
            let progress = std::mem::replace(&mut order.progress, Progress::Whole);
            self.apply_section(record, &mut Reader::new(record, start), progress, lsn)?;
        }
        self.maintain(lsn)
    }

    fn look_over(&mut self, progress: &Progress) {
        let Progress::Slots { extent, bytes, .. } = progress else { return };
        if !extent.settled() {
            self.summon(extent, PORTION);
        } else if misshapen(extent, *bytes) {
            let count = if self.pooled(extent.size) { extent.buckets() } else { PORTION.min(extent.buckets()) };
            self.ask_with_chains(extent.base + extent.buckets() - count, count);
        }
    }

    fn apply_record(&mut self, bytes: &[u8], lsn: u64) -> Result<(), Error> {
        let start = self.apply_codes(bytes)?;
        let mut reader = Reader::new(record::whole(bytes), start);
        let mut section = 0u32;
        while section < record::section_count(bytes) {
            self.apply_section(bytes, &mut reader, Progress::Whole, lsn)?;
            section += 1;
        }
        if !reader.done() {
            return Err(Error::Corrupt(CORRUPT_RECORD));
        }
        self.maintain(lsn)
    }

    fn apply_again(&mut self, bytes: &[u8], lsn: u64) -> Result<(), Error> {
        if bytes.len() < TOGETHER_BYTES {
            return self.apply_record(bytes, lsn);
        }
        let starts = need(starts_of(bytes), CORRUPT_RECORD)?;
        self.apply_shared(record::whole(bytes), starts.as_slice(), lsn)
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
        self.pool.stats.wal_records += 1;
        self.pool.stats.wal_bytes += bytes.len() as u64;
        if self.config.sync_every_block {
            self.sync()?;
        }
        Ok(position)
    }

    fn after_block(&mut self) -> Result<(), Error> {
        self.blocks_since_checkpoint += 1;
        if self.config.checkpoint_background {
            return self.background_step();
        }
        let by_blocks = self.config.checkpoint_blocks > 0 && self.blocks_since_checkpoint >= self.config.checkpoint_blocks;
        let by_pages = self.config.checkpoint_dirty_pages > 0 && self.pool.dirty_pages() >= self.config.checkpoint_dirty_pages;
        if by_blocks || by_pages {
            self.checkpoint_inner(FAULT_NONE)?;
        }
        Ok(())
    }

    fn cache_changes(&mut self, hands: usize, changes: &ChangeSet) -> Result<(), Error> {
        let (accounts, slots) = (changes.accounts.as_slice(), changes.slots.as_slice());
        let mut holders: Vec<([u8; 20], [u8; 32])> = accounts.iter().map(|change| (change.address, change.key)).collect();
        let mut account = 0usize;
        for (index, change) in slots.iter().enumerate() {
            if goes_on(slots, index) {
                continue;
            }
            while accounts.get(account).is_some_and(|entry| entry.key < change.account_key) {
                account += 1;
            }
            if accounts.get(account).is_none_or(|entry| entry.key != change.account_key) {
                holders.push((change.address, change.account_key));
            }
        }
        let hands = if accounts.len() + slots.len() < self.grain { 1 } else { hands };
        let read = self.reader();
        let size = holders.len().div_ceil(hands * PIECES_EACH).max(1);
        let found = share(hands, holders.chunks(size).collect(), |holders: &[([u8; 20], [u8; 32])]| {
            holders.iter().map(|(address, key)| (*address, *key, read.account(key))).collect::<Vec<_>>()
        })?;
        let mut kept: Vec<([u8; 20], HotAccount)> = Vec::with_capacity(holders.len());
        for (address, key, stored) in found.into_iter().flatten() {
            let stored = match stored {
                Ok(stored) => stored,
                Err(_) => self.read_account(&key)?,
            };
            let locator = stored.map_or(Locator::none(), |(_, locator)| locator);
            kept.push((address, HotAccount { key, value: stored.map(|(value, _)| value), locator: Some(locator) }));
        }
        self.hot.put_changes(hands, kept.as_slice(), slots)?;
        Ok(())
    }

    pub fn share_strides(&mut self, hands: usize, grain: usize) {
        self.hands = hands.max(1);
        self.grain = grain.max(1);
    }

    fn commit_inner(&mut self, skipped: u16, block: &BlockInfo, changes: &ChangeSet, out: &mut Vec<u8>) -> Result<u64, Error> {
        let entered = sys::time::monotonic_nanos();
        self.settle_late()?;
        while self.pending.len() > 0 {
            self.prefetch_poll(true)?;
        }
        let began = sys::time::monotonic_nanos();
        let hands = if skipped == 0 { 1 } else { self.hands };
        let (starts, expanded) = self.build_record(hands, block, changes, out)?;
        if out.len() > record::RECORD_HEADER + record::MAX_BODY {
            return Err(Error::TooLarge);
        }
        let lsn = self.lsn.checked_add(1).ok_or(Error::Full)?;
        record::set_skipped(out.as_mut_slice(), skipped);
        record::finish(out, KIND_APPLY, lsn);
        self.poisoned = true;
        let (seq, offset) = self.append(out.as_slice())?;
        let recorded = sys::time::monotonic_nanos();
        if hands > 1 {
            self.apply_shared(out.as_slice(), starts.as_slice(), lsn)?;
        } else {
            self.apply_record(out.as_slice(), lsn)?;
        }
        self.pool.stats.ready_nanos += began - entered;
        self.pool.stats.record_nanos += recorded - began;
        self.pool.stats.apply_nanos += sys::time::monotonic_nanos() - recorded;
        self.adopt(out.as_slice());
        self.undo_push(UndoEntry { stride: skipped != 0, seq, offset })?;
        if !expanded && changes.accounts.iter().all(|change| change.plain) && changes.slots.iter().all(|change| change.plain) {
            self.cache_changes(hands, changes)?;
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
            background.unpaced.store(true, std::sync::atomic::Ordering::Release);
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
        let entry = match self.undo_top() {
            Some(entry) => entry,
            None => return Err(Error::NothingToUnwind),
        };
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
        self.undo_pop();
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

    pub fn unwind_changes(&mut self, changes: &mut ChangeSet) -> Result<BlockInfo, Error> {
        let info = self.unwind()?;
        changes.clear();
        need(record::collect(self.record.as_slice(), changes), CORRUPT_RECORD)?;
        Ok(info)
    }

    pub fn last_record(&self) -> &[u8] {
        self.record.as_slice()
    }

    pub fn record_back(&mut self, back: usize, out: &mut Vec<u8>) -> Result<bool, Error> {
        self.live()?;
        if back >= self.undo_len {
            return Ok(false);
        }
        let &entry = self.undo.get((self.undo_head + self.undo_len - 1 - back) % self.undo.len()).ok_or(Error::Corrupt(CORRUPT_WAL))?;
        Ok(self.wal.read(entry.seq, entry.offset, out)? && record::kind(out.as_slice()) == KIND_APPLY)
    }

    pub fn undo_changes(&mut self, blocks: usize, changes: &mut ChangeSet) -> Result<(), Error> {
        self.live()?;
        changes.clear();
        if blocks > self.undo_len {
            return Err(Error::NothingToUnwind);
        }
        let mut original: Vec<u8> = Vec::new();
        let mut inverted: Vec<u8> = Vec::new();
        for back in 1..blocks + 1 {
            let Some(&entry) = self.undo.get((self.undo_head + self.undo_len - back) % self.undo.len()) else {
                return Err(Error::Corrupt(CORRUPT_WAL));
            };
            if !self.wal.read(entry.seq, entry.offset, &mut original)? || record::kind(original.as_slice()) != KIND_APPLY {
                return Err(Error::Corrupt(CORRUPT_WAL));
            }
            need(record::invert(original.as_slice(), &mut inverted), CORRUPT_WAL)?;
            record::finish(&mut inverted, KIND_UNWIND, 0);
            need(record::collect(inverted.as_slice(), changes), CORRUPT_WAL)?;
        }
        Ok(())
    }

    pub fn sync(&mut self) -> Result<(), Error> {
        self.check_fault()?;
        let written = self.wal.written_fd()?;
        if let Err(error) = self.pool.sync_file(written) {
            self.poisoned = true;
            return Err(error);
        }
        self.pool.stats.wal_syncs += 1;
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
                if lsn > self.checkpoint_lsn.saturating_add(1) {
                    return Err(Error::Corrupt(CORRUPT_WAL));
                }
            } else if lsn != state.2 {
                state.3 = true;
                return Ok(());
            }
            state.2 = lsn.checked_add(1).ok_or(Error::Corrupt(CORRUPT_WAL))?;
            if record::kind(bytes.as_slice()) == KIND_APPLY {
                self.undo_push(UndoEntry { stride: record::skipped(bytes.as_slice()) != 0, seq, offset })?;
            } else {
                self.undo_pop();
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
            let fd = match wal::open_segment(self.prefix.as_slice(), seq)? {
                Some(fd) => fd,
                None => break,
            };
            let result = self.replay_segment(fd, seq, &mut state, &mut bytes);
            let _ = sys::file::close(fd);
            result?;
            if state.3 {
                break;
            }
            seq = seq.checked_add(1).ok_or(Error::Corrupt(CORRUPT_WAL))?;
        }
        self.other = bytes;
        if state.2 != 0 && state.2 - 1 < self.checkpoint_lsn {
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

    fn background_step(&mut self) -> Result<(), Error> {
        let finished = match &self.background {
            Some(Background { handle: Some(handle), done, .. }) => done.load(std::sync::atomic::Ordering::Acquire) || handle.is_finished(),
            _ => false,
        };
        if finished {
            self.background_finish()?;
        }
        let threshold = self.config.checkpoint_dirty_pages;
        if self.background.is_some() {
            if self.pool.dirty_pages() < self.dirty_ceiling() {
                return Ok(());
            }
            self.background_finish()?;
        }
        let by_blocks = self.config.checkpoint_blocks > 0 && self.blocks_since_checkpoint >= self.config.checkpoint_blocks;
        let by_pages = threshold > 0 && self.pool.dirty_pages() >= threshold;
        if by_blocks || by_pages {
            self.background_start(self.config.background_fault, false)?;
        }
        Ok(())
    }

    fn background_start(&mut self, fault: u8, inline: bool) -> Result<(), Error> {
        self.check_fault()?;
        let began = sys::time::monotonic_nanos();
        let durable = (self.wal.seq(), self.wal.offset());
        let seq = self.checkpoint_seq.checked_add(1).ok_or(Error::Full)?;
        let mut keep = self.wal.seq();
        if self.undo_len > 0 {
            let oldest = self.undo.get(self.undo_head).ok_or(Error::Corrupt(CORRUPT_WAL))?;
            if oldest.seq < keep {
                keep = oldest.seq;
            }
        }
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
        let runs = std::mem::take(&mut lock(&shared.space).runs);
        let hook = self.checkpoint_hook.clone();
        let state = if hook.is_some() { Some(self.checkpoint_state(seq, self.lsn)) } else { None };
        let spread = if inline || self.last_freeze == 0 { 0 } else { (began - self.last_freeze) / 100 * self.config.checkpoint_spread as u64 };
        self.last_freeze = began;
        let hurry = Arc::new(std::sync::atomic::AtomicBool::new(inline));
        let unpaced = Arc::new(std::sync::atomic::AtomicBool::new(inline));
        let job = Job {
            shared,
            prefix: self.prefix.clone(),
            store: self.store_id,
            epoch: self.epoch,
            seq,
            lsn: self.lsn,
            durable_lsn: self.checkpoint_lsn,
            end: self.generation_end,
            records: self.generation_records,
            table_bytes: self.table_bytes,
            fold_bytes: self.config.fold_bytes,
            spare_bytes: self.config.spare_bytes,
            frozen,
            runs,
            drops,
            meta,
            fault,
            settled: inline,
            wal_prefix: self.prefix.clone(),
            wal_seq: durable.0,
            wal_first: self.wal_first,
            wal_tail: if inline { None } else { Some(self.wal.tail()) },
            code: self.code.fd(),
            index: if inline { None } else { self.code.take_index() },
            pace: self.config.checkpoint_pace,
            spread_nanos: spread,
            lull: Arc::clone(&self.lull),
            hurry: Arc::clone(&hurry),
            unpaced: Arc::clone(&unpaced),
            hook,
            state,
        };
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut background = Background { handle: None, written: None, done: Arc::clone(&done), hurry, unpaced, count, epoch, seq, lsn: self.lsn, keep, durable, inline };
        if inline {
            background.written = Some(job::write(job));
        } else {
            let gate = Arc::clone(&self.hold);
            match std::thread::Builder::new().name("checkpoint".to_string()).spawn(move || {
                while gate.load(std::sync::atomic::Ordering::Acquire) {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                let written = job::write(job);
                done.store(true, std::sync::atomic::Ordering::Release);
                written
            }) {
                Ok(handle) => background.handle = Some(handle),
                Err(_) => {
                    self.alloc.unfreeze();
                    self.pool.thawed();
                    return Err(Error::Io(EIO));
                }
            }
        }
        self.background = Some(background);
        self.blocks_since_checkpoint = 0;
        self.pool.stats.start_nanos += sys::time::monotonic_nanos() - began;
        Ok(())
    }

    fn background_finish(&mut self) -> Result<(), Error> {
        let mut background = match self.background.take() {
            Some(background) => background,
            None => return Ok(()),
        };
        let began = sys::time::monotonic_nanos();
        background.hurry.store(true, std::sync::atomic::Ordering::Release);
        let written = match (background.written.take(), background.handle.take().map(|handle| handle.join())) {
            (Some(written), _) => written,
            (None, Some(Ok(written))) => written,
            _ => {
                self.poisoned = true;
                return Err(Error::Io(EIO));
            }
        };
        if !background.inline {
            self.pool.stats.checkpoint_join_nanos += sys::time::monotonic_nanos() - began;
        }
        self.pool.thawed();
        if let Some(update) = written.index {
            if let Err(error) = self.code.return_index(update, written.indexed) {
                self.poisoned = true;
                return Err(error);
            }
        }
        self.pool.stats.checkpoint_syncs += written.tally.syncs;
        self.pool.stats.checkpoint_writes += written.tally.writes;
        self.pool.stats.checkpoint_bytes += written.tally.bytes;
        self.pool.stats.checkpoint_reused += written.tally.reused;
        self.pool.stats.checkpoint_appended += written.tally.appended;
        self.pool.stats.folds += written.tally.folds;
        if let Err(error) = written.result {
            self.poisoned = true;
            return Err(error);
        }
        self.epoch = written.epoch;
        self.generation_end = written.end;
        self.generation_records = written.records;
        self.table_bytes = written.table_bytes;
        self.pool.clean_before(background.epoch);
        if self.alloc.settle().is_none() {
            self.poisoned = true;
            return Err(Error::Corrupt(CORRUPT_META));
        }
        self.pool.stats.checkpoint_pages += background.count as u64;
        self.pool.stats.page_writes += background.count as u64;
        self.checkpoint_seq = background.seq;
        self.checkpoint_lsn = background.lsn;
        if background.durable > self.durable {
            self.durable = background.durable;
        }
        self.wal_first = background.keep;
        self.pool.stats.checkpoints += 1;
        if !background.inline {
            self.pool.stats.wal_syncs += 1;
            self.pool.stats.background_checkpoints += 1;
            self.pool.stats.background_checkpoint_nanos += written.nanos;
        }
        Ok(())
    }

    pub fn wal_handle(&self) -> WalHandle {
        WalHandle { prefix: self.prefix.clone(), seq: self.wal.seq(), tail: self.wal.tail() }
    }

    pub fn sieve_use_scrub(&mut self, on: bool) {
        let on = on && self.sieve.budget > 0;
        if on == self.sieve_scrub {
            return;
        }
        self.sieve_scrub = on;
        if on {
            if let Some(job) = &self.sieve_job {
                job.stop();
            }
            for scan in std::mem::take(&mut self.sieve_open) {
                self.sieve.scanned(&scan.account);
                self.sieve.stats.scan_interrupted += 1;
                self.sieve.scan_discarded(&scan.account);
            }
        } else {
            self.sieve_scrub_extent = None;
            if self.sieve_scrub_accounts.take().is_some() {
                self.sieve.scanned(&ACCOUNTS);
            }
        }
    }

    pub fn sieve_answering(&mut self, on: bool) {
        self.sieve.answering = on;
    }

    pub fn save_sieve(&mut self) -> Result<usize, Error> {
        self.whole()?;
        if self.sieve.budget == 0 {
            return Ok(0);
        }
        self.sync()?;
        if let Some(job) = &self.sieve_job {
            job.stop();
        }
        let _ = self.sieve_reap();
        for scan in std::mem::take(&mut self.sieve_open) {
            self.sieve.stats.scan_interrupted += 1;
            self.sieve.scan_discarded(&scan.account);
        }
        self.sieve.abandon();
        self.sieve.stop_copy();
        if self.config.sieve_stream {
            self.sieve.save_index(self.prefix.as_slice(), self.lsn, &self.head.hash)
        } else {
            self.sieve.save(self.prefix.as_slice(), self.lsn, &self.head.hash)
        }
    }

    pub fn save_values(&mut self) -> Result<(u64, u64), Error> {
        self.whole()?;
        self.settle_late()?;
        self.sync()?;
        self.hot.save(self.prefix.as_slice(), self.lsn, &self.head.hash)
    }

    pub fn restore_values(&mut self) -> Result<(u64, u64), Error> {
        self.whole()?;
        self.hot.restore(self.prefix.as_slice(), self.lsn, &self.head.hash)
    }

    pub fn restore_sieve(&mut self, image: SieveImage) -> usize {
        if self.whole().is_err() || image.lsn != self.lsn || image.head != self.head.hash {
            return 0;
        }
        let mut restored = 0usize;
        for (account, filter) in image.filters {
            if self.sieve.restore(account, filter) {
                restored += 1;
            }
        }
        restored
    }

    pub fn sieve_stats(&self) -> SieveStats {
        self.sieve.snapshot()
    }

    pub fn largest_filters(&self, count: usize) -> Vec<([u8; 32], usize, u32)> {
        self.sieve.largest(count)
    }

    pub fn biggest_sieve_scans(&self, count: usize) -> Vec<([u8; 32], crate::sieve::ScanStats)> {
        self.sieve.biggest_scans(count)
    }

    pub fn sieve_step(&mut self, pages: u64) -> Result<usize, Error> {
        self.check_fault()?;
        if self.sieve.budget == 0 || self.lent.is_some() {
            return Ok(0);
        }
        if self.config.sieve_stream {
            self.sieve.poll_copies(self.prefix.as_slice());
        }
        if pages == 0 || self.sieve_job.as_ref().is_some_and(|job| !job.finished()) {
            return Ok(0);
        }
        let settled = self.sieve_reap()?;
        if self.sieve_scrub {
            return Ok(settled);
        }
        let scans = self.sieve_plan(pages)?;
        if !scans.is_empty() {
            self.sieve_job = Some(Sift::start(scans)?);
        }
        Ok(settled)
    }

    fn sieve_reap(&mut self) -> Result<usize, Error> {
        match self.sieve_job.take() {
            Some(job) => self.sieve_settle(job.join()?),
            None => Ok(0),
        }
    }

    pub(crate) fn sieve_settle(&mut self, scans: Vec<Scan>) -> Result<usize, Error> {
        let mut pages = 0usize;
        for mut scan in scans {
            pages += std::mem::take(&mut scan.pages);
            self.sieve.scan_read(&scan.account, std::mem::take(&mut scan.disk));
            if !self.sieve.scanning(&scan.account) {
                self.sieve.stats.scan_cancelled += 1;
                self.sieve.scan_discarded(&scan.account);
                continue;
            }
            if !scan.whole || self.sieve_scrub {
                self.sieve.stats.scan_interrupted += 1;
                self.sieve.scan_discarded(&scan.account);
                self.sieve.scanned(&scan.account);
                continue;
            }
            for ticket in self.sieve.noted(&scan.account) {
                scan.sower.sow(ticket);
            }
            let before = self.pool.stats.page_reads;
            let mended = self.sieve_mend(&mut scan)?;
            let disk = self.pool.stats.page_reads - before;
            self.sieve.scan_read(&scan.account, disk);
            let Some((segment, most)) = mended else {
                self.sieve.stats.scan_cancelled += 1;
                self.sieve.scan_discarded(&scan.account);
                self.sieve.scanned(&scan.account);
                self.sieve.forget(&scan.account);
                continue;
            };
            if !scan.covered() {
                self.sieve_open.push(scan);
                continue;
            }
            self.sieve.scanned(&scan.account);
            let keys = self.keys_about(&segment, most)?;
            let Some(filter) = scan.sower.finish() else {
                self.sieve.stats.scan_rejected += 1;
                self.sieve.scan_discarded(&scan.account);
                continue;
            };
            let bytes = filter.bytes();
            if self.sieve.admits(&scan.account, bytes) {
                self.sieve.install(scan.account, filter);
                self.sieve.scan_used(&scan.account);
                if self.sieve.bytes_for(keys) > bytes {
                    self.sieve.stats.scan_outgrown += 1;
                    self.sieve.outgrow(&scan.account);
                }
            } else {
                self.sieve.stats.scan_rejected += 1;
                self.sieve.scan_discarded(&scan.account);
                self.sieve.refuse(&scan.account);
            }
        }
        self.sieve.stats.pages += pages as u64;
        Ok(pages)
    }

    fn sieve_mend(&mut self, scan: &mut Scan) -> Result<Option<(Segment, u64)>, Error> {
        let Some((segment, most)) = self.sieved_segment(&scan.account)? else { return Ok(None) };
        let mut wanted: Vec<(u64, u8)> = std::mem::take(&mut scan.again).into_iter().filter_map(|(size, bucket)| segment.lying(size, bucket).map(|id| (id, size))).collect();
        while !wanted.is_empty() {
            let mut behind = Vec::new();
            for group in wanted.chunks(MEND_PAGES.min(self.pool.frames() / 8)) {
                for (id, _) in group {
                    if self.pool.prefetch(*id).is_err() {
                        break;
                    }
                }
                for (id, size) in group {
                    let frame = match self.pool.fetch(*id) {
                        Err(Error::Corrupt(_)) => return Ok(None),
                        fetched => fetched?,
                    };
                    let bytes = self.pool.page(frame);
                    if !belongs(bytes, segment.kind, segment::skip(*size)) {
                        return Ok(None);
                    }
                    scan.sower.page(bytes)?;
                    if page::next(bytes) != 0 {
                        behind.push((page::next(bytes), *size));
                    }
                }
            }
            wanted = behind;
        }
        Ok(Some((segment, most)))
    }

    fn sieved_segment(&mut self, account: &[u8; 32]) -> Result<Option<(Segment, u64)>, Error> {
        if *account == ACCOUNTS {
            return Ok(Some((self.accounts, self.account_bytes / ACCOUNT_LEAST_BYTES)));
        }
        Ok(self.extent_hashed(account)?.map(|(segment, bytes)| (segment, bytes / SLOT_LEAST_BYTES)))
    }

    fn keys_about(&mut self, segment: &Segment, most: u64) -> Result<u64, Error> {
        let spans = segment.spans();
        let pages: u64 = spans.iter().map(|(_, first, end)| end - first).sum();
        let mut picked: Vec<(u64, usize)> = Vec::new();
        for (layout, first, end) in spans {
            let stride = ((end - first) / SAMPLES).max(1);
            picked.extend((0..SAMPLES.min(end - first)).map(|at| (layout.base + first + at * stride, layout.skip())));
        }
        let mut seen: Vec<u64> = Vec::with_capacity(picked.len());
        for (id, _) in picked.iter() {
            if let Some(frame) = self.pool.standing(*id) {
                seen.push(page::count(self.pool.page(frame)) as u64);
            }
        }
        if seen.len() < LEAST_SEEN && pages >= PAGES_SAMPLED {
            seen.clear();
            let asked: Vec<(u64, usize)> = picked.iter().step_by(picked.len() / LEAST_SEEN).copied().collect();
            let ids: Vec<u64> = asked.iter().map(|(id, _)| *id).collect();
            let scratch = unsafe { self.scratch.as_mut_slice() };
            let room = scratch.get_mut(0..ids.len() * PAGE_SIZE).ok_or(Error::TooLarge)?;
            if self.pool.read_each(&ids, room)? {
                for (bytes, (_, skip)) in room.chunks_exact(PAGE_SIZE).zip(asked) {
                    if belongs(bytes, segment.kind, skip) {
                        seen.push(page::count(bytes) as u64);
                    }
                }
            }
        }
        if seen.len() < LEAST_SEEN {
            return Ok(most);
        }
        Ok((seen.iter().sum::<u64>() * pages / seen.len() as u64).clamp(most / 8, most))
    }

    pub(crate) fn sieve_plan(&mut self, most: u64) -> Result<Vec<Scan>, Error> {
        let mut scans = std::mem::take(&mut self.sieve_open);
        scans.retain(|scan| {
            if self.sieve.scanning(&scan.account) {
                true
            } else {
                self.sieve.stats.scan_cancelled += 1;
                self.sieve.scan_discarded(&scan.account);
                false
            }
        });
        let (mut pages, mut promised) = (0u64, 0usize);
        for scan in scans.iter_mut() {
            pages += scan.cover(&self.pool, most - pages)?;
            promised += scan.sower.bytes();
        }
        for account in self.sieve.queue().into_iter().take(tries_for(most)) {
            if pages >= most {
                break;
            }
            let Some((segment, count)) = self.sieved_segment(&account)? else {
                self.sieve.forget(&account);
                continue;
            };
            if self.config.sieve_economy {
                let cost: u64 = segment.spans().iter().map(|(_, first, end)| end - first).sum();
                let recent = self.sieve.worth(&account) as u64;
                if recent < cost.div_ceil(16) {
                    self.sieve.stats.scan_cost += 1;
                    self.sieve.refuse(&account);
                    continue;
                }
            }
            let keys = self.keys_about(&segment, count)?;
            let bytes = self.sieve.bytes_for(roomy(keys));
            if !self.sieve.admits(&account, promised + bytes) {
                self.sieve.refuse(&account);
                continue;
            }
            promised += bytes;
            let mut scan = Scan::new(&segment, &account, Filter::of_bytes(bytes));
            self.sieve.scan(&account);
            pages += scan.cover(&self.pool, most - pages)?;
            scans.push(scan);
        }
        Ok(scans)
    }

    pub fn warm_pages(&self) -> Vec<u64> {
        let mut pages = Vec::new();
        self.pool.resident(&mut pages);
        pages
    }

    pub fn prewarm(&mut self, pages: &[u64]) -> Result<usize, Error> {
        self.check_fault()?;
        let limit = self.pool.frames() - self.pool.frames() / 8;
        let mut started = 0usize;
        for page in pages.iter() {
            if started >= limit {
                break;
            }
            while self.pool.fallow() == 0 {
                self.pool.drain(0)?;
                std::thread::yield_now();
            }
            self.pool.prefetch(*page)?;
            started += 1;
        }
        while self.pool.reads_inflight() > 0 {
            self.pool.drain(1)?;
        }
        Ok(started)
    }

    #[cfg(test)]
    pub fn till_by_hand(&mut self, ready: usize) -> std::sync::Arc<crate::pool::Tilled> {
        self.pool.till_by_hand(ready)
    }

    pub fn prewarm_trickle(&mut self, pages: &[u64], inflight: u32) -> Result<usize, Error> {
        self.check_fault()?;
        let mut used = 0usize;
        while let Some(&page) = pages.get(used) {
            if self.pool.reads_inflight() >= inflight || self.pool.fallow() <= 2 * SPARE_FRAMES {
                break;
            }
            self.pool.prefetch(page)?;
            used += 1;
        }
        self.pool.drain(0)?;
        Ok(used)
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

    pub fn hold_checkpoints(&self, hold: bool) {
        self.hold.store(hold, std::sync::atomic::Ordering::Release);
    }

    pub fn checkpoint_idle(&self) -> bool {
        match &self.background {
            Some(Background { handle: Some(handle), done, .. }) => done.load(std::sync::atomic::Ordering::Acquire) || handle.is_finished(),
            _ => true,
        }
    }

    pub fn checkpoint_settle(&mut self) -> Result<(), Error> {
        self.check_fault()?;
        self.background_finish()
    }

    pub fn checkpoint_background(&mut self) -> Result<(), Error> {
        self.live()?;
        self.background_finish()?;
        let result = self.background_start(self.config.background_fault, false);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn checkpointing(&self) -> bool {
        self.background.is_some()
    }

    fn checkpoint_inner(&mut self, fault: u8) -> Result<(), Error> {
        self.background_finish()?;
        self.sync()?;
        io(sys::file::fsync(self.code.fd()))?;
        self.code.persist_index()?;
        self.background_start(fault, true)?;
        self.background_finish()
    }

    pub fn checkpoint(&mut self) -> Result<(), Error> {
        self.live()?;
        let result = self.checkpoint_inner(FAULT_NONE);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn checkpoint_interrupted(&mut self, fault: u8) -> Result<(), Error> {
        self.live()?;
        self.poisoned = true;
        self.checkpoint_inner(fault)
    }
}
