use crate::alloc::Allocator;
use crate::approach::{GROUP, Place, approach};
use crate::changes::ChangeSet;
use crate::code::{CodeStore, IndexUpdate};
use crate::codec::{
    AccountValue, ENTRY_MAX, INLINE_MAX, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, Locator, PAGE_SIZE, checksum, compare,
    wide_sum,
    decode_account, decode_word, encode_entry, encode_word, get_u64, inline_blob, key32, packed_blob, push_u32, push_u64, put_u32, put_u64,
};
use crate::hands::{Cut, Editor, Halt, Order, Piece, Progress, Scribe, Section, Tally, cut_at, goes_on, join, share, starts_of};
use crate::hot::{HotAccount, HotCache};
use crate::lens::{Find, Lens, Stripe, stripes};
use crate::lull::{Lull, Reading};
use crate::io::{
    CORRUPT_BASE, CORRUPT_CODE, CORRUPT_META, CORRUPT_RECORD, CORRUPT_SEGMENT, CORRUPT_WAL, Error, Stats, io, path, read_full,
    write_all,
};
use crate::page;
use crate::pool::{Pool, lane_token, page_token};
use crate::record::{self, KIND_APPLY, KIND_UNWIND, Reader};
use crate::segment::{self, ExtentBuilder, ExtentWriter, Probe, Segment, Spill, Sweep};
use crate::sieve::{ACCOUNTS, Batch, Build, Filter, Sieve, SieveImage, SieveStats, Sower};
use crate::snapshot::{CheckpointEvent, CheckpointHook, CheckpointState, Snapshot as ReadSnapshot, StagedPages};
use crate::wal::{self, SEGMENT_HEADER, Wal};
use sys::numbers::{AT_FDCWD, EINVAL, EIO, ENOENT, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDONLY, O_RDWR};
use uring::layout::IORING_FSYNC_DATASYNC;
use uring::{Config as RingConfig, Ring, Sqe};
use sysraw::{HugeArena, PageBacking};
use u256::U256;

use ::record::blob::blob_push;
pub(crate) use ::record::blob::{SlotIter, blob_entry, merge_blob};
pub use ::record::coded::{code_key, coded_len, coded_push, key_code};
pub(crate) use ::record::coded::{coded_entry, coded_search, pack, unpack};

pub const SMALL_MAX_SLOTS: usize = 64;
pub const SMALL_MAX_BYTES: usize = 1536;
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
const ORDERS_AHEAD: usize = 64;
const PAGES_AHEAD: u32 = 384;
pub const MAX_BITS: u8 = 32;
pub const SCRATCH_PAGES: usize = 257;
pub const MAX_STRIDE: u64 = 4096;
pub const FAULT_NONE: u8 = 0;
pub const FAULT_IMAGES: u8 = 1;
pub const FAULT_IN_PLACE: u8 = 2;
pub const FAULT_META: u8 = 3;
pub const FAULT_JOURNAL: u8 = 4;

pub const META_MAGIC: u64 = 0x3341_5445_4d4c_4f43;
const META_BEFORE: [u64; 2] = [0x3141_5445_4d4c_4f43, 0x3241_5445_4d4c_4f43];
const COVER_MAGIC: u64 = 0x5245_564f_434c_4f43;
const COVER_FIXED: usize = 40;
const JOURNAL_MAGIC: u64 = 0x314c_4e4a_4c49_4f43;
const META_FIXED: usize = 224;
const META_ACCOUNTS: usize = 96;
const META_SMALL: usize = 152;
const META_CODE: usize = 208;
const META_WAL: usize = 216;
const JOURNAL_FIXED: usize = 48;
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
    pub sieve_bytes: usize,
    pub sieve_heat: u32,
}

fn most_dirty(frames: usize, threshold: usize) -> usize {
    let half = frames / 2;
    if threshold == 0 { half } else { (threshold * CHECKPOINTS_AHEAD).min(half) }
}

pub fn checkpoint_bytes(pool_bytes: usize, threshold: usize) -> usize {
    let threshold = if threshold == 0 { DIRTY_PAGES } else { threshold };
    crate::pool::staging_bytes(most_dirty(pool_bytes / PAGE_SIZE, threshold))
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
            checkpoint_pace: UNPACED,
            sieve_bytes: 0,
            sieve_heat: 32,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockInfo {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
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
    images: i32,
    journal: i32,
    meta: i32,
    code: i32,
    base_pages: i32,
    base_code: i32,
}

struct Layer {
    prefix: Vec<u8>,
    pages: i32,
    code: i32,
    page_count: u64,
    code_len: u64,
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = sys::file::close(self.pages);
        let _ = sys::file::close(self.images);
        let _ = sys::file::close(self.journal);
        let _ = sys::file::close(self.meta);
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
    files: Files,
    lsn: u64,
    durable: (u64, u64),
    checkpoint_lsn: u64,
    checkpoint_seq: u64,
    cover_loaded: bool,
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
    dirty_list: Vec<u32>,
    journal_head: Vec<u8>,
    pending: Vec<Pending>,
    awaited: Vec<Awaited>,
    awaiting: u64,
    pages_unsynced: bool,
    poisoned: bool,
    background: Option<Background>,
    staging: Vec<u8>,
    hold: std::sync::Arc<std::sync::atomic::AtomicBool>,
    lull: std::sync::Arc<Lull>,
    sieve: Sieve,
    sieve_job: Option<std::thread::JoinHandle<Result<(Build, usize), Error>>>,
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

struct Written {
    staging: Vec<u8>,
    head: Vec<u8>,
    index: Option<IndexUpdate>,
    indexed: Result<(), Error>,
    result: Result<(), Error>,
    nanos: u64,
}

struct Background {
    snapshot: Option<Snapshot>,
    handle: Option<std::thread::JoinHandle<Written>>,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    hurry: std::sync::Arc<std::sync::atomic::AtomicBool>,
    frames: Vec<u32>,
    ids: Vec<u64>,
    epoch: u32,
    seq: u64,
    lsn: u64,
    keep: u64,
    released: usize,
    durable: (u64, u64),
}

struct Snapshot {
    wal_prefix: Vec<u8>,
    wal_seq: u64,
    wal_tail: wal::Tail,
    images: i32,
    journal: i32,
    pages: i32,
    meta: i32,
    staging: Vec<u8>,
    base: usize,
    ids: Vec<u64>,
    head: Vec<u8>,
    meta_at: usize,
    fault: u8,
    code: i32,
    index: Option<IndexUpdate>,
    sync_pages: bool,
    pace: Pace,
    lull: std::sync::Arc<Lull>,
    hurry: std::sync::Arc<std::sync::atomic::AtomicBool>,
    hook: Option<CheckpointHook>,
    state: Option<CheckpointState>,
}

#[derive(Clone, Copy)]
pub struct Pace {
    pub bytes_per_second: u64,
    pub depth: usize,
}

const UNPACED: Pace = Pace { bytes_per_second: 0, depth: 0 };
const SEQUENTIAL_RUN: usize = 256;
const IN_PLACE_RUN: usize = 64;
const SEQUENTIAL_DEPTH: usize = 8;
const WRITER_RING: u32 = 256;

impl Snapshot {
    fn write(&self, ring: &mut Ring, fd: i32, ids: &[u64], sequential: bool) -> Result<(), Error> {
        let mut issued = 0usize;
        let mut done = 0usize;
        let mut inflight = 0usize;
        let mut failed = false;
        let most = if sequential { SEQUENTIAL_DEPTH } else { ring.sq_entries() as usize };
        let depth = if self.pace.depth > 0 && self.pace.depth < most { self.pace.depth } else { most };
        let began = sys::time::monotonic_nanos();
        while done < ids.len() {
            if inflight == 0 {
                self.lull.wait(&self.hurry);
            }
            while issued < ids.len() && inflight < depth && self.lull.open(&self.hurry) {
                let pages = if sequential { (ids.len() - issued).min(SEQUENTIAL_RUN) } else { run_of(&ids[issued..], IN_PLACE_RUN) };
                let offset = if sequential { (issued * PAGE_SIZE) as u64 } else { ids[issued] * PAGE_SIZE as u64 };
                let data = self.staging[self.base + issued * PAGE_SIZE..self.base + (issued + pages) * PAGE_SIZE].as_ptr();
                let sqe = Sqe::write(fd, data, (pages * PAGE_SIZE) as u32, offset, pages as u64);
                if !unsafe { ring.push(&sqe) } {
                    break;
                }
                issued += pages;
                inflight += 1;
            }
            if inflight == 0 {
                continue;
            }
            io(ring.submit_and_wait(1))?;
            while let Some(cqe) = ring.pop() {
                if cqe.result != (cqe.user_data as usize * PAGE_SIZE) as i32 {
                    failed = true;
                }
                done += cqe.user_data as usize;
                inflight -= 1;
            }
            if self.pace.bytes_per_second > 0 {
                let due = (done as u128 * PAGE_SIZE as u128 * 1_000_000_000 / self.pace.bytes_per_second as u128) as u64;
                let spent = sys::time::monotonic_nanos() - began;
                if due > spent {
                    std::thread::sleep(std::time::Duration::from_nanos(due - spent));
                }
            }
        }
        if failed { Err(Error::Io(EIO)) } else { Ok(()) }
    }

    fn sync(&self, ring: &mut Ring, fd: i32) -> Result<(), Error> {
        self.lull.wait(&self.hurry);
        ring_sync(ring, fd)
    }

    fn settle(&self, fd: i32) -> Result<(), Error> {
        self.lull.wait(&self.hurry);
        io(sys::file::fsync(fd))
    }
}

pub(crate) fn run_of(ids: &[u64], most: usize) -> usize {
    let most = most.min(ids.len());
    (1..most).find(|at| ids[*at] != ids[0] + *at as u64).unwrap_or(most)
}

fn lengthen(fd: i32, pages: u64) -> Result<(), Error> {
    let bytes = pages * PAGE_SIZE as u64;
    if io(sysraw::file::size(fd))? < bytes {
        io(sys::file::ftruncate(fd, bytes))?;
    }
    Ok(())
}

fn ring_sync(ring: &mut Ring, fd: i32) -> Result<(), Error> {
    let sqe = Sqe::fsync(fd, IORING_FSYNC_DATASYNC, 0);
    if !unsafe { ring.push(&sqe) } {
        return Err(Error::Io(EIO));
    }
    io(ring.submit_and_wait(1))?;
    let mut failed = false;
    while let Some(cqe) = ring.pop() {
        if cqe.result != 0 {
            failed = true;
        }
    }
    if failed { Err(Error::Io(EIO)) } else { Ok(()) }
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

const COPY_PAGES: usize = 64;

fn write_snapshot(mut snapshot: Snapshot) -> Written {
    let began = sys::time::monotonic_nanos();
    let result = write_snapshot_inner(&mut snapshot);
    let indexed = match (&result, &mut snapshot.index) {
        (Ok(()), Some(update)) => update.write(),
        _ => Ok(()),
    };
    Written { staging: snapshot.staging, head: snapshot.head, index: snapshot.index, indexed, result, nanos: sys::time::monotonic_nanos() - began }
}

fn write_snapshot_inner(snapshot: &mut Snapshot) -> Result<(), Error> {
    snapshot.settle(snapshot.code)?;
    if snapshot.sync_pages {
        snapshot.settle(snapshot.pages)?;
    }
    snapshot.wal_tail.wait()?;
    if let Some(fd) = wal::open_segment(snapshot.wal_prefix.as_slice(), snapshot.wal_seq)? {
        let synced = snapshot.settle(fd);
        let _ = sys::file::close(fd);
        synced?;
    }
    let count = snapshot.ids.len();
    let base = snapshot.base;
    let mut index = 0usize;
    while index < count {
        let page = &mut snapshot.staging[base + index * PAGE_SIZE..base + (index + 1) * PAGE_SIZE];
        page::seal(page);
        let sum = page::stored_checksum(page);
        put_u64(snapshot.head.as_mut_slice(), JOURNAL_FIXED + index * 16 + 8, sum);
        index += 1;
    }
    let body_sum = checksum(&snapshot.head[JOURNAL_FIXED..snapshot.head.len()]);
    put_u64(snapshot.head.as_mut_slice(), 32, body_sum);
    let head_sum = checksum(&snapshot.head[0..40]);
    put_u64(snapshot.head.as_mut_slice(), 40, head_sum);
    let mut ring = io(Ring::new(RingConfig::new(WRITER_RING)))?;
    let _ = ring.most_workers(1, 0);
    let fault = snapshot.fault;
    let images = if fault == FAULT_IMAGES { count / 2 } else { count };
    snapshot.write(&mut ring, snapshot.images, &snapshot.ids[0..images], true)?;
    snapshot.sync(&mut ring, snapshot.images)?;
    let head_len = if fault == FAULT_JOURNAL { snapshot.head.len() / 2 } else { snapshot.head.len() };
    io(sys::file::ftruncate(snapshot.journal, 0))?;
    write_all(snapshot.journal, &snapshot.head[0..head_len], 0)?;
    snapshot.settle(snapshot.journal)?;
    if fault == FAULT_IMAGES || fault == FAULT_JOURNAL {
        return Err(Error::Injected);
    }
    let announced = match (&snapshot.hook, snapshot.state.take()) {
        (Some(hook), Some(mut state)) => {
            state.staged = Some(std::sync::Arc::new(StagedPages::new(snapshot.ids.as_slice())));
            let lsn = state.lsn;
            hook(CheckpointEvent::Starting(std::sync::Arc::new(state)));
            Some(lsn)
        }
        _ => None,
    };
    let in_place = if fault == FAULT_IN_PLACE { count / 2 } else { count };
    lengthen(snapshot.pages, snapshot.ids[0..in_place].last().map_or(0, |last| last + 1))?;
    snapshot.write(&mut ring, snapshot.pages, &snapshot.ids[0..in_place], false)?;
    if fault == FAULT_IN_PLACE {
        if count > 0 {
            snapshot.staging[base..base + PAGE_SIZE].fill(0xa5);
            snapshot.write(&mut ring, snapshot.pages, &snapshot.ids[0..1], false)?;
        }
        return Err(Error::Injected);
    }
    snapshot.sync(&mut ring, snapshot.pages)?;
    if fault == FAULT_META {
        return Err(Error::Injected);
    }
    write_meta(snapshot.meta, &snapshot.head[snapshot.meta_at..snapshot.head.len()])?;
    if let (Some(hook), Some(lsn)) = (&snapshot.hook, announced) {
        hook(CheckpointEvent::Finished { lsn });
    }
    Ok(())
}

impl Drop for Store {
    fn drop(&mut self) {
        if let Some(job) = self.sieve_job.take() {
            let _ = job.join();
        }
        if let Some(job) = self.background.take() {
            if let Some(handle) = job.handle {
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
    let mut chunk = [0u8; 65536];
    loop {
        match read_full(fd, chunk.as_mut_slice(), out.len() as u64) {
            Ok(0) => break,
            Ok(got) => out.extend_from_slice(&chunk[0..got]),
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
    if bytes.len() >= 8 && META_BEFORE.contains(&get_u64(bytes, 0)) { Err(Error::OldStoreSyncOrImportAgain) } else { Ok(()) }
}

pub fn put_segment(out: &mut Vec<u8>, segment: &Segment, bytes: u64) {
    push_u64(out, segment.base);
    push_u64(out, segment.size as u64);
    push_u64(out, bytes);
    push_u64(out, segment.room as u64);
    push_u64(out, segment.front);
    push_u64(out, segment.from_base);
    push_u64(out, segment.from_size as u64 | (segment.from_room as u64) << 8);
}

fn get_segment(bytes: &[u8], at: usize, kind: u8) -> Option<(Segment, u64)> {
    let from = get_u64(bytes, at + 48);
    let segment = Segment {
        base: get_u64(bytes, at),
        front: get_u64(bytes, at + 32),
        from_base: get_u64(bytes, at + 40),
        size: get_u64(bytes, at + 8) as u8,
        kind,
        room: get_u64(bytes, at + 24) as u8,
        from_size: from as u8,
        from_room: (from >> 8) as u8,
    };
    let sound = segment.base != 0
        && get_u64(bytes, at + 8) <= segment::LARGEST as u64
        && get_u64(bytes, at + 24) <= MAX_BITS as u64
        && segment.buckets() <= 1u64 << segment.room
        && segment.front <= segment.buckets()
        && from >> 16 == 0
        && (segment.front == 0) == (segment.from_base == 0)
        && segment.from_size <= segment::LARGEST
        && segment.from_room <= MAX_BITS
        && (segment.front == 0 || segment::pages(segment.from_size) <= 1u64 << segment.from_room);
    if sound { Some((segment, get_u64(bytes, at + 16))) } else { None }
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

fn meta_blob(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 24 || get_u64(bytes, 0) != META_MAGIC {
        return None;
    }
    let len = get_u64(bytes, 8) as usize;
    if len < META_FIXED || bytes.len() != 24 + len || checksum(&bytes[24..bytes.len()]) != get_u64(bytes, 16) {
        return None;
    }
    if get_u64(bytes, 24) != META_MAGIC {
        return None;
    }
    Some(bytes[24..bytes.len()].to_vec())
}

fn load_cover(prefix: &[u8], seq: u64, pages: u64) -> Result<Option<Vec<u64>>, Error> {
    let bytes = match read_whole(prefix, b".cover".as_slice())? {
        Some(bytes) => bytes,
        None => return Ok(None),
    };
    if bytes.is_empty() {
        return Ok(None);
    }
    let _ = write_whole(prefix, b".cover".as_slice(), &[]);
    let words = ((pages + 63) / 64) as usize;
    if bytes.len() != COVER_FIXED + words * 8
        || get_u64(&bytes, 0) != COVER_MAGIC
        || get_u64(&bytes, 8) != seq
        || get_u64(&bytes, 16) != pages
        || get_u64(&bytes, 24) != words as u64
        || wide_sum(&bytes[COVER_FIXED..bytes.len()]) != get_u64(&bytes, 32)
    {
        return Ok(None);
    }
    let mut bits = Vec::with_capacity(words);
    for chunk in bytes[COVER_FIXED..bytes.len()].chunks_exact(8) {
        bits.push(u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]));
    }
    Ok(Some(bits))
}

pub(crate) fn data_pages(fd: i32, count: u64, bits: &mut Vec<u64>) -> Result<(), Error> {
    bits.clear();
    bits.resize(((count + 63) / 64) as usize, 0);
    if mapped_pages(fd, count, bits) {
        return Ok(());
    }
    bits.clear();
    bits.resize(((count + 63) / 64) as usize, 0);
    sought_pages(fd, count, bits)
}

fn mark_pages(bits: &mut [u64], first: u64, stop: u64) {
    let mut page = first;
    while page < stop {
        if page & 63 == 0 && page + 64 <= stop {
            bits[(page >> 6) as usize] = !0u64;
            page += 64;
        } else {
            bits[(page >> 6) as usize] |= 1u64 << (page & 63);
            page += 1;
        }
    }
}

pub(crate) fn mapped_pages(fd: i32, count: u64, bits: &mut [u64]) -> bool {
    if sys::file::fsync(fd).is_err() {
        return false;
    }
    let end = count * PAGE_SIZE as u64;
    let lanes = 8u64;
    let span = ((end / lanes + (1 << 21) - 1) >> 21) << 21;
    let span = if span == 0 { end.max(1) } else { span };
    let results: Vec<Result<Vec<(u64, u64, u32)>, sysraw::Errno>> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut start = 0u64;
        let mut first = true;
        while start < end || first {
            first = false;
            let length = if end - start < span { end - start } else { span };
            handles.push(scope.spawn(move || {
                let mut extents = Vec::new();
                sysraw::file::fiemap(fd, start, length, 0, &mut extents).map(|_| extents)
            }));
            start += length;
            if length == 0 {
                break;
            }
        }
        handles.into_iter().map(|handle| handle.join().unwrap_or(Err(sysraw::Errno(EIO)))).collect()
    });
    for result in results {
        let extents = match result {
            Ok(extents) => extents,
            Err(_) => return false,
        };
        for (logical, length, flags) in extents {
            if flags & sysraw::numbers::FIEMAP_EXTENT_UNWRITTEN != 0 || logical >= end {
                continue;
            }
            let first = logical / PAGE_SIZE as u64;
            let mut stop = (logical + length + PAGE_SIZE as u64 - 1) / PAGE_SIZE as u64;
            if stop > count {
                stop = count;
            }
            mark_pages(bits, first, stop);
        }
    }
    true
}

pub(crate) fn sought_pages(fd: i32, count: u64, bits: &mut Vec<u64>) -> Result<(), Error> {
    let end = count * PAGE_SIZE as u64;
    let mut at = 0u64;
    while at < end {
        let data = match io(sysraw::file::seek_data(fd, at))? {
            Some(data) => data,
            None => break,
        };
        if data >= end {
            break;
        }
        let hole = io(sysraw::file::seek_hole(fd, data))?;
        let mut stop = (hole + PAGE_SIZE as u64 - 1) / PAGE_SIZE as u64;
        if stop > count {
            stop = count;
        }
        mark_pages(bits, data / PAGE_SIZE as u64, stop);
        at = hole;
    }
    Ok(())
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
                if let Err(error) = write_all(to, &chunk[0..got], at) {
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

fn read_meta(fd: i32) -> Result<(bool, Option<Vec<u8>>), Error> {
    let mut head = [0u8; 24];
    let got = read_full(fd, head.as_mut_slice(), 0)?;
    if got == 0 {
        return Ok((true, None));
    }
    let len = get_u64(head.as_slice(), 8) as usize;
    current(&head[0..got.min(24)])?;
    if got != 24 || get_u64(head.as_slice(), 0) != META_MAGIC || len < META_FIXED || len > 1 << 34 {
        return Ok((false, None));
    }
    let mut blob = Vec::new();
    blob.resize(len, 0u8);
    if read_full(fd, blob.as_mut_slice(), 24)? != len || checksum(blob.as_slice()) != get_u64(head.as_slice(), 16) {
        return Ok((false, None));
    }
    Ok((false, Some(blob)))
}

fn write_meta(fd: i32, blob: &[u8]) -> Result<(), Error> {
    let mut bytes = Vec::new();
    push_u64(&mut bytes, META_MAGIC);
    push_u64(&mut bytes, blob.len() as u64);
    push_u64(&mut bytes, checksum(blob));
    bytes.extend_from_slice(blob);
    io(sys::file::ftruncate(fd, 0))?;
    write_all(fd, bytes.as_slice(), 0)?;
    io(sys::file::fsync(fd))
}

fn read_journal(fd: i32) -> Result<Option<(u64, Vec<u8>, Vec<u8>)>, Error> {
    let mut head = [0u8; JOURNAL_FIXED];
    if read_full(fd, head.as_mut_slice(), 0)? != JOURNAL_FIXED || get_u64(head.as_slice(), 0) != JOURNAL_MAGIC {
        return Ok(None);
    }
    if get_u64(head.as_slice(), 40) != checksum(&head[0..40]) {
        return Ok(None);
    }
    let seq = get_u64(head.as_slice(), 8);
    let count = get_u64(head.as_slice(), 16) as usize;
    let meta_len = get_u64(head.as_slice(), 24) as usize;
    let mut body = Vec::new();
    body.resize(count * 16 + meta_len, 0u8);
    if read_full(fd, body.as_mut_slice(), JOURNAL_FIXED as u64)? != body.len() {
        return Ok(None);
    }
    if checksum(body.as_slice()) != get_u64(head.as_slice(), 32) || meta_len < META_FIXED {
        return Ok(None);
    }
    let mut meta = Vec::new();
    meta.extend_from_slice(&body[count * 16..count * 16 + meta_len]);
    body.truncate(count * 16);
    Ok(Some((seq, body, meta)))
}

fn redo_images(table: &[u8], images: i32, pages: i32, scratch: &mut [u8]) -> Result<bool, Error> {
    let count = table.len() / 16;
    let window = scratch.len() / PAGE_SIZE;
    let mut pass = 0;
    while pass < 2 {
        let mut first = 0usize;
        while first < count {
            let batch = if count - first < window { count - first } else { window };
            let got = read_full(images, &mut scratch[0..batch * PAGE_SIZE], (first * PAGE_SIZE) as u64)?;
            if got != batch * PAGE_SIZE {
                return Ok(false);
            }
            let mut index = 0usize;
            while index < batch {
                let id = get_u64(table, (first + index) * 16);
                let sum = get_u64(table, (first + index) * 16 + 8);
                let image = &scratch[index * PAGE_SIZE..(index + 1) * PAGE_SIZE];
                if pass == 0 {
                    if page::stored_checksum(image) != sum || !page::verify(image, id) {
                        return Ok(false);
                    }
                } else {
                    write_all(pages, image, id * PAGE_SIZE as u64)?;
                }
                index += 1;
            }
            first += batch;
        }
        pass += 1;
    }
    io(sys::file::fsync(pages))?;
    Ok(true)
}

pub fn blob_home(count: usize, coded: usize) -> u8 {
    if count == 0 {
        LOCATOR_NONE
    } else if coded <= INLINE_MAX {
        LOCATOR_INLINE
    } else if count <= SMALL_MAX_SLOTS && coded <= SMALL_MAX_BYTES {
        LOCATOR_SMALL
    } else {
        LOCATOR_EXTENT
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
        let blob = need(meta_blob(source.as_slice()), CORRUPT_META)?;
        let code_len = get_u64(blob.as_slice(), META_CODE);
        let fd = need(open_read(prefix, b".code".as_slice(), false)?, CORRUPT_CODE)?;
        let result = crate::code::index_file(fd, code_len, path(prefix, b".cidx".as_slice()).as_slice());
        let _ = sys::file::close(fd);
        result
    }

    pub fn open_overlay(base: &[u8], prefix: &[u8], config: Config) -> Result<Store, Error> {
        let source = match read_whole(base, b".meta".as_slice())? {
            Some(bytes) => bytes,
            None => return Err(Error::Missing),
        };
        current(source.as_slice())?;
        let blob = need(meta_blob(source.as_slice()), CORRUPT_BASE)?;
        match read_whole(prefix, b".base".as_slice())? {
            Some(pinned) if pinned == source => {}
            Some(pinned) if meta_blob(pinned.as_slice()).is_some() || has_meta(prefix)? => return Err(Error::Corrupt(CORRUPT_BASE)),
            _ => {
                if has_meta(prefix)? {
                    return Err(Error::Exists);
                }
                if let Some(fd) = open_read(base, b".journal".as_slice(), false)? {
                    let pending = read_journal(fd);
                    let _ = sys::file::close(fd);
                    if let Some((seq, _, _)) = pending? {
                        if seq > get_u64(blob.as_slice(), 8) {
                            return Err(Error::Corrupt(CORRUPT_BASE));
                        }
                    }
                }
                write_whole(prefix, b".base".as_slice(), source.as_slice())?;
            }
        }
        if !has_meta(prefix)? {
            let mut seq = get_u64(blob.as_slice(), META_WAL);
            while copy_segment(base, prefix, seq)? {
                seq += 1;
            }
            write_whole(prefix, b".meta".as_slice(), source.as_slice())?;
        }
        let pages = need(open_read(base, b".pages".as_slice(), config.direct_io)?, CORRUPT_BASE)?;
        let size = match io(sysraw::file::size(pages)) {
            Ok(size) => size,
            Err(error) => {
                let _ = sys::file::close(pages);
                return Err(error);
            }
        };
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
        let layer = Layer { prefix: base.to_vec(), pages, code, page_count: size / PAGE_SIZE as u64, code_len: get_u64(blob.as_slice(), META_CODE) };
        Store::open_with(prefix, config, Some(layer))
    }

    fn open_with(prefix: &[u8], config: Config, layer: Option<Layer>) -> Result<Store, Error> {
        let mut files = Files { pages: -1, images: -1, journal: -1, meta: -1, code: -1, base_pages: -1, base_code: -1 };
        let mut layer_pages = 0u64;
        let mut layer_code = 0u64;
        let mut layer_index: Option<Vec<u8>> = None;
        let mut base_prefix: Option<Vec<u8>> = None;
        if let Some(layer) = layer {
            files.base_pages = layer.pages;
            files.base_code = layer.code;
            layer_pages = layer.page_count;
            layer_code = layer.code_len;
            layer_index = Some(path(layer.prefix.as_slice(), b".cidx".as_slice()));
            base_prefix = Some(layer.prefix);
        }
        files.pages = open_file(prefix, b".pages".as_slice(), config.direct_io)?;
        files.images = open_file(prefix, b".dwb".as_slice(), config.direct_io)?;
        files.journal = open_file(prefix, b".journal".as_slice(), false)?;
        files.meta = open_file(prefix, b".meta".as_slice(), false)?;
        files.code = open_file(prefix, b".code".as_slice(), false)?;
        let mut scratch = io(HugeArena::starting_at(SCRATCH_PAGES * PAGE_SIZE, config.backing))?;
        let (empty, mut meta) = read_meta(files.meta)?;
        if let Some((seq, table, blob)) = read_journal(files.journal)? {
            let newer = match &meta {
                Some(current) => seq > get_u64(current.as_slice(), 8),
                None => true,
            };
            if newer && redo_images(table.as_slice(), files.images, files.pages, unsafe { scratch.as_mut_slice() })? {
                write_meta(files.meta, blob.as_slice())?;
                meta = Some(blob);
            }
        }
        if meta.is_none() && !empty {
            return Err(Error::Corrupt(CORRUPT_META));
        }
        if meta.is_none() && files.base_pages >= 0 {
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
        let mut lsn = 0u64;
        let mut checkpoint_seq = 0u64;
        let fresh = meta.is_none();
        let wal;
        match &meta {
            Some(blob) => {
                let bytes = blob.as_slice();
                if get_u64(bytes, 0) != META_MAGIC {
                    return Err(Error::Corrupt(CORRUPT_META));
                }
                checkpoint_seq = get_u64(bytes, 8);
                lsn = get_u64(bytes, 16);
                head.number = get_u64(bytes, 24);
                head.hash = key32(&bytes[32..64]);
                head.parent_hash = key32(&bytes[64..96]);
                (accounts, account_bytes) = need(get_segment(bytes, META_ACCOUNTS, page::KIND_ACCOUNT), CORRUPT_META)?;
                (small, small_bytes) = need(get_segment(bytes, META_SMALL, page::KIND_SMALL), CORRUPT_META)?;
                code_len = get_u64(bytes, META_CODE);
                wal_first = get_u64(bytes, META_WAL);
                alloc = need(Allocator::decode(&bytes[META_FIXED..bytes.len()]), CORRUPT_META)?;
                wal = Wal::open(prefix, wal_first, config.wal_segment_bytes)?;
            }
            None => {
                io(sys::file::ftruncate(files.pages, 0))?;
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
        let mut pool = Pool::new(files.pages, config.pool_pages, config.ring_entries, config.backing, config.till)?;
        let pool_done = sys::time::monotonic_nanos();
        let mut cover_loaded = false;
        if files.base_pages >= 0 {
            let saved = if fresh { None } else { load_cover(prefix, checkpoint_seq, layer_pages)? };
            let bits = match saved {
                Some(bits) => {
                    cover_loaded = true;
                    bits
                }
                None => {
                    let mut bits = Vec::new();
                    data_pages(files.pages, layer_pages, &mut bits)?;
                    bits
                }
            };
            pool.layer(files.base_pages, layer_pages, bits);
        }
        let layer_done = sys::time::monotonic_nanos();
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
            files,
            lsn,
            durable: (wal_first, SEGMENT_HEADER),
            checkpoint_lsn: lsn,
            checkpoint_seq,
            cover_loaded,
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
            dirty_list: Vec::new(),
            journal_head: Vec::new(),
            pending: Vec::new(),
            awaited: Vec::new(),
            awaiting: 0,
            pages_unsynced: false,
            poisoned: false,
            background: None,
            staging: Vec::new(),
            hold: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            lull: Lull::new(),
            sieve_job: None,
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

    fn checkpoint_state(&self, lsn: u64) -> CheckpointState {
        let (base_pages, covered) = self.pool.coverage();
        CheckpointState {
            lsn,
            accounts: self.accounts,
            small: self.small,
            base_pages,
            covered: std::sync::Arc::clone(covered),
            code_len: self.code.len(),
            staged: None,
            settled: true,
        }
    }

    pub fn snapshot(&self) -> Result<(ReadSnapshot, CheckpointState), Error> {
        if self.background.is_some() || self.lsn != self.checkpoint_lsn {
            return Err(Error::Unsettled);
        }
        let base = match &self.base_prefix {
            Some(base) => Some(base.as_slice()),
            None => None,
        };
        let reader = ReadSnapshot::open(self.prefix.as_slice(), base, self.code.len(), self.code.base_len())?;
        let state = self.checkpoint_state(self.checkpoint_lsn);
        Ok((reader, state))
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
        visit: V,
    ) -> Result<crate::scrub::ScrubStep, Error> {
        let scratch = unsafe { self.scratch.as_mut_slice() };
        crate::scrub::step(&mut self.pool, &mut scratch[0..SCRATCH_PAGES * PAGE_SIZE], self.accounts, self.small, &mut self.scrub, max_pages, extent_cap, visit)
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
            if self.undo[at].stride {
                break;
            }
            count += 1;
        }
        count
    }

    pub fn account_buckets(&self) -> u64 {
        self.accounts.buckets()
    }

    pub fn small_buckets(&self) -> u64 {
        self.small.buckets()
    }

    pub fn allocated_pages(&self) -> u64 {
        self.alloc.next_page - 1 - self.alloc.free_pages()
    }

    pub fn dirty_pages(&self) -> usize {
        self.pool.dirty_pages()
    }

    fn live(&self) -> Result<(), Error> {
        if self.poisoned { Err(Error::Poisoned) } else { self.whole() }
    }

    fn whole(&self) -> Result<(), Error> {
        if self.lent.is_some() { Err(Error::Lent) } else { Ok(()) }
    }

    fn spares(&self) -> usize {
        self.spares_kept.min(self.pool.frames() / 8)
    }

    pub fn lend(&mut self) -> Option<std::sync::Arc<Lens>> {
        if self.live().is_err() {
            return None;
        }
        self.settle_late();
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

    fn settle_late(&mut self) {
        self.hot.put_finds(if self.late.len() < self.grain { 1 } else { self.hands }, self.late.as_slice());
        self.late.clear();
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
        } else {
            self.hot.put_slot(address, slot, value);
        }
    }

    fn ruled_out(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> bool {
        match &self.lent {
            Some(lens) => {
                let absent = lens.rules_out(account_key, slot_key);
                self.sieve.stats.answered += absent as u64;
                absent
            }
            None => self.sieve.absent(account_key, slot_key),
        }
    }

    pub fn undo_ring(&self) -> usize {
        self.undo.len()
    }

    fn undo_push(&mut self, entry: UndoEntry) {
        if self.config.undo_blocks == 0 {
            return;
        }
        let capacity = self.undo.len();
        if self.undo_len == capacity {
            self.undo_head = (self.undo_head + 1) % capacity;
            self.undo_len -= 1;
        }
        let at = (self.undo_head + self.undo_len) % capacity;
        self.undo[at] = entry;
        self.undo_len += 1;
    }

    fn undo_top(&self) -> Option<UndoEntry> {
        if self.undo_len == 0 {
            return None;
        }
        Some(self.undo[(self.undo_head + self.undo_len - 1) % self.undo.len()])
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
        } else {
            self.hot.put_account(address, account);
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
        if locator.kind != LOCATOR_EXTENT {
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
        if self.ruled_out(&account_key, &slot_key) {
            self.keep_slot(address, slot, U256::ZERO, &account_key, &slot_key);
            return Ok(U256::ZERO);
        }
        let value = self.read_located(locator, &account_key, &slot_key)?;
        self.keep_slot(address, slot, value, &account_key, &slot_key);
        Ok(value)
    }

    pub fn warm_account(&mut self, address: &[u8; 20], key: &[u8; 32], value: Option<AccountValue>) {
        if self.lent.is_none() && self.hot.account(address).is_none() {
            self.hot.put_account(address, HotAccount { key: *key, value, locator: None });
        }
    }

    pub fn warm_slot(&mut self, address: &[u8; 20], slot: &[u8; 32], value: U256) {
        if self.lent.is_none() && self.hot.slot(address, slot).is_none() {
            self.hot.put_slot(address, slot, value);
        }
    }

    pub fn code(&mut self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<bool, Error> {
        self.pool.stats.code_reads += 1;
        self.code.get(hash, out)
    }

    pub fn poke_code(&mut self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<Option<bool>, Error> {
        if let Some(at) = self.awaited.iter().position(|awaited| awaited.hash == *hash) {
            let awaited = self.awaited[at];
            let whole = match self.pool.landed_code(awaited.lane) {
                Some(bytes) => self.code.accept(hash, awaited.offset, bytes, out),
                None => {
                    self.awaiting = lane_token(awaited.lane);
                    return Ok(None);
                }
            };
            self.pool.free_code(awaited.lane);
            self.awaited.swap_remove(at);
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
                self.pool.free_code(self.awaited[at].lane);
                self.awaited.swap_remove(at);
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
        let id = self.accounts.page_of(key);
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
        let packed = locator.kind != LOCATOR_EXTENT;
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
        if let Some(account) = self.known_account(address) {
            self.pool.stats.hot_account_hits += 1;
            return Ok(Some(account.value));
        }
        let key = keccak::keccak256_20(address);
        if let Some(touches) = self.touches.as_mut() {
            touches.push((key, None));
        }
        if self.ruled_out(&ACCOUNTS, &key) {
            self.keep_account(address, HotAccount { key, value: None, locator: Some(Locator::none()) });
            return Ok(Some(None));
        }
        let (value, locator) = match self.seek_account(&key)? {
            Sought::Away(page) => {
                self.warm_sieve(&ACCOUNTS);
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
        if let Some(value) = self.known_slot(address, slot) {
            self.pool.stats.hot_slot_hits += 1;
            return Ok(Some(value));
        }
        let (account_key, locator) = self.located(address);
        let slot_key = keccak::keccak256_32(slot);
        if let Some(touches) = self.touches.as_mut() {
            touches.push((account_key, Some(slot_key)));
        }
        if self.ruled_out(&account_key, &slot_key) {
            self.keep_slot(address, slot, U256::ZERO, &account_key, &slot_key);
            return Ok(Some(U256::ZERO));
        }
        match self.seek_slot(locator, &account_key, &slot_key)? {
            Sought::Away(page) => {
                self.warm_sieve(&account_key);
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
        changes.seal();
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
                rooms.push(INLINE_MAX);
                locators.push(match place {
                    Place::Found(frame, index) => {
                        let bytes = page::value_at(self.pool.page(*frame), *index);
                        let locator = need(decode_account(bytes), CORRUPT_SEGMENT)?.1;
                        if locator.kind == LOCATOR_INLINE {
                            rooms[locators.len()] = INLINE_MAX - need(inline_blob(bytes), CORRUPT_SEGMENT)?.len();
                        }
                        Some(locator)
                    }
                    Place::Absent => Some(Locator::none()),
                    Place::Away => {
                        self.prefetch_account(&change.key)?;
                        None
                    }
                });
            }
        }
        wants.clear();
        let mut at = 0usize;
        let mut asked = [0u8; 32];
        let mut word = [0u8; 32];
        let mut grow = 0usize;
        let slots = changes.slots.as_slice();
        for (index, change) in slots.iter().enumerate() {
            let first = index == 0 || slots[index - 1].account_key != change.account_key;
            if first {
                grow = slots[index..].iter().take_while(|other| other.account_key == change.account_key).map(|other| coded_len(&other.slot_key, encode_word(other.value, &mut word))).sum();
            }
            while at < accounts.len() && compare(accounts[at].key.as_slice(), change.account_key.as_slice()) < 0 {
                at += 1;
            }
            let locator = if at < accounts.len() && accounts[at].key == change.account_key { locators[at] } else { None };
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
                Some(locator) if locator.kind != LOCATOR_SMALL && first && grow > rooms[at] => (self.small, change.account_key),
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

    fn range_pages(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<(u64, u64), Error> {
        let target = match account_key {
            None => self.accounts,
            Some(account_key) => {
                let locator = match self.read_account(account_key)? {
                    Some((_, locator)) => locator,
                    None => return Ok((0, 0)),
                };
                if locator.kind == LOCATOR_SMALL || locator.kind == LOCATOR_INLINE {
                    let page = self.home(locator.kind).page_of(account_key);
                    return Ok((page, page + 1));
                }
                if locator.kind != LOCATOR_EXTENT {
                    return Ok((0, 0));
                }
                locator.segment()
            }
        };
        Ok(target.span(start, end, limit))
    }

    pub fn prefetch_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<u64, Error> {
        let (first, past) = self.range_pages(account_key, start, end, limit)?;
        let mut page = first;
        while page < past {
            match self.pool.prefetch(page) {
                Ok(()) => {}
                Err(Error::PoolFull) => break,
                Err(error) => return Err(error),
            }
            page += 1;
        }
        Ok(page - first)
    }

    fn missing_account_page(&mut self, account_key: Option<&[u8; 32]>) -> Result<Option<u64>, Error> {
        let accounts = self.accounts;
        match account_key {
            Some(account_key) => match segment::probe(&mut self.pool, &accounts, account_key)? {
                Probe::Need(page) => Ok(Some(page)),
                _ => Ok(None),
            },
            None => Ok(None),
        }
    }

    pub fn try_prefetch_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, Error> {
        if let Some(page) = self.missing_account_page(account_key)? {
            return match self.pool.prefetch(page) {
                Ok(()) | Err(Error::PoolFull) => Ok(false),
                Err(error) => Err(error),
            };
        }
        self.prefetch_range(account_key, start, end, limit)?;
        Ok(true)
    }

    pub fn range_resident(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, Error> {
        if self.missing_account_page(account_key)?.is_some() {
            return Ok(false);
        }
        let (first, past) = self.range_pages(account_key, start, end, limit)?;
        let view = self.pool.view();
        let mut page = first;
        while page < past {
            if view.page(page).is_none() {
                return Ok(false);
            }
            page += 1;
        }
        Ok(true)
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
        while index < self.pending.len() {
            let mut item = self.pending[index];
            if self.advance(&mut item)? {
                let last = self.pending.len() - 1;
                self.pending[index] = self.pending[last];
                self.pending.truncate(last);
            } else {
                self.pending[index] = item;
                index += 1;
            }
        }
        self.pool.drain(0)?;
        Ok(self.pending.len() + self.pool.reads_inflight() as usize)
    }

    pub fn get_accounts(&mut self, keys: &[[u8; 32]], out: &mut [Option<AccountValue>]) -> Result<(), Error> {
        let mut index = 0usize;
        while index < keys.len() {
            self.prefetch_account(&keys[index])?;
            index += 1;
        }
        while self.prefetch_poll(true)? > 0 {}
        index = 0;
        while index < keys.len() {
            out[index] = self.account_hashed(&keys[index])?;
            index += 1;
        }
        Ok(())
    }

    pub fn get_slots(&mut self, keys: &[([u8; 32], [u8; 32])], out: &mut [U256]) -> Result<(), Error> {
        let mut index = 0usize;
        while index < keys.len() {
            self.prefetch_slot(&keys[index].0, &keys[index].1)?;
            index += 1;
        }
        while self.prefetch_poll(true)? > 0 {}
        index = 0;
        while index < keys.len() {
            out[index] = self.storage_hashed(&keys[index].0, &keys[index].1)?;
            index += 1;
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
                out.extend_from_slice(&changes.code_bytes[change.start..change.start + change.len]);
                codes += 1;
            }
        }
        let (accounts, slots) = (changes.accounts.as_slice(), changes.slots.as_slice());
        let weight = accounts.len() + slots.len();
        let count = (weight / self.grain).clamp(1, hands * PIECES_EACH);
        let mut from = Cut { account: 0, slot: 0 };
        let mut pieces: Vec<Piece> = Vec::with_capacity(count);
        for piece in 1..=count {
            let to = if piece == count { Cut { account: accounts.len(), slot: slots.len() } } else { cut_at(accounts, slots, weight * piece / count) };
            pieces.push(Piece::new(if piece == 1 { std::mem::take(out) } else { Vec::new() }, from, to));
            from = to;
        }
        loop {
            let scribe = Scribe { read: self.reader(), hot: &self.hot, accounts, slots };
            let written = share(hands, pieces, |mut piece| {
                let halt = if piece.finished() { None } else { scribe.write(&mut piece).err() };
                (piece, halt)
            });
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
        let (starts, expanded) = join(pieces, out);
        record::set_counts(out, codes, starts.len() as u32);
        Ok((starts, expanded))
    }

    fn format(&mut self, kind: u8, size: u8) -> Result<Segment, Error> {
        let scratch = unsafe { self.scratch.as_mut_slice() };
        let mut writer = ExtentWriter::begin(&mut self.alloc, self.pool.fd(), kind, size, room_for(size, 2), 0, scratch.len());
        let finished = writer.finish(scratch);
        self.absorb(&writer)?;
        let fresh = finished?;
        self.pool.stats.direct_writes += writer.written_pages;
        self.pages_unsynced = true;
        Ok(fresh)
    }

    fn absorb(&mut self, writer: &ExtentWriter) -> Result<(), Error> {
        let mut index = 0usize;
        while index < writer.spans.len() {
            let (first, count) = writer.spans[index];
            self.pool.cover(first, count);
            self.pool.discard_range(first, count)?;
            index += 1;
        }
        Ok(())
    }

    pub fn code_layers(&self) -> (usize, u64, u64) {
        self.code.layers()
    }

    pub fn cover_loaded(&self) -> bool {
        self.cover_loaded
    }

    pub fn save_cover(&mut self) -> Result<bool, Error> {
        if self.files.base_pages < 0 || self.background.is_some() || self.pool.dirty_pages() > 0 {
            return Ok(false);
        }
        let (pages, covered) = self.pool.coverage();
        let mut bytes = Vec::with_capacity(COVER_FIXED + covered.len() * 8);
        push_u64(&mut bytes, COVER_MAGIC);
        push_u64(&mut bytes, self.checkpoint_seq);
        push_u64(&mut bytes, pages);
        push_u64(&mut bytes, covered.len() as u64);
        push_u64(&mut bytes, 0);
        for word in covered.iter() {
            push_u64(&mut bytes, word.load(std::sync::atomic::Ordering::Relaxed));
        }
        let sum = wide_sum(&bytes[COVER_FIXED..bytes.len()]);
        put_u64(&mut bytes, 32, sum);
        write_whole(self.prefix.as_slice(), b".cover".as_slice(), bytes.as_slice())?;
        Ok(true)
    }

    pub fn layered_pages(&self) -> u64 {
        self.pool.covered_pages()
    }

    fn release(&mut self, old: Segment) -> Result<(), Error> {
        let mut index = 0usize;
        while index < self.overflow.len() {
            let id = self.overflow[index];
            self.pool.discard(id)?;
            self.alloc.free(id, 0);
            index += 1;
        }
        self.overflow.clear();
        self.pool.discard_range(old.base, old.buckets())?;
        self.alloc.free(old.base, old.room);
        if !old.settled() {
            let before = old.older();
            self.pool.discard_range(before.base, before.buckets())?;
            if before.base != old.base {
                self.alloc.free(before.base, old.from_room);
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
            let mut builder = ExtentBuilder::begin(&mut self.alloc, page::KIND_SLOT, size, room, lsn);
            while at < self.merged.len() {
                let (key, value, next) = need(blob_entry(self.merged.as_slice(), at), CORRUPT_SEGMENT)?;
                builder.push(&mut self.pool, &mut self.alloc, &key32(key), value)?;
                at = next;
            }
            let bytes = builder.entry_bytes;
            return Ok((builder.finish(&mut self.pool)?, bytes));
        }
        let scratch = unsafe { self.scratch.as_mut_slice() };
        let mut writer = ExtentWriter::begin(&mut self.alloc, self.pool.fd(), page::KIND_SLOT, size, room, lsn, scratch.len());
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
        self.pages_unsynced = true;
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
                    sower.sow(key);
                }
                blob_push(merged, key.as_slice(), value);
                *count += 1;
                true
            })?;
        }
        let fresh = self.lay(count, lsn)?;
        self.pool.stats.rebuilds += 1;
        self.release(old)?;
        if let Some(sower) = sower {
            self.sieve.replace(account_key, sower.finish());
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
            if let Some(filter) = self.sieve.riding(owner) {
                self.sweep.each(segment, |key| filter.insert(key));
            }
            if step.done {
                self.sieve.arrive(owner);
            }
        }
        self.summon(segment, done.min(ahead));
        Ok(())
    }

    fn whole_chains(&mut self, segment: &Segment, steps: u64) -> Result<(), Error> {
        let (first, count) = segment.coming(steps);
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
        let (first, count) = segment.coming(steps);
        self.ask_with_chains(first, count);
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

    fn widen(&mut self, owner: &[u8; 32], segment: &mut Segment, size: u8, spare: u8, keys: u64) {
        segment.grow(&mut self.alloc, size, room_for(size, spare));
        let filter = if self.sieve.wants(owner) && self.sieve.fits(owner, Filter::bytes_for(roomy(keys))) { Some(Filter::with_capacity(roomy(keys))) } else { None };
        self.sieve.ride(owner, filter);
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
            self.widen(account_key, &mut extent, size, 1, bytes / SLOT_LEAST_BYTES);
        }
        let grown = bytes.saturating_sub(before);
        self.sweep(Some(account_key), &mut extent, &mut bytes, grown, lsn)?;
        let size = ideal_size(bytes);
        if extent.settled() && bytes > grow_bytes(extent.buckets()) && size != extent.size {
            if let Some(relaid) = self.relaid.as_mut() {
                relaid.push(*account_key);
            }
            self.widen(account_key, &mut extent, size, 1, bytes / SLOT_LEAST_BYTES);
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
        let len = encode_entry(&value, &locator, self.coded.as_slice(), &mut encoded);
        let result =
            segment::put(&mut self.pool, &mut self.alloc, &mut self.spill, &accounts, &key, &encoded[0..len], lsn)?;
        self.account_bytes = self.account_bytes + result.added as u64 - result.removed as u64;
        self.sieve.insert(&ACCOUNTS, &key, !result.existed);
        Ok(())
    }

    pub fn most_slots(&mut self, account: &[u8; 32]) -> Result<u64, Error> {
        Ok(self.read_account(account)?.map_or(0, |(_, locator)| locator.bytes / SLOT_LEAST_BYTES))
    }

    fn sieved_locator(&mut self, account: &[u8; 32]) -> Result<(Locator, u8, u64), Error> {
        if *account == ACCOUNTS {
            return Ok((Locator::extent(&self.accounts, self.account_bytes), self.accounts.kind, self.account_bytes / ACCOUNT_LEAST_BYTES));
        }
        let locator = match self.read_account(account)? {
            Some((_, locator)) => locator,
            None => Locator::none(),
        };
        Ok((locator, page::KIND_SLOT, locator.bytes / SLOT_LEAST_BYTES))
    }

    fn sower(&self, account: &[u8; 32], count: u64) -> Option<Sower> {
        if !self.sieve.wants(account) {
            return None;
        }
        let keys = roomy(count);
        if self.sieve.fits(account, Filter::bytes_for(keys)) { Some(Sower::new(Filter::with_capacity(keys))) } else { None }
    }

    fn tend(&mut self, owner: Option<&[u8; 32]>, mut segment: Segment, mut bytes: u64, mark: u64, grow: u64, target: u64, lsn: u64) -> Result<(Segment, u64), Error> {
        if segment.settled() && bytes > grow * segment.buckets() && segment.size < segment::LARGEST {
            let size = global_size(bytes, target, segment.size + 1);
            match owner {
                Some(owner) => self.widen(owner, &mut segment, size, 2, bytes / ACCOUNT_LEAST_BYTES),
                None => segment.grow(&mut self.alloc, size, room_for(size, 2)),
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
        let mut reader = record::body(bytes);
        for _ in 0..record::code_count(bytes) {
            let hash = key32(need(reader.take(32), CORRUPT_RECORD)?);
            let len = need(reader.u32(), CORRUPT_RECORD)? as usize;
            let body = need(reader.take(len), CORRUPT_RECORD)?;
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
                Some((key, _)) => extent.page_of(&key32(key)),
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
        });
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

    fn runs_of(&self, record: &[u8], orders: Vec<Order>, least: usize) -> Vec<Vec<Order>> {
        let mut runs: Vec<Vec<Order>> = Vec::new();
        let (mut last, mut began) = ((u64::MAX, u64::MAX), 0usize);
        for order in orders {
            let key = key32(&record[order.start..order.start + 32]);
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
        runs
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
            self.scrub.touched(&key32(&record[*start..*start + 32]));
            let next = starts.get(index + 1).map_or(record.len(), |next| *next);
            let wide = next - start >= WIDE_GRAINS * self.grain * SLOT_BYTES;
            let progress = if wide { self.apply_wide(record, *start, lsn)? } else { Some(Progress::Whole) };
            if let Some(progress) = progress {
                orders.push(Order { start: *start, progress });
            }
        }
        let mut left: Vec<Order> = Vec::new();
        for round in 0..FETCHES + 1 {
            let runs = self.runs_of(record, orders, least);
            let editor = self.editor(record, lsn);
            let edited = share(self.hands, runs, |orders| {
                let mut tally = Tally::new();
                for order in orders {
                    editor.section(&mut tally, order)?;
                }
                Ok(tally)
            });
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
                self.look_over(&left[asked].progress);
                asked += 1;
            }
            while followed < asked.min(at + ORDERS_AHEAD / 2) {
                self.look_over(&left[followed].progress);
                followed += 1;
            }
            let progress = std::mem::replace(&mut left[at].progress, Progress::Whole);
            self.apply_section(record, &mut Reader::new(record, left[at].start), progress, lsn)?;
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
        let mut reader = Reader::new(record::whole(bytes), self.apply_codes(bytes)?);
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
            while account < accounts.len() && accounts[account].key < change.account_key {
                account += 1;
            }
            if account == accounts.len() || accounts[account].key != change.account_key {
                holders.push((change.address, change.account_key));
            }
        }
        let hands = if accounts.len() + slots.len() < self.grain { 1 } else { hands };
        let read = self.reader();
        let size = holders.len().div_ceil(hands * PIECES_EACH).max(1);
        let found = share(hands, holders.chunks(size).collect(), |holders: &[([u8; 20], [u8; 32])]| {
            holders.iter().map(|(address, key)| (*address, *key, read.account(key))).collect::<Vec<_>>()
        });
        let mut kept: Vec<([u8; 20], HotAccount)> = Vec::with_capacity(holders.len());
        for (address, key, stored) in found.into_iter().flatten() {
            let stored = match stored {
                Ok(stored) => stored,
                Err(_) => self.read_account(&key)?,
            };
            let locator = stored.map_or(Locator::none(), |(_, locator)| locator);
            kept.push((address, HotAccount { key, value: stored.map(|(value, _)| value), locator: Some(locator) }));
        }
        self.hot.put_changes(hands, kept.as_slice(), slots);
        Ok(())
    }

    pub fn share_strides(&mut self, hands: usize, grain: usize) {
        self.hands = hands.max(1);
        self.grain = grain.max(1);
    }

    fn commit_inner(&mut self, skipped: u16, block: &BlockInfo, changes: &ChangeSet, out: &mut Vec<u8>) -> Result<u64, Error> {
        let entered = sys::time::monotonic_nanos();
        self.settle_late();
        while self.pending.len() > 0 {
            self.prefetch_poll(true)?;
        }
        let began = sys::time::monotonic_nanos();
        let hands = if skipped == 0 { 1 } else { self.hands };
        let (starts, expanded) = self.build_record(hands, block, changes, out)?;
        if out.len() > record::RECORD_HEADER + record::MAX_BODY {
            return Err(Error::TooLarge);
        }
        let lsn = self.lsn + 1;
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
        self.undo_push(UndoEntry { stride: skipped != 0, seq, offset });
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
        if let Some(snapshot) = self.background.as_mut().and_then(|job| job.snapshot.as_mut()) {
            snapshot.pace = UNPACED;
        }
        self.checkpoint_copy(usize::MAX)?;
        Ok(lsn)
    }

    fn commit_span(&mut self, skipped: u16, block: &BlockInfo, changes: &mut ChangeSet) -> Result<u64, Error> {
        self.live()?;
        changes.seal();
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
        let lsn = self.lsn + 1;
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
        let entry = self.undo[(self.undo_head + self.undo_len - 1 - back) % self.undo.len()];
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
            let entry = self.undo[(self.undo_head + self.undo_len - back) % self.undo.len()];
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
        self.pool.sync_file(self.wal.written_fd()?)?;
        self.pool.stats.wal_syncs += 1;
        self.durable = (self.wal.seq(), self.wal.offset());
        Ok(())
    }

    fn replay_segment(&mut self, fd: i32, seq: u64, state: &mut (u64, u64, u64, bool), bytes: &mut Vec<u8>) -> Result<(), Error> {
        let mut offset = SEGMENT_HEADER;
        loop {
            if !wal::read_record(fd, offset, bytes)? {
                return Ok(());
            }
            let lsn = record::lsn(bytes.as_slice());
            if state.2 == 0 {
                if lsn > self.checkpoint_lsn + 1 {
                    return Err(Error::Corrupt(CORRUPT_WAL));
                }
            } else if lsn != state.2 {
                state.3 = true;
                return Ok(());
            }
            state.2 = lsn + 1;
            if record::kind(bytes.as_slice()) == KIND_APPLY {
                self.undo_push(UndoEntry { stride: record::skipped(bytes.as_slice()) != 0, seq, offset });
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
            seq += 1;
        }
        self.other = bytes;
        if state.2 != 0 && state.2 - 1 < self.checkpoint_lsn {
            return Err(Error::Corrupt(CORRUPT_WAL));
        }
        let mut stale = state.0 + 1;
        while wal::remove_segment(self.prefix.as_slice(), stale) {
            stale += 1;
        }
        stale = self.wal_first;
        while stale > 1 && wal::remove_segment(self.prefix.as_slice(), stale - 1) {
            stale -= 1;
        }
        self.wal.settle(state.0, state.1)?;
        self.durable = (state.0, state.1);
        Ok(())
    }

    fn encode_meta(&self, out: &mut Vec<u8>, seq: u64, wal_first: u64) {
        self.encode_meta_with(out, seq, wal_first, false);
    }

    fn encode_meta_with(&self, out: &mut Vec<u8>, seq: u64, wal_first: u64, released: bool) {
        push_u64(out, META_MAGIC);
        push_u64(out, seq);
        push_u64(out, self.lsn);
        push_u64(out, self.head.number);
        out.extend_from_slice(self.head.hash.as_slice());
        out.extend_from_slice(self.head.parent_hash.as_slice());
        put_segment(out, &self.accounts, self.account_bytes);
        put_segment(out, &self.small, self.small_bytes);
        push_u64(out, self.code.len());
        push_u64(out, wal_first);
        if released {
            self.alloc.encode_released(out);
        } else {
            self.alloc.encode(out);
        }
    }

    fn checkpoint_write(&mut self, list: &[u32], head: &[u8], meta_at: usize, fault: u8) -> Result<(), Error> {
        let images = if fault == FAULT_IMAGES { &list[0..list.len() / 2] } else { list };
        self.pool.write_frames(self.files.images, images, Some(0))?;
        self.pool.sync_file(self.files.images)?;
        let head_len = if fault == FAULT_JOURNAL { head.len() / 2 } else { head.len() };
        io(sys::file::ftruncate(self.files.journal, 0))?;
        write_all(self.files.journal, &head[0..head_len], 0)?;
        io(sys::file::fsync(self.files.journal))?;
        if fault == FAULT_IMAGES || fault == FAULT_JOURNAL {
            return Err(Error::Injected);
        }
        let hook = self.checkpoint_hook.clone();
        if let Some(hook) = &hook {
            let mut ids: Vec<u64> = Vec::with_capacity(list.len());
            for frame in list.iter() {
                ids.push(self.pool.page_id(*frame as usize));
            }
            let mut state = self.checkpoint_state(self.lsn);
            state.settled = false;
            state.staged = Some(std::sync::Arc::new(StagedPages::new(ids.as_slice())));
            hook(CheckpointEvent::Starting(std::sync::Arc::new(state)));
        }
        let in_place = if fault == FAULT_IN_PLACE { &list[0..list.len() / 2] } else { list };
        self.pool.write_frames(self.files.pages, in_place, None)?;
        if fault == FAULT_IN_PLACE {
            if list.len() > 0 {
                let scratch = unsafe { self.scratch.as_mut_slice() };
                scratch[0..PAGE_SIZE].fill(0xa5);
                let id = self.pool.page_id(list[0] as usize);
                self.pool.cover(id, 1);
                write_all(self.files.pages, &scratch[0..PAGE_SIZE], id * PAGE_SIZE as u64)?;
            }
            return Err(Error::Injected);
        }
        self.pool.sync_file(self.files.pages)?;
        if fault == FAULT_META {
            return Err(Error::Injected);
        }
        write_meta(self.files.meta, &head[meta_at..head.len()])?;
        if let Some(hook) = &hook {
            hook(CheckpointEvent::Finished { lsn: self.lsn });
        }
        self.pool.clean(list);
        self.pool.stats.journal_pages += list.len() as u64;
        Ok(())
    }

    fn background_step(&mut self) -> Result<(), Error> {
        self.checkpoint_copy(COPY_PAGES)?;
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
            self.background_start()?;
        }
        Ok(())
    }

    fn background_start(&mut self) -> Result<(), Error> {
        let began = sys::time::monotonic_nanos();
        let durable = (self.wal.seq(), self.wal.offset());
        let sync_pages = self.pages_unsynced;
        self.pages_unsynced = false;
        let seq = self.checkpoint_seq + 1;
        let mut keep = self.wal.seq();
        if self.undo_len > 0 && self.undo[self.undo_head].seq < keep {
            keep = self.undo[self.undo_head].seq;
        }
        let (epoch, frames, ids) = self.pool.freeze_dirty(std::mem::take(&mut self.staging));
        let count = frames.len();
        let mut head = std::mem::take(&mut self.journal_head);
        head.clear();
        head.resize(JOURNAL_FIXED + count * 16, 0);
        let mut index = 0usize;
        while index < count {
            put_u64(head.as_mut_slice(), JOURNAL_FIXED + index * 16, ids[index]);
            index += 1;
        }
        let meta_at = head.len();
        self.encode_meta_with(&mut head, seq, keep, true);
        put_u64(head.as_mut_slice(), 0, JOURNAL_MAGIC);
        put_u64(head.as_mut_slice(), 8, seq);
        put_u64(head.as_mut_slice(), 16, count as u64);
        let meta_len = (head.len() - meta_at) as u64;
        put_u64(head.as_mut_slice(), 24, meta_len);
        let hook = self.checkpoint_hook.clone();
        let state = if hook.is_some() {
            let mut state = self.checkpoint_state(self.lsn);
            state.settled = false;
            Some(state)
        } else {
            None
        };
        let hurry = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let snapshot = Snapshot {
            wal_prefix: self.prefix.clone(),
            wal_seq: durable.0,
            wal_tail: self.wal.tail(),
            images: self.files.images,
            journal: self.files.journal,
            pages: self.files.pages,
            meta: self.files.meta,
            staging: Vec::new(),
            base: 0,
            ids: ids.clone(),
            head,
            meta_at,
            fault: self.config.background_fault,
            code: self.code.fd(),
            index: self.code.take_index(),
            sync_pages,
            pace: self.config.checkpoint_pace,
            lull: std::sync::Arc::clone(&self.lull),
            hurry: std::sync::Arc::clone(&hurry),
            hook,
            state,
        };
        self.background = Some(Background {
            snapshot: Some(snapshot),
            handle: None,
            done: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            hurry,
            frames,
            ids,
            epoch,
            seq,
            lsn: self.lsn,
            keep,
            released: self.alloc.pending_len(),
            durable,
        });
        self.blocks_since_checkpoint = 0;
        self.pool.stats.start_nanos += sys::time::monotonic_nanos() - began;
        Ok(())
    }

    pub fn checkpoint_copy(&mut self, pages: usize) -> Result<(), Error> {
        let job = match &mut self.background {
            Some(job) if job.snapshot.is_some() => job,
            _ => return Ok(()),
        };
        let began = sys::time::monotonic_nanos();
        let left = if pages == usize::MAX { self.pool.copy_all_frozen(self.hands) } else { self.pool.copy_frozen(pages) };
        self.pool.stats.start_copy_nanos += sys::time::monotonic_nanos() - began;
        if left > 0 {
            return Ok(());
        }
        let mut snapshot = match job.snapshot.take() {
            Some(snapshot) => snapshot,
            None => return Ok(()),
        };
        (snapshot.staging, snapshot.base) = self.pool.take_frozen();
        let flag = std::sync::Arc::clone(&job.done);
        let gate = std::sync::Arc::clone(&self.hold);
        job.handle = Some(std::thread::spawn(move || {
            while gate.load(std::sync::atomic::Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let written = write_snapshot(snapshot);
            flag.store(true, std::sync::atomic::Ordering::Release);
            written
        }));
        Ok(())
    }

    fn background_finish(&mut self) -> Result<(), Error> {
        self.checkpoint_copy(usize::MAX)?;
        let job = match self.background.take() {
            Some(job) => job,
            None => return Ok(()),
        };
        let began = sys::time::monotonic_nanos();
        job.hurry.store(true, std::sync::atomic::Ordering::Release);
        let joined = job.handle.map(|handle| handle.join());
        self.pool.stats.checkpoint_join_nanos += sys::time::monotonic_nanos() - began;
        let written = match joined {
            Some(Ok(written)) => written,
            _ => {
                self.poisoned = true;
                return Err(Error::Io(EIO));
            }
        };
        self.staging = written.staging;
        self.journal_head = written.head;
        if let Some(update) = written.index {
            if let Err(error) = self.code.return_index(update, written.indexed) {
                self.poisoned = true;
                return Err(error);
            }
        }
        if let Err(error) = written.result {
            self.poisoned = true;
            return Err(error);
        }
        let mut index = 0usize;
        while index < job.ids.len() {
            self.pool.cover(job.ids[index], 1);
            index += 1;
        }
        self.pool.clean_before(job.frames.as_slice(), job.epoch);
        self.alloc.release_first(job.released);
        self.pool.stats.journal_pages += job.ids.len() as u64;
        self.pool.stats.page_writes += 2 * job.ids.len() as u64;
        self.checkpoint_seq = job.seq;
        self.checkpoint_lsn = job.lsn;
        if job.durable > self.durable {
            self.durable = job.durable;
        }
        self.pool.stats.wal_syncs += 1;
        let mut stale = self.wal_first;
        while stale < job.keep {
            self.wal.remove(stale);
            stale += 1;
        }
        self.wal_first = job.keep;
        self.pool.stats.checkpoints += 1;
        self.pool.stats.background_checkpoints += 1;
        self.pool.stats.background_checkpoint_nanos += written.nanos;
        Ok(())
    }

    pub fn wal_handle(&self) -> WalHandle {
        WalHandle { prefix: self.prefix.clone(), seq: self.wal.seq(), tail: self.wal.tail() }
    }

    pub fn sieve_answering(&mut self, on: bool) {
        self.sieve.answering = on;
    }

    pub fn save_sieve(&mut self) -> Result<usize, Error> {
        if self.sieve.budget == 0 {
            return Ok(0);
        }
        self.whole()?;
        self.sync()?;
        if self.sieve_reap().is_err() {
            self.sieve.building = None;
        }
        self.sieve.save(self.prefix.as_slice(), self.lsn, &self.head.hash)
    }

    pub fn save_values(&mut self) -> Result<(u64, u64), Error> {
        self.whole()?;
        self.settle_late();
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
        if let Some(build) = image.begun {
            self.sieve.go_on(build);
        }
        restored
    }

    pub fn sieve_stats(&self) -> SieveStats {
        self.sieve.snapshot()
    }

    pub fn sieve_step(&mut self, max_pages: usize) -> Result<usize, Error> {
        self.sieve_advance(max_pages, false)
    }

    pub fn sieve_backfill(&mut self) -> Result<usize, Error> {
        self.sieve_advance(0, true)
    }

    fn sieve_reap(&mut self) -> Result<usize, Error> {
        let Some(job) = self.sieve_job.take() else { return Ok(0) };
        let (mut build, pages) = job.join().map_err(|_| Error::Io(EIO))??;
        self.sieve.stats.worker_pages += pages as u64;
        self.sieve.stats.pages += pages as u64;
        if let Some((_, inserts)) = self.sieve.pending.take() {
            for key in &inserts {
                build.filter.insert(key);
            }
            self.sieve.building = Some(build);
        }
        Ok(pages)
    }

    fn sieve_advance(&mut self, max_pages: usize, backfill: bool) -> Result<usize, Error> {
        if self.sieve.budget == 0 || self.lent.is_some() {
            return Ok(0);
        }
        let mut completed = 0usize;
        if let Some(job) = &self.sieve_job {
            if !job.is_finished() {
                return Ok(0);
            }
        }
        if self.sieve_job.is_some() {
            let cancelled = self.sieve.pending.is_none();
            completed = self.sieve_reap()?;
            if cancelled {
                return Ok(completed);
            }
        }
        if self.sieve.building.is_none() && !self.sieve_begin()? {
            return Ok(0);
        }
        let account = match &self.sieve.building {
            Some(build) => build.account,
            None => return Ok(0),
        };
        let (locator, kind, _) = self.sieved_locator(&account)?;
        if locator.kind != LOCATOR_EXTENT {
            self.sieve.building = None;
            self.sieve.forget(&account);
            return Ok(0);
        }
        if locator.front != 0 {
            self.sieve.building = None;
            self.sieve.forget(&account);
            return Ok(0);
        }
        let due = if max_pages == 0 { 0 } else { self.sieve.pages_due(max_pages) };
        let limit = if due > SCRATCH_PAGES - 1 { SCRATCH_PAGES - 1 } else { due };
        let mut build = match self.sieve.building.take() {
            Some(build) => build,
            None => return Ok(0),
        };
        if build.base != locator.base || build.size != locator.size || (backfill && completed == 0 && !build.overflow.is_empty()) {
            build.base = locator.base;
            build.size = locator.size;
            build.bucket = 0;
            build.overflow.clear();
            self.sieve.stats.restarts += 1;
        }
        let segment = Segment::within(build.base, build.size, locator.room, kind);
        let buckets = segment.buckets();
        let mut sower = Sower::new(build.filter);
        let mut done = 0usize;
        while done < limit || (completed > 0 && !build.overflow.is_empty()) {
            let chained = build.overflow.len().min(if completed > 0 { SCRATCH_PAGES - 1 } else { limit - done });
            let chain = build.overflow.split_off(build.overflow.len() - chained);
            let count = if chained > 0 { chained } else { ((buckets - build.bucket) as usize).min(limit - done) };
            if count == 0 {
                break;
            }
            let scratch = unsafe { self.scratch.as_mut_slice() };
            let room = &mut scratch[0..count * PAGE_SIZE];
            let read = if chained > 0 {
                let ids: Vec<u64> = chain.iter().map(|(id, _)| *id).collect();
                self.pool.read_each(&ids, room)?
            } else {
                self.pool.read_run(segment.base + build.bucket, count, room)?
            };
            if !read {
                self.sieve.forget(&account);
                return Ok(done);
            }
            for (index, bytes) in room.chunks_exact(PAGE_SIZE).enumerate() {
                if page::kind(bytes) != kind || page::skip(bytes) != segment.skip() {
                    self.sieve.forget(&account);
                    return Ok(done);
                }
                let bucket = match chain.get(index) {
                    Some((_, bucket)) => *bucket,
                    None => build.bucket + index as u64,
                };
                sower.page(&segment, bucket, bytes);
                let next = page::next(bytes);
                if next != 0 {
                    build.overflow.push((next, bucket));
                }
            }
            if chained == 0 {
                build.bucket += count as u64;
            }
            done += count;
        }
        build.filter = sower.finish();
        self.sieve.stats.pages += done as u64;
        if build.bucket >= buckets && build.overflow.is_empty() {
            if completed == 0 || self.sieve.fits(&account, build.filter.bytes()) {
                self.sieve.install(build);
            } else {
                self.sieve.forget(&account);
            }
        } else if backfill {
            let batch = Batch::capture(&self.pool, segment, build.bucket, self.lsn);
            self.sieve.pending = Some((account, Vec::new()));
            self.sieve_job = Some(std::thread::spawn(move || batch.scan(build)));
        } else {
            self.sieve.building = Some(build);
        }
        Ok(done + completed)
    }

    fn sieve_begin(&mut self) -> Result<bool, Error> {
        let mut tries = 0u32;
        while tries < 8 {
            tries += 1;
            let account = match self.sieve.hottest() {
                Some(account) => account,
                None => return Ok(false),
            };
            let (locator, _, count) = self.sieved_locator(&account)?;
            if locator.kind != LOCATOR_EXTENT {
                self.sieve.forget(&account);
                continue;
            }
            if locator.front != 0 {
                self.sieve.forget(&account);
                continue;
            }
            let keys = roomy(count);
            if !self.sieve.fits(&account, Filter::bytes_for(keys)) {
                self.sieve.refuse(&account);
                continue;
            }
            let filter = Filter::with_capacity(keys);
            self.sieve.building = Some(Build { account, base: locator.base, size: locator.size, bucket: 0, overflow: Vec::new(), filter });
            return Ok(true);
        }
        Ok(false)
    }

    pub fn warm_pages(&self) -> Vec<u64> {
        let mut pages = Vec::new();
        self.pool.resident(&mut pages);
        pages
    }

    pub fn prewarm(&mut self, pages: &[u64]) -> Result<usize, Error> {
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
        let mut used = 0usize;
        while used < pages.len() && self.pool.reads_inflight() < inflight && self.pool.fallow() > 2 * SPARE_FRAMES {
            self.pool.prefetch(pages[used])?;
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

    pub fn checkpoint_settle(&mut self) -> Result<(), Error> {
        self.background_finish()
    }

    pub fn checkpoint_background(&mut self) -> Result<(), Error> {
        self.live()?;
        self.background_finish()?;
        let result = self.background_start();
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
        if self.pages_unsynced {
            self.pool.sync_file(self.files.pages)?;
            self.pages_unsynced = false;
        }
        self.alloc.release_pending();
        let seq = self.checkpoint_seq + 1;
        let mut keep = self.wal.seq();
        if self.undo_len > 0 && self.undo[self.undo_head].seq < keep {
            keep = self.undo[self.undo_head].seq;
        }
        let mut list = std::mem::take(&mut self.dirty_list);
        let mut head = std::mem::take(&mut self.journal_head);
        list.clear();
        self.pool.collect_dirty(&mut list);
        head.clear();
        head.resize(JOURNAL_FIXED + list.len() * 16, 0);
        let mut index = 0usize;
        while index < list.len() {
            let frame = list[index] as usize;
            page::seal(self.pool.raw_mut(frame));
            put_u64(head.as_mut_slice(), JOURNAL_FIXED + index * 16, self.pool.page_id(frame));
            let sum = page::stored_checksum(self.pool.page(frame));
            put_u64(head.as_mut_slice(), JOURNAL_FIXED + index * 16 + 8, sum);
            index += 1;
        }
        let meta_at = head.len();
        self.encode_meta(&mut head, seq, keep);
        put_u64(head.as_mut_slice(), 0, JOURNAL_MAGIC);
        put_u64(head.as_mut_slice(), 8, seq);
        put_u64(head.as_mut_slice(), 16, list.len() as u64);
        let meta_len = (head.len() - meta_at) as u64;
        put_u64(head.as_mut_slice(), 24, meta_len);
        let body_sum = checksum(&head[JOURNAL_FIXED..head.len()]);
        put_u64(head.as_mut_slice(), 32, body_sum);
        let head_sum = checksum(&head[0..40]);
        put_u64(head.as_mut_slice(), 40, head_sum);
        let result = self.checkpoint_write(list.as_slice(), head.as_slice(), meta_at, fault);
        self.dirty_list = list;
        self.journal_head = head;
        result?;
        self.checkpoint_seq = seq;
        self.checkpoint_lsn = self.lsn;
        self.blocks_since_checkpoint = 0;
        let mut stale = self.wal_first;
        while stale < keep {
            self.wal.remove(stale);
            stale += 1;
        }
        self.wal_first = keep;
        self.pool.stats.checkpoints += 1;
        Ok(())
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
