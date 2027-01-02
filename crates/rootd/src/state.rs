use crate::workers::Workers;
use crate::lanes::Tally;
use crate::lookout::Lookout;
use crate::sheets::Sheets;
use crate::spill::{open_direct, Spill};
use crate::subtrie::MAX_DEPTH;
use crate::table::{Signs, Table, TrieState, LINE};
use crate::tops::{Arena, Olds};
use coil::codec::{checksum, get_u64};
use coil::frontier::{patch, Basket, Kept, PAGE};
use coil::io::{path, read_full};
use coil::{ChangeSet, Frontier, Leaves, Lull};
use roots::state::{encode_sidecar_fixed, parse_resume_layout, sidecar_meta_tail, tail_bytes_of, Form, SAVE_JOURNAL_BYTES, SIDECAR_FIXED, SIDECAR_TAIL};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8};
use std::sync::Arc;
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_DIRECTORY, O_RDONLY};
use sysraw::PageBacking;
use trie::EMPTY_ROOT;
use u256::U256;

const PATCH_FILE: &[u8] = b".fpatch";
const PATCH_FRAME: usize = 1 << 20;
const STATE_FILES: [&[u8]; 2] = [b".fstate", b".fstate1"];
const PAGE_FILES: [&[u8]; 2] = [b".fpages", b".fpages1"];
const TABLE_ENTRY: usize = LINE;
const FREE_ENTRY: usize = 8;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Store(coil::Error),
    InvalidChange,
    OrphanStorage,
    RootMismatch,
    Corrupt,
    Poisoned,
}

fn os<T>(result: Result<T, sys::Errno>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(errno) => Err(Error::Store(coil::Error::Io(errno.0))),
    }
}

fn open_file(prefix: &[u8], suffix: &[u8], flags: i64) -> Result<i32, Error> {
    let name = path(prefix, suffix);
    os(sys::file::openat(AT_FDCWD, name.as_slice(), flags | O_CLOEXEC, 0o644))
}

fn open_existing(prefix: &[u8], suffix: &[u8]) -> Result<Option<i32>, Error> {
    match open_file(prefix, suffix, O_RDONLY) {
        Ok(fd) => Ok(Some(fd)),
        Err(Error::Store(coil::Error::Io(ENOENT))) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_file(prefix: &[u8], suffix: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let fd = match open_existing(prefix, suffix)? {
        Some(fd) => fd,
        None => return Ok(None),
    };
    let len = match sysraw::file::size(fd) {
        Ok(len) => len as usize,
        Err(errno) => {
            let _ = sys::file::close(fd);
            return Err(Error::Store(coil::Error::Io(errno.0)));
        }
    };
    let mut bytes = Vec::new();
    bytes.resize(len, 0u8);
    let read = read_full(fd, bytes.as_mut_slice(), 0);
    let _ = sys::file::close(fd);
    if stored(read)? != len {
        return Err(Error::Corrupt);
    }
    Ok(Some(bytes))
}

struct Side {
    form: Form,
    fixed: [u8; SIDECAR_FIXED],
    table: Sheets,
    free: Vec<u8>,
    shapes: Sheets,
    slots: Vec<u64>,
    epoch: u64,
}

impl Side {
    fn sealed(&self, frontier_sum: u64) -> Result<Vec<u8>, Error> {
        let mut out: Vec<u8> = Vec::with_capacity(SIDECAR_FIXED + self.table.len() + self.free.len() + 16 + self.shapes.len() + self.slots.len() * 8 + SIDECAR_TAIL);
        out.extend_from_slice(self.fixed.as_slice());
        if !self.table.append_to(&mut out) {
            return Err(Error::Corrupt);
        }
        out.extend_from_slice(self.free.as_slice());
        out.extend_from_slice(sidecar_meta_tail(&self.fixed).as_slice());
        if !self.shapes.append_to(&mut out) {
            return Err(Error::Corrupt);
        }
        for word in self.slots.iter() {
            out.extend_from_slice(&word.to_le_bytes());
        }
        if let Form::Patched { base_pages, end } = self.form {
            out.extend_from_slice(&end.to_le_bytes());
            out.extend_from_slice(&(base_pages as u64).to_le_bytes());
        }
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&(self.slots.len() as u64).to_le_bytes());
        out.extend_from_slice(&frontier_sum.to_le_bytes());
        let sum = checksum(out.as_slice());
        out.extend_from_slice(&sum.to_le_bytes());
        Ok(out)
    }
}

fn stored<T>(result: Result<T, coil::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Store(error)),
    }
}

#[derive(Clone, Copy)]
pub struct Config {
    pub account_leaves: u64,
    pub storage_leaves: u64,
    pub arena_bytes: usize,
    pub backing: PageBacking,
    pub eager_storage: bool,
    pub memo_bytes: usize,
    pub root_lanes: usize,
    pub grow_beside: bool,
    pub grow_leaves: u64,
    pub save_buffer_pages: usize,
    pub save_chunk_pages: usize,
    pub save_journal_bytes: usize,
}

impl Config {
    pub fn new() -> Config {
        Config {
            account_leaves: 16,
            storage_leaves: 8,
            arena_bytes: 1 << 30,
            backing: PageBacking::Transparent,
            eager_storage: true,
            memo_bytes: 768 << 20,
            root_lanes: 4,
            grow_beside: false,
            grow_leaves: 256,
            save_buffer_pages: 16_384,
            save_chunk_pages: 256,
            save_journal_bytes: 0,
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Stats {
    pub slots_refreshed: u64,
    pub leaves_scanned: u64,
    pub leaves_hashed: u64,
    pub nodes_hashed: u64,
    pub chain_recomputes: u64,
    pub fills: u64,
    pub collapses: u64,
    pub storage_tries: u64,
    pub memo_hits: u64,
    pub memo_misses: u64,
    pub storage_nanos: u64,
    pub account_nanos: u64,
    pub settle_nanos: u64,
    pub account_lanes: u64,
    pub storage_lanes: u64,
    pub refused: u64,
    pub grow_nanos: u64,
    pub grow_longest_nanos: u64,
    pub grows: u64,
    pub growing: u64,
}

impl Stats {
    pub(crate) fn count(&mut self, tally: &Tally) {
        self.slots_refreshed += tally.cells;
        self.leaves_scanned += tally.scanned;
        self.leaves_hashed += tally.leaves_hashed;
        self.nodes_hashed += tally.nodes_hashed;
        self.chain_recomputes += tally.rehung;
        self.memo_hits += tally.hits;
        self.memo_misses += tally.cells - tally.hits;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StorageBuild {
    pub tries: u64,
    pub tracked: u64,
}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub(crate) struct BatchMisses {
    pub storage: u64,
    pub early: u64,
    pub accounts: u64,
    pub split: u64,
}

pub struct PersistJob {
    prefix: Vec<u8>,
    basket: Arc<Basket>,
    side: Side,
    base: u64,
    file: usize,
    pages: usize,
    bytes: u64,
    sums: Vec<(u32, u64)>,
    done: Arc<AtomicU8>,
    fault: coil::io::Fault,
}

struct Release(Arc<Basket>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.drop_all();
    }
}

impl Drop for PersistJob {
    fn drop(&mut self) {
        self.basket.drop_all();
    }
}

impl PersistJob {
    pub fn pages(&self) -> usize {
        self.pages
    }

    pub fn page_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn most_held(&self) -> usize {
        self.basket.most()
    }

    pub fn waited_nanos(&self) -> u64 {
        self.basket.waited_nanos()
    }

    pub fn kept_early(&self) -> u64 {
        self.basket.kept_early()
    }

    pub fn run_then<F: FnOnce()>(&mut self, bytes_per_second: u64, hurry: &AtomicBool, lull: &Lull, before_it_counts: F) -> Result<usize, Error> {
        let release = Release(Arc::clone(&self.basket));
        let result = self.write(bytes_per_second, hurry, lull, before_it_counts);
        drop(release);
        result
    }

    #[cfg(test)]
    pub(crate) fn basket(&self) -> Arc<Basket> {
        Arc::clone(&self.basket)
    }

    fn write<F: FnOnce()>(&mut self, bytes_per_second: u64, hurry: &AtomicBool, lull: &Lull, before_it_counts: F) -> Result<usize, Error> {
        if self.fault.is_tripped() {
            return Err(Error::Corrupt);
        }
        let basket = Arc::clone(&self.basket);
        let prefix = self.prefix.clone();
        let mut spill = Spill::new(bytes_per_second, hurry, lull)?.pressed_by(basket.pressed());
        let sum = match self.side.form {
            Form::Whole { .. } => spilled(&prefix, PAGE_FILES[0], &mut spill, |spill, first| {
                spilled(&prefix, PAGE_FILES[1], spill, |spill, second| self.write_pages(spill, [first, second]))
            })?,
            Form::Patched { base_pages, end } => {
                let (sum, written) = spilled(&prefix, PATCH_FILE, &mut spill, |spill, fd| self.write_patches(spill, fd, end))?;
                self.bytes = written - end;
                self.side.form = Form::Patched { base_pages, end: written };
                sum
            }
        };
        if self.fault.is_tripped() {
            return Err(Error::Corrupt);
        }
        before_it_counts();
        let side = self.side.sealed(sum)?;
        let side = side.as_slice();
        let (head, _) = side.split_at_checked(side.len().min(PAGE)).ok_or(Error::Corrupt)?;
        let state_file = *STATE_FILES.get(self.file).ok_or(Error::Corrupt)?;
        spilled(&prefix, state_file, &mut spill, |spill, fd| {
            os(sys::file::ftruncate(fd, 0))?;
            spill.stream(fd, side, head.len())?;
            os(sys::file::ftruncate(fd, side.len() as u64))?;
            spill.settle(fd)?;
            spill.stream(fd, head, 0)?;
            os(sys::file::ftruncate(fd, side.len() as u64))
        })?;
        sync_parent(&prefix)?;
        self.done.store(1, std::sync::atomic::Ordering::Release);
        Ok(self.pages)
    }

    fn next_kept(&self) -> Result<Option<Kept>, Error> {
        if self.sums.len() == self.pages {
            return Ok(None);
        }
        match self.basket.take() {
            Some(kept) => Ok(Some(kept)),
            None if self.fault.is_tripped() => Err(Error::Corrupt),
            None => Err(Error::Poisoned),
        }
    }

    fn write_patches(&mut self, spill: &mut Spill, fd: i32, mut end: u64) -> Result<(u64, u64), Error> {
        let mut sum = self.base;
        let mut frame = Vec::with_capacity(PATCH_FRAME);
        frame.resize(patch::FRAME_HEADER, 0);
        while let Some(kept) = self.next_kept()? {
            let (pages, _) = kept.bytes.as_chunks::<PAGE>();
            for (index, id) in kept.pages.iter().enumerate() {
                let page = pages.get(index).ok_or(Error::Corrupt)?;
                let mask = *kept.masks.get(index).ok_or(Error::Corrupt)?;
                let len = patch::PATCH_HEADER + mask.count_ones() as usize * patch::PATCH_BYTES;
                if frame.len() + len > PATCH_FRAME {
                    end += write_patch_frame(spill, fd, frame.as_mut_slice(), end)?;
                    frame.truncate(patch::FRAME_HEADER);
                }
                patch::encode(&mut frame, *id, mask, page);
                sum ^= self.summed(*id, page);
            }
            self.basket.give_back(kept);
        }
        if frame.len() > patch::FRAME_HEADER {
            end += write_patch_frame(spill, fd, frame.as_mut_slice(), end)?;
        }
        Ok((sum, end))
    }

    fn write_pages(&mut self, spill: &mut Spill, fds: [i32; 2]) -> Result<u64, Error> {
        let mut sum = self.base;
        let mut targets: Vec<u8> = Vec::new();
        while let Some(kept) = self.next_kept()? {
            targets.clear();
            let (pages, _) = kept.bytes.as_chunks::<PAGE>();
            let body = kept.bytes.get(..kept.pages.len() * PAGE).ok_or(Error::Corrupt)?;
            for (index, id) in kept.pages.iter().enumerate() {
                sum ^= self.summed(*id, pages.get(index).ok_or(Error::Corrupt)?);
                let word = self.side.slots.get(*id as usize / 64).ok_or(Error::Corrupt)?;
                targets.push(((word >> (*id % 64)) & 1) as u8);
            }
            spill.runs(fds, body, &kept.pages, &targets)?;
            self.basket.give_back(kept);
        }
        self.bytes = (self.pages * PAGE) as u64;
        Ok(sum)
    }

    fn summed(&mut self, id: u32, page: &[u8; PAGE]) -> u64 {
        let fresh = coil::frontier::page_hash(id as usize, page);
        self.sums.push((id, fresh));
        fresh
    }
}

fn write_patch_frame(spill: &mut Spill, fd: i32, frame: &mut [u8], at: u64) -> Result<u64, Error> {
    let (head, data) = frame.split_at_mut_checked(patch::FRAME_HEADER).ok_or(Error::Corrupt)?;
    patch::seal(head.first_chunk_mut::<{patch::FRAME_HEADER}>().ok_or(Error::Corrupt)?, data);
    Ok(spill.block(fd, frame, at)? as u64)
}

fn replay_patches(prefix: &[u8], frontier: &mut Frontier, end: u64) -> Result<(), Error> {
    if end == 0 {
        return Ok(());
    }
    let fd = open_file(prefix, PATCH_FILE, O_RDONLY)?;
    let result = read_patches(fd, frontier, end);
    let _ = sys::file::close(fd);
    result
}

fn read_patches(fd: i32, frontier: &mut Frontier, end: u64) -> Result<(), Error> {
    let mut at = 0u64;
    let mut head = [0u8; patch::FRAME_HEADER];
    let mut data = Vec::new();
    while at < end {
        if stored(read_full(fd, &mut head, at))? != head.len() {
            return Err(Error::Corrupt);
        }
        let len = patch::frame_len(&head);
        if len == 0 || len > (PATCH_FRAME - patch::FRAME_HEADER) as u64 {
            return Err(Error::Corrupt);
        }
        let span = (len + patch::FRAME_HEADER as u64).div_ceil(PAGE as u64) * PAGE as u64;
        if span > end - at {
            return Err(Error::Corrupt);
        }
        data.resize(len as usize, 0u8);
        if stored(read_full(fd, data.as_mut_slice(), at + patch::FRAME_HEADER as u64))? != data.len() || !patch::sealed(&head, &data) {
            return Err(Error::Corrupt);
        }
        stored(frontier.patch_pages(&data))?;
        at += span;
    }
    Ok(())
}

fn sync_parent(prefix: &[u8]) -> Result<(), Error> {
    let mut name: Vec<u8> = match prefix.iter().rposition(|byte| *byte == b'/') {
        Some(0) => b"/".to_vec(),
        Some(at) => prefix.get(0..at).ok_or(Error::Corrupt)?.to_vec(),
        None => b".".to_vec(),
    };
    name.push(0);
    let fd = os(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0))?;
    let result = os(sys::file::fsync(fd));
    let _ = sys::file::close(fd);
    result
}

fn slots_extent(prefix: &[u8]) -> Result<u64, Error> {
    let mut extent = 0u64;
    for suffix in PAGE_FILES {
        if let Some(fd) = open_existing(prefix, suffix)? {
            let len = sysraw::file::size(fd);
            let _ = sys::file::close(fd);
            match len {
                Ok(len) => extent = extent.max(len),
                Err(errno) => return Err(Error::Store(coil::Error::Io(errno.0))),
            }
        }
    }
    Ok(extent)
}

fn spilled<T>(prefix: &[u8], suffix: &[u8], spill: &mut Spill, write: impl FnOnce(&mut Spill, i32) -> Result<T, Error>) -> Result<T, Error> {
    let fd = open_direct(path(prefix, suffix).as_slice())?;
    let result = write(spill, fd).and_then(|done| spill.settle(fd).map(|()| done));
    let _ = sys::file::close(fd);
    result
}

struct Saved {
    bytes: Vec<u8>,
    file: usize,
    epoch: u64,
}

impl Saved {
    fn read(prefix: &[u8], file: usize, suffix: &[u8]) -> Result<Option<Saved>, Error> {
        let Some(bytes) = read_file(prefix, suffix)? else { return Ok(None) };
        let epoch = epoch_of(bytes.as_slice());
        Ok(epoch.map(|epoch| Saved { bytes, file, epoch }))
    }

    fn newest(prefix: &[u8]) -> Result<Option<Saved>, Error> {
        let [first, second] = STATE_FILES;
        let (first, second) = (Saved::read(prefix, 0, first)?, Saved::read(prefix, 1, second)?);
        Ok(first.into_iter().chain(second).max_by_key(|saved| saved.epoch))
    }
}

fn epoch_of(bytes: &[u8]) -> Option<u64> {
    let (body, sum) = bytes.split_at_checked(bytes.len().checked_sub(8)?)?;
    if body.len() < SIDECAR_FIXED || checksum(body) != get_u64(sum, 0) {
        return None;
    }
    let tail = tail_bytes_of(get_u64(bytes, 0))?;
    if bytes.len() < SIDECAR_FIXED + tail {
        return None;
    }
    Some(get_u64(bytes, bytes.len() - SIDECAR_TAIL)).filter(|epoch| *epoch > 0)
}

pub struct RootState {
    pub(crate) config: Config,
    pub(crate) arena: Arena,
    pub(crate) workers: Workers,
    pub(crate) stats: Stats,
    #[cfg(test)]
    pub(crate) batch_misses: BatchMisses,
    pub(crate) accounts: TrieState,
    accounts_sign: Arc<AtomicU64>,
    version: Arc<AtomicU64>,
    pub(crate) storage: Table,
    shapes: Sheets,
    pub(crate) root: [u8; 32],
    pub(crate) block: u64,
    pub(crate) poisoned: bool,
    home: Vec<u8>,
    epoch: u64,
    state_file: usize,
    form: Form,
    saving: Option<Arc<AtomicU8>>,
}

impl RootState {
    pub fn empty(config: Config) -> Result<RootState, Error> {
        let frontier = stored(Frontier::new(config.arena_bytes, config.backing))?;
        Ok(RootState::around(config, frontier))
    }

    fn around(config: Config, frontier: Frontier) -> RootState {
        RootState {
            config,
            arena: Arena::new(frontier),
            workers: Workers::new(config.root_lanes, config.memo_bytes),
            stats: Stats::default(),
            #[cfg(test)]
            batch_misses: BatchMisses::default(),
            accounts: TrieState::untracked(),
            accounts_sign: Arc::new(AtomicU64::new(0)),
            version: Arc::new(AtomicU64::new(0)),
            storage: Table::new(),
            shapes: Sheets::new(coil::frontier::META_ENTRY),
            root: EMPTY_ROOT,
            block: 0,
            poisoned: false,
            home: Vec::new(),
            epoch: 0,
            state_file: 1,
            form: Form::Whole { pages: 0 },
            saving: None,
        }
    }

    pub fn build(store: &mut dyn Leaves, config: Config, block: u64) -> Result<RootState, Error> {
        let mut state = RootState::empty(config)?;
        if config.eager_storage {
            state.build_storage(store)?;
        }
        state.build_accounts(store, block)?;
        Ok(state)
    }

    pub(crate) fn check_fault(&self) -> Result<(), Error> {
        if self.arena.frontier.is_faulted() || self.storage.is_broken() || self.shapes.is_broken() || self.workers.is_broken() {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn frontier(&self) -> &Frontier {
        &self.arena.frontier
    }

    #[cfg(test)]
    pub(crate) fn frontier_mut(&mut self) -> &mut Frontier {
        &mut self.arena.frontier
    }

    pub(crate) fn track_accounts(&mut self, state: TrieState) {
        self.accounts = state;
        let packed = if state.depth > 0 { self.arena.frontier.place(state.id).pack() } else { 0 };
        self.accounts_sign.store(packed, std::sync::atomic::Ordering::Release);
    }

    pub fn lookout(&self) -> Lookout {
        Lookout::new(self.arena.frontier.window(), Signs::of(self.storage.rows()), Arc::clone(&self.accounts_sign), Arc::clone(&self.version))
    }

    pub fn keep_olds(&mut self) {
        self.arena.olds.get_or_insert_default();
    }

    pub fn take_olds(&mut self) -> Olds {
        let list = self.arena.olds.as_mut().map_or(Vec::new(), std::mem::take);
        Olds { version: self.version.load(std::sync::atomic::Ordering::Relaxed), list }
    }

    pub(crate) fn turn_version(&self) {
        if self.arena.olds.is_some() {
            self.version.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn block(&self) -> u64 {
        self.block
    }

    pub fn account_trie(&self) -> TrieState {
        self.accounts
    }

    pub fn storage_trie(&self, account_key: &[u8; 32]) -> Option<TrieState> {
        self.storage.get(account_key)
    }

    pub fn tracked_storage_tries(&self) -> usize {
        self.storage.len()
    }

    pub fn arena_used(&self) -> usize {
        self.arena.frontier.used()
    }

    pub fn arena_limit(&self) -> usize {
        self.arena.frontier.capacity()
    }

    pub fn merge_pages(&mut self, breath: std::time::Duration) {
        self.arena.frontier.merge_pages(breath);
    }

    pub fn merged_pages(&self) -> (usize, usize) {
        self.arena.frontier.merged_pages()
    }

    pub fn stats(&self) -> Stats {
        Stats { growing: self.arena.growths.len() as u64, ..self.stats }
    }

    pub fn growing(&self) -> usize {
        self.arena.growths.len()
    }

    #[cfg(test)]
    pub(crate) fn slot_of(&self, page: usize) -> usize {
        self.arena.frontier.slot(page)
    }

    #[cfg(test)]
    pub(crate) fn entries(&self, state: TrieState) -> Vec<(u8, [u8; 32])> {
        let mut out = Vec::new();
        let mut level = 0usize;
        while level <= state.depth && state.depth > 0 {
            let mut index = 0usize;
            while index < 1usize << (4 * level) as u32 {
                let (tag, bytes) = self.arena.frontier.get(state.id, level, index);
                let mut reference = [0u8; 32];
                reference.copy_from_slice(bytes);
                out.push((tag, reference));
                index += 1;
            }
            level += 1;
        }
        out
    }

    pub fn reset_stats(&mut self) {
        self.stats = Stats::default();
    }

    pub fn warm_storage(&mut self, store: &mut dyn Leaves, account_key: &[u8; 32]) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        let root = self.root_of_trie::<U256>(store, account_key)?;
        self.check_fault()?;
        Ok(root)
    }

    pub(crate) fn begin(&mut self) -> Result<(), Error> {
        self.check_fault()?;
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        self.arena.settle_notes();
        self.check_fault()
    }

    pub fn apply(&mut self, store: &mut dyn Leaves, changes: &mut ChangeSet, block: u64) -> Result<[u8; 32], Error> {
        self.begin()?;
        self.turn_version();
        self.poisoned = true;
        store.spell_out_renewed(changes).map_err(Error::Store)?;
        changes.seal().ok_or(Error::InvalidChange)?;
        let root = self.apply_sealed(store, changes)?;
        self.check_fault()?;
        self.arrive(root, block);
        Ok(root)
    }

    pub(crate) fn arrive(&mut self, root: [u8; 32], block: u64) {
        if block < self.block {
            if let Some(olds) = self.arena.olds.as_mut() {
                olds.clear();
            }
        }
        self.root = root;
        self.block = block;
        self.poisoned = false;
    }

    pub fn ready(&self) {
        self.workers.ready();
    }

    pub fn rest(&mut self) {
        self.workers.shelves.trim();
    }

    fn note_shapes(&mut self) {
        while self.shapes.rows() < self.arena.frontier.tries() {
            let trie = self.shapes.rows();
            if !self.shapes.write(trie, &self.arena.frontier.shape_line(trie)) {
                self.arena.frontier.trip_fault();
                break;
            }
        }
    }

    fn side(&mut self) -> Side {
        self.note_shapes();
        let table = self.storage.lines();
        let mut free: Vec<u8> = Vec::with_capacity((self.arena.free.iter().map(|list| list.len()).sum::<usize>() + self.arena.growths.len()) * FREE_ENTRY);
        for (depth, list) in self.arena.free.iter().enumerate() {
            for id in list.iter() {
                free.extend_from_slice(&((depth as u64) << 32 | *id as u64).to_le_bytes());
            }
        }
        for growth in self.arena.growths.iter() {
            free.extend_from_slice(&((growth.depth as u64 + 1) << 32 | growth.to as u64).to_le_bytes());
        }
        let fixed = encode_sidecar_fixed(
            self.form.magic(),
            self.block,
            &self.root,
            self.config.account_leaves,
            self.config.storage_leaves,
            self.accounts.depth as u64,
            self.accounts.id as u64,
            self.accounts.count,
            table.rows() as u64,
            (free.len() / FREE_ENTRY) as u64,
            self.arena.frontier.used() as u64,
            self.arena.frontier.tries() as u64,
        );
        let slots = self.arena.frontier.slots_now();
        Side { form: self.form, fixed, table, free, shapes: self.shapes.clone(), slots, epoch: self.epoch }
    }

    pub fn persist(&mut self, prefix: &[u8]) -> Result<usize, Error> {
        let mut job = self.persist_begin(prefix)?;
        let hurry = AtomicBool::new(false);
        let lull = Lull::new();
        let written = std::thread::scope(|scope| {
            let Ok(writer) = std::thread::Builder::new().name("rootd-persist".into()).spawn_scoped(scope, || job.run_then(0, &hurry, &lull, || {})) else {
                return Err(Error::Poisoned);
            };
            self.arena.frontier.keep_some(0, 0, true);
            writer.join().unwrap_or(Err(Error::Poisoned))
        });
        let settled = self.persist_settle(job);
        let pages = written?;
        settled?;
        Ok(pages)
    }

    pub fn persisting(&self) -> bool {
        self.saving.is_some()
    }

    pub fn persist_begin(&mut self, prefix: &[u8]) -> Result<PersistJob, Error> {
        self.check_fault()?;
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let result = self.persist_image(prefix);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn persist_step(&mut self, most: usize) -> usize {
        let reserve = self.config.save_buffer_pages / self.config.save_chunk_pages.max(1) / 2;
        self.arena.frontier.keep_some(most, reserve, false)
    }

    pub fn persist_hand_over(&mut self) {
        self.arena.frontier.keep_some(0, 0, true);
    }

    pub fn persist_settle(&mut self, job: PersistJob) -> Result<(), Error> {
        self.check_fault()?;
        let whole = self.saving.take().is_some_and(|done| Arc::ptr_eq(&done, &job.done)) && job.done.load(std::sync::atomic::Ordering::Acquire) == 1;
        if !whole {
            self.poisoned = true;
            return Err(Error::Poisoned);
        }
        self.arena.frontier.keep_some(0, 0, true);
        self.check_fault()?;
        let pages: Vec<u32> = job.sums.iter().map(|held| held.0).collect();
        let fresh: Vec<u64> = job.sums.iter().map(|held| held.1).collect();
        self.arena.frontier.resealed(pages.as_slice(), fresh.as_slice());
        self.check_fault()?;
        self.form = job.side.form;
        Ok(())
    }

    fn persist_image(&mut self, prefix: &[u8]) -> Result<PersistJob, Error> {
        if self.saving.is_some() || self.arena.frontier.keeping() {
            return Err(Error::Poisoned);
        }
        let page = coil::frontier::PAGE;
        let mut pages: Vec<u32> = self.arena.frontier.take_touched();
        let mut moved = true;
        let new_home = self.epoch == 0 || self.home.as_slice() != prefix;
        if new_home {
            match Saved::newest(prefix)? {
                Some(saved) => {
                    let layout = parse_resume_layout(saved.bytes.as_slice()).ok_or(Error::Corrupt)?;
                    let slots = saved.bytes.get(layout.slots_at..layout.slots_end).ok_or(Error::Corrupt)?;
                    self.arena.frontier.adopt_slots(slots);
                    self.epoch = saved.epoch;
                    self.state_file = saved.file;
                }
                None => {
                    self.arena.frontier.adopt_slots(&[]);
                    self.epoch = 0;
                    self.state_file = 1;
                    moved = false;
                }
            }
            self.arena.frontier.written_up_to((slots_extent(prefix)? as usize + page - 1) / page);
            self.home = prefix.to_vec();
            pages = (0..self.arena.frontier.pages_in_use() as u32).collect();
        }
        let budget = self.config.save_journal_bytes.min(SAVE_JOURNAL_BYTES);
        let frontier = &mut self.arena.frontier;
        let estimate = frontier.patch_bytes(pages.as_slice());
        let frame_overhead = (estimate / (PATCH_FRAME - 2 * PAGE) + 1) * 2 * PAGE;
        let patching = !new_home && budget > 0 && self.form.end() + (estimate + frame_overhead) as u64 <= budget as u64;
        self.form = if patching {
            self.form.patched()
        } else {
            pages = frontier.compact_patches(pages);
            if moved {
                frontier.flip_slots(pages.as_slice());
            }
            Form::Whole { pages: frontier.pages_in_use() }
        };
        if budget > 0 {
            frontier.track_patches();
        }
        self.epoch += 1;
        self.state_file = 1 - self.state_file;
        let side = self.side();
        let base = self.arena.frontier.sum_without(pages.as_slice());
        let chunk = self.config.save_chunk_pages.max(1);
        let basket = Basket::new(self.config.save_buffer_pages / chunk, chunk);
        self.arena.frontier.keep_image(pages.as_slice(), Arc::clone(&basket), patching);
        self.check_fault()?;
        let done = Arc::new(AtomicU8::new(0));
        self.saving = Some(Arc::clone(&done));
        Ok(PersistJob { prefix: prefix.to_vec(), basket, side, base, file: self.state_file, pages: pages.len(), bytes: 0, sums: Vec::with_capacity(pages.len()), done, fault: self.arena.frontier.fault() })
    }

    pub fn persisted_block(prefix: &[u8]) -> Result<Option<u64>, Error> {
        Ok(Saved::newest(prefix)?.map(|saved| get_u64(saved.bytes.as_slice(), 8)))
    }

    pub fn resume(prefix: &[u8], config: Config) -> Result<RootState, Error> {
        let Saved { bytes, file, epoch } = Saved::newest(prefix)?.ok_or(Error::Corrupt)?;
        let layout = parse_resume_layout(bytes.as_slice()).ok_or(Error::Corrupt)?;
        let meta = bytes.get(layout.meta_at..layout.slots_at).ok_or(Error::Corrupt)?;
        let slots = bytes.get(layout.slots_at..layout.slots_end).ok_or(Error::Corrupt)?;
        let first = open_file(prefix, PAGE_FILES[0], O_RDONLY)?;
        let second = match open_existing(prefix, PAGE_FILES[1]) {
            Ok(Some(fd)) => fd,
            Ok(None) => first,
            Err(error) => {
                let _ = sys::file::close(first);
                return Err(error);
            }
        };
        let frontier = Frontier::from_base(meta, [first, second], slots, config.arena_bytes, config.backing, layout.form.base_pages());
        let _ = sys::file::close(first);
        if second != first {
            let _ = sys::file::close(second);
        }
        let mut frontier = stored(frontier)?;
        replay_patches(prefix, &mut frontier, layout.form.end())?;
        stored(frontier.verify_patches(layout.frontier_sum))?;
        if config.save_journal_bytes > 0 {
            frontier.track_patches();
        }
        let mut state = RootState::from_sidecar(bytes.as_slice(), frontier, config)?;
        state.form = layout.form;
        state.home = prefix.to_vec();
        state.epoch = epoch;
        state.state_file = file;
        Ok(state)
    }

    fn from_sidecar(bytes: &[u8], frontier: Frontier, config: Config) -> Result<RootState, Error> {
        if bytes.len() < SIDECAR_FIXED {
            return Err(Error::Corrupt);
        }
        let block = get_u64(bytes, 8);
        if frontier.used() as u64 != get_u64(bytes, 104) || frontier.tries() as u64 != get_u64(bytes, 112) {
            return Err(Error::Corrupt);
        }
        let mut state = RootState::around(config, frontier);
        state.block = block;
        state.root = *bytes.get(16..48).and_then(|s| s.first_chunk::<32>()).ok_or(Error::Corrupt)?;
        let tries = state.arena.frontier.tries() as u64;
        state.accounts = TrieState {
            depth: get_u64(bytes, 64) as usize,
            id: get_u64(bytes, 72) as u32,
            count: get_u64(bytes, 80),
        };
        if state.accounts.depth > 0 && !state.owns(state.accounts.depth, state.accounts.id as u64, tries) {
            return Err(Error::Corrupt);
        }
        state.track_accounts(state.accounts);
        let table_count = usize::try_from(get_u64(bytes, 88)).map_err(|_| Error::Corrupt)?;
        let free_count = usize::try_from(get_u64(bytes, 96)).map_err(|_| Error::Corrupt)?;
        let table_bytes = table_count.checked_mul(TABLE_ENTRY).ok_or(Error::Corrupt)?;
        let free_bytes = free_count.checked_mul(FREE_ENTRY).ok_or(Error::Corrupt)?;
        let end = SIDECAR_FIXED.checked_add(table_bytes).and_then(|n| n.checked_add(free_bytes)).ok_or(Error::Corrupt)?;
        if end > bytes.len() {
            return Err(Error::Corrupt);
        }
        let mut at = SIDECAR_FIXED;
        let mut index = 0usize;
        while index < table_count {
            let key = *bytes.get(at..at + 32).and_then(|s| s.first_chunk::<32>()).ok_or(Error::Corrupt)?;
            let packed = get_u64(bytes, at + 32);
            let depth = (packed >> 32) as usize;
            let id = packed & 0xffff_ffff;
            if packed == 0 {
                at += TABLE_ENTRY;
                index += 1;
                continue;
            }
            if depth == 0 || !state.owns(depth, id, tries) {
                return Err(Error::Corrupt);
            }
            if !state.storage.put(&key, TrieState { depth, id: id as u32, count: get_u64(bytes, at + 40) }, state.arena.frontier.place(id as u32)) {
                return Err(Error::Corrupt);
            }
            at += TABLE_ENTRY;
            index += 1;
        }
        index = 0;
        while index < free_count {
            let packed = get_u64(bytes, at);
            let depth = (packed >> 32) as usize;
            let id = packed & 0xffff_ffff;
            if depth == 0 || !state.owns(depth, id, tries) {
                return Err(Error::Corrupt);
            }
            state.arena.free.get_mut(depth).ok_or(Error::Corrupt)?.push(id as u32);
            at += FREE_ENTRY;
            index += 1;
        }
        state.note_shapes();
        Ok(state)
    }

    fn owns(&self, depth: usize, id: u64, tries: u64) -> bool {
        depth <= MAX_DEPTH && id < tries && self.arena.frontier.depth(id as u32) == depth
    }
}
