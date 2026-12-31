use crate::page;
use crate::pool::Pool;
use crate::segment::{self, Layout, Segment};
use crate::codec::{PAGE_SIZE, wide_sum};
use ::record::codec::{push_u32, push_u64};
pub use ::record::sieve::Ticket;
use ::record::sieve::{self, IMAGE_ENTRY, IMAGE_FIXED, Image};
use crate::io::{Error, io, path, read_full, write_all};
use keyed::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;
use sys::numbers::{AT_FDCWD, EIO, ENOENT, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};

pub const ACCOUNTS: [u8; 32] = [0xff; 32];
const LEAST_BITS: u64 = 8;
const MOST_BITS: u64 = 12;
const SMALL_SHARE: usize = 64;
const WINDOW: u32 = 1 << 16;
const SAMPLED: u32 = 16;
const FRESH_WINDOW: u32 = 4096;
const STRAYS_ALLOWED: u32 = 256;
const IMAGE_LANES: usize = 8;

fn zeroed_words(count: usize) -> Vec<AtomicU32> {
    let mut plain = std::mem::ManuallyDrop::new(vec![0u32; count]);
    unsafe { Vec::from_raw_parts(plain.as_mut_ptr() as *mut AtomicU32, plain.len(), plain.capacity()) }
}

pub struct Filter {
    words: Arc<Vec<AtomicU32>>,
    blocks: u64,
    fresh: u32,
    strays: u32,
    spared: AtomicU32,
    avoided: AtomicU32,
    saved: Option<u64>,
    copying: bool,
    notes: Vec<(u64, u32)>,
}

impl Filter {
    pub fn of_bytes(bytes: usize) -> Filter {
        Filter::zeroed((bytes / 32).max(1) as u64)
    }

    pub fn spared(&self) -> u32 {
        self.spared.load(Ordering::Relaxed).saturating_mul(SAMPLED)
    }

    fn credit(&self, reads: u32) {
        self.spared.store(reads.div_ceil(SAMPLED), Ordering::Relaxed);
    }

    pub fn bytes(&self) -> usize {
        self.words.len() * 4
    }

    fn zeroed(blocks: u64) -> Filter {
        Filter { words: Arc::new(zeroed_words(blocks as usize * 8)), blocks, fresh: 0, strays: 0, spared: AtomicU32::new(0), avoided: AtomicU32::new(0), saved: None, copying: false, notes: Vec::new() }
    }

    fn raw(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.words.as_ptr() as *const u8, self.words.len() * 4) }
    }

    fn raw_mut(&mut self) -> Result<&mut [u8], Error> {
        let words = Arc::get_mut(&mut self.words).ok_or(Error::Lent)?;
        Ok(unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, words.len() * 4) })
    }

    pub fn insert(&mut self, key: &[u8; 32]) -> bool {
        self.admit(Ticket::of(key))
    }

    pub fn admit(&mut self, ticket: Ticket) -> bool {
        self.mark(ticket.block(self.blocks) * 8, ticket.mix)
    }

    #[inline]
    fn mark(&mut self, at: usize, mix: u32) -> bool {
        let Some(changed) = self.mark_bits(at, mix) else {
            return false;
        };
        if changed && (self.saved.is_some() || self.copying) {
            self.notes.push((at as u64, mix));
        }
        true
    }

    #[inline]
    fn mark_bits(&self, at: usize, mix: u32) -> Option<bool> {
        let block = self.words.get(at..)?.first_chunk::<8>()?;
        let mut changed = false;
        for (lane, word) in block.iter().enumerate() {
            let old = word.load(Ordering::Relaxed);
            let bits = old | sieve::lane_mask(lane, mix);
            changed |= bits != old;
            word.store(bits, Ordering::Relaxed);
        }
        Some(changed)
    }

    #[inline]
    pub fn contains(&self, key: &[u8; 32]) -> bool {
        let ticket = Ticket::of(key);
        let at = ticket.block(self.blocks) * 8;
        let Some(block) = self.words.get(at..).and_then(|tail| tail.first_chunk::<8>()) else { return true };
        block.iter().enumerate().all(|(lane, word)| word.load(Ordering::Relaxed) & sieve::lane_mask(lane, ticket.mix) != 0)
    }

    fn needs_copy(&self) -> bool {
        self.saved.is_none() || self.notes.len() > (self.bytes() / 96).max(1024)
    }

    fn crowded_by(&mut self, key: &[u8; 32]) -> bool {
        self.strays += self.contains(key) as u32;
        self.fresh += 1;
        if self.fresh < FRESH_WINDOW {
            return false;
        }
        let crowded = self.strays >= STRAYS_ALLOWED;
        self.fresh = 0;
        self.strays = 0;
        crowded
    }
}

const SOWING: usize = 16;
const READ_PAGES: usize = 512;
const GAP_PAGES: usize = 8;
const READERS: usize = 4;
pub const SCAN_PAGES: u64 = 1 << 20;
const SCAN_ACCOUNTS: usize = 256;
const PAGES_PER_TRY: u64 = 256;

pub struct Sower {
    filter: Filter,
    waiting: [(usize, u32); SOWING],
    count: usize,
    broken: bool,
}

impl Sower {
    pub fn new(filter: Filter) -> Sower {
        Sower { filter, waiting: [(0, 0); SOWING], count: 0, broken: false }
    }

    #[inline]
    pub fn sow(&mut self, ticket: Ticket) {
        let place = self.count % SOWING;
        let Some(slot) = self.waiting.get_mut(place) else {
            self.broken = true;
            return;
        };
        if self.count >= SOWING {
            let (at, mix) = *slot;
            if !self.filter.mark(at, mix) {
                self.broken = true;
            }
        }
        let at = ticket.block(self.filter.blocks) * 8;
        if let Some(word) = self.filter.words.get(at) {
            crate::approach::touch(word);
        }
        *slot = (at, ticket.mix);
        self.count += 1;
    }

    pub(crate) fn page(&mut self, bytes: &[u8]) -> Result<(), Error> {
        for entry in 0..page::count(bytes) {
            self.sow(Ticket::suffix(page::key_at(bytes, entry)).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?);
        }
        Ok(())
    }

    pub fn bytes(&self) -> usize {
        self.filter.bytes()
    }

    pub fn finish(mut self) -> Option<Filter> {
        for &(at, mix) in self.waiting.iter().take(self.count.min(SOWING)) {
            if !self.filter.mark(at, mix) {
                self.broken = true;
            }
        }
        if self.broken { None } else { Some(self.filter) }
    }
}

struct Piece {
    fd: i32,
    place: u64,
    id: u64,
    bucket: u64,
    count: usize,
    scan: usize,
    size: u8,
    kind: u8,
}

struct Span {
    pages: usize,
    first: usize,
    end: usize,
}

struct Yield {
    tickets: Vec<Ticket>,
    shares: Vec<(usize, usize)>,
    again: Vec<(usize, u8, u64)>,
    disk: Vec<(usize, u64)>,
}

pub(crate) struct Scan {
    pub account: [u8; 32],
    pub sower: Sower,
    pub again: Vec<(u8, u64)>,
    pub pages: usize,
    pub disk: u64,
    pub whole: bool,
    kind: u8,
    left: Vec<(Layout, u64, u64)>,
    pieces: Vec<Piece>,
}

impl Scan {
    pub fn new(segment: &Segment, account: &[u8; 32], filter: Filter) -> Scan {
        Scan { account: *account, sower: Sower::new(filter), again: Vec::new(), pages: 0, disk: 0, whole: false, kind: segment.kind, left: segment.spans(), pieces: Vec::new() }
    }

    pub fn covered(&self) -> bool {
        self.left.is_empty()
    }

    pub fn cover(&mut self, pool: &Pool, most: u64) -> Result<u64, Error> {
        let mut pages = 0u64;
        while pages < most {
            let Some((layout, first, end)) = self.left.pop() else { break };
            let until = end.min(first.saturating_add(most - pages));
            if until < end {
                self.left.push((layout, until, end));
            }
            self.cover_run(pool, layout, first, until)?;
            pages += until - first;
        }
        self.pages += pages as usize;
        Ok(pages)
    }

    fn cover_run(&mut self, pool: &Pool, layout: Layout, first: u64, end: u64) -> Result<(), Error> {
        for bucket in first..end {
            let id = layout.base + bucket;
            pool.call(id + SOWING as u64);
            if let Some(frame) = pool.unsaved(id) {
                let bytes = pool.page(frame);
                if belongs(bytes, layout.kind, layout.skip()) {
                    self.sower.page(bytes)?;
                }
                if !belongs(bytes, layout.kind, layout.skip()) || page::next(bytes) != 0 {
                    self.again.push((layout.size, bucket));
                }
                continue;
            }
            let Some((fd, place)) = pool.source(id) else {
                self.again.push((layout.size, bucket));
                continue;
            };
            match self.pieces.last_mut() {
                Some(piece) if piece.count < READ_PAGES && piece.fd == fd && piece.size == layout.size && piece.bucket + piece.count as u64 == bucket && piece.place + (piece.count * PAGE_SIZE) as u64 == place => piece.count += 1,
                _ => self.pieces.push(Piece { fd, place, id, bucket, count: 1, scan: 0, size: layout.size, kind: layout.kind }),
            }
        }
        Ok(())
    }
}

pub(crate) fn belongs(bytes: &[u8], kind: u8, skip: usize) -> bool {
    page::kind(bytes) == kind && page::skip(bytes) == skip
}

fn spans_of(pieces: &[Piece]) -> Result<Vec<Span>, Error> {
    let mut spans: Vec<Span> = Vec::new();
    for (index, piece) in pieces.iter().enumerate() {
        if let Some(span) = spans.last_mut() {
            let from = pieces.get(span.first).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?;
            let reach = ((piece.place - if piece.fd == from.fd { from.place } else { piece.place }) as usize) / PAGE_SIZE;
            if piece.fd == from.fd && reach <= span.pages + GAP_PAGES && reach + piece.count <= READ_PAGES {
                span.pages = span.pages.max(reach + piece.count);
                span.end = index + 1;
                continue;
            }
        }
        spans.push(Span { pages: piece.count, first: index, end: index + 1 });
    }
    Ok(spans)
}

fn glean(pieces: &[Piece], span: &Span, room: &mut [u8]) -> Result<Yield, Error> {
    let from = pieces.get(span.first).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?;
    let bytes = room.get_mut(..span.pages * PAGE_SIZE).ok_or(Error::TooLarge)?;
    let got = read_full(from.fd, bytes, from.place)?;
    if let Some(tail) = bytes.get_mut(got..) {
        tail.fill(0);
    }
    let mut found = Yield { tickets: Vec::with_capacity(span.pages * 80), shares: Vec::new(), again: Vec::new(), disk: Vec::new() };
    let mut charged = 0usize;
    let read = got.div_ceil(PAGE_SIZE);
    for piece in pieces.get(span.first..span.end).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?.iter() {
        let at = (piece.place - from.place) as usize;
        let end = (at / PAGE_SIZE + piece.count).min(read);
        found.disk.push((piece.scan, end.saturating_sub(charged) as u64));
        charged = charged.max(end);
        let slice = bytes.get(at..at + piece.count * PAGE_SIZE).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?;
        for (index, page) in slice.chunks_exact(PAGE_SIZE).enumerate() {
            let sound = page::verify(page, piece.id + index as u64) && belongs(page, piece.kind, segment::skip(piece.size));
            if sound {
                page::check_entries(page).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?;
                for entry in 0..page::count(page) {
                    found.tickets.push(Ticket::suffix(page::key_at(page, entry)).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?);
                }
            }
            if !sound || page::next(page) != 0 {
                found.again.push((piece.scan, piece.size, piece.bucket + index as u64));
            }
        }
        match found.shares.last_mut() {
            Some((scan, end)) if *scan == piece.scan => *end = found.tickets.len(),
            _ => found.shares.push((piece.scan, found.tickets.len())),
        }
    }
    Ok(found)
}

fn reader(pieces: &[Piece], spans: &[Span], next: &AtomicUsize, stop: &AtomicBool, out: SyncSender<Result<Yield, Error>>) {
    let mut room = vec![0u8; (READ_PAGES + 1) * PAGE_SIZE];
    let offset = (PAGE_SIZE - room.as_ptr() as usize % PAGE_SIZE) % PAGE_SIZE;
    while !stop.load(Ordering::Acquire) {
        let Some(span) = spans.get(next.fetch_add(1, Ordering::Relaxed)) else { return };
        let Some(aligned) = room.get_mut(offset..) else {
            let _ = out.send(Err(Error::TooLarge));
            return;
        };
        let found = glean(pieces, span, aligned);
        let failed = found.is_err();
        if out.send(found).is_err() || failed {
            return;
        }
    }
}

pub(crate) fn scan_all(mut scans: Vec<Scan>, stop: &AtomicBool) -> Result<Vec<Scan>, Error> {
    let mut pieces: Vec<Piece> = Vec::new();
    for (index, scan) in scans.iter_mut().enumerate() {
        pieces.extend(std::mem::take(&mut scan.pieces).into_iter().map(|piece| Piece { scan: index, ..piece }));
    }
    pieces.sort_unstable_by_key(|piece| (piece.fd, piece.place));
    let spans = spans_of(pieces.as_slice())?;
    let next = AtomicUsize::new(0);
    let read = std::thread::scope(|scope| -> Result<usize, Error> {
        let (sender, receiver) = sync_channel(READERS * 2);
        let mut spawned = 0usize;
        for _ in 0..READERS.min(spans.len()) {
            let (sender, pieces, spans, next) = (sender.clone(), pieces.as_slice(), spans.as_slice(), &next);
            if std::thread::Builder::new().name("sieve".to_string()).spawn_scoped(scope, move || reader(pieces, spans, next, stop, sender)).is_ok() {
                spawned += 1;
            }
        }
        if spawned == 0 && !spans.is_empty() {
            reader(pieces.as_slice(), spans.as_slice(), &next, stop, sender);
        } else {
            drop(sender);
        }
        let mut read = 0usize;
        for found in receiver {
            let found = found?;
            let mut from = 0usize;
            for &(scan, end) in found.shares.iter() {
                let Some(slice) = found.tickets.get(from..end) else { return Err(Error::Corrupt(crate::io::CORRUPT_PAGE)) };
                let Some(target) = scans.get_mut(scan) else { return Err(Error::Corrupt(crate::io::CORRUPT_PAGE)) };
                for ticket in slice.iter() {
                    target.sower.sow(*ticket);
                }
                from = end;
            }
            for (scan, pages) in found.disk {
                scans.get_mut(scan).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?.disk += pages;
            }
            for (scan, size, bucket) in found.again {
                scans.get_mut(scan).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?.again.push((size, bucket));
            }
            read += 1;
        }
        Ok(read)
    })?;
    for scan in scans.iter_mut() {
        scan.whole = read == spans.len();
    }
    Ok(scans)
}

pub(crate) struct Sift {
    handle: JoinHandle<Result<Vec<Scan>, Error>>,
    stop: Arc<AtomicBool>,
}

impl Sift {
    pub fn start(scans: Vec<Scan>) -> Result<Sift, Error> {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&stop);
        let handle = std::thread::Builder::new().name("sift".to_string()).spawn(move || scan_all(scans, &seen)).map_err(|_| Error::Io(EIO))?;
        Ok(Sift { handle, stop })
    }

    pub fn finished(&self) -> bool {
        self.handle.is_finished()
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub fn join(self) -> Result<Vec<Scan>, Error> {
        self.handle.join().map_err(|_| Error::Io(EIO))?
    }
}

pub(crate) fn tries_for(pages: u64) -> usize {
    (pages.div_ceil(PAGES_PER_TRY) as usize).min(SCAN_ACCOUNTS)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SieveStats {
    pub filters: u64,
    pub bytes: u64,
    pub answered: u64,
    pub built: u64,
    pub dropped: u64,
    pub refused: u64,
    pub evicted: u64,
    pub pages: u64,
    pub read_pages: u64,
    pub scan_used: u64,
    pub scan_cancelled: u64,
    pub scan_interrupted: u64,
    pub scan_outgrown: u64,
    pub scan_rejected: u64,
    pub scan_cost: u64,
    pub scan_scrubbed: u64,
    pub avoided: u64,
}

#[derive(Clone, Copy, Default)]
pub struct ScanStats {
    pub pages: u64,
    pub used: u64,
    pub discarded: u64,
    pub spared: u64,
}

pub type Filters = HashMap<[u8; 32], Filter>;

pub fn rules_out<F: FnOnce() -> bool>(filters: &Filters, account: &[u8; 32], slot: &[u8; 32], away: F) -> bool {
    match filters.get(account) {
        Some(filter) if !filter.contains(slot) => {
            if slot[31] as u32 % SAMPLED == 0 && away() {
                filter.spared.fetch_add(1, Ordering::Relaxed);
                filter.avoided.fetch_add(1, Ordering::Relaxed);
            }
            true
        }
        _ => false,
    }
}

pub struct Sieve {
    pub budget: usize,
    pub answering: bool,
    used: usize,
    filters: Filters,
    riding: Filters,
    scanning: HashMap<[u8; 32], Vec<Ticket>>,
    heat: HashMap<[u8; 32], u32>,
    floor: u32,
    ready: Vec<[u8; 32]>,
    outgrown: Vec<[u8; 32]>,
    refused: HashSet<[u8; 32]>,
    warmed: u32,
    pub stats: SieveStats,
    scan_stats: HashMap<[u8; 32], ScanStats>,
    copier: Option<FilterCopy>,
    prefix: Vec<u8>,
    copyable: bool,
}

impl Sieve {
    pub fn new(budget: usize, floor: u32) -> Sieve {
        Sieve {
            budget,
            answering: true,
            used: 0,
            filters: HashMap::default(),
            riding: HashMap::default(),
            scanning: HashMap::default(),
            heat: HashMap::default(),
            floor: if floor == 0 { 1 } else { floor },
            ready: Vec::new(),
            outgrown: Vec::new(),
            refused: HashSet::default(),
            warmed: 0,
            stats: SieveStats { filters: 0, bytes: 0, answered: 0, built: 0, dropped: 0, refused: 0, evicted: 0, pages: 0, read_pages: 0, scan_used: 0, scan_cancelled: 0, scan_interrupted: 0, scan_outgrown: 0, scan_rejected: 0, scan_cost: 0, scan_scrubbed: 0, avoided: 0 },
            scan_stats: HashMap::default(),
            copier: None,
            prefix: Vec::new(),
            copyable: false,
        }
    }

    pub fn absent<F: FnOnce() -> bool>(&self, account: &[u8; 32], slot: &[u8; 32], away: F) -> bool {
        self.answering && rules_out(&self.filters, account, slot, away)
    }

    pub fn bytes_for(&self, keys: u64) -> usize {
        let blocks = |bits: u64| (keys * bits).div_ceil(256).max(1) as usize * 32;
        blocks(LEAST_BITS).max(blocks(MOST_BITS).min(self.budget / SMALL_SHARE))
    }

    pub fn lend(&mut self) -> Filters {
        std::mem::take(&mut self.filters)
    }

    pub fn recall(&mut self, filters: Filters) {
        self.filters = filters;
    }

    pub fn follows(&self, account: &[u8; 32]) -> bool {
        self.filters.contains_key(account) || self.riding.contains_key(account) || self.scanning.contains_key(account)
    }

    pub fn insert(&mut self, account: &[u8; 32], slot: &[u8; 32], fresh: bool) {
        let mut drop_filter = false;
        if let Some(filter) = self.filters.get_mut(account) {
            let crowded = fresh && filter.crowded_by(slot);
            if !filter.insert(slot) {
                drop_filter = true;
            } else {
                self.copyable |= filter.saved.is_some() && filter.needs_copy();
                if crowded {
                    self.outgrow(account);
                }
            }
        }
        if drop_filter {
            if self.take(account).is_some() {
                self.stats.dropped += 1;
            }
        }
        let mut drop_riding = false;
        if let Some(filter) = self.riding.get_mut(account) {
            if !filter.insert(slot) {
                drop_riding = true;
            }
        }
        if drop_riding {
            self.riding.remove(account);
        }
        if let Some(notes) = self.scanning.get_mut(account) {
            notes.push(Ticket::of(slot));
        }
    }

    pub fn outgrow(&mut self, account: &[u8; 32]) {
        if !self.outgrown.contains(account) {
            self.outgrown.push(*account);
        }
    }

    pub fn drop_account(&mut self, account: &[u8; 32]) {
        if self.take(account).is_some() {
            self.stats.dropped += 1;
        }
        self.cancel(account);
    }

    fn take(&mut self, account: &[u8; 32]) -> Option<Filter> {
        let filter = self.filters.remove(account)?;
        self.remove_copy(account, &filter);
        self.credit_retired(account, &filter);
        self.used -= filter.bytes();
        self.reconsider();
        Some(filter)
    }

    fn reconsider(&mut self) {
        let (heat, floor) = (&self.heat, self.floor);
        self.ready.extend(self.refused.drain().filter(|account| heat.get(account).is_some_and(|heat| *heat >= floor)));
    }

    fn turn(&mut self) {
        if self.warmed < WINDOW {
            return;
        }
        self.warmed = 0;
        self.heat.retain(|_, heat| {
            *heat /= 2;
            *heat > 0
        });
        for filter in self.filters.values() {
            filter.spared.store(filter.spared.load(Ordering::Relaxed) / 2, Ordering::Relaxed);
        }
        self.reconsider();
    }

    pub fn ride(&mut self, account: &[u8; 32], filter: Option<Filter>) {
        self.riding.remove(account);
        if let Some(filter) = filter {
            self.cancel(account);
            self.riding.insert(*account, filter);
        }
    }

    pub fn moved<F: FnMut(&mut dyn FnMut(&[u8; 32])) -> Result<(), Error>>(&mut self, account: &[u8; 32], mut each: F) -> Result<(), Error> {
        let mut broken = false;
        if let Some(filter) = self.riding.get_mut(account) {
            each(&mut |key| {
                if !filter.insert(key) {
                    broken = true;
                }
            })?;
        }
        if broken {
            self.riding.remove(account);
        }
        if let Some(notes) = self.scanning.get_mut(account) {
            each(&mut |key| notes.push(Ticket::of(key)))?;
        }
        Ok(())
    }

    pub fn scanning(&self, account: &[u8; 32]) -> bool {
        self.scanning.contains_key(account)
    }

    pub fn scan(&mut self, account: &[u8; 32]) {
        self.cancel(account);
        self.scanning.insert(*account, Vec::new());
    }

    pub fn abandon(&mut self) {
        self.scanning.clear();
    }

    pub fn noted(&mut self, account: &[u8; 32]) -> Vec<Ticket> {
        self.scanning.get_mut(account).map(std::mem::take).unwrap_or_default()
    }

    pub fn scanned(&mut self, account: &[u8; 32]) {
        self.scanning.remove(account);
    }

    pub fn arrive(&mut self, account: &[u8; 32]) {
        if let Some(filter) = self.riding.remove(account) {
            if self.admits(account, filter.bytes()) {
                self.install(*account, filter);
            } else if self.take(account).is_some() {
                self.stats.dropped += 1;
            }
        }
    }

    pub fn cancel(&mut self, account: &[u8; 32]) {
        self.riding.remove(account);
        self.scanning.remove(account);
    }

    pub fn warm(&mut self, account: &[u8; 32]) {
        if self.budget == 0 || self.filters.contains_key(account) {
            return;
        }
        self.warmed += 1;
        let heat = self.heat.entry(*account).or_insert(0);
        *heat += 1;
        if *heat == self.floor {
            self.ready.push(*account);
        }
    }

    pub fn queue(&mut self) -> Vec<[u8; 32]> {
        self.turn();
        let (heat, filters, floor) = (&self.heat, &self.filters, self.floor);
        self.outgrown.retain(|account| filters.contains_key(account));
        let refused = &self.refused;
        self.ready.retain(|account| heat.get(account).is_some_and(|heat| *heat >= floor) && !filters.contains_key(account) && !refused.contains(account));
        self.ready.sort_unstable_by_key(|account| (std::cmp::Reverse(heat.get(account).copied()), *account));
        self.ready.dedup();
        let scanning = &self.scanning;
        self.outgrown.iter().chain(self.ready.iter()).filter(|account| !scanning.contains_key(*account)).copied().collect()
    }

    pub fn forget(&mut self, account: &[u8; 32]) {
        self.heat.remove(account);
        self.outgrown.retain(|other| other != account);
    }

    pub fn refuse(&mut self, account: &[u8; 32]) {
        self.outgrown.retain(|other| other != account);
        self.refused.insert(*account);
        self.stats.refused += 1;
    }

    pub fn wants(&self, account: &[u8; 32]) -> bool {
        let hot = match self.heat.get(account) {
            Some(heat) => *heat >= self.floor,
            None => false,
        };
        self.budget > 0 && (hot || self.filters.contains_key(account))
    }

    pub fn replace(&mut self, account: &[u8; 32], filter: Filter) {
        self.cancel(account);
        self.install(*account, filter);
    }

    fn fits(&self, account: &[u8; 32], bytes: usize) -> bool {
        let freed = match self.filters.get(account) {
            Some(filter) => filter.bytes(),
            None => 0,
        };
        self.used - freed + bytes <= self.budget
    }

    pub(crate) fn worth(&self, account: &[u8; 32]) -> u32 {
        let heat = self.heat.get(account).copied().unwrap_or(0);
        heat.max(self.filters.get(account).map_or(0, Filter::spared))
    }

    pub fn admits(&mut self, account: &[u8; 32], bytes: usize) -> bool {
        if self.fits(account, bytes) {
            return true;
        }
        let freed = self.filters.get(account).map_or(0, Filter::bytes);
        let missing = self.used - freed + bytes - self.budget;
        let mut allowance = self.worth(account) / 2;
        let mut others: Vec<([u8; 32], u32, usize)> = Vec::new();
        for (other, filter) in self.filters.iter() {
            if other != account && !self.scanning.contains_key(other) && !self.riding.contains_key(other) {
                others.push((*other, filter.spared(), filter.bytes()));
            }
        }
        others.sort_unstable_by(|left, right| (left.1 as u64 * right.2 as u64).cmp(&(right.1 as u64 * left.2 as u64)).then(left.0.cmp(&right.0)));
        let (mut leaving, mut room) = (Vec::new(), 0usize);
        for (other, spared, held) in others {
            if room < missing && spared <= allowance {
                allowance -= spared;
                room += held;
                leaving.push((other, spared, held));
            }
        }
        if room < missing {
            return false;
        }
        leaving.sort_unstable_by_key(|(other, spared, _)| (std::cmp::Reverse(*spared), *other));
        for (other, spared, held) in leaving {
            if room - held >= missing {
                room -= held;
                continue;
            }
            if let Some(filter) = self.filters.remove(&other) {
                self.remove_copy(&other, &filter);
                self.used -= filter.bytes();
                self.credit_retired(&other, &filter);
            }
            self.outgrown.retain(|account| *account != other);
            self.heat.insert(other, spared);
            self.refused.insert(other);
            self.stats.evicted += 1;
        }
        true
    }

    pub fn install(&mut self, account: [u8; 32], filter: Filter) {
        filter.credit(self.worth(&account));
        self.forget(&account);
        self.used += filter.bytes();
        self.stats.built += 1;
        self.copyable = true;
        if let Some(old) = self.filters.insert(account, filter) {
            self.remove_copy(&account, &old);
            self.used -= old.bytes();
            self.credit_retired(&account, &old);
            self.reconsider();
        }
    }

    pub fn restore(&mut self, account: [u8; 32], filter: Filter) -> bool {
        if self.filters.contains_key(&account) || !self.fits(&account, filter.bytes()) {
            return false;
        }
        self.heat.remove(&account);
        self.used += filter.bytes();
        self.copyable |= filter.needs_copy();
        self.filters.insert(account, filter);
        true
    }

    pub fn save(&self, prefix: &[u8], lsn: u64, head: &[u8; 32]) -> Result<usize, Error> {
        let mut order: Vec<(&[u8; 32], &Filter)> = self.filters.iter().collect();
        order.sort_by(|left, right| right.1.bytes().cmp(&left.1.bytes()));
        let mut offsets = Vec::with_capacity(order.len());
        let mut at = (IMAGE_FIXED + order.len() * IMAGE_ENTRY) as u64;
        for (_, filter) in order.iter() {
            offsets.push(at);
            at += filter.bytes() as u64;
        }
        let lanes = lane_split(order.iter().map(|(_, filter)| filter.bytes()).collect::<Vec<usize>>().as_slice())?;
        let name = path(prefix, b".sieve".as_slice());
        let fd = io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644))?;
        let result = save_into(fd, &order, &offsets, &lanes, at, lsn, head);
        let _ = sys::file::close(fd);
        result.map(|()| self.filters.len())
    }

    pub fn poll_copies(&mut self, prefix: &[u8]) {
        if self.prefix.is_empty() {
            self.prefix = prefix.to_vec();
        }
        if self.copier.as_ref().is_some_and(|job| !job.handle.is_finished()) {
            return;
        }
        self.reap_copy();
        if !self.copyable {
            return;
        }
        let next = self.filters.iter_mut()
            .filter(|(_, filter)| filter.needs_copy())
            .max_by_key(|(account, filter)| (filter.spared(), std::cmp::Reverse(**account)));
        if let Some((account, filter)) = next {
            if let Some(job) = FilterCopy::start(prefix, *account, Arc::clone(&filter.words)) {
                filter.saved = None;
                filter.notes.clear();
                filter.copying = true;
                self.copier = Some(job);
            }
        } else {
            self.copyable = false;
        }
    }

    fn remove_copy(&self, key: &[u8; 32], filter: &Filter) {
        if !self.prefix.is_empty() && (filter.saved.is_some() || filter.copying) {
            let _ = sys::file::unlinkat(AT_FDCWD, filter_path(&self.prefix, key).as_slice(), 0);
        }
    }

    pub fn stop_copy(&mut self) {
        if let Some(job) = self.copier.as_ref() {
            if !job.handle.is_finished() {
                job.stop.store(true, Ordering::Release);
            }
        }
        self.reap_copy();
    }

    #[cfg(test)]
    pub(crate) fn finish_copy(&mut self) {
        self.reap_copy();
    }

    fn reap_copy(&mut self) {
        let Some(job) = self.copier.take() else { return };
        let result = job.handle.join().unwrap_or(Err(Error::Io(EIO)));
        if let Some(filter) = self.filters.get_mut(&job.key) {
            if Arc::ptr_eq(&filter.words, &job.words) {
                filter.copying = false;
                filter.saved = result.unwrap_or(None);
                if filter.saved.is_none() {
                    filter.notes.clear();
                }
            }
        }
    }

    pub fn save_index(&self, prefix: &[u8], lsn: u64, head: &[u8; 32]) -> Result<usize, Error> {
        let mut body = Vec::new();
        let mut count = 0;
        for (account, filter) in self.filters.iter() {
            let Some(sum) = filter.saved else { continue };
            let entry = sieve::saved_entry(account, filter.blocks, sum, filter.spared(), filter.notes.len() as u64);
            body.extend_from_slice(&entry);
            for (at, mix) in filter.notes.iter() {
                push_u64(&mut body, *at);
                push_u32(&mut body, *mix);
            }
            count += 1;
        }
        let name = path(prefix, SAVED_INDEX);
        let fd = io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644))?;
        let result = write_index(fd, lsn, head, &body);
        let _ = sys::file::close(fd);
        result.map(|()| count)
    }

    pub fn largest(&self, count: usize) -> Vec<([u8; 32], usize, u32)> {
        let mut filters: Vec<([u8; 32], usize, u32)> = self.filters.iter().map(|(account, filter)| (*account, filter.bytes(), filter.spared())).collect();
        filters.sort_unstable_by_key(|(account, bytes, _)| (std::cmp::Reverse(*bytes), *account));
        filters.truncate(count);
        filters
    }

    pub fn snapshot(&self) -> SieveStats {
        let mut stats = self.stats;
        stats.filters = self.filters.len() as u64;
        stats.bytes = self.used as u64;
        stats.avoided += self.filters.values().map(avoided).sum::<u64>();
        stats
    }

    pub fn needs(&self, account: &[u8; 32]) -> bool {
        !self.scanning(account) && !self.riding.contains_key(account) && !self.refused.contains(account) && if self.filters.contains_key(account) {
            self.outgrown.contains(account)
        } else {
            self.worth(account) >= self.floor
        }
    }

    fn credit_retired(&mut self, account: &[u8; 32], filter: &Filter) {
        let spared = avoided(filter);
        self.stats.avoided += spared;
        if let Some(scan) = self.scan_stats.get_mut(account) {
            scan.spared += spared;
        }
    }

    pub fn scan_read(&mut self, account: &[u8; 32], pages: u64) {
        self.stats.read_pages += pages;
        self.scan_stats.entry(*account).or_default().pages += pages;
    }

    pub fn scan_used(&mut self, account: &[u8; 32]) {
        self.stats.scan_used += 1;
        self.scan_stats.entry(*account).or_default().used += 1;
    }

    pub fn scan_discarded(&mut self, account: &[u8; 32]) {
        self.scan_stats.entry(*account).or_default().discarded += 1;
    }

    pub fn biggest_scans(&self, count: usize) -> Vec<([u8; 32], ScanStats)> {
        let mut scans: Vec<_> = self.scan_stats.iter().map(|(key, stats)| {
            let mut stats = *stats;
            stats.spared += self.filters.get(key).map_or(0, avoided);
            (*key, stats)
        }).collect();
        scans.sort_unstable_by_key(|(key, stats)| (std::cmp::Reverse(stats.pages), *key));
        scans.truncate(count);
        scans
    }
}

impl Drop for Sieve {
    fn drop(&mut self) {
        self.stop_copy();
    }
}

fn avoided(filter: &Filter) -> u64 {
    filter.avoided.load(Ordering::Relaxed) as u64 * SAMPLED as u64
}

pub struct SieveImage {
    pub lsn: u64,
    pub head: [u8; 32],
    pub filters: Vec<([u8; 32], Filter)>,
}

impl SieveImage {
    pub fn bytes(&self) -> usize {
        self.filters.iter().map(|(_, filter)| filter.bytes()).sum()
    }
}

fn lane_split(sizes: &[usize]) -> Result<Vec<Vec<usize>>, Error> {
    let mut lanes: Vec<Vec<usize>> = (0..IMAGE_LANES).map(|_| Vec::new()).collect();
    let mut loads = [0usize; IMAGE_LANES];
    for (index, size) in sizes.iter().enumerate() {
        let mut lightest = 0usize;
        let mut least = *loads.first().ok_or(Error::Io(EIO))?;
        for (lane, &load) in loads.iter().enumerate().skip(1) {
            if load < least {
                least = load;
                lightest = lane;
            }
        }
        *loads.get_mut(lightest).ok_or(Error::Io(EIO))? += *size;
        lanes.get_mut(lightest).ok_or(Error::Io(EIO))?.push(index);
    }
    Ok(lanes)
}

fn save_into(fd: i32, order: &[(&[u8; 32], &Filter)], offsets: &[u64], lanes: &[Vec<usize>], total: u64, lsn: u64, head: &[u8; 32]) -> Result<(), Error> {
    io(sys::file::ftruncate(fd, 0))?;
    io(sys::file::ftruncate(fd, total))?;
    let mut sums = vec![0u64; order.len()];
    let outcome: Result<Vec<Vec<(usize, u64)>>, Error> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut all = Vec::new();
        for lane in lanes.iter() {
            let work = move || -> Result<Vec<(usize, u64)>, Error> {
                let mut done = Vec::with_capacity(lane.len());
                for &index in lane.iter() {
                    let raw = order.get(index).ok_or(Error::Io(EIO))?.1.raw();
                    let offset = *offsets.get(index).ok_or(Error::Io(EIO))?;
                    write_all(fd, raw, offset)?;
                    done.push((index, wide_sum(raw)));
                }
                Ok(done)
            };
            match std::thread::Builder::new().name("sieve-save".to_string()).spawn_scoped(scope, work) {
                Ok(handle) => handles.push(handle),
                Err(_) => all.push(work()?),
            }
        }
        for handle in handles {
            match handle.join() {
                Ok(lane) => all.push(lane?),
                Err(_) => return Err(Error::Io(EIO)),
            }
        }
        Ok(all)
    });
    for lane in outcome?.iter() {
        for &(index, sum) in lane.iter() {
            *sums.get_mut(index).ok_or(Error::Io(EIO))? = sum;
        }
    }
    if order.len() != sums.len() {
        return Err(Error::Io(EIO));
    }
    let mut index_bytes = Vec::with_capacity(order.len() * IMAGE_ENTRY);
    for ((account, filter), sum) in order.iter().zip(sums.iter()) {
        index_bytes.extend_from_slice(&sieve::image_entry(account, filter.blocks, *sum, filter.spared()));
    }
    write_all(fd, index_bytes.as_slice(), IMAGE_FIXED as u64)?;
    io(sys::file::fsync(fd))?;
    let fixed = sieve::image_header(lsn, head, index_bytes.as_slice());
    write_all(fd, fixed.as_slice(), 0)?;
    io(sys::file::fsync(fd))
}

pub fn read_image(prefix: &[u8]) -> Result<Option<SieveImage>, Error> {
    let name = path(prefix, b".sieve".as_slice());
    let fd = match sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(errno) => {
            if errno.0 == ENOENT {
                return Ok(None);
            }
            return Err(Error::Io(errno.0));
        }
    };
    let image = read_from(fd);
    let _ = sys::file::close(fd);
    let image = image?;
    if image.is_some() {
        let writer = io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0))?;
        let cleared = io(sys::file::ftruncate(writer, 0)).and_then(|()| io(sys::file::fsync(writer)));
        let _ = sys::file::close(writer);
        cleared?;
    }
    Ok(image)
}

fn read_from(fd: i32) -> Result<Option<SieveImage>, Error> {
    let mut fixed = [0u8; IMAGE_FIXED];
    if read_full(fd, fixed.as_mut_slice(), 0)? != IMAGE_FIXED {
        return Ok(None);
    }
    let size = io(sysraw::file::size(fd))?;
    let Some(len) = sieve::index_len(&fixed, size) else { return Ok(None) };
    let mut index_bytes = vec![0u8; len];
    if read_full(fd, index_bytes.as_mut_slice(), IMAGE_FIXED as u64)? != index_bytes.len() {
        return Ok(None);
    }
    let Some(Image { lsn, head, accounts, sizes, sums, offsets, spared }) = sieve::decode(&fixed, index_bytes.as_slice(), size) else {
        return Ok(None);
    };
    let lanes = lane_split(sizes.as_slice())?;
    let outcome: Result<Vec<Vec<(usize, Filter)>>, Error> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut all = Vec::new();
        for lane in lanes.iter() {
            let sizes = &sizes;
            let sums = &sums;
            let offsets = &offsets;
            let work = move || -> Result<Vec<(usize, Filter)>, Error> {
                let mut done = Vec::with_capacity(lane.len());
                for &index in lane.iter() {
                    let size = *sizes.get(index).ok_or(Error::Corrupt(0))?;
                    let offset = *offsets.get(index).ok_or(Error::Corrupt(0))?;
                    let sum = *sums.get(index).ok_or(Error::Corrupt(0))?;
                    let mut filter = Filter::zeroed((size / 32) as u64);
                    let raw = filter.raw_mut()?;
                    if read_full(fd, raw, offset)? != raw.len() || wide_sum(raw) != sum {
                        return Err(Error::Corrupt(0));
                    }
                    done.push((index, filter));
                }
                Ok(done)
            };
            match std::thread::Builder::new().name("sieve-load".to_string()).spawn_scoped(scope, work) {
                Ok(handle) => handles.push(handle),
                Err(_) => all.push(work()?),
            }
        }
        for handle in handles {
            match handle.join() {
                Ok(lane) => all.push(lane?),
                Err(_) => return Err(Error::Io(EIO)),
            }
        }
        Ok(all)
    });
    let lanes = match outcome {
        Ok(lanes) => lanes,
        Err(Error::Corrupt(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut slots: Vec<Option<Filter>> = (0..accounts.len()).map(|_| None).collect();
    for lane in lanes {
        for (index, filter) in lane {
            *slots.get_mut(index).ok_or(Error::Corrupt(0))? = Some(filter);
        }
    }
    if slots.len() != accounts.len() || spared.len() != accounts.len() {
        return Ok(None);
    }
    let mut filters = Vec::with_capacity(accounts.len());
    for ((slot, &spared), &account) in slots.into_iter().zip(spared.iter()).zip(accounts.iter()) {
        match slot {
            Some(filter) => {
                filter.credit(spared);
                filters.push((account, filter));
            }
            None => return Ok(None),
        }
    }
    Ok(Some(SieveImage { lsn, head, filters }))
}

const SAVED_INDEX: &[u8] = b".sieve-index";
const FILTER_CHUNK: usize = 1 << 20;
const MAX_INDEX: u64 = 1 << 30;

struct FilterCopy {
    key: [u8; 32],
    words: Arc<Vec<AtomicU32>>,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<Result<Option<u64>, Error>>,
}

impl FilterCopy {
    fn start(prefix: &[u8], key: [u8; 32], words: Arc<Vec<AtomicU32>>) -> Option<FilterCopy> {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&stop);
        let name = filter_path(prefix, &key);
        let bits = Arc::clone(&words);
        let handle = std::thread::Builder::new().name("sieve-copy".to_string()).spawn(move || {
            let fd = io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644))?;
            let result = copy_bits(fd, bits.as_slice(), &seen);
            let _ = sys::file::close(fd);
            result
        }).ok()?;
        Some(FilterCopy { key, words, stop, handle })
    }
}

pub(crate) fn filter_path(prefix: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut suffix = b".sieve-".to_vec();
    for byte in key {
        let high = byte >> 4;
        let low = byte & 15;
        suffix.push(if high < 10 { b'0' + high } else { b'a' + high - 10 });
        suffix.push(if low < 10 { b'0' + low } else { b'a' + low - 10 });
    }
    path(prefix, suffix.as_slice())
}

fn copy_bits(fd: i32, bits: &[AtomicU32], stop: &AtomicBool) -> Result<Option<u64>, Error> {
    io(sys::file::ftruncate(fd, 0))?;
    let mut buffer = Vec::with_capacity(FILTER_CHUNK.min(bits.len() * 4));
    let mut sum = 0u64;
    let mut offset = 0u64;
    for words in bits.chunks(FILTER_CHUNK / 4) {
        if stop.load(Ordering::Acquire) {
            return Ok(None);
        }
        buffer.clear();
        for word in words {
            buffer.extend_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
        }
        write_all(fd, &buffer, offset)?;
        sum = sum.rotate_left(1) ^ wide_sum(&buffer);
        offset += buffer.len() as u64;
    }
    io(sys::file::fsync(fd))?;
    Ok(Some(sum))
}

fn write_index(fd: i32, lsn: u64, head: &[u8; 32], body: &[u8]) -> Result<(), Error> {
    io(sys::file::ftruncate(fd, 0))?;
    write_all(fd, body, sieve::SAVED_HEADER as u64)?;
    let fixed = sieve::saved_header(lsn, head, body);
    write_all(fd, &fixed, 0)?;
    io(sys::file::fsync(fd))
}

fn load_bits(prefix: &[u8], entry: &sieve::SavedEntry<'_>) -> Result<Option<Filter>, Error> {
    let name = filter_path(prefix, &entry.account);
    let fd = match sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(errno) if errno.0 == ENOENT => return Ok(None),
        Err(errno) => return Err(Error::Io(errno.0)),
    };
    let result = read_bits(fd, entry);
    let _ = sys::file::close(fd);
    result
}

fn read_bits(fd: i32, entry: &sieve::SavedEntry<'_>) -> Result<Option<Filter>, Error> {
    if io(sysraw::file::size(fd))? != entry.blocks * 32 {
        return Ok(None);
    }
    let mut filter = Filter::zeroed(entry.blocks);
    let raw = filter.raw_mut()?;
    if read_full(fd, raw, 0)? != raw.len() {
        return Ok(None);
    }
    let sum = raw.chunks(FILTER_CHUNK).fold(0u64, |sum, chunk| sum.rotate_left(1) ^ wide_sum(chunk));
    if sum != entry.sum {
        return Ok(None);
    }
    for note in entry.notes.chunks_exact(sieve::SAVED_BIT) {
        let Some(note) = note.first_chunk::<{sieve::SAVED_BIT}>() else { return Ok(None) };
        let (at, mix) = sieve::saved_bit(note);
        if at % 8 != 0 || at / 8 >= entry.blocks {
            return Ok(None);
        }
        filter.mark_bits(at as usize, mix);
        filter.notes.push((at, mix));
    }
    filter.credit(entry.spared);
    filter.saved = Some(sum);
    Ok(Some(filter))
}

fn read_saved_at(prefix: &[u8], fd: i32, expected_lsn: u64, expected_head: &[u8; 32]) -> Result<Option<SieveImage>, Error> {
    let size = io(sysraw::file::size(fd))?;
    if size < sieve::SAVED_HEADER as u64 || size > MAX_INDEX {
        return Ok(None);
    }
    let mut fixed = [0u8; sieve::SAVED_HEADER];
    if read_full(fd, &mut fixed, 0)? != fixed.len() {
        return Ok(None);
    }
    let mut body = vec![0u8; size as usize - sieve::SAVED_HEADER];
    if read_full(fd, body.as_mut_slice(), sieve::SAVED_HEADER as u64)? != body.len() {
        return Ok(None);
    }
    let Some((lsn, head)) = sieve::saved_image(&fixed, &body) else { return Ok(None) };
    if lsn != expected_lsn || head != *expected_head {
        return Ok(None);
    }
    let mut entries = Vec::new();
    let mut left = body.as_slice();
    while !left.is_empty() {
        let Some(entry) = sieve::read_saved(left) else { return Ok(None) };
        left = entry.rest;
        entries.push(entry);
    }
    let lanes = lane_split(entries.iter().map(|entry| entry.blocks as usize * 32).collect::<Vec<_>>().as_slice())?;
    let filters = std::thread::scope(|scope| -> Result<Vec<([u8; 32], Filter)>, Error> {
        let mut handles = Vec::new();
        let mut filters = Vec::new();
        for lane in lanes.iter() {
            let entries = entries.as_slice();
            let work = move || -> Result<Vec<([u8; 32], Filter)>, Error> {
                let mut found = Vec::new();
                for &at in lane.iter() {
                    let entry = entries.get(at).ok_or(Error::Corrupt(0))?;
                    if let Some(filter) = load_bits(prefix, entry)? {
                        found.push((entry.account, filter));
                    }
                }
                Ok(found)
            };
            match std::thread::Builder::new().name("sieve-saved".to_string()).spawn_scoped(scope, work) {
                Ok(handle) => handles.push(handle),
                Err(_) => filters.extend(work()?),
            }
        }
        for handle in handles {
            filters.extend(handle.join().map_err(|_| Error::Io(EIO))??);
        }
        Ok(filters)
    })?;
    Ok(Some(SieveImage { lsn, head, filters }))
}

pub fn read_saved_image(prefix: &[u8], lsn: u64, head: &[u8; 32]) -> Result<Option<SieveImage>, Error> {
    let name = path(prefix, SAVED_INDEX);
    let fd = match sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(errno) if errno.0 == ENOENT => return read_image(prefix),
        Err(errno) => return Err(Error::Io(errno.0)),
    };
    let image = read_saved_at(prefix, fd, lsn, head);
    let _ = sys::file::close(fd);
    image
}
