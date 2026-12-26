use crate::page;
use crate::pool::Pool;
use crate::segment::{self, Layout, Segment};
use crate::codec::{PAGE_SIZE, get_u64, put_u64, wide_sum};
use crate::io::{Error, io, path, read_full, write_all};
use keyed::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;
use sys::numbers::{AT_FDCWD, EIO, ENOENT, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};

pub const ACCOUNTS: [u8; 32] = [0xff; 32];
const SALTS: [u32; 8] = [0x47b6_137b, 0x4497_4d91, 0x8824_ad5b, 0xa2b7_289d, 0x7054_95c7, 0x2df1_424b, 0x9efc_4947, 0x5c6b_fb31];
const BITS_PER_KEY: u64 = 12;
const HEAT_LIMIT: usize = 1 << 16;
const FRESH_WINDOW: u32 = 4096;
const STRAYS_ALLOWED: u32 = 256;
const PAGES_PER_MISS: usize = 4;
const PAGES_REPLACING: usize = 64;
const IMAGE_MAGIC: u64 = 0x3247_414d_4945_5653;
const IMAGE_FIXED: usize = 64;
const IMAGE_ENTRY: usize = 48;
const IMAGE_LANES: usize = 8;
const IMAGE_BEGUN: usize = 24;
const BEGUN: u64 = 1 << 63;

pub struct Filter {
    words: Vec<u32>,
    blocks: u64,
    fresh: u32,
    strays: u32,
}

#[derive(Clone, Copy)]
pub struct Ticket {
    place: u64,
    mix: u32,
}

impl Ticket {
    #[inline(always)]
    pub fn of(key: &[u8]) -> Ticket {
        let from = key.len() - 24;
        Ticket { place: get_u64(key, from), mix: crate::codec::get_u32(key, from + 20) }
    }

    #[inline(always)]
    fn block(&self, blocks: u64) -> usize {
        ((self.place as u128 * blocks as u128) >> 64) as usize
    }
}

impl Filter {
    fn blocks_for(keys: u64) -> u64 {
        (keys * BITS_PER_KEY).div_ceil(256).max(1)
    }

    pub fn bytes_for(keys: u64) -> usize {
        Filter::blocks_for(keys) as usize * 32
    }

    pub fn with_capacity(keys: u64) -> Filter {
        Filter::zeroed(Filter::blocks_for(keys))
    }

    pub fn bytes(&self) -> usize {
        self.words.len() * 4
    }

    fn zeroed(blocks: u64) -> Filter {
        Filter { words: vec![0u32; blocks as usize * 8], blocks, fresh: 0, strays: 0 }
    }

    fn raw(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.words.as_ptr() as *const u8, self.words.len() * 4) }
    }

    fn raw_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.words.as_mut_ptr() as *mut u8, self.words.len() * 4) }
    }

    pub fn insert(&mut self, key: &[u8; 32]) {
        self.admit(Ticket::of(key.as_slice()));
    }

    pub fn admit(&mut self, ticket: Ticket) {
        self.mark(ticket.block(self.blocks) * 8, ticket.mix);
    }

    #[inline]
    fn mark(&mut self, at: usize, mix: u32) {
        let mut lane = 0usize;
        while lane < 8 {
            self.words[at + lane] |= 1u32 << (mix.wrapping_mul(SALTS[lane]) >> 27);
            lane += 1;
        }
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        let Ticket { mix, .. } = Ticket::of(key.as_slice());
        let at = Ticket::of(key.as_slice()).block(self.blocks) * 8;
        let mut lane = 0usize;
        while lane < 8 {
            if self.words[at + lane] & (1u32 << (mix.wrapping_mul(SALTS[lane]) >> 27)) == 0 {
                return false;
            }
            lane += 1;
        }
        true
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
const SCAN_PAGES: u64 = 1 << 20;
const SCAN_ACCOUNTS: usize = 256;

pub struct Sower {
    filter: Filter,
    waiting: [(usize, u32); SOWING],
    count: usize,
}

impl Sower {
    pub fn new(filter: Filter) -> Sower {
        Sower { filter, waiting: [(0, 0); SOWING], count: 0 }
    }

    #[inline]
    pub fn sow(&mut self, ticket: Ticket) {
        let place = self.count % SOWING;
        if self.count >= SOWING {
            let (at, mix) = self.waiting[place];
            self.filter.mark(at, mix);
        }
        let at = ticket.block(self.filter.blocks) * 8;
        crate::approach::touch(&self.filter.words[at]);
        self.waiting[place] = (at, ticket.mix);
        self.count += 1;
    }

    pub(crate) fn page(&mut self, bytes: &[u8]) {
        for entry in 0..page::count(bytes) {
            self.sow(Ticket::of(page::key_at(bytes, entry)));
        }
    }

    pub fn finish(mut self) -> Filter {
        for (at, mix) in &self.waiting[..self.count.min(SOWING)] {
            self.filter.mark(*at, *mix);
        }
        self.filter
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
}

pub(crate) struct Scan {
    pub account: [u8; 32],
    pub sower: Sower,
    pub again: Vec<(u8, u64)>,
    pub pages: usize,
    pub whole: bool,
    kind: u8,
    pieces: Vec<Piece>,
}

impl Scan {
    pub fn plan(pool: &Pool, segment: &Segment, account: &[u8; 32], filter: Filter) -> Scan {
        let mut scan = Scan { account: *account, sower: Sower::new(filter), again: Vec::new(), pages: 0, whole: false, kind: segment.kind, pieces: Vec::new() };
        for (layout, first, end) in segment.spans() {
            scan.cover(pool, layout, first, end);
        }
        scan
    }

    fn cover(&mut self, pool: &Pool, layout: Layout, first: u64, end: u64) {
        self.pages += (end - first) as usize;
        for bucket in first..end {
            let id = layout.base + bucket;
            pool.call(id + SOWING as u64);
            if let Some(frame) = pool.unsaved(id) {
                let bytes = pool.page(frame);
                if belongs(bytes, layout.kind, layout.skip()) {
                    self.sower.page(bytes);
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
    }
}

pub(crate) fn belongs(bytes: &[u8], kind: u8, skip: usize) -> bool {
    page::kind(bytes) == kind && page::skip(bytes) == skip
}

fn spans_of(pieces: &[Piece]) -> Vec<Span> {
    let mut spans: Vec<Span> = Vec::new();
    for (index, piece) in pieces.iter().enumerate() {
        if let Some(span) = spans.last_mut() {
            let from = &pieces[span.first];
            let reach = ((piece.place - if piece.fd == from.fd { from.place } else { piece.place }) as usize) / PAGE_SIZE;
            if piece.fd == from.fd && reach <= span.pages + GAP_PAGES && reach + piece.count <= READ_PAGES {
                span.pages = span.pages.max(reach + piece.count);
                span.end = index + 1;
                continue;
            }
        }
        spans.push(Span { pages: piece.count, first: index, end: index + 1 });
    }
    spans
}

fn glean(pieces: &[Piece], span: &Span, room: &mut [u8]) -> Result<Yield, Error> {
    let from = &pieces[span.first];
    let bytes = &mut room[..span.pages * PAGE_SIZE];
    let got = read_full(from.fd, bytes, from.place)?;
    bytes[got..].fill(0);
    let mut found = Yield { tickets: Vec::with_capacity(span.pages * 80), shares: Vec::new(), again: Vec::new() };
    for piece in pieces[span.first..span.end].iter() {
        let at = (piece.place - from.place) as usize;
        for (index, page) in bytes[at..at + piece.count * PAGE_SIZE].chunks_exact(PAGE_SIZE).enumerate() {
            let sound = page::verify(page, piece.id + index as u64) && belongs(page, piece.kind, segment::skip(piece.size));
            if sound {
                for entry in 0..page::count(page) {
                    found.tickets.push(Ticket::of(page::key_at(page, entry)));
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
        let found = glean(pieces, span, &mut room[offset..]);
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
    let spans = spans_of(pieces.as_slice());
    let next = AtomicUsize::new(0);
    let read = std::thread::scope(|scope| -> Result<usize, Error> {
        let (sender, receiver) = sync_channel(READERS * 2);
        for _ in 0..READERS.min(spans.len()) {
            let (sender, pieces, spans, next) = (sender.clone(), pieces.as_slice(), spans.as_slice(), &next);
            scope.spawn(move || reader(pieces, spans, next, stop, sender));
        }
        drop(sender);
        let mut read = 0usize;
        for found in receiver {
            let found = found?;
            let mut from = 0usize;
            for (scan, end) in found.shares.iter() {
                for ticket in found.tickets[from..*end].iter() {
                    scans[*scan].sower.sow(*ticket);
                }
                from = *end;
            }
            for (scan, size, bucket) in found.again {
                scans[scan].again.push((size, bucket));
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
    pub fn start(scans: Vec<Scan>) -> Sift {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&stop);
        Sift { handle: std::thread::spawn(move || scan_all(scans, &seen)), stop }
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

pub(crate) fn enough(pages: u64, accounts: usize) -> bool {
    pages >= SCAN_PAGES || accounts >= SCAN_ACCOUNTS
}

pub struct Build {
    pub account: [u8; 32],
    pub base: u64,
    pub size: u8,
    pub bucket: u64,
    pub overflow: Vec<(u64, u64)>,
    pub filter: Filter,
}

impl Build {
    pub fn reached(&self) -> u64 {
        self.overflow.iter().fold(self.bucket, |least, (_, bucket)| least.min(*bucket))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SieveStats {
    pub filters: u64,
    pub bytes: u64,
    pub answered: u64,
    pub built: u64,
    pub dropped: u64,
    pub refused: u64,
    pub restarts: u64,
    pub pages: u64,
    pub worker_pages: u64,
}

pub type Filters = HashMap<[u8; 32], Filter>;

pub fn rules_out(filters: &Filters, account: &[u8; 32], slot: &[u8; 32]) -> bool {
    match filters.get(account) {
        Some(filter) => !filter.contains(slot),
        None => false,
    }
}

pub struct Sieve {
    pub budget: usize,
    pub answering: bool,
    used: usize,
    filters: Filters,
    riding: Filters,
    pub building: Option<Build>,
    scanning: HashMap<[u8; 32], Vec<Ticket>>,
    heat: HashMap<[u8; 32], u32>,
    floor: u32,
    ready: Vec<[u8; 32]>,
    outgrown: Vec<[u8; 32]>,
    oversized: HashSet<[u8; 32]>,
    pressure: usize,
    pub stats: SieveStats,
}

impl Sieve {
    pub fn new(budget: usize, floor: u32) -> Sieve {
        Sieve {
            budget,
            answering: true,
            used: 0,
            filters: HashMap::default(),
            riding: HashMap::default(),
            building: None,
            scanning: HashMap::default(),
            heat: HashMap::default(),
            floor: if floor == 0 { 1 } else { floor },
            ready: Vec::new(),
            outgrown: Vec::new(),
            oversized: HashSet::default(),
            pressure: 0,
            stats: SieveStats { filters: 0, bytes: 0, answered: 0, built: 0, dropped: 0, refused: 0, restarts: 0, pages: 0, worker_pages: 0 },
        }
    }

    pub fn absent(&mut self, account: &[u8; 32], slot: &[u8; 32]) -> bool {
        let absent = self.answering && rules_out(&self.filters, account, slot);
        self.stats.answered += absent as u64;
        absent
    }

    pub fn lend(&mut self) -> Filters {
        std::mem::take(&mut self.filters)
    }

    pub fn recall(&mut self, filters: Filters) {
        self.filters = filters;
    }

    pub fn follows(&self, account: &[u8; 32]) -> bool {
        self.filters.contains_key(account)
            || self.riding.contains_key(account)
            || self.scanning.contains_key(account)
            || self.building.as_ref().is_some_and(|build| build.account == *account)
    }

    pub fn insert(&mut self, account: &[u8; 32], slot: &[u8; 32], fresh: bool) {
        if let Some(filter) = self.filters.get_mut(account) {
            let crowded = fresh && filter.crowded_by(slot);
            filter.insert(slot);
            if crowded {
                self.outgrow(account);
            }
        }
        if let Some(filter) = self.riding.get_mut(account) {
            filter.insert(slot);
        }
        if let Some(notes) = self.scanning.get_mut(account) {
            notes.push(Ticket::of(slot.as_slice()));
        }
        if let Some(build) = self.building.as_mut() {
            if build.account == *account {
                build.filter.insert(slot);
            }
        }
    }

    pub fn outgrow(&mut self, account: &[u8; 32]) {
        if !self.outgrown.contains(account) {
            self.outgrown.push(*account);
        }
    }

    pub fn drop_account(&mut self, account: &[u8; 32]) {
        if let Some(filter) = self.filters.remove(account) {
            self.used -= filter.bytes();
            self.oversized.clear();
            self.stats.dropped += 1;
        }
        self.cancel(account);
    }

    pub fn ride(&mut self, account: &[u8; 32], filter: Option<Filter>) {
        self.riding.remove(account);
        if let Some(filter) = filter {
            self.cancel(account);
            self.riding.insert(*account, filter);
        }
    }

    pub fn moved<F: FnMut(&mut dyn FnMut(&[u8; 32]))>(&mut self, account: &[u8; 32], mut each: F) {
        if let Some(filter) = self.riding.get_mut(account) {
            each(&mut |key| filter.insert(key));
        }
        if let Some(notes) = self.scanning.get_mut(account) {
            each(&mut |key| notes.push(Ticket::of(key.as_slice())));
        }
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

    pub fn scanned(&mut self, account: &[u8; 32]) -> Option<Vec<Ticket>> {
        self.scanning.remove(account)
    }

    pub fn arrive(&mut self, account: &[u8; 32]) {
        if let Some(filter) = self.riding.remove(account) {
            if self.fits(account, filter.bytes()) {
                self.install(Build { account: *account, base: 0, size: 0, bucket: 0, overflow: Vec::new(), filter });
            } else if let Some(old) = self.filters.remove(account) {
                self.used -= old.bytes();
                self.oversized.clear();
                self.stats.dropped += 1;
            }
        }
    }

    pub fn cancel(&mut self, account: &[u8; 32]) {
        self.riding.remove(account);
        if let Some(build) = &self.building {
            if build.account == *account {
                self.building = None;
            }
        }
        self.scanning.remove(account);
    }

    pub fn warm(&mut self, account: &[u8; 32]) {
        if self.budget == 0 || self.filters.contains_key(account) || self.oversized.contains(account) {
            return;
        }
        self.pressure += 1;
        if self.heat.len() >= HEAT_LIMIT && !self.heat.contains_key(account) {
            self.heat.clear();
            self.ready.clear();
        }
        let heat = self.heat.entry(*account).or_insert(0);
        *heat += 1;
        if *heat == self.floor {
            self.ready.push(*account);
        }
    }

    pub fn pages_due(&mut self, least: usize) -> usize {
        let replacing = match &self.building {
            Some(build) => self.filters.contains_key(&build.account),
            None => false,
        };
        let wanted = self.pressure * PAGES_PER_MISS;
        self.pressure /= 2;
        let floor = if replacing && least < PAGES_REPLACING { PAGES_REPLACING } else { least };
        if wanted > floor { wanted } else { floor }
    }

    pub fn queue(&mut self) -> Vec<[u8; 32]> {
        let (heat, filters, floor) = (&self.heat, &self.filters, self.floor);
        self.outgrown.retain(|account| filters.contains_key(account));
        self.ready.retain(|account| heat.get(account).is_some_and(|heat| *heat >= floor) && !filters.contains_key(account));
        self.ready.sort_unstable_by_key(|account| (std::cmp::Reverse(heat.get(account).copied()), *account));
        self.ready.dedup();
        self.outgrown.iter().chain(self.ready.iter()).copied().collect()
    }

    pub fn hottest(&mut self) -> Option<[u8; 32]> {
        while let Some(account) = self.outgrown.last() {
            if self.filters.contains_key(account) {
                return Some(*account);
            }
            self.outgrown.pop();
        }
        let mut best: Option<(usize, u32)> = None;
        let mut index = 0usize;
        while index < self.ready.len() {
            let account = self.ready[index];
            let heat = match self.heat.get(&account) {
                Some(heat) if *heat >= self.floor && !self.filters.contains_key(&account) => *heat,
                _ => {
                    self.ready.swap_remove(index);
                    continue;
                }
            };
            let better = match best {
                Some((_, top)) => heat > top,
                None => true,
            };
            if better {
                best = Some((index, heat));
            }
            index += 1;
        }
        match best {
            Some((index, _)) => Some(self.ready[index]),
            None => None,
        }
    }

    pub fn forget(&mut self, account: &[u8; 32]) {
        self.heat.remove(account);
        self.outgrown.retain(|other| other != account);
    }

    pub fn refuse(&mut self, account: &[u8; 32]) {
        self.forget(account);
        if self.oversized.len() >= HEAT_LIMIT {
            self.oversized.clear();
        }
        self.oversized.insert(*account);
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
        self.install(Build { account: *account, base: 0, size: 0, bucket: 0, overflow: Vec::new(), filter });
    }

    pub fn fits(&self, account: &[u8; 32], bytes: usize) -> bool {
        let freed = match self.filters.get(account) {
            Some(filter) => filter.bytes(),
            None => 0,
        };
        self.used - freed + bytes <= self.budget
    }

    pub fn install(&mut self, build: Build) {
        self.forget(&build.account);
        self.used += build.filter.bytes();
        self.stats.built += 1;
        if let Some(old) = self.filters.insert(build.account, build.filter) {
            self.used -= old.bytes();
            self.oversized.clear();
        }
    }

    pub fn restore(&mut self, account: [u8; 32], filter: Filter) -> bool {
        if self.filters.contains_key(&account) || !self.fits(&account, filter.bytes()) {
            return false;
        }
        self.heat.remove(&account);
        self.used += filter.bytes();
        self.filters.insert(account, filter);
        true
    }

    pub fn go_on(&mut self, build: Build) {
        if self.building.is_none() && self.fits(&build.account, build.filter.bytes()) {
            self.building = Some(build);
        }
    }

    pub fn save(&self, prefix: &[u8], lsn: u64, head: &[u8; 32]) -> Result<usize, Error> {
        let mut order: Vec<(&[u8; 32], &Filter)> = self.filters.iter().collect();
        order.sort_by(|left, right| right.1.bytes().cmp(&left.1.bytes()));
        let mut body = IMAGE_FIXED + order.len() * IMAGE_ENTRY;
        if let Some(build) = &self.building {
            order.push((&build.account, &build.filter));
            body += IMAGE_ENTRY + IMAGE_BEGUN;
        }
        let mut offsets = Vec::with_capacity(order.len());
        let mut at = body as u64;
        for (_, filter) in order.iter() {
            offsets.push(at);
            at += filter.bytes() as u64;
        }
        let lanes = lane_split(order.iter().map(|(_, filter)| filter.bytes()).collect::<Vec<usize>>().as_slice());
        let name = path(prefix, b".sieve".as_slice());
        let fd = io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644))?;
        let result = save_into(fd, &order, &offsets, &lanes, at, lsn, head, self.building.as_ref());
        let _ = sys::file::close(fd);
        result.map(|()| self.filters.len())
    }

    pub fn snapshot(&self) -> SieveStats {
        let mut stats = self.stats;
        stats.filters = self.filters.len() as u64;
        stats.bytes = self.used as u64;
        stats
    }
}

pub struct SieveImage {
    pub lsn: u64,
    pub head: [u8; 32],
    pub filters: Vec<([u8; 32], Filter)>,
    pub begun: Option<Build>,
}

impl SieveImage {
    pub fn bytes(&self) -> usize {
        self.filters.iter().map(|(_, filter)| filter.bytes()).sum()
    }
}

fn lane_split(sizes: &[usize]) -> Vec<Vec<usize>> {
    let mut lanes: Vec<Vec<usize>> = (0..IMAGE_LANES).map(|_| Vec::new()).collect();
    let mut loads = [0usize; IMAGE_LANES];
    for (index, size) in sizes.iter().enumerate() {
        let mut lightest = 0usize;
        let mut lane = 1usize;
        while lane < IMAGE_LANES {
            if loads[lane] < loads[lightest] {
                lightest = lane;
            }
            lane += 1;
        }
        loads[lightest] += *size;
        lanes[lightest].push(index);
    }
    lanes
}

fn save_into(fd: i32, order: &[(&[u8; 32], &Filter)], offsets: &[u64], lanes: &[Vec<usize>], total: u64, lsn: u64, head: &[u8; 32], begun: Option<&Build>) -> Result<(), Error> {
    io(sys::file::ftruncate(fd, 0))?;
    io(sys::file::ftruncate(fd, total))?;
    let mut sums = vec![0u64; order.len()];
    let outcome: Result<Vec<Vec<(usize, u64)>>, Error> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for lane in lanes.iter() {
            handles.push(scope.spawn(move || -> Result<Vec<(usize, u64)>, Error> {
                let mut done = Vec::with_capacity(lane.len());
                for index in lane.iter() {
                    let raw = order[*index].1.raw();
                    write_all(fd, raw, offsets[*index])?;
                    done.push((*index, wide_sum(raw)));
                }
                Ok(done)
            }));
        }
        let mut all = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(lane) => all.push(lane?),
                Err(_) => return Err(Error::Io(EIO)),
            }
        }
        Ok(all)
    });
    for lane in outcome?.iter() {
        for (index, sum) in lane.iter() {
            sums[*index] = *sum;
        }
    }
    let mut index_bytes = vec![0u8; order.len() * IMAGE_ENTRY];
    for (index, (account, filter)) in order.iter().enumerate() {
        let entry = &mut index_bytes[index * IMAGE_ENTRY..(index + 1) * IMAGE_ENTRY];
        entry[0..32].copy_from_slice(account.as_slice());
        put_u64(entry, 32, filter.blocks);
        put_u64(entry, 40, sums[index]);
    }
    if let Some(build) = begun {
        let last = index_bytes.len() - IMAGE_ENTRY;
        put_u64(&mut index_bytes[last..], 32, build.filter.blocks | BEGUN);
        let mut trailer = [0u8; IMAGE_BEGUN];
        put_u64(&mut trailer, 0, build.base);
        put_u64(&mut trailer, 8, build.size as u64);
        put_u64(&mut trailer, 16, build.reached());
        index_bytes.extend_from_slice(trailer.as_slice());
    }
    write_all(fd, index_bytes.as_slice(), IMAGE_FIXED as u64)?;
    io(sys::file::fsync(fd))?;
    let mut fixed = [0u8; IMAGE_FIXED];
    put_u64(&mut fixed, 0, IMAGE_MAGIC);
    put_u64(&mut fixed, 8, lsn);
    fixed[16..48].copy_from_slice(head.as_slice());
    put_u64(&mut fixed, 48, order.len() as u64);
    let seal = wide_sum(index_bytes.as_slice()) ^ wide_sum(&fixed[0..56]);
    put_u64(&mut fixed, 56, seal);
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
    if read_full(fd, fixed.as_mut_slice(), 0)? != IMAGE_FIXED || get_u64(&fixed, 0) != IMAGE_MAGIC {
        return Ok(None);
    }
    let count = get_u64(&fixed, 48);
    if count > (1 << 24) {
        return Ok(None);
    }
    let mut index_bytes = vec![0u8; count as usize * IMAGE_ENTRY];
    if read_full(fd, index_bytes.as_mut_slice(), IMAGE_FIXED as u64)? != index_bytes.len() {
        return Ok(None);
    }
    let listed = index_bytes.len();
    let unfinished = listed > 0 && get_u64(&index_bytes[listed - IMAGE_ENTRY..], 32) & BEGUN != 0;
    if unfinished {
        index_bytes.resize(listed + IMAGE_BEGUN, 0);
        if read_full(fd, &mut index_bytes[listed..], (IMAGE_FIXED + listed) as u64)? != IMAGE_BEGUN {
            return Ok(None);
        }
    }
    if wide_sum(index_bytes.as_slice()) ^ wide_sum(&fixed[0..56]) != get_u64(&fixed, 56) {
        return Ok(None);
    }
    let mut accounts = Vec::with_capacity(count as usize);
    let mut sizes = Vec::with_capacity(count as usize);
    let mut sums = Vec::with_capacity(count as usize);
    let mut offsets = Vec::with_capacity(count as usize);
    let mut at = (IMAGE_FIXED + index_bytes.len()) as u64;
    for entry in index_bytes[..listed].chunks_exact(IMAGE_ENTRY) {
        let mut account = [0u8; 32];
        account.copy_from_slice(&entry[0..32]);
        let blocks = if unfinished && accounts.len() + 1 == count as usize { get_u64(entry, 32) & !BEGUN } else { get_u64(entry, 32) };
        if blocks == 0 || blocks > (1 << 40) {
            return Ok(None);
        }
        accounts.push(account);
        sizes.push(blocks as usize * 32);
        sums.push(get_u64(entry, 40));
        offsets.push(at);
        at += blocks * 32;
    }
    let lanes = lane_split(sizes.as_slice());
    let outcome: Result<Vec<Vec<(usize, Filter)>>, Error> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for lane in lanes.iter() {
            let sizes = &sizes;
            let sums = &sums;
            let offsets = &offsets;
            handles.push(scope.spawn(move || -> Result<Vec<(usize, Filter)>, Error> {
                let mut done = Vec::with_capacity(lane.len());
                for index in lane.iter() {
                    let mut filter = Filter::zeroed((sizes[*index] / 32) as u64);
                    let raw = filter.raw_mut();
                    if read_full(fd, raw, offsets[*index])? != raw.len() || wide_sum(raw) != sums[*index] {
                        return Err(Error::Corrupt(0));
                    }
                    done.push((*index, filter));
                }
                Ok(done)
            }));
        }
        let mut all = Vec::new();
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
            slots[index] = Some(filter);
        }
    }
    let mut head = [0u8; 32];
    head.copy_from_slice(&fixed[16..48]);
    let mut filters = Vec::with_capacity(accounts.len());
    for (index, slot) in slots.into_iter().enumerate() {
        match slot {
            Some(filter) => filters.push((accounts[index], filter)),
            None => return Ok(None),
        }
    }
    let mut begun = None;
    if unfinished {
        if let Some((account, filter)) = filters.pop() {
            let trailer = &index_bytes[listed..];
            begun = Some(Build { account, base: get_u64(trailer, 0), size: get_u64(trailer, 8) as u8, bucket: get_u64(trailer, 16), overflow: Vec::new(), filter });
        }
    }
    Ok(Some(SieveImage { lsn: get_u64(&fixed, 8), head, filters, begun }))
}
