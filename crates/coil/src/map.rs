use crate::codec::{PAGE_SIZE, get_u64, push_u64};
use crate::io::{CORRUPT_BASE, CORRUPT_META, Error, Fault, File, READ, bits, io, locked, read_full, write_all};
use crate::hands::share;
use crate::page;
use crate::roster::Roster;
use crate::rosterfile::{self, Claims};
use ::record::manifest;
use pagemap::free::FreeMap;
use pagemap::number::{in_base, own_slot, slot_of};
use pagemap::record::{Body, HEAD, Head, decode_head};
use pagemap::table::{GRANULE, GRANULE_BYTES, GROUP, MOST_GRANULES, TableHead, decode_table_head, dir_entry, dir_sound, encode_table_head, sum_of};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sysraw::Mapping;
use sysraw::numbers::{MADV_NOHUGEPAGE, MAP_NORESERVE};

pub const PAGE_NUMBERS: u64 = 4_294_967_296;
const TABLE_BYTES: usize = 17_179_869_184;
const FILL_BYTES: usize = 4_294_967_296;
pub const FILL_UNIT: usize = 16;
const VIEWS_KEPT: usize = 3;
const CHECK_HANDS: usize = 32;
const GROUP_BYTES: usize = GROUP as usize * GRANULE_BYTES;
const FOLD_LEAST: u64 = 64 << 20;
pub use ::record::manifest::{FORMAT, MAGIC, Pin, decode_meta, decode_pin, encode_meta, encode_pin};

pub struct Live {
    words: Mapping,
    fills: Mapping,
    touched: Vec<AtomicU64>,
    fault: Fault,
}

impl Live {
    pub fn new() -> Result<Live, Error> {
        let words = io(Mapping::anonymous(TABLE_BYTES, MAP_NORESERVE))?;
        let fills = io(Mapping::anonymous(FILL_BYTES, MAP_NORESERVE))?;
        for room in [&words, &fills] {
            let _ = room.advise(MADV_NOHUGEPAGE);
        }
        let touched = (0..MOST_GRANULES / 64).map(|_| AtomicU64::new(0)).collect();
        Ok(Live { words, fills, touched, fault: Fault::new() })
    }

    pub fn fault(&self) -> Fault {
        self.fault.clone()
    }

    #[inline(always)]
    pub fn is_faulted(&self) -> bool {
        self.fault.is_tripped()
    }

    #[inline(always)]
    pub fn check_fault(&self) -> Result<(), Error> {
        self.fault.check(CORRUPT_META)
    }

    #[inline(always)]
    fn word(&self, page: u64) -> &AtomicU32 {
        unsafe { &*(self.words.as_ptr() as *const AtomicU32).add(page as usize) }
    }

    #[inline(always)]
    pub fn load(&self, page: u64) -> u32 {
        if page >= PAGE_NUMBERS {
            return 0;
        }
        self.word(page).load(Ordering::Acquire)
    }

    fn fill_of(&self, page: u64) -> Option<&AtomicU8> {
        (page < PAGE_NUMBERS).then(|| unsafe { &*(self.fills.as_ptr() as *const AtomicU8).add(page as usize) })
    }

    pub fn fill(&self, page: u64) -> usize {
        self.fill_of(page).map_or(0, |fill| fill.load(Ordering::Relaxed) as usize * FILL_UNIT)
    }

    pub fn is_filter(&self, page: u64) -> bool {
        self.fill(page) == 0
    }

    pub fn units(&self, page: u64) -> u8 {
        (self.fill(page) / FILL_UNIT) as u8
    }

    pub fn set_fill(&self, page: u64, units: u8) {
        if let Some(fill) = self.fill_of(page) {
            fill.store(units, Ordering::Relaxed);
        }
    }

    pub fn fills(&self, first: u64, count: usize, out: &mut Vec<u8>) {
        out.clear();
        out.extend((first..first + count as u64).filter_map(|page| self.fill_of(page)).map(|fill| fill.load(Ordering::Relaxed)));
    }

    fn touch(&self, granule: u64) {
        let Some(word) = self.touched.get((granule >> 6) as usize) else {
            self.fault.trip();
            return;
        };
        let bit = 1u64 << (granule & 63);
        if word.load(Ordering::Relaxed) & bit == 0 {
            word.fetch_or(bit, Ordering::AcqRel);
        }
    }

    pub fn store(&self, page: u64, word: u32) {
        if page >= PAGE_NUMBERS {
            return;
        }
        self.touch(page / GRANULE);
        self.word(page).store(word, Ordering::Release);
    }

    pub fn granules(&self) -> u64 {
        for (index, slot) in self.touched.iter().enumerate().rev() {
            let word = slot.load(Ordering::Acquire);
            if word != 0 {
                return index as u64 * 64 + 64 - word.leading_zeros() as u64;
            }
        }
        0
    }

    fn touched(&self, first: u64, end: u64) -> impl Iterator<Item = u64> + '_ {
        let words = (first >> 6..end.div_ceil(64)).filter_map(|at| Some((at, self.touched.get(at as usize)?.load(Ordering::Acquire))));
        words.flat_map(|(at, word)| bits(word).map(move |bit| at << 6 | bit)).filter(move |granule| (first..end).contains(granule))
    }

    pub fn each_word<F: FnMut(u64, u32)>(&self, first: u64, count: u64, mut visit: F) {
        let end = (first + count).min(PAGE_NUMBERS);
        for granule in self.touched(first / GRANULE, end.div_ceil(GRANULE)) {
            for page in (granule * GRANULE).max(first)..((granule + 1) * GRANULE).min(end) {
                let word = self.word(page).load(Ordering::Acquire);
                if word != 0 {
                    visit(page, word);
                }
            }
        }
    }

    fn copy_granule(&self, granule: u64, mark: u32, out: &mut Vec<u8>) -> bool {
        let from = out.len();
        for page in granule * GRANULE..(granule + 1) * GRANULE {
            let word = self.load(page);
            out.extend_from_slice(&(if word == 0 { 0 } else { word | mark }).to_le_bytes());
        }
        let any = out.iter().skip(from).any(|byte| *byte != 0);
        if !any {
            out.truncate(from);
        }
        any
    }

    unsafe fn table(&self) -> &mut [u32] {
        unsafe { std::slice::from_raw_parts_mut(self.words.as_ptr() as *mut u32, PAGE_NUMBERS as usize) }
    }

    fn touch_range(&self, first: u64, count: u64) {
        if count > 0 {
            (first / GRANULE..=(first + count - 1) / GRANULE).for_each(|granule| self.touch(granule));
        }
    }
}

pub struct Pairs {
    pub seq: u64,
    pub lsn: u64,
    pub entries: Vec<(u32, u32, u32)>,
}

impl Pairs {
    pub fn find(&self, page: u64) -> Option<(u32, u32)> {
        let at = self.entries.binary_search_by_key(&page, |entry| entry.0 as u64).ok()?;
        self.entries.get(at).map(|entry| (entry.1, entry.2))
    }
}

pub struct Space {
    pub free: FreeMap,
    pub quarantine: Vec<u32>,
    pub floor: u64,
}

pub struct Shared {
    pub live: Live,
    pub fault: Fault,
    pub space: Mutex<Space>,
    pub views: Mutex<VecDeque<Arc<Pairs>>>,
    pub pages: i32,
    pub base: i32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Audit {
    pub slots: u64,
    pub named: u64,
    pub free: u64,
    pub quarantined: u64,
    pub twice: u64,
}

impl Shared {
    pub fn new(live: Live, free: FreeMap, quarantine: Vec<u32>, pages: i32, base: i32) -> Shared {
        let fault = live.fault();
        Shared {
            live,
            fault,
            space: Mutex::new(Space { free, quarantine, floor: 0 }),
            views: Mutex::new(VecDeque::new()),
            pages,
            base,
        }
    }

    #[inline(always)]
    pub fn is_faulted(&self) -> bool {
        self.fault.is_tripped()
    }

    #[inline(always)]
    pub fn check_fault(&self) -> Result<(), Error> {
        self.fault.check(CORRUPT_META)
    }

    #[inline(always)]
    pub fn place(&self, page: u64) -> Option<(i32, u64)> {
        let word = self.live.load(page);
        if word == 0 {
            return None;
        }
        Some(self.at(word))
    }

    #[inline(always)]
    pub fn at(&self, word: u32) -> (i32, u64) {
        (if in_base(word) { self.base } else { self.pages }, slot_of(word) * PAGE_SIZE as u64)
    }

    pub fn word_at(&self, seq: u64, page: u64) -> u32 {
        let views = locked(self.views.lock());
        let after = views.iter().filter(|pairs| pairs.seq > seq).find_map(|pairs| pairs.find(page));
        let own = || views.iter().filter(|pairs| pairs.seq == seq).find_map(|pairs| pairs.find(page));
        match (after, after.map_or_else(own, |_| None)) {
            (Some((old, _)), _) => old,
            (None, Some((_, new))) => new,
            (None, None) => self.live.load(page),
        }
    }

    pub fn publish(&self, pairs: Arc<Pairs>) {
        let mut views = locked(self.views.lock());
        views.push_back(pairs);
        while views.len() > VIEWS_KEPT {
            let _ = views.pop_front();
        }
    }

    pub fn audit(&self) -> Audit {
        let space = locked(self.space.lock());
        let slots = space.free.slots();
        let mut seen = FreeMap::new();
        seen.extend(slots);
        seen.release_run(1, slots.max(1) - 1);
        let mut named = 0u64;
        let mut twice = 0u64;
        self.live.each_word(0, PAGE_NUMBERS, |_, word| {
            let slot = own_slot(word);
            if slot != 0 {
                named += 1;
                if !seen.take(slot) {
                    twice += 1;
                }
            }
        });
        for word in space.quarantine.iter() {
            if !seen.take(own_slot(*word)) {
                twice += 1;
            }
        }
        let mut at = 0u64;
        while let Some(slot) = space.free.after(at) {
            if !seen.take(slot) {
                twice += 1;
            }
            at = slot + 1;
        }
        Audit { slots, named, free: space.free.free(), quarantined: space.quarantine.len() as u64, twice }
    }
}

pub fn generation_file(epoch: u64) -> &'static [u8] {
    if epoch % 2 == 0 { b".gen0" } else { b".gen1" }
}

pub fn table_file(epoch: u64) -> &'static [u8] {
    if epoch % 2 == 0 { b".tab0" } else { b".tab1" }
}

pub struct Layout<'a> {
    pub live: &'a Live,
    pub roster: &'a Roster,
}

pub fn write_table(fd: &File, layout: &Layout<'_>, store: u64, mark: &Mark, bit: u32) -> Result<u64, Error> {
    let Layout { live, roster } = *layout;
    let Mark { epoch, seq, lsn, .. } = *mark;
    live.check_fault()?;
    fd.cut(0)?;
    let granules = live.granules();
    let mut head = TableHead { store, epoch, seq, lsn, granules, chunks: 0, fixes: 0, dir_sum: 0, sums_sum: 0, fixes_sum: sum_of(&[]) };
    let mut dir = vec![0u8; granules as usize * 4];
    let mut sums: Vec<u8> = Vec::new();
    let mut group: Vec<u8> = Vec::with_capacity(GROUP_BYTES);
    let mut at = head.chunks_at();
    let mut left = live.touched(0, granules);
    loop {
        let granule = left.next();
        if let Some(granule) = granule {
            if live.copy_granule(granule, bit, &mut group) {
                head.chunks += 1;
                pagemap::number::put_u32(dir.as_mut_slice(), granule as usize * 4, head.chunks as u32);
            }
        }
        if group.len() == GROUP_BYTES || (granule.is_none() && !group.is_empty()) {
            push_u64(&mut sums, sum_of(group.as_slice()));
            write_all(fd.0, group.as_slice(), at)?;
            at += group.len() as u64;
            group.clear();
        }
        if granule.is_none() {
            break;
        }
    }
    live.check_fault()?;
    head.dir_sum = sum_of(dir.as_slice());
    head.sums_sum = sum_of(sums.as_slice());
    write_all(fd.0, dir.as_slice(), head.dir_at())?;
    write_all(fd.0, sums.as_slice(), head.sums_at())?;
    fd.cut(head.end())?;
    let end = rosterfile::write(fd, head.end(), roster, live)?;
    let mut block = vec![0u8; pagemap::number::BLOCK as usize];
    encode_table_head(&head, block.as_mut_slice());
    write_all(fd.0, block.as_slice(), 0)?;
    fd.sync()?;
    Ok(end)
}

fn read_exact(fd: i32, at: u64, len: usize) -> Result<Option<Vec<u8>>, Error> {
    let mut bytes = vec![0u8; len];
    if read_full(fd, bytes.as_mut_slice(), at)? != len {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn table_head(fd: i32, store: u64) -> Result<Option<TableHead>, Error> {
    let Some(block) = read_exact(fd, 0, pagemap::number::BLOCK as usize)? else { return Ok(None) };
    match decode_table_head(block.as_slice()) {
        Some(head) if head.store == store && io(sysraw::file::size(fd))? >= head.end() => Ok(Some(head)),
        _ => Ok(None),
    }
}

struct Chunks<'a> {
    granules: &'a [u64],
    at: u64,
    sum: u64,
}

fn load_chunks(fd: i32, chunks: &Chunks<'_>, live: &Live) -> Result<bool, Error> {
    let bytes = read_exact(fd, chunks.at, chunks.granules.len() * GRANULE_BYTES)?;
    let Some(bytes) = bytes.filter(|bytes| sum_of(bytes.as_slice()) == chunks.sum) else { return Ok(false) };
    let pages = chunks.granules.iter().flat_map(|granule| granule * GRANULE..(granule + 1) * GRANULE);
    pages.zip(bytes.chunks_exact(4)).for_each(|(page, word)| live.store(page, pagemap::number::get_u32(word, 0)));
    Ok(true)
}

fn load_table(fd: i32, head: &TableHead, live: &Live) -> Result<bool, Error> {
    let Some(dir) = read_exact(fd, head.dir_at(), head.granules as usize * 4)? else { return Ok(false) };
    if !dir_sound(dir.as_slice(), head) {
        return Ok(false);
    }
    let Some(sums) = read_exact(fd, head.sums_at(), head.groups() as usize * 8)? else { return Ok(false) };
    if sum_of(sums.as_slice()) != head.sums_sum {
        return Ok(false);
    }
    let granules: Vec<u64> = (0..head.granules).filter(|granule| dir_entry(dir.as_slice(), *granule as usize) != 0).collect();
    let places = (head.chunks_at()..).step_by(GROUP_BYTES).zip(sums.chunks_exact(8));
    let chunks = granules.chunks(GROUP as usize).zip(places).map(|(granules, (at, sum))| Chunks { granules, at, sum: get_u64(sum, 0) }).collect();
    for whole in share(CHECK_HANDS, chunks, |chunks| load_chunks(fd, &chunks, live))? {
        if !whole? {
            return Ok(false);
        }
    }
    let Some(fixes) = read_exact(fd, head.fixes_at(), head.fixes as usize * pagemap::table::FIX)? else { return Ok(false) };
    let table = unsafe { live.table() };
    if sum_of(fixes.as_slice()) != head.fixes_sum || !pagemap::replay::fix(table, fixes.as_slice(), head.fixes as usize) {
        return Ok(false);
    }
    for index in 0..head.fixes as usize {
        live.touch(pagemap::table::fix_at(fixes.as_slice(), index).0 as u64 / GRANULE);
    }
    Ok(true)
}

pub fn read_record(fd: i32, at: u64, store: u64, epoch: u64, seq: u64) -> Result<Option<(Head, Vec<u8>)>, Error> {
    let mut first = [0u8; HEAD];
    if read_full(fd, first.as_mut_slice(), at)? != HEAD {
        return Ok(None);
    }
    let head = match decode_head(first.as_slice()) {
        Some(head) if head.store == store && head.epoch == epoch && head.seq == seq => head,
        _ => return Ok(None),
    };
    let Some(body) = read_exact(fd, at + HEAD as u64, head.body_len as usize)? else { return Ok(None) };
    if Body::of(&head, body.as_slice()).is_none() {
        return Ok(None);
    }
    Ok(Some((head, body)))
}

fn begun(prefix: &[u8], store: u64, epoch: u64) -> Result<bool, Error> {
    let Some(fd) = File::open(prefix, generation_file(epoch), READ)? else { return Ok(false) };
    let mut first = [0u8; HEAD];
    if read_full(fd.0, first.as_mut_slice(), 0)? != HEAD {
        return Ok(false);
    }
    match decode_head(first.as_slice()) {
        Some(head) if head.store == store && head.epoch == epoch => Ok(read_record(fd.0, 0, store, epoch, head.seq)?.is_some()),
        _ => Ok(false),
    }
}

fn goes_on(fd: i32, from: u64, store: u64, epoch: u64, seq: u64) -> Result<bool, Error> {
    let end = io(sysraw::file::size(fd))?;
    let mut at = from + pagemap::number::BLOCK;
    let mut first = [0u8; HEAD];
    while at < end {
        if read_full(fd, first.as_mut_slice(), at)? != HEAD {
            return Ok(false);
        }
        if decode_head(first.as_slice()).is_some_and(|head| head.store == store && head.epoch == epoch && head.seq > seq) {
            return Ok(true);
        }
        at += pagemap::number::BLOCK;
    }
    Ok(false)
}

pub fn fold_due(generation_bytes: u64, table_bytes: u64, limit: u64, records: u64) -> bool {
    let limit = if limit > 0 { limit } else { FOLD_LEAST.max(table_bytes / 4) };
    records >= 2 && generation_bytes > limit
}

struct Loaded {
    live: Live,
    roster: Roster,
    table_bytes: u64,
    records: Vec<(u64, Head)>,
    last: Option<(Head, Vec<u8>)>,
    gone: Vec<u32>,
    end: u64,
}

fn load_epoch(prefix: &[u8], store: u64, epoch: u64, most: usize) -> Result<Option<Loaded>, Error> {
    let Some(table_fd) = File::open(prefix, table_file(epoch), READ)? else { return Ok(None) };
    let head = match table_head(table_fd.0, store)? {
        Some(head) if head.epoch == epoch => head,
        _ => return Ok(None),
    };
    let live = Live::new()?;
    if !load_table(table_fd.0, &head, &live)? {
        return Ok(None);
    }
    let (roster, table_bytes) = match rosterfile::load(table_fd.0, head.end(), &live) {
        Err(Error::Corrupt(_)) => return Ok(None),
        loaded => loaded?,
    };
    let mut loaded = Loaded { live, roster, table_bytes, records: Vec::new(), last: None, gone: Vec::new(), end: 0 };
    let Some(fd) = File::open(prefix, generation_file(epoch), READ)? else { return Ok(Some(loaded)) };
    let table = unsafe { loaded.live.table() };
    let mut at = 0u64;
    while loaded.records.len() < most {
        let seq = head.seq + loaded.records.len() as u64 + 1;
        let (record, bytes) = match read_record(fd.0, at, store, epoch, seq)? {
            Some(read) => read,
            None => {
                if goes_on(fd.0, at, store, epoch, seq)? {
                    return Err(Error::Corrupt(CORRUPT_META));
                }
                break;
            }
        };
        let Some(body) = Body::of(&record, bytes.as_slice()) else { break };
        loaded.gone.clear();
        let shape = manifest::shape(body.meta()).filter(|shape| shape.fills.len() == body.pairs).ok_or(Error::Corrupt(CORRUPT_META))?;
        if !pagemap::replay::clear_dropped(table, &body) || !pagemap::replay::apply(table, &body, record.slots, &mut loaded.gone) {
            return Err(Error::Corrupt(CORRUPT_META));
        }
        loaded.roster.replay(shape.groups).ok_or(Error::Corrupt(CORRUPT_META))?;
        for (index, fill) in shape.fills.iter().enumerate() {
            let page = body.pair(index).0 as u64;
            loaded.live.touch(page / GRANULE);
            loaded.live.set_fill(page, *fill);
        }
        for index in 0..body.runs {
            let (page, _, count, _) = body.run(index);
            loaded.live.touch_range(page as u64, count as u64);
        }
        loaded.records.push((at, record));
        at += record.span();
        loaded.last = Some((record, bytes));
    }
    loaded.end = at;
    Ok(Some(loaded))
}

enum Seal {
    Sum(u64),
    Lsn(u32),
}

fn check_pages(pages: i32, wanted: &[(u64, u64, Seal)]) -> Result<bool, Error> {
    let chunk = wanted.len().div_ceil(CHECK_HANDS * 8).max(1);
    let checked = share(CHECK_HANDS, wanted.chunks(chunk).collect(), |chunk| {
        let mut room = io(Mapping::anonymous(PAGE_SIZE, 0))?;
        let bytes = unsafe { room.as_mut_slice() };
        for (page, slot, seal) in chunk {
            let whole = read_full(pages, bytes, slot * PAGE_SIZE as u64) == Ok(PAGE_SIZE) && page::verify(bytes, *page);
            let same = match seal {
                Seal::Sum(sum) => page::stored_checksum(bytes) == *sum,
                Seal::Lsn(lsn) => page::lsn(bytes) as u32 == *lsn,
            };
            if !whole || !same {
                return Ok(false);
            }
            page::check_entries(bytes).ok_or(Error::Corrupt(crate::io::CORRUPT_PAGE))?;
        }
        Ok(true)
    })?;
    checked.into_iter().try_fold(true, |sound, part| Ok(sound & part?))
}

fn check_newest(pages: i32, record: &Head, bytes: &[u8]) -> Result<bool, Error> {
    let Some(body) = Body::of(record, bytes) else { return Ok(false) };
    let mut wanted: Vec<(u64, u64, Seal)> = Vec::with_capacity(body.pairs);
    for index in 0..body.pairs {
        let (page, word, sum) = body.pair(index);
        wanted.push((page as u64, slot_of(word), Seal::Sum(sum)));
    }
    for index in 0..body.runs {
        let (page, word, count, lsn) = body.run(index);
        wanted.extend((0..count as u64).map(|step| (page as u64 + step, slot_of(word) + step, Seal::Lsn(lsn))));
    }
    check_pages(pages, wanted.as_slice())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Mark {
    pub epoch: u64,
    pub seq: u64,
    pub lsn: u64,
    pub end: u64,
    pub records: u64,
    pub table_bytes: u64,
    pub sum: u64,
}

pub struct Recovered {
    pub shared: Shared,
    pub roster: Roster,
    pub claims: Claims,
    pub mark: Mark,
    pub meta: Vec<u8>,
    pub kept_from: Option<Vec<u8>>,
    pub fell_back: bool,
}

fn meta_of(record: &Head, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    match Body::of(record, bytes) {
        Some(body) => Ok(body.meta().to_vec()),
        None => Err(Error::Corrupt(CORRUPT_META)),
    }
}

fn older_meta(prefix: &[u8], store: u64, loaded: &Loaded, epoch: u64) -> Result<Option<Vec<u8>>, Error> {
    let count = loaded.records.len();
    if count < 2 {
        return Ok(None);
    }
    let Some(fd) = File::open(prefix, generation_file(epoch), READ)? else { return Ok(None) };
    let &(at, head) = loaded.records.get(count - 2).ok_or(Error::Corrupt(CORRUPT_META))?;
    match read_record(fd.0, at, store, epoch, head.seq)? {
        Some((record, bytes)) => Ok(Some(meta_of(&record, bytes.as_slice())?)),
        None => Ok(None),
    }
}

fn epochs(prefix: &[u8], store: u64) -> Result<Vec<u64>, Error> {
    let mut found = Vec::new();
    for file in [table_file(0), table_file(1)] {
        let Some(fd) = File::open(prefix, file, READ)? else { continue };
        found.extend(table_head(fd.0, store)?.map(|head| head.epoch).filter(|epoch| table_file(*epoch) == file));
    }
    found.sort_unstable_by(|a, b| b.cmp(a));
    Ok(found)
}

pub fn recover(prefix: &[u8], store: u64, pages: i32, base: i32, read_only: bool, older: bool) -> Result<Recovered, Error> {
    let damaged = if read_only { CORRUPT_BASE } else { CORRUPT_META };
    let epochs = epochs(prefix, store)?;
    let mut drop_newest = older;
    let mut fell_back = false;
    let mut at = 0usize;
    let mut most = usize::MAX;
    let mut emptied: Option<u64> = None;
    let mut cuts: Vec<(&'static [u8], u64)> = Vec::new();
    loop {
        let Some(&epoch) = epochs.get(at) else {
            return Err(Error::Corrupt(damaged));
        };
        let loaded = match load_epoch(prefix, store, epoch, most)? {
            Some(loaded) => loaded,
            None => {
                at += 1;
                most = usize::MAX;
                continue;
            }
        };
        let (record, bytes) = match &loaded.last {
            Some((record, bytes)) => (*record, bytes),
            None => {
                if at + 1 < epochs.len() {
                    cuts.push((table_file(epoch), 0));
                }
                at += 1;
                most = usize::MAX;
                continue;
            }
        };
        let forced = drop_newest && (loaded.records.len() > 1 || at + 1 < epochs.len());
        drop_newest = false;
        let sound = !forced && check_newest(pages, &record, bytes.as_slice())?;
        if !sound {
            if read_only || fell_back {
                return Err(Error::Corrupt(damaged));
            }
            fell_back = true;
            let Some(&(cut, _)) = loaded.records.last() else {
                return Err(Error::Corrupt(damaged));
            };
            cuts.push((generation_file(epoch), cut));
            most = loaded.records.len() - 1;
            if most == 0 {
                emptied = Some(epoch);
            }
            continue;
        }
        if emptied != Some(epoch + 1) && begun(prefix, store, epoch + 1)? {
            return Err(Error::Corrupt(damaged));
        }
        let meta = meta_of(&record, bytes.as_slice())?;
        let kept_from = older_meta(prefix, store, &loaded, epoch)?;
        let size = io(sysraw::file::size(pages))? / PAGE_SIZE as u64;
        let slots = record.slots.min(size).max(1);
        if !read_only {
            if size > slots {
                io(sys::file::ftruncate(pages, slots * PAGE_SIZE as u64))?;
            }
            let fd = File::made(prefix, generation_file(epoch))?;
            if io(sysraw::file::size(fd.0))? != loaded.end {
                fd.cut(loaded.end)?;
            }
        }
        let mut free = FreeMap::new();
        free.extend(slots);
        free.release_run(1, slots - 1);
        let mut named = true;
        loaded.live.each_word(0, PAGE_NUMBERS, |_, word| named &= own_slot(word) == 0 || free.take(own_slot(word)));
        named &= loaded.gone.iter().all(|word| free.take(own_slot(*word)));
        if !named {
            return Err(Error::Corrupt(damaged));
        }
        if !read_only {
            for (file, length) in cuts.iter() {
                File::made(prefix, file)?.cut(*length)?;
            }
        }
        let mark = Mark { epoch, seq: record.seq, lsn: record.lsn, end: loaded.end, records: loaded.records.len() as u64, table_bytes: loaded.table_bytes, sum: record.body_sum };
        let Loaded { live, roster, gone, .. } = loaded;
        return Ok(Recovered {
            claims: rosterfile::claims(&roster, &live)?,
            shared: Shared::new(live, free, gone, pages, base),
            roster,
            mark,
            meta,
            kept_from,
            fell_back,
        });
    }
}

pub fn first_table(prefix: &[u8], store: u64, layout: &Layout<'_>, bit: u32) -> Result<u64, Error> {
    for file in [b".gen0".as_slice(), b".gen1".as_slice(), b".tab1".as_slice()] {
        File::made(prefix, file)?.cut(0)?;
    }
    let fd = File::made(prefix, b".tab0")?;
    write_table(&fd, layout, store, &Mark::default(), bit)
}

pub fn create(prefix: &[u8], store: u64, pages: i32, base: i32) -> Result<Recovered, Error> {
    let (live, roster) = (Live::new()?, Roster::new());
    let mark = Mark { table_bytes: first_table(prefix, store, &Layout { live: &live, roster: &roster }, 0)?, ..Mark::default() };
    let mut free = FreeMap::new();
    free.extend(1);
    Ok(Recovered { claims: rosterfile::claims(&roster, &live)?, shared: Shared::new(live, free, Vec::new(), pages, base), roster, mark, meta: Vec::new(), kept_from: None, fell_back: false })
}

pub fn fresh_id() -> u64 {
    let mut bytes = [0u8; 8];
    if sys::file::fill_random(bytes.as_mut_slice()).is_err() {
        return sys::time::realtime_nanos() | 1;
    }
    u64::from_le_bytes(bytes) | 1
}

pub struct Newest {
    pub epoch: u64,
    pub seq: u64,
    pub lsn: u64,
    pub end: u64,
    pub sum: u64,
    pub meta: Vec<u8>,
}

pub fn newest(prefix: &[u8], store: u64) -> Result<Option<Newest>, Error> {
    for epoch in epochs(prefix, store)? {
        let Some(table) = File::open(prefix, table_file(epoch), READ)? else { continue };
        let Some(head) = table_head(table.0, store)? else { continue };
        let Some(fd) = File::open(prefix, generation_file(epoch), READ)? else { continue };
        let (mut at, mut seq) = (0u64, head.seq + 1);
        let mut last: Option<Newest> = None;
        while let Some((record, bytes)) = read_record(fd.0, at, store, epoch, seq)? {
            at += record.span();
            seq += 1;
            last = Some(Newest { epoch, seq: record.seq, lsn: record.lsn, end: at, sum: record.body_sum, meta: meta_of(&record, bytes.as_slice())? });
        }
        if last.is_some() {
            return Ok(last);
        }
    }
    Ok(None)
}

pub fn encode_record(head: &mut Head, pairs: &[(u32, u32, u64)], drops: &[(u32, u32)], meta: &[u8]) -> Vec<u8> {
    let mut record = vec![0u8; HEAD];
    record.reserve(pairs.len() * pagemap::record::PAIR + drops.len() * pagemap::record::DROP + meta.len() + 4096);
    for (page, word, sum) in pairs.iter() {
        pagemap::record::push_pair(&mut record, *page, *word, *sum);
    }
    for (page, order) in drops.iter() {
        pagemap::record::push_drop(&mut record, *page, *order);
    }
    record.extend_from_slice(meta);
    head.pairs = pairs.len() as u32;
    head.drops = drops.len() as u32;
    head.meta_len = meta.len() as u64;
    pagemap::record::finish(head, &mut record);
    record
}

pub fn first_record(prefix: &[u8], store: u64, lsn: u64, slots: u64, flags: u32, meta: &[u8]) -> Result<u64, Error> {
    let fd = File::made(prefix, b".gen0")?;
    let mut head = Head { store, epoch: 0, seq: 1, lsn, pairs: 0, runs: 0, drops: 0, flags, meta_len: 0, slots, body_len: 0, body_sum: 0 };
    let record = encode_record(&mut head, &[], &[], meta);
    io(sys::file::ftruncate(fd.0, 0))?;
    write_all(fd.0, record.as_slice(), 0)?;
    fd.sync()?;
    Ok(record.len() as u64)
}
