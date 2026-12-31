use crate::codec::{PAGE_SIZE, get_u64, push_u64};
use crate::io::{CORRUPT_BASE, CORRUPT_META, Error, Fault, io, path, read_full, write_all};
use crate::page;
use pagemap::free::FreeMap;
use pagemap::number::{BASE_BIT, MOST_SLOTS, in_base, own_slot, padded, slot_of};
use pagemap::record::{Body, HEAD, Head, decode_head};
use pagemap::table::{GRANULE, GRANULE_BYTES, GROUP, MOST_GRANULES, TableHead, decode_table_head, dir_entry, dir_sound, encode_table_head, push_fix, sum_of};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use sys::numbers::{AT_FDCWD, EIO, ENOENT, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};
use sysraw::Mapping;
use sysraw::numbers::{MADV_NOHUGEPAGE, MAP_NORESERVE};
use uring::{Config as RingConfig, Ring, Sqe};

pub const PAGE_NUMBERS: u64 = 4_294_967_296;
const TABLE_BYTES: usize = 17_179_869_184;
const GRANT_TRIES: u32 = 64;
const VIEWS_KEPT: usize = 3;
const CHECK_DEPTH: usize = 64;
const GROUP_BYTES: usize = GROUP as usize * GRANULE_BYTES;
const FOLD_LEAST: u64 = 64 << 20;
pub use ::record::manifest::{FORMAT, MAGIC, Pin, decode_meta, decode_pin, encode_meta, encode_pin};

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub struct Live {
    words: Mapping,
    touched: Vec<AtomicU64>,
    fault: Fault,
}

impl Live {
    pub fn new() -> Result<Live, Error> {
        let words = io(Mapping::anonymous(TABLE_BYTES, MAP_NORESERVE))?;
        let _ = words.advise(MADV_NOHUGEPAGE);
        let mut touched = Vec::with_capacity(MOST_GRANULES as usize / 64);
        while touched.len() < MOST_GRANULES as usize / 64 {
            touched.push(AtomicU64::new(0));
        }
        Ok(Live { words, touched, fault: Fault::new() })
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

    pub fn is_touched(&self, granule: u64) -> bool {
        match self.touched.get((granule >> 6) as usize) {
            Some(word) => word.load(Ordering::Acquire) & (1u64 << (granule & 63)) != 0,
            None => {
                self.fault.trip();
                false
            }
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

    pub fn touched_granules(&self) -> u64 {
        let mut total = 0u64;
        for word in self.touched.iter() {
            total += word.load(Ordering::Relaxed).count_ones() as u64;
        }
        total
    }

    fn each_touched<F: FnMut(u64) -> bool>(&self, first: u64, end: u64, mut visit: F) -> bool {
        let mut granule = first;
        while granule < end {
            let Some(slot) = self.touched.get((granule >> 6) as usize) else {
                self.fault.trip();
                return false;
            };
            let word = slot.load(Ordering::Acquire) >> (granule & 63);
            if word == 0 {
                granule = (granule | 63) + 1;
                continue;
            }
            granule += word.trailing_zeros() as u64;
            if granule >= end {
                break;
            }
            if !visit(granule) {
                return false;
            }
            granule += 1;
        }
        true
    }

    pub fn each_word<F: FnMut(u64, u32)>(&self, first: u64, count: u64, mut visit: F) {
        let end = (first + count).min(PAGE_NUMBERS);
        if first >= end {
            return;
        }
        self.each_touched(first / GRANULE, (end + GRANULE - 1) / GRANULE, |granule| {
            let from = (granule * GRANULE).max(first);
            let to = ((granule + 1) * GRANULE).min(end);
            let mut page = from;
            while page < to {
                let word = self.word(page).load(Ordering::Acquire);
                if word != 0 {
                    visit(page, word);
                }
                page += 1;
            }
            true
        });
    }

    pub fn clear(&self, first: u64, count: u64) {
        let end = (first + count).min(PAGE_NUMBERS);
        if first >= end {
            return;
        }
        self.each_touched(first / GRANULE, (end + GRANULE - 1) / GRANULE, |granule| {
            let from = (granule * GRANULE).max(first);
            let to = ((granule + 1) * GRANULE).min(end);
            let mut page = from;
            while page < to {
                self.word(page).store(0, Ordering::Release);
                page += 1;
            }
            true
        });
    }

    fn copy_granule(&self, granule: u64, out: &mut [u8]) -> Result<bool, Error> {
        if out.len() != GRANULE_BYTES || granule >= MOST_GRANULES {
            self.fault.trip();
            return Err(Error::Corrupt(CORRUPT_META));
        }
        let mut any = 0u32;
        let first = granule * GRANULE;
        for (index, slot) in out.chunks_exact_mut(4).take(GRANULE as usize).enumerate() {
            let word = self.word(first + index as u64).load(Ordering::Acquire);
            any |= word;
            let dst = slot.first_chunk_mut::<4>().ok_or(Error::Corrupt(CORRUPT_META))?;
            *dst = word.to_le_bytes();
        }
        Ok(any != 0)
    }

    unsafe fn table(&self) -> &mut [u32] {
        unsafe { std::slice::from_raw_parts_mut(self.words.as_ptr() as *mut u32, PAGE_NUMBERS as usize) }
    }

    fn touch_range(&self, first: u64, count: u64) {
        if count == 0 {
            return;
        }
        let mut granule = first / GRANULE;
        let last = (first + count - 1) / GRANULE;
        while granule <= last && granule < MOST_GRANULES {
            self.touch(granule);
            granule += 1;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Run {
    pub page: u32,
    pub word: u32,
    pub count: u32,
    pub lsn: u32,
}

pub struct Pairs {
    pub seq: u64,
    pub lsn: u64,
    pub entries: Vec<(u32, u32, u32)>,
}

impl Pairs {
    pub fn find(&self, page: u64) -> Option<(u32, u32)> {
        let (mut low, mut high) = (0usize, self.entries.len());
        while low < high {
            let middle = low + (high - low) / 2;
            let entry = *self.entries.get(middle)?;
            if (entry.0 as u64) < page {
                low = middle + 1;
            } else if entry.0 as u64 > page {
                high = middle;
            } else {
                return Some((entry.1, entry.2));
            }
        }
        None
    }
}

pub struct Space {
    pub free: FreeMap,
    pub quarantine: Vec<u32>,
    pub runs: Vec<Run>,
    pub floor: u64,
    pub granted: u64,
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
    pub granted: u64,
    pub twice: u64,
}

impl Shared {
    pub fn new(live: Live, free: FreeMap, quarantine: Vec<u32>, pages: i32, base: i32) -> Shared {
        let fault = live.fault();
        Shared {
            live,
            fault,
            space: Mutex::new(Space { free, quarantine, runs: Vec::new(), floor: 0, granted: 0 }),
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

    pub fn grant(&self, count: u64) -> Result<u64, Error> {
        self.check_fault()?;
        let mut space = lock(&self.space);
        let floor = space.floor;
        match pagemap::place::grant(&mut space.free, count, 1, floor, GRANT_TRIES) {
            Some(first) => {
                space.granted += count;
                Ok(first)
            }
            None => Err(Error::Full),
        }
    }

    pub fn lay(&self, page: u64, slot: u64, count: u64, lsn: u64) -> Result<(), Error> {
        self.check_fault()?;
        if page + count > PAGE_NUMBERS || slot + count > MOST_SLOTS {
            return Err(Error::TooLarge);
        }
        let mut step = 0u64;
        while step < count {
            if self.live.load(page + step) != 0 {
                return Err(Error::Corrupt(crate::io::CORRUPT_SEGMENT));
            }
            step += 1;
        }
        {
            let mut space = lock(&self.space);
            space.granted -= count.min(space.granted);
            let run = Run { page: page as u32, word: slot as u32, count: count as u32, lsn: lsn as u32 };
            let joined = match space.runs.last_mut() {
                Some(last) if last.page as u64 + last.count as u64 == page && last.word as u64 + last.count as u64 == slot && last.lsn == run.lsn => {
                    last.count += run.count;
                    true
                }
                _ => false,
            };
            if !joined {
                space.runs.push(run);
            }
        }
        step = 0;
        while step < count {
            self.live.store(page + step, (slot + step) as u32);
            step += 1;
        }
        Ok(())
    }

    pub fn word_at(&self, seq: u64, page: u64) -> u32 {
        {
            let views = lock(&self.views);
            for pairs in views.iter() {
                if pairs.seq > seq {
                    if let Some((old, _)) = pairs.find(page) {
                        return old;
                    }
                }
            }
            for pairs in views.iter() {
                if pairs.seq == seq {
                    if let Some((_, new)) = pairs.find(page) {
                        return new;
                    }
                }
            }
        }
        self.live.load(page)
    }

    pub fn publish(&self, pairs: Arc<Pairs>) {
        let mut views = lock(&self.views);
        views.push_back(pairs);
        while views.len() > VIEWS_KEPT {
            let _ = views.pop_front();
        }
    }

    pub fn audit(&self) -> Audit {
        let space = lock(&self.space);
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
        Audit { slots, named, free: space.free.free(), quarantined: space.quarantine.len() as u64, granted: space.granted, twice }
    }
}

pub fn open_plain(prefix: &[u8], suffix: &[u8], create: bool) -> Result<Option<i32>, Error> {
    let name = path(prefix, suffix);
    let flags = if create { O_RDWR | O_CREAT | O_CLOEXEC } else { O_RDONLY | O_CLOEXEC };
    match sys::file::openat(AT_FDCWD, name.as_slice(), flags, 0o644) {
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

pub fn generation_file(epoch: u64) -> &'static [u8] {
    if epoch % 2 == 0 { b".gen0" } else { b".gen1" }
}

pub fn table_file(epoch: u64) -> &'static [u8] {
    if epoch % 2 == 0 { b".tab0" } else { b".tab1" }
}

pub struct Closing(pub i32);

impl Drop for Closing {
    fn drop(&mut self) {
        if self.0 >= 0 {
            let _ = sys::file::close(self.0);
        }
    }
}

pub const FOLD_WHOLE: u8 = 0;
pub const FOLD_NO_HEAD: u8 = 1;
pub const FOLD_NO_FIXES: u8 = 2;

pub fn write_table(fd: i32, live: &Live, store: u64, epoch: u64, seq: u64, lsn: u64, fixes: &dyn Fn() -> Vec<u8>, mark: u32, stop: u8) -> Result<u64, Error> {
    live.check_fault()?;
    io(sys::file::ftruncate(fd, 0))?;
    io(sys::file::fsync(fd))?;
    let granules = live.granules();
    let mut head = TableHead { store, epoch, seq, lsn, granules, chunks: 0, fixes: 0, dir_sum: 0, sums_sum: 0, fixes_sum: 0 };
    let mut dir = vec![0u8; granules as usize * 4];
    let mut sums: Vec<u8> = Vec::new();
    let mut group = vec![0u8; GROUP_BYTES];
    let mut held = 0usize;
    let mut written = 0u64;
    let chunks_at = head.chunks_at();
    let mut failed: Option<Error> = None;
    live.each_touched(0, granules, |granule| {
        let Some(room) = group.get_mut(held * GRANULE_BYTES..(held + 1) * GRANULE_BYTES) else {
            failed = Some(Error::Corrupt(CORRUPT_META));
            return false;
        };
        match live.copy_granule(granule, room) {
            Ok(false) => return true,
            Ok(true) => {}
            Err(error) => {
                failed = Some(error);
                return false;
            }
        }
        if mark != 0 {
            let mut index = 0usize;
            while index < GRANULE as usize {
                let word = pagemap::number::get_u32(room, index * 4);
                if word != 0 {
                    pagemap::number::put_u32(room, index * 4, word | mark);
                }
                index += 1;
            }
        }
        head.chunks += 1;
        pagemap::number::put_u32(dir.as_mut_slice(), granule as usize * 4, head.chunks as u32);
        held += 1;
        if held == GROUP as usize {
            push_u64(&mut sums, sum_of(group.as_slice()));
            if let Err(error) = write_all(fd, group.as_slice(), chunks_at + written) {
                failed = Some(error);
                return false;
            }
            written += GROUP_BYTES as u64;
            held = 0;
        }
        true
    });
    if let Some(error) = failed {
        return Err(error);
    }
    live.check_fault()?;
    if held > 0 {
        let tail = group.get(0..held * GRANULE_BYTES).ok_or(Error::Corrupt(CORRUPT_META))?;
        push_u64(&mut sums, sum_of(tail));
        write_all(fd, tail, chunks_at + written)?;
    }
    let fixes = fixes();
    head.fixes = (fixes.len() / pagemap::table::FIX) as u64;
    head.fixes_sum = sum_of(fixes.as_slice());
    head.dir_sum = sum_of(dir.as_slice());
    head.sums_sum = sum_of(sums.as_slice());
    write_all(fd, dir.as_slice(), head.dir_at())?;
    write_all(fd, sums.as_slice(), head.sums_at())?;
    if stop == FOLD_NO_FIXES {
        io(sys::file::fsync(fd))?;
        return Err(Error::Injected);
    }
    write_all(fd, fixes.as_slice(), head.fixes_at())?;
    io(sys::file::ftruncate(fd, head.end()))?;
    io(sys::file::fsync(fd))?;
    if stop == FOLD_NO_HEAD {
        return Err(Error::Injected);
    }
    let mut block = vec![0u8; pagemap::number::BLOCK as usize];
    encode_table_head(&head, block.as_mut_slice());
    write_all(fd, block.as_slice(), 0)?;
    io(sys::file::fsync(fd))?;
    Ok(head.end())
}

fn read_exact(fd: i32, at: u64, len: usize) -> Result<Option<Vec<u8>>, Error> {
    let mut bytes = vec![0u8; len];
    if read_full(fd, bytes.as_mut_slice(), at)? != len {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn table_head(fd: i32, store: u64) -> Result<Option<TableHead>, Error> {
    let block = match read_exact(fd, 0, pagemap::number::BLOCK as usize)? {
        Some(block) => block,
        None => return Ok(None),
    };
    match decode_table_head(block.as_slice()) {
        Some(head) if head.store == store && io(sysraw::file::size(fd))? >= head.end() => Ok(Some(head)),
        _ => Ok(None),
    }
}

fn load_table(fd: i32, head: &TableHead, live: &Live) -> Result<bool, Error> {
    let dir = match read_exact(fd, head.dir_at(), head.granules as usize * 4)? {
        Some(dir) => dir,
        None => return Ok(false),
    };
    if !dir_sound(dir.as_slice(), head) {
        return Ok(false);
    }
    let sums = match read_exact(fd, head.sums_at(), head.groups() as usize * 8)? {
        Some(sums) => sums,
        None => return Ok(false),
    };
    if sum_of(sums.as_slice()) != head.sums_sum {
        return Ok(false);
    }
    let table = unsafe { live.table() };
    let mut group = vec![0u8; GROUP_BYTES];
    let mut granule = 0usize;
    let mut number = 0u64;
    while number < head.groups() {
        let count = (head.chunks - number * GROUP).min(GROUP) as usize;
        let Some(bytes) = group.get_mut(0..count * GRANULE_BYTES) else { return Ok(false) };
        if read_full(fd, bytes, head.chunks_at() + number * GROUP_BYTES as u64)? != bytes.len() || sum_of(bytes) != get_u64(sums.as_slice(), number as usize * 8) {
            return Ok(false);
        }
        for words in bytes.chunks_exact(GRANULE_BYTES) {
            while dir_entry(dir.as_slice(), granule) == 0 {
                granule += 1;
            }
            let first = granule * GRANULE as usize;
            let Some(dst) = table.get_mut(first..first + GRANULE as usize) else { return Ok(false) };
            for (index, slot) in dst.iter_mut().enumerate() {
                *slot = pagemap::number::get_u32(words, index * 4);
            }
            live.touch(granule as u64);
            granule += 1;
        }
        number += 1;
    }
    let fixes = match read_exact(fd, head.fixes_at(), head.fixes as usize * pagemap::table::FIX)? {
        Some(fixes) => fixes,
        None => return Ok(false),
    };
    if sum_of(fixes.as_slice()) != head.fixes_sum || !pagemap::replay::fix(table, fixes.as_slice(), head.fixes as usize) {
        return Ok(false);
    }
    let mut index = 0usize;
    while index < head.fixes as usize {
        live.touch(pagemap::table::fix_at(fixes.as_slice(), index).0 as u64 / GRANULE);
        index += 1;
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
    let body = match read_exact(fd, at + HEAD as u64, head.body_len as usize)? {
        Some(body) => body,
        None => return Ok(None),
    };
    if Body::of(&head, body.as_slice()).is_none() {
        return Ok(None);
    }
    Ok(Some((head, body)))
}

fn begun(prefix: &[u8], store: u64, epoch: u64) -> Result<bool, Error> {
    let fd = match open_plain(prefix, generation_file(epoch), false)? {
        Some(fd) => Closing(fd),
        None => return Ok(false),
    };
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

pub fn fixes_for(runs: &[Run], out: &mut Vec<u8>) {
    for run in runs.iter() {
        let mut step = 0u32;
        while step < run.count {
            push_fix(out, run.page + step, 0);
            step += 1;
        }
    }
}

pub fn fold_due(generation_bytes: u64, table_bytes: u64, limit: u64, records: u64) -> bool {
    let limit = if limit > 0 { limit } else { FOLD_LEAST.max(table_bytes / 4) };
    records >= 2 && generation_bytes > limit
}

struct Loaded {
    live: Live,
    table: TableHead,
    records: Vec<(u64, Head)>,
    last: Option<(Head, Vec<u8>)>,
    gone: Vec<u32>,
    end: u64,
}

fn load_epoch(prefix: &[u8], store: u64, epoch: u64, most: usize) -> Result<Option<Loaded>, Error> {
    let table_fd = match open_plain(prefix, table_file(epoch), false)? {
        Some(fd) => Closing(fd),
        None => return Ok(None),
    };
    let head = match table_head(table_fd.0, store)? {
        Some(head) if head.epoch == epoch => head,
        _ => return Ok(None),
    };
    let live = Live::new()?;
    if !load_table(table_fd.0, &head, &live)? {
        return Ok(None);
    }
    let mut loaded = Loaded { live, table: head, records: Vec::new(), last: None, gone: Vec::new(), end: 0 };
    let fd = match open_plain(prefix, generation_file(epoch), false)? {
        Some(fd) => Closing(fd),
        None => return Ok(Some(loaded)),
    };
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
        let body = match Body::of(&record, bytes.as_slice()) {
            Some(body) => body,
            None => break,
        };
        loaded.gone.clear();
        if !pagemap::replay::clear_dropped(table, &body) || !pagemap::replay::apply(table, &body, record.slots, &mut loaded.gone) {
            return Err(Error::Corrupt(CORRUPT_META));
        }
        let mut index = 0usize;
        while index < body.pairs {
            loaded.live.touch(body.pair(index).0 as u64 / GRANULE);
            index += 1;
        }
        index = 0;
        while index < body.runs {
            let (page, _, count, _) = body.run(index);
            loaded.live.touch_range(page as u64, count as u64);
            index += 1;
        }
        loaded.records.push((at, record));
        at += record.span();
        loaded.last = Some((record, bytes));
    }
    loaded.end = at;
    Ok(Some(loaded))
}

fn check_pages(pages: i32, wanted: &[(u64, u64, u64, bool)]) -> Result<bool, Error> {
    if wanted.is_empty() {
        return Ok(true);
    }
    let mut ring = io(Ring::new(RingConfig::new(CHECK_DEPTH as u32)))?;
    let mut buffers = vec![0u8; (CHECK_DEPTH + 1) * PAGE_SIZE];
    let lead = (PAGE_SIZE - buffers.as_ptr() as usize % PAGE_SIZE) % PAGE_SIZE;
    let mut spare: Vec<usize> = (0..CHECK_DEPTH).collect();
    let mut owner = vec![0usize; CHECK_DEPTH];
    let mut issued = 0usize;
    let mut done = 0usize;
    let mut sound = true;
    let mut malformed = false;
    while done < wanted.len() {
        while issued < wanted.len() {
            let Some(lane) = spare.pop() else { break };
            let Some(item) = wanted.get(issued) else {
                spare.push(lane);
                break;
            };
            let room = unsafe { buffers.as_mut_ptr().add(lead + lane * PAGE_SIZE) };
            let sqe = Sqe::read(pages, room, PAGE_SIZE as u32, item.1 * PAGE_SIZE as u64, lane as u64);
            if !unsafe { ring.push(&sqe) } {
                spare.push(lane);
                break;
            }
            let slot = owner.get_mut(lane).ok_or(Error::Corrupt(CORRUPT_META))?;
            *slot = issued;
            issued += 1;
        }
        io(ring.submit_and_wait(1))?;
        while let Some(cqe) = ring.pop() {
            let lane = cqe.user_data as usize;
            let &(page, _, sum, by_lsn) = owner.get(lane).and_then(|which| wanted.get(*which)).ok_or(Error::Corrupt(CORRUPT_META))?;
            let bytes = buffers.get(lead + lane * PAGE_SIZE..lead + (lane + 1) * PAGE_SIZE).ok_or(Error::Corrupt(CORRUPT_META))?;
            let whole = cqe.result == PAGE_SIZE as i32 && page::verify(bytes, page);
            let same = if by_lsn { page::lsn(bytes) as u32 == sum as u32 } else { page::stored_checksum(bytes) == sum };
            if whole && same {
                malformed |= page::check_entries(bytes).is_none();
            } else {
                sound = false;
            }
            spare.push(lane);
            done += 1;
        }
    }
    if malformed {
        return Err(Error::Corrupt(crate::io::CORRUPT_PAGE));
    }
    Ok(sound)
}

fn check_newest(pages: i32, record: &Head, bytes: &[u8]) -> Result<bool, Error> {
    let body = match Body::of(record, bytes) {
        Some(body) => body,
        None => return Ok(false),
    };
    let mut wanted: Vec<(u64, u64, u64, bool)> = Vec::with_capacity(body.pairs);
    let mut index = 0usize;
    while index < body.pairs {
        let (page, word, sum) = body.pair(index);
        wanted.push((page as u64, slot_of(word), sum, false));
        index += 1;
    }
    index = 0;
    while index < body.runs {
        let (page, word, count, lsn) = body.run(index);
        let mut step = 0u64;
        while step < count as u64 {
            wanted.push((page as u64 + step, slot_of(word) + step, lsn as u64, true));
            step += 1;
        }
        index += 1;
    }
    check_pages(pages, wanted.as_slice())
}

pub struct Recovered {
    pub shared: Shared,
    pub epoch: u64,
    pub seq: u64,
    pub lsn: u64,
    pub meta: Vec<u8>,
    pub end: u64,
    pub records: u64,
    pub table_bytes: u64,
    pub kept_from: Option<Vec<u8>>,
    pub fell_back: bool,
    pub newest_sum: u64,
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
    let fd = match open_plain(prefix, generation_file(epoch), false)? {
        Some(fd) => Closing(fd),
        None => return Ok(None),
    };
    let &(at, head) = loaded.records.get(count - 2).ok_or(Error::Corrupt(CORRUPT_META))?;
    match read_record(fd.0, at, store, epoch, head.seq)? {
        Some((record, bytes)) => Ok(Some(meta_of(&record, bytes.as_slice())?)),
        None => Ok(None),
    }
}

pub fn recover(prefix: &[u8], store: u64, pages: i32, base: i32, read_only: bool, older: bool) -> Result<Recovered, Error> {
    let damaged = if read_only { CORRUPT_BASE } else { CORRUPT_META };
    let mut epochs: Vec<u64> = Vec::new();
    for file in [b".tab0".as_slice(), b".tab1".as_slice()] {
        if let Some(fd) = open_plain(prefix, file, false)? {
            let fd = Closing(fd);
            if let Some(head) = table_head(fd.0, store)? {
                if table_file(head.epoch) == file {
                    epochs.push(head.epoch);
                }
            }
        }
    }
    epochs.sort_unstable();
    epochs.reverse();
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
            if let Some(fd) = open_plain(prefix, generation_file(epoch), true)? {
                let fd = Closing(fd);
                if io(sysraw::file::size(fd.0))? != loaded.end {
                    io(sys::file::ftruncate(fd.0, loaded.end))?;
                    io(sys::file::fsync(fd.0))?;
                }
            }
        }
        let mut free = FreeMap::new();
        free.extend(slots);
        free.release_run(1, slots - 1);
        let mut named = true;
        loaded.live.each_word(0, PAGE_NUMBERS, |_, word| {
            let slot = own_slot(word);
            if slot != 0 && !free.take(slot) {
                named = false;
            }
        });
        for word in loaded.gone.iter() {
            if !free.take(own_slot(*word)) {
                named = false;
            }
        }
        if !named {
            return Err(Error::Corrupt(damaged));
        }
        if !read_only {
            for (file, length) in cuts.iter() {
                if let Some(fd) = open_plain(prefix, file, true)? {
                    let fd = Closing(fd);
                    io(sys::file::ftruncate(fd.0, *length))?;
                    io(sys::file::fsync(fd.0))?;
                }
            }
        }
        let table_bytes = loaded.table.end();
        let records = loaded.records.len() as u64;
        let end = loaded.end;
        let Loaded { live, gone, .. } = loaded;
        return Ok(Recovered {
            shared: Shared::new(live, free, gone, pages, base),
            epoch,
            seq: record.seq,
            lsn: record.lsn,
            meta,
            end,
            records,
            table_bytes,
            kept_from,
            fell_back,
            newest_sum: record.body_sum,
        });
    }
}

pub fn create(prefix: &[u8], store: u64, live: &Live, mark: u32) -> Result<u64, Error> {
    for file in [b".gen0".as_slice(), b".gen1".as_slice(), b".tab1".as_slice()] {
        if let Some(fd) = open_plain(prefix, file, true)? {
            let fd = Closing(fd);
            io(sys::file::ftruncate(fd.0, 0))?;
            io(sys::file::fsync(fd.0))?;
        }
    }
    let fd = match open_plain(prefix, b".tab0".as_slice(), true)? {
        Some(fd) => Closing(fd),
        None => return Err(Error::Io(EIO)),
    };
    write_table(fd.0, live, store, 0, 0, 0, &Vec::new, mark, FOLD_WHOLE)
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
    let mut found: Option<Newest> = None;
    for file in [b".tab0".as_slice(), b".tab1".as_slice()] {
        let head = match open_plain(prefix, file, false)? {
            Some(fd) => {
                let fd = Closing(fd);
                match table_head(fd.0, store)? {
                    Some(head) if table_file(head.epoch) == file => head,
                    _ => continue,
                }
            }
            None => continue,
        };
        if found.as_ref().is_some_and(|other| other.epoch > head.epoch) {
            continue;
        }
        let fd = match open_plain(prefix, generation_file(head.epoch), false)? {
            Some(fd) => Closing(fd),
            None => continue,
        };
        let mut at = 0u64;
        let mut seq = head.seq + 1;
        let mut last: Option<Newest> = None;
        while let Some((record, bytes)) = read_record(fd.0, at, store, head.epoch, seq)? {
            at += record.span();
            seq += 1;
            last = Some(Newest { epoch: head.epoch, seq: record.seq, lsn: record.lsn, end: at, sum: record.body_sum, meta: meta_of(&record, bytes.as_slice())? });
        }
        if last.is_some() {
            found = last;
        }
    }
    Ok(found)
}

pub fn encode_record(head: &mut Head, pairs: &[(u32, u32, u64)], runs: &[Run], drops: &[(u32, u32)], meta: &[u8]) -> Vec<u8> {
    let mut record = vec![0u8; HEAD];
    record.reserve(pairs.len() * pagemap::record::PAIR + runs.len() * pagemap::record::RUN + drops.len() * pagemap::record::DROP + meta.len() + 4096);
    for (page, word, sum) in pairs.iter() {
        pagemap::record::push_pair(&mut record, *page, *word, *sum);
    }
    for run in runs.iter() {
        pagemap::record::push_run(&mut record, run.page, run.word, run.count, run.lsn);
    }
    for (page, order) in drops.iter() {
        pagemap::record::push_drop(&mut record, *page, *order);
    }
    record.extend_from_slice(meta);
    head.pairs = pairs.len() as u32;
    head.runs = runs.len() as u32;
    head.drops = drops.len() as u32;
    head.meta_len = meta.len() as u64;
    pagemap::record::finish(head, &mut record);
    record
}

pub fn first_record(prefix: &[u8], store: u64, lsn: u64, slots: u64, flags: u32, meta: &[u8]) -> Result<u64, Error> {
    let fd = match open_plain(prefix, b".gen0".as_slice(), true)? {
        Some(fd) => Closing(fd),
        None => return Err(Error::Io(EIO)),
    };
    let mut head = Head { store, epoch: 0, seq: 1, lsn, pairs: 0, runs: 0, drops: 0, flags, meta_len: 0, slots, body_len: 0, body_sum: 0 };
    let record = encode_record(&mut head, &[], &[], &[], meta);
    io(sys::file::ftruncate(fd.0, 0))?;
    write_all(fd.0, record.as_slice(), 0)?;
    io(sys::file::fsync(fd.0))?;
    Ok(record.len() as u64)
}
