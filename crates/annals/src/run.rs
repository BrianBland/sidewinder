use std::cmp::Ordering as Order;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use ledger::bytes::{fold, get_u32, get_u64, push_u32, push_u64, put_u32, put_u64, sum, word32, Reader};
use ledger::file::{named, open, File};
use ledger::filter::Filter;
use sys::numbers::O_RDONLY;

use crate::chunk::{search, starts_with, sweep, Look, MOST_CHUNK};
use crate::error::{Error, Flaw};
use crate::key::{order_heads, Head, Key, Word, ALL_PARTS, TRIE_PARTS};

const MAGIC: u64 = 0x534c_414e_4e41_5753;
const VERSION: u32 = 1;
const MOST_INDEX: u64 = 1_073_741_824;
const FENCE: usize = 36;
const FRESH: u64 = 1 << 63;
const FIXED: usize = 144;

pub const SUFFIX: &[u8] = b".state";
pub const IDENT: usize = 64;
pub const SUM: usize = 8;
pub const HASHES: u64 = 512;
pub const WORD: u64 = 32;

pub struct Step {
    pub number: u64,
    pub skipped: u64,
    pub hash: Word,
    pub parent: Word,
    pub list: Vec<(Key, u32, u8)>,
    pub values: Vec<u8>,
}

impl Step {
    pub fn new(number: u64, skipped: u64, hash: Word, parent: Word) -> Step {
        Step { number, skipped, hash, parent, list: Vec::new(), values: Vec::new() }
    }

    pub fn base(&self) -> u64 {
        (self.number - 1).saturating_sub(self.skipped)
    }

    pub fn keep(&mut self, trie: &Word, path: &Word, value: &[u8]) {
        self.list.push((Key { trie: *trie, path: *path }, self.values.len() as u32, value.len() as u8));
        self.values.extend_from_slice(value);
    }
}

#[derive(Clone, Copy)]
pub struct Fence {
    pub head: Head,
    pub at: u64,
    pub block: u32,
    pub fresh: bool,
}

pub struct Index {
    pub base: u64,
    pub last: u64,
    pub parent: Word,
    pub tip: Word,
    pub steps: u64,
    pub keys: u64,
    pub entries: u64,
    pub hashes_at: u64,
    pub twins: bool,
    pub gaps: Vec<(u64, u64)>,
    pub fences: Vec<Fence>,
    pub filter: Filter,
}

pub enum Place {
    Memory(Vec<u8>),
    Disk(File, u64),
}

pub struct Run {
    pub place: Place,
    pub index: Index,
    pub size: u64,
    pub seed: u64,
    broken: AtomicBool,
}

pub fn seed_of(chain: u64, seq: u64) -> u64 {
    fold(chain ^ 0x71c2_94bd_05e8_3a6f, seq ^ 0xc6a4_a793_5bd1_e995)
}

pub fn seal(seed: u64, at: u64, bytes: &[u8]) -> u64 {
    sum(seed ^ at.rotate_left(32), bytes)
}

pub fn ident(chain: u64, seq: u64, index_at: u64, index_len: u64) -> [u8; IDENT] {
    let mut page = [0u8; IDENT];
    put_u64(page.as_mut_slice(), 0, MAGIC);
    put_u32(page.as_mut_slice(), 8, VERSION);
    put_u64(page.as_mut_slice(), 16, chain);
    put_u64(page.as_mut_slice(), 24, seq);
    put_u64(page.as_mut_slice(), 32, index_at);
    put_u64(page.as_mut_slice(), 40, index_len);
    let seal = sum(0, &page[..56]);
    put_u64(page.as_mut_slice(), 56, seal);
    page
}

impl Index {
    pub fn write(&self, out: &mut Vec<u8>) {
        for field in [self.base, self.last, self.steps, self.keys, self.entries, self.hashes_at, self.twins as u64] {
            push_u64(out, field);
        }
        out.extend_from_slice(self.parent.as_slice());
        out.extend_from_slice(self.tip.as_slice());
        push_u64(out, self.gaps.len() as u64);
        push_u64(out, self.fences.len() as u64);
        push_u64(out, self.filter.len() as u64);
        for gap in self.gaps.iter() {
            push_u64(out, gap.0);
            push_u64(out, gap.1);
        }
        for fence in self.fences.iter() {
            for part in fence.head {
                push_u64(out, part);
            }
            push_u64(out, if fence.fresh { fence.at | FRESH } else { fence.at });
            push_u32(out, fence.block);
        }
        self.filter.write(out);
    }

    pub fn read(bytes: &[u8]) -> Option<Index> {
        let mut reader = Reader::new(bytes);
        let mut fields = [0u64; 7];
        for field in fields.iter_mut() {
            *field = reader.u64()?;
        }
        let [base, last, steps, keys, entries, hashes_at, twins] = fields;
        let parent = word32(reader.take(32)?);
        let tip = word32(reader.take(32)?);
        let (gap_count, fence_count, words) = (reader.u64()?, reader.u64()?, reader.u64()?);
        let most = bytes.len() as u64;
        if gap_count > most || fence_count > most || words > most || base >= last || twins > 1 || FIXED as u64 + gap_count * 16 + fence_count * FENCE as u64 + words * 8 != most {
            return None;
        }
        let mut gaps: Vec<(u64, u64)> = Vec::with_capacity(gap_count as usize);
        let mut missing = 0;
        let mut free = base + 1;
        while (gaps.len() as u64) < gap_count {
            let (from, to) = (reader.u64()?, reader.u64()?);
            if from < free || to <= from || to > last {
                return None;
            }
            missing += to - from;
            free = to + 1;
            gaps.push((from, to));
        }
        if last - base - missing != steps {
            return None;
        }
        let mut fences: Vec<Fence> = Vec::with_capacity(fence_count as usize);
        let parts = if twins == 1 { TRIE_PARTS } else { ALL_PARTS };
        let mut least = IDENT as u64;
        while (fences.len() as u64) < fence_count {
            let head = [reader.u64()?, reader.u64()?, reader.u64()?];
            let place = reader.u64()?;
            let block = reader.u32()?;
            let at = place & !FRESH;
            let ordered = match fences.last() {
                Some(earlier) => order_heads(&earlier.head, &head, parts) != Order::Greater && at > least,
                None => at == least,
            };
            if !ordered {
                return None;
            }
            least = at + SUM as u64;
            fences.push(Fence { head, at, block, fresh: place & FRESH != 0 });
        }
        if hashes_at < least || (fences.is_empty() && hashes_at != least) {
            return None;
        }
        let filter = Filter::read(reader.take(words as usize * 8)?)?;
        Some(Index { base, last, parent, tip, steps, keys, entries, hashes_at, twins: twins == 1, gaps, fences, filter })
    }

    fn skipped_through(&self, number: u64) -> Option<u64> {
        let mut missing = 0;
        for gap in self.gaps.iter() {
            if gap.0 > number {
                break;
            }
            if number < gap.1 {
                return None;
            }
            missing += gap.1 - gap.0;
        }
        Some(missing)
    }

    pub fn has(&self, number: u64) -> bool {
        number >= self.base && number <= self.last && self.skipped_through(number).is_some()
    }

    fn point<F: Fn(&Fence) -> bool>(&self, before: F, from: usize, to: usize) -> usize {
        let (mut low, mut high) = (from, to);
        while low < high {
            let middle = low + (high - low) / 2;
            if before(&self.fences[middle]) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    fn chunks_of(&self, key: &Key, after: u64) -> Chunks {
        let head = key.head();
        let parts = if self.twins { TRIE_PARTS } else { ALL_PARTS };
        let first = self.point(|fence| order_heads(&fence.head, &head, parts) == Order::Less, 0, self.fences.len());
        let end = self.point(|fence| order_heads(&fence.head, &head, parts) != Order::Greater, first, self.fences.len());
        let start = first.saturating_sub(1);
        let one_key = end - first > 1 && self.fences[first + 1..end].iter().all(|fence| !fence.fresh);
        let narrowed = if one_key { self.point(|fence| fence.block as u64 <= after + 1, first, end) } else { start };
        Chunks { start, likely: narrowed.saturating_sub(1).max(start), end }
    }

    fn chunk_ahead(&self, key: &Key, after: Option<u64>, next: usize) -> usize {
        let head = key.head();
        let parts = if self.twins { TRIE_PARTS } else { ALL_PARTS };
        let mut end = next;
        while end < self.fences.len() && !self.fences[end].fresh && order_heads(&self.fences[end].head, &head, parts) == Order::Equal {
            end += 1;
        }
        let end = match after {
            Some(after) => self.point(|fence| fence.block as u64 <= after + 1, next, end),
            None => end,
        };
        end.saturating_sub(1).max(next)
    }
}

struct Chunks {
    start: usize,
    likely: usize,
    end: usize,
}

pub fn check_index(bytes: &[u8]) -> bool {
    match Index::read(bytes) {
        Some(index) => {
            let mut again = Vec::new();
            index.write(&mut again);
            assert!(again.as_slice() == bytes);
            true
        }
        None => false,
    }
}

impl Run {
    pub fn new(place: Place, index: Index, size: u64, seed: u64) -> Run {
        Run { place, index, size, seed, broken: AtomicBool::new(false) }
    }

    pub fn load(prefix: &[u8], seq: u64, chain: u64) -> Result<Option<Run>, Flaw> {
        let file = open(named(prefix, seq, SUFFIX).as_slice(), O_RDONLY).map_err(|error| Flaw::from(Error::from(error)))?;
        let mut page = [0u8; IDENT];
        let got = file.read_some(page.as_mut_slice(), 0).map_err(|error| Flaw::from(Error::from(error)))?;
        if page.iter().all(|byte| *byte == 0) {
            return Ok(None);
        }
        if got < IDENT || get_u64(page.as_slice(), 0) != MAGIC {
            return Err(Flaw::Foreign);
        }
        let version = get_u32(page.as_slice(), 8);
        if version != VERSION {
            return Err(Flaw::Version(version));
        }
        if sum(0, &page[..56]) != get_u64(page.as_slice(), 56) || get_u64(page.as_slice(), 24) != seq {
            return Err(Flaw::Damaged);
        }
        if get_u64(page.as_slice(), 16) != chain {
            return Err(Flaw::Chain(get_u64(page.as_slice(), 16)));
        }
        let (index_at, index_len) = (get_u64(page.as_slice(), 32), get_u64(page.as_slice(), 40));
        if index_len < SUM as u64 || index_len > MOST_INDEX {
            return Err(Flaw::Damaged);
        }
        let mut bytes = Vec::new();
        bytes.resize(index_len as usize, 0u8);
        file.read_exact(bytes.as_mut_slice(), index_at).map_err(|error| Flaw::from(Error::from(error)))?;
        let seed = seed_of(chain, seq);
        if seal(seed, index_at, &bytes[SUM..]) != get_u64(bytes.as_slice(), 0) {
            return Err(Flaw::Damaged);
        }
        match Index::read(&bytes[SUM..]) {
            Some(index) if index.hashes_at < index_at => Ok(Some(Run::new(Place::Disk(file, seq), index, index_at + index_len, seed))),
            _ => Err(Flaw::Damaged),
        }
    }

    pub fn seq(&self) -> Option<u64> {
        match &self.place {
            Place::Memory(_) => None,
            Place::Disk(_, seq) => Some(*seq),
        }
    }

    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Acquire)
    }

    fn sealed<'a>(&'a self, at: u64, end: u64, scratch: &'a mut Vec<u8>) -> Result<&'a [u8], Error> {
        let len = (end - at) as usize;
        if len <= SUM || len > MOST_CHUNK {
            return Err(Error::Damaged);
        }
        match &self.place {
            Place::Memory(bytes) => Ok(&bytes[at as usize + SUM..end as usize]),
            Place::Disk(file, _) => {
                scratch.clear();
                scratch.resize(len, 0);
                file.read_exact(scratch.as_mut_slice(), at)?;
                if seal(self.seed, at, &scratch[SUM..]) != get_u64(scratch.as_slice(), 0) {
                    return Err(Error::Damaged);
                }
                Ok(&scratch[SUM..])
            }
        }
    }

    fn noted<T>(&self, result: Result<T, Error>) -> Result<T, Error> {
        if result.is_err() {
            self.broken.store(true, Ordering::Release);
        }
        result
    }

    pub fn chunk<'a>(&'a self, number: usize, scratch: &'a mut Vec<u8>) -> Result<&'a [u8], Error> {
        let fences = &self.index.fences;
        let end = if number + 1 < fences.len() { fences[number + 1].at } else { self.index.hashes_at };
        self.noted(self.sealed(fences[number].at, end, scratch))
    }

    pub fn hashes<'a>(&'a self, row: u64, scratch: &'a mut Vec<u8>) -> Result<&'a [u8], Error> {
        let at = self.index.hashes_at + row * (SUM as u64 + HASHES * WORD);
        let count = (self.index.steps - row * HASHES).min(HASHES);
        self.noted(self.sealed(at, at + SUM as u64 + count * WORD, scratch))
    }

    pub fn hash_of(&self, number: u64) -> Result<Option<Word>, Error> {
        if number == self.index.base {
            return Ok(Some(self.index.parent));
        }
        if number == self.index.last {
            return Ok(Some(self.index.tip));
        }
        if number < self.index.base || number > self.index.last {
            return Ok(None);
        }
        let Some(missing) = self.index.skipped_through(number) else { return Ok(None) };
        let at = number - self.index.base - 1 - missing;
        let mut scratch = Vec::new();
        let row = self.hashes(at / HASHES, &mut scratch)?;
        let from = (at % HASHES * WORD) as usize;
        Ok(Some(word32(&row[from..from + 32])))
    }

    pub fn find(&self, key: &Key, tag: u64, after: u64, upto: u64, scratch: &mut Vec<u8>) -> Result<Option<Vec<u8>>, Error> {
        if !self.index.filter.may_hold(tag) {
            return Ok(None);
        }
        let after = after.saturating_sub(self.index.base);
        let upto = upto - self.index.base;
        let chunks = self.index.chunks_of(key, after);
        let mut number = chunks.likely;
        let mut sure = number == chunks.start;
        while number < chunks.end {
            let bytes = self.chunk(number, scratch)?;
            if !sure && !starts_with(bytes, key) {
                number = chunks.start;
                sure = true;
                continue;
            }
            sure = true;
            match self.noted(search(bytes, key, after, upto))? {
                Look::Found(from, to) => return Ok(Some(bytes[from..to].to_vec())),
                Look::Nothing => return Ok(None),
                Look::MayGoOn => number += 1,
            }
        }
        Ok(None)
    }

    pub fn range(&self, low: &Key, high: &Key, after: u64, upto: u64, enough: usize, found: &mut BTreeMap<Word, Vec<u8>>) -> Result<(), Error> {
        let after = after.saturating_sub(self.index.base);
        let upto = upto - self.index.base;
        let fences = &self.index.fences;
        let parts = if self.index.twins { TRIE_PARTS } else { ALL_PARTS };
        let top = high.head();
        let mut scratch = Vec::new();
        let mut done: Option<Key> = None;
        let mut number = self.index.chunks_of(low, after).start;
        while number < fences.len() && order_heads(&fences[number].head, &top, parts) != Order::Greater {
            let bytes = self.chunk(number, &mut scratch)?;
            let swept = self.noted(sweep(bytes, low, high, done.as_ref(), after, upto, |path, value| {
                found.entry(*path).or_insert_with(|| value.to_vec());
                found.len() < enough
            }))?;
            if swept.over {
                return Ok(());
            }
            number += 1;
            let Some(last) = swept.last else { continue };
            let ahead = self.index.chunk_ahead(&last, if swept.settled { None } else { Some(after) }, number);
            if ahead > number && starts_with(self.chunk(ahead, &mut scratch)?, &last) {
                number = ahead;
            }
            done = if swept.settled { Some(last) } else { None };
        }
        Ok(())
    }
}
