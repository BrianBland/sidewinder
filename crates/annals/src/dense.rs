use seglog::bytes::{push_count, push_u32, push_u64, Reader};
use seglog::file::File;
use seglog::{read_piece, Dense, Error, Filter, Gate, Loose, Pieces, Tag};
use zstd::{choose, Decoder, Dictionary, Encoder, Past};

use crate::account::{bare, change, changed};
use crate::step::{each_entry, StepRow, Word, ACCOUNTS};

const CHUNK: usize = 1_500;
const FENCE: usize = 24;
const SAMPLES: usize = 1_024;
const MOST_DICTIONARY: usize = 16_384;
const PER_DICTIONARY_BYTE: usize = 64;
const MOST_COLUMNS: usize = 1 << 20;
const HASHES: u64 = 128;
const START: usize = 16;
const TAIL: usize = 12;
const CHANGE: u8 = 255;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    start: [u8; START],
    trie: [u8; TAIL],
    path: [u8; TAIL],
}

struct Old {
    name: Name,
    row: u32,
    value: Vec<u8>,
}

struct Fence {
    tag: Tag,
    row: u32,
    place: u32,
}

pub struct Index {
    hashes_at: u64,
    end: u64,
    pub base: u64,
    pub parent: Word,
    dictionary: Dictionary,
    fences: Vec<Fence>,
    filter: Filter,
}

fn piece<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.first_chunk::<N>().copied().unwrap_or([0u8; N])
}

impl Name {
    pub fn of(trie: &Word, path: &Word) -> Name {
        let mut start = [0u8; START];
        if let Some((left, right)) = start.split_first_chunk_mut::<8>() {
            *left = piece(trie.as_slice());
            if let Some(right) = right.first_chunk_mut::<8>() {
                *right = piece(path.as_slice());
            }
        }
        Name { start, trie: piece(trie.get(8..).unwrap_or(&[])), path: piece(path.get(8..).unwrap_or(&[])) }
    }

    fn is_account(&self) -> bool {
        self.tag().high == 0 && self.trie == [0u8; TAIL]
    }

    fn tag(&self) -> Tag {
        Tag { high: u64::from_be_bytes(piece(self.start.as_slice())), low: u64::from_be_bytes(piece(self.start.get(8..).unwrap_or(&[]))) }
    }
}

fn is_late(fence: &Fence, tag: &Tag, row: u32) -> bool {
    if fence.tag == *tag { fence.row > row } else { tag.is_before(&fence.tag) }
}

#[derive(Default)]
struct Columns {
    names: Vec<u8>,
    leads: Vec<u8>,
    gaps: Vec<u8>,
    lens: Vec<u8>,
    shares: Vec<u8>,
    rests: Vec<u8>,
}

impl Columns {
    fn of(olds: &[Old]) -> Columns {
        let mut columns = Columns::default();
        let mut before: Option<&Old> = None;
        for old in olds {
            if columns.len() >= CHUNK {
                break;
            }
            columns.add(before, old);
            before = Some(old);
        }
        columns
    }

    fn len(&self) -> usize {
        self.leads.len().saturating_mul(3).saturating_add(self.gaps.len()).saturating_add(self.rests.len())
    }

    fn name(&mut self, before: Option<&Old>, name: &Name) {
        let shared = before.map_or(0, |before| before.name.start.iter().zip(name.start.iter()).take_while(|(left, right)| left == right).count());
        let same = before.is_some_and(|before| before.name.trie == name.trie);
        self.leads.push((shared as u8).saturating_mul(2).saturating_add(1).saturating_add(same as u8));
        self.names.extend_from_slice(name.start.get(shared..).unwrap_or(&[]));
        if !same {
            self.names.extend_from_slice(name.trie.as_slice());
        }
        self.names.extend_from_slice(name.path.as_slice());
    }

    fn add(&mut self, before: Option<&Old>, old: &Old) {
        let same = before.filter(|before| before.name == old.name);
        match same {
            Some(_) => self.leads.push(0),
            None => self.name(before, &old.name),
        }
        push_count(&mut self.gaps, old.row.saturating_sub(same.map_or(0, |same| same.row)) as u64);
        if let Some(change) = same.filter(|_| old.name.is_account()).and_then(|same| change(same.value.as_slice(), old.value.as_slice())) {
            self.lens.push(change.len() as u8);
            self.shares.push(CHANGE);
            return self.rests.extend_from_slice(change.as_slice());
        }
        let shared = same.map_or(0, |same| same.value.iter().zip(old.value.iter()).take_while(|(left, right)| left == right).count());
        self.lens.push(old.value.len().saturating_sub(shared) as u8);
        self.shares.push(shared as u8);
        self.rests.extend_from_slice(old.value.get(shared..).unwrap_or(&[]));
    }

    fn plain(&self) -> Vec<u8> {
        let mut plain = Vec::with_capacity(self.len().saturating_add(8));
        push_u32(&mut plain, self.leads.len() as u32);
        push_u32(&mut plain, self.gaps.len() as u32);
        for column in [&self.leads, &self.gaps, &self.lens, &self.shares, &self.rests] {
            plain.extend_from_slice(column.as_slice());
        }
        plain
    }

    fn pack(&self, encoder: &mut Encoder, past: &Past) -> Vec<u8> {
        let mut out = Vec::new();
        push_u32(&mut out, self.names.len() as u32);
        out.extend_from_slice(self.names.as_slice());
        encoder.compress(self.plain().as_slice(), Some(past), &mut out);
        out
    }
}

struct Chunk<'a> {
    names: &'a [u8],
    plain: Vec<u8>,
}

struct Cursor<'a> {
    names: Reader<'a>,
    leads: Reader<'a>,
    gaps: Reader<'a>,
    lens: Reader<'a>,
    shares: Reader<'a>,
    rests: Reader<'a>,
    old: Old,
}

impl Chunk<'_> {
    fn read<'a>(piece: &'a [u8], dictionary: &Dictionary) -> Option<Chunk<'a>> {
        let mut reader = Reader::new(piece);
        let len = reader.u32()? as usize;
        let names = reader.take(len)?;
        let mut plain = Vec::new();
        Decoder::new().decompress(reader.take(reader.left())?, Some(dictionary), MOST_COLUMNS, &mut plain).ok()?;
        Some(Chunk { names, plain })
    }

    fn cursor(&self) -> Option<Cursor<'_>> {
        let mut reader = Reader::new(self.plain.as_slice());
        let (count, gaps) = (reader.u32()? as usize, reader.u32()? as usize);
        let mut column = |len: usize| Some(Reader::new(reader.take(len)?));
        let (leads, gaps, lens, shares) = (column(count)?, column(gaps)?, column(count)?, column(count)?);
        let rests = Reader::new(reader.take(reader.left())?);
        let old = Old { name: Name { start: [0; START], trie: [0; TAIL], path: [0; TAIL] }, row: 0, value: Vec::new() };
        Some(Cursor { names: Reader::new(self.names), leads, gaps, lens, shares, rests, old })
    }
}

impl Cursor<'_> {
    fn is_done(&self) -> bool {
        self.leads.left() == 0
    }

    fn name(&mut self, lead: u8) -> Option<()> {
        let (shared, same) = ((lead.saturating_sub(1) / 2) as usize, lead % 2 == 0);
        let fresh = self.old.name.start.get_mut(shared..)?;
        let bytes = self.names.take(fresh.len())?;
        for (to, from) in fresh.iter_mut().zip(bytes.iter()) {
            *to = *from;
        }
        if !same {
            self.old.name.trie = *self.names.take(TAIL)?.first_chunk::<TAIL>()?;
        }
        self.old.name.path = *self.names.take(TAIL)?.first_chunk::<TAIL>()?;
        self.old.row = 0;
        self.old.value.clear();
        Some(())
    }

    fn step(&mut self, only: Option<&Name>) -> Option<()> {
        let lead = self.leads.byte()?;
        if lead != 0 {
            self.name(lead)?;
        }
        self.old.row = self.old.row.checked_add(u32::try_from(self.gaps.count()?).ok()?)?;
        let (len, shared) = (self.lens.byte()? as usize, self.shares.byte()?);
        let rest = self.rests.take(len)?;
        if only.is_some_and(|only| *only != self.old.name) {
            return Some(());
        }
        if shared == CHANGE {
            self.old.value = changed(self.old.value.as_slice(), rest)?;
            return Some(());
        }
        let shared = shared as usize;
        if shared > self.old.value.len() {
            return None;
        }
        self.old.value.truncate(shared);
        self.old.value.extend_from_slice(rest);
        Some(())
    }
}

pub fn walk(names: &[u8], plain: &[u8]) -> Option<u64> {
    let chunk = Chunk { names, plain: plain.to_vec() };
    let (mut cursor, mut count) = (chunk.cursor()?, 0u64);
    while !cursor.is_done() {
        cursor.step(None)?;
        count = count.saturating_add(cursor.old.value.len() as u64).saturating_add(1);
    }
    Some(count)
}

fn kept(trie: &Word, value: &[u8]) -> Vec<u8> {
    let bare = if *trie == ACCOUNTS { bare(value) } else { None };
    bare.unwrap_or_else(|| value.to_vec())
}

fn olds_of(loose: &Loose<StepRow>) -> Result<Vec<Old>, Error> {
    let mut olds: Vec<Old> = Vec::new();
    for (row, slot) in loose.slots.iter().enumerate() {
        if slot.row.is_some() {
            let payload = loose.payload(slot)?;
            each_entry(payload.as_slice(), |trie, entry, _| olds.push(Old { name: Name::of(trie, &entry.path), row: row as u32, value: kept(trie, entry.value) })).ok_or(Error::Damaged)?;
        }
    }
    olds.sort_unstable_by(|left, right| left.name.cmp(&right.name).then(left.row.cmp(&right.row)));
    Ok(olds)
}

fn distinct(olds: Vec<Old>) -> Vec<Old> {
    let mut kept: Vec<Old> = Vec::with_capacity(olds.len());
    for old in olds {
        if kept.last().is_some_and(|last| last.name == old.name && last.value == old.value) {
            kept.pop();
        }
        kept.push(old);
    }
    kept
}

fn holds(piece: &[u8], dictionary: &Dictionary, olds: &[Old]) -> bool {
    let Some(chunk) = Chunk::read(piece, dictionary) else { return false };
    let Some(mut cursor) = chunk.cursor() else { return false };
    olds.iter().all(|old| cursor.step(None).is_some() && cursor.old.name == old.name && cursor.old.row == old.row && cursor.old.value == old.value) && cursor.is_done()
}

fn row_in_fence(olds: &[Old], first: &Old) -> u32 {
    let start = olds.partition_point(|old| old.name.start < first.name.start);
    let end = olds.partition_point(|old| old.name.start <= first.name.start);
    let alone = olds.get(start).map(|old| old.name) == end.checked_sub(1).and_then(|last| olds.get(last)).map(|old| old.name);
    if alone { first.row } else { u32::MAX }
}

fn train(olds: &[Old]) -> Past {
    let apart = olds.len().div_ceil(SAMPLES).max(1);
    let mut samples: Vec<Vec<u8>> = Vec::new();
    let mut from = olds;
    while !from.is_empty() {
        samples.push(Columns::of(from).plain());
        from = from.get(apart..).unwrap_or(&[]);
    }
    let content = choose(samples.concat().as_slice(), (olds.len() / PER_DICTIONARY_BYTE).min(MOST_DICTIONARY));
    Past::trained(content, samples.as_slice())
}

fn write_chunks<G: Gate>(all: &[Old], (past, dictionary): (&Past, &Dictionary), pieces: &mut Pieces<'_, G>) -> Result<(Vec<Fence>, u64), Error> {
    let (mut olds, mut end) = (all, 0u64);
    let mut encoder = Encoder::new();
    let mut fences = Vec::new();
    while let Some(first) = olds.first() {
        let columns = Columns::of(olds);
        let count = columns.leads.len();
        let (some, rest) = (olds.get(..count).unwrap_or(&[]), olds.get(count..).unwrap_or(&[]));
        let packed = columns.pack(&mut encoder, past);
        if !holds(packed.as_slice(), dictionary, some) {
            return Err(Error::Damaged);
        }
        let place = pieces.add(packed.as_slice())?;
        end = place.saturating_add(packed.len() as u64).saturating_add(8);
        let Ok(place) = u32::try_from(place) else { return Err(Error::Damaged) };
        fences.push(Fence { tag: first.name.tag(), row: row_in_fence(all, first), place });
        olds = rest;
    }
    Ok((fences, end))
}

fn write_hashes<G: Gate>(loose: &Loose<StepRow>, pieces: &mut Pieces<'_, G>) -> Result<u64, Error> {
    let mut start = None;
    for some in loose.slots.chunks(HASHES as usize) {
        let mut hashes = Vec::with_capacity(some.len().saturating_mul(32));
        for slot in some {
            hashes.extend_from_slice(slot.row.as_ref().map_or([0u8; 32], |row| row.hash).as_slice());
        }
        let place = pieces.add(hashes.as_slice())?;
        start = start.or(Some(place));
    }
    start.ok_or(Error::Damaged)
}

pub fn press<G: Gate>(loose: &Loose<StepRow>, pieces: &mut Pieces<'_, G>) -> Result<Vec<u8>, Error> {
    let first = loose.slots.first().and_then(|slot| slot.row.as_ref()).ok_or(Error::Damaged)?;
    let olds = distinct(olds_of(loose)?);
    let hashes_at = write_hashes(loose, pieces)?;
    let past = train(olds.as_slice());
    let learned = past.dictionary();
    let Ok(dictionary) = Dictionary::parse(learned.as_slice()) else { return Err(Error::Damaged) };
    let (fences, end) = write_chunks(olds.as_slice(), (&past, &dictionary), pieces)?;
    let starts = || olds.iter().enumerate().filter(|(at, old)| at.checked_sub(1).and_then(|before| olds.get(before)).is_none_or(|before| before.name != old.name));
    let mut filter = Filter::sized(starts().count() as u64);
    for (_, old) in starts() {
        filter.insert(old.name.tag().fold());
    }
    let mut index = Vec::new();
    push_u64(&mut index, hashes_at);
    push_u64(&mut index, end);
    push_u64(&mut index, first.base);
    index.extend_from_slice(first.parent.as_slice());
    push_u32(&mut index, learned.len() as u32);
    index.extend_from_slice(learned.as_slice());
    push_u32(&mut index, fences.len() as u32);
    for fence in fences.iter() {
        push_u64(&mut index, fence.tag.high);
        push_u64(&mut index, fence.tag.low);
        push_u32(&mut index, fence.row);
        push_u32(&mut index, fence.place);
    }
    filter.write(&mut index);
    Ok(index)
}

pub fn load(index: &[u8]) -> Option<Index> {
    let mut reader = Reader::new(index);
    let (hashes_at, end, base, parent, learned) = (reader.u64()?, reader.u64()?, reader.u64()?, reader.word()?, reader.u32()? as usize);
    let dictionary = Dictionary::parse(reader.take(learned)?).ok()?;
    let count = reader.u32()? as usize;
    if count > reader.left() / FENCE {
        return None;
    }
    let mut fences = Vec::with_capacity(count);
    while fences.len() < count {
        fences.push(Fence { tag: Tag { high: reader.u64()?, low: reader.u64()? }, row: reader.u32()?, place: reader.u32()? });
    }
    let filter = Filter::read(reader.take(reader.left())?)?;
    Some(Index { hashes_at, end, base, parent, dictionary, fences, filter })
}

pub fn hash_at(dense: &Dense<StepRow>, file: &File, row: u64) -> Result<Option<Word>, Error> {
    if row >= dense.rows {
        return Ok(None);
    }
    let some = row / HASHES;
    let place = dense.index.hashes_at.saturating_add(some.saturating_mul(HASHES * 32 + 8));
    let count = dense.rows.saturating_sub(some.saturating_mul(HASHES)).min(HASHES);
    let hashes = read_piece(file, dense.seed, place, count.saturating_mul(32))?;
    let hash = hashes.get(((row % HASHES) as usize).saturating_mul(32)..).and_then(|rest| rest.first_chunk::<32>()).copied();
    Ok(hash.filter(|hash| *hash != [0u8; 32]))
}

pub fn may_hold(dense: &Dense<StepRow>, name: &Name) -> bool {
    dense.index.filter.may_hold(name.tag().fold())
}

pub fn find(dense: &Dense<StepRow>, file: &File, name: &Name, from: u32) -> Result<Option<(u32, Vec<u8>)>, Error> {
    let tag = name.tag();
    let mut at = dense.index.fences.partition_point(|fence| !is_late(fence, &tag, from)).saturating_sub(1);
    while let Some(fence) = dense.index.fences.get(at) {
        if tag.is_before(&fence.tag) {
            return Ok(None);
        }
        at = at.saturating_add(1);
        let (place, end) = (fence.place as u64, dense.index.fences.get(at).map_or(dense.index.end, |next| next.place as u64));
        let piece = read_piece(file, dense.seed, place, end.saturating_sub(place).saturating_sub(8))?;
        let chunk = Chunk::read(piece.as_slice(), &dense.index.dictionary).ok_or(Error::Damaged)?;
        let mut cursor = chunk.cursor().ok_or(Error::Damaged)?;
        while !cursor.is_done() {
            cursor.step(Some(name)).ok_or(Error::Damaged)?;
            if cursor.old.name == *name && cursor.old.row >= from {
                return Ok(Some((cursor.old.row, cursor.old.value)));
            }
            if *name < cursor.old.name {
                return Ok(None);
            }
        }
    }
    Ok(None)
}
