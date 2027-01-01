use evm::B256;
use seglog::bytes::{push_count, push_u32, push_u64, Reader};
use seglog::file::File;
use seglog::{read_piece, Dense, Error, Filter, Gate, Loose, Pieces};
use zstd::{choose, Decoder, Dictionary, Encoder, Past};

use crate::ledger::{tag_of, BlockRow};
use crate::pack::{pack, unpack_body, unpack_head, Packed};
use crate::posting::tags_of;
use crate::record::{decode, list_in, list_of, Block, Depth, MOST_SECTION, SUM};
use crate::table::{print_of, Table};

const ROWS: usize = 64;
const MOST_DICTIONARY: u64 = 1 << 20;
const PER_DICTIONARY_BYTE: u64 = 256;
const SAMPLED: usize = 16;
const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;
const CHECK: u64 = 8;
const LATER: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shelf {
    place: u64,
    head: u64,
    body: u64,
    list: u64,
    pub size: u64,
    pub transactions: u64,
    pub hash: B256,
}

pub struct Shelves<'a> {
    pub file: &'a File,
    pub seed: u64,
    pub dictionary: &'a Dictionary,
}

impl Shelves<'_> {
    fn piece(&self, place: u64, len: u64) -> Result<Vec<u8>, Error> {
        read_piece(self.file, self.seed, place, len)
    }
}

pub struct Index {
    sample: u64,
    sample_len: u64,
    shelves: Vec<u64>,
    shelves_end: u64,
    gaps: Vec<(u32, u32)>,
    pub names: Table,
    pub posts: Table,
    filter: Filter,
}

fn block_of(loose: &Loose<BlockRow>, payload: &[u8]) -> Option<(Block, Vec<u8>)> {
    let block = decode(payload, loose.chain, Depth::Whole)?;
    let (at, len) = list_of(payload, loose.chain)?;
    let list = if len == 0 { Vec::new() } else { list_in(payload.get(at..)?.get(..len.saturating_add(SUM))?, &block.hash, loose.chain)? };
    Some((block, list))
}

fn train(loose: &Loose<BlockRow>) -> Result<Past, Error> {
    let rows = loose.slots.len() as u64;
    let whole = loose.slots.iter().fold(0u64, |whole, slot| whole.saturating_add(slot.len as u64));
    let size = (whole / PER_DICTIONARY_BYTE).min(MOST_DICTIONARY) as usize;
    let (mut sample, mut later) = (Vec::new(), Vec::new());
    for turn in 1..rows {
        let row = (turn.wrapping_mul(GOLDEN) as u128).wrapping_mul(rows as u128) >> 64;
        let Some(slot) = loose.slots.get(row as usize).filter(|slot| slot.row.is_some()) else { continue };
        let (block, _) = block_of(loose, loose.payload(slot)?.as_slice()).ok_or(Error::Damaged)?;
        let Packed { head, body, .. } = pack(&block);
        if sample.len() < size.saturating_mul(SAMPLED) {
            sample.extend_from_slice(body.as_slice());
        } else if later.len() < LATER {
            later.push(head);
            later.push(body);
        } else {
            break;
        }
    }
    Ok(Past::trained(choose(sample.as_slice(), size), later.as_slice()))
}

struct Press<'a, 'b, G: Gate> {
    pieces: &'a mut Pieces<'b, G>,
    encoder: Encoder,
    past: Past,
    dictionary: Dictionary,
    names: Vec<(u32, u32)>,
    posts: Vec<(u32, u32)>,
    gaps: Vec<(u32, u32)>,
}

fn expand(frame: &[u8], dictionary: &Dictionary) -> Option<Vec<u8>> {
    let mut plain = Vec::new();
    Decoder::new().decompress(frame, Some(dictionary), MOST_SECTION, &mut plain).ok()?;
    Some(plain)
}

impl Shelf {
    fn write(&self, out: &mut Vec<u8>) {
        for count in [self.head, self.body, self.list, self.size, self.transactions] {
            push_count(out, count);
        }
        out.extend_from_slice(self.hash.as_slice());
    }

    fn take(reader: &mut Reader, place: u64, head: u64) -> Option<Shelf> {
        let mut count = || reader.count();
        let (body, list, size, transactions) = (count()?, count()?, count()?, count()?);
        Some(Shelf { place, head, body, list, size, transactions, hash: reader.word()? })
    }

    fn body_at(&self) -> u64 {
        self.place.saturating_add(self.head).saturating_add(CHECK)
    }

    fn list_at(&self) -> u64 {
        self.body_at().saturating_add(self.body).saturating_add(CHECK)
    }

    fn end(&self) -> u64 {
        if self.list == 0 { self.list_at() } else { self.list_at().saturating_add(self.list).saturating_add(CHECK) }
    }

    fn unpack(&self, number: u64, dictionary: &Dictionary, head: &[u8], body: Option<&[u8]>) -> Option<Block> {
        let mut block = unpack_head(number, &self.hash, expand(head, dictionary)?.as_slice())?;
        if let Some(stored) = body {
            let signed = u32::from_le_bytes(*stored.last_chunk::<4>()?) as usize;
            let frame = stored.len().checked_sub(4)?.checked_sub(signed)?;
            let signatures = stored.get(frame..)?.get(..signed)?;
            unpack_body(&mut block, self.transactions as usize, signatures, expand(stored.get(..frame)?, dictionary)?.as_slice())?;
        }
        Some(block)
    }

    pub fn read(&self, shelves: &Shelves<'_>, number: u64, depth: Depth) -> Result<Block, Error> {
        let head = shelves.piece(self.place, self.head)?;
        let body = match depth {
            Depth::Header => None,
            Depth::Logs | Depth::Whole => Some(shelves.piece(self.body_at(), self.body)?),
        };
        self.unpack(number, shelves.dictionary, head.as_slice(), body.as_ref().map(|body| body.as_slice())).ok_or(Error::Damaged)
    }

    pub fn access_list(&self, shelves: &Shelves<'_>) -> Result<Option<Vec<u8>>, Error> {
        if self.list == 0 {
            return Ok(None);
        }
        expand(shelves.piece(self.list_at(), self.list)?.as_slice(), shelves.dictionary).map(Some).ok_or(Error::Damaged)
    }
}

impl<G: Gate> Press<'_, '_, G> {
    fn frame(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encoder.compress(plain, Some(&self.past), &mut out);
        if expand(out.as_slice(), &self.dictionary).is_some_and(|again| again == plain) { Ok(out) } else { Err(Error::Damaged) }
    }

    fn block(&mut self, loose: &Loose<BlockRow>, row: u32, payload: &[u8]) -> Result<Shelf, Error> {
        let (block, list) = block_of(loose, payload).ok_or(Error::Damaged)?;
        let Packed { head, signatures, body } = pack(&block);
        let size = head.len().saturating_add(body.len()).saturating_add(signatures.len()) as u64;
        let (head, mut stored) = (self.frame(head.as_slice())?, self.frame(body.as_slice())?);
        stored.extend_from_slice(signatures.as_slice());
        push_u32(&mut stored, signatures.len() as u32);
        let place = self.pieces.add(head.as_slice())?;
        self.pieces.add(stored.as_slice())?;
        let mut shelf = Shelf { place, head: head.len() as u64, body: stored.len() as u64, list: 0, size, transactions: block.transactions.len() as u64, hash: block.hash };
        if !list.is_empty() {
            let packed = self.frame(list.as_slice())?;
            self.pieces.add(packed.as_slice())?;
            shelf.list = packed.len() as u64;
        }
        if shelf.unpack(block.number, &self.dictionary, head.as_slice(), Some(stored.as_slice())).as_ref() != Some(&block) {
            return Err(Error::Damaged);
        }
        self.names.extend(block.tx_hashes.iter().chain([block.hash].iter()).map(|hash| (print_of(tag_of(hash).high), row)));
        self.posts.extend(tags_of(block.receipts.as_slice()).iter().map(|tag| (print_of(*tag), row)));
        Ok(shelf)
    }

    fn blocks(&mut self, loose: &Loose<BlockRow>) -> Result<(Vec<Vec<u8>>, u64), Error> {
        let (mut shelves, mut end) = (Vec::new(), 0u64);
        for (chunk, slots) in loose.slots.chunks(ROWS).enumerate() {
            let mut shelf_rows = Vec::new();
            push_u64(&mut shelf_rows, end);
            for (at, slot) in slots.iter().enumerate() {
                let row = chunk.saturating_mul(ROWS).saturating_add(at) as u32;
                if slot.row.is_some() {
                    let shelf = self.block(loose, row, loose.payload(slot)?.as_slice())?;
                    if end == 0 {
                        shelf_rows.clear();
                        push_u64(&mut shelf_rows, shelf.place);
                    }
                    end = shelf.end();
                    shelf.write(&mut shelf_rows);
                    continue;
                }
                push_count(&mut shelf_rows, 0);
                match self.gaps.last_mut() {
                    Some((_, end)) if *end == row => *end = row.saturating_add(1),
                    _ => self.gaps.push((row, row.saturating_add(1))),
                }
            }
            shelves.push(shelf_rows);
        }
        Ok((shelves, end))
    }
}

pub fn press<G: Gate>(loose: &Loose<BlockRow>, pieces: &mut Pieces<'_, G>) -> Result<Vec<u8>, Error> {
    let past = train(loose)?;
    let learned = past.dictionary();
    let Ok(dictionary) = Dictionary::parse(learned.as_slice()) else { return Err(Error::Damaged) };
    let (sample_at, sample_len) = (pieces.add(learned.as_slice())?, learned.len() as u64);
    let mut press = Press { pieces, encoder: Encoder::new(), past, dictionary, names: Vec::new(), posts: Vec::new(), gaps: Vec::new() };
    let (chunks, _) = press.blocks(loose)?;
    let Press { pieces, mut encoder, names, posts, gaps, .. } = press;
    let (mut shelves, mut shelves_end) = (Vec::new(), 0u64);
    for chunk in chunks {
        let place = pieces.add(chunk.as_slice())?;
        shelves_end = place.saturating_add(chunk.len() as u64).saturating_add(CHECK);
        shelves.push(place);
    }
    let mut filter = Filter::sized(names.len() as u64);
    for (print, _) in names.iter() {
        filter.insert(*print as u64);
    }
    let names = Table::press(names, &mut encoder, pieces)?;
    let posts = Table::press(posts, &mut encoder, pieces)?;
    let index = Index { sample: sample_at, sample_len, shelves, shelves_end, gaps, names, posts, filter };
    Ok(index.write())
}

impl Index {
    fn write(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for field in [self.sample, self.sample_len, self.shelves_end] {
            push_u64(&mut out, field);
        }
        push_u32(&mut out, self.shelves.len() as u32);
        for place in self.shelves.iter() {
            push_u64(&mut out, *place);
        }
        push_u32(&mut out, self.gaps.len() as u32);
        for (from, to) in self.gaps.iter() {
            push_u32(&mut out, *from);
            push_u32(&mut out, *to);
        }
        self.names.write(&mut out);
        self.posts.write(&mut out);
        self.filter.write(&mut out);
        out
    }

    pub fn read(index: &[u8]) -> Option<Index> {
        let mut reader = Reader::new(index);
        let (sample, sample_len, shelves_end, count) = (reader.u64()?, reader.u64()?, reader.u64()?, reader.u32()? as usize);
        if count > reader.left() / 8 {
            return None;
        }
        let mut shelves = Vec::with_capacity(count);
        while shelves.len() < count {
            shelves.push(reader.u64()?);
        }
        let count = reader.u32()? as usize;
        if count > reader.left() / 8 {
            return None;
        }
        let mut gaps = Vec::with_capacity(count);
        while gaps.len() < count {
            gaps.push((reader.u32()?, reader.u32()?));
        }
        let (names, posts) = (Table::read(&mut reader)?, Table::read(&mut reader)?);
        let filter = Filter::read(reader.take(reader.left())?)?;
        Some(Index { sample, sample_len, shelves, shelves_end, gaps, names, posts, filter })
    }

    pub fn may_name(&self, hash: &B256) -> bool {
        self.filter.may_hold(print_of(tag_of(hash).high) as u64)
    }

    pub fn present(&self, from: u32, to: u32) -> u64 {
        let missing = self.gaps.iter().fold(0u32, |missing, gap| missing.saturating_add(gap.1.min(to).saturating_sub(gap.0.max(from))));
        to.saturating_sub(from).saturating_sub(missing) as u64
    }

    pub fn dictionary(&self, file: &File, seed: u64) -> Result<Dictionary, Error> {
        Dictionary::parse(read_piece(file, seed, self.sample, self.sample_len)?.as_slice()).or(Err(Error::Damaged))
    }
}

fn shelves_in(chunk: &[u8], first: u32) -> Option<Vec<(u32, Shelf)>> {
    let mut reader = Reader::new(chunk);
    let (mut place, mut row, mut shelves) = (reader.u64()?, first, Vec::with_capacity(ROWS));
    while reader.left() > 0 {
        let head = reader.count()?;
        if head > 0 {
            let shelf = Shelf::take(&mut reader, place, head)?;
            place = shelf.end();
            shelves.push((row, shelf));
        }
        row = row.saturating_add(1);
    }
    Some(shelves)
}

pub fn shelves(dense: &Dense<BlockRow>, file: &File, rows: &[u32]) -> Result<Vec<(u32, Shelf)>, Error> {
    let (index, mut found) = (&dense.index, Vec::with_capacity(rows.len()));
    let mut rest = rows;
    while let Some(row) = rest.first() {
        let chunk = *row as usize / ROWS;
        let count = rest.iter().take_while(|row| **row as usize / ROWS == chunk).count();
        let Some(place) = index.shelves.get(chunk).copied() else { break };
        let end = index.shelves.get(chunk.saturating_add(1)).copied().unwrap_or(index.shelves_end);
        let piece = read_piece(file, dense.seed, place, end.saturating_sub(place).saturating_sub(CHECK))?;
        let some = shelves_in(piece.as_slice(), chunk.saturating_mul(ROWS) as u32).ok_or(Error::Damaged)?;
        let wanted = rest.get(..count).unwrap_or(rest);
        for (row, shelf) in some {
            if wanted.contains(&row) {
                found.push((row, shelf));
            }
        }
        rest = rest.get(count..).unwrap_or(&[]);
    }
    Ok(found)
}
