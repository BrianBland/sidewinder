use crate::book::{recognise, seed_of, Book, Row, Seal, IDENT, PAGE};
use crate::bytes::tag_of;
use crate::error::{Error, Flaw};
use crate::file::File;
use crate::ledger::Active;
use crate::record::{bloom_of, decode, hash_in, head_holds, list_holds, logs_hold, padded, rest_holds, shape_of, Depth, Shape, RECORD, SUM};

use crate::pack::PIECE;
use crate::posting::tags_of;
use crate::storage::{Stored, META};

const STEP: usize = 4_194_304;
const MOST_ROWS: u64 = 16_777_216;

pub enum Found {
    Stub,
    Sealed(Book),
    Open { active: Active, torn: bool },
    Refused(Flaw),
}

struct Window<'a> {
    file: &'a File,
    bytes: Vec<u8>,
    start: u64,
    used: usize,
    ended: bool,
}

impl<'a> Window<'a> {
    fn holds(&mut self, len: usize) -> Result<bool, Error> {
        loop {
            let whole = self.bytes.len();
            let Some(ahead) = whole.checked_sub(self.used) else { return Ok(false) };
            if ahead >= len {
                return Ok(true);
            }
            if self.ended {
                return Ok(false);
            }
            if self.used > 0 {
                self.bytes.copy_within(self.used..whole, 0);
                self.bytes.truncate(ahead);
                self.start = self.start.saturating_add(self.used as u64);
                self.used = 0;
            }
            let have = self.bytes.len();
            self.bytes.resize(have.saturating_add(STEP), 0);
            let end = self.bytes.len();
            let got = self.file.read_some(&mut self.bytes[have..end], self.start.saturating_add(have as u64))?;
            self.bytes.truncate(have.saturating_add(got));
            self.ended = got < STEP;
        }
    }

    fn ahead(&self, len: usize) -> Option<&[u8]> {
        self.bytes.get(self.used..)?.get(..len)
    }

    fn at(&self) -> u64 {
        self.start.saturating_add(self.used as u64)
    }
}

fn next_record(window: &mut Window, seed: u64, active: &mut Active, piece: &mut Vec<u8>, raw: &mut Vec<u8>) -> Result<bool, Error> {
    if !window.holds(RECORD)? {
        return Ok(false);
    }
    let Some(shape) = window.ahead(RECORD).and_then(shape_of) else { return Ok(false) };
    let (number, extent, list) = match shape {
        Shape::Cut { from } => {
            if !window.ahead(RECORD).is_some_and(|record| head_holds(record, RECORD, seed)) {
                return Ok(false);
            }
            active.cut(from);
            piece.clear();
            window.used = window.used.saturating_add(RECORD);
            return Ok(true);
        }
        Shape::Block { number, extent, list } => (number, extent, list),
    };
    if !active.rows.is_empty() && number >= active.first.saturating_add(MOST_ROWS) {
        return Ok(false);
    }
    let header_end = extent.header_end as usize;
    if !window.holds(header_end)? || !window.ahead(header_end).is_some_and(|head| head_holds(head, header_end, seed)) {
        return Ok(false);
    }
    let hashes = Stored::hash_end(&extent);
    let prefix = hashes.saturating_add(META);
    if !window.holds(prefix)? {
        return Ok(false);
    }
    let Some(meta) = window.ahead(prefix).and_then(|head| head.get(hashes..)).and_then(|tail| tail.first_chunk::<META>()) else { return Ok(false) };
    let stored = Stored::read(meta);
    if !stored.fits(&extent) {
        return Ok(false);
    }
    if stored.back == 0 {
        piece.clear();
    }
    let whole = stored.span(&extent, list);
    if !window.holds(whole)? {
        return Ok(false);
    }
    let offset = window.at();
    let Some(record) = window.ahead(whole) else { return Ok(false) };
    let len = stored.end(&extent);
    let list_end = if list == 0 { padded(len) } else { padded(len).saturating_add(SUM).saturating_add(list as usize) };
    let (Some(gap), Some(tail)) = (record.get(len..padded(len)), record.get(list_end..)) else { return Ok(false) };
    if gap.iter().any(|byte| *byte != 0) || tail.iter().any(|byte| *byte != 0) {
        return Ok(false);
    }
    if stored.unpack(record, piece.as_slice(), &extent, Depth::Whole, seed, raw).is_none() {
        return Ok(false);
    }
    if list != 0 {
        let Some(section) = record.get(padded(len)..) else { return Ok(false) };
        raw.resize(padded(extent.len as usize), 0);
        raw.extend_from_slice(section);
    }
    if !logs_hold(raw.as_slice(), &extent, seed) || !rest_holds(raw.as_slice(), &extent, seed) || !list_holds(raw.as_slice(), &extent, list, seed) {
        return Ok(false);
    }
    if piece.len().saturating_add(whole) <= PIECE {
        piece.extend_from_slice(record);
    } else {
        piece.clear();
    }
    let count = extent.transactions as usize;
    let mut tags = Vec::with_capacity(count);
    let Some(mut hashes) = record.get(header_end..) else { return Ok(false) };
    while tags.len() < count {
        let Some((hash, rest)) = hashes.split_first_chunk::<32>() else { return Ok(false) };
        tags.push(tag_of(hash));
        hashes = rest;
    }
    let (Some(hash), Some(header)) = (hash_in(record), record.get(RECORD + 32..header_end)) else { return Ok(false) };
    let row = Row { offset, extent, stored, rank: 0, hash, bloom: bloom_of(header) };
    let Some(block) = decode(raw.as_slice(), seed, Depth::Logs) else { return Ok(false) };
    active.add(number, row, tags.as_slice(), tags_of(block.receipts.as_slice()));
    window.used = window.used.saturating_add(whole);
    Ok(true)
}

fn look(file: &File, chain: u64, seq: u64) -> Result<Found, Error> {
    let mut page = [0u8; PAGE];
    let got = file.read_some(page.as_mut_slice(), 0)?;
    if got < IDENT {
        return Ok(Found::Stub);
    }
    if let Err(flaw) = recognise(page.as_slice(), chain, seq) {
        return Ok(Found::Refused(flaw));
    }
    let seed = seed_of(chain, seq);
    if let Some(seal) = Seal::read(page.as_slice(), seed) {
        match seal.load(file, seq, seed) {
            Ok(book) => return Ok(Found::Sealed(book)),
            Err(Error::Damaged) => {}
            Err(error) => return Err(error),
        }
    }
    let mut active = Active::new(seq);
    let mut window = Window { file, bytes: Vec::new(), start: PAGE as u64, used: 0, ended: false };
    let mut piece = Vec::new();
    let mut raw = Vec::new();
    while next_record(&mut window, seed, &mut active, &mut piece, &mut raw)? {}
    active.tail = window.at();
    let torn = window.holds(1)?;
    Ok(Found::Open { active, torn })
}

pub fn inspect(file: &File, chain: u64, seq: u64) -> Found {
    match look(file, chain, seq) {
        Ok(found) => found,
        Err(Error::Io(errno)) => Found::Refused(Flaw::Io(errno)),
        Err(_) => Found::Refused(Flaw::Damaged),
    }
}
