use crate::book::{recognise, seed_of, Book, Row, Seal, IDENT, PAGE};
use crate::bytes::tag_of;
use crate::error::{Error, Flaw};
use crate::file::File;
use crate::ledger::Active;
use crate::record::{bloom_of, hash_in, head_holds, list_holds, logs_hold, padded, rest_holds, shape_of, span, Shape, RECORD, SUM};

const STEP: usize = 4_194_304;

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
        while self.bytes.len() - self.used < len {
            if self.ended {
                return Ok(false);
            }
            if self.used > 0 {
                let whole = self.bytes.len();
                self.bytes.copy_within(self.used..whole, 0);
                self.bytes.truncate(whole - self.used);
                self.start += self.used as u64;
                self.used = 0;
            }
            let have = self.bytes.len();
            self.bytes.resize(have + STEP, 0);
            let end = self.bytes.len();
            let got = self.file.read_some(&mut self.bytes[have..end], self.start + have as u64)?;
            self.bytes.truncate(have + got);
            self.ended = got < STEP;
        }
        Ok(true)
    }

    fn ahead(&self, len: usize) -> &[u8] {
        &self.bytes[self.used..self.used + len]
    }

    fn at(&self) -> u64 {
        self.start + self.used as u64
    }
}

fn next_record(window: &mut Window, seed: u64, active: &mut Active) -> Result<bool, Error> {
    if !window.holds(RECORD)? {
        return Ok(false);
    }
    let Some(shape) = shape_of(window.ahead(RECORD)) else { return Ok(false) };
    let (number, extent, list) = match shape {
        Shape::Cut { from } => {
            if !head_holds(window.ahead(RECORD), RECORD, seed) {
                return Ok(false);
            }
            active.cut(from);
            window.used += RECORD;
            return Ok(true);
        }
        Shape::Block { number, extent, list } => (number, extent, list),
    };
    let header_end = extent.header_end as usize;
    if !window.holds(header_end)? || !head_holds(window.ahead(header_end), header_end, seed) {
        return Ok(false);
    }
    let len = extent.len as usize;
    let whole = span(&extent, list);
    if !window.holds(whole)? {
        return Ok(false);
    }
    let offset = window.at();
    let record = window.ahead(whole);
    let list_end = if list == 0 { padded(len) } else { padded(len) + SUM + list as usize };
    if record[len..padded(len)].iter().any(|byte| *byte != 0) || record[list_end..].iter().any(|byte| *byte != 0) {
        return Ok(false);
    }
    if !logs_hold(record, &extent, seed) || !rest_holds(record, &extent, seed) || !list_holds(record, &extent, list, seed) {
        return Ok(false);
    }
    let count = extent.transactions as usize;
    let mut tags = Vec::with_capacity(count);
    while tags.len() < count {
        let at = header_end + 32 * tags.len();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&record[at..at + 32]);
        tags.push(tag_of(&hash));
    }
    let row = Row { offset, extent, hash: hash_in(record), bloom: bloom_of(&record[RECORD + 32..header_end]) };
    active.add(number, row, tags.as_slice());
    window.used += whole;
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
    while next_record(&mut window, seed, &mut active)? {}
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
