use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;

use evm::B256;

use crate::book::{index_size, seed_of, Book, Row, PAGE};
use crate::bytes::tag_of;
use crate::error::Error;
use crate::file::File;
use crate::record::{decode, list_in, list_of, Block, Depth, Extent, SUM};
use crate::table::{Key, Table, WHOLE_BLOCK};

pub struct Active {
    pub seq: u64,
    pub first: u64,
    pub lowest: u64,
    pub tail: u64,
    pub rows: Vec<Row>,
    pub keys: Table,
}

impl Active {
    pub fn new(seq: u64) -> Active {
        Active { seq, first: 0, lowest: u64::MAX, tail: PAGE as u64, rows: Vec::new(), keys: Table::new() }
    }

    pub fn end(&self) -> u64 {
        self.first + self.rows.len() as u64
    }

    pub fn cut(&mut self, from: u64) {
        self.lowest = self.lowest.min(from);
        if self.rows.is_empty() || from >= self.end() {
            return;
        }
        let keep = if from > self.first { (from - self.first) as usize } else { 0 };
        self.rows.truncate(keep);
        self.keys.cut(keep as u32);
    }

    pub fn add(&mut self, number: u64, row: Row, tags: &[u64]) {
        self.cut(number);
        if self.rows.is_empty() {
            self.first = number;
        }
        while self.end() < number {
            self.rows.push(Row::missing());
        }
        let at = self.rows.len() as u32;
        self.keys.insert(Key { tag: tag_of(&row.hash), row: at, place: WHOLE_BLOCK });
        let mut place = 0;
        while place < tags.len() {
            self.keys.insert(Key { tag: tags[place], row: at, place: place as u32 });
            place += 1;
        }
        self.rows.push(row);
    }

    pub fn size(&self) -> u64 {
        self.tail + index_size(self.rows.len() as u64, self.keys.len() as u64) + PAGE as u64
    }
}

pub struct Shelf {
    pub book: Arc<Book>,
    pub end: u64,
}

pub struct State {
    pub shelves: Vec<Shelf>,
    pub active: Active,
}

impl State {
    pub fn cut_shelves(&mut self, from: u64) {
        for shelf in self.shelves.iter_mut() {
            shelf.end = shelf.end.min(from);
        }
    }

    pub fn take_dead(&mut self) -> Vec<u64> {
        let mut dead = Vec::new();
        let mut at = 0;
        while at < self.shelves.len() {
            if self.shelves[at].end <= self.shelves[at].book.first {
                dead.push(self.shelves.remove(at).book.seq);
            } else {
                at += 1;
            }
        }
        dead
    }

    pub fn reach(&self) -> u64 {
        let mut reach = if self.active.rows.is_empty() { 0 } else { self.active.end() };
        for shelf in self.shelves.iter() {
            reach = reach.max(shelf.end);
        }
        reach
    }

    pub fn size(&self) -> u64 {
        let mut size = self.active.size();
        for shelf in self.shelves.iter() {
            size += shelf.book.size;
        }
        size
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub number: u64,
    pub hash: B256,
    seq: u64,
    offset: u64,
    extent: Extent,
}

impl Place {
    fn of(seq: u64, number: u64, row: &Row) -> Place {
        Place { number, hash: row.hash, seq, offset: row.offset, extent: row.extent }
    }

    pub fn transactions(&self) -> usize {
        self.extent.transactions as usize
    }

    pub fn bytes(&self, depth: Depth) -> usize {
        self.extent.upto(depth)
    }
}

pub struct Ledger {
    pub(crate) prefix: Vec<u8>,
    pub(crate) chain: u64,
    pub(crate) state: Mutex<State>,
}

enum Spot {
    Nowhere,
    Here(Place),
    In(Arc<Book>),
}

impl Ledger {
    pub(crate) fn hold(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn open(&self, seq: u64) -> Result<File, Error> {
        File::to_read(self.prefix.as_slice(), seq)
    }

    fn spot(&self, number: u64) -> Spot {
        let state = self.hold();
        let active = &state.active;
        if !active.rows.is_empty() && number >= active.first && number < active.end() {
            let row = &active.rows[(number - active.first) as usize];
            return if row.is_missing() { Spot::Nowhere } else { Spot::Here(Place::of(active.seq, number, row)) };
        }
        for shelf in state.shelves.iter() {
            if number >= shelf.book.first && number < shelf.end {
                return Spot::In(Arc::clone(&shelf.book));
            }
        }
        Spot::Nowhere
    }

    pub fn by_number(&self, number: u64) -> Result<Option<Place>, Error> {
        match self.spot(number) {
            Spot::Nowhere => Ok(None),
            Spot::Here(place) => Ok(Some(place)),
            Spot::In(book) => {
                let row = book.row(&self.open(book.seq)?, seed_of(self.chain, book.seq), number - book.first)?;
                Ok(if row.is_missing() { None } else { Some(Place::of(book.seq, number, &row)) })
            }
        }
    }

    fn names(&self, file: &File, place: &Place, key: &Key, hash: &B256) -> Result<bool, Error> {
        if key.place == WHOLE_BLOCK {
            return Ok(place.hash == *hash);
        }
        if key.place >= place.extent.transactions {
            return Err(Error::Damaged);
        }
        let mut found = [0u8; 32];
        file.read_exact(found.as_mut_slice(), place.offset + place.extent.header_end as u64 + 32 * key.place as u64)?;
        Ok(found == *hash)
    }

    pub fn by_hash(&self, hash: &B256, ceiling: u64) -> Result<Option<(Place, Option<usize>)>, Error> {
        let tag = tag_of(hash);
        let mut near: Vec<(Place, Key)> = Vec::new();
        let mut far: Vec<(Arc<Book>, u64)> = Vec::new();
        {
            let state = self.hold();
            let active = &state.active;
            for key in active.keys.find(tag) {
                near.push((Place::of(active.seq, active.first + key.row as u64, &active.rows[key.row as usize]), key));
            }
            for shelf in state.shelves.iter() {
                if shelf.book.filter.may_hold(tag) {
                    far.push((Arc::clone(&shelf.book), shelf.end));
                }
            }
        }
        let mut trouble = None;
        for (place, key) in near.iter() {
            if place.number > ceiling {
                continue;
            }
            let named = match self.open(place.seq) {
                Ok(file) => self.names(&file, place, key, hash),
                Err(error) => Err(error),
            };
            match named {
                Ok(true) => return Ok(Some((place.clone(), index_of(key)))),
                Ok(false) => {}
                Err(error) => trouble = Some(error),
            }
        }
        while let Some((book, end)) = far.pop() {
            match self.search(&book, end, hash, tag, ceiling) {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => {}
                Err(error) => trouble = Some(error),
            }
        }
        match trouble {
            Some(Error::Gone) | None => Ok(None),
            Some(error) => Err(error),
        }
    }

    fn search(&self, book: &Book, end: u64, hash: &B256, tag: u64, ceiling: u64) -> Result<Option<(Place, Option<usize>)>, Error> {
        let file = self.open(book.seq)?;
        let seed = seed_of(self.chain, book.seq);
        for key in book.find(&file, seed, tag)? {
            let number = book.first + key.row as u64;
            if number >= end || number > ceiling {
                continue;
            }
            let row = book.row(&file, seed, key.row as u64)?;
            if row.is_missing() {
                return Err(Error::Damaged);
            }
            let place = Place::of(book.seq, number, &row);
            if self.names(&file, &place, &key, hash)? {
                return Ok(Some((place, index_of(&key))));
            }
        }
        Ok(None)
    }

    pub fn survey<F: FnMut(&[u8; 256]) -> bool>(&self, from: u64, to: u64, mut keep: F) -> Result<(u64, Vec<Place>), Error> {
        let mut present = 0;
        let mut kept: Vec<Place> = Vec::new();
        let mut books: Vec<(Arc<Book>, u64)> = Vec::new();
        let mut last: Vec<Place> = Vec::new();
        {
            let state = self.hold();
            for shelf in state.shelves.iter() {
                if shelf.end > from && shelf.book.first <= to {
                    books.push((Arc::clone(&shelf.book), shelf.end));
                }
            }
            let active = &state.active;
            let mut at = if from > active.first { (from - active.first) as usize } else { 0 };
            while at < active.rows.len() && active.first + at as u64 <= to {
                let row = &active.rows[at];
                if !row.is_missing() {
                    present += 1;
                    if keep(&row.bloom) {
                        last.push(Place::of(active.seq, active.first + at as u64, row));
                    }
                }
                at += 1;
            }
        }
        for (book, end) in books.iter() {
            let first = from.max(book.first) - book.first;
            let until = to.saturating_add(1).min(*end) - book.first;
            book.each_row(&self.open(book.seq)?, seed_of(self.chain, book.seq), first, until, |at, row| {
                if !row.is_missing() {
                    present += 1;
                    if keep(&row.bloom) {
                        kept.push(Place::of(book.seq, book.first + at, row));
                    }
                }
            })?;
        }
        kept.append(&mut last);
        Ok((present, kept))
    }

    pub fn read(&self, place: &Place, depth: Depth) -> Result<Block, Error> {
        let mut bytes = Vec::new();
        bytes.resize(place.extent.upto(depth), 0u8);
        self.open(place.seq)?.read_exact(bytes.as_mut_slice(), place.offset)?;
        match decode(bytes.as_slice(), seed_of(self.chain, place.seq), depth) {
            Some(block) if block.number == place.number && block.hash == place.hash => Ok(block),
            _ => Err(Error::Damaged),
        }
    }

    pub fn access_list(&self, place: &Place) -> Result<Option<Vec<u8>>, Error> {
        let file = self.open(place.seq)?;
        let seed = seed_of(self.chain, place.seq);
        let mut head = Vec::new();
        head.resize(place.extent.upto(Depth::Header), 0u8);
        file.read_exact(head.as_mut_slice(), place.offset)?;
        let Some((at, len)) = list_of(head.as_slice(), seed) else { return Err(Error::Damaged) };
        if len == 0 {
            return Ok(None);
        }
        let mut section = Vec::new();
        section.resize(SUM + len, 0u8);
        file.read_exact(section.as_mut_slice(), place.offset + at as u64)?;
        match list_in(section.as_slice(), &place.hash, seed) {
            Some(list) => Ok(Some(list)),
            None => Err(Error::Damaged),
        }
    }

    pub fn oldest(&self) -> Option<u64> {
        let state = self.hold();
        let mut oldest = if state.active.rows.is_empty() { None } else { Some(state.active.first) };
        for shelf in state.shelves.iter() {
            oldest = Some(oldest.map_or(shelf.book.first, |number| number.min(shelf.book.first)));
        }
        oldest
    }

    pub fn reach(&self) -> u64 {
        self.hold().reach()
    }

    pub fn size(&self) -> u64 {
        self.hold().size()
    }

    pub fn memory(&self) -> usize {
        let state = self.hold();
        let mut bytes = state.active.rows.len() * std::mem::size_of::<Row>() + state.active.keys.memory();
        for shelf in state.shelves.iter() {
            bytes += std::mem::size_of::<Book>() + (shelf.book.filter.len() + shelf.book.fences.len()) * 8;
        }
        bytes
    }
}

fn index_of(key: &Key) -> Option<usize> {
    if key.place == WHOLE_BLOCK { None } else { Some(key.place as usize) }
}
