use std::sync::Arc;

use evm::B256;

use crate::book::{index_size, seed_of, Book, Row, PAGE};
use crate::bytes::tag_of;
use crate::error::Error;
use crate::file::File;
use crate::lock::{Held, Lock};
use crate::storage::Stored;
use crate::posting::{self, SearchError, Work};
use crate::record::{decode, padded, list_in, list_of, Block, Depth, Extent, MOST_SECTION, SUM};
use crate::table::{Key, Table, WHOLE_BLOCK};

pub struct Active {
    pub seq: u64,
    pub first: u64,
    pub lowest: u64,
    pub tail: u64,
    pub rows: Vec<Row>,
    pub keys: Table,
    pub posts: Vec<Box<[u64]>>,
    pub posting_count: u64,
}

impl Active {
    pub fn new(seq: u64) -> Active {
        Active { seq, first: 0, lowest: u64::MAX, tail: PAGE as u64, rows: Vec::new(), keys: Table::new(), posts: Vec::new(), posting_count: 0 }
    }

    pub fn end(&self) -> u64 {
        self.first.saturating_add(self.rows.len() as u64)
    }

    pub fn cut(&mut self, from: u64) {
        self.lowest = self.lowest.min(from);
        if self.rows.is_empty() || from >= self.end() {
            return;
        }
        let keep = if from > self.first { (from - self.first) as usize } else { 0 };
        while self.posts.len() > keep {
            if let Some(tags) = self.posts.pop() {
                self.posting_count = self.posting_count.saturating_sub(tags.len() as u64);
            }
        }
        self.rows.truncate(keep);
        self.keys.cut(keep as u32);
    }

    pub fn add(&mut self, number: u64, mut row: Row, tags: &[u64], posts: Vec<u64>) {
        self.cut(number);
        if self.rows.is_empty() {
            self.first = number;
        }
        let rank = self.rows.last().map_or(0, |last| last.rank);
        while self.end() < number {
            let mut missing = Row::missing();
            missing.rank = rank;
            self.rows.push(missing);
            self.posts.push(Vec::new().into_boxed_slice());
        }
        row.rank = rank.saturating_add(1);
        let at = self.rows.len() as u32;
        self.keys.insert(Key { tag: tag_of(&row.hash), row: at, place: WHOLE_BLOCK });
        let mut place = 0;
        while place < tags.len() {
            self.keys.insert(Key { tag: tags[place], row: at, place: place as u32 });
            place += 1;
        }
        self.rows.push(row);
        self.posting_count = self.posting_count.saturating_add(posts.len() as u64);
        self.posts.push(posts.into_boxed_slice());
    }

    pub fn size(&self) -> u64 {
        self.tail.saturating_add(index_size(self.rows.len() as u64, self.keys.len() as u64)).saturating_add(posting::pages(self.posting_count).saturating_mul(PAGE as u64)).saturating_add(PAGE as u64)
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
            size = size.saturating_add(shelf.book.size);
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
    stored: Stored,
}

impl Place {
    fn of(seq: u64, number: u64, row: &Row) -> Place {
        Place { number, hash: row.hash, seq, offset: row.offset, extent: row.extent, stored: row.stored }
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
    pub(crate) state: Lock<State>,
}

enum Spot {
    Nowhere,
    Here(Place),
    In(Arc<Book>, u64),
}

impl Ledger {
    pub(crate) fn hold(&self) -> Held<'_, State> {
        self.state.hold()
    }

    fn open(&self, seq: u64) -> Result<File, Error> {
        File::to_read(self.prefix.as_slice(), seq)
    }

    fn spot(&self, number: u64) -> Spot {
        let state = self.hold();
        let active = &state.active;
        if let Some(row) = number.checked_sub(active.first).and_then(|at| active.rows.get(at as usize)) {
            return if row.is_missing() { Spot::Nowhere } else { Spot::Here(Place::of(active.seq, number, row)) };
        }
        for shelf in state.shelves.iter() {
            if number < shelf.end {
                if let Some(row) = number.checked_sub(shelf.book.first) {
                    return Spot::In(Arc::clone(&shelf.book), row);
                }
            }
        }
        Spot::Nowhere
    }

    pub fn by_number(&self, number: u64) -> Result<Option<Place>, Error> {
        match self.spot(number) {
            Spot::Nowhere => Ok(None),
            Spot::Here(place) => Ok(Some(place)),
            Spot::In(book, at) => {
                let row = book.row(&self.open(book.seq)?, seed_of(self.chain, book.seq), at)?;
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
        file.read_exact(found.as_mut_slice(), place.offset.saturating_add(place.extent.header_end as u64).saturating_add(32 * key.place as u64))?;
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
                if let Some(row) = active.rows.get(key.row as usize) {
                    near.push((Place::of(active.seq, active.first.saturating_add(key.row as u64), row), key));
                }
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
            let number = book.first.saturating_add(key.row as u64);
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
        let mut present: u64 = 0;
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
            while let Some(row) = active.rows.get(at) {
                let number = active.first.saturating_add(at as u64);
                if number > to {
                    break;
                }
                if !row.is_missing() {
                    present = present.saturating_add(1);
                    if keep(&row.bloom) {
                        last.push(Place::of(active.seq, number, row));
                    }
                }
                at = at.saturating_add(1);
            }
        }
        for (book, end) in books.iter() {
            let first = from.saturating_sub(book.first);
            let until = to.saturating_add(1).min(*end).saturating_sub(book.first);
            book.each_row(&self.open(book.seq)?, seed_of(self.chain, book.seq), first, until, |at, row| {
                if !row.is_missing() {
                    present = present.saturating_add(1);
                    if keep(&row.bloom) {
                        kept.push(Place::of(book.seq, book.first.saturating_add(at), row));
                    }
                }
            })?;
        }
        kept.append(&mut last);
        Ok((present, kept))
    }

    pub fn survey_logs<F: FnMut(&[u8; 256]) -> bool>(&self, from: u64, to: u64, groups: &[Vec<u64>], work: &mut Work, mut keep: F) -> Result<(u64, Vec<Place>), SearchError> {
        if from > to || groups.is_empty() || groups.len() > 5 || groups.iter().any(|group| group.is_empty()) {
            return Ok((0, Vec::new()));
        }
        let checks = groups.iter().fold(0u64, |count, group| count.saturating_add(group.len() as u64));
        let mut present = 0u64;
        let mut kept = Vec::new();
        let mut books = Vec::new();
        let mut last = Vec::new();
        {
            let state = self.hold();
            for shelf in state.shelves.iter() {
                if shelf.end > from && shelf.book.first <= to {
                    books.push((Arc::clone(&shelf.book), shelf.end));
                }
            }
            let active = &state.active;
            let mut at = from.saturating_sub(active.first) as usize;
            while let Some(row) = active.rows.get(at) {
                let number = active.first.saturating_add(at as u64);
                if number > to {
                    break;
                }
                work.spend(32)?;
                if !row.is_missing() {
                    present = present.saturating_add(1);
                    work.spend(checks.saturating_mul(16))?;
                    let tags = active.posts.get(at).ok_or(Error::Damaged)?;
                    if groups.iter().all(|group| group.iter().any(|tag| posting::contains(tags.as_ref(), *tag))) {
                        charge_logs(row, work)?;
                        last.push(Place::of(active.seq, number, row));
                    }
                }
                at = at.saturating_add(1);
            }
        }
        for (book, end) in books.iter() {
            let first = from.saturating_sub(book.first);
            let until = to.saturating_add(1).min(*end).saturating_sub(book.first);
            let file = self.open(book.seq)?;
            let seed = seed_of(self.chain, book.seq);
            let before = book.rank(&file, seed, first, work)?;
            let after = book.rank(&file, seed, until, work)?;
            let count = after.checked_sub(before).ok_or(Error::Damaged)?;
            present = present.saturating_add(count);
            book.matching(&file, seed, first, until, groups, work, |at, row, work| {
                if !row.is_missing() {
                    work.spend(checks.saturating_mul(4))?;
                    if keep(&row.bloom) {
                        charge_logs(row, work)?;
                        kept.push(Place::of(book.seq, book.first.saturating_add(at), row));
                    }
                }
                Ok(())
            })?;
        }
        kept.append(&mut last);
        Ok((present, kept))
    }

    pub fn read(&self, place: &Place, depth: Depth) -> Result<Block, Error> {
        if place.extent.upto(depth) > MOST_SECTION {
            return Err(Error::Damaged);
        }
        let file = self.open(place.seq)?;
        let seed = seed_of(self.chain, place.seq);
        let mut bytes = Vec::new();
        if depth == Depth::Header {
            bytes.resize(place.extent.upto(depth), 0);
            file.read_exact(bytes.as_mut_slice(), place.offset)?;
        } else {
            let back = place.stored.back as usize;
            if !place.stored.fits(&place.extent) {
                return Err(Error::Damaged);
            }
            let at = place.offset.checked_sub(back as u64).ok_or(Error::Damaged)?;
            let until = if depth == Depth::Logs { place.stored.logs_end(&place.extent) } else { place.stored.end(&place.extent) };
            let mut packed = Vec::new();
            packed.resize(back.saturating_add(until), 0);
            file.read_exact(packed.as_mut_slice(), at)?;
            let earlier = packed.get(..back).ok_or(Error::Damaged)?;
            let record = packed.get(back..).ok_or(Error::Damaged)?;
            place.stored.unpack(record, earlier, &place.extent, depth, seed, &mut bytes).ok_or(Error::Damaged)?;
        }
        match decode(bytes.as_slice(), seed_of(self.chain, place.seq), depth) {
            Some(block) if block.number == place.number && block.hash == place.hash => Ok(block),
            _ => Err(Error::Damaged),
        }
    }

    pub fn access_list(&self, place: &Place) -> Result<Option<Vec<u8>>, Error> {
        let file = self.open(place.seq)?;
        let seed = seed_of(self.chain, place.seq);
        if place.extent.upto(Depth::Header) > MOST_SECTION {
            return Err(Error::Damaged);
        }
        let mut head = Vec::new();
        head.resize(place.extent.upto(Depth::Header), 0u8);
        file.read_exact(head.as_mut_slice(), place.offset)?;
        let Some((_, len)) = list_of(head.as_slice(), seed) else { return Err(Error::Damaged) };
        if len == 0 {
            return Ok(None);
        }
        if !place.stored.fits(&place.extent) {
            return Err(Error::Damaged);
        }
        let at = padded(place.stored.end(&place.extent));
        let mut section = Vec::new();
        section.resize(len.saturating_add(SUM), 0u8);
        file.read_exact(section.as_mut_slice(), place.offset.saturating_add(at as u64))?;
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
        let mut bytes = state.active.rows.len().saturating_mul(std::mem::size_of::<Row>()).saturating_add(state.active.keys.memory()).saturating_add((state.active.posting_count as usize).saturating_mul(8))
            .saturating_add(state.active.posts.len().saturating_mul(std::mem::size_of::<Box<[u64]>>()));
        for shelf in state.shelves.iter() {
            let tables = shelf.book.filter.len().saturating_add(shelf.book.fences.len()).saturating_mul(8);
            bytes = bytes.saturating_add(std::mem::size_of::<Book>()).saturating_add(tables);
        }
        bytes
    }
}

fn index_of(key: &Key) -> Option<usize> {
    if key.place == WHOLE_BLOCK { None } else { Some(key.place as usize) }
}

fn charge_logs(row: &Row, work: &mut Work) -> Result<(), SearchError> {
    let read = (row.stored.back as u64).saturating_add(row.stored.logs_end(&row.extent) as u64);
    work.spend(read.saturating_add(row.extent.logs_end as u64))
}
