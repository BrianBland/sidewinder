use std::sync::Arc;

use crate::book::{close_page, ident, index_size, pages, seed_of, write_key, write_tables, Book, Seal, KEY, KEYS, PAGE, ROW, ROWS};
use crate::bytes::{sum, tag_of};
use crate::posting::{self, post, tags_of, GROUP, PER_PAGE};
use crate::error::{Error, Flaw};
use crate::file::{remove, sync_directory, File};
use crate::filter::Filter;
use crate::ledger::{Active, Ledger, Shelf, State};
use crate::lock::Lock;
use crate::pack::Packer;
use crate::storage::{self, META};
use crate::record::{append_block, append_cut, bloom_of, Draft};
use crate::scan::{inspect, Found};

const CHUNK: usize = 1_048_576;
const SEGMENTS: u64 = 64;
const LEAST_SEGMENT: u64 = 8_388_608;
const MOST_SEGMENT: u64 = 1_073_741_824;

pub trait Gate {
    fn wait(&self);
    fn written(&self, fd: i32, offset: u64, len: u64);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub budget: u64,
    pub segment: u64,
    pub rows: u64,
    pub keys: u64,
    pub gap: u64,
}

impl Limits {
    pub fn of(budget: u64) -> Limits {
        Limits { budget, segment: (budget / SEGMENTS).clamp(LEAST_SEGMENT, MOST_SEGMENT), rows: 65_536, keys: 1_500_000, gap: 4_096 }
    }
}

pub struct Settings {
    pub prefix: Vec<u8>,
    pub chain: u64,
    pub limits: Limits,
}

pub struct Opened {
    pub ledger: Arc<Ledger>,
    pub writer: Writer,
    pub refused: Vec<(u64, Flaw)>,
    pub torn: Vec<u64>,
    pub scanned: Vec<u64>,
}

struct Added {
    number: u64,
    row: crate::book::Row,
    tags: Vec<u64>,
    posts: Vec<u64>,
}

enum Step {
    Cut(u64),
    Add(Added),
}

pub struct Writer {
    ledger: Arc<Ledger>,
    limits: Limits,
    pub(crate) file: File,
    seq: u64,
    seed: u64,
    tail: u64,
    staged: Vec<u8>,
    raw: Vec<u8>,
    packer: Packer,
    steps: Vec<Step>,
    first: u64,
    end: u64,
    keys: u64,
    reach: u64,
    spoiled: bool,
    owed: Option<u64>,
    lost: Option<(u64, u64)>,
}

fn write_chunks<G: Gate>(file: &File, bytes: &[u8], offset: u64, gate: &G) -> Result<(), Error> {
    let mut at = 0;
    while at < bytes.len() {
        let end = (at + CHUNK).min(bytes.len());
        gate.wait();
        file.write_all(&bytes[at..end], offset.saturating_add(at as u64))?;
        gate.written(file.fd(), offset.saturating_add(at as u64), (end - at) as u64);
        at = end;
    }
    Ok(())
}

fn start_segment(prefix: &[u8], chain: u64, seq: u64) -> Result<File, Error> {
    let file = File::create(prefix, seq)?;
    let mut page = [0u8; PAGE];
    page[..64].copy_from_slice(ident(chain, seq).as_slice());
    if let Err(error) = file.write_all(page.as_slice(), 0) {
        remove(prefix, seq);
        return Err(error);
    }
    sync_directory(prefix)?;
    Ok(file)
}

fn write_rows<G: Gate>(ledger: &Ledger, file: &File, seed: u64, mut at: u64, gate: &G) -> Result<u64, Error> {
    let mut row = 0;
    let mut number: u64 = 0;
    loop {
        let mut out: Vec<u8> = Vec::new();
        {
            let state = ledger.hold();
            let rows = &state.active.rows;
            while row < rows.len() && out.len() < CHUNK {
                let start = out.len();
                out.resize(start + PAGE, 0);
                let page = &mut out[start..start + PAGE];
                let mut slot = 0;
                while slot < ROWS as usize && row < rows.len() {
                    rows[row].write(&mut page[slot * ROW..slot * ROW + ROW]);
                    slot += 1;
                    row += 1;
                }
                close_page(page, seed, number);
                number = number.saturating_add(1);
            }
        }
        if out.is_empty() {
            return Ok(number);
        }
        write_chunks(file, out.as_slice(), at, gate)?;
        at = at.saturating_add(out.len() as u64);
    }
}

fn seal<G: Gate>(ledger: &Ledger, file: &File, gate: &G) -> Result<Book, Error> {
    let (seq, first, lowest, tail, rows, keys, mut posts, present) = {
        let state = ledger.hold();
        let active = &state.active;
        let mut posts = Vec::with_capacity(active.posting_count as usize);
        let mut row: u64 = 0;
        for tags in active.posts.iter() {
            for tag in tags.iter() {
                posts.push(post(*tag, row / GROUP));
            }
            row = row.saturating_add(1);
        }
        (active.seq, active.first, active.lowest, active.tail, active.rows.len() as u64, active.keys.sorted(), posts, active.rows.last().map_or(0, |row| row.rank as u64))
    };
    let seed = seed_of(ledger.chain, seq);
    gate.wait();
    file.sync()?;
    let index_at = tail.div_ceil(PAGE as u64).saturating_mul(PAGE as u64);
    let row_pages = write_rows(ledger, file, seed, index_at, gate)?;
    let mut fences = Vec::with_capacity(pages(keys.len() as u64, KEYS) as usize);
    let mut filter = Filter::sized(keys.len() as u64);
    let mut at = index_at.saturating_add(row_pages.saturating_mul(PAGE as u64));
    let mut out: Vec<u8> = Vec::new();
    let mut next = 0;
    while next < keys.len() {
        let start = out.len();
        out.resize(start + PAGE, 0);
        let page = &mut out[start..start + PAGE];
        let number = row_pages.saturating_add(fences.len() as u64);
        fences.push(keys[next].tag);
        let mut slot = 0;
        while slot < KEYS as usize {
            if next < keys.len() {
                write_key(&keys[next], &mut page[slot * KEY..slot * KEY + KEY]);
                filter.insert(keys[next].tag);
                next += 1;
            } else {
                page[slot * KEY..slot * KEY + KEY].fill(0xff);
            }
            slot += 1;
        }
        close_page(page, seed, number);
        if out.len() >= CHUNK || next == keys.len() {
            write_chunks(file, out.as_slice(), at, gate)?;
            at = at.saturating_add(out.len() as u64);
            out.clear();
        }
    }
    let tables = write_tables(fences.as_slice(), &filter);
    write_chunks(file, tables.as_slice(), at, gate)?;
    at = at.saturating_add(tables.len() as u64);
    posts.sort_unstable();
    posts.dedup();
    let post_at = at.div_ceil(PAGE as u64).saturating_mul(PAGE as u64);
    let posts_count = posts.len() as u64;
    let size = if posts.is_empty() { at } else { write_posts(file, seed, post_at, posts, gate)? };
    file.truncate(size)?;
    gate.wait();
    file.sync()?;
    let mark = Seal { index_at, first, rows, keys: keys.len() as u64, lowest, filter: filter.len() as u64, tables: sum(seed, tables.as_slice()), posts: posts_count, present };
    file.write_all(mark.write(seed).as_slice(), 64)?;
    file.sync()?;
    Ok(Book { seq, first, rows, lowest, size, index_at, fences, filter, post_at, posts: posts_count, present })
}

fn write_posts<G: Gate>(file: &File, seed: u64, mut offset: u64, mut level: Vec<u64>, gate: &G) -> Result<u64, Error> {
    let mut out = Vec::new();
    while !level.is_empty() {
        let mut upper = Vec::with_capacity(level.len().div_ceil(PER_PAGE as usize));
        let mut rest = level.as_slice();
        while !rest.is_empty() {
            let count = rest.len().min(PER_PAGE as usize);
            let Some((items, tail)) = rest.split_at_checked(count) else { return Err(Error::Damaged) };
            let Some(last) = items.last() else { return Err(Error::Damaged) };
            upper.push(*last);
            let start = out.len();
            out.resize(start.saturating_add(PAGE), 0xff);
            let Some(page) = out.get_mut(start..) else { return Err(Error::Damaged) };
            let mut slots = &mut *page;
            for item in items {
                let Some((slot, tail)) = slots.split_first_chunk_mut::<8>() else { return Err(Error::Damaged) };
                *slot = item.to_le_bytes();
                slots = tail;
            }
            let page_offset = offset.saturating_add(start as u64);
            close_page(page, seed, page_offset / PAGE as u64);
            rest = tail;
            if out.len() >= CHUNK || rest.is_empty() {
                write_chunks(file, out.as_slice(), offset, gate)?;
                offset = offset.saturating_add(out.len() as u64);
                out.clear();
            }
        }
        if upper.len() <= 1 {
            break;
        }
        level = upper;
    }
    Ok(offset)
}

pub fn open<G: Gate>(settings: Settings, present: &[u64], gate: &G) -> Result<Opened, Error> {
    let Settings { prefix, chain, limits } = settings;
    let mut order = present.to_vec();
    order.sort_unstable();
    let ledger = Arc::new(Ledger { prefix: prefix.clone(), chain, state: Lock::new(State { shelves: Vec::new(), active: Active::new(0) }) });
    let mut refused = Vec::new();
    let mut torn_ones = Vec::new();
    let mut scanned = Vec::new();
    let mut last: Option<File> = None;
    let mut next = 1;
    let mut index = 0;
    while index < order.len() {
        let seq = order[index];
        index += 1;
        next = seq.saturating_add(1);
        let file = match File::to_write(prefix.as_slice(), seq) {
            Ok(file) => file,
            Err(Error::Gone) => continue,
            Err(Error::Io(errno)) => {
                refused.push((seq, Flaw::Io(errno)));
                continue;
            }
            Err(Error::Damaged) => continue,
        };
        match inspect(&file, chain, seq) {
            Found::Stub => remove(prefix.as_slice(), seq),
            Found::Refused(flaw) => refused.push((seq, flaw)),
            Found::Sealed(book) => {
                let mut state = ledger.hold();
                state.cut_shelves(book.lowest);
                let end = book.first.saturating_add(book.rows);
                state.shelves.push(Shelf { book: Arc::new(book), end });
            }
            Found::Open { active, torn } => {
                scanned.push(seq);
                if torn {
                    torn_ones.push(seq);
                    file.truncate(active.tail)?;
                }
                {
                    let mut state = ledger.hold();
                    state.cut_shelves(active.lowest);
                    state.active = active;
                }
                if index == order.len() {
                    last = Some(file);
                } else {
                    let book = seal(&ledger, &file, gate)?;
                    let mut state = ledger.hold();
                    let end = state.active.end();
                    state.shelves.push(Shelf { book: Arc::new(book), end });
                    state.active = Active::new(seq);
                }
            }
        }
    }
    let file = match last {
        Some(file) => file,
        None => {
            let file = start_segment(prefix.as_slice(), chain, next)?;
            ledger.hold().active = Active::new(next);
            file
        }
    };
    let dead = ledger.hold().take_dead();
    for seq in dead {
        remove(prefix.as_slice(), seq);
    }
    let mut writer = Writer { ledger: Arc::clone(&ledger), limits, file, seq: 0, seed: 0, tail: 0, staged: Vec::new(), raw: Vec::new(), packer: Packer::new(), steps: Vec::new(), first: 0, end: 0, keys: 0, reach: 0, spoiled: false, owed: None, lost: None };
    writer.mirror();
    writer.make_room(0);
    Ok(Opened { ledger, writer, refused, torn: torn_ones, scanned })
}

impl Writer {
    fn mirror(&mut self) {
        let state = self.ledger.hold();
        self.seq = state.active.seq;
        self.seed = seed_of(self.ledger.chain, self.seq);
        self.tail = state.active.tail;
        self.first = state.active.first;
        self.end = state.active.end();
        self.keys = state.active.keys.len() as u64;
        self.reach = state.reach();
    }

    pub fn staged(&self) -> usize {
        self.staged.len()
    }

    pub fn reach(&self) -> u64 {
        self.reach
    }

    pub fn take_lost(&mut self) -> Option<(u64, u64)> {
        self.lost.take()
    }

    pub fn set_budget(&mut self, budget: u64) {
        self.limits.budget = budget;
    }

    fn is_full(&self, number: u64, size: usize, keys: u64) -> bool {
        let at = self.tail.saturating_add(self.staged.len() as u64);
        if at <= PAGE as u64 {
            return false;
        }
        let rows = if number < self.first { 1 } else { (number - self.first).saturating_add(1) };
        let skips = self.end > self.first && number > self.end.saturating_add(self.limits.gap);
        at.saturating_add(size as u64) > self.limits.segment || self.keys.saturating_add(keys) > self.limits.keys || (self.end > self.first && rows > self.limits.rows) || skips
    }

    pub fn put<G: Gate>(&mut self, draft: &Draft, gate: &G) -> Result<bool, Error> {
        let number = draft.number;
        if !draft.fits() || number >= 1 << 62 {
            self.cut(number);
            return Ok(false);
        }
        self.pay();
        let size = draft.span().saturating_add(META + 8);
        let keys = (draft.tx_hashes.len() as u64).saturating_add(1);
        if self.is_full(number, size, keys) {
            let mut turned = self.flush(gate);
            if turned.is_ok() {
                turned = self.roll(gate);
            }
            if turned.is_err() {
                self.cut(number);
                let _ = self.flush(gate);
                return turned.map(|_| false);
            }
        }
        let offset = self.tail.saturating_add(self.staged.len() as u64);
        self.raw.clear();
        let extent = append_block(&mut self.raw, self.seed, draft);
        let stored = storage::write(&mut self.packer, &mut self.staged, self.raw.as_slice(), &extent, draft.receipts, self.seed);
        let mut tags = Vec::with_capacity(draft.tx_hashes.len());
        for hash in draft.tx_hashes {
            tags.push(tag_of(hash));
        }
        let row = crate::book::Row { offset, extent, stored, rank: 0, hash: *draft.hash, bloom: bloom_of(draft.header) };
        let posts = tags_of(draft.receipts);
        self.steps.push(Step::Add(Added { number, row, tags, posts }));
        if self.end <= self.first || number <= self.first {
            self.first = number;
        }
        self.end = number + 1;
        self.keys = self.keys.saturating_add(keys);
        self.reach = number + 1;
        Ok(true)
    }

    fn pay(&mut self) {
        if let Some(from) = self.owed.take() {
            self.packer.reset();
            append_cut(&mut self.staged, self.seed, from);
            self.steps.push(Step::Cut(from));
        }
    }

    pub fn cut(&mut self, from: u64) {
        self.pay();
        if from >= self.reach {
            return;
        }
        self.packer.reset();
        append_cut(&mut self.staged, self.seed, from);
        self.steps.push(Step::Cut(from));
        self.end = self.end.min(from).max(self.first);
        self.reach = from;
    }

    fn make_room(&mut self, extra: u64) {
        let mut gone = Vec::new();
        {
            let mut held = self.ledger.hold();
            let state: &mut State = &mut held;
            while !state.shelves.is_empty() && state.size().saturating_add(extra) > self.limits.budget {
                gone.push(state.shelves.remove(0).book.seq);
            }
        }
        for seq in gone {
            remove(self.ledger.prefix.as_slice(), seq);
        }
    }

    fn publish(&mut self, whole: bool) {
        let steps = std::mem::take(&mut self.steps);
        let dead = {
            let mut state = self.ledger.hold();
            for step in steps {
                match step {
                    Step::Cut(from) => {
                        state.cut_shelves(from);
                        state.active.cut(from);
                    }
                    Step::Add(added) => {
                        state.cut_shelves(added.number);
                        if whole {
                            state.active.add(added.number, added.row, added.tags.as_slice(), added.posts);
                        } else {
                            state.active.cut(added.number);
                        }
                    }
                }
            }
            if whole {
                state.active.tail = state.active.tail.saturating_add(self.staged.len() as u64);
            }
            state.take_dead()
        };
        self.staged.clear();
        for seq in dead {
            remove(self.ledger.prefix.as_slice(), seq);
        }
        self.mirror();
    }

    fn store<G: Gate>(&mut self, gate: &G) -> Result<(), Error> {
        if self.spoiled {
            self.file.truncate(self.tail)?;
            self.spoiled = false;
        }
        write_chunks(&self.file, self.staged.as_slice(), self.tail, gate)
    }

    pub fn flush<G: Gate>(&mut self, gate: &G) -> Result<(), Error> {
        if self.steps.is_empty() {
            return Ok(());
        }
        let mut keys: u64 = 0;
        let mut posts: u64 = 0;
        let mut span: Option<(u64, u64)> = None;
        let mut lowest = u64::MAX;
        for step in self.steps.iter() {
            match step {
                Step::Cut(from) => lowest = lowest.min(*from),
                Step::Add(added) => {
                    lowest = lowest.min(added.number);
                    keys = keys.saturating_add(added.tags.len() as u64).saturating_add(1);
                    posts = posts.saturating_add(added.posts.len() as u64);
                    let (first, last) = span.unwrap_or((added.number, added.number));
                    span = Some((first.min(added.number), last.max(added.number)));
                }
            }
        }
        self.make_room((self.staged.len() as u64).saturating_add(index_size(self.steps.len() as u64, keys)).saturating_add(posting::pages(posts).saturating_mul(PAGE as u64)));
        let stored = self.store(gate);
        if stored.is_err() {
            self.spoiled = true;
            self.packer.reset();
            self.owed = Some(lowest);
            self.lost = span;
        }
        self.publish(stored.is_ok());
        stored
    }

    fn roll<G: Gate>(&mut self, gate: &G) -> Result<(), Error> {
        if self.spoiled {
            self.file.truncate(self.tail)?;
            self.spoiled = false;
        }
        let book = match seal(&self.ledger, &self.file, gate) {
            Ok(book) => book,
            Err(error) => {
                self.spoiled = true;
                return Err(error);
            }
        };
        let next = self.seq.saturating_add(1);
        let file = match start_segment(self.ledger.prefix.as_slice(), self.ledger.chain, next) {
            Ok(file) => file,
            Err(error) => {
                self.spoiled = true;
                return Err(error);
            }
        };
        {
            let mut state = self.ledger.hold();
            let end = state.active.end();
            state.shelves.push(Shelf { book: Arc::new(book), end });
            state.active = Active::new(next);
        }
        self.file = file;
        self.packer.reset();
        self.mirror();
        Ok(())
    }
}
