use crate::bytes::{fold, get_u32, get_u64, push_u64, put_u32, put_u64, sum, word32};
use crate::error::{Error, Flaw};
use crate::file::File;
use crate::filter::Filter;
use crate::record::Extent;
use crate::table::Key;

pub const PAGE: usize = 4096;
pub const ROW: usize = 312;
pub const ROWS: u64 = 13;
pub const KEY: usize = 16;
pub const KEYS: u64 = 255;
pub const IDENT: usize = 64;
const SUM_AT: usize = PAGE - 8;
const SLOT: usize = 72;
const MAGIC: u64 = 0x3153_4b4c_4257_5300;
const VERSION: u32 = 1;
const RUN: u64 = 64;

#[derive(Clone)]
pub struct Row {
    pub offset: u64,
    pub extent: Extent,
    pub hash: [u8; 32],
    pub bloom: [u8; 256],
}

impl Row {
    pub fn missing() -> Row {
        Row { offset: 0, extent: Extent::none(), hash: [0; 32], bloom: [0; 256] }
    }

    pub fn is_missing(&self) -> bool {
        self.extent.len == 0
    }

    pub fn write(&self, out: &mut [u8]) {
        put_u64(out, 0, self.offset);
        put_u32(out, 8, self.extent.header_end);
        put_u32(out, 12, self.extent.logs_end);
        put_u32(out, 16, self.extent.len);
        put_u32(out, 20, self.extent.transactions);
        out[24..56].copy_from_slice(self.hash.as_slice());
        out[56..312].copy_from_slice(self.bloom.as_slice());
    }

    fn read(bytes: &[u8]) -> Row {
        let mut bloom = [0u8; 256];
        bloom.copy_from_slice(&bytes[56..312]);
        let extent = Extent { header_end: get_u32(bytes, 8), logs_end: get_u32(bytes, 12), len: get_u32(bytes, 16), transactions: get_u32(bytes, 20) };
        Row { offset: get_u64(bytes, 0), extent, hash: word32(&bytes[24..56]), bloom }
    }
}

pub struct Book {
    pub seq: u64,
    pub first: u64,
    pub rows: u64,
    pub lowest: u64,
    pub size: u64,
    pub index_at: u64,
    pub fences: Vec<u64>,
    pub filter: Filter,
}

pub fn seed_of(chain: u64, seq: u64) -> u64 {
    fold(seq ^ 0x8c5f_1d6b_3a97_42e1, 0xe703_7ed1_a0b4_28db) ^ chain
}

pub fn ident(chain: u64, seq: u64) -> [u8; IDENT] {
    let mut out = [0u8; IDENT];
    put_u64(out.as_mut_slice(), 0, MAGIC);
    put_u32(out.as_mut_slice(), 8, VERSION);
    put_u64(out.as_mut_slice(), 16, chain);
    put_u64(out.as_mut_slice(), 24, seq);
    let check = sum(MAGIC, &out[..56]);
    put_u64(out.as_mut_slice(), 56, check);
    out
}

pub fn recognise(page: &[u8], chain: u64, seq: u64) -> Result<(), Flaw> {
    if get_u64(page, 0) != MAGIC {
        return Err(Flaw::Foreign);
    }
    if get_u64(page, 56) != sum(MAGIC, &page[..56]) {
        return Err(Flaw::Damaged);
    }
    let version = get_u32(page, 8);
    if version != VERSION {
        return Err(Flaw::Version(version));
    }
    if get_u64(page, 16) != chain {
        return Err(Flaw::Chain(get_u64(page, 16)));
    }
    if get_u64(page, 24) != seq { Err(Flaw::Damaged) } else { Ok(()) }
}

pub fn pages(entries: u64, each: u64) -> u64 {
    entries.div_ceil(each)
}

pub fn index_size(rows: u64, keys: u64) -> u64 {
    let key_pages = pages(keys, KEYS);
    (pages(rows, ROWS) + key_pages) * PAGE as u64 + key_pages * 8 + Filter::sized(keys).len() as u64 * 8
}

pub fn close_page(page: &mut [u8], seed: u64, number: u64) {
    let check = sum(seed ^ number.wrapping_add(1), &page[..SUM_AT]);
    put_u64(page, SUM_AT, check);
}

fn page_holds(page: &[u8], seed: u64, number: u64) -> bool {
    get_u64(page, SUM_AT) == sum(seed ^ number.wrapping_add(1), &page[..SUM_AT])
}

pub fn write_key(key: &Key, out: &mut [u8]) {
    put_u64(out, 0, key.tag);
    put_u32(out, 8, key.row);
    put_u32(out, 12, key.place);
}

fn read_key(page: &[u8], at: usize) -> Key {
    Key { tag: get_u64(page, at), row: get_u32(page, at + 8), place: get_u32(page, at + 12) }
}

pub fn write_tables(fences: &[u64], filter: &Filter) -> Vec<u8> {
    let mut out = Vec::with_capacity((fences.len() + filter.len()) * 8);
    for fence in fences {
        push_u64(&mut out, *fence);
    }
    filter.write(&mut out);
    out
}

pub struct Seal {
    pub index_at: u64,
    pub first: u64,
    pub rows: u64,
    pub keys: u64,
    pub lowest: u64,
    pub filter: u64,
    pub tables: u64,
}

impl Seal {
    pub fn write(&self, seed: u64) -> [u8; SLOT] {
        let mut slot = [0u8; SLOT];
        let fields = [self.index_at, self.first, self.rows, self.keys, self.lowest, self.filter, self.tables];
        let mut at = 0;
        while at < 7 {
            put_u64(slot.as_mut_slice(), at * 8, fields[at]);
            at += 1;
        }
        let check = sum(seed, &slot[..64]);
        put_u64(slot.as_mut_slice(), 64, check);
        slot
    }

    pub fn read(page: &[u8], seed: u64) -> Option<Seal> {
        let slot = &page[IDENT..IDENT + SLOT];
        if get_u64(slot, 64) != sum(seed, &slot[..64]) {
            return None;
        }
        let seal = Seal {
            index_at: get_u64(slot, 0),
            first: get_u64(slot, 8),
            rows: get_u64(slot, 16),
            keys: get_u64(slot, 24),
            lowest: get_u64(slot, 32),
            filter: get_u64(slot, 40),
            tables: get_u64(slot, 48),
        };
        let sane = seal.rows <= 1 << 32 && seal.keys <= 1 << 40 && seal.filter <= 1 << 40 && seal.index_at <= 1 << 60 && seal.index_at % PAGE as u64 == 0 && seal.first <= 1 << 63;
        if sane { Some(seal) } else { None }
    }

    pub fn tables_at(&self) -> u64 {
        self.index_at + (pages(self.rows, ROWS) + pages(self.keys, KEYS)) * PAGE as u64
    }

    pub fn load(&self, file: &File, seq: u64, seed: u64) -> Result<Book, Error> {
        let key_pages = pages(self.keys, KEYS) as usize;
        let wanted = key_pages * 8 + self.filter as usize * 8;
        let at = self.tables_at();
        let mut bytes = Vec::new();
        while bytes.len() < wanted {
            let have = bytes.len();
            let step = (wanted - have).min(1 << 24);
            bytes.resize(have + step, 0);
            let end = bytes.len();
            file.read_exact(&mut bytes[have..end], at + have as u64)?;
        }
        if sum(seed, bytes.as_slice()) != self.tables {
            return Err(Error::Damaged);
        }
        let mut fences = Vec::with_capacity(key_pages);
        while fences.len() < key_pages {
            fences.push(get_u64(bytes.as_slice(), fences.len() * 8));
        }
        let Some(filter) = Filter::read(&bytes[key_pages * 8..wanted]) else { return Err(Error::Damaged) };
        Ok(Book { seq, first: self.first, rows: self.rows, lowest: self.lowest, size: at + wanted as u64, index_at: self.index_at, fences, filter })
    }
}

impl Book {
    fn read_page(&self, file: &File, seed: u64, number: u64) -> Result<Vec<u8>, Error> {
        let mut page = Vec::new();
        page.resize(PAGE, 0u8);
        file.read_exact(page.as_mut_slice(), self.index_at + number * PAGE as u64)?;
        if page_holds(page.as_slice(), seed, number) { Ok(page) } else { Err(Error::Damaged) }
    }

    pub fn row(&self, file: &File, seed: u64, row: u64) -> Result<Row, Error> {
        let page = self.read_page(file, seed, row / ROWS)?;
        let at = (row % ROWS) as usize * ROW;
        Ok(Row::read(&page[at..at + ROW]))
    }

    pub fn each_row<F: FnMut(u64, &Row)>(&self, file: &File, seed: u64, from: u64, to: u64, mut visit: F) -> Result<(), Error> {
        let mut row = from;
        let mut run: Vec<u8> = Vec::new();
        while row < to {
            let page = row / ROWS;
            let count = (pages(to, ROWS) - page).min(RUN);
            run.resize(count as usize * PAGE, 0);
            file.read_exact(run.as_mut_slice(), self.index_at + page * PAGE as u64)?;
            let mut index = 0;
            while index < count {
                let start = index as usize * PAGE;
                let bytes = &run[start..start + PAGE];
                if !page_holds(bytes, seed, page + index) {
                    return Err(Error::Damaged);
                }
                while row < to && row / ROWS == page + index {
                    let at = (row % ROWS) as usize * ROW;
                    visit(row, &Row::read(&bytes[at..at + ROW]));
                    row += 1;
                }
                index += 1;
            }
        }
        Ok(())
    }

    pub fn find(&self, file: &File, seed: u64, tag: u64) -> Result<Vec<Key>, Error> {
        let mut found = Vec::new();
        let mut low = 0;
        let mut high = self.fences.len();
        while low < high {
            let middle = (low + high) / 2;
            if self.fences[middle] < tag {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        let mut page = if low > 0 { low - 1 } else { 0 };
        while page < self.fences.len() && self.fences[page] <= tag {
            let bytes = self.read_page(file, seed, pages(self.rows, ROWS) + page as u64)?;
            let mut at = 0;
            while at < KEYS as usize {
                let key = read_key(bytes.as_slice(), at * KEY);
                if key.tag == tag && (key.row as u64) < self.rows {
                    found.push(key);
                }
                at += 1;
            }
            page += 1;
        }
        Ok(found)
    }
}
