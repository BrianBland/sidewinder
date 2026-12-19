use crate::Error;
use crate::bodies::TxRange;
use crate::compact::{receipt_to_plain, transaction_to_raw};
use crate::config::{Compression, DEFAULT_BLOCKS_PER_FILE, SegmentKind};
use crate::dictionaries;
use crate::jar::{Jar, Rows};
use crate::lz4;

pub const HEADER_COLUMN: usize = 0;
pub const DIFFICULTY_COLUMN: usize = 1;
pub const HASH_COLUMN: usize = 2;
pub const HEADER_COLUMNS: usize = 3;
pub const SENDER_SIZE: usize = 20;

const OPEN_FILES: usize = 16;
const HEADER_LIMIT: usize = 1 << 20;

pub struct Batch {
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

impl Batch {
    pub fn new() -> Batch {
        Batch { bytes: Vec::new(), ends: Vec::new() }
    }

    pub fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn get(&self, index: usize) -> &[u8] {
        let start = if index == 0 { 0 } else { self.ends[index - 1] };
        &self.bytes[start..self.ends[index]]
    }

    pub fn cursor(&self) -> BatchCursor<'_> {
        BatchCursor { batch: self, at: 0 }
    }
}

pub struct BatchCursor<'a> {
    batch: &'a Batch,
    at: usize,
}

impl<'a> BatchCursor<'a> {
    pub fn next(&mut self) -> Option<&'a [u8]> {
        if self.at >= self.batch.len() {
            return None;
        }
        let item = self.batch.get(self.at);
        self.at += 1;
        Some(item)
    }
}

pub struct HeaderRow {
    pub compact: Vec<u8>,
    pub total_difficulty: Vec<u8>,
    pub hash: [u8; 32],
}

impl HeaderRow {
    pub fn new() -> HeaderRow {
        HeaderRow { compact: Vec::new(), total_difficulty: Vec::new(), hash: [0u8; 32] }
    }
}

pub struct StaticFiles {
    directory: Vec<u8>,
    blocks_per_file: u64,
    jars: Vec<Jar>,
    pinned: usize,
    victim: usize,
    rows: Rows,
    scratch: Vec<u8>,
    decoder: zstd::Decoder,
    transaction_dictionary: zstd::Dictionary,
    receipt_dictionary: zstd::Dictionary,
}

fn push_decimal(out: &mut Vec<u8>, value: u64) {
    let mut digits = [0u8; 20];
    let mut count = 0;
    let mut rest = value;
    loop {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

fn dictionary(words: &[u64], length: usize) -> Result<zstd::Dictionary, Error> {
    let mut bytes: Vec<u8> = Vec::with_capacity(words.len() * 8);
    let mut index = 0;
    while index < words.len() {
        bytes.extend_from_slice(&words[index].to_le_bytes());
        index += 1;
    }
    if length > bytes.len() {
        return Err(Error::BadDictionary);
    }
    match zstd::Dictionary::parse(&bytes[..length]) {
        Ok(parsed) => {
            if parsed.has_entropy {
                Ok(parsed)
            } else {
                Err(Error::BadDictionary)
            }
        }
        Err(_) => Err(Error::BadDictionary),
    }
}

fn unpack(compression: Compression, value: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    match compression {
        Compression::Uncompressed => {
            out.extend_from_slice(value);
            Ok(())
        }
        Compression::Lz4 => lz4::decompress_block(value, HEADER_LIMIT, out),
    }
}

impl StaticFiles {
    pub fn in_memory() -> Result<StaticFiles, Error> {
        Ok(StaticFiles {
            directory: Vec::new(),
            blocks_per_file: DEFAULT_BLOCKS_PER_FILE,
            jars: Vec::new(),
            pinned: 0,
            victim: 0,
            rows: Rows::new(),
            scratch: Vec::new(),
            decoder: zstd::Decoder::new(),
            transaction_dictionary: dictionary(
                &dictionaries::TRANSACTION_DICTIONARY,
                dictionaries::TRANSACTION_DICTIONARY_LENGTH,
            )?,
            receipt_dictionary: dictionary(&dictionaries::RECEIPT_DICTIONARY, dictionaries::RECEIPT_DICTIONARY_LENGTH)?,
        })
    }

    pub fn open(directory: &[u8]) -> Result<StaticFiles, Error> {
        let mut files = StaticFiles::in_memory()?;
        files.directory.extend_from_slice(directory);
        Ok(files)
    }

    pub fn set_blocks_per_file(&mut self, blocks_per_file: u64) {
        if blocks_per_file > 0 {
            self.blocks_per_file = blocks_per_file;
        }
    }

    pub fn add_memory_segment(&mut self, config: &[u8], offsets: Vec<u8>, data: Vec<u8>) -> Result<(), Error> {
        let jar = Jar::from_memory(config, offsets, data)?;
        self.jars.insert(self.pinned, jar);
        self.pinned += 1;
        Ok(())
    }

    pub fn forget_files(&mut self) {
        self.jars.truncate(self.pinned);
        self.victim = 0;
    }

    fn locate(&mut self, kind: SegmentKind, block: u64) -> Result<usize, Error> {
        let mut index = 0;
        while index < self.jars.len() {
            let config = &self.jars[index].config;
            if config.kind == kind && config.expected_blocks.contains(block) {
                return Ok(index);
            }
            index += 1;
        }
        if self.directory.len() == 0 {
            return Err(Error::OutOfRange);
        }
        let start = block / self.blocks_per_file * self.blocks_per_file;
        let end = match start.checked_add(self.blocks_per_file - 1) {
            Some(end) => end,
            None => return Err(Error::OutOfRange),
        };
        let mut path: Vec<u8> = Vec::with_capacity(self.directory.len() + 64);
        path.extend_from_slice(self.directory.as_slice());
        path.extend_from_slice(b"/static_file_");
        path.extend_from_slice(kind.file_label());
        path.push(b'_');
        push_decimal(&mut path, start);
        path.push(b'_');
        push_decimal(&mut path, end);
        let jar = Jar::open(path.as_slice())?;
        if jar.config.kind != kind || !jar.config.expected_blocks.contains(block) {
            return Err(Error::WrongSegment);
        }
        if self.jars.len() - self.pinned < OPEN_FILES {
            self.jars.push(jar);
            return Ok(self.jars.len() - 1);
        }
        let slot = self.pinned + self.victim;
        self.victim = (self.victim + 1) % OPEN_FILES;
        self.jars[slot] = jar;
        Ok(slot)
    }

    fn load_header_rows(&mut self, block: u64, count: usize) -> Result<Compression, Error> {
        let index = self.locate(SegmentKind::Headers, block)?;
        let jar = &self.jars[index];
        if jar.config.columns != HEADER_COLUMNS {
            return Err(Error::WrongSegment);
        }
        let blocks = match jar.config.blocks {
            Some(blocks) => blocks,
            None => return Err(Error::OutOfRange),
        };
        if count == 0 || !blocks.contains(block) || count as u64 - 1 > blocks.end - block {
            return Err(Error::OutOfRange);
        }
        jar.read_rows(block - blocks.start, count, &mut self.rows)?;
        Ok(jar.config.compression)
    }

    pub fn header(&mut self, block: u64, row: &mut HeaderRow) -> Result<(), Error> {
        let compression = self.load_header_rows(block, 1)?;
        row.compact.clear();
        row.total_difficulty.clear();
        unpack(compression, self.rows.value(0, HEADER_COLUMN), &mut row.compact)?;
        unpack(compression, self.rows.value(0, DIFFICULTY_COLUMN), &mut row.total_difficulty)?;
        self.scratch.clear();
        unpack(compression, self.rows.value(0, HASH_COLUMN), &mut self.scratch)?;
        if self.scratch.len() != 32 {
            return Err(Error::Compact);
        }
        row.hash.copy_from_slice(self.scratch.as_slice());
        Ok(())
    }

    pub fn headers(&mut self, first_block: u64, count: usize, out: &mut Batch) -> Result<(), Error> {
        out.clear();
        let compression = self.load_header_rows(first_block, count)?;
        let mut index = 0;
        while index < count {
            unpack(compression, self.rows.value(index, HEADER_COLUMN), &mut out.bytes)?;
            out.ends.push(out.bytes.len());
            index += 1;
        }
        Ok(())
    }

    pub fn block_hashes(&mut self, first_block: u64, count: usize, out: &mut Vec<[u8; 32]>) -> Result<(), Error> {
        out.clear();
        let compression = self.load_header_rows(first_block, count)?;
        let mut index = 0;
        while index < count {
            self.scratch.clear();
            unpack(compression, self.rows.value(index, HASH_COLUMN), &mut self.scratch)?;
            if self.scratch.len() != 32 {
                return Err(Error::Compact);
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(self.scratch.as_slice());
            out.push(hash);
            index += 1;
        }
        Ok(())
    }

    pub fn block_hash(&mut self, block: u64) -> Result<[u8; 32], Error> {
        let mut hashes = Vec::with_capacity(1);
        self.block_hashes(block, 1, &mut hashes)?;
        Ok(hashes[0])
    }

    fn load_transaction_rows(&mut self, kind: SegmentKind, block: u64, range: TxRange) -> Result<(), Error> {
        let index = self.locate(kind, block)?;
        let jar = &self.jars[index];
        if jar.config.columns != 1 || jar.config.compression != Compression::Uncompressed {
            return Err(Error::UnsupportedCompression);
        }
        let stored = match jar.config.transactions {
            Some(stored) => stored,
            None => return Err(Error::OutOfRange),
        };
        if range.count > (1 << 32) {
            return Err(Error::OutOfRange);
        }
        if range.count == 0 {
            return jar.read_rows(0, 0, &mut self.rows);
        }
        if !stored.contains(range.first) || range.count - 1 > stored.end - range.first {
            return Err(Error::OutOfRange);
        }
        jar.read_rows(range.first - stored.start, range.count as usize, &mut self.rows)
    }

    pub fn transactions(&mut self, block: u64, range: TxRange, out: &mut Batch) -> Result<(), Error> {
        out.clear();
        self.load_transaction_rows(SegmentKind::Transactions, block, range)?;
        let mut index = 0;
        while index < self.rows.len() {
            transaction_to_raw(
                self.rows.value(index, 0),
                &mut self.decoder,
                &self.transaction_dictionary,
                &mut self.scratch,
                &mut out.bytes,
            )?;
            out.ends.push(out.bytes.len());
            index += 1;
        }
        Ok(())
    }

    pub fn receipts(&mut self, block: u64, range: TxRange, out: &mut Batch) -> Result<(), Error> {
        out.clear();
        self.load_transaction_rows(SegmentKind::Receipts, block, range)?;
        let mut index = 0;
        while index < self.rows.len() {
            receipt_to_plain(self.rows.value(index, 0), &mut self.decoder, &self.receipt_dictionary, &mut out.bytes)?;
            out.ends.push(out.bytes.len());
            index += 1;
        }
        Ok(())
    }

    pub fn senders(&mut self, block: u64, range: TxRange, out: &mut Vec<[u8; 20]>) -> Result<(), Error> {
        out.clear();
        self.load_transaction_rows(SegmentKind::TransactionSenders, block, range)?;
        let mut index = 0;
        while index < self.rows.len() {
            let value = self.rows.value(index, 0);
            if value.len() != SENDER_SIZE {
                return Err(Error::Compact);
            }
            let mut sender = [0u8; 20];
            sender.copy_from_slice(value);
            out.push(sender);
            index += 1;
        }
        Ok(())
    }
}
