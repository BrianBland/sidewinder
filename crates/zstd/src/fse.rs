use crate::Error;
use crate::bits::ForwardBits;
use crate::highest_bit;

pub const MAX_LOG: u32 = 9;
pub const MAX_SYMBOLS: usize = 256;

pub const LITERAL_LENGTH_LOG: u32 = 9;
pub const MATCH_LENGTH_LOG: u32 = 9;
pub const OFFSET_LOG: u32 = 8;
pub const LITERAL_LENGTH_CODES: usize = 36;
pub const MATCH_LENGTH_CODES: usize = 53;
pub const OFFSET_CODES: usize = 32;

pub static LITERAL_LENGTH_DEFAULT: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
];
pub static MATCH_LENGTH_DEFAULT: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
pub static OFFSET_DEFAULT: [i16; 29] =
    [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];

pub static LITERAL_LENGTH_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024,
    2048, 4096, 8192, 16384, 32768, 65536,
];
pub static LITERAL_LENGTH_BITS: [u8; 36] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
pub static MATCH_LENGTH_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539,
];
pub static MATCH_LENGTH_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2,
    3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

pub struct FseTable {
    pub entries: Vec<u32>,
    pub log: u32,
}

pub struct Description {
    pub consumed: usize,
    pub symbols: usize,
    pub log: u32,
}

pub fn entry_symbol(entry: u32) -> usize {
    (entry & 0xff) as usize
}

pub fn entry_bits(entry: u32) -> u32 {
    (entry >> 8) & 0xff
}

pub fn entry_base(entry: u32) -> usize {
    (entry >> 16) as usize
}

impl FseTable {
    pub fn new() -> FseTable {
        FseTable { entries: Vec::new(), log: 0 }
    }

    pub fn set_single(&mut self, symbol: u8) {
        self.entries.clear();
        self.entries.push(symbol as u32);
        self.log = 0;
    }

    pub fn build(&mut self, counts: &[i16], log: u32) -> Result<(), Error> {
        if log > MAX_LOG || counts.len() > MAX_SYMBOLS {
            return Err(Error::Corrupt);
        }
        let size = 1usize << log;
        let mut total = 0usize;
        let mut symbol = 0;
        while symbol < counts.len() {
            total += if counts[symbol] < 0 { 1 } else { counts[symbol] as usize };
            symbol += 1;
        }
        if total != size {
            return Err(Error::Corrupt);
        }
        self.entries.clear();
        self.entries.resize(size, 0);
        self.log = log;
        let mut next = [0u32; MAX_SYMBOLS];
        let mut high = size;
        symbol = 0;
        while symbol < counts.len() {
            if counts[symbol] < 0 {
                high -= 1;
                self.entries[high] = symbol as u32;
                next[symbol] = 1;
            }
            symbol += 1;
        }
        let step = (size >> 1) + (size >> 3) + 3;
        let mask = size - 1;
        let mut position = 0;
        symbol = 0;
        while symbol < counts.len() {
            if counts[symbol] > 0 {
                next[symbol] = counts[symbol] as u32;
                let mut placed = 0;
                while placed < counts[symbol] {
                    self.entries[position] = symbol as u32;
                    position = (position + step) & mask;
                    while position >= high {
                        position = (position + step) & mask;
                    }
                    placed += 1;
                }
            }
            symbol += 1;
        }
        if position != 0 {
            return Err(Error::Corrupt);
        }
        let mut state = 0;
        while state < size {
            let owner = self.entries[state] as usize;
            let rank = next[owner];
            next[owner] = rank + 1;
            let bits = log - highest_bit(rank);
            let base = (rank << bits) - size as u32;
            self.entries[state] = owner as u32 | bits << 8 | base << 16;
            state += 1;
        }
        Ok(())
    }
}

pub fn read_description(bytes: &[u8], max_log: u32, limit: usize, counts: &mut [i16; MAX_SYMBOLS]) -> Result<Description, Error> {
    let mut bits = ForwardBits::new(bytes);
    let log = bits.read(4) + 5;
    if log > max_log {
        return Err(Error::Corrupt);
    }
    let mut remaining: i32 = 1 << log;
    let mut symbol = 0;
    while remaining > 0 && symbol < limit {
        let width = highest_bit(remaining as u32 + 1) + 1;
        let mut value = bits.read(width as usize) as i32;
        let lower_mask = (1i32 << (width - 1)) - 1;
        let threshold = (1i32 << width) - 1 - (remaining + 1);
        if (value & lower_mask) < threshold {
            bits.rewind_one();
            value &= lower_mask;
        } else if value > lower_mask {
            value -= threshold;
        }
        let probability = value - 1;
        remaining -= if probability < 0 { 1 } else { probability };
        counts[symbol] = probability as i16;
        symbol += 1;
        if probability == 0 {
            let mut repeat = bits.read(2);
            loop {
                let mut skipped = 0;
                while skipped < repeat && symbol < limit {
                    counts[symbol] = 0;
                    symbol += 1;
                    skipped += 1;
                }
                if repeat != 3 {
                    break;
                }
                if bits.bytes_consumed().is_err() {
                    return Err(Error::Truncated);
                }
                repeat = bits.read(2);
            }
        }
    }
    if remaining != 0 {
        return Err(Error::Corrupt);
    }
    let consumed = bits.bytes_consumed()?;
    Ok(Description { consumed, symbols: symbol, log })
}
