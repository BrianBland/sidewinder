use crate::bits::BitReader;
use crate::huffman;
use crate::Error;

const CODE_LENGTH_SYMBOLS: usize = 18;
static CODE_LENGTH_ORDER: [u8; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
static CODE_LENGTH_PREFIX_WIDTH: [u8; 16] = [2, 2, 2, 3, 2, 2, 2, 4, 2, 2, 2, 3, 2, 2, 2, 4];
static CODE_LENGTH_PREFIX_VALUE: [u8; 16] = [0, 4, 3, 2, 0, 4, 3, 1, 0, 4, 3, 2, 0, 4, 3, 5];
const CODE_LENGTH_TABLE_BITS: u32 = 5;
const CODE_LENGTH_TABLE_SIZE: usize = 32;
const REPEAT_PREVIOUS: u32 = 16;
const INITIAL_REPEAT_LENGTH: u8 = 8;
const FULL_SPACE: u32 = 32768;

pub fn bit_width(value: usize) -> u32 {
    let mut remaining = value;
    let mut width = 0;
    while remaining > 0 {
        remaining >>= 1;
        width += 1;
    }
    width
}

fn read_simple(
    reader: &mut BitReader<'_>,
    alphabet_size: usize,
    pool: &mut Vec<u32>,
    lengths: &mut [u8],
) -> Result<usize, Error> {
    let symbol_count = (reader.take(2)? as usize) + 1;
    let width = bit_width(alphabet_size - 1);
    let mut symbols = [0usize; 4];
    let mut index = 0;
    while index < symbol_count {
        let symbol = reader.take(width)? as usize;
        if symbol >= alphabet_size {
            return Err(Error::InvalidPrefixCode);
        }
        let mut earlier = 0;
        while earlier < index {
            if symbols[earlier] == symbol {
                return Err(Error::InvalidPrefixCode);
            }
            earlier += 1;
        }
        symbols[index] = symbol;
        index += 1;
    }
    if symbol_count == 1 {
        return Ok(huffman::build_single(pool, symbols[0] as u32));
    }
    let mut clear = 0;
    while clear < alphabet_size {
        lengths[clear] = 0;
        clear += 1;
    }
    if symbol_count == 2 {
        lengths[symbols[0]] = 1;
        lengths[symbols[1]] = 1;
    } else if symbol_count == 3 {
        lengths[symbols[0]] = 1;
        lengths[symbols[1]] = 2;
        lengths[symbols[2]] = 2;
    } else if reader.take(1)? == 0 {
        lengths[symbols[0]] = 2;
        lengths[symbols[1]] = 2;
        lengths[symbols[2]] = 2;
        lengths[symbols[3]] = 2;
    } else {
        lengths[symbols[0]] = 1;
        lengths[symbols[1]] = 2;
        lengths[symbols[2]] = 3;
        lengths[symbols[3]] = 3;
    }
    huffman::build_complete(pool, &lengths[0..alphabet_size])
}

fn build_code_length_table(
    code_lengths: &[u8; CODE_LENGTH_SYMBOLS],
    used: u32,
    symbols: &mut [u8; CODE_LENGTH_TABLE_SIZE],
    widths: &mut [u8; CODE_LENGTH_TABLE_SIZE],
) {
    if used == 1 {
        let mut only = 0u8;
        let mut symbol = 0;
        while symbol < CODE_LENGTH_SYMBOLS {
            if code_lengths[symbol] != 0 {
                only = symbol as u8;
            }
            symbol += 1;
        }
        let mut at = 0;
        while at < CODE_LENGTH_TABLE_SIZE {
            symbols[at] = only;
            widths[at] = 0;
            at += 1;
        }
        return;
    }
    let mut code = 0u32;
    let mut length = 1u32;
    while length <= CODE_LENGTH_TABLE_BITS {
        let mut symbol = 0;
        while symbol < CODE_LENGTH_SYMBOLS {
            if (code_lengths[symbol] as u32) == length {
                let mut reversed = 0u32;
                let mut bit = 0;
                while bit < length {
                    reversed = (reversed << 1) | ((code >> bit) & 1);
                    bit += 1;
                }
                let step = 1usize << length;
                let mut at = reversed as usize;
                while at < CODE_LENGTH_TABLE_SIZE {
                    symbols[at] = symbol as u8;
                    widths[at] = length as u8;
                    at += step;
                }
                code += 1;
            }
            symbol += 1;
        }
        code <<= 1;
        length += 1;
    }
}

fn read_complex(
    reader: &mut BitReader<'_>,
    alphabet_size: usize,
    skipped: usize,
    pool: &mut Vec<u32>,
    lengths: &mut [u8],
) -> Result<usize, Error> {
    let mut code_lengths = [0u8; CODE_LENGTH_SYMBOLS];
    let mut space = 32u32;
    let mut used = 0u32;
    let mut index = skipped;
    while index < CODE_LENGTH_SYMBOLS && space > 0 {
        if reader.count < 4 {
            reader.refill();
        }
        let peeked = (reader.buffer & 15) as usize;
        let width = CODE_LENGTH_PREFIX_WIDTH[peeked] as u32;
        if width > reader.count {
            return Err(Error::Truncated);
        }
        reader.consume(width);
        let value = CODE_LENGTH_PREFIX_VALUE[peeked];
        code_lengths[CODE_LENGTH_ORDER[index] as usize] = value;
        if value != 0 {
            let cost = 32u32 >> value;
            if cost > space {
                return Err(Error::InvalidPrefixCode);
            }
            space -= cost;
            used += 1;
        }
        index += 1;
    }
    if used != 1 && space != 0 {
        return Err(Error::InvalidPrefixCode);
    }
    let mut table_symbols = [0u8; CODE_LENGTH_TABLE_SIZE];
    let mut table_widths = [0u8; CODE_LENGTH_TABLE_SIZE];
    build_code_length_table(&code_lengths, used, &mut table_symbols, &mut table_widths);

    let mut symbol = 0usize;
    let mut previous_length = INITIAL_REPEAT_LENGTH;
    let mut repeat = 0usize;
    let mut repeat_length = 0u8;
    let mut remaining = FULL_SPACE;
    while symbol < alphabet_size && remaining > 0 {
        if reader.count < 8 {
            reader.refill();
        }
        let peeked = (reader.buffer & 31) as usize;
        let width = table_widths[peeked] as u32;
        if width > reader.count {
            return Err(Error::Truncated);
        }
        reader.consume(width);
        let code_length = table_symbols[peeked] as u32;
        if code_length < REPEAT_PREVIOUS {
            repeat = 0;
            lengths[symbol] = code_length as u8;
            symbol += 1;
            if code_length != 0 {
                previous_length = code_length as u8;
                let cost = FULL_SPACE >> code_length;
                if cost > remaining {
                    return Err(Error::InvalidPrefixCode);
                }
                remaining -= cost;
            }
            continue;
        }
        let extra_width: u32 = if code_length == REPEAT_PREVIOUS { 2 } else { 3 };
        let new_length: u8 = if code_length == REPEAT_PREVIOUS { previous_length } else { 0 };
        if repeat_length != new_length {
            repeat = 0;
            repeat_length = new_length;
        }
        let old_repeat = repeat;
        if repeat > 0 {
            repeat = (repeat - 2) << extra_width;
        }
        repeat += (reader.take(extra_width)? as usize) + 3;
        let delta = repeat - old_repeat;
        if delta > alphabet_size - symbol {
            return Err(Error::InvalidPrefixCode);
        }
        let end = symbol + delta;
        while symbol < end {
            lengths[symbol] = repeat_length;
            symbol += 1;
        }
        if repeat_length != 0 {
            let cost = (delta as u64) << (15 - (repeat_length as u32));
            if cost > (remaining as u64) {
                return Err(Error::InvalidPrefixCode);
            }
            remaining -= cost as u32;
        }
    }
    if remaining != 0 {
        return Err(Error::InvalidPrefixCode);
    }
    while symbol < alphabet_size {
        lengths[symbol] = 0;
        symbol += 1;
    }
    huffman::build_complete(pool, &lengths[0..alphabet_size])
}

pub fn read_prefix_code(
    reader: &mut BitReader<'_>,
    alphabet_size: usize,
    pool: &mut Vec<u32>,
    lengths: &mut [u8],
) -> Result<usize, Error> {
    if alphabet_size < 2 || alphabet_size > lengths.len() {
        return Err(Error::InvalidPrefixCode);
    }
    let skipped = reader.take(2)? as usize;
    if skipped == 1 {
        read_simple(reader, alphabet_size, pool, lengths)
    } else {
        read_complex(reader, alphabet_size, skipped, pool, lengths)
    }
}
