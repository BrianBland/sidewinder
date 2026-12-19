use crate::Error;
use crate::bits::ReverseBits;
use crate::fse::{FseTable, MAX_SYMBOLS, entry_base, entry_bits, entry_symbol, read_description};
use crate::highest_bit;

pub const MAX_BITS: u32 = 11;
const WEIGHT_LOG: u32 = 6;
const WEIGHT_SYMBOLS: usize = 13;

pub struct HuffmanTable {
    pub entries: Vec<u16>,
    pub max_bits: u32,
}

impl HuffmanTable {
    pub fn new() -> HuffmanTable {
        HuffmanTable { entries: Vec::new(), max_bits: 0 }
    }
}

fn read_compressed_weights(data: &[u8], scratch: &mut FseTable, weights: &mut [u8; MAX_SYMBOLS]) -> Result<usize, Error> {
    let mut counts = [0i16; MAX_SYMBOLS];
    let description = read_description(data, WEIGHT_LOG, WEIGHT_SYMBOLS, &mut counts)?;
    scratch.build(&counts[..description.symbols], description.log)?;
    let mut reader = ReverseBits::new(&data[description.consumed..])?;
    let mut first = reader.read(scratch.log) as usize;
    let mut second = reader.read(scratch.log) as usize;
    if reader.overran() {
        return Err(Error::Corrupt);
    }
    let mut count = 0;
    loop {
        if count + 2 > MAX_SYMBOLS - 1 {
            return Err(Error::Corrupt);
        }
        let entry = scratch.entries[first];
        weights[count] = entry_symbol(entry) as u8;
        count += 1;
        first = entry_base(entry) + reader.read(entry_bits(entry)) as usize;
        if reader.overran() {
            weights[count] = entry_symbol(scratch.entries[second]) as u8;
            count += 1;
            break;
        }
        if count + 2 > MAX_SYMBOLS - 1 {
            return Err(Error::Corrupt);
        }
        let entry = scratch.entries[second];
        weights[count] = entry_symbol(entry) as u8;
        count += 1;
        second = entry_base(entry) + reader.read(entry_bits(entry)) as usize;
        if reader.overran() {
            weights[count] = entry_symbol(scratch.entries[first]) as u8;
            count += 1;
            break;
        }
    }
    Ok(count)
}

pub fn read_table(table: &mut HuffmanTable, bytes: &[u8], scratch: &mut FseTable) -> Result<usize, Error> {
    if bytes.len() == 0 {
        return Err(Error::Truncated);
    }
    let header = bytes[0] as usize;
    let mut weights = [0u8; MAX_SYMBOLS];
    let mut count;
    let consumed;
    if header < 128 {
        if 1 + header > bytes.len() {
            return Err(Error::Truncated);
        }
        count = read_compressed_weights(&bytes[1..1 + header], scratch, &mut weights)?;
        consumed = 1 + header;
    } else {
        count = header - 127;
        let packed = (count + 1) / 2;
        if 1 + packed > bytes.len() {
            return Err(Error::Truncated);
        }
        let mut index = 0;
        while index < count {
            let byte = bytes[1 + index / 2];
            weights[index] = if index % 2 == 0 { byte >> 4 } else { byte & 15 };
            index += 1;
        }
        consumed = 1 + packed;
    }
    let mut sum: u32 = 0;
    let mut index = 0;
    while index < count {
        let weight = weights[index] as u32;
        if weight > MAX_BITS {
            return Err(Error::Corrupt);
        }
        if weight > 0 {
            sum += 1u32 << (weight - 1);
        }
        index += 1;
    }
    if sum == 0 {
        return Err(Error::Corrupt);
    }
    let max_bits = highest_bit(sum) + 1;
    if max_bits > MAX_BITS {
        return Err(Error::Corrupt);
    }
    let left = (1u32 << max_bits) - sum;
    if left & (left - 1) != 0 {
        return Err(Error::Corrupt);
    }
    weights[count] = (highest_bit(left) + 1) as u8;
    count += 1;
    let size = 1usize << max_bits;
    table.entries.clear();
    table.entries.resize(size, 0);
    table.max_bits = max_bits;
    let mut position = 0;
    let mut weight = 1;
    while weight <= max_bits {
        let span = 1usize << (weight - 1);
        let bits = (max_bits + 1 - weight) as u16;
        let mut symbol = 0;
        while symbol < count {
            if weights[symbol] as u32 == weight {
                let mut slot = 0;
                while slot < span {
                    table.entries[position + slot] = symbol as u16 | bits << 8;
                    slot += 1;
                }
                position += span;
            }
            symbol += 1;
        }
        weight += 1;
    }
    if position != size {
        return Err(Error::Corrupt);
    }
    Ok(consumed)
}

pub fn decode_stream(table: &HuffmanTable, bytes: &[u8], count: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    let mut reader = ReverseBits::new(bytes)?;
    let base = out.len();
    out.resize(base + count, 0);
    let entries = table.entries.as_slice();
    let width = table.max_bits;
    let mut decoded = 0;
    while decoded < count {
        let entry = entries[reader.peek(width) as usize];
        reader.consume((entry >> 8) as u32);
        out[base + decoded] = entry as u8;
        decoded += 1;
    }
    if !reader.finished() {
        return Err(Error::Corrupt);
    }
    Ok(())
}

pub fn decode_four_streams(
    table: &HuffmanTable,
    streams: [&[u8]; 4],
    quarter: usize,
    last: usize,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    if last > quarter {
        return Err(Error::Corrupt);
    }
    let mut first = ReverseBits::new(streams[0])?;
    let mut second = ReverseBits::new(streams[1])?;
    let mut third = ReverseBits::new(streams[2])?;
    let mut fourth = ReverseBits::new(streams[3])?;
    let base = out.len();
    out.resize(base + quarter * 3 + last, 0);
    let entries = table.entries.as_slice();
    let width = table.max_bits;
    let second_base = base + quarter;
    let third_base = second_base + quarter;
    let fourth_base = third_base + quarter;
    let mut decoded = 0;
    while decoded < last {
        let first_entry = entries[first.peek(width) as usize];
        let second_entry = entries[second.peek(width) as usize];
        let third_entry = entries[third.peek(width) as usize];
        let fourth_entry = entries[fourth.peek(width) as usize];
        first.consume((first_entry >> 8) as u32);
        second.consume((second_entry >> 8) as u32);
        third.consume((third_entry >> 8) as u32);
        fourth.consume((fourth_entry >> 8) as u32);
        out[base + decoded] = first_entry as u8;
        out[second_base + decoded] = second_entry as u8;
        out[third_base + decoded] = third_entry as u8;
        out[fourth_base + decoded] = fourth_entry as u8;
        decoded += 1;
    }
    while decoded < quarter {
        let first_entry = entries[first.peek(width) as usize];
        let second_entry = entries[second.peek(width) as usize];
        let third_entry = entries[third.peek(width) as usize];
        first.consume((first_entry >> 8) as u32);
        second.consume((second_entry >> 8) as u32);
        third.consume((third_entry >> 8) as u32);
        out[base + decoded] = first_entry as u8;
        out[second_base + decoded] = second_entry as u8;
        out[third_base + decoded] = third_entry as u8;
        decoded += 1;
    }
    if !first.finished() || !second.finished() || !third.finished() || !fourth.finished() {
        return Err(Error::Corrupt);
    }
    Ok(())
}
