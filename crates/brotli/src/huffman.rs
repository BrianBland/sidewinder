use crate::bits::BitReader;
use crate::Error;

pub const MAX_CODE_LENGTH: usize = 15;
pub const MAX_SYMBOLS: usize = 704;
pub const ROOT_BITS: u32 = 8;
pub const ROOT_SIZE: usize = 256;
const SUBTABLE_FLAG: u32 = 0x80000000;

fn reverse(code: u32, length: u32) -> u32 {
    let mut remaining = length;
    let mut source = code;
    let mut reversed = 0u32;
    while remaining > 0 {
        reversed = (reversed << 1) | (source & 1);
        source >>= 1;
        remaining -= 1;
    }
    reversed
}

pub fn build_single(pool: &mut Vec<u32>, symbol: u32) -> usize {
    let base = pool.len();
    pool.resize(base + ROOT_SIZE, symbol << 8);
    base
}

pub fn build_complete(pool: &mut Vec<u32>, lengths: &[u8]) -> Result<usize, Error> {
    let symbol_count = lengths.len();
    if symbol_count > MAX_SYMBOLS {
        return Err(Error::InvalidPrefixCode);
    }
    let mut counts = [0u32; MAX_CODE_LENGTH + 1];
    let mut symbol = 0;
    while symbol < symbol_count {
        let length = lengths[symbol] as usize;
        if length > MAX_CODE_LENGTH {
            return Err(Error::InvalidPrefixCode);
        }
        counts[length] += 1;
        symbol += 1;
    }
    let used = (symbol_count as u32) - counts[0];
    counts[0] = 0;
    let mut space = 1u32;
    let mut length = 1;
    while length <= MAX_CODE_LENGTH {
        space <<= 1;
        if counts[length] > space {
            return Err(Error::InvalidPrefixCode);
        }
        space -= counts[length];
        length += 1;
    }
    if space != 0 {
        return Err(Error::InvalidPrefixCode);
    }
    let mut offsets = [0u32; MAX_CODE_LENGTH + 2];
    length = 1;
    while length <= MAX_CODE_LENGTH {
        offsets[length + 1] = offsets[length] + counts[length];
        length += 1;
    }
    let mut sorted = [0u16; MAX_SYMBOLS];
    symbol = 0;
    while symbol < symbol_count {
        let length = lengths[symbol] as usize;
        if length != 0 {
            sorted[offsets[length] as usize] = symbol as u16;
            offsets[length] += 1;
        }
        symbol += 1;
    }
    let base = pool.len();
    pool.resize(base + ROOT_SIZE, 0);
    let root_mask = (ROOT_SIZE as u32) - 1;
    let mut current_prefix = u32::MAX;
    let mut current_offset = 0usize;
    let mut current_size = 0usize;
    let mut code = 0u32;
    let mut code_length = 1u32;
    let mut placed = 0usize;
    while placed < (used as usize) {
        let symbol = sorted[placed] as usize;
        let length = lengths[symbol] as u32;
        code <<= length - code_length;
        code_length = length;
        let reversed = reverse(code, length);
        if length <= ROOT_BITS {
            let step = 1usize << length;
            let mut at = reversed as usize;
            while at < ROOT_SIZE {
                pool[base + at] = ((symbol as u32) << 8) | length;
                at += step;
            }
        } else {
            let prefix = reversed & root_mask;
            if prefix != current_prefix {
                let mut width = length - ROOT_BITS;
                let mut room = 1u32 << width;
                let mut scan = length as usize;
                loop {
                    let available = counts[scan];
                    if available >= room || scan == MAX_CODE_LENGTH {
                        break;
                    }
                    room -= available;
                    room <<= 1;
                    width += 1;
                    scan += 1;
                }
                let size = 1usize << width;
                let offset = pool.len();
                if offset + size > 0x7FFFFF {
                    return Err(Error::InvalidPrefixCode);
                }
                pool.resize(offset + size, 0);
                pool[base + (prefix as usize)] = SUBTABLE_FLAG | ((offset as u32) << 8) | width;
                current_prefix = prefix;
                current_offset = offset;
                current_size = size;
            }
            let step = 1usize << (length - ROOT_BITS);
            let mut at = (reversed >> ROOT_BITS) as usize;
            while at < current_size {
                pool[current_offset + at] = ((symbol as u32) << 8) | (length - ROOT_BITS);
                at += step;
            }
        }
        counts[length as usize] -= 1;
        code += 1;
        placed += 1;
    }
    Ok(base)
}

#[inline(always)]
pub fn decode(pool: &[u32], base: usize, reader: &mut BitReader<'_>) -> Result<u32, Error> {
    if reader.count < 15 {
        reader.refill();
    }
    let mut entry = pool[base + ((reader.buffer & 0xFF) as usize)];
    let mut width = entry & 0xFF;
    if entry & SUBTABLE_FLAG != 0 {
        let offset = ((entry >> 8) & 0x7FFFFF) as usize;
        let within = ((reader.buffer >> ROOT_BITS) & ((1u64 << width) - 1)) as usize;
        entry = pool[offset + within];
        width = (entry & 0xFF) + ROOT_BITS;
    }
    if width > reader.count {
        return Err(Error::Truncated);
    }
    reader.consume(width);
    Ok((entry >> 8) & 0xFFFF)
}
