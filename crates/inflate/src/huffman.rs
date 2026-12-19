use crate::bits::BitReader;
use crate::Error;

pub const MAX_CODE_LENGTH: usize = 15;
pub const MAX_SYMBOLS: usize = 288;
pub const SUBTABLE_FLAG: u32 = 0x80000000;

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

pub fn build(lengths: &[u8], root: u32, table: &mut [u32]) -> Result<(), Error> {
    let symbol_count = lengths.len();
    let root_size = 1usize << root;
    if symbol_count > MAX_SYMBOLS || table.len() < root_size {
        return Err(Error::InvalidCodeLengths);
    }
    let mut counts = [0u32; MAX_CODE_LENGTH + 1];
    let mut symbol = 0;
    while symbol < symbol_count {
        let length = lengths[symbol] as usize;
        if length > MAX_CODE_LENGTH {
            return Err(Error::InvalidCodeLengths);
        }
        counts[length] += 1;
        symbol += 1;
    }
    let used = (symbol_count as u32) - counts[0];
    counts[0] = 0;
    let mut index = 0;
    while index < root_size {
        table[index] = 0;
        index += 1;
    }
    if used == 0 {
        return Ok(());
    }
    let mut space = 1u32;
    let mut length = 1;
    while length <= MAX_CODE_LENGTH {
        space <<= 1;
        if counts[length] > space {
            return Err(Error::InvalidCodeLengths);
        }
        space -= counts[length];
        length += 1;
    }
    if space > 0 && !(used == 1 && counts[1] == 1) {
        return Err(Error::InvalidCodeLengths);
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
    let root_mask = (root_size as u32) - 1;
    let mut next_free = root_size;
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
        if length <= root {
            let step = 1usize << length;
            let mut at = reversed as usize;
            while at < root_size {
                table[at] = ((symbol as u32) << 8) | length;
                at += step;
            }
        } else {
            let prefix = reversed & root_mask;
            if prefix != current_prefix {
                let mut width = length - root;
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
                if table.len() - next_free < size {
                    return Err(Error::InvalidCodeLengths);
                }
                let mut at = 0;
                while at < size {
                    table[next_free + at] = 0;
                    at += 1;
                }
                table[prefix as usize] = SUBTABLE_FLAG | ((next_free as u32) << 8) | width;
                current_prefix = prefix;
                current_offset = next_free;
                current_size = size;
                next_free += size;
            }
            let step = 1usize << (length - root);
            let mut at = (reversed >> root) as usize;
            while at < current_size {
                table[current_offset + at] = ((symbol as u32) << 8) | (length - root);
                at += step;
            }
        }
        counts[length as usize] -= 1;
        code += 1;
        placed += 1;
    }
    Ok(())
}

#[inline(always)]
pub fn decode(table: &[u32], root: u32, reader: &mut BitReader<'_>) -> Result<u32, Error> {
    let root_mask = (1u64 << root) - 1;
    let mut entry = table[(reader.buffer & root_mask) as usize];
    let mut width = entry & 0xFF;
    if entry & SUBTABLE_FLAG != 0 {
        let offset = ((entry >> 8) & 0x7FFFFF) as usize;
        let within = ((reader.buffer >> root) & ((1u64 << width) - 1)) as usize;
        entry = table[offset + within];
        width = (entry & 0xFF) + root;
        if entry == 0 {
            width = 0;
        }
    }
    if width > reader.count {
        return Err(Error::Truncated);
    }
    if width == 0 {
        return Err(Error::InvalidSymbol);
    }
    reader.consume(width);
    Ok(entry >> 8)
}
