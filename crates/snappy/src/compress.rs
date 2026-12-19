use crate::{MAX_UNCOMPRESSED_LEN, SnappyError};

const BLOCK_LEN: usize = 65536;
const TABLE_BITS_MIN: u32 = 8;
const TABLE_BITS_MAX: u32 = 14;
const TABLE_ENTRIES: usize = 16384;
const HASH_MULTIPLIER: u32 = 0x1e35_a7bd;
const MATCH_MIN: usize = 4;

pub fn max_compressed_len(input_len: usize) -> usize {
    32 + input_len + input_len / 6
}

pub fn compress(input: &[u8], output: &mut Vec<u8>) -> Result<(), SnappyError> {
    output.clear();
    if input.len() > MAX_UNCOMPRESSED_LEN {
        return Err(SnappyError::TooLarge);
    }
    output.reserve(max_compressed_len(input.len()));
    write_length_header(input.len(), output);
    let mut table = [0u16; TABLE_ENTRIES];
    let mut start: usize = 0;
    while start < input.len() {
        let mut end = start + BLOCK_LEN;
        if end > input.len() {
            end = input.len();
        }
        compress_block(&input[start..end], &mut table, output);
        start = end;
    }
    Ok(())
}

fn write_length_header(length: usize, output: &mut Vec<u8>) {
    let mut rest = length;
    while rest >= 0x80 {
        output.push(((rest & 0x7f) as u8) | 0x80);
        rest >>= 7;
    }
    output.push(rest as u8);
}

fn load32(block: &[u8], position: usize) -> u32 {
    (block[position] as u32)
        | ((block[position + 1] as u32) << 8)
        | ((block[position + 2] as u32) << 16)
        | ((block[position + 3] as u32) << 24)
}

fn compress_block(block: &[u8], table: &mut [u16; TABLE_ENTRIES], output: &mut Vec<u8>) {
    let total = block.len();
    let mut bits = TABLE_BITS_MIN;
    while bits < TABLE_BITS_MAX && (1usize << bits) < total {
        bits += 1;
    }
    let shift = 32 - bits;
    let used = 1usize << bits;
    let mut slot: usize = 0;
    while slot < used {
        table[slot] = 0;
        slot += 1;
    }

    let mut literal_start: usize = 0;
    let mut position: usize = 0;
    let mut skip: usize = 32;
    while position + MATCH_MIN <= total {
        let word = load32(block, position);
        let slot = (word.wrapping_mul(HASH_MULTIPLIER) >> shift) as usize;
        let candidate = table[slot] as usize;
        table[slot] = position as u16;
        if candidate < position && load32(block, candidate) == word {
            if literal_start < position {
                write_literal(&block[literal_start..position], output);
            }
            let mut matched = MATCH_MIN;
            while position + matched < total && block[candidate + matched] == block[position + matched] {
                matched += 1;
            }
            write_copy(position - candidate, matched, output);
            position += matched;
            literal_start = position;
            skip = 32;
        } else {
            position += skip >> 5;
            skip += 1;
        }
    }
    if literal_start < total {
        write_literal(&block[literal_start..total], output);
    }
}

fn write_literal(literal: &[u8], output: &mut Vec<u8>) {
    let encoded = literal.len() - 1;
    if encoded < 60 {
        output.push((encoded << 2) as u8);
    } else if encoded < 256 {
        output.push(0xf0);
        output.push(encoded as u8);
    } else {
        output.push(0xf4);
        output.push((encoded & 0xff) as u8);
        output.push((encoded >> 8) as u8);
    }
    output.extend_from_slice(literal);
}

fn write_copy_two(offset: usize, length: usize, output: &mut Vec<u8>) {
    output.push((((length - 1) << 2) | 2) as u8);
    output.push((offset & 0xff) as u8);
    output.push((offset >> 8) as u8);
}

fn write_copy(offset: usize, length: usize, output: &mut Vec<u8>) {
    let mut rest = length;
    while rest >= 68 {
        write_copy_two(offset, 64, output);
        rest -= 64;
    }
    if rest > 64 {
        write_copy_two(offset, 60, output);
        rest -= 60;
    }
    if rest >= 12 || offset >= 2048 {
        write_copy_two(offset, rest, output);
    } else {
        output.push((((offset >> 8) << 5) | ((rest - 4) << 2) | 1) as u8);
        output.push((offset & 0xff) as u8);
    }
}
