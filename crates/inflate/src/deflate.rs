use crate::bits::BitReader;
use crate::huffman;
use crate::Error;

const LITERAL_ROOT: u32 = 10;
const DISTANCE_ROOT: u32 = 8;
const PRECODE_ROOT: u32 = 7;
const LITERAL_TABLE_SIZE: usize = 2560;
const DISTANCE_TABLE_SIZE: usize = 768;
const PRECODE_TABLE_SIZE: usize = 128;
const MAX_LITERAL_CODES: usize = 286;
const MAX_DISTANCE_CODES: usize = 30;
const END_OF_BLOCK: u32 = 256;
const LENGTH_SYMBOLS: u32 = 29;
const DISTANCE_SYMBOLS: u32 = 30;
const PRECODE_SYMBOLS: usize = 19;

static LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
static LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
static DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
static DISTANCE_EXTRA: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
static PRECODE_ORDER: [u8; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

struct Tables {
    literal: [u32; LITERAL_TABLE_SIZE],
    distance: [u32; DISTANCE_TABLE_SIZE],
    precode: [u32; PRECODE_TABLE_SIZE],
    lengths: [u8; 320],
}

fn make_room(output: &mut Vec<u8>, additional: usize, limit: usize) {
    let length = output.len();
    let capacity = output.capacity();
    if capacity - length >= additional {
        return;
    }
    let wanted = length + additional;
    let mut target = if capacity > limit / 2 { limit } else { capacity * 2 };
    if target < 4096 {
        target = 4096;
    }
    if target > limit {
        target = limit;
    }
    if target < wanted {
        target = wanted;
    }
    output.reserve_exact(target - length);
}

fn push_literal(output: &mut Vec<u8>, limit: usize, byte: u8) -> Result<(), Error> {
    if output.len() >= limit {
        return Err(Error::OutputLimit);
    }
    make_room(output, 1, limit);
    output.push(byte);
    Ok(())
}

fn copy_match(output: &mut Vec<u8>, limit: usize, distance: usize, length: usize) -> Result<(), Error> {
    let produced = output.len();
    if distance == 0 || distance > produced {
        return Err(Error::InvalidDistance);
    }
    let room = if limit > produced { limit - produced } else { 0 };
    let allowed = if length < room { length } else { room };
    make_room(output, allowed, limit);
    let from = produced - distance;
    if distance >= allowed {
        output.extend_from_within(from..from + allowed);
    } else if allowed < 32 {
        let mut source = from;
        let end = source + allowed;
        while source < end {
            let byte = output[source];
            output.push(byte);
            source += 1;
        }
    } else {
        let mut remaining = allowed;
        while remaining > 0 {
            let span = output.len() - from;
            let taken = if span < remaining { span } else { remaining };
            output.extend_from_within(from..from + taken);
            remaining -= taken;
        }
    }
    if allowed < length {
        return Err(Error::OutputLimit);
    }
    Ok(())
}

fn stored_block(reader: &mut BitReader<'_>, output: &mut Vec<u8>, limit: usize) -> Result<(), Error> {
    let start = reader.align_to_byte();
    let input = reader.input;
    let total = input.len();
    if total - start < 4 {
        reader.position = total;
        return Err(Error::Truncated);
    }
    let length = (input[start] as usize) | ((input[start + 1] as usize) << 8);
    let complement = (input[start + 2] as usize) | ((input[start + 3] as usize) << 8);
    if length != (complement ^ 0xFFFF) {
        return Err(Error::StoredLengthMismatch);
    }
    let data = start + 4;
    let available = total - data;
    let produced = output.len();
    let room = if limit > produced { limit - produced } else { 0 };
    let mut allowed = length;
    if allowed > available {
        allowed = available;
    }
    if allowed > room {
        allowed = room;
    }
    make_room(output, allowed, limit);
    output.extend_from_slice(&input[data..data + allowed]);
    reader.position = data + allowed;
    if allowed < length {
        if allowed == room {
            return Err(Error::OutputLimit);
        }
        return Err(Error::Truncated);
    }
    Ok(())
}

fn fixed_tables(tables: &mut Tables) -> Result<(), Error> {
    let mut symbol = 0;
    while symbol < 288 {
        let length: u8 = if symbol < 144 {
            8
        } else if symbol < 256 {
            9
        } else if symbol < 280 {
            7
        } else {
            8
        };
        tables.lengths[symbol] = length;
        symbol += 1;
    }
    huffman::build(&tables.lengths[0..288], LITERAL_ROOT, &mut tables.literal[..])?;
    symbol = 0;
    while symbol < 30 {
        tables.lengths[symbol] = 5;
        symbol += 1;
    }
    tables.lengths[30] = 5;
    tables.lengths[31] = 5;
    huffman::build(&tables.lengths[0..32], DISTANCE_ROOT, &mut tables.distance[..])
}

fn dynamic_tables(reader: &mut BitReader<'_>, tables: &mut Tables) -> Result<(), Error> {
    let literal_codes = (reader.take(5)? as usize) + 257;
    let distance_codes = (reader.take(5)? as usize) + 1;
    let precode_codes = (reader.take(4)? as usize) + 4;
    if literal_codes > MAX_LITERAL_CODES || distance_codes > MAX_DISTANCE_CODES {
        return Err(Error::InvalidCodeLengths);
    }
    let mut precode_lengths = [0u8; PRECODE_SYMBOLS];
    let mut index = 0;
    while index < precode_codes {
        precode_lengths[PRECODE_ORDER[index] as usize] = reader.take(3)? as u8;
        index += 1;
    }
    huffman::build(&precode_lengths[..], PRECODE_ROOT, &mut tables.precode[..])?;
    let total = literal_codes + distance_codes;
    let mut filled = 0;
    while filled < total {
        reader.refill();
        let symbol = huffman::decode(&tables.precode[..], PRECODE_ROOT, reader)?;
        if symbol < 16 {
            tables.lengths[filled] = symbol as u8;
            filled += 1;
            continue;
        }
        let mut value = 0u8;
        let mut repeat = 3usize;
        if symbol == 16 {
            if filled == 0 {
                return Err(Error::InvalidCodeLengths);
            }
            value = tables.lengths[filled - 1];
            repeat += reader.take(2)? as usize;
        } else if symbol == 17 {
            repeat += reader.take(3)? as usize;
        } else {
            repeat = 11 + (reader.take(7)? as usize);
        }
        if repeat > total - filled {
            return Err(Error::InvalidCodeLengths);
        }
        let end = filled + repeat;
        while filled < end {
            tables.lengths[filled] = value;
            filled += 1;
        }
    }
    huffman::build(&tables.lengths[0..literal_codes], LITERAL_ROOT, &mut tables.literal[..])?;
    huffman::build(&tables.lengths[literal_codes..total], DISTANCE_ROOT, &mut tables.distance[..])
}

fn compressed_block(
    reader: &mut BitReader<'_>,
    tables: &Tables,
    output: &mut Vec<u8>,
    limit: usize,
) -> Result<(), Error> {
    loop {
        reader.refill();
        let symbol = huffman::decode(&tables.literal[..], LITERAL_ROOT, reader)?;
        if symbol < END_OF_BLOCK {
            push_literal(output, limit, symbol as u8)?;
            continue;
        }
        if symbol == END_OF_BLOCK {
            return Ok(());
        }
        let length_symbol = symbol - END_OF_BLOCK - 1;
        if length_symbol >= LENGTH_SYMBOLS {
            return Err(Error::InvalidSymbol);
        }
        let length_extra = reader.take(LENGTH_EXTRA[length_symbol as usize] as u32)?;
        let length = (LENGTH_BASE[length_symbol as usize] as usize) + (length_extra as usize);
        if reader.count < 28 {
            reader.refill();
        }
        let distance_symbol = huffman::decode(&tables.distance[..], DISTANCE_ROOT, reader)?;
        if distance_symbol >= DISTANCE_SYMBOLS {
            return Err(Error::InvalidSymbol);
        }
        let distance_extra = reader.take(DISTANCE_EXTRA[distance_symbol as usize] as u32)?;
        let distance = (DISTANCE_BASE[distance_symbol as usize] as usize) + (distance_extra as usize);
        copy_match(output, limit, distance, length)?;
    }
}

pub fn inflate(input: &[u8], start: usize, limit: usize, output: &mut Vec<u8>) -> Result<usize, Error> {
    if start > input.len() {
        return Err(Error::Truncated);
    }
    let mut reader = BitReader::new(input, start);
    let mut tables = Tables {
        literal: [0u32; LITERAL_TABLE_SIZE],
        distance: [0u32; DISTANCE_TABLE_SIZE],
        precode: [0u32; PRECODE_TABLE_SIZE],
        lengths: [0u8; 320],
    };
    loop {
        let last = reader.take(1)?;
        let kind = reader.take(2)?;
        if kind == 0 {
            stored_block(&mut reader, output, limit)?;
        } else if kind == 1 {
            fixed_tables(&mut tables)?;
            compressed_block(&mut reader, &tables, output, limit)?;
        } else if kind == 2 {
            dynamic_tables(&mut reader, &mut tables)?;
            compressed_block(&mut reader, &tables, output, limit)?;
        } else {
            return Err(Error::InvalidBlockType);
        }
        if last == 1 {
            return Ok(reader.align_to_byte());
        }
    }
}
