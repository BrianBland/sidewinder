use crate::bits::BitReader;
use crate::huffman;
use crate::prefix::read_prefix_code;
use crate::tables::BLOCK_LENGTH_BASE;
use crate::tables::BLOCK_LENGTH_EXTRA;
use crate::tables::CONTEXT_LOOKUP;
use crate::tables::DICTIONARY_SIZE_BITS;
use crate::tables::TRANSFORM_COUNT;
use crate::transform::transformed_word;
use crate::transform::MAX_TRANSFORMED_LENGTH;
use crate::Error;

const LITERAL_ALPHABET: usize = 256;
const COMMAND_ALPHABET: usize = 704;
const BLOCK_LENGTH_ALPHABET: usize = 26;
const UNSWITCHED_BLOCK_LENGTH: u32 = 1 << 24;
const LITERAL_CONTEXTS: usize = 64;
const DISTANCE_CONTEXTS: usize = 4;
const SHORT_DISTANCE_CODES: usize = 16;
const MIN_DICTIONARY_WORD_LENGTH: usize = 4;
const MAX_DICTIONARY_WORD_LENGTH: usize = 24;
const MAX_SCRATCH_SYMBOLS: usize = 704;

static INSERT_CELL_BASE: [u8; 11] = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16];
static COPY_CELL_BASE: [u8; 11] = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16];
static INSERT_BASE: [u32; 24] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594,
];
static INSERT_EXTRA: [u8; 24] = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24];
static COPY_BASE: [u32; 24] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118,
];
static COPY_EXTRA: [u8; 24] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24];

struct BlockSwitch {
    type_count: usize,
    type_tree: usize,
    length_tree: usize,
    remaining: u32,
    current: usize,
    previous: usize,
}

struct Workspace {
    pool: Vec<u32>,
    lengths: [u8; MAX_SCRATCH_SYMBOLS],
    context_modes: [u8; 256],
    literal_map: Vec<u8>,
    distance_map: Vec<u8>,
    literal_trees: Vec<usize>,
    command_trees: Vec<usize>,
    distance_trees: Vec<usize>,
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

fn read_window_bits(reader: &mut BitReader<'_>) -> Result<u32, Error> {
    if reader.take(1)? == 0 {
        return Ok(16);
    }
    let large = reader.take(3)?;
    if large != 0 {
        return Ok(17 + large);
    }
    let small = reader.take(3)?;
    if small == 0 {
        return Ok(17);
    }
    if small == 1 {
        return Err(Error::InvalidWindowBits);
    }
    Ok(8 + small)
}

fn read_small_count(reader: &mut BitReader<'_>) -> Result<usize, Error> {
    if reader.take(1)? == 0 {
        return Ok(1);
    }
    let width = reader.take(3)?;
    if width == 0 {
        return Ok(2);
    }
    Ok((reader.take(width)? as usize) + (1usize << width) + 1)
}

fn read_block_length(reader: &mut BitReader<'_>, pool: &[u32], tree: usize) -> Result<u32, Error> {
    let code = huffman::decode(pool, tree, reader)? as usize;
    let extra = reader.take(BLOCK_LENGTH_EXTRA[code] as u32)?;
    Ok(BLOCK_LENGTH_BASE[code] + extra)
}

fn read_block_switch(reader: &mut BitReader<'_>, work: &mut Workspace) -> Result<BlockSwitch, Error> {
    let type_count = read_small_count(reader)?;
    let mut switch = BlockSwitch {
        type_count: type_count,
        type_tree: 0,
        length_tree: 0,
        remaining: UNSWITCHED_BLOCK_LENGTH,
        current: 0,
        previous: 1,
    };
    if type_count >= 2 {
        switch.type_tree = read_prefix_code(reader, type_count + 2, &mut work.pool, &mut work.lengths[..])?;
        switch.length_tree = read_prefix_code(reader, BLOCK_LENGTH_ALPHABET, &mut work.pool, &mut work.lengths[..])?;
        switch.remaining = read_block_length(reader, work.pool.as_slice(), switch.length_tree)?;
    }
    Ok(switch)
}

fn next_block(reader: &mut BitReader<'_>, pool: &[u32], switch: &mut BlockSwitch) -> Result<(), Error> {
    if switch.type_count < 2 {
        switch.remaining = UNSWITCHED_BLOCK_LENGTH;
        return Ok(());
    }
    let code = huffman::decode(pool, switch.type_tree, reader)? as usize;
    let mut next = if code == 0 {
        switch.previous
    } else if code == 1 {
        switch.current + 1
    } else {
        code - 2
    };
    if next >= switch.type_count {
        next -= switch.type_count;
    }
    switch.previous = switch.current;
    switch.current = next;
    switch.remaining = read_block_length(reader, pool, switch.length_tree)?;
    Ok(())
}

fn inverse_move_to_front(map: &mut Vec<u8>) {
    let mut order = [0u8; 256];
    let mut value = 0;
    while value < 256 {
        order[value] = value as u8;
        value += 1;
    }
    let total = map.len();
    let mut index = 0;
    while index < total {
        let position = map[index] as usize;
        let chosen = order[position];
        map[index] = chosen;
        let mut slot = position;
        while slot > 0 {
            order[slot] = order[slot - 1];
            slot -= 1;
        }
        order[0] = chosen;
        index += 1;
    }
}

fn read_context_map(
    reader: &mut BitReader<'_>,
    size: usize,
    pool: &mut Vec<u32>,
    lengths: &mut [u8],
    map: &mut Vec<u8>,
) -> Result<usize, Error> {
    map.clear();
    let tree_count = read_small_count(reader)?;
    if tree_count < 2 {
        map.resize(size, 0);
        return Ok(tree_count);
    }
    let mut run_length_codes = 0usize;
    if reader.take(1)? == 1 {
        run_length_codes = (reader.take(4)? as usize) + 1;
    }
    let mark = pool.len();
    let tree = read_prefix_code(reader, tree_count + run_length_codes, pool, lengths)?;
    while map.len() < size {
        let code = huffman::decode(pool.as_slice(), tree, reader)? as usize;
        if code == 0 {
            map.push(0);
        } else if code <= run_length_codes {
            let run = (1usize << code) + (reader.take(code as u32)? as usize);
            if run > size - map.len() {
                return Err(Error::InvalidContextMap);
            }
            let end = map.len() + run;
            map.resize(end, 0);
        } else {
            map.push((code - run_length_codes) as u8);
        }
    }
    pool.truncate(mark);
    if reader.take(1)? == 1 {
        inverse_move_to_front(map);
    }
    Ok(tree_count)
}

fn read_tree_group(
    reader: &mut BitReader<'_>,
    alphabet_size: usize,
    count: usize,
    pool: &mut Vec<u32>,
    lengths: &mut [u8],
    trees: &mut Vec<usize>,
) -> Result<(), Error> {
    trees.clear();
    while trees.len() < count {
        let tree = read_prefix_code(reader, alphabet_size, pool, lengths)?;
        trees.push(tree);
    }
    Ok(())
}

fn push_byte(output: &mut Vec<u8>, limit: usize, byte: u8) -> Result<(), Error> {
    if output.len() >= limit {
        return Err(Error::OutputLimit);
    }
    make_room(output, 1, limit);
    output.push(byte);
    Ok(())
}

fn copy_from_output(output: &mut Vec<u8>, limit: usize, distance: usize, length: usize) -> Result<(), Error> {
    let produced = output.len();
    let room = if limit > produced { limit - produced } else { 0 };
    let allowed = if length < room { length } else { room };
    make_room(output, allowed, limit);
    let from = produced - distance;
    if distance >= allowed {
        output.extend_from_within(from..from + allowed);
    } else if allowed < 32 || distance == 0 {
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

fn read_distance(
    reader: &mut BitReader<'_>,
    code: usize,
    ring: &[usize; 4],
    postfix_bits: u32,
    direct_codes: usize,
) -> Result<usize, Error> {
    if code < 4 {
        return Ok(ring[code]);
    }
    if code < SHORT_DISTANCE_CODES {
        let base = if code < 10 { ring[0] } else { ring[1] };
        let step = if code < 10 { code - 4 } else { code - 10 };
        let magnitude = (step >> 1) + 1;
        if (step & 1) == 1 {
            return Ok(base + magnitude);
        }
        if base <= magnitude {
            return Err(Error::InvalidDistance);
        }
        return Ok(base - magnitude);
    }
    if code < SHORT_DISTANCE_CODES + direct_codes {
        return Ok(code - SHORT_DISTANCE_CODES + 1);
    }
    let rest = code - SHORT_DISTANCE_CODES - direct_codes;
    let high = rest >> postfix_bits;
    let low = rest & ((1usize << postfix_bits) - 1);
    let width = 1 + ((high >> 1) as u32);
    if width > 24 {
        return Err(Error::InvalidDistance);
    }
    let offset = ((2 + (high & 1)) << width) - 4;
    let extra = reader.take(width)? as usize;
    Ok(((offset + extra) << postfix_bits) + low + direct_codes + 1)
}

fn compressed_meta_block(
    reader: &mut BitReader<'_>,
    work: &mut Workspace,
    ring: &mut [usize; 4],
    window: usize,
    length: usize,
    limit: usize,
    output: &mut Vec<u8>,
) -> Result<(), Error> {
    work.pool.clear();
    let mut literal_switch = read_block_switch(reader, work)?;
    let mut command_switch = read_block_switch(reader, work)?;
    let mut distance_switch = read_block_switch(reader, work)?;
    let postfix_bits = reader.take(2)?;
    let direct_codes = (reader.take(4)? as usize) << postfix_bits;
    let mut block_type = 0;
    while block_type < literal_switch.type_count {
        work.context_modes[block_type] = reader.take(2)? as u8;
        block_type += 1;
    }
    let literal_tree_count = read_context_map(
        reader,
        literal_switch.type_count * LITERAL_CONTEXTS,
        &mut work.pool,
        &mut work.lengths[..],
        &mut work.literal_map,
    )?;
    let distance_tree_count = read_context_map(
        reader,
        distance_switch.type_count * DISTANCE_CONTEXTS,
        &mut work.pool,
        &mut work.lengths[..],
        &mut work.distance_map,
    )?;
    read_tree_group(
        reader,
        LITERAL_ALPHABET,
        literal_tree_count,
        &mut work.pool,
        &mut work.lengths[..],
        &mut work.literal_trees,
    )?;
    read_tree_group(
        reader,
        COMMAND_ALPHABET,
        command_switch.type_count,
        &mut work.pool,
        &mut work.lengths[..],
        &mut work.command_trees,
    )?;
    let distance_alphabet = SHORT_DISTANCE_CODES + direct_codes + (48usize << postfix_bits);
    read_tree_group(
        reader,
        distance_alphabet,
        distance_tree_count,
        &mut work.pool,
        &mut work.lengths[..],
        &mut work.distance_trees,
    )?;

    let pool = work.pool.as_slice();
    let mut scratch = [0u8; MAX_TRANSFORMED_LENGTH];
    let mut remaining = length;
    while remaining > 0 {
        if command_switch.remaining == 0 {
            next_block(reader, pool, &mut command_switch)?;
        }
        command_switch.remaining -= 1;
        let command = huffman::decode(pool, work.command_trees[command_switch.current], reader)? as usize;
        let cell = command >> 6;
        let insert_code = (INSERT_CELL_BASE[cell] as usize) + ((command >> 3) & 7);
        let copy_code = (COPY_CELL_BASE[cell] as usize) + (command & 7);
        let insert_length = (INSERT_BASE[insert_code] + reader.take(INSERT_EXTRA[insert_code] as u32)?) as usize;
        let copy_length = (COPY_BASE[copy_code] + reader.take(COPY_EXTRA[copy_code] as u32)?) as usize;
        if insert_length > remaining {
            return Err(Error::MetaBlockLengthExceeded);
        }
        let mut inserted = 0;
        while inserted < insert_length {
            if literal_switch.remaining == 0 {
                next_block(reader, pool, &mut literal_switch)?;
            }
            literal_switch.remaining -= 1;
            let produced = output.len();
            let last = if produced > 0 { output[produced - 1] as usize } else { 0 };
            let second_last = if produced > 1 { output[produced - 2] as usize } else { 0 };
            let mode = (work.context_modes[literal_switch.current] as usize) << 9;
            let context = (CONTEXT_LOOKUP[mode + last] | CONTEXT_LOOKUP[mode + 256 + second_last]) as usize;
            let tree_index = work.literal_map[literal_switch.current * LITERAL_CONTEXTS + context] as usize;
            let literal = huffman::decode(pool, work.literal_trees[tree_index], reader)?;
            push_byte(output, limit, literal as u8)?;
            inserted += 1;
        }
        remaining -= insert_length;
        if remaining == 0 {
            break;
        }
        let mut distance = ring[0];
        let mut remembered = false;
        if cell >= 2 {
            if distance_switch.remaining == 0 {
                next_block(reader, pool, &mut distance_switch)?;
            }
            distance_switch.remaining -= 1;
            let context = if copy_length > 4 { 3 } else { copy_length - 2 };
            let tree_index = work.distance_map[distance_switch.current * DISTANCE_CONTEXTS + context] as usize;
            let code = huffman::decode(pool, work.distance_trees[tree_index], reader)? as usize;
            distance = read_distance(reader, code, ring, postfix_bits, direct_codes)?;
            remembered = code != 0;
        }
        let produced = output.len();
        let max_distance = if produced < window { produced } else { window };
        if distance <= max_distance {
            if copy_length > remaining {
                return Err(Error::MetaBlockLengthExceeded);
            }
            if remembered {
                ring[3] = ring[2];
                ring[2] = ring[1];
                ring[1] = ring[0];
                ring[0] = distance;
            }
            copy_from_output(output, limit, distance, copy_length)?;
            remaining -= copy_length;
        } else {
            if copy_length < MIN_DICTIONARY_WORD_LENGTH || copy_length > MAX_DICTIONARY_WORD_LENGTH {
                return Err(Error::InvalidDictionaryReference);
            }
            let size_bits = DICTIONARY_SIZE_BITS[copy_length] as u32;
            let word_id = distance - max_distance - 1;
            let index = word_id & ((1usize << size_bits) - 1);
            let transform = word_id >> size_bits;
            if transform >= TRANSFORM_COUNT {
                return Err(Error::InvalidDictionaryReference);
            }
            let word_length = transformed_word(copy_length, index, transform, &mut scratch);
            if word_length > remaining {
                return Err(Error::MetaBlockLengthExceeded);
            }
            let mut at = 0;
            while at < word_length {
                push_byte(output, limit, scratch[at])?;
                at += 1;
            }
            remaining -= word_length;
        }
    }
    Ok(())
}

fn uncompressed_meta_block(
    reader: &mut BitReader<'_>,
    length: usize,
    limit: usize,
    output: &mut Vec<u8>,
) -> Result<(), Error> {
    if !reader.padding_is_zero() {
        return Err(Error::InvalidPadding);
    }
    let start = reader.align_to_byte();
    let input = reader.input;
    let available = input.len() - start;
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
    output.extend_from_slice(&input[start..start + allowed]);
    reader.position = start + allowed;
    if allowed < length {
        if allowed == room {
            return Err(Error::OutputLimit);
        }
        return Err(Error::Truncated);
    }
    Ok(())
}

fn metadata_meta_block(reader: &mut BitReader<'_>) -> Result<(), Error> {
    if reader.take(1)? != 0 {
        return Err(Error::InvalidMetaBlockHeader);
    }
    let size_bytes = reader.take(2)?;
    let mut skipped = 0usize;
    let mut index = 0;
    while index < size_bytes {
        let byte = reader.take(8)? as usize;
        if index + 1 == size_bytes && size_bytes > 1 && byte == 0 {
            return Err(Error::InvalidMetaBlockHeader);
        }
        skipped |= byte << (8 * index);
        index += 1;
    }
    if size_bytes > 0 {
        skipped += 1;
    }
    if !reader.padding_is_zero() {
        return Err(Error::InvalidPadding);
    }
    let start = reader.align_to_byte();
    if reader.input.len() - start < skipped {
        reader.position = reader.input.len();
        return Err(Error::Truncated);
    }
    reader.position = start + skipped;
    Ok(())
}

pub fn decode_stream(input: &[u8], limit: usize, output: &mut Vec<u8>) -> Result<usize, Error> {
    let mut reader = BitReader::new(input, 0);
    let window_bits = read_window_bits(&mut reader)?;
    let window = (1usize << window_bits) - 16;
    let mut ring = [4usize, 11, 15, 16];
    let mut work = Workspace {
        pool: Vec::new(),
        lengths: [0u8; MAX_SCRATCH_SYMBOLS],
        context_modes: [0u8; 256],
        literal_map: Vec::new(),
        distance_map: Vec::new(),
        literal_trees: Vec::new(),
        command_trees: Vec::new(),
        distance_trees: Vec::new(),
    };
    loop {
        let last = reader.take(1)? == 1;
        if last && reader.take(1)? == 1 {
            break;
        }
        let size_code = reader.take(2)?;
        if size_code == 3 {
            metadata_meta_block(&mut reader)?;
        } else {
            let nibbles = size_code + 4;
            let mut length = 0usize;
            let mut index = 0;
            while index < nibbles {
                let nibble = reader.take(4)? as usize;
                if index + 1 == nibbles && nibbles > 4 && nibble == 0 {
                    return Err(Error::InvalidMetaBlockHeader);
                }
                length |= nibble << (4 * index);
                index += 1;
            }
            length += 1;
            if !last && reader.take(1)? == 1 {
                uncompressed_meta_block(&mut reader, length, limit, output)?;
            } else {
                compressed_meta_block(&mut reader, &mut work, &mut ring, window, length, limit, output)?;
            }
        }
        if last {
            break;
        }
    }
    if !reader.padding_is_zero() {
        return Err(Error::InvalidPadding);
    }
    Ok(reader.align_to_byte())
}
