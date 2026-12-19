use crate::Error;
use crate::bits::ReverseBits;
use crate::dictionary::Dictionary;
use crate::fse::{
    FseTable, LITERAL_LENGTH_BASE, LITERAL_LENGTH_BITS, LITERAL_LENGTH_CODES, LITERAL_LENGTH_DEFAULT,
    LITERAL_LENGTH_LOG, MATCH_LENGTH_BASE, MATCH_LENGTH_BITS, MATCH_LENGTH_CODES, MATCH_LENGTH_DEFAULT,
    MATCH_LENGTH_LOG, MAX_SYMBOLS, OFFSET_CODES, OFFSET_DEFAULT, OFFSET_LOG, entry_base, entry_bits, entry_symbol,
    read_description,
};
use crate::huffman::{HuffmanTable, decode_four_streams, decode_stream, read_table};
use crate::xxhash::xxh64;
use crate::{le16, le32, le64};

pub const FRAME_MAGIC: u32 = 0xFD2FB528;
pub const SKIPPABLE_MAGIC: u32 = 0x184D2A50;
pub const MAX_BLOCK_SIZE: usize = 1 << 17;
pub const MAX_WINDOW_LOG: u32 = 31;

const BLOCK_RAW: usize = 0;
const BLOCK_REPEATED: usize = 1;
const BLOCK_COMPRESSED: usize = 2;

const LITERALS_RAW: usize = 0;
const LITERALS_REPEATED: usize = 1;
const LITERALS_COMPRESSED: usize = 2;

const MODE_PREDEFINED: usize = 0;
const MODE_SINGLE: usize = 1;
const MODE_COMPRESSED: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Unset,
    Predefined,
    Dictionary,
    Own,
}

pub struct Decoder {
    predefined_literal_lengths: FseTable,
    predefined_offsets: FseTable,
    predefined_match_lengths: FseTable,
    own_literal_lengths: FseTable,
    own_offsets: FseTable,
    own_match_lengths: FseTable,
    own_huffman: HuffmanTable,
    literal_lengths_source: Source,
    offsets_source: Source,
    match_lengths_source: Source,
    huffman_source: Source,
    scratch: FseTable,
    literals: Vec<u8>,
    repeat: [usize; 3],
}

struct Target<'a, 'b> {
    out: &'a mut Vec<u8>,
    start: usize,
    frame_start: usize,
    limit: usize,
    history: &'b [u8],
}

fn predefined(counts: &[i16], log: u32) -> FseTable {
    let mut table = FseTable::new();
    if table.build(counts, log).is_err() {
        table.set_single(0);
    }
    table
}

fn select<'a>(
    source: Source,
    predefined: &'a FseTable,
    dictionary: Option<&'a FseTable>,
    own: &'a FseTable,
) -> Result<&'a FseTable, Error> {
    match source {
        Source::Predefined => Ok(predefined),
        Source::Own => Ok(own),
        Source::Dictionary => match dictionary {
            Some(table) => Ok(table),
            None => Err(Error::Corrupt),
        },
        Source::Unset => Err(Error::Corrupt),
    }
}

fn read_mode(
    mode: usize,
    bytes: &[u8],
    at: usize,
    max_log: u32,
    limit: usize,
    own: &mut FseTable,
    source: Source,
) -> Result<(usize, Source), Error> {
    if mode == MODE_PREDEFINED {
        return Ok((at, Source::Predefined));
    }
    if mode == MODE_SINGLE {
        if at >= bytes.len() {
            return Err(Error::Truncated);
        }
        if bytes[at] as usize >= limit {
            return Err(Error::Corrupt);
        }
        own.set_single(bytes[at]);
        return Ok((at + 1, Source::Own));
    }
    if mode == MODE_COMPRESSED {
        let mut counts = [0i16; MAX_SYMBOLS];
        let description = read_description(&bytes[at..], max_log, limit, &mut counts)?;
        own.build(&counts[..description.symbols], description.log)?;
        return Ok((at + description.consumed, Source::Own));
    }
    if source == Source::Unset {
        return Err(Error::Corrupt);
    }
    Ok((at, source))
}

fn append_match(target: &mut Target, offset: usize, length: usize) -> Result<(), Error> {
    let produced = target.out.len() - target.frame_start;
    if target.out.len() - target.start + length > target.limit {
        return Err(Error::OutputTooLarge);
    }
    let mut remaining = length;
    if offset > produced {
        let reach = offset - produced;
        if reach > target.history.len() {
            return Err(Error::Corrupt);
        }
        let from = target.history.len() - reach;
        let taken = if reach < remaining { reach } else { remaining };
        target.out.extend_from_slice(&target.history[from..from + taken]);
        remaining -= taken;
        if remaining == 0 {
            return Ok(());
        }
    }
    if offset == 0 {
        return Err(Error::Corrupt);
    }
    let from = target.out.len() - offset;
    if offset >= remaining {
        target.out.extend_from_within(from..from + remaining);
        return Ok(());
    }
    if remaining < 64 {
        let mut source = from;
        while remaining > 0 {
            let byte = target.out[source];
            target.out.push(byte);
            source += 1;
            remaining -= 1;
        }
        return Ok(());
    }
    while remaining > 0 {
        let span = target.out.len() - from;
        let taken = if span < remaining { span } else { remaining };
        target.out.extend_from_within(from..from + taken);
        remaining -= taken;
    }
    Ok(())
}

fn append_literals(target: &mut Target, literals: &[u8]) -> Result<(), Error> {
    if target.out.len() - target.start + literals.len() > target.limit {
        return Err(Error::OutputTooLarge);
    }
    target.out.extend_from_slice(literals);
    Ok(())
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder {
            predefined_literal_lengths: predefined(&LITERAL_LENGTH_DEFAULT, 6),
            predefined_offsets: predefined(&OFFSET_DEFAULT, 5),
            predefined_match_lengths: predefined(&MATCH_LENGTH_DEFAULT, 6),
            own_literal_lengths: FseTable::new(),
            own_offsets: FseTable::new(),
            own_match_lengths: FseTable::new(),
            own_huffman: HuffmanTable::new(),
            literal_lengths_source: Source::Unset,
            offsets_source: Source::Unset,
            match_lengths_source: Source::Unset,
            huffman_source: Source::Unset,
            scratch: FseTable::new(),
            literals: Vec::new(),
            repeat: [1, 4, 8],
        }
    }

    pub fn decompress(
        &mut self,
        input: &[u8],
        dictionary: Option<&Dictionary>,
        limit: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let start = out.len();
        let mut at = 0;
        if input.len() == 0 {
            return Err(Error::Truncated);
        }
        while at < input.len() {
            if at + 4 > input.len() {
                return Err(Error::Truncated);
            }
            let magic = le32(input, at);
            if magic & 0xffff_fff0 == SKIPPABLE_MAGIC {
                if at + 8 > input.len() {
                    return Err(Error::Truncated);
                }
                let size = le32(input, at + 4) as usize;
                if size > input.len() - at - 8 {
                    return Err(Error::Truncated);
                }
                at += 8 + size;
                continue;
            }
            if magic != FRAME_MAGIC {
                return Err(Error::BadMagic);
            }
            at = self.frame(input, at + 4, dictionary, limit, start, out)?;
        }
        Ok(())
    }

    fn frame(
        &mut self,
        input: &[u8],
        header_at: usize,
        dictionary: Option<&Dictionary>,
        limit: usize,
        start: usize,
        out: &mut Vec<u8>,
    ) -> Result<usize, Error> {
        let mut at = header_at;
        if at >= input.len() {
            return Err(Error::Truncated);
        }
        let descriptor = input[at] as usize;
        at += 1;
        let content_size_flag = descriptor >> 6;
        let single_segment = descriptor & 0x20 != 0;
        let has_checksum = descriptor & 0x04 != 0;
        let dictionary_id_flag = descriptor & 0x03;
        if descriptor & 0x08 != 0 {
            return Err(Error::Reserved);
        }
        let dictionary_id_size = if dictionary_id_flag == 3 { 4 } else { dictionary_id_flag };
        let content_size_size =
            if content_size_flag == 0 { if single_segment { 1 } else { 0 } } else { 1usize << content_size_flag };
        let window_size = if single_segment { 0 } else { 1 };
        if at + window_size + dictionary_id_size + content_size_size > input.len() {
            return Err(Error::Truncated);
        }
        if !single_segment {
            let window_log = 10 + (input[at] as u32 >> 3);
            if window_log > MAX_WINDOW_LOG {
                return Err(Error::WindowTooLarge);
            }
            at += 1;
        }
        let mut dictionary_id: u32 = 0;
        let mut index = 0;
        while index < dictionary_id_size {
            dictionary_id |= (input[at + index] as u32) << (8 * index as u32);
            index += 1;
        }
        at += dictionary_id_size;
        let mut content_size: Option<u64> = None;
        if content_size_size == 1 {
            content_size = Some(input[at] as u64);
        } else if content_size_size == 2 {
            content_size = Some(le16(input, at) as u64 + 256);
        } else if content_size_size == 4 {
            content_size = Some(le32(input, at) as u64);
        } else if content_size_size == 8 {
            content_size = Some(le64(input, at));
        }
        at += content_size_size;
        if dictionary_id != 0 {
            match dictionary {
                Some(given) => {
                    if given.id != dictionary_id {
                        return Err(Error::DictionaryMismatch);
                    }
                }
                None => return Err(Error::DictionaryMismatch),
            }
        }
        if let Some(size) = content_size {
            if size > limit as u64 {
                return Err(Error::OutputTooLarge);
            }
        }
        let mut initial = Source::Unset;
        self.repeat = [1, 4, 8];
        let mut history: &[u8] = &[];
        if let Some(given) = dictionary {
            history = given.content.as_slice();
            if given.has_entropy {
                initial = Source::Dictionary;
                self.repeat = given.repeat;
            }
        }
        self.literal_lengths_source = initial;
        self.offsets_source = initial;
        self.match_lengths_source = initial;
        self.huffman_source = initial;
        let mut target = Target { out, start, frame_start: 0, limit, history };
        target.frame_start = target.out.len();
        loop {
            if at + 3 > input.len() {
                return Err(Error::Truncated);
            }
            let header = input[at] as usize | (input[at + 1] as usize) << 8 | (input[at + 2] as usize) << 16;
            at += 3;
            let last = header & 1 != 0;
            let kind = (header >> 1) & 3;
            let size = header >> 3;
            if kind == BLOCK_RAW {
                if size > input.len() - at {
                    return Err(Error::Truncated);
                }
                append_literals(&mut target, &input[at..at + size])?;
                at += size;
            } else if kind == BLOCK_REPEATED {
                if at >= input.len() {
                    return Err(Error::Truncated);
                }
                if target.out.len() - target.start + size > target.limit {
                    return Err(Error::OutputTooLarge);
                }
                let filled = target.out.len() + size;
                target.out.resize(filled, input[at]);
                at += 1;
            } else if kind == BLOCK_COMPRESSED {
                if size > MAX_BLOCK_SIZE {
                    return Err(Error::Corrupt);
                }
                if size > input.len() - at {
                    return Err(Error::Truncated);
                }
                self.block(&input[at..at + size], dictionary, &mut target)?;
                at += size;
            } else {
                return Err(Error::Reserved);
            }
            if last {
                break;
            }
        }
        let frame_start = target.frame_start;
        if let Some(size) = content_size {
            if (target.out.len() - frame_start) as u64 != size {
                return Err(Error::Corrupt);
            }
        }
        if has_checksum {
            if at + 4 > input.len() {
                return Err(Error::Truncated);
            }
            if xxh64(&target.out[frame_start..], 0) as u32 != le32(input, at) {
                return Err(Error::Checksum);
            }
            at += 4;
        }
        Ok(at)
    }

    fn block(&mut self, bytes: &[u8], dictionary: Option<&Dictionary>, target: &mut Target) -> Result<(), Error> {
        let consumed = self.read_literals(bytes, dictionary)?;
        self.run_sequences(&bytes[consumed..], dictionary, target)
    }

    fn read_literals(&mut self, bytes: &[u8], dictionary: Option<&Dictionary>) -> Result<usize, Error> {
        if bytes.len() == 0 {
            return Err(Error::Truncated);
        }
        let first = bytes[0] as usize;
        let kind = first & 3;
        let format = (first >> 2) & 3;
        self.literals.clear();
        if kind == LITERALS_RAW || kind == LITERALS_REPEATED {
            let header_size = if format == 1 { 2 } else if format == 3 { 3 } else { 1 };
            if bytes.len() < header_size {
                return Err(Error::Truncated);
            }
            let regenerated = if header_size == 1 {
                first >> 3
            } else if header_size == 2 {
                (first >> 4) | (bytes[1] as usize) << 4
            } else {
                (first >> 4) | (bytes[1] as usize) << 4 | (bytes[2] as usize) << 12
            };
            if regenerated > MAX_BLOCK_SIZE {
                return Err(Error::Corrupt);
            }
            if kind == LITERALS_RAW {
                if regenerated > bytes.len() - header_size {
                    return Err(Error::Truncated);
                }
                self.literals.extend_from_slice(&bytes[header_size..header_size + regenerated]);
                return Ok(header_size + regenerated);
            }
            if bytes.len() < header_size + 1 {
                return Err(Error::Truncated);
            }
            self.literals.resize(regenerated, bytes[header_size]);
            return Ok(header_size + 1);
        }
        let header_size = if format == 2 { 4 } else if format == 3 { 5 } else { 3 };
        let field_bits = if format == 2 { 14 } else if format == 3 { 18 } else { 10 };
        if bytes.len() < header_size {
            return Err(Error::Truncated);
        }
        let mut packed: u64 = 0;
        let mut index = 0;
        while index < header_size {
            packed |= (bytes[index] as u64) << (8 * index as u32);
            index += 1;
        }
        let mask = (1u64 << field_bits) - 1;
        let regenerated = ((packed >> 4) & mask) as usize;
        let compressed = ((packed >> (4 + field_bits)) & mask) as usize;
        if regenerated > MAX_BLOCK_SIZE {
            return Err(Error::Corrupt);
        }
        if compressed > bytes.len() - header_size {
            return Err(Error::Truncated);
        }
        let mut streams = &bytes[header_size..header_size + compressed];
        if kind == LITERALS_COMPRESSED {
            let tree_size = read_table(&mut self.own_huffman, streams, &mut self.scratch)?;
            self.huffman_source = Source::Own;
            streams = &streams[tree_size..];
        }
        let table = match self.huffman_source {
            Source::Own => &self.own_huffman,
            Source::Dictionary => match dictionary {
                Some(given) => &given.huffman,
                None => return Err(Error::Corrupt),
            },
            _ => return Err(Error::Corrupt),
        };
        if format == 0 {
            decode_stream(table, streams, regenerated, &mut self.literals)?;
            return Ok(header_size + compressed);
        }
        if streams.len() < 6 {
            return Err(Error::Truncated);
        }
        let first_size = le16(streams, 0);
        let second_size = le16(streams, 2);
        let third_size = le16(streams, 4);
        let body = &streams[6..];
        if first_size + second_size + third_size > body.len() {
            return Err(Error::Corrupt);
        }
        let quarter = (regenerated + 3) / 4;
        if quarter * 3 > regenerated {
            return Err(Error::Corrupt);
        }
        let second_at = first_size;
        let third_at = second_at + second_size;
        let fourth_at = third_at + third_size;
        decode_four_streams(
            table,
            [&body[..second_at], &body[second_at..third_at], &body[third_at..fourth_at], &body[fourth_at..]],
            quarter,
            regenerated - quarter * 3,
            &mut self.literals,
        )?;
        Ok(header_size + compressed)
    }

    fn run_sequences(&mut self, bytes: &[u8], dictionary: Option<&Dictionary>, target: &mut Target) -> Result<(), Error> {
        if bytes.len() == 0 {
            return Err(Error::Truncated);
        }
        let first = bytes[0] as usize;
        if first == 0 {
            if bytes.len() != 1 {
                return Err(Error::Corrupt);
            }
            return append_literals(target, self.literals.as_slice());
        }
        let count;
        let mut at;
        if first < 128 {
            count = first;
            at = 1;
        } else if first < 255 {
            if bytes.len() < 2 {
                return Err(Error::Truncated);
            }
            count = ((first - 128) << 8) + bytes[1] as usize;
            at = 2;
        } else {
            if bytes.len() < 3 {
                return Err(Error::Truncated);
            }
            count = le16(bytes, 1) + 0x7f00;
            at = 3;
        }
        if at >= bytes.len() {
            return Err(Error::Truncated);
        }
        let modes = bytes[at] as usize;
        at += 1;
        if modes & 3 != 0 {
            return Err(Error::Reserved);
        }
        let (next, source) = read_mode(
            modes >> 6,
            bytes,
            at,
            LITERAL_LENGTH_LOG,
            LITERAL_LENGTH_CODES,
            &mut self.own_literal_lengths,
            self.literal_lengths_source,
        )?;
        at = next;
        self.literal_lengths_source = source;
        let (next, source) =
            read_mode((modes >> 4) & 3, bytes, at, OFFSET_LOG, OFFSET_CODES, &mut self.own_offsets, self.offsets_source)?;
        at = next;
        self.offsets_source = source;
        let (next, source) = read_mode(
            (modes >> 2) & 3,
            bytes,
            at,
            MATCH_LENGTH_LOG,
            MATCH_LENGTH_CODES,
            &mut self.own_match_lengths,
            self.match_lengths_source,
        )?;
        at = next;
        self.match_lengths_source = source;
        let mut dictionary_literal_lengths = None;
        let mut dictionary_offsets = None;
        let mut dictionary_match_lengths = None;
        if let Some(given) = dictionary {
            if given.has_entropy {
                dictionary_literal_lengths = Some(&given.literal_lengths);
                dictionary_offsets = Some(&given.offsets);
                dictionary_match_lengths = Some(&given.match_lengths);
            }
        }
        let literal_lengths = select(
            self.literal_lengths_source,
            &self.predefined_literal_lengths,
            dictionary_literal_lengths,
            &self.own_literal_lengths,
        )?;
        let offsets = select(self.offsets_source, &self.predefined_offsets, dictionary_offsets, &self.own_offsets)?;
        let match_lengths = select(
            self.match_lengths_source,
            &self.predefined_match_lengths,
            dictionary_match_lengths,
            &self.own_match_lengths,
        )?;
        let mut reader = ReverseBits::new(&bytes[at..])?;
        let mut literal_length_state = reader.read(literal_lengths.log) as usize;
        let mut offset_state = reader.read(offsets.log) as usize;
        let mut match_length_state = reader.read(match_lengths.log) as usize;
        let mut repeat = self.repeat;
        let literals = self.literals.as_slice();
        let mut literal_at = 0;
        let mut sequence = 0;
        while sequence < count {
            let literal_length_entry = literal_lengths.entries[literal_length_state];
            let offset_entry = offsets.entries[offset_state];
            let match_length_entry = match_lengths.entries[match_length_state];
            let offset_code = entry_symbol(offset_entry);
            let match_length_code = entry_symbol(match_length_entry);
            let literal_length_code = entry_symbol(literal_length_entry);
            if offset_code >= OFFSET_CODES
                || match_length_code >= MATCH_LENGTH_CODES
                || literal_length_code >= LITERAL_LENGTH_CODES
            {
                return Err(Error::Corrupt);
            }
            let offset_value = (1usize << offset_code) + reader.read(offset_code as u32) as usize;
            let match_length = MATCH_LENGTH_BASE[match_length_code] as usize
                + reader.read(MATCH_LENGTH_BITS[match_length_code] as u32) as usize;
            let literal_length = LITERAL_LENGTH_BASE[literal_length_code] as usize
                + reader.read(LITERAL_LENGTH_BITS[literal_length_code] as u32) as usize;
            let offset;
            if offset_value > 3 {
                offset = offset_value - 3;
                repeat = [offset, repeat[0], repeat[1]];
            } else {
                let slot = if literal_length == 0 { offset_value } else { offset_value - 1 };
                if slot == 0 {
                    offset = repeat[0];
                } else {
                    if slot == 3 {
                        if repeat[0] <= 1 {
                            return Err(Error::Corrupt);
                        }
                        offset = repeat[0] - 1;
                    } else {
                        offset = repeat[slot];
                    }
                    if slot == 1 {
                        repeat = [offset, repeat[0], repeat[2]];
                    } else {
                        repeat = [offset, repeat[0], repeat[1]];
                    }
                }
            }
            if sequence + 1 < count {
                literal_length_state =
                    entry_base(literal_length_entry) + reader.read(entry_bits(literal_length_entry)) as usize;
                match_length_state =
                    entry_base(match_length_entry) + reader.read(entry_bits(match_length_entry)) as usize;
                offset_state = entry_base(offset_entry) + reader.read(entry_bits(offset_entry)) as usize;
            }
            if reader.overran() {
                return Err(Error::Corrupt);
            }
            if literal_length > literals.len() - literal_at {
                return Err(Error::Corrupt);
            }
            append_literals(target, &literals[literal_at..literal_at + literal_length])?;
            literal_at += literal_length;
            append_match(target, offset, match_length)?;
            sequence += 1;
        }
        if !reader.finished() {
            return Err(Error::Corrupt);
        }
        self.repeat = repeat;
        append_literals(target, &literals[literal_at..])
    }
}
