use crate::text;
use crate::value::Value;

pub const DEFAULT_MAX_DEPTH: usize = 512;

const MAX_INPUT_LENGTH: usize = 0xffff_ffff;

const KIND_MASK: u32 = 0x7;
const ESCAPED_FLAG: u32 = 0x8;
const COUNT_SHIFT: u32 = 4;
const COUNT_UNIT: u32 = 0x10;
const COUNT_LIMIT: u32 = 0xffff_fff0;

const BLOCK: usize = 64;

const WORD_OF_ONES: u64 = 0x0101_0101_0101_0101;
const WORD_OF_HIGH_BITS: u64 = 0x8080_8080_8080_8080;
const WORD_OF_SPACES: u64 = 0x2020_2020_2020_2020;
const WORD_OF_QUOTES: u64 = 0x2222_2222_2222_2222;
const WORD_OF_BACKSLASHES: u64 = 0x5c5c_5c5c_5c5c_5c5c;

const TAG_NULL: u32 = 0;
const TAG_FALSE: u32 = 1;
const TAG_TRUE: u32 = 2;
const TAG_NUMBER: u32 = 3;
const TAG_STRING: u32 = 4;
const TAG_ARRAY: u32 = 5;
const TAG_OBJECT: u32 = 6;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Null,
    False,
    True,
    Number,
    String,
    Array,
    Object,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorKind {
    InputTooLarge,
    UnexpectedEnd,
    UnexpectedByte,
    TrailingData,
    TooDeep,
    TooManyElements,
    InvalidLiteral,
    InvalidNumber,
    InvalidEscape,
    InvalidUtf8,
    ControlCharacter,
    ExpectedKey,
    ExpectedColon,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Error {
    pub kind: ErrorKind,
    pub offset: usize,
}

fn fail<T>(kind: ErrorKind, offset: usize) -> Result<T, Error> {
    Err(Error { kind, offset })
}

#[derive(Clone, Copy)]
pub struct Node {
    pub start: u32,
    pub end: u32,
    pub next: u32,
    pub tag: u32,
}

impl Node {
    pub fn kind(&self) -> Kind {
        let tag = self.tag & KIND_MASK;
        if tag == TAG_OBJECT {
            return Kind::Object;
        }
        if tag == TAG_ARRAY {
            return Kind::Array;
        }
        if tag == TAG_STRING {
            return Kind::String;
        }
        if tag == TAG_NUMBER {
            return Kind::Number;
        }
        if tag == TAG_TRUE {
            return Kind::True;
        }
        if tag == TAG_FALSE {
            return Kind::False;
        }
        Kind::Null
    }

    pub fn has_escapes(&self) -> bool {
        (self.tag & ESCAPED_FLAG) != 0
    }

    pub fn child_count(&self) -> usize {
        (self.tag >> COUNT_SHIFT) as usize
    }
}

pub struct Document<'a> {
    input: &'a [u8],
    nodes: Vec<Node>,
}

fn skip_whitespace(input: &[u8], start: usize) -> usize {
    let mut position = start;
    while position < input.len() {
        let byte = input[position];
        if byte != b' ' && byte != b'\n' && byte != b'\r' && byte != b'\t' {
            break;
        }
        position += 1;
    }
    position
}

struct Text {
    close: usize,
    escaped: bool,
}

fn is_plain(block: &[u8; BLOCK]) -> bool {
    let mut stop: u8 = 0;
    for byte in block.iter() {
        stop |= (byte.wrapping_sub(0x20) > 0x5f) as u8 | (*byte == b'"') as u8 | (*byte == b'\\') as u8;
    }
    stop == 0
}

fn plain_blocks(input: &[u8]) -> usize {
    let blocks = input.as_chunks::<BLOCK>().0;
    BLOCK * blocks.iter().position(|block| !is_plain(block)).unwrap_or(blocks.len())
}

fn scan_string(input: &[u8], start: usize) -> Result<Text, Error> {
    let mut position = start + plain_blocks(&input[start..]);
    let mut escaped = false;
    while position < input.len() {
        while position + 8 <= input.len() {
            let chunk = &input[position..position + 8];
            let word =
                u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]);
            let quote = word ^ WORD_OF_QUOTES;
            let backslash = word ^ WORD_OF_BACKSLASHES;
            let stop = (word
                | (word.wrapping_sub(WORD_OF_SPACES) & !word)
                | (quote.wrapping_sub(WORD_OF_ONES) & !quote)
                | (backslash.wrapping_sub(WORD_OF_ONES) & !backslash))
                & WORD_OF_HIGH_BITS;
            if stop != 0 {
                break;
            }
            position += 8;
        }
        if position >= input.len() {
            break;
        }
        let byte = input[position];
        if byte == b'"' {
            return Ok(Text { close: position, escaped });
        }
        if byte == b'\\' {
            escaped = true;
            match text::escape_end(input, position) {
                Some(end) => position = end,
                None => return fail(ErrorKind::InvalidEscape, position),
            }
        } else if byte < 0x20 {
            return fail(ErrorKind::ControlCharacter, position);
        } else if byte < 0x80 {
            position += 1;
        } else {
            match text::utf8_sequence_end(input, position) {
                Some(end) => position = end,
                None => return fail(ErrorKind::InvalidUtf8, position),
            }
        }
    }
    fail(ErrorKind::UnexpectedEnd, input.len())
}

fn is_digit(byte: u8) -> bool {
    byte >= b'0' && byte <= b'9'
}

fn skip_digits(input: &[u8], start: usize) -> usize {
    let mut position = start;
    while position < input.len() && is_digit(input[position]) {
        position += 1;
    }
    position
}

fn scan_number(input: &[u8], start: usize) -> Result<usize, Error> {
    let mut position = start;
    if position < input.len() && input[position] == b'-' {
        position += 1;
    }
    if position >= input.len() {
        return fail(ErrorKind::UnexpectedEnd, position);
    }
    if input[position] == b'0' {
        position += 1;
    } else if is_digit(input[position]) {
        position = skip_digits(input, position);
    } else {
        return fail(ErrorKind::InvalidNumber, position);
    }
    if position < input.len() && input[position] == b'.' {
        let fraction = skip_digits(input, position + 1);
        if fraction == position + 1 {
            return fail(ErrorKind::InvalidNumber, fraction);
        }
        position = fraction;
    }
    if position < input.len() && (input[position] == b'e' || input[position] == b'E') {
        let mut exponent = position + 1;
        if exponent < input.len() && (input[exponent] == b'+' || input[exponent] == b'-') {
            exponent += 1;
        }
        let end = skip_digits(input, exponent);
        if end == exponent {
            return fail(ErrorKind::InvalidNumber, end);
        }
        position = end;
    }
    Ok(position)
}

fn scan_literal(input: &[u8], start: usize, literal: &[u8]) -> Result<usize, Error> {
    let mut index = 0;
    while index < literal.len() {
        if start + index >= input.len() {
            return fail(ErrorKind::UnexpectedEnd, input.len());
        }
        if input[start + index] != literal[index] {
            return fail(ErrorKind::InvalidLiteral, start + index);
        }
        index += 1;
    }
    Ok(start + literal.len())
}

fn scan_key(input: &[u8], start: usize, nodes: &mut Vec<Node>) -> Result<usize, Error> {
    if start >= input.len() {
        return fail(ErrorKind::UnexpectedEnd, start);
    }
    if input[start] != b'"' {
        return fail(ErrorKind::ExpectedKey, start);
    }
    let scanned = scan_string(input, start + 1)?;
    let index = nodes.len();
    nodes.push(Node {
        start: (start + 1) as u32,
        end: scanned.close as u32,
        next: (index + 1) as u32,
        tag: if scanned.escaped { TAG_STRING | ESCAPED_FLAG } else { TAG_STRING },
    });
    let colon = skip_whitespace(input, scanned.close + 1);
    if colon >= input.len() {
        return fail(ErrorKind::UnexpectedEnd, colon);
    }
    if input[colon] != b':' {
        return fail(ErrorKind::ExpectedColon, colon);
    }
    Ok(skip_whitespace(input, colon + 1))
}

fn scalar(start: usize, end: usize, index: usize, tag: u32) -> Node {
    Node { start: start as u32, end: end as u32, next: (index + 1) as u32, tag }
}

impl<'a> Document<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Document<'a>, Error> {
        Document::parse_with_max_depth(input, DEFAULT_MAX_DEPTH)
    }

    pub fn parse_with_max_depth(input: &'a [u8], max_depth: usize) -> Result<Document<'a>, Error> {
        if input.len() > MAX_INPUT_LENGTH {
            return fail(ErrorKind::InputTooLarge, 0);
        }
        let mut nodes: Vec<Node> = Vec::new();
        let mut open: Vec<u32> = Vec::new();
        let mut position = skip_whitespace(input, 0);
        loop {
            if position >= input.len() {
                return fail(ErrorKind::UnexpectedEnd, position);
            }
            let byte = input[position];
            let index = nodes.len();
            if open.len() > 0 {
                let parent = open[open.len() - 1] as usize;
                if nodes[parent].tag >= COUNT_LIMIT {
                    return fail(ErrorKind::TooManyElements, position);
                }
                nodes[parent].tag += COUNT_UNIT;
            }
            if byte == b'"' {
                let scanned = scan_string(input, position + 1)?;
                let tag = if scanned.escaped { TAG_STRING | ESCAPED_FLAG } else { TAG_STRING };
                nodes.push(scalar(position + 1, scanned.close, index, tag));
                position = scanned.close + 1;
            } else if byte == b'{' || byte == b'[' {
                if open.len() >= max_depth {
                    return fail(ErrorKind::TooDeep, position);
                }
                let is_object = byte == b'{';
                nodes.push(Node {
                    start: position as u32,
                    end: 0,
                    next: 0,
                    tag: if is_object { TAG_OBJECT } else { TAG_ARRAY },
                });
                open.push(index as u32);
                position = skip_whitespace(input, position + 1);
                let closer = if is_object { b'}' } else { b']' };
                let is_empty = position < input.len() && input[position] == closer;
                if !is_empty {
                    if is_object {
                        position = scan_key(input, position, &mut nodes)?;
                    }
                    continue;
                }
            } else if byte == b'-' || is_digit(byte) {
                let end = scan_number(input, position)?;
                nodes.push(scalar(position, end, index, TAG_NUMBER));
                position = end;
            } else if byte == b't' {
                let end = scan_literal(input, position, b"true")?;
                nodes.push(scalar(position, end, index, TAG_TRUE));
                position = end;
            } else if byte == b'f' {
                let end = scan_literal(input, position, b"false")?;
                nodes.push(scalar(position, end, index, TAG_FALSE));
                position = end;
            } else if byte == b'n' {
                let end = scan_literal(input, position, b"null")?;
                nodes.push(scalar(position, end, index, TAG_NULL));
                position = end;
            } else {
                return fail(ErrorKind::UnexpectedByte, position);
            }
            loop {
                position = skip_whitespace(input, position);
                if open.len() == 0 {
                    if position < input.len() {
                        return fail(ErrorKind::TrailingData, position);
                    }
                    return Ok(Document { input, nodes });
                }
                if position >= input.len() {
                    return fail(ErrorKind::UnexpectedEnd, position);
                }
                let parent = open[open.len() - 1] as usize;
                let is_object = (nodes[parent].tag & KIND_MASK) == TAG_OBJECT;
                let next_byte = input[position];
                if next_byte == b',' {
                    position = skip_whitespace(input, position + 1);
                    if is_object {
                        position = scan_key(input, position, &mut nodes)?;
                    }
                    break;
                }
                let closer = if is_object { b'}' } else { b']' };
                if next_byte != closer {
                    return fail(ErrorKind::UnexpectedByte, position);
                }
                position += 1;
                nodes[parent].end = position as u32;
                nodes[parent].next = nodes.len() as u32;
                open.pop();
            }
        }
    }

    pub fn root(&self) -> Value<'_> {
        Value::new(self.input, self.nodes.as_slice(), 0)
    }

    pub fn input(&self) -> &'a [u8] {
        self.input
    }

    pub fn nodes(&self) -> &[Node] {
        self.nodes.as_slice()
    }
}
