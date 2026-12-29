const SLOTS: usize = 65536;
const WIDE: usize = 4;
pub const PIECE: usize = 262_144;
pub const BLOCKS: usize = 16;

pub struct Packer {
    pub bytes: Vec<u8>,
    pub blocks: usize,
    pub words: crate::words::Words,
    pub check: crate::bytes::Prefix,
    shared: Vec<u32>,
    here: Vec<(u32, u32)>,
    section: u32,
}

fn slot(word: u32) -> usize {
    (word.wrapping_mul(0x9e37_79b1) >> 16) as usize
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk::<WIDE>()?))
}

fn same(left: &[u8], right: &[u8]) -> usize {
    let mut count = 0usize;
    let mut a = left;
    let mut b = right;
    while let (Some((x, more_a)), Some((y, more_b))) = (a.split_first_chunk::<8>(), b.split_first_chunk::<8>()) {
        let diff = u64::from_le_bytes(*x) ^ u64::from_le_bytes(*y);
        if diff != 0 {
            return count.saturating_add(diff.trailing_zeros() as usize / 8);
        }
        count = count.saturating_add(8);
        a = more_a;
        b = more_b;
    }
    while let (Some((x, more_a)), Some((y, more_b))) = (a.split_first(), b.split_first()) {
        if x != y {
            break;
        }
        count = count.saturating_add(1);
        a = more_a;
        b = more_b;
    }
    count
}

fn count(out: &mut Vec<u8>, value: usize) {
    let mut left = value;
    while left >= 255 {
        out.push(255);
        left = left.saturating_sub(255);
    }
    out.push(left as u8);
}

fn token(out: &mut Vec<u8>, literals: &[u8], matched: usize, reference: usize) {
    let plain = literals.len();
    let copied = matched.saturating_sub(WIDE);
    out.push(((plain.min(15) << 4) | copied.min(15)) as u8);
    if plain >= 15 {
        count(out, plain.saturating_sub(15));
    }
    out.extend_from_slice(literals);
    if matched != 0 {
        put_ref(out, reference);
        if copied >= 15 {
            count(out, copied.saturating_sub(15));
        }
    }
}

impl Packer {
    pub fn new() -> Packer {
        let mut shared = Vec::new();
        shared.resize(SLOTS, u32::MAX);
        let mut here = Vec::new();
        here.resize(SLOTS, (0, 0));
        Packer { bytes: Vec::new(), blocks: 0, words: crate::words::Words::new(), check: crate::bytes::Prefix::new(0), shared, here, section: 0 }
    }

    pub fn reset(&mut self) {
        self.bytes.clear();
        self.blocks = 0;
        self.words.reset();
        self.shared.fill(u32::MAX);
    }

    pub fn starts(&self, incoming: usize) -> bool {
        self.blocks == BLOCKS || incoming > PIECE
    }

    pub fn remember(&mut self, literal: &[u8], at: usize) {
        let mut pos = 0usize;
        while let Some(value) = word(literal, pos) {
            if let Some(saved) = self.shared.get_mut(slot(value)) {
                *saved = at.saturating_add(pos) as u32;
            }
            pos = pos.saturating_add(2);
        }
    }

    pub fn encode(&mut self, input: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        if input.is_empty() || input.len() > PIECE {
            out.extend_from_slice(input);
            return;
        }
        self.section = self.section.wrapping_add(1);
        let mut pos = 0usize;
        let mut plain = 0usize;
        let mut skip = 0usize;
        while let Some(value) = word(input, pos) {
            let key = slot(value);
            let prior = self.here.get(key).copied();
            if let Some(saved) = self.here.get_mut(key) {
                *saved = (self.section, pos as u32);
            }
            let Some(suffix) = input.get(pos..) else { break };
            let mut length = 0;
            let mut reference = 0;
            if let Some((section, candidate)) = prior {
                let candidate = candidate as usize;
                if section == self.section && candidate < pos && word(input, candidate) == Some(value) {
                    length = input.get(candidate..).map_or(0, |other| same(suffix, other));
                    reference = pos.saturating_sub(candidate) << 1;
                }
            }
            if let Some(&candidate) = self.shared.get(key) {
                let candidate = candidate as usize;
                if word(self.bytes.as_slice(), candidate) == Some(value) {
                    let shared = self.bytes.get(candidate..).map_or(0, |other| same(suffix, other));
                    if shared > length {
                        length = shared;
                        reference = (candidate << 1) | 1;
                    }
                }
            }
            if length >= WIDE {
                let Some(literal) = input.get(plain..pos) else { break };
                token(out, literal, length, reference);
                let end = pos.saturating_add(length);
                let mut last = end.saturating_sub(3).max(pos.saturating_add(1));
                while last < end {
                    if let Some(value) = word(input, last) {
                        if let Some(saved) = self.here.get_mut(slot(value)) {
                            *saved = (self.section, last as u32);
                        }
                    }
                    last = last.saturating_add(1);
                }
                pos = end;
                plain = pos;
                skip = 0;
            } else {
                pos = pos.saturating_add(1 + (skip >> 5));
                skip = skip.saturating_add(1);
            }
        }
        if let Some(literal) = input.get(plain..) {
            token(out, literal, 0, 0);
        }
        if out.len().saturating_sub(start) >= input.len() {
            out.truncate(start);
            out.extend_from_slice(input);
        }
    }

    pub fn remember_stream(&mut self, encoded: &[u8], offset: usize) {
        let mut reader = crate::bytes::Reader::new(encoded);
        while let Some(code) = reader.byte() {
            let Some(n) = length(&mut reader, (code >> 4) as usize) else { return };
            let at = encoded.len().saturating_sub(reader.left());
            let Some(literals) = reader.take(n) else { return };
            self.remember(literals, offset.saturating_add(at));
            if reader.left() == 0 || read_ref(&mut reader).is_none() || length(&mut reader, (code & 15) as usize).is_none() {
                return;
            }
        }
    }
}

fn put_ref(out: &mut Vec<u8>, reference: usize) {
    if reference < 128 {
        out.push(reference as u8);
    } else {
        out.push((reference as u8) | 128);
        if reference < 16384 {
            out.push((reference >> 7) as u8);
        } else {
            out.push(((reference >> 7) as u8) | 128);
            out.push((reference >> 14) as u8);
        }
    }
}

fn read_ref(reader: &mut crate::bytes::Reader<'_>) -> Option<usize> {
    let first = reader.byte()? as usize;
    if first < 128 {
        return Some(first);
    }
    let second = reader.byte()? as usize;
    let pair = (first & 127) | ((second & 127) << 7);
    if second < 128 { Some(pair) } else { Some(pair | ((reader.byte()? as usize) << 14)) }
}

fn length(reader: &mut crate::bytes::Reader<'_>, base: usize) -> Option<usize> {
    let mut size = base;
    if base == 15 {
        loop {
            let next = reader.byte()?;
            size = size.checked_add(next as usize)?;
            if next < 255 {
                break;
            }
        }
    }
    Some(size)
}

pub fn expand(bytes: &[u8], earlier: &[u8], size: usize, out: &mut Vec<u8>) -> Option<()> {
    if bytes.len() == size {
        out.extend_from_slice(bytes);
        return Some(());
    }
    let mut reader = crate::bytes::Reader::new(bytes);
    let start = out.len();
    let end = start.checked_add(size)?;
    while let Some(code) = reader.byte() {
        let plain = length(&mut reader, (code >> 4) as usize)?;
        if plain > end.checked_sub(out.len())? {
            return None;
        }
        out.extend_from_slice(reader.take(plain)?);
        if reader.left() == 0 {
            return if out.len() == end && code & 15 == 0 { Some(()) } else { None };
        }
        let tag = read_ref(&mut reader)?;
        let matched = length(&mut reader, (code & 15) as usize)?.checked_add(WIDE)?;
        if matched > end.checked_sub(out.len())? {
            return None;
        }
        let at = tag >> 1;
        if tag & 1 == 1 {
            out.extend_from_slice(earlier.get(at..)?.get(..matched)?);
        } else {
            if at == 0 || at > out.len().checked_sub(start)? {
                return None;
            }
            let from = out.len().checked_sub(at)?;
            let mut left = matched;
            while left > 0 {
                let have = out.len();
                let len = left.min(have.checked_sub(from)?);
                let until = from.checked_add(len)?;
                out.resize(have.checked_add(len)?, 0);
                out.copy_within(from..until, have);
                left = left.saturating_sub(len);
            }
        }
    }
    None
}
