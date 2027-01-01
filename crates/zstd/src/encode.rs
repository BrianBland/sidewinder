use crate::frame::{SIZE_LONG, SIZE_MIDDLE, SIZE_SHORT, MAX_BLOCK_SIZE};
use crate::highest_bit;
use crate::sequences::{write_sequences, Sequence};
use crate::squeeze::write_literals;
use crate::usual::{Tally, Usual};

const LEAST_MATCH: usize = 4;
const LEAST_REPEAT: usize = 3;
const LEAST_CONTENT: usize = 8;
const NOTHING: u32 = u32::MAX;
const PAST_LOG: u32 = 19;
const NEAR_LOG: u32 = 14;
const PAST_DEPTH: u32 = 24;
const NEAR_DEPTH: u32 = 12;
const LONG_ENOUGH: usize = 96;

struct Chains {
    log: u32,
    depth: u32,
    heads: Vec<u32>,
    links: Vec<u32>,
}

pub struct Past {
    content: Vec<u8>,
    chains: Chains,
    usual: Option<Usual>,
}

#[derive(Clone, Copy)]
struct Match {
    length: usize,
    offset: usize,
}

pub struct Encoder {
    near: Chains,
    sequences: Vec<Sequence>,
    literals: Vec<u8>,
    repeat: [usize; 3],
}

fn same(left: &[u8], right: &[u8]) -> usize {
    let (mut left, mut right, mut count) = (left, right, 0usize);
    while let (Some((one, left_rest)), Some((two, right_rest))) = (left.split_first_chunk::<8>(), right.split_first_chunk::<8>()) {
        let differing = u64::from_le_bytes(*one) ^ u64::from_le_bytes(*two);
        if differing != 0 {
            return count.saturating_add(differing.trailing_zeros() as usize / 8);
        }
        count = count.saturating_add(8);
        (left, right) = (left_rest, right_rest);
    }
    while let (Some((one, left_rest)), Some((two, right_rest))) = (left.split_first(), right.split_first()) {
        if one != two {
            break;
        }
        count = count.saturating_add(1);
        (left, right) = (left_rest, right_rest);
    }
    count
}

fn from(bytes: &[u8], at: usize) -> &[u8] {
    bytes.get(at..).unwrap_or(&[])
}

impl Chains {
    fn new(log: u32, depth: u32) -> Chains {
        let mut heads = Vec::new();
        heads.resize(1usize.wrapping_shl(log), NOTHING);
        Chains { log, depth, heads, links: Vec::new() }
    }

    fn clear(&mut self) {
        self.heads.fill(NOTHING);
        self.links.clear();
    }

    fn home(&self, ahead: &[u8]) -> Option<usize> {
        let word = u32::from_le_bytes(*ahead.first_chunk::<4>()?);
        Some(word.wrapping_mul(0x9e37_79b1).wrapping_shr(32u32.saturating_sub(self.log)) as usize)
    }

    fn add(&mut self, bytes: &[u8], upto: usize) {
        while self.links.len() < upto {
            let at = self.links.len();
            let link = match self.home(from(bytes, at)).and_then(|home| self.heads.get_mut(home)) {
                Some(head) => std::mem::replace(head, at as u32),
                None => NOTHING,
            };
            self.links.push(link);
        }
    }

    fn longest(&self, held: &[u8], ahead: &[u8], end: usize, best: &mut Match) {
        let Some(home) = self.home(ahead) else { return };
        let mut place = self.heads.get(home).copied().unwrap_or(NOTHING) as usize;
        for _ in 0..self.depth {
            if place == NOTHING as usize || best.length >= LONG_ENOUGH {
                return;
            }
            if held.get(place.saturating_add(best.length)) == ahead.get(best.length) {
                let found = Match { length: same(ahead, from(held, place)), offset: end.saturating_sub(place) };
                if found.length >= LEAST_MATCH && found.length > best.length && found.worth() > best.worth() {
                    *best = found;
                }
            }
            place = self.links.get(place).copied().unwrap_or(NOTHING) as usize;
        }
    }
}

impl Match {
    fn worth(&self) -> usize {
        self.length.saturating_mul(4).saturating_add(32).saturating_sub(highest_bit((self.offset as u32).saturating_add(1)) as usize)
    }
}

impl Past {
    fn new(content: Vec<u8>) -> Past {
        let mut chains = Chains::new(PAST_LOG, PAST_DEPTH);
        let count = content.len();
        chains.add(content.as_slice(), count);
        Past { content, chains, usual: None }
    }

    pub fn trained(content: Vec<u8>, samples: &[Vec<u8>]) -> Past {
        if content.len() < LEAST_CONTENT {
            return Past::new(Vec::new());
        }
        let past = Past::new(content);
        let (mut encoder, mut tally) = (Encoder::new(), Tally::new());
        for sample in samples {
            encoder.near.clear();
            encoder.repeat = [1, 4, 8];
            encoder.parse(sample.as_slice(), Some(&past), 0, sample.len().min(MAX_BLOCK_SIZE));
            tally.add(encoder.literals.as_slice(), encoder.sequences.as_slice());
        }
        match tally.usual() {
            Some(usual) => Past { usual: Some(usual), ..past },
            None => Past::new(Vec::new()),
        }
    }

    pub fn parse(mut dictionary: &[u8]) -> Option<Past> {
        let usual = Usual::read(&mut dictionary)?;
        Some(Past { usual: Some(usual), ..Past::new(dictionary.to_vec()) })
    }

    pub fn is_trained(&self) -> bool {
        self.usual.is_some()
    }

    pub fn dictionary(&self) -> Vec<u8> {
        let mut out = self.usual.as_ref().map_or_else(Vec::new, Usual::write);
        out.extend_from_slice(self.content.as_slice());
        out
    }
}

fn offset_value(repeat: &mut [usize; 3], offset: usize, literals: usize) -> u32 {
    let [first, second, third] = *repeat;
    if literals > 0 && offset == first {
        1
    } else if offset == second {
        *repeat = [second, first, third];
        if literals > 0 { 2 } else { 1 }
    } else if offset == third {
        *repeat = [third, first, second];
        if literals > 0 { 3 } else { 2 }
    } else {
        *repeat = [offset, first, second];
        if literals == 0 && offset.saturating_add(1) == first { 3 } else { offset.saturating_add(3) as u32 }
    }
}

pub fn write_size(size: usize, out: &mut Vec<u8>) {
    if size < 256 {
        out.push(SIZE_SHORT);
        out.push(size as u8);
    } else if size < 65_792 {
        out.push(SIZE_MIDDLE);
        out.extend_from_slice((size.saturating_sub(256) as u16).to_le_bytes().as_slice());
    } else {
        out.push(SIZE_LONG);
        out.extend_from_slice((size as u32).to_le_bytes().as_slice());
    }
}

impl Encoder {
    pub fn new() -> Encoder {
        Encoder { near: Chains::new(NEAR_LOG, NEAR_DEPTH), sequences: Vec::new(), literals: Vec::new(), repeat: [1, 4, 8] }
    }

    fn best(&mut self, input: &[u8], past: Option<&Past>, at: usize) -> Match {
        let mut best = Match { length: 0, offset: 0 };
        let history = past.map_or(&[][..], |past| past.content.as_slice());
        let ahead = from(input, at);
        for offset in self.repeat {
            let length = match at.checked_sub(offset) {
                Some(place) => same(ahead, from(input, place)),
                None => history.len().saturating_add(at).checked_sub(offset).map_or(0, |place| same(ahead, from(history, place))),
            };
            if length >= LEAST_REPEAT && length > best.length {
                best = Match { length, offset };
            }
        }
        if best.length >= LONG_ENOUGH {
            return best;
        }
        let mut repeated = Match { length: best.length, offset: 0 };
        self.near.add(input, at);
        self.near.longest(input, ahead, at, &mut repeated);
        if let Some(past) = past {
            past.chains.longest(history, ahead, history.len().saturating_add(at), &mut repeated);
        }
        if repeated.offset == 0 { best } else { repeated }
    }

    fn worth(&self, found: &Match) -> usize {
        if self.repeat.contains(&found.offset) { Match { length: found.length, offset: 0 }.worth() } else { found.worth() }
    }

    fn parse(&mut self, input: &[u8], past: Option<&Past>, start: usize, end: usize) {
        self.sequences.clear();
        self.literals.clear();
        let (mut at, mut plain, mut misses) = (start, start, 0usize);
        while at < end {
            let mut found = self.best(input, past, at);
            if found.length < LEAST_REPEAT {
                at = at.saturating_add(1).saturating_add(misses / 64);
                misses = misses.saturating_add(1);
                continue;
            }
            misses = 0;
            while at.saturating_add(1) < end && found.length < LONG_ENOUGH {
                let later = self.best(input, past, at.saturating_add(1));
                if later.length < LEAST_REPEAT || self.worth(&later) <= self.worth(&found).saturating_add(4) {
                    break;
                }
                found = later;
                at = at.saturating_add(1);
            }
            let length = found.length.min(end.saturating_sub(at));
            if length < LEAST_REPEAT {
                break;
            }
            let literals = input.get(plain..at).unwrap_or(&[]);
            self.literals.extend_from_slice(literals);
            let offset = offset_value(&mut self.repeat, found.offset, literals.len());
            self.sequences.push(Sequence { literals: literals.len() as u32, length: length as u32, offset });
            at = at.saturating_add(length);
            plain = at;
        }
        self.literals.extend_from_slice(input.get(plain..end).unwrap_or(&[]));
    }

    pub fn compress(&mut self, input: &[u8], past: Option<&Past>, out: &mut Vec<u8>) {
        let size = input.len();
        write_size(size, out);
        self.near.clear();
        self.repeat = [1, 4, 8];
        let mut start = 0usize;
        loop {
            let end = start.saturating_add(MAX_BLOCK_SIZE).min(size);
            let before = self.repeat;
            self.parse(input, past, start, end);
            let usual = past.and_then(|past| past.usual.as_ref()).filter(|_| start == 0);
            let mut body = Vec::new();
            write_literals(self.literals.as_slice(), usual.map(|usual| &usual.literals), &mut body);
            let written = write_sequences(self.sequences.as_slice(), usual, &mut body);
            let plain = input.get(start..end).unwrap_or(&[]);
            let (kind, body) = if written.is_some() && body.len() < plain.len() { (2u32, body.as_slice()) } else { (0, plain) };
            if kind == 0 {
                self.repeat = before;
            }
            let header = (end >= size) as u32 | kind << 1 | (body.len() as u32).wrapping_shl(3);
            out.extend_from_slice(header.to_le_bytes().get(..3).unwrap_or(&[]));
            out.extend_from_slice(body);
            if end >= size {
                return;
            }
            start = end;
        }
    }
}
