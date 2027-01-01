use crate::highest_bit;
use crate::fse::FseTable;
use crate::huffman::{read_table, HuffmanTable, MAX_BITS};
use crate::pack::{shares, BitWriter, StateTable};

pub const BYTES: usize = 256;
const WEIGHT_LOG: u32 = 6;
const MOST_PLAIN_WEIGHTS: usize = 128;
const FEW_LITERALS: usize = 256;
const LEAST_LITERALS: usize = 32;
const OWN_TABLE: u64 = 2;
const USUAL_TABLE: u64 = 3;

#[derive(Clone, Copy)]
struct Code {
    value: u16,
    bits: u8,
}

pub struct Huffman {
    codes: [Code; BYTES],
    pub description: Vec<u8>,
}

pub fn counts_of(literals: &[u8]) -> [u32; BYTES] {
    let mut counts = [0u32; BYTES];
    for byte in literals {
        if let Some(count) = counts.get_mut(*byte as usize) {
            *count = count.saturating_add(1);
        }
    }
    counts
}

fn depths_of(counts: &[u32; BYTES]) -> Option<[u8; BYTES]> {
    let mut leaves: Vec<(u32, u32)> = Vec::new();
    for (symbol, count) in counts.iter().enumerate() {
        if *count > 0 {
            leaves.push((*count, symbol as u32));
        }
    }
    if leaves.len() < 2 {
        return None;
    }
    leaves.sort_unstable_by_key(|leaf| (leaf.0, leaf.1));
    let count = leaves.len();
    let mut weights: Vec<u32> = leaves.iter().map(|leaf| leaf.0).collect();
    let mut parents: Vec<u32> = Vec::new();
    parents.resize(count.saturating_mul(2), 0);
    let (mut leaf, mut inner) = (0usize, count);
    while weights.len() < count.saturating_mul(2).saturating_sub(1) {
        let mut pair = 0u32;
        for _ in 0..2 {
            let left = if leaf < count { weights.get(leaf).copied() } else { None };
            let right = weights.get(inner).copied();
            let from_leaves = match (left, right) {
                (Some(left), Some(right)) => left <= right,
                (Some(_), None) => true,
                (None, _) => false,
            };
            let taken = if from_leaves { leaf } else { inner };
            pair = pair.saturating_add(weights.get(taken).copied()?);
            *parents.get_mut(taken)? = weights.len() as u32;
            if from_leaves {
                leaf = leaf.saturating_add(1);
            } else {
                inner = inner.saturating_add(1);
            }
        }
        weights.push(pair);
    }
    let root = weights.len().checked_sub(1)?;
    let mut levels: Vec<u8> = Vec::new();
    levels.resize(weights.len(), 0);
    for node in (0..root).rev() {
        let above = levels.get(*parents.get(node)? as usize).copied()?;
        *levels.get_mut(node)? = above.saturating_add(1);
    }
    limit(levels.get_mut(..count)?);
    let mut depths = [0u8; BYTES];
    for (leaf, level) in leaves.iter().zip(levels.iter()) {
        *depths.get_mut(leaf.1 as usize)? = *level;
    }
    Some(depths)
}

fn limit(levels: &mut [u8]) {
    let whole = 1u32.wrapping_shl(MAX_BITS);
    let mut taken = 0u32;
    for level in levels.iter_mut() {
        *level = (*level).min(MAX_BITS as u8).max(1);
        taken = taken.saturating_add(whole.wrapping_shr(*level as u32));
    }
    while taken > whole {
        let Some(level) = levels.iter_mut().find(|level| (**level as u32) < MAX_BITS) else { return };
        *level = level.saturating_add(1);
        taken = taken.saturating_sub(whole.wrapping_shr(*level as u32));
    }
    for level in levels.iter_mut().rev() {
        while *level > 1 && taken.saturating_add(whole.wrapping_shr(*level as u32)) <= whole {
            taken = taken.saturating_add(whole.wrapping_shr(*level as u32));
            *level = level.saturating_sub(1);
        }
    }
}

fn write_weights(weights: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut seen = [0u32; 13];
    for weight in weights {
        let count = seen.get_mut(*weight as usize)?;
        *count = count.saturating_add(1);
    }
    if let (Some(shares), true) = (shares(seen.as_slice(), WEIGHT_LOG), weights.len() > 2) {
        out.push(0);
        shares.write(&mut out);
        let table = StateTable::of(shares.counts.get(..shares.symbols)?, shares.log)?;
        let last = weights.len().checked_sub(1)?;
        let mut states = [0u32; 2];
        let mut bits = BitWriter::new(&mut out);
        for (at, weight) in weights.iter().enumerate().rev() {
            let state = states.get_mut(at & 1)?;
            *state = if at.saturating_add(1) >= last { table.first(*weight) } else { table.step(&mut bits, *state, *weight) };
        }
        bits.add(states[1], table.log);
        bits.add(states[0], table.log);
        bits.finish_marked();
        let size = out.len().checked_sub(1)?;
        if size < 128 && (size < weights.len().div_ceil(2) || weights.len() > MOST_PLAIN_WEIGHTS) {
            *out.first_mut()? = size as u8;
            return Some(out);
        }
        out.clear();
    }
    if weights.len() > MOST_PLAIN_WEIGHTS {
        return None;
    }
    out.push((weights.len() as u8).wrapping_add(127));
    for pair in weights.chunks(2) {
        out.push(pair.first().copied()?.wrapping_shl(4) | pair.get(1).copied().unwrap_or(0));
    }
    Some(out)
}

impl Huffman {
    pub fn of(counts: &[u32; BYTES]) -> Option<Huffman> {
        let depths = depths_of(counts)?;
        let deepest = depths.iter().fold(0u8, |deepest, depth| deepest.max(*depth));
        let weight = |depth: u8| if depth == 0 { 0 } else { deepest.saturating_add(1).saturating_sub(depth) };
        let last = depths.iter().rposition(|depth| *depth != 0)?;
        let weights: Vec<u8> = depths.iter().map(|depth| weight(*depth)).collect();
        let description = write_weights(weights.get(..last)?)?;
        let mut codes = [Code { value: 0, bits: 0 }; BYTES];
        let mut position = 0u32;
        for level in 1..=deepest {
            let below = level.saturating_sub(1) as u32;
            for (code, weight) in codes.iter_mut().zip(weights.iter()) {
                if *weight == level {
                    *code = Code { value: position.wrapping_shr(below) as u16, bits: deepest.saturating_add(1).saturating_sub(level) };
                    position = position.saturating_add(1u32.wrapping_shl(below));
                }
            }
        }
        Some(Huffman { codes, description })
    }

    pub fn read(bytes: &[u8]) -> Option<Huffman> {
        let mut table = HuffmanTable::new();
        let size = read_table(&mut table, bytes, &mut FseTable::new()).ok()?;
        let mut codes = [Code { value: 0, bits: 0 }; BYTES];
        for (place, entry) in table.entries.iter().enumerate() {
            let bits = entry.wrapping_shr(8) as u8;
            *codes.get_mut((*entry & 255) as usize)? = Code { value: (place as u16).wrapping_shr(table.max_bits.saturating_sub(bits as u32)), bits };
        }
        Some(Huffman { codes, description: bytes.get(..size)?.to_vec() })
    }

    fn cost(&self, counts: &[u32; BYTES]) -> u64 {
        self.codes.iter().zip(counts.iter()).fold(0u64, |bits, (code, count)| bits.saturating_add((code.bits as u64).saturating_mul(*count as u64))) / 8
    }

    fn stream(&self, literals: &[u8], out: &mut Vec<u8>) -> usize {
        let before = out.len();
        let mut bits = BitWriter::new(out);
        for byte in literals.iter().rev() {
            if let Some(code) = self.codes.get(*byte as usize) {
                bits.add(code.value as u32, code.bits as u32);
            }
        }
        bits.finish_marked();
        out.len().saturating_sub(before)
    }
}

fn plain_header(out: &mut Vec<u8>, kind: u32, count: usize) {
    let count = count as u32;
    if count < 32 {
        out.push((kind | count.wrapping_shl(3)) as u8);
    } else if count < 4096 {
        out.extend_from_slice(((kind | 1 << 2 | count.wrapping_shl(4)) as u16).to_le_bytes().as_slice());
    } else {
        out.extend_from_slice((kind | 3 << 2 | count.wrapping_shl(4)).to_le_bytes().get(..3).unwrap_or(&[]));
    }
}

fn squeezed(literals: &[u8], codes: &Huffman, kind: u64) -> Option<Vec<u8>> {
    let mut body = if kind == OWN_TABLE { codes.description.clone() } else { Vec::new() };
    let single = literals.len() < FEW_LITERALS;
    if single {
        codes.stream(literals, &mut body);
    } else {
        let quarter = literals.len().div_ceil(4);
        let table = body.len();
        body.extend_from_slice([0u8; 6].as_slice());
        for (at, part) in literals.chunks(quarter).enumerate() {
            let size = codes.stream(part, &mut body);
            if at < 3 {
                let place = body.get_mut(table.saturating_add(at.saturating_mul(2))..)?.first_chunk_mut::<2>()?;
                *place = u16::try_from(size).ok()?.to_le_bytes();
            }
        }
    }
    let most = highest_bit(literals.len().max(body.len()) as u32).saturating_add(1);
    let (format, width, size) = if single && most <= 10 { (0u64, 10, 3) } else if most <= 10 { (1, 10, 3) } else if most <= 14 { (2, 14, 4) } else { (3, 18, 5) };
    if most > 18 || (single && most > 10) {
        return None;
    }
    let header = kind | format << 2 | (literals.len() as u64).wrapping_shl(4) | (body.len() as u64).wrapping_shl(4u32.saturating_add(width));
    let mut out = header.to_le_bytes().get(..size)?.to_vec();
    out.extend_from_slice(body.as_slice());
    Some(out)
}

fn smallest(literals: &[u8], usual: Option<&Huffman>) -> Option<Vec<u8>> {
    let counts = counts_of(literals);
    let own = if literals.len() > LEAST_LITERALS { Huffman::of(&counts) } else { None };
    let cost = |own: &Huffman| own.cost(&counts).saturating_add(own.description.len() as u64);
    match (own, usual) {
        (Some(own), Some(usual)) if cost(&own) >= usual.cost(&counts) => squeezed(literals, usual, USUAL_TABLE),
        (Some(own), _) => squeezed(literals, &own, OWN_TABLE),
        (None, Some(usual)) => squeezed(literals, usual, USUAL_TABLE),
        (None, None) => None,
    }
}

pub fn write_literals(literals: &[u8], usual: Option<&Huffman>, out: &mut Vec<u8>) {
    if literals.len() > 4 && literals.iter().all(|byte| literals.first() == Some(byte)) {
        plain_header(out, 1, literals.len());
        out.extend_from_slice(literals.get(..1).unwrap_or(&[]));
        return;
    }
    if let Some(packed) = smallest(literals, usual).filter(|packed| packed.len() < literals.len()) {
        out.extend_from_slice(packed.as_slice());
        return;
    }
    plain_header(out, 0, literals.len());
    out.extend_from_slice(literals);
}
