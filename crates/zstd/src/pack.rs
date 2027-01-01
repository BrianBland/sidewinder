use crate::fse::{FseTable, MAX_SYMBOLS};
use crate::highest_bit;

const LEAST_LOG: u32 = 5;

pub struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    held: u64,
    count: u32,
}

impl<'a> BitWriter<'a> {
    pub fn new(out: &'a mut Vec<u8>) -> BitWriter<'a> {
        BitWriter { out, held: 0, count: 0 }
    }

    pub fn add(&mut self, value: u32, bits: u32) {
        let kept = (value as u64) & 1u64.wrapping_shl(bits).wrapping_sub(1);
        self.held |= kept.wrapping_shl(self.count);
        self.count = self.count.saturating_add(bits);
        if self.count >= 32 {
            self.out.extend_from_slice((self.held as u32).to_le_bytes().as_slice());
            self.held >>= 32;
            self.count = self.count.saturating_sub(32);
        }
    }

    fn flush(&mut self) {
        while self.count > 0 {
            self.out.push(self.held as u8);
            self.held >>= 8;
            self.count = self.count.saturating_sub(8);
        }
    }

    pub fn finish(mut self) {
        self.flush();
    }

    pub fn finish_marked(mut self) {
        self.add(1, 1);
        self.flush();
    }
}

pub struct Shares {
    pub counts: [i16; MAX_SYMBOLS],
    pub symbols: usize,
    pub log: u32,
}

fn richest(counts: &[i16]) -> usize {
    let (mut best, mut most) = (0, 0);
    for (symbol, count) in counts.iter().enumerate() {
        if *count > most {
            (best, most) = (symbol, *count);
        }
    }
    best
}

pub fn shares(seen: &[u32], max_log: u32) -> Option<Shares> {
    let total = seen.iter().fold(0u64, |total, count| total.saturating_add(*count as u64));
    let used = seen.iter().filter(|count| **count > 0).count();
    if used < 2 || seen.len() > MAX_SYMBOLS {
        return None;
    }
    let wanted = highest_bit(total.min(1 << 20) as u32).saturating_sub(1);
    let needed = highest_bit(used as u32).saturating_add(1);
    let log = wanted.max(needed).max(LEAST_LOG).min(max_log);
    let size = 1i32.wrapping_shl(log);
    let mut shares = Shares { counts: [0; MAX_SYMBOLS], symbols: 0, log };
    let mut left = size;
    for (symbol, count) in seen.iter().enumerate() {
        if *count == 0 {
            continue;
        }
        let share = ((*count as u64).saturating_mul(size as u64).saturating_add(total / 2).checked_div(total)?).max(1) as i16;
        *shares.counts.get_mut(symbol)? = share;
        shares.symbols = symbol.saturating_add(1);
        left = left.saturating_sub(share as i32);
    }
    while left != 0 {
        let most = richest(shares.counts.as_slice());
        let place = shares.counts.get_mut(most)?;
        let change = if left > 0 { left } else { left.max(((*place as i32) / 4).max(1).saturating_neg()) };
        let next = (*place as i32).saturating_add(change);
        if next < 1 {
            return None;
        }
        *place = next as i16;
        left = left.saturating_sub(change);
    }
    Some(shares)
}

impl Shares {
    pub fn write(&self, out: &mut Vec<u8>) {
        let mut bits = BitWriter::new(out);
        bits.add(self.log.saturating_sub(LEAST_LOG), 4);
        let mut remaining = 1i32.wrapping_shl(self.log);
        let mut counts = self.counts.get(..self.symbols).unwrap_or(&[]);
        while let Some((count, rest)) = counts.split_first() {
            counts = rest;
            let width = highest_bit(remaining.saturating_add(1) as u32).saturating_add(1);
            let threshold = 1i32.wrapping_shl(width).saturating_sub(2).saturating_sub(remaining);
            let half = 1i32.wrapping_shl(width.saturating_sub(1));
            let value = (*count as i32).saturating_add(1);
            if value < threshold {
                bits.add(value as u32, width.saturating_sub(1));
            } else {
                bits.add(if value < half { value } else { value.saturating_add(threshold) } as u32, width);
            }
            remaining = remaining.saturating_sub(*count as i32);
            if *count == 0 {
                let mut zeros = counts.iter().take_while(|count| **count == 0).count();
                counts = counts.get(zeros..).unwrap_or(&[]);
                while zeros >= 3 {
                    bits.add(3, 2);
                    zeros = zeros.saturating_sub(3);
                }
                bits.add(zeros as u32, 2);
            }
        }
        bits.finish();
    }
}

pub struct StateTable {
    pub log: u32,
    starts: [u32; MAX_SYMBOLS],
    counts: [u32; MAX_SYMBOLS],
    states: Vec<u16>,
}

impl StateTable {
    pub fn of(counts: &[i16], log: u32) -> Option<StateTable> {
        let mut decoding = FseTable::new();
        decoding.build(counts, log).ok()?;
        let mut table = StateTable { log, starts: [0; MAX_SYMBOLS], counts: [0; MAX_SYMBOLS], states: Vec::new() };
        let mut start = 0u32;
        for (symbol, count) in counts.iter().enumerate() {
            let count = if *count < 0 { 1 } else { *count as u32 };
            *table.starts.get_mut(symbol)? = start;
            *table.counts.get_mut(symbol)? = count;
            start = start.saturating_add(count);
        }
        table.states.resize(decoding.entries.len(), 0);
        let mut next = table.starts;
        for (state, entry) in decoding.entries.iter().enumerate() {
            let place = next.get_mut((*entry & 255) as usize)?;
            *table.states.get_mut(*place as usize)? = state as u16;
            *place = place.saturating_add(1);
        }
        Some(table)
    }

    fn state(&self, symbol: u8, rank: u32) -> u32 {
        let start = self.starts.get(symbol as usize).copied().unwrap_or(0);
        self.states.get(start.saturating_add(rank) as usize).copied().unwrap_or(0) as u32
    }

    pub fn first(&self, symbol: u8) -> u32 {
        self.state(symbol, 0)
    }

    pub fn step(&self, bits: &mut BitWriter, state: u32, symbol: u8) -> u32 {
        let count = self.counts.get(symbol as usize).copied().unwrap_or(1).max(1);
        let whole = state.saturating_add(1u32.wrapping_shl(self.log));
        let mut width = highest_bit(whole).saturating_sub(highest_bit(count));
        if whole.wrapping_shr(width) < count {
            width = width.saturating_sub(1);
        }
        bits.add(whole, width);
        self.state(symbol, whole.wrapping_shr(width).saturating_sub(count))
    }

    pub fn cost(&self, seen: &[u32]) -> Option<u64> {
        let mut cost = 0u64;
        for (symbol, times) in seen.iter().enumerate() {
            if *times == 0 {
                continue;
            }
            let count = self.counts.get(symbol).copied().filter(|count| *count > 0)?;
            let sixteenths = (self.log.saturating_mul(16)).saturating_sub(sixteenth_log(count));
            cost = cost.saturating_add((*times as u64).saturating_mul(sixteenths as u64));
        }
        Some(cost / 128)
    }
}

fn sixteenth_log(value: u32) -> u32 {
    let whole = highest_bit(value);
    let part = (value as u64).wrapping_shl(4).wrapping_shr(whole).saturating_sub(16) as u32;
    whole.saturating_mul(16).saturating_add(part)
}
