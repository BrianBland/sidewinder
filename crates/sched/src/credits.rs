use u256::U256;

use crate::versions::Versions;

const SPAN: u32 = 64;
const PROMOTE_AT: usize = 32;

struct Chunk {
    base: u32,
    present: u64,
    estimate: u64,
    rounds: Vec<u32>,
    values: Vec<U256>,
    sum: U256,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Credited {
    pub sum: U256,
    pub any: bool,
    pub estimate: Option<u32>,
}

pub struct Credits {
    small: Versions,
    chunks: Vec<Chunk>,
    promoted: bool,
}

fn new_chunk(base: u32) -> Chunk {
    let mut rounds: Vec<u32> = Vec::with_capacity(SPAN as usize);
    let mut values: Vec<U256> = Vec::with_capacity(SPAN as usize);
    let mut index: u32 = 0;
    while index < SPAN {
        rounds.push(0);
        values.push(U256::ZERO);
        index += 1;
    }
    Chunk { base, present: 0, estimate: 0, rounds, values, sum: U256::ZERO }
}

fn span_mask(from: u32, to: u32) -> u64 {
    let high = if to >= SPAN { u64::MAX } else { (1u64 << to) - 1 };
    let low = if from >= SPAN { u64::MAX } else { (1u64 << from) - 1 };
    high & !low
}

impl Credits {
    pub fn new() -> Credits {
        Credits { small: Versions::new(), chunks: Vec::new(), promoted: false }
    }

    fn find(&self, base: u32) -> Result<usize, usize> {
        let mut low: usize = 0;
        let mut high: usize = self.chunks.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.chunks[middle].base < base {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low < self.chunks.len() && self.chunks[low].base == base {
            Ok(low)
        } else {
            Err(low)
        }
    }

    fn chunk_for(&mut self, tx: u32) -> usize {
        let base = tx - tx % SPAN;
        match self.find(base) {
            Ok(position) => position,
            Err(position) => {
                self.chunks.insert(position, new_chunk(base));
                position
            }
        }
    }

    fn place(&mut self, tx: u32, round: u32, value: U256, estimate: bool) -> bool {
        let position = self.chunk_for(tx);
        let chunk = &mut self.chunks[position];
        let bit = 1u64 << (tx % SPAN);
        let index = (tx % SPAN) as usize;
        let present = (chunk.present & bit) != 0;
        let changed = !present || chunk.values[index] != value;
        if present {
            chunk.sum = chunk.sum.sub(chunk.values[index]);
        }
        chunk.present |= bit;
        if estimate {
            chunk.estimate |= bit;
        } else {
            chunk.estimate &= !bit;
        }
        chunk.rounds[index] = round;
        chunk.values[index] = value;
        chunk.sum = chunk.sum.add(value);
        changed
    }

    fn promote(&mut self) {
        let mut position: usize = 0;
        while position < self.small.len() {
            let entry = self.small.at(position);
            let _ = self.place(entry.tx, entry.round, entry.value, entry.estimate);
            position += 1;
        }
        self.small = Versions::new();
        self.promoted = true;
    }

    pub fn put(&mut self, tx: u32, round: u32, value: U256) -> bool {
        if self.promoted {
            return self.place(tx, round, value, false);
        }
        let changed = self.small.put(tx, round, value);
        if self.small.len() > PROMOTE_AT {
            self.promote();
        }
        changed
    }

    pub fn mark(&mut self, tx: u32) -> bool {
        if !self.promoted {
            return self.small.mark(tx);
        }
        if let Ok(position) = self.find(tx - tx % SPAN) {
            let chunk = &mut self.chunks[position];
            let bit = 1u64 << (tx % SPAN);
            if (chunk.present & bit) != 0 {
                chunk.estimate |= bit;
                return true;
            }
        }
        false
    }

    pub fn sweep(&mut self, tx: u32, round: u32) -> bool {
        if !self.promoted {
            return self.small.sweep(tx, round);
        }
        if let Ok(position) = self.find(tx - tx % SPAN) {
            let chunk = &mut self.chunks[position];
            let bit = 1u64 << (tx % SPAN);
            let index = (tx % SPAN) as usize;
            if (chunk.present & bit) != 0 && chunk.rounds[index] != round {
                chunk.sum = chunk.sum.sub(chunk.values[index]);
                chunk.values[index] = U256::ZERO;
                chunk.present &= !bit;
                chunk.estimate &= !bit;
                return true;
            }
        }
        false
    }

    pub fn range(&self, from: u32, to: u32) -> Credited {
        let mut credited = Credited { sum: U256::ZERO, any: false, estimate: None };
        if from >= to {
            return credited;
        }
        if !self.promoted {
            let mut position = self.small.lower_bound(from);
            let end = self.small.lower_bound(to);
            while position < end {
                let entry = self.small.at(position);
                credited.sum = credited.sum.add(entry.value);
                credited.any = true;
                if entry.estimate {
                    credited.estimate = Some(entry.tx);
                }
                position += 1;
            }
            return credited;
        }
        let mut position = match self.find(from - from % SPAN) {
            Ok(position) => position,
            Err(position) => position,
        };
        while position < self.chunks.len() && self.chunks[position].base < to {
            let chunk = &self.chunks[position];
            let low = if from > chunk.base { from - chunk.base } else { 0 };
            let high = if to - chunk.base < SPAN { to - chunk.base } else { SPAN };
            let mask = span_mask(low, high);
            let present = chunk.present & mask;
            if present != 0 {
                credited.any = true;
                if present == chunk.present {
                    credited.sum = credited.sum.add(chunk.sum);
                } else {
                    let mut bits = present;
                    while bits != 0 {
                        let index = bits.trailing_zeros() as usize;
                        credited.sum = credited.sum.add(chunk.values[index]);
                        bits &= bits - 1;
                    }
                }
                let estimates = chunk.estimate & mask;
                if estimates != 0 {
                    credited.estimate = Some(chunk.base + 63 - estimates.leading_zeros());
                }
            }
            position += 1;
        }
        credited
    }
}
