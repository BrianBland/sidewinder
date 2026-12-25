use crate::range::prefix;
use crate::range::Cell;
use crate::range::Leaves;
use crate::range::Outcome;
use crate::range::Verifier;
use crate::Error;

pub fn successor(key: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = *key;
    let mut index: usize = 32;
    while index > 0 {
        index -= 1;
        if out[index] != 0xff {
            out[index] += 1;
            return Some(out);
        }
        out[index] = 0;
    }
    None
}

pub fn below(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut index: usize = 0;
    while index < 32 {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
        index += 1;
    }
    false
}

pub fn lane_start(index: u64, bits: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    if bits == 0 {
        return out;
    }
    let word = index << (64 - bits as u32);
    out[0..8].copy_from_slice(&word.to_be_bytes());
    out
}

pub fn lane_end(index: u64, bits: u8) -> Option<[u8; 32]> {
    if bits == 0 || index + 1 >= (1u64 << bits as u32) {
        return None;
    }
    Some(lane_start(index + 1, bits))
}

pub fn lane_last(index: u64, bits: u8) -> [u8; 32] {
    let mut out = [0xffu8; 32];
    if bits == 0 {
        return out;
    }
    let word = (index << (64 - bits as u32)) | (u64::MAX >> bits as u32);
    out[0..8].copy_from_slice(&word.to_be_bytes());
    out
}

pub fn lane_of(key: &[u8; 32], bits: u8) -> u64 {
    if bits == 0 {
        return 0;
    }
    let word = u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
    word >> (64 - bits as u32)
}

pub fn estimate(count: u64, last: &[u8; 32]) -> u64 {
    let word = u64::from_be_bytes([last[0], last[1], last[2], last[3], last[4], last[5], last[6], last[7]]);
    let covered = word as u128 + 1;
    let scaled = ((count as u128) << 64) / covered;
    if scaled > u64::MAX as u128 { u64::MAX } else { scaled as u64 }
}

pub fn depth_for(count: u64, leaves_per_cell: u64, deepest: usize) -> usize {
    let mut depth: usize = 0;
    while depth < deepest && count as u128 >= (leaves_per_cell as u128) << (4 * (depth + 1)) as u32 {
        depth += 1;
    }
    depth
}

pub struct Absorbed {
    pub kept: usize,
    pub finished: bool,
    pub next: [u8; 32],
}

pub struct Stream {
    depth: usize,
    end: Option<[u8; 32]>,
    carry: Leaves,
    carry_prefix: u64,
}

pub fn kept_below(leaves: &Leaves, end: &Option<[u8; 32]>) -> usize {
    let mut kept = leaves.len();
    match end {
        Some(end) => {
            while kept > 0 && !below(&leaves.keys[kept - 1], end) {
                kept -= 1;
            }
        }
        None => {}
    }
    kept
}

pub fn progress(leaves: &Leaves, more: bool, end: &Option<[u8; 32]>) -> Absorbed {
    let kept = kept_below(leaves, end);
    let mut finished = kept < leaves.len() || !more || leaves.len() == 0;
    let mut next = [0u8; 32];
    if !finished {
        match successor(&leaves.keys[kept - 1]) {
            Some(key) => {
                next = key;
                match end {
                    Some(end) => {
                        if !below(&next, end) {
                            finished = true;
                        }
                    }
                    None => {}
                }
            }
            None => finished = true,
        }
    }
    Absorbed { kept: kept, finished: finished, next: next }
}

impl Stream {
    pub fn new(depth: usize, end: Option<[u8; 32]>) -> Stream {
        Stream { depth: depth, end: end, carry: Leaves::new(), carry_prefix: 0 }
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn reset(&mut self) {
        self.carry.clear();
    }

    pub fn close(&mut self, verifier: &mut Verifier, out: &mut Vec<Cell>) -> Result<(), Error> {
        if self.carry.len() > 0 {
            verifier.subtree(&self.carry, self.depth, self.depth, out)?;
            self.carry.clear();
        }
        Ok(())
    }

    fn take(&mut self, verifier: &mut Verifier, leaves: &Leaves, index: usize, out: &mut Vec<Cell>) -> Result<(), Error> {
        let group = prefix(&leaves.keys[index], self.depth);
        if self.carry.len() > 0 && group != self.carry_prefix {
            self.close(verifier, out)?;
        }
        self.carry_prefix = group;
        self.carry.push(&leaves.keys[index], leaves.value(index));
        Ok(())
    }

    pub fn absorb(&mut self, verifier: &mut Verifier, leaves: &Leaves, cells: &[Cell], outcome: &Outcome, out: &mut Vec<Cell>) -> Result<Absorbed, Error> {
        let step = progress(leaves, outcome.more, &self.end);
        let head = if outcome.head < step.kept { outcome.head } else { step.kept };
        let mut index: usize = 0;
        while index < head {
            self.take(verifier, leaves, index, out)?;
            index += 1;
        }
        let limit = match &self.end {
            Some(end) => Some(prefix(end, self.depth)),
            None => None,
        };
        let mut at: usize = 0;
        while at < cells.len() {
            match limit {
                Some(limit) => {
                    if cells[at].prefix >= limit {
                        break;
                    }
                }
                None => {}
            }
            if at == 0 {
                self.close(verifier, out)?;
            }
            out.push(cells[at]);
            at += 1;
        }
        index = if outcome.tail > head { outcome.tail } else { head };
        while index < step.kept {
            self.take(verifier, leaves, index, out)?;
            index += 1;
        }
        if step.finished {
            self.close(verifier, out)?;
        }
        Ok(step)
    }
}
