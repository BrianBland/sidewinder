use crate::opcode::OpInfo;

pub const JUMPDEST_FLAG: u64 = 0x8000_0000_0000_0000;
pub const GAS_MASK: u64 = 0x0000_00ff_ffff_ffff;
pub const REQUIRED_SHIFT: u32 = 40;
pub const GROWTH_SHIFT: u32 = 51;
pub const HEIGHT_MASK: u64 = 0x7ff;
const HEIGHT_CAP: i64 = 1025;
const INVALID: u8 = 0xfe;

#[derive(Clone)]
pub struct Analysis {
    starts: Vec<u64>,
    ranks: Vec<u32>,
    blocks: Vec<u64>,
}

impl Analysis {
    pub fn count(&self) -> usize {
        self.blocks.len()
    }

    pub fn windows(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.starts.iter().zip(&self.ranks).map(|(starts, before)| (*starts, *before))
    }

    #[inline(always)]
    pub fn starts(&self, pc: usize) -> bool {
        self.starts.get(pc >> 6).is_some_and(|word| (word >> (pc & 63)) & 1 != 0)
    }

    #[inline]
    pub fn rank(&self, pc: usize) -> Option<u32> {
        let word = *self.starts.get(pc >> 6)?;
        let bit = 1u64 << ((pc & 63) as u32);
        if (word & bit) == 0 {
            return None;
        }
        Some(self.ranks[pc >> 6] + (word & (bit - 1)).count_ones())
    }

    pub fn holding(&self, pc: usize) -> u32 {
        let upto = self.starts[pc >> 6] & (u64::MAX >> (63 - (pc & 63) as u32));
        (self.ranks[pc >> 6] + upto.count_ones()).saturating_sub(1)
    }

    pub fn start_of(&self, rank: u32) -> Option<usize> {
        let word_index = self.ranks.partition_point(|first| *first <= rank).checked_sub(1)?;
        let mut word = self.starts[word_index];
        let mut skip = rank - self.ranks[word_index];
        while skip > 0 && word != 0 {
            word &= word - 1;
            skip -= 1;
        }
        if word == 0 { None } else { Some(word_index * 64 + word.trailing_zeros() as usize) }
    }

    pub fn is_jump_target(&self, pc: usize) -> bool {
        (self.lookup(pc) & JUMPDEST_FLAG) != 0
    }

    #[inline]
    pub fn block_at(&self, rank: u32) -> u64 {
        self.blocks[rank as usize]
    }

    #[inline]
    pub fn rank_and_block(&self, pc: usize) -> Option<(u32, u64)> {
        let word_index = pc >> 6;
        if word_index >= self.starts.len() {
            return None;
        }
        let word = self.starts[word_index];
        let bit = 1u64 << ((pc & 63) as u32);
        if (word & bit) == 0 {
            return None;
        }
        let rank = self.ranks[word_index] + (word & (bit - 1)).count_ones();
        Some((rank, self.blocks[rank as usize]))
    }

    #[inline]
    pub fn lookup(&self, pc: usize) -> u64 {
        let word_index = pc >> 6;
        if word_index >= self.starts.len() {
            return 0;
        }
        let word = self.starts[word_index];
        let bit = 1u64 << ((pc & 63) as u32);
        if (word & bit) == 0 {
            return 0;
        }
        let below = (word & (bit - 1)).count_ones();
        self.blocks[(self.ranks[word_index] + below) as usize]
    }
}

#[inline]
pub fn ends_block(op: u8) -> bool {
    match op {
        0x00 | 0x55 | 0x56 | 0x57 | 0x5a | 0xf0 | 0xf1 | 0xf2 | 0xf3 | 0xf4 | 0xf5 | 0xfa | 0xfd | 0xff => true,
        _ => false,
    }
}

pub fn without_unknown(padded: &[u8], len: usize, table: &[OpInfo; 256]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(padded.len());
    out.extend_from_slice(padded);
    let mut pc: usize = 0;
    while pc < len {
        let op = padded[pc];
        if !table[op as usize].valid {
            out[pc] = INVALID;
        }
        pc += 1;
        if op >= 0x60 && op <= 0x7f {
            pc += (op - 0x5f) as usize;
        }
    }
    out
}

pub fn analyze(padded: &[u8], len: usize, table: &[OpInfo; 256]) -> Analysis {
    let mut blocks: Vec<u64> = Vec::new();
    let mut starts: Vec<u64> = Vec::new();
    starts.resize(len / 64 + 1, 0u64);
    let mut pc: usize = 0;
    while pc < len {
        let start = pc;
        let mut gas: u64 = 0;
        let mut height: i64 = 0;
        let mut required: i64 = 0;
        let mut growth: i64 = 0;
        loop {
            let op = padded[pc];
            let info = table[op as usize];
            if !info.valid {
                pc += 1;
                break;
            }
            gas += info.gas as u64;
            let pops = info.pops as i64;
            if pops - height > required {
                required = pops - height;
            }
            height = height - pops + (info.pushes as i64);
            if height > growth {
                growth = height;
            }
            pc += 1;
            if op >= 0x60 && op <= 0x7f {
                pc += (op - 0x5f) as usize;
            }
            if ends_block(op) || pc >= len || padded[pc] == 0x5b {
                break;
            }
        }
        if gas > GAS_MASK {
            gas = GAS_MASK;
        }
        if required > HEIGHT_CAP {
            required = HEIGHT_CAP;
        }
        if growth > HEIGHT_CAP {
            growth = HEIGHT_CAP;
        }
        let mut packed = gas | ((required as u64) << REQUIRED_SHIFT) | ((growth as u64) << GROWTH_SHIFT);
        if padded[start] == 0x5b {
            packed |= JUMPDEST_FLAG;
        }
        starts[start >> 6] |= 1u64 << ((start & 63) as u32);
        blocks.push(packed);
    }
    let mut ranks: Vec<u32> = Vec::with_capacity(starts.len());
    let mut seen: u32 = 0;
    let mut word_index: usize = 0;
    while word_index < starts.len() {
        ranks.push(seen);
        seen += starts[word_index].count_ones();
        word_index += 1;
    }
    Analysis { starts, ranks, blocks }
}
