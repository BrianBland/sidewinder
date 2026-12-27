use crate::bytes::{fold, push_u64};

const KEY_BITS: u64 = 12;
const BLOCK_WORDS: usize = 8;
const BLOCK_BITS: u64 = 512;
const PROBES: u32 = 6;

pub struct Filter {
    words: Vec<u64>,
}

fn block_of(tag: u64, words: usize) -> usize {
    let blocks = (words / BLOCK_WORDS) as u128;
    let spread = fold(tag ^ 0x2545_f491_4f6c_dd1d, 0x9e6c_63d0_876a_68ed);
    ((spread as u128).wrapping_mul(blocks) >> 64) as usize * BLOCK_WORDS
}

fn bits_of(tag: u64) -> u64 {
    fold(tag ^ 0xaef1_7502_108e_f2d9, 0xd1b5_4a32_d192_ed03)
}

impl Filter {
    pub fn words_for(keys: u64) -> usize {
        let blocks = keys.saturating_mul(KEY_BITS).div_ceil(BLOCK_BITS).max(1) as usize;
        blocks.saturating_mul(BLOCK_WORDS)
    }

    pub fn sized(keys: u64) -> Filter {
        let mut words = Vec::new();
        words.resize(Filter::words_for(keys), 0u64);
        Filter { words }
    }

    pub fn insert(&mut self, tag: u64) {
        let block = block_of(tag, self.words.len());
        let bits = bits_of(tag);
        let mut probe = 0;
        while probe < PROBES {
            let bit = bits >> (9 * probe) & 511;
            if let Some(word) = self.words.get_mut(block.saturating_add((bit >> 6) as usize)) {
                *word |= 1u64 << (bit & 63);
            }
            probe += 1;
        }
    }

    pub fn may_hold(&self, tag: u64) -> bool {
        let block = block_of(tag, self.words.len());
        let bits = bits_of(tag);
        let mut probe = 0;
        while probe < PROBES {
            let bit = bits >> (9 * probe) & 511;
            match self.words.get(block.saturating_add((bit >> 6) as usize)) {
                Some(word) if *word >> (bit & 63) & 1 != 0 => {}
                _ => return false,
            }
            probe += 1;
        }
        true
    }

    pub fn len(&self) -> usize {
        self.words.len()
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        for word in self.words.iter() {
            push_u64(out, *word);
        }
    }

    pub fn read(bytes: &[u8]) -> Option<Filter> {
        let count = bytes.len() / 8;
        if count == 0 || count % BLOCK_WORDS != 0 || bytes.len() % 8 != 0 {
            return None;
        }
        let mut words = Vec::with_capacity(count);
        let mut rest = bytes;
        while let Some((word, tail)) = rest.split_first_chunk::<8>() {
            words.push(u64::from_le_bytes(*word));
            rest = tail;
        }
        Some(Filter { words })
    }
}
