use crate::bytes::{fold, get_u64, push_u64};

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
    pub fn sized(keys: u64) -> Filter {
        let blocks = (keys * KEY_BITS).div_ceil(BLOCK_BITS).max(1) as usize;
        let mut words = Vec::new();
        words.resize(blocks * BLOCK_WORDS, 0u64);
        Filter { words }
    }

    pub fn insert(&mut self, tag: u64) {
        let block = block_of(tag, self.words.len());
        let bits = bits_of(tag);
        let mut probe = 0;
        while probe < PROBES {
            let bit = bits >> (9 * probe) & 511;
            self.words[block + (bit >> 6) as usize] |= 1u64 << (bit & 63);
            probe += 1;
        }
    }

    pub fn may_hold(&self, tag: u64) -> bool {
        let block = block_of(tag, self.words.len());
        let bits = bits_of(tag);
        let mut probe = 0;
        while probe < PROBES {
            let bit = bits >> (9 * probe) & 511;
            if self.words[block + (bit >> 6) as usize] >> (bit & 63) & 1 == 0 {
                return false;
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
        while words.len() < count {
            words.push(get_u64(bytes, words.len() * 8));
        }
        Some(Filter { words })
    }
}
