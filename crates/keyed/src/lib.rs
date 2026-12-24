use std::hash::BuildHasher;
use std::hash::Hasher;
use std::hash::RandomState;
use std::sync::OnceLock;

mod listed;
mod places;
mod shelf;
#[cfg(test)]
mod tests;

pub use listed::Listed;
pub use places::{same_address, same_hash, Places};
pub use shelf::Shelf;

pub type HashMap<K, V> = std::collections::HashMap<K, V, Keyed>;
pub type HashSet<K> = std::collections::HashSet<K, Keyed>;

const STATE_MASK: u64 = 0x243f_6a88_85a3_08d3;
const KEY_MASK: u64 = 0x9e37_79b9_7f4a_7c15;

static SEED: OnceLock<Keyed> = OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keyed {
    state: u64,
    key: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Folded {
    state: u64,
    key: u64,
}

fn drawn(label: u64) -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(label);
    hasher.finish()
}

impl Keyed {
    pub fn from_seed(state: u64, key: u64) -> Keyed {
        Keyed { state: state ^ STATE_MASK, key: (key ^ KEY_MASK) | 1 }
    }
}

impl Default for Keyed {
    #[inline]
    fn default() -> Keyed {
        *SEED.get_or_init(|| Keyed::from_seed(drawn(1), drawn(2)))
    }
}

impl BuildHasher for Keyed {
    type Hasher = Folded;

    #[inline]
    fn build_hasher(&self) -> Folded {
        Folded { state: self.state, key: self.key }
    }
}

#[inline(always)]
fn fold(left: u64, right: u64) -> u64 {
    let product = (left as u128) * (right as u128);
    (product as u64) ^ ((product >> 64) as u64)
}

#[inline(always)]
fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[inline(always)]
fn half(bytes: &[u8], at: usize) -> u64 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as u64
}

impl Folded {
    #[inline(always)]
    fn pair(&mut self, left: u64, right: u64) {
        self.state = fold(left ^ self.state, right ^ self.key);
    }

    #[inline(always)]
    fn one(&mut self, value: u64) {
        self.state = fold(value ^ self.state, self.key);
    }

    #[inline(never)]
    fn other(&mut self, bytes: &[u8]) {
        let length = bytes.len();
        let mut at: usize = 0;
        while length - at > 16 {
            self.pair(word(bytes, at), word(bytes, at + 8));
            at += 16;
        }
        let rest = length - at;
        if rest >= 8 {
            self.pair(word(bytes, at), word(bytes, length - 8));
        } else if rest >= 4 {
            self.pair(half(bytes, at), half(bytes, length - 4));
        } else if rest > 0 {
            let packed = (bytes[at] as u64) | ((bytes[at + rest / 2] as u64) << 8) | ((bytes[length - 1] as u64) << 16);
            self.one(packed);
        }
    }
}

impl Hasher for Folded {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        match bytes.len() {
            20 => {
                self.pair(word(bytes, 0), word(bytes, 8));
                let tail = half(bytes, 16);
                self.pair(tail, tail);
            }
            32 => {
                self.pair(word(bytes, 0), word(bytes, 8));
                self.pair(word(bytes, 16), word(bytes, 24));
            }
            _ => self.other(bytes),
        }
    }

    #[inline(always)]
    fn write_u8(&mut self, value: u8) {
        self.one(value as u64);
    }

    #[inline(always)]
    fn write_u16(&mut self, value: u16) {
        self.one(value as u64);
    }

    #[inline(always)]
    fn write_u32(&mut self, value: u32) {
        self.one(value as u64);
    }

    #[inline(always)]
    fn write_u64(&mut self, value: u64) {
        self.one(value);
    }

    #[inline(always)]
    fn write_usize(&mut self, value: usize) {
        self.one(value as u64);
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        fold(self.state, self.key)
    }
}
