use std::hash::BuildHasher;
use std::hash::Hasher;

use keyed::Keyed;

pub struct KeyIndex {
    slots: Vec<u32>,
    held: usize,
    seed: Keyed,
}

fn place(seed: &Keyed, key: &[u8; 48], mask: usize) -> usize {
    let mut hasher = seed.build_hasher();
    hasher.write(key.as_slice());
    (hasher.finish() as usize) & mask
}

impl KeyIndex {
    pub fn new(keys: &[[u8; 48]]) -> KeyIndex {
        let mut index = KeyIndex { slots: Vec::new(), held: 0, seed: Keyed::default() };
        index.rebuild(keys);
        index
    }

    fn rebuild(&mut self, keys: &[[u8; 48]]) {
        let wanted = keys.len().saturating_add(keys.len() / 2).saturating_add(16);
        let size = match wanted.checked_next_power_of_two() {
            Some(size) => size,
            None => return,
        };
        self.slots = vec![0u32; size];
        self.held = 0;
        let mut at: usize = 0;
        while at < keys.len() {
            self.insert(keys, at);
            at += 1;
        }
    }

    pub fn find(&self, keys: &[[u8; 48]], key: &[u8; 48]) -> Option<usize> {
        let mask = self.slots.len().checked_sub(1)?;
        let mut at = place(&self.seed, key, mask);
        let mut best: Option<usize> = None;
        loop {
            let slot = match self.slots.get(at) {
                Some(slot) => *slot,
                None => return best,
            };
            if slot == 0 {
                return best;
            }
            let index = slot.wrapping_sub(1) as usize;
            if keys.get(index) == Some(key) {
                best = match best {
                    Some(held) => Some(if index < held { index } else { held }),
                    None => Some(index),
                };
            }
            at = at.wrapping_add(1) & mask;
        }
    }

    fn insert(&mut self, keys: &[[u8; 48]], index: usize) {
        let (mask, key) = match (self.slots.len().checked_sub(1), keys.get(index)) {
            (Some(mask), Some(key)) => (mask, key),
            _ => return,
        };
        let name = index.wrapping_add(1) as u32;
        let mut at = place(&self.seed, key, mask);
        while let Some(slot) = self.slots.get_mut(at) {
            if *slot == name {
                return;
            }
            if *slot == 0 {
                *slot = name;
                self.held = self.held.saturating_add(1);
                return;
            }
            at = at.wrapping_add(1) & mask;
        }
    }

    pub fn added(&mut self, keys: &[[u8; 48]]) {
        if keys.is_empty() {
            return;
        }
        if self.held.saturating_add(1).saturating_mul(4) > self.slots.len().saturating_mul(3) {
            self.rebuild(keys);
        } else {
            self.insert(keys, keys.len().saturating_sub(1));
        }
    }
}
