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
        let wanted = keys.len() + keys.len() / 2 + 16;
        let size = wanted.next_power_of_two();
        self.slots = vec![0u32; size];
        self.held = 0;
        let mut at: usize = 0;
        while at < keys.len() {
            self.insert(keys, at);
            at += 1;
        }
    }

    pub fn find(&self, keys: &[[u8; 48]], key: &[u8; 48]) -> Option<usize> {
        let mask = self.slots.len() - 1;
        let mut at = place(&self.seed, key, mask);
        let mut best: Option<usize> = None;
        loop {
            let slot = self.slots[at];
            if slot == 0 {
                return best;
            }
            let index = (slot - 1) as usize;
            if index < keys.len() && keys[index] == *key {
                best = match best {
                    Some(held) => Some(if index < held { index } else { held }),
                    None => Some(index),
                };
            }
            at = (at + 1) & mask;
        }
    }

    fn insert(&mut self, keys: &[[u8; 48]], index: usize) {
        let mask = self.slots.len() - 1;
        let mut at = place(&self.seed, &keys[index], mask);
        while self.slots[at] != 0 {
            if self.slots[at] as usize == index + 1 {
                return;
            }
            at = (at + 1) & mask;
        }
        self.slots[at] = (index + 1) as u32;
        self.held += 1;
    }

    pub fn added(&mut self, keys: &[[u8; 48]]) {
        if keys.is_empty() {
            return;
        }
        if (self.held + 1) * 4 > self.slots.len() * 3 {
            self.rebuild(keys);
        } else {
            self.insert(keys, keys.len() - 1);
        }
    }
}
