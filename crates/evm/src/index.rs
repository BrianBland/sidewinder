use std::hash::BuildHasher;
use u256::{slot::whole, U256};

use crate::journal::Slot;

#[derive(Clone)]
pub struct SlotIndex {
    cells: Vec<u64>,
    used: usize,
    keys: keyed::Keyed,
}

impl SlotIndex {
    pub fn new() -> SlotIndex {
        SlotIndex { cells: Vec::new(), used: 0, keys: keyed::Keyed::default() }
    }

    #[inline]
    pub fn find(&self, key: U256, slots: &[Slot]) -> Option<usize> {
        if self.cells.is_empty() {
            return None;
        }
        let mask = self.cells.len() - 1;
        let tag = self.keys.hash_one(key.0) >> 32;
        let mut at = tag as usize & mask;
        let key = whole(key);
        loop {
            let cell = self.cells[at];
            if cell == 0 {
                return None;
            }
            if cell >> 32 == tag {
                let position = (cell as u32 as usize).wrapping_sub(1);
                if position < slots.len() && slots[position].key == key {
                    return Some(position);
                }
            }
            at = (at + 1) & mask;
        }
    }

    pub fn insert(&mut self, key: U256, position: usize) {
        if (self.used + 1) * 2 > self.cells.len() {
            self.widen();
        }
        self.used += 1;
        let tag = self.keys.hash_one(key.0) >> 32;
        self.place((tag << 32) | (position as u64 + 1));
    }

    fn place(&mut self, cell: u64) {
        let mask = self.cells.len() - 1;
        let mut at = (cell >> 32) as usize & mask;
        while self.cells[at] != 0 {
            at = (at + 1) & mask;
        }
        self.cells[at] = cell;
    }

    fn widen(&mut self) {
        let room = (self.cells.len() * 2).max(8);
        let mut held = Vec::new();
        held.resize(room, 0u64);
        std::mem::swap(&mut held, &mut self.cells);
        for cell in held {
            if cell != 0 {
                self.place(cell);
            }
        }
    }
}
