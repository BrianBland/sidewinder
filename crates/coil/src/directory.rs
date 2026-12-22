use crate::cidx::{IndexFile, tag_of};
use crate::io::Error;

const OFFSET_BITS: u32 = 40;
const OFFSET_MASK: u64 = (1 << OFFSET_BITS) - 1;
const MIN_SLOTS: usize = 1024;

pub struct Directory {
    slots: Vec<u64>,
    count: usize,
}

impl Directory {
    pub fn sized(entries: u64) -> Directory {
        let mut len = MIN_SLOTS;
        while (len as u64) * 2 < entries * 3 {
            len *= 2;
        }
        let mut slots = Vec::new();
        slots.resize(len, 0u64);
        Directory { slots, count: 0 }
    }

    pub fn has_room(&self, more: usize) -> bool {
        (self.count + more) * 8 <= self.slots.len() * 7
    }

    pub fn insert(&mut self, tag: u64, offset: u64) -> bool {
        let place = (offset >> 3) + 1;
        if place > OFFSET_MASK || !self.has_room(1) {
            return false;
        }
        let mask = self.slots.len() - 1;
        let mut at = tag as usize & mask;
        while self.slots[at] != 0 {
            at = (at + 1) & mask;
        }
        self.slots[at] = (tag & !OFFSET_MASK) | place;
        self.count += 1;
        true
    }

    pub fn load(&mut self, index: &IndexFile, first: u64, end: u64) -> Result<bool, Error> {
        let mut fits = true;
        index.each(|tag, offset| {
            if offset >= first && offset < end {
                fits = fits && self.insert(tag, offset);
            }
        })?;
        Ok(fits)
    }

    pub fn candidates<F: FnMut(u64) -> bool>(&self, hash: &[u8; 32], mut visit: F) {
        let tag = tag_of(hash);
        let mask = self.slots.len() - 1;
        let mut at = tag as usize & mask;
        loop {
            let slot = self.slots[at];
            if slot == 0 {
                return;
            }
            if (slot ^ tag) & !OFFSET_MASK == 0 && visit(((slot & OFFSET_MASK) - 1) << 3) {
                return;
            }
            at = (at + 1) & mask;
        }
    }
}
