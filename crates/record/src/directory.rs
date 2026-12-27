use crate::cidx::tag_of;

const OFFSET_BITS: u32 = 40;
const OFFSET_MASK: u64 = (1 << OFFSET_BITS) - 1;
const MIN_SLOTS: usize = 1024;

pub struct Directory {
    slots: Vec<u64>,
    count: usize,
}

impl Directory {
    pub fn empty() -> Directory {
        Directory { slots: vec![0u64; MIN_SLOTS], count: 0 }
    }

    pub fn sized(entries: u64) -> Option<Directory> {
        let mut len = MIN_SLOTS;
        let needed = entries.checked_mul(3)?;
        while (len as u64).checked_mul(2)? < needed {
            len = len.checked_mul(2)?;
        }
        if len > isize::MAX as usize / 8 {
            return None;
        }
        Some(Directory { slots: vec![0u64; len], count: 0 })
    }

    pub fn has_room(&self, more: usize) -> bool {
        self.count.checked_add(more).is_some_and(|count| count <= self.slots.len() / 8 * 7)
    }

    pub fn insert(&mut self, tag: u64, offset: u64) -> bool {
        let place = (offset >> 3) + 1;
        if place > OFFSET_MASK || self.slots.is_empty() || self.count >= self.slots.len() / 8 * 7 {
            return false;
        }
        let mask = self.slots.len() - 1;
        let mut at = tag as usize & mask;
        while let Some(slot) = self.slots.get_mut(at) {
            if *slot == 0 {
                *slot = (tag & !OFFSET_MASK) | place;
                self.count += 1;
                return true;
            }
            at = at.wrapping_add(1) & mask;
        }
        false
    }

    #[inline]
    pub fn candidates<F: FnMut(u64) -> bool>(&self, hash: &[u8; 32], mut visit: F) {
        if self.slots.is_empty() { return; }
        let tag = tag_of(hash);
        let mask = self.slots.len() - 1;
        let mut at = tag as usize & mask;
        while let Some(&slot) = self.slots.get(at) {
            if slot & OFFSET_MASK == 0 {
                return;
            }
            if (slot ^ tag) & !OFFSET_MASK == 0 && visit((slot & OFFSET_MASK).wrapping_sub(1) << 3) {
                return;
            }
            at = at.wrapping_add(1) & mask;
        }
    }
}
