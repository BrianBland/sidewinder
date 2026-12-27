use std::hash::BuildHasher;
use std::hash::Hasher;

const FREE: u32 = u32::MAX;
const SMALLEST: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Key {
    pub tag: u64,
    pub row: u32,
    pub place: u32,
}

pub const WHOLE_BLOCK: u32 = u32::MAX;

pub struct Table {
    slots: Vec<Key>,
    count: usize,
    seed: keyed::Keyed,
}

fn empty(len: usize) -> Vec<Key> {
    let mut slots = Vec::new();
    slots.resize(len, Key { tag: 0, row: FREE, place: 0 });
    slots
}

impl Table {
    pub fn new() -> Table {
        Table { slots: empty(SMALLEST), count: 0, seed: keyed::Keyed::default() }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn memory(&self) -> usize {
        self.slots.len().saturating_mul(std::mem::size_of::<Key>())
    }

    fn home(&self, tag: u64) -> usize {
        let mut hasher = self.seed.build_hasher();
        hasher.write_u64(tag);
        hasher.finish() as usize & self.slots.len().wrapping_sub(1)
    }

    fn place(&mut self, key: Key) {
        let mask = self.slots.len().wrapping_sub(1);
        let mut at = self.home(key.tag);
        while let Some(slot) = self.slots.get_mut(at) {
            if slot.row == FREE {
                *slot = key;
                self.count = self.count.saturating_add(1);
                return;
            }
            at = at.wrapping_add(1) & mask;
        }
    }

    fn rebuild(&mut self, len: usize, rows: u32) {
        let old = std::mem::replace(&mut self.slots, empty(len));
        self.count = 0;
        for key in old.iter() {
            if key.row != FREE && key.row < rows {
                self.place(*key);
            }
        }
    }

    pub fn insert(&mut self, key: Key) {
        if self.count.saturating_add(1).saturating_mul(4) > self.slots.len().saturating_mul(3) {
            self.rebuild(self.slots.len().saturating_mul(2), FREE);
        }
        self.place(key);
    }

    pub fn cut(&mut self, rows: u32) {
        self.rebuild(self.slots.len(), rows);
    }

    pub fn find(&self, tag: u64) -> Vec<Key> {
        let mut found = Vec::new();
        let mask = self.slots.len().wrapping_sub(1);
        let mut at = self.home(tag);
        while let Some(slot) = self.slots.get(at) {
            if slot.row == FREE {
                break;
            }
            if slot.tag == tag {
                found.push(*slot);
            }
            at = at.wrapping_add(1) & mask;
        }
        found
    }

    pub fn sorted(&self) -> Vec<Key> {
        let mut keys = Vec::with_capacity(self.count);
        for key in self.slots.iter() {
            if key.row != FREE {
                keys.push(*key);
            }
        }
        keys.sort_unstable_by_key(|key| (key.tag, key.row, key.place));
        keys
    }
}
