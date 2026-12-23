use coil::frontier::Place;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TrieState {
    pub depth: usize,
    pub id: u32,
    pub count: u64,
}

impl TrieState {
    pub fn untracked() -> TrieState {
        TrieState { depth: 0, id: 0, count: 0 }
    }
}

const FREE: u64 = 0;
const USED: u64 = 1;
const DEAD: u64 = 2;
const MARK_BITS: u64 = 3;
const DEPTH_SHIFT: u32 = 8;
const ID_SHIFT: u32 = 32;
const MIN_CAPACITY: usize = 16;
const KEY_WORDS: usize = 4;
const PLACE_AT: usize = 4;
const STATE_AT: usize = 5;
const COUNT_AT: usize = 6;
const ENTRY_WORDS: usize = 7;

struct Rows {
    words: Vec<AtomicU64>,
    capacity: usize,
    next: OnceLock<Arc<Rows>>,
}

fn words_of(key: &[u8; 32]) -> [u64; KEY_WORDS] {
    let mut words = [0u64; KEY_WORDS];
    let mut index = 0usize;
    while index < KEY_WORDS {
        let mut word = [0u8; 8];
        word.copy_from_slice(&key[index * 8..index * 8 + 8]);
        words[index] = u64::from_le_bytes(word);
        index += 1;
    }
    words
}

impl Rows {
    fn blank(capacity: usize) -> Arc<Rows> {
        let mut words = Vec::with_capacity(capacity * ENTRY_WORDS);
        while words.len() < capacity * ENTRY_WORDS {
            words.push(AtomicU64::new(0));
        }
        Arc::new(Rows { words, capacity, next: OnceLock::new() })
    }

    fn word(&self, entry: usize, at: usize) -> u64 {
        self.words[entry * ENTRY_WORDS + at].load(Ordering::Relaxed)
    }

    fn write(&self, entry: usize, at: usize, value: u64) {
        self.words[entry * ENTRY_WORDS + at].store(value, Ordering::Relaxed);
    }

    fn mark(&self, entry: usize) -> u64 {
        self.word(entry, STATE_AT) & MARK_BITS
    }

    fn state(&self, entry: usize) -> TrieState {
        let packed = self.word(entry, STATE_AT);
        TrieState { depth: (packed >> DEPTH_SHIFT) as u8 as usize, id: (packed >> ID_SHIFT) as u32, count: self.word(entry, COUNT_AT) }
    }

    fn settle(&self, entry: usize, state: &TrieState, place: &Place) {
        self.write(entry, PLACE_AT, place.pack());
        self.write(entry, STATE_AT, USED | (state.depth as u64) << DEPTH_SHIFT | (state.id as u64) << ID_SHIFT);
        self.write(entry, COUNT_AT, state.count);
    }

    fn holds(&self, entry: usize, key: &[u64; KEY_WORDS]) -> bool {
        let mut index = 0usize;
        while index < KEY_WORDS {
            if self.word(entry, index) != key[index] {
                return false;
            }
            index += 1;
        }
        true
    }

    fn find(&self, key: &[u64; KEY_WORDS]) -> Option<usize> {
        let mut index = key[0] as usize & (self.capacity - 1);
        let mut probes = 0usize;
        while probes < self.capacity {
            let mark = self.mark(index);
            if mark == FREE {
                return None;
            }
            if mark == USED && self.holds(index, key) {
                return Some(index);
            }
            index = (index + 1) & (self.capacity - 1);
            probes += 1;
        }
        None
    }
}

pub struct Signs {
    rows: Mutex<Arc<Rows>>,
}

impl Signs {
    fn newest(&self) -> Arc<Rows> {
        let mut rows = match self.rows.lock() {
            Ok(rows) => rows,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            let next = match rows.next.get() {
                Some(next) => Arc::clone(next),
                None => return Arc::clone(&*rows),
            };
            *rows = next;
        }
    }

    pub fn refresh(&self) {
        let _ = self.newest();
    }

    pub fn place(&self, key: &[u8; 32]) -> Option<Place> {
        let rows = self.newest();
        match rows.find(&words_of(key)) {
            Some(entry) => Place::unpack(rows.word(entry, PLACE_AT)),
            None => None,
        }
    }
}

pub struct Table {
    rows: Arc<Rows>,
    live: usize,
    filled: usize,
}

impl Table {
    pub fn new() -> Table {
        Table { rows: Rows::blank(MIN_CAPACITY), live: 0, filled: 0 }
    }

    pub fn signs(&self) -> Signs {
        Signs { rows: Mutex::new(Arc::clone(&self.rows)) }
    }

    pub fn len(&self) -> usize {
        self.live
    }

    pub fn capacity(&self) -> usize {
        self.rows.capacity
    }

    pub fn at(&self, index: usize) -> Option<([u8; 32], TrieState)> {
        if self.rows.mark(index) != USED {
            return None;
        }
        let mut key = [0u8; 32];
        let mut word = 0usize;
        while word < KEY_WORDS {
            key[word * 8..word * 8 + 8].copy_from_slice(&self.rows.word(index, word).to_le_bytes());
            word += 1;
        }
        Some((key, self.rows.state(index)))
    }

    pub fn get(&self, key: &[u8; 32]) -> Option<TrieState> {
        match self.rows.find(&words_of(key)) {
            Some(index) => Some(self.rows.state(index)),
            None => None,
        }
    }

    fn rehash(&mut self, capacity: usize) {
        let fresh = Rows::blank(capacity);
        let mut index = 0usize;
        while index < self.rows.capacity {
            if self.rows.mark(index) == USED {
                let mut target = self.rows.word(index, 0) as usize & (capacity - 1);
                while fresh.mark(target) != FREE {
                    target = (target + 1) & (capacity - 1);
                }
                let mut word = 0usize;
                while word < ENTRY_WORDS {
                    fresh.write(target, word, self.rows.word(index, word));
                    word += 1;
                }
            }
            index += 1;
        }
        let _ = self.rows.next.set(Arc::clone(&fresh));
        self.rows = fresh;
        self.filled = self.live;
    }

    pub fn put(&mut self, key: &[u8; 32], state: TrieState, place: Place) {
        let words = words_of(key);
        if let Some(index) = self.rows.find(&words) {
            self.rows.settle(index, &state, &place);
            return;
        }
        if (self.filled + 1) * 2 > self.rows.capacity {
            let mut capacity = MIN_CAPACITY;
            while capacity < (self.live + 1) * 4 {
                capacity *= 2;
            }
            self.rehash(capacity);
        }
        let rows = &self.rows;
        let mut index = words[0] as usize & (rows.capacity - 1);
        while rows.mark(index) == USED {
            index = (index + 1) & (rows.capacity - 1);
        }
        if rows.mark(index) == FREE {
            self.filled += 1;
        }
        let mut word = 0usize;
        while word < KEY_WORDS {
            rows.write(index, word, words[word]);
            word += 1;
        }
        rows.settle(index, &state, &place);
        self.live += 1;
    }

    pub fn remove(&mut self, key: &[u8; 32]) -> Option<TrieState> {
        match self.rows.find(&words_of(key)) {
            Some(index) => {
                let state = self.rows.state(index);
                self.rows.write(index, STATE_AT, DEAD);
                self.live -= 1;
                Some(state)
            }
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Signs, Table, TrieState};
    use coil::frontier::Place;
    use std::collections::BTreeMap;

    #[test]
    fn a_reader_from_the_start_sees_every_change_through_growth() {
        let mut table = Table::new();
        let (early, idle): (Signs, Signs) = (table.signs(), table.signs());
        let mut known: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut state = 0x9e37_79b9u64;
        for step in 1..6000u64 {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            let mut key = [0u8; 32];
            key[0] = (state >> 40) as u8 & 3;
            key[8..16].copy_from_slice(&((state >> 45) % (step / 4 + 1)).to_le_bytes());
            if (state >> 60) < 5 {
                assert_eq!(table.remove(&key).map(|state| state.count), known.remove(&key));
            } else {
                let packed = step << 12 | 3;
                table.put(&key, TrieState { depth: 3, id: step as u32, count: packed }, Place::unpack(packed).unwrap());
                known.insert(key, packed);
            }
            assert_eq!(early.place(&key).map(|place| place.pack()), known.get(&key).copied());
            assert_eq!(table.len(), known.len());
        }
        assert!(table.capacity() > 1024);
        for (key, packed) in known.iter() {
            assert_eq!(idle.place(key).unwrap().pack(), *packed);
            assert_eq!(table.get(key), Some(TrieState { depth: 3, id: (packed >> 12) as u32, count: *packed }));
        }
    }
}
