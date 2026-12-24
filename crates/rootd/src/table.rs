use super::sheets::Sheets;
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
pub const LINE: usize = 48;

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

fn line_of(key: &[u8; 32], state: &TrieState) -> [u8; LINE] {
    let mut line = [0u8; LINE];
    line[0..32].copy_from_slice(key.as_slice());
    line[32..40].copy_from_slice(&((state.depth as u64) << ID_SHIFT | state.id as u64).to_le_bytes());
    line[40..48].copy_from_slice(&state.count.to_le_bytes());
    line
}

pub struct Table {
    rows: Arc<Rows>,
    live: usize,
    filled: usize,
    lines: Sheets,
}

impl Table {
    pub fn new() -> Table {
        Table { rows: Rows::blank(MIN_CAPACITY), live: 0, filled: 0, lines: Sheets::new(LINE) }
    }

    pub fn signs(&self) -> Signs {
        Signs { rows: Mutex::new(Arc::clone(&self.rows)) }
    }

    pub fn len(&self) -> usize {
        self.live
    }

    pub fn lines(&self) -> Sheets {
        self.lines.clone()
    }

    fn strike(&mut self, key: &[u8; 32], id: u32) {
        if &self.lines.row(id as usize)[0..32] == key.as_slice() {
            self.lines.write(id as usize, &[0u8; LINE]);
        }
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
            let before = self.rows.state(index).id;
            self.rows.settle(index, &state, &place);
            if before != state.id {
                self.strike(key, before);
            }
            self.lines.write(state.id as usize, &line_of(key, &state));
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
        self.lines.write(state.id as usize, &line_of(key, &state));
    }

    pub fn remove(&mut self, key: &[u8; 32]) -> Option<TrieState> {
        match self.rows.find(&words_of(key)) {
            Some(index) => {
                let state = self.rows.state(index);
                self.rows.write(index, STATE_AT, DEAD);
                self.live -= 1;
                self.strike(key, state.id);
                Some(state)
            }
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{line_of, Signs, Table, TrieState, LINE};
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
                let id = known.get(&key).filter(|_| step % 3 > 0).map_or(step, |packed| packed >> 12 & 0xffff_ffff);
                let packed = step << 44 | id << 12 | 3;
                table.put(&key, TrieState { depth: 3, id: id as u32, count: packed }, Place::unpack(packed).unwrap());
                known.insert(key, packed);
            }
            assert_eq!(early.place(&key).map(|place| place.pack()), known.get(&key).copied());
            assert_eq!(table.len(), known.len());
        }
        assert!(table.capacity() > 1024);
        let lines = table.lines();
        let live = (0..lines.rows()).filter(|row| *lines.row(*row) != [0u8; LINE]).count();
        assert_eq!(live, known.len());
        for (key, packed) in known.iter() {
            assert_eq!(idle.place(key).unwrap().pack(), *packed);
            let state = TrieState { depth: 3, id: (packed >> 12) as u32, count: *packed };
            assert_eq!(table.get(key), Some(state));
            assert_eq!(*lines.row(state.id as usize), line_of(key, &state));
        }
    }

    #[test]
    fn an_id_given_on_before_its_old_owner_lets_go_keeps_the_new_owners_line() {
        let place = Place::unpack(1 << 12 | 3).unwrap();
        let state = |id| TrieState { depth: 3, id, count: 9 };
        let (moved, gone, heir) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let mut table = Table::new();
        for (old, id) in [(moved, 5), (gone, 6)] {
            table.put(&old, state(id), place);
            table.put(&heir, state(id), place);
            if old == moved {
                table.put(&old, state(8), place);
            } else {
                table.remove(&old);
            }
            assert_eq!(*table.lines().row(id as usize), line_of(&heir, &state(id)));
        }
        assert_eq!(*table.lines().row(8), line_of(&moved, &state(8)));
        assert_eq!(*table.lines().row(5), [0u8; LINE]);
    }
}
