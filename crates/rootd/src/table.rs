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

const FREE: u8 = 0;
const USED: u8 = 1;
const DEAD: u8 = 2;
const MIN_CAPACITY: usize = 16;

#[derive(Clone, Copy)]
struct Entry {
    key: [u8; 32],
    state: TrieState,
    mark: u8,
}

pub struct Table {
    entries: Vec<Entry>,
    live: usize,
    filled: usize,
}

fn home(key: &[u8; 32], capacity: usize) -> usize {
    let mut word = [0u8; 8];
    word.copy_from_slice(&key[0..8]);
    (u64::from_le_bytes(word) as usize) & (capacity - 1)
}

fn blank(capacity: usize) -> Vec<Entry> {
    let mut entries = Vec::new();
    entries.resize(capacity, Entry { key: [0u8; 32], state: TrieState::untracked(), mark: FREE });
    entries
}

impl Table {
    pub fn new() -> Table {
        Table { entries: blank(MIN_CAPACITY), live: 0, filled: 0 }
    }

    pub fn len(&self) -> usize {
        self.live
    }

    pub fn capacity(&self) -> usize {
        self.entries.len()
    }

    pub fn at(&self, index: usize) -> Option<([u8; 32], TrieState)> {
        let entry = &self.entries[index];
        if entry.mark == USED { Some((entry.key, entry.state)) } else { None }
    }

    fn find(&self, key: &[u8; 32]) -> Option<usize> {
        let capacity = self.entries.len();
        let mut index = home(key, capacity);
        let mut probes = 0usize;
        while probes < capacity {
            let entry = &self.entries[index];
            if entry.mark == FREE {
                return None;
            }
            if entry.mark == USED && entry.key == *key {
                return Some(index);
            }
            index = (index + 1) & (capacity - 1);
            probes += 1;
        }
        None
    }

    pub fn get(&self, key: &[u8; 32]) -> Option<TrieState> {
        match self.find(key) {
            Some(index) => Some(self.entries[index].state),
            None => None,
        }
    }

    fn rehash(&mut self, capacity: usize) {
        let old = std::mem::replace(&mut self.entries, blank(capacity));
        self.live = 0;
        self.filled = 0;
        let mut index = 0usize;
        while index < old.len() {
            if old[index].mark == USED {
                self.put(&old[index].key, old[index].state);
            }
            index += 1;
        }
    }

    pub fn put(&mut self, key: &[u8; 32], state: TrieState) {
        if let Some(index) = self.find(key) {
            self.entries[index].state = state;
            return;
        }
        if (self.filled + 1) * 2 > self.entries.len() {
            let mut capacity = MIN_CAPACITY;
            while capacity < (self.live + 1) * 4 {
                capacity *= 2;
            }
            self.rehash(capacity);
        }
        let capacity = self.entries.len();
        let mut index = home(key, capacity);
        while self.entries[index].mark == USED {
            index = (index + 1) & (capacity - 1);
        }
        if self.entries[index].mark == FREE {
            self.filled += 1;
        }
        self.entries[index] = Entry { key: *key, state, mark: USED };
        self.live += 1;
    }

    pub fn remove(&mut self, key: &[u8; 32]) -> Option<TrieState> {
        match self.find(key) {
            Some(index) => {
                self.entries[index].mark = DEAD;
                self.live -= 1;
                Some(self.entries[index].state)
            }
            None => None,
        }
    }
}
