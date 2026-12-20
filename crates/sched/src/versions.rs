use u256::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub tx: u32,
    pub round: u32,
    pub estimate: bool,
    pub delta: bool,
    pub value: U256,
}

pub struct Versions {
    entries: Vec<Entry>,
}

impl Versions {
    pub fn new() -> Versions {
        Versions { entries: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn at(&self, position: usize) -> Entry {
        self.entries[position]
    }

    pub fn lower_bound(&self, tx: u32) -> usize {
        let mut low: usize = 0;
        let mut high: usize = self.entries.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.entries[middle].tx < tx {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    pub fn below(&self, tx: u32) -> Option<Entry> {
        let position = self.lower_bound(tx);
        if position == 0 {
            None
        } else {
            Some(self.entries[position - 1])
        }
    }

    pub fn put(&mut self, tx: u32, round: u32, value: U256) -> bool {
        self.insert(Entry { tx, round, estimate: false, delta: false, value })
    }

    pub fn put_delta(&mut self, tx: u32, round: u32, delta: U256) -> bool {
        self.insert(Entry { tx, round, estimate: false, delta: true, value: delta })
    }

    fn insert(&mut self, entry: Entry) -> bool {
        let tx = entry.tx;
        let position = self.lower_bound(tx);
        if position < self.entries.len() && self.entries[position].tx == tx {
            self.entries[position] = entry;
            return false;
        }
        self.entries.insert(position, entry);
        true
    }

    pub fn mark(&mut self, tx: u32) {
        let position = self.lower_bound(tx);
        if position < self.entries.len() && self.entries[position].tx == tx {
            self.entries[position].estimate = true;
        }
    }

    pub fn sweep(&mut self, tx: u32, round: u32) {
        let position = self.lower_bound(tx);
        if position < self.entries.len() && self.entries[position].tx == tx && self.entries[position].round != round {
            let _ = self.entries.remove(position);
        }
    }
}
