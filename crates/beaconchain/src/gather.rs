use crate::Root;

pub trait Data {
    fn here(&self, root: &Root, slot: u64, commitments: usize) -> bool;
}

pub struct Everything;

impl Data for Everything {
    fn here(&self, _root: &Root, _slot: u64, _commitments: usize) -> bool {
        true
    }
}

struct Gathered {
    root: Root,
    slot: u64,
    columns: u128,
}

pub const MOST_GATHERED: usize = 8_192;

pub struct Gathering {
    wanted: u128,
    since: u64,
    held: Vec<Gathered>,
}

fn bit_of(column: u64) -> u128 {
    if column < 128 { 1u128 << column } else { 0 }
}

impl Gathering {
    pub fn new(sampled: &[u64]) -> Gathering {
        let mut wanted: u128 = 0;
        for column in sampled.iter() {
            wanted |= bit_of(*column);
        }
        Gathering { wanted: wanted, since: 0, held: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    fn columns_of(&self, root: &Root) -> u128 {
        let mut at: usize = 0;
        while at < self.held.len() {
            if self.held[at].root == *root {
                return self.held[at].columns;
            }
            at += 1;
        }
        0
    }

    pub fn note(&mut self, root: &Root, slot: u64, column: u64) -> bool {
        let mut at: usize = 0;
        while at < self.held.len() && self.held[at].root != *root {
            at += 1;
        }
        if at == self.held.len() {
            if at >= MOST_GATHERED {
                let oldest = self.oldest();
                if oldest < self.held.len() {
                    self.held.swap_remove(oldest);
                }
                at = self.held.len();
            }
            self.held.push(Gathered { root: *root, slot: slot, columns: 0 });
        }
        let wanted = self.wanted;
        match self.held.get_mut(at) {
            Some(held) => {
                let before = held.columns;
                held.columns = before | bit_of(column);
                held.columns & wanted == wanted && before & wanted != wanted
            }
            None => false,
        }
    }

    fn oldest(&self) -> usize {
        let mut found: usize = 0;
        let mut lowest = u64::MAX;
        let mut at: usize = 0;
        while at < self.held.len() {
            if self.held[at].slot < lowest {
                lowest = self.held[at].slot;
                found = at;
            }
            at += 1;
        }
        found
    }

    pub fn missing(&self, root: &Root) -> Vec<u64> {
        let left = self.wanted & !self.columns_of(root);
        let mut out: Vec<u64> = Vec::new();
        let mut column: u64 = 0;
        while column < 128 {
            if left & bit_of(column) != 0 {
                out.push(column);
            }
            column += 1;
        }
        out
    }

    pub fn no_data_before(&mut self, slot: u64) {
        self.since = slot;
    }

    pub fn drop_before(&mut self, slot: u64) {
        self.held.retain(|gathered: &Gathered| gathered.slot >= slot);
    }
}

impl Data for Gathering {
    fn here(&self, root: &Root, slot: u64, commitments: usize) -> bool {
        commitments == 0 || slot < self.since || self.wanted & !self.columns_of(root) == 0
    }
}
