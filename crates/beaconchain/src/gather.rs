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
        let wanted = sampled.iter().fold(0, |wanted, column| wanted | bit_of(*column));
        Gathering { wanted: wanted, since: 0, held: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    fn columns_of(&self, root: &Root) -> u128 {
        self.held.iter().find(|held| held.root == *root).map_or(0, |held| held.columns)
    }

    pub fn note(&mut self, root: &Root, slot: u64, column: u64) -> bool {
        let wanted = self.wanted;
        let at = match self.held.iter().position(|held| held.root == *root) {
            Some(at) => at,
            None => {
                if self.held.len() >= MOST_GATHERED {
                    self.drop_oldest();
                }
                self.held.push(Gathered { root: *root, slot: slot, columns: 0 });
                self.held.len() - 1
            }
        };
        let held = &mut self.held[at];
        let before = held.columns;
        held.columns |= bit_of(column);
        held.columns & wanted == wanted && before & wanted != wanted
    }

    fn drop_oldest(&mut self) {
        let lowest = self.held.iter().fold(u64::MAX, |lowest: u64, held| lowest.min(held.slot));
        if let Some(oldest) = self.held.iter().position(|held| held.slot == lowest) {
            self.held.swap_remove(oldest);
        }
    }

    pub fn missing(&self, root: &Root) -> Vec<u64> {
        let left = self.wanted & !self.columns_of(root);
        (0..128).filter(|column| left & bit_of(*column) != 0).collect()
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
