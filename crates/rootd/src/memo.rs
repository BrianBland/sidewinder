use crate::strip::ROW;
use coil::AccountValue;
use keyed::HashMap;
use std::hash::Hash;
use trie::NodeRef;
use u256::U256;

pub const UNSETTLED: u8 = 0xff;

pub trait LeafValue: Copy + PartialEq {
    fn place(&self, row: &mut [u8; ROW], at: usize) -> usize;
}

fn place_number(row: &mut [u8; ROW], at: usize, value: &U256) -> usize {
    let count = (value.bit_len() as usize).div_ceil(8);
    if count == 0 {
        row[at] = 0x80;
        return 1;
    }
    if count == 1 && value.0[0] < 0x80 {
        row[at] = value.0[0] as u8;
        return 1;
    }
    let mut wide = [0u8; 64];
    wide[0..32].copy_from_slice(&value.to_be_bytes());
    row[at] = 0x80 + count as u8;
    row[at + 1..at + 33].copy_from_slice(&wide[32 - count..64 - count]);
    1 + count
}

impl LeafValue for AccountValue {
    fn place(&self, row: &mut [u8; ROW], at: usize) -> usize {
        let nonce = at + 4;
        let balance = nonce + place_number(row, nonce, &U256::from_u64(self.nonce));
        let root = balance + place_number(row, balance, &self.balance);
        let payload = root - nonce + 66;
        row[at] = 0xb8;
        row[at + 1] = payload as u8 + 2;
        row[at + 2] = 0xf8;
        row[at + 3] = payload as u8;
        row[root] = 0xa0;
        row[root + 1..root + 33].copy_from_slice(&self.storage_root);
        row[root + 33] = 0xa0;
        row[root + 34..root + 66].copy_from_slice(&self.code_hash);
        4 + payload
    }
}

impl LeafValue for U256 {
    fn place(&self, row: &mut [u8; ROW], at: usize) -> usize {
        let count = place_number(row, at + 1, self);
        if count == 1 && row[at + 1] < 0x80 {
            row[at] = row[at + 1];
            return 1;
        }
        row[at] = 0x80 + count as u8;
        1 + count
    }
}

#[derive(Clone, Copy)]
pub struct Leaf<V: LeafValue> {
    pub key: [u8; 32],
    pub value: V,
    pub hang: u8,
    pub split_hang: u8,
    pub clean: bool,
    pub node: NodeRef,
    pub split: NodeRef,
}

impl<V: LeafValue> Leaf<V> {
    pub fn fresh(key: [u8; 32], value: V) -> Leaf<V> {
        Leaf { key, value, hang: UNSETTLED, split_hang: UNSETTLED, clean: false, node: NodeRef::empty(), split: NodeRef::empty() }
    }
}

pub type MemoKey = (u32, u32, u8, u64);

pub fn range_id(key: &MemoKey) -> u64 {
    let (trie, generation, depth, prefix) = *key;
    (trie as u64 | (generation as u64) << 32).wrapping_mul(0xd6e8_feb8_6659_fd93) ^ prefix ^ (depth as u64) << 56
}

pub struct Memo<K: Copy + Eq + Hash, V: LeafValue> {
    entries: HashMap<K, (Vec<Leaf<V>>, u64)>,
    leaves: usize,
    budget: usize,
    clock: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

impl<K: Copy + Eq + Hash, V: LeafValue> Memo<K, V> {
    pub fn new(budget: usize) -> Memo<K, V> {
        Memo { entries: HashMap::default(), leaves: 0, budget, clock: 0, hits: 0, misses: 0, evictions: 0 }
    }

    pub fn take(&mut self, key: &K) -> Option<Vec<Leaf<V>>> {
        match self.entries.remove(key) {
            Some((leaves, _)) => {
                self.leaves -= leaves.len();
                self.hits += 1;
                Some(leaves)
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    pub fn put(&mut self, key: K, leaves: Vec<Leaf<V>>) {
        if self.budget == 0 || leaves.len() > self.budget / 4 {
            return;
        }
        self.clock += 1;
        self.leaves += leaves.len();
        if let Some((old, _)) = self.entries.insert(key, (leaves, self.clock)) {
            self.leaves -= old.len();
        }
        if self.leaves > self.budget {
            self.evict();
        }
    }

    fn evict(&mut self) {
        let mut stamps: Vec<u64> = self.entries.values().map(|entry| entry.1).collect();
        stamps.sort_unstable();
        let cutoff = stamps[stamps.len() / 2];
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.1 > cutoff);
        self.evictions += (before - self.entries.len()) as u64;
        self.leaves = self.entries.values().map(|entry| entry.0.len()).sum();
    }

    pub fn remove(&mut self, key: &K) {
        if let Some((old, _)) = self.entries.remove(key) {
            self.leaves -= old.len();
        }
    }

    pub fn contains(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.leaves = 0;
    }

    pub fn len(&self) -> usize {
        self.leaves
    }
}

pub fn shared_nibbles(a: &[u8; 32], b: &[u8; 32]) -> usize {
    let mut shared = 0usize;
    for (left, right) in a.as_chunks::<8>().0.iter().zip(b.as_chunks::<8>().0.iter()) {
        let differ = u64::from_be_bytes(*left) ^ u64::from_be_bytes(*right);
        if differ != 0 {
            return shared + differ.leading_zeros() as usize / 4;
        }
        shared += 16;
    }
    shared
}

const SEEN_BITS: u32 = 16;

pub struct Seen {
    marks: Vec<u32>,
}

impl Seen {
    pub fn new() -> Seen {
        Seen { marks: vec![0u32; 1 << SEEN_BITS] }
    }

    pub fn again(&mut self, id: u64) -> bool {
        let mixed = (id ^ (id >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mark = mixed as u32 | 1;
        let slot = &mut self.marks[(mixed >> (64 - SEEN_BITS)) as usize];
        let again = *slot == mark;
        *slot = mark;
        again
    }
}
