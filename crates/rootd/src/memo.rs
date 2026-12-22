use crate::subtrie::{encode_account_leaf, encode_slot_leaf};
use coil::AccountValue;
use keyed::HashMap;
use std::hash::Hash;
use trie::NodeRef;
use u256::U256;

pub const UNSETTLED: u8 = 0xff;

pub trait LeafValue: Copy + PartialEq {
    fn encode(&self, out: &mut Vec<u8>);
}

impl LeafValue for AccountValue {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_account_leaf(out, self);
    }
}

impl LeafValue for U256 {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_slot_leaf(out, *self);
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
    let mut i = 0usize;
    while i < 32 && a[i] == b[i] {
        i += 1;
    }
    if i == 32 {
        return 64;
    }
    2 * i + if (a[i] >> 4) == (b[i] >> 4) { 1 } else { 0 }
}
