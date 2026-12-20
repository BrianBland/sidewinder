use crate::subtrie::{encode_account_leaf, encode_slot_leaf};
use coil::AccountValue;
use keccak::keccak256_batch;
use std::collections::HashMap;
use trie::{encode_leaf, Nibbles, NodeRef};
use u256::U256;

pub const UNSETTLED: u8 = 0xff;
const BATCH: usize = 8;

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
    pub node: NodeRef,
}

impl<V: LeafValue> Leaf<V> {
    pub fn fresh(key: [u8; 32], value: V) -> Leaf<V> {
        Leaf { key, value, hang: UNSETTLED, node: NodeRef::empty() }
    }
}

pub type MemoKey = (u32, u32, u8, u64);

pub struct Memo<V: LeafValue> {
    entries: HashMap<MemoKey, (Vec<Leaf<V>>, u64)>,
    leaves: usize,
    budget: usize,
    clock: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

impl<V: LeafValue> Memo<V> {
    pub fn new(budget: usize) -> Memo<V> {
        Memo { entries: HashMap::new(), leaves: 0, budget, clock: 0, hits: 0, misses: 0, evictions: 0 }
    }

    pub fn take(&mut self, key: &MemoKey) -> Option<Vec<Leaf<V>>> {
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

    pub fn put(&mut self, key: MemoKey, leaves: Vec<Leaf<V>>) {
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

    pub fn clear(&mut self) {
        self.entries.clear();
        self.leaves = 0;
    }

    pub fn len(&self) -> usize {
        self.leaves
    }
}

fn shared_nibbles(a: &[u8; 32], b: &[u8; 32]) -> usize {
    let mut i = 0usize;
    while i < 32 && a[i] == b[i] {
        i += 1;
    }
    if i == 32 {
        return 64;
    }
    2 * i + if (a[i] >> 4) == (b[i] >> 4) { 1 } else { 0 }
}

pub fn settle<V: LeafValue>(leaves: &mut [Leaf<V>], depth: usize, scratch: &mut Vec<u8>) -> u64 {
    let count = leaves.len();
    let mut pending: Vec<(usize, usize, usize)> = Vec::new();
    scratch.clear();
    let mut value = Vec::new();
    let mut index = 0usize;
    while index < count {
        let hang = if count == 1 {
            depth
        } else {
            let left = if index > 0 { shared_nibbles(&leaves[index - 1].key, &leaves[index].key) } else { 0 };
            let right = if index + 1 < count { shared_nibbles(&leaves[index].key, &leaves[index + 1].key) } else { 0 };
            (if left > right { left } else { right }) + 1
        };
        if leaves[index].hang as usize != hang {
            leaves[index].hang = hang as u8;
            let path = match Nibbles::from_key(leaves[index].key.as_slice()) {
                Some(path) => path,
                None => Nibbles::new(),
            };
            value.clear();
            leaves[index].value.encode(&mut value);
            let start = scratch.len();
            encode_leaf(scratch, &path.as_slice()[hang..], value.as_slice());
            let len = scratch.len() - start;
            if len < 32 {
                leaves[index].node = NodeRef::of_node(&scratch[start..]);
                scratch.truncate(start);
            } else {
                pending.push((index, start, len));
            }
        }
        index += 1;
    }
    let hashed = pending.len() as u64;
    let mut done = 0usize;
    while done < pending.len() {
        let take = if pending.len() - done > BATCH { BATCH } else { pending.len() - done };
        let nothing: &[u8] = &[];
        let mut inputs: [&[u8]; BATCH] = [nothing; BATCH];
        let mut hashes = [[0u8; 32]; BATCH];
        let mut k = 0usize;
        while k < take {
            let (_, start, len) = pending[done + k];
            inputs[k] = &scratch[start..start + len];
            k += 1;
        }
        keccak256_batch(&inputs[..take], &mut hashes[..take]);
        k = 0;
        while k < take {
            leaves[pending[done + k].0].node = NodeRef::hash(&hashes[k]);
            k += 1;
        }
        done += take;
    }
    hashed
}
