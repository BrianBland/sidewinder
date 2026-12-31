pub use roots::memo::{Leaf, LeafValue, Memo, MemoKey, Seen, SmallMemo, UNSETTLED, range_id, shared_nibbles};
use std::sync::{Mutex, MutexGuard};

const SHELVES: usize = 16;

pub struct Shelf<V: LeafValue> {
    shards: Vec<Mutex<Memo<V>>>,
    seen: Seen,
    keeps: bool,
}

impl<V: LeafValue> Shelf<V> {
    pub fn new(budget: usize) -> Shelf<V> {
        Shelf { shards: (0..SHELVES).map(|_| Mutex::new(Memo::new(budget / SHELVES))).collect(), seen: Seen::new(), keeps: budget > 0 }
    }

    pub fn worth_keeping(&self, key: &MemoKey) -> bool {
        self.keeps && self.seen.again(range_id(key))
    }

    fn shard(&self, key: &MemoKey) -> Option<MutexGuard<'_, Memo<V>>> {
        let at = range_id(key).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        let lock = self.shards.get(at as usize % SHELVES)?;
        Some(match lock.lock() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        })
    }

    pub fn held(&self, key: &MemoKey) -> Option<usize> {
        self.shard(key)?.held(key)
    }

    pub fn take(&self, key: &MemoKey) -> Option<Vec<Leaf<V>>> {
        self.shard(key)?.take(key)
    }

    pub fn put(&self, key: MemoKey, leaves: Vec<Leaf<V>>) {
        if let Some(mut shard) = self.shard(&key) {
            shard.put(key, leaves);
        }
    }

    pub fn remove(&self, key: &MemoKey) {
        if let Some(mut shard) = self.shard(key) {
            shard.remove(key);
        }
    }

    pub fn restore(&self, keys: impl Iterator<Item = MemoKey>, lent: impl Iterator<Item = (MemoKey, Vec<Leaf<V>>)>) {
        for key in keys {
            self.remove(&key);
        }
        for (key, leaves) in lent {
            self.put(key, leaves);
        }
    }

    pub fn trim(&self) {
        for shard in self.shards.iter() {
            match shard.lock() {
                Ok(mut shard) => shard.trim(),
                Err(poisoned) => poisoned.into_inner().trim(),
            }
        }
    }
}
