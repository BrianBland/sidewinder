pub use roots::memo::{Leaf, LeafValue, Memo, MemoKey, Seen, cell_key, memo_id, shared_nibbles};
use std::sync::{Arc, Mutex, MutexGuard};

const SHELVES: usize = 16;

pub struct Shelf<V: LeafValue> {
    shards: Vec<Mutex<Memo<V>>>,
    seen: Seen,
    keeps: bool,
}

fn locked<V: LeafValue>(shard: &Mutex<Memo<V>>) -> MutexGuard<'_, Memo<V>> {
    match shard.lock() {
        Ok(shard) => shard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl<V: LeafValue> Shelf<V> {
    pub fn new(budget: usize) -> Shelf<V> {
        Shelf { shards: (0..SHELVES).map(|_| Mutex::new(Memo::new(budget / SHELVES))).collect(), seen: Seen::new(), keeps: budget > 0 }
    }

    pub fn worth_keeping(&self, key: &MemoKey) -> bool {
        self.keeps && self.seen.again(memo_id(key))
    }

    fn shard(&self, key: &MemoKey) -> Option<MutexGuard<'_, Memo<V>>> {
        let at = memo_id(key).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        self.shards.get(at as usize % SHELVES).map(locked)
    }

    pub fn holds(&self, key: &MemoKey) -> bool {
        self.shard(key).is_some_and(|shard| shard.holds(key))
    }

    pub fn get(&self, key: &MemoKey) -> Option<Arc<Vec<Leaf<V>>>> {
        self.shard(key)?.get(key)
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

    pub fn trim(&self) {
        for shard in self.shards.iter() {
            locked(shard).trim();
        }
    }
}
