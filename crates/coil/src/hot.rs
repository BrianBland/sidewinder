use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU8, Ordering};

use keyed::Keyed;
use u256::U256;

pub use ::record::hot::HotAccount;
use crate::hands::share;
use crate::codec::{AccountValue, Locator};
use crate::io::Error;
use crate::lens::Find;

pub const WAYS: usize = 8;
const LOW: u64 = 0x0101_0101_0101_0101;
const HIGH: u64 = 0x8080_8080_8080_8080;

struct Set<K, V> {
    tags: u64,
    generation: u32,
    referenced: AtomicU8,
    hand: u8,
    entries: [(K, V); WAYS],
}

struct Table<K, V> {
    sets: Vec<Set<K, V>>,
    generation: u32,
}

struct Part<'a, K, V> {
    sets: &'a mut [Set<K, V>],
    first: usize,
    count: usize,
    generation: u32,
}

pub type SlotKey = ([u8; 20], [u8; 32]);

pub struct HotCache {
    accounts: Table<[u8; 20], HotAccount>,
    slots: Table<SlotKey, U256>,
    pub(crate) seed: [u64; 2],
    keyed: Keyed,
}

pub fn zero_bytes(word: u64) -> u64 {
    !(((word & !HIGH) + !HIGH) | word) & HIGH
}

fn account_hash(keyed: &Keyed, address: &[u8; 20]) -> u64 {
    let mut hasher = keyed.build_hasher();
    hasher.write(address.as_slice());
    hasher.finish()
}

fn slot_hash(keyed: &Keyed, address: &[u8; 20], slot: &[u8; 32]) -> u64 {
    let mut hasher = keyed.build_hasher();
    hasher.write(address.as_slice());
    hasher.write(slot.as_slice());
    hasher.finish()
}

fn tag_of(hash: u64) -> u8 {
    (hash as u8).max(1)
}

fn set_of(hash: u64, count: usize) -> usize {
    ((hash as u128 * count as u128) >> 64) as usize
}

impl<K: Copy + Eq, V: Copy> Set<K, V> {
    fn refer(&self, way: usize) {
        if self.referenced.load(Ordering::Relaxed) >> way & 1 == 0 {
            self.referenced.fetch_or(1 << way, Ordering::Relaxed);
        }
    }

    fn find(&self, hash: u64, key: &K) -> Option<usize> {
        let mut same = zero_bytes(self.tags ^ (tag_of(hash) as u64).wrapping_mul(LOW));
        while same != 0 {
            let way = (same.trailing_zeros() / 8) as usize % WAYS;
            if self.entries[way].0 == *key {
                return Some(way);
            }
            same &= same - 1;
        }
        None
    }

    fn victim(&mut self) -> usize {
        let empty = zero_bytes(self.tags);
        if empty != 0 {
            return (empty.trailing_zeros() / 8) as usize % WAYS;
        }
        let referenced = self.referenced.get_mut();
        if *referenced == 0xff {
            *referenced = 0;
        }
        let ahead = (!*referenced).rotate_right(self.hand as u32);
        let way = (self.hand as usize + ahead.trailing_zeros() as usize) % WAYS;
        self.hand = ((way + 1) % WAYS) as u8;
        way
    }

    fn put(&mut self, hash: u64, key: &K, value: V) {
        let way = match self.find(hash, key) {
            Some(way) => {
                self.refer(way);
                way
            }
            None => {
                let way = self.victim();
                let shift = way as u32 * 8;
                self.tags = (self.tags & !(0xffu64 << shift)) | ((tag_of(hash) as u64) << shift);
                *self.referenced.get_mut() &= !(1 << way);
                way
            }
        };
        self.entries[way] = (*key, value);
    }
}

impl<K: Copy + Eq, V: Copy> Table<K, V> {
    fn new(sets: usize, key: K, value: V) -> Table<K, V> {
        let blank = |_| Set { tags: 0, generation: 0, referenced: AtomicU8::new(0), hand: 0, entries: [(key, value); WAYS] };
        Table { sets: (0..sets.max(1)).map(blank).collect(), generation: 1 }
    }

    fn get(&self, hash: u64, key: &K) -> Option<V> {
        let set = self.sets.get(set_of(hash, self.sets.len())).filter(|set| set.generation == self.generation)?;
        let way = set.find(hash, key)?;
        set.refer(way);
        Some(set.entries[way].1)
    }

    fn put(&mut self, hash: u64, key: &K, value: V) {
        self.parts(1).for_each(|mut part| part.put(hash, key, value));
    }

    fn held(&self) -> impl Iterator<Item = &(K, V)> {
        let held = |set: &&Set<K, V>| set.generation == self.generation;
        self.sets.iter().filter(held).flat_map(|set| set.entries.iter().enumerate().filter(|(way, _)| set.tags >> (way * 8) & 0xff != 0).map(|(_, entry)| entry))
    }

    fn parts(&mut self, count: usize) -> impl Iterator<Item = Part<'_, K, V>> {
        let (sets, generation) = (self.sets.len(), self.generation);
        let each = sets.div_ceil(count.max(1)).max(1);
        self.sets.chunks_mut(each).enumerate().map(move |(at, part)| Part { sets: part, first: at * each, count: sets, generation })
    }
}

impl<K: Copy + Eq, V: Copy> Part<'_, K, V> {
    fn put(&mut self, hash: u64, key: &K, value: V) {
        let Some(set) = self.sets.get_mut(set_of(hash, self.count).wrapping_sub(self.first)) else { return };
        if set.generation != self.generation {
            (set.tags, set.generation, set.referenced, set.hand) = (0, self.generation, AtomicU8::new(0), 0);
        }
        set.put(hash, key, value);
    }
}

impl HotCache {
    pub fn sets_within(bytes: usize) -> (usize, usize) {
        (bytes / 4 / std::mem::size_of::<Set<[u8; 20], HotAccount>>(), bytes / 4 * 3 / std::mem::size_of::<Set<SlotKey, U256>>())
    }

    pub fn new(account_sets: usize, slot_sets: usize) -> HotCache {
        let drawn = |word: u64| {
            let mut hasher = Keyed::default().build_hasher();
            hasher.write_u64(word);
            hasher.finish()
        };
        HotCache::seeded(account_sets, slot_sets, [drawn(1), drawn(2)])
    }

    pub(crate) fn seeded(account_sets: usize, slot_sets: usize, seed: [u64; 2]) -> HotCache {
        HotCache {
            accounts: Table::new(account_sets, [0u8; 20], HotAccount { key: [0u8; 32], value: None, locator: None }),
            slots: Table::new(slot_sets, ([0u8; 20], [0u8; 32]), U256::ZERO),
            seed,
            keyed: Keyed::from_seed(seed[0], seed[1]),
        }
    }

    pub(crate) fn accounts(&self) -> impl Iterator<Item = (&[u8; 20], &[u8; 32], Option<(AccountValue, Locator)>)> {
        self.accounts.held().filter_map(|(address, account)| account.locator.map(|locator| (address, &account.key, account.value.map(|value| (value, locator)))))
    }

    pub(crate) fn slots(&self) -> impl Iterator<Item = &(SlotKey, U256)> {
        self.slots.held()
    }

    pub fn clear(&mut self) {
        self.accounts.generation += 1;
        self.slots.generation += 1;
    }

    pub fn account(&self, address: &[u8; 20]) -> Option<HotAccount> {
        self.accounts.get(account_hash(&self.keyed, address), address)
    }

    pub fn slot(&self, address: &[u8; 20], slot: &[u8; 32]) -> Option<U256> {
        self.slots.get(slot_hash(&self.keyed, address, slot), &(*address, *slot))
    }

    pub fn put_account(&mut self, address: &[u8; 20], account: HotAccount) {
        self.accounts.put(account_hash(&self.keyed, address), address, account);
    }

    pub fn put_slot(&mut self, address: &[u8; 20], slot: &[u8; 32], value: U256) {
        self.slots.put(slot_hash(&self.keyed, address, slot), &(*address, *slot), value);
    }

    pub(crate) fn put_find(&mut self, find: &Find) {
        match find {
            Find::Account { address, account } => self.put_account(address, *account),
            Find::Slot { address, slot, value } => self.put_slot(address, slot, *value),
        }
    }

    pub(crate) fn put_finds(&mut self, hands: usize, finds: &[Find]) -> Result<(), Error> {
        let keyed = &self.keyed;
        let parts = {
            let (mut accounts, mut slots) = (self.accounts.parts(hands), self.slots.parts(hands));
            (0..hands.max(1)).map(|_| (accounts.next(), slots.next())).collect()
        };
        let filled = share(hands, parts, |(mut accounts, mut slots)| {
            for find in finds {
                match find {
                    Find::Account { address, account } => accounts.iter_mut().for_each(|part| part.put(account_hash(keyed, address), address, *account)),
                    Find::Slot { address, slot, value } => slots.iter_mut().for_each(|part| part.put(slot_hash(keyed, address, slot), &(*address, *slot), *value)),
                }
            }
        });
        if filled.is_err() {
            self.clear();
        }
        filled.map(drop)
    }
}
