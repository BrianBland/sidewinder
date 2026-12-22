use std::cell::RefCell;
use keyed::HashMap;
use keyed::HashSet;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;

use evm::AccountInfo;
use evm::Address;
use evm::FrozenCode;
use evm::B256;
use u256::U256;

use crate::engine::Serve;
use crate::shared::locked;
use crate::shared::shard_of;
use crate::state::StateReader;

const PARK_SHARDS: usize = 64;
const WORKER_SPIN: u32 = 1 << 12;
const SERVE_SPIN: u32 = 1 << 12;

pub enum Fetch<T> {
    Ready(T),
    Pending,
}

pub trait Source {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>>;
    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>>;
    fn code(&mut self, code_hash: &B256) -> Option<Vec<u8>>;
    fn block_hash(&mut self, number: u64) -> Option<B256>;
    fn progress(&mut self, wait: bool) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Key {
    Account(Address),
    Slot(Address, [u64; 4]),
    Code(B256),
    Hash(u64),
}

#[derive(Clone)]
enum Value {
    Account(Option<Option<AccountInfo>>),
    Slot(Option<U256>),
    Code(Option<Vec<u8>>),
    Hash(Option<B256>),
}

struct Cells {
    accounts: HashMap<Address, Option<Option<Option<AccountInfo>>>>,
    slots: HashMap<(Address, [u64; 4]), Option<Option<U256>>>,
    codes: HashMap<B256, Option<Option<Vec<u8>>>>,
    hashes: HashMap<u64, Option<Option<B256>>>,
    deferred: HashSet<Key>,
    waiters: u32,
}

enum Look {
    Found(Value),
    Waiting,
    Absent,
}

impl Cells {
    fn new() -> Cells {
        Cells { accounts: HashMap::default(), slots: HashMap::default(), codes: HashMap::default(), hashes: HashMap::default(), deferred: HashSet::default(), waiters: 0 }
    }

    fn look(&self, key: &Key) -> Look {
        match key {
            Key::Account(address) => match self.accounts.get(address) {
                Some(Some(value)) => Look::Found(Value::Account(*value)),
                Some(None) => Look::Waiting,
                None => Look::Absent,
            },
            Key::Slot(address, slot) => match self.slots.get(&(*address, *slot)) {
                Some(Some(value)) => Look::Found(Value::Slot(*value)),
                Some(None) => Look::Waiting,
                None => Look::Absent,
            },
            Key::Code(hash) => match self.codes.get(hash) {
                Some(Some(value)) => Look::Found(Value::Code(value.clone())),
                Some(None) => Look::Waiting,
                None => Look::Absent,
            },
            Key::Hash(number) => match self.hashes.get(number) {
                Some(Some(value)) => Look::Found(Value::Hash(*value)),
                Some(None) => Look::Waiting,
                None => Look::Absent,
            },
        }
    }

    fn reserve(&mut self, key: &Key) {
        match key {
            Key::Account(address) => {
                self.accounts.insert(*address, None);
            }
            Key::Slot(address, slot) => {
                self.slots.insert((*address, *slot), None);
            }
            Key::Code(hash) => {
                self.codes.insert(*hash, None);
            }
            Key::Hash(number) => {
                self.hashes.insert(*number, None);
            }
        }
    }

    fn fill(&mut self, value: Value, key: &Key) {
        self.deferred.remove(key);
        match (key, value) {
            (Key::Account(address), Value::Account(value)) => {
                self.accounts.insert(*address, Some(value));
            }
            (Key::Slot(address, slot), Value::Slot(value)) => {
                self.slots.insert((*address, *slot), Some(value));
            }
            (Key::Code(hash), Value::Code(value)) => {
                self.codes.insert(*hash, Some(value));
            }
            (Key::Hash(number), Value::Hash(value)) => {
                self.hashes.insert(*number, Some(value));
            }
            _ => {}
        }
    }

    fn clear(&mut self) {
        self.accounts.retain(|_, cell| cell.is_none());
        self.slots.retain(|_, cell| cell.is_none());
        self.codes.retain(|_, cell| cell.is_none());
        self.hashes.retain(|_, cell| cell.is_none());
    }
}

struct Images {
    young: HashMap<B256, Arc<FrozenCode>>,
    old: HashMap<B256, Arc<FrozenCode>>,
    young_bytes: usize,
    budget: usize,
}

impl Images {
    fn get(&mut self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        match self.young.get(code_hash) {
            Some(image) => return Some(Arc::clone(image)),
            None => {}
        }
        let promoted = match self.old.remove(code_hash) {
            Some(image) => image,
            None => return None,
        };
        self.put(code_hash, Arc::clone(&promoted));
        Some(promoted)
    }

    fn put(&mut self, code_hash: &B256, image: Arc<FrozenCode>) {
        if self.budget == 0 {
            return;
        }
        self.young_bytes += image.bytes();
        self.young.insert(*code_hash, image);
        if self.young_bytes > self.budget / 2 {
            self.old = std::mem::replace(&mut self.young, HashMap::default());
            self.young_bytes = 0;
        }
    }
}

struct Queue {
    keys: Vec<Key>,
    left: u32,
    asleep: bool,
}

pub struct Parked {
    shards: Vec<Mutex<Cells>>,
    filled: Vec<Condvar>,
    fills: Vec<AtomicU64>,
    queue: Mutex<Queue>,
    ring: Condvar,
    posted: AtomicU64,
    naps: AtomicU64,
    images: Mutex<Images>,
    reads: AtomicU64,
    parks: AtomicU64,
    probing: AtomicBool,
    patience: AtomicU32,
    waits: AtomicU32,
    hastened: AtomicU64,
    missed: AtomicU64,
    probes: AtomicU64,
    thaws: AtomicU64,
    park_nanos: AtomicU64,
    cutoff: AtomicU64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ParkStats {
    pub reads: u64,
    pub parks: u64,
    pub naps: u64,
    pub probes: u64,
    pub thaws: u64,
    pub park_nanos: u64,
}

fn shard_of_key(key: &Key) -> usize {
    match key {
        Key::Account(address) => shard_of(address) % PARK_SHARDS,
        Key::Slot(address, slot) => (shard_of(address) ^ (slot[0] as usize)) % PARK_SHARDS,
        Key::Code(hash) => (hash[0] as usize) % PARK_SHARDS,
        Key::Hash(number) => (*number as usize) % PARK_SHARDS,
    }
}

fn fetch<S: Source>(source: &mut S, key: &Key) -> Fetch<Value> {
    match key {
        Key::Account(address) => match source.account(address) {
            Fetch::Ready(value) => Fetch::Ready(Value::Account(value)),
            Fetch::Pending => Fetch::Pending,
        },
        Key::Slot(address, slot) => match source.storage(address, &U256(*slot)) {
            Fetch::Ready(value) => Fetch::Ready(Value::Slot(value)),
            Fetch::Pending => Fetch::Pending,
        },
        Key::Code(hash) => Fetch::Ready(Value::Code(source.code(hash))),
        Key::Hash(number) => Fetch::Ready(Value::Hash(source.block_hash(*number))),
    }
}

impl Parked {
    pub fn new() -> Parked {
        let mut shards: Vec<Mutex<Cells>> = Vec::with_capacity(PARK_SHARDS);
        let mut filled: Vec<Condvar> = Vec::with_capacity(PARK_SHARDS);
        let mut fills: Vec<AtomicU64> = Vec::with_capacity(PARK_SHARDS);
        let mut index: usize = 0;
        while index < PARK_SHARDS {
            shards.push(Mutex::new(Cells::new()));
            filled.push(Condvar::new());
            fills.push(AtomicU64::new(0));
            index += 1;
        }
        Parked {
            shards,
            filled,
            fills,
            queue: Mutex::new(Queue { keys: Vec::new(), left: 0, asleep: false }),
            ring: Condvar::new(),
            posted: AtomicU64::new(0),
            naps: AtomicU64::new(0),
            images: Mutex::new(Images { young: HashMap::default(), old: HashMap::default(), young_bytes: 0, budget: 512 << 20 }),
            reads: AtomicU64::new(0),
            parks: AtomicU64::new(0),
            probing: AtomicBool::new(false),
            patience: AtomicU32::new(u32::MAX),
            waits: AtomicU32::new(0),
            hastened: AtomicU64::new(0),
            missed: AtomicU64::new(0),
            probes: AtomicU64::new(0),
            thaws: AtomicU64::new(0),
            park_nanos: AtomicU64::new(0),
            cutoff: AtomicU64::new(0),
        }
    }

    pub fn stats(&self) -> ParkStats {
        ParkStats {
            reads: self.reads.load(Ordering::Relaxed),
            parks: self.parks.load(Ordering::Relaxed),
            naps: self.naps.load(Ordering::Relaxed),
            probes: self.probes.load(Ordering::Relaxed),
            thaws: self.thaws.load(Ordering::Relaxed),
            park_nanos: self.park_nanos.load(Ordering::Relaxed),
        }
    }

    pub fn clear(&self) {
        let mut index: usize = 0;
        while index < PARK_SHARDS {
            locked(&self.shards[index]).clear();
            index += 1;
        }
    }

    pub fn put_account(&self, address: &Address, value: Option<AccountInfo>) {
        let key = Key::Account(*address);
        locked(&self.shards[shard_of_key(&key)]).fill(Value::Account(Some(value)), &key);
    }

    pub fn put_slot(&self, address: &Address, slot: &U256, value: U256) {
        let key = Key::Slot(*address, slot.0);
        locked(&self.shards[shard_of_key(&key)]).fill(Value::Slot(Some(value)), &key);
    }

    pub fn probe(&self, on: bool) {
        self.probing.store(on, Ordering::Release);
        self.missed.store(0, Ordering::Release);
        if on {
            self.probes.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn set_patience(&self, rounds: u32) {
        self.patience.store(if rounds == 0 { u32::MAX } else { rounds }, Ordering::Release);
    }

    pub fn set_cutoff(&self, nanos: u64) {
        self.cutoff.store(nanos, Ordering::Release);
    }

    fn left_until_cutoff(&self) -> Option<u64> {
        let cutoff = self.cutoff.load(Ordering::Acquire);
        if cutoff == 0 {
            return None;
        }
        Some(cutoff.saturating_sub(sys::time::monotonic_nanos()))
    }

    pub fn set_waits(&self, waits: u32) {
        self.waits.store(waits, Ordering::Release);
    }

    fn hasten(&self, patience: &mut u32, counted: &mut bool) -> bool {
        if *patience == u32::MAX {
            return false;
        }
        if !*counted && *patience > 0 {
            *counted = true;
            *patience -= 1;
        }
        if *patience == 0 {
            self.hastened.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    pub fn hastened(&self) -> u64 {
        self.hastened.load(Ordering::Relaxed)
    }

    pub fn missed(&self) -> u64 {
        self.missed.load(Ordering::Acquire)
    }

    pub fn images(&self) -> usize {
        let images = locked(&self.images);
        images.young.len() + images.old.len()
    }

    fn image_of(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        let found = locked(&self.images).get(code_hash);
        if found.is_some() {
            self.thaws.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    fn publish_image(&self, code_hash: &B256, image: FrozenCode) {
        locked(&self.images).put(code_hash, Arc::new(image));
    }

    pub fn wake(&self) {
        let mut index: usize = 0;
        while index < PARK_SHARDS {
            let _guard = locked(&self.shards[index]);
            self.filled[index].notify_all();
            index += 1;
        }
    }

    fn get(&self, key: Key) -> Option<Value> {
        self.get_until(key, None)
    }

    fn get_until(&self, key: Key, stale: Option<(&AtomicU64, u64)>) -> Option<Value> {
        let mut unbounded = u32::MAX;
        self.get_within(key, stale, &mut unbounded)
    }

    fn get_within(&self, key: Key, stale: Option<(&AtomicU64, u64)>, patience: &mut u32) -> Option<Value> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let shard = shard_of_key(&key);
        let mut cells = locked(&self.shards[shard]);
        match cells.look(&key) {
            Look::Found(value) => return Some(value),
            Look::Waiting => {}
            Look::Absent => {
                cells.reserve(&key);
                self.post(key);
            }
        }
        if self.probing.load(Ordering::Acquire) {
            self.missed.fetch_add(1, Ordering::AcqRel);
            return None;
        }
        if self.left_until_cutoff() == Some(0) {
            return None;
        }
        let mut counted = false;
        if cells.deferred.contains(&key) && self.hasten(patience, &mut counted) {
            return None;
        }
        self.parks.fetch_add(1, Ordering::Relaxed);
        let seen = self.fills[shard].load(Ordering::Acquire);
        drop(cells);
        let began = sys::time::monotonic_nanos();
        let out = self.wait_parked(key, shard, stale, patience, counted, seen);
        self.park_nanos.fetch_add(sys::time::monotonic_nanos() - began, Ordering::Relaxed);
        out
    }

    fn wait_parked(&self, key: Key, shard: usize, stale: Option<(&AtomicU64, u64)>, patience: &mut u32, mut counted: bool, mut seen: u64) -> Option<Value> {
        let mut spins: u32 = 0;
        while spins < WORKER_SPIN {
            match stale {
                Some((head, number)) if head.load(Ordering::Acquire) >= number => return None,
                _ => {}
            }
            let now = self.fills[shard].load(Ordering::Acquire);
            if now != seen {
                seen = now;
                let cells = locked(&self.shards[shard]);
                match cells.look(&key) {
                    Look::Found(value) => return Some(value),
                    _ => {}
                }
                if cells.deferred.contains(&key) && self.hasten(patience, &mut counted) {
                    return None;
                }
            }
            std::hint::spin_loop();
            spins += 1;
            if spins & 63 == 0 && self.left_until_cutoff() == Some(0) {
                return None;
            }
        }
        self.naps.fetch_add(1, Ordering::Relaxed);
        let mut cells = locked(&self.shards[shard]);
        loop {
            match cells.look(&key) {
                Look::Found(value) => return Some(value),
                _ => {}
            }
            if cells.deferred.contains(&key) && self.hasten(patience, &mut counted) {
                return None;
            }
            match stale {
                Some((head, number)) if head.load(Ordering::Acquire) >= number => return None,
                _ => {}
            }
            let left = self.left_until_cutoff();
            if left == Some(0) {
                return None;
            }
            cells.waiters += 1;
            cells = match left {
                None => match self.filled[shard].wait(cells) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                },
                Some(nanos) => match self.filled[shard].wait_timeout(cells, std::time::Duration::from_nanos(nanos)) {
                    Ok((guard, _)) => guard,
                    Err(poisoned) => poisoned.into_inner().0,
                },
            };
            cells.waiters -= 1;
        }
    }

    fn defer(&self, key: &Key) {
        let shard = shard_of_key(key);
        let sleepers = {
            let mut cells = locked(&self.shards[shard]);
            cells.deferred.insert(*key);
            self.fills[shard].fetch_add(1, Ordering::Release);
            cells.waiters
        };
        if sleepers > 0 {
            self.filled[shard].notify_all();
        }
    }

    fn post(&self, key: Key) {
        let mut queue = locked(&self.queue);
        queue.keys.push(key);
        self.posted.fetch_add(1, Ordering::Release);
        if queue.asleep {
            self.ring.notify_one();
        }
    }

    fn peek(&self, key: &Key) -> Option<Value> {
        match locked(&self.shards[shard_of_key(key)]).look(key) {
            Look::Found(value) => Some(value),
            _ => None,
        }
    }

    fn fill(&self, key: &Key, value: Value) {
        let shard = shard_of_key(key);
        let sleepers = {
            let mut cells = locked(&self.shards[shard]);
            cells.fill(value, key);
            self.fills[shard].fetch_add(1, Ordering::Release);
            cells.waiters
        };
        if sleepers > 0 {
            self.filled[shard].notify_all();
        }
    }

    pub fn serve<S: Source>(&self, source: &RefCell<S>, workers: u32) {
        let drain = self.probing.load(Ordering::Acquire);
        let mut waiting: Vec<Key> = Vec::new();
        let mut fresh: Vec<Key> = Vec::new();
        let mut landed = false;
        loop {
            if waiting.len() == 0 {
                let seen = self.posted.load(Ordering::Acquire);
                let mut spins: u32 = 0;
                while spins < SERVE_SPIN && self.posted.load(Ordering::Acquire) == seen {
                    std::hint::spin_loop();
                    spins += 1;
                }
            }
            let gone = {
                let mut queue = locked(&self.queue);
                while queue.keys.len() == 0 && queue.left < workers && waiting.len() == 0 {
                    queue.asleep = true;
                    queue = match self.ring.wait(queue) {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    queue.asleep = false;
                }
                fresh.append(&mut queue.keys);
                queue.left >= workers
            };
            if gone && (!drain || (waiting.len() == 0 && fresh.len() == 0)) {
                waiting.append(&mut fresh);
                break;
            }
            let mut source = source.borrow_mut();
            let mut index: usize = 0;
            if landed {
                while index < waiting.len() {
                    match fetch(&mut *source, &waiting[index]) {
                        Fetch::Ready(value) => {
                            let key = waiting.swap_remove(index);
                            self.fill(&key, value);
                        }
                        Fetch::Pending => index += 1,
                    }
                }
            }
            index = 0;
            while index < fresh.len() {
                match fetch(&mut *source, &fresh[index]) {
                    Fetch::Ready(value) => self.fill(&fresh[index], value),
                    Fetch::Pending => {
                        self.defer(&fresh[index]);
                        waiting.push(fresh[index]);
                    }
                }
                index += 1;
            }
            fresh.clear();
            landed = false;
            if waiting.len() > 0 {
                landed = source.progress(false);
            }
        }
        let mut queue = locked(&self.queue);
        queue.keys.append(&mut waiting);
        queue.left = 0;
    }

    pub fn settled<'a, S: Source>(&'a self, source: &'a RefCell<S>) -> Settled<'a, S> {
        Settled { parked: self, source }
    }
}

impl StateReader for Parked {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.get(Key::Account(*address)) {
            Some(Value::Account(value)) => value,
            _ => None,
        }
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        match self.get(Key::Slot(*address, slot.0)) {
            Some(Value::Slot(value)) => value,
            _ => None,
        }
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        match self.get(Key::Code(*code_hash)) {
            Some(Value::Code(value)) => value,
            _ => None,
        }
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        match self.get(Key::Hash(number)) {
            Some(Value::Hash(value)) => value,
            _ => None,
        }
    }

    fn patience(&self) -> u32 {
        self.patience.load(Ordering::Acquire)
    }

    fn waits(&self) -> u32 {
        self.waits.load(Ordering::Acquire)
    }

    fn probing(&self) -> bool {
        self.probing.load(Ordering::Acquire)
    }

    fn account_within(&self, address: &Address, patience: &mut u32) -> Option<Option<AccountInfo>> {
        match self.get_within(Key::Account(*address), None, patience) {
            Some(Value::Account(value)) => value,
            _ => None,
        }
    }

    fn storage_within(&self, address: &Address, slot: &U256, patience: &mut u32) -> Option<U256> {
        match self.get_within(Key::Slot(*address, slot.0), None, patience) {
            Some(Value::Slot(value)) => value,
            _ => None,
        }
    }

    fn leave(&self) {
        let mut queue = locked(&self.queue);
        queue.left += 1;
        self.posted.fetch_add(1, Ordering::Release);
        if queue.asleep {
            self.ring.notify_one();
        }
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.image_of(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.publish_image(code_hash, image);
    }
}

pub struct Warm<'a> {
    parked: &'a Parked,
    head: &'a AtomicU64,
    number: u64,
}

impl<'a> Warm<'a> {
    pub fn new(parked: &'a Parked, head: &'a AtomicU64, number: u64) -> Warm<'a> {
        Warm { parked, head, number }
    }

    fn get(&self, key: Key) -> Option<Value> {
        if self.head.load(Ordering::Acquire) >= self.number {
            return None;
        }
        self.parked.get_until(key, Some((self.head, self.number)))
    }
}

impl<'a> StateReader for Warm<'a> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.get(Key::Account(*address)) {
            Some(Value::Account(value)) => value,
            _ => None,
        }
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        match self.get(Key::Slot(*address, slot.0)) {
            Some(Value::Slot(value)) => value,
            _ => None,
        }
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        match self.get(Key::Code(*code_hash)) {
            Some(Value::Code(value)) => value,
            _ => None,
        }
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        match self.get(Key::Hash(number)) {
            Some(Value::Hash(value)) => value,
            _ => None,
        }
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.parked.image_of(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.parked.publish_image(code_hash, image);
    }
}

pub struct Server<'a, S> {
    pub parked: &'a Parked,
    pub source: &'a RefCell<S>,
}

impl<'a, S: Source> Serve for Server<'a, S> {
    fn serve(&mut self, workers: u32) {
        self.parked.serve(self.source, workers);
    }

    fn probe(&mut self, on: bool) {
        self.parked.probe(on);
    }

    fn missed(&mut self) -> u64 {
        self.parked.missed()
    }
}

pub struct Settled<'a, S> {
    parked: &'a Parked,
    source: &'a RefCell<S>,
}

impl<'a, S: Source> Settled<'a, S> {
    fn get(&self, key: Key) -> Value {
        match self.parked.peek(&key) {
            Some(value) => return value,
            None => {}
        }
        let mut source = self.source.borrow_mut();
        loop {
            match fetch(&mut *source, &key) {
                Fetch::Ready(value) => {
                    self.parked.fill(&key, value.clone());
                    return value;
                }
                Fetch::Pending => {
                    let _ = source.progress(true);
                }
            }
        }
    }
}

impl<'a, S: Source> StateReader for Settled<'a, S> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.get(Key::Account(*address)) {
            Value::Account(value) => value,
            _ => None,
        }
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        match self.get(Key::Slot(*address, slot.0)) {
            Value::Slot(value) => value,
            _ => None,
        }
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        match self.get(Key::Code(*code_hash)) {
            Value::Code(value) => value,
            _ => None,
        }
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        match self.get(Key::Hash(number)) {
            Value::Hash(value) => value,
            _ => None,
        }
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.parked.image_of(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.parked.publish_image(code_hash, image);
    }
}
