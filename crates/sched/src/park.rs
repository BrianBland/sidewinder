use std::cell::RefCell;
use keyed::HashMap;
use keyed::HashSet;
use std::collections::VecDeque;
use std::sync::atomic::fence;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::Weak;

use evm::AccountInfo;
use evm::Address;
use evm::FrozenCode;
use evm::Vision;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::AccountWrite;
use executor::BlockInput;
use executor::Changes;
use executor::Senders;
use executor::Speculation;
use u256::U256;

use crate::climbers::Climbers;
use crate::engine::Serve;
use crate::outrider::Habits;
use crate::scouts::Mission;
use crate::shared::locked;
use crate::shared::shard_of;
use crate::solo::Habit;
use crate::state::StateReader;
use crate::state::Wait;

const PARK_SHARDS: usize = 64;
const LOAN_STRIPES: usize = 8;
const IMAGE_SHARDS: usize = 16;
const IMAGE_BYTES: usize = 512 << 20;
const WORKER_SPIN: u32 = 1 << 12;
const ASK_AGAIN_NANOS: u64 = 1_000_000_000;
const SERVE_SPIN: u32 = 1 << 12;
const SETTLE_SPIN: u32 = 1 << 5;
const SETTLE_SLICE: usize = 8;
const AHEAD_SPIN: u32 = 1 << 9;
pub(crate) const HINT_CREDIT: i64 = 2048;
const KEYS_EACH: usize = 4;
const FOLLOW_LIMIT: u32 = 4;
const HINT_SLICE: usize = 4;

pub enum Fetch<T> {
    Ready(T),
    Pending(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sight<T> {
    Held(T),
    Away,
}

pub trait Lens: Send + Sync {
    fn account(&self, stripe: usize, address: &Address) -> Sight<Option<AccountInfo>>;
    fn storage(&self, stripe: usize, address: &Address, slot: &U256) -> Sight<U256>;
}

#[repr(align(64))]
pub(crate) struct Loan {
    lens: Arc<dyn Lens>,
}

fn read_lens(lens: &dyn Lens, shard: usize, key: &Key) -> Option<Value> {
    match key {
        Key::Account(address) => match lens.account(shard, address) {
            Sight::Held(value) => Some(Value::Account(Some(value))),
            Sight::Away => None,
        },
        Key::Slot(address, slot) => match lens.storage(shard, address, &U256(*slot)) {
            Sight::Held(value) => Some(Value::Slot(Some(value))),
            Sight::Away => None,
        },
        _ => None,
    }
}

pub type Touch = ([u8; 32], Option<[u8; 32]>);

fn touches_of(writes: &[AccountWrite], touches: &mut Vec<Touch>) {
    for write in writes {
        let key = keccak::keccak256(&write.address);
        touches.push((key, None));
        touches.extend(write.storage.iter().map(|slot| (key, Some(keccak::keccak256(&slot.key.to_be_bytes())))));
    }
}

pub fn root_touches(speculation: &Speculation, touches: &mut Vec<Touch>) {
    touches_of(speculation.writes.as_slice(), touches);
    touches.extend(speculation.credits.iter().map(|(address, _)| (keccak::keccak256(address), None)));
    touches.extend(speculation.deltas.iter().map(|delta| (keccak::keccak256(&delta.address), Some(keccak::keccak256(&delta.key.to_be_bytes())))));
}

pub trait Source {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>>;
    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>>;
    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>>;
    fn block_hash(&mut self, number: u64) -> Option<B256>;
    fn progress(&mut self, wait: bool) -> bool;

    fn landed(&mut self, _tokens: &mut Vec<u64>) -> bool {
        false
    }

    fn chores(&mut self) -> bool {
        false
    }

    fn heeds_writes(&self) -> bool {
        false
    }

    fn written(&mut self, _touches: &mut Vec<Touch>) {}

    fn lend(&mut self) -> Option<Arc<dyn Lens>> {
        None
    }

    fn starving(&mut self) -> bool {
        false
    }

    fn recall(&mut self) {}
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Key {
    Account(Address),
    Slot(Address, [u64; 4]),
    Code(B256),
    Hash(u64),
}

#[derive(Clone)]
pub(crate) enum Value {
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
    hinted: HashMap<Key, bool>,
    waiters: u32,
    used: bool,
    lens: Option<Arc<dyn Lens>>,
}

enum Look {
    Found(Value),
    Waiting,
    Absent,
    Away,
}

impl Cells {
    fn new() -> Cells {
        Cells { accounts: HashMap::default(), slots: HashMap::default(), codes: HashMap::default(), hashes: HashMap::default(), deferred: HashSet::default(), hinted: HashMap::default(), waiters: 0, used: false, lens: None }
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

    fn resolve(&mut self, shard: usize, key: &Key) -> Look {
        match self.look(key) {
            Look::Absent => self.consult(shard, key),
            seen => seen,
        }
    }

    fn consult(&mut self, shard: usize, key: &Key) -> Look {
        let lens = match &self.lens {
            Some(lens) => lens,
            None => return Look::Absent,
        };
        let value = match read_lens(&**lens, shard, key) {
            Some(value) => value,
            None if matches!(key, Key::Hash(_)) => return Look::Absent,
            None => return Look::Away,
        };
        self.fill(value.clone(), key);
        Look::Found(value)
    }

    fn reserve(&mut self, key: &Key) {
        self.used = true;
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
        self.used = true;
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

    fn forget(&mut self, key: &Key) {
        self.deferred.remove(key);
        match key {
            Key::Account(address) => {
                self.accounts.remove(address);
            }
            Key::Slot(address, slot) => {
                self.slots.remove(&(*address, *slot));
            }
            Key::Code(hash) => {
                self.codes.remove(hash);
            }
            Key::Hash(number) => {
                self.hashes.remove(number);
            }
        }
    }

    fn clear(&mut self) {
        if !self.used {
            return;
        }
        let hinted = &self.hinted;
        self.accounts.retain(|address, cell| cell.is_none() && !hinted.contains_key(&Key::Account(*address)));
        self.slots.retain(|(address, slot), cell| cell.is_none() && !hinted.contains_key(&Key::Slot(*address, *slot)));
        self.codes.retain(|hash, cell| cell.is_none() && !hinted.contains_key(&Key::Code(*hash)));
        self.hashes.retain(|_, cell| cell.is_none());
        self.deferred.retain(|key| !hinted.contains_key(key));
        self.hinted.clear();
        self.used = self.accounts.len() + self.slots.len() + self.codes.len() + self.hashes.len() != 0;
    }
}

struct Charged {
    code: Arc<FrozenCode>,
    bytes: usize,
}

struct Images {
    young: HashMap<B256, Charged>,
    old: HashMap<B256, Charged>,
    young_bytes: usize,
    budget: usize,
}

impl Images {
    fn peek(&self, code_hash: &B256) -> Option<&Arc<FrozenCode>> {
        match self.young.get(code_hash) {
            Some(image) => Some(&image.code),
            None => self.old.get(code_hash).map(|image| &image.code),
        }
    }

    fn get(&mut self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        let code = match self.young.get_mut(code_hash) {
            Some(image) => {
                let bytes = image.code.bytes();
                self.young_bytes = self.young_bytes - image.bytes + bytes;
                image.bytes = bytes;
                Arc::clone(&image.code)
            }
            None => {
                let promoted = self.old.remove(code_hash)?.code;
                self.put(code_hash, Arc::clone(&promoted));
                return Some(promoted);
            }
        };
        self.age();
        Some(code)
    }

    fn put(&mut self, code_hash: &B256, code: Arc<FrozenCode>) {
        if self.budget == 0 {
            return;
        }
        let bytes = code.bytes();
        self.young_bytes += bytes;
        if let Some(replaced) = self.young.insert(*code_hash, Charged { code, bytes }) {
            self.young_bytes -= replaced.bytes;
        }
        self.age();
    }

    fn age(&mut self) {
        if self.young_bytes > self.budget / 2 {
            self.old = std::mem::replace(&mut self.young, HashMap::default());
            self.young_bytes = 0;
        }
    }
}

struct Queue {
    keys: Vec<Key>,
    hints: Vec<Key>,
    left: u32,
    asleep: bool,
    nudged: bool,
}

pub struct Parked {
    loans: Mutex<Vec<Arc<Loan>>>,
    lending: AtomicBool,
    reader: AtomicU32,
    shards: Vec<Mutex<Cells>>,
    filled: Vec<Condvar>,
    fills: Vec<AtomicU64>,
    queue: Mutex<Queue>,
    ring: Condvar,
    resting: AtomicBool,
    habit: Mutex<Habit>,
    climbers: Mutex<Climbers>,
    posted: AtomicU64,
    naps: AtomicU64,
    repeats: AtomicU64,
    images: Vec<Mutex<Images>>,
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
    ahead: AtomicBool,
    scouts: AtomicBool,
    heeding: AtomicBool,
    touches: Mutex<Vec<Touch>>,
    unhashed: Mutex<Vec<(Address, Option<U256>)>>,
    ahead_runs: AtomicU64,
    ahead_work: AtomicU64,
    ahead_guesses: AtomicU64,
    ahead_ended: AtomicU64,
    hint_credit: AtomicI64,
    hints_posted: AtomicU64,
    hints_used: AtomicU64,
    cold_hints_posted: AtomicU64,
    cold_hints_used: AtomicU64,
    pub(crate) habits: Habits,
    rides: AtomicU64,
    ride_nanos: AtomicU64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AheadStats {
    pub runs: u64,
    pub work: u64,
    pub guesses: u64,
    pub ended: u64,
    pub posted: u64,
    pub used: u64,
    pub cold_posted: u64,
    pub cold_used: u64,
}

impl AheadStats {
    pub fn none() -> AheadStats {
        AheadStats { runs: 0, work: 0, guesses: 0, ended: 0, posted: 0, used: 0, cold_posted: 0, cold_used: 0 }
    }

    pub fn since(&self, before: &AheadStats) -> AheadStats {
        AheadStats {
            runs: self.runs - before.runs,
            work: self.work - before.work,
            guesses: self.guesses - before.guesses,
            ended: self.ended - before.ended,
            posted: self.posted - before.posted,
            used: self.used - before.used,
            cold_posted: self.cold_posted - before.cold_posted,
            cold_used: self.cold_used - before.cold_used,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ParkStats {
    pub reads: u64,
    pub parks: u64,
    pub naps: u64,
    pub repeats: u64,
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

fn state_key(address: &Address, slot: Option<&U256>) -> Key {
    match slot {
        Some(slot) => Key::Slot(*address, slot.0),
        None => Key::Account(*address),
    }
}

fn fetch<S: Source>(source: &mut S, key: &Key) -> Fetch<Value> {
    match key {
        Key::Account(address) => match source.account(address) {
            Fetch::Ready(value) => Fetch::Ready(Value::Account(value)),
            Fetch::Pending(token) => Fetch::Pending(token),
        },
        Key::Slot(address, slot) => match source.storage(address, &U256(*slot)) {
            Fetch::Ready(value) => Fetch::Ready(Value::Slot(value)),
            Fetch::Pending(token) => Fetch::Pending(token),
        },
        Key::Code(hash) => match source.code(hash) {
            Fetch::Ready(value) => Fetch::Ready(Value::Code(value)),
            Fetch::Pending(token) => Fetch::Pending(token),
        },
        Key::Hash(number) => Fetch::Ready(Value::Hash(source.block_hash(*number))),
    }
}

fn named_keys(transactions: &[&[u8]], senders: Senders, mut each: impl FnMut(Key)) {
    for (index, raw) in transactions.iter().enumerate() {
        if let Some(sender) = senders.get(index) {
            each(Key::Account(sender));
        }
        let Ok(tx) = types::decode(raw) else { continue };
        if let Some(to) = tx.to {
            each(Key::Account(to));
        }
        let mut listed = tx.access_list();
        while let Some(entry) = listed.next() {
            each(Key::Account(entry.address));
            for slot in 0..entry.storage_key_count() {
                each(Key::Slot(entry.address, U256::from_be_bytes(&entry.storage_key(slot)).0));
            }
        }
    }
}

fn passed(stale: Option<(&AtomicU64, u64)>, mission: Option<&Mission>) -> bool {
    stale.is_some_and(|(head, number)| head.load(Ordering::Acquire) >= number) || mission.is_some_and(Mission::over)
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
            loans: Mutex::new(Vec::new()),
            lending: AtomicBool::new(false),
            reader: AtomicU32::new(0),
            shards,
            filled,
            fills,
            queue: Mutex::new(Queue { keys: Vec::new(), hints: Vec::new(), left: 0, asleep: false, nudged: false }),
            ring: Condvar::new(),
            resting: AtomicBool::new(false),
            habit: Mutex::new(Habit::new()),
            climbers: Mutex::new(Climbers::new()),
            posted: AtomicU64::new(0),
            naps: AtomicU64::new(0),
            repeats: AtomicU64::new(0),
            images: (0..IMAGE_SHARDS).map(|_| Mutex::new(Images { young: HashMap::default(), old: HashMap::default(), young_bytes: 0, budget: IMAGE_BYTES / IMAGE_SHARDS })).collect(),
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
            scouts: AtomicBool::new(false),
            ahead: AtomicBool::new(false),
            heeding: AtomicBool::new(false),
            touches: Mutex::new(Vec::new()),
            unhashed: Mutex::new(Vec::new()),
            ahead_runs: AtomicU64::new(0),
            ahead_work: AtomicU64::new(0),
            ahead_guesses: AtomicU64::new(0),
            ahead_ended: AtomicU64::new(0),
            hint_credit: AtomicI64::new(HINT_CREDIT),
            hints_posted: AtomicU64::new(0),
            hints_used: AtomicU64::new(0),
            cold_hints_posted: AtomicU64::new(0),
            cold_hints_used: AtomicU64::new(0),
            habits: Habits::new(),
            rides: AtomicU64::new(0),
            ride_nanos: AtomicU64::new(0),
        }
    }

    pub(crate) fn rode(&self, waited: u64) {
        self.rides.fetch_add(1, Ordering::Relaxed);
        self.ride_nanos.fetch_add(waited, Ordering::Relaxed);
    }

    pub fn rides(&self) -> (u64, u64) {
        (self.rides.load(Ordering::Relaxed), self.ride_nanos.load(Ordering::Relaxed))
    }

    pub fn stats(&self) -> ParkStats {
        ParkStats {
            reads: self.reads.load(Ordering::Relaxed),
            parks: self.parks.load(Ordering::Relaxed),
            naps: self.naps.load(Ordering::Relaxed),
            repeats: self.repeats.load(Ordering::Relaxed),
            probes: self.probes.load(Ordering::Relaxed),
            thaws: self.thaws.load(Ordering::Relaxed),
            park_nanos: self.park_nanos.load(Ordering::Relaxed),
        }
    }

    pub fn ahead_stats(&self) -> AheadStats {
        AheadStats {
            runs: self.ahead_runs.load(Ordering::Relaxed),
            work: self.ahead_work.load(Ordering::Relaxed),
            guesses: self.ahead_guesses.load(Ordering::Relaxed),
            ended: self.ahead_ended.load(Ordering::Relaxed),
            posted: self.hints_posted.load(Ordering::Relaxed),
            used: self.hints_used.load(Ordering::Relaxed),
            cold_posted: self.cold_hints_posted.load(Ordering::Relaxed),
            cold_used: self.cold_hints_used.load(Ordering::Relaxed),
        }
    }

    pub fn set_ahead(&self, on: bool) {
        self.ahead.store(on, Ordering::Release);
    }

    pub fn set_scouts(&self, on: bool) {
        self.scouts.store(on, Ordering::Release);
    }

    fn claim(&self, cells: &mut Cells, key: &Key) -> bool {
        if cells.hinted.len() == 0 {
            return false;
        }
        match cells.hinted.remove(key) {
            Some(cold) => {
                self.hints_used.fetch_add(1, Ordering::Relaxed);
                self.hint_credit.fetch_add(1, Ordering::Relaxed);
                if cold {
                    self.cold_hints_used.fetch_add(1, Ordering::Relaxed);
                }
                true
            }
            None => false,
        }
    }

    fn stall(&self, key: Key) -> Option<u64> {
        if self.probing.load(Ordering::Acquire) || self.left_until_cutoff() == Some(0) {
            return None;
        }
        let shard = shard_of_key(&key);
        let mut cells = locked(&self.shards[shard]);
        match cells.resolve(shard, &key) {
            Look::Found(_) => return None,
            Look::Waiting => {
                if self.claim(&mut cells, &key) {
                    self.post(key);
                }
            }
            Look::Absent => {
                cells.reserve(&key);
                self.post(key);
            }
            Look::Away => {
                cells.reserve(&key);
                cells.deferred.insert(key);
                self.post(key);
            }
        }
        self.settle(&key, shard, cells)
    }

    fn settle(&self, key: &Key, shard: usize, cells: std::sync::MutexGuard<'_, Cells>) -> Option<u64> {
        let mut seen = self.fills[shard].load(Ordering::Acquire);
        if cells.deferred.contains(key) {
            return Some(seen);
        }
        drop(cells);
        let mut spins: u32 = 0;
        while spins < AHEAD_SPIN {
            let now = self.fills[shard].load(Ordering::Acquire);
            if now != seen {
                seen = now;
                let cells = locked(&self.shards[shard]);
                match cells.look(key) {
                    Look::Found(_) => return None,
                    _ => {}
                }
                if cells.deferred.contains(key) {
                    return Some(seen);
                }
            }
            std::hint::spin_loop();
            spins += 1;
        }
        Some(seen)
    }

    fn arrived(&self, key: &Key, ticket: &mut u64) -> bool {
        let shard = shard_of_key(key);
        let now = self.fills[shard].load(Ordering::Acquire);
        if now == *ticket {
            return false;
        }
        *ticket = now;
        match locked(&self.shards[shard]).look(key) {
            Look::Waiting => false,
            _ => true,
        }
    }

    fn glimpse(&self, key: Key) -> Option<Value> {
        let shard = shard_of_key(&key);
        let mut cells = locked(&self.shards[shard]);
        let seen = match cells.look(&key) {
            Look::Found(value) => return Some(value),
            Look::Absent => cells.consult(shard, &key),
            seen => seen,
        };
        match seen {
            Look::Found(value) => {
                drop(cells);
                self.foretell(&value);
                return Some(value);
            }
            Look::Waiting => {}
            Look::Absent => {
                if !self.suggest(&mut cells, key) {
                    return None;
                }
            }
            Look::Away => {
                if self.suggest(&mut cells, key) {
                    self.chill(&mut cells, &key);
                }
                return None;
            }
        }
        match self.settle(&key, shard, cells) {
            Some(_) => None,
            None => self.peek(&key),
        }
    }

    fn unclaimed(&self, key: &Key) -> bool {
        locked(&self.shards[shard_of_key(key)]).hinted.contains_key(key)
    }

    fn suggest(&self, cells: &mut Cells, key: Key) -> bool {
        if self.hint_credit.fetch_sub(1, Ordering::Relaxed) <= 0 {
            self.hint_credit.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        cells.reserve(&key);
        cells.hinted.insert(key, false);
        cells.used = true;
        self.hints_posted.fetch_add(1, Ordering::Relaxed);
        self.hint(key);
        true
    }

    fn fill_hint(&self, key: &Key, value: Value) {
        self.fill(key, value.clone());
        self.foretell(&value);
    }

    fn follow_up(&self, value: &Value) -> Option<Key> {
        match value {
            Value::Account(Some(Some(info))) if info.code_hash != KECCAK_EMPTY => {
                match locked(self.images_of(&info.code_hash)).peek(&info.code_hash) {
                    Some(image) => image.delegation_target().map(Key::Account),
                    None => Some(Key::Code(info.code_hash)),
                }
            }
            Value::Code(Some(code)) => evm::delegation_of(code.as_slice()).map(Key::Account),
            _ => None,
        }
    }

    fn foretell(&self, value: &Value) {
        if let Some(key) = self.follow_up(value) {
            self.pursue(key);
        }
    }

    fn pursue(&self, key: Key) {
        let mut next = Some(key);
        let mut hops: u32 = 0;
        while let Some(key) = next {
            next = None;
            hops += 1;
            let shard = shard_of_key(&key);
            let mut cells = locked(&self.shards[shard]);
            match cells.look(&key) {
                Look::Absent => {}
                _ => return,
            }
            match cells.consult(shard, &key) {
                Look::Absent => {
                    let _ = self.suggest(&mut cells, key);
                }
                Look::Away => {
                    if self.suggest(&mut cells, key) {
                        self.chill(&mut cells, &key);
                    }
                }
                Look::Found(value) => {
                    drop(cells);
                    if hops < FOLLOW_LIMIT {
                        next = self.follow_up(&value);
                    }
                }
                Look::Waiting => {}
            }
        }
    }

    pub(crate) fn foresee(&self, blocks: &[BlockInput]) {
        if !self.ahead() {
            return;
        }
        let transactions: usize = blocks.iter().map(|block| block.transactions.len()).sum();
        self.hint_credit.store(HINT_CREDIT + (transactions * KEYS_EACH) as i64, Ordering::Relaxed);
        for block in blocks {
            named_keys(block.transactions, block.senders, |key| self.pursue(key));
        }
    }

    pub fn expect<S: Source>(&self, source: &RefCell<S>, transactions: &[&[u8]], senders: Senders) {
        if !self.ahead() {
            return;
        }
        let mut source = source.borrow_mut();
        named_keys(transactions, senders, |key| self.request(&mut *source, key));
        let _ = source.progress(false);
    }

    pub fn ask_for<'n, S: Source>(
        &self,
        source: &RefCell<S>,
        accounts: impl Iterator<Item = &'n Address>,
        slots: impl Iterator<Item = (&'n Address, &'n U256)>,
    ) {
        let mut source = source.borrow_mut();
        for address in accounts {
            self.request(&mut *source, Key::Account(*address));
        }
        for (address, slot) in slots {
            self.request(&mut *source, Key::Slot(*address, slot.0));
        }
        let _ = source.progress(false);
    }

    fn request<S: Source>(&self, source: &mut S, key: Key) {
        let mut next = Some(key);
        let mut hops: u32 = 0;
        while let Some(key) = next {
            next = None;
            hops += 1;
            let shard = shard_of_key(&key);
            match locked(&self.shards[shard]).look(&key) {
                Look::Absent => {}
                _ => return,
            }
            match fetch(source, &key) {
                Fetch::Ready(value) => {
                    if hops < FOLLOW_LIMIT {
                        next = self.follow_up(&value);
                    }
                    self.fill(&key, value);
                }
                Fetch::Pending(_) => {
                    let mut cells = locked(&self.shards[shard]);
                    if self.suggest(&mut cells, key) {
                        self.chill(&mut cells, &key);
                    }
                }
            }
        }
    }

    fn abandon(&self, key: &Key) {
        let mut cells = locked(&self.shards[shard_of_key(key)]);
        if cells.hinted.remove(key).is_some() {
            match cells.look(key) {
                Look::Waiting => cells.forget(key),
                _ => {}
            }
        }
    }

    pub fn clear(&self) {
        let mut index: usize = 0;
        while index < PARK_SHARDS {
            locked(&self.shards[index]).clear();
            index += 1;
        }
        self.hint_credit.store(HINT_CREDIT, Ordering::Relaxed);
        self.cutoff.store(0, Ordering::Release);
    }

    pub(crate) fn put_hash(&self, number: u64, hash: B256) {
        let key = Key::Hash(number);
        self.fill(&key, Value::Hash(Some(hash)));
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
        self.images.iter().map(|images| locked(images)).map(|images| images.young.len() + images.old.len()).sum()
    }

    fn images_of(&self, code_hash: &B256) -> &Mutex<Images> {
        &self.images[code_hash[0] as usize % IMAGE_SHARDS]
    }

    fn image_of(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        let found = locked(self.images_of(code_hash)).get(code_hash);
        if found.is_some() {
            self.thaws.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    fn publish_image(&self, code_hash: &B256, image: FrozenCode) {
        locked(self.images_of(code_hash)).put(code_hash, Arc::new(image));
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
        self.get_within(key, stale, &mut Wait::patient())
    }

    fn ask(&self, cells: &mut Cells, shard: usize, key: Key) -> Option<Value> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let claimed = self.claim(cells, &key);
        match cells.resolve(shard, &key) {
            Look::Found(value) => return Some(value),
            Look::Waiting => {
                if claimed {
                    self.post(key);
                }
            }
            Look::Absent => {
                cells.reserve(&key);
                self.post(key);
            }
            Look::Away => {
                cells.reserve(&key);
                cells.deferred.insert(key);
                self.post(key);
            }
        }
        None
    }

    pub(crate) fn resident(&self, key: &Key, wait: &mut Wait) -> Option<Value> {
        if !self.lending.load(Ordering::Acquire) {
            return None;
        }
        let shard = shard_of_key(key);
        if let Some(loan) = wait.loan.as_ref().and_then(Weak::upgrade) {
            return read_lens(&*loan.lens, shard, key);
        }
        let loans = locked(&self.loans);
        if loans.is_empty() {
            return None;
        }
        let index = self.reader.fetch_add(1, Ordering::Relaxed) as usize % loans.len();
        let loan = Arc::clone(&loans[index]);
        drop(loans);
        wait.loan = Some(Arc::downgrade(&loan));
        read_lens(&*loan.lens, shard, key)
    }

    pub(crate) fn get_within(&self, key: Key, stale: Option<(&AtomicU64, u64)>, wait: &mut Wait) -> Option<Value> {
        if stale.is_none() && matches!(key, Key::Account(_) | Key::Slot(_, _)) {
            if let Some(value) = self.resident(&key, wait) {
                return Some(value);
            }
        }
        if wait.checking {
            return self.peek(&key);
        }
        let mission = wait.mission.as_deref();
        if wait.absent || mission.is_some_and(Mission::over) {
            return None;
        }
        let shard = shard_of_key(&key);
        let mut cells = locked(&self.shards[shard]);
        match self.ask(&mut cells, shard, key) {
            Some(value) => return Some(value),
            None => {}
        }
        if self.probing.load(Ordering::Acquire) {
            self.missed.fetch_add(1, Ordering::AcqRel);
            return None;
        }
        if self.left_until_cutoff() == Some(0) {
            return None;
        }
        if wait.flits {
            wait.absent = true;
            return None;
        }
        let mut counted = false;
        if cells.deferred.contains(&key) && self.hasten(&mut wait.patience, &mut counted) {
            return None;
        }
        self.parks.fetch_add(1, Ordering::Relaxed);
        let seen = self.fills[shard].load(Ordering::Acquire);
        drop(cells);
        let began = sys::time::monotonic_nanos();
        let out = self.wait_parked(key, shard, stale, mission, &mut wait.patience, counted, seen);
        let spent = sys::time::monotonic_nanos() - began;
        wait.nanos += spent;
        self.park_nanos.fetch_add(spent, Ordering::Relaxed);
        out
    }

    fn wait_parked(&self, key: Key, shard: usize, stale: Option<(&AtomicU64, u64)>, mission: Option<&Mission>, patience: &mut u32, mut counted: bool, mut seen: u64) -> Option<Value> {
        let mut spins: u32 = 0;
        while spins < WORKER_SPIN {
            if passed(stale, mission) {
                return None;
            }
            let now = self.fills[shard].load(Ordering::Acquire);
            if now != seen {
                seen = now;
                let mut cells = locked(&self.shards[shard]);
                match cells.look(&key) {
                    Look::Found(value) => return Some(value),
                    Look::Absent => {
                        cells.reserve(&key);
                        self.post(key);
                    }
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
                Look::Absent => {
                    cells.reserve(&key);
                    self.post(key);
                }
                _ => {}
            }
            if cells.deferred.contains(&key) && self.hasten(patience, &mut counted) {
                return None;
            }
            if passed(stale, mission) {
                return None;
            }
            let left = self.left_until_cutoff();
            if left == Some(0) {
                return None;
            }
            cells.waiters += 1;
            let (held, waited) = match self.filled[shard].wait_timeout(cells, std::time::Duration::from_nanos(left.unwrap_or(ASK_AGAIN_NANOS))) {
                Ok(woken) => woken,
                Err(poisoned) => poisoned.into_inner(),
            };
            cells = held;
            cells.waiters -= 1;
            if waited.timed_out() && left.is_none() && stale.is_none() && matches!(cells.look(&key), Look::Waiting) {
                self.repeats.fetch_add(1, Ordering::Relaxed);
                self.post(key);
            }
        }
    }

    fn chill(&self, cells: &mut Cells, key: &Key) {
        cells.deferred.insert(*key);
        match cells.hinted.get_mut(key) {
            Some(cold) => {
                if !*cold {
                    *cold = true;
                    self.cold_hints_posted.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => {}
        }
    }

    fn defer(&self, key: &Key) {
        let shard = shard_of_key(key);
        let sleepers = {
            let mut cells = locked(&self.shards[shard]);
            self.chill(&mut cells, key);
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

    pub fn nudge(&self) {
        let mut queue = locked(&self.queue);
        queue.nudged = true;
        self.posted.fetch_add(1, Ordering::Release);
        if queue.asleep {
            self.ring.notify_one();
        }
    }

    fn hint(&self, key: Key) {
        let mut queue = locked(&self.queue);
        queue.hints.push(key);
        self.posted.fetch_add(1, Ordering::Release);
        if queue.asleep {
            self.ring.notify_one();
        }
    }

    fn overhear(&self, key: &Key) -> Option<Value> {
        match self.shards[shard_of_key(key)].try_lock().ok()?.look(key) {
            Look::Found(value) => Some(value),
            _ => None,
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
            match cells.look(key) {
                Look::Found(_) => {}
                _ => cells.fill(value, key),
            }
            self.fills[shard].fetch_add(1, Ordering::Release);
            cells.waiters
        };
        if sleepers > 0 {
            self.filled[shard].notify_all();
        }
    }

    pub fn serve<S: Source>(&self, source: &RefCell<S>, workers: u32, idle: &mut dyn FnMut(bool) -> bool) {
        let drain = self.probing.load(Ordering::Acquire);
        let mut waiting: Vec<(Key, u64)> = Vec::new();
        let mut hopeful: Vec<(Key, u64)> = Vec::new();
        let mut fresh: Vec<Key> = Vec::new();
        let mut hints: VecDeque<Key> = VecDeque::new();
        let mut arrived: Vec<u64> = Vec::new();
        let mut landed = false;
        let mut chores = false;
        let mut seen = u64::MAX;
        self.lend(&mut *source.borrow_mut());
        self.heeding.store(source.borrow().heeds_writes(), Ordering::Release);
        loop {
            let rest = waiting.len() == 0 && hopeful.len() == 0 && hints.len() == 0 && !chores;
            let mut calm = rest;
            if rest {
                let mut spins: u32 = 0;
                while spins < SERVE_SPIN && self.posted.load(Ordering::Acquire) == seen {
                    if spins % SETTLE_SPIN == 0 && idle(true) {
                        spins = 0;
                        continue;
                    }
                    std::hint::spin_loop();
                    spins += 1;
                }
                self.resting.store(true, Ordering::Relaxed);
                fence(Ordering::SeqCst);
                calm = self.posted.load(Ordering::Acquire) == seen;
                if calm && idle(true) {
                    self.resting.store(false, Ordering::Relaxed);
                    continue;
                }
            }
            let gone = {
                let mut queue = locked(&self.queue);
                while calm && !queue.nudged && queue.keys.len() == 0 && queue.hints.len() == 0 && queue.left < workers {
                    queue.asleep = true;
                    queue = match self.ring.wait(queue) {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    queue.asleep = false;
                }
                self.resting.store(false, Ordering::Relaxed);
                queue.nudged = false;
                seen = self.posted.load(Ordering::Acquire);
                fresh.append(&mut queue.keys);
                hints.extend(queue.hints.drain(..));
                queue.left >= workers
            };
            if gone && (!drain || (waiting.len() == 0 && fresh.len() == 0)) {
                while idle(true) {}
                break;
            }
            let _ = (0..SETTLE_SLICE).all(|_| idle(false));
            let mut source = source.borrow_mut();
            if landed {
                arrived.clear();
                let known = source.landed(&mut arrived) && arrived.len() > 0;
                let due = |token: u64| !known || token == 0 || arrived.contains(&token);
                self.revisit(&mut *source, &mut waiting, &due, false);
                self.revisit(&mut *source, &mut hopeful, &due, true);
            }
            for key in fresh.drain(..) {
                match fetch(&mut *source, &key) {
                    Fetch::Ready(value) => self.fill(&key, value),
                    Fetch::Pending(token) => {
                        self.defer(&key);
                        waiting.push((key, token));
                    }
                }
            }
            if source.starving() {
                self.recall(&mut *source);
                self.lend(&mut *source);
                self.revisit(&mut *source, &mut waiting, &|token| token == 0, false);
                self.revisit(&mut *source, &mut hopeful, &|token| token == 0, true);
            }
            landed = source.progress(false);
            let urgent = landed && (waiting.len() > 0 || hopeful.len() > 0);
            let most = if urgent { 1 } else { HINT_SLICE };
            let mut slice: usize = 0;
            while slice < most && hints.len() > 0 {
                slice += 1;
                let key = match hints.pop_front() {
                    Some(key) if self.unclaimed(&key) => key,
                    _ => continue,
                };
                match fetch(&mut *source, &key) {
                    Fetch::Ready(value) => self.fill_hint(&key, value),
                    Fetch::Pending(token) => {
                        self.defer(&key);
                        hopeful.push((key, token));
                    }
                }
            }
            if !urgent {
                if self.heeding.load(Ordering::Relaxed) {
                    let mut touches = locked(&self.touches);
                    let mut unhashed = locked(&self.unhashed);
                    let left = unhashed.len().saturating_sub(HINT_SLICE);
                    touches.extend(unhashed.drain(left..).map(|(address, slot)| (keccak::keccak256(&address), slot.map(|slot| keccak::keccak256(&slot.to_be_bytes())))));
                    source.written(&mut *touches);
                }
                chores = source.chores();
            }
        }
        if self.heeding.swap(false, Ordering::AcqRel) {
            source.borrow_mut().written(&mut *locked(&self.touches));
            locked(&self.unhashed).clear();
        }
        self.recall(&mut *source.borrow_mut());
        for key in hints.iter() {
            self.abandon(key);
        }
        for (key, _) in hopeful.iter() {
            self.abandon(key);
        }
        let mut queue = locked(&self.queue);
        queue.keys.append(&mut fresh);
        for (key, _) in waiting.iter() {
            queue.keys.push(*key);
        }
        queue.left = 0;
    }

    fn lend<S: Source>(&self, source: &mut S) {
        if let Some(lens) = source.lend() {
            for shard in self.shards.iter() {
                locked(shard).lens = Some(Arc::clone(&lens));
            }
            let mut loans = locked(&self.loans);
            while loans.len() < LOAN_STRIPES {
                loans.push(Arc::new(Loan { lens: Arc::clone(&lens) }));
            }
            self.lending.store(true, Ordering::Release);
        }
    }

    pub(crate) fn recall<S: Source>(&self, source: &mut S) {
        if self.lending.swap(false, Ordering::AcqRel) {
            let mut loans = locked(&self.loans);
            while let Some(mut loan) = loans.pop() {
                loop {
                    match Arc::try_unwrap(loan) {
                        Ok(_) => break,
                        Err(active) => loan = active,
                    }
                    std::hint::spin_loop();
                }
            }
        }
        for shard in self.shards.iter() {
            locked(shard).lens = None;
        }
        source.recall();
    }

    fn revisit<S: Source>(&self, source: &mut S, held: &mut Vec<(Key, u64)>, due: &dyn Fn(u64) -> bool, hint: bool) {
        let mut index: usize = 0;
        while index < held.len() {
            let (key, token) = held[index];
            if !due(token) {
                index += 1;
                continue;
            }
            if hint && !self.unclaimed(&key) {
                let _ = held.swap_remove(index);
                continue;
            }
            match fetch(source, &key) {
                Fetch::Ready(value) => {
                    let _ = held.swap_remove(index);
                    if hint {
                        self.fill_hint(&key, value);
                    } else {
                        self.fill(&key, value);
                    }
                }
                Fetch::Pending(next) => {
                    held[index].1 = next;
                    index += 1;
                }
            }
        }
    }

    pub fn glance<'a, S: Source>(&'a self, source: &'a RefCell<S>) -> Glance<'a, S> {
        Glance { parked: self, source }
    }

    pub fn settled<'a, S: Source>(&'a self, source: &'a RefCell<S>) -> Settled<'a, S> {
        Settled { parked: self, source }
    }
}

impl StateReader for Parked {
    fn expired(&self) -> bool {
        self.left_until_cutoff() == Some(0)
    }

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

    fn code_within(&self, code_hash: &B256, wait: &mut Wait) -> Option<Vec<u8>> {
        let mut whole = Wait::patient();
        whole.mission = wait.mission.clone();
        let found = self.get_within(Key::Code(*code_hash), None, &mut whole);
        wait.nanos += whole.nanos;
        match found {
            Some(Value::Code(value)) => value,
            _ => None,
        }
    }

    fn account_within(&self, address: &Address, wait: &mut Wait) -> Option<Option<AccountInfo>> {
        match self.get_within(Key::Account(*address), None, wait) {
            Some(Value::Account(value)) => value,
            _ => None,
        }
    }

    fn storage_within(&self, address: &Address, slot: &U256, wait: &mut Wait) -> Option<U256> {
        match self.get_within(Key::Slot(*address, slot.0), None, wait) {
            Some(Value::Slot(value)) => value,
            _ => None,
        }
    }

    fn ahead(&self) -> bool {
        self.ahead.load(Ordering::Acquire) && !self.probing.load(Ordering::Acquire)
    }

    fn resident_account(&self, address: &Address, wait: &mut Wait) -> Option<Option<AccountInfo>> {
        match self.resident(&Key::Account(*address), wait) {
            Some(Value::Account(value)) => value,
            _ => None,
        }
    }

    fn resident_storage(&self, address: &Address, key: &U256, wait: &mut Wait) -> Option<U256> {
        match self.resident(&Key::Slot(*address, key.0), wait) {
            Some(Value::Slot(value)) => value,
            _ => None,
        }
    }

    fn stalls(&self, address: &Address, slot: Option<&U256>) -> Option<u64> {
        self.stall(state_key(address, slot))
    }

    fn scouts(&self) -> bool {
        self.scouts.load(Ordering::Acquire) && self.ahead()
    }

    fn call_back(&self) {
        self.wake();
    }

    fn landed(&self, address: &Address, slot: Option<&U256>, ticket: &mut u64) -> bool {
        self.arrived(&state_key(address, slot), ticket)
    }

    fn glimpse_account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.glimpse(Key::Account(*address)) {
            Some(Value::Account(value)) => value,
            _ => None,
        }
    }

    fn glimpse_storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        match self.glimpse(Key::Slot(*address, slot.0)) {
            Some(Value::Slot(value)) => value,
            _ => None,
        }
    }

    fn glimpse_code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        match self.glimpse(Key::Code(*code_hash)) {
            Some(Value::Code(value)) => value,
            _ => None,
        }
    }

    fn foreseen(&self, vision: &Vision) {
        self.ahead_runs.fetch_add(1, Ordering::Relaxed);
        self.ahead_work.fetch_add(vision.work as u64, Ordering::Relaxed);
        self.ahead_guesses.fetch_add(vision.guesses as u64, Ordering::Relaxed);
        if vision.ending.is_some() {
            self.ahead_ended.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn wrote(&self, speculation: &Speculation) {
        if self.heeding.load(Ordering::Acquire) {
            let mut touches: Vec<Touch> = Vec::new();
            root_touches(speculation, &mut touches);
            locked(&self.touches).append(&mut touches);
        }
    }

    fn waited(&self, raw: &[u8], nanos: u64) {
        self.habits.learn_unridden(raw, nanos);
    }

    fn executed(&self) {
        fence(Ordering::SeqCst);
        if self.resting.load(Ordering::Relaxed) {
            self.nudge();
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

pub(crate) const AMPLE: U256 = U256([0, 0, 1, 0]);

pub struct Warm<'a> {
    parked: &'a Parked,
    head: &'a AtomicU64,
    number: u64,
    fronts: HashMap<Address, u64>,
    hasty: bool,
}

impl<'a> Warm<'a> {
    pub fn new(parked: &'a Parked, head: &'a AtomicU64, number: u64, transactions: &[&[u8]], senders: &[Address]) -> Warm<'a> {
        let mut fronts: HashMap<Address, u64> = HashMap::default();
        for (raw, sender) in transactions.iter().zip(senders.iter()) {
            match types::decode(raw) {
                Ok(tx) if !tx.is_deposit() => {
                    fronts.entry(*sender).or_insert(tx.nonce);
                }
                _ => {}
            }
        }
        Warm { parked, head, number, fronts, hasty: false }
    }

    pub fn hasty(mut self, hasty: bool) -> Warm<'a> {
        self.hasty = hasty;
        self
    }

    fn able(&self, address: &Address, held: Option<AccountInfo>) -> Option<AccountInfo> {
        match self.fronts.get(address) {
            Some(nonce) => {
                let mut info = held.unwrap_or(AccountInfo::empty());
                info.nonce = *nonce;
                info.balance = if info.balance.lt(AMPLE) { AMPLE } else { info.balance };
                Some(info)
            }
            None => held,
        }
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
            Some(Value::Account(Some(held))) => Some(self.able(address, held)),
            _ => None,
        }
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        if self.hasty {
            if self.head.load(Ordering::Acquire) >= self.number {
                return None;
            }
            let key = Key::Slot(*address, slot.0);
            let shard = shard_of_key(&key);
            return match self.parked.ask(&mut locked(&self.parked.shards[shard]), shard, key) {
                Some(Value::Slot(value)) => value,
                _ => Some(U256::ZERO),
            };
        }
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

impl<'a, S: Source> Server<'a, S> {
    pub(crate) fn report(&mut self, writes: &[AccountWrite]) {
        let mut source = self.source.borrow_mut();
        if source.heeds_writes() {
            let mut touches: Vec<Touch> = Vec::new();
            touches_of(writes, &mut touches);
            source.written(&mut touches);
            self.parked.heeding.store(true, Ordering::Release);
        }
    }
}

impl<'a, S: Source> Serve for Server<'a, S> {
    fn serve(&mut self, workers: u32, idle: &mut dyn FnMut(bool) -> bool) {
        self.parked.serve(self.source, workers, idle);
    }

    fn probe(&mut self, on: bool) {
        self.parked.probe(on);
    }

    fn missed(&mut self) -> u64 {
        self.parked.missed()
    }

    fn habit(&self) -> Habit {
        *locked(&self.parked.habit)
    }

    fn keep_habit(&mut self, habit: Habit) {
        *locked(&self.parked.habit) = habit;
    }

    fn climbers(&mut self) -> Climbers {
        std::mem::replace(&mut *locked(&self.parked.climbers), Climbers::new())
    }

    fn keep_climbers(&mut self, climbers: Climbers) {
        *locked(&self.parked.climbers) = climbers;
    }
}

pub struct Glance<'a, S> {
    parked: &'a Parked,
    source: &'a RefCell<S>,
}

impl<'a, S: Source> Glance<'a, S> {
    pub(crate) fn report(&self, changes: &Changes) {
        if self.parked.heeding.load(Ordering::Relaxed) {
            let mut unhashed = locked(&self.parked.unhashed);
            unhashed.extend(changes.credits.iter().map(|(address, _)| (*address, None)));
            for write in changes.writes.iter() {
                unhashed.push((write.address, None));
                unhashed.extend(write.storage.iter().map(|slot| (write.address, Some(slot.key))));
            }
        }
    }

    pub(crate) fn get(&self, key: Key) -> Option<Value> {
        let shard = shard_of_key(&key);
        if let Look::Found(value) = locked(&self.parked.shards[shard]).resolve(shard, &key) {
            return Some(value);
        }
        let fetched = fetch(&mut *self.source.borrow_mut(), &key);
        match fetched {
            Fetch::Ready(value) => {
                self.parked.fill(&key, value.clone());
                Some(value)
            }
            Fetch::Pending(_) => self.parked.ask(&mut locked(&self.parked.shards[shard]), shard, key),
        }
    }
}

impl<'a, S: Source> StateReader for Glance<'a, S> {
    fn wrote(&self, speculation: &Speculation) {
        self.parked.wrote(speculation);
    }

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

pub struct Settled<'a, S> {
    parked: &'a Parked,
    source: &'a RefCell<S>,
}

impl<'a, S: Source> Settled<'a, S> {
    fn get(&self, key: Key) -> Value {
        if let Some(value) = self.parked.overhear(&key) {
            return value;
        }
        let mut source = self.source.borrow_mut();
        let mut asked = false;
        loop {
            match fetch(&mut *source, &key) {
                Fetch::Ready(value) => {
                    if let Key::Code(_) = key {
                        self.parked.fill(&key, value.clone());
                    }
                    return value;
                }
                Fetch::Pending(token) => {
                    if !std::mem::replace(&mut asked, true) {
                        if let Some(value) = self.parked.peek(&key) {
                            return value;
                        }
                    }
                    if token == 0 && source.starving() {
                        self.parked.recall(&mut *source);
                        self.parked.lend(&mut *source);
                    }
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

    fn hint(&self, address: &Address) -> bool {
        let key = Key::Account(*address);
        if self.parked.peek(&key).is_some() {
            return false;
        }
        match fetch(&mut *self.source.borrow_mut(), &key) {
            Fetch::Ready(value) => {
                self.parked.fill(&key, value);
                false
            }
            Fetch::Pending(_) => true,
        }
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.parked.image_of(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.parked.publish_image(code_hash, image);
    }
}
