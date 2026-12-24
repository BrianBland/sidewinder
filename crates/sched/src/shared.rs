use keyed::HashMap;
use keyed::Keyed;
use std::rc::Rc;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::cell::RefCell;
use std::hash::BuildHasher;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::RwLock;
use std::sync::RwLockReadGuard;
use std::sync::RwLockWriteGuard;

use evm::AccountInfo;
use evm::AccountRead;
use evm::Address;
use evm::Aside;
use evm::Bytecode;
use evm::Database;
use evm::Errand;
use evm::Glimpse;
use evm::ReadSet;
use evm::Vision;
use evm::B256;
use evm::FIELD_ALL;
use evm::FIELD_BALANCE;
use evm::FIELD_CODE;
use evm::FIELD_NONCE;
use evm::FIELD_LIVE;
use executor::account_read_holds;
use executor::AccountWrite;
use executor::SlotDelta;
use executor::SlotGuard;
use u256::slot::whole;
use u256::U256;

use crate::engine::Board;
use crate::ledger::Reads;
use crate::scouts::Mission;
use crate::view::compose;
use crate::memory::location_address;
use crate::memory::Location;
use crate::memory::empty_slot;
use crate::memory::AccountShard;
use crate::view::AccountView;
use crate::cast::Cast;
use crate::climbers::Climbers;
use crate::memory::SlotShard;
use crate::memory::SlotView;
use crate::state::load_code;
use crate::state::StateReader;
use crate::state::Wait;

pub const SHARD_COUNT: usize = 64;
const SLOT_SHARD_COUNT: usize = 256;
const WRITTEN_WORDS: usize = 1024;

fn slot_shard_of(hash: u64) -> usize {
    (hash >> 32) as usize % SLOT_SHARD_COUNT
}

fn field_key(hash: u64, field: u8) -> u64 {
    hash ^ (field as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

pub fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub fn shard_of(address: &Address) -> usize {
    let mixed = (address[0] as usize)
        ^ ((address[7] as usize) << 1)
        ^ ((address[13] as usize) << 2)
        ^ ((address[18] as usize) << 3)
        ^ ((address[19] as usize) << 4);
    (mixed ^ (mixed >> 6)) % SHARD_COUNT
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Conflict {
    pub address: Address,
    pub slot: Option<U256>,
    pub fields: u8,
    pub rewritten: bool,
    pub guard: bool,
    pub tainted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Check {
    Holds,
    Fails(Conflict),
    Blocked(u32, Conflict),
}

pub struct AccountResolution {
    pub info: Option<AccountInfo>,
    pub estimates: u8,
    pub blocker: u32,
    pub missing: bool,
    pub from_base: bool,
}

pub struct SlotResolution {
    pub value: U256,
    pub blocker: Option<u32>,
    pub absolute_blocker: Option<u32>,
    pub missing: bool,
    pub from_base: bool,
}

struct Written {
    words: Vec<AtomicU64>,
}

impl Written {
    fn has(&self, hash: u64) -> bool {
        (self.words[(hash >> 54) as usize].load(Ordering::Acquire) >> ((hash >> 48) & 63)) & 1 != 0
    }

    fn set(&self, hash: u64) {
        if !self.has(hash) {
            let _ = self.words[(hash >> 54) as usize].fetch_or(1 << ((hash >> 48) & 63), Ordering::AcqRel);
        }
    }
}

pub struct Memory {
    accounts: Vec<RwLock<AccountShard>>,
    slots: Vec<RwLock<SlotShard>>,
    written: Written,
    hashes: Keyed,
    cleared: AtomicU32,
    settled: AtomicU32,
    cast: Cast,
    lessons: AtomicU32,
    learned: Mutex<Vec<(Address, U256)>>,
    codes: Mutex<Vec<(B256, Vec<u8>)>>,
}

fn shared<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    match lock.read() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn exclusive<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    match lock.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Memory {
    pub fn new() -> Memory {
        Memory::with(Cast::new(Vec::new()))
    }

    pub fn with(cast: Cast) -> Memory {
        Memory {
            accounts: (0..SHARD_COUNT).map(|_| RwLock::new(AccountShard::new())).collect(),
            slots: (0..SLOT_SHARD_COUNT).map(|_| RwLock::new(SlotShard::new())).collect(),
            written: Written { words: (0..WRITTEN_WORDS).map(|_| AtomicU64::new(0)).collect() },
            hashes: Keyed::default(),
            cleared: AtomicU32::new(0),
            settled: AtomicU32::new(0),
            cast,
            lessons: AtomicU32::new(0),
            learned: Mutex::new(Vec::new()),
            codes: Mutex::new(Vec::new()),
        }
    }

    pub fn expect(&self, climbers: &Climbers) {
        for climber in climbers.slots() {
            self.slot_shard(self.slot_key(&climber.address, &climber.key)).expect(climber);
        }
    }

    pub fn renew(&self, climbers: &mut Climbers) {
        climbers.renew(locked(&self.learned).as_slice(), &|address, key| {
            let hash = self.hashes.hash_one((address, &key.0));
            shared(&self.slots[slot_shard_of(hash)]).climb(address, key, &self.cast)
        });
    }

    pub fn ran(&self, tx: u32) {
        self.cast.ran(tx);
    }

    pub fn settle(&self, tx: u32) {
        self.settled.store(tx, Ordering::Release);
    }

    pub fn lessons(&self) -> u32 {
        self.lessons.load(Ordering::Relaxed)
    }

    fn account_view(&self, address: &Address, tx: u32) -> Option<AccountView> {
        if !self.written.has(self.hashes.hash_one(address)) {
            return None;
        }
        shared(&self.accounts[shard_of(address)]).account(address, tx)
    }

    fn slot_view(&self, address: &Address, key: &U256, tx: u32) -> SlotView {
        let cleared = if self.cleared.load(Ordering::Acquire) == 0 || !self.written.has(self.clear_key(address)) {
            None
        } else {
            shared(&self.accounts[shard_of(address)]).cleared(address, tx)
        };
        let hash = self.hashes.hash_one((address, &key.0));
        if !self.written.has(hash) {
            return empty_slot(cleared);
        }
        shared(&self.slots[slot_shard_of(hash)]).slot(address, key, tx, self.settled.load(Ordering::Acquire), &self.cast, cleared)
    }

    fn slot_key(&self, address: &Address, key: &U256) -> u64 {
        self.hashes.hash_one((address, &key.0))
    }

    fn key_of(&self, location: &Location) -> u64 {
        match location {
            Location::Slot(address, key) => self.slot_key(address, key),
            Location::Balance(address) | Location::Credit(address) => field_key(self.hashes.hash_one(address), FIELD_BALANCE),
            Location::Nonce(address) => field_key(self.hashes.hash_one(address), FIELD_NONCE),
            Location::Code(address) => field_key(self.hashes.hash_one(address), FIELD_CODE),
            Location::Cleared(address) => self.clear_key(address),
        }
    }

    fn clear_key(&self, address: &Address) -> u64 {
        field_key(self.hashes.hash_one(address), FIELD_LIVE)
    }

    pub fn reads_of(&self, reads: &ReadSet, guards: &[SlotGuard]) -> Reads {
        let mut keys: Vec<u64> = Vec::with_capacity(reads.storage.len() + guards.len() + 3 * reads.accounts.len());
        for read in reads.accounts.iter() {
            let fields = watched(read);
            let hash = self.hashes.hash_one(&read.address);
            keys.extend([FIELD_BALANCE, FIELD_NONCE, FIELD_CODE].iter().filter(|field| (fields & **field) != 0).map(|field| field_key(hash, *field)));
        }
        let mut last: Option<Address> = None;
        for (address, key) in reads.storage.iter().map(|read| (&read.address, &read.slot)).chain(guards.iter().map(|guard| (&guard.address, &guard.key))) {
            if last != Some(*address) {
                last = Some(*address);
                keys.push(self.clear_key(address));
            }
            keys.push(self.slot_key(address, key));
        }
        Reads::of(&keys)
    }

    fn slot_shard(&self, hash: u64) -> RwLockWriteGuard<'_, SlotShard> {
        self.written.set(hash);
        exclusive(&self.slots[slot_shard_of(hash)])
    }

    fn account_shard(&self, address: &Address) -> RwLockWriteGuard<'_, AccountShard> {
        self.written.set(self.hashes.hash_one(address));
        exclusive(&self.accounts[shard_of(address)])
    }

    pub fn resolve_account<S: StateReader>(&self, base: &S, address: &Address, tx: u32, wait: &mut Wait) -> AccountResolution {
        let view = self.account_view(address, tx);
        let (known, missing) = match base.account_within(address, wait) {
            Some(found) => (found, false),
            None => (None, true),
        };
        match view {
            Some(view) => {
                let overridden = match (view.balance, view.nonce, view.code) {
                    (Some(_), Some(_), Some(_)) => true,
                    _ => false,
                };
                AccountResolution {
                    info: compose(known, &view),
                    estimates: view.estimates,
                    blocker: view.blocker,
                    missing: missing && !overridden,
                    from_base: !view.written && !missing,
                }
            }
            None => AccountResolution { info: known, estimates: 0, blocker: 0, missing, from_base: !missing },
        }
    }

    pub fn resolve_slot<S: StateReader>(&self, base: &S, address: &Address, key: &U256, tx: u32, wait: &mut Wait) -> SlotResolution {
        let view = self.slot_view(address, key, tx);
        match view.value {
            Some(value) => SlotResolution { value, blocker: view.blocker, absolute_blocker: view.absolute_blocker, missing: false, from_base: false },
            None => match base.storage_within(address, key, wait) {
                Some(value) => SlotResolution {
                    value: whole(value.add(view.delta)),
                    blocker: view.blocker,
                    absolute_blocker: view.absolute_blocker,
                    missing: false,
                    from_base: view.delta.is_zero() && view.blocker.is_none(),
                },
                None => SlotResolution { value: view.delta, blocker: view.blocker, absolute_blocker: view.absolute_blocker, missing: true, from_base: false },
            },
        }
    }

    fn needs_base(&self, address: &Address, key: &U256, tx: u32) -> bool {
        self.slot_view(address, key, tx).value.is_none()
    }

    fn glimpse_account<S: StateReader>(&self, base: &S, address: &Address, tx: u32) -> Glimpse {
        let view = self.account_view(address, tx);
        let known = match base.glimpse_account(address) {
            Some(known) => known,
            None => return Glimpse::Pending,
        };
        match view {
            Some(view) => {
                if (view.estimates & FIELD_CODE) != 0 {
                    return Glimpse::Pending;
                }
                Glimpse::Known { info: compose(known, &view), balance_unknown: (view.estimates & FIELD_BALANCE) != 0 }
            }
            None => Glimpse::Known { info: known, balance_unknown: false },
        }
    }

    fn glimpse_slot<S: StateReader>(&self, base: &S, address: &Address, key: &U256, tx: u32) -> Option<U256> {
        let view = self.slot_view(address, key, tx);
        let value = match view.value {
            Some(value) => value,
            None => match base.glimpse_storage(address, key) {
                Some(value) => value.add(view.delta),
                None => return None,
            },
        };
        if view.blocker.is_some() {
            return None;
        }
        Some(value)
    }

    pub fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        let codes = locked(&self.codes);
        let mut index: usize = 0;
        while index < codes.len() {
            if codes[index].0 == *code_hash {
                let mut bytes: Vec<u8> = Vec::with_capacity(codes[index].1.len());
                bytes.extend_from_slice(codes[index].1.as_slice());
                return Some(bytes);
            }
            index += 1;
        }
        None
    }

    pub fn record(
        &self,
        tx: u32,
        round: u32,
        writes: &[AccountWrite],
        codes: &[(B256, Vec<u8>)],
        credits: &[(Address, U256)],
        deltas: &[SlotDelta],
        locations: &mut Vec<Location>,
    ) -> Vec<u64> {
        let mut changed: Vec<u64> = Vec::new();
        if codes.len() != 0 {
            let mut known = locked(&self.codes);
            let mut index: usize = 0;
            while index < codes.len() {
                let mut bytes: Vec<u8> = Vec::with_capacity(codes[index].1.len());
                bytes.extend_from_slice(codes[index].1.as_slice());
                known.push((codes[index].0, bytes));
                index += 1;
            }
        }
        let mut index: usize = 0;
        while index < writes.len() {
            let write = &writes[index];
            if write.cleared {
                self.written.set(self.clear_key(&write.address));
                let _ = self.cleared.fetch_add(1, Ordering::AcqRel);
            }
            if write.cleared || write.balance.is_some() || write.nonce.is_some() || write.code.is_some() {
                self.account_shard(&write.address).record(tx, round, write, locations, &mut |location| changed.push(self.key_of(&location)));
            }
            for slot in write.storage.iter() {
                let key = self.slot_key(&write.address, &slot.key);
                let landed = self.slot_shard(key).put(tx, round, &write.address, slot, &self.cast);
                if landed.fresh {
                    changed.push(key);
                }
                if landed.learned {
                    locked(&self.learned).push((write.address, slot.key));
                    let _ = self.lessons.fetch_add(1, Ordering::Relaxed);
                }
                locations.push(Location::Slot(write.address, slot.key));
            }
            index += 1;
        }
        index = 0;
        while index < credits.len() {
            let (address, amount) = credits[index];
            if self.account_shard(&address).credit(tx, round, &address, amount, locations) {
                changed.push(self.key_of(&Location::Credit(address)));
            }
            index += 1;
        }
        for delta in deltas.iter() {
            let key = self.slot_key(&delta.address, &delta.key);
            if self.slot_shard(key).put_delta(tx, round, delta) {
                changed.push(key);
            }
            locations.push(Location::Slot(delta.address, delta.key));
        }
        changed
    }

    pub fn mark(&self, tx: u32, locations: &[Location]) -> Vec<u64> {
        let mut doubted: Vec<u64> = Vec::new();
        for location in locations {
            let marked = match location {
                Location::Slot(address, key) => self.slot_shard(self.slot_key(address, key)).mark(tx, address, key),
                location => self.account_shard(&location_address(location)).mark(tx, location),
            };
            if marked {
                doubted.push(self.key_of(location));
            }
        }
        doubted
    }

    pub fn sweep(&self, tx: u32, round: u32, locations: &[Location], changed: &mut Vec<u64>) {
        for location in locations {
            let swept = match location {
                Location::Slot(address, key) => self.slot_shard(self.slot_key(address, key)).sweep(tx, round, address, key),
                location => self.account_shard(&location_address(location)).sweep(tx, round, location),
            };
            if swept {
                changed.push(self.key_of(location));
            }
        }
    }

    pub fn check<S: StateReader>(&self, base: &S, reads: &ReadSet, guards: &[SlotGuard], tx: u32, only_blockers: bool) -> Check {
        let mut check = Wait::patient();
        check.checking = true;
        let mut index: usize = 0;
        while index < reads.accounts.len() {
            let read = &reads.accounts[index];
            let now = self.resolve_account(base, &read.address, tx, &mut check);
            let conflict = Conflict { address: read.address, slot: None, fields: read.fields, rewritten: false, guard: false, tainted: false };
            if (now.estimates & blocking(read, &now.info)) != 0 {
                return Check::Blocked(now.blocker, conflict);
            }
            if !only_blockers && !now.missing && !account_read_holds(&read.info, &now.info, read.fields, read.floor) {
                let mut conflict = conflict;
                conflict.fields = changed_fields(&read.info, &now.info, read.fields);
                return Check::Fails(conflict);
            }
            index += 1;
        }
        index = 0;
        while index < reads.storage.len() {
            let read = &reads.storage[index];
            let now = self.resolve_slot(base, &read.address, &read.slot, tx, &mut check);
            let conflict = Conflict { address: read.address, slot: Some(read.slot), fields: 0, rewritten: false, guard: false, tainted: false };
            match now.blocker {
                Some(blocker) => return Check::Blocked(blocker, conflict),
                None => {}
            }
            if !only_blockers && !now.missing && now.value != read.value {
                return Check::Fails(conflict);
            }
            index += 1;
        }
        for guard in guards.iter() {
            let now = self.resolve_slot(base, &guard.address, &guard.key, tx, &mut check);
            let conflict = Conflict { address: guard.address, slot: Some(guard.key), fields: 0, rewritten: false, guard: true, tainted: false };
            match now.absolute_blocker {
                Some(blocker) => return Check::Blocked(blocker, conflict),
                None => {}
            }
            if !only_blockers && !now.missing && !guard.predicate.holds_for(now.value) {
                return Check::Fails(conflict);
            }
        }
        Check::Holds
    }
}

fn changed_fields(seen: &Option<AccountInfo>, now: &Option<AccountInfo>, fields: u8) -> u8 {
    let (before, after) = match (seen, now) {
        (Some(before), Some(after)) => (before, after),
        _ => return fields,
    };
    let mut changed: u8 = 0;
    if (fields & FIELD_BALANCE) != 0 && before.balance != after.balance {
        changed |= FIELD_BALANCE;
    }
    if (fields & FIELD_NONCE) != 0 && before.nonce != after.nonce {
        changed |= FIELD_NONCE;
    }
    if (fields & FIELD_CODE) != 0 && before.code_hash != after.code_hash {
        changed |= FIELD_CODE;
    }
    if changed == 0 {
        fields
    } else {
        changed
    }
}

fn witness(read: &AccountRead, info: &Option<AccountInfo>) -> u8 {
    match info {
        Some(info) if read.floor.is_zero() && info.has_code() => FIELD_CODE,
        Some(info) if read.floor.is_zero() && info.nonce != 0 => FIELD_NONCE,
        _ => FIELD_ALL,
    }
}

fn watched(read: &AccountRead) -> u8 {
    if (read.fields & FIELD_LIVE) != 0 { read.fields | witness(read, &read.info) } else { read.fields }
}

fn blocking(read: &AccountRead, info: &Option<AccountInfo>) -> u8 {
    if (read.fields & FIELD_LIVE) != 0 && witness(read, info) == FIELD_ALL { FIELD_ALL } else { read.fields }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hit {
    pub address: Address,
    pub estimates: u8,
    pub storage: Option<(U256, bool)>,
    pub blocker: u32,
}

pub struct Ground<'a, S> {
    base: &'a S,
    accounts: RefCell<HashMap<Address, Option<AccountInfo>>>,
    slots: RefCell<HashMap<(Address, [u64; 4]), U256>>,
}

impl<'a, S: StateReader> Ground<'a, S> {
    fn new(base: &'a S) -> Ground<'a, S> {
        Ground { base, accounts: RefCell::new(HashMap::default()), slots: RefCell::new(HashMap::default()) }
    }

    fn holds(&self, address: &Address, slot: Option<&U256>) -> bool {
        match slot {
            Some(slot) => self.slots.borrow().contains_key(&(*address, slot.0)),
            None => self.accounts.borrow().contains_key(address),
        }
    }
}

impl<S: StateReader> StateReader for Ground<'_, S> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.account_within(address, &mut Wait::patient())
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.storage_within(address, slot, &mut Wait::patient())
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.base.code(code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.base.block_hash(number)
    }

    fn account_within(&self, address: &Address, wait: &mut Wait) -> Option<Option<AccountInfo>> {
        if let Some(known) = self.accounts.borrow().get(address) {
            return Some(*known);
        }
        let found = self.base.account_within(address, wait)?;
        self.accounts.borrow_mut().insert(*address, found);
        Some(found)
    }

    fn storage_within(&self, address: &Address, slot: &U256, wait: &mut Wait) -> Option<U256> {
        if let Some(known) = self.slots.borrow().get(&(*address, slot.0)) {
            return Some(*known);
        }
        let found = self.base.storage_within(address, slot, wait)?;
        self.slots.borrow_mut().insert((*address, slot.0), found);
        Some(found)
    }
}

pub struct View<'a, S> {
    memory: &'a Memory,
    base: &'a S,
    pub ground: Ground<'a, S>,
    tx: u32,
    codes: HashMap<B256, Rc<Bytecode>>,
    empty: Rc<Bytecode>,
    pub missing: u32,
    pub wait: Wait,
    stalled: u64,
    pub hits: Vec<Hit>,
    wanted: Vec<(Address, Option<U256>)>,
    ahead: bool,
    blocked: Option<(Address, Option<U256>)>,
    ticket: u64,
    board: Option<&'a Board>,
    missions: Vec<Arc<Mission>>,
}

impl<'a, S: StateReader> View<'a, S> {
    pub fn new(memory: &'a Memory, base: &'a S) -> View<'a, S> {
        View {
            memory,
            base,
            ground: Ground::new(base),
            tx: 0,
            codes: HashMap::default(),
            empty: Rc::new(Bytecode::empty()),
            missing: 0,
            wait: Wait::patient(),
            stalled: 0,
            hits: Vec::new(),
            wanted: Vec::new(),
            ahead: false,
            blocked: None,
            ticket: 0,
            board: None,
            missions: Vec::new(),
        }
    }

    pub(crate) fn staffed(mut self, board: &'a Board) -> View<'a, S> {
        self.board = Some(board);
        self
    }

    pub(crate) fn set_out(&mut self, mission: &Arc<Mission>, flits: bool) {
        self.begin(mission.tx);
        self.wait.patience = u32::MAX;
        self.wait.mission = Some(Arc::clone(mission));
        self.wait.flits = flits;
    }

    pub(crate) fn come_back(&mut self) -> bool {
        self.wait.mission = None;
        self.wait.flits = false;
        std::mem::take(&mut self.wait.absent)
    }

    pub(crate) fn recall_scouts(&mut self) {
        let mut out = false;
        for mission in self.missions.drain(..) {
            out |= mission.finish();
        }
        if out {
            self.base.call_back();
        }
    }

    pub fn swap_codes(&mut self, codes: &mut HashMap<B256, Rc<Bytecode>>) {
        std::mem::swap(&mut self.codes, codes);
    }

    pub fn publish(&self) {
        crate::state::publish_codes(self.base, &self.codes);
    }

    pub fn begin(&mut self, tx: u32) {
        self.tx = tx;
        self.missing = 0;
        self.wait.patience = self.base.patience();
        self.wait.nanos = 0;
        self.wait.stops = 0;
        self.stalled = 0;
        self.hits.clear();
        self.wanted.clear();
        self.ahead = self.base.ahead();
    }

    fn count_stop(&mut self, before: u64) {
        if self.wait.nanos != before {
            self.wait.stops += 1;
        }
    }

    fn end_stall(&mut self) {
        if self.stalled != 0 {
            self.wait.nanos += sys::time::monotonic_nanos() - self.stalled;
            self.stalled = 0;
        }
    }

    pub fn wanted(&self) -> usize {
        self.wanted.len()
    }

    pub fn settle_wanted(&mut self) {
        let mut index: usize = 0;
        while index < self.wanted.len() {
            let (address, slot) = self.wanted[index];
            match slot {
                Some(slot) => {
                    let _ = self.base.storage(&address, &slot);
                }
                None => {
                    let _ = self.base.account(&address);
                }
            }
            index += 1;
        }
    }

    pub fn blocker(&self, reads: &ReadSet) -> Option<u32> {
        let mut index: usize = 0;
        while index < self.hits.len() {
            let hit = &self.hits[index];
            match hit.storage {
                Some((key, absolute)) => {
                    if absolute || reads.storage.iter().any(|read| read.address == hit.address && read.slot == key) {
                        return Some(hit.blocker);
                    }
                    index += 1;
                    continue;
                }
                None => {}
            }
            let mut at: usize = 0;
            while at < reads.accounts.len() {
                let read = &reads.accounts[at];
                if read.address == hit.address && (blocking(read, &read.info) & hit.estimates) != 0 {
                    return Some(hit.blocker);
                }
                at += 1;
            }
            index += 1;
        }
        None
    }
}

impl<'a, S: StateReader> Database for View<'a, S> {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.basic_from_base(address).0
    }

    fn basic_from_base(&mut self, address: &Address) -> (Option<AccountInfo>, bool) {
        if let Some(info) = self.wait.mission.as_ref().and_then(|mission| mission.aside.accounts.get(address)) {
            return (Some(*info), false);
        }
        let before = self.wait.nanos;
        self.end_stall();
        let resolved = self.memory.resolve_account(&self.ground, address, self.tx, &mut self.wait);
        self.count_stop(before);
        if resolved.missing {
            self.missing += 1;
            self.wanted.push((*address, None));
        }
        if resolved.estimates != 0 {
            self.hits.push(Hit {
                address: *address,
                estimates: resolved.estimates,
                storage: None,
                blocker: resolved.blocker,
            });
        }
        (resolved.info, resolved.from_base)
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        if let Some(code) = self.wait.mission.as_ref().and_then(|mission| mission.aside.codes.get(code_hash)) {
            return Rc::new(Bytecode::new(code.as_slice()));
        }
        let before = self.wait.nanos;
        let loaded = load_code(self.base, &mut self.codes, &self.empty, code_hash, &mut self.wait);
        self.count_stop(before);
        match loaded {
            Some(code) => return code,
            None => {}
        }
        match self.memory.code(code_hash) {
            Some(bytes) => {
                let code = Rc::new(Bytecode::new(bytes.as_slice()));
                self.codes.insert(*code_hash, Rc::clone(&code));
                code
            }
            None => {
                self.missing += 1;
                Rc::clone(&self.empty)
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.storage_from_base(address, slot).0
    }

    fn storage_from_base(&mut self, address: &Address, slot: &U256) -> (U256, bool) {
        if let Some(value) = self.wait.mission.as_ref().and_then(|mission| mission.aside.slots.get(&(*address, slot.0))) {
            return (*value, false);
        }
        let before = self.wait.nanos;
        self.end_stall();
        let resolved = self.memory.resolve_slot(&self.ground, address, slot, self.tx, &mut self.wait);
        self.count_stop(before);
        if resolved.missing {
            self.missing += 1;
            self.wanted.push((*address, Some(*slot)));
        }
        match resolved.blocker {
            Some(blocker) => {
                let absolute = match resolved.absolute_blocker {
                    Some(_) => true,
                    None => false,
                };
                self.hits.push(Hit { address: *address, estimates: 0, storage: Some((*slot, absolute)), blocker });
            }
            None => {}
        }
        (resolved.value, resolved.from_base)
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.base.block_hash(number) {
            Some(hash) => hash,
            None => {
                self.missing += 1;
                [0u8; 32]
            }
        }
    }

    fn has_storage(&mut self, _address: &Address) -> bool {
        false
    }

    fn stalls(&mut self, address: &Address, slot: Option<&U256>) -> bool {
        if !self.ahead || self.ground.holds(address, slot) {
            return false;
        }
        if let Some(mission) = &self.wait.mission {
            let known = match slot {
                Some(key) => mission.aside.slots.contains_key(&(*address, key.0)),
                None => mission.aside.accounts.contains_key(address),
            };
            if known || self.wait.absent || mission.over() {
                return false;
            }
        }
        if let Some(key) = slot {
            if !self.memory.needs_base(address, key, self.tx) {
                return false;
            }
        }
        match slot {
            Some(key) => {
                if let Some(value) = self.base.resident_storage(address, key, &mut self.wait) {
                    self.ground.slots.borrow_mut().insert((*address, key.0), value);
                    return false;
                }
            }
            None => {
                if let Some(value) = self.base.resident_account(address, &mut self.wait) {
                    self.ground.accounts.borrow_mut().insert(*address, value);
                    return false;
                }
            }
        }
        match self.base.stalls(address, slot) {
            Some(ticket) => {
                self.ticket = ticket;
                self.stalled = sys::time::monotonic_nanos();
                self.blocked = Some((*address, slot.copied()));
                true
            }
            None => false,
        }
    }

    fn landed(&mut self) -> bool {
        match &self.blocked {
            Some((address, slot)) => self.base.landed(address, slot.as_ref(), &mut self.ticket),
            None => true,
        }
    }

    fn glimpse_account(&mut self, address: &Address) -> Glimpse {
        if let Some(info) = self.wait.mission.as_ref().and_then(|mission| mission.aside.accounts.get(address)) {
            return Glimpse::Known { info: Some(*info), balance_unknown: false };
        }
        self.memory.glimpse_account(self.base, address, self.tx)
    }

    fn glimpse_slot(&mut self, address: &Address, slot: &U256) -> Option<U256> {
        if let Some(value) = self.wait.mission.as_ref().and_then(|mission| mission.aside.slots.get(&(*address, slot.0))) {
            return Some(*value);
        }
        self.memory.glimpse_slot(self.base, address, slot, self.tx)
    }

    fn glimpse_code(&mut self, code_hash: &B256) -> Option<Rc<Bytecode>> {
        match self.codes.get(code_hash) {
            Some(code) => return Some(Rc::clone(code)),
            None => {}
        }
        let code = match self.base.image(code_hash) {
            Some(image) => Rc::new(Bytecode::thaw(&image)),
            None => match self.memory.code(code_hash) {
                Some(bytes) => Rc::new(Bytecode::new(bytes.as_slice())),
                None => match self.base.glimpse_code(code_hash) {
                    Some(bytes) => Rc::new(Bytecode::new(bytes.as_slice())),
                    None => return None,
                },
            },
        };
        self.codes.insert(*code_hash, Rc::clone(&code));
        Some(code)
    }

    fn foreseen(&mut self, vision: &Vision) {
        self.base.foreseen(vision);
    }

    fn scouts(&mut self) -> bool {
        self.wait.mission.is_none() && self.board.is_some_and(|board| board.has_hands())
    }

    fn dispatch(&mut self, errands: Vec<Errand>, aside: Aside) {
        if let Some(board) = self.board {
            let mission = Mission::new(self.tx, aside);
            self.missions.push(Arc::clone(&mission));
            board.send(&mission, errands);
        }
    }

    fn quits(&mut self) -> bool {
        match (&self.wait.mission, self.board) {
            (Some(mission), Some(board)) => self.wait.absent || mission.over() || board.wants_hands(),
            _ => false,
        }
    }
}
