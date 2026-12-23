use keyed::HashMap;
use std::rc::Rc;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::sync::MutexGuard;

use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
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

use crate::memory::compose;
use crate::memory::location_address;
use crate::memory::Location;
use crate::memory::Shard;
use crate::state::load_code;
use crate::state::StateReader;
use crate::state::Wait;

pub const SHARD_COUNT: usize = 64;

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
}

pub struct SlotResolution {
    pub value: U256,
    pub blocker: Option<u32>,
    pub absolute_blocker: Option<u32>,
    pub missing: bool,
}

pub struct Memory {
    shards: Vec<Mutex<Shard>>,
    cleared: AtomicU32,
    codes: Mutex<Vec<(B256, Vec<u8>)>>,
}

impl Memory {
    pub fn new() -> Memory {
        let mut shards: Vec<Mutex<Shard>> = Vec::with_capacity(SHARD_COUNT);
        let mut index: usize = 0;
        while index < SHARD_COUNT {
            shards.push(Mutex::new(Shard::new()));
            index += 1;
        }
        Memory { shards, cleared: AtomicU32::new(0), codes: Mutex::new(Vec::new()) }
    }

    pub fn resolve_account<S: StateReader>(&self, base: &S, address: &Address, tx: u32, wait: &mut Wait) -> AccountResolution {
        let view = {
            let shard = locked(&self.shards[shard_of(address)]);
            shard.account(address, tx)
        };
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
                }
            }
            None => AccountResolution { info: known, estimates: 0, blocker: 0, missing },
        }
    }

    pub fn resolve_slot<S: StateReader>(&self, base: &S, address: &Address, key: &U256, tx: u32, wait: &mut Wait) -> SlotResolution {
        let check_cleared = self.cleared.load(Ordering::Acquire) != 0;
        let view = {
            let shard = locked(&self.shards[shard_of(address)]);
            shard.slot(address, key, tx, check_cleared)
        };
        match view.value {
            Some(value) => SlotResolution { value, blocker: view.blocker, absolute_blocker: view.absolute_blocker, missing: false },
            None => match base.storage_within(address, key, wait) {
                Some(value) => SlotResolution {
                    value: whole(value.add(view.delta)),
                    blocker: view.blocker,
                    absolute_blocker: view.absolute_blocker,
                    missing: false,
                },
                None => SlotResolution { value: view.delta, blocker: view.blocker, absolute_blocker: view.absolute_blocker, missing: true },
            },
        }
    }

    fn needs_base(&self, address: &Address, key: &U256, tx: u32) -> bool {
        let check_cleared = self.cleared.load(Ordering::Acquire) != 0;
        locked(&self.shards[shard_of(address)]).slot(address, key, tx, check_cleared).value.is_none()
    }

    fn glimpse_account<S: StateReader>(&self, base: &S, address: &Address, tx: u32) -> Glimpse {
        let view = {
            let shard = locked(&self.shards[shard_of(address)]);
            shard.account(address, tx)
        };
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
        let check_cleared = self.cleared.load(Ordering::Acquire) != 0;
        let view = {
            let shard = locked(&self.shards[shard_of(address)]);
            shard.slot(address, key, tx, check_cleared)
        };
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
    ) -> bool {
        let mut fresh = false;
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
                let _ = self.cleared.fetch_add(1, Ordering::AcqRel);
            }
            let mut shard = locked(&self.shards[shard_of(&write.address)]);
            if shard.record(tx, round, write, locations) {
                fresh = true;
            }
            index += 1;
        }
        index = 0;
        while index < credits.len() {
            let (address, amount) = credits[index];
            let mut shard = locked(&self.shards[shard_of(&address)]);
            if shard.credit(tx, round, &address, amount, locations) {
                fresh = true;
            }
            index += 1;
        }
        for delta in deltas.iter() {
            let mut shard = locked(&self.shards[shard_of(&delta.address)]);
            if shard.delta(tx, round, delta, locations) {
                fresh = true;
            }
        }
        fresh
    }

    pub fn mark(&self, tx: u32, locations: &[Location]) {
        let mut index: usize = 0;
        while index < locations.len() {
            let address = location_address(&locations[index]);
            let mut shard = locked(&self.shards[shard_of(&address)]);
            shard.mark(tx, &locations[index]);
            index += 1;
        }
    }

    pub fn sweep(&self, tx: u32, round: u32, locations: &[Location]) {
        let mut index: usize = 0;
        while index < locations.len() {
            let address = location_address(&locations[index]);
            let mut shard = locked(&self.shards[shard_of(&address)]);
            shard.sweep(tx, round, &locations[index]);
            index += 1;
        }
    }

    pub fn check<S: StateReader>(&self, base: &S, reads: &ReadSet, guards: &[SlotGuard], tx: u32, only_blockers: bool) -> Check {
        let mut unbounded = Wait::patient();
        let mut index: usize = 0;
        while index < reads.accounts.len() {
            let read = &reads.accounts[index];
            let now = self.resolve_account(base, &read.address, tx, &mut unbounded);
            let conflict = Conflict { address: read.address, slot: None, fields: read.fields, rewritten: false, guard: false, tainted: false };
            if (now.estimates & estimated(read.fields)) != 0 {
                return Check::Blocked(now.blocker, conflict);
            }
            if !only_blockers && !account_read_holds(&read.info, &now.info, read.fields, read.floor) {
                let mut conflict = conflict;
                conflict.fields = changed_fields(&read.info, &now.info, read.fields);
                return Check::Fails(conflict);
            }
            index += 1;
        }
        index = 0;
        while index < reads.storage.len() {
            let read = &reads.storage[index];
            let now = self.resolve_slot(base, &read.address, &read.slot, tx, &mut unbounded);
            let conflict = Conflict { address: read.address, slot: Some(read.slot), fields: 0, rewritten: false, guard: false, tainted: false };
            match now.blocker {
                Some(blocker) => return Check::Blocked(blocker, conflict),
                None => {}
            }
            if !only_blockers && now.value != read.value {
                return Check::Fails(conflict);
            }
            index += 1;
        }
        for guard in guards.iter() {
            let now = self.resolve_slot(base, &guard.address, &guard.key, tx, &mut unbounded);
            let conflict = Conflict { address: guard.address, slot: Some(guard.key), fields: 0, rewritten: false, guard: true, tainted: false };
            match now.absolute_blocker {
                Some(blocker) => return Check::Blocked(blocker, conflict),
                None => {}
            }
            if !only_blockers && !guard.predicate.holds_for(now.value) {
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

fn estimated(fields: u8) -> u8 {
    if (fields & FIELD_LIVE) != 0 {
        fields | FIELD_ALL
    } else {
        fields
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hit {
    pub address: Address,
    pub estimates: u8,
    pub storage: Option<(U256, bool)>,
    pub blocker: u32,
}

pub struct View<'a, S> {
    memory: &'a Memory,
    base: &'a S,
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
}

impl<'a, S: StateReader> View<'a, S> {
    pub fn new(memory: &'a Memory, base: &'a S) -> View<'a, S> {
        View {
            memory,
            base,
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
        }
    }

    pub fn publish(&self) {
        crate::state::publish_codes(self.base, &self.codes);
    }

    pub fn begin(&mut self, tx: u32) {
        self.tx = tx;
        self.missing = 0;
        self.wait = Wait { patience: self.base.patience(), nanos: 0, stops: 0 };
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
                if reads.accounts[at].address == hit.address && (estimated(reads.accounts[at].fields) & hit.estimates) != 0 {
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
        let before = self.wait.nanos;
        self.end_stall();
        let resolved = self.memory.resolve_account(self.base, address, self.tx, &mut self.wait);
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
        resolved.info
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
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
        let before = self.wait.nanos;
        self.end_stall();
        let resolved = self.memory.resolve_slot(self.base, address, slot, self.tx, &mut self.wait);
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
        resolved.value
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
        if !self.ahead {
            return false;
        }
        if let Some(key) = slot {
            if !self.memory.needs_base(address, key, self.tx) {
                return false;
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
        self.memory.glimpse_account(self.base, address, self.tx)
    }

    fn glimpse_slot(&mut self, address: &Address, slot: &U256) -> Option<U256> {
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
}
