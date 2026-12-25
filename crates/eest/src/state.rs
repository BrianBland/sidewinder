use keyed::{HashMap, Keyed};
use std::hash::BuildHasher;
use std::rc::Rc;
use u256::U256;

use executor::AccountWrite;
use evm::{AccountInfo, Address, Bytecode, Database, Glimpse, StateDiff, B256, KECCAK_EMPTY};

use crate::fixture::AccountState;

pub struct StateAccount {
    pub address: Address,
    pub info: AccountInfo,
    pub live: bool,
    pub slots: Vec<(U256, U256)>,
    pub slot_index: HashMap<[u64; 4], u32>,
}

pub struct MemoryState {
    pub accounts: Vec<StateAccount>,
    pub index: HashMap<Address, u32>,
    pub codes: HashMap<B256, Rc<Bytecode>>,
    pub haze: u64,
    awaited: Option<(Address, Option<[u64; 4]>)>,
    empty_code: Rc<Bytecode>,
}

fn decimal_block_hash(number: u64) -> B256 {
    let mut digits = [0u8; 20];
    let mut count: usize = 0;
    let mut rest = number;
    loop {
        digits[count] = 0x30 + ((rest % 10) as u8);
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let mut text: Vec<u8> = Vec::with_capacity(count);
    while count > 0 {
        count -= 1;
        text.push(digits[count]);
    }
    keccak::keccak256(text.as_slice())
}

impl MemoryState {
    pub fn new() -> MemoryState {
        MemoryState {
            accounts: Vec::new(),
            index: HashMap::default(),
            codes: HashMap::default(),
            haze: 0,
            awaited: None,
            empty_code: Rc::new(Bytecode::empty()),
        }
    }

    pub fn from_accounts(accounts: &[AccountState]) -> MemoryState {
        let mut state = MemoryState::new();
        let mut index: usize = 0;
        while index < accounts.len() {
            let source = &accounts[index];
            let position = state.ensure(&source.address);
            let code_hash = state.insert_code(source.code.as_slice());
            state.accounts[position].live = true;
            state.accounts[position].info =
                AccountInfo { balance: source.balance, nonce: source.nonce, code_hash };
            let mut at: usize = 0;
            while at < source.storage.len() {
                state.set_slot(position, source.storage[at].0, source.storage[at].1);
                at += 1;
            }
            index += 1;
        }
        state
    }

    fn hidden(&self, address: &Address, slot: Option<&U256>) -> bool {
        let read = (*address, slot.map(|slot| slot.0));
        self.awaited == Some(read) || Keyed::from_seed(self.haze, 0).hash_one(read) % 4 == 0
    }

    pub fn insert_code(&mut self, code: &[u8]) -> B256 {
        if code.len() == 0 {
            return KECCAK_EMPTY;
        }
        let code_hash = keccak::keccak256(code);
        self.codes.insert(code_hash, Rc::new(Bytecode::new(code)));
        code_hash
    }

    pub fn position(&self, address: &Address) -> Option<usize> {
        match self.index.get(address) {
            Some(found) => Some(*found as usize),
            None => None,
        }
    }

    pub fn ensure(&mut self, address: &Address) -> usize {
        match self.position(address) {
            Some(found) => found,
            None => {
                let position = self.accounts.len();
                self.accounts.push(StateAccount {
                    address: *address,
                    info: AccountInfo::empty(),
                    live: false,
                    slots: Vec::new(),
                    slot_index: HashMap::default(),
                });
                self.index.insert(*address, position as u32);
                position
            }
        }
    }

    pub fn set_slot(&mut self, position: usize, key: U256, value: U256) {
        let found: Option<u32> = match self.accounts[position].slot_index.get(&key.0) {
            Some(slot) => Some(*slot),
            None => None,
        };
        match found {
            Some(slot) => {
                self.accounts[position].slots[slot as usize].1 = value;
            }
            None => {
                let slot = self.accounts[position].slots.len();
                self.accounts[position].slots.push((key, value));
                self.accounts[position].slot_index.insert(key.0, slot as u32);
            }
        }
    }

    pub fn slot(&self, position: usize, key: U256) -> U256 {
        match self.accounts[position].slot_index.get(&key.0) {
            Some(slot) => self.accounts[position].slots[*slot as usize].1,
            None => U256::ZERO,
        }
    }

    fn clear_storage(&mut self, position: usize) {
        self.accounts[position].slots.clear();
        self.accounts[position].slot_index.clear();
    }

    pub fn code_of(&self, position: usize) -> Rc<Bytecode> {
        match self.codes.get(&self.accounts[position].info.code_hash) {
            Some(code) => Rc::clone(code),
            None => Rc::clone(&self.empty_code),
        }
    }

    pub fn apply(&mut self, diff: &StateDiff) {
        let mut index: usize = 0;
        while index < diff.destroyed.len() {
            let position = self.ensure(&diff.destroyed[index]);
            self.accounts[position].live = false;
            self.accounts[position].info = AccountInfo::empty();
            self.clear_storage(position);
            index += 1;
        }
        index = 0;
        while index < diff.code.len() {
            self.codes.insert(diff.code[index].0, Rc::clone(&diff.code[index].1));
            index += 1;
        }
        index = 0;
        while index < diff.accounts.len() {
            let change = &diff.accounts[index];
            let position = self.ensure(&change.address);
            self.accounts[position].live = true;
            self.accounts[position].info = change.info;
            if change.storage_wiped {
                self.clear_storage(position);
            }
            let mut at: usize = 0;
            while at < change.storage.len() {
                self.set_slot(position, change.storage[at].0, change.storage[at].1);
                at += 1;
            }
            index += 1;
        }
    }
}

impl MemoryState {
    pub fn write(&mut self, writes: &[AccountWrite], codes: &[(B256, Vec<u8>)]) {
        for (_, code) in codes {
            self.insert_code(code.as_slice());
        }
        for write in writes {
            let position = self.ensure(&write.address);
            if write.cleared {
                self.clear_storage(position);
            }
            let account = &mut self.accounts[position];
            account.info.balance = write.balance.unwrap_or(account.info.balance);
            account.info.nonce = write.nonce.unwrap_or(account.info.nonce);
            account.info.code_hash = write.code.unwrap_or(account.info.code_hash);
            account.live = !account.info.is_empty();
            for slot in &write.storage {
                self.set_slot(position, slot.key, slot.value);
            }
        }
    }
}

impl Database for MemoryState {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.position(address) {
            Some(position) => {
                if self.accounts[position].live {
                    Some(self.accounts[position].info)
                } else {
                    None
                }
            }
            None => None,
        }
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        match self.codes.get(code_hash) {
            Some(code) => Rc::clone(code),
            None => Rc::clone(&self.empty_code),
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        match self.position(address) {
            Some(position) => self.slot(position, *slot),
            None => U256::ZERO,
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        decimal_block_hash(number)
    }

    fn stalls(&mut self, address: &Address, slot: Option<&U256>) -> bool {
        self.awaited = Some((*address, slot.map(|slot| slot.0)));
        self.haze != 0
    }

    fn landed(&mut self) -> bool {
        false
    }

    fn glimpse_account(&mut self, address: &Address) -> Glimpse {
        if self.hidden(address, None) {
            return Glimpse::Pending;
        }
        Glimpse::Known { info: self.basic(address), balance_unknown: false }
    }

    fn glimpse_slot(&mut self, address: &Address, slot: &U256) -> Option<U256> {
        if self.hidden(address, Some(slot)) {
            return None;
        }
        Some(self.storage(address, slot))
    }

    fn glimpse_code(&mut self, code_hash: &B256) -> Option<Rc<Bytecode>> {
        Some(self.code_by_hash(code_hash))
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        match self.position(address) {
            Some(position) => {
                let mut index: usize = 0;
                while index < self.accounts[position].slots.len() {
                    if !self.accounts[position].slots[index].1.is_zero() {
                        return true;
                    }
                    index += 1;
                }
                false
            }
            None => false,
        }
    }
}
