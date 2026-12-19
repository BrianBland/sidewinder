use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;

use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::B256;
use evm::KECCAK_EMPTY;
use u256::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountState {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
}

pub struct Prestate {
    pub number: u64,
    pub accounts: Vec<(Address, Option<AccountState>)>,
    pub storage: Vec<(Address, U256, U256)>,
    pub block_hashes: Vec<(u64, B256)>,
}

impl Prestate {
    pub fn new(number: u64) -> Prestate {
        Prestate { number, accounts: Vec::new(), storage: Vec::new(), block_hashes: Vec::new() }
    }
}

pub struct CodeStore {
    codes: HashMap<B256, Rc<Bytecode>>,
}

impl CodeStore {
    pub fn new() -> CodeStore {
        CodeStore { codes: HashMap::new() }
    }

    pub fn add(&mut self, code: &[u8]) -> B256 {
        if code.len() == 0 {
            return KECCAK_EMPTY;
        }
        let code_hash = keccak::keccak256(code);
        if !self.codes.contains_key(&code_hash) {
            self.codes.insert(code_hash, Rc::new(Bytecode::new(code)));
        }
        code_hash
    }

    pub fn get(&self, code_hash: &B256) -> Option<Rc<Bytecode>> {
        match self.codes.get(code_hash) {
            Some(code) => Some(Rc::clone(code)),
            None => None,
        }
    }
}

pub struct WindowDb {
    accounts: HashMap<Address, Option<AccountInfo>>,
    slots: HashMap<(Address, [u64; 4]), U256>,
    block_hashes: HashMap<u64, B256>,
    codes: HashMap<B256, Rc<Bytecode>>,
    empty_code: Rc<Bytecode>,
    misses: Rc<Cell<u32>>,
}

impl WindowDb {
    pub fn merge(first_block: u64, prestates: &[&Prestate], codes: &CodeStore, misses: Rc<Cell<u32>>) -> WindowDb {
        let mut db = WindowDb {
            accounts: HashMap::new(),
            slots: HashMap::new(),
            block_hashes: HashMap::new(),
            codes: HashMap::new(),
            empty_code: Rc::new(Bytecode::empty()),
            misses,
        };
        let mut applied: Vec<bool> = Vec::with_capacity(prestates.len());
        let mut index: usize = 0;
        while index < prestates.len() {
            applied.push(false);
            index += 1;
        }
        loop {
            let mut pick: usize = prestates.len();
            index = 0;
            while index < prestates.len() {
                let number = prestates[index].number;
                if !applied[index] && number >= first_block && (pick == prestates.len() || number < prestates[pick].number)
                {
                    pick = index;
                }
                index += 1;
            }
            if pick == prestates.len() {
                break;
            }
            db.overlay(first_block, prestates[pick], codes);
            applied[pick] = true;
        }
        db
    }

    fn overlay(&mut self, first_block: u64, prestate: &Prestate, codes: &CodeStore) {
        let mut index: usize = 0;
        while index < prestate.accounts.len() {
            let (address, state) = prestate.accounts[index];
            let info = match state {
                Some(state) => {
                    if state.code_hash != KECCAK_EMPTY {
                        match codes.get(&state.code_hash) {
                            Some(code) => {
                                self.codes.insert(state.code_hash, code);
                            }
                            None => {}
                        }
                    }
                    Some(AccountInfo { balance: state.balance, nonce: state.nonce, code_hash: state.code_hash })
                }
                None => None,
            };
            if !self.accounts.contains_key(&address) {
                self.accounts.insert(address, info);
            }
            index += 1;
        }
        index = 0;
        while index < prestate.storage.len() {
            let (address, slot, value) = prestate.storage[index];
            if !self.slots.contains_key(&(address, slot.0)) {
                self.slots.insert((address, slot.0), value);
            }
            index += 1;
        }
        index = 0;
        while index < prestate.block_hashes.len() {
            let (number, hash) = prestate.block_hashes[index];
            if number < first_block {
                self.block_hashes.insert(number, hash);
            }
            index += 1;
        }
    }

    pub fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.accounts.get(address) {
            Some(found) => Some(*found),
            None => None,
        }
    }

    pub fn slot(&self, address: &Address, slot: U256) -> Option<U256> {
        match self.slots.get(&(*address, slot.0)) {
            Some(value) => Some(*value),
            None => None,
        }
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    fn miss(&self) {
        self.misses.set(self.misses.get() + 1);
    }
}

impl Database for WindowDb {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.accounts.get(address) {
            Some(found) => *found,
            None => {
                self.miss();
                None
            }
        }
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        match self.codes.get(code_hash) {
            Some(code) => Rc::clone(code),
            None => {
                if *code_hash != KECCAK_EMPTY {
                    self.miss();
                }
                Rc::clone(&self.empty_code)
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        match self.slots.get(&(*address, slot.0)) {
            Some(value) => *value,
            None => {
                self.miss();
                U256::ZERO
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.block_hashes.get(&number) {
            Some(hash) => *hash,
            None => {
                self.miss();
                [0u8; 32]
            }
        }
    }

    fn has_storage(&mut self, _address: &Address) -> bool {
        false
    }
}
