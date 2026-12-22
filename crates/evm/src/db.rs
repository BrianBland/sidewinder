use keyed::HashMap;
use std::rc::Rc;
use u256::U256;

use crate::journal::StateDiff;
use crate::types::{AccountInfo, Address, Bytecode, Database, B256, KECCAK_EMPTY};

pub struct DbAccount {
    pub info: AccountInfo,
    pub storage: HashMap<[u64; 4], U256>,
}

pub struct InMemoryDb {
    pub accounts: HashMap<Address, DbAccount>,
    pub codes: HashMap<B256, Rc<Bytecode>>,
    pub block_hashes: HashMap<u64, B256>,
    empty_code: Rc<Bytecode>,
}

impl InMemoryDb {
    pub fn new() -> InMemoryDb {
        InMemoryDb {
            accounts: HashMap::default(),
            codes: HashMap::default(),
            block_hashes: HashMap::default(),
            empty_code: Rc::new(Bytecode::empty()),
        }
    }

    fn ensure_account(&mut self, address: &Address) {
        if !self.accounts.contains_key(address) {
            self.accounts.insert(*address, DbAccount { info: AccountInfo::empty(), storage: HashMap::default() });
        }
    }

    pub fn set_account(&mut self, address: &Address, balance: U256, nonce: u64) {
        self.ensure_account(address);
        match self.accounts.get_mut(address) {
            Some(account) => {
                account.info.balance = balance;
                account.info.nonce = nonce;
            }
            None => {}
        }
    }

    pub fn set_code(&mut self, address: &Address, code: &[u8]) -> B256 {
        self.ensure_account(address);
        let code_hash = if code.len() == 0 { KECCAK_EMPTY } else { keccak::keccak256(code) };
        if code.len() != 0 {
            self.codes.insert(code_hash, Rc::new(Bytecode::new(code)));
        }
        match self.accounts.get_mut(address) {
            Some(account) => {
                account.info.code_hash = code_hash;
            }
            None => {}
        }
        code_hash
    }

    pub fn set_storage(&mut self, address: &Address, slot: U256, value: U256) {
        self.ensure_account(address);
        match self.accounts.get_mut(address) {
            Some(account) => {
                if value.is_zero() {
                    account.storage.remove(&slot.0);
                } else {
                    account.storage.insert(slot.0, value);
                }
            }
            None => {}
        }
    }

    pub fn set_block_hash(&mut self, number: u64, hash: B256) {
        self.block_hashes.insert(number, hash);
    }

    pub fn account_info(&self, address: &Address) -> Option<AccountInfo> {
        match self.accounts.get(address) {
            Some(account) => Some(account.info),
            None => None,
        }
    }

    pub fn storage_value(&self, address: &Address, slot: U256) -> U256 {
        match self.accounts.get(address) {
            Some(account) => match account.storage.get(&slot.0) {
                Some(value) => *value,
                None => U256::ZERO,
            },
            None => U256::ZERO,
        }
    }

    pub fn code(&self, address: &Address) -> Rc<Bytecode> {
        match self.accounts.get(address) {
            Some(account) => match self.codes.get(&account.info.code_hash) {
                Some(code) => Rc::clone(code),
                None => Rc::clone(&self.empty_code),
            },
            None => Rc::clone(&self.empty_code),
        }
    }

    pub fn apply(&mut self, diff: &StateDiff) {
        let mut index: usize = 0;
        while index < diff.destroyed.len() {
            self.accounts.remove(&diff.destroyed[index]);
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
            self.ensure_account(&change.address);
            match self.accounts.get_mut(&change.address) {
                Some(account) => {
                    account.info = change.info;
                    if change.storage_wiped {
                        account.storage.clear();
                    }
                    let mut at: usize = 0;
                    while at < change.storage.len() {
                        let slot = change.storage[at].0;
                        let value = change.storage[at].1;
                        if value.is_zero() {
                            account.storage.remove(&slot.0);
                        } else {
                            account.storage.insert(slot.0, value);
                        }
                        at += 1;
                    }
                }
                None => {}
            }
            index += 1;
        }
    }
}

impl Database for InMemoryDb {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.account_info(address)
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        match self.codes.get(code_hash) {
            Some(code) => Rc::clone(code),
            None => Rc::clone(&self.empty_code),
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.storage_value(address, *slot)
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.block_hashes.get(&number) {
            Some(hash) => *hash,
            None => [0u8; 32],
        }
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        match self.accounts.get(address) {
            Some(account) => account.storage.len() != 0,
            None => false,
        }
    }
}
