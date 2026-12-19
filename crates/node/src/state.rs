use std::collections::HashMap;
use std::rc::Rc;

use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::StateDiff;
use evm::B256;
use evm::KECCAK_EMPTY;
use u256::U256;

pub trait Backing {
    fn account(&mut self, address: &Address) -> Option<AccountInfo>;
    fn storage(&mut self, address: &Address, slot: &U256) -> U256;
    fn code(&mut self, code_hash: &B256) -> Vec<u8>;
    fn block_hash(&mut self, number: u64) -> B256;
}

pub struct Overlay<B> {
    backing: B,
    accounts: HashMap<Address, Option<AccountInfo>>,
    storage: HashMap<Address, HashMap<[u64; 4], U256>>,
    wiped: HashMap<Address, bool>,
    codes: HashMap<B256, Rc<Bytecode>>,
    hashes: HashMap<u64, B256>,
    empty: Rc<Bytecode>,
    pub backing_account_reads: u64,
    pub backing_storage_reads: u64,
    pub backing_code_reads: u64,
}

impl<B: Backing> Overlay<B> {
    pub fn new(backing: B) -> Overlay<B> {
        Overlay {
            backing,
            accounts: HashMap::new(),
            storage: HashMap::new(),
            wiped: HashMap::new(),
            codes: HashMap::new(),
            hashes: HashMap::new(),
            empty: Rc::new(Bytecode::empty()),
            backing_account_reads: 0,
            backing_storage_reads: 0,
            backing_code_reads: 0,
        }
    }

    pub fn backing_mut(&mut self) -> &mut B {
        &mut self.backing
    }

    pub fn set_block_hash(&mut self, number: u64, hash: &B256) {
        self.hashes.insert(number, *hash);
    }

    pub fn tracked_accounts(&self) -> usize {
        self.accounts.len()
    }

    fn wipe(&mut self, address: &Address) {
        self.storage.remove(address);
        self.wiped.insert(*address, true);
    }

    pub fn apply(&mut self, diff: &StateDiff) {
        let mut index = 0usize;
        while index < diff.code.len() {
            let (hash, code) = &diff.code[index];
            self.codes.insert(*hash, Rc::clone(code));
            index += 1;
        }
        index = 0;
        while index < diff.destroyed.len() {
            let address = diff.destroyed[index];
            self.wipe(&address);
            self.accounts.insert(address, None);
            index += 1;
        }
        index = 0;
        while index < diff.accounts.len() {
            let account = &diff.accounts[index];
            if account.storage_wiped {
                self.wipe(&account.address);
            }
            self.accounts.insert(account.address, Some(account.info));
            if account.storage.len() > 0 {
                if !self.storage.contains_key(&account.address) {
                    self.storage.insert(account.address, HashMap::new());
                }
                match self.storage.get_mut(&account.address) {
                    Some(slots) => {
                        let mut at = 0usize;
                        while at < account.storage.len() {
                            let (slot, value) = account.storage[at];
                            slots.insert(slot.0, value);
                            at += 1;
                        }
                    }
                    None => {}
                }
            }
            index += 1;
        }
    }
}

impl<B: Backing> Database for Overlay<B> {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.accounts.get(address) {
            Some(found) => return *found,
            None => {}
        }
        self.backing_account_reads += 1;
        let loaded = self.backing.account(address);
        self.accounts.insert(*address, loaded);
        loaded
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        if *code_hash == KECCAK_EMPTY {
            return Rc::clone(&self.empty);
        }
        match self.codes.get(code_hash) {
            Some(code) => return Rc::clone(code),
            None => {}
        }
        self.backing_code_reads += 1;
        let bytes = self.backing.code(code_hash);
        let code = Rc::new(Bytecode::new(bytes.as_slice()));
        self.codes.insert(*code_hash, Rc::clone(&code));
        code
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        match self.storage.get(address) {
            Some(slots) => match slots.get(&slot.0) {
                Some(value) => return *value,
                None => {}
            },
            None => {}
        }
        if self.wiped.contains_key(address) {
            return U256::ZERO;
        }
        self.backing_storage_reads += 1;
        let value = self.backing.storage(address, slot);
        if !self.storage.contains_key(address) {
            self.storage.insert(*address, HashMap::new());
        }
        match self.storage.get_mut(address) {
            Some(slots) => {
                slots.insert(slot.0, value);
            }
            None => {}
        }
        value
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.hashes.get(&number) {
            Some(hash) => return *hash,
            None => {}
        }
        let hash = self.backing.block_hash(number);
        self.hashes.insert(number, hash);
        hash
    }

    fn has_storage(&mut self, _address: &Address) -> bool {
        false
    }
}
