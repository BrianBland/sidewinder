use std::collections::HashMap;
use std::rc::Rc;
use u256::U256;

use crate::types::{AccountInfo, Address, Bytecode, Database, Log, B256, KECCAK_EMPTY};

pub const FIELD_BALANCE: u8 = 1;
pub const FIELD_NONCE: u8 = 2;
pub const FIELD_CODE: u8 = 4;
pub const FIELD_ALL: u8 = 7;
pub const FIELD_LIVE: u8 = 8;

pub struct Slot {
    pub key: U256,
    pub db_value: U256,
    pub original: U256,
    pub present: U256,
    pub accessed_tx: u64,
}

pub struct Account {
    pub address: Address,
    pub info: AccountInfo,
    pub db_info: Option<AccountInfo>,
    pub code: Option<Rc<Bytecode>>,
    pub exists: bool,
    pub touched: bool,
    pub destroyed: bool,
    pub storage_cleared: bool,
    pub storage_wiped: bool,
    pub warm_tx: u64,
    pub created_tx: u64,
    pub read_index: usize,
    pub slot_index: HashMap<[u64; 4], u32>,
    pub slots: Vec<Slot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRead {
    pub address: Address,
    pub info: Option<AccountInfo>,
    pub fields: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageRead {
    pub address: Address,
    pub slot: U256,
    pub value: U256,
}

pub struct ReadSet {
    pub accounts: Vec<AccountRead>,
    pub storage: Vec<StorageRead>,
}

pub struct AccountDiff {
    pub address: Address,
    pub info: AccountInfo,
    pub storage: Vec<(U256, U256)>,
    pub storage_wiped: bool,
}

pub struct StateDiff {
    pub accounts: Vec<AccountDiff>,
    pub destroyed: Vec<Address>,
    pub code: Vec<(B256, Rc<Bytecode>)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Checkpoint {
    pub undo_len: usize,
    pub logs_len: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SstoreState {
    pub original: U256,
    pub present: U256,
    pub cold: bool,
}

enum Undo {
    AccountWarmed { account: usize },
    SlotWarmed { account: usize, slot: usize },
    Balance { account: usize, previous: U256 },
    Nonce { account: usize, previous: u64 },
    Code { account: usize, previous_hash: B256, previous_code: Option<Rc<Bytecode>> },
    Storage { account: usize, slot: usize, previous: U256 },
    Transient { address: Address, key: [u64; 4], previous: U256 },
    Touched { account: usize },
    Created { account: usize, previous_created_tx: u64, previous_storage_cleared: bool },
    Destroyed { account: usize },
}

pub struct Journal<D> {
    pub db: D,
    index: HashMap<Address, u32>,
    accounts: Vec<Account>,
    undo: Vec<Undo>,
    logs: Vec<Log>,
    transient: HashMap<(Address, [u64; 4]), U256>,
    reads: ReadSet,
    tx: u64,
    empty_code: Rc<Bytecode>,
}

impl<D: Database> Journal<D> {
    pub fn new(db: D) -> Journal<D> {
        Journal {
            db,
            index: HashMap::new(),
            accounts: Vec::new(),
            undo: Vec::new(),
            logs: Vec::new(),
            transient: HashMap::new(),
            reads: ReadSet { accounts: Vec::new(), storage: Vec::new() },
            tx: 1,
            empty_code: Rc::new(Bytecode::empty()),
        }
    }

    pub fn into_db(self) -> D {
        self.db
    }

    pub fn load_account(&mut self, address: &Address) -> usize {
        let found: Option<u32> = match self.index.get(address) {
            Some(position) => Some(*position),
            None => None,
        };
        match found {
            Some(position) => {
                return position as usize;
            }
            None => {}
        }
        let db_info = self.db.basic(address);
        let info = match db_info {
            Some(loaded) => loaded,
            None => AccountInfo::empty(),
        };
        let exists = match db_info {
            Some(_) => true,
            None => false,
        };
        let position = self.accounts.len();
        let read_index = self.reads.accounts.len();
        self.reads.accounts.push(AccountRead { address: *address, info: db_info, fields: 0 });
        self.accounts.push(Account {
            address: *address,
            info,
            db_info,
            code: None,
            exists,
            touched: false,
            destroyed: false,
            storage_cleared: false,
            storage_wiped: false,
            warm_tx: 0,
            created_tx: 0,
            read_index,
            slot_index: HashMap::new(),
            slots: Vec::new(),
        });
        self.index.insert(*address, position as u32);
        position
    }

    pub fn account(&self, account: usize) -> &Account {
        &self.accounts[account]
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    fn observe(&mut self, account: usize, fields: u8) {
        let read_index = self.accounts[account].read_index;
        if read_index < self.reads.accounts.len() {
            if self.reads.accounts[read_index].address == self.accounts[account].address {
                self.reads.accounts[read_index].fields |= fields;
            }
        }
    }

    pub fn warm_address(&mut self, address: &Address) -> (usize, bool) {
        let account = self.load_account(address);
        let cold = self.accounts[account].warm_tx != self.tx;
        if cold {
            self.accounts[account].warm_tx = self.tx;
            self.undo.push(Undo::AccountWarmed { account });
        }
        (account, cold)
    }

    pub fn warm_slot(&mut self, address: &Address, key: U256) {
        let account = self.load_account(address);
        let slot = self.slot_position(account, key);
        let _ = self.warm_slot_at(account, slot);
    }

    pub fn address_of(&self, account: usize) -> Address {
        self.accounts[account].address
    }

    pub fn balance(&mut self, account: usize) -> U256 {
        self.observe(account, FIELD_BALANCE);
        self.accounts[account].info.balance
    }

    pub fn nonce(&mut self, account: usize) -> u64 {
        self.observe(account, FIELD_NONCE);
        self.accounts[account].info.nonce
    }

    pub fn code_hash(&mut self, account: usize) -> B256 {
        self.observe(account, FIELD_CODE);
        self.accounts[account].info.code_hash
    }

    pub fn is_empty(&mut self, account: usize) -> bool {
        self.observe(account, FIELD_LIVE);
        self.accounts[account].info.is_empty()
    }

    pub fn exists_in_state(&mut self, account: usize) -> bool {
        self.observe(account, FIELD_ALL);
        self.accounts[account].exists || self.accounts[account].touched
    }

    pub fn is_created_in_tx(&self, account: usize) -> bool {
        self.accounts[account].created_tx == self.tx
    }

    pub fn code(&mut self, account: usize) -> Rc<Bytecode> {
        self.observe(account, FIELD_CODE);
        let cached: Option<Rc<Bytecode>> = match &self.accounts[account].code {
            Some(code) => Some(Rc::clone(code)),
            None => None,
        };
        match cached {
            Some(code) => {
                return code;
            }
            None => {}
        }
        let code_hash = self.accounts[account].info.code_hash;
        let code = if code_hash == KECCAK_EMPTY {
            Rc::clone(&self.empty_code)
        } else {
            self.db.code_by_hash(&code_hash)
        };
        self.accounts[account].code = Some(Rc::clone(&code));
        code
    }

    pub fn touch(&mut self, account: usize) {
        if !self.accounts[account].touched {
            self.accounts[account].touched = true;
            self.undo.push(Undo::Touched { account });
        }
    }

    pub fn set_balance(&mut self, account: usize, balance: U256) {
        self.touch(account);
        self.observe(account, FIELD_BALANCE);
        let previous = self.accounts[account].info.balance;
        if previous != balance {
            self.undo.push(Undo::Balance { account, previous });
            self.accounts[account].info.balance = balance;
        }
    }

    pub fn add_balance(&mut self, account: usize, amount: U256) {
        self.observe(account, FIELD_BALANCE);
        let balance = self.accounts[account].info.balance.add(amount);
        self.set_balance(account, balance);
    }

    pub fn credit(&mut self, account: usize, amount: U256) {
        self.touch(account);
        let previous = self.accounts[account].info.balance;
        let balance = previous.add(amount);
        if previous != balance {
            self.undo.push(Undo::Balance { account, previous });
            self.accounts[account].info.balance = balance;
        }
    }

    pub fn sub_balance(&mut self, account: usize, amount: U256) -> bool {
        self.observe(account, FIELD_BALANCE);
        let balance = self.accounts[account].info.balance;
        if balance.lt(amount) {
            return false;
        }
        self.set_balance(account, balance.sub(amount));
        true
    }

    pub fn transfer(&mut self, from: usize, to: usize, amount: U256) -> bool {
        self.touch(to);
        if amount.is_zero() {
            return true;
        }
        self.observe(from, FIELD_BALANCE);
        if self.accounts[from].info.balance.lt(amount) {
            return false;
        }
        if from == to {
            return true;
        }
        let _ = self.sub_balance(from, amount);
        self.credit(to, amount);
        true
    }

    pub fn set_nonce(&mut self, account: usize, nonce: u64) {
        self.touch(account);
        self.observe(account, FIELD_NONCE);
        let previous = self.accounts[account].info.nonce;
        if previous != nonce {
            self.undo.push(Undo::Nonce { account, previous });
            self.accounts[account].info.nonce = nonce;
        }
    }

    pub fn set_code(&mut self, account: usize, code_hash: B256, code: Rc<Bytecode>) {
        self.touch(account);
        self.observe(account, FIELD_CODE);
        let previous_hash = self.accounts[account].info.code_hash;
        let previous_code = std::mem::replace(&mut self.accounts[account].code, Some(code));
        self.undo.push(Undo::Code { account, previous_hash, previous_code });
        self.accounts[account].info.code_hash = code_hash;
    }

    pub fn clear_code(&mut self, account: usize) {
        let code = Rc::clone(&self.empty_code);
        self.set_code(account, KECCAK_EMPTY, code);
    }

    pub fn has_collision(&mut self, account: usize, check_storage: bool) -> bool {
        self.observe(account, FIELD_ALL);
        if self.accounts[account].info.nonce != 0 || self.accounts[account].info.code_hash != KECCAK_EMPTY {
            return true;
        }
        if !check_storage {
            return false;
        }
        let mut index: usize = 0;
        while index < self.accounts[account].slots.len() {
            if !self.accounts[account].slots[index].present.is_zero() {
                return true;
            }
            index += 1;
        }
        if self.accounts[account].storage_cleared {
            return false;
        }
        let address = self.accounts[account].address;
        self.db.has_storage(&address)
    }

    pub fn mark_created(&mut self, account: usize) {
        self.touch(account);
        let previous_created_tx = self.accounts[account].created_tx;
        let previous_storage_cleared = self.accounts[account].storage_cleared;
        self.undo.push(Undo::Created { account, previous_created_tx, previous_storage_cleared });
        self.accounts[account].created_tx = self.tx;
        self.accounts[account].storage_cleared = true;
        self.set_nonce(account, 1);
    }

    fn slot_position(&mut self, account: usize, key: U256) -> usize {
        let found: Option<u32> = match self.accounts[account].slot_index.get(&key.0) {
            Some(position) => Some(*position),
            None => None,
        };
        match found {
            Some(position) => {
                return position as usize;
            }
            None => {}
        }
        let value = if self.accounts[account].storage_cleared {
            U256::ZERO
        } else {
            let address = self.accounts[account].address;
            let loaded = self.db.storage(&address, &key);
            self.reads.storage.push(StorageRead { address, slot: key, value: loaded });
            loaded
        };
        let position = self.accounts[account].slots.len();
        self.accounts[account].slots.push(Slot {
            key,
            db_value: value,
            original: value,
            present: value,
            accessed_tx: 0,
        });
        self.accounts[account].slot_index.insert(key.0, position as u32);
        position
    }

    fn warm_slot_at(&mut self, account: usize, slot: usize) -> bool {
        if self.accounts[account].slots[slot].accessed_tx == self.tx {
            return false;
        }
        let present = self.accounts[account].slots[slot].present;
        self.accounts[account].slots[slot].accessed_tx = self.tx;
        self.accounts[account].slots[slot].original = present;
        self.undo.push(Undo::SlotWarmed { account, slot });
        true
    }

    pub fn sload(&mut self, account: usize, key: U256) -> (U256, bool) {
        let slot = self.slot_position(account, key);
        let cold = self.warm_slot_at(account, slot);
        (self.accounts[account].slots[slot].present, cold)
    }

    pub fn sstore(&mut self, account: usize, key: U256, value: U256) -> SstoreState {
        let slot = self.slot_position(account, key);
        let cold = self.warm_slot_at(account, slot);
        let original = self.accounts[account].slots[slot].original;
        let present = self.accounts[account].slots[slot].present;
        if present != value {
            self.touch(account);
            self.undo.push(Undo::Storage { account, slot, previous: present });
            self.accounts[account].slots[slot].present = value;
        }
        SstoreState { original, present, cold }
    }

    pub fn tload(&self, address: &Address, key: U256) -> U256 {
        let composite = (*address, key.0);
        match self.transient.get(&composite) {
            Some(value) => *value,
            None => U256::ZERO,
        }
    }

    pub fn tstore(&mut self, address: &Address, key: U256, value: U256) {
        let previous = self.tload(address, key);
        if previous != value {
            self.undo.push(Undo::Transient { address: *address, key: key.0, previous });
            self.transient.insert((*address, key.0), value);
        }
    }

    pub fn log(&mut self, log: Log) {
        self.logs.push(log);
    }

    pub fn logs(&self) -> &[Log] {
        self.logs.as_slice()
    }

    pub fn take_logs(&mut self) -> Vec<Log> {
        std::mem::replace(&mut self.logs, Vec::new())
    }

    pub fn selfdestruct(&mut self, account: usize, beneficiary: usize) {
        let balance = self.balance(account);
        self.touch(beneficiary);
        if account != beneficiary {
            self.set_balance(account, U256::ZERO);
            self.credit(beneficiary, balance);
        }
        if self.accounts[account].created_tx == self.tx {
            self.set_balance(account, U256::ZERO);
            if !self.accounts[account].destroyed {
                self.accounts[account].destroyed = true;
                self.undo.push(Undo::Destroyed { account });
            }
        }
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint { undo_len: self.undo.len(), logs_len: self.logs.len() }
    }

    pub fn revert(&mut self, checkpoint: Checkpoint) {
        while self.undo.len() > checkpoint.undo_len {
            match self.undo.pop() {
                Some(entry) => self.apply_undo(entry),
                None => {}
            }
        }
        self.logs.truncate(checkpoint.logs_len);
    }

    fn apply_undo(&mut self, entry: Undo) {
        match entry {
            Undo::AccountWarmed { account } => {
                self.accounts[account].warm_tx = 0;
            }
            Undo::SlotWarmed { account, slot } => {
                self.accounts[account].slots[slot].accessed_tx = 0;
            }
            Undo::Balance { account, previous } => {
                self.accounts[account].info.balance = previous;
            }
            Undo::Nonce { account, previous } => {
                self.accounts[account].info.nonce = previous;
            }
            Undo::Code { account, previous_hash, previous_code } => {
                self.accounts[account].info.code_hash = previous_hash;
                self.accounts[account].code = previous_code;
            }
            Undo::Storage { account, slot, previous } => {
                self.accounts[account].slots[slot].present = previous;
            }
            Undo::Transient { address, key, previous } => {
                self.transient.insert((address, key), previous);
            }
            Undo::Touched { account } => {
                self.accounts[account].touched = false;
            }
            Undo::Created { account, previous_created_tx, previous_storage_cleared } => {
                self.accounts[account].created_tx = previous_created_tx;
                self.accounts[account].storage_cleared = previous_storage_cleared;
            }
            Undo::Destroyed { account } => {
                self.accounts[account].destroyed = false;
            }
        }
    }

    fn settle(&mut self, account: usize) {
        self.accounts[account].touched = false;
        if self.accounts[account].destroyed || self.accounts[account].info.is_empty() {
            let had_state = match self.accounts[account].db_info {
                Some(_) => true,
                None => false,
            };
            self.accounts[account].info = AccountInfo::empty();
            self.accounts[account].code = None;
            self.accounts[account].exists = false;
            self.accounts[account].destroyed = false;
            self.accounts[account].storage_cleared = true;
            if had_state {
                self.accounts[account].storage_wiped = true;
            }
            let mut index: usize = 0;
            while index < self.accounts[account].slots.len() {
                self.accounts[account].slots[index].present = U256::ZERO;
                self.accounts[account].slots[index].db_value = U256::ZERO;
                index += 1;
            }
        } else {
            self.accounts[account].exists = true;
        }
    }

    pub fn end_tx(&mut self) {
        let mut index: usize = 0;
        while index < self.undo.len() {
            let settled: Option<usize> = match &self.undo[index] {
                Undo::Touched { account } => Some(*account),
                Undo::Destroyed { account } => Some(*account),
                _ => None,
            };
            match settled {
                Some(account) => self.settle(account),
                None => {}
            }
            index += 1;
        }
        self.undo.clear();
        self.transient.clear();
        self.tx += 1;
    }

    pub fn read_set(&self) -> &ReadSet {
        &self.reads
    }

    pub fn take_read_set(&mut self) -> ReadSet {
        std::mem::replace(&mut self.reads, ReadSet { accounts: Vec::new(), storage: Vec::new() })
    }

    pub fn finalize(&mut self) -> StateDiff {
        self.end_tx();
        let mut diff = StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() };
        let mut index: usize = 0;
        while index < self.accounts.len() {
            let account = &self.accounts[index];
            let had_state = match account.db_info {
                Some(_) => true,
                None => false,
            };
            if !account.exists {
                if had_state {
                    diff.destroyed.push(account.address);
                }
            } else {
                let mut storage: Vec<(U256, U256)> = Vec::new();
                let mut at: usize = 0;
                while at < account.slots.len() {
                    if account.slots[at].present != account.slots[at].db_value {
                        storage.push((account.slots[at].key, account.slots[at].present));
                    }
                    at += 1;
                }
                let info_changed = match account.db_info {
                    Some(previous) => previous != account.info,
                    None => true,
                };
                let code_changed = match account.db_info {
                    Some(previous) => previous.code_hash != account.info.code_hash,
                    None => true,
                };
                if code_changed && account.info.code_hash != KECCAK_EMPTY {
                    match &account.code {
                        Some(code) => diff.code.push((account.info.code_hash, Rc::clone(code))),
                        None => {}
                    }
                }
                if info_changed || storage.len() != 0 || account.storage_wiped {
                    diff.accounts.push(AccountDiff {
                        address: account.address,
                        info: account.info,
                        storage,
                        storage_wiped: account.storage_wiped,
                    });
                }
            }
            index += 1;
        }
        self.accounts.clear();
        self.index.clear();
        diff
    }
}
