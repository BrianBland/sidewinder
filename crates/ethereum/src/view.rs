use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::FrozenCode;
use evm::B256;
use executor::AccountWrite;
use keyed::HashMap;
use sched::load_code;
use sched::publish_codes;
use sched::StateReader;
use sched::Wait;
use u256::U256;

pub struct Codes {
    pub(crate) held: HashMap<B256, Rc<Bytecode>>,
    empty: Rc<Bytecode>,
}

impl Codes {
    pub fn new() -> Codes {
        Codes { held: HashMap::default(), empty: Rc::new(Bytecode::empty()) }
    }

    pub fn trim(&mut self, most_bytes: usize) {
        let mut size = 0usize;
        for code in self.held.values() {
            size = size.saturating_add(code.len());
        }
        if size > most_bytes {
            self.held.clear();
        }
    }
}

pub struct UnitDb<'r, R> {
    reader: &'r R,
    codes: &'r mut Codes,
    pub missing: u32,
}

impl<'r, R: StateReader> UnitDb<'r, R> {
    pub fn new(reader: &'r R, codes: &'r mut Codes) -> UnitDb<'r, R> {
        UnitDb { reader, codes, missing: 0 }
    }

    fn known<T>(&mut self, found: Option<T>, otherwise: T) -> T {
        match found {
            Some(value) => value,
            None => {
                self.missing += 1;
                otherwise
            }
        }
    }
}

impl<R: StateReader> Database for UnitDb<'_, R> {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        let found = self.reader.account(address);
        self.known(found, None)
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        let empty = Rc::clone(&self.codes.empty);
        let found = load_code(self.reader, &mut self.codes.held, &empty, code_hash, &mut Wait::patient());
        self.known(found, empty)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        let found = self.reader.storage(address, slot);
        self.known(found, U256::ZERO)
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        let found = self.reader.block_hash(number);
        self.known(found, [0u8; 32])
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        self.reader.has_storage(address)
    }

    fn basic_since(&mut self, _address: &Address, base: Option<AccountInfo>) -> Option<AccountInfo> {
        base
    }

    fn storage_since(&mut self, _address: &Address, _slot: &U256, base: U256) -> U256 {
        base
    }
}

pub struct StateDb<R> {
    pub reader: R,
    pub missing: u32,
    codes: Codes,
}

impl<R: StateReader> StateDb<R> {
    pub fn new(reader: R) -> StateDb<R> {
        StateDb { reader, missing: 0, codes: Codes::new() }
    }

    pub fn publish(&self) {
        publish_codes(&self.reader, &self.codes.held);
    }

    fn with<T>(&mut self, read: impl FnOnce(&mut UnitDb<'_, R>) -> T) -> T {
        let mut unit = UnitDb { reader: &self.reader, codes: &mut self.codes, missing: 0 };
        let out = read(&mut unit);
        self.missing += unit.missing;
        out
    }
}

impl<R: StateReader> Database for StateDb<R> {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.with(|unit| unit.basic(address))
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        self.with(|unit| unit.code_by_hash(code_hash))
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.with(|unit| unit.storage(address, slot))
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.with(|unit| unit.block_hash(number))
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        self.reader.has_storage(address)
    }
}

#[derive(Default)]
struct Written {
    accounts: HashMap<Address, Option<AccountInfo>>,
    slots: HashMap<Address, HashMap<[u64; 4], U256>>,
    codes: HashMap<B256, Vec<u8>>,
}

pub(crate) struct Overlay<'b, S> {
    base: &'b S,
    written: RefCell<Written>,
}

impl<'b, S: StateReader> Overlay<'b, S> {
    pub(crate) fn new(base: &'b S) -> Overlay<'b, S> {
        Overlay { base, written: RefCell::new(Written::default()) }
    }

    pub(crate) fn apply(&self, writes: &[AccountWrite], codes: &[(B256, Vec<u8>)]) -> bool {
        for write in writes.iter() {
            let Some(before) = self.account(&write.address) else {
                return false;
            };
            let before = before.unwrap_or(AccountInfo::EMPTY);
            let after = AccountInfo {
                balance: write.balance.unwrap_or(before.balance),
                nonce: write.nonce.unwrap_or(before.nonce),
                code_hash: write.code.unwrap_or(before.code_hash),
            };
            let mut written = self.written.borrow_mut();
            written.accounts.insert(write.address, if after == AccountInfo::EMPTY { None } else { Some(after) });
            if !written.slots.contains_key(&write.address) {
                written.slots.insert(write.address, HashMap::default());
            }
            if let Some(slots) = written.slots.get_mut(&write.address) {
                for slot in write.storage.iter() {
                    slots.insert(slot.key.0, slot.value);
                }
            }
        }
        for (hash, code) in codes.iter() {
            self.written.borrow_mut().codes.insert(*hash, code.clone());
        }
        true
    }
}

impl<S: StateReader> StateReader for Overlay<'_, S> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        if let Some(found) = self.written.borrow().accounts.get(address) {
            return Some(*found);
        }
        self.base.account(address)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        if let Some(found) = self.written.borrow().slots.get(address).and_then(|slots| slots.get(&slot.0)) {
            return Some(*found);
        }
        self.base.storage(address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        if let Some(found) = self.written.borrow().codes.get(code_hash) {
            return Some(found.clone());
        }
        self.base.code(code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.base.block_hash(number)
    }

    fn has_storage(&self, address: &Address) -> bool {
        self.written.borrow().slots.get(address).is_some_and(|slots| slots.values().any(|value| !value.is_zero())) || self.base.has_storage(address)
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.base.image(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.base.publish(code_hash, image);
    }
}
