use std::rc::Rc;

use evm::{AccountInfo, Address, Bytecode, Database, StateDiff, B256};
use executor::AccountWrite;
use keyed::HashMap;
use u256::U256;

use crate::fixture::AccountState;

pub struct StateAccount {
    pub info: AccountInfo,
    pub slots: HashMap<[u64; 4], U256>,
}

#[derive(Default)]
pub struct MemoryState {
    pub accounts: HashMap<Address, StateAccount>,
    codes: HashMap<B256, Rc<Bytecode>>,
}

fn nobody() -> StateAccount {
    StateAccount { info: AccountInfo::empty(), slots: HashMap::default() }
}

impl MemoryState {
    pub fn from_accounts(accounts: &[AccountState]) -> MemoryState {
        let mut state = MemoryState::default();
        for account in accounts {
            let info = AccountInfo { balance: account.balance, nonce: account.nonce, code_hash: state.insert_code(&account.code) };
            let slots = account.storage.iter().map(|(slot, value)| (slot.0, *value)).collect();
            state.accounts.insert(account.address, StateAccount { info, slots });
        }
        state
    }

    fn insert_code(&mut self, code: &[u8]) -> B256 {
        let code_hash = keccak::keccak256(code);
        self.codes.insert(code_hash, Rc::new(Bytecode::new(code)));
        code_hash
    }

    pub fn apply(&mut self, diff: &StateDiff) {
        for address in &diff.destroyed {
            self.accounts.remove(address);
        }
        self.codes.extend(diff.code.iter().cloned());
        for change in &diff.accounts {
            let account = self.accounts.entry(change.address).or_insert_with(nobody);
            account.info = change.info;
            if change.storage_wiped {
                account.slots.clear();
            }
            account.slots.extend(change.storage.iter().map(|(slot, value)| (slot.0, *value)));
        }
    }

    pub fn write(&mut self, writes: &[AccountWrite], codes: &[(B256, Vec<u8>)]) {
        for (_, code) in codes {
            self.insert_code(code);
        }
        for write in writes {
            let account = self.accounts.entry(write.address).or_insert_with(nobody);
            if write.cleared {
                account.slots.clear();
            }
            account.info = write.over(account.info);
            account.slots.extend(write.storage.iter().map(|slot| (slot.key.0, slot.value)));
            if account.info.is_empty() {
                self.accounts.remove(&write.address);
            }
        }
    }
}

impl Database for MemoryState {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.accounts.get(address).map(|account| account.info)
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        self.codes.get(code_hash).cloned().unwrap_or_else(|| Rc::new(Bytecode::empty()))
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.accounts.get(address).and_then(|account| account.slots.get(&slot.0)).copied().unwrap_or(U256::ZERO)
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        keccak::keccak256(number.to_string().as_bytes())
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        self.accounts.get(address).is_some_and(|account| account.slots.values().any(|value| !value.is_zero()))
    }
}
