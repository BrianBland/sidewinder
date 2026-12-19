use std::collections::HashMap;

use coil::Store;
use evm::AccountInfo;
use evm::Address;
use evm::B256;
use node::Backing;
use u256::U256;

pub struct ProbeBacking<'a> {
    store: &'a mut Store,
    hashes: &'a HashMap<u64, B256>,
    pub misses: u64,
    pub failed: bool,
}

impl<'a> ProbeBacking<'a> {
    pub fn new(store: &'a mut Store, hashes: &'a HashMap<u64, B256>) -> ProbeBacking<'a> {
        ProbeBacking { store, hashes, misses: 0, failed: false }
    }
}

impl<'a> Backing for ProbeBacking<'a> {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.store.try_account(address) {
            Ok(Some(Some(value))) => Some(AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash }),
            Ok(Some(None)) => None,
            Ok(None) => {
                self.misses += 1;
                None
            }
            Err(_) => {
                self.failed = true;
                None
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        match self.store.try_storage(address, &slot.to_be_bytes()) {
            Ok(Some(value)) => value,
            Ok(None) => {
                self.misses += 1;
                U256::ZERO
            }
            Err(_) => {
                self.failed = true;
                U256::ZERO
            }
        }
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        let mut out = Vec::new();
        match self.store.code(code_hash, &mut out) {
            Ok(true) => out,
            _ => {
                self.failed = true;
                Vec::new()
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.hashes.get(&number) {
            Some(hash) => *hash,
            None => [0u8; 32],
        }
    }
}
