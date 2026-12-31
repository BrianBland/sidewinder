use keyed::HashMap;

use coil::Error;
use coil::Store;
use evm::AccountInfo;
use evm::Address;
use evm::B256;
use node::Backing;
use sched::StateReader;
use u256::U256;

pub struct CoilBacking<'a> {
    store: &'a mut Store,
    hashes: &'a HashMap<u64, B256>,
    pub failure: Option<Error>,
    pub account_reads: u64,
    pub storage_reads: u64,
    pub code_reads: u64,
    pub misses: [u64; 6],
    pub trace: Option<Vec<(bool, Address, Option<U256>)>>,
    witness: Option<&'a std::cell::Cell<Option<Error>>>,
}

impl<'a> CoilBacking<'a> {
    pub fn new(store: &'a mut Store, hashes: &'a HashMap<u64, B256>) -> CoilBacking<'a> {
        CoilBacking { store, hashes, failure: None, account_reads: 0, storage_reads: 0, code_reads: 0, misses: [0u64; 6], trace: None, witness: None }
    }

    pub fn watched(store: &'a mut Store, hashes: &'a HashMap<u64, B256>, witness: &'a std::cell::Cell<Option<Error>>) -> CoilBacking<'a> {
        CoilBacking { witness: Some(witness), ..CoilBacking::new(store, hashes) }
    }

    fn fail(&mut self, error: Error) {
        if self.failure.is_none() {
            self.failure = Some(error);
            if let Some(witness) = self.witness {
                witness.set(Some(error));
            }
        }
    }
}

impl<'a> Backing for CoilBacking<'a> {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        self.account_reads += 1;
        let before = self.store.stats().page_misses;
        let read = self.store.account(address);
        let missed = self.store.stats().page_misses - before;
        if let Some(trace) = self.trace.as_mut() {
            trace.push((missed > 0, *address, None));
        }
        match read {
            Ok(Some(value)) => {
                self.misses[0] += missed;
                Some(AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash })
            }
            Ok(None) => {
                self.misses[1] += missed;
                None
            }
            Err(error) => {
                self.fail(error);
                None
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.storage_reads += 1;
        let before = self.store.stats().page_misses;
        let read = self.store.storage(address, &slot.to_be_bytes());
        let missed = self.store.stats().page_misses - before;
        if let Some(trace) = self.trace.as_mut() {
            trace.push((missed > 0, *address, Some(*slot)));
        }
        match read {
            Ok(value) => {
                if value.is_zero() {
                    self.misses[3] += missed;
                } else {
                    self.misses[2] += missed;
                }
                value
            }
            Err(error) => {
                self.fail(error);
                U256::ZERO
            }
        }
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        self.code_reads += 1;
        let mut out = Vec::new();
        let before = self.store.stats().page_misses;
        let read = self.store.code(code_hash, &mut out);
        self.misses[4] += self.store.stats().page_misses - before;
        match read {
            Ok(true) => out,
            Ok(false) => {
                self.fail(Error::Missing);
                Vec::new()
            }
            Err(error) => {
                self.fail(error);
                Vec::new()
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.hashes.get(&number) {
            Some(hash) => *hash,
            None => {
                self.fail(Error::Missing);
                [0u8; 32]
            }
        }
    }
}

pub struct Beneath<T>(pub T);

impl<T: StateReader> Backing for Beneath<T> {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        self.0.account(address).flatten()
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.0.storage(address, slot).unwrap_or(U256::ZERO)
    }

    fn code(&mut self, hash: &B256) -> Vec<u8> {
        self.0.code(hash).unwrap_or_default()
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.0.block_hash(number).unwrap_or([0; 32])
    }
}
