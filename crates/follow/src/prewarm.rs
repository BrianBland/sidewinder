use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chainspec::ChainConfig;
use coil::codec::Locator;
use coil::view::StoreRead;
use coil::AccountValue;
use evm::AccountInfo;
use evm::Address;
use evm::BlockEnv;
use evm::NativeSet;
use evm::B256;
use executor::Simulation;
use executor::Simulator;
use node::Backing;
use node::ExecHeader;
use node::Overlay;
use u256::U256;

pub struct CodeMirror {
    codes: Mutex<HashMap<B256, Arc<Vec<u8>>>>,
    budget: usize,
}

impl CodeMirror {
    pub fn new(budget: usize) -> CodeMirror {
        CodeMirror { codes: Mutex::new(HashMap::new()), budget }
    }

    pub fn get(&self, hash: &B256) -> Option<Arc<Vec<u8>>> {
        match self.codes.lock() {
            Ok(codes) => codes.get(hash).cloned(),
            Err(poisoned) => poisoned.into_inner().get(hash).cloned(),
        }
    }

    pub fn contains(&self, hash: &B256) -> bool {
        self.get(hash).is_some()
    }

    pub fn put(&self, hash: &B256, code: Vec<u8>) {
        let mut codes = match self.codes.lock() {
            Ok(codes) => codes,
            Err(poisoned) => poisoned.into_inner(),
        };
        if codes.len() >= self.budget {
            codes.clear();
        }
        codes.insert(*hash, Arc::new(code));
    }
}

pub struct WarmAccount {
    pub address: Address,
    pub key: [u8; 32],
    pub value: Option<AccountValue>,
}

pub struct WarmSlot {
    pub address: Address,
    pub slot: [u8; 32],
    pub account_key: [u8; 32],
    pub slot_key: [u8; 32],
    pub value: U256,
}

pub struct Prewarmed {
    pub accounts: Vec<WarmAccount>,
    pub slots: Vec<WarmSlot>,
    pub missing_codes: Vec<B256>,
    pub misses: u64,
    pub runs: u64,
}

impl Prewarmed {
    fn new() -> Prewarmed {
        Prewarmed { accounts: Vec::new(), slots: Vec::new(), missing_codes: Vec::new(), misses: 0, runs: 0 }
    }
}

struct WarmBacking<'a> {
    read: &'a StoreRead<'a>,
    mirror: &'a CodeMirror,
    hashes: &'a HashMap<u64, B256>,
    located: HashMap<Address, Option<([u8; 32], Locator)>>,
    out: Prewarmed,
}

impl<'a> WarmBacking<'a> {
    fn locate(&mut self, address: &Address) -> Option<Option<([u8; 32], Locator)>> {
        if let Some(found) = self.located.get(address) {
            return Some(*found);
        }
        let key = keccak::keccak256_20(address);
        match self.read.account(&key) {
            Ok(Some((value, locator))) => {
                self.located.insert(*address, Some((key, locator)));
                self.out.accounts.push(WarmAccount { address: *address, key, value: Some(value) });
                Some(Some((key, locator)))
            }
            Ok(None) => {
                self.located.insert(*address, None);
                self.out.accounts.push(WarmAccount { address: *address, key, value: None });
                Some(None)
            }
            Err(_) => {
                self.out.misses += 1;
                None
            }
        }
    }
}

impl<'a> Backing for WarmBacking<'a> {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        let key = keccak::keccak256_20(address);
        match self.read.account(&key) {
            Ok(Some((value, locator))) => {
                if !self.located.contains_key(address) {
                    self.located.insert(*address, Some((key, locator)));
                    self.out.accounts.push(WarmAccount { address: *address, key, value: Some(value) });
                }
                Some(AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash })
            }
            Ok(None) => {
                if !self.located.contains_key(address) {
                    self.located.insert(*address, None);
                    self.out.accounts.push(WarmAccount { address: *address, key, value: None });
                }
                None
            }
            Err(_) => {
                self.out.misses += 1;
                None
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        let (account_key, locator) = match self.locate(address) {
            Some(Some(found)) => found,
            Some(None) => return U256::ZERO,
            None => return U256::ZERO,
        };
        let slot_bytes = slot.to_be_bytes();
        let slot_key = keccak::keccak256_32(&slot_bytes);
        match self.read.slot(&locator, &account_key, &slot_key) {
            Ok(value) => {
                self.out.slots.push(WarmSlot { address: *address, slot: slot_bytes, account_key, slot_key, value });
                value
            }
            Err(_) => {
                self.out.misses += 1;
                U256::ZERO
            }
        }
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        match self.mirror.get(code_hash) {
            Some(code) => code.as_ref().clone(),
            None => {
                self.out.missing_codes.push(*code_hash);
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

fn worker<N: NativeSet>(chain: &ChainConfig, read: &StoreRead, mirror: &CodeMirror, hashes: &HashMap<u64, B256>, natives: &N, block: &BlockEnv, transactions: &[&[u8]], senders: &[Address], next: &AtomicUsize) -> Prewarmed {
    let backing = WarmBacking { read, mirror, hashes, located: HashMap::new(), out: Prewarmed::new() };
    let mut simulator = match Simulator::new(chain, Overlay::new(backing), natives, block.clone()) {
        Ok(simulator) => simulator,
        Err(_) => return Prewarmed::new(),
    };
    let mut runs = 0u64;
    loop {
        let at = next.fetch_add(1, Ordering::Relaxed);
        if at >= transactions.len() {
            break;
        }
        let tx = match types::decode(transactions[at]) {
            Ok(tx) => tx,
            Err(_) => continue,
        };
        if tx.is_deposit() || (tx.to.is_some() && tx.input().is_empty()) {
            continue;
        }
        let call = Simulation { from: senders[at], to: tx.to, value: tx.value, input: tx.input().to_vec(), gas_price: U256::ZERO };
        let _ = simulator.run(&call, tx.gas_limit);
        runs += 1;
    }
    let mut overlay = simulator.into_db();
    let backing = overlay.backing_mut();
    let mut out = std::mem::replace(&mut backing.out, Prewarmed::new());
    out.runs = runs;
    out
}

pub fn prewarm<N: NativeSet + Sync>(chain: &ChainConfig, read: &StoreRead, mirror: &CodeMirror, hashes: &HashMap<u64, B256>, natives: &N, header: &ExecHeader, transactions: &[&[u8]], senders: &[Address], workers: usize) -> Prewarmed {
    let block = BlockEnv {
        number: header.number,
        coinbase: header.coinbase,
        timestamp: header.timestamp,
        gas_limit: header.gas_limit,
        basefee: header.base_fee,
        prevrandao: header.prevrandao,
        blob_basefee: U256::ONE,
    };
    let next = AtomicUsize::new(0);
    let parts: Vec<Prewarmed> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut spawned = 1usize;
        while spawned < workers {
            handles.push(scope.spawn(|| worker(chain, read, mirror, hashes, natives, &block, transactions, senders, &next)));
            spawned += 1;
        }
        let mut parts = vec![worker(chain, read, mirror, hashes, natives, &block, transactions, senders, &next)];
        for handle in handles {
            if let Ok(part) = handle.join() {
                parts.push(part);
            }
        }
        parts
    });
    let mut merged = Prewarmed::new();
    for part in parts.into_iter() {
        merged.accounts.extend(part.accounts);
        merged.slots.extend(part.slots);
        merged.missing_codes.extend(part.missing_codes);
        merged.misses += part.misses;
        merged.runs += part.runs;
    }
    merged
}
