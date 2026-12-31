use keyed::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chainspec::ChainConfig;
use coil::codec::Locator;
use coil::view::StoreRead;
use coil::AccountValue;
use coil::Store;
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
        CodeMirror { codes: Mutex::new(HashMap::default()), budget }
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
    pub missed: Vec<([u8; 32], Option<[u8; 32]>)>,
    pub misses: u64,
    pub runs: u64,
    pub chained: u64,
}

impl Prewarmed {
    fn new() -> Prewarmed {
        Prewarmed { accounts: Vec::new(), slots: Vec::new(), missing_codes: Vec::new(), missed: Vec::new(), misses: 0, runs: 0, chained: 0 }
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
                self.out.missed.push((key, None));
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
                self.out.missed.push((key, None));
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
                self.out.missed.push((account_key, Some(slot_key)));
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

type Write = (Address, U256, U256, U256);

struct Job {
    at: usize,
    assume: Vec<(Address, U256, U256)>,
}

struct Done {
    warmed: Prewarmed,
    writes: Vec<(usize, Vec<Write>)>,
}

fn worker<N: NativeSet>(chain: &ChainConfig, read: &StoreRead, mirror: &CodeMirror, hashes: &HashMap<u64, B256>, natives: &N, block: &BlockEnv, transactions: &[&[u8]], senders: &[Address], jobs: &[Job], next: &AtomicUsize) -> Done {
    let backing = WarmBacking { read, mirror, hashes, located: HashMap::default(), out: Prewarmed::new() };
    let mut done = Done { warmed: Prewarmed::new(), writes: Vec::new() };
    let mut simulator = match Simulator::new(chain, Overlay::new(backing), natives, block.clone()) {
        Ok(simulator) => simulator,
        Err(_) => return done,
    };
    let mut runs = 0u64;
    while let Some(job) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
        if let (Some(&raw), Some(&from)) = (transactions.get(job.at), senders.get(job.at)) {
            let tx = match types::decode(raw) {
                Ok(tx) => tx,
                Err(_) => continue,
            };
            if tx.is_deposit() || (tx.to.is_some() && tx.input().is_empty()) {
                continue;
            }
            let call = Simulation { from, to: tx.to, value: tx.value, input: tx.input().to_vec(), gas_price: U256::ZERO };
            let mut writes = Vec::new();
            let _ = simulator.run_assuming(&call, tx.gas_limit, job.assume.as_slice(), &mut writes);
            if !writes.is_empty() {
                done.writes.push((job.at, writes));
            }
            runs += 1;
        }
    }
    let mut overlay = simulator.into_db();
    let backing = overlay.backing_mut();
    done.warmed = std::mem::replace(&mut backing.out, Prewarmed::new());
    done.warmed.runs = runs;
    done
}

fn spread<N: NativeSet + Sync>(chain: &ChainConfig, read: &StoreRead, mirror: &CodeMirror, hashes: &HashMap<u64, B256>, natives: &N, block: &BlockEnv, transactions: &[&[u8]], senders: &[Address], jobs: &[Job], workers: usize, merged: &mut Prewarmed) -> Vec<(usize, Vec<Write>)> {
    let next = AtomicUsize::new(0);
    let parts: Vec<Done> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut spawned = 1usize;
        while spawned < workers && spawned < jobs.len() {
            if let Ok(handle) = std::thread::Builder::new().name("prewarm".into()).spawn_scoped(scope, || worker(chain, read, mirror, hashes, natives, block, transactions, senders, jobs, &next)) {
                handles.push(handle);
            }
            spawned += 1;
        }
        let mut parts = vec![worker(chain, read, mirror, hashes, natives, block, transactions, senders, jobs, &next)];
        for handle in handles {
            if let Ok(part) = handle.join() {
                parts.push(part);
            }
        }
        parts
    });
    let mut writes = Vec::new();
    for part in parts.into_iter() {
        merged.accounts.extend(part.warmed.accounts);
        merged.slots.extend(part.warmed.slots);
        merged.missing_codes.extend(part.warmed.missing_codes);
        merged.missed.extend(part.warmed.missed);
        merged.misses += part.warmed.misses;
        merged.runs += part.warmed.runs;
        writes.extend(part.writes);
    }
    writes
}

fn chained(writes: &mut Vec<(usize, Vec<Write>)>) -> Vec<Job> {
    writes.sort_by_key(|(at, _)| *at);
    let mut sums: HashMap<(Address, [u64; 4]), (U256, u32)> = HashMap::default();
    let mut jobs = Vec::new();
    for (at, list) in writes.iter() {
        let mut assume = Vec::new();
        for (address, key, start, end) in list.iter() {
            let delta = end.overflowing_sub(*start).0;
            match sums.get_mut(&(*address, key.0)) {
                Some((sum, writers)) => {
                    assume.push((*address, *key, start.add(*sum)));
                    *sum = sum.add(delta);
                    *writers += 1;
                }
                None => {
                    sums.insert((*address, key.0), (delta, 1));
                }
            }
        }
        if !assume.is_empty() {
            jobs.push(Job { at: *at, assume });
        }
    }
    jobs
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
        slot_number: 0,
    };
    let mut merged = Prewarmed::new();
    let jobs: Vec<Job> = (0..transactions.len()).map(|at| Job { at, assume: Vec::new() }).collect();
    let mut writes = spread(chain, read, mirror, hashes, natives, &block, transactions, senders, jobs.as_slice(), workers, &mut merged);
    let again = chained(&mut writes);
    merged.chained = again.len() as u64;
    if !again.is_empty() {
        let _ = spread(chain, read, mirror, hashes, natives, &block, transactions, senders, again.as_slice(), workers, &mut merged);
    }
    merged
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Warming {
    pub rounds: u64,
    pub runs: u64,
    pub chained: u64,
    pub misses: u64,
    pub fetched: u64,
    pub slots: u64,
    pub codes: u64,
}

pub fn prewarm_store<N: NativeSet + Sync>(store: &mut Store, chain: &ChainConfig, mirror: &CodeMirror, hashes: &HashMap<u64, B256>, natives: &N, header: &ExecHeader, transactions: &[&[u8]], senders: &[Address], workers: usize, rounds: u32) -> Result<Warming, coil::Error> {
    let mut warming = Warming::default();
    let mut round = 0u32;
    while round < rounds {
        round += 1;
        let mut warmed = {
            let read = store.reader();
            prewarm(chain, &read, mirror, hashes, natives, header, transactions, senders, workers)
        };
        warming.rounds += 1;
        warming.runs += warmed.runs;
        warming.chained += warmed.chained;
        warming.misses += warmed.misses;
        warming.slots += warmed.slots.len() as u64;
        for account in warmed.accounts.iter() {
            store.warm_account(&account.address, &account.key, account.value);
        }
        for slot in warmed.slots.iter() {
            store.warm_slot(&slot.address, &slot.slot, slot.value);
        }
        let mut codes = 0u64;
        for hash in warmed.missing_codes.iter() {
            if mirror.contains(hash) {
                continue;
            }
            let mut code = Vec::new();
            if store.code(hash, &mut code)? {
                mirror.put(hash, code);
                codes += 1;
            }
        }
        warming.codes += codes;
        if (warmed.missed.is_empty() && codes == 0) || round == rounds {
            break;
        }
        warmed.missed.sort();
        warmed.missed.dedup();
        for (account_key, slot_key) in warmed.missed.iter() {
            match slot_key {
                Some(slot_key) => store.prefetch_slot(account_key, slot_key)?,
                None => store.prefetch_account(account_key)?,
            }
        }
        warming.fetched += warmed.missed.len() as u64;
        while store.prefetch_poll(true)? > 0 {}
    }
    Ok(warming)
}
