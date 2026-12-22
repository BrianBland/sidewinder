use std::cell::RefCell;
use keyed::HashMap;

use chainspec::ChainConfig;
use coil::Error;
use coil::Store;
use evm::AccountInfo;
use evm::Address;
use evm::NativeSet;
use evm::StateDiff;
use evm::B256;
use node::BlockReport;
use node::ExecHeader;
use node::Failure;
use sched::Fetch;
use sched::Parked;
use sched::Crew;
use sched::OwnedNatives;
use sched::Source;
use u256::U256;

pub struct CoilSource<'a> {
    store: &'a mut Store,
    hashes: &'a HashMap<u64, B256>,
    pub failure: Option<Error>,
    pub account_reads: u64,
    pub storage_reads: u64,
    pub code_reads: u64,
    pub deferred: u64,
    pub waits: u64,
    pub wait_nanos: u64,
    pub inflight_at_wait: u64,
    pub polls: u64,
    pub inflight_nanos: u64,
    pub polled_nanos: u64,
    pub missed: Vec<(Address, u8)>,
    pub fetch_nanos: u64,
    waiting: keyed::HashSet<(Address, [u64; 4], bool)>,
    last_poll: u64,
    roots: Option<&'a mut rootd::RootState>,
    touched: Vec<([u8; 32], Option<[u8; 32]>)>,
}

pub const MISS_ACCOUNT: u8 = 0;
pub const MISS_ACCOUNT_ABSENT: u8 = 1;
pub const MISS_SLOT: u8 = 2;
pub const MISS_SLOT_ZERO: u8 = 3;

impl<'a> CoilSource<'a> {
    pub fn new(store: &'a mut Store, hashes: &'a HashMap<u64, B256>) -> CoilSource<'a> {
        CoilSource { store, hashes, failure: None, account_reads: 0, storage_reads: 0, code_reads: 0, deferred: 0, waits: 0, wait_nanos: 0, inflight_at_wait: 0, polls: 0, inflight_nanos: 0, polled_nanos: 0, missed: Vec::new(), fetch_nanos: 0, waiting: keyed::HashSet::default(), last_poll: 0, roots: None, touched: Vec::new() }
    }

    pub fn with_hints(mut self, roots: &'a mut rootd::RootState) -> CoilSource<'a> {
        self.store.record_touches(true);
        self.roots = Some(roots);
        self
    }

    pub fn finish(&mut self) {
        self.hint();
        self.store.record_touches(false);
    }

    fn hint(&mut self) {
        if let Some(roots) = self.roots.as_mut() {
            self.store.take_touches(&mut self.touched);
            if self.touched.len() > 0 {
                roots.hint(self.store, self.touched.as_slice());
                self.touched.clear();
            }
        }
    }

    fn fail(&mut self, error: Error) {
        if self.failure.is_none() {
            self.failure = Some(error);
        }
    }
}

impl<'a> Source for CoilSource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.account_reads += 1;
        let began = sys::time::monotonic_nanos();
        let poked = self.store.poke_account(address);
        self.hint();
        self.fetch_nanos += sys::time::monotonic_nanos() - began;
        match poked {
            Ok(Some(Some(value))) => {
                if self.waiting.remove(&(*address, [0u64; 4], false)) {
                    self.missed.push((*address, MISS_ACCOUNT));
                }
                Fetch::Ready(Some(Some(AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash })))
            }
            Ok(Some(None)) => {
                if self.waiting.remove(&(*address, [0u64; 4], false)) {
                    self.missed.push((*address, MISS_ACCOUNT_ABSENT));
                }
                Fetch::Ready(Some(None))
            }
            Ok(None) => {
                self.deferred += 1;
                self.waiting.insert((*address, [0u64; 4], false));
                Fetch::Pending
            }
            Err(error) => {
                self.fail(error);
                Fetch::Ready(None)
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        self.storage_reads += 1;
        let began = sys::time::monotonic_nanos();
        let poked = self.store.poke_storage(address, &slot.to_be_bytes());
        self.hint();
        self.fetch_nanos += sys::time::monotonic_nanos() - began;
        match poked {
            Ok(Some(value)) => {
                if self.waiting.remove(&(*address, slot.0, true)) {
                    self.missed.push((*address, if value == U256::ZERO { MISS_SLOT_ZERO } else { MISS_SLOT }));
                }
                Fetch::Ready(Some(value))
            }
            Ok(None) => {
                self.deferred += 1;
                self.waiting.insert((*address, slot.0, true));
                Fetch::Pending
            }
            Err(error) => {
                self.fail(error);
                Fetch::Ready(None)
            }
        }
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        self.code_reads += 1;
        let mut out = Vec::new();
        let began = sys::time::monotonic_nanos();
        let found = self.store.poke_code(code_hash, &mut out);
        self.fetch_nanos += sys::time::monotonic_nanos() - began;
        match found {
            Ok(Some(true)) => Fetch::Ready(Some(out)),
            Ok(Some(false)) => Fetch::Ready(None),
            Ok(None) => {
                self.deferred += 1;
                Fetch::Pending
            }
            Err(error) => {
                self.fail(error);
                Fetch::Ready(None)
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        match self.hashes.get(&number) {
            Some(hash) => Some(*hash),
            None => None,
        }
    }

    fn progress(&mut self, wait: bool) -> bool {
        self.polls += 1;
        let now = sys::time::monotonic_nanos();
        if self.last_poll != 0 && now - self.last_poll < 1_000_000 {
            self.inflight_nanos += self.store.reads_inflight() as u64 * (now - self.last_poll);
            self.polled_nanos += now - self.last_poll;
        }
        self.last_poll = now;
        let before = self.store.reads_completed();
        let began = if wait {
            self.waits += 1;
            self.inflight_at_wait += self.store.reads_inflight() as u64;
            sys::time::monotonic_nanos()
        } else {
            0
        };
        match self.store.prefetch_poll(wait) {
            Ok(_) => {}
            Err(error) => self.fail(error),
        }
        if wait {
            self.wait_nanos += sys::time::monotonic_nanos() - began;
        }
        self.store.reads_completed() != before || self.store.reads_inflight() == 0
    }
}

pub fn execute_parallel<S: Source, N: NativeSet + Copy + Send + Sync + 'static>(
    config: &ChainConfig,
    crew: &Crew<Parked, OwnedNatives<N>>,
    source: &RefCell<S>,
    natives: &N,
    header: &ExecHeader,
    body: &[u8],
    senders: Option<&[Address]>,
    workers: usize,
    probe_rounds: u32,
) -> Result<(BlockReport, StateDiff, sched::Report), Failure> {
    let transactions = match node::transactions_of(body) {
        Some(transactions) => transactions,
        None => return Err(Failure::Body),
    };
    let input = node::block_input(header, transactions.as_slice(), senders);
    let lanes = OwnedNatives { natives: *natives };
    let (output, report) = match sched::execute_block_crewed(config, crew, source, natives, &lanes, &input, workers, probe_rounds) {
        Ok(done) => done,
        Err(error) => return Err(Failure::Execution(error)),
    };
    let summary = node::report_of(header, transactions.len(), &output);
    Ok((summary, output.state, report))
}
