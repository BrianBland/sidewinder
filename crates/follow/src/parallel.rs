use std::cell::RefCell;
use std::sync::Arc;
use keyed::HashMap;

use chainspec::ChainConfig;
use coil::Error;
use coil::Glance;
use coil::Store;
use evm::AccountInfo;
use evm::Address;
use evm::NativeSet;
use evm::StateDiff;
use evm::B256;
use executor::Senders;
use node::BlockReport;
use node::ExecHeader;
use node::Failure;
use sched::Fetch;
use sched::Lens;
use sched::Sight;
use sched::Parked;
use sched::Crew;
use sched::OwnedNatives;
use sched::Source;
use sched::Touch;
use u256::U256;

pub struct CoilSource<'a> {
    pub(crate) store: &'a mut Store,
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
    waiting: keyed::HashSet<(Address, [u64; 4], bool)>,
    last_poll: u64,
    roots: Option<&'a mut rootd::RootState>,
    beside: Option<Arc<crate::Beside>>,
    touched: Vec<Touch>,
    hinted: usize,
    landings: u64,
    heeds_writes: bool,
}

const HINT_SLICE: usize = 4;


pub const MISS_ACCOUNT: u8 = 0;
pub const MISS_ACCOUNT_ABSENT: u8 = 1;
pub const MISS_SLOT: u8 = 2;
pub const MISS_SLOT_ZERO: u8 = 3;

impl<'a> CoilSource<'a> {
    pub fn new(store: &'a mut Store, hashes: &'a HashMap<u64, B256>) -> CoilSource<'a> {
        let landings = store.landings();
        CoilSource { store, hashes, failure: None, account_reads: 0, storage_reads: 0, code_reads: 0, deferred: 0, waits: 0, wait_nanos: 0, inflight_at_wait: 0, polls: 0, inflight_nanos: 0, polled_nanos: 0, missed: Vec::new(), waiting: keyed::HashSet::default(), last_poll: 0, roots: None, beside: None, touched: Vec::new(), hinted: 0, landings, heeds_writes: false }
    }

    pub fn with_hints(mut self, roots: &'a mut rootd::RootState, heeds_writes: bool) -> CoilSource<'a> {
        self.heeds_writes = heeds_writes;
        self.store.record_touches(true);
        self.roots = Some(roots);
        self
    }

    pub fn with_beside(mut self, beside: Arc<crate::Beside>) -> CoilSource<'a> {
        self.beside = Some(beside);
        self
    }

    pub fn finish(&mut self) {
        self.touched.clear();
        self.hinted = 0;
        self.store.record_touches(false);
    }

    pub fn warm_roots(&mut self, roots: &rootd::RootState, warmth: &mut crate::Warmth, touches: &[crate::Touch]) -> bool {
        warmth.warm(self.store, roots, touches)
    }

    fn hint(&mut self, most: usize) {
        if let Some(roots) = self.roots.as_mut() {
            self.store.take_touches(&mut self.touched);
            let end = self.touched.len().min(self.hinted.saturating_add(most));
            if self.hinted < end || roots.unreached() > 0 {
                if let Some(slice) = self.touched.get(self.hinted..end) {
                    roots.hint(self.store, slice);
                }
                self.hinted = end;
            }
            if self.hinted == self.touched.len() {
                self.touched.clear();
                self.hinted = 0;
            }
        }
    }

    fn fail(&mut self, error: Error) {
        if self.failure.is_none() {
            self.failure = Some(error);
        }
    }
}

struct CoilLens {
    lens: Arc<coil::Lens>,
}

impl Lens for CoilLens {
    fn account(&self, stripe: usize, address: &Address) -> Sight<Option<AccountInfo>> {
        match self.lens.account(stripe, address) {
            Glance::Held(value) => Sight::Held(value.map(|value| info_of(&value))),
            Glance::Away => Sight::Away,
        }
    }

    fn storage(&self, stripe: usize, address: &Address, slot: &U256) -> Sight<U256> {
        match self.lens.slot(stripe, address, &slot.to_be_bytes()) {
            Glance::Held(value) => Sight::Held(value),
            Glance::Away => Sight::Away,
        }
    }
}

fn info_of(value: &coil::AccountValue) -> AccountInfo {
    AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash }
}

impl<'a> Source for CoilSource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.account_reads += 1;
        let poked = self.store.poke_account(address);
        match poked {
            Ok(Some(Some(value))) => {
                if self.waiting.remove(&(*address, [0u64; 4], false)) {
                    self.missed.push((*address, MISS_ACCOUNT));
                }
                Fetch::Ready(Some(Some(info_of(&value))))
            }
            Ok(Some(None)) => {
                if self.waiting.remove(&(*address, [0u64; 4], false)) {
                    self.missed.push((*address, MISS_ACCOUNT_ABSENT));
                    self.store.missed_account();
                }
                Fetch::Ready(Some(None))
            }
            Ok(None) => {
                self.deferred += 1;
                self.waiting.insert((*address, [0u64; 4], false));
                Fetch::Pending(self.store.awaiting())
            }
            Err(error) => {
                self.fail(error);
                Fetch::Ready(None)
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        self.storage_reads += 1;
        let poked = self.store.poke_storage(address, &slot.to_be_bytes());
        match poked {
            Ok(Some(value)) => {
                if self.waiting.remove(&(*address, slot.0, true)) {
                    self.missed.push((*address, if value == U256::ZERO { MISS_SLOT_ZERO } else { MISS_SLOT }));
                    if value == U256::ZERO {
                        self.store.missed_slot(address);
                    }
                }
                Fetch::Ready(Some(value))
            }
            Ok(None) => {
                self.deferred += 1;
                self.waiting.insert((*address, slot.0, true));
                Fetch::Pending(self.store.awaiting())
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
        let found = self.store.poke_code(code_hash, &mut out);
        match found {
            Ok(Some(true)) => Fetch::Ready(Some(out)),
            Ok(Some(false)) => Fetch::Ready(None),
            Ok(None) => {
                self.deferred += 1;
                Fetch::Pending(self.store.awaiting())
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
        let began = if wait {
            self.waits += 1;
            self.inflight_at_wait += self.store.reads_inflight() as u64;
            sys::time::monotonic_nanos()
        } else {
            0
        };
        let served = match &self.beside {
            Some(beside) => beside.serve(self.store),
            None => Ok(()),
        };
        if let Err(error) = served.and_then(|()| self.store.prefetch_poll(wait).map(|_| ())) {
            self.fail(error);
        }
        if wait {
            self.wait_nanos += sys::time::monotonic_nanos() - began;
        }
        self.store.landings() != self.landings || self.store.reads_inflight() == 0
    }

    fn heeds_writes(&self) -> bool {
        self.heeds_writes
    }

    fn written(&mut self, touches: &mut Vec<Touch>) {
        self.touched.append(touches);
    }

    fn chores(&mut self) -> bool {
        self.hint(HINT_SLICE);
        self.hinted < self.touched.len() || self.beside.as_ref().is_some_and(|beside| !beside.done() && self.store.reads_inflight() > 0)
    }

    fn landed(&mut self, out: &mut Vec<u64>) -> bool {
        self.store.landed_since(&mut self.landings, out)
    }

    fn lend(&mut self) -> Option<Arc<dyn Lens>> {
        let lens = match &self.beside {
            Some(beside) => beside.lend(self.store)?,
            None => self.store.lend()?,
        };
        Some(Arc::new(CoilLens { lens }))
    }

    fn starving(&mut self) -> bool {
        self.store.starving()
    }

    fn recall(&mut self) {
        let recalled = match &self.beside {
            Some(beside) if self.store.starving() => beside.recall(self.store),
            Some(_) => Ok(()),
            None => self.store.recall(),
        };
        if let Err(error) = recalled {
            self.fail(error);
        }
    }
}

pub fn execute_parallel<S: Source, N: NativeSet + Clone + Send + Sync + 'static>(
    config: &ChainConfig,
    crew: &Crew<Parked, OwnedNatives<N>>,
    source: &RefCell<S>,
    natives: &N,
    header: &ExecHeader,
    body: node::Body,
    senders: Senders,
    workers: usize,
    probe_rounds: u32,
) -> Result<(BlockReport, StateDiff, sched::Report), Failure> {
    let transactions = match body.transactions() {
        Some(transactions) => transactions,
        None => return Err(Failure::Body),
    };
    let input = node::block_input(header, &transactions, senders);
    let lanes = OwnedNatives { natives: natives.clone() };
    let (output, report) = match sched::execute_block_crewed(config, crew, source, natives, &lanes, &input, workers, probe_rounds) {
        Ok(done) => done,
        Err(error) => return Err(Failure::Execution(error)),
    };
    let summary = node::report_of(header, transactions.len(), &output);
    Ok((summary, output.state, report))
}
