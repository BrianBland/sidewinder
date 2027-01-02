use std::cell::RefCell;
use std::sync::Arc;
use keyed::HashMap;

use chainspec::ChainConfig;
use coil::Error;
use coil::Leaves;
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
use sched::Read;
use sched::Lens;
use sched::Crew;
use sched::Place;
use sched::Source;
use u256::U256;

pub struct CoilSource<'a> {
    pub(crate) store: &'a mut Store,
    hashes: &'a HashMap<u64, B256>,
    pub failure: Option<Error>,
    pub wait_nanos: u64,
    beside: Option<Arc<crate::Beside>>,
    watch: Option<&'a dyn Fn()>,
    roots: Option<&'a rootd::RootState>,
    landings: u64,
    foresight: rootd::Foresight,
    looked_at: u64,
}

impl<'a> CoilSource<'a> {
    pub fn new(store: &'a mut Store, hashes: &'a HashMap<u64, B256>) -> CoilSource<'a> {
        let landings = store.landings();
        CoilSource { store, hashes, failure: None, wait_nanos: 0, beside: None, watch: None, roots: None, landings, foresight: rootd::Foresight::default(), looked_at: landings }
    }

    pub fn with_beside(mut self, beside: Arc<crate::Beside>) -> CoilSource<'a> {
        self.beside = Some(beside);
        self
    }

    pub fn with_roots(mut self, roots: &'a rootd::RootState) -> CoilSource<'a> {
        self.roots = Some(roots);
        self
    }

    pub fn watched(mut self, watch: &'a dyn Fn()) -> CoilSource<'a> {
        self.watch = Some(watch);
        self
    }

    pub fn warm_roots(&mut self, roots: &rootd::RootState, warmth: &mut crate::Warmth, touches: &[crate::Touch]) -> bool {
        warmth.warm(self.store, roots, touches)
    }

    fn go_on(&mut self) -> Result<(), Error> {
        let landings = self.store.landings();
        match self.roots {
            Some(roots) if self.foresight.is_shut() && landings != self.looked_at => {
                self.looked_at = landings;
                self.foresight.go_on(roots, self.store)
            }
            Some(_) | None => Ok(()),
        }
    }

    fn fail(&mut self, error: Error) {
        if self.failure.is_none() {
            self.failure = Some(error);
        }
    }

    fn failed<T>(&mut self, error: Error) -> Read<T> {
        self.fail(error);
        Read::Failed
    }
}

struct CoilLens {
    lens: Arc<coil::Lens>,
}

impl Lens for CoilLens {
    fn account(&self, stripe: usize, address: &Address) -> Option<Option<AccountInfo>> {
        self.lens.account(stripe, address).map(|value| value.map(|value| info_of(&value)))
    }

    fn storage(&self, stripe: usize, address: &Address, slot: &U256) -> Option<U256> {
        self.lens.slot(stripe, address, &slot.to_be_bytes())
    }
}

fn info_of(value: &coil::AccountValue) -> AccountInfo {
    AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash }
}

impl<'a> Source for CoilSource<'a> {
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        let poked = self.store.poke_account(address);
        match poked {
            Ok(Some(value)) => Read::Ready(value.as_ref().map(info_of)),
            Ok(None) => Read::Pending(self.store.awaiting()),
            Err(error) => self.failed(error),
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        let poked = self.store.poke_storage(address, &slot.to_be_bytes());
        match poked {
            Ok(Some(value)) => Read::Ready(value),
            Ok(None) => Read::Pending(self.store.awaiting()),
            Err(error) => self.failed(error),
        }
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
        let mut out = Vec::new();
        let found = self.store.poke_code(code_hash, &mut out);
        match found {
            Ok(Some(true)) => Read::Ready(out),
            Ok(None) => Read::Pending(self.store.awaiting()),
            Ok(Some(false)) => self.failed(Error::Missing),
            Err(error) => self.failed(error),
        }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        let hash = self.hashes.get(&number).copied();
        if hash.is_none() {
            self.fail(Error::Missing);
        }
        hash
    }

    fn progress(&mut self, wait: bool) -> bool {
        if let Some(watch) = self.watch {
            watch();
        }
        let began = if wait { sys::time::monotonic_nanos() } else { 0 };
        let served = match &self.beside {
            Some(beside) => beside.serve(self.store),
            None => Ok(()),
        };
        let polled = served.and_then(|()| self.store.prefetch_poll(wait));
        if let Err(error) = polled.and_then(|_| self.go_on()) {
            self.fail(error);
        }
        if wait {
            self.wait_nanos += sys::time::monotonic_nanos() - began;
        }
        self.store.landings() != self.landings || self.store.reads_inflight() == 0
    }

    fn written(&mut self, places: &[Place]) {
        let Some(roots) = self.roots else { return };
        if let Err(error) = self.foresight.written(roots, self.store, places) {
            self.fail(error);
        }
    }

    fn chores(&mut self) -> bool {
        self.foresight.is_shut() || self.beside.as_ref().is_some_and(|beside| !beside.done() && self.store.reads_inflight() > 0)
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
    crew: &Crew<N>,
    source: &RefCell<S>,
    natives: &N,
    header: &ExecHeader,
    body: node::Body,
    senders: Senders,
    workers: usize,
) -> Result<(BlockReport, StateDiff, sched::Report), Failure> {
    let transactions = match body.transactions() {
        Some(transactions) => transactions,
        None => return Err(Failure::Body),
    };
    let input = node::block_input(header, &transactions, senders);
    let (mut output, report) = match sched::execute_block_crewed(config, crew, source, natives, &input, workers) {
        Ok(done) => done,
        Err(error) => return Err(Failure::Execution(error)),
    };
    let summary = node::report_of(header, transactions.len(), &mut output);
    Ok((summary, output.state, report))
}
