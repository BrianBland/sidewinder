use std::cell::RefCell;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

use bal::Audit;
use bal::Bal;
use evm::Address;
use evm::NativeSet;
use executor::recover_senders;
use executor::AccountWrite;
use executor::GasUse;
use executor::Senders;
use executor::Touched;
use sched::publish_codes;
use sched::Lane;
use sched::Lanes;
use sched::Parked;
use sched::Source;
use sched::StateReader;

use crate::fault::BlockError;
use crate::lock::Lock;
use crate::output::EthOutput;
use crate::output::Ran;
use crate::output::Tally;
use crate::unit::Seat;
use crate::unit::Task;

const SIGNATURES: usize = 32;

enum Done {
    Opened,
    Ran(Ran),
    Closed(Vec<Vec<u8>>),
}

struct Names<'t> {
    known: Senders<'t>,
    raws: &'t [&'t [u8]],
    chunks: Vec<OnceLock<Vec<Option<Address>>>>,
    next: AtomicUsize,
}

impl<'t> Names<'t> {
    fn new(known: Senders<'t>, raws: &'t [&'t [u8]]) -> Names<'t> {
        let mut chunks: Vec<OnceLock<Vec<Option<Address>>>> = Vec::new();
        if matches!(known, Senders::Unknown) {
            chunks.resize_with(raws.len().div_ceil(SIGNATURES), OnceLock::new);
        }
        Names { known, raws, chunks, next: AtomicUsize::new(0) }
    }

    fn chunk(&self, chunk: usize) -> &[Option<Address>] {
        let from = chunk.saturating_mul(SIGNATURES);
        let to = self.raws.len().min(from.saturating_add(SIGNATURES));
        match self.chunks.get(chunk) {
            Some(held) => held.get_or_init(|| recover_senders(self.raws.get(from..to).unwrap_or(&[]))).as_slice(),
            None => &[],
        }
    }

    fn work(&self) {
        loop {
            let chunk = self.next.fetch_add(1, Ordering::Relaxed);
            if chunk >= self.chunks.len() {
                return;
            }
            let _ = self.chunk(chunk);
        }
    }

    fn sender(&self, at: usize) -> Option<Address> {
        if self.chunks.is_empty() { self.known.get(at) } else { self.chunk(at / SIGNATURES).get(at % SIGNATURES).copied().flatten() }
    }
}

struct Seal<'t> {
    next: usize,
    tally: Tally<'t>,
    requests: Vec<Vec<u8>>,
}

struct Run<'t, 'a, S> {
    task: &'t Task<'t, 'a>,
    list: &'t Bal<'a>,
    base: &'t S,
    audit: Audit<'t, 'a>,
    names: Names<'t>,
    order: Vec<u32>,
    next: AtomicUsize,
    done: Vec<Lock<Option<Done>>>,
    seal: Lock<Seal<'t>>,
    execution: AtomicU64,
    state: AtomicU64,
    fault: Lock<Option<BlockError>>,
    stopped: AtomicBool,
    tainted: Lock<Vec<u32>>,
}

fn longest_first(raws: &[&[u8]]) -> Vec<u32> {
    let mut keyed: Vec<(u64, u32)> = Vec::with_capacity(raws.len().saturating_add(2));
    keyed.push((u64::MAX, 0));
    keyed.push((u64::MAX, (raws.len() as u32).wrapping_add(1)));
    for (at, raw) in raws.iter().enumerate() {
        keyed.push((types::gas_limit_of(raw).unwrap_or(0), (at as u32).wrapping_add(1)));
    }
    keyed.sort_unstable_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));
    keyed.iter().map(|(_, index)| *index).collect()
}

impl<S: StateReader> Run<'_, '_, S> {
    fn fail(&self, error: BlockError) {
        self.stopped.store(true, Ordering::Release);
        let mut fault = self.fault.hold();
        if fault.is_none_or(|earlier| !earlier.is_verdict() && error.is_verdict()) {
            *fault = Some(error);
        }
    }

    fn compare(&self, index: u32, writes: &[AccountWrite], touched: &Touched) -> Result<(), BlockError> {
        if !self.task.rules.has_list() {
            for write in writes.iter() {
                let _ = self.audit.touched_account(&write.address);
                for slot in write.storage.iter() {
                    let _ = self.audit.touched_slot(&write.address, &slot.key);
                }
            }
        }
        let agrees = self.audit.writes(index, writes)
            && touched.accounts.iter().all(|address| self.audit.touched_account(address))
            && touched.slots.iter().all(|(address, key)| self.audit.touched_slot(address, key));
        if agrees { Ok(()) } else { Err(BlockError::ListMismatch { index }) }
    }

    fn within_budget(&self, gas: GasUse) -> bool {
        let limit = self.task.block.header.gas_used;
        let execution = self.execution.fetch_add(gas.execution, Ordering::Relaxed).saturating_add(gas.execution);
        let state = self.state.fetch_add(gas.state, Ordering::Relaxed).saturating_add(gas.state);
        execution <= limit && state <= limit
    }

    fn unit<B: StateReader, N: NativeSet>(&self, seat: &mut Seat, base: &B, natives: &N, index: u32) -> Result<Done, BlockError> {
        let reader = self.list.at(index, base);
        let last = self.task.block.last_index();
        if index == 0 || index == last {
            let group = self.task.group(seat, &reader, natives, index == 0)?;
            self.compare(index, group.writes.as_slice(), &group.touched)?;
            return Ok(if index == 0 { Done::Opened } else { Done::Closed(group.requests) });
        }
        let at = (index as usize).wrapping_sub(1);
        let speculation = self.task.transaction(seat, &reader, natives, at, self.names.sender(at).as_ref())?;
        self.compare(index, speculation.writes.as_slice(), &speculation.touched)?;
        Ok(Done::Ran(Ran::of(speculation).map_err(|error| BlockError::Transaction { index: at as u32, error })?))
    }

    fn keep(&self, index: u32, result: Result<Done, BlockError>) {
        match result {
            Ok(Done::Ran(ran)) if !self.within_budget(ran.gas) => self.fail(BlockError::GasUsed),
            Ok(done) => {
                if let Some(slot) = self.done.get(index as usize) {
                    *slot.hold() = Some(done);
                }
            }
            Err(error) => self.fail(error),
        }
    }

    fn advance(&self) {
        let mut seal = self.seal.hold();
        while let Some(slot) = self.done.get(seal.next) {
            let done = slot.hold().take();
            match done {
                Some(Done::Opened) => {}
                Some(Done::Ran(ran)) => {
                    if let Err(error) = seal.tally.add(ran) {
                        seal.next = usize::MAX;
                        return self.fail(error);
                    }
                }
                Some(Done::Closed(called)) => seal.requests = called,
                None => return,
            }
            seal.next = seal.next.wrapping_add(1);
        }
    }

    fn work<L: Lanes>(&self, lanes: &L, seals: bool) {
        self.names.work();
        let lane = lanes.open();
        let mut seat = Seat::new(self.task.rules);
        while !self.stopped.load(Ordering::Acquire) {
            let turn = self.next.fetch_add(1, Ordering::Relaxed);
            let Some(index) = self.order.get(turn).copied() else { break };
            lane.begin();
            let result = self.unit(&mut seat, self.base, &lane, index);
            if lane.tainted() {
                self.tainted.hold().push(index);
            } else {
                self.keep(index, result);
            }
            if seals {
                self.advance();
            }
        }
        publish_codes(self.base, &seat.codes.held);
    }

    fn settle<B: StateReader, N: NativeSet>(self, base: &B, natives: &N) -> Result<EthOutput, BlockError> {
        let again = std::mem::take(&mut *self.tainted.hold());
        let mut seat = Seat::new(self.task.rules);
        for index in again {
            let result = self.unit(&mut seat, base, natives, index);
            self.keep(index, result);
        }
        self.advance();
        if let Some(error) = *self.fault.hold() {
            return Err(error);
        }
        let Run { seal, audit, done, .. } = self;
        let seal = seal.into_inner();
        if seal.next != done.len() {
            return Err(BlockError::StateUnavailable);
        }
        if !audit.complete() {
            return Err(BlockError::ListIncomplete);
        }
        Ok(seal.tally.finish(seal.requests, None))
    }
}

fn plan<'t, 'a, S>(task: &'t Task<'t, 'a>, base: &'t S, list: &'t Bal<'a>, senders: Senders<'t>) -> Run<'t, 'a, S> {
    let raws = task.block.transactions.as_slice();
    let mut done: Vec<Lock<Option<Done>>> = Vec::new();
    done.resize_with(raws.len().saturating_add(2), || Lock::new(None));
    let seal = Seal { next: 0, tally: Tally::new(task.rules, task.block.header.gas_limit), requests: Vec::new() };
    Run {
        task,
        list,
        base,
        audit: Audit::new(list),
        names: Names::new(senders, raws),
        order: longest_first(raws),
        next: AtomicUsize::new(0),
        done,
        seal: Lock::new(seal),
        execution: AtomicU64::new(0),
        state: AtomicU64::new(0),
        fault: Lock::new(None),
        stopped: AtomicBool::new(false),
        tainted: Lock::new(Vec::new()),
    }
}

pub(crate) fn run_listed<'a, S: StateReader + Sync, N: NativeSet, L: Lanes + Sync>(
    task: &Task<'_, 'a>,
    base: &S,
    natives: &N,
    lanes: &L,
    list: &Bal<'a>,
    senders: Senders,
    workers: usize,
) -> Result<EthOutput, BlockError> {
    let run = plan(task, base, list, senders);
    let others: Vec<usize> = (1..workers.min(run.order.len())).collect();
    let _ = spread::beside(others, &|_: usize| run.work(lanes, false), |_: usize| run.work(lanes, true));
    run.settle(base, natives)
}

pub(crate) fn run_served<'a, S: Source, N: NativeSet, L: Lanes + Sync>(
    task: &Task<'_, 'a>,
    parked: &Parked,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    list: &Bal<'a>,
    senders: Senders,
    workers: usize,
) -> Result<EthOutput, BlockError> {
    let run = plan(task, parked, list, senders);
    let crew: Vec<usize> = (0..workers.max(1).min(run.order.len())).collect();
    let work = |worker: usize| {
        run.work(lanes, worker == 0);
        parked.leave();
    };
    let _ = spread::beside(crew, &work, |started: usize| parked.serve(source, started as u32, &mut |_| false));
    run.settle(&parked.settled(source), natives)
}
