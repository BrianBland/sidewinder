use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Condvar;
use std::sync::Mutex;

use evm::Address;
use evm::Database;
use evm::Machine;
use evm::NativeSet;
use evm::B256;
use executor::AccountWrite;
use executor::BlockContext;
use executor::BlockExecutor;
use executor::Speculation;

use crate::memory::Location;
use crate::scheduler::Scheduler;
use crate::scheduler::Task;
use crate::shared::locked;
use crate::shared::Check;
use crate::shared::Conflict;
use crate::shared::Memory;
use crate::shared::View;
use crate::state::Lane;
use crate::state::Lanes;
use crate::state::StateReader;

const MAX_MISS_ROUNDS: u32 = 255;
const SPECULATIVE_ROUND: u32 = 1 << 31;

pub struct Report {
    pub transactions: u32,
    pub workers: u32,
    pub executions: u32,
    pub validations: u32,
    pub aborts: u32,
    pub suspensions: u32,
    pub retries: u32,
    pub tainted: u32,
    pub fallbacks: u32,
    pub probes: u32,
    pub rounds: u32,
    pub exec_nanos: u64,
    pub longest_nanos: u64,
    pub longest_wait_nanos: u64,
    pub longest_stops: u32,
    pub phase_nanos: [u64; 4],
    pub settled: u32,
    pub conflicts: Vec<Conflict>,
}

impl Report {
    pub fn empty() -> Report {
        Report {
            transactions: 0,
            workers: 0,
            executions: 0,
            validations: 0,
            aborts: 0,
            suspensions: 0,
            retries: 0,
            tainted: 0,
            fallbacks: 0,
            probes: 0,
            rounds: 0,
            exec_nanos: 0,
            longest_nanos: 0,
            longest_wait_nanos: 0,
            longest_stops: 0,
            phase_nanos: [0u64; 4],
            settled: 0,
            conflicts: Vec::new(),
        }
    }
}

struct TxSlot {
    speculation: Option<Speculation>,
    locations: Vec<Location>,
    sender: Option<Address>,
    tainted: bool,
}

pub(crate) struct Shared<'a, S, L> {
    pub(crate) context: &'a BlockContext,
    pub(crate) base: &'a S,
    pub(crate) lanes: &'a L,
    pub(crate) transactions: &'a [&'a [u8]],
    pub(crate) board: &'a Board,
}

pub(crate) struct Board {
    memory: Memory,
    scheduler: Mutex<Scheduler>,
    wake: Condvar,
    slots: Vec<Mutex<TxSlot>>,
    previous: Vec<Option<u32>>,
    executions: AtomicU32,
    validations: AtomicU32,
    aborts: AtomicU32,
    suspensions: AtomicU32,
    retries: AtomicU32,
    rounds: AtomicU32,
    landed: AtomicU32,
    exec_nanos: AtomicU64,
    longest: Mutex<(u64, u64, u32)>,
    conflicts: Mutex<Vec<Conflict>>,
    deadline: u64,
}

fn next_task<S: StateReader, L>(shared: &Shared<'_, S, L>) -> Option<Task> {
    let mut scheduler = locked(&shared.board.scheduler);
    loop {
        let late = shared.board.deadline != 0 && sys::time::monotonic_nanos() > shared.board.deadline;
        if !scheduler.halted() && (late || shared.base.expired()) {
            scheduler.halt();
        }
        match scheduler.next_task() {
            Task::Done => {
                shared.board.wake.notify_all();
                return None;
            }
            Task::Wait => {
                scheduler = match shared.board.wake.wait(scheduler) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
            task => return Some(task),
        }
    }
}

fn suspend<S, L>(shared: &Shared<'_, S, L>, tx: u32, blocker: u32) -> bool {
    if blocker == 0 {
        return false;
    }
    let suspended = {
        let mut scheduler = locked(&shared.board.scheduler);
        scheduler.add_dependency(tx, blocker - 1)
    };
    if suspended {
        let _ = shared.board.suspensions.fetch_add(1, Ordering::Relaxed);
        shared.board.wake.notify_all();
    }
    suspended
}

fn execute<'a, S: StateReader, L: Lanes>(
    shared: &'a Shared<'a, S, L>,
    lane: &L::Lane,
    machine: &mut Machine,
    view: View<'a, S>,
    tx: u32,
    incarnation: u32,
) -> (Task, View<'a, S>) {
    let version = tx + 1;
    let mut view = view;
    match shared.board.previous[tx as usize] {
        Some(previous) => {
            if suspend(shared, tx, previous + 1) {
                return (Task::Wait, view);
            }
        }
        None => {}
    }
    let known_sender = {
        let slot = locked(&shared.board.slots[tx as usize]);
        let blocked = match &slot.speculation {
            Some(previous) => match shared.board.memory.check(shared.base, &previous.reads, previous.guards.as_slice(), version, true) {
                Check::Blocked(blocker, _) => Some(blocker),
                _ => None,
            },
            None => None,
        };
        match blocked {
            Some(blocker) => {
                if suspend(shared, tx, blocker) {
                    return (Task::Wait, view);
                }
            }
            None => {}
        }
        slot.sender
    };
    let patience = if shared.base.ahead() { u32::MAX } else { shared.base.patience() };
    let cap = if patience == u32::MAX { 0 } else { patience.min(MAX_MISS_ROUNDS) };
    let waits = shared.base.waits();
    let mut rounds: u32 = 0;
    let mut early_fresh = false;
    loop {
        lane.begin();
        view.begin(version);
        view.wait.patience = if rounds >= cap {
            u32::MAX
        } else if rounds == 0 {
            waits.saturating_add(1)
        } else {
            0
        };
        let began = sys::time::monotonic_nanos();
        let (speculation, returned) = executor::speculate(
            machine,
            shared.context,
            lane,
            view,
            shared.transactions[tx as usize],
            match &known_sender {
                Some(sender) => Some(sender),
                None => None,
            },
        );
        view = returned;
        let spent = sys::time::monotonic_nanos() - began;
        let _ = shared.board.exec_nanos.fetch_add(spent, Ordering::Relaxed);
        {
            let mut longest = locked(&shared.board.longest);
            if spent > longest.0 {
                *longest = (spent, view.wait.nanos, view.wait.stops);
            }
        }
        let _ = shared.board.executions.fetch_add(1, Ordering::Relaxed);
        match view.blocker(&speculation.reads) {
            Some(blocker) => {
                if suspend(shared, tx, blocker) {
                    return (Task::Wait, view);
                }
                let _ = shared.board.retries.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            None => {}
        }
        if view.wanted() > 0 && rounds < cap && !shared.base.probing() {
            let round = SPECULATIVE_ROUND | (incarnation.wrapping_mul(MAX_MISS_ROUNDS + 1) + rounds);
            let mut locations: Vec<Location> = Vec::new();
            let fresh = shared.board.memory.record(
                version,
                round,
                speculation.writes.as_slice(),
                speculation.codes.as_slice(),
                &[],
                speculation.deltas.as_slice(),
                &mut locations,
            );
            shared.board.memory.mark(version, locations.as_slice());
            {
                let mut slot = locked(&shared.board.slots[tx as usize]);
                shared.board.memory.sweep(version, round, slot.locations.as_slice());
                slot.locations = locations;
            }
            early_fresh |= fresh;
            view.settle_wanted();
            rounds += 1;
            let _ = shared.board.rounds.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let tainted = lane.tainted() || view.missing != 0;
        let credits = credits_of(&shared.context.block.coinbase, &speculation);
        let mut locations: Vec<Location> = Vec::new();
        let mut slot = locked(&shared.board.slots[tx as usize]);
        let wrote_new_location = shared.board.memory.record(
            version,
            incarnation,
            speculation.writes.as_slice(),
            speculation.codes.as_slice(),
            credits.as_slice(),
            speculation.deltas.as_slice(),
            &mut locations,
        );
        shared.board.memory.sweep(version, incarnation, slot.locations.as_slice());
        slot.locations = locations;
        slot.sender = speculation.sender;
        slot.tainted = tainted;
        slot.speculation = Some(speculation);
        let next = {
            let mut scheduler = locked(&shared.board.scheduler);
            scheduler.finish_execution(tx, wrote_new_location || early_fresh)
        };
        let _ = shared.board.landed.fetch_add(1, Ordering::Release);
        shared.board.wake.notify_all();
        return (next, view);
    }
}

fn credits_of(_coinbase: &Address, speculation: &Speculation) -> Vec<(Address, u256::U256)> {
    let mut credits: Vec<(Address, u256::U256)> = Vec::with_capacity(speculation.credits.len());
    for (address, amount) in speculation.credits.iter() {
        match credits.iter_mut().find(|credit| credit.0 == *address) {
            Some(credit) => credit.1 = credit.1.add(*amount),
            None => credits.push((*address, *amount)),
        }
    }
    credits
}

fn rewrites(speculation: &Speculation, conflict: &Conflict) -> bool {
    for write in speculation.writes.iter() {
        if write.address != conflict.address {
            continue;
        }
        match conflict.slot {
            Some(slot) => {
                return write.storage.iter().any(|(written, _)| *written == slot)
                    || speculation.deltas.iter().any(|delta| delta.address == conflict.address && delta.key == slot)
            }
            None => return write.balance.is_some() && (conflict.fields & !evm::FIELD_BALANCE & !evm::FIELD_CODE) == 0,
        }
    }
    false
}

fn validate<S: StateReader, L>(shared: &Shared<'_, S, L>, tx: u32, incarnation: u32) -> Task {
    let version = tx + 1;
    let _ = shared.board.validations.fetch_add(1, Ordering::Relaxed);
    let slot = locked(&shared.board.slots[tx as usize]);
    let verdict = match &slot.speculation {
        Some(speculation) => shared.board.memory.check(shared.base, &speculation.reads, speculation.guards.as_slice(), version, false),
        None => Check::Holds,
    };
    let conflict = match verdict {
        Check::Holds => None,
        Check::Fails(conflict) => Some(conflict),
        Check::Blocked(_, conflict) => Some(conflict),
    };
    let conflict = match (conflict, &slot.speculation) {
        (Some(mut conflict), Some(speculation)) => {
            conflict.rewritten = rewrites(speculation, &conflict);
            conflict.tainted = slot.tainted;
            Some(conflict)
        }
        (conflict, _) => conflict,
    };
    let mut aborted = false;
    match conflict {
        Some(conflict) => {
            aborted = {
                let mut scheduler = locked(&shared.board.scheduler);
                scheduler.try_validation_abort(tx, incarnation)
            };
            if aborted {
                shared.board.memory.mark(version, slot.locations.as_slice());
                let _ = shared.board.aborts.fetch_add(1, Ordering::Relaxed);
                let mut conflicts = locked(&shared.board.conflicts);
                conflicts.push(conflict);
            }
        }
        None => {}
    }
    let next = {
        let mut scheduler = locked(&shared.board.scheduler);
        scheduler.finish_validation(tx, aborted)
    };
    shared.board.wake.notify_all();
    next
}

pub(crate) fn work<'a, S: StateReader, L: Lanes>(shared: &'a Shared<'a, S, L>) {
    let view = run_tasks(shared);
    view.publish();
}

fn run_tasks<'a, S: StateReader, L: Lanes>(shared: &'a Shared<'a, S, L>) -> View<'a, S> {
    let lane = shared.lanes.open();
    let mut machine = Machine::new(shared.context.spec);
    let mut view = View::new(&shared.board.memory, shared.base);
    let mut task = Task::Wait;
    loop {
        task = match task {
            Task::Execute { tx, incarnation } => {
                let (next, returned) = execute(shared, &lane, &mut machine, view, tx, incarnation);
                view = returned;
                next
            }
            Task::Validate { tx, incarnation } => validate(shared, tx, incarnation),
            Task::Wait => match next_task(shared) {
                Some(next) => next,
                None => break,
            },
            Task::Done => break,
        };
    }
    view
}

pub fn speculate_all<S: StateReader + Sync, L: Lanes + Sync>(
    context: &BlockContext,
    base: &S,
    lanes: &L,
    overlay: &[AccountWrite],
    overlay_codes: &[(B256, Vec<u8>)],
    transactions: &[&[u8]],
    senders: Option<&[Address]>,
    workers: usize,
) -> (Vec<Option<Speculation>>, Report) {
    speculate_served::<S, L, Unserved>(context, base, lanes, overlay, overlay_codes, transactions, senders, Vec::new(), 0, workers, None, None)
}

pub trait Serve {
    fn serve(&mut self, workers: u32, idle: &mut dyn FnMut());
    fn probe(&mut self, on: bool);
    fn missed(&mut self) -> u64;
}

pub trait Settler {
    fn holds(&mut self, speculation: &Speculation) -> bool;
    fn apply(&mut self, speculation: Speculation);
}

impl<D: Database, N: NativeSet> Settler for BlockExecutor<'_, D, N> {
    fn holds(&mut self, speculation: &Speculation) -> bool {
        BlockExecutor::holds(self, speculation)
    }

    fn apply(&mut self, speculation: Speculation) {
        let _ = BlockExecutor::apply(self, speculation);
    }
}

struct Cursor {
    next: u32,
    seen: Option<u32>,
}

pub struct Unserved;

impl Serve for Unserved {
    fn serve(&mut self, _workers: u32, _idle: &mut dyn FnMut()) {}

    fn probe(&mut self, _on: bool) {}

    fn missed(&mut self) -> u64 {
        0
    }
}

pub fn speculate_served<S: StateReader + Sync, L: Lanes + Sync, V: Serve>(
    context: &BlockContext,
    base: &S,
    lanes: &L,
    overlay: &[AccountWrite],
    overlay_codes: &[(B256, Vec<u8>)],
    transactions: &[&[u8]],
    senders: Option<&[Address]>,
    known: Vec<Option<Speculation>>,
    deadline: u64,
    workers: usize,
    serve: Option<&mut V>,
    settler: Option<&mut dyn Settler>,
) -> (Vec<Option<Speculation>>, Report) {
    let count = transactions.len();
    let mut report = Report::empty();
    report.transactions = count as u32;
    let mut speculations: Vec<Option<Speculation>> = Vec::new();
    if count == 0 {
        return (speculations, report);
    }
    let board = Board::new(overlay, overlay_codes, senders, count, &context.block.coinbase, known, deadline);
    let shared = Shared { context, base, lanes, transactions, board: &board };
    let mut threads = if workers < 1 { 1 } else { workers };
    if threads > count {
        threads = count;
    }
    report.workers = threads as u32;
    if let Some(serve) = serve {
        let shared_ref = &shared;
        let board_ref = &board;
        std::thread::scope(|scope| {
            let mut spawned: usize = 0;
            while spawned < threads {
                let _ = scope.spawn(move || {
                    work(shared_ref);
                    shared_ref.base.leave();
                });
                spawned += 1;
            }
            report.settled = board_ref.serve(serve, threads as u32, settler);
        });
    } else if threads == 1 {
        work(&shared);
    } else {
        let shared_ref = &shared;
        std::thread::scope(|scope| {
            let mut spawned: usize = 1;
            while spawned < threads {
                let _ = scope.spawn(move || work(shared_ref));
                spawned += 1;
            }
            work(shared_ref);
        });
    }
    board.harvest(&mut report, &mut speculations);
    (speculations, report)
}

impl Board {
    pub(crate) fn new(
        overlay: &[AccountWrite],
        overlay_codes: &[(B256, Vec<u8>)],
        senders: Option<&[Address]>,
        count: usize,
        coinbase: &Address,
        known: Vec<Option<Speculation>>,
        deadline: u64,
    ) -> Board {
        let memory = Memory::new();
        let mut ignored: Vec<Location> = Vec::new();
        let _ = memory.record(0, 0, overlay, overlay_codes, &[], &[], &mut ignored);
        let mut scheduler = Scheduler::new(count as u32);
        let mut known = known.into_iter();
        let mut slots: Vec<Mutex<TxSlot>> = Vec::with_capacity(count);
        let mut previous: Vec<Option<u32>> = Vec::with_capacity(count);
        let mut last: keyed::HashMap<Address, u32> = keyed::HashMap::default();
        let mut index: usize = 0;
        while index < count {
            let sender = match senders {
                Some(senders) => Some(senders[index]),
                None => None,
            };
            previous.push(match sender {
                Some(sender) => last.insert(sender, index as u32),
                None => None,
            });
            let mut slot = TxSlot { speculation: None, locations: Vec::new(), sender, tainted: false };
            if let Some(Some(speculation)) = known.next() {
                let credits = credits_of(coinbase, &speculation);
                let _ = memory.record(
                    index as u32 + 1,
                    0,
                    speculation.writes.as_slice(),
                    speculation.codes.as_slice(),
                    credits.as_slice(),
                    speculation.deltas.as_slice(),
                    &mut slot.locations,
                );
                slot.sender = speculation.sender;
                slot.speculation = Some(speculation);
                scheduler.preset_executed(index as u32);
            }
            slots.push(Mutex::new(slot));
            index += 1;
        }
        Board {
            memory,
            scheduler: Mutex::new(scheduler),
            wake: Condvar::new(),
            slots,
            previous,
            executions: AtomicU32::new(0),
            validations: AtomicU32::new(0),
            aborts: AtomicU32::new(0),
            suspensions: AtomicU32::new(0),
            retries: AtomicU32::new(0),
            rounds: AtomicU32::new(0),
            landed: AtomicU32::new(0),
            exec_nanos: AtomicU64::new(0),
            longest: Mutex::new((0, 0, 0)),
            conflicts: Mutex::new(Vec::new()),
            deadline,
        }
    }

    pub(crate) fn serve<V: Serve>(&self, serve: &mut V, workers: u32, settler: Option<&mut dyn Settler>) -> u32 {
        let mut cursor = Cursor { next: 0, seen: None };
        match settler {
            Some(settler) => serve.serve(workers, &mut || self.settle_next(&mut cursor, settler)),
            None => serve.serve(workers, &mut || {}),
        }
        cursor.next
    }

    fn settle_next(&self, cursor: &mut Cursor, settler: &mut dyn Settler) {
        let landed = self.landed.load(Ordering::Acquire);
        if cursor.seen == Some(landed) || cursor.next as usize >= self.slots.len() {
            return;
        }
        let tx = cursor.next;
        let mut slot = locked(&self.slots[tx as usize]);
        let executed = locked(&self.scheduler).status(tx) == crate::scheduler::Status::Executed;
        let holds = match &slot.speculation {
            Some(speculation) => executed && !slot.tainted && settler.holds(speculation),
            None => false,
        };
        if !holds {
            cursor.seen = Some(landed);
            return;
        }
        locked(&self.scheduler).settle(tx);
        let speculation = std::mem::replace(&mut slot.speculation, None);
        drop(slot);
        if let Some(speculation) = speculation {
            settler.apply(speculation);
        }
        cursor.next += 1;
    }

    pub(crate) fn harvest(&self, report: &mut Report, speculations: &mut Vec<Option<Speculation>>) {
        report.executions = self.executions.load(Ordering::Relaxed);
        report.validations = self.validations.load(Ordering::Relaxed);
        report.aborts = self.aborts.load(Ordering::Relaxed);
        report.suspensions = self.suspensions.load(Ordering::Relaxed);
        report.retries = self.retries.load(Ordering::Relaxed);
        report.rounds = self.rounds.load(Ordering::Relaxed);
        report.exec_nanos = self.exec_nanos.load(Ordering::Relaxed);
        (report.longest_nanos, report.longest_wait_nanos, report.longest_stops) = *locked(&self.longest);
        {
            let mut conflicts = locked(&self.conflicts);
            report.conflicts = std::mem::replace(&mut *conflicts, Vec::new());
        }
        speculations.reserve(self.slots.len());
        let scheduler = locked(&self.scheduler);
        let mut index: usize = 0;
        while index < self.slots.len() {
            let mut slot = locked(&self.slots[index]);
            let speculation = std::mem::replace(&mut slot.speculation, None);
            if scheduler.status(index as u32) != crate::scheduler::Status::Executed {
                speculations.push(None);
            } else if slot.tainted {
                report.tainted += 1;
                speculations.push(None);
            } else {
                speculations.push(speculation);
            }
            index += 1;
        }
    }
}
