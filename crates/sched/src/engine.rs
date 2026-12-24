use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;

use evm::Address;
use evm::Database;
use evm::Errand;
use evm::Machine;
use evm::NativeSet;
use evm::B256;
use executor::AccountWrite;
use executor::BlockContext;
use executor::BlockExecutor;
use executor::Changes;
use executor::Speculation;

use crate::cast::purpose_of;
use crate::cast::Cast;
use crate::climbers::Climbers;
use crate::ledger::Ledger;
use crate::memory::Location;
use crate::scouts::Chore;
use crate::scouts::Errands;
use crate::scouts::Mission;
use crate::scouts::ScoutStats;
use crate::scheduler::Scheduler;
use crate::scheduler::Task;
use crate::shared::locked;
use crate::checking::Check;
use crate::checking::Conflict;
use crate::shared::Ground;
use crate::shared::Memory;
use crate::shared::View;
use crate::solo::Habit;
use crate::solo::Solo;
use crate::solo::Turn;
use crate::state::Lane;
use crate::state::Lanes;
use crate::state::StateReader;

const MAX_MISS_ROUNDS: u32 = 255;
const SPECULATIVE_ROUND: u32 = 1 << 31;
const FORETOLD_ROUND: u32 = u32::MAX;
const KEPT_AT_REST: u32 = 32;
const KEPT_BESIDE_READS: u32 = 4;

pub struct Report {
    pub transactions: u32,
    pub workers: u32,
    pub executions: u32,
    pub led: u32,
    pub rests: u32,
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
    pub scouts: ScoutStats,
    pub conflicts: Vec<Conflict>,
}

impl Report {
    pub fn empty() -> Report {
        Report {
            transactions: 0,
            workers: 0,
            executions: 0,
            led: 0,
            rests: 0,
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
            scouts: ScoutStats::NONE,
            conflicts: Vec::new(),
        }
    }
}

struct TxSlot {
    speculation: Option<Speculation>,
    locations: Vec<Location>,
    sender: Option<Address>,
    tainted: bool,
    same_base: bool,
    nanos: u64,
}

pub(crate) struct Shared<'a, S, L> {
    pub(crate) context: &'a BlockContext,
    pub(crate) sequence: Option<&'a Sequence<L>>,
    pub(crate) base: &'a S,
    pub(crate) lanes: &'a L,
    pub(crate) transactions: &'a [&'a [u8]],
    pub(crate) board: &'a Board,
}

pub(crate) struct Sequence<L> {
    pub(crate) blocks: Vec<(BlockContext, L)>,
    pub(crate) indices: Vec<usize>,
}

pub(crate) struct Board {
    held: bool,
    memory: Memory,
    ledger: Ledger,
    kept: Vec<u32>,
    busy: u32,
    scheduler: Mutex<Scheduler>,
    wake: Condvar,
    idlers: AtomicU32,
    errands: Errands,
    slots: Vec<Mutex<TxSlot>>,
    previous: Vec<Option<u32>>,
    executions: AtomicU32,
    led: AtomicU32,
    rests: AtomicU32,
    validations: AtomicU32,
    aborts: AtomicU32,
    suspensions: AtomicU32,
    retries: AtomicU32,
    rounds: AtomicU32,
    landed: AtomicU32,
    exec_nanos: AtomicU64,
    record: AtomicU64,
    longest: Mutex<(u64, u64, u32)>,
    climbers: Mutex<Climbers>,
    conflicts: Mutex<Vec<Conflict>>,
    deadline: u64,
}

fn orphaned<S, L>(shared: &Shared<'_, S, L>, tx: u32, incarnation: u32) -> bool {
    let mut scheduler = locked(&shared.board.scheduler);
    if scheduler.owns(tx, incarnation) {
        return false;
    }
    scheduler.withdraw();
    true
}

enum Next {
    Task(Task),
    Chore(Chore),
    Leave,
}

fn next_task<S: StateReader, L>(shared: &Shared<'_, S, L>) -> Next {
    let mut scheduler = locked(&shared.board.scheduler);
    loop {
        let late = shared.board.deadline != 0 && sys::time::monotonic_nanos() > shared.board.deadline;
        if !scheduler.halted() && (late || shared.base.expired()) {
            scheduler.halt();
        }
        match scheduler.next_task() {
            Task::Done => {
                shared.board.wake.notify_all();
                return Next::Leave;
            }
            Task::Wait => {
                if scheduler.stalled() {
                    shared.base.executed();
                }
                if let Some(chore) = shared.board.errands.next() {
                    return Next::Chore(chore);
                }
                shared.board.idlers.fetch_add(1, Ordering::Relaxed);
                scheduler = match shared.board.wake.wait(scheduler) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                shared.board.idlers.fetch_sub(1, Ordering::Relaxed);
            }
            task => {
                if scheduler.more() {
                    shared.board.hail();
                }
                return Next::Task(task);
            }
        }
    }
}

fn suspend<S, L>(shared: &Shared<'_, S, L>, tx: u32, incarnation: u32, blocker: u32) -> bool {
    if blocker == 0 {
        return false;
    }
    let suspended = {
        let mut scheduler = locked(&shared.board.scheduler);
        scheduler.add_dependency(tx, incarnation, blocker - 1)
    };
    if suspended {
        let _ = shared.board.suspensions.fetch_add(1, Ordering::Relaxed);
        shared.board.rouse();
    }
    suspended
}

fn execute<'a, S: StateReader, L: Lanes>(
    shared: &'a Shared<'a, S, L>,
    context: &BlockContext,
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
            if suspend(shared, tx, incarnation, previous + 1) {
                return (Task::Wait, view);
            }
        }
        None => {}
    }
    let known_sender = {
        let slot = locked(&shared.board.slots[tx as usize]);
        let blocked = match &slot.speculation {
            Some(previous) => match shared.board.memory.check(&view.ground, &previous.reads, previous.guards.as_slice(), version, true) {
                Check::Blocked(blocker, _) => Some(blocker),
                _ => None,
            },
            None => None,
        };
        match blocked {
            Some(blocker) => {
                if suspend(shared, tx, incarnation, blocker) {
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
    loop {
        let since = shared.board.ledger.length();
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
            context,
            lane,
            view,
            shared.transactions[tx as usize],
            match &known_sender {
                Some(sender) => Some(sender),
                None => None,
            },
        );
        view = returned;
        view.recall_scouts();
        if view.wait.nanos > 0 {
            shared.base.waited(shared.transactions[tx as usize], view.wait.nanos);
        }
        let spent = sys::time::monotonic_nanos() - began;
        let _ = shared.board.exec_nanos.fetch_add(spent, Ordering::Relaxed);
        if spent > shared.board.record.load(Ordering::Relaxed) {
            let mut longest = locked(&shared.board.longest);
            if spent > longest.0 {
                *longest = (spent, view.wait.nanos, view.wait.stops);
                shared.board.record.store(spent, Ordering::Relaxed);
            }
        }
        let _ = shared.board.executions.fetch_add(1, Ordering::Relaxed);
        match view.blocker(&speculation.reads) {
            Some(blocker) => {
                {
                    let mut slot = locked(&shared.board.slots[tx as usize]);
                    if locked(&shared.board.scheduler).owns(tx, incarnation) {
                        slot.speculation = Some(speculation);
                        slot.tainted = true;
                    }
                }
                if suspend(shared, tx, incarnation, blocker) {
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
            let mut slot = locked(&shared.board.slots[tx as usize]);
            if orphaned(shared, tx, incarnation) {
                return (Task::Wait, view);
            }
            let mut touched = shared.board.memory.record(
                version,
                round,
                speculation.writes.as_slice(),
                speculation.codes.as_slice(),
                &[],
                speculation.deltas.as_slice(),
                &mut locations,
            );
            let _ = doubt(&shared.board.memory, version, locations.as_slice(), &speculation.sender);
            shared.board.memory.sweep(version, round, slot.locations.as_slice(), &mut touched);
            slot.locations = locations;
            drop(slot);
            shared.board.touch(tx, &touched);
            view.settle_wanted();
            rounds += 1;
            let _ = shared.board.rounds.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let tainted = lane.tainted() || view.missing != 0;
        shared.base.wrote(&speculation);
        let credits = credits_of(&speculation);
        let reads = shared.board.memory.reads_of(&speculation.reads, speculation.guards.as_slice());
        let mut locations: Vec<Location> = Vec::new();
        let mut slot = locked(&shared.board.slots[tx as usize]);
        if orphaned(shared, tx, incarnation) {
            return (Task::Wait, view);
        }
        let mut touched = shared.board.memory.record(
            version,
            incarnation,
            speculation.writes.as_slice(),
            speculation.codes.as_slice(),
            credits.as_slice(),
            speculation.deltas.as_slice(),
            &mut locations,
        );
        shared.board.memory.sweep(version, incarnation, slot.locations.as_slice(), &mut touched);
        shared.board.memory.ran(version);
        slot.locations = locations;
        slot.sender = speculation.sender;
        slot.tainted = tainted;
        slot.same_base = !tainted;
        slot.nanos = spent;
        slot.speculation = Some(speculation);
        let mut readers: Vec<u32> = Vec::new();
        let overtaken = shared.board.ledger.finish(tx, since, &reads, &touched, &mut readers);
        let next = {
            let mut scheduler = locked(&shared.board.scheduler);
            scheduler.finish_execution(tx, incarnation, overtaken, &readers)
        };
        let _ = shared.board.landed.fetch_add(1, Ordering::Release);
        shared.base.executed();
        shared.board.rouse();
        return (next, view);
    }
}

fn scout<'a, S: StateReader, L: Lanes>(
    shared: &'a Shared<'a, S, L>,
    context: &BlockContext,
    lane: &L::Lane,
    machine: &mut Machine,
    view: View<'a, S>,
    chore: Chore,
) -> View<'a, S> {
    let mut view = view;
    let began = sys::time::monotonic_nanos();
    lane.begin();
    view.set_out(&chore.mission, shared.board.errands.flits(&chore));
    let mut view = executor::scout(machine, context, lane, view, &chore.mission.aside, &chore.errand);
    let absent = view.come_back();
    shared.board.errands.done(chore, absent, sys::time::monotonic_nanos() - began);
    view
}

fn credits_of(speculation: &Speculation) -> Vec<(Address, u256::U256)> {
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
                return write.storage.iter().any(|written| written.key == slot)
                    || speculation.deltas.iter().any(|delta| delta.address == conflict.address && delta.key == slot)
            }
            None => return write.balance.is_some() && (conflict.fields & !evm::FIELD_BALANCE & !evm::FIELD_CODE) == 0,
        }
    }
    false
}

fn validate<S: StateReader, L>(shared: &Shared<'_, S, L>, ground: &Ground<'_, S>, tx: u32, incarnation: u32) -> Task {
    let version = tx + 1;
    let _ = shared.board.validations.fetch_add(1, Ordering::Relaxed);
    let slot = locked(&shared.board.slots[tx as usize]);
    let verdict = match &slot.speculation {
        Some(speculation) => shared.board.memory.check(ground, &speculation.reads, speculation.guards.as_slice(), version, false),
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
    let mut readers: Vec<u32> = Vec::new();
    match conflict {
        Some(conflict) => {
            aborted = {
                let mut scheduler = locked(&shared.board.scheduler);
                scheduler.try_validation_abort(tx, incarnation)
            };
            if aborted {
                let touched = doubt(&shared.board.memory, version, slot.locations.as_slice(), &slot.sender);
                shared.board.ledger.note(tx, &touched, &mut readers);
                let _ = shared.board.aborts.fetch_add(1, Ordering::Relaxed);
                let mut conflicts = locked(&shared.board.conflicts);
                conflicts.push(conflict);
            }
        }
        None => {}
    }
    let next = {
        let mut scheduler = locked(&shared.board.scheduler);
        scheduler.doubt_all(&readers);
        scheduler.finish_validation(tx, aborted)
    };
    shared.board.rouse();
    next
}

pub(crate) fn work<'a, S: StateReader, L: Lanes>(shared: &'a Shared<'a, S, L>) {
    let view = run_tasks(shared);
    view.publish();
}

fn run_tasks<'a, S: StateReader, L: Lanes>(shared: &'a Shared<'a, S, L>) -> View<'a, S> {
    let mut lane = shared.lanes.open();
    let mut context = shared.context;
    let mut block = 0;
    let mut machine = Machine::new(shared.context.spec);
    let mut view = View::new(&shared.board.memory, shared.base).staffed(shared.board);
    let mut task = Task::Wait;
    loop {
        task = match task {
            Task::Execute { tx, incarnation } => {
                if let Some(sequence) = shared.sequence {
                    let index = sequence.indices[tx as usize];
                    if index != block {
                        let (next, lanes) = &sequence.blocks[index];
                        if context.spec != next.spec {
                            machine = Machine::new(next.spec);
                        }
                        context = next;
                        lane = lanes.open();
                        block = index;
                    }
                }
                let (next, returned) = execute(shared, context, &lane, &mut machine, view, tx, incarnation);
                view = returned;
                next
            }
            Task::Validate { tx, incarnation } => validate(shared, &view.ground, tx, incarnation),
            Task::Wait => match next_task(shared) {
                Next::Task(next) => next,
                Next::Chore(chore) => {
                    view = scout(shared, context, &lane, &mut machine, view, chore);
                    Task::Wait
                }
                Next::Leave => break,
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
    fn serve(&mut self, workers: u32, idle: &mut dyn FnMut(bool) -> bool);
    fn probe(&mut self, on: bool);
    fn missed(&mut self) -> u64;
    fn habit(&self) -> Habit {
        Habit::new()
    }
    fn keep_habit(&mut self, _habit: Habit) {}
    fn climbers(&mut self) -> Climbers {
        Climbers::new()
    }
    fn keep_climbers(&mut self, _climbers: Climbers) {}
}

pub enum Direct {
    Done,
    Away,
    Refused,
}

pub trait Settler {
    fn keeps(&self, _tx: usize) -> bool {
        false
    }

    fn direct(&mut self, _tx: u32, _sender: &Address, _memory: Option<&Memory>) -> Direct {
        Direct::Refused
    }

    fn perform(&mut self, _tx: u32, _sender: Option<&Address>) -> Option<Changes> {
        None
    }

    fn carry_out(&mut self, _raw: &[u8], _sender: Option<&Address>, _trail: bool) -> Option<Changes> {
        None
    }

    fn gas(&self) -> u64 {
        0
    }

    fn holds(&mut self, speculation: &Speculation) -> bool;
    fn holds_same_base(&mut self, speculation: &Speculation) -> bool {
        self.holds(speculation)
    }
    fn apply(&mut self, speculation: Speculation);
    fn apply_same_base(&mut self, speculation: Speculation) {
        self.apply(speculation);
    }
    fn leads(&mut self, _tx: u32) -> bool {
        false
    }

    fn rests(&self) -> bool {
        false
    }

    fn run(&mut self, _memory: &Memory, _tx: u32, _sender: Option<&Address>) -> Option<Speculation> {
        None
    }
}

impl<D: Database, N: NativeSet> Settler for BlockExecutor<'_, D, N> {
    fn gas(&self) -> u64 {
        self.gas_used()
    }

    fn holds(&mut self, speculation: &Speculation) -> bool {
        BlockExecutor::holds(self, speculation)
    }

    fn holds_same_base(&mut self, speculation: &Speculation) -> bool {
        BlockExecutor::holds_same_base(self, speculation)
    }

    fn apply(&mut self, speculation: Speculation) {
        let _ = BlockExecutor::apply(self, speculation);
    }

    fn apply_same_base(&mut self, speculation: Speculation) {
        let _ = BlockExecutor::apply_same_base(self, speculation);
    }

    fn carry_out(&mut self, raw: &[u8], sender: Option<&Address>, trail: bool) -> Option<Changes> {
        if trail {
            return self.execute_trailed(raw, sender).ok();
        }
        self.execute(raw, sender).ok()?;
        Some(Changes { writes: Vec::new(), codes: Vec::new(), credits: Vec::new() })
    }
}

struct Cursor {
    next: u32,
    asked: Option<(u32, u32)>,
    seen: Option<u32>,
    tried: Option<(u32, u32)>,
    kept: usize,
    stuck: bool,
    work: u64,
    lessons: u32,
    solo: Solo,
    owed: Vec<(u32, u32, Changes)>,
}

enum Verdict {
    Settled(u64),
    Refused(u32),
    Unready,
}

pub struct Unserved;

impl Serve for Unserved {
    fn serve(&mut self, _workers: u32, _idle: &mut dyn FnMut(bool) -> bool) {}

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
    mut serve: Option<&mut V>,
    settler: Option<&mut dyn Settler>,
) -> (Vec<Option<Speculation>>, Report) {
    let count = transactions.len();
    let mut report = Report::empty();
    report.transactions = count as u32;
    let mut speculations: Vec<Option<Speculation>> = Vec::new();
    if count == 0 {
        return (speculations, report);
    }
    let climbers = serve.as_mut().map_or(Climbers::new(), |serve| serve.climbers());
    let board = Board::new(overlay, overlay_codes, senders, &|index| types::nonce_of(transactions[index]), &|index| purpose_of(transactions[index]), &|index| settler.as_ref().is_some_and(|settler| settler.keeps(index)), count, &context.block.coinbase, known, deadline, climbers).scouting(base.scouts());
    let shared = Shared { context, sequence: None, base, lanes, transactions, board: &board };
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

fn doubt(memory: &Memory, version: u32, locations: &[Location], sender: &Option<Address>) -> Vec<u64> {
    let settled = sender.map(Location::Nonce);
    let doubtful: Vec<Location> = locations.iter().copied().filter(|location| Some(*location) != settled).collect();
    memory.mark(version, doubtful.as_slice())
}

fn foretell(memory: &Memory, slots: &[Mutex<TxSlot>], earlier: u32, sender: Address, next: Option<u64>) -> bool {
    let mut slot = locked(&slots[earlier as usize]);
    match next {
        _ if slot.speculation.is_some() => return true,
        None => return false,
        Some(nonce) => {
            let write = AccountWrite { address: sender, balance: None, nonce: Some(nonce), code: None, cleared: false, storage: Vec::new() };
            let _ = memory.record(earlier + 1, FORETOLD_ROUND, &[write], &[], &[], &[], &mut slot.locations);
        }
    }
    true
}

impl Board {
    pub(crate) fn new(
        overlay: &[AccountWrite],
        overlay_codes: &[(B256, Vec<u8>)],
        senders: Option<&[Address]>,
        nonce_of: &dyn Fn(usize) -> Option<u64>,
        purpose_of: &dyn Fn(usize) -> u64,
        keeps: &dyn Fn(usize) -> bool,
        count: usize,
        coinbase: &Address,
        known: Vec<Option<Speculation>>,
        deadline: u64,
        climbers: Climbers,
    ) -> Board {
        let purposes = (0..count).map(|index| if keeps(index) { 0 } else { purpose_of(index) }).collect();
        let memory = Memory::with(Cast::new(purposes));
        memory.expect(&climbers);
        let mut ignored: Vec<Location> = Vec::new();
        let _ = memory.record(0, 0, overlay, overlay_codes, &[], &[], &mut ignored);
        let mut scheduler = Scheduler::new(count as u32);
        let ledger = Ledger::new(count);
        let mut known = known.into_iter();
        let mut slots: Vec<Mutex<TxSlot>> = Vec::with_capacity(count);
        let mut previous: Vec<Option<u32>> = Vec::with_capacity(count);
        let mut last: keyed::HashMap<Address, u32> = keyed::HashMap::default();
        let mut kept: Vec<u32> = Vec::new();
        let mut busy: u32 = 0;
        let mut index: usize = 0;
        while index < count {
            let sender = match senders {
                Some(senders) => Some(senders[index]),
                None => None,
            };
            let mut before = match sender {
                Some(sender) => last.insert(sender, index as u32),
                None => None,
            };
            if let (Some(sender), Some(earlier)) = (sender, before) {
                if foretell(&memory, &slots, earlier, sender, nonce_of(index)) {
                    before = None;
                } else {
                    scheduler.release(earlier);
                    kept.retain(|index| *index != earlier);
                    busy = busy.max(earlier);
                }
            }
            previous.push(before);
            let mut slot = TxSlot { speculation: None, locations: Vec::new(), sender, tainted: false, same_base: false, nanos: 0 };
            if let Some(Some(speculation)) = known.next() {
                let credits = credits_of(&speculation);
                let _ = memory.record(
                    index as u32 + 1,
                    0,
                    speculation.writes.as_slice(),
                    speculation.codes.as_slice(),
                    credits.as_slice(),
                    speculation.deltas.as_slice(),
                    &mut slot.locations,
                );
                memory.ran(index as u32 + 1);
                ledger.finish(index as u32, 0, &memory.reads_of(&speculation.reads, speculation.guards.as_slice()), &[], &mut Vec::new());
                slot.sender = speculation.sender;
                slot.speculation = Some(speculation);
                scheduler.preset_executed(index as u32);
            } else if sender.is_some() && keeps(index) {
                scheduler.keep(index as u32);
                kept.push(index as u32);
            } else {
                busy = index as u32;
            }
            slots.push(Mutex::new(slot));
            index += 1;
        }
        Board {
            held: false,
            memory,
            ledger,
            kept,
            busy,
            scheduler: Mutex::new(scheduler),
            wake: Condvar::new(),
            idlers: AtomicU32::new(0),
            errands: Errands::new(false),
            slots,
            previous,
            executions: AtomicU32::new(0),
            led: AtomicU32::new(0),
            rests: AtomicU32::new(0),
            validations: AtomicU32::new(0),
            aborts: AtomicU32::new(0),
            suspensions: AtomicU32::new(0),
            retries: AtomicU32::new(0),
            rounds: AtomicU32::new(0),
            landed: AtomicU32::new(0),
            exec_nanos: AtomicU64::new(0),
            record: AtomicU64::new(0),
            longest: Mutex::new((0, 0, 0)),
            conflicts: Mutex::new(Vec::new()),
            climbers: Mutex::new(climbers),
            deadline,
        }
    }

    pub(crate) fn teach(&mut self, climbers: Climbers) {
        self.memory.expect(&climbers);
        self.climbers = Mutex::new(climbers);
    }

    pub(crate) fn hold_workers(mut self) -> Board {
        locked(&self.scheduler).hold();
        self.held = true;
        self
    }

    pub(crate) fn serve<V: Serve>(&self, serve: &mut V, workers: u32, settler: Option<&mut dyn Settler>) -> u32 {
        let mut cursor = Cursor { next: 0, asked: None, seen: None, tried: None, kept: 0, stuck: false, work: 0, lessons: 0, solo: Solo::new(serve.habit()), owed: Vec::new() };
        match settler {
            Some(settler) => {
                cursor.solo.pass(sys::time::monotonic_nanos(), settler.gas());
                serve.serve(workers, &mut |rested| self.settle_next(&mut cursor, settler, rested));
                serve.keep_habit(cursor.solo.habit());
            }
            None => serve.serve(workers, &mut |_| false),
        }
        let mut climbers = std::mem::replace(&mut *locked(&self.climbers), Climbers::new());
        self.memory.renew(&mut climbers);
        serve.keep_climbers(climbers);
        cursor.next
    }

    fn rouse(&self) {
        if self.idlers.load(Ordering::Relaxed) > 0 {
            self.wake.notify_one();
        }
    }

    fn hail(&self) {
        if self.idlers.load(Ordering::Relaxed) > 0 {
            self.wake.notify_one();
        } else {
            self.errands.want_hands();
        }
    }

    pub(crate) fn scouting(mut self, on: bool) -> Board {
        self.errands = Errands::new(on);
        self
    }

    pub(crate) fn has_hands(&self) -> bool {
        self.errands.room(self.idlers.load(Ordering::Relaxed))
    }

    pub(crate) fn wants_hands(&self) -> bool {
        self.errands.wanted()
    }

    pub(crate) fn send(&self, mission: &Arc<Mission>, errands: Vec<Errand>) {
        self.errands.post(mission, errands);
        drop(locked(&self.scheduler));
        self.wake.notify_all();
    }

    fn wake(&self, cursor: &mut Cursor) {
        let owed = std::mem::replace(&mut cursor.owed, Vec::new());
        let first = owed.first().map(|(tx, _, _)| *tx);
        if (cursor.next as usize) < self.slots.len() {
            for (tx, incarnation, changes) in owed {
                let mut slot = locked(&self.slots[tx as usize]);
                let _ = self.memory.record(tx + 1, incarnation, changes.writes.as_slice(), changes.codes.as_slice(), changes.credits.as_slice(), &[], &mut slot.locations);
            }
            self.memory.settle(cursor.next);
        }
        locked(&self.scheduler).resume_after(first);
        self.wake.notify_all();
    }

    fn settle_next(&self, cursor: &mut Cursor, settler: &mut dyn Settler, rested: bool) -> bool {
        let kept = self.kept.get(cursor.kept) == Some(&cursor.next);
        let moved = self.settle_one(cursor, settler, rested, kept);
        if moved && self.held && cursor.next as usize == self.slots.len() {
            self.wake.notify_all();
        }
        if moved && !cursor.solo.on() {
            self.memory.settle(cursor.next);
        }
        let lessons = self.memory.lessons();
        let turn = if !settler.rests() {
            Turn::Stay
        } else if !moved {
            if rested || cursor.solo.on() { cursor.solo.blocked() } else { Turn::Stay }
        } else if lessons != cursor.lessons {
            cursor.lessons = lessons;
            cursor.solo.pass(sys::time::monotonic_nanos(), settler.gas());
            cursor.solo.learned(self.executions.load(Ordering::Relaxed))
        } else if kept {
            cursor.solo.pass(sys::time::monotonic_nanos(), settler.gas());
            Turn::Stay
        } else {
            cursor.solo.settled(sys::time::monotonic_nanos(), settler.gas(), cursor.work, self.executions.load(Ordering::Relaxed), cursor.next, self.slots.len() as u32)
        };
        match turn {
            Turn::Stay => {}
            Turn::Rest => {
                self.rests.fetch_add(1, Ordering::Relaxed);
                locked(&self.scheduler).rest();
            }
            Turn::Wake => self.wake(cursor),
        }
        moved
    }

    fn settle_one(&self, cursor: &mut Cursor, settler: &mut dyn Settler, rested: bool, kept: bool) -> bool {
        if cursor.stuck || cursor.next as usize >= self.slots.len() {
            return false;
        }
        if kept {
            return self.settle_kept(cursor, settler, if rested { KEPT_AT_REST } else { KEPT_BESIDE_READS });
        }
        let landed = self.landed.load(Ordering::Acquire);
        if cursor.seen != Some(landed) {
            match self.settle_executed(cursor.next, settler) {
                Verdict::Settled(work) => {
                    cursor.work = work;
                    cursor.next += 1;
                    return true;
                }
                Verdict::Refused(incarnation) => self.recheck(cursor, incarnation),
                _ => {}
            }
            cursor.seen = Some(landed);
        }
        let unseen = cursor.asked.is_some_and(|(tx, incarnation)| tx == cursor.next && self.upheld(tx, incarnation));
        let free = rested || cursor.solo.on();
        if !unseen && (!free || cursor.tried == Some((cursor.next, landed)) || !(settler.leads(cursor.next) || locked(&self.scheduler).stalled())) {
            return false;
        }
        match self.lead(cursor, settler) {
            Some(true) => {
                cursor.next += 1;
                true
            }
            Some(false) => {
                cursor.tried = Some((cursor.next, landed));
                false
            }
            None => false,
        }
    }

    fn settle_kept(&self, cursor: &mut Cursor, settler: &mut dyn Settler, most: u32) -> bool {
        let from = cursor.next;
        let mut refused = false;
        while cursor.next - from < most && self.kept.get(cursor.kept) == Some(&cursor.next) {
            let sender = locked(&self.slots[cursor.next as usize]).sender;
            let memory = if cursor.next < self.busy { Some(&self.memory) } else { None };
            match sender.map_or(Direct::Refused, |sender| settler.direct(cursor.next, &sender, memory)) {
                Direct::Done => cursor.next += 1,
                Direct::Away => break,
                Direct::Refused => {
                    refused = true;
                    cursor.kept += 1;
                    break;
                }
            }
            cursor.kept += 1;
        }
        let moved = cursor.next > from;
        if moved || refused {
            let mut scheduler = locked(&self.scheduler);
            scheduler.settle_kept(from, cursor.next);
            self.led.fetch_add(cursor.next - from, Ordering::Relaxed);
            if refused {
                scheduler.release(cursor.next);
            }
            drop(scheduler);
            self.rouse();
        }
        moved
    }

    fn recheck(&self, cursor: &mut Cursor, incarnation: u32) {
        let head = Some((cursor.next, incarnation));
        let mut scheduler = locked(&self.scheduler);
        if scheduler.staffed() && cursor.asked != head {
            cursor.asked = head;
            scheduler.doubt(cursor.next);
            drop(scheduler);
            self.rouse();
        }
    }

    fn upheld(&self, tx: u32, incarnation: u32) -> bool {
        let scheduler = locked(&self.scheduler);
        scheduler.status(tx) == crate::scheduler::Status::Executed && scheduler.incarnation(tx) == incarnation && !scheduler.doubted(tx)
    }

    fn settle_executed(&self, tx: u32, settler: &mut dyn Settler) -> Verdict {
        let mut slot = locked(&self.slots[tx as usize]);
        let executed = locked(&self.scheduler).status(tx) == crate::scheduler::Status::Executed;
        let same_base = slot.same_base;
        let holds = match &slot.speculation {
            Some(speculation) => executed && !slot.tainted && if same_base { settler.holds_same_base(speculation) } else { settler.holds(speculation) },
            None => false,
        };
        if !holds {
            return if executed && !slot.tainted { Verdict::Refused(locked(&self.scheduler).incarnation(tx)) } else { Verdict::Unready };
        }
        locked(&self.scheduler).settle(tx);
        let nanos = slot.nanos;
        let speculation = std::mem::replace(&mut slot.speculation, None);
        drop(slot);
        if let Some(speculation) = speculation {
            if same_base {
                settler.apply_same_base(speculation);
            } else {
                settler.apply(speculation);
            }
        }
        Verdict::Settled(nanos)
    }

    fn lead(&self, cursor: &mut Cursor, settler: &mut dyn Settler) -> Option<bool> {
        let tx = cursor.next;
        let version = tx + 1;
        let alone = cursor.solo.on();
        let quick = alone || locked(&self.slots[tx as usize]).speculation.is_some();
        let incarnation = locked(&self.scheduler).claim(tx, quick)?;
        let (sender, before) = {
            let mut slot = locked(&self.slots[tx as usize]);
            slot.speculation = None;
            if !alone {
                let touched = doubt(&self.memory, version, slot.locations.as_slice(), &slot.sender);
                self.touch(tx, &touched);
            }
            (slot.sender, std::mem::replace(&mut slot.locations, Vec::new()))
        };
        let mut locations: Vec<Location> = Vec::new();
        if !quick {
            let began = sys::time::monotonic_nanos();
            let speculation = match settler.run(&self.memory, tx, sender.as_ref()) {
                Some(speculation) => speculation,
                None => {
                    locked(&self.slots[tx as usize]).locations = before;
                    locked(&self.scheduler).give_back(tx);
                    self.rouse();
                    return Some(false);
                }
            };
            if settler.holds_same_base(&speculation) {
                cursor.work = sys::time::monotonic_nanos() - began;
                let credits = credits_of(&speculation);
                let mut touched = self.memory.record(version, incarnation, speculation.writes.as_slice(), speculation.codes.as_slice(), credits.as_slice(), speculation.deltas.as_slice(), &mut locations);
                self.memory.sweep(version, incarnation, before.as_slice(), &mut touched);
                self.land(tx, &touched, locations);
                self.rouse();
                settler.apply_same_base(speculation);
                return Some(true);
            }
        }
        let mut touched: Vec<u64> = Vec::new();
        if alone {
            self.memory.sweep(version, incarnation, before.as_slice(), &mut touched);
        }
        let began = sys::time::monotonic_nanos();
        let changes = settler.perform(tx, sender.as_ref());
        cursor.work = sys::time::monotonic_nanos() - began;
        let Some(changes) = changes else {
            cursor.stuck = true;
            self.memory.sweep(version, incarnation, before.as_slice(), &mut touched);
            self.land(tx, &touched, locations);
            locked(&self.scheduler).halt();
            self.wake.notify_all();
            return Some(false);
        };
        if alone {
            self.land(tx, &touched, locations);
            cursor.owed.push((tx, incarnation, changes));
            return Some(true);
        }
        touched.extend(self.memory.record(version, incarnation, changes.writes.as_slice(), changes.codes.as_slice(), changes.credits.as_slice(), &[], &mut locations));
        self.memory.sweep(version, incarnation, before.as_slice(), &mut touched);
        self.land(tx, &touched, locations);
        self.rouse();
        Some(true)
    }

    fn touch(&self, tx: u32, touched: &[u64]) {
        let mut readers: Vec<u32> = Vec::new();
        self.ledger.note(tx, touched, &mut readers);
        if readers.len() != 0 {
            locked(&self.scheduler).doubt_all(&readers);
        }
    }

    fn land(&self, tx: u32, touched: &[u64], locations: Vec<Location>) {
        self.memory.ran(tx + 1);
        locked(&self.slots[tx as usize]).locations = locations;
        let mut readers: Vec<u32> = Vec::new();
        self.ledger.note(tx, touched, &mut readers);
        locked(&self.scheduler).land(tx, &readers);
        self.led.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn harvest(&self, report: &mut Report, speculations: &mut Vec<Option<Speculation>>) {
        report.executions = self.executions.load(Ordering::Relaxed);
        report.led = self.led.load(Ordering::Relaxed);
        report.rests = self.rests.load(Ordering::Relaxed);
        report.validations = self.validations.load(Ordering::Relaxed);
        report.aborts = self.aborts.load(Ordering::Relaxed);
        report.suspensions = self.suspensions.load(Ordering::Relaxed);
        report.retries = self.retries.load(Ordering::Relaxed);
        report.rounds = self.rounds.load(Ordering::Relaxed);
        report.scouts = self.errands.stats();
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
