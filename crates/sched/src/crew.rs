use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::MutexGuard;

use evm::Address;
use evm::B256;
use executor::AccountWrite;
use executor::BlockContext;
use executor::Speculation;

use crate::engine::work;
use crate::engine::Board;
use crate::engine::Report;
use crate::engine::Serve;
use crate::engine::Sequence;
use crate::engine::Settler;
use crate::engine::Shared;
use crate::shared::locked;
use crate::state::Lanes;
use crate::state::StateReader;

struct Round<S, L> {
    sequence: Option<Sequence<L>>,
    context: BlockContext,
    base: Arc<S>,
    lanes: L,
    bodies: Arc<Vec<Vec<u8>>>,
    board: Board,
    panicked: AtomicBool,
}

struct Desk<S, L> {
    epoch: u64,
    round: Option<Arc<Round<S, L>>>,
    want: usize,
    alive: Vec<bool>,
    spent: Vec<Arc<Round<S, L>>>,
    closed: bool,
}

struct Inner<S, L> {
    desk: Mutex<Desk<S, L>>,
    start: Condvar,
    spawned: AtomicU64,
}

pub struct Crew<S, L> {
    inner: Arc<Inner<S, L>>,
    base: Arc<S>,
}

fn wait<'a, S, L>(condvar: &Condvar, guard: MutexGuard<'a, Desk<S, L>>) -> MutexGuard<'a, Desk<S, L>> {
    match condvar.wait(guard) {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

struct Leave<'a, S: StateReader, L> {
    inner: &'a Inner<S, L>,
    round: &'a Round<S, L>,
    index: usize,
    clean: bool,
}

impl<S: StateReader, L> Drop for Leave<'_, S, L> {
    fn drop(&mut self) {
        if !self.clean {
            self.round.panicked.store(true, Ordering::Release);
            let mut desk = locked(&self.inner.desk);
            desk.alive[self.index] = false;
        }
        self.round.base.leave();
    }
}

fn next_round<S, L>(inner: &Inner<S, L>, index: usize, seen: &mut u64) -> Option<Arc<Round<S, L>>> {
    let mut desk = locked(&inner.desk);
    loop {
        if desk.closed {
            return None;
        }
        if let Some(round) = desk.spent.pop() {
            drop(desk);
            drop(round);
            desk = locked(&inner.desk);
            continue;
        }
        if desk.epoch != *seen {
            *seen = desk.epoch;
            if index < desk.want {
                match &desk.round {
                    Some(round) => return Some(round.clone()),
                    None => {}
                }
            }
        }
        desk = wait(&inner.start, desk);
    }
}

fn serve_rounds<S: StateReader, L: Lanes>(inner: Arc<Inner<S, L>>, index: usize, seen: u64) {
    let mut seen = seen;
    loop {
        let round = match next_round(&inner, index, &mut seen) {
            Some(round) => round,
            None => return,
        };
        let mut leave = Leave { inner: &inner, round: &round, index, clean: false };
        let transactions: Vec<&[u8]> = round.bodies.iter().map(|body| body.as_slice()).collect();
        let shared = Shared {
            context: &round.context,
            sequence: round.sequence.as_ref(),
            base: &*round.base,
            lanes: &round.lanes,
            transactions: transactions.as_slice(),
            board: &round.board,
        };
        work(&shared);
        leave.clean = true;
    }
}

impl<S: StateReader + Send + Sync + 'static, L: Lanes + Send + Sync + 'static> Crew<S, L> {
    pub fn new(base: Arc<S>) -> Crew<S, L> {
        let inner = Inner {
            desk: Mutex::new(Desk { epoch: 0, round: None, want: 0, alive: Vec::new(), spent: Vec::new(), closed: false }),
            start: Condvar::new(),
            spawned: AtomicU64::new(0),
        };
        Crew { inner: Arc::new(inner), base }
    }

    pub fn base(&self) -> &S {
        &self.base
    }

    pub fn spawned(&self) -> u64 {
        self.inner.spawned.load(Ordering::Relaxed)
    }

    fn ensure(&self, desk: &mut Desk<S, L>, count: usize) {
        let mut index: usize = 0;
        while index < count {
            if index == desk.alive.len() {
                desk.alive.push(false);
            }
            if !desk.alive[index] {
                let inner = self.inner.clone();
                let seen = desk.epoch;
                let spawned =
                    std::thread::Builder::new().name(format!("crew{}", index)).spawn(move || serve_rounds(inner, index, seen));
                match spawned {
                    Ok(_) => {
                        desk.alive[index] = true;
                        let _ = self.inner.spawned.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(error) => panic!("crew spawn failed: {}", error),
                }
            }
            index += 1;
        }
    }

    pub fn speculate<V: Serve>(
        &self,
        context: &BlockContext,
        lanes: L,
        overlay: &[AccountWrite],
        overlay_codes: &[(B256, Vec<u8>)],
        bodies: &Arc<Vec<Vec<u8>>>,
        senders: Option<&[Address]>,
        known: Vec<Option<Speculation>>,
        deadline: u64,
        workers: usize,
        serve: &mut V,
        settler: Option<&mut dyn Settler>,
    ) -> (Vec<Option<Speculation>>, Report) {
        if bodies.is_empty() {
            return (Vec::new(), Report::empty());
        }
        let climbers = serve.climbers();
        let board = Board::new(
            overlay,
            overlay_codes,
            senders,
            &|index| types::nonce_of(bodies[index].as_slice()),
            &|index| crate::purpose_of(bodies[index].as_slice()),
            &|index| settler.as_ref().is_some_and(|settler| settler.keeps(index)),
            bodies.len(),
            &context.block.coinbase,
            known,
            deadline,
            climbers,
        )
        .scouting(self.base.scouts());
        self.schedule(context, lanes, None, board, bodies, workers, serve, settler)
    }

    pub(crate) fn schedule<V: Serve>(
        &self,
        context: &BlockContext,
        lanes: L,
        sequence: Option<Sequence<L>>,
        board: Board,
        bodies: &Arc<Vec<Vec<u8>>>,
        workers: usize,
        serve: &mut V,
        settler: Option<&mut dyn Settler>,
    ) -> (Vec<Option<Speculation>>, Report) {
        let count = bodies.len();
        let mut report = Report::empty();
        report.transactions = count as u32;
        let mut speculations: Vec<Option<Speculation>> = Vec::new();
        let mut threads = if workers < 1 { 1 } else { workers };
        if threads > count {
            threads = count;
        }
        report.workers = threads as u32;
        let round = Arc::new(Round {
            context: context.clone(),
            board,
            sequence,
            base: self.base.clone(),
            lanes,
            bodies: bodies.clone(),
            panicked: AtomicBool::new(false),
        });
        {
            let mut desk = locked(&self.inner.desk);
            self.ensure(&mut desk, threads);
            desk.round = Some(round.clone());
            desk.want = threads;
            desk.epoch += 1;
        }
        self.inner.start.notify_all();
        report.settled = round.board.serve(serve, threads as u32, settler);
        {
            let mut desk = locked(&self.inner.desk);
            desk.round = None;
        }
        if round.panicked.load(Ordering::Acquire) {
            panic!("crew worker panicked");
        }
        round.board.harvest(&mut report, &mut speculations);
        locked(&self.inner.desk).spent.push(round);
        (speculations, report)
    }
}

impl<S, L> Drop for Crew<S, L> {
    fn drop(&mut self) {
        let mut desk = locked(&self.inner.desk);
        desk.closed = true;
        drop(desk);
        self.inner.start.notify_all();
    }
}
