use std::cell::RefCell;
use std::sync::Arc;

use chainspec::ChainConfig;
use evm::{Address, Database, NativeSet, StateDiff};
use executor::{block_context, BlockContext, l1_info_from_first_transaction, BlockError, BlockExecutor, BlockInput, Changes, PendingReceipts, Speculation};

use crate::climbers::Climbers;
use crate::engine::{Board, Sequence, Serve};
use crate::outrider::Ride;
use crate::{Crew, OwnedNatives, Parked, Report, Server, Settler, Source};

pub const STRIDE_TRANSACTIONS: usize = 2048;

pub struct Stride<D> {
    pub db: D,
    pub report: Report,
}

pub enum StrideError {
    Shape,
    Block { index: usize, error: BlockError },
}

struct Follower<'a, D, N, F> {
    config: &'a ChainConfig,
    blocks: &'a [BlockInput<'a>],
    natives: &'a [N],
    bodies: &'a [Vec<u8>],
    carry: F,
    db: Option<D>,
    open: Option<BlockExecutor<'a, D, N>>,
    left: usize,
    gas: u64,
    reruns: u32,
    done: usize,
    failure: Option<BlockError>,
}

impl<D: Database, N: NativeSet, F: FnMut(&mut D, usize, StateDiff, PendingReceipts)> Follower<'_, D, N, F> {
    fn enter(&mut self) {
        let Some(block) = self.blocks.get(self.done) else { return };
        let Some(db) = self.db.take() else { return };
        match BlockExecutor::new(self.config, db, &self.natives[self.done], block, l1_info_from_first_transaction(block.transactions)) {
            Ok(mut executor) => {
                executor.defer_receipts();
                self.left = block.transactions.len();
                self.open = Some(executor);
            }
            Err(error) => self.failure = Some(BlockError { transaction_index: 0, error }),
        }
    }

    fn turn(&mut self) {
        while self.left == 0 {
            let Some(executor) = self.open.take() else { return };
            self.gas += executor.gas_used();
            let (diff, receipts, mut db) = executor.finish_deferred();
            (self.carry)(&mut db, self.done, diff, receipts);
            self.db = Some(db);
            self.done += 1;
            self.enter();
        }
    }

    fn passed(&mut self) {
        self.left -= 1;
        self.turn();
    }
}

impl<D: Database, N: NativeSet, F: FnMut(&mut D, usize, StateDiff, PendingReceipts)> Settler for Follower<'_, D, N, F> {
    fn gas(&self) -> u64 {
        self.gas + self.open.as_ref().map_or(0, BlockExecutor::gas_used)
    }

    fn holds(&mut self, speculation: &Speculation) -> bool {
        self.open.as_mut().is_some_and(|executor| executor.holds(speculation))
    }

    fn holds_same_base(&mut self, speculation: &Speculation) -> bool {
        self.open.as_mut().is_some_and(|executor| executor.holds_same_base(speculation))
    }

    fn apply(&mut self, speculation: Speculation) {
        if self.open.as_mut().is_some_and(|executor| executor.apply(speculation)) {
            self.passed();
        }
    }

    fn apply_same_base(&mut self, speculation: Speculation) {
        if self.open.as_mut().is_some_and(|executor| executor.apply_same_base(speculation)) {
            self.passed();
        }
    }

    fn perform(&mut self, tx: u32, sender: Option<&Address>) -> Option<Changes> {
        let executor = self.open.as_mut()?;
        self.reruns += 1;
        match executor.execute_trailed(self.bodies[tx as usize].as_slice(), sender) {
            Ok(changes) => {
                self.passed();
                Some(changes)
            }
            Err(error) => {
                let transaction_index = self.blocks[self.done].transactions.len() - self.left;
                self.failure = Some(BlockError { transaction_index, error });
                self.open = None;
                None
            }
        }
    }
}

pub struct Plan<N> {
    sequence: Sequence<OwnedNatives<N>>,
    bodies: Arc<Vec<Vec<u8>>>,
    senders: Vec<Address>,
    board: Board,
    foreseen: bool,
}

impl<N: Clone> Plan<N> {
    pub fn new(config: &ChainConfig, blocks: &[BlockInput], natives: &[N]) -> Result<Plan<N>, StrideError> {
        if blocks.is_empty() || natives.len() != blocks.len() {
            return Err(StrideError::Shape);
        }
        let mut sequence = Sequence { blocks: Vec::with_capacity(blocks.len()), indices: Vec::new() };
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        let mut senders = Vec::new();
        for (index, block) in blocks.iter().enumerate() {
            if block.transactions.len() > STRIDE_TRANSACTIONS - bodies.len() {
                return Err(StrideError::Shape);
            }
            if index > 0 && blocks[index - 1].number.checked_add(1) != Some(block.number) {
                return Err(StrideError::Shape);
            }
            let context = block_context(config, block, l1_info_from_first_transaction(block.transactions))
                .map_err(|error| StrideError::Block { index, error: BlockError { transaction_index: 0, error } })?;
            sequence.blocks.push((context, OwnedNatives { natives: natives[index].clone() }));
            for (position, raw) in block.transactions.iter().enumerate() {
                sequence.indices.push(index);
                bodies.push(raw.to_vec());
                senders.push(block.senders.get(position).ok_or(StrideError::Shape)?);
            }
        }
        let board = Board::new(
            &[],
            &[],
            Some(senders.as_slice()),
            &|index| types::nonce_of(bodies[index].as_slice()),
            &|index| crate::purpose_of(bodies[index].as_slice()),
            &|_| false,
            bodies.len(),
            &blocks[0].coinbase,
            Vec::new(),
            0,
            Climbers::new(),
        );
        Ok(Plan { sequence, bodies: Arc::new(bodies), senders, board: board.hold_workers(), foreseen: false })
    }

    pub fn foresee(&mut self, parked: &Parked, blocks: &[BlockInput]) {
        parked.foresee(blocks);
        self.foreseen = true;
    }

    pub fn rides(&self, parked: &Parked) -> Vec<Ride<N>> {
        parked.habits.ask();
        let mut rides: Vec<Ride<N>> = Vec::new();
        for (at, _) in self.bodies.iter().enumerate().filter(|(_, raw)| parked.habits.waits(raw)) {
            let index = self.sequence.indices[at];
            let block = match rides.last() {
                Some(last) if self.sequence.indices[last.at] == index => Arc::clone(&last.block),
                _ => Arc::new(self.sequence.blocks[index].clone()),
            };
            rides.push(Ride { block, bodies: Arc::clone(&self.bodies), at, sender: self.senders[at] });
        }
        rides
    }

    fn suits(&self, blocks: &[BlockInput]) -> bool {
        let numbers = self.sequence.blocks.iter().map(|(context, _)| context.block.number);
        let mut counts = vec![0; blocks.len()];
        for index in &self.sequence.indices {
            if let Some(count) = counts.get_mut(*index) {
                *count += 1;
            }
        }
        numbers.eq(blocks.iter().map(|block| block.number)) && counts.iter().zip(blocks).all(|(count, block)| *count == block.transactions.len())
    }
}

pub fn execute_stride<S: Source, D: Database, N: NativeSet + Clone + Send + Sync + 'static>(
    config: &ChainConfig,
    crew: &Crew<Parked, OwnedNatives<N>>,
    source: &RefCell<S>,
    blocks: &[BlockInput],
    natives: &[N],
    plan: Plan<N>,
    workers: usize,
    db: D,
    carry: impl FnMut(&mut D, usize, StateDiff, PendingReceipts),
) -> Result<Stride<D>, StrideError> {
    if !plan.suits(blocks) {
        return Err(StrideError::Shape);
    }
    let Plan { sequence, bodies, senders, mut board, foreseen } = plan;
    let parked = crew.base();
    for pair in blocks.windows(2) {
        parked.put_hash(pair[0].number, pair[1].parent_hash);
    }
    let Some((context, lanes)) = sequence.blocks.first().cloned() else { return Err(StrideError::Shape) };
    if !foreseen {
        for block in blocks {
            parked.expect(source, block.transactions, block.senders);
        }
    }
    let mut follower = Follower {
        config,
        blocks,
        natives,
        bodies: bodies.as_slice(),
        carry,
        db: Some(db),
        open: None,
        left: 0,
        gas: 0,
        reruns: 0,
        done: 0,
        failure: None,
    };
    follower.enter();
    follower.turn();
    let mut server = Server { parked, source };
    board.teach(server.climbers());
    let (speculations, mut report) = crew.schedule(&context, lanes, Some(sequence), board, &bodies, workers, &mut server, Some(&mut follower));
    let first = report.settled as usize;
    for (tx, speculation) in speculations.into_iter().enumerate().skip(first) {
        if follower.open.is_none() {
            break;
        }
        match speculation {
            Some(speculation) if follower.holds(&speculation) => follower.apply(speculation),
            _ => drop(follower.perform(tx as u32, Some(&senders[tx]))),
        }
    }
    report.fallbacks = follower.reruns;
    parked.recall(&mut *source.borrow_mut());
    match (follower.failure, follower.db) {
        (None, Some(db)) => Ok(Stride { db, report }),
        (failure, _) => Err(failure.map_or(StrideError::Shape, |error| StrideError::Block { index: follower.done, error })),
    }
}
