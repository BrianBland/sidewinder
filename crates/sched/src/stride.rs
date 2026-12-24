use std::cell::RefCell;
use std::sync::Arc;

use chainspec::ChainConfig;
use evm::{Address, Database, NativeSet, StateDiff};
use executor::{block_context, l1_info_from_first_transaction, BlockError, BlockExecutor, BlockInput, Changes, PendingReceipts, Speculation};

use crate::engine::Sequence;
use crate::{Crew, OwnedNatives, Parked, Report, Server, Settler, Source};

pub const STRIDE_TRANSACTIONS: usize = 2048;

pub struct Stride<D> {
    pub blocks: Vec<StateDiff>,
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
    done: Vec<StateDiff>,
    failure: Option<BlockError>,
}

impl<D: Database, N: NativeSet, F: FnMut(&mut D, usize, &StateDiff, PendingReceipts)> Follower<'_, D, N, F> {
    fn enter(&mut self) {
        let Some(block) = self.blocks.get(self.done.len()) else { return };
        let Some(db) = self.db.take() else { return };
        match BlockExecutor::new(self.config, db, &self.natives[self.done.len()], block, l1_info_from_first_transaction(block.transactions)) {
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
            (self.carry)(&mut db, self.done.len(), &diff, receipts);
            self.db = Some(db);
            self.done.push(diff);
            self.enter();
        }
    }

    fn passed(&mut self) {
        self.left -= 1;
        self.turn();
    }
}

impl<D: Database, N: NativeSet, F: FnMut(&mut D, usize, &StateDiff, PendingReceipts)> Settler for Follower<'_, D, N, F> {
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
                let transaction_index = self.blocks[self.done.len()].transactions.len() - self.left;
                self.failure = Some(BlockError { transaction_index, error });
                self.open = None;
                None
            }
        }
    }
}

pub fn execute_stride<S: Source, D: Database, N: NativeSet + Clone + Send + Sync + 'static>(
    config: &ChainConfig,
    crew: &Crew<Parked, OwnedNatives<N>>,
    source: &RefCell<S>,
    blocks: &[BlockInput],
    natives: &[N],
    workers: usize,
    db: D,
    carry: impl FnMut(&mut D, usize, &StateDiff, PendingReceipts),
) -> Result<Stride<D>, StrideError> {
    if blocks.is_empty() || natives.len() != blocks.len() {
        return Err(StrideError::Shape);
    }
    let parked = crew.base();
    let mut sequence = Sequence { blocks: Vec::new(), indices: Vec::new() };
    let mut bodies = Vec::new();
    let mut senders = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        if block.transactions.len() > STRIDE_TRANSACTIONS - bodies.len() {
            return Err(StrideError::Shape);
        }
        if index > 0 {
            let parent = blocks[index - 1].number;
            if parent.checked_add(1) != Some(block.number) {
                return Err(StrideError::Shape);
            }
            parked.put_hash(parent, block.parent_hash);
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
    let (context, lanes) = sequence.blocks[0].clone();
    for block in blocks {
        parked.expect(source, block.transactions, block.senders);
    }
    let bodies = Arc::new(bodies);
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
        done: Vec::with_capacity(blocks.len()),
        failure: None,
    };
    follower.enter();
    follower.turn();
    let mut server = Server { parked, source };
    let (speculations, mut report) =
        crew.schedule(&context, lanes, Some(sequence), &[], &[], &bodies, Some(senders.as_slice()), Vec::new(), 0, workers, &mut server, Some(&mut follower));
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
        (None, Some(db)) => Ok(Stride { blocks: follower.done, db, report }),
        (failure, _) => Err(failure.map_or(StrideError::Shape, |error| StrideError::Block { index: follower.done.len(), error })),
    }
}
