use std::cell::RefCell;
use std::sync::Arc;

use chainspec::ChainConfig;
use evm::NativeSet;
use executor::block_context;
use executor::l1_info_from_first_transaction;
use executor::BlockInput;
use executor::Speculation;

use crate::engine::Sequence;
use crate::{Crew, OwnedNatives, Parked, Report, Server, Source};

pub const STRIDE_TRANSACTIONS: usize = 2048;

pub fn speculate_stride<S: Source, N: NativeSet + Clone + Send + Sync + 'static>(
    config: &ChainConfig,
    crew: &Crew<Parked, OwnedNatives<N>>,
    source: &RefCell<S>,
    blocks: &[BlockInput],
    natives: &[N],
    workers: usize,
) -> Option<(Vec<Option<Speculation>>, Report)> {
    let parked = crew.base();
    let mut sequence = Sequence { blocks: Vec::new(), indices: Vec::new() };
    let mut bodies = Vec::new();
    let mut senders = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        if block.transactions.len() > STRIDE_TRANSACTIONS - bodies.len() {
            return None;
        }
        if index > 0 {
            let parent = blocks[index - 1].number;
            if parent.checked_add(1) != Some(block.number) {
                return None;
            }
            parked.put_hash(parent, block.parent_hash);
        }
        let context = block_context(config, block, l1_info_from_first_transaction(block.transactions)).ok()?;
        let lanes = OwnedNatives { natives: natives.get(index)?.clone() };
        sequence.blocks.push((context, lanes));
        for (position, raw) in block.transactions.iter().enumerate() {
            sequence.indices.push(index);
            bodies.push(raw.to_vec());
            senders.push(block.senders.get(position)?);
        }
    }
    let (context, lanes) = sequence.blocks.first()?.clone();
    for block in blocks {
        parked.expect(source, block.transactions, block.senders);
    }
    let mut server = Server { parked, source };
    Some(crew.schedule(&context, lanes, Some(sequence), &[], &[], &Arc::new(bodies), Some(senders.as_slice()), Vec::new(), 0, workers, &mut server, None))
}
