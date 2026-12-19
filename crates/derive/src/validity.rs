use chainspec::ChainConfig;
use chainspec::Fork;

use crate::batch::SingleBatch;
use crate::config::l2_block_timestamp;
use crate::config::max_sequencer_drift;
use crate::span::SpanBatch;
use crate::span::BASE_TX_TYPE;
use crate::span::DEPOSIT_TX_TYPE;
use crate::span::EIP7702_TX_TYPE;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct L1BlockRef {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct L2BlockRef {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    pub l1_origin_number: u64,
    pub l1_origin_hash: [u8; 32],
    pub sequence_number: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BatchDropReason {
    FutureTimestampHolocene,
    PastTimestampPreHolocene,
    ParentHashMismatch,
    IncludedTooLate,
    EpochTooOld,
    EpochTooFarInFuture,
    EpochHashMismatch,
    SameSecondOriginChange,
    TimestampBeforeL1Origin,
    SequencerDriftOverflow,
    SequencerDriftExceeded,
    SequencerDriftNotAdoptedNextOrigin,
    EmptyTransaction,
    DepositTransaction,
    Eip7702PreIsthmus,
    TxBasePreEverest,
    NonEmptyTransitionBlock,
    SpanBatchPreDelta,
    SpanBatchPostDenim,
    SpanBatchNoNewBlocksPreHolocene,
    SpanBatchMisalignedTimestamp,
    SpanBatchNotOverlappedExactly,
    L1OriginBeforeSafeHead,
    MissingL1Origin,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BatchValidity {
    Drop(BatchDropReason),
    Accept,
    Undecided,
    Future,
    Past,
}

pub fn find_l2_block_by_number(chain: &[L2BlockRef], number: u64) -> Option<L2BlockRef> {
    let mut index = 0;
    while index < chain.len() {
        if chain[index].number == number {
            return Some(chain[index]);
        }
        index += 1;
    }
    None
}

pub fn find_l2_block_by_hash(chain: &[L2BlockRef], hash: &[u8; 32]) -> Option<L2BlockRef> {
    let mut index = 0;
    while index < chain.len() {
        if chain[index].hash == *hash {
            return Some(chain[index]);
        }
        index += 1;
    }
    None
}

pub fn check_batch_timestamp(cfg: &ChainConfig, batch_timestamp: u64, safe_head: &L2BlockRef, inclusion_block: &L1BlockRef) -> BatchValidity {
    let next_timestamp = l2_block_timestamp(cfg, safe_head.number.saturating_add(1));
    let holocene = cfg.is_active(Fork::Holocene, inclusion_block.timestamp);
    if batch_timestamp > next_timestamp {
        if holocene {
            return BatchValidity::Drop(BatchDropReason::FutureTimestampHolocene);
        }
        return BatchValidity::Future;
    }
    if batch_timestamp < next_timestamp {
        if holocene {
            return BatchValidity::Past;
        }
        return BatchValidity::Drop(BatchDropReason::PastTimestampPreHolocene);
    }
    BatchValidity::Accept
}

pub fn check_transactions(cfg: &ChainConfig, transactions: &[Vec<u8>], batch_timestamp: u64) -> Option<BatchDropReason> {
    let isthmus = cfg.is_active(Fork::Isthmus, batch_timestamp);
    let everest = cfg.is_active(Fork::Everest, batch_timestamp);
    let mut index = 0;
    while index < transactions.len() {
        let tx = transactions[index].as_slice();
        if tx.is_empty() {
            return Some(BatchDropReason::EmptyTransaction);
        }
        if tx[0] == DEPOSIT_TX_TYPE {
            return Some(BatchDropReason::DepositTransaction);
        }
        if !isthmus && tx[0] == EIP7702_TX_TYPE {
            return Some(BatchDropReason::Eip7702PreIsthmus);
        }
        if !everest && tx[0] == BASE_TX_TYPE {
            return Some(BatchDropReason::TxBasePreEverest);
        }
        index += 1;
    }
    None
}

pub fn check_single_batch(
    cfg: &ChainConfig,
    batch: &SingleBatch,
    l1_blocks: &[L1BlockRef],
    safe_head: &L2BlockRef,
    inclusion_block: &L1BlockRef,
) -> BatchValidity {
    if l1_blocks.is_empty() {
        return BatchValidity::Undecided;
    }
    let epoch = l1_blocks[0];
    let timestamp_check = check_batch_timestamp(cfg, batch.timestamp, safe_head, inclusion_block);
    if timestamp_check != BatchValidity::Accept {
        return timestamp_check;
    }
    if batch.parent_hash != safe_head.hash {
        return BatchValidity::Drop(BatchDropReason::ParentHashMismatch);
    }
    let same_second = cfg.is_active(Fork::Denim, batch.timestamp) && batch.timestamp == safe_head.timestamp;
    if same_second && (batch.epoch_num != safe_head.l1_origin_number || batch.epoch_hash != safe_head.l1_origin_hash) {
        return BatchValidity::Drop(BatchDropReason::SameSecondOriginChange);
    }
    match batch.epoch_num.checked_add(cfg.seq_window_size) {
        Some(expiry) => {
            if expiry < inclusion_block.number {
                return BatchValidity::Drop(BatchDropReason::IncludedTooLate);
            }
        }
        None => {}
    }
    let mut batch_origin = epoch;
    if batch.epoch_num < epoch.number {
        return BatchValidity::Drop(BatchDropReason::EpochTooOld);
    } else if batch.epoch_num == epoch.number {
    } else if batch.epoch_num == epoch.number + 1 {
        if l1_blocks.len() < 2 {
            return BatchValidity::Undecided;
        }
        batch_origin = l1_blocks[1];
    } else {
        return BatchValidity::Drop(BatchDropReason::EpochTooFarInFuture);
    }
    if batch.epoch_hash != batch_origin.hash {
        return BatchValidity::Drop(BatchDropReason::EpochHashMismatch);
    }
    if batch.timestamp < batch_origin.timestamp {
        return BatchValidity::Drop(BatchDropReason::TimestampBeforeL1Origin);
    }
    let max_drift = max_sequencer_drift(cfg, batch_origin.timestamp);
    let max = match batch_origin.timestamp.checked_add(max_drift) {
        Some(max) => max,
        None => return BatchValidity::Drop(BatchDropReason::SequencerDriftOverflow),
    };
    let no_txs = batch.transactions.is_empty();
    if batch.timestamp > max && !no_txs {
        return BatchValidity::Drop(BatchDropReason::SequencerDriftExceeded);
    }
    if batch.timestamp > max && no_txs {
        if epoch.number == batch_origin.number && !same_second {
            if l1_blocks.len() < 2 {
                return BatchValidity::Undecided;
            }
            let next_origin = l1_blocks[1];
            if batch.timestamp >= next_origin.timestamp {
                return BatchValidity::Drop(BatchDropReason::SequencerDriftNotAdoptedNextOrigin);
            }
        }
    }
    if cfg.is_activation_block(Fork::Jovian, batch.timestamp, safe_head.timestamp) && !no_txs {
        return BatchValidity::Drop(BatchDropReason::NonEmptyTransitionBlock);
    }
    match check_transactions(cfg, batch.transactions.as_slice(), batch.timestamp) {
        Some(reason) => BatchValidity::Drop(reason),
        None => BatchValidity::Accept,
    }
}

pub fn check_span_batch_prefix(
    cfg: &ChainConfig,
    batch: &SpanBatch,
    l1_origins: &[L1BlockRef],
    safe_head: &L2BlockRef,
    inclusion_block: &L1BlockRef,
    l2_chain: &[L2BlockRef],
) -> (BatchValidity, Option<L2BlockRef>) {
    if l1_origins.is_empty() {
        return (BatchValidity::Undecided, None);
    }
    if batch.batches.is_empty() {
        return (BatchValidity::Undecided, None);
    }
    let next = safe_head.number + 1;
    let next_timestamp = l2_block_timestamp(cfg, next);
    if cfg.is_active(Fork::Denim, next_timestamp) {
        return (BatchValidity::Drop(BatchDropReason::SpanBatchPostDenim), None);
    }
    let epoch = l1_origins[0];
    let starting_epoch_num = batch.starting_epoch_num();
    let mut batch_origin = epoch;
    if starting_epoch_num == batch_origin.number + 1 {
        if l1_origins.len() < 2 {
            return (BatchValidity::Undecided, None);
        }
        batch_origin = l1_origins[1];
    }
    if !cfg.is_active(Fork::Delta, batch_origin.timestamp) {
        return (BatchValidity::Drop(BatchDropReason::SpanBatchPreDelta), None);
    }
    let holocene = cfg.is_active(Fork::Holocene, inclusion_block.timestamp);
    let starting_timestamp = batch.starting_timestamp();
    if starting_timestamp > next_timestamp {
        if holocene {
            return (BatchValidity::Drop(BatchDropReason::FutureTimestampHolocene), None);
        }
        return (BatchValidity::Future, None);
    }
    if batch.final_timestamp() < next_timestamp {
        if holocene {
            return (BatchValidity::Past, None);
        }
        return (BatchValidity::Drop(BatchDropReason::SpanBatchNoNewBlocksPreHolocene), None);
    }
    let mut parent_block = *safe_head;
    if starting_timestamp < next_timestamp {
        if starting_timestamp > safe_head.timestamp {
            return (BatchValidity::Drop(BatchDropReason::SpanBatchMisalignedTimestamp), None);
        }
        let behind = safe_head.timestamp - starting_timestamp;
        if cfg.block_time == 0 || behind % cfg.block_time != 0 {
            return (BatchValidity::Drop(BatchDropReason::SpanBatchNotOverlappedExactly), None);
        }
        let parent_num = match safe_head.number.checked_sub(behind / cfg.block_time + 1) {
            Some(number) => number,
            None => return (BatchValidity::Undecided, None),
        };
        parent_block = match find_l2_block_by_number(l2_chain, parent_num) {
            Some(block) => block,
            None => return (BatchValidity::Undecided, None),
        };
    }
    if !batch.check_parent_hash(&parent_block.hash) {
        return (BatchValidity::Drop(BatchDropReason::ParentHashMismatch), None);
    }
    match starting_epoch_num.checked_add(cfg.seq_window_size) {
        Some(expiry) => {
            if expiry < inclusion_block.number {
                return (BatchValidity::Drop(BatchDropReason::IncludedTooLate), None);
            }
        }
        None => {}
    }
    if starting_epoch_num > parent_block.l1_origin_number + 1 {
        return (BatchValidity::Drop(BatchDropReason::EpochTooFarInFuture), None);
    }
    let end_epoch_num = batch.final_epoch_num();
    let mut origin_checked = false;
    let mut index = 0;
    while index < l1_origins.len() {
        if l1_origins[index].number == end_epoch_num {
            if !batch.check_origin_hash(&l1_origins[index].hash) {
                return (BatchValidity::Drop(BatchDropReason::EpochHashMismatch), None);
            }
            origin_checked = true;
            break;
        }
        index += 1;
    }
    if !origin_checked {
        return (BatchValidity::Undecided, None);
    }
    if starting_epoch_num < parent_block.l1_origin_number {
        return (BatchValidity::Drop(BatchDropReason::EpochTooOld), None);
    }
    (BatchValidity::Accept, Some(parent_block))
}

pub fn span_batch_to_singular(batch: &SpanBatch, l1_origins: &[L1BlockRef], safe_head: &L2BlockRef) -> Result<Vec<SingleBatch>, BatchDropReason> {
    let mut singles: Vec<SingleBatch> = Vec::new();
    let mut origin_index = 0usize;
    let mut index = 0;
    while index < batch.batches.len() {
        let element = &batch.batches[index];
        index += 1;
        if element.timestamp <= safe_head.timestamp {
            continue;
        }
        if element.epoch_num < safe_head.l1_origin_number {
            return Err(BatchDropReason::L1OriginBeforeSafeHead);
        }
        let mut found = false;
        let mut cursor = origin_index;
        while cursor < l1_origins.len() {
            if l1_origins[cursor].number == element.epoch_num {
                found = true;
                break;
            }
            cursor += 1;
        }
        if !found {
            return Err(BatchDropReason::MissingL1Origin);
        }
        origin_index = cursor;
        singles.push(SingleBatch {
            parent_hash: [0u8; 32],
            epoch_num: element.epoch_num,
            epoch_hash: l1_origins[cursor].hash,
            timestamp: element.timestamp,
            transactions: element.transactions.clone(),
        });
    }
    Ok(singles)
}

fn read_be_u64(data: &[u8], at: usize) -> u64 {
    let mut value = 0u64;
    let mut index = 0;
    while index < 8 {
        value = (value << 8) | data[at + index] as u64;
        index += 1;
    }
    value
}

pub fn l2_block_ref_from_l1_info(number: u64, hash: &[u8; 32], parent_hash: &[u8; 32], timestamp: u64, l1_info_calldata: &[u8]) -> Option<L2BlockRef> {
    if l1_info_calldata.len() < 4 {
        return None;
    }
    let selector = [l1_info_calldata[0], l1_info_calldata[1], l1_info_calldata[2], l1_info_calldata[3]];
    let (number_at, hash_at, sequence_at, expected_len) = if selector == l1fee::BEDROCK_SELECTOR {
        (4 + 24, 4 + 96, 4 + 128 + 24, l1fee::BEDROCK_CALLDATA_LEN)
    } else if selector == l1fee::ECOTONE_SELECTOR {
        (28, 100, 12, l1fee::ECOTONE_CALLDATA_LEN)
    } else if selector == l1fee::ISTHMUS_SELECTOR {
        (28, 100, 12, l1fee::ISTHMUS_CALLDATA_LEN)
    } else if selector == l1fee::JOVIAN_SELECTOR {
        (28, 100, 12, l1fee::JOVIAN_CALLDATA_LEN)
    } else {
        return None;
    };
    if l1_info_calldata.len() != expected_len {
        return None;
    }
    if selector == l1fee::BEDROCK_SELECTOR {
        let mut index = 0;
        while index < 24 {
            if l1_info_calldata[4 + index] != 0 || l1_info_calldata[4 + 128 + index] != 0 {
                return None;
            }
            index += 1;
        }
    }
    let mut l1_origin_hash = [0u8; 32];
    l1_origin_hash.copy_from_slice(&l1_info_calldata[hash_at..hash_at + 32]);
    Some(L2BlockRef {
        number: number,
        hash: *hash,
        parent_hash: *parent_hash,
        timestamp: timestamp,
        l1_origin_number: read_be_u64(l1_info_calldata, number_at),
        l1_origin_hash: l1_origin_hash,
        sequence_number: read_be_u64(l1_info_calldata, sequence_at),
    })
}
