use chainspec::ChainConfig;

use crate::span::decode_span_batch;
use crate::span::SpanBatch;

pub const SINGLE_BATCH_TYPE: u8 = 0;
pub const SPAN_BATCH_TYPE: u8 = 1;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SingleBatch {
    pub parent_hash: [u8; 32],
    pub epoch_num: u64,
    pub epoch_hash: [u8; 32],
    pub timestamp: u64,
    pub transactions: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Batch {
    Single(SingleBatch),
    Span(SpanBatch),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BatchError {
    EmptyBuffer,
    InvalidBatchType(u8),
    Rlp,
    TooBigSpanBatchSize,
    EmptySpanBatch,
    BitfieldTooShort,
    BitfieldTooLong,
    RelativeTimestamp,
    L1OriginNumber,
    ParentCheck,
    L1OriginCheck,
    BlockCount,
    BlockTxCounts,
    TxNonces,
    TxGases,
    InvalidTransactionData,
    InvalidTransactionType,
    BaseTransactionUnsupported,
    TimestampOverflow,
    L1OriginUnderflow,
}

impl Batch {
    pub fn timestamp(&self) -> u64 {
        match self {
            Batch::Single(single) => single.timestamp,
            Batch::Span(span) => span.starting_timestamp(),
        }
    }
}

pub fn decode_single_batch(data: &[u8]) -> Result<SingleBatch, BatchError> {
    let (item, _) = match rlp::decode_prefix(data, 0) {
        Ok(decoded) => decoded,
        Err(_) => return Err(BatchError::Rlp),
    };
    let mut fields = match item.items() {
        Ok(cursor) => cursor,
        Err(_) => return Err(BatchError::Rlp),
    };
    let parent_hash = match fields.next() {
        Some(Ok(field)) => match field.as_hash() {
            Ok(hash) => hash,
            Err(_) => return Err(BatchError::Rlp),
        },
        _ => return Err(BatchError::Rlp),
    };
    let epoch_num = match fields.next() {
        Some(Ok(field)) => match field.as_u64() {
            Ok(value) => value,
            Err(_) => return Err(BatchError::Rlp),
        },
        _ => return Err(BatchError::Rlp),
    };
    let epoch_hash = match fields.next() {
        Some(Ok(field)) => match field.as_hash() {
            Ok(hash) => hash,
            Err(_) => return Err(BatchError::Rlp),
        },
        _ => return Err(BatchError::Rlp),
    };
    let timestamp = match fields.next() {
        Some(Ok(field)) => match field.as_u64() {
            Ok(value) => value,
            Err(_) => return Err(BatchError::Rlp),
        },
        _ => return Err(BatchError::Rlp),
    };
    let list = match fields.next() {
        Some(Ok(field)) => field,
        _ => return Err(BatchError::Rlp),
    };
    if !fields.is_done() {
        return Err(BatchError::Rlp);
    }
    let mut entries = match list.items() {
        Ok(cursor) => cursor,
        Err(_) => return Err(BatchError::Rlp),
    };
    let mut transactions: Vec<Vec<u8>> = Vec::new();
    loop {
        match entries.next() {
            None => break,
            Some(Ok(entry)) => match entry.as_bytes() {
                Ok(bytes) => transactions.push(crate::varint::copy_bytes(bytes)),
                Err(_) => return Err(BatchError::Rlp),
            },
            Some(Err(_)) => return Err(BatchError::Rlp),
        }
    }
    Ok(SingleBatch {
        parent_hash: parent_hash,
        epoch_num: epoch_num,
        epoch_hash: epoch_hash,
        timestamp: timestamp,
        transactions: transactions,
    })
}

pub fn encode_single_batch(batch: &SingleBatch, out: &mut Vec<u8>) {
    out.push(SINGLE_BATCH_TYPE);
    let outer = rlp::begin_list(out);
    rlp::encode_bytes(out, batch.parent_hash.as_slice());
    rlp::encode_u64(out, batch.epoch_num);
    rlp::encode_bytes(out, batch.epoch_hash.as_slice());
    rlp::encode_u64(out, batch.timestamp);
    let inner = rlp::begin_list(out);
    let mut index = 0;
    while index < batch.transactions.len() {
        rlp::encode_bytes(out, batch.transactions[index].as_slice());
        index += 1;
    }
    rlp::end_list(out, inner);
    rlp::end_list(out, outer);
}

pub fn decode_batch(data: &[u8], cfg: &ChainConfig) -> Result<Batch, BatchError> {
    if data.is_empty() {
        return Err(BatchError::EmptyBuffer);
    }
    let body = &data[1..];
    match data[0] {
        SINGLE_BATCH_TYPE => match decode_single_batch(body) {
            Ok(single) => Ok(Batch::Single(single)),
            Err(error) => Err(error),
        },
        SPAN_BATCH_TYPE => match decode_span_batch(body, cfg.block_time, cfg.genesis_l2_time, cfg.chain_id) {
            Ok(span) => Ok(Batch::Span(span)),
            Err(error) => Err(error),
        },
        other => Err(BatchError::InvalidBatchType(other)),
    }
}
