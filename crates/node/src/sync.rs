use chainspec::ChainConfig;
use evm::Address;
use evm::NativeSet;
use evm::StateDiff;
use executor::BlockError;
use executor::BlockInput;
use executor::BlockOutput;

use crate::header::ExecHeader;
use crate::state::Backing;
use crate::state::Overlay;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    Body,
    Execution(BlockError),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReceiptSummary {
    pub type_byte: u8,
    pub success: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub log_count: usize,
    pub logs: Vec<evm::Log>,
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlockReport {
    pub number: u64,
    pub transactions: usize,
    pub gas_used: u64,
    pub gas_ok: bool,
    pub receipts_ok: bool,
    pub bloom_ok: bool,
    pub blob_gas_ok: bool,
    pub computed_receipts_root: [u8; 32],
    pub receipts: Vec<ReceiptSummary>,
}

impl BlockReport {
    pub fn verified(&self) -> bool {
        self.gas_ok && self.receipts_ok && self.bloom_ok && self.blob_gas_ok
    }
}

pub fn transactions_of<'a>(body: &'a [u8]) -> Option<Vec<&'a [u8]>> {
    let item = match rlp::decode_exact(body) {
        Ok(item) => item,
        Err(_) => return None,
    };
    let decoded = match ethwire::message::decode_block_body(&item) {
        Ok(decoded) => decoded,
        Err(_) => return None,
    };
    let mut envelopes: Vec<&'a [u8]> = Vec::new();
    let mut cursor = decoded.transactions;
    loop {
        match cursor.next() {
            None => break,
            Some(Err(_)) => return None,
            Some(Ok(envelope)) => envelopes.push(envelope),
        }
    }
    Some(envelopes)
}

pub fn process_block<B: Backing, N: NativeSet>(
    config: &ChainConfig,
    state: Overlay<B>,
    natives: &N,
    header: &ExecHeader,
    block_hash: &[u8; 32],
    body: &[u8],
    senders: Option<&[Address]>,
) -> Result<(BlockReport, Overlay<B>), Failure> {
    let (report, diff, mut state) = execute(config, state, natives, header, body, senders)?;
    if report.verified() {
        state.apply(&diff);
        state.set_block_hash(header.number, block_hash);
    }
    Ok((report, state))
}

pub fn block_input<'a>(header: &ExecHeader, transactions: &'a [&'a [u8]], senders: Option<&'a [Address]>) -> BlockInput<'a> {
    BlockInput {
        number: header.number,
        timestamp: header.timestamp,
        gas_limit: header.gas_limit,
        base_fee: header.base_fee,
        coinbase: header.coinbase,
        prevrandao: header.prevrandao,
        parent_hash: header.parent_hash,
        parent_beacon_block_root: header.parent_beacon_block_root,
        transactions,
        senders: match senders {
            Some(senders) if senders.len() == transactions.len() => Some(senders),
            _ => None,
        },
    }
}

pub fn report_of(header: &ExecHeader, count: usize, output: &BlockOutput) -> BlockReport {
    let mut receipts: Vec<ReceiptSummary> = Vec::new();
    let mut index = 0usize;
    while index < output.receipts.len() {
        let receipt = &output.receipts[index];
        receipts.push(ReceiptSummary {
            type_byte: receipt.type_byte,
            success: receipt.success,
            gas_used: receipt.gas_used,
            cumulative_gas_used: receipt.cumulative_gas_used,
            log_count: receipt.logs.len(),
            logs: receipt.logs.clone(),
            deposit_nonce: receipt.deposit_nonce,
            deposit_receipt_version: receipt.deposit_receipt_version,
        });
        index += 1;
    }
    BlockReport {
        number: header.number,
        transactions: count,
        gas_used: output.gas_used,
        gas_ok: output.gas_used == header.gas_used,
        receipts_ok: output.receipts_root == header.receipts_root,
        bloom_ok: output.logs_bloom == header.logs_bloom,
        blob_gas_ok: output.blob_gas_used == header.blob_gas_used,
        computed_receipts_root: output.receipts_root,
        receipts,
    }
}

pub fn execute<B: Backing, N: NativeSet>(
    config: &ChainConfig,
    state: Overlay<B>,
    natives: &N,
    header: &ExecHeader,
    body: &[u8],
    senders: Option<&[Address]>,
) -> Result<(BlockReport, StateDiff, Overlay<B>), Failure> {
    let transactions = match transactions_of(body) {
        Some(transactions) => transactions,
        None => return Err(Failure::Body),
    };
    let input = block_input(header, transactions.as_slice(), senders);
    let (output, state) = match executor::execute_block(config, state, natives, &input) {
        Ok(done) => done,
        Err(error) => return Err(Failure::Execution(error)),
    };
    let report = report_of(header, transactions.len(), &output);
    Ok((report, output.state, state))
}
