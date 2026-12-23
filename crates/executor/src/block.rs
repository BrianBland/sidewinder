use std::rc::Rc;

use chainspec::ChainConfig;
use chainspec::Feature;
use evm::Address;
use evm::BlockEnv;
use evm::Bytecode;
use evm::Database;
use evm::Env;
use evm::Journal;
use evm::Machine;
use evm::Message;
use evm::NativeSet;
use evm::StateDiff;
use evm::TxEnv;
use evm::B256;
use l1fee::L1BlockInfo;
use precompiles::BasePrecompiles;
use types::OrderedRoot;
use u256::U256;

use crate::lane::Lane;
use crate::deployer::CREATE2_DEPLOYER_ADDRESS;
use crate::deployer::CREATE2_DEPLOYER_CODE;
use crate::deployer::CREATE2_DEPLOYER_CODE_HASH;
use crate::receipt::bloom_of;
use crate::receipt::ExecutedReceipt;
use crate::simulate::TRANSFER_GAS;
use crate::transaction::evm_spec_for;
use crate::speculative::apply_credits_commit;
use crate::speculative::apply_deltas_commit;
use crate::speculative::apply_writes_commit;
use crate::speculative::guards_hold;
use crate::speculative::capture_writes;
use crate::speculative::reads_hold_checked;
use crate::speculative::trail_changes;
use crate::speculative::AccountWrite;
use crate::speculative::Changes;
use crate::speculative::Speculation;
use crate::transaction::credit_fees;
use crate::transaction::credit_fees_commit;
use crate::transaction::execute_with_fees;
use crate::receipt::receipts_root;
use crate::roll::Prepared;
use crate::roll::Senders;
use crate::transaction::recover_sender;
use crate::transaction::recover_senders;
use crate::transaction::BlockContext;
use crate::transaction::TxError;
use crate::transaction::TxOutcome;

pub const SYSTEM_ADDRESS: Address = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xfe,
];
pub const BEACON_ROOTS_ADDRESS: Address = [
    0x00, 0x0f, 0x3d, 0xf6, 0xd7, 0x32, 0x80, 0x7e, 0xf1, 0x31, 0x9f, 0xb7, 0xb8, 0xbb, 0x85, 0x22, 0xd0, 0xbe, 0xac,
    0x02,
];
pub const HISTORY_STORAGE_ADDRESS: Address = [
    0x00, 0x00, 0xf9, 0x08, 0x27, 0xf1, 0xc5, 0x3a, 0x10, 0xcb, 0x7a, 0x02, 0x33, 0x5b, 0x17, 0x53, 0x20, 0x00, 0x29,
    0x35,
];
pub const SYSTEM_CALL_GAS_LIMIT: u64 = 30_000_000;

pub struct BlockInput<'a> {
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub base_fee: U256,
    pub coinbase: Address,
    pub prevrandao: B256,
    pub parent_hash: B256,
    pub parent_beacon_block_root: Option<B256>,
    pub transactions: &'a [&'a [u8]],
    pub senders: Senders<'a>,
}

pub struct BlockOutput {
    pub receipts: Vec<ExecutedReceipt>,
    pub receipts_trie: OrderedRoot,
    pub gas_used: u64,
    pub blob_gas_used: Option<u64>,
    pub logs_bloom: [u8; 256],
    pub receipts_root: B256,
    pub state: StateDiff,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockError {
    pub transaction_index: usize,
    pub error: TxError,
}

fn system_call<D: Database, N: NativeSet>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    target: &Address,
    input: &[u8],
) {
    let target_account = journal.load_account(target);
    if journal.code(target_account).is_empty() {
        return;
    }
    let env = Env {
        chain_id: context.chain_id,
        block: context.block.clone(),
        tx: TxEnv { origin: SYSTEM_ADDRESS, gas_price: U256::ZERO, blob_hashes: Vec::new() },
    };
    let message = Message {
        caller: SYSTEM_ADDRESS,
        to: Some(*target),
        value: U256::ZERO,
        input,
        gas_limit: SYSTEM_CALL_GAS_LIMIT,
    };
    let _ = machine.transact(journal, &env, &context.precompiles, natives, &message);
    let _ = journal.take_logs();
    journal.end_tx();
}

fn deploy_create2_deployer<D: Database>(journal: &mut Journal<D>) {
    let account = journal.load_account(&CREATE2_DEPLOYER_ADDRESS);
    journal.touch(account);
    journal.set_code(account, CREATE2_DEPLOYER_CODE_HASH, Rc::new(Bytecode::new(CREATE2_DEPLOYER_CODE.as_slice())));
    journal.end_tx();
}

pub struct BlockExecutor<'a, D, N> {
    context: BlockContext,
    natives: &'a N,
    machine: Machine,
    journal: Journal<D>,
    receipts: Vec<ExecutedReceipt>,
    receipts_trie: OrderedRoot,
    encoded: Vec<u8>,
    deferred: Option<Vec<Unsealed>>,
    gas_used: u64,
    da_footprint_used: u64,
    logs_bloom: [u8; 256],
    lane: Lane,
}

pub fn l1_info_from_first_transaction(transactions: &[&[u8]]) -> Option<L1BlockInfo> {
    if transactions.len() == 0 {
        return None;
    }
    let first = match types::decode(transactions[0]) {
        Ok(first) => first,
        Err(_) => return None,
    };
    if !first.is_deposit() {
        return None;
    }
    match l1fee::parse_l1_info(first.input()) {
        Ok(info) => Some(info),
        Err(_) => None,
    }
}

pub struct Progress {
    pub receipts: Vec<ExecutedReceipt>,
    pub receipts_trie: OrderedRoot,
    pub gas_used: u64,
    pub da_footprint_used: u64,
    pub logs_bloom: [u8; 256],
}

pub fn block_context(config: &ChainConfig, block: &BlockInput, l1_info: Option<L1BlockInfo>) -> Result<BlockContext, TxError> {
    let fork = config.fork_at(block.timestamp);
    let spec = match evm_spec_for(fork) {
        Some(spec) => spec,
        None => return Err(TxError::UnsupportedFork),
    };
    Ok(BlockContext {
        chain_id: config.chain_id,
        fork,
        spec,
        block: BlockEnv {
            number: block.number,
            coinbase: block.coinbase,
            timestamp: block.timestamp,
            gas_limit: block.gas_limit,
            basefee: block.base_fee,
            prevrandao: block.prevrandao,
            blob_basefee: U256::ONE,
        },
        precompiles: BasePrecompiles::new(fork),
        l1_info,
    })
}

impl<'a, D: Database, N: NativeSet> BlockExecutor<'a, D, N> {
    pub fn resume(
        config: &ChainConfig,
        db: D,
        natives: &'a N,
        block: &BlockInput,
        l1_info: Option<L1BlockInfo>,
        progress: Progress,
    ) -> Result<BlockExecutor<'a, D, N>, TxError> {
        let context = block_context(config, block, l1_info)?;
        let spec = context.spec;
        Ok(BlockExecutor {
            context,
            natives,
            machine: Machine::new(spec),
            journal: Journal::new(db),
            receipts: progress.receipts,
            receipts_trie: progress.receipts_trie,
            encoded: Vec::new(),
            deferred: None,
            gas_used: progress.gas_used,
            da_footprint_used: progress.da_footprint_used,
            logs_bloom: progress.logs_bloom,
            lane: Lane::new(),
        })
    }

    pub fn finish_delta(mut self) -> (StateDiff, Progress, D) {
        self.settle();
        let state = self.journal.finalize();
        let progress = Progress {
            receipts: self.receipts,
            receipts_trie: self.receipts_trie,
            gas_used: self.gas_used,
            da_footprint_used: self.da_footprint_used,
            logs_bloom: self.logs_bloom,
        };
        (state, progress, self.journal.into_db())
    }

    pub fn new(
        config: &ChainConfig,
        db: D,
        natives: &'a N,
        block: &BlockInput,
        l1_info: Option<L1BlockInfo>,
    ) -> Result<BlockExecutor<'a, D, N>, TxError> {
        let context = block_context(config, block, l1_info)?;
        let fork = context.fork;
        let spec = context.spec;
        let mut executor = BlockExecutor {
            context,
            natives,
            machine: Machine::new(spec),
            journal: Journal::new(db),
            receipts: Vec::new(),
            receipts_trie: OrderedRoot::new(),
            encoded: Vec::new(),
            deferred: None,
            gas_used: 0,
            da_footprint_used: 0,
            logs_bloom: [0u8; 256],
            lane: Lane::new(),
        };
        if block.timestamp == config.canyon_timestamp && block.number != 0 {
            deploy_create2_deployer(&mut executor.journal);
        }
        if fork.has(Feature::HistoryStorage) && block.number != 0 {
            system_call(
                &mut executor.machine,
                &mut executor.journal,
                &executor.context,
                natives,
                &HISTORY_STORAGE_ADDRESS,
                block.parent_hash.as_slice(),
            );
        }
        if fork.has(Feature::BeaconRoots) && block.number != 0 {
            match &block.parent_beacon_block_root {
                Some(root) => {
                    system_call(
                        &mut executor.machine,
                        &mut executor.journal,
                        &executor.context,
                        natives,
                        &BEACON_ROOTS_ADDRESS,
                        root.as_slice(),
                    );
                }
                None => {}
            }
        }
        Ok(executor)
    }

    pub fn gas_used(&self) -> u64 {
        self.gas_used
    }

    #[cfg(test)]
    pub(crate) fn trips(&self) -> u32 {
        self.lane.trips()
    }

    pub fn da_footprint_used(&self) -> u64 {
        self.da_footprint_used
    }

    pub fn receipts(&self) -> &[ExecutedReceipt] {
        self.receipts.as_slice()
    }

    pub fn set_l1_info(&mut self, l1_info: Option<L1BlockInfo>) {
        self.settle();
        self.lane = Lane::new();
        self.context.l1_info = l1_info;
    }

    pub fn execute(&mut self, raw: &[u8], known_sender: Option<&Address>) -> Result<(), TxError> {
        self.execute_prepared(raw, known_sender, None)
    }

    pub fn execute_prepared(&mut self, raw: &[u8], known_sender: Option<&Address>, prepared: Option<&Prepared>) -> Result<(), TxError> {
        if known_sender.is_some_and(|sender| self.ferry(raw, sender, prepared, None)) {
            return Ok(());
        }
        self.perform(raw, known_sender, prepared.map(|prepared| prepared.size), None)
    }

    pub fn execute_trailed(&mut self, raw: &[u8], known_sender: Option<&Address>) -> Result<Changes, TxError> {
        let mut changes = Changes { writes: Vec::new(), codes: Vec::new(), credits: Vec::new() };
        if known_sender.is_some_and(|sender| self.ferry(raw, sender, None, Some(&mut changes))) {
            return Ok(changes);
        }
        self.perform_trailed(raw, known_sender)
    }

    pub(crate) fn perform_trailed(&mut self, raw: &[u8], known_sender: Option<&Address>) -> Result<Changes, TxError> {
        let mut changes = Changes { writes: Vec::new(), codes: Vec::new(), credits: Vec::new() };
        self.settle();
        self.journal.set_trailing(true);
        let done = self.perform(raw, known_sender, None, Some(&mut changes));
        self.journal.set_trailing(false);
        done.map(|_| changes)
    }

    pub(crate) fn perform(&mut self, raw: &[u8], known_sender: Option<&Address>, known_size: Option<u32>, changes: Option<&mut Changes>) -> Result<(), TxError> {
        self.settle();
        let tx = match types::decode(raw) {
            Ok(tx) => tx,
            Err(_) => return Err(TxError::Malformed),
        };
        let sender = match known_sender {
            Some(sender) => *sender,
            None => match recover_sender(&tx) {
                Some(sender) => sender,
                None => return Err(TxError::InvalidSignature),
            },
        };
        let gas_limit = self.context.block.gas_limit;
        let (outcome, fees) = match execute_with_fees(
            &mut self.machine,
            &mut self.journal,
            &self.context,
            self.natives,
            &tx,
            &sender,
            gas_limit - self.gas_used,
            gas_limit.saturating_sub(self.da_footprint_used),
            changes.is_some(),
            known_size,
        ) {
            Ok(done) => done,
            Err(error) => return Err(error),
        };
        if let Some(changes) = changes {
            *changes = trail_changes(&self.journal);
            if let Some(fees) = fees {
                credit_fees(&mut self.journal, &self.context.block.coinbase, &fees);
                self.journal.end_tx();
            }
        }
        self.record(Unsealed { type_byte: tx.tx_type.type_byte(), outcome, bloom: None, encoded_logs: Vec::new() });
        Ok(())
    }

    fn settle(&mut self) {
        self.lane.settle(&mut self.journal, &self.context);
    }

    fn ferry(&mut self, raw: &[u8], sender: &Address, prepared: Option<&Prepared>, changes: Option<&mut Changes>) -> bool {
        let gas_limit = self.context.block.gas_limit;
        let (gas_left, da_left) = (gas_limit - self.gas_used, gas_limit.saturating_sub(self.da_footprint_used));
        let Some(ferried) = self.lane.ferry(&mut self.journal, &self.context, self.natives, gas_left, da_left, raw, sender, prepared) else {
            return false;
        };
        if let Some(changes) = changes {
            *changes = ferried.changes(sender);
        }
        self.gas_used += TRANSFER_GAS;
        self.da_footprint_used = self.da_footprint_used.saturating_add(ferried.da_footprint);
        match prepared.and_then(|prepared| prepared.leaf) {
            Some((gas_used, leaf)) if gas_used == self.gas_used => self.receipts_trie.push_hashed(leaf),
            _ => {
                self.encoded.clear();
                types::encode_transfer_receipt(ferried.type_byte, self.gas_used, &mut self.encoded);
                self.receipts_trie.push(self.encoded.as_slice());
            }
        }
        self.receipts.push(ExecutedReceipt {
            type_byte: ferried.type_byte,
            success: true,
            gas_used: TRANSFER_GAS,
            cumulative_gas_used: self.gas_used,
            logs: Vec::new(),
            bloom: None,
            deposit_nonce: None,
            deposit_receipt_version: None,
        });
        true
    }

    fn record(&mut self, mut unsealed: Unsealed) {
        self.gas_used += unsealed.outcome.gas_used;
        if self.context.fork.has(Feature::DaFootprint) {
            self.da_footprint_used = self.da_footprint_used.saturating_add(unsealed.outcome.da_footprint);
        }
        match self.deferred.as_mut() {
            Some(deferred) => {
                unsealed.outcome.output = Vec::new();
                deferred.push(unsealed);
            }
            None => self.receipts.push(unsealed.seal(self.gas_used, &mut self.logs_bloom, &mut self.encoded, &mut self.receipts_trie)),
        }
    }

    pub fn context(&self) -> &BlockContext {
        &self.context
    }

    pub fn base(&self) -> &D {
        &self.journal.db
    }

    pub fn base_mut(&mut self) -> &mut D {
        &mut self.journal.db
    }

    pub fn overlay(&mut self, codes: &mut Vec<(B256, Vec<u8>)>) -> Vec<AccountWrite> {
        self.settle();
        capture_writes(&self.journal, codes, None)
    }

    pub fn holds(&mut self, speculation: &Speculation) -> bool {
        self.holds_checked(speculation, false)
    }

    pub fn holds_same_base(&mut self, speculation: &Speculation) -> bool {
        self.holds_checked(speculation, true)
    }

    fn holds_checked(&mut self, speculation: &Speculation, same_base: bool) -> bool {
        self.settle();
        if !speculation.stamp.admits(&self.context) {
            return false;
        }
        let outcome = match &speculation.result {
            Ok(outcome) => outcome,
            Err(_) => return false,
        };
        let block_gas = self.context.block.gas_limit;
        if speculation.gas_limit > block_gas - self.gas_used {
            return false;
        }
        if self.context.fork.has(Feature::DaFootprint)
            && outcome.da_footprint > block_gas.saturating_sub(self.da_footprint_used)
        {
            return false;
        }
        reads_hold_checked(&mut self.journal, &speculation.reads, same_base) && guards_hold(&mut self.journal, speculation.guards.as_slice())
    }

    pub fn commit(&mut self, speculation: Speculation) -> bool {
        self.holds(&speculation) && self.apply(speculation)
    }

    pub fn apply(&mut self, speculation: Speculation) -> bool {
        self.apply_checked(speculation, false)
    }

    pub fn apply_same_base(&mut self, speculation: Speculation) -> bool {
        self.apply_checked(speculation, true)
    }

    fn apply_checked(&mut self, speculation: Speculation, same_base: bool) -> bool {
        let Speculation { result, fees, type_byte, reads, writes, credits, deltas, codes, bloom, encoded_logs, .. } = speculation;
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(_) => return false,
        };
        self.settle();
        apply_writes_commit(&mut self.journal, writes.as_slice(), &reads, codes.as_slice(), same_base);
        apply_deltas_commit(&mut self.journal, deltas.as_slice());
        apply_credits_commit(&mut self.journal, credits.as_slice(), &reads, same_base);
        match fees {
            Some(fees) => credit_fees_commit(&mut self.journal, &self.context.block.coinbase, &fees),
            None => {}
        }
        self.journal.finish_commit();
        self.record(Unsealed { type_byte, outcome, bloom, encoded_logs });
        true
    }

    fn blob_gas_used(&self) -> Option<u64> {
        let fork = self.context.fork;
        if fork.has(Feature::DaFootprint) {
            Some(self.da_footprint_used)
        } else if fork.has(Feature::BlobHeader) {
            Some(0)
        } else {
            None
        }
    }

    pub fn finish(mut self) -> (BlockOutput, D) {
        self.settle();
        let blob_gas_used = self.blob_gas_used();
        let state = self.journal.finalize();
        let output = BlockOutput {
            receipts_root: receipts_root(&self.receipts_trie, self.receipts.as_slice()),
            receipts: self.receipts,
            receipts_trie: self.receipts_trie,
            gas_used: self.gas_used,
            blob_gas_used,
            logs_bloom: self.logs_bloom,
            state,
        };
        (output, self.journal.into_db())
    }
}

struct Unsealed {
    type_byte: u8,
    outcome: TxOutcome,
    bloom: Option<Box<[u8; 256]>>,
    encoded_logs: Vec<u8>,
}

impl Unsealed {
    fn seal(self, cumulative_gas_used: u64, logs_bloom: &mut [u8; 256], encoded: &mut Vec<u8>, trie: &mut OrderedRoot) -> ExecutedReceipt {
        let Unsealed { type_byte, outcome, bloom, encoded_logs } = self;
        let bloom = if outcome.logs.is_empty() {
            None
        } else {
            let bloom = bloom.unwrap_or_else(|| Box::new(bloom_of(outcome.logs.as_slice())));
            types::bloom_union(logs_bloom, &bloom);
            Some(bloom)
        };
        let receipt = ExecutedReceipt {
            type_byte,
            success: outcome.success,
            gas_used: outcome.gas_used,
            cumulative_gas_used,
            logs: outcome.logs,
            bloom,
            deposit_nonce: outcome.deposit_nonce,
            deposit_receipt_version: outcome.deposit_receipt_version,
        };
        encoded.clear();
        if receipt.logs.is_empty() || !encoded_logs.is_empty() {
            types::encode_receipt_with_encoded_logs(
                receipt.type_byte,
                receipt.success,
                receipt.cumulative_gas_used,
                receipt.logs_bloom(),
                encoded_logs.as_slice(),
                receipt.deposit_nonce,
                receipt.deposit_receipt_version,
                encoded,
            );
        } else {
            receipt.encode_for_root(encoded);
        }
        trie.push(encoded.as_slice());
        receipt
    }
}

pub struct PendingReceipts {
    outcomes: Vec<Unsealed>,
    progress: Progress,
    blob_gas_used: Option<u64>,
    root: Option<B256>,
}

impl PendingReceipts {
    pub fn seal(&mut self) {
        if self.root.is_some() {
            return;
        }
        let mut encoded = Vec::new();
        let progress = &mut self.progress;
        let mut gas = 0;
        for unsealed in std::mem::take(&mut self.outcomes) {
            gas += unsealed.outcome.gas_used;
            let receipt = unsealed.seal(gas, &mut progress.logs_bloom, &mut encoded, &mut progress.receipts_trie);
            progress.receipts.push(receipt);
        }
        self.root = Some(receipts_root(&progress.receipts_trie, progress.receipts.as_slice()));
    }

    pub fn finish(mut self, state: StateDiff) -> BlockOutput {
        self.seal();
        BlockOutput {
            receipts_root: self.root.unwrap(),
            receipts: self.progress.receipts,
            receipts_trie: self.progress.receipts_trie,
            gas_used: self.progress.gas_used,
            blob_gas_used: self.blob_gas_used,
            logs_bloom: self.progress.logs_bloom,
            state,
        }
    }
}

pub fn settle_block<D: Database, N: NativeSet>(
    config: &ChainConfig,
    db: D,
    natives: &N,
    block: &BlockInput,
    speculations: &mut [Option<Speculation>],
    fallbacks: &mut u32,
) -> Result<(StateDiff, PendingReceipts, D), BlockError> {
    assert_eq!(block.transactions.len(), speculations.len());
    let l1_info = l1_info_from_first_transaction(block.transactions);
    let mut executor = BlockExecutor::new(config, db, natives, block, l1_info).map_err(|error| BlockError { transaction_index: 0, error })?;
    executor.deferred = Some(Vec::with_capacity(block.transactions.len()));
    for (index, raw) in block.transactions.iter().enumerate() {
        if let Some(speculation) = speculations[index].take() {
            if executor.commit(speculation) {
                continue;
            }
        }
        *fallbacks += 1;
        if let Err(error) = executor.perform(raw, block.senders.get(index).as_ref(), None, None) {
            return Err(BlockError { transaction_index: index, error });
        }
    }
    let outcomes = executor.deferred.take().unwrap();
    let blob_gas_used = executor.blob_gas_used();
    let (state, progress, db) = executor.finish_delta();
    Ok((state, PendingReceipts { outcomes, progress, blob_gas_used, root: None }, db))
}

pub fn execute_block<D: Database, N: NativeSet>(
    config: &ChainConfig,
    db: D,
    natives: &N,
    block: &BlockInput,
) -> Result<(BlockOutput, D), BlockError> {
    let l1_info = l1_info_from_first_transaction(block.transactions);
    let mut executor = match BlockExecutor::new(config, db, natives, block, l1_info) {
        Ok(executor) => executor,
        Err(error) => return Err(BlockError { transaction_index: 0, error }),
    };
    let recovered = match block.senders {
        Senders::Unknown => recover_senders(block.transactions),
        _ => Vec::new(),
    };
    let mut index: usize = 0;
    while index < block.transactions.len() {
        let known_sender = match block.senders {
            Senders::Unknown => recovered[index],
            senders => senders.get(index),
        };
        match executor.execute_prepared(block.transactions[index], known_sender.as_ref(), block.senders.prepared(index)) {
            Ok(()) => {}
            Err(error) => return Err(BlockError { transaction_index: index, error }),
        }
        index += 1;
    }
    Ok(executor.finish())
}
