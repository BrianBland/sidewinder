use std::rc::Rc;

use chainspec::ChainConfig;
use chainspec::Feature;
use evm::Address;
use evm::BlockEnv;
use evm::Bytecode;
use evm::Database;
use evm::Env;
use evm::ExitStatus;
use evm::Journal;
use evm::Machine;
use evm::Message;
use evm::NativeSet;
use evm::Opening;
use evm::StateDiff;
use evm::TxEnv;
use evm::B256;
use gas::SLOT_STATE;
use l1fee::L1BlockInfo;
use precompiles::BasePrecompiles;
use types::OrderedRoot;
use u256::U256;

use crate::applying::fits;
use crate::lane::Lane;
use crate::deployer::CREATE2_DEPLOYER_ADDRESS;
use crate::deployer::CREATE2_DEPLOYER_CODE;
use crate::deployer::CREATE2_DEPLOYER_CODE_HASH;
use crate::receipt::ExecutedReceipt;
use crate::simulate::TRANSFER_GAS;
use crate::transaction::evm_spec_for;
use crate::ending::pay_later;
use crate::posting::commit_run;
use crate::posting::Left;
use crate::holding::guards_hold;
use crate::capturing::capture_writes;
use crate::holding::reads_hold_checked;
use crate::speculative::trail_changes;
use crate::speculative::AccountWrite;
use crate::speculative::Changes;
use crate::speculative::Speculation;
use crate::running::run_raw;
use crate::sealing::seal;
use crate::sealing::seal_all;
use crate::sealing::Unsealed;
use crate::sealing::Used;
use crate::receipt::receipts_root;
use crate::roll::Prepared;
use crate::roll::Senders;
use crate::ethereum::blob_gas_of;
use crate::ethereum::execute_ethereum;
use gas::GasUse;
use crate::ethereum::Room;
use crate::transaction::recover_sender;
use crate::transaction::recover_senders;
use crate::transaction::BlockContext;
use crate::transaction::SignatureRecoverer;
use crate::watching::Driver;
use crate::transaction::TxError;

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
pub const SYSTEM_CALL_STATE_GAS: u64 = 16 * SLOT_STATE;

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

pub fn system_call<M: Driver, D: Database, N: NativeSet>(
    machine: &mut M,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    target: &Address,
    data: &[u8],
) -> Result<Vec<u8>, TxError> {
    let target_account = journal.load_account(target);
    journal.note_account(target_account);
    if journal.code(target_account).is_empty() {
        return Err(TxError::SystemCallWithoutCode);
    }
    let gas_price = if context.ethereum { context.block.basefee } else { U256::ZERO };
    let env = Env {
        chain_id: context.chain_id,
        block: context.block.clone(),
        tx: TxEnv { origin: SYSTEM_ADDRESS, gas_price, blob_hashes: Vec::new() },
    };
    let message = Message {
        caller: SYSTEM_ADDRESS,
        to: Some(*target),
        value: U256::ZERO,
        input: data,
        gas_limit: SYSTEM_CALL_GAS_LIMIT,
    };
    let result = if context.spec.amsterdam {
        let start = journal.checkpoint();
        let opening = Opening { state_gas: SYSTEM_CALL_STATE_GAS, authorizations: &[] };
        let result = machine.open(journal, &env, &context.precompiles, natives, &message, &opening);
        journal.bury();
        if result.impossible {
            journal.revert(start);
        }
        result
    } else {
        machine.transact(journal, &env, &context.precompiles, natives, &message)
    };
    let _ = journal.take_logs();
    journal.end_tx();
    match result.status {
        _ if result.impossible => Err(TxError::ImpossibleState),
        ExitStatus::Success => Ok(result.output),
        _ => Err(TxError::SystemCallFailed),
    }
}

fn deploy_create2_deployer<D: Database>(journal: &mut Journal<D>) {
    let account = journal.load_account(&CREATE2_DEPLOYER_ADDRESS);
    journal.touch(account);
    journal.set_code(account, CREATE2_DEPLOYER_CODE_HASH, Rc::new(Bytecode::new(CREATE2_DEPLOYER_CODE.as_slice())));
    journal.end_tx();
}

pub(crate) fn begin_block<D: Database, N: NativeSet>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    config: &ChainConfig,
    block: &BlockInput,
) {
    if block.number == 0 {
        return;
    }
    if block.timestamp == config.canyon_timestamp {
        deploy_create2_deployer(journal);
    }
    if context.fork.has(Feature::HistoryStorage) {
        let _ = system_call(machine, journal, context, natives, &HISTORY_STORAGE_ADDRESS, block.parent_hash.as_slice());
    }
    if let (true, Some(root)) = (context.fork.has(Feature::BeaconRoots), &block.parent_beacon_block_root) {
        let _ = system_call(machine, journal, context, natives, &BEACON_ROOTS_ADDRESS, root.as_slice());
    }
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
    used: Used,
    spent: GasUse,
    room: Room,
    blob_gas: u64,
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
            slot_number: 0,
        },
        precompiles: BasePrecompiles::new(fork),
        l1_info,
        ethereum: false,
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
        let room = Room::whole(&context);
        Ok(BlockExecutor {
            context,
            natives,
            machine: Machine::new(spec),
            journal: Journal::new(db),
            receipts: progress.receipts,
            receipts_trie: progress.receipts_trie,
            encoded: Vec::new(),
            deferred: None,
            used: Used { gas: progress.gas_used, footprint: progress.da_footprint_used },
            spent: GasUse::plain(progress.gas_used),
            room,
            blob_gas: 0,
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
            gas_used: self.used.gas,
            da_footprint_used: self.used.footprint,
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
        let spec = context.spec;
        let mut executor = BlockExecutor {
            room: Room::whole(&context),
            context,
            natives,
            machine: Machine::new(spec),
            journal: Journal::new(db),
            receipts: Vec::new(),
            receipts_trie: OrderedRoot::new(),
            encoded: Vec::new(),
            deferred: None,
            used: Used { gas: 0, footprint: 0 },
            spent: GasUse::default(),
            blob_gas: 0,
            logs_bloom: [0u8; 256],
            lane: Lane::new(),
        };
        begin_block(&mut executor.machine, &mut executor.journal, &executor.context, natives, config, block);
        Ok(executor)
    }

    pub fn open(context: BlockContext, db: D, natives: &'a N, blob_gas_limit: u64) -> BlockExecutor<'a, D, N> {
        BlockExecutor {
            natives,
            machine: Machine::new(context.spec),
            journal: Journal::new(db),
            receipts: Vec::new(),
            receipts_trie: OrderedRoot::new(),
            encoded: Vec::new(),
            deferred: None,
            used: Used { gas: 0, footprint: 0 },
            spent: GasUse::default(),
            room: Room { blobs: blob_gas_limit, ..Room::whole(&context) },
            blob_gas: 0,
            logs_bloom: [0u8; 256],
            lane: Lane::new(),
            context,
        }
    }

    pub fn system_call(&mut self, target: &Address, data: &[u8]) -> Result<Vec<u8>, TxError> {
        self.settle();
        system_call(&mut self.machine, &mut self.journal, &self.context, self.natives, target, data)
    }

    pub fn journal(&mut self) -> &mut Journal<D> {
        self.settle();
        &mut self.journal
    }

    pub fn spent(&self) -> GasUse {
        self.spent
    }

    pub fn defer_receipts(&mut self) {
        assert!(self.used.gas == 0);
        self.deferred = Some(Vec::new());
    }

    pub fn finish_deferred(mut self) -> (StateDiff, PendingReceipts, D) {
        let outcomes = self.deferred.take().unwrap_or_default();
        let blob_gas_used = self.blob_gas_used();
        let (state, progress, db) = self.finish_delta();
        (state, PendingReceipts { outcomes, progress, blob_gas_used, root: None }, db)
    }

    pub fn gas_used(&self) -> u64 {
        self.used.gas
    }

    #[cfg(test)]
    pub(crate) fn trips(&self) -> u32 {
        self.lane.trips()
    }

    pub fn da_footprint_used(&self) -> u64 {
        self.used.footprint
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
        if self.context.ethereum {
            return self.perform_ethereum(raw, known_sender, changes);
        }
        let (type_byte, outcome, fees) = run_raw(
            &mut self.machine,
            &mut self.journal,
            &self.context,
            self.natives,
            &SignatureRecoverer,
            raw,
            known_sender,
            known_size,
            self.used,
            changes.is_some(),
        )?;
        if let Some(changes) = changes {
            *changes = trail_changes(&self.journal);
            if let Some(fees) = fees {
                pay_later(&mut self.journal, &self.context.block.coinbase, &fees);
            }
        }
        let gas = GasUse::plain(outcome.gas_used);
        self.record(Unsealed { type_byte, outcome, bloom: None, encoded_logs: Vec::new() }, gas, 0);
        Ok(())
    }

    fn perform_ethereum(&mut self, raw: &[u8], known_sender: Option<&Address>, changes: Option<&mut Changes>) -> Result<(), TxError> {
        let tx = types::decode(raw).map_err(|_| TxError::Malformed)?;
        let sender = match known_sender {
            Some(sender) => *sender,
            None => recover_sender(&tx).ok_or(TxError::InvalidSignature)?,
        };
        let room = self.room.less(self.spent, self.blob_gas);
        let (outcome, gas, _) = execute_ethereum(&mut self.machine, &mut self.journal, &self.context, self.natives, &tx, &sender, &room, true)?;
        if let Some(changes) = changes {
            *changes = trail_changes(&self.journal);
        }
        self.record(Unsealed { type_byte: tx.tx_type.type_byte(), outcome, bloom: None, encoded_logs: Vec::new() }, gas, blob_gas_of(&tx));
        Ok(())
    }

    fn settle(&mut self) {
        self.lane.settle(&mut self.journal, &self.context);
    }

    fn ferry(&mut self, raw: &[u8], sender: &Address, prepared: Option<&Prepared>, changes: Option<&mut Changes>) -> bool {
        if self.deferred.is_some() || self.context.ethereum {
            return false;
        }
        let (gas_left, da_left) = self.used.left(self.context.block.gas_limit);
        let Some(ferried) = self.lane.ferry(&mut self.journal, &self.context, self.natives, gas_left, da_left, raw, sender, prepared) else {
            return false;
        };
        if let Some(changes) = changes {
            *changes = ferried.changes(sender);
        }
        self.used = self.used.with(TRANSFER_GAS, ferried.da_footprint);
        match prepared.and_then(|prepared| prepared.leaf) {
            Some((gas_used, leaf)) if gas_used == self.used.gas => self.receipts_trie.push_hashed(leaf),
            _ => {
                self.encoded.clear();
                types::encode_transfer_receipt(ferried.type_byte, self.used.gas, &mut self.encoded);
                self.receipts_trie.push(self.encoded.as_slice());
            }
        }
        self.receipts.push(ExecutedReceipt {
            type_byte: ferried.type_byte,
            success: true,
            gas_used: TRANSFER_GAS,
            cumulative_gas_used: self.used.gas,
            logs: Vec::new(),
            bloom: None,
            deposit_nonce: None,
            deposit_receipt_version: None,
        });
        true
    }

    fn record(&mut self, mut unsealed: Unsealed, gas: GasUse, blob_gas: u64) {
        self.spent = self.spent.with(gas);
        self.blob_gas += blob_gas;
        let footprint = if self.context.fork.has(Feature::DaFootprint) { unsealed.outcome.da_footprint } else { 0 };
        self.used = self.used.with(unsealed.outcome.gas_used, footprint);
        match self.deferred.as_mut() {
            Some(deferred) => {
                unsealed.outcome.output = Vec::new();
                deferred.push(unsealed);
            }
            None => self.receipts.push(seal(unsealed, self.used.gas, &mut self.logs_bloom, &mut self.encoded, &mut self.receipts_trie)),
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

    pub fn refused(&mut self, speculation: &Speculation) -> Option<TxError> {
        self.settle();
        match &speculation.result {
            Err(error) if speculation.stamp.admits(&self.context) => Some(*error),
            _ => None,
        }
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
        if self.context.ethereum && self.room.less(self.spent, self.blob_gas).admits(&self.context.spec, speculation.gas_limit, speculation.blob_gas).is_err() {
            return false;
        }
        let block_gas = self.context.block.gas_limit;
        if !self.context.ethereum && !fits(speculation.gas_limit, block_gas, self.used.gas) {
            return false;
        }
        if self.context.fork.has(Feature::DaFootprint)
            && !fits(outcome.da_footprint, block_gas, self.used.footprint)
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

    pub fn apply_copy(&mut self, speculation: &Speculation) -> bool {
        let Ok(outcome) = &speculation.result else { return false };
        self.settle();
        let left = Left { writes: speculation.writes.as_slice(), deltas: speculation.deltas.as_slice(), credits: speculation.credits.as_slice(), fees: speculation.fees.as_ref() };
        commit_run(&mut self.journal, left, &self.context.block.coinbase, speculation.reads.accounts.as_slice(), speculation.codes.as_slice(), false);
        let unsealed = Unsealed { type_byte: speculation.type_byte, outcome: outcome.clone(), bloom: speculation.bloom.clone(), encoded_logs: speculation.encoded_logs.clone() };
        self.record(unsealed, speculation.gas, speculation.blob_gas);
        true
    }

    pub fn room_left(&self) -> Room {
        self.room.less(self.spent, self.blob_gas)
    }

    pub fn apply_same_base(&mut self, speculation: Speculation) -> bool {
        self.apply_checked(speculation, true)
    }

    fn apply_checked(&mut self, speculation: Speculation, same_base: bool) -> bool {
        let Speculation { result, fees, type_byte, reads, writes, credits, deltas, codes, bloom, encoded_logs, gas, blob_gas, .. } = speculation;
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(_) => return false,
        };
        self.settle();
        let left = Left { writes: writes.as_slice(), deltas: deltas.as_slice(), credits: credits.as_slice(), fees: fees.as_ref() };
        commit_run(&mut self.journal, left, &self.context.block.coinbase, reads.accounts.as_slice(), codes.as_slice(), same_base);
        self.record(Unsealed { type_byte, outcome, bloom, encoded_logs }, gas, blob_gas);
        true
    }

    fn blob_gas_used(&self) -> Option<u64> {
        if self.context.ethereum {
            return if matches!(self.context.spec.fork, evm::Fork::Merge | evm::Fork::Shanghai) { None } else { Some(self.blob_gas) };
        }
        let fork = self.context.fork;
        if fork.has(Feature::DaFootprint) {
            Some(self.used.footprint)
        } else if fork.has(Feature::BlobHeader) {
            Some(0)
        } else {
            None
        }
    }

    pub fn finish(mut self) -> (BlockOutput, D) {
        self.settle();
        let blob_gas_used = self.blob_gas_used();
        let gas_used = if self.context.ethereum { self.spent.of_block() } else { self.used.gas };
        let state = self.journal.finalize();
        let output = BlockOutput {
            receipts_root: receipts_root(&self.receipts_trie, self.receipts.as_slice()),
            receipts: self.receipts,
            receipts_trie: self.receipts_trie,
            gas_used,
            blob_gas_used,
            logs_bloom: self.logs_bloom,
            state,
        };
        (output, self.journal.into_db())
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
        let progress = &mut self.progress;
        seal_all(std::mem::take(&mut self.outcomes), &mut progress.logs_bloom, &mut progress.receipts_trie, &mut progress.receipts);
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
