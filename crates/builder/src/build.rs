use chainspec::ChainConfig;
use chainspec::Feature;
use chainspec::HeaderFields;
use evm::Address;
use evm::Database;
use evm::NativeSet;
use evm::StateDiff;
use evm::B256;
use executor::BlockExecutor;
use executor::BlockInput;
use executor::ExecutedReceipt;
use executor::Prepared;
use executor::Senders;
use executor::Speculation;
use executor::TxError;
use executor::TX_GAS_LIMIT_CAP;
use l1fee::L1BlockInfo;
use u256::U256;

use std::sync::Arc;

use keyed::HashMap;
use txpool::Account;
use txpool::Cause;
use txpool::Law;
use txpool::Pick;
use txpool::Vetted;

use crate::pool::effective_tip;
use crate::pool::Counters;
use crate::pool::Scene;
use crate::pool::Source;
use crate::rejection::RejectReason;
use crate::rejection::REJECT_REASON_COUNT;
use crate::seal::BuiltHeader;
use crate::seal::RootHook;

pub const MIN_TRANSACTION_GAS: u64 = 21_000;

pub trait Clock {
    fn nanos(&self) -> u64;
}

pub struct NoClock;

impl Clock for NoClock {
    fn nanos(&self) -> u64 {
        0
    }
}

pub struct SpeculationStats {
    pub planned: u32,
    pub workers: u32,
    pub executions: u32,
    pub aborts: u32,
    pub suspensions: u32,
    pub tainted: u32,
    pub committed: u32,
    pub stale: u32,
    pub unfinished: u32,
}

impl SpeculationStats {
    pub fn none() -> SpeculationStats {
        SpeculationStats {
            planned: 0,
            workers: 0,
            executions: 0,
            aborts: 0,
            suspensions: 0,
            tainted: 0,
            committed: 0,
            stale: 0,
            unfinished: 0,
        }
    }
}

pub trait Speculator<D, N> {
    fn budget(&self, gas_remaining: u64) -> u64;
    fn speculate(
        &self,
        executor: &mut BlockExecutor<'_, D, N>,
        transactions: &[&[u8]],
        senders: &[Address],
        stats: &mut SpeculationStats,
    ) -> Vec<Option<Speculation>>;

    fn speculate_known(
        &self,
        executor: &mut BlockExecutor<'_, D, N>,
        transactions: &[&[u8]],
        senders: &[Address],
        known: Vec<Option<Speculation>>,
        stats: &mut SpeculationStats,
    ) -> Vec<Option<Speculation>> {
        let mut merged = known;
        merged.resize_with(transactions.len(), || None);
        let missed: Vec<usize> = (0..transactions.len()).filter(|at| merged[*at].is_none()).collect();
        if missed.len() != 0 {
            let raws: Vec<&[u8]> = missed.iter().map(|at| transactions[*at]).collect();
            let wanted: Vec<Address> = missed.iter().map(|at| senders[*at]).collect();
            for (at, speculation) in missed.iter().zip(self.speculate(executor, raws.as_slice(), wanted.as_slice(), stats)) {
                merged[*at] = speculation;
            }
        }
        merged
    }
}

pub struct NoSpeculation;

impl<D, N> Speculator<D, N> for NoSpeculation {
    fn budget(&self, _gas_remaining: u64) -> u64 {
        0
    }

    fn speculate(
        &self,
        _executor: &mut BlockExecutor<'_, D, N>,
        _transactions: &[&[u8]],
        _senders: &[Address],
        _stats: &mut SpeculationStats,
    ) -> Vec<Option<Speculation>> {
        Vec::new()
    }
}

pub trait CommitGate {
    fn begin(&self);
    fn veto(&self) -> Option<RejectReason>;
}

pub struct OpenGate;

impl CommitGate for OpenGate {
    fn begin(&self) {}

    fn veto(&self) -> Option<RejectReason> {
        None
    }
}

pub struct ParentHeader<'a> {
    pub hash: B256,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub base_fee: Option<u64>,
    pub blob_gas_used: Option<u64>,
    pub extra_data: &'a [u8],
}

pub struct PayloadAttributes<'a> {
    pub timestamp: u64,
    pub prev_randao: B256,
    pub fee_recipient: Address,
    pub gas_limit: u64,
    pub eip1559_denominator: u32,
    pub eip1559_elasticity: u32,
    pub min_base_fee: u64,
    pub parent_beacon_block_root: Option<B256>,
    pub sequencer_transactions: &'a [&'a [u8]],
    pub no_tx_pool: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PlanOrder {
    TipDescending,
    Insertion,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Inclusion {
    Exact,
    Covered,
}

#[derive(Clone, Copy)]
pub struct BuildSettings {
    pub order: PlanOrder,
    pub visible_until: u64,
    pub gas_limit_cap: Option<u64>,
    pub max_uncompressed_block_size: Option<u64>,
    pub max_da_tx_size: Option<u64>,
    pub max_da_block_size: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StageNanos {
    pub pre: u64,
    pub plan: u64,
    pub exec: u64,
    pub seal: u64,
    pub seal_finish: u64,
    pub seal_transactions_root: u64,
    pub speculate: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FeeTotals {
    pub priority: U256,
    pub base: U256,
    pub l1: U256,
    pub operator: U256,
}

pub struct BuildStats {
    pub rejected: [u32; REJECT_REASON_COUNT],
    pub not_visible: u32,
    pub considered: u32,
    pub executed: u32,
    pub included: u32,
    pub unreached: u32,
    pub deferred: u32,
    pub pool_gas_used: u64,
    pub stages: StageNanos,
    pub fees: FeeTotals,
    pub speculation: SpeculationStats,
    pub doubted: Vec<Address>,
}

impl BuildStats {
    pub fn rejected_for(&self, reason: RejectReason) -> u32 {
        self.rejected[reason.ordinal()]
    }

    pub fn rejected_total(&self) -> u32 {
        let mut total: u32 = 0;
        let mut index: usize = 0;
        while index < REJECT_REASON_COUNT {
            total += self.rejected[index];
            index += 1;
        }
        total
    }
}

pub struct BuiltBlock {
    pub header: BuiltHeader,
    pub hash: Option<B256>,
    pub transaction_bytes: Vec<u8>,
    pub transaction_spans: Vec<(usize, usize)>,
    pub sequencer_count: usize,
    pub included: Vec<Arc<Vetted>>,
    pub da_bytes: u64,
    pub receipts: Vec<ExecutedReceipt>,
    pub receipts_trie: types::OrderedRoot,
    pub transactions_trie: types::OrderedRoot,
    pub state: StateDiff,
}

impl BuiltBlock {
    pub fn transaction_count(&self) -> usize {
        self.transaction_spans.len()
    }

    pub fn transaction(&self, index: usize) -> &[u8] {
        let (at, len) = self.transaction_spans[index];
        &self.transaction_bytes[at..at + len]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BuildError {
    UnsupportedFork,
    ParentBaseFee,
    Eip1559Params,
    MissingL1Info,
    Executor(TxError),
    SequencerTransaction { index: usize, error: TxError },
    SequencerVetoed { index: usize, reason: RejectReason },
}

pub enum Outcome {
    Sealed(BuiltBlock),
    Vetoed { candidate: B256, reason: RejectReason },
    Failed(BuildError),
}

pub struct BuildResult<D> {
    pub db: Option<D>,
    pub outcome: Outcome,
    pub stats: BuildStats,
}

fn reason_for(error: TxError) -> RejectReason {
    match error {
        TxError::Malformed => RejectReason::Invalid,
        TxError::UnsupportedFork => RejectReason::Unexecutable,
        TxError::UnsupportedType => RejectReason::Invalid,
        TxError::InvalidSignature => RejectReason::Invalid,
        TxError::ChainIdMismatch => RejectReason::ChainIdMismatch,
        TxError::GasLimitAboveBlockRemainder => RejectReason::BlockGasLimit,
        TxError::GasLimitAboveCap => RejectReason::GasLimitAboveCap,
        TxError::DaFootprintAboveBlockRemainder => RejectReason::DaFootprintLimit,
        TxError::FeeCapBelowBaseFee => RejectReason::FeeCapBelowBaseFee,
        TxError::TipAboveFeeCap => RejectReason::TipAboveFeeCap,
        TxError::IntrinsicGasAboveLimit => RejectReason::IntrinsicGas,
        TxError::InitcodeTooLarge => RejectReason::InitcodeTooLarge,
        TxError::NonceMismatch => RejectReason::NonceMismatch,
        TxError::NonceOverflow => RejectReason::Invalid,
        TxError::SenderHasCode => RejectReason::SenderHasCode,
        TxError::InsufficientFunds => RejectReason::InsufficientFunds,
        TxError::EmptyAuthorizationList => RejectReason::Invalid,
        TxError::AuthorizationCreate => RejectReason::Invalid,
        TxError::MissingL1Info | TxError::ImpossibleState | TxError::SystemCallWithoutCode | TxError::SystemCallFailed => RejectReason::Unexecutable,
        TxError::BlobCreate | TxError::NoBlobs | TxError::TooManyBlobs | TxError::BlobVersion => RejectReason::Invalid,
        TxError::BlobFeeBelowBaseFee => RejectReason::FeeCapBelowBaseFee,
        TxError::BlobGasAboveBlockRemainder | TxError::StateGasAboveBlockRemainder => RejectReason::BlockGasLimit,
        TxError::FloorGasAboveLimit => RejectReason::IntrinsicGas,
        TxError::IntrinsicGasAboveCap => RejectReason::GasLimitAboveCap,
    }
}

fn empty_stats() -> BuildStats {
    BuildStats {
        rejected: [0u32; REJECT_REASON_COUNT],
        not_visible: 0,
        considered: 0,
        executed: 0,
        included: 0,
        unreached: 0,
        deferred: 0,
        pool_gas_used: 0,
        stages: StageNanos {
            pre: 0,
            plan: 0,
            exec: 0,
            seal: 0,
            seal_finish: 0,
            seal_transactions_root: 0,
            speculate: 0,
        },
        fees: FeeTotals { priority: U256::ZERO, base: U256::ZERO, l1: U256::ZERO, operator: U256::ZERO },
        speculation: SpeculationStats::none(),
        doubted: Vec::new(),
    }
}

fn failed<D>(db: Option<D>, error: BuildError, stats: BuildStats) -> BuildResult<D> {
    BuildResult { db, outcome: Outcome::Failed(error), stats }
}

fn times_gas(price: U256, gas: u64) -> U256 {
    let (product, carry) = price.mul_u64(gas);
    if carry != 0 {
        U256::MAX
    } else {
        product
    }
}

fn sequencer_l1_info(transactions: &[&[u8]]) -> Option<L1BlockInfo> {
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

fn absorb(stats: &mut BuildStats, counters: &Counters) {
    stats.rejected = counters.rejected;
    stats.not_visible = counters.not_visible;
}

fn worth_speculating(pool: &txpool::Pool, mut plan: Vec<u32>, inclusion: Inclusion) -> Vec<u32> {
    if inclusion == Inclusion::Exact {
        plan.retain(|id| pool.tx(*id).is_some_and(|tx| tx.gas_limit > MIN_TRANSACTION_GAS));
    }
    plan
}

fn plan(pool: &mut txpool::Pool, gas_budget: u64) -> Vec<u32> {
    let mark = pool.mark();
    let mut plan: Vec<u32> = Vec::new();
    let mut gas: u64 = 0;
    while let Some(pick) = pool.best() {
        let Some(tx) = pool.tx(pick.entry) else { break };
        gas = gas.saturating_add(tx.gas_limit);
        if gas > gas_budget {
            break;
        }
        plan.push(pick.entry);
        pool.take(pick.sender);
    }
    pool.rewind_to(mark);
    plan
}

fn scene_of(config: &ChainConfig, fork: chainspec::Fork, spec: evm::Spec, gas_limit: u64, base_fee: u64, height: u64, settings: &BuildSettings) -> Scene {
    let _ = fork;
    Scene {
        law: Law { chain_id: config.chain_id, spec, most_blobs: 0, cell_proofs: false, gas_limit, base_fee: base_fee as u128, blob_fee: 0, rollup: true },
        height,
        visible_until: settings.visible_until,
        by_arrival: settings.order == PlanOrder::Insertion,
    }
}

fn speculate<D: Database, N: NativeSet, P: Speculator<D, N>>(
    block_executor: &mut BlockExecutor<'_, D, N>,
    speculator: &P,
    pool: &txpool::Pool,
    plan: &[u32],
    stats: &mut BuildStats,
    speculation_of: &mut HashMap<u32, u32>,
) -> Vec<Option<Speculation>> {
    let mut raws: Vec<&[u8]> = Vec::with_capacity(plan.len());
    let mut senders: Vec<Address> = Vec::with_capacity(plan.len());
    let mut at: usize = 0;
    while at < plan.len() {
        if let Some(tx) = pool.tx(plan[at]) {
            speculation_of.insert(plan[at], raws.len() as u32);
            raws.push(tx.raw.as_slice());
            senders.push(tx.sender);
        }
        at += 1;
    }
    stats.speculation.planned = plan.len() as u32;
    speculator.speculate(block_executor, raws.as_slice(), senders.as_slice(), &mut stats.speculation)
}

struct FillParams<'c> {
    l1_info: &'c Option<L1BlockInfo>,
    gas_limit: u64,
    da_footprint_active: bool,
    operator_fee_active: bool,
    fork: chainspec::Fork,
    base_fee: U256,
    max_uncompressed_block_size: Option<u64>,
    max_da_tx_size: Option<u64>,
    max_da_block_size: Option<u64>,
    covered: bool,
}

fn turn_down(pool: &mut txpool::Pool, pick: Pick, tx: &Vetted, error: TxError, params: &FillParams, counters: &mut Counters, stats: &mut BuildStats) {
    let reason = reason_for(error);
    counters.rejected[reason.ordinal()] += 1;
    if reason.is_permanent() || reason == RejectReason::SenderHasCode {
        let _ = pool.remove(&tx.hash, Cause::Invalid);
        return;
    }
    counters.passed += 1;
    pool.pass(pick.sender);
    if matches!(reason, RejectReason::NonceMismatch | RejectReason::InsufficientFunds) {
        stats.doubted.push(tx.sender);
    }
    if reason == RejectReason::InsufficientFunds {
        if let Some(info) = params.l1_info {
            let more = U256::from_be_bytes(&l1fee::tx_additional_cost(info, tx.raw.as_slice(), tx.gas_limit, params.fork));
            let (cost, over) = tx.cost.overflowing_add(more);
            let _ = pool.reserve(&tx.hash, if over { U256::MAX } else { cost });
        }
    }
}

fn skip(pool: &mut txpool::Pool, pick: Pick, reason: RejectReason, counters: &mut Counters) {
    counters.rejected[reason.ordinal()] += 1;
    counters.passed += 1;
    pool.pass(pick.sender);
}

fn size_room(params: &FillParams, footprint_used: u64, da_bytes: u64) -> Option<u32> {
    largest_that(|size: u32| -> bool {
        if params.da_footprint_active {
            if let Some(info) = params.l1_info {
                if l1fee::da_footprint_from_fastlz_size(size, info.da_footprint_gas_scalar) > params.gas_limit.saturating_sub(footprint_used) {
                    return false;
                }
            }
        }
        match params.max_da_block_size {
            Some(limit) => da_bytes.saturating_add(l1fee::tx_estimated_size_fjord_from_fastlz_size(size) / 1_000_000) <= limit,
            None => true,
        }
    })
}

pub(crate) fn largest_that<F: Fn(u32) -> bool>(fits: F) -> Option<u32> {
    if !fits(0) {
        return None;
    }
    let mut low: u64 = 0;
    let mut high: u64 = u32::MAX as u64;
    while low < high {
        let middle = low + (high - low + 1) / 2;
        if fits(middle as u32) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    Some(low as u32)
}

fn fill<D: Database, N: NativeSet, G: CommitGate>(
    block_executor: &mut BlockExecutor<'_, D, N>,
    gate: &G,
    pool: &mut txpool::Pool,
    params: &FillParams,
    counters: &mut Counters,
    stats: &mut BuildStats,
    uncompressed: &mut u64,
    da_bytes: &mut u64,
    included: &mut Vec<Arc<Vetted>>,
    transactions_trie: &mut types::OrderedRoot,
    speculations: &mut Vec<Option<Speculation>>,
    speculation_of: &HashMap<u32, u32>,
) -> Option<(B256, RejectReason)> {
    let mut tight = false;
    loop {
        let gas_remaining = params.gas_limit.saturating_sub(block_executor.gas_used());
        if gas_remaining < MIN_TRANSACTION_GAS {
            break;
        }
        let most_size = if tight {
            match size_room(params, block_executor.da_footprint_used(), *da_bytes) {
                Some(size) => size,
                None => break,
            }
        } else {
            u32::MAX
        };
        let pick = match pool.best_within(gas_remaining, most_size) {
            Some(pick) => pick,
            None => break,
        };
        let tx = match pool.tx(pick.entry) {
            Some(tx) => tx.clone(),
            None => {
                pool.pass(pick.sender);
                continue;
            }
        };
        if tx.gas_limit > gas_remaining {
            skip(pool, pick, RejectReason::BlockGasLimit, counters);
            continue;
        }
        let info = match params.l1_info {
            Some(info) => info,
            None => {
                skip(pool, pick, RejectReason::Unexecutable, counters);
                continue;
            }
        };
        let fastlz_size = tx.size;
        if params.da_footprint_active {
            let footprint = l1fee::da_footprint_from_fastlz_size(fastlz_size, info.da_footprint_gas_scalar);
            if footprint > params.gas_limit.saturating_sub(block_executor.da_footprint_used()) {
                if tight {
                    skip(pool, pick, RejectReason::DaFootprintLimit, counters);
                }
                tight = true;
                continue;
            }
        }
        let raw_len = tx.raw.len() as u64;
        match params.max_uncompressed_block_size {
            Some(limit) => {
                if uncompressed.saturating_add(raw_len) > limit {
                    skip(pool, pick, RejectReason::UncompressedSizeLimit, counters);
                    continue;
                }
            }
            None => {}
        }
        let da_size = l1fee::tx_estimated_size_fjord_from_fastlz_size(fastlz_size) / 1_000_000;
        if params.max_da_tx_size.is_some_and(|limit| da_size > limit) {
            counters.rejected[RejectReason::DaSizeLimit.ordinal()] += 1;
            counters.passed += 1;
            pool.keep_out(pick.sender);
            continue;
        }
        if params.max_da_block_size.is_some_and(|limit| da_bytes.saturating_add(da_size) > limit) {
            if tight {
                skip(pool, pick, RejectReason::DaSizeLimit, counters);
            }
            tight = true;
            continue;
        }
        let mut speculation: Option<Speculation> = None;
        match speculation_of.get(&pick.entry) {
            Some(position) if (*position as usize) < speculations.len() => {
                speculation = std::mem::replace(&mut speculations[*position as usize], None);
                stats.speculation.unfinished += speculation.is_none() as u32;
            }
            _ => {}
        }
        gate.begin();
        let mut verdict: Option<TxError> = None;
        let committed = match speculation {
            Some(speculation) => {
                if params.covered {
                    verdict = block_executor.refused(&speculation);
                }
                if verdict.is_some() {
                    false
                } else if !block_executor.holds(&speculation) {
                    stats.speculation.stale += 1;
                    false
                } else {
                    let applied = block_executor.apply(speculation);
                    stats.speculation.committed += applied as u32;
                    stats.speculation.stale += !applied as u32;
                    applied
                }
            }
            None => false,
        };
        match verdict {
            Some(error) => {
                let after_its_own = matches!(reason_for(error), RejectReason::NonceMismatch | RejectReason::InsufficientFunds) && pool.began(pick.sender);
                if after_its_own {
                    pool.defer(pick.sender);
                    stats.deferred += 1;
                    stats.speculation.stale += 1;
                } else {
                    turn_down(pool, pick, &tx, error, params, counters, stats);
                }
                continue;
            }
            None => {}
        }
        if !committed && params.covered {
            pool.defer(pick.sender);
            stats.deferred += 1;
            continue;
        }
        if !committed {
            gate.begin();
            match block_executor.execute_prepared(tx.raw.as_slice(), Some(&tx.sender), Some(&Prepared { size: fastlz_size, transfer: tx.transfer, leaf: None })) {
                Ok(()) => {}
                Err(error) => {
                    turn_down(pool, pick, &tx, error, params, counters, stats);
                    continue;
                }
            }
        }
        stats.executed += 1;
        match gate.veto() {
            Some(reason) => {
                if reason.is_permanent() {
                    let _ = pool.remove(&tx.hash, Cause::Invalid);
                }
                counters.rejected[reason.ordinal()] += 1;
                return Some((tx.hash, reason));
            }
            None => {}
        }
        let receipts = block_executor.receipts();
        let gas_used = receipts[receipts.len() - 1].gas_used;
        let tip = match effective_tip(&tx, params.base_fee) {
            Some(tip) => tip,
            None => U256::ZERO,
        };
        stats.fees.priority = stats.fees.priority.add(times_gas(tip, gas_used));
        stats.fees.base = stats.fees.base.add(times_gas(params.base_fee, gas_used));
        let l1_fee = l1fee::l1_data_fee_from_fastlz_size(info, tx.raw.as_slice(), fastlz_size);
        stats.fees.l1 = stats.fees.l1.add(U256::from_be_bytes(&l1_fee));
        if params.operator_fee_active {
            stats.fees.operator = stats.fees.operator.add(U256::from_u128(l1fee::operator_fee(info, gas_used, params.fork)));
        }
        *uncompressed += raw_len;
        *da_bytes += da_size;
        match tx.leaf {
            Some(leaf) => transactions_trie.push_hashed(leaf),
            None => transactions_trie.push(tx.raw.as_slice()),
        }
        pool.take(pick.sender);
        included.push(tx);
    }
    None
}

pub fn build<D: Database, N: NativeSet, G: CommitGate, R: RootHook, C: Clock, S: Source>(
    config: &ChainConfig,
    db: D,
    natives: &N,
    gate: &G,
    roots: &mut R,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    pool: &mut S,
    settings: &BuildSettings,
) -> BuildResult<D> {
    build_with(config, db, natives, gate, roots, clock, parent, attributes, pool, settings, &NoSpeculation)
}

pub fn build_with<D: Database, N: NativeSet, G: CommitGate, R: RootHook, C: Clock, P: Speculator<D, N>, S: Source>(
    config: &ChainConfig,
    db: D,
    natives: &N,
    gate: &G,
    roots: &mut R,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    pool: &mut S,
    settings: &BuildSettings,
    speculator: &P,
) -> BuildResult<D> {
    build_inclusion(config, db, natives, gate, roots, clock, parent, attributes, pool, settings, speculator, Inclusion::Exact)
}

pub fn build_inclusion<D: Database, N: NativeSet, G: CommitGate, R: RootHook, C: Clock, P: Speculator<D, N>, S: Source>(
    config: &ChainConfig,
    mut db: D,
    natives: &N,
    gate: &G,
    roots: &mut R,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    pool: &mut S,
    settings: &BuildSettings,
    speculator: &P,
    inclusion: Inclusion,
) -> BuildResult<D> {
    let mut stats = empty_stats();
    let fork = config.fork_at(attributes.timestamp);
    let spec = match executor::evm_spec_for(fork) {
        Some(spec) if fork.has(Feature::MinBaseFee) => spec,
        _ => return failed(Some(db), BuildError::UnsupportedFork, stats),
    };
    let parent_fields = HeaderFields {
        timestamp: parent.timestamp,
        gas_limit: parent.gas_limit,
        gas_used: parent.gas_used,
        base_fee_per_gas: parent.base_fee,
        blob_gas_used: parent.blob_gas_used,
        extra_data: parent.extra_data,
    };
    let base_fee = match config.next_base_fee(&parent_fields, attributes.timestamp) {
        Some(base_fee) => base_fee,
        None => return failed(Some(db), BuildError::ParentBaseFee, stats),
    };
    let extra_data = match chainspec::encode_jovian_extra_data(
        attributes.eip1559_denominator,
        attributes.eip1559_elasticity,
        config.base_fee_params(attributes.timestamp),
        attributes.min_base_fee,
    ) {
        Some(extra_data) => extra_data,
        None => return failed(Some(db), BuildError::Eip1559Params, stats),
    };
    let l1_info = sequencer_l1_info(attributes.sequencer_transactions);
    let base_fee_word = U256::from_u64(base_fee);
    let mut counters = Counters::new();
    let use_pool = !attributes.no_tx_pool;

    let plan_started = clock.nanos();
    let scene = scene_of(config, fork, spec, attributes.gas_limit, base_fee, parent.number + 1, settings);
    let pool = pool.open(&mut db, &scene, &mut counters);
    pool.rewind();
    pool.set_order(scene.by_arrival);
    if pool.law().base_fee != scene.law.base_fee {
        pool.set_base_fee(scene.law.base_fee);
    }
    let pre_started = clock.nanos();
    stats.stages.plan = pre_started - plan_started;

    let number = parent.number + 1;
    let block = BlockInput {
        number,
        timestamp: attributes.timestamp,
        gas_limit: attributes.gas_limit,
        base_fee: base_fee_word,
        coinbase: attributes.fee_recipient,
        prevrandao: attributes.prev_randao,
        parent_hash: parent.hash,
        parent_beacon_block_root: attributes.parent_beacon_block_root,
        transactions: attributes.sequencer_transactions,
        senders: Senders::Unknown,
    };
    let mut block_executor = match BlockExecutor::new(config, db, natives, &block, l1_info) {
        Ok(block_executor) => block_executor,
        Err(error) => return failed(None, BuildError::Executor(error), stats),
    };
    let mut uncompressed: u64 = 0;
    let mut transactions_trie = types::OrderedRoot::new();
    let mut sequencer_failure: Option<BuildError> = None;
    let mut index: usize = 0;
    while index < attributes.sequencer_transactions.len() {
        let raw = attributes.sequencer_transactions[index];
        gate.begin();
        match block_executor.execute(raw, None) {
            Ok(()) => {}
            Err(error) => {
                sequencer_failure = Some(BuildError::SequencerTransaction { index, error });
                break;
            }
        }
        match gate.veto() {
            Some(reason) => {
                sequencer_failure = Some(BuildError::SequencerVetoed { index, reason });
                break;
            }
            None => {}
        }
        uncompressed += raw.len() as u64;
        transactions_trie.push(raw);
        if use_pool && raw.len() != 0 && raw[0] == types::DEPOSIT_TX_TYPE {
            match types::decode(raw) {
                Ok(tx) => match pool.account(&tx.from) {
                    Some(account) => pool.shift(&tx.from, Account { nonce: account.nonce + 1, ..account }),
                    None => {}
                },
                Err(_) => {}
            }
        }
        index += 1;
    }
    match sequencer_failure {
        Some(error) => {
            let (_, db) = block_executor.finish();
            return failed(Some(db), error, stats);
        }
        None => {}
    }
    let sequencer_gas_used = block_executor.gas_used();
    let schedule_started = clock.nanos();
    stats.stages.pre = schedule_started - pre_started;

    let exec_started = clock.nanos();
    stats.stages.plan += exec_started - schedule_started;

    let gas_limit = match settings.gas_limit_cap {
        Some(cap) => {
            if cap < attributes.gas_limit {
                cap
            } else {
                attributes.gas_limit
            }
        }
        None => attributes.gas_limit,
    };
    let operator_fee_active = fork.has(Feature::OperatorFee);
    let da_footprint_active = fork.has(Feature::DaFootprint);
    let mut included: Vec<Arc<Vetted>> = Vec::new();
    let mut speculations: Vec<Option<Speculation>> = Vec::new();
    let mut speculation_of: HashMap<u32, u32> = HashMap::default();
    let budget = if use_pool { speculator.budget(gas_limit.saturating_sub(block_executor.gas_used())) } else { 0 };
    if budget != 0 {
        let planned = plan(pool, budget);
        let plan = worth_speculating(pool, planned, inclusion);
        if plan.len() != 0 {
            speculations = speculate(&mut block_executor, speculator, pool, plan.as_slice(), &mut stats, &mut speculation_of);
        }
        stats.stages.speculate = clock.nanos() - exec_started;
    }
    let params = FillParams {
        l1_info: &l1_info,
        gas_limit,
        da_footprint_active,
        operator_fee_active,
        fork,
        base_fee: base_fee_word,
        max_uncompressed_block_size: settings.max_uncompressed_block_size,
        max_da_tx_size: settings.max_da_tx_size,
        max_da_block_size: settings.max_da_block_size,
        covered: inclusion == Inclusion::Covered && use_pool,
    };
    let mut da_bytes: u64 = 0;
    let vetoed = if use_pool {
        fill(&mut block_executor, gate, pool, &params, &mut counters, &mut stats, &mut uncompressed, &mut da_bytes, &mut included, &mut transactions_trie, &mut speculations, &speculation_of)
    } else {
        None
    };
    absorb(&mut stats, &counters);
    stats.included = included.len() as u32;
    if use_pool {
        stats.unreached = (pool.len() as u32).saturating_sub(stats.included + counters.passed);
        stats.considered = stats.included + stats.rejected_total() + stats.unreached;
    }
    stats.pool_gas_used = block_executor.gas_used() - sequencer_gas_used;
    let seal_started = clock.nanos();
    stats.stages.exec = seal_started - exec_started;

    let sequencer_count = attributes.sequencer_transactions.len();
    let total = sequencer_count + included.len();
    let mut items: Vec<&[u8]> = Vec::with_capacity(total);
    let mut total_bytes: usize = 0;
    index = 0;
    while index < sequencer_count {
        items.push(attributes.sequencer_transactions[index]);
        total_bytes += attributes.sequencer_transactions[index].len();
        index += 1;
    }
    index = 0;
    while index < included.len() {
        let raw = included[index].raw.as_slice();
        items.push(raw);
        total_bytes += raw.len();
        index += 1;
    }
    let (output, db) = block_executor.finish();
    let finished = clock.nanos();
    stats.stages.seal_finish = finished - seal_started;
    match vetoed {
        Some((candidate, reason)) => {
            return BuildResult { db: Some(db), outcome: Outcome::Vetoed { candidate, reason }, stats };
        }
        None => {}
    }
    let root_started = clock.nanos();
    let transactions_root = transactions_trie.root_with(|index, out| out.extend_from_slice(items[index]));
    stats.stages.seal_transactions_root = clock.nanos() - root_started;
    let mut transaction_bytes: Vec<u8> = Vec::with_capacity(total_bytes);
    let mut transaction_spans: Vec<(usize, usize)> = Vec::with_capacity(total);
    index = 0;
    while index < items.len() {
        let item = items[index];
        transaction_spans.push((transaction_bytes.len(), item.len()));
        transaction_bytes.extend_from_slice(item);
        index += 1;
    }
    let sealed_roots = roots.roots(&output.state);
    let mut header = BuiltHeader {
        parent_hash: parent.hash,
        beneficiary: attributes.fee_recipient,
        state_root: [0u8; 32],
        transactions_root,
        receipts_root: output.receipts_root,
        logs_bloom: output.logs_bloom,
        number,
        gas_limit: attributes.gas_limit,
        gas_used: output.gas_used,
        timestamp: attributes.timestamp,
        extra_data,
        mix_hash: attributes.prev_randao,
        base_fee,
        withdrawals_root: [0u8; 32],
        blob_gas_used: output.blob_gas_used,
        parent_beacon_block_root: attributes.parent_beacon_block_root,
    };
    let hash = match sealed_roots {
        Some(sealed) => {
            header.state_root = sealed.state_root;
            header.withdrawals_root = sealed.withdrawals_root;
            Some(header.hash())
        }
        None => None,
    };
    let built = BuiltBlock {
        header,
        hash,
        transaction_bytes,
        transaction_spans,
        sequencer_count,
        included,
        da_bytes,
        receipts: output.receipts,
        receipts_trie: output.receipts_trie,
        transactions_trie,
        state: output.state,
    };
    stats.stages.seal = clock.nanos() - seal_started;
    BuildResult { db: Some(db), outcome: Outcome::Sealed(built), stats }
}

pub struct Continuation {
    pub header: BuiltHeader,
    pub transaction_bytes: Vec<u8>,
    pub transaction_spans: Vec<(usize, usize)>,
    pub sequencer_count: usize,
    pub fees: FeeTotals,
    da_bytes: u64,
    progress: Option<executor::Progress>,
    transactions_trie: types::OrderedRoot,
}

pub enum Extension {
    Extended { state: StateDiff, appended: usize },
    Failed(BuildError),
}

pub struct ExtendResult<D> {
    pub db: Option<D>,
    pub outcome: Extension,
    pub stats: BuildStats,
}

fn add_fees(total: &mut FeeTotals, more: &FeeTotals) {
    total.priority = total.priority.add(more.priority);
    total.base = total.base.add(more.base);
    total.l1 = total.l1.add(more.l1);
    total.operator = total.operator.add(more.operator);
}

impl Continuation {
    pub fn start(built: &mut BuiltBlock, fees: FeeTotals) -> Continuation {
        let receipts = std::mem::take(&mut built.receipts);
        let receipts_trie = std::mem::replace(&mut built.receipts_trie, types::OrderedRoot::new());
        let transactions_trie = std::mem::replace(&mut built.transactions_trie, types::OrderedRoot::new());
        let gas_used = built.header.gas_used;
        let da_footprint_used = match built.header.blob_gas_used {
            Some(used) => used,
            None => 0,
        };
        Continuation {
            header: built.header,
            transaction_bytes: built.transaction_bytes.clone(),
            transaction_spans: built.transaction_spans.clone(),
            sequencer_count: built.sequencer_count,
            fees,
            da_bytes: built.da_bytes,
            progress: Some(executor::Progress { receipts, receipts_trie, gas_used, da_footprint_used, logs_bloom: built.header.logs_bloom }),
            transactions_trie,
        }
    }

    pub fn receipts(&self) -> &[ExecutedReceipt] {
        match &self.progress {
            Some(progress) => progress.receipts.as_slice(),
            None => &[],
        }
    }

    pub fn transaction_count(&self) -> usize {
        self.transaction_spans.len()
    }
}

pub fn extend<D: Database, N: NativeSet, C: Clock, S: Source>(
    config: &ChainConfig,
    db: D,
    natives: &N,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    continuation: &mut Continuation,
    pool: &mut S,
    settings: &BuildSettings,
) -> ExtendResult<D> {
    extend_with(config, db, natives, clock, parent, attributes, continuation, pool, settings, &NoSpeculation, Inclusion::Exact)
}

pub fn extend_with<D: Database, N: NativeSet, C: Clock, P: Speculator<D, N>, S: Source>(
    config: &ChainConfig,
    mut db: D,
    natives: &N,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    continuation: &mut Continuation,
    pool: &mut S,
    settings: &BuildSettings,
    speculator: &P,
    inclusion: Inclusion,
) -> ExtendResult<D> {
    let mut stats = empty_stats();
    let fork = config.fork_at(attributes.timestamp);
    let spec = match executor::evm_spec_for(fork) {
        Some(spec) if fork.has(Feature::MinBaseFee) && !attributes.no_tx_pool => spec,
        _ => return ExtendResult { db: Some(db), outcome: Extension::Failed(BuildError::UnsupportedFork), stats },
    };
    let progress = match continuation.progress.take() {
        Some(progress) => progress,
        None => return ExtendResult { db: Some(db), outcome: Extension::Failed(BuildError::UnsupportedFork), stats },
    };
    let started = clock.nanos();
    let base_fee_word = U256::from_u64(continuation.header.base_fee);
    let l1_info = sequencer_l1_info(attributes.sequencer_transactions);
    let mut counters = Counters::new();
    let scene = scene_of(config, fork, spec, attributes.gas_limit, continuation.header.base_fee, parent.number + 1, settings);
    let pool = pool.reopen(&mut db, &scene, &mut counters);
    pool.set_order(scene.by_arrival);
    if pool.law().base_fee != scene.law.base_fee {
        pool.set_base_fee(scene.law.base_fee);
    }
    let _ = pool.resume();
    stats.stages.plan = clock.nanos() - started;
    let block = BlockInput {
        number: parent.number + 1,
        timestamp: attributes.timestamp,
        gas_limit: attributes.gas_limit,
        base_fee: base_fee_word,
        coinbase: attributes.fee_recipient,
        prevrandao: attributes.prev_randao,
        parent_hash: parent.hash,
        parent_beacon_block_root: attributes.parent_beacon_block_root,
        transactions: attributes.sequencer_transactions,
        senders: Senders::Unknown,
    };
    let mut block_executor = match BlockExecutor::resume(config, db, natives, &block, l1_info, progress) {
        Ok(block_executor) => block_executor,
        Err(error) => return ExtendResult { db: None, outcome: Extension::Failed(BuildError::Executor(error)), stats },
    };
    let gas_limit = match settings.gas_limit_cap {
        Some(cap) if cap < attributes.gas_limit => cap,
        _ => attributes.gas_limit,
    };
    let mut speculations: Vec<Option<Speculation>> = Vec::new();
    let mut speculation_of: HashMap<u32, u32> = HashMap::default();
    let budget = speculator.budget(gas_limit.saturating_sub(block_executor.gas_used()));
    if budget != 0 {
        let planned = plan(pool, budget);
        let plan = worth_speculating(pool, planned, inclusion);
        if plan.len() != 0 {
            speculations = speculate(&mut block_executor, speculator, pool, plan.as_slice(), &mut stats, &mut speculation_of);
        }
        stats.stages.speculate = clock.nanos() - started;
    }
    let params = FillParams {
        l1_info: &l1_info,
        gas_limit,
        da_footprint_active: fork.has(Feature::DaFootprint),
        operator_fee_active: fork.has(Feature::OperatorFee),
        fork,
        base_fee: base_fee_word,
        max_uncompressed_block_size: settings.max_uncompressed_block_size,
        max_da_tx_size: settings.max_da_tx_size,
        max_da_block_size: settings.max_da_block_size,
        covered: inclusion == Inclusion::Covered,
    };
    let mut uncompressed = continuation.transaction_bytes.len() as u64;
    let mut included: Vec<Arc<Vetted>> = Vec::new();
    let gas_before = block_executor.gas_used();
    let _ = fill(&mut block_executor, &OpenGate, pool, &params, &mut counters, &mut stats, &mut uncompressed, &mut continuation.da_bytes, &mut included, &mut continuation.transactions_trie, &mut speculations, &speculation_of);
    absorb(&mut stats, &counters);
    stats.included = included.len() as u32;
    stats.pool_gas_used = block_executor.gas_used() - gas_before;
    let executed = clock.nanos();
    stats.stages.exec = executed - started;
    let (state, progress, db) = block_executor.finish_delta();
    let mut index: usize = 0;
    while index < included.len() {
        let raw = included[index].raw.as_slice();
        continuation.transaction_spans.push((continuation.transaction_bytes.len(), raw.len()));
        continuation.transaction_bytes.extend_from_slice(raw);
        index += 1;
    }
    let Continuation { header, transactions_trie, transaction_bytes, transaction_spans, .. } = &mut *continuation;
    header.transactions_root = transactions_trie.root_with(|index, out| {
        let (at, len) = transaction_spans[index];
        out.extend_from_slice(&transaction_bytes[at..at + len]);
    });
    continuation.header.receipts_root = executor::receipts_root(&progress.receipts_trie, progress.receipts.as_slice());
    continuation.header.gas_used = progress.gas_used;
    continuation.header.logs_bloom = progress.logs_bloom;
    continuation.header.blob_gas_used = if fork.has(Feature::DaFootprint) {
        Some(progress.da_footprint_used)
    } else if fork.has(Feature::BlobHeader) {
        Some(0)
    } else {
        None
    };
    add_fees(&mut continuation.fees, &stats.fees);
    continuation.progress = Some(progress);
    stats.stages.seal = clock.nanos() - executed;
    ExtendResult { db: Some(db), outcome: Extension::Extended { state, appended: included.len() }, stats }
}
