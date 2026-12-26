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

use crate::pool::effective_tip;
use crate::pool::Pool;
use crate::pool::ScanContext;
use crate::pool::ScanCounters;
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
    pub included: Vec<u32>,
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
    Vetoed { candidate: u32, reason: RejectReason },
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

fn absorb(stats: &mut BuildStats, counters: &ScanCounters) {
    stats.rejected = counters.rejected;
    stats.not_visible = counters.not_visible;
    stats.considered = counters.considered;
}


fn worth_speculating(pool: &Pool, mut plan: Vec<u32>, inclusion: Inclusion) -> Vec<u32> {
    if inclusion == Inclusion::Exact {
        plan.retain(|id| pool.candidate(*id).gas_limit > MIN_TRANSACTION_GAS);
    }
    plan
}

struct FillParams<'c> {
    context: &'c ScanContext,
    l1_info: &'c Option<L1BlockInfo>,
    gas_limit: u64,
    da_footprint_active: bool,
    operator_fee_active: bool,
    fork: chainspec::Fork,
    base_fee: U256,
    max_uncompressed_block_size: Option<u64>,
    covered: bool,
}

fn fill<D: Database, N: NativeSet, G: CommitGate>(
    block_executor: &mut BlockExecutor<'_, D, N>,
    gate: &G,
    pool: &mut Pool,
    params: &FillParams,
    counters: &mut ScanCounters,
    stats: &mut BuildStats,
    uncompressed: &mut u64,
    included: &mut Vec<u32>,
    transactions_trie: &mut types::OrderedRoot,
    speculations: &mut Vec<Option<Speculation>>,
    speculation_of: &[u32],
) -> Option<(u32, RejectReason)> {
    loop {
        if params.gas_limit.saturating_sub(block_executor.gas_used()) < MIN_TRANSACTION_GAS {
            break;
        }
        let head = match pool.pop_head(params.context.by_tip) {
            Some(head) => head,
            None => break,
        };
        let chain = head.chain as usize;
        let id = head.candidate;
        let gas_remaining = params.gas_limit - block_executor.gas_used();
        if pool.candidate(id).gas_limit > gas_remaining {
            pool.reject_head(chain, RejectReason::BlockGasLimit, params.context, counters);
            continue;
        }
        let info = match params.l1_info {
            Some(info) => info,
            None => {
                pool.reject_head(chain, RejectReason::Unexecutable, params.context, counters);
                continue;
            }
        };
        let fastlz_size = pool.candidate(id).fastlz_size;
        if params.da_footprint_active {
            let footprint = l1fee::da_footprint_from_fastlz_size(fastlz_size, info.da_footprint_gas_scalar);
            if footprint > params.gas_limit.saturating_sub(block_executor.da_footprint_used()) {
                pool.reject_head(chain, RejectReason::DaFootprintLimit, params.context, counters);
                continue;
            }
        }
        let raw_len = pool.candidate(id).raw_len as u64;
        match params.max_uncompressed_block_size {
            Some(limit) => {
                if uncompressed.saturating_add(raw_len) > limit {
                    pool.reject_head(chain, RejectReason::UncompressedSizeLimit, params.context, counters);
                    continue;
                }
            }
            None => {}
        }
        let sender = pool.candidate(id).sender;
        let mut speculation: Option<Speculation> = None;
        if (id as usize) < speculation_of.len() {
            let position = speculation_of[id as usize] as usize;
            if position < speculations.len() {
                speculation = std::mem::replace(&mut speculations[position], None);
                stats.speculation.unfinished += speculation.is_none() as u32;
            }
        }
        gate.begin();
        let committed = match speculation {
            Some(speculation) => {
                let applied = block_executor.commit(speculation);
                if applied {
                    stats.speculation.committed += 1;
                } else {
                    stats.speculation.stale += 1;
                }
                applied
            }
            None => false,
        };
        if !committed && params.covered {
            pool.deferred.push(head.chain);
            stats.deferred += 1;
            continue;
        }
        if !committed {
            gate.begin();
            match block_executor.execute_prepared(pool.raw(id), Some(&sender), Some(&Prepared { size: fastlz_size, transfer: pool.candidate(id).transfer, leaf: None })) {
                Ok(()) => {}
                Err(error) => {
                    pool.reject_head(chain, reason_for(error), params.context, counters);
                    continue;
                }
            }
        }
        stats.executed += 1;
        match gate.veto() {
            Some(reason) => {
                let hash = pool.candidate(id).hash;
                pool.rejections_mut().insert(&hash, reason);
                counters.rejected[reason.ordinal()] += 1;
                return Some((id, reason));
            }
            None => {}
        }
        let receipts = block_executor.receipts();
        let gas_used = receipts[receipts.len() - 1].gas_used;
        let tip = match effective_tip(pool.candidate(id), params.base_fee) {
            Some(tip) => tip,
            None => U256::ZERO,
        };
        stats.fees.priority = stats.fees.priority.add(times_gas(tip, gas_used));
        stats.fees.base = stats.fees.base.add(times_gas(params.base_fee, gas_used));
        let l1_fee = l1fee::l1_data_fee_from_fastlz_size(info, pool.raw(id), fastlz_size);
        stats.fees.l1 = stats.fees.l1.add(U256::from_be_bytes(&l1_fee));
        if params.operator_fee_active {
            stats.fees.operator = stats.fees.operator.add(U256::from_u128(l1fee::operator_fee(info, gas_used, params.fork)));
        }
        *uncompressed += raw_len;
        included.push(id);
        match pool.candidate(id).leaf {
            Some(leaf) => transactions_trie.push_hashed(leaf),
            None => transactions_trie.push(pool.raw(id)),
        }
        pool.expected[chain] = pool.candidate(id).nonce + 1;
        pool.cursor[chain] += 1;
        pool.schedule(chain, params.context, counters);
    }
    None
}

pub fn build<D: Database, N: NativeSet, G: CommitGate, R: RootHook, C: Clock>(
    config: &ChainConfig,
    db: D,
    natives: &N,
    gate: &G,
    roots: &mut R,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    pool: &mut Pool,
    settings: &BuildSettings,
) -> BuildResult<D> {
    build_with(config, db, natives, gate, roots, clock, parent, attributes, pool, settings, &NoSpeculation)
}

pub fn build_with<D: Database, N: NativeSet, G: CommitGate, R: RootHook, C: Clock, P: Speculator<D, N>>(
    config: &ChainConfig,
    db: D,
    natives: &N,
    gate: &G,
    roots: &mut R,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    pool: &mut Pool,
    settings: &BuildSettings,
    speculator: &P,
) -> BuildResult<D> {
    build_inclusion(config, db, natives, gate, roots, clock, parent, attributes, pool, settings, speculator, Inclusion::Exact)
}

pub fn build_inclusion<D: Database, N: NativeSet, G: CommitGate, R: RootHook, C: Clock, P: Speculator<D, N>>(
    config: &ChainConfig,
    mut db: D,
    natives: &N,
    gate: &G,
    roots: &mut R,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    pool: &mut Pool,
    settings: &BuildSettings,
    speculator: &P,
    inclusion: Inclusion,
) -> BuildResult<D> {
    let mut stats = empty_stats();
    let fork = config.fork_at(attributes.timestamp);
    if executor::evm_spec_for(fork).is_none() || !fork.has(Feature::MinBaseFee) {
        return failed(Some(db), BuildError::UnsupportedFork, stats);
    }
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
    let by_tip = settings.order == PlanOrder::TipDescending;
    let context = ScanContext {
        visible_until: settings.visible_until,
        base_fee: base_fee_word,
        chain_id: config.chain_id,
        gas_limit_cap: if fork.has(Feature::TransactionGasLimitCap) { Some(TX_GAS_LIMIT_CAP) } else { None },
        by_tip,
    };
    let mut counters = ScanCounters { rejected: [0u32; REJECT_REASON_COUNT], not_visible: 0, considered: 0 };
    let use_pool = !attributes.no_tx_pool;

    let plan_started = clock.nanos();
    pool.reset_scan();
    if use_pool {
        let mut chain: usize = 0;
        while chain < pool.chain_count() {
            let sender = pool.chain(chain).sender;
            pool.expected[chain] = match db.basic(&sender) {
                Some(info) => info.nonce,
                None => 0,
            };
            chain += 1;
        }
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
        if use_pool {
            match types::decode(raw) {
                Ok(tx) => {
                    if tx.is_deposit() {
                        match pool.chain_index(&tx.from) {
                            Some(chain) => {
                                pool.expected[chain as usize] += 1;
                            }
                            None => {}
                        }
                    }
                }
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

    if use_pool {
        let mut chain: usize = 0;
        while chain < pool.chain_count() {
            pool.schedule(chain, &context, &mut counters);
            chain += 1;
        }
    }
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
    let mut included: Vec<u32> = Vec::new();
    let mut speculations: Vec<Option<Speculation>> = Vec::new();
    let mut speculation_of: Vec<u32> = Vec::new();
    let budget = if use_pool { speculator.budget(gas_limit.saturating_sub(block_executor.gas_used())) } else { 0 };
    if budget != 0 {
        let plan = worth_speculating(pool, pool.plan(&context, budget), inclusion);
        if plan.len() != 0 {
            let mut raws: Vec<&[u8]> = Vec::with_capacity(plan.len());
            let mut senders: Vec<Address> = Vec::with_capacity(plan.len());
            speculation_of.resize(pool.len(), 0xffff_ffff);
            let mut at: usize = 0;
            while at < plan.len() {
                raws.push(pool.raw(plan[at]));
                senders.push(pool.candidate(plan[at]).sender);
                speculation_of[plan[at] as usize] = at as u32;
                at += 1;
            }
            stats.speculation.planned = plan.len() as u32;
            speculations =
                speculator.speculate(&mut block_executor, raws.as_slice(), senders.as_slice(), &mut stats.speculation);
        }
        stats.stages.speculate = clock.nanos() - exec_started;
    }
    let params = FillParams {
        context: &context,
        l1_info: &l1_info,
        gas_limit,
        da_footprint_active,
        operator_fee_active,
        fork,
        base_fee: base_fee_word,
        max_uncompressed_block_size: settings.max_uncompressed_block_size,
        covered: inclusion == Inclusion::Covered && use_pool,
    };
    let vetoed = fill(&mut block_executor, gate, pool, &params, &mut counters, &mut stats, &mut uncompressed, &mut included, &mut transactions_trie, &mut speculations, speculation_of.as_slice());
    loop {
        let head = match pool.pop_head(by_tip) {
            Some(head) => head,
            None => break,
        };
        let (visible, hidden) = pool.count_tail(head.chain as usize, &context);
        stats.unreached += visible;
        counters.considered += visible - 1;
        counters.not_visible += hidden;
    }
    pool.mark_scanned();
    absorb(&mut stats, &counters);
    stats.included = included.len() as u32;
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
        let raw = pool.raw(included[index]);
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

pub fn extend<D: Database, N: NativeSet, C: Clock>(
    config: &ChainConfig,
    db: D,
    natives: &N,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    continuation: &mut Continuation,
    pool: &mut Pool,
    settings: &BuildSettings,
) -> ExtendResult<D> {
    extend_with(config, db, natives, clock, parent, attributes, continuation, pool, settings, &NoSpeculation, Inclusion::Exact)
}

pub fn extend_with<D: Database, N: NativeSet, C: Clock, P: Speculator<D, N>>(
    config: &ChainConfig,
    mut db: D,
    natives: &N,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    continuation: &mut Continuation,
    pool: &mut Pool,
    settings: &BuildSettings,
    speculator: &P,
    inclusion: Inclusion,
) -> ExtendResult<D> {
    let mut stats = empty_stats();
    let fork = config.fork_at(attributes.timestamp);
    if executor::evm_spec_for(fork).is_none() || !fork.has(Feature::MinBaseFee) || attributes.no_tx_pool {
        return ExtendResult { db: Some(db), outcome: Extension::Failed(BuildError::UnsupportedFork), stats };
    }
    let progress = match continuation.progress.take() {
        Some(progress) => progress,
        None => return ExtendResult { db: Some(db), outcome: Extension::Failed(BuildError::UnsupportedFork), stats },
    };
    let started = clock.nanos();
    let base_fee_word = U256::from_u64(continuation.header.base_fee);
    let l1_info = sequencer_l1_info(attributes.sequencer_transactions);
    let context = ScanContext {
        visible_until: settings.visible_until,
        base_fee: base_fee_word,
        chain_id: config.chain_id,
        gas_limit_cap: if fork.has(Feature::TransactionGasLimitCap) { Some(TX_GAS_LIMIT_CAP) } else { None },
        by_tip: settings.order == PlanOrder::TipDescending,
    };
    let mut counters = ScanCounters { rejected: [0u32; REJECT_REASON_COUNT], not_visible: 0, considered: 0 };
    let touched = pool.reopen();
    let mut index: usize = 0;
    while index < touched.len() {
        let chain = touched[index] as usize;
        let sender = pool.chain(chain).sender;
        let nonce = match db.basic(&sender) {
            Some(info) => info.nonce,
            None => 0,
        };
        pool.resume_chain(chain, nonce);
        pool.schedule(chain, &context, &mut counters);
        index += 1;
    }
    pool.mark_scanned();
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
    let mut speculation_of: Vec<u32> = Vec::new();
    let budget = speculator.budget(gas_limit.saturating_sub(block_executor.gas_used()));
    if budget != 0 {
        let plan = worth_speculating(pool, pool.plan(&context, budget), inclusion);
        if plan.len() != 0 {
            let mut raws: Vec<&[u8]> = Vec::with_capacity(plan.len());
            let mut senders: Vec<Address> = Vec::with_capacity(plan.len());
            speculation_of.resize(pool.len(), 0xffff_ffff);
            let mut at: usize = 0;
            while at < plan.len() {
                raws.push(pool.raw(plan[at]));
                senders.push(pool.candidate(plan[at]).sender);
                speculation_of[plan[at] as usize] = at as u32;
                at += 1;
            }
            stats.speculation.planned = plan.len() as u32;
            speculations = speculator.speculate(&mut block_executor, raws.as_slice(), senders.as_slice(), &mut stats.speculation);
        }
        stats.stages.speculate = clock.nanos() - started;
    }
    let params = FillParams {
        context: &context,
        l1_info: &l1_info,
        gas_limit,
        da_footprint_active: fork.has(Feature::DaFootprint),
        operator_fee_active: fork.has(Feature::OperatorFee),
        fork,
        base_fee: base_fee_word,
        max_uncompressed_block_size: settings.max_uncompressed_block_size,
        covered: inclusion == Inclusion::Covered,
    };
    let mut uncompressed = continuation.transaction_bytes.len() as u64;
    let mut included: Vec<u32> = Vec::new();
    let gas_before = block_executor.gas_used();
    let _ = fill(&mut block_executor, &OpenGate, pool, &params, &mut counters, &mut stats, &mut uncompressed, &mut included, &mut continuation.transactions_trie, &mut speculations, speculation_of.as_slice());
    absorb(&mut stats, &counters);
    stats.included = included.len() as u32;
    stats.pool_gas_used = block_executor.gas_used() - gas_before;
    let executed = clock.nanos();
    stats.stages.exec = executed - started;
    let (state, progress, db) = block_executor.finish_delta();
    index = 0;
    while index < included.len() {
        let raw = pool.raw(included[index]);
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
