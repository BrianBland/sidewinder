use std::sync::Arc;

use evm::Database;
use evm::NativeSet;
use evm::B256;
use executor::Base;
use executor::BlockExecutor;
use executor::BlockInput;
use executor::Senders;
use executor::Speculation;
use executor::TxError;
use executor::Verdict;
use keyed::HashMap;
use l1fee::L1BlockInfo;
use txpool::Account;
use txpool::Cause;
use txpool::Pick;
use txpool::Pool;
use txpool::Vetted;
use u256::U256;

use crate::build::Block;
use crate::build::Body;
use crate::build::BuildError;
use crate::build::BuildStats;
use crate::build::Built;
use crate::build::Proposal;
use crate::build::Site;
use crate::build::Speculate;
use crate::seal::BuiltHeader;

const MIN_TRANSACTION_GAS: u64 = 21_000;
const PLANNED_PERCENT: u64 = 1000;

pub(crate) struct Cursor<'a, D, N> {
    site: &'a Site<'a>,
    executor: BlockExecutor<'a, D, N>,
    header: BuiltHeader,
    body: Body,
    priority_fees: U256,
    da_bytes: u64,
    trie: types::OrderedRoot,
    stats: BuildStats,
}

pub(crate) fn input_of<'a>(site: &Site<'a>, base_fee: u64) -> BlockInput<'a> {
    let (parent, attributes) = (site.parent, site.attributes);
    BlockInput {
        number: parent.number + 1,
        timestamp: attributes.timestamp,
        gas_limit: attributes.gas_limit,
        base_fee: U256::from_u64(base_fee),
        coinbase: attributes.fee_recipient,
        prevrandao: attributes.prev_randao,
        parent_hash: parent.hash,
        parent_beacon_block_root: attributes.parent_beacon_block_root,
        transactions: attributes.sequencer_transactions,
        senders: Senders::Unknown,
    }
}

fn plan(pool: &mut Pool, gas_budget: u64) -> Vec<(u32, Arc<Vetted>)> {
    let mark = pool.mark();
    let mut plan = Vec::new();
    let mut gas: u64 = 0;
    while let Some(pick) = pool.best() {
        let Some(tx) = pool.tx(pick.entry) else { break };
        gas = gas.saturating_add(tx.gas_limit);
        if gas > gas_budget {
            break;
        }
        plan.push((pick.entry, tx.clone()));
        pool.take(pick.sender);
    }
    pool.rewind_to(mark);
    plan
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

fn da_size(fastlz_size: u32) -> u64 {
    l1fee::tx_estimated_size_fjord_from_fastlz_size(fastlz_size) / 1_000_000
}

pub(crate) fn follow_deposits(pool: &mut Pool, transactions: &[&[u8]]) {
    for raw in transactions.iter().filter(|raw| raw.first() == Some(&types::DEPOSIT_TX_TYPE)) {
        let Ok(tx) = types::decode(raw) else { continue };
        if let Some(account) = pool.account(&tx.from) {
            pool.shift(&tx.from, Account { nonce: account.nonce + 1, ..account });
        }
    }
}

impl<'a, D: Database, N: NativeSet> Cursor<'a, D, N> {
    pub(crate) fn begin(site: &'a Site<'a>, db: D, natives: &'a N) -> Result<Cursor<'a, D, N>, BuildError> {
        let (context, header) = site.rules()?;
        let executor = BlockExecutor::begin(context, db, natives, site.config, &input_of(site, header.base_fee));
        Ok(Cursor { site, executor, header, body: Body::default(), priority_fees: U256::ZERO, da_bytes: 0, trie: types::OrderedRoot::new(), stats: BuildStats::default() })
    }

    pub(crate) fn resume(site: &'a Site<'a>, db: D, natives: &'a N, block: Block) -> Result<Cursor<'a, D, N>, BuildError> {
        let (context, _) = site.rules()?;
        let Block { header, body, priority_fees, da_bytes, trie, progress } = block;
        Ok(Cursor { site, executor: BlockExecutor::open(context, db, natives, u64::MAX, progress), header, body, priority_fees, da_bytes, trie, stats: BuildStats::default() })
    }

    pub(crate) fn required(&mut self) -> Result<(), BuildError> {
        for (index, raw) in self.site.attributes.sequencer_transactions.iter().enumerate() {
            self.executor.execute(raw, None).map_err(|error| BuildError::SequencerTransaction { index, error })?;
            self.body.push(raw);
            self.trie.push(raw);
        }
        Ok(())
    }

    pub(crate) fn base_fee(&self) -> u128 {
        u128::from(self.header.base_fee)
    }

    fn gas_left(&self) -> u64 {
        self.site.attributes.gas_limit.saturating_sub(self.executor.gas_used())
    }

    fn guess(&mut self, pool: &mut Pool, speculate: Speculate) -> HashMap<u32, Option<Speculation>> {
        let plan = plan(pool, self.gas_left().saturating_mul(PLANNED_PERCENT) / 100);
        if plan.is_empty() {
            return HashMap::default();
        }
        let (transactions, senders): (Vec<&[u8]>, Vec<_>) = plan.iter().map(|(_, tx)| (tx.raw.as_slice(), tx.sender)).unzip();
        let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
        let writes = self.executor.overlay(&mut codes);
        let speculations = speculate(&Proposal { context: self.executor.context(), writes: &writes, codes: &codes, transactions: &transactions, senders: &senders });
        self.stats.planned = plan.len() as u32;
        plan.iter().map(|(entry, _)| *entry).zip(speculations).collect()
    }

    fn block_has_room(&self, info: &L1BlockInfo, fastlz_size: u32) -> bool {
        let footprint_left = self.site.attributes.gas_limit.saturating_sub(self.executor.da_footprint_used());
        l1fee::da_footprint_from_fastlz_size(fastlz_size, info.da_footprint_gas_scalar) <= footprint_left
            && self.site.data.block.is_none_or(|limit| self.da_bytes.saturating_add(da_size(fastlz_size)) <= limit)
    }

    fn turn_down(&mut self, pool: &mut Pool, info: &L1BlockInfo, pick: Pick, tx: &Vetted, error: TxError) {
        match error {
            TxError::NonceMismatch => {
                pool.pass(pick.sender);
                self.stats.doubted.push(tx.sender);
            }
            TxError::InsufficientFunds => {
                pool.pass(pick.sender);
                self.stats.doubted.push(tx.sender);
                let more = U256::from_be_bytes(&l1fee::tx_additional_cost(info, tx.raw.as_slice(), tx.gas_limit, self.executor.context().fork));
                let (cost, over) = tx.cost.overflowing_add(more);
                let _ = pool.reserve(&tx.hash, if over { U256::MAX } else { cost });
            }
            TxError::UnsupportedFork
            | TxError::GasLimitAboveBlockRemainder
            | TxError::DaFootprintAboveBlockRemainder
            | TxError::BlobGasAboveBlockRemainder
            | TxError::StateGasAboveBlockRemainder
            | TxError::FeeCapBelowBaseFee
            | TxError::BlobFeeBelowBaseFee
            | TxError::MissingL1Info
            | TxError::ImpossibleState
            | TxError::SystemCallWithoutCode
            | TxError::SystemCallFailed => pool.pass(pick.sender),
            TxError::Malformed
            | TxError::UnsupportedType
            | TxError::InvalidSignature
            | TxError::ChainIdMismatch
            | TxError::GasLimitAboveCap
            | TxError::TipAboveFeeCap
            | TxError::IntrinsicGasAboveLimit
            | TxError::IntrinsicGasAboveCap
            | TxError::FloorGasAboveLimit
            | TxError::InitcodeTooLarge
            | TxError::NonceOverflow
            | TxError::SenderHasCode
            | TxError::EmptyAuthorizationList
            | TxError::AuthorizationCreate
            | TxError::BlobCreate
            | TxError::NoBlobs
            | TxError::TooManyBlobs
            | TxError::BlobVersion => {
                let _ = pool.remove(&tx.hash, Cause::Invalid);
            }
        }
    }

    fn include(&mut self, pool: &mut Pool, pick: Pick, tx: &Vetted) {
        let tip = txpool::pay(tx.tip, tx.fee, self.base_fee());
        if let (Some(receipt), Some(tip)) = (self.executor.receipts().last(), tip) {
            self.priority_fees = self.priority_fees.add(U256::from_u128(tip).mul_u64(receipt.gas_used).0);
        }
        self.da_bytes += da_size(tx.size);
        self.body.push(tx.raw.as_slice());
        match tx.leaf {
            Some(leaf) => self.trie.push_hashed(leaf),
            None => self.trie.push(tx.raw.as_slice()),
        }
        self.stats.committed += 1;
        pool.take(pick.sender);
    }

    pub(crate) fn priced(&mut self, pool: &mut Pool, speculate: Speculate) {
        let Some(info) = self.executor.context().l1_info else { return };
        let mut guesses = self.guess(pool, speculate);
        let mut tight = false;
        while self.gas_left() >= MIN_TRANSACTION_GAS {
            let largest = if tight { largest_that(|size| self.block_has_room(&info, size)) } else { Some(u32::MAX) };
            let Some(largest) = largest else { break };
            let Some(pick) = pool.best_within(self.gas_left(), largest) else { break };
            let Some(tx) = pool.tx(pick.entry).cloned() else {
                pool.pass(pick.sender);
                continue;
            };
            if tx.gas_limit > self.gas_left() {
                pool.pass(pick.sender);
                continue;
            }
            if self.site.data.transaction.is_some_and(|limit| da_size(tx.size) > limit) {
                pool.keep_out(pick.sender);
                continue;
            }
            if !self.block_has_room(&info, tx.size) {
                if tight {
                    pool.pass(pick.sender);
                }
                tight = true;
                continue;
            }
            let speculation = match guesses.remove(&pick.entry) {
                Some(Some(speculation)) => speculation,
                missing => {
                    self.stats.unfinished += u32::from(missing.is_some());
                    pool.defer(pick.sender);
                    continue;
                }
            };
            match self.executor.verdict(&speculation, Base::Moved) {
                Verdict::Refused(error) => self.turn_down(pool, &info, pick, &tx, error),
                Verdict::Holds if self.executor.apply(speculation, Base::Moved) => self.include(pool, pick, &tx),
                Verdict::Holds | Verdict::Stale => {
                    self.stats.stale += 1;
                    pool.defer(pick.sender);
                }
            }
        }
    }

    pub(crate) fn seal(self) -> Built<D> {
        let Cursor { executor, mut header, body, priority_fees, da_bytes, trie, stats, .. } = self;
        header.blob_gas_used = executor.blob_gas_used();
        let (state, progress, db) = executor.finish_delta();
        header.transactions_root = trie.root_with(|index, out| out.extend_from_slice(body.transaction(index)));
        header.receipts_root = executor::receipts_root(&progress.receipts_trie, progress.receipts.as_slice());
        header.gas_used = progress.gas_used;
        header.logs_bloom = progress.logs_bloom;
        Built { db, block: Block { header, body, priority_fees, da_bytes, trie, progress }, state, stats }
    }
}
