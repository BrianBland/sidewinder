use chainspec::ChainConfig;
use chainspec::Feature;
use chainspec::HeaderFields;
use evm::Address;
use evm::Database;
use evm::NativeSet;
use evm::StateDiff;
use evm::B256;
use executor::AccountWrite;
use executor::BlockContext;
use executor::ExecutedReceipt;
use executor::Speculation;
use executor::TxError;
use txpool::Pool;
use u256::U256;

use crate::cursor::follow_deposits;
use crate::cursor::input_of;
use crate::cursor::Cursor;
use crate::seal::BuiltHeader;

pub struct Proposal<'a> {
    pub context: &'a BlockContext,
    pub writes: &'a [AccountWrite],
    pub codes: &'a [(B256, Vec<u8>)],
    pub transactions: &'a [&'a [u8]],
    pub senders: &'a [Address],
}

pub type Speculate<'a> = &'a mut dyn FnMut(&Proposal) -> Vec<Option<Speculation>>;

pub struct Site<'a> {
    pub config: &'a ChainConfig,
    pub parent: &'a ParentHeader<'a>,
    pub attributes: &'a PayloadAttributes<'a>,
    pub data: DataLimits,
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
}

#[derive(Clone, Copy, Default)]
pub struct DataLimits {
    pub transaction: Option<u64>,
    pub block: Option<u64>,
}

#[derive(Default)]
pub struct BuildStats {
    pub planned: u32,
    pub committed: u32,
    pub stale: u32,
    pub unfinished: u32,
    pub doubted: Vec<Address>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BuildError {
    UnsupportedFork,
    ParentBaseFee,
    Eip1559Params,
    Executor(TxError),
    SequencerTransaction { index: usize, error: TxError },
}

#[derive(Default)]
pub struct Body {
    pub bytes: Vec<u8>,
    pub spans: Vec<(usize, usize)>,
}

impl Body {
    pub fn count(&self) -> usize {
        self.spans.len()
    }

    pub fn transactions(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.count()).map(|index| self.transaction(index))
    }

    pub fn push(&mut self, raw: &[u8]) {
        self.spans.push((self.bytes.len(), raw.len()));
        self.bytes.extend_from_slice(raw);
    }

    pub fn transaction(&self, index: usize) -> &[u8] {
        let (at, len) = self.spans[index];
        &self.bytes[at..at + len]
    }
}

pub struct Block {
    pub header: BuiltHeader,
    pub body: Body,
    pub priority_fees: U256,
    pub(crate) da_bytes: u64,
    pub(crate) trie: types::OrderedRoot,
    pub progress: executor::Progress,
}

impl Block {
    pub fn receipts(&self) -> &[ExecutedReceipt] {
        self.progress.receipts.as_slice()
    }
}

pub struct Built<D> {
    pub db: D,
    pub block: Block,
    pub state: StateDiff,
    pub stats: BuildStats,
}

impl Site<'_> {
    pub(crate) fn rules(&self) -> Result<(BlockContext, BuiltHeader), BuildError> {
        let (config, parent, attributes) = (self.config, self.parent, self.attributes);
        if !config.fork_at(attributes.timestamp).has(Feature::MinBaseFee) {
            return Err(BuildError::UnsupportedFork);
        }
        let parent_fields = HeaderFields {
            timestamp: parent.timestamp,
            gas_limit: parent.gas_limit,
            gas_used: parent.gas_used,
            base_fee_per_gas: parent.base_fee,
            blob_gas_used: parent.blob_gas_used,
            extra_data: parent.extra_data,
        };
        let base_fee = config.next_base_fee(&parent_fields, attributes.timestamp).ok_or(BuildError::ParentBaseFee)?;
        let params = config.base_fee_params(attributes.timestamp);
        let extra_data = chainspec::encode_jovian_extra_data(attributes.eip1559_denominator, attributes.eip1559_elasticity, params, attributes.min_base_fee)
            .ok_or(BuildError::Eip1559Params)?;
        let l1_info = executor::l1_info_from_first_transaction(attributes.sequencer_transactions);
        let context = executor::block_context(config, &input_of(self, base_fee), l1_info).map_err(BuildError::Executor)?;
        let header = BuiltHeader {
            parent_hash: parent.hash,
            beneficiary: attributes.fee_recipient,
            state_root: [0u8; 32],
            transactions_root: [0u8; 32],
            receipts_root: [0u8; 32],
            logs_bloom: [0u8; 256],
            number: parent.number + 1,
            gas_limit: attributes.gas_limit,
            gas_used: 0,
            timestamp: attributes.timestamp,
            extra_data,
            mix_hash: attributes.prev_randao,
            base_fee,
            withdrawals_root: [0u8; 32],
            blob_gas_used: None,
            parent_beacon_block_root: attributes.parent_beacon_block_root,
        };
        Ok((context, header))
    }
}

pub fn derive<D: Database, N: NativeSet>(site: &Site, db: D, natives: &N) -> Result<Built<D>, BuildError> {
    let mut cursor = Cursor::begin(site, db, natives)?;
    cursor.required()?;
    Ok(cursor.seal())
}

pub fn build<D: Database, N: NativeSet>(site: &Site, db: D, natives: &N, pool: &mut Pool, speculate: Speculate) -> Result<Built<D>, BuildError> {
    let mut cursor = Cursor::begin(site, db, natives)?;
    cursor.required()?;
    pool.rewind();
    pool.set_base_fee(cursor.base_fee());
    follow_deposits(pool, site.attributes.sequencer_transactions);
    cursor.priced(pool, speculate);
    Ok(cursor.seal())
}

pub fn extend<D: Database, N: NativeSet>(site: &Site, db: D, natives: &N, block: Block, pool: &mut Pool, speculate: Speculate) -> Result<Built<D>, BuildError> {
    let mut cursor = Cursor::resume(site, db, natives, block)?;
    pool.set_base_fee(cursor.base_fee());
    pool.resume();
    cursor.priced(pool, speculate);
    Ok(cursor.seal())
}
