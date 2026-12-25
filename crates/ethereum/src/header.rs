use chainspec::BlobParams;
use chainspec::EthereumConfig;
use chainspec::EthereumFork;
use evm::BlockEnv;
use evm::Spec;
use executor::BlockContext;
use executor::GAS_PER_BLOB;
use types::Header;
use u256::U256;

use crate::block::EthBlock;
use crate::block::LARGEST_BLOCK;
use crate::fault::BlockError;
use crate::fees::blob_base_fee;
use crate::fees::next_base_fee;
use crate::fees::next_excess_blob_gas;

pub(crate) const LEAST_GAS_LIMIT: u64 = 5_000;
pub(crate) const GAS_LIMIT_STEP: u64 = 1_024;
const LONGEST_EXTRA_DATA: usize = 32;
pub(crate) const NO_OMMERS: [u8; 32] = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a,
    0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rules {
    pub chain_id: u64,
    pub fork: EthereumFork,
    pub spec: Spec,
    pub blobs: BlobParams,
    pub deposit_contract: [u8; 20],
}

impl Rules {
    pub fn at(config: &EthereumConfig, time: u64) -> Result<Rules, BlockError> {
        let fork = config.fork_at(time);
        let spec = match fork {
            EthereumFork::Prague => Spec::prague(),
            EthereumFork::Osaka => Spec::osaka(),
            EthereumFork::Amsterdam => Spec::amsterdam(),
            _ => return Err(BlockError::UnsupportedFork),
        };
        match config.blobs_at(time) {
            Some(blobs) => Ok(Rules { chain_id: config.chain_id, fork, spec, blobs, deposit_contract: config.deposit_contract }),
            None => Err(BlockError::UnsupportedFork),
        }
    }

    pub fn has_list(&self) -> bool {
        self.fork == EthereumFork::Amsterdam
    }

    pub fn most_blob_gas(&self) -> u64 {
        self.blobs.max * GAS_PER_BLOB
    }

    pub fn context(&self, header: &Header) -> BlockContext {
        BlockContext::ethereum(
            self.chain_id,
            self.spec,
            BlockEnv {
                number: header.number,
                coinbase: header.beneficiary,
                timestamp: header.timestamp,
                gas_limit: header.gas_limit,
                basefee: header.base_fee.unwrap_or(U256::ZERO),
                prevrandao: header.mix_hash,
                blob_basefee: blob_base_fee(header.excess_blob_gas.unwrap_or(0), self.blobs.fraction),
                slot_number: header.slot_number.unwrap_or(0),
            },
        )
    }
}

fn shape_holds(rules: &Rules, header: &Header) -> bool {
    header.base_fee.is_some()
        && header.withdrawals_root.is_some()
        && header.blob_gas_used.is_some()
        && header.excess_blob_gas.is_some()
        && header.parent_beacon_block_root.is_some()
        && header.requests_hash.is_some()
        && header.block_access_list_hash.is_some() == rules.has_list()
        && header.slot_number.is_some() == rules.has_list()
}

pub fn check_header(config: &EthereumConfig, parent: &Header, parent_hash: &[u8; 32], header: &Header) -> Result<Rules, BlockError> {
    let rules = Rules::at(config, header.timestamp)?;
    if !shape_holds(&rules, header) {
        return Err(BlockError::Shape);
    }
    if header.parent_hash != *parent_hash {
        return Err(BlockError::ParentHash);
    }
    if header.timestamp <= parent.timestamp {
        return Err(BlockError::Timestamp);
    }
    if parent.number.checked_add(1) != Some(header.number) {
        return Err(BlockError::Number);
    }
    let reach = parent.gas_limit / GAS_LIMIT_STEP;
    let moved = header.gas_limit.max(parent.gas_limit) - header.gas_limit.min(parent.gas_limit);
    if header.gas_limit < LEAST_GAS_LIMIT || moved >= reach {
        return Err(BlockError::GasLimit);
    }
    if header.gas_used > header.gas_limit {
        return Err(BlockError::GasAboveLimit);
    }
    if next_base_fee(parent) != header.base_fee {
        return Err(BlockError::BaseFee);
    }
    if header.extra_data.len() > LONGEST_EXTRA_DATA {
        return Err(BlockError::ExtraData);
    }
    if !header.difficulty.is_zero() {
        return Err(BlockError::Difficulty);
    }
    if header.nonce != [0u8; 8] {
        return Err(BlockError::Nonce);
    }
    if header.ommers_hash != NO_OMMERS {
        return Err(BlockError::Ommers);
    }
    let reserve = rules.fork >= EthereumFork::Osaka;
    if header.excess_blob_gas != Some(next_excess_blob_gas(parent, &rules.blobs, reserve)) {
        return Err(BlockError::ExcessBlobGas);
    }
    if header.blob_gas_used.is_some_and(|used| used > rules.most_blob_gas()) {
        return Err(BlockError::BlobGasUsed);
    }
    Ok(rules)
}

pub fn check_body(rules: &Rules, block: &EthBlock) -> Result<(), BlockError> {
    if rules.fork >= EthereumFork::Osaka && block.size > LARGEST_BLOCK {
        return Err(BlockError::TooLarge);
    }
    if block.ommers != 0 {
        return Err(BlockError::Ommers);
    }
    if block.header.transactions_root != block.transactions_root() {
        return Err(BlockError::TransactionsRoot);
    }
    if block.header.withdrawals_root != Some(block.withdrawals_root()) {
        return Err(BlockError::WithdrawalsRoot);
    }
    Ok(())
}
