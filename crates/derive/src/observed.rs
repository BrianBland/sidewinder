use chainspec::ChainConfig;
use chainspec::Fork;

use crate::attributes::PayloadAttributes;
use crate::sysconfig::SystemConfig;
use crate::validity::l2_block_ref_from_l1_info;
use crate::validity::L2BlockRef;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Observed {
    pub block: L2BlockRef,
    pub config: SystemConfig,
    pub prev_randao: [u8; 32],
    pub fee_recipient: [u8; 20],
    pub parent_beacon_block_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub extra_data: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    Parent,
    Timestamp,
    PrevRandao,
    FeeRecipient,
    BeaconRoot,
    GasLimit,
    ExtraData,
    Transactions,
}

impl Observed {
    pub fn new(cfg: &ChainConfig, hash: &[u8; 32], raw_header: &[u8], first_transaction: &[u8]) -> Option<Observed> {
        let header = types::decode_header(raw_header).ok()?;
        let info = types::decode(first_transaction).ok()?;
        if !info.is_deposit() || !cfg.is_active(Fork::Denim, header.timestamp) {
            return None;
        }
        Some(Observed {
            block: l2_block_ref_from_l1_info(header.number, hash, &header.parent_hash, header.timestamp, info.input())?,
            config: SystemConfig::from_l2_block(info.input(), header.gas_limit, header.extra_data).ok()?,
            prev_randao: header.mix_hash,
            fee_recipient: header.beneficiary,
            parent_beacon_block_root: header.parent_beacon_block_root?,
            transactions_root: header.transactions_root,
            extra_data: header.extra_data.to_vec(),
        })
    }
}

fn extra_data_agrees(cfg: &ChainConfig, block: &Observed, attributes: &PayloadAttributes) -> bool {
    let config = &attributes.system_config;
    let defaults = cfg.base_fee_params(attributes.timestamp);
    match chainspec::encode_jovian_extra_data(config.eip1559_denominator, config.eip1559_elasticity, defaults, config.min_base_fee) {
        Some(due) => block.extra_data.as_slice() == due.as_slice(),
        None => false,
    }
}

fn transactions_root(transactions: &[Vec<u8>]) -> [u8; 32] {
    let mut leaves: Vec<&[u8]> = Vec::with_capacity(transactions.len());
    for transaction in transactions.iter() {
        leaves.push(transaction.as_slice());
    }
    types::ordered_trie_root(leaves.as_slice())
}

pub fn difference(cfg: &ChainConfig, block: &Observed, parent: &L2BlockRef, attributes: &PayloadAttributes) -> Option<Field> {
    if block.block.parent_hash != parent.hash || parent.number.checked_add(1) != Some(block.block.number) {
        Some(Field::Parent)
    } else if block.block.timestamp != attributes.timestamp {
        Some(Field::Timestamp)
    } else if block.prev_randao != attributes.prev_randao {
        Some(Field::PrevRandao)
    } else if block.fee_recipient != cfg.sequencer_fee_vault {
        Some(Field::FeeRecipient)
    } else if block.parent_beacon_block_root != attributes.parent_beacon_block_root {
        Some(Field::BeaconRoot)
    } else if block.config.gas_limit != attributes.system_config.gas_limit {
        Some(Field::GasLimit)
    } else if !extra_data_agrees(cfg, block, attributes) {
        Some(Field::ExtraData)
    } else if transactions_root(attributes.transactions.as_slice()) != block.transactions_root {
        Some(Field::Transactions)
    } else {
        None
    }
}
