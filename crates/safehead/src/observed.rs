use chainspec::ChainConfig;
use chainspec::Fork;
use derive::L2BlockRef;
use derive::PayloadAttributes;
use derive::SystemConfig;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Observed {
    pub block: L2BlockRef,
    pub config: SystemConfig,
    pub prev_randao: [u8; 32],
    pub fee_recipient: [u8; 20],
    pub gas_limit: u64,
    pub parent_beacon_block_root: Option<[u8; 32]>,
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
        let header = match types::decode_header(raw_header) {
            Ok(header) => header,
            Err(_) => return None,
        };
        let info = match types::decode(first_transaction) {
            Ok(tx) => tx,
            Err(_) => return None,
        };
        if !info.is_deposit() {
            return None;
        }
        let block = derive::l2_block_ref_from_l1_info(header.number, hash, &header.parent_hash, header.timestamp, info.input())?;
        let config = match SystemConfig::from_l2_block(cfg, info.input(), header.timestamp, header.gas_limit, header.extra_data) {
            Ok(config) => config,
            Err(_) => return None,
        };
        let mut extra_data: Vec<u8> = Vec::with_capacity(header.extra_data.len());
        extra_data.extend_from_slice(header.extra_data);
        Some(Observed {
            block: block,
            config: config,
            prev_randao: header.mix_hash,
            fee_recipient: header.beneficiary,
            gas_limit: header.gas_limit,
            parent_beacon_block_root: header.parent_beacon_block_root,
            transactions_root: header.transactions_root,
            extra_data: extra_data,
        })
    }
}

fn extra_data(cfg: &ChainConfig, attributes: &PayloadAttributes) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let params = match attributes.eip1559_params {
        Some(params) => params,
        None => return Some(out),
    };
    let denominator = u32::from_be_bytes([params[0], params[1], params[2], params[3]]);
    let elasticity = u32::from_be_bytes([params[4], params[5], params[6], params[7]]);
    let defaults = cfg.base_fee_params(attributes.timestamp);
    match attributes.min_base_fee {
        Some(min_base_fee) => {
            let bytes = chainspec::encode_jovian_extra_data(denominator, elasticity, defaults, min_base_fee)?;
            out.extend_from_slice(bytes.as_slice());
        }
        None => {
            let bytes = chainspec::encode_holocene_extra_data(denominator, elasticity, defaults)?;
            out.extend_from_slice(bytes.as_slice());
        }
    }
    Some(out)
}

fn transactions_root(transactions: &[Vec<u8>]) -> [u8; 32] {
    let mut leaves: Vec<&[u8]> = Vec::with_capacity(transactions.len());
    let mut index: usize = 0;
    while index < transactions.len() {
        leaves.push(transactions[index].as_slice());
        index += 1;
    }
    types::ordered_trie_root(leaves.as_slice())
}

pub fn difference(cfg: &ChainConfig, block: &Observed, parent: &L2BlockRef, attributes: &PayloadAttributes) -> Option<Field> {
    if block.block.parent_hash != parent.hash || parent.number.checked_add(1) != Some(block.block.number) {
        return Some(Field::Parent);
    }
    if block.block.timestamp != attributes.timestamp {
        return Some(Field::Timestamp);
    }
    if block.prev_randao != attributes.prev_randao {
        return Some(Field::PrevRandao);
    }
    if block.fee_recipient != attributes.suggested_fee_recipient {
        return Some(Field::FeeRecipient);
    }
    if cfg.is_active(Fork::Ecotone, attributes.timestamp) && block.parent_beacon_block_root != attributes.parent_beacon_block_root {
        return Some(Field::BeaconRoot);
    }
    if block.gas_limit != attributes.gas_limit {
        return Some(Field::GasLimit);
    }
    match extra_data(cfg, attributes) {
        Some(expected) => {
            if expected != block.extra_data {
                return Some(Field::ExtraData);
            }
        }
        None => return Some(Field::ExtraData),
    }
    if transactions_root(attributes.transactions.as_slice()) != block.transactions_root {
        return Some(Field::Transactions);
    }
    None
}
