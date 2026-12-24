use chainspec::ChainConfig;
use chainspec::Fork;

use crate::config::l2_block_timestamp_parts;
use crate::deposits::base_time_deposit_source_hash;
use crate::deposits::derive_deposits;
use crate::deposits::encode_deposit_tx;
use crate::deposits::DepositError;
use crate::deposits::DepositTx;
use crate::l1info::encode_l1_info_calldata;
use crate::l1info::l1_info_deposit_tx;
use crate::l1info::L1BlobSchedule;
use crate::l1info::L1Header;
use crate::sysconfig::collect_config_update_logs;
use crate::sysconfig::ConfigUpdateLog;
use crate::sysconfig::SystemConfig;
use crate::upgrades::upgrade_txs;
use crate::validity::L1BlockRef;
use crate::validity::L2BlockRef;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct L1Epoch {
    pub header: L1Header,
    pub deposits: Result<Vec<Vec<u8>>, DepositError>,
    pub config_logs: Vec<ConfigUpdateLog>,
}

impl L1Epoch {
    pub fn from_receipts<'a>(cfg: &ChainConfig, header: L1Header, receipts: &[types::Receipt<'a>]) -> L1Epoch {
        L1Epoch {
            header: header,
            deposits: derive_deposits(&header.hash, receipts, &cfg.deposit_contract_address),
            config_logs: collect_config_update_logs(receipts, &cfg.system_config_address),
        }
    }

    pub fn block_ref(&self) -> L1BlockRef {
        L1BlockRef {
            number: self.header.number,
            hash: self.header.hash,
            parent_hash: self.header.parent_hash,
            timestamp: self.header.timestamp,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PayloadAttributes {
    pub timestamp: u64,
    pub timestamp_millis_part: u16,
    pub prev_randao: [u8; 32],
    pub suggested_fee_recipient: [u8; 20],
    pub parent_beacon_block_root: Option<[u8; 32]>,
    pub withdrawals: bool,
    pub transactions: Vec<Vec<u8>>,
    pub no_tx_pool: bool,
    pub gas_limit: u64,
    pub eip1559_params: Option<[u8; 8]>,
    pub min_base_fee: Option<u64>,
    pub l1_origin_number: u64,
    pub l1_origin_hash: [u8; 32],
    pub sequence_number: u64,
    pub system_config: SystemConfig,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AttributesError {
    BlockMismatchEpochReset,
    BlockMismatch,
    BrokenTimeInvariant,
    DepositDecode(DepositError),
    BaseTimeUpdate,
}

pub fn base_time_deposit_tx(cfg: &ChainConfig, l2_block_number: u64, timestamp_millis_part: u16) -> Option<Vec<u8>> {
    let calldata = match chainspec::encode_base_time_calldata(timestamp_millis_part) {
        Some(calldata) => calldata,
        None => return None,
    };
    Some(encode_deposit_tx(&DepositTx {
        source_hash: base_time_deposit_source_hash(l2_block_number),
        from: cfg.depositor_account,
        to: Some(cfg.base_time),
        mint: 0,
        value: [0u8; 32],
        gas_limit: chainspec::REGOLITH_SYSTEM_TX_GAS,
        is_system_transaction: false,
        input: calldata.as_slice(),
    }))
}

pub fn base_time_holds(cfg: &ChainConfig, l2_block_number: u64, transactions: &[&[u8]]) -> bool {
    let schedule = match cfg.denim_schedule() {
        Some(schedule) => schedule,
        None => return true,
    };
    if l2_block_number == schedule.genesis_block_number || !schedule.is_subsecond_active_at_block(l2_block_number) {
        return true;
    }
    let (_, millis) = schedule.timestamp_parts_for_block(l2_block_number);
    match (transactions.get(1), base_time_deposit_tx(cfg, l2_block_number, millis)) {
        (Some(given), Some(due)) => *given == due.as_slice(),
        _ => false,
    }
}

pub fn prepare_payload_attributes(
    cfg: &ChainConfig,
    schedule: &L1BlobSchedule,
    parent: &L2BlockRef,
    parent_system_config: &SystemConfig,
    epoch: &L1Epoch,
) -> Result<PayloadAttributes, AttributesError> {
    let header = &epoch.header;
    let target_number = parent.number + 1;
    let (target_time, target_millis) = l2_block_timestamp_parts(cfg, target_number);
    let mut system_config = *parent_system_config;
    let mut deposits: Vec<Vec<u8>> = Vec::new();
    let sequence_number;
    if parent.l1_origin_number != header.number {
        if parent.l1_origin_hash != header.parent_hash {
            return Err(AttributesError::BlockMismatchEpochReset);
        }
        match &epoch.deposits {
            Ok(list) => {
                let mut index = 0;
                while index < list.len() {
                    deposits.push(list[index].clone());
                    index += 1;
                }
            }
            Err(error) => return Err(AttributesError::DepositDecode(*error)),
        }
        system_config.apply_update_logs(epoch.config_logs.as_slice(), cfg.is_active(Fork::Ecotone, header.timestamp));
        sequence_number = 0;
    } else if parent.l1_origin_hash != header.hash {
        return Err(AttributesError::BlockMismatch);
    } else {
        sequence_number = parent.sequence_number + 1;
    }
    if target_time < header.timestamp {
        return Err(AttributesError::BrokenTimeInvariant);
    }
    if cfg.is_activation_block(Fork::Denim, target_time, parent.timestamp) {
        system_config.gas_limit = chainspec::denim_scaled_gas_limit(system_config.gas_limit);
        system_config.eip1559_denominator = match system_config.eip1559_denominator {
            Some(denominator) => Some(chainspec::denim_scaled_denominator(denominator)),
            None => None,
        };
    }
    let calldata = encode_l1_info_calldata(cfg, schedule, &system_config, sequence_number, header, parent.timestamp, target_time);
    let mut transactions: Vec<Vec<u8>> = Vec::with_capacity(2 + deposits.len());
    transactions.push(l1_info_deposit_tx(cfg, calldata.as_slice(), &header.hash, sequence_number, target_time));
    if cfg.is_active(Fork::Denim, target_time) {
        match base_time_deposit_tx(cfg, target_number, target_millis) {
            Some(tx) => transactions.push(tx),
            None => return Err(AttributesError::BaseTimeUpdate),
        }
    }
    let mut index = 0;
    while index < deposits.len() {
        transactions.push(deposits[index].clone());
        index += 1;
    }
    let upgrades = upgrade_txs(cfg, target_time, parent.timestamp);
    index = 0;
    while index < upgrades.len() {
        transactions.push(upgrades[index].clone());
        index += 1;
    }
    let parent_beacon_block_root = if cfg.is_active(Fork::Ecotone, target_time) {
        match header.parent_beacon_block_root {
            Some(root) => Some(root),
            None => Some([0u8; 32]),
        }
    } else {
        None
    };
    let min_base_fee = if cfg.is_active(Fork::Jovian, target_time) {
        match system_config.min_base_fee {
            Some(value) => Some(value),
            None => Some(0),
        }
    } else {
        None
    };
    Ok(PayloadAttributes {
        timestamp: target_time,
        timestamp_millis_part: target_millis,
        prev_randao: header.mix_hash,
        suggested_fee_recipient: cfg.sequencer_fee_vault,
        parent_beacon_block_root: parent_beacon_block_root,
        withdrawals: cfg.is_active(Fork::Canyon, target_time),
        transactions: transactions,
        no_tx_pool: true,
        gas_limit: system_config.gas_limit,
        eip1559_params: system_config.eip1559_params(cfg, parent.timestamp, target_time),
        min_base_fee: min_base_fee,
        l1_origin_number: header.number,
        l1_origin_hash: header.hash,
        sequence_number: sequence_number,
        system_config: system_config,
    })
}
