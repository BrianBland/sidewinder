use chainspec::ChainConfig;
use chainspec::Fork;

use crate::deposits::encode_deposit_tx;
use crate::deposits::l1_info_deposit_source_hash;
use crate::deposits::DepositTx;
use crate::sysconfig::SystemConfig;
use crate::sysconfig::DEFAULT_DA_FOOTPRINT_GAS_SCALAR;
use crate::sysconfig::ECOTONE_SCALAR_VERSION;

pub const L1_INFO_PRE_REGOLITH_GAS: u64 = 150_000_000;
pub const BLOB_GASPRICE_UPDATE_FRACTION_CANCUN: u128 = 3_338_477;
pub const BLOB_GASPRICE_UPDATE_FRACTION_PRAGUE: u128 = 5_007_716;
pub const BLOB_GASPRICE_UPDATE_FRACTION_BPO1: u128 = 8_346_193;
pub const BLOB_GASPRICE_UPDATE_FRACTION_BPO2: u128 = 11_684_671;
pub const MIN_BLOB_GASPRICE: u128 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct L1BlobSchedule {
    pub prague_timestamp: Option<u64>,
    pub osaka_timestamp: Option<u64>,
    pub bpo1_timestamp: Option<u64>,
    pub bpo2_timestamp: Option<u64>,
}

pub const ETHEREUM_MAINNET_BLOB_SCHEDULE: L1BlobSchedule = L1BlobSchedule {
    prague_timestamp: Some(1_746_612_311),
    osaka_timestamp: Some(1_764_798_551),
    bpo1_timestamp: Some(1_765_290_071),
    bpo2_timestamp: Some(1_767_747_671),
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct L1Header {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    pub base_fee: u64,
    pub excess_blob_gas: Option<u64>,
    pub mix_hash: [u8; 32],
    pub parent_beacon_block_root: Option<[u8; 32]>,
}

fn reached(activation: Option<u64>, timestamp: u64) -> bool {
    match activation {
        Some(start) => timestamp >= start,
        None => false,
    }
}

pub fn blob_update_fraction(cfg: &ChainConfig, schedule: &L1BlobSchedule, l1_timestamp: u64) -> u128 {
    if reached(schedule.bpo2_timestamp, l1_timestamp) {
        return BLOB_GASPRICE_UPDATE_FRACTION_BPO2;
    }
    if reached(schedule.bpo1_timestamp, l1_timestamp) {
        return BLOB_GASPRICE_UPDATE_FRACTION_BPO1;
    }
    if reached(schedule.osaka_timestamp, l1_timestamp) {
        return BLOB_GASPRICE_UPDATE_FRACTION_PRAGUE;
    }
    if reached(schedule.prague_timestamp, l1_timestamp) {
        let corrected = match cfg.pectra_blob_schedule_timestamp {
            Some(start) => l1_timestamp >= start,
            None => true,
        };
        if corrected {
            return BLOB_GASPRICE_UPDATE_FRACTION_PRAGUE;
        }
    }
    BLOB_GASPRICE_UPDATE_FRACTION_CANCUN
}

pub fn fake_exponential(factor: u128, numerator: u128, denominator: u128) -> u128 {
    if denominator == 0 {
        return 0;
    }
    let mut index = 1u128;
    let mut output = 0u128;
    let mut accumulator = match factor.checked_mul(denominator) {
        Some(value) => value,
        None => return 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffffu128,
    };
    while accumulator > 0 {
        output = match output.checked_add(accumulator) {
            Some(value) => value,
            None => return 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffffu128,
        };
        let scaled = match accumulator.checked_mul(numerator) {
            Some(value) => value,
            None => return 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffffu128,
        };
        accumulator = scaled / (denominator * index);
        index += 1;
    }
    output / denominator
}

pub fn l1_blob_base_fee(cfg: &ChainConfig, schedule: &L1BlobSchedule, header: &L1Header) -> u128 {
    match header.excess_blob_gas {
        Some(excess) => fake_exponential(MIN_BLOB_GASPRICE, excess as u128, blob_update_fraction(cfg, schedule, header.timestamp)),
        None => 1,
    }
}

fn put_word_u64(out: &mut Vec<u8>, value: u64) {
    let mut index = 0;
    while index < 24 {
        out.push(0);
        index += 1;
    }
    out.extend_from_slice(value.to_be_bytes().as_slice());
}

fn put_word_u128(out: &mut Vec<u8>, value: u128) {
    let mut index = 0;
    while index < 16 {
        out.push(0);
        index += 1;
    }
    out.extend_from_slice(value.to_be_bytes().as_slice());
}

fn put_word_address(out: &mut Vec<u8>, address: &[u8; 20]) {
    let mut index = 0;
    while index < 12 {
        out.push(0);
        index += 1;
    }
    out.extend_from_slice(address.as_slice());
}

pub fn encode_l1_info_calldata(
    cfg: &ChainConfig,
    schedule: &L1BlobSchedule,
    system_config: &SystemConfig,
    sequence_number: u64,
    header: &L1Header,
    l2_parent_timestamp: u64,
    l2_timestamp: u64,
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(l1fee::BEDROCK_CALLDATA_LEN);
    if !cfg.is_active(Fork::Ecotone, l2_timestamp) || cfg.is_activation_block(Fork::Ecotone, l2_timestamp, l2_parent_timestamp) {
        out.extend_from_slice(l1fee::BEDROCK_SELECTOR.as_slice());
        put_word_u64(&mut out, header.number);
        put_word_u64(&mut out, header.timestamp);
        put_word_u64(&mut out, header.base_fee);
        out.extend_from_slice(header.hash.as_slice());
        put_word_u64(&mut out, sequence_number);
        put_word_address(&mut out, &system_config.batcher_address);
        out.extend_from_slice(system_config.overhead.as_slice());
        out.extend_from_slice(system_config.scalar.as_slice());
        return out;
    }
    let scalar = &system_config.scalar;
    let blob_base_fee_scalar = if scalar[0] == ECOTONE_SCALAR_VERSION {
        u32::from_be_bytes([scalar[24], scalar[25], scalar[26], scalar[27]])
    } else {
        0
    };
    let base_fee_scalar = u32::from_be_bytes([scalar[28], scalar[29], scalar[30], scalar[31]]);
    let jovian = cfg.is_active(Fork::Jovian, l2_timestamp) && !cfg.is_activation_block(Fork::Jovian, l2_timestamp, l2_parent_timestamp);
    let isthmus = cfg.is_active(Fork::Isthmus, l2_timestamp) && !cfg.is_activation_block(Fork::Isthmus, l2_timestamp, l2_parent_timestamp);
    if jovian {
        out.extend_from_slice(l1fee::JOVIAN_SELECTOR.as_slice());
    } else if isthmus {
        out.extend_from_slice(l1fee::ISTHMUS_SELECTOR.as_slice());
    } else {
        out.extend_from_slice(l1fee::ECOTONE_SELECTOR.as_slice());
    }
    out.extend_from_slice(base_fee_scalar.to_be_bytes().as_slice());
    out.extend_from_slice(blob_base_fee_scalar.to_be_bytes().as_slice());
    out.extend_from_slice(sequence_number.to_be_bytes().as_slice());
    out.extend_from_slice(header.timestamp.to_be_bytes().as_slice());
    out.extend_from_slice(header.number.to_be_bytes().as_slice());
    put_word_u64(&mut out, header.base_fee);
    put_word_u128(&mut out, l1_blob_base_fee(cfg, schedule, header));
    out.extend_from_slice(header.hash.as_slice());
    put_word_address(&mut out, &system_config.batcher_address);
    if jovian || isthmus {
        let operator_fee_scalar = match system_config.operator_fee_scalar {
            Some(value) => value,
            None => 0,
        };
        let operator_fee_constant = match system_config.operator_fee_constant {
            Some(value) => value,
            None => 0,
        };
        out.extend_from_slice(operator_fee_scalar.to_be_bytes().as_slice());
        out.extend_from_slice(operator_fee_constant.to_be_bytes().as_slice());
    }
    if jovian {
        let footprint = match system_config.da_footprint_gas_scalar {
            Some(0) => DEFAULT_DA_FOOTPRINT_GAS_SCALAR,
            Some(value) => value,
            None => DEFAULT_DA_FOOTPRINT_GAS_SCALAR,
        };
        out.extend_from_slice(footprint.to_be_bytes().as_slice());
    }
    out
}

pub fn l1_info_deposit_tx(cfg: &ChainConfig, calldata: &[u8], l1_block_hash: &[u8; 32], sequence_number: u64, l2_timestamp: u64) -> Vec<u8> {
    let regolith = cfg.is_active(Fork::Regolith, l2_timestamp);
    let tx = DepositTx {
        source_hash: l1_info_deposit_source_hash(l1_block_hash, sequence_number),
        from: cfg.depositor_account,
        to: Some(chainspec::L1_BLOCK_INFO),
        mint: 0,
        value: [0u8; 32],
        gas_limit: if regolith { chainspec::REGOLITH_SYSTEM_TX_GAS } else { L1_INFO_PRE_REGOLITH_GAS },
        is_system_transaction: !regolith,
        input: calldata,
    };
    encode_deposit_tx(&tx)
}
