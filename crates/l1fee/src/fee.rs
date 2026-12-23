use chainspec::Feature;
use chainspec::Fork;

use crate::info::L1BlockInfo;
use crate::info::L1InfoVersion;
use crate::wide::Wide;

pub const DEPOSIT_TX_TYPE: u8 = 0x7e;
pub const STANDARD_TOKEN_COST: u64 = 4;
pub const NON_ZERO_BYTE_MULTIPLIER_ISTANBUL: u64 = 4;
pub const NON_ZERO_BYTE_COST: u64 = 16;
pub const PRE_REGOLITH_SIGNATURE_BYTES: u64 = 68;
pub const OPERATOR_FEE_SCALAR_DECIMAL: u64 = 1000000;
pub const OPERATOR_FEE_JOVIAN_MULTIPLIER: u64 = 100;
pub const L1_COST_FASTLZ_COEF: u64 = 836500;
pub const L1_COST_INTERCEPT: u64 = 42585600;
pub const MIN_TX_SIZE_SCALED: u64 = 100000000;

const MILLION: u64 = 1000000;
const TRILLION: u64 = 1000000000000;

pub fn is_fee_exempt(raw_tx: &[u8]) -> bool {
    if raw_tx.len() == 0 {
        return true;
    }
    raw_tx[0] == DEPOSIT_TX_TYPE
}

pub fn tx_estimated_size_fjord_from_fastlz_size(fastlz_size: u32) -> u64 {
    let scaled = (fastlz_size as u64)
        .saturating_mul(L1_COST_FASTLZ_COEF)
        .saturating_sub(L1_COST_INTERCEPT);
    if scaled < MIN_TX_SIZE_SCALED {
        MIN_TX_SIZE_SCALED
    } else {
        scaled
    }
}

pub fn fastlz_size(raw_tx: &[u8]) -> u32 {
    fastlz::flz_compress_len(raw_tx)
}

pub fn tx_estimated_size_fjord(raw_tx: &[u8]) -> u64 {
    tx_estimated_size_fjord_from_fastlz_size(fastlz_size(raw_tx))
}

fn calldata_tokens(raw_tx: &[u8], fork: Fork) -> u64 {
    let mut tokens = 0u64;
    let mut index = 0;
    while index < raw_tx.len() {
        if raw_tx[index] == 0 {
            tokens += 1;
        } else {
            tokens += NON_ZERO_BYTE_MULTIPLIER_ISTANBUL;
        }
        index += 1;
    }
    if !fork.has(Feature::ActualL1SignatureBytes) {
        tokens += PRE_REGOLITH_SIGNATURE_BYTES * NON_ZERO_BYTE_MULTIPLIER_ISTANBUL;
    }
    tokens.saturating_mul(STANDARD_TOKEN_COST)
}

pub fn data_gas_from_fastlz_size(fastlz_size: u32) -> u64 {
    tx_estimated_size_fjord_from_fastlz_size(fastlz_size).saturating_mul(NON_ZERO_BYTE_COST) / MILLION
}

pub fn data_gas(raw_tx: &[u8], fork: Fork) -> u64 {
    if fork.has(Feature::FastLzL1Fees) {
        return data_gas_from_fastlz_size(fastlz::flz_compress_len(raw_tx));
    }
    calldata_tokens(raw_tx, fork)
}

fn overhead(info: &L1BlockInfo) -> Wide {
    Wide::from_be_bytes(&info.l1_fee_overhead)
}

fn base_fee_scalar(info: &L1BlockInfo) -> Wide {
    match info.version {
        L1InfoVersion::Bedrock => Wide::from_be_bytes(&info.l1_fee_scalar),
        _ => Wide::from_u64(info.base_fee_scalar as u64),
    }
}

fn fee_scaled(info: &L1BlockInfo) -> Wide {
    let calldata_cost_per_byte = Wide::from_be_bytes(&info.base_fee)
        .saturating_mul(Wide::from_u64(NON_ZERO_BYTE_COST))
        .saturating_mul(base_fee_scalar(info));
    let blob_cost_per_byte =
        Wide::from_be_bytes(&info.blob_base_fee).saturating_mul(Wide::from_u64(info.blob_base_fee_scalar as u64));
    calldata_cost_per_byte.saturating_add(blob_cost_per_byte)
}

pub fn l1_fee_scaled(info: &L1BlockInfo) -> [u8; 32] {
    fee_scaled(info).to_be_bytes()
}

fn bedrock_fee(info: &L1BlockInfo, raw_tx: &[u8], fork: Fork) -> Wide {
    Wide::from_u64(calldata_tokens(raw_tx, fork))
        .saturating_add(overhead(info))
        .saturating_mul(Wide::from_be_bytes(&info.base_fee))
        .saturating_mul(base_fee_scalar(info))
        .div_u64(MILLION)
}

fn ecotone_fee(info: &L1BlockInfo, raw_tx: &[u8], fork: Fork) -> Wide {
    if info.empty_ecotone_scalars {
        return bedrock_fee(info, raw_tx, fork);
    }
    fee_scaled(info)
        .saturating_mul(Wide::from_u64(calldata_tokens(raw_tx, fork)))
        .div_u64(MILLION * NON_ZERO_BYTE_COST)
}

fn fjord_fee(scaled: Wide, fastlz_size: u32) -> Wide {
    Wide::from_u64(tx_estimated_size_fjord_from_fastlz_size(fastlz_size))
        .saturating_mul(scaled)
        .div_u64(TRILLION)
}

fn data_fee(info: &L1BlockInfo, raw_tx: &[u8], fork: Fork) -> Wide {
    if is_fee_exempt(raw_tx) {
        return Wide::from_u64(0);
    }
    if fork.has(Feature::FastLzL1Fees) {
        let scaled = fee_scaled(info);
        if scaled.is_zero() {
            return Wide::from_u64(0);
        }
        return fjord_fee(scaled, fastlz::flz_compress_len(raw_tx));
    }
    if fork.has(Feature::BlobAwareL1Fees) {
        return ecotone_fee(info, raw_tx, fork);
    }
    bedrock_fee(info, raw_tx, fork)
}

pub fn l1_data_fee(info: &L1BlockInfo, raw_tx: &[u8], fork: Fork) -> [u8; 32] {
    data_fee(info, raw_tx, fork).to_be_bytes()
}

pub fn l1_data_fee_u128(info: &L1BlockInfo, raw_tx: &[u8], fork: Fork) -> u128 {
    data_fee(info, raw_tx, fork).to_u128_saturating()
}

pub fn l1_data_fee_from_fastlz_size(info: &L1BlockInfo, raw_tx: &[u8], fastlz_size: u32) -> [u8; 32] {
    if is_fee_exempt(raw_tx) {
        return [0u8; 32];
    }
    let scaled = fee_scaled(info);
    if scaled.is_zero() {
        return [0u8; 32];
    }
    fjord_fee(scaled, fastlz_size).to_be_bytes()
}

pub fn l1_gas_used(info: &L1BlockInfo, raw_tx: &[u8], fork: Fork) -> u128 {
    Wide::from_u64(data_gas(raw_tx, fork)).saturating_add(overhead(info)).to_u128_saturating()
}

pub fn operator_fee(info: &L1BlockInfo, gas: u64, fork: Fork) -> u128 {
    let product = (gas as u128) * (info.operator_fee_scalar as u128);
    let scaled = if fork.has(Feature::ScaledOperatorFees) {
        product * (OPERATOR_FEE_JOVIAN_MULTIPLIER as u128)
    } else {
        product / (OPERATOR_FEE_SCALAR_DECIMAL as u128)
    };
    scaled + (info.operator_fee_constant as u128)
}

pub fn operator_fee_charge(info: &L1BlockInfo, raw_tx: &[u8], gas_limit: u64, fork: Fork) -> u128 {
    if is_fee_exempt(raw_tx) {
        return 0;
    }
    operator_fee(info, gas_limit, fork)
}

pub fn operator_fee_refund(info: &L1BlockInfo, gas_limit: u64, gas_spent: u64, fork: Fork) -> u128 {
    if !fork.has(Feature::OperatorFee) {
        return 0;
    }
    operator_fee(info, gas_limit, fork).saturating_sub(operator_fee(info, gas_spent, fork))
}

pub fn tx_additional_cost(info: &L1BlockInfo, raw_tx: &[u8], gas_limit: u64, fork: Fork) -> [u8; 32] {
    let mut cost = data_fee(info, raw_tx, fork);
    if fork.has(Feature::OperatorFee) {
        cost = cost.saturating_add(Wide::from_u128(operator_fee_charge(info, raw_tx, gas_limit, fork)));
    }
    cost.to_be_bytes()
}

pub fn da_footprint_from_fastlz_size(fastlz_size: u32, da_footprint_gas_scalar: u16) -> u64 {
    (tx_estimated_size_fjord_from_fastlz_size(fastlz_size) / MILLION).saturating_mul(da_footprint_gas_scalar as u64)
}

pub fn da_footprint(raw_tx: &[u8], da_footprint_gas_scalar: u16) -> u64 {
    da_footprint_from_fastlz_size(fastlz::flz_compress_len(raw_tx), da_footprint_gas_scalar)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Toll {
    pub l1: u128,
    pub da_footprint: u64,
}

#[derive(Clone, Copy)]
pub struct Tariff {
    scaled: u128,
    footprint_scalar: u16,
}

impl Tariff {
    pub fn new(info: &L1BlockInfo, fork: Fork) -> Option<Tariff> {
        let scaled = fee_scaled(info).to_u128_saturating();
        if !fork.has(Feature::FastLzL1Fees) || scaled >= 1 << 72 {
            return None;
        }
        Some(Tariff { scaled, footprint_scalar: if fork.has(Feature::DaFootprint) { info.da_footprint_gas_scalar } else { 0 } })
    }

    pub fn toll(&self, size: u32) -> Toll {
        let l1 = tx_estimated_size_fjord_from_fastlz_size(size) as u128 * self.scaled / TRILLION as u128;
        Toll { l1, da_footprint: da_footprint_from_fastlz_size(size, self.footprint_scalar) }
    }
}
