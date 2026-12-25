use chainspec::calc_next_block_base_fee;
use chainspec::BaseFeeParams;
use chainspec::BlobParams;
use executor::GAS_PER_BLOB;
use types::Header;
use u256::U256;

const BASE_FEE_PARAMS: BaseFeeParams = BaseFeeParams { max_change_denominator: 8, elasticity_multiplier: 2 };
const BLOB_BASE_COST: u64 = 1 << 13;
const STEEPEST: u64 = 100;

pub fn next_base_fee(parent: &Header) -> Option<U256> {
    let fee = parent.base_fee?;
    if U256::from_u64(u64::MAX / 2).lt(fee) {
        return None;
    }
    Some(U256::from_u64(calc_next_block_base_fee(parent.gas_used, parent.gas_limit, fee.low_u64(), BASE_FEE_PARAMS)))
}

pub fn blob_base_fee(excess: u64, fraction: u64) -> U256 {
    if fraction == 0 || excess / fraction >= STEEPEST {
        return U256::MAX;
    }
    let numerator = U256::from_u64(excess);
    let mut sum = U256::ZERO;
    let mut term = U256::from_u64(fraction);
    let mut step: u64 = 1;
    while !term.is_zero() {
        sum = sum.add(term);
        term = term.mul(numerator).div(U256::from_u128(fraction as u128 * step as u128));
        step += 1;
    }
    sum.div(U256::from_u64(fraction))
}

pub fn next_excess_blob_gas(parent: &Header, params: &BlobParams, reserve: bool) -> u64 {
    let excess = parent.excess_blob_gas.unwrap_or(0);
    let used = parent.blob_gas_used.unwrap_or(0);
    let target = params.target * GAS_PER_BLOB;
    let sum = excess.saturating_add(used);
    if sum < target {
        return 0;
    }
    if reserve {
        let blob_price = blob_base_fee(excess, params.fraction).mul_full(U256::from_u64(GAS_PER_BLOB));
        let floor = parent.base_fee.unwrap_or(U256::ZERO).mul_full(U256::from_u64(BLOB_BASE_COST));
        if exceeds(&floor, &blob_price) {
            let share = used as u128 * (params.max - params.target) as u128 / params.max as u128;
            return excess.saturating_add(share as u64);
        }
    }
    sum - target
}

fn exceeds(left: &u256::U512, right: &u256::U512) -> bool {
    let mut limb: usize = 8;
    while limb > 0 {
        limb -= 1;
        if left.0[limb] != right.0[limb] {
            return left.0[limb] > right.0[limb];
        }
    }
    false
}
