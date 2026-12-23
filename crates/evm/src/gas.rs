use u256::U256;

use crate::journal::SstoreState;
use crate::types::Spec;

pub const WARM_ACCESS: u64 = 100;
pub const COLD_ACCOUNT_ACCESS: u64 = 2600;
pub const COLD_SLOAD: u64 = 2100;
pub const SSTORE_SET: u64 = 20000;
pub const SSTORE_RESET: u64 = 2900;
pub const SSTORE_CLEARS_REFUND: i64 = 4800;
pub const SSTORE_SENTRY: u64 = 2300;
pub const CALL_VALUE: u64 = 9000;
pub const CALL_STIPEND: u64 = 2300;
pub const NEW_ACCOUNT: u64 = 25000;
pub const KECCAK_WORD: u64 = 6;
pub const COPY_WORD: u64 = 3;
pub const LOG_DATA_BYTE: u64 = 8;
pub const EXP_BYTE: u64 = 50;
pub const INITCODE_WORD: u64 = 2;
pub const CODE_DEPOSIT_BYTE: u64 = 200;
pub const TX_BASE: u64 = 21000;
pub const TX_CREATE: u64 = 32000;
pub const TX_ACCESS_LIST_ADDRESS: u64 = 2400;
pub const TX_ACCESS_LIST_SLOT: u64 = 1900;
pub const TX_TOKEN: u64 = 4;
pub const TX_FLOOR_TOKEN: u64 = 10;
pub const AUTH_EMPTY_ACCOUNT: u64 = 25000;
pub const AUTH_BASE: u64 = 12500;
pub const MEMORY_LIMIT: u64 = 0x1_0000_0000;

pub fn memory_cost(words: u64) -> u64 {
    words * 3 + words * words / 512
}

pub fn word_count(len: u64) -> u64 {
    (len + 31) / 32
}

#[inline(always)]
pub fn sstore_cost(state: &SstoreState, value: U256) -> u64 {
    let base = if value == state.present {
        WARM_ACCESS
    } else if state.original == state.present {
        if state.original.is_zero() {
            SSTORE_SET
        } else {
            SSTORE_RESET
        }
    } else {
        WARM_ACCESS
    };
    if state.cold {
        base + COLD_SLOAD
    } else {
        base
    }
}

#[inline(always)]
pub fn sstore_refund(state: &SstoreState, value: U256) -> i64 {
    if value == state.present {
        return 0;
    }
    if state.original == state.present {
        if !state.original.is_zero() && value.is_zero() {
            return SSTORE_CLEARS_REFUND;
        }
        return 0;
    }
    let mut refund: i64 = 0;
    if !state.original.is_zero() {
        if state.present.is_zero() {
            refund -= SSTORE_CLEARS_REFUND;
        } else if value.is_zero() {
            refund += SSTORE_CLEARS_REFUND;
        }
    }
    if value == state.original {
        if state.original.is_zero() {
            refund += (SSTORE_SET - WARM_ACCESS) as i64;
        } else {
            refund += (SSTORE_RESET - WARM_ACCESS) as i64;
        }
    }
    refund
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IntrinsicGas {
    pub standard: u64,
    pub floor: u64,
}

pub fn intrinsic_gas(
    spec: &Spec,
    input: &[u8],
    is_create: bool,
    access_list_addresses: u64,
    access_list_slots: u64,
    authorizations: u64,
) -> IntrinsicGas {
    let mut zero_bytes: u64 = 0;
    let mut index: usize = 0;
    while index < input.len() {
        if input[index] == 0 {
            zero_bytes += 1;
        }
        index += 1;
    }
    let nonzero_bytes = (input.len() as u64) - zero_bytes;
    let tokens = zero_bytes + nonzero_bytes * 4;
    let mut standard = TX_BASE + tokens * TX_TOKEN;
    if is_create {
        standard += TX_CREATE;
        if spec.eip3860_initcode {
            standard += word_count(input.len() as u64) * INITCODE_WORD;
        }
    }
    standard += access_list_addresses * TX_ACCESS_LIST_ADDRESS;
    standard += access_list_slots * TX_ACCESS_LIST_SLOT;
    if spec.eip7702_delegation {
        standard += authorizations * AUTH_EMPTY_ACCOUNT;
    }
    let floor = if spec.eip7623_calldata_floor { TX_BASE + tokens * TX_FLOOR_TOKEN } else { 0 };
    IntrinsicGas { standard, floor }
}
