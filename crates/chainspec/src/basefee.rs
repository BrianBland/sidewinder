use crate::config::ChainConfig;
use crate::fork::Fork;

pub const HOLOCENE_EXTRA_DATA_LEN: usize = 9;
pub const HOLOCENE_EXTRA_DATA_VERSION: u8 = 0;
pub const JOVIAN_EXTRA_DATA_LEN: usize = 17;
pub const JOVIAN_EXTRA_DATA_VERSION: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BaseFeeParams {
    pub max_change_denominator: u64,
    pub elasticity_multiplier: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Eip1559Params {
    pub elasticity: u32,
    pub denominator: u32,
    pub min_base_fee: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ExtraDataError {
    InvalidLength,
    InvalidVersion(u8),
    InvalidParams,
}

#[derive(Clone, Copy)]
pub struct HeaderFields<'a> {
    pub timestamp: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub base_fee_per_gas: Option<u64>,
    pub blob_gas_used: Option<u64>,
    pub extra_data: &'a [u8],
}

fn load_u32(data: &[u8], at: usize) -> u32 {
    ((data[at] as u32) << 24) | ((data[at + 1] as u32) << 16) | ((data[at + 2] as u32) << 8) | (data[at + 3] as u32)
}

fn load_u64(data: &[u8], at: usize) -> u64 {
    ((load_u32(data, at) as u64) << 32) | (load_u32(data, at + 4) as u64)
}

pub fn decode_holocene_extra_data(extra_data: &[u8]) -> Result<Eip1559Params, ExtraDataError> {
    if extra_data.len() != HOLOCENE_EXTRA_DATA_LEN {
        return Err(ExtraDataError::InvalidLength);
    }
    if extra_data[0] != HOLOCENE_EXTRA_DATA_VERSION {
        return Err(ExtraDataError::InvalidVersion(extra_data[0]));
    }
    Ok(Eip1559Params {
        elasticity: load_u32(extra_data, 5),
        denominator: load_u32(extra_data, 1),
        min_base_fee: None,
    })
}

pub fn decode_jovian_extra_data(extra_data: &[u8]) -> Result<Eip1559Params, ExtraDataError> {
    if extra_data.len() != JOVIAN_EXTRA_DATA_LEN {
        return Err(ExtraDataError::InvalidLength);
    }
    if extra_data[0] != JOVIAN_EXTRA_DATA_VERSION {
        return Err(ExtraDataError::InvalidVersion(extra_data[0]));
    }
    Ok(Eip1559Params {
        elasticity: load_u32(extra_data, 5),
        denominator: load_u32(extra_data, 1),
        min_base_fee: Some(load_u64(extra_data, 9)),
    })
}

pub fn decode_extra_data(extra_data: &[u8], fork: Fork) -> Result<Eip1559Params, ExtraDataError> {
    if fork.is_at_least(Fork::Jovian) {
        decode_jovian_extra_data(extra_data)
    } else {
        decode_holocene_extra_data(extra_data)
    }
}

fn store_u32(out: &mut [u8], at: usize, value: u32) {
    out[at] = (value >> 24) as u8;
    out[at + 1] = (value >> 16) as u8;
    out[at + 2] = (value >> 8) as u8;
    out[at + 3] = value as u8;
}

fn resolved_pair(denominator: u32, elasticity: u32, defaults: BaseFeeParams) -> Option<(u32, u32)> {
    if denominator == 0 && elasticity == 0 {
        if defaults.max_change_denominator > 0xffff_ffff || defaults.elasticity_multiplier > 0xffff_ffff {
            return None;
        }
        return Some((defaults.max_change_denominator as u32, defaults.elasticity_multiplier as u32));
    }
    Some((denominator, elasticity))
}

pub fn encode_holocene_extra_data(denominator: u32, elasticity: u32, defaults: BaseFeeParams) -> Option<[u8; 9]> {
    match resolved_pair(denominator, elasticity, defaults) {
        Some((resolved_denominator, resolved_elasticity)) => {
            let mut out = [0u8; 9];
            out[0] = HOLOCENE_EXTRA_DATA_VERSION;
            store_u32(&mut out, 1, resolved_denominator);
            store_u32(&mut out, 5, resolved_elasticity);
            Some(out)
        }
        None => None,
    }
}

pub fn encode_jovian_extra_data(
    denominator: u32,
    elasticity: u32,
    defaults: BaseFeeParams,
    min_base_fee: u64,
) -> Option<[u8; 17]> {
    match resolved_pair(denominator, elasticity, defaults) {
        Some((resolved_denominator, resolved_elasticity)) => {
            let mut out = [0u8; 17];
            out[0] = JOVIAN_EXTRA_DATA_VERSION;
            store_u32(&mut out, 1, resolved_denominator);
            store_u32(&mut out, 5, resolved_elasticity);
            store_u32(&mut out, 9, (min_base_fee >> 32) as u32);
            store_u32(&mut out, 13, min_base_fee as u32);
            Some(out)
        }
        None => None,
    }
}

pub fn calc_next_block_base_fee(gas_used: u64, gas_limit: u64, base_fee: u64, params: BaseFeeParams) -> u64 {
    let elasticity = params.elasticity_multiplier;
    let denominator = params.max_change_denominator;
    if elasticity == 0 || denominator == 0 {
        return base_fee;
    }
    let gas_target = gas_limit / elasticity;
    if gas_target == 0 {
        return base_fee;
    }
    if gas_used == gas_target {
        return base_fee;
    }
    let divisor = (gas_target as u128) * (denominator as u128);
    if gas_used > gas_target {
        let change = (base_fee as u128) * ((gas_used - gas_target) as u128) / divisor;
        let step = if change < 1 { 1u64 } else { change as u64 };
        base_fee.wrapping_add(step)
    } else {
        let change = (base_fee as u128) * ((gas_target - gas_used) as u128) / divisor;
        base_fee.saturating_sub(change as u64)
    }
}

impl ChainConfig {
    fn params_from_extra_data(&self, decoded: Eip1559Params, timestamp: u64) -> Option<BaseFeeParams> {
        if decoded.elasticity == 0 && decoded.denominator == 0 {
            Some(self.base_fee_params(timestamp))
        } else if decoded.elasticity == 0 || decoded.denominator == 0 {
            None
        } else {
            Some(BaseFeeParams {
                max_change_denominator: decoded.denominator as u64,
                elasticity_multiplier: decoded.elasticity as u64,
            })
        }
    }

    fn next_base_fee_jovian(&self, parent: &HeaderFields, timestamp: u64) -> Option<u64> {
        let decoded = match decode_jovian_extra_data(parent.extra_data) {
            Ok(decoded) => decoded,
            Err(_) => return None,
        };
        let params = match self.params_from_extra_data(decoded, timestamp) {
            Some(params) => params,
            None => return None,
        };
        let min_base_fee = match decoded.min_base_fee {
            Some(floor) => floor,
            None => 0,
        };
        let blob_gas_used = match parent.blob_gas_used {
            Some(used) => used,
            None => 0,
        };
        let gas_used = if parent.gas_used > blob_gas_used { parent.gas_used } else { blob_gas_used };
        let parent_base_fee = match parent.base_fee_per_gas {
            Some(fee) => fee,
            None => 0,
        };
        let next = calc_next_block_base_fee(gas_used, parent.gas_limit, parent_base_fee, params);
        if next < min_base_fee {
            return Some(min_base_fee);
        }
        Some(next)
    }

    fn next_base_fee_holocene(&self, parent: &HeaderFields, timestamp: u64) -> Option<u64> {
        let decoded = match decode_holocene_extra_data(parent.extra_data) {
            Ok(decoded) => decoded,
            Err(_) => return None,
        };
        let params = match self.params_from_extra_data(decoded, timestamp) {
            Some(params) => params,
            None => return None,
        };
        match parent.base_fee_per_gas {
            Some(fee) => Some(calc_next_block_base_fee(parent.gas_used, parent.gas_limit, fee, params)),
            None => Some(0),
        }
    }

    pub fn next_base_fee(&self, parent: &HeaderFields, timestamp: u64) -> Option<u64> {
        if self.is_active(Fork::Jovian, parent.timestamp) {
            self.next_base_fee_jovian(parent, timestamp)
        } else if self.is_active(Fork::Holocene, parent.timestamp) {
            self.next_base_fee_holocene(parent, timestamp)
        } else {
            match parent.base_fee_per_gas {
                Some(fee) => Some(calc_next_block_base_fee(
                    parent.gas_used,
                    parent.gas_limit,
                    fee,
                    self.base_fee_params(timestamp),
                )),
                None => None,
            }
        }
    }
}
