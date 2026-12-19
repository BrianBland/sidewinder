use chainspec::ChainConfig;
use chainspec::Fork;
use l1fee::L1InfoVersion;

pub const CONFIG_UPDATE_EVENT_SIGNATURE: &[u8] = b"ConfigUpdate(uint256,uint8,bytes)";
pub const DEFAULT_DA_FOOTPRINT_GAS_SCALAR: u16 = 400;
pub const ECOTONE_SCALAR_VERSION: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SystemConfig {
    pub batcher_address: [u8; 20],
    pub overhead: [u8; 32],
    pub scalar: [u8; 32],
    pub gas_limit: u64,
    pub eip1559_denominator: Option<u32>,
    pub eip1559_elasticity: Option<u32>,
    pub operator_fee_scalar: Option<u32>,
    pub operator_fee_constant: Option<u64>,
    pub min_base_fee: Option<u64>,
    pub da_footprint_gas_scalar: Option<u16>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SystemConfigUpdateKind {
    Batcher,
    GasConfig,
    GasLimit,
    UnsafeBlockSigner,
    Eip1559,
    OperatorFee,
    MinBaseFee,
    DaFootprintGasScalar,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SystemConfigUpdateError {
    InvalidTopicLen,
    UnsupportedVersion,
    InvalidUpdateType(u64),
    InvalidDataLen,
    PointerDecoding,
    InvalidDataPointer,
    LengthDecoding,
    InvalidDataLength,
    ValueDecoding,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SystemConfigFromBlockError {
    InvalidL1Info,
    InvalidExtraData,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfigUpdateLog {
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

pub fn config_update_topic() -> [u8; 32] {
    keccak::keccak256(CONFIG_UPDATE_EVENT_SIGNATURE)
}

fn abi_u64(data: &[u8], at: usize) -> Option<u64> {
    let mut index = 0;
    while index < 24 {
        if data[at + index] != 0 {
            return None;
        }
        index += 1;
    }
    let mut value = 0u64;
    while index < 32 {
        value = (value << 8) | (data[at + index] as u64);
        index += 1;
    }
    Some(value)
}

fn check_layout(data: &[u8], total: usize, payload: u64) -> Result<(), SystemConfigUpdateError> {
    if data.len() != total {
        return Err(SystemConfigUpdateError::InvalidDataLen);
    }
    match abi_u64(data, 0) {
        Some(pointer) => {
            if pointer != 32 {
                return Err(SystemConfigUpdateError::InvalidDataPointer);
            }
        }
        None => return Err(SystemConfigUpdateError::PointerDecoding),
    }
    match abi_u64(data, 32) {
        Some(length) => {
            if length != payload {
                return Err(SystemConfigUpdateError::InvalidDataLength);
            }
        }
        None => return Err(SystemConfigUpdateError::LengthDecoding),
    }
    Ok(())
}

fn zero_prefix(data: &[u8], at: usize, count: usize) -> bool {
    let mut index = 0;
    while index < count {
        if data[at + index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

pub fn check_ecotone_scalar(scalar: &[u8; 32]) -> bool {
    match scalar[0] {
        0 => zero_prefix(scalar.as_slice(), 1, 27),
        1 => zero_prefix(scalar.as_slice(), 1, 23),
        _ => false,
    }
}

pub fn encode_ecotone_scalar(blob_base_fee_scalar: u32, base_fee_scalar: u32) -> [u8; 32] {
    let mut scalar = [0u8; 32];
    scalar[0] = ECOTONE_SCALAR_VERSION;
    let blob = blob_base_fee_scalar.to_be_bytes();
    let base = base_fee_scalar.to_be_bytes();
    let mut index = 0;
    while index < 4 {
        scalar[24 + index] = blob[index];
        scalar[28 + index] = base[index];
        index += 1;
    }
    scalar
}

impl SystemConfig {
    pub fn genesis(cfg: &ChainConfig) -> SystemConfig {
        let mut overhead = [0u8; 32];
        let mut scalar = [0u8; 32];
        let overhead_bytes = cfg.genesis_overhead.to_be_bytes();
        let scalar_bytes = cfg.genesis_scalar.to_be_bytes();
        let mut index = 0;
        while index < 8 {
            overhead[24 + index] = overhead_bytes[index];
            scalar[24 + index] = scalar_bytes[index];
            index += 1;
        }
        SystemConfig {
            batcher_address: cfg.genesis_batcher_address,
            overhead: overhead,
            scalar: scalar,
            gas_limit: cfg.genesis_gas_limit,
            eip1559_denominator: None,
            eip1559_elasticity: None,
            operator_fee_scalar: None,
            operator_fee_constant: None,
            min_base_fee: None,
            da_footprint_gas_scalar: None,
        }
    }

    pub fn from_l2_block(
        cfg: &ChainConfig,
        l1_info_calldata: &[u8],
        timestamp: u64,
        gas_limit: u64,
        extra_data: &[u8],
    ) -> Result<SystemConfig, SystemConfigFromBlockError> {
        let info = match l1fee::parse_l1_info(l1_info_calldata) {
            Ok(info) => info,
            Err(_) => return Err(SystemConfigFromBlockError::InvalidL1Info),
        };
        let mut batcher_address = [0u8; 20];
        let mut index = 0;
        while index < 20 {
            batcher_address[index] = info.batcher_hash[12 + index];
            index += 1;
        }
        let (overhead, scalar) = match info.version {
            L1InfoVersion::Bedrock => (info.l1_fee_overhead, info.l1_fee_scalar),
            _ => ([0u8; 32], encode_ecotone_scalar(info.blob_base_fee_scalar, info.base_fee_scalar)),
        };
        let mut config = SystemConfig {
            batcher_address: batcher_address,
            overhead: overhead,
            scalar: scalar,
            gas_limit: gas_limit,
            eip1559_denominator: None,
            eip1559_elasticity: None,
            operator_fee_scalar: None,
            operator_fee_constant: None,
            min_base_fee: None,
            da_footprint_gas_scalar: None,
        };
        if cfg.is_active(Fork::Jovian, timestamp) {
            let params = match chainspec::decode_jovian_extra_data(extra_data) {
                Ok(params) => params,
                Err(_) => return Err(SystemConfigFromBlockError::InvalidExtraData),
            };
            config.eip1559_denominator = Some(params.denominator);
            config.eip1559_elasticity = Some(params.elasticity);
            config.min_base_fee = params.min_base_fee;
        } else if cfg.is_active(Fork::Holocene, timestamp) {
            let params = match chainspec::decode_holocene_extra_data(extra_data) {
                Ok(params) => params,
                Err(_) => return Err(SystemConfigFromBlockError::InvalidExtraData),
            };
            config.eip1559_denominator = Some(params.denominator);
            config.eip1559_elasticity = Some(params.elasticity);
        }
        if cfg.is_active(Fork::Isthmus, timestamp) {
            config.operator_fee_scalar = Some(info.operator_fee_scalar);
            config.operator_fee_constant = Some(info.operator_fee_constant);
        }
        if info.version == L1InfoVersion::Jovian {
            let scalar = if info.da_footprint_gas_scalar == 0 { DEFAULT_DA_FOOTPRINT_GAS_SCALAR } else { info.da_footprint_gas_scalar };
            config.da_footprint_gas_scalar = Some(scalar);
        }
        Ok(config)
    }

    pub fn eip1559_params(&self, cfg: &ChainConfig, parent_timestamp: u64, next_timestamp: u64) -> Option<[u8; 8]> {
        if !cfg.is_active(Fork::Holocene, next_timestamp) {
            return None;
        }
        if !cfg.is_active(Fork::Holocene, parent_timestamp) {
            return Some([0u8; 8]);
        }
        let denominator = match self.eip1559_denominator {
            Some(value) => value,
            None => 0,
        };
        let elasticity = match self.eip1559_elasticity {
            Some(value) => value,
            None => 0,
        };
        let high = denominator.to_be_bytes();
        let low = elasticity.to_be_bytes();
        Some([high[0], high[1], high[2], high[3], low[0], low[1], low[2], low[3]])
    }

    pub fn apply_update_log(&mut self, topics: &[[u8; 32]], data: &[u8], ecotone_active: bool) -> Result<SystemConfigUpdateKind, SystemConfigUpdateError> {
        if topics.len() < 3 {
            return Err(SystemConfigUpdateError::InvalidTopicLen);
        }
        if !zero_prefix(topics[1].as_slice(), 0, 32) {
            return Err(SystemConfigUpdateError::UnsupportedVersion);
        }
        let mut update_type = 0u64;
        let mut index = 24;
        while index < 32 {
            update_type = (update_type << 8) | (topics[2][index] as u64);
            index += 1;
        }
        match update_type {
            0 => {
                check_layout(data, 96, 32)?;
                if !zero_prefix(data, 64, 12) {
                    return Err(SystemConfigUpdateError::ValueDecoding);
                }
                index = 0;
                while index < 20 {
                    self.batcher_address[index] = data[76 + index];
                    index += 1;
                }
                Ok(SystemConfigUpdateKind::Batcher)
            }
            1 => {
                check_layout(data, 128, 64)?;
                let mut overhead = [0u8; 32];
                let mut scalar = [0u8; 32];
                index = 0;
                while index < 32 {
                    overhead[index] = data[64 + index];
                    scalar[index] = data[96 + index];
                    index += 1;
                }
                if ecotone_active && !check_ecotone_scalar(&scalar) {
                    return Ok(SystemConfigUpdateKind::GasConfig);
                }
                self.scalar = scalar;
                self.overhead = if ecotone_active { [0u8; 32] } else { overhead };
                Ok(SystemConfigUpdateKind::GasConfig)
            }
            2 => {
                check_layout(data, 96, 32)?;
                match abi_u64(data, 64) {
                    Some(gas_limit) => self.gas_limit = gas_limit,
                    None => return Err(SystemConfigUpdateError::ValueDecoding),
                }
                Ok(SystemConfigUpdateKind::GasLimit)
            }
            3 => {
                check_layout(data, 96, 32)?;
                if !zero_prefix(data, 64, 12) {
                    return Err(SystemConfigUpdateError::ValueDecoding);
                }
                Ok(SystemConfigUpdateKind::UnsafeBlockSigner)
            }
            4 => {
                check_layout(data, 96, 32)?;
                match abi_u64(data, 64) {
                    Some(params) => {
                        self.eip1559_denominator = Some((params >> 32) as u32);
                        self.eip1559_elasticity = Some(params as u32);
                    }
                    None => return Err(SystemConfigUpdateError::ValueDecoding),
                }
                Ok(SystemConfigUpdateKind::Eip1559)
            }
            5 => {
                check_layout(data, 96, 32)?;
                let scalar = u32::from_be_bytes([data[84], data[85], data[86], data[87]]);
                let mut constant = 0u64;
                index = 88;
                while index < 96 {
                    constant = (constant << 8) | (data[index] as u64);
                    index += 1;
                }
                self.operator_fee_scalar = Some(scalar);
                self.operator_fee_constant = Some(constant);
                Ok(SystemConfigUpdateKind::OperatorFee)
            }
            6 => {
                check_layout(data, 96, 32)?;
                match abi_u64(data, 64) {
                    Some(min_base_fee) => self.min_base_fee = Some(min_base_fee),
                    None => return Err(SystemConfigUpdateError::ValueDecoding),
                }
                Ok(SystemConfigUpdateKind::MinBaseFee)
            }
            7 => {
                check_layout(data, 96, 32)?;
                if !zero_prefix(data, 64, 30) {
                    return Err(SystemConfigUpdateError::ValueDecoding);
                }
                let scalar = ((data[94] as u16) << 8) | (data[95] as u16);
                self.da_footprint_gas_scalar = Some(if scalar == 0 { DEFAULT_DA_FOOTPRINT_GAS_SCALAR } else { scalar });
                Ok(SystemConfigUpdateKind::DaFootprintGasScalar)
            }
            other => Err(SystemConfigUpdateError::InvalidUpdateType(other)),
        }
    }

    pub fn apply_update_logs(&mut self, logs: &[ConfigUpdateLog], ecotone_active: bool) -> (usize, usize) {
        let mut applied = 0usize;
        let mut rejected = 0usize;
        let mut index = 0;
        while index < logs.len() {
            match self.apply_update_log(logs[index].topics.as_slice(), logs[index].data.as_slice(), ecotone_active) {
                Ok(_) => applied += 1,
                Err(_) => rejected += 1,
            }
            index += 1;
        }
        (applied, rejected)
    }
}

pub fn collect_config_update_logs<'a>(receipts: &[types::Receipt<'a>], system_config_address: &[u8; 20]) -> Vec<ConfigUpdateLog> {
    let topic = config_update_topic();
    let mut logs: Vec<ConfigUpdateLog> = Vec::new();
    let mut receipt_index = 0;
    while receipt_index < receipts.len() {
        let receipt = &receipts[receipt_index];
        receipt_index += 1;
        if !receipt.success {
            continue;
        }
        let mut log_index = 0;
        while log_index < receipt.logs.len() {
            let log = &receipt.logs[log_index];
            log_index += 1;
            if log.address != *system_config_address || log.topics.is_empty() || log.topics[0] != topic {
                continue;
            }
            let mut topics: Vec<[u8; 32]> = Vec::with_capacity(log.topics.len());
            let mut topic_index = 0;
            while topic_index < log.topics.len() {
                topics.push(log.topics[topic_index]);
                topic_index += 1;
            }
            logs.push(ConfigUpdateLog { topics: topics, data: crate::varint::copy_bytes(log.data) });
        }
    }
    logs
}
