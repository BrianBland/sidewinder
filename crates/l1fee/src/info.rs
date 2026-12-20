pub const BEDROCK_SELECTOR: [u8; 4] = [0x01, 0x5d, 0x8e, 0xb9];
pub const ECOTONE_SELECTOR: [u8; 4] = [0x44, 0x0a, 0x5e, 0x20];
pub const ISTHMUS_SELECTOR: [u8; 4] = [0x09, 0x89, 0x99, 0xbe];
pub const JOVIAN_SELECTOR: [u8; 4] = [0x3d, 0xb6, 0xbe, 0x2b];
pub const BEDROCK_CALLDATA_LEN: usize = 260;
pub const ECOTONE_CALLDATA_LEN: usize = 164;
pub const ISTHMUS_CALLDATA_LEN: usize = 176;
pub const JOVIAN_CALLDATA_LEN: usize = 178;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum L1InfoVersion {
    Bedrock,
    Ecotone,
    Isthmus,
    Jovian,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum L1InfoError {
    MissingSelector,
    UnknownSelector,
    InvalidLength,
}

#[derive(Clone, Copy)]
pub struct L1BlockInfo {
    pub version: L1InfoVersion,
    pub number: u64,
    pub time: u64,
    pub sequence_number: u64,
    pub base_fee: [u8; 32],
    pub block_hash: [u8; 32],
    pub batcher_hash: [u8; 32],
    pub l1_fee_overhead: [u8; 32],
    pub l1_fee_scalar: [u8; 32],
    pub blob_base_fee: [u8; 32],
    pub base_fee_scalar: u32,
    pub blob_base_fee_scalar: u32,
    pub operator_fee_scalar: u32,
    pub operator_fee_constant: u64,
    pub da_footprint_gas_scalar: u16,
    pub empty_ecotone_scalars: bool,
}

impl L1BlockInfo {
    pub fn same_fees(&self, other: &L1BlockInfo) -> bool {
        self.version == other.version
            && self.base_fee == other.base_fee
            && self.l1_fee_overhead == other.l1_fee_overhead
            && self.l1_fee_scalar == other.l1_fee_scalar
            && self.blob_base_fee == other.blob_base_fee
            && self.base_fee_scalar == other.base_fee_scalar
            && self.blob_base_fee_scalar == other.blob_base_fee_scalar
            && self.operator_fee_scalar == other.operator_fee_scalar
            && self.operator_fee_constant == other.operator_fee_constant
            && self.da_footprint_gas_scalar == other.da_footprint_gas_scalar
            && self.empty_ecotone_scalars == other.empty_ecotone_scalars
    }
}

impl L1InfoVersion {
    pub fn rank(self) -> u8 {
        match self {
            L1InfoVersion::Bedrock => 0,
            L1InfoVersion::Ecotone => 1,
            L1InfoVersion::Isthmus => 2,
            L1InfoVersion::Jovian => 3,
        }
    }
}

fn load_u32(data: &[u8], at: usize) -> u32 {
    ((data[at] as u32) << 24) | ((data[at + 1] as u32) << 16) | ((data[at + 2] as u32) << 8) | (data[at + 3] as u32)
}

fn load_u64(data: &[u8], at: usize) -> u64 {
    ((load_u32(data, at) as u64) << 32) | (load_u32(data, at + 4) as u64)
}

fn load_word(data: &[u8], at: usize) -> [u8; 32] {
    let mut word = [0u8; 32];
    let mut index = 0;
    while index < 32 {
        word[index] = data[at + index];
        index += 1;
    }
    word
}

fn has_selector(data: &[u8], selector: &[u8; 4]) -> bool {
    data[0] == selector[0] && data[1] == selector[1] && data[2] == selector[2] && data[3] == selector[3]
}

fn parse_bedrock(data: &[u8]) -> Result<L1BlockInfo, L1InfoError> {
    if data.len() != BEDROCK_CALLDATA_LEN {
        return Err(L1InfoError::InvalidLength);
    }
    Ok(L1BlockInfo {
        version: L1InfoVersion::Bedrock,
        number: load_u64(data, 28),
        time: load_u64(data, 60),
        sequence_number: load_u64(data, 156),
        base_fee: load_word(data, 68),
        block_hash: load_word(data, 100),
        batcher_hash: load_word(data, 164),
        l1_fee_overhead: load_word(data, 196),
        l1_fee_scalar: load_word(data, 228),
        blob_base_fee: [0u8; 32],
        base_fee_scalar: 0,
        blob_base_fee_scalar: 0,
        operator_fee_scalar: 0,
        operator_fee_constant: 0,
        da_footprint_gas_scalar: 0,
        empty_ecotone_scalars: true,
    })
}

fn parse_ecotone_layout(data: &[u8], version: L1InfoVersion) -> L1BlockInfo {
    let base_fee_scalar = load_u32(data, 4);
    let blob_base_fee_scalar = load_u32(data, 8);
    let mut operator_fee_scalar = 0u32;
    let mut operator_fee_constant = 0u64;
    let mut da_footprint_gas_scalar = 0u16;
    if version.rank() >= L1InfoVersion::Isthmus.rank() {
        operator_fee_scalar = load_u32(data, 164);
        operator_fee_constant = load_u64(data, 168);
    }
    if version.rank() >= L1InfoVersion::Jovian.rank() {
        da_footprint_gas_scalar = ((data[176] as u16) << 8) | (data[177] as u16);
    }
    let mut l1_fee_scalar = [0u8; 32];
    l1_fee_scalar[28] = data[4];
    l1_fee_scalar[29] = data[5];
    l1_fee_scalar[30] = data[6];
    l1_fee_scalar[31] = data[7];
    L1BlockInfo {
        version: version,
        number: load_u64(data, 28),
        time: load_u64(data, 20),
        sequence_number: load_u64(data, 12),
        base_fee: load_word(data, 36),
        block_hash: load_word(data, 100),
        batcher_hash: load_word(data, 132),
        l1_fee_overhead: [0u8; 32],
        l1_fee_scalar: l1_fee_scalar,
        blob_base_fee: load_word(data, 68),
        base_fee_scalar: base_fee_scalar,
        blob_base_fee_scalar: blob_base_fee_scalar,
        operator_fee_scalar: operator_fee_scalar,
        operator_fee_constant: operator_fee_constant,
        da_footprint_gas_scalar: da_footprint_gas_scalar,
        empty_ecotone_scalars: base_fee_scalar == 0 && blob_base_fee_scalar == 0,
    }
}

pub fn parse_l1_info(calldata: &[u8]) -> Result<L1BlockInfo, L1InfoError> {
    if calldata.len() < 4 {
        return Err(L1InfoError::MissingSelector);
    }
    if has_selector(calldata, &JOVIAN_SELECTOR) {
        if calldata.len() != JOVIAN_CALLDATA_LEN {
            return Err(L1InfoError::InvalidLength);
        }
        return Ok(parse_ecotone_layout(calldata, L1InfoVersion::Jovian));
    }
    if has_selector(calldata, &ISTHMUS_SELECTOR) {
        if calldata.len() != ISTHMUS_CALLDATA_LEN {
            return Err(L1InfoError::InvalidLength);
        }
        return Ok(parse_ecotone_layout(calldata, L1InfoVersion::Isthmus));
    }
    if has_selector(calldata, &ECOTONE_SELECTOR) {
        if calldata.len() != ECOTONE_CALLDATA_LEN {
            return Err(L1InfoError::InvalidLength);
        }
        return Ok(parse_ecotone_layout(calldata, L1InfoVersion::Ecotone));
    }
    if has_selector(calldata, &BEDROCK_SELECTOR) {
        return parse_bedrock(calldata);
    }
    Err(L1InfoError::UnknownSelector)
}
