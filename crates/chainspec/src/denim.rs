pub const DENIM_BLOCK_INTERVAL_MILLIS: u64 = 200;
pub const DENIM_GAS_PARAMETER_SCALING_FACTOR: u32 = 10;
pub const DENIM_MAX_SEQUENCER_DRIFT: u64 = 21600;
pub const BASE_TIME_SET_SELECTOR: [u8; 4] = [0x86, 0xbd, 0xf3, 0x94];
pub const BASE_TIME_TIMESTAMP_MILLIS_PART_SELECTOR: [u8; 4] = [0x7b, 0x2f, 0xea, 0x99];
pub const BASE_TIME_TIMESTAMP_MS_SELECTOR: [u8; 4] = [0x57, 0x45, 0xa6, 0x77];
pub const BASE_TIME_CALLDATA_LEN: usize = 36;
pub const BASE_TIME_DEPOSIT_SOURCE_DOMAIN: u64 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DenimSchedule {
    pub genesis_block_number: u64,
    pub genesis_timestamp: u64,
    pub legacy_block_interval: u64,
    pub denim_activation_timestamp: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DenimTimestampError {
    InvalidTimestamp { expected: u64, actual: u64 },
    InvalidTimestampMillisPart { expected: u16, actual: u16 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BaseTimeCalldataError {
    MissingSelector,
    InvalidSelector,
    InvalidLength,
    NonZeroPadding,
    InvalidTimestampMillisPart(u16),
}

impl DenimSchedule {
    pub fn activation_block_offset(&self) -> u64 {
        let interval = self.legacy_block_interval;
        if interval == 0 {
            return 0;
        }
        let elapsed = self.denim_activation_timestamp.saturating_sub(self.genesis_timestamp);
        let whole = elapsed / interval;
        if elapsed % interval == 0 {
            whole
        } else {
            whole + 1
        }
    }

    pub fn activation_block_number(&self) -> u64 {
        self.genesis_block_number.saturating_add(self.activation_block_offset())
    }

    pub fn is_subsecond_active_at_block(&self, block_number: u64) -> bool {
        block_number.saturating_sub(self.genesis_block_number) >= self.activation_block_offset()
    }

    pub fn millis_for_block(&self, block_number: u64) -> u64 {
        let blocks_since_genesis = block_number.saturating_sub(self.genesis_block_number);
        let activation_offset = self.activation_block_offset();
        if blocks_since_genesis < activation_offset {
            return self
                .genesis_timestamp
                .saturating_add(blocks_since_genesis.saturating_mul(self.legacy_block_interval))
                .saturating_mul(1000);
        }
        let activation_millis = self
            .genesis_timestamp
            .saturating_add(activation_offset.saturating_mul(self.legacy_block_interval))
            .saturating_mul(1000);
        activation_millis
            .saturating_add((blocks_since_genesis - activation_offset).saturating_mul(DENIM_BLOCK_INTERVAL_MILLIS))
    }

    pub fn timestamp_parts_for_block(&self, block_number: u64) -> (u64, u16) {
        let millis = self.millis_for_block(block_number);
        (millis / 1000, (millis % 1000) as u16)
    }

    pub fn validate_header_timestamp(&self, block_number: u64, timestamp: u64) -> Result<(), DenimTimestampError> {
        if block_number == self.genesis_block_number {
            return Ok(());
        }
        if !self.is_subsecond_active_at_block(block_number) {
            return Ok(());
        }
        let (expected, _) = self.timestamp_parts_for_block(block_number);
        if timestamp != expected {
            return Err(DenimTimestampError::InvalidTimestamp { expected: expected, actual: timestamp });
        }
        Ok(())
    }

    pub fn validate_block_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        timestamp_millis_part: u16,
    ) -> Result<(), DenimTimestampError> {
        if !self.is_subsecond_active_at_block(block_number) {
            return Ok(());
        }
        let (expected, expected_millis_part) = self.timestamp_parts_for_block(block_number);
        if timestamp != expected {
            return Err(DenimTimestampError::InvalidTimestamp { expected: expected, actual: timestamp });
        }
        if timestamp_millis_part != expected_millis_part {
            return Err(DenimTimestampError::InvalidTimestampMillisPart {
                expected: expected_millis_part,
                actual: timestamp_millis_part,
            });
        }
        Ok(())
    }
}

pub fn is_valid_timestamp_millis_part(timestamp_millis_part: u16) -> bool {
    timestamp_millis_part < 1000 && (timestamp_millis_part as u64) % DENIM_BLOCK_INTERVAL_MILLIS == 0
}

pub fn encode_base_time_calldata(timestamp_millis_part: u16) -> Option<[u8; 36]> {
    if !is_valid_timestamp_millis_part(timestamp_millis_part) {
        return None;
    }
    let mut calldata = [0u8; 36];
    calldata[0] = BASE_TIME_SET_SELECTOR[0];
    calldata[1] = BASE_TIME_SET_SELECTOR[1];
    calldata[2] = BASE_TIME_SET_SELECTOR[2];
    calldata[3] = BASE_TIME_SET_SELECTOR[3];
    calldata[34] = (timestamp_millis_part >> 8) as u8;
    calldata[35] = timestamp_millis_part as u8;
    Some(calldata)
}

pub fn decode_base_time_calldata(calldata: &[u8]) -> Result<u16, BaseTimeCalldataError> {
    if calldata.len() < 4 {
        return Err(BaseTimeCalldataError::MissingSelector);
    }
    if calldata[0] != BASE_TIME_SET_SELECTOR[0]
        || calldata[1] != BASE_TIME_SET_SELECTOR[1]
        || calldata[2] != BASE_TIME_SET_SELECTOR[2]
        || calldata[3] != BASE_TIME_SET_SELECTOR[3]
    {
        return Err(BaseTimeCalldataError::InvalidSelector);
    }
    if calldata.len() != BASE_TIME_CALLDATA_LEN {
        return Err(BaseTimeCalldataError::InvalidLength);
    }
    let mut index = 4;
    while index < 34 {
        if calldata[index] != 0 {
            return Err(BaseTimeCalldataError::NonZeroPadding);
        }
        index += 1;
    }
    let timestamp_millis_part = ((calldata[34] as u16) << 8) | (calldata[35] as u16);
    if !is_valid_timestamp_millis_part(timestamp_millis_part) {
        return Err(BaseTimeCalldataError::InvalidTimestampMillisPart(timestamp_millis_part));
    }
    Ok(timestamp_millis_part)
}

pub fn base_time_source_hash_preimage(block_number: u64) -> [u8; 32] {
    let mut preimage = [0u8; 32];
    let mut index = 0;
    while index < 8 {
        preimage[24 + index] = (block_number >> (56 - 8 * index)) as u8;
        index += 1;
    }
    preimage
}

pub fn base_time_source_hash_domain_preimage(deposit_id_hash: &[u8; 32]) -> [u8; 64] {
    let mut preimage = [0u8; 64];
    preimage[31] = BASE_TIME_DEPOSIT_SOURCE_DOMAIN as u8;
    let mut index = 0;
    while index < 32 {
        preimage[32 + index] = deposit_id_hash[index];
        index += 1;
    }
    preimage
}

pub fn denim_scaled_gas_limit(gas_limit: u64) -> u64 {
    gas_limit / (DENIM_GAS_PARAMETER_SCALING_FACTOR as u64)
}

pub fn denim_scaled_denominator(denominator: u32) -> u32 {
    denominator.saturating_mul(DENIM_GAS_PARAMETER_SCALING_FACTOR)
}
