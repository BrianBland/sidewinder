use chainspec::ChainConfig;
use chainspec::Fork;

pub const MAX_RLP_BYTES_PER_CHANNEL_BEDROCK: u64 = 10_000_000;
pub const MAX_RLP_BYTES_PER_CHANNEL_FJORD: u64 = 100_000_000;
pub const FJORD_MAX_SEQUENCER_DRIFT: u64 = 1800;
pub const GRANITE_CHANNEL_TIMEOUT: u64 = 50;
pub const MAX_SPAN_BATCH_ELEMENTS: u64 = 10_000_000;
pub const SUBSECOND_BLOCKS_PER_SECOND: u64 = 1000 / chainspec::DENIM_BLOCK_INTERVAL_MILLIS;

pub fn l2_block_timestamp_millis(cfg: &ChainConfig, block_number: u64) -> u64 {
    match cfg.denim_schedule() {
        Some(schedule) => schedule.millis_for_block(block_number),
        None => cfg
            .genesis_l2_time
            .saturating_add(block_number.saturating_sub(cfg.genesis_l2_number).saturating_mul(cfg.block_time))
            .saturating_mul(1000),
    }
}

pub fn l2_block_timestamp(cfg: &ChainConfig, block_number: u64) -> u64 {
    l2_block_timestamp_millis(cfg, block_number) / 1000
}

pub fn l2_block_timestamp_parts(cfg: &ChainConfig, block_number: u64) -> (u64, u16) {
    let millis = l2_block_timestamp_millis(cfg, block_number);
    (millis / 1000, (millis % 1000) as u16)
}

pub fn max_sequencer_drift(cfg: &ChainConfig, l1_origin_timestamp: u64) -> u64 {
    if cfg.is_active(Fork::Denim, l1_origin_timestamp) {
        chainspec::DENIM_MAX_SEQUENCER_DRIFT
    } else if cfg.is_active(Fork::Fjord, l1_origin_timestamp) {
        FJORD_MAX_SEQUENCER_DRIFT
    } else {
        cfg.max_sequencer_drift
    }
}

pub fn channel_timeout(cfg: &ChainConfig, l1_origin_timestamp: u64) -> u64 {
    if cfg.is_active(Fork::Granite, l1_origin_timestamp) {
        GRANITE_CHANNEL_TIMEOUT
    } else {
        cfg.channel_timeout
    }
}

pub fn max_rlp_bytes_per_channel(cfg: &ChainConfig, l1_origin_timestamp: u64) -> u64 {
    if cfg.is_active(Fork::Fjord, l1_origin_timestamp) {
        MAX_RLP_BYTES_PER_CHANNEL_FJORD
    } else {
        MAX_RLP_BYTES_PER_CHANNEL_BEDROCK
    }
}
