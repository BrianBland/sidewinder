use beacon::config::Network;

use crate::preset::Preset;
use crate::preset::MAINNET;
use crate::preset::MINIMAL;

pub const FAR_FUTURE_EPOCH: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fork {
    Fulu,
    Gloas,
}

impl Fork {
    pub fn is_gloas(self) -> bool {
        self == Fork::Gloas
    }

    pub fn name(self) -> &'static str {
        match self {
            Fork::Fulu => "fulu",
            Fork::Gloas => "gloas",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobLimit {
    pub epoch: u64,
    pub max_blobs_per_block: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub preset: Preset,
    pub genesis_fork_version: [u8; 4],
    pub altair_fork_version: [u8; 4],
    pub altair_fork_epoch: u64,
    pub bellatrix_fork_version: [u8; 4],
    pub bellatrix_fork_epoch: u64,
    pub capella_fork_version: [u8; 4],
    pub capella_fork_epoch: u64,
    pub deneb_fork_version: [u8; 4],
    pub deneb_fork_epoch: u64,
    pub electra_fork_version: [u8; 4],
    pub electra_fork_epoch: u64,
    pub fulu_fork_version: [u8; 4],
    pub fulu_fork_epoch: u64,
    pub gloas_fork_version: [u8; 4],
    pub gloas_fork_epoch: u64,
    pub slot_duration_ms: u64,
    pub min_validator_withdrawability_delay: u64,
    pub shard_committee_period: u64,
    pub min_builder_withdrawability_delay: u64,
    pub inactivity_score_bias: u64,
    pub inactivity_score_recovery_rate: u64,
    pub ejection_balance: u64,
    pub min_per_epoch_churn_limit: u64,
    pub churn_limit_quotient: u64,
    pub max_per_epoch_activation_churn_limit: u64,
    pub min_per_epoch_churn_limit_electra: u64,
    pub max_per_epoch_activation_exit_churn_limit: u64,
    pub churn_limit_quotient_gloas: u64,
    pub consolidation_churn_limit_quotient: u64,
    pub max_per_epoch_activation_churn_limit_gloas: u64,
    pub max_blobs_per_block_electra: u64,
    pub blob_schedule: Vec<BlobLimit>,
}

fn hex_digit(byte: u8) -> Option<u8> {
    if byte >= b'0' && byte <= b'9' {
        Some(byte - b'0')
    } else if byte >= b'a' && byte <= b'f' {
        Some(byte - b'a' + 10)
    } else if byte >= b'A' && byte <= b'F' {
        Some(byte - b'A' + 10)
    } else {
        None
    }
}

fn version(text: &str) -> Option<[u8; 4]> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[0] != b'0' || bytes[1] != b'x' {
        return None;
    }
    let mut out = [0u8; 4];
    let mut index: usize = 0;
    while index < 4 {
        out[index] = hex_digit(bytes[2 + 2 * index])?.checked_mul(16)?.checked_add(hex_digit(bytes[3 + 2 * index])?)?;
        index += 1;
    }
    Some(out)
}

fn number(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    let mut index: usize = 0;
    while index < bytes.len() {
        if bytes[index] < b'0' || bytes[index] > b'9' {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((bytes[index] - b'0') as u64)?;
        index += 1;
    }
    Some(value)
}

fn put_version(slot: &mut [u8; 4], text: &str) -> bool {
    match version(text) {
        Some(value) => {
            *slot = value;
            true
        }
        None => false,
    }
}

fn put_number(slot: &mut u64, text: &str) -> bool {
    match number(text) {
        Some(value) => {
            *slot = value;
            true
        }
        None => false,
    }
}

impl Config {
    pub fn mainnet() -> Config {
        Config {
            preset: MAINNET,
            genesis_fork_version: [0, 0, 0, 0],
            altair_fork_version: [1, 0, 0, 0],
            altair_fork_epoch: 74240,
            bellatrix_fork_version: [2, 0, 0, 0],
            bellatrix_fork_epoch: 144896,
            capella_fork_version: [3, 0, 0, 0],
            capella_fork_epoch: 194048,
            deneb_fork_version: [4, 0, 0, 0],
            deneb_fork_epoch: 269568,
            electra_fork_version: [5, 0, 0, 0],
            electra_fork_epoch: 364032,
            fulu_fork_version: [6, 0, 0, 0],
            fulu_fork_epoch: 411392,
            gloas_fork_version: [7, 0, 0, 0],
            gloas_fork_epoch: 505600,
            slot_duration_ms: 12000,
            min_validator_withdrawability_delay: 256,
            shard_committee_period: 256,
            min_builder_withdrawability_delay: 64,
            inactivity_score_bias: 4,
            inactivity_score_recovery_rate: 16,
            ejection_balance: 16_000_000_000,
            min_per_epoch_churn_limit: 4,
            churn_limit_quotient: 65536,
            max_per_epoch_activation_churn_limit: 8,
            min_per_epoch_churn_limit_electra: 128_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 256_000_000_000,
            churn_limit_quotient_gloas: 32768,
            consolidation_churn_limit_quotient: 65536,
            max_per_epoch_activation_churn_limit_gloas: 256_000_000_000,
            max_blobs_per_block_electra: 9,
            blob_schedule: vec![
                BlobLimit { epoch: 412672, max_blobs_per_block: 15 },
                BlobLimit { epoch: 419072, max_blobs_per_block: 21 },
            ],
        }
    }

    pub fn minimal() -> Config {
        Config {
            preset: MINIMAL,
            genesis_fork_version: [0, 0, 0, 1],
            altair_fork_version: [1, 0, 0, 1],
            altair_fork_epoch: FAR_FUTURE_EPOCH,
            bellatrix_fork_version: [2, 0, 0, 1],
            bellatrix_fork_epoch: FAR_FUTURE_EPOCH,
            capella_fork_version: [3, 0, 0, 1],
            capella_fork_epoch: FAR_FUTURE_EPOCH,
            deneb_fork_version: [4, 0, 0, 1],
            deneb_fork_epoch: FAR_FUTURE_EPOCH,
            electra_fork_version: [5, 0, 0, 1],
            electra_fork_epoch: FAR_FUTURE_EPOCH,
            fulu_fork_version: [6, 0, 0, 1],
            fulu_fork_epoch: FAR_FUTURE_EPOCH,
            gloas_fork_version: [7, 0, 0, 1],
            gloas_fork_epoch: FAR_FUTURE_EPOCH,
            slot_duration_ms: 6000,
            min_validator_withdrawability_delay: 256,
            shard_committee_period: 64,
            min_builder_withdrawability_delay: 2,
            inactivity_score_bias: 4,
            inactivity_score_recovery_rate: 16,
            ejection_balance: 16_000_000_000,
            min_per_epoch_churn_limit: 2,
            churn_limit_quotient: 32,
            max_per_epoch_activation_churn_limit: 4,
            min_per_epoch_churn_limit_electra: 64_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 128_000_000_000,
            churn_limit_quotient_gloas: 16,
            consolidation_churn_limit_quotient: 32,
            max_per_epoch_activation_churn_limit_gloas: 128_000_000_000,
            max_blobs_per_block_electra: 9,
            blob_schedule: Vec::new(),
        }
    }

    pub fn of(network: &Network) -> Option<Config> {
        let mut config = if network.preset == beacon::config::MINIMAL_PRESET { Config::minimal() } else { Config::mainnet() };
        let preset = &config.preset;
        let same = network.preset.slots_per_epoch == preset.slots_per_epoch
            && network.preset.epochs_per_period == preset.epochs_per_sync_committee_period
            && network.preset.committee_size as u64 == preset.sync_committee_size
            && network.preset.committees_per_slot as u64 == preset.max_committees_per_slot
            && network.preset.withdrawals_per_payload == preset.max_withdrawals_per_payload
            && network.preset.timeliness_committee_size as u64 == preset.ptc_size;
        if !same || network.forks.len() != 8 {
            return None;
        }
        let mut at: usize = 0;
        while at < network.forks.len() {
            if network.forks[at].fork.rank() as usize != at {
                return None;
            }
            at += 1;
        }
        let forks = &network.forks;
        config.genesis_fork_version = forks[0].version;
        config.altair_fork_version = forks[1].version;
        config.altair_fork_epoch = forks[1].epoch;
        config.bellatrix_fork_version = forks[2].version;
        config.bellatrix_fork_epoch = forks[2].epoch;
        config.capella_fork_version = forks[3].version;
        config.capella_fork_epoch = forks[3].epoch;
        config.deneb_fork_version = forks[4].version;
        config.deneb_fork_epoch = forks[4].epoch;
        config.electra_fork_version = forks[5].version;
        config.electra_fork_epoch = forks[5].epoch;
        config.fulu_fork_version = forks[6].version;
        config.fulu_fork_epoch = forks[6].epoch;
        config.gloas_fork_version = forks[7].version;
        config.gloas_fork_epoch = forks[7].epoch;
        config.slot_duration_ms = network.slot_ms;
        config.blob_schedule.clear();
        at = 0;
        while at < network.blob_schedule.len() {
            config.schedule_blobs(network.blob_schedule[at].epoch, network.blob_schedule[at].blobs);
            at += 1;
        }
        Some(config)
    }

    pub fn set(&mut self, key: &str, text: &str) -> bool {
        match key {
            "GENESIS_FORK_VERSION" => put_version(&mut self.genesis_fork_version, text),
            "ALTAIR_FORK_VERSION" => put_version(&mut self.altair_fork_version, text),
            "ALTAIR_FORK_EPOCH" => put_number(&mut self.altair_fork_epoch, text),
            "BELLATRIX_FORK_VERSION" => put_version(&mut self.bellatrix_fork_version, text),
            "BELLATRIX_FORK_EPOCH" => put_number(&mut self.bellatrix_fork_epoch, text),
            "CAPELLA_FORK_VERSION" => put_version(&mut self.capella_fork_version, text),
            "CAPELLA_FORK_EPOCH" => put_number(&mut self.capella_fork_epoch, text),
            "DENEB_FORK_VERSION" => put_version(&mut self.deneb_fork_version, text),
            "DENEB_FORK_EPOCH" => put_number(&mut self.deneb_fork_epoch, text),
            "ELECTRA_FORK_VERSION" => put_version(&mut self.electra_fork_version, text),
            "ELECTRA_FORK_EPOCH" => put_number(&mut self.electra_fork_epoch, text),
            "FULU_FORK_VERSION" => put_version(&mut self.fulu_fork_version, text),
            "FULU_FORK_EPOCH" => put_number(&mut self.fulu_fork_epoch, text),
            "GLOAS_FORK_VERSION" => put_version(&mut self.gloas_fork_version, text),
            "GLOAS_FORK_EPOCH" => put_number(&mut self.gloas_fork_epoch, text),
            "SLOT_DURATION_MS" => put_number(&mut self.slot_duration_ms, text),
            "MIN_VALIDATOR_WITHDRAWABILITY_DELAY" => put_number(&mut self.min_validator_withdrawability_delay, text),
            "SHARD_COMMITTEE_PERIOD" => put_number(&mut self.shard_committee_period, text),
            "MIN_BUILDER_WITHDRAWABILITY_DELAY" => put_number(&mut self.min_builder_withdrawability_delay, text),
            "INACTIVITY_SCORE_BIAS" => put_number(&mut self.inactivity_score_bias, text),
            "INACTIVITY_SCORE_RECOVERY_RATE" => put_number(&mut self.inactivity_score_recovery_rate, text),
            "EJECTION_BALANCE" => put_number(&mut self.ejection_balance, text),
            "MIN_PER_EPOCH_CHURN_LIMIT" => put_number(&mut self.min_per_epoch_churn_limit, text),
            "CHURN_LIMIT_QUOTIENT" => put_number(&mut self.churn_limit_quotient, text),
            "MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT" => put_number(&mut self.max_per_epoch_activation_churn_limit, text),
            "MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA" => put_number(&mut self.min_per_epoch_churn_limit_electra, text),
            "MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT" => put_number(&mut self.max_per_epoch_activation_exit_churn_limit, text),
            "CHURN_LIMIT_QUOTIENT_GLOAS" => put_number(&mut self.churn_limit_quotient_gloas, text),
            "CONSOLIDATION_CHURN_LIMIT_QUOTIENT" => put_number(&mut self.consolidation_churn_limit_quotient, text),
            "MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS" => put_number(&mut self.max_per_epoch_activation_churn_limit_gloas, text),
            "MAX_BLOBS_PER_BLOCK_ELECTRA" => put_number(&mut self.max_blobs_per_block_electra, text),
            _ => false,
        }
    }

    pub fn schedule_blobs(&mut self, epoch: u64, max_blobs_per_block: u64) {
        self.blob_schedule.push(BlobLimit { epoch: epoch, max_blobs_per_block: max_blobs_per_block });
    }

    pub fn max_blobs_per_block(&self, epoch: u64) -> u64 {
        let mut best: Option<BlobLimit> = None;
        let mut index: usize = 0;
        while index < self.blob_schedule.len() {
            let entry = self.blob_schedule[index];
            if epoch >= entry.epoch {
                let later = match best {
                    Some(held) => entry.epoch >= held.epoch,
                    None => true,
                };
                if later {
                    best = Some(entry);
                }
            }
            index += 1;
        }
        match best {
            Some(entry) => entry.max_blobs_per_block,
            None => self.max_blobs_per_block_electra,
        }
    }
}
