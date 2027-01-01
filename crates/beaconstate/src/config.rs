use beacon::config::blob_limit;
use beacon::config::BlobLimit;
use beacon::config::Forks;
use beacon::config::Network;
use beacon::config::Scheduled;
pub use beacon::config::FAR_FUTURE_EPOCH;
use beacon::preset::Preset;
use beacon::preset::MINIMAL;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub preset: Preset,
    pub forks: Forks,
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
        let network = Network::mainnet();
        Config {
            preset: network.preset,
            forks: network.forks,
            slot_duration_ms: network.slot_ms,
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
            blob_schedule: network.blob_schedule,
        }
    }

    pub fn minimal() -> Config {
        Config {
            preset: MINIMAL,
            forks: Forks {
                genesis: [0, 0, 0, 1],
                capella: [3, 0, 0, 1],
                fulu: Scheduled { epoch: FAR_FUTURE_EPOCH, version: [6, 0, 0, 1] },
                gloas: Scheduled { epoch: FAR_FUTURE_EPOCH, version: [7, 0, 0, 1] },
            },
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
            blob_schedule: vec![BlobLimit { epoch: 0, blobs: 9 }],
        }
    }

    pub fn of(network: &Network) -> Option<Config> {
        let rules = [Config::mainnet(), Config::minimal()].into_iter().find(|config: &Config| config.preset == network.preset)?;
        Some(Config { forks: network.forks, slot_duration_ms: network.slot_ms, blob_schedule: network.blob_schedule.clone(), ..rules })
    }

    pub fn set(&mut self, key: &str, text: &str) -> bool {
        match key {
            "GENESIS_FORK_VERSION" => put_version(&mut self.forks.genesis, text),
            "CAPELLA_FORK_VERSION" => put_version(&mut self.forks.capella, text),
            "FULU_FORK_VERSION" => put_version(&mut self.forks.fulu.version, text),
            "FULU_FORK_EPOCH" => put_number(&mut self.forks.fulu.epoch, text),
            "GLOAS_FORK_VERSION" => put_version(&mut self.forks.gloas.version, text),
            "GLOAS_FORK_EPOCH" => put_number(&mut self.forks.gloas.epoch, text),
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
            _ => false,
        }
    }

    pub fn max_blobs_per_block(&self, epoch: u64) -> u64 {
        blob_limit(self.blob_schedule.as_slice(), epoch).blobs
    }
}
