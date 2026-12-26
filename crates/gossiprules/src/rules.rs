use std::sync::Arc;

use beacon::schema::TypeId;
use beacon::types::Types;
use beaconstate::Config;
use beaconstate::Forms;

use crate::clock::Clock;
use crate::roots::Zeros;

pub const DOMAIN_BEACON_PROPOSER: [u8; 4] = [0, 0, 0, 0];
pub const DOMAIN_BEACON_ATTESTER: [u8; 4] = [1, 0, 0, 0];
pub const DOMAIN_VOLUNTARY_EXIT: [u8; 4] = [4, 0, 0, 0];
pub const DOMAIN_SELECTION_PROOF: [u8; 4] = [5, 0, 0, 0];
pub const DOMAIN_AGGREGATE_AND_PROOF: [u8; 4] = [6, 0, 0, 0];
pub const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [7, 0, 0, 0];
pub const DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF: [u8; 4] = [8, 0, 0, 0];
pub const DOMAIN_CONTRIBUTION_AND_PROOF: [u8; 4] = [9, 0, 0, 0];
pub const DOMAIN_BLS_TO_EXECUTION_CHANGE: [u8; 4] = [10, 0, 0, 0];

pub const DOMAIN_BEACON_BUILDER: [u8; 4] = [11, 0, 0, 0];
pub const DOMAIN_PTC_ATTESTER: [u8; 4] = [12, 0, 0, 0];
pub const DOMAIN_PROPOSER_PREFERENCES: [u8; 4] = [13, 0, 0, 0];

pub const FAR_FUTURE_EPOCH: u64 = u64::MAX;

pub struct Rules {
    pub config: Config,
    pub forms: Arc<Forms>,
    pub clock: Clock,
    pub zeros: Zeros,
    pub genesis_time: u64,
    pub aggregate_and_proof: Option<TypeId>,
    pub proposer_preferences: Option<TypeId>,
    pub execution: Option<Arc<Types>>,
    pub payload_attestation_due_bps: u64,
    pub attester_slashings_disabled_epoch: u64,
    pub attestation_subnets: u64,
    pub sync_subnets: u64,
    pub column_subnets: u64,
    pub target_aggregators_per_committee: u64,
    pub target_aggregators_per_sync_subcommittee: u64,
    pub bit_depth: usize,
}

fn depth_of(chunks: u64) -> usize {
    let mut depth: usize = 0;
    while depth < 63 && (1u64 << depth) < chunks {
        depth += 1;
    }
    depth
}

impl Rules {
    pub fn new(config: &Config, forms: &Arc<Forms>, genesis_time: u64) -> Rules {
        let preset = config.preset;
        let bit_limit = preset.max_validators_per_committee.saturating_mul(preset.max_committees_per_slot);
        Rules {
            config: config.clone(),
            forms: forms.clone(),
            clock: Clock { genesis_ms: genesis_time.saturating_mul(1000), slot_ms: config.slot_duration_ms, disparity_ms: 500, slots_per_epoch: preset.slots_per_epoch },
            zeros: Zeros::new(),
            genesis_time: genesis_time,
            aggregate_and_proof: if forms.fork.is_gloas() { forms.by_name("AggregateAndProof") } else { None },
            proposer_preferences: forms.by_name("ProposerPreferences"),
            execution: if forms.fork.is_gloas() {
                let shape = if preset.slots_per_epoch == beacon::config::MAINNET_PRESET.slots_per_epoch { beacon::config::MAINNET_PRESET } else { beacon::config::MINIMAL_PRESET };
                Some(Arc::new(Types::new(shape, beacon::config::Fork::Gloas)))
            } else {
                None
            },
            payload_attestation_due_bps: 7500,
            attester_slashings_disabled_epoch: FAR_FUTURE_EPOCH,
            attestation_subnets: 64,
            sync_subnets: 4,
            column_subnets: 128,
            target_aggregators_per_committee: 16,
            target_aggregators_per_sync_subcommittee: 16,
            bit_depth: depth_of(bit_limit / 256 + if bit_limit % 256 == 0 { 0 } else { 1 }),
        }
    }

    pub fn set(&mut self, key: &str, text: &str) -> bool {
        let value = match number(text) {
            Some(value) => value,
            None => return false,
        };
        match key {
            "MAXIMUM_GOSSIP_CLOCK_DISPARITY" => self.clock.disparity_ms = value,
            "ATTESTER_SLASHINGS_DISABLED_EPOCH" => self.attester_slashings_disabled_epoch = value,
            "ATTESTATION_SUBNET_COUNT" => self.attestation_subnets = value,
            "DATA_COLUMN_SIDECAR_SUBNET_COUNT" => self.column_subnets = value,
            "PAYLOAD_ATTESTATION_DUE_BPS" => self.payload_attestation_due_bps = value,
            _ => return false,
        }
        true
    }

    pub fn fork_version(&self, epoch: u64) -> [u8; 4] {
        let config = &self.config;
        if epoch >= config.gloas_fork_epoch {
            config.gloas_fork_version
        } else if epoch >= config.fulu_fork_epoch {
            config.fulu_fork_version
        } else if epoch >= config.electra_fork_epoch {
            config.electra_fork_version
        } else if epoch >= config.deneb_fork_epoch {
            config.deneb_fork_version
        } else if epoch >= config.capella_fork_epoch {
            config.capella_fork_version
        } else if epoch >= config.bellatrix_fork_epoch {
            config.bellatrix_fork_version
        } else if epoch >= config.altair_fork_epoch {
            config.altair_fork_version
        } else {
            config.genesis_fork_version
        }
    }

    pub fn bit_limit(&self) -> usize {
        let preset = self.config.preset;
        preset.max_validators_per_committee.saturating_mul(preset.max_committees_per_slot) as usize
    }

    pub fn subcommittee_size(&self) -> usize {
        if self.sync_subnets == 0 { 0 } else { (self.config.preset.sync_committee_size / self.sync_subnets) as usize }
    }

    pub fn seconds_at(&self, slot: u64) -> u128 {
        ((self.clock.genesis_ms as u128) + (slot as u128) * (self.clock.slot_ms as u128)) / 1000
    }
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
