pub const BASIS_POINTS: u64 = 10_000;
pub const FAR_FUTURE: u64 = u64::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    pub slots_per_epoch: u64,
    pub slot_ms: u64,
    pub increment: u64,
    pub gloas_epoch: u64,
    pub min_seed_lookahead: u64,
    pub proposer_score_boost: u64,
    pub reorg_head_weight_threshold: u64,
    pub reorg_parent_weight_threshold: u64,
    pub reorg_max_epochs_since_finalization: u64,
    pub proposer_reorg_cutoff_bps: u64,
    pub attestation_due_bps: u64,
    pub attestation_due_bps_gloas: u64,
    pub payload_attestation_due_bps: u64,
    pub attester_slashings_disabled_epoch: u64,
    pub ptc_size: usize,
    pub payload_timely_threshold_denominator: u64,
    pub data_availability_threshold_denominator: u64,
    pub confirmation_byzantine_threshold: u64,
    pub validators_most: usize,
}

impl Config {
    pub fn mainnet() -> Config {
        Config {
            slots_per_epoch: 32,
            slot_ms: 12_000,
            increment: 1_000_000_000,
            gloas_epoch: FAR_FUTURE,
            min_seed_lookahead: 1,
            proposer_score_boost: 40,
            reorg_head_weight_threshold: 20,
            reorg_parent_weight_threshold: 160,
            reorg_max_epochs_since_finalization: 2,
            proposer_reorg_cutoff_bps: 1_667,
            attestation_due_bps: 3_333,
            attestation_due_bps_gloas: 2_500,
            payload_attestation_due_bps: 7_500,
            attester_slashings_disabled_epoch: 501_248,
            ptc_size: 512,
            payload_timely_threshold_denominator: 2,
            data_availability_threshold_denominator: 2,
            confirmation_byzantine_threshold: 25,
            validators_most: 16_777_216,
        }
    }

    pub fn minimal() -> Config {
        let mut config = Config::mainnet();
        config.slots_per_epoch = 8;
        config.slot_ms = 6_000;
        config.attester_slashings_disabled_epoch = FAR_FUTURE;
        config.ptc_size = 16;
        config
    }

    pub fn sound(&self) -> bool {
        self.slots_per_epoch >= 2
            && self.slots_per_epoch <= 64
            && self.slot_ms >= 1
            && self.slot_ms <= 3_600_000
            && self.increment >= 1
            && self.increment <= 1_000_000_000_000
            && self.min_seed_lookahead <= 1_024
            && self.proposer_score_boost <= 10_000
            && self.reorg_head_weight_threshold <= 10_000
            && self.reorg_parent_weight_threshold <= 10_000
            && self.proposer_reorg_cutoff_bps <= BASIS_POINTS
            && self.attestation_due_bps <= BASIS_POINTS
            && self.attestation_due_bps_gloas <= BASIS_POINTS
            && self.payload_attestation_due_bps <= BASIS_POINTS
            && self.ptc_size <= 65_536
            && self.payload_timely_threshold_denominator >= 1
            && self.data_availability_threshold_denominator >= 1
            && self.confirmation_byzantine_threshold <= 100
            && self.validators_most <= 1_073_741_824
    }

    pub fn epoch_of(&self, slot: u64) -> u64 {
        slot.checked_div(self.slots_per_epoch).unwrap_or(0)
    }

    pub fn offset_of(&self, slot: u64) -> u64 {
        slot.checked_rem(self.slots_per_epoch).unwrap_or(0)
    }

    pub fn start_of(&self, epoch: u64) -> u64 {
        epoch.saturating_mul(self.slots_per_epoch)
    }

    pub fn gloas_at(&self, slot: u64) -> bool {
        self.epoch_of(slot) >= self.gloas_epoch
    }
}
