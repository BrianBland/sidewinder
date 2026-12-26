use std::sync::Arc;

use beacon::Network;
use beacon::config::BlobLimit;
use beacon::config::MAINNET_PRESET;
use beacon::config::MINIMAL_PRESET;
use beacon::config::Scheduled;
use beaconstate::BeaconState;
use beaconstate::Config;
use beaconstate::Fork;
use beaconstate::Forms;
use beaconstate::Place;
use beaconstate::blank::container;
use beaconstate::blank::zero;
use beaconstate::place::blob;
use beaconstate::place::numbers;
use beaconstate::place::roots;
use beaconstate::place::scalar;
use beaconstate::validators::ACTIVATION;
use beaconstate::validators::ELIGIBILITY;
use statetransition::Context;
use statetransition::Refusal;
use statetransition::access;
use statetransition::epoch;
use statetransition::gloas;
use statetransition::registry;

use crate::keys::Keys;

pub const NEVER: u64 = u64::MAX;
pub const FIRST_HASH: [u8; 32] = [0x42; 32];
pub const GAS_LIMIT: u64 = 30_000_000;
pub const BASE_FEE: u64 = 1_000_000_000;

#[derive(Clone, Debug)]
pub struct Setup {
    pub minimal: bool,
    pub validators: usize,
    pub gloas_epoch: u64,
    pub genesis_time: u64,
    pub slot_ms: u64,
    pub old_credentials: usize,
}

impl Setup {
    pub fn minimal(validators: usize) -> Setup {
        Setup { minimal: true, validators: validators, gloas_epoch: NEVER, genesis_time: 1_700_000_000, slot_ms: 6_000, old_credentials: 0 }
    }

    pub fn mainnet(validators: usize) -> Setup {
        Setup { minimal: false, validators: validators, gloas_epoch: NEVER, genesis_time: 1_700_000_000, slot_ms: 12_000, old_credentials: 0 }
    }

    pub fn gloas_at(mut self, epoch: u64) -> Setup {
        self.gloas_epoch = epoch;
        self
    }

    pub fn with_old_credentials(mut self, count: usize) -> Setup {
        self.old_credentials = count;
        self
    }

    pub fn has_old_credentials(&self, index: usize) -> bool {
        index < self.validators && index >= self.validators.saturating_sub(self.old_credentials)
    }
}

pub fn network(setup: &Setup, genesis_validators_root: [u8; 32]) -> Network {
    let order = [
        beacon::Fork::Phase0,
        beacon::Fork::Altair,
        beacon::Fork::Bellatrix,
        beacon::Fork::Capella,
        beacon::Fork::Deneb,
        beacon::Fork::Electra,
        beacon::Fork::Fulu,
        beacon::Fork::Gloas,
    ];
    let mut forks: Vec<Scheduled> = Vec::with_capacity(order.len());
    let mut rank: usize = 0;
    while rank < order.len() {
        let epoch = if rank == 7 { setup.gloas_epoch } else { 0 };
        forks.push(Scheduled { fork: order[rank], epoch: epoch, version: [rank as u8, 0, 0x5d, 0x17] });
        rank += 1;
    }
    Network {
        preset: if setup.minimal { MINIMAL_PRESET } else { MAINNET_PRESET },
        genesis_time: setup.genesis_time,
        slot_ms: setup.slot_ms,
        genesis_validators_root: genesis_validators_root,
        forks: forks,
        blob_schedule: vec![BlobLimit { epoch: 0, blobs: 6 }],
        attester_slashings_disabled_epoch: NEVER,
    }
}

pub fn credentials_of(index: usize) -> [u8; 32] {
    let mut credentials = [0u8; 32];
    credentials[0] = access::ETH1_PREFIX;
    credentials[12] = 0xaa;
    credentials[24..].copy_from_slice(&(index as u64).to_be_bytes());
    credentials
}

pub fn old_credentials_of(key: &[u8; 48]) -> [u8; 32] {
    let mut credentials = sha256::sha256(key);
    credentials[0] = 0;
    credentials
}

fn first_execution(forms: &Forms, setup: &Setup) -> Result<Vec<u8>, Refusal> {
    let schema = &forms.schema;
    let form = match forms.payload_header {
        Some(form) => form,
        None => return Err(Refusal { reason: "no payload header in this fork" }),
    };
    let no_transactions = schema.root(forms.transactions, &[]).ok_or(Refusal { reason: "no root of no transactions" })?;
    let no_withdrawals = schema.root(forms.withdrawals, &[]).ok_or(Refusal { reason: "no root of no withdrawals" })?;
    let mut fee = vec![0u8; 32];
    fee[..8].copy_from_slice(&BASE_FEE.to_le_bytes());
    let parts: Vec<Vec<u8>> = vec![
        vec![0u8; 32],
        vec![0u8; 20],
        vec![0x51; 32],
        vec![0x52; 32],
        vec![0u8; 256],
        FIRST_HASH.to_vec(),
        0u64.to_le_bytes().to_vec(),
        GAS_LIMIT.to_le_bytes().to_vec(),
        0u64.to_le_bytes().to_vec(),
        setup.genesis_time.to_le_bytes().to_vec(),
        Vec::new(),
        fee,
        FIRST_HASH.to_vec(),
        no_transactions.to_vec(),
        no_withdrawals.to_vec(),
        0u64.to_le_bytes().to_vec(),
        0u64.to_le_bytes().to_vec(),
    ];
    container(schema, form, parts.as_slice()).ok_or(Refusal { reason: "the first payload header does not encode" })
}

pub fn genesis(setup: &Setup, config: &Config, keys: &Keys) -> Result<BeaconState, Refusal> {
    let preset = config.preset;
    let forms = Arc::new(Forms::new(&preset, Fork::Fulu));
    let schema = &forms.schema;
    let mut state = beaconstate::blank(&forms, 1).ok_or(Refusal { reason: "no blank state" })?;
    let mut ctx = Context::new(config);
    state.set_scalar(scalar::GENESIS_TIME, setup.genesis_time);
    let mut fork = [0u8; 16];
    fork[..4].copy_from_slice(&config.electra_fork_version);
    fork[4..8].copy_from_slice(&config.fulu_fork_version);
    state.set_blob(blob::FORK, &fork);
    let mut at: usize = 0;
    while at < preset.epochs_per_historical_vector as usize {
        state.set_root(roots::RANDAO_MIXES, at, FIRST_HASH);
        at += 1;
    }
    let mut index: usize = 0;
    while index < setup.validators {
        let credentials = if setup.has_old_credentials(index) { old_credentials_of(keys.public(index)) } else { credentials_of(index) };
        registry::add_validator_to_registry(&ctx, &mut state, keys.public(index), &credentials, preset.min_activation_balance)?;
        state.set_epoch(ELIGIBILITY, index, 0);
        state.set_epoch(ACTIVATION, index, 0);
        index += 1;
    }
    let mut eth1 = vec![0x44u8; 32];
    eth1.extend_from_slice(&(setup.validators as u64).to_le_bytes());
    eth1.extend_from_slice(&FIRST_HASH);
    state.set_blob(blob::ETH1_DATA, eth1.as_slice());
    state.set_scalar(scalar::ETH1_DEPOSIT_INDEX, setup.validators as u64);
    state.set_scalar(scalar::DEPOSIT_REQUESTS_START_INDEX, u64::MAX);
    let first_exit = registry::activation_exit_epoch(&ctx, 0)?;
    state.set_scalar(scalar::EARLIEST_EXIT_EPOCH, first_exit);
    state.set_scalar(scalar::EARLIEST_CONSOLIDATION_EPOCH, first_exit);
    let body_root = schema.root(forms.body, zero(schema, forms.body).as_slice()).ok_or(Refusal { reason: "no root of an empty body" })?;
    let mut header = vec![0u8; 112];
    header[80..].copy_from_slice(&body_root);
    state.set_blob(blob::LATEST_BLOCK_HEADER, header.as_slice());
    state.set_blob(blob::LATEST_EXECUTION, first_execution(&forms, setup)?.as_slice());
    let validators_root = state.place_root(Place::Validators);
    state.set_blob(blob::GENESIS_VALIDATORS_ROOT, &validators_root);
    ctx.forget();
    let committee = epoch::next_sync_committee(&mut ctx, &mut state)?;
    state.set_blob(blob::CURRENT_SYNC_COMMITTEE, committee.as_slice());
    state.set_blob(blob::NEXT_SYNC_COMMITTEE, committee.as_slice());
    let per_epoch = preset.slots_per_epoch as usize;
    let mut ahead: u64 = 0;
    while ahead <= preset.min_seed_lookahead {
        let proposers = ctx.proposer_indices(&state, ahead)?;
        at = 0;
        while at < per_epoch {
            state.set_number(numbers::PROPOSER_LOOKAHEAD, ahead as usize * per_epoch + at, proposers[at]);
            at += 1;
        }
        ahead += 1;
    }
    if setup.gloas_epoch == 0 {
        ctx.forget();
        gloas::upgrade(&mut ctx, &mut state)?;
    }
    state.forget();
    Ok(state)
}
