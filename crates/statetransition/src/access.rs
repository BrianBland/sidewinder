use beacon::hash::hash_bytes;
use beacon::hash::hash_pair;
use beaconstate::BeaconState;
use beaconstate::Preset;
use beaconstate::bytes::root_at;
use beaconstate::bytes::u64_at;
use beaconstate::bytes::version_at;
use beaconstate::place::blob;
use beaconstate::place::roots;
use beaconstate::place::scalar;
use beaconstate::validators::ACTIVATION;
use beaconstate::validators::EXIT;

use crate::refusal::Refusal;
use crate::refusal::add;
use crate::refusal::ensure;
use crate::refusal::item;
use crate::refusal::mul;
use crate::refusal::refuse;
use crate::refusal::rem;
use crate::refusal::sub;

pub const DOMAIN_BEACON_PROPOSER: [u8; 4] = [0, 0, 0, 0];
pub const DOMAIN_BEACON_ATTESTER: [u8; 4] = [1, 0, 0, 0];
pub const DOMAIN_RANDAO: [u8; 4] = [2, 0, 0, 0];
pub const DOMAIN_DEPOSIT: [u8; 4] = [3, 0, 0, 0];
pub const DOMAIN_VOLUNTARY_EXIT: [u8; 4] = [4, 0, 0, 0];
pub const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [7, 0, 0, 0];
pub const DOMAIN_BLS_TO_EXECUTION_CHANGE: [u8; 4] = [10, 0, 0, 0];
pub const DOMAIN_BEACON_BUILDER: [u8; 4] = [11, 0, 0, 0];
pub const DOMAIN_PTC_ATTESTER: [u8; 4] = [12, 0, 0, 0];
pub const DOMAIN_BUILDER_DEPOSIT: [u8; 4] = [14, 0, 0, 0];

pub const TIMELY_SOURCE: u8 = 0;
pub const TIMELY_TARGET: u8 = 1;
pub const TIMELY_HEAD: u8 = 2;
pub const FLAG_WEIGHTS: [u64; 3] = [14, 26, 14];
pub const SYNC_REWARD_WEIGHT: u64 = 2;
pub const PROPOSER_WEIGHT: u64 = 8;
pub const WEIGHT_DENOMINATOR: u64 = 64;

pub const BLS_PREFIX: u8 = 0;
pub const ETH1_PREFIX: u8 = 1;
pub const COMPOUNDING_PREFIX: u8 = 2;
pub const BUILDER_PREFIX: u8 = 0xb0;

pub struct Checkpoint {
    pub epoch: u64,
    pub root: [u8; 32],
}

pub fn slot(state: &BeaconState) -> u64 {
    state.scalar(scalar::SLOT)
}

pub fn epoch_at(preset: &Preset, slot: u64) -> u64 {
    slot.checked_div(preset.slots_per_epoch).unwrap_or(0)
}

pub fn current_epoch(preset: &Preset, state: &BeaconState) -> u64 {
    slot(state).checked_div(preset.slots_per_epoch).unwrap_or(0)
}

pub fn previous_epoch(preset: &Preset, state: &BeaconState) -> u64 {
    let current = current_epoch(preset, state);
    if current > 0 { current - 1 } else { 0 }
}

pub fn start_slot(preset: &Preset, epoch: u64) -> Result<u64, Refusal> {
    mul(epoch, preset.slots_per_epoch)
}

pub fn checkpoint(state: &BeaconState, id: usize) -> Checkpoint {
    let bytes = state.blob(id);
    Checkpoint { epoch: u64_at(bytes, 0), root: root_at(bytes, 8) }
}

pub fn checkpoint_bytes(epoch: u64, root: &[u8; 32]) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..].copy_from_slice(root);
    out
}

pub fn finalized_epoch(state: &BeaconState) -> u64 {
    u64_at(state.blob(blob::FINALIZED), 0)
}

pub fn block_root_at_slot(preset: &Preset, state: &BeaconState, wanted: u64) -> Result<[u8; 32], Refusal> {
    let now = slot(state);
    ensure(wanted < now && now <= add(wanted, preset.slots_per_historical_root)?, "no block root for that slot")?;
    item(state.roots(roots::BLOCK_ROOTS), rem(wanted, preset.slots_per_historical_root)? as usize)
}

pub fn block_root(preset: &Preset, state: &BeaconState, epoch: u64) -> Result<[u8; 32], Refusal> {
    block_root_at_slot(preset, state, start_slot(preset, epoch)?)
}

pub fn randao_mix(preset: &Preset, state: &BeaconState, epoch: u64) -> [u8; 32] {
    match epoch.checked_rem(preset.epochs_per_historical_vector) {
        Some(at) => state.roots(roots::RANDAO_MIXES).get(at as usize).copied().unwrap_or([0u8; 32]),
        None => [0u8; 32],
    }
}

pub fn seed(preset: &Preset, state: &BeaconState, epoch: u64, kind: &[u8; 4]) -> Result<[u8; 32], Refusal> {
    let back = add(epoch, sub(sub(preset.epochs_per_historical_vector, preset.min_seed_lookahead)?, 1)?)?;
    let mix = randao_mix(preset, state, back);
    let mut input = [0u8; 44];
    input[..4].copy_from_slice(kind);
    input[4..12].copy_from_slice(&epoch.to_le_bytes());
    input[12..].copy_from_slice(&mix);
    Ok(hash_bytes(input.as_slice()))
}

pub fn is_active(state: &BeaconState, index: usize, epoch: u64) -> bool {
    state.epoch_of(ACTIVATION, index) <= epoch && epoch < state.epoch_of(EXIT, index)
}

pub fn compute_domain(kind: &[u8; 4], version: &[u8; 4], genesis_validators_root: &[u8; 32]) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    chunk[..4].copy_from_slice(version);
    let fork_data_root = hash_pair(&chunk, genesis_validators_root);
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(kind);
    out[4..].copy_from_slice(&fork_data_root[..28]);
    out
}

pub fn genesis_validators_root(state: &BeaconState) -> [u8; 32] {
    root_at(state.blob(blob::GENESIS_VALIDATORS_ROOT), 0)
}

pub fn domain(state: &BeaconState, kind: &[u8; 4], epoch: u64) -> [u8; 32] {
    let fork = state.blob(blob::FORK);
    let version = if epoch < u64_at(fork, 8) { version_at(fork, 0) } else { version_at(fork, 4) };
    compute_domain(kind, &version, &genesis_validators_root(state))
}

pub fn signing_root(object_root: &[u8; 32], domain: &[u8; 32]) -> [u8; 32] {
    hash_pair(object_root, domain)
}

pub fn has_flag(flags: u8, flag: u8) -> bool {
    flag < 8 && (flags >> flag) & 1 == 1
}

pub fn has_eth1_credential(credentials: &[u8; 32]) -> bool {
    credentials[0] == ETH1_PREFIX
}

pub fn has_compounding_credential(credentials: &[u8; 32]) -> bool {
    credentials[0] == COMPOUNDING_PREFIX
}

pub fn has_execution_credential(credentials: &[u8; 32]) -> bool {
    credentials[0] == ETH1_PREFIX || credentials[0] == COMPOUNDING_PREFIX
}

pub fn max_effective_balance(preset: &Preset, credentials: &[u8; 32]) -> u64 {
    if has_compounding_credential(credentials) { preset.max_effective_balance_electra } else { preset.min_activation_balance }
}

pub fn increase_balance(state: &mut BeaconState, index: usize, delta: u64) -> Result<(), Refusal> {
    use beaconstate::place::numbers::BALANCES;
    let held = match state.numbers(BALANCES).get(index) {
        Some(held) => *held,
        None => return refuse("no such balance"),
    };
    state.set_number(BALANCES, index, add(held, delta)?);
    Ok(())
}

pub fn decrease_balance(state: &mut BeaconState, index: usize, delta: u64) -> Result<(), Refusal> {
    use beaconstate::place::numbers::BALANCES;
    let held = match state.numbers(BALANCES).get(index) {
        Some(held) => *held,
        None => return refuse("no such balance"),
    };
    state.set_number(BALANCES, index, if held > delta { held - delta } else { 0 });
    Ok(())
}
