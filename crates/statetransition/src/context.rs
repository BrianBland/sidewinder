use std::sync::Arc;

use beacon::hash::hash_bytes;
use beaconstate::BeaconState;
use beaconstate::Config;
use beaconstate::Forms;
use beaconstate::Preset;
use beaconstate::place::numbers;
use bls12_381::g1::G1Affine;

use crate::access;
use crate::math;
use crate::parts;
use crate::refusal::Refusal;
use crate::refusal::add;
use crate::refusal::div;
use crate::refusal::ensure;
use crate::refusal::item;
use crate::refusal::mul;
use crate::refusal::refuse;
use crate::refusal::rem;
use crate::shuffle;

pub struct Shuffling {
    pub epoch: u64,
    pub seed: [u8; 32],
    pub list: Vec<u32>,
    pub committees_per_slot: u64,
}

impl Shuffling {
    pub fn committee(&self, preset: &Preset, slot: u64, index: u64) -> Result<&[u32], Refusal> {
        ensure(index < self.committees_per_slot, "no such committee")?;
        let count = mul(self.committees_per_slot, preset.slots_per_epoch)?;
        let at = add(mul(rem(slot, preset.slots_per_epoch)?, self.committees_per_slot)?, index)?;
        let total = self.list.len() as u64;
        let start = div(mul(total, at)?, count)? as usize;
        let end = div(mul(total, add(at, 1)?)?, count)? as usize;
        match self.list.get(start..end) {
            Some(members) => Ok(members),
            None => refuse("no such committee"),
        }
    }
}

impl Shuffling {
    pub fn slot_members(&self, preset: &Preset, slot: u64) -> &[u32] {
        match self.slot_span(preset, slot) {
            Ok((start, end)) => self.list.get(start..end).unwrap_or(&[]),
            Err(_) => &[],
        }
    }

    fn slot_span(&self, preset: &Preset, slot: u64) -> Result<(usize, usize), Refusal> {
        let count = mul(self.committees_per_slot, preset.slots_per_epoch)?;
        let first = mul(rem(slot, preset.slots_per_epoch)?, self.committees_per_slot)?;
        let total = self.list.len() as u64;
        let start = div(mul(total, first)?, count)? as usize;
        let end = div(mul(total, add(first, self.committees_per_slot)?)?, count)? as usize;
        Ok((start, end))
    }
}

pub struct SyncMembers {
    pub root: [u8; 32],
    pub indices: Vec<u32>,
    pub aggregate: Option<G1Affine>,
}

pub struct Vote {
    pub data: [u8; 128],
    pub attesters: Vec<u32>,
}

pub struct PayloadVote {
    pub data: [u8; 42],
    pub positions: Vec<u16>,
    pub attesters: Vec<u32>,
}

pub struct Votes {
    pub attestations: Vec<Vote>,
    pub payload_attestations: Vec<PayloadVote>,
    pub equivocators: Vec<u32>,
    pub slashed: Vec<u32>,
}

impl Votes {
    pub fn new() -> Votes {
        Votes { attestations: Vec::new(), payload_attestations: Vec::new(), equivocators: Vec::new(), slashed: Vec::new() }
    }
}

pub struct Context {
    pub config: Config,
    pub verify: bool,
    generation: u64,
    shufflings: Vec<Arc<Shuffling>>,
    actives: Vec<(u64, Arc<Vec<u32>>)>,
    total: Option<(u64, u64)>,
    pub sync: Option<Arc<SyncMembers>>,
    pub later: Option<Arc<Forms>>,
    seed: Option<[u8; 32]>,
    batches: u64,
    pub threads: usize,
    votes: Option<Votes>,
}

pub fn active_indices(state: &BeaconState, epoch: u64) -> Vec<u32> {
    let count = state.validator_count();
    let lanes = parts::lanes(state.threads(), count, parts::LEAST_PER_LANE);
    parts::joined(parts::in_parts(count, lanes, |start: usize, end: usize| -> Vec<u32> {
        let mut out: Vec<u32> = Vec::with_capacity(end.saturating_sub(start));
        let mut index = start;
        while index < end {
            if access::is_active(state, index, epoch) {
                out.push(index as u32);
            }
            index += 1;
        }
        out
    }))
}

pub fn proposer_seed(seed: &[u8; 32], slot: u64) -> [u8; 32] {
    let mut input = [0u8; 40];
    input[..32].copy_from_slice(seed);
    input[32..].copy_from_slice(&slot.to_le_bytes());
    hash_bytes(input.as_slice())
}

pub struct Dice {
    seed: [u8; 32],
    block: u64,
    digest: [u8; 32],
}

impl Dice {
    pub fn new(seed: &[u8; 32]) -> Dice {
        Dice { seed: *seed, block: u64::MAX, digest: [0u8; 32] }
    }

    pub fn value(&mut self, at: u64) -> u64 {
        if at / 16 != self.block {
            let mut input = [0u8; 40];
            input[..32].copy_from_slice(&self.seed);
            input[32..].copy_from_slice(&(at / 16).to_le_bytes());
            self.digest = hash_bytes(input.as_slice());
            self.block = at / 16;
        }
        let offset = ((at % 16) * 2) as usize;
        (self.digest[offset] as u64) | ((self.digest[offset + 1] as u64) << 8)
    }

    pub fn accepts(&mut self, preset: &Preset, effective: u64, at: u64) -> bool {
        (effective as u128) * 65535 >= (preset.max_effective_balance_electra as u128) * (self.value(at) as u128)
    }
}

pub fn compute_proposer_index(preset: &Preset, state: &BeaconState, indices: &[u32], seed: &[u8; 32]) -> Result<u64, Refusal> {
    let total = indices.len() as u64;
    ensure(total > 0, "no active validators")?;
    let held = shuffle::pivots(total, seed, preset.shuffle_round_count as u8);
    let effective = state.effective_balances();
    let mut dice = Dice::new(seed);
    let mut at: u64 = 0;
    loop {
        let place = match shuffle::shuffled_index_with(at % total, &held) {
            Some(place) => place,
            None => return refuse("no shuffled index"),
        };
        let candidate = item(indices, place as usize)?;
        if dice.accepts(preset, item(effective, candidate as usize)?, at) {
            return Ok(candidate as u64);
        }
        at = add(at, 1)?;
    }
}

impl Context {
    pub fn new(config: &Config) -> Context {
        Context { config: config.clone(), verify: true, generation: 0, shufflings: Vec::new(), actives: Vec::new(), total: None, sync: None, later: None, seed: None, batches: 0, threads: 0, votes: None }
    }

    pub fn preset(&self) -> &Preset {
        &self.config.preset
    }

    pub fn set_seed(&mut self, seed: [u8; 32]) {
        self.seed = Some(seed);
        self.batches = 0;
    }

    pub fn collect_votes(&mut self, wanted: bool) {
        self.votes = if wanted { Some(Votes::new()) } else { None };
    }

    pub fn collects_votes(&self) -> bool {
        self.votes.is_some()
    }

    pub fn take_votes(&mut self) -> Votes {
        match self.votes.as_mut() {
            Some(held) => std::mem::replace(held, Votes::new()),
            None => Votes::new(),
        }
    }

    pub fn drop_votes(&mut self) {
        if self.votes.is_some() {
            self.votes = Some(Votes::new());
        }
    }

    pub fn note_attestation(&mut self, data: &[u8], attesters: Vec<u32>) {
        if let Some(held) = self.votes.as_mut() {
            if data.len() == 128 {
                let mut own = [0u8; 128];
                own.copy_from_slice(data);
                held.attestations.push(Vote { data: own, attesters: attesters });
            }
        }
    }

    pub fn note_payload_attestation(&mut self, data: &[u8], positions: Vec<u16>, attesters: Vec<u32>) {
        if let Some(held) = self.votes.as_mut() {
            if data.len() == 42 {
                let mut own = [0u8; 42];
                own.copy_from_slice(data);
                held.payload_attestations.push(PayloadVote { data: own, positions: positions, attesters: attesters });
            }
        }
    }

    pub fn note_slashed(&mut self, index: u32) {
        if let Some(held) = self.votes.as_mut() {
            held.slashed.push(index);
        }
    }

    pub fn note_equivocator(&mut self, index: u32) {
        if let Some(held) = self.votes.as_mut() {
            held.equivocators.push(index);
        }
    }

    pub fn factors(&mut self, count: usize) -> Option<Vec<u64>> {
        let seed = self.seed?;
        let batch = self.batches;
        self.batches = self.batches.wrapping_add(1);
        let mut out: Vec<u64> = Vec::with_capacity(count);
        let mut block: u64 = 0;
        while out.len() < count {
            let mut input = [0u8; 48];
            input[..32].copy_from_slice(&seed);
            input[32..40].copy_from_slice(&batch.to_le_bytes());
            input[40..].copy_from_slice(&block.to_le_bytes());
            let digest = hash_bytes(input.as_slice());
            let mut at: usize = 0;
            while at < 32 && out.len() < count {
                let value = beaconstate::bytes::u64_at(digest.as_slice(), at);
                out.push(if value == 0 { 1 } else { value });
                at += 8;
            }
            block = block.wrapping_add(1);
        }
        Some(out)
    }

    pub fn refresh(&mut self, state: &BeaconState) {
        if state.generation() != self.generation {
            self.forget();
            self.generation = state.generation();
        }
    }

    pub fn forget(&mut self) {
        self.shufflings.clear();
        self.actives.clear();
        self.total = None;
        self.sync = None;
    }

    pub fn forget_totals(&mut self) {
        self.total = None;
    }

    pub fn hold_total(&mut self, state: &BeaconState, epoch: u64, total: u64) {
        self.refresh(state);
        self.total = Some((epoch, total));
    }

    pub fn hold_active(&mut self, state: &BeaconState, epoch: u64, list: Vec<u32>) {
        self.refresh(state);
        self.actives.retain(|held| held.0 != epoch);
        if self.actives.len() >= 3 {
            self.actives.remove(0);
        }
        self.actives.push((epoch, Arc::new(list)));
    }

    pub fn active(&mut self, state: &BeaconState, epoch: u64) -> Arc<Vec<u32>> {
        self.refresh(state);
        for held in self.actives.iter() {
            if held.0 == epoch {
                return held.1.clone();
            }
        }
        self.hold_active(state, epoch, active_indices(state, epoch));
        match self.actives.last() {
            Some(held) => held.1.clone(),
            None => Arc::new(Vec::new()),
        }
    }

    pub fn shuffling(&mut self, state: &BeaconState, epoch: u64) -> Result<Arc<Shuffling>, Refusal> {
        self.refresh(state);
        let preset = self.config.preset;
        let seed = access::seed(&preset, state, epoch, &access::DOMAIN_BEACON_ATTESTER)?;
        for held in self.shufflings.iter() {
            if held.epoch == epoch && held.seed == seed {
                return Ok(held.clone());
            }
        }
        let mut list = self.active(state, epoch).as_ref().clone();
        let per_slot = div(div(list.len() as u64, preset.slots_per_epoch)?, preset.target_committee_size)?;
        let capped = if per_slot > preset.max_committees_per_slot { preset.max_committees_per_slot } else { per_slot };
        let committees_per_slot = if capped < 1 { 1 } else { capped };
        ensure(shuffle::shuffle_list(list.as_mut_slice(), &seed, preset.shuffle_round_count as u8, state.threads()), "the shuffle did not end")?;
        let made = Arc::new(Shuffling { epoch: epoch, seed: seed, list: list, committees_per_slot: committees_per_slot });
        if self.shufflings.len() >= 4 {
            self.shufflings.remove(0);
        }
        self.shufflings.push(made.clone());
        Ok(made)
    }

    pub fn total_active_balance(&mut self, state: &BeaconState) -> Result<u64, Refusal> {
        self.refresh(state);
        let preset = self.config.preset;
        let epoch = access::current_epoch(&preset, state);
        if let Some((held, total)) = self.total {
            if held == epoch {
                return Ok(total);
            }
        }
        let effective = state.effective_balances();
        let mut sum: u64 = 0;
        let mut index: usize = 0;
        while index < effective.len() {
            if access::is_active(state, index, epoch) {
                sum = add(sum, effective[index])?;
            }
            index += 1;
        }
        let total = if sum > preset.effective_balance_increment { sum } else { preset.effective_balance_increment };
        self.total = Some((epoch, total));
        Ok(total)
    }

    pub fn base_reward_per_increment(&mut self, state: &BeaconState) -> Result<u64, Refusal> {
        let total = self.total_active_balance(state)?;
        let preset = self.config.preset;
        match math::base_reward_per_increment(preset.effective_balance_increment, preset.base_reward_factor, total) {
            Some(reward) => Ok(reward),
            None => refuse("no base reward"),
        }
    }

    pub fn proposer_index(&self, state: &BeaconState) -> Result<usize, Refusal> {
        let preset = self.config.preset;
        let lookahead = state.numbers(numbers::PROPOSER_LOOKAHEAD);
        let at = rem(access::slot(state), preset.slots_per_epoch)? as usize;
        let index = match lookahead.get(at) {
            Some(index) => *index,
            None => return refuse("no proposer lookahead"),
        };
        ensure(index < state.validator_count() as u64, "the proposer is not a validator")?;
        Ok(index as usize)
    }

    pub fn proposer_indices(&mut self, state: &BeaconState, epoch: u64) -> Result<Vec<u64>, Refusal> {
        let preset = self.config.preset;
        let mut indices = self.active(state, epoch);
        if state.fork().is_gloas() {
            let slashed = state.slashed();
            let all = indices.as_slice();
            let lanes = parts::lanes(state.threads(), all.len(), parts::LEAST_PER_LANE);
            let any = parts::in_parts(all.len(), lanes, |start: usize, end: usize| -> bool {
                for index in all.get(start..end).unwrap_or(&[]).iter() {
                    if slashed.get(*index as usize) != Some(&0) {
                        return true;
                    }
                }
                false
            });
            if any.iter().any(|found| *found) {
                let mut left = all.to_vec();
                left.retain(|index| slashed.get(*index as usize) == Some(&0));
                indices = Arc::new(left);
            }
        }
        let seed = access::seed(&preset, state, epoch, &access::DOMAIN_BEACON_PROPOSER)?;
        let first = mul(epoch, preset.slots_per_epoch)?;
        add(first, preset.slots_per_epoch)?;
        let per_epoch = preset.slots_per_epoch as usize;
        let lanes = parts::lanes(state.threads(), per_epoch, 1);
        let indices = indices.as_slice();
        let preset = &preset;
        let seed = &seed;
        let made = parts::in_parts(per_epoch, lanes, |start: usize, end: usize| -> Result<Vec<u64>, Refusal> {
            let mut out: Vec<u64> = Vec::with_capacity(end.saturating_sub(start));
            let mut at = start;
            while at < end {
                let own = proposer_seed(seed, add(first, at as u64)?);
                out.push(compute_proposer_index(preset, state, indices, &own)?);
                at += 1;
            }
            Ok(out)
        });
        let mut whole: Vec<Vec<u64>> = Vec::with_capacity(made.len());
        for part in made {
            whole.push(part?);
        }
        Ok(parts::joined(whole))
    }
}
