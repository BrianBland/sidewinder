use std::sync::Arc;

use beaconstate::BeaconState;
use beaconstate::Preset;
use beaconstate::place::blob;
use beaconstate::place::numbers;
use beaconstate::place::records;
use bls12_381::fp::Fp;
use bls12_381::g1::G1_AFFINE_INFINITY;
use bls12_381::g1::G1_INFINITY;
use bls12_381::g1::G1Affine;
use bls12_381::g1::G1Projective;
use bls12_381::g1::g1_add_affine;
use bls12_381::g1::g1_neg;
use bls12_381::g1::g1_to_affine;
use statetransition::Context;
use statetransition::Refusal;
use statetransition::access;
use statetransition::context::Shuffling;

use crate::roots::domain_of;
use crate::roots::fork_data_root;
use crate::wire::Bits;

pub const KEY_CHUNK: usize = 4096;
pub const NO_VALIDATOR: u32 = u32::MAX;

#[derive(Clone)]
pub struct KeyTable {
    pub chunks: Vec<Arc<Vec<[u64; 12]>>>,
    pub count: usize,
}

fn flat(point: &G1Affine) -> [u64; 12] {
    let mut out = [0u64; 12];
    if !point.infinity {
        out[0..6].copy_from_slice(&point.x.limbs);
        out[6..12].copy_from_slice(&point.y.limbs);
    }
    out
}

fn raised(limbs: &[u64; 12]) -> Option<G1Affine> {
    let mut x = [0u64; 6];
    let mut y = [0u64; 6];
    x.copy_from_slice(&limbs[0..6]);
    y.copy_from_slice(&limbs[6..12]);
    let mut any: u64 = 0;
    let mut at: usize = 0;
    while at < 12 {
        any |= limbs[at];
        at += 1;
    }
    if any == 0 { None } else { Some(G1Affine { x: Fp { limbs: x }, y: Fp { limbs: y }, infinity: false }) }
}

impl KeyTable {
    pub fn new() -> KeyTable {
        KeyTable { chunks: Vec::new(), count: 0 }
    }

    pub fn point(&self, index: u64) -> Option<G1Affine> {
        if index >= self.count as u64 {
            return None;
        }
        let at = index as usize;
        let chunk = &self.chunks[at / KEY_CHUNK];
        raised(&chunk[at % KEY_CHUNK])
    }

    pub fn has(&self, index: u64) -> bool {
        self.point(index).is_some()
    }

    pub fn grown(&self, added: &[(u32, G1Affine)], count: usize) -> KeyTable {
        let wanted = if count > self.count { count } else { self.count };
        let chunks = (wanted + KEY_CHUNK - 1) / KEY_CHUNK;
        let mut fresh: Vec<Option<Vec<[u64; 12]>>> = Vec::with_capacity(chunks);
        let mut at: usize = 0;
        while at < chunks {
            fresh.push(None);
            at += 1;
        }
        at = self.chunks.len();
        while at < chunks {
            fresh[at] = Some(vec![[0u64; 12]; KEY_CHUNK]);
            at += 1;
        }
        at = 0;
        while at < added.len() {
            let index = added[at].0 as usize;
            if index < wanted {
                let chunk = index / KEY_CHUNK;
                if fresh[chunk].is_none() {
                    let mut copy: Vec<[u64; 12]> = Vec::with_capacity(KEY_CHUNK);
                    copy.extend_from_slice(self.chunks[chunk].as_slice());
                    fresh[chunk] = Some(copy);
                }
                if let Some(held) = fresh[chunk].as_mut() {
                    held[index % KEY_CHUNK] = flat(&added[at].1);
                }
            }
            at += 1;
        }
        let mut out: Vec<Arc<Vec<[u64; 12]>>> = Vec::with_capacity(chunks);
        at = 0;
        while at < chunks {
            match fresh[at].take() {
                Some(made) => out.push(Arc::new(made)),
                None => out.push(self.chunks[at].clone()),
            }
            at += 1;
        }
        KeyTable { chunks: out, count: wanted }
    }
}

pub struct Committees {
    pub epoch: u64,
    pub decision: [u8; 32],
    pub shuffling: Arc<Shuffling>,
    pub sums: Vec<G1Affine>,
}

impl Committees {
    pub fn per_slot(&self) -> u64 {
        self.shuffling.committees_per_slot
    }

    pub fn range(&self, slots_per_epoch: u64, slot: u64, index: u64) -> Option<(usize, usize)> {
        let per_slot = self.shuffling.committees_per_slot;
        if index >= per_slot || slots_per_epoch == 0 {
            return None;
        }
        let count = (per_slot as u128) * (slots_per_epoch as u128);
        let at = ((slot % slots_per_epoch) as u128) * (per_slot as u128) + (index as u128);
        let total = self.shuffling.list.len() as u128;
        Some(((total * at / count) as usize, (total * (at + 1) / count) as usize))
    }

    pub fn committee(&self, slots_per_epoch: u64, slot: u64, index: u64) -> Option<&[u32]> {
        let (start, end) = self.range(slots_per_epoch, slot, index)?;
        Some(&self.shuffling.list[start..end])
    }

    pub fn sum(&self, slots_per_epoch: u64, slot: u64, index: u64) -> Option<G1Affine> {
        let per_slot = self.shuffling.committees_per_slot;
        if index >= per_slot || slots_per_epoch == 0 {
            return None;
        }
        let at = ((slot % slots_per_epoch) * per_slot + index) as usize;
        if at < self.sums.len() && !self.sums[at].infinity { Some(self.sums[at]) } else { None }
    }

    pub fn add_sums(&mut self, keys: &KeyTable, slots_per_epoch: u64) {
        let per_slot = self.shuffling.committees_per_slot;
        let count = (per_slot * slots_per_epoch) as usize;
        let mut sums: Vec<G1Affine> = Vec::with_capacity(count);
        let mut slot: u64 = 0;
        while slot < slots_per_epoch {
            let mut index: u64 = 0;
            while index < per_slot {
                let mut total = G1_INFINITY;
                let mut whole = true;
                if let Some(members) = self.committee(slots_per_epoch, slot, index) {
                    let mut at: usize = 0;
                    while at < members.len() {
                        match keys.point(members[at] as u64) {
                            Some(point) => total = g1_add_affine(&total, &point),
                            None => whole = false,
                        }
                        at += 1;
                    }
                }
                sums.push(if whole { g1_to_affine(&total) } else { G1_AFFINE_INFINITY });
                index += 1;
            }
            slot += 1;
        }
        self.sums = sums;
    }
}

pub struct SyncMembers {
    pub members: Vec<u32>,
}

impl SyncMembers {
    pub fn holds(&self, validator: u64, start: usize, end: usize) -> bool {
        let mut at = start;
        while at < end && at < self.members.len() {
            if self.members[at] != NO_VALIDATOR && self.members[at] as u64 == validator {
                return true;
            }
            at += 1;
        }
        false
    }
}

#[derive(Clone)]
pub struct Epochs {
    pub epoch: u64,
    pub validator_count: u64,
    pub keys: KeyTable,
    pub genesis_validators_root: [u8; 32],
    pub fork_previous: [u8; 4],
    pub fork_current: [u8; 4],
    pub fork_epoch: u64,
    pub fork_roots: [[u8; 32]; 2],
    pub committees: Vec<Arc<Committees>>,
    pub proposers_epoch: u64,
    pub proposers: Vec<u64>,
    pub proposer_decisions: [[u8; 32]; 2],
    pub sync_current: Arc<SyncMembers>,
    pub sync_next: Arc<SyncMembers>,
    pub ptc_size: usize,
    pub ptc: Arc<Vec<u64>>,
}

impl Epochs {
    pub fn domain(&self, kind: &[u8; 4], epoch: u64) -> [u8; 32] {
        domain_of(kind, &self.fork_roots[if epoch < self.fork_epoch { 0 } else { 1 }])
    }

    pub fn domain_with(&self, kind: &[u8; 4], version: &[u8; 4]) -> [u8; 32] {
        domain_of(kind, &fork_data_root(version, &self.genesis_validators_root))
    }

    pub fn committees_of(&self, epoch: u64, decision: &[u8; 32]) -> Option<&Committees> {
        let mut at: usize = 0;
        while at < self.committees.len() {
            if self.committees[at].epoch == epoch && self.committees[at].decision == *decision {
                return Some(&self.committees[at]);
            }
            at += 1;
        }
        None
    }

    pub fn proposer(&self, slots_per_epoch: u64, slot: u64, decision: &[u8; 32]) -> Option<u64> {
        if slots_per_epoch == 0 {
            return None;
        }
        let epoch = slot / slots_per_epoch;
        if epoch < self.proposers_epoch || epoch - self.proposers_epoch > 1 {
            return None;
        }
        let which = (epoch - self.proposers_epoch) as usize;
        if self.proposer_decisions[which] != *decision {
            return None;
        }
        let at = (which as u64) * slots_per_epoch + slot % slots_per_epoch;
        if at < self.proposers.len() as u64 { Some(self.proposers[at as usize]) } else { None }
    }

    pub fn ptc_of(&self, slots_per_epoch: u64, slot: u64) -> Option<&[u64]> {
        if slots_per_epoch == 0 || self.ptc_size == 0 {
            return None;
        }
        let epoch = slot / slots_per_epoch;
        if epoch.saturating_add(1) < self.epoch || epoch > self.epoch.saturating_add(1) {
            return None;
        }
        let place = ((epoch + 1 - self.epoch) * slots_per_epoch + slot % slots_per_epoch) as usize;
        let start = place.checked_mul(self.ptc_size)?;
        let end = start.checked_add(self.ptc_size)?;
        if end > self.ptc.len() {
            return None;
        }
        Some(&self.ptc[start..end])
    }

    pub fn sync_for(&self, sync_period_epochs: u64, epoch_after: u64) -> &SyncMembers {
        if sync_period_epochs != 0 && self.epoch / sync_period_epochs == epoch_after / sync_period_epochs {
            &self.sync_current
        } else {
            &self.sync_next
        }
    }

    pub fn key_sum(&self, members: &[u32], bits: &Bits, whole: Option<G1Affine>) -> Option<G1Projective> {
        if members.len() != bits.len as usize {
            return None;
        }
        let set = bits.count() as usize;
        let subtract = match whole {
            Some(_) => 2 * set > members.len(),
            None => false,
        };
        let mut picked: Vec<G1Affine> = Vec::with_capacity(if subtract { members.len() - set } else { set });
        let words = bits.word_count();
        let mut word: usize = 0;
        while word < words {
            let mut left = if subtract { !bits.words[word] } else { bits.words[word] };
            if subtract && word + 1 == words && bits.len % 64 != 0 {
                left &= (1u64 << (bits.len % 64)) - 1;
            }
            while left != 0 {
                let at = word * 64 + (left.trailing_zeros() as usize);
                left &= left - 1;
                picked.push(self.keys.point(members[at] as u64)?);
            }
            word += 1;
        }
        let mut total = G1_INFINITY;
        let mut at: usize = 0;
        while at < picked.len() {
            total = g1_add_affine(&total, &picked[at]);
            at += 1;
        }
        if subtract {
            if let Some(sum) = whole {
                return Some(g1_add_affine(&g1_neg(&total), &sum));
            }
        }
        Some(total)
    }
}

pub struct Known {
    pub head: Arc<Epochs>,
    pub others: Vec<Arc<Epochs>>,
}

impl Known {
    pub fn new(head: Arc<Epochs>) -> Known {
        Known { head: head, others: Vec::new() }
    }

    pub fn committees(&self, epoch: u64, decision: &[u8; 32]) -> Option<(&Epochs, &Committees)> {
        if let Some(found) = self.head.committees_of(epoch, decision) {
            return Some((&self.head, found));
        }
        let mut at: usize = 0;
        while at < self.others.len() {
            if let Some(found) = self.others[at].committees_of(epoch, decision) {
                return Some((&self.others[at], found));
            }
            at += 1;
        }
        None
    }

    pub fn only(&self, epoch: u64) -> Option<(&Epochs, &Committees)> {
        let mut found: Option<(&Epochs, &Committees)> = None;
        let mut which: usize = 0;
        while which <= self.others.len() {
            let epochs: &Epochs = if which == 0 { &self.head } else { &self.others[which - 1] };
            let mut at: usize = 0;
            while at < epochs.committees.len() {
                let held: &Committees = &epochs.committees[at];
                if held.epoch == epoch {
                    match found {
                        Some((_, first)) => {
                            if first.decision != held.decision {
                                return None;
                            }
                        }
                        None => found = Some((epochs, held)),
                    }
                }
                at += 1;
            }
            which += 1;
        }
        found
    }

    pub fn proposer(&self, slots_per_epoch: u64, slot: u64, decision: &[u8; 32]) -> Option<u64> {
        if let Some(found) = self.head.proposer(slots_per_epoch, slot, decision) {
            return Some(found);
        }
        let mut at: usize = 0;
        while at < self.others.len() {
            if let Some(found) = self.others[at].proposer(slots_per_epoch, slot, decision) {
                return Some(found);
            }
            at += 1;
        }
        None
    }
}

pub fn sync_members(state: &mut BeaconState, id: usize) -> SyncMembers {
    let mut keys: Vec<[u8; 48]> = Vec::new();
    {
        let bytes = state.blob(id);
        let count = bytes.len() / 48;
        let mut at: usize = 0;
        while at + 1 < count {
            let mut key = [0u8; 48];
            key.copy_from_slice(&bytes[48 * at..48 * at + 48]);
            keys.push(key);
            at += 1;
        }
    }
    let mut members: Vec<u32> = Vec::with_capacity(keys.len());
    let mut at: usize = 0;
    while at < keys.len() {
        members.push(match state.find_validator(&keys[at]) {
            Some(index) => index as u32,
            None => NO_VALIDATOR,
        });
        at += 1;
    }
    SyncMembers { members: members }
}

pub fn committees_of_state(ctx: &mut Context, state: &BeaconState, epoch: u64, decision: &[u8; 32], earlier: Option<&Epochs>) -> Result<Arc<Committees>, Refusal> {
    let shuffling = ctx.shuffling(state, epoch)?;
    if let Some(held) = earlier {
        let mut at: usize = 0;
        while at < held.committees.len() {
            let other = &held.committees[at];
            if other.epoch == epoch && other.decision == *decision && other.shuffling.seed == shuffling.seed && other.shuffling.list.len() == shuffling.list.len() {
                return Ok(other.clone());
            }
            at += 1;
        }
    }
    Ok(Arc::new(Committees { epoch: epoch, decision: *decision, shuffling: shuffling, sums: Vec::new() }))
}

pub struct Wanted {
    pub all_keys: bool,
    pub sums: bool,
}

pub fn of_state(ctx: &mut Context, state: &mut BeaconState, decisions: &[[u8; 32]; 3], earlier: Option<&Epochs>, wanted: &Wanted) -> Result<Epochs, Refusal> {
    let preset: Preset = ctx.config.preset;
    let epoch = access::current_epoch(&preset, state);
    let count = state.validator_count();
    let mut committees: Vec<Arc<Committees>> = Vec::with_capacity(3);
    if epoch > 0 {
        committees.push(committees_of_state(ctx, state, epoch - 1, &decisions[0], earlier)?);
    }
    committees.push(committees_of_state(ctx, state, epoch, &decisions[1], earlier)?);
    if epoch < u64::MAX {
        committees.push(committees_of_state(ctx, state, epoch + 1, &decisions[2], earlier)?);
    }
    let sync_current = Arc::new(sync_members(state, blob::CURRENT_SYNC_COMMITTEE));
    let sync_next = Arc::new(sync_members(state, blob::NEXT_SYNC_COMMITTEE));
    let held = match earlier {
        Some(other) => other.keys.clone(),
        None => KeyTable::new(),
    };
    let mut missing: Vec<u32> = Vec::new();
    if wanted.all_keys {
        let mut index: usize = 0;
        while index < count {
            if !held.has(index as u64) {
                missing.push(index as u32);
            }
            index += 1;
        }
    } else {
        let mut marked: Vec<u64> = vec![0u64; count / 64 + 1];
        let mut which: usize = 0;
        while which < committees.len() + 2 {
            let list: &[u32] = if which < committees.len() {
                committees[which].shuffling.list.as_slice()
            } else if which == committees.len() {
                sync_current.members.as_slice()
            } else {
                sync_next.members.as_slice()
            };
            let mut at: usize = 0;
            while at < list.len() {
                let index = list[at] as usize;
                if index < count && (marked[index / 64] >> (index % 64)) & 1 == 0 {
                    marked[index / 64] |= 1u64 << (index % 64);
                    if !held.has(index as u64) {
                        missing.push(index as u32);
                    }
                }
                at += 1;
            }
            which += 1;
        }
    }
    state.warm_points(missing.as_slice());
    let mut added: Vec<(u32, G1Affine)> = Vec::with_capacity(missing.len());
    let mut at: usize = 0;
    while at < missing.len() {
        if let Some(point) = state.point(missing[at] as usize) {
            added.push((missing[at], point));
        }
        at += 1;
    }
    let keys = held.grown(added.as_slice(), count);
    if wanted.sums {
        at = 0;
        while at < committees.len() {
            if committees[at].sums.is_empty() {
                let mut made = Committees { epoch: committees[at].epoch, decision: committees[at].decision, shuffling: committees[at].shuffling.clone(), sums: Vec::new() };
                made.add_sums(&keys, preset.slots_per_epoch);
                committees[at] = Arc::new(made);
            }
            at += 1;
        }
    }
    let fork = state.blob(blob::FORK);
    let mut fork_previous = [0u8; 4];
    let mut fork_current = [0u8; 4];
    fork_previous.copy_from_slice(&fork[0..4]);
    fork_current.copy_from_slice(&fork[4..8]);
    let fork_epoch = crate::wire::number(fork, 8);
    let genesis_validators_root = access::genesis_validators_root(state);
    let lookahead = state.numbers(numbers::PROPOSER_LOOKAHEAD);
    let mut proposers: Vec<u64> = Vec::with_capacity(lookahead.len());
    proposers.extend_from_slice(lookahead);
    let mut ptc: Vec<u64> = Vec::new();
    let mut ptc_size: usize = 0;
    if state.fork().is_gloas() {
        ptc_size = preset.ptc_size as usize;
        let window = state.record_bytes(records::PTC_WINDOW);
        ptc.reserve(window.len() / 8);
        let mut place: usize = 0;
        while place + 8 <= window.len() {
            ptc.push(crate::wire::number(window, place));
            place += 8;
        }
    }
    Ok(Epochs {
        epoch: epoch,
        validator_count: count as u64,
        keys: keys,
        genesis_validators_root: genesis_validators_root,
        fork_previous: fork_previous,
        fork_current: fork_current,
        fork_epoch: fork_epoch,
        fork_roots: [fork_data_root(&fork_previous, &genesis_validators_root), fork_data_root(&fork_current, &genesis_validators_root)],
        committees: committees,
        proposers_epoch: epoch,
        proposers: proposers,
        proposer_decisions: [decisions[1], decisions[2]],
        sync_current: sync_current,
        sync_next: sync_next,
        ptc_size: ptc_size,
        ptc: Arc::new(ptc),
    })
}
