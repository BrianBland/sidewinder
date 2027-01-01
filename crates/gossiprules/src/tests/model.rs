use beaconstate::bytes::number_chunk;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Arc;

use beacon::schema::TypeId;
use beacon::signature::compressed;
use beacon::signature::hash_to_curve;
use beacon::signature::joined;
use beaconstate::Config;
use beaconstate::Fork;
use beaconstate::Forms;
use beacon::preset::MINIMAL;
use bls12_381::g1::G1_GENERATOR;
use bls12_381::g1::G1Affine;
use bls12_381::g1::g1_from_affine;
use bls12_381::g1::g1_mul_u64;
use bls12_381::g1::g1_to_affine;
use bls12_381::g2::g2_from_affine;
use bls12_381::g2::g2_mul_u64;
use bls12_381::g2::g2_to_affine;
use sha256::sha256;
use statetransition::context::Shuffling;

use crate::attestation;
use crate::batch;
use crate::batch::Factors;
use crate::chain::PlainBlock;
use crate::chain::PlainChain;
use crate::chain::Status;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::settle;
use crate::epochs::Committees;
use crate::epochs::Epochs;
use crate::epochs::KeyTable;
use crate::epochs::Known;
use crate::rules::Rules;
use crate::seen::Seen;
use crate::verdict::Awaited;
use crate::verdict::Kind;
use crate::verdict::kind;
use crate::verdict::Refusal;
use crate::verdict::Verdict;
use crate::view::View;
use crate::wire;

pub const VALIDATORS: u64 = 96;
pub const SLOTS: u64 = 8;
pub const GENESIS_MS: u64 = 1_000_000;
pub const SLOT_MS: u64 = 6_000;
pub const DISPARITY_MS: u64 = 500;
pub const AGGREGATORS: u64 = 2;
pub const PER_SLOT: [u64; 5] = [1, 2, 2, 4, 2];
pub const HEAD_SLOT: u64 = 26;
const ATTESTER: [u8; 4] = [1, 0, 0, 0];
const SELECTION: [u8; 4] = [5, 0, 0, 0];
const AGGREGATE_AND_PROOF: [u8; 4] = [6, 0, 0, 0];
const VERSION: [u8; 4] = [7, 0, 0, 1];

pub type Fault = (Kind, &'static str);

fn reason_of(verdict: &Verdict) -> &'static str {
    match verdict {
        Ok(()) => "",
        Err(Refusal::Ignore(reason) | Refusal::Reject(reason) | Refusal::Wait(reason, _)) => reason,
    }
}

pub struct Dice {
    state: u64,
}

impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice { state: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1 }
    }

    pub fn next(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }

    pub fn chance(&mut self, of: u64) -> bool {
        self.below(of) == 0
    }
}

pub fn root_of(branch: u8, slot: u64) -> [u8; 32] {
    let mut root = [0u8; 32];
    root[0] = branch;
    root[1] = slot as u8;
    root
}

pub struct Store {
    pub blocks: BTreeMap<[u8; 32], ([u8; 32], u64)>,
    pub states: BTreeSet<[u8; 32]>,
    pub finalized: (u64, [u8; 32]),
    pub committees: Vec<Vec<Vec<u64>>>,
    pub head: [u8; 32],
}

impl Store {
    pub fn ancestor(&self, root: &[u8; 32], slot: u64) -> [u8; 32] {
        let (parent, at) = self.blocks[root];
        if at > slot { self.ancestor(&parent, slot) } else { *root }
    }

    pub fn checkpoint_block(&self, root: &[u8; 32], epoch: u64) -> [u8; 32] {
        self.ancestor(root, epoch * SLOTS)
    }

    pub fn committee(&self, slot: u64, index: u64) -> &Vec<u64> {
        let epoch = (slot / SLOTS) as usize;
        &self.committees[epoch][((slot % SLOTS) * PER_SLOT[epoch] + index) as usize]
    }
}

pub fn is_future_slot(slot: u64, now_ms: u64) -> bool {
    let with_disparity = now_ms + DISPARITY_MS;
    if with_disparity < GENESIS_MS {
        return true;
    }
    (with_disparity - GENESIS_MS) / SLOT_MS < slot
}

pub fn is_within_slot_range(slot: u64, range: u64, now_ms: u64) -> bool {
    if is_future_slot(slot, now_ms) {
        return false;
    }
    let end = GENESIS_MS + (slot + range + 1) * SLOT_MS;
    !(end + DISPARITY_MS < now_ms)
}

pub fn is_within_epoch(epoch: u64, now_ms: u64) -> bool {
    is_within_slot_range(epoch * SLOTS, SLOTS - 1, now_ms)
}

pub fn is_current_or_previous_epoch(epoch: u64, now_ms: u64) -> bool {
    is_within_epoch(epoch, now_ms) || is_within_epoch(epoch + 1, now_ms)
}

pub fn is_non_strict_superset(seen: &BTreeSet<Vec<bool>>, fresh: &[bool]) -> bool {
    for prior in seen {
        if prior.len() != fresh.len() {
            continue;
        }
        if prior.iter().zip(fresh.iter()).all(|(old, new)| *old || !*new) {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub slot: u64,
    pub index: u64,
    pub block: [u8; 32],
    pub source_epoch: u64,
    pub source_root: [u8; 32],
    pub target_epoch: u64,
    pub target_root: [u8; 32],
}

impl Vote {
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&self.block);
        out.extend_from_slice(&self.source_epoch.to_le_bytes());
        out.extend_from_slice(&self.source_root);
        out.extend_from_slice(&self.target_epoch.to_le_bytes());
        out.extend_from_slice(&self.target_root);
        out
    }
}

#[derive(Clone)]
pub struct Aggregate {
    pub aggregator: u64,
    pub vote: Vote,
    pub committee_bits: u8,
    pub bits: Vec<bool>,
    pub proof: [u8; 96],
    pub proof_well: bool,
    pub signature: [u8; 96],
    pub signed_well: bool,
    pub joined: [u8; 96],
    pub joined_well: bool,
}

#[derive(Clone)]
pub struct Sent {
    pub message: Aggregate,
    pub now_ms: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct ModelSeen {
    pub aggregators: BTreeSet<(u64, u64)>,
    pub aggregates: BTreeMap<(Vec<u8>, u64), BTreeSet<Vec<bool>>>,
}

impl ModelSeen {
    pub fn new() -> ModelSeen {
        ModelSeen { aggregators: BTreeSet::new(), aggregates: BTreeMap::new() }
    }
}

fn reject(reason: &'static str) -> Result<(), Fault> {
    Err((Kind::Reject, reason))
}

fn ignore(reason: &'static str) -> Result<(), Fault> {
    Err((Kind::Ignore, reason))
}

pub fn selected(proof: &[u8; 96], committee_size: usize) -> bool {
    let modulo = std::cmp::max(1, committee_size as u64 / AGGREGATORS);
    let hashed = sha256(proof);
    u64::from_le_bytes(hashed[0..8].try_into().unwrap()) % modulo == 0
}

pub fn validate_aggregate(seen: &mut ModelSeen, store: &Store, message: &Aggregate, now_ms: u64) -> Result<(), Fault> {
    let data = &message.vote;
    if data.index != 0 {
        return reject("aggregate data index is non-zero");
    }
    let committee_indices: Vec<u64> = (0..4u64).filter(|at| message.committee_bits >> at & 1 == 1).collect();
    if committee_indices.len() != 1 {
        return reject("aggregate committee bits must specify exactly one committee");
    }
    let index = committee_indices[0];
    let cache_key = (data.bytes(), index);
    if let Some(seen_bits) = seen.aggregates.get(&cache_key) {
        if is_non_strict_superset(seen_bits, &message.bits) {
            return ignore("already seen aggregate for this data");
        }
    }
    let target_epoch = data.target_epoch;
    let aggregator_key = (target_epoch, message.aggregator);
    if seen.aggregators.contains(&aggregator_key) {
        return ignore("already seen aggregate for this epoch and aggregator");
    }
    if !store.blocks.contains_key(&data.block) {
        return ignore("block being voted for has not been seen");
    }
    if !store.states.contains(&data.block) {
        return reject("block being voted for failed validation");
    }
    if index >= PER_SLOT[target_epoch as usize] {
        return reject("committee index out of range");
    }
    if is_future_slot(data.slot, now_ms) {
        return ignore("aggregate slot is from a future slot");
    }
    if !is_current_or_previous_epoch(data.slot / SLOTS, now_ms) {
        return ignore("aggregate epoch is not current or previous epoch");
    }
    if target_epoch != data.slot / SLOTS {
        return reject("attestation epoch does not match target epoch");
    }
    let committee = store.committee(data.slot, index);
    if message.bits.len() != committee.len() {
        return reject("aggregation bits length does not match committee size");
    }
    if !message.bits.contains(&true) {
        return reject("aggregate has no participants");
    }
    if !selected(&message.proof, committee.len()) {
        return reject("validator is not selected as aggregator");
    }
    if !committee.contains(&message.aggregator) {
        return reject("aggregator is not a member of the committee");
    }
    if !message.proof_well {
        return reject("invalid selection proof signature");
    }
    if !message.signed_well {
        return reject("invalid aggregator signature");
    }
    if !message.joined_well {
        return reject("invalid aggregate signature");
    }
    if store.checkpoint_block(&data.block, target_epoch) != data.target_root {
        return reject("target block is not an ancestor of LMD vote block");
    }
    if store.checkpoint_block(&data.block, store.finalized.0) != store.finalized.1 {
        return ignore("finalized checkpoint is not an ancestor of block");
    }
    seen.aggregators.insert(aggregator_key);
    seen.aggregates.entry(cache_key).or_default().insert(message.bits.clone());
    Ok(())
}

pub fn validate(seen: &mut ModelSeen, store: &Store, sent: &Sent) -> Fault {
    match validate_aggregate(seen, store, &sent.message, sent.now_ms) {
        Ok(()) => (Kind::Accept, ""),
        Err(fault) => fault,
    }
}

const SIGNATURES: [&str; 3] = ["invalid selection proof signature", "invalid aggregator signature", "invalid aggregate signature"];

fn all_signed_well(sent: &Sent) -> Sent {
    let mut copy = sent.clone();
    copy.message.proof_well = true;
    copy.message.signed_well = true;
    copy.message.joined_well = true;
    copy
}

fn aggregate_before_its_block(held: bool, store: &Store, message: &Aggregate, now_ms: u64) -> Result<(), Fault> {
    let data = &message.vote;
    let index = message.committee_bits.trailing_zeros() as u64;
    if held && index >= PER_SLOT[data.target_epoch as usize] {
        return reject("committee index out of range");
    }
    if is_future_slot(data.slot, now_ms) {
        return ignore("aggregate slot is from a future slot");
    }
    if !is_current_or_previous_epoch(data.slot / SLOTS, now_ms) {
        return ignore("aggregate epoch is not current or previous epoch");
    }
    if data.target_epoch != data.slot / SLOTS {
        return reject("attestation epoch does not match target epoch");
    }
    if held {
        let committee = store.committee(data.slot, index);
        if message.bits.len() != committee.len() {
            return reject("aggregation bits length does not match committee size");
        }
        if !message.bits.contains(&true) {
            return reject("aggregate has no participants");
        }
        if !selected(&message.proof, committee.len()) {
            return reject("validator is not selected as aggregator");
        }
        if !committee.contains(&message.aggregator) {
            return reject("aggregator is not a member of the committee");
        }
    } else {
        if !message.bits.contains(&true) {
            return reject("aggregate has no participants");
        }
        if message.aggregator >= VALIDATORS {
            return ignore("block being voted for has not been seen");
        }
    }
    if !message.proof_well {
        return reject("invalid selection proof signature");
    }
    if !message.signed_well {
        return reject("invalid aggregator signature");
    }
    if held && !message.joined_well {
        return reject("invalid aggregate signature");
    }
    ignore("block being voted for has not been seen")
}

pub fn expected(world: &World, seen: &mut ModelSeen, sent: &Sent) -> Fault {
    let spec = validate(seen, &world.store, sent);
    if spec == (Kind::Ignore, "block being voted for has not been seen") {
        let held = world.known.only(sent.message.vote.target_epoch).is_some();
        return aggregate_before_its_block(held, &world.store, &sent.message, sent.now_ms).unwrap_err();
    }
    if spec.0 == Kind::Reject && SIGNATURES.contains(&spec.1) {
        let later = validate(&mut seen.clone(), &world.store, &all_signed_well(sent));
        if later.0 == Kind::Reject {
            return later;
        }
    }
    spec
}

pub fn secret(validator: u64) -> u64 {
    1_000_003 + validator * 7_919
}

pub struct Signer {
    made: BTreeMap<(u64, [u8; 32]), [u8; 96]>,
}

impl Signer {
    pub fn sign(&mut self, validator: u64, root: &[u8; 32]) -> [u8; 96] {
        if let Some(found) = self.made.get(&(validator, *root)) {
            return *found;
        }
        let point = g2_mul_u64(&g2_from_affine(&hash_to_curve(root)), secret(validator));
        let signature = compressed(&g2_to_affine(&point));
        self.made.insert((validator, *root), signature);
        signature
    }
}

pub fn fork_data_root() -> [u8; 32] {
    let mut both = [0u8; 64];
    both[0..4].copy_from_slice(&VERSION);
    both[32..64].copy_from_slice(&[0x42u8; 32]);
    sha256(&both)
}

pub fn signing_root(object: &[u8; 32], kind: &[u8; 4]) -> [u8; 32] {
    let mut both = [0u8; 64];
    both[0..32].copy_from_slice(object);
    both[32..36].copy_from_slice(kind);
    both[36..64].copy_from_slice(&fork_data_root()[0..28]);
    sha256(&both)
}

pub struct World {
    pub rules: Rules,
    pub chain: PlainChain,
    pub known: Known,
    pub store: Store,
    pub signer: Signer,
    pub data_form: TypeId,
    pub proof_form: TypeId,
}

fn add_block(chain: &mut PlainChain, store: &mut Store, root: [u8; 32], parent: [u8; 32], slot: u64, status: Status) {
    chain.add(PlainBlock::new(root, parent, slot, status));
    store.blocks.insert(root, (parent, slot));
    if status == Status::Imported {
        store.states.insert(root);
    }
}

pub fn world() -> World {
    let config = Config::minimal();
    let forms = Arc::new(Forms::new(&MINIMAL, Fork::Fulu));
    let mut rules = Rules::new(&config, &forms, GENESIS_MS / 1000);
    rules.target_aggregators_per_committee = AGGREGATORS;
    assert_eq!(rules.clock.slot_ms, SLOT_MS);
    assert_eq!(rules.clock.slots_per_epoch, SLOTS);
    let mut chain = PlainChain::new();
    let mut store = Store { blocks: BTreeMap::new(), states: BTreeSet::new(), finalized: (1, root_of(1, 8)), committees: Vec::new(), head: root_of(1, HEAD_SLOT) };
    let mut parent = [0xffu8; 32];
    for slot in 0..=HEAD_SLOT {
        if slot == 9 || slot == 16 || slot == 21 {
            continue;
        }
        add_block(&mut chain, &mut store, root_of(1, slot), parent, slot, Status::Imported);
        parent = root_of(1, slot);
    }
    add_block(&mut chain, &mut store, root_of(2, 25), root_of(1, 24), 25, Status::Imported);
    add_block(&mut chain, &mut store, root_of(2, 26), root_of(2, 25), 26, Status::Imported);
    add_block(&mut chain, &mut store, root_of(3, 27), root_of(1, 26), 27, Status::Failed);
    add_block(&mut chain, &mut store, root_of(4, 6), root_of(1, 5), 6, Status::Imported);
    add_block(&mut chain, &mut store, root_of(4, 7), root_of(4, 6), 7, Status::Imported);
    add_block(&mut chain, &mut store, root_of(4, 10), root_of(4, 7), 10, Status::Imported);
    chain.head = store.head;
    chain.finalized_epoch = store.finalized.0;
    chain.finalized_root = store.finalized.1;

    let mut added: Vec<(u32, G1Affine)> = Vec::new();
    for validator in 0..VALIDATORS {
        added.push((validator as u32, g1_to_affine(&g1_mul_u64(&g1_from_affine(&G1_GENERATOR), secret(validator)))));
    }
    let keys = KeyTable::new().grown(&added, VALIDATORS as usize);
    let mut committees: Vec<Arc<Committees>> = Vec::new();
    for epoch in 0..PER_SLOT.len() as u64 {
        let mut dice = Dice::new(1_000 + epoch);
        let mut list: Vec<u32> = (0..VALIDATORS as u32).collect();
        for at in (1..list.len()).rev() {
            list.swap(at, dice.below(at as u64 + 1) as usize);
        }
        let count = (PER_SLOT[epoch as usize] * SLOTS) as usize;
        let mut cut: Vec<Vec<u64>> = Vec::new();
        for index in 0..count {
            let start = list.len() * index / count;
            let end = list.len() * (index + 1) / count;
            cut.push(list[start..end].iter().map(|member| *member as u64).collect());
        }
        store.committees.push(cut);
        let decision_slot = if epoch < 2 { 0 } else { (epoch - 1) * SLOTS - 1 };
        let mut made = Committees {
            epoch: epoch,
            decision: store.ancestor(&store.head, decision_slot),
            shuffling: Arc::new(Shuffling { epoch: epoch, seed: [0u8; 32], list: list, committees_per_slot: PER_SLOT[epoch as usize] }),
            sums: Vec::new(),
        };
        if epoch == 2 {
            made.add_sums(&keys, SLOTS);
        }
        committees.push(Arc::new(made));
    }
    let head = Epochs {
        epoch: HEAD_SLOT / SLOTS,
        validator_count: VALIDATORS,
        keys: keys,
        gloas_epoch: 0,
        fork_roots: [fork_data_root(), fork_data_root()],
        committees: committees,
        proposers_epoch: HEAD_SLOT / SLOTS,
        proposers: Vec::new(),
        proposer_decisions: [[0u8; 32]; 2],
        ptc_size: 0,
        ptc: Arc::new(Vec::new()),
    };
    let data_form = forms.types.blocks.attestation_data;
    let proof_form = forms.types.blocks.aggregate_and_proof;
    World { rules: rules, chain: chain, known: Known::new(Arc::new(head)), store: store, signer: Signer { made: BTreeMap::new() }, data_form: data_form, proof_form: proof_form }
}

impl World {
    pub fn vote_root(&self, vote: &Vote) -> [u8; 32] {
        let object = self.rules.forms.types.schema.root(self.data_form, &vote.bytes()).unwrap();
        signing_root(&object, &ATTESTER)
    }

    fn supply(&mut self, epoch: u64, decision: [u8; 32]) -> bool {
        let found = match self.known.head.committees.iter().find(|held| held.epoch == epoch) {
            Some(found) => found.clone(),
            None => return false,
        };
        let mut made: Epochs = (*self.known.head).clone();
        made.committees = vec![Arc::new(Committees { epoch: epoch, decision: decision, shuffling: found.shuffling.clone(), sums: found.sums.clone() })];
        self.known.others.push(Arc::new(made));
        true
    }

    pub fn warm(&mut self, sent: &[Sent]) {
        let nothing = Seen::new();
        for message in sent {
            self.look(&nothing, message);
        }
    }

    pub fn look(&mut self, seen: &Seen, sent: &Sent) -> Look {
        let mut rounds = 0;
        loop {
            let found = {
                let view = View { rules: &self.rules, seen: seen, chain: &self.chain, known: &self.known, now_ms: sent.now_ms };
                attestation::look_aggregate(&view, &sent.bytes)
            };
            match found {
                Err(Refusal::Wait(_, Awaited::Shuffling(epoch, decision))) if rounds < 2 && self.supply(epoch, decision) => rounds += 1,
                other => return other,
            }
        }
    }

    pub fn judge_one(&mut self, seen: &mut Seen, factors: &mut Factors, sent: &Sent) -> Verdict {
        match self.look(seen, sent) {
            Err(refusal) => Err(refusal),
            Ok(claim) => {
                let claims = [claim];
                let outcomes = batch::outcomes(&claims, &[sent.bytes.as_slice()], None, factors);
                settle(seen, &claims[0], &outcomes[0])
            }
        }
    }

    pub fn judge_batch(&mut self, seen: &mut Seen, factors: &mut Factors, batch_of: &[Sent]) -> Vec<Verdict> {
        let mut done: Vec<bool> = Vec::new();
        let mut claims: Vec<Claim> = Vec::new();
        let mut messages: Vec<&[u8]> = Vec::new();
        for sent in batch_of {
            match self.look(seen, sent) {
                Err(_) => done.push(true),
                Ok(claim) => {
                    done.push(false);
                    claims.push(claim);
                    messages.push(sent.bytes.as_slice());
                }
            }
        }
        let outcomes = batch::outcomes(&claims, &messages, None, factors);
        let mut verdicts: Vec<Verdict> = Vec::new();
        let mut next = 0;
        for (at, sent) in batch_of.iter().enumerate() {
            if done[at] {
                match self.look(seen, sent) {
                    Err(verdict) => verdicts.push(Err(verdict)),
                    Ok(_) => panic!("a settled answer became a claim"),
                }
            } else {
                verdicts.push(settle(seen, &claims[next], &outcomes[next]));
                next += 1;
            }
        }
        verdicts
    }
}

pub fn bitlist(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len() / 8 + 1];
    for (at, bit) in bits.iter().enumerate() {
        if *bit {
            out[at / 8] |= 1 << (at % 8);
        }
    }
    out[bits.len() / 8] |= 1 << (bits.len() % 8);
    out
}

pub fn encode_proof(message: &Aggregate) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&message.aggregator.to_le_bytes());
    out.extend_from_slice(&108u32.to_le_bytes());
    out.extend_from_slice(&message.proof);
    out.extend_from_slice(&229u32.to_le_bytes());
    out.extend_from_slice(&message.vote.bytes());
    out.extend_from_slice(&message.joined);
    out.push(message.committee_bits);
    out.extend_from_slice(&bitlist(&message.bits));
    out
}

pub fn encode_aggregate(message: &Aggregate) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&100u32.to_le_bytes());
    out.extend_from_slice(&message.signature);
    out.extend_from_slice(&encode_proof(message));
    out
}

fn flipped(root: &[u8; 32]) -> [u8; 32] {
    let mut other = *root;
    other[5] ^= 0x10;
    other
}

fn make_vote(world: &World, dice: &mut Dice) -> Vote {
    let slot = 16 + dice.below(11);
    let mut block = world.store.ancestor(&world.store.head, slot);
    let mut vote_slot = slot;
    match dice.below(26) {
        0 => block = root_of(2, 25 + dice.below(2)),
        1 => block = root_of(3, 27),
        2 => block = [9u8; 32],
        3 => block = root_of(4, [6, 7, 10][dice.below(3) as usize]),
        4 => block = root_of(1, HEAD_SLOT),
        5 => vote_slot = 8 + dice.below(8),
        6 => vote_slot = 27 + dice.below(10),
        _ => {}
    }
    let mut target_epoch = vote_slot / SLOTS;
    match dice.below(24) {
        0 if target_epoch < 4 => target_epoch += 1,
        1 => target_epoch -= 1,
        _ => {}
    }
    let mut target_root = if world.store.blocks.contains_key(&block) { world.store.checkpoint_block(&block, target_epoch) } else { root_of(1, 24) };
    if dice.chance(24) {
        target_root = root_of(1, 3);
    }
    Vote {
        slot: vote_slot,
        index: if dice.chance(30) { 1 } else { 0 },
        block: block,
        source_epoch: target_epoch.saturating_sub(1),
        source_root: root_of(1, 8),
        target_epoch: target_epoch,
        target_root: target_root,
    }
}

fn members_of(world: &World, vote: &Vote, index: u64) -> Vec<u64> {
    if index < PER_SLOT[(vote.slot / SLOTS) as usize] { world.store.committee(vote.slot, index).clone() } else { Vec::new() }
}

fn make_aggregate(world: &mut World, dice: &mut Dice, like: Option<&Aggregate>) -> Aggregate {
    let vote = match like {
        Some(earlier) => earlier.vote.clone(),
        None => make_vote(world, dice),
    };
    let count = PER_SLOT[vote.target_epoch as usize];
    let mut index = match like {
        Some(earlier) => earlier.committee_bits.trailing_zeros() as u64 % 4,
        None => dice.below(count),
    };
    let mut committee_bits: u8 = 0;
    if like.is_none() {
        if count < 4 && dice.chance(30) {
            index = count;
        }
        match dice.below(40) {
            0 => committee_bits = 0x10,
            1 => committee_bits = 1 << ((index + 1) % 4),
            _ => {}
        }
    }
    committee_bits = if committee_bits == 0x10 { 0 } else { committee_bits | 1 << index };
    let members = members_of(world, &vote, index);
    let size = if members.is_empty() { 3 } else { members.len() };
    let mut bits: Vec<bool> = (0..size).map(|_| dice.below(2) == 0).collect();
    if !bits.contains(&true) {
        bits[dice.below(size as u64) as usize] = true;
    }
    match dice.below(30) {
        0 => bits = vec![false; size],
        1 => bits.push(true),
        2 => {
            bits.pop();
        }
        3 | 4 | 5 => bits = vec![true; size],
        _ => {}
    }
    let mut aggregator = if members.is_empty() { dice.below(VALIDATORS) } else { members[dice.below(members.len() as u64) as usize] };
    if dice.chance(24) {
        aggregator = dice.below(VALIDATORS + 3);
    }
    let mut slot_chunk = [0u8; 32];
    slot_chunk[0..8].copy_from_slice(&vote.slot.to_le_bytes());
    let slot_root = signing_root(&slot_chunk, &SELECTION);
    let (proof, proof_well) = if dice.chance(24) { (world.signer.sign(aggregator + 1, &slot_root), false) } else { (world.signer.sign(aggregator, &slot_root), true) };
    let vote_root = world.vote_root(&vote);
    let fits = !members.is_empty() && bits.len() == members.len() && bits.contains(&true);
    let (joined_signature, joined_well) = if !fits {
        ([0x11u8; 96], false)
    } else {
        let mut signers: Vec<u64> = members.iter().zip(bits.iter()).filter(|(_, bit)| **bit).map(|(member, _)| *member).collect();
        let how = dice.below(16);
        if how == 0 {
            signers[0] += 1;
        }
        let signatures: Vec<[u8; 96]> = signers.iter().map(|signer| world.signer.sign(*signer, &vote_root)).collect();
        if how == 1 { ([0x11u8; 96], false) } else { (joined(&signatures).unwrap(), how != 0) }
    };
    let mut made = Aggregate {
        aggregator: aggregator,
        vote: vote,
        committee_bits: committee_bits,
        bits: bits,
        proof: proof,
        proof_well: proof_well,
        signature: [0u8; 96],
        signed_well: false,
        joined: joined_signature,
        joined_well: joined_well,
    };
    let object = world.rules.forms.types.schema.root(world.proof_form, &encode_proof(&made)).unwrap();
    let message_root = signing_root(&object, &AGGREGATE_AND_PROOF);
    if dice.chance(24) {
        made.signature = world.signer.sign(aggregator, &flipped(&message_root));
    } else {
        made.signature = world.signer.sign(aggregator, &message_root);
        made.signed_well = true;
    }
    made
}

fn pick_time(dice: &mut Dice, slot: u64) -> u64 {
    if dice.chance(4) {
        let near = [slot, slot + 1, 16, 24, 32, 40][dice.below(6) as usize];
        let shift = [-501i64, -500, -499, -1, 0, 1, 499, 500, 501][dice.below(9) as usize];
        ((GENESIS_MS + near * SLOT_MS) as i64 + shift) as u64
    } else {
        GENESIS_MS + HEAD_SLOT * SLOT_MS + dice.below(SLOT_MS)
    }
}

pub fn stream(world: &mut World, seed: u64, count: usize) -> Vec<Sent> {
    let mut dice = Dice::new(seed);
    let mut sent: Vec<Sent> = Vec::new();
    while sent.len() < count {
        let pick = dice.below(9);
        let earlier = if sent.is_empty() { None } else { Some(sent[dice.below(sent.len() as u64) as usize].message.clone()) };
        let message = match (pick, earlier) {
            (0 | 1, Some(earlier)) => earlier,
            (2 | 3, Some(earlier)) => make_aggregate(world, &mut dice, Some(&earlier)),
            _ => make_aggregate(world, &mut dice, None),
        };
        let bytes = encode_aggregate(&message);
        sent.push(Sent { now_ms: pick_time(&mut dice, message.vote.slot), message: message, bytes: bytes });
    }
    sent
}

pub fn shape(seen: &Seen, sent: &[Sent]) -> Vec<bool> {
    let mut out = Vec::new();
    for epoch in 0..6u64 {
        for validator in 0..VALIDATORS + 4 {
            out.push(seen.aggregator(epoch, validator));
        }
    }
    for sent in sent {
        let aggregate = &sent.message;
            let bits = wire::bits_of(&bitlist(&aggregate.bits), aggregate.bits.len()).unwrap();
            for committee in 0..4u64 {
                out.push(seen.covered(aggregate.vote.target_epoch, &crate::once::Vote { data: aggregate.vote.bytes().try_into().unwrap(), committee }, &bits));
            }
    }
    out
}

pub fn model_shape(seen: &ModelSeen, sent: &[Sent]) -> Vec<bool> {
    let mut out = Vec::new();
    for epoch in 0..6u64 {
        for validator in 0..VALIDATORS + 4 {
            out.push(seen.aggregators.contains(&(epoch, validator)));
        }
    }
    for sent in sent {
        let aggregate = &sent.message;
            for committee in 0..4u64 {
                out.push(match seen.aggregates.get(&(aggregate.vote.bytes(), committee)) {
                    Some(held) => is_non_strict_superset(held, &aggregate.bits),
                    None => false,
                });
            }
    }
    out
}

fn described(sent: &Sent) -> String {
    let message = &sent.message;
    format!("aggregate of {} with committee bits {:#x} and bits {:?} at {} for {:?}", message.aggregator, message.committee_bits, message.bits, sent.now_ms, message.vote)
}

#[test]
fn a_stream_of_aggregates_gets_the_verdicts_of_the_spec() {
    let mut reasons: BTreeSet<&'static str> = BTreeSet::new();
    let mut accepted = 0;
    for seed in 1..=7u64 {
        let mut world = world();
        let sent = stream(&mut world, seed, 400);
        world.warm(&sent);
        let mut seen = Seen::new();
        let mut model = ModelSeen::new();
        let mut factors = Factors::new([seed as u8; 32]);
        for (at, message) in sent.iter().enumerate() {
            let wanted = expected(&world, &mut model, message);
            let found = world.judge_one(&mut seen, &mut factors, message);
            assert_eq!((kind(&found), reason_of(&found)), wanted, "seed {seed} message {at}: {}", described(message));
            reasons.insert(wanted.1);
            if wanted.0 == Kind::Accept {
                accepted += 1;
            }
        }
        assert_eq!(shape(&seen, &sent), model_shape(&model, &sent), "seed {seed}: what is remembered differs");
    }
    assert!(accepted >= 200, "only {accepted} messages were accepted");
    assert!(reasons.len() >= 20, "only {} reasons were met: {:?}", reasons.len(), reasons);
}

#[test]
fn batches_of_any_size_answer_as_one_message_at_a_time() {
    for seed in 4..=5u64 {
        let mut world = world();
        let sent = stream(&mut world, seed, 300);
        world.warm(&sent);
        let mut seen = Seen::new();
        let mut factors = Factors::new([seed as u8; 32]);
        let mut single: Vec<Verdict> = Vec::new();
        for message in &sent {
            single.push(world.judge_one(&mut seen, &mut factors, message));
        }
        let wanted = shape(&seen, &sent);

        let mut dice = Dice::new(seed + 100);
        let mut batched_seen = Seen::new();
        let mut batched: Vec<Verdict> = Vec::new();
        let mut at = 0;
        while at < sent.len() {
            let size = std::cmp::min(1 + dice.below(40) as usize, sent.len() - at);
            batched.extend(world.judge_batch(&mut batched_seen, &mut factors, &sent[at..at + size]));
            at += size;
        }
        for (at, message) in sent.iter().enumerate() {
            assert_eq!((kind(&batched[at]), reason_of(&batched[at])), (kind(&single[at]), reason_of(&single[at])), "seed {seed} message {at}: {}", described(message));
        }
        assert_eq!(shape(&batched_seen, &sent), wanted, "seed {seed}: batches remember something else");

        let mut whole_seen = Seen::new();
        let whole = world.judge_batch(&mut whole_seen, &mut factors, &sent);
        for (at, message) in sent.iter().enumerate() {
            assert_eq!((kind(&whole[at]), reason_of(&whole[at])), (kind(&single[at]), reason_of(&single[at])), "seed {seed} message {at} of one batch: {}", described(message));
        }
        assert_eq!(shape(&whole_seen, &sent), wanted, "seed {seed}: one batch remembers something else");
    }
}

#[test]
fn forgetting_changes_no_answer_inside_the_window() {
    let mut compared = 0;
    let mut forgotten = 0;
    for seed in 6..=7u64 {
        let mut world = world();
        let mut sent = stream(&mut world, seed, 300);
        sent.sort_by_key(|message| message.now_ms);
        world.warm(&sent);
        let mut seen = Seen::new();
        let mut model = ModelSeen::new();
        let mut factors = Factors::new([seed as u8; 32]);
        let clock = world.rules.clock;
        for (at, message) in sent.iter().enumerate() {
            seen.advance(&clock, message.now_ms, SLOTS);
            let target_epoch = message.message.vote.target_epoch;
            let wanted = expected(&world, &mut model, message);
            let found = world.judge_one(&mut seen, &mut factors, message);
            if seen.epoch_forgotten(target_epoch) {
                assert!(wanted.0 != Kind::Accept, "seed {seed} message {at}: forgotten too early: {}", described(message));
                assert!(found.is_err(), "seed {seed} message {at}: accepted though forgotten: {}", described(message));
                forgotten += 1;
            } else {
                assert_eq!((kind(&found), reason_of(&found)), wanted, "seed {seed} message {at}: {}", described(message));
                compared += 1;
            }
            assert!(seen.epochs.len() <= 3, "seed {seed} message {at}: {} epochs are remembered", seen.epochs.len());
        }
        seen.advance(&clock, GENESIS_MS + 48 * SLOT_MS, SLOTS);
        assert!(seen.epochs.iter().all(|held| held.epoch >= 4));
        assert!(seen.epoch_forgotten(3) && !seen.epoch_forgotten(4));
    }
    assert!(compared >= 300 && forgotten >= 20, "{compared} compared, {forgotten} forgotten");
}

fn head_vote(block: [u8; 32], target_root: [u8; 32]) -> Vote {
    Vote { slot: HEAD_SLOT, index: 0, block: block, source_epoch: 2, source_root: root_of(1, 8), target_epoch: HEAD_SLOT / SLOTS, target_root: target_root }
}

fn aggregate_for(world: &mut World, vote: Vote, member: bool, joined_well: bool) -> Sent {
    let index = 1;
    let members = world.store.committee(vote.slot, index).clone();
    let slot_root = signing_root(&number_chunk(vote.slot), &SELECTION);
    let chosen = members.iter().copied().find(|member| selected(&world.signer.sign(*member, &slot_root), members.len())).unwrap();
    let strange = (0..VALIDATORS).find(|validator| !members.contains(validator) && selected(&world.signer.sign(*validator, &slot_root), members.len())).unwrap();
    let aggregator = if member { chosen } else { strange };
    let root = world.vote_root(&vote);
    let mut made = Aggregate {
        aggregator: aggregator,
        vote: vote,
        committee_bits: 1 << index,
        bits: (0..members.len()).map(|at| at == 0).collect(),
        proof: world.signer.sign(aggregator, &slot_root),
        proof_well: true,
        signature: [0u8; 96],
        signed_well: true,
        joined: world.signer.sign(if joined_well { members[0] } else { members[0] + 1 }, &root),
        joined_well: joined_well,
    };
    let object = world.rules.forms.types.schema.root(world.proof_form, &encode_proof(&made)).unwrap();
    made.signature = world.signer.sign(aggregator, &signing_root(&object, &AGGREGATE_AND_PROOF));
    let bytes = encode_aggregate(&made);
    Sent { message: made, now_ms: GENESIS_MS + HEAD_SLOT * SLOT_MS + 1, bytes: bytes }
}

#[test]
fn a_vote_for_a_block_nobody_has_is_checked_before_it_waits() {
    let mut world = world();
    let nowhere = [9u8; 32];
    let mut seen = Seen::new();
    let mut factors = Factors::new([3u8; 32]);

    let good = aggregate_for(&mut world, head_vote(nowhere, root_of(1, 24)), true, true);
    match world.look(&seen, &good) {
        Ok(claim) => {
            assert_eq!(claim.sets.len(), 3);
            assert!(matches!(claim.after, Err(Refusal::Wait(_, Awaited::Block(root))) if root == nowhere));
        }
        Err(verdict) => panic!("no signature was asked for: {:?} {}", kind(&Err(verdict)), reason_of(&Err(verdict))),
    }
    let waits = world.judge_one(&mut seen, &mut factors, &good);
    assert!(matches!(waits, Err(Refusal::Wait("block being voted for has not been seen", Awaited::Block(root))) if root == nowhere));
    assert!(matches!(world.judge_one(&mut seen, &mut factors, &good), Err(Refusal::Wait(_, Awaited::Block(_)))), "the same vote must be looked at again when its block came");

    let forged = aggregate_for(&mut world, head_vote(nowhere, root_of(1, 24)), true, false);
    let refused = world.judge_one(&mut seen, &mut factors, &forged);
    assert_eq!((kind(&refused), reason_of(&refused)), (Kind::Reject, "invalid aggregate signature"));

    let stranger = aggregate_for(&mut world, head_vote(nowhere, root_of(1, 24)), false, true);
    assert!(matches!(world.look(&seen, &stranger), Err(Refusal::Reject("aggregator is not a member of the committee"))));

    let mut late = head_vote(nowhere, root_of(1, 24));
    late.target_epoch -= 1;
    let late = aggregate_for(&mut world, late, true, true);
    world.known = Known::new(Arc::new(Epochs { committees: Vec::new(), ..(*world.known.head).clone() }));
    assert!(matches!(world.look(&seen, &late), Err(Refusal::Reject("attestation epoch does not match target epoch"))));
    assert!(matches!(world.look(&seen, &stranger), Ok(_)), "without one shuffling for all branches nobody is a stranger");

    let mut soon = aggregate_for(&mut world, head_vote(nowhere, root_of(1, 24)), true, false);
    soon.now_ms = GENESIS_MS + (HEAD_SLOT - 1) * SLOT_MS;
    assert!(matches!(world.look(&seen, &soon), Err(Refusal::Wait(_, Awaited::Slot(HEAD_SLOT)))));

    assert!(shape(&seen, &[good.clone(), forged, stranger]).iter().all(|held| !*held), "a vote that waits or fails must leave no trace");

    let arriving = root_of(5, HEAD_SLOT);
    world.chain.add(PlainBlock::new(arriving, root_of(1, HEAD_SLOT - 1), HEAD_SLOT, Status::Pending));
    let honest = aggregate_for(&mut world, head_vote(arriving, root_of(1, 24)), true, false);
    assert!(matches!(world.look(&seen, &honest), Err(Refusal::Wait(_, Awaited::Import(root))) if root == arriving), "a vote for a block being imported waits without a signature check");
}

#[test]
fn what_ends_in_a_refusal_anyway_costs_no_signature_check() {
    let mut world = world();
    let seen = Seen::new();
    let head = root_of(1, HEAD_SLOT);
    let wrong_target = aggregate_for(&mut world, head_vote(head, root_of(1, 3)), true, false);
    assert!(matches!(world.look(&seen, &wrong_target), Err(Refusal::Reject("target block is not an ancestor of LMD vote block"))));
    let right_target = aggregate_for(&mut world, head_vote(head, root_of(1, 24)), true, false);
    assert!(matches!(world.look(&seen, &right_target), Ok(_)));
    let other_branch = aggregate_for(&mut world, head_vote(root_of(4, 10), root_of(4, 10)), true, false);
    match world.look(&seen, &other_branch) {
        Ok(claim) => assert!(matches!(claim.after, Err(Refusal::Ignore("finalized checkpoint is not an ancestor of block"))), "an answer of IGNORE must still wait for the signature"),
        Err(verdict) => panic!("answered before the signature: {}", reason_of(&Err(verdict))),
    }
}
