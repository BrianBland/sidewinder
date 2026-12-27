use std::sync::{Arc, OnceLock};

use beaconstate::preset::MINIMAL;
use beaconstate::{Config, Fork, Forms};
use bls12_381::g1::{g1_affine_to_compressed, g1_from_affine, g1_mul_u64, g1_to_affine, G1Affine, G1_GENERATOR};
use fuzz_engine::Digest;
use gossiprules::chain::{After, Bid, BuilderFacts, Payload, PlainBlock, PlainChain, Status, ValidatorFacts};
use gossiprules::claim::{settle, Claim, Look, Mark, Outcome};
use gossiprules::epochs::{Committees, Epochs, KeyTable, Known, SyncMembers};
use gossiprules::roots;
use gossiprules::seen::{EnvelopeSeen, Preference};
use gossiprules::verdict::Verdict;
use gossiprules::{attestation, bid, block, column, envelope, operations, partial, preferences, ptc, sync};
use gossiprules::{Chain, Live, Rules, Seen, View};
use statetransition::context::Shuffling;

use crate::world::Take;

const VALIDATORS: u64 = 64;
const SLOTS: u64 = 8;
const HEAD: u64 = 20;
const GENESIS_MS: u64 = 1_000_000;
const TOPICS: u8 = 15;
const FAR: u64 = u64::MAX;

struct Table {
    validators: Vec<ValidatorFacts>,
    builders: Vec<BuilderFacts>,
}

impl Live for Table {
    fn epoch(&self) -> u64 {
        HEAD / SLOTS
    }

    fn validator_count(&self) -> u64 {
        self.validators.len() as u64
    }

    fn validator(&self, index: u64) -> Option<ValidatorFacts> {
        self.validators.get(index as usize).copied()
    }

    fn pending_balance_to_withdraw(&self, index: u64) -> u64 {
        if index == 5 { 1 } else { 0 }
    }

    fn finalized_epoch(&self) -> u64 {
        1
    }

    fn builder_count(&self) -> u64 {
        self.builders.len() as u64
    }

    fn builder(&self, index: u64) -> Option<BuilderFacts> {
        self.builders.get(index as usize).copied()
    }

    fn builder_pending(&self, index: u64) -> u64 {
        index * 1_000_000_000
    }
}

struct World {
    rules: Rules,
    chain: PlainChain,
    known: Known,
    live: Table,
}

fn root_of(branch: u8, slot: u64) -> [u8; 32] {
    let mut root = [0u8; 32];
    root[0] = branch;
    root[1] = slot as u8;
    root
}

fn world(gloas: bool) -> World {
    let mut config = Config::minimal();
    if gloas {
        config.gloas_fork_epoch = 0;
    }
    config.shard_committee_period = 1;
    config.capella_fork_epoch = 0;
    let forms = Arc::new(Forms::new(&MINIMAL, if gloas { Fork::Gloas } else { Fork::Fulu }));
    let rules = Rules::new(&config, &forms, GENESIS_MS / 1000);
    let mut chain = PlainChain::new();
    let mut parent = [0xffu8; 32];
    for slot in 0..=HEAD {
        if slot == 9 || slot == 16 {
            continue;
        }
        let mut held = PlainBlock::new(root_of(1, slot), parent, slot, Status::Imported);
        held.payload = if slot == 14 { Payload::NotValidated } else { Payload::Valid };
        held.payload_seen = slot != HEAD;
        held.payload_gas_limit = Some(30_000_000);
        if gloas {
            held.bid = Some(Bid {
                parent_block_hash: root_of(7, slot.saturating_sub(1)),
                block_hash: root_of(7, slot),
                prev_randao: root_of(8, slot),
                gas_limit: 30_000_000,
                builder_index: slot % 3,
                execution_requests_root: root_of(9, slot),
            });
            held.after = Some(After { latest_block_hash: root_of(7, slot.saturating_sub(1)), bid_block_hash: root_of(7, slot), withdrawals_root: root_of(6, slot), randao: root_of(8, slot), proposer: slot % VALIDATORS });
        }
        chain.add(held);
        chain.set_commitments(&root_of(1, slot), &[0xc0u8; 96]);
        chain.set_builder_exits(&root_of(1, slot), &[0x33u8; 68]);
        parent = root_of(1, slot);
    }
    chain.add(PlainBlock::new(root_of(2, 19), root_of(1, 18), 19, Status::Failed));
    chain.add(PlainBlock::new(root_of(3, 21), root_of(1, HEAD), 21, Status::Pending));
    chain.head = root_of(1, HEAD);
    chain.finalized_epoch = 1;
    chain.finalized_root = root_of(1, 8);

    let mut added: Vec<(u32, G1Affine)> = Vec::new();
    let mut validators = Vec::new();
    for validator in 0..VALIDATORS {
        let point = g1_to_affine(&g1_mul_u64(&g1_from_affine(&G1_GENERATOR), 77 + validator));
        added.push((validator as u32, point));
        let key = g1_affine_to_compressed(&point);
        let mut credentials = sha256::sha256(&key);
        credentials[0] = if validator % 4 == 0 { 0 } else { 1 };
        validators.push(ValidatorFacts { key, credentials, slashed: validator == 3, activation_epoch: 0, exit_epoch: if validator == 4 { 1 } else { FAR }, withdrawable_epoch: FAR });
    }
    let keys = KeyTable::new().grown(&added, VALIDATORS as usize);
    let mut committees = Vec::new();
    for epoch in 0..4u64 {
        let list: Vec<u32> = (0..VALIDATORS as u32).map(|at| (at * 5 + epoch as u32 * 11) % VALIDATORS as u32).collect();
        let decision = chain.decision(&chain.head, rules.clock.decision_slot(epoch));
        let mut made = Committees { epoch, decision, shuffling: Arc::new(Shuffling { epoch, seed: [0u8; 32], list, committees_per_slot: 2 }), sums: Vec::new() };
        if epoch % 2 == 0 {
            made.add_sums(&keys, SLOTS);
        }
        committees.push(Arc::new(made));
    }
    let members = Arc::new(SyncMembers { members: (0..32u32).map(|at| (at * 3) % VALIDATORS as u32).collect() });
    let ptc_size = if gloas { MINIMAL.ptc_size as usize } else { 0 };
    let head = Epochs {
        epoch: HEAD / SLOTS,
        validator_count: VALIDATORS,
        keys,
        genesis_validators_root: [0x42u8; 32],
        fork_previous: [1, 0, 0, 0],
        fork_current: [2, 0, 0, 0],
        fork_epoch: 1,
        fork_roots: [[3u8; 32], [4u8; 32]],
        committees,
        proposers_epoch: HEAD / SLOTS,
        proposers: (0..2 * SLOTS).map(|at| (at * 7) % VALIDATORS).collect(),
        proposer_decisions: [chain.decision(&chain.head, rules.clock.decision_slot(HEAD / SLOTS)), chain.decision(&chain.head, rules.clock.decision_slot(HEAD / SLOTS + 1))],
        sync_current: members.clone(),
        sync_next: members,
        ptc_size,
        ptc: Arc::new((0..3 * SLOTS * ptc_size as u64).map(|at| (at * 3) % VALIDATORS).collect()),
    };
    let builders = (0..4u64)
        .map(|at| BuilderFacts { key: validators[at as usize].key, version: if at == 3 { 1 } else { 0 }, address: [0x33u8; 20], balance: 40_000_000_000 * (at + 1), deposit_epoch: at / 2, withdrawable_epoch: FAR })
        .collect();
    World { rules, chain, known: Known::new(Arc::new(head)), live: Table { validators, builders } }
}

fn worlds() -> &'static [World; 2] {
    static WORLDS: OnceLock<[World; 2]> = OnceLock::new();
    WORLDS.get_or_init(|| [world(false), world(true)])
}

fn look(world: &World, seen: &Seen, topic: u8, bytes: &[u8], now_ms: u64, subnet: u64) -> Look {
    let view = View { rules: &world.rules, seen, chain: &world.chain, known: &world.known, now_ms };
    let gloas = world.rules.forms.fork.is_gloas();
    match topic {
        0 => attestation::look_attestation(&view, bytes, subnet),
        1 => attestation::look_aggregate(&view, bytes),
        2 => sync::look_sync_message(&view, bytes, subnet),
        3 => sync::look_contribution(&view, bytes),
        4 => operations::look_exit(&view, &world.live, bytes),
        5 => operations::look_proposer_slashing(&view, &world.live, bytes),
        6 => operations::look_attester_slashing(&view, &world.live, bytes),
        7 => operations::look_bls_change(&view, &world.live, bytes),
        8 => column::look_column(&view, bytes, subnet),
        9 => block::look_block(&view, bytes).look,
        10 if gloas => ptc::look_payload_attestation(&view, bytes),
        11 if gloas => preferences::look_preferences(&view, bytes),
        12 if gloas => bid::look_bid(&view, &world.live, bytes),
        13 if gloas => envelope::look_envelope(&view, &world.live, bytes),
        14 => {
            let split = if bytes.len() < 32 { bytes.len() } else if gloas && bytes.len() >= 40 { 40 } else { 32 };
            partial::look_partial_column(&view, &bytes[split..], &bytes[..split], subnet)
        }
        _ => attestation::look_attestation(&view, bytes, subnet),
    }
}

fn verdict_into(digest: &mut Digest, verdict: &Verdict) {
    digest.word(match verdict {
        Verdict::Accept => 1,
        Verdict::Ignore(_) => 2,
        Verdict::Reject(_) => 3,
        Verdict::Wait(_, _) => 4,
    });
    digest.bytes(verdict.reason().as_bytes());
}

fn look_into(digest: &mut Digest, found: &Look, bytes: &[u8]) {
    match found {
        Look::Done(verdict) => verdict_into(digest, verdict),
        Look::Claim(claim) => {
            digest.word(claim.sets.len() as u64);
            for set in &claim.sets {
                assert!(!set.reason.is_empty(), "a signature without the reason of its failure");
                digest.bytes(&set.message);
                digest.bytes(&set.signature);
                digest.bytes(set.reason.as_bytes());
            }
            verdict_into(digest, &claim.after_signatures);
            verdict_into(digest, &claim.after_cells);
            if let Some(cells) = &claim.cells {
                let held = cells.cells.within(bytes).expect("cells outside the message");
                let proofs = cells.proofs.within(bytes).expect("proofs outside the message");
                assert!(!held.is_empty() && held.len() % 2048 == 0, "cells of a wrong size");
                assert_eq!(proofs.len(), held.len() / 2048 * 48, "one proof for each cell");
                assert_eq!(cells.commitments.len(), proofs.len(), "one commitment for each cell");
                digest.word(cells.column);
            }
        }
    }
}

fn digest_of(found: &Look, bytes: &[u8]) -> u64 {
    let mut digest = Digest::new();
    look_into(&mut digest, found, bytes);
    digest.finish()
}

fn outcome(claim: &Claim, bad: Option<usize>, cells: bool) -> Outcome {
    let mut made = Outcome::all();
    if let Some(at) = bad {
        if at < claim.sets.len() {
            made.signatures[at] = false;
        }
    }
    made.cells = cells;
    made
}

fn fresh(world: &World, topic: u8) -> Seen {
    let mut seen = Seen::new();
    if topic == 12 {
        let head = world.chain.head;
        let dependent = world.chain.decision(&head, world.rules.clock.decision_slot((HEAD + 1) / SLOTS));
        seen.mark_preference(&Preference { slot: HEAD + 1, dependent, fee_recipient: [0x66u8; 20], gas_limit: 30_000_000 });
        seen.mark_envelope(&EnvelopeSeen { slot: HEAD - 1, root: root_of(1, HEAD - 1), builder: (HEAD - 1) % 3, block_hash: root_of(7, HEAD - 1), gas_limit: 30_000_000 });
    }
    seen
}

fn judge(world: &World, seen: &mut Seen, topic: u8, bytes: &[u8], now_ms: u64, subnet: u64) -> Verdict {
    match look(world, seen, topic, bytes, now_ms, subnet) {
        Look::Done(verdict) => verdict,
        Look::Claim(claim) => settle(seen, &claim, &Outcome::all()),
    }
}

pub fn gossip_rules(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let mode = take.byte();
    let topic = (mode & 0x0f) % TOPICS;
    let world = &worlds()[if mode & 0x80 != 0 || (10..14).contains(&topic) { 1 } else { 0 }];
    let slot = take.byte() as u64 % 40;
    let now_ms = (GENESIS_MS + slot * world.rules.clock.slot_ms + take.byte() as u64 * 50).saturating_sub(600);
    let subnet = take.byte() as u64 % 70;
    let how = take.byte();
    let earlier = take.byte() as usize;
    let bytes = take.0;
    let mut digest = Digest::new();
    let mut seen = fresh(world, topic);
    let seeds = seeds_of(topic);
    if earlier < seeds.len() {
        let before = &seeds[earlier].0;
        verdict_into(&mut digest, &judge(world, &mut seen, topic, before, seeds[earlier].1, seeds[earlier].2));
    }
    let first = look(world, &seen, topic, bytes, now_ms, subnet);
    let again = look(world, &seen, topic, bytes, now_ms, subnet);
    let mark = digest_of(&first, bytes);
    assert_eq!(mark, digest_of(&again, bytes), "two looks at one message differ");
    look_into(&mut digest, &first, bytes);
    let claim = match first {
        Look::Done(verdict) => {
            assert!(!verdict.is_accept(), "accepted without a claim");
            return digest.finish();
        }
        Look::Claim(claim) => claim,
    };
    let bad = if how & 3 == 1 { Some((how >> 2) as usize % 4) } else { None };
    let cells_hold = how & 3 != 2;
    let given = outcome(&claim, bad, cells_hold);
    let verdict = settle(&mut seen, &claim, &given);
    verdict_into(&mut digest, &verdict);
    let failed = match bad {
        Some(at) if at < claim.sets.len() => Some(at),
        _ => None,
    };
    if let Some(at) = failed {
        assert_eq!(verdict, Verdict::Reject(claim.sets[at].reason), "a failed signature gives its own reason");
    }
    let header_kept = matches!(claim.mark, Mark::PartialHeader { .. }) && failed.is_none() && claim.after_signatures.is_accept();
    if !verdict.is_accept() {
        let after = look(world, &seen, topic, bytes, now_ms, subnet);
        if header_kept {
            assert!(matches!(&after, Look::Claim(later) if later.sets.is_empty()) || matches!(after, Look::Done(_)), "a header that was kept is checked again");
        } else {
            assert_eq!(mark, digest_of(&after, bytes), "a message that was not accepted left a trace");
        }
        return digest.finish();
    }
    assert!(failed.is_none() && (claim.cells.is_none() || cells_hold), "accepted against the checkers");
    let second = judge(world, &mut seen, topic, bytes, now_ms, subnet);
    assert!(topic == 14 || !second.is_accept(), "one message was accepted twice");
    verdict_into(&mut digest, &second);
    digest.finish()
}

fn vote(slot: u64, index: u64, block: [u8; 32], target_root: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&block);
    out.extend_from_slice(&(slot / SLOTS - 1).to_le_bytes());
    out.extend_from_slice(&root_of(1, 8));
    out.extend_from_slice(&(slot / SLOTS).to_le_bytes());
    out.extend_from_slice(&target_root);
    out
}

fn signature(mark: u8) -> [u8; 96] {
    let mut out = [mark; 96];
    out[0] = 0xa0 | (mark & 0x0f);
    out
}

fn committee(epoch: u64, slot: u64, index: u64) -> Vec<u64> {
    let list: Vec<u64> = (0..VALIDATORS).map(|at| (at * 5 + epoch * 11) % VALIDATORS).collect();
    let at = ((slot % SLOTS) * 2 + index) as usize;
    list[list.len() * at / 16..list.len() * (at + 1) / 16].to_vec()
}

fn time_of(slot: u64) -> u64 {
    GENESIS_MS + slot * 6_000 + 3_000
}

type Seed = (Vec<u8>, u64, u64);

fn seeds_of(topic: u8) -> &'static Vec<Seed> {
    static SEEDS: OnceLock<Vec<Vec<Seed>>> = OnceLock::new();
    &SEEDS.get_or_init(|| (0..TOPICS).map(built).collect())[topic as usize]
}

fn built(topic: u8) -> Vec<Seed> {
    let mut out: Vec<Seed> = Vec::new();
    let head = root_of(1, HEAD);
    let target = root_of(1, 15);
    match topic {
        0 => {
            for (slot, index) in [(18u64, 0u64), (19, 1), (20, 0)] {
                let members = committee(2, slot, index);
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&index.to_le_bytes());
                bytes.extend_from_slice(&members[1].to_le_bytes());
                bytes.extend_from_slice(&vote(slot, 0, root_of(1, slot), target));
                bytes.extend_from_slice(&signature(1));
                out.push((bytes, time_of(HEAD), (2 * (slot % SLOTS) + index) % 64));
            }
        }
        1 => {
            for (slot, index, bits) in [(18u64, 0u64, 0b0101u8), (18, 0, 0b1111), (19, 1, 0b0011)] {
                let members = committee(2, slot, index);
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&100u32.to_le_bytes());
                bytes.extend_from_slice(&signature(2));
                bytes.extend_from_slice(&members[(bits as usize) % 4].to_le_bytes());
                bytes.extend_from_slice(&108u32.to_le_bytes());
                bytes.extend_from_slice(&signature(3));
                bytes.extend_from_slice(&229u32.to_le_bytes());
                bytes.extend_from_slice(&vote(slot, 0, root_of(1, slot), target));
                bytes.extend_from_slice(&signature(4));
                bytes.push(1 << index);
                bytes.push(bits | 0x10);
                out.push((bytes, time_of(HEAD), 0));
            }
        }
        2 => {
            for validator in [0u64, 3, 6] {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&HEAD.to_le_bytes());
                bytes.extend_from_slice(&head);
                bytes.extend_from_slice(&validator.to_le_bytes());
                bytes.extend_from_slice(&signature(5));
                out.push((bytes, time_of(HEAD), 0));
            }
        }
        3 => {
            for (aggregator, bits) in [(0u64, 0x0fu8), (3, 0xff)] {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&aggregator.to_le_bytes());
                bytes.extend_from_slice(&HEAD.to_le_bytes());
                bytes.extend_from_slice(&head);
                bytes.extend_from_slice(&0u64.to_le_bytes());
                bytes.push(bits);
                bytes.extend_from_slice(&signature(6));
                bytes.extend_from_slice(&signature(7));
                bytes.extend_from_slice(&signature(8));
                out.push((bytes, time_of(HEAD), 0));
            }
        }
        4 => {
            for validator in [1u64, 2, 6] {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&1u64.to_le_bytes());
                bytes.extend_from_slice(&validator.to_le_bytes());
                bytes.extend_from_slice(&signature(9));
                out.push((bytes, time_of(HEAD), 0));
            }
        }
        5 => {
            let mut bytes = Vec::new();
            for mark in [1u8, 2] {
                bytes.extend_from_slice(&12u64.to_le_bytes());
                bytes.extend_from_slice(&7u64.to_le_bytes());
                bytes.extend_from_slice(&[mark; 96]);
                bytes.extend_from_slice(&signature(10 + mark));
            }
            out.push((bytes, time_of(HEAD), 0));
        }
        6 => {
            let mut bytes = Vec::new();
            let mut parts: Vec<Vec<u8>> = Vec::new();
            for mark in [1u8, 2] {
                let mut part = Vec::new();
                part.extend_from_slice(&228u32.to_le_bytes());
                part.extend_from_slice(&vote(18, 0, root_of(mark, 18), target));
                part.extend_from_slice(&signature(12 + mark));
                for validator in [2u64, 7, 9] {
                    part.extend_from_slice(&validator.to_le_bytes());
                }
                parts.push(part);
            }
            bytes.extend_from_slice(&8u32.to_le_bytes());
            bytes.extend_from_slice(&((8 + parts[0].len()) as u32).to_le_bytes());
            bytes.extend_from_slice(&parts[0]);
            bytes.extend_from_slice(&parts[1]);
            out.push((bytes, time_of(HEAD), 0));
        }
        7 => {
            let world = &worlds()[0];
            for validator in [0u64, 8] {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&validator.to_le_bytes());
                bytes.extend_from_slice(&world.live.validators[validator as usize].key);
                bytes.extend_from_slice(&[0x55u8; 20]);
                bytes.extend_from_slice(&signature(15));
                out.push((bytes, time_of(HEAD), 0));
            }
        }
        8 => {
            let world = &worlds()[0];
            let slot = HEAD + 1;
            let depth = MINIMAL.kzg_commitments_inclusion_proof_depth as usize;
            let commitments = [0xc0u8; 96];
            let mut body = world.rules.forms.schema.root(world.rules.forms.commitments, &commitments).unwrap();
            for at in 0..depth {
                body = if (column::COMMITMENTS_FIELD >> at) & 1 == 1 { roots::pair(&[0u8; 32], &body) } else { roots::pair(&body, &[0u8; 32]) };
            }
            let fixed = 20 + 208 + 32 * depth;
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&5u64.to_le_bytes());
            bytes.extend_from_slice(&(fixed as u32).to_le_bytes());
            bytes.extend_from_slice(&((fixed + 2 * 2048) as u32).to_le_bytes());
            bytes.extend_from_slice(&((fixed + 2 * 2048 + 96) as u32).to_le_bytes());
            bytes.extend_from_slice(&slot.to_le_bytes());
            bytes.extend_from_slice(&((slot - 2 * SLOTS) * 7 % VALIDATORS).to_le_bytes());
            bytes.extend_from_slice(&head);
            bytes.extend_from_slice(&[0u8; 32]);
            bytes.extend_from_slice(&body);
            bytes.extend_from_slice(&signature(19));
            bytes.resize(fixed, 0);
            bytes.extend_from_slice(&vec![1u8; 2 * 2048]);
            bytes.extend_from_slice(&commitments);
            bytes.extend_from_slice(&[0xc0u8; 96]);
            out.push((bytes, time_of(slot), 5));
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&5u64.to_le_bytes());
            bytes.extend_from_slice(&56u32.to_le_bytes());
            bytes.extend_from_slice(&((56 + 2 * 2048) as u32).to_le_bytes());
            bytes.extend_from_slice(&HEAD.to_le_bytes());
            bytes.extend_from_slice(&head);
            bytes.extend_from_slice(&vec![1u8; 2 * 2048]);
            bytes.extend_from_slice(&[0xc0u8; 96]);
            out.push((bytes, time_of(HEAD), 5));
        }
        14 => {
            let world = &worlds()[0];
            let slot = HEAD + 1;
            let depth = MINIMAL.kzg_commitments_inclusion_proof_depth as usize;
            let commitments = [0xc0u8; 96];
            let mut body = world.rules.forms.schema.root(world.rules.forms.commitments, &commitments).unwrap();
            for at in 0..depth {
                body = if (column::COMMITMENTS_FIELD >> at) & 1 == 1 { roots::pair(&[0u8; 32], &body) } else { roots::pair(&body, &[0u8; 32]) };
            }
            let mut signed = Vec::new();
            signed.extend_from_slice(&slot.to_le_bytes());
            signed.extend_from_slice(&((slot - 2 * SLOTS) * 7 % VALIDATORS).to_le_bytes());
            signed.extend_from_slice(&head);
            signed.extend_from_slice(&[0u8; 32]);
            signed.extend_from_slice(&body);
            signed.extend_from_slice(&signature(19));
            let fixed = 4 + 208 + 32 * depth;
            let mut header = Vec::new();
            header.extend_from_slice(&(fixed as u32).to_le_bytes());
            header.extend_from_slice(&signed);
            header.resize(fixed, 0);
            header.extend_from_slice(&commitments);
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&roots::header_root(&world.rules.zeros, &signed[0..112]));
            for offset in [16usize, 17, 17 + 2 * 2048, 17 + 2 * 2048 + 96] {
                bytes.extend_from_slice(&(offset as u32).to_le_bytes());
            }
            bytes.push(0x07);
            bytes.extend_from_slice(&vec![1u8; 2 * 2048]);
            bytes.extend_from_slice(&[0xc0u8; 96]);
            bytes.extend_from_slice(&4u32.to_le_bytes());
            bytes.extend_from_slice(&header);
            out.push((bytes, time_of(slot), 5));
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&head);
            bytes.extend_from_slice(&HEAD.to_le_bytes());
            for offset in [12usize, 13, 13 + 2 * 2048] {
                bytes.extend_from_slice(&(offset as u32).to_le_bytes());
            }
            bytes.push(0x07);
            bytes.extend_from_slice(&vec![1u8; 2 * 2048]);
            bytes.extend_from_slice(&[0xc0u8; 96]);
            out.push((bytes, time_of(HEAD), 5));
        }
        10 => {
            for at in [0u64, 1] {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&((((HEAD % SLOTS) + SLOTS) * 16 + at) * 3 % VALIDATORS).to_le_bytes());
                bytes.extend_from_slice(&head);
                bytes.extend_from_slice(&HEAD.to_le_bytes());
                bytes.push(1);
                bytes.push(at as u8);
                bytes.extend_from_slice(&signature(16));
                out.push((bytes, time_of(HEAD), 0));
            }
        }
        11 => {
            let world = &worlds()[1];
            let slot = HEAD + 2;
            let dependent = world.chain.decision(&world.chain.head, world.rules.clock.decision_slot(slot / SLOTS));
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&dependent);
            bytes.extend_from_slice(&slot.to_le_bytes());
            bytes.extend_from_slice(&((slot % SLOTS) * 7 % VALIDATORS).to_le_bytes());
            bytes.extend_from_slice(&[0x66u8; 20]);
            bytes.extend_from_slice(&30_000_000u64.to_le_bytes());
            bytes.extend_from_slice(&signature(17));
            out.push((bytes, time_of(HEAD), 0));
        }
        12 => {
            for value in [5u64, 9] {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&100u32.to_le_bytes());
                bytes.extend_from_slice(&signature(18));
                bytes.extend_from_slice(&root_of(7, HEAD - 1));
                bytes.extend_from_slice(&head);
                bytes.extend_from_slice(&root_of(7, HEAD + 1));
                bytes.extend_from_slice(&root_of(8, HEAD));
                bytes.extend_from_slice(&[0x66u8; 20]);
                bytes.extend_from_slice(&30_000_000u64.to_le_bytes());
                bytes.extend_from_slice(&1u64.to_le_bytes());
                bytes.extend_from_slice(&(HEAD + 1).to_le_bytes());
                bytes.extend_from_slice(&value.to_le_bytes());
                bytes.extend_from_slice(&0u64.to_le_bytes());
                bytes.extend_from_slice(&224u32.to_le_bytes());
                bytes.extend_from_slice(&root_of(9, HEAD + 1));
                out.push((bytes, time_of(HEAD) + 2_000, 0));
            }
        }
        _ => {}
    }
    out
}

pub fn gossip_rules_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    for topic in 0..TOPICS {
        for (at, (bytes, now_ms, subnet)) in seeds_of(topic).iter().enumerate() {
            let old = &worlds()[0];
            let new = &worlds()[1];
            let verdict = if (10..14).contains(&topic) { Verdict::Ignore("not of this fork") } else { judge(old, &mut fresh(old, topic), topic, bytes, *now_ms, *subnet) };
            let verdict = if verdict.is_accept() { verdict } else { judge(new, &mut fresh(new, topic), topic, bytes, *now_ms, *subnet) };
            if !verdict.is_accept() {
                refused.push(format!("{}.{} {}", topic, at, &verdict.reason()[..verdict.reason().len().min(28)]));
            }
        }
    }
    assert!(refused.is_empty(), "refused seeds: {}", refused.join("; "));
    for topic in 0..TOPICS {
        for fork in [0u8, 0x80] {
            for (at, (bytes, now_ms, subnet)) in seeds_of(topic).iter().enumerate() {
                let slot = (now_ms - GENESIS_MS) / 6_000;
                let shift = ((now_ms - GENESIS_MS) % 6_000 + 600) / 50;
                for how in [0u8, 1, 5, 2] {
                    for earlier in [0xffu8, at as u8, 0] {
                        let mut seed = vec![topic | fork, slot as u8, shift as u8, *subnet as u8, how, earlier];
                        seed.extend_from_slice(bytes);
                        seeds.push(seed);
                    }
                }
            }
        }
        seeds.push(vec![topic, HEAD as u8, 60, 0, 0, 0xff]);
    }
    seeds
}
