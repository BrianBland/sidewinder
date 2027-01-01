use beacon::hash::hash_pair;
use std::sync::{Arc, OnceLock};

use beacon::preset::MINIMAL;
use beaconstate::{Config, Fork, Forms};
use bls12_381::g1::{g1_affine_to_compressed, g1_from_affine, g1_mul_u64, g1_to_affine, G1Affine, G1_GENERATOR};
use fuzz_engine::Digest;
use gossiprules::chain::{After, Bid, Payload, PlainBlock, PlainChain, Status};
use gossiprules::claim::{settle, Claim, Look, Outcome};
use gossiprules::epochs::{Committees, Epochs, KeyTable, Known};
use gossiprules::verdict::{Refusal, Verdict};
use gossiprules::{attestation, block, column, envelope, ptc};
use gossiprules::{Chain, Rules, Seen, View};
use statetransition::context::Shuffling;

use crate::world::Take;

const VALIDATORS: u64 = 64;
const SLOTS: u64 = 8;
const HEAD: u64 = 20;
const GENESIS_MS: u64 = 1_000_000;
const TOPICS: u8 = 5;

struct World {
    rules: Rules,
    chain: PlainChain,
    known: Known,
    builder: [u8; 48],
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
        config.forks.gloas.epoch = 0;
    }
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
            held.after = Some(After { latest_block_hash: root_of(7, slot.saturating_sub(1)), withdrawals_root: root_of(6, slot), proposer: slot % VALIDATORS });
        }
        chain.add(held);
        chain.set_commitments(&root_of(1, slot), &[0xc0u8; 96]);
        parent = root_of(1, slot);
    }
    chain.add(PlainBlock::new(root_of(2, 19), root_of(1, 18), 19, Status::Failed));
    chain.add(PlainBlock::new(root_of(3, 21), root_of(1, HEAD), 21, Status::Pending));
    chain.head = root_of(1, HEAD);
    chain.finalized_epoch = 1;
    chain.finalized_root = root_of(1, 8);

    let mut added: Vec<(u32, G1Affine)> = Vec::new();
    for validator in 0..VALIDATORS {
        let point = g1_to_affine(&g1_mul_u64(&g1_from_affine(&G1_GENERATOR), 77 + validator));
        added.push((validator as u32, point));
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
    let ptc_size = if gloas { MINIMAL.ptc_size as usize } else { 0 };
    let head = Epochs {
        epoch: HEAD / SLOTS,
        validator_count: VALIDATORS,
        keys,
        gloas_epoch: 1,
        fork_roots: [[3u8; 32], [4u8; 32]],
        committees,
        proposers_epoch: HEAD / SLOTS,
        proposers: (0..2 * SLOTS).map(|at| (at * 7) % VALIDATORS).collect(),
        proposer_decisions: [chain.decision(&chain.head, rules.clock.decision_slot(HEAD / SLOTS)), chain.decision(&chain.head, rules.clock.decision_slot(HEAD / SLOTS + 1))],
        ptc_size,
        ptc: Arc::new((0..3 * SLOTS * ptc_size as u64).map(|at| (at * 3) % VALIDATORS).collect()),
    };
    World { rules, chain, known: Known::new(Arc::new(head)), builder: g1_affine_to_compressed(&G1_GENERATOR) }
}

fn worlds() -> &'static [World; 2] {
    static WORLDS: OnceLock<[World; 2]> = OnceLock::new();
    WORLDS.get_or_init(|| [world(false), world(true)])
}

fn look(world: &World, seen: &Seen, topic: u8, bytes: &[u8], now_ms: u64, subnet: u64) -> Look {
    let view = View { rules: &world.rules, seen, chain: &world.chain, known: &world.known, now_ms };
    let gloas = world.rules.forms.fork.is_gloas();
    match topic {
        1 => column::look_column(&view, bytes, subnet),
        2 => block::look_block(&view, bytes),
        3 if gloas => ptc::look_payload_attestation(&view, bytes),
        4 if gloas => envelope::look_envelope(&view, Some(&world.builder), bytes),
        _ => attestation::look_aggregate(&view, bytes),
    }
}

fn reason_of(verdict: &Verdict) -> &'static str {
    match verdict {
        Ok(()) => "",
        Err(Refusal::Ignore(reason) | Refusal::Reject(reason) | Refusal::Wait(reason, _)) => reason,
    }
}

fn verdict_into(digest: &mut Digest, verdict: &Verdict) {
    digest.word(match verdict {
        Ok(()) => 1,
        Err(Refusal::Ignore(_)) => 2,
        Err(Refusal::Reject(_)) => 3,
        Err(Refusal::Wait(_, _)) => 4,
    });
    digest.bytes(reason_of(verdict).as_bytes());
}

fn look_into(digest: &mut Digest, found: &Look, bytes: &[u8]) {
    match found {
        Err(refusal) => verdict_into(digest, &Err(*refusal)),
        Ok(claim) => {
            digest.word(claim.sets.len() as u64);
            for set in &claim.sets {
                assert!(!set.reason.is_empty(), "a signature without the reason of its failure");
                digest.bytes(&set.message);
                digest.bytes(&set.signature);
                digest.bytes(set.reason.as_bytes());
            }
            verdict_into(digest, &claim.after);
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
    match bad.and_then(|at| claim.sets.get(at)) {
        Some(set) => Err(set.reason),
        None if claim.cells.is_some() && !cells => Err("cells"),
        None => Ok(()),
    }
}

fn judge(world: &World, seen: &mut Seen, topic: u8, bytes: &[u8], now_ms: u64, subnet: u64) -> Verdict {
    settle(seen, &look(world, seen, topic, bytes, now_ms, subnet)?, &Ok(()))
}

pub fn gossip_rules(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let mode = take.byte();
    let topic = (mode & 0x0f) % TOPICS;
    let world = &worlds()[if mode & 0x80 != 0 || (3..5).contains(&topic) { 1 } else { 0 }];
    let slot = take.byte() as u64 % 40;
    let now_ms = (GENESIS_MS + slot * world.rules.clock.slot_ms + take.byte() as u64 * 50).saturating_sub(600);
    let subnet = take.byte() as u64 % 70;
    let how = take.byte();
    let earlier = take.byte() as usize;
    let bytes = take.0;
    let mut digest = Digest::new();
    let mut seen = Seen::new();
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
        Err(_) => return digest.finish(),
        Ok(claim) => claim,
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
        assert_eq!(verdict, Err(Refusal::Reject(claim.sets[at].reason)), "a failed signature gives its own reason");
    }
    if verdict.is_err() {
        let after = look(world, &seen, topic, bytes, now_ms, subnet);
        assert_eq!(mark, digest_of(&after, bytes), "a message that was not accepted left a trace");
        return digest.finish();
    }
    assert!(failed.is_none() && (claim.cells.is_none() || cells_hold), "accepted against the checkers");
    let second = judge(world, &mut seen, topic, bytes, now_ms, subnet);
    assert!(second.is_err(), "one message was accepted twice");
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
        1 => {
            let world = &worlds()[0];
            let slot = HEAD + 1;
            let depth = MINIMAL.kzg_commitments_inclusion_proof_depth as usize;
            let commitments = [0xc0u8; 96];
            let mut body = world.rules.forms.types.schema.root(world.rules.forms.types.commitments, &commitments).unwrap();
            for at in 0..depth {
                body = if (column::COMMITMENTS_FIELD >> at) & 1 == 1 { hash_pair(&[0u8; 32], &body) } else { hash_pair(&body, &[0u8; 32]) };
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
        3 => {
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
            let verdict = if (3..5).contains(&topic) { Err(Refusal::Ignore("not of this fork")) } else { judge(old, &mut Seen::new(), topic, bytes, *now_ms, *subnet) };
            let verdict = if verdict.is_ok() { verdict } else { judge(new, &mut Seen::new(), topic, bytes, *now_ms, *subnet) };
            if verdict.is_err() {
                refused.push(format!("{}.{} {}", topic, at, &reason_of(&verdict)[..reason_of(&verdict).len().min(28)]));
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
