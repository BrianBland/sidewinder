use std::sync::Arc;
use std::time::Instant;

use beacon::signature::{compressed, hash_to_curve};
use beaconstate::preset::MAINNET;
use beaconstate::{Config, Fork, Forms};
use bls12_381::g1::{g1_from_affine, g1_mul_u64, g1_to_affine, G1Affine, G1_GENERATOR};
use bls12_381::g2::{g2_from_affine, g2_mul_u64, g2_to_affine};
use gossiprules::batch::{self, Factors};
use gossiprules::chain::{After, Bid, Payload, PlainBlock, PlainChain, Status};
use gossiprules::claim::{settle, Claim, Look, Outcome, SignatureSet};
use gossiprules::epochs::{Committees, Epochs, KeyTable, Known, SyncMembers};
use gossiprules::rules::{DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_SELECTION_PROOF};
use gossiprules::{attestation, block, roots, Chain, Rules, Seen, View};
use statetransition::context::Shuffling;

const SLOTS: u64 = 32;
const PER_SLOT: u64 = 64;
const MEMBERS: u64 = 488;
const VALIDATORS: u64 = SLOTS * PER_SLOT * MEMBERS;
const SECRETS: u64 = 4096;
const EPOCH: u64 = 10;
const HEAD: u64 = EPOCH * SLOTS + 9;
const GENESIS: u64 = 1_700_000_000;

struct Line {
    head: u64,
    finalized_epoch: u64,
}

fn root_at(slot: u64) -> [u8; 32] {
    let mut root = [0u8; 32];
    root[0] = 0xb1;
    root[1..9].copy_from_slice(&slot.to_le_bytes());
    root
}

impl Line {
    fn slot_of(&self, root: &[u8; 32]) -> Option<u64> {
        let slot = u64::from_le_bytes(root[1..9].try_into().unwrap());
        (root[0] == 0xb1 && slot <= self.head).then_some(slot)
    }
}

impl Chain for Line {
    fn status(&self, root: &[u8; 32]) -> Status {
        if self.slot_of(root).is_some() { Status::Imported } else { Status::Unknown }
    }

    fn slot(&self, root: &[u8; 32]) -> Option<u64> {
        self.slot_of(root)
    }

    fn parent(&self, root: &[u8; 32]) -> Option<[u8; 32]> {
        self.slot_of(root).filter(|slot| *slot > 0).map(|slot| root_at(slot - 1))
    }

    fn payload(&self, _root: &[u8; 32]) -> Payload {
        Payload::Valid
    }

    fn payload_seen(&self, _root: &[u8; 32]) -> bool {
        true
    }

    fn bid(&self, _root: &[u8; 32]) -> Option<Bid> {
        None
    }

    fn commitments(&self, _root: &[u8; 32]) -> Option<&[u8]> {
        None
    }

    fn after(&self, _root: &[u8; 32]) -> Option<After> {
        None
    }

    fn child_after(&self, _root: &[u8; 32], _slot: u64) -> bool {
        false
    }

    fn payload_gas_limit_before(&self, _root: &[u8; 32]) -> Option<u64> {
        None
    }

    fn builder_exits(&self, _root: &[u8; 32]) -> Option<&[u8]> {
        None
    }

    fn head_late(&self) -> bool {
        false
    }

    fn head_equivocation(&self) -> bool {
        false
    }

    fn head_builds_on_full(&self, _slot: u64) -> bool {
        true
    }

    fn ancestor(&self, root: &[u8; 32], slot: u64) -> Option<[u8; 32]> {
        self.slot_of(root).map(|own| root_at(own.min(slot)))
    }

    fn decision(&self, root: &[u8; 32], slot: u64) -> [u8; 32] {
        match self.slot_of(root) {
            Some(own) => root_at(own.min(slot)),
            None => *root,
        }
    }

    fn finalized(&self) -> (u64, [u8; 32]) {
        (self.finalized_epoch, root_at(self.finalized_epoch * SLOTS))
    }

    fn head(&self) -> [u8; 32] {
        root_at(self.head)
    }
}

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }
}

fn secret(validator: u64) -> u64 {
    3 + (validator % SECRETS) * 5
}

struct World {
    rules: Rules,
    chain: Line,
    with_sums: Known,
    without_sums: Known,
    list: Vec<u32>,
}

fn world() -> World {
    let config = Config::mainnet();
    let forms = Arc::new(Forms::new(&MAINNET, Fork::Fulu));
    let rules = Rules::new(&config, &forms, GENESIS);
    let chain = Line { head: HEAD, finalized_epoch: EPOCH - 2 };
    let points: Vec<G1Affine> = (0..SECRETS).map(|at| g1_to_affine(&g1_mul_u64(&g1_from_affine(&G1_GENERATOR), secret(at)))).collect();
    let added: Vec<(u32, G1Affine)> = (0..VALIDATORS).map(|validator| (validator as u32, points[(validator % SECRETS) as usize])).collect();
    let keys = KeyTable::new().grown(&added, VALIDATORS as usize);
    let mut dice = Dice(0x1234_5678_9abc_def1);
    let mut list: Vec<u32> = (0..VALIDATORS as u32).collect();
    for at in (1..list.len()).rev() {
        list.swap(at, dice.below(at as u64 + 1) as usize);
    }
    let decision = chain.decision(&chain.head(), rules.clock.decision_slot(EPOCH));
    let plain = Committees { epoch: EPOCH, decision, shuffling: Arc::new(Shuffling { epoch: EPOCH, seed: [0u8; 32], list: list.clone(), committees_per_slot: PER_SLOT }), sums: Vec::new() };
    let mut summed = Committees { epoch: EPOCH, decision, shuffling: plain.shuffling.clone(), sums: Vec::new() };
    summed.add_sums(&keys, SLOTS);
    let nobody = Arc::new(SyncMembers { members: Vec::new() });
    let fork_root = roots::fork_data_root(&[6, 0, 0, 0], &[0x42u8; 32]);
    let epochs = |committees: Committees| Epochs {
        epoch: EPOCH,
        validator_count: VALIDATORS,
        keys: keys.clone(),
        genesis_validators_root: [0x42u8; 32],
        fork_previous: [6, 0, 0, 0],
        fork_current: [6, 0, 0, 0],
        fork_epoch: 0,
        fork_roots: [fork_root, fork_root],
        committees: vec![Arc::new(committees)],
        proposers_epoch: EPOCH,
        proposers: (0..2 * SLOTS).collect(),
        proposer_decisions: [decision, decision],
        sync_current: nobody.clone(),
        sync_next: nobody.clone(),
        ptc_size: 0,
        ptc: Arc::new(Vec::new()),
    };
    World { with_sums: Known::new(Arc::new(epochs(summed))), without_sums: Known::new(Arc::new(epochs(plain))), rules, chain, list }
}

fn sign(secret: u64, root: &[u8; 32]) -> [u8; 96] {
    compressed(&g2_to_affine(&g2_mul_u64(&g2_from_affine(&hash_to_curve(root)), secret)))
}

fn vote(slot: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&root_at(slot));
    out.extend_from_slice(&(EPOCH - 1).to_le_bytes());
    out.extend_from_slice(&root_at((EPOCH - 1) * SLOTS));
    out.extend_from_slice(&EPOCH.to_le_bytes());
    out.extend_from_slice(&root_at(EPOCH * SLOTS));
    out
}

fn members(world: &World, slot: u64, index: u64) -> &[u32] {
    let at = ((slot % SLOTS) * PER_SLOT + index) as usize;
    let count = (SLOTS * PER_SLOT) as usize;
    &world.list[world.list.len() * at / count..world.list.len() * (at + 1) / count]
}

fn aggregates(world: &World, count: usize, share: u64) -> Vec<Vec<u8>> {
    let head = &world.with_sums.head;
    let forms = &world.rules.forms;
    let data_form = forms.by_name("AttestationData").unwrap();
    let proof_form = forms.by_name("AggregateAndProof").unwrap();
    let mut dice = Dice(0x0dd_ba11);
    let mut out = Vec::new();
    let mut slot = HEAD;
    while out.len() < count {
        let data = vote(slot);
        let data_root = forms.schema.root(data_form, &data).unwrap();
        let vote_root = roots::signing_root(&data_root, &head.domain(&DOMAIN_BEACON_ATTESTER, EPOCH));
        let slot_root = roots::signing_root(&roots::chunk_of(slot), &head.domain(&DOMAIN_SELECTION_PROOF, EPOCH));
        let voted = g2_from_affine(&hash_to_curve(&vote_root));
        let slotted = g2_from_affine(&hash_to_curve(&slot_root));
        for index in 0..PER_SLOT {
            let committee = members(world, slot, index);
            let mut found = 0;
            for aggregator in committee {
                if found == 8 || out.len() == count {
                    break;
                }
                let proof = compressed(&g2_to_affine(&g2_mul_u64(&slotted, secret(*aggregator as u64))));
                if roots::first_eight(&proof) % (MEMBERS / 16) != 0 {
                    continue;
                }
                found += 1;
                let mut bits = vec![0u8; committee.len() / 8 + 1];
                let mut total = 0u64;
                for (at, member) in committee.iter().enumerate() {
                    if dice.below(100) < share {
                        bits[at / 8] |= 1 << (at % 8);
                        total += secret(*member as u64);
                    }
                }
                bits[committee.len() / 8] |= 1 << (committee.len() % 8);
                let joined = compressed(&g2_to_affine(&g2_mul_u64(&voted, total)));
                let mut message = Vec::new();
                message.extend_from_slice(&(*aggregator as u64).to_le_bytes());
                message.extend_from_slice(&108u32.to_le_bytes());
                message.extend_from_slice(&proof);
                message.extend_from_slice(&236u32.to_le_bytes());
                message.extend_from_slice(&data);
                message.extend_from_slice(&joined);
                message.extend_from_slice(&(1u64 << index).to_le_bytes());
                message.extend_from_slice(&bits);
                let object = forms.schema.root(proof_form, &message).unwrap();
                let signature = sign(secret(*aggregator as u64), &roots::signing_root(&object, &head.domain(&DOMAIN_AGGREGATE_AND_PROOF, EPOCH)));
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&100u32.to_le_bytes());
                bytes.extend_from_slice(&signature);
                bytes.extend_from_slice(&message);
                out.push(bytes);
            }
        }
        slot -= 1;
    }
    out
}

fn singles(world: &World, count: usize) -> Vec<(Vec<u8>, u64)> {
    let mut out = Vec::new();
    let data = vote(HEAD);
    let mut index = 0;
    while out.len() < count {
        let committee = members(world, HEAD, index);
        for attester in committee.iter().take(40) {
            let mut bytes = Vec::with_capacity(240);
            bytes.extend_from_slice(&index.to_le_bytes());
            bytes.extend_from_slice(&(*attester as u64).to_le_bytes());
            bytes.extend_from_slice(&data);
            bytes.extend_from_slice(&[0xa5u8; 96]);
            out.push((bytes, (PER_SLOT * (HEAD % SLOTS) + index) % 64));
        }
        index += 1;
    }
    out.truncate(count);
    out
}

fn fastest(rounds: usize, mut work: impl FnMut()) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..rounds {
        let start = Instant::now();
        work();
        best = best.min(start.elapsed().as_secs_f64());
    }
    best
}

fn claim_of(found: Look) -> Claim {
    match found {
        Look::Claim(claim) => claim,
        Look::Done(verdict) => panic!("no claim: {:?}", verdict),
    }
}

fn listed(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 4 * items.len();
    for item in items {
        out.extend_from_slice(&(at as u32).to_le_bytes());
        at += item.len();
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn made_block() -> Vec<u8> {
    let mut dice = Dice(0x5eed_b10c);
    let slot = HEAD + 1;
    let mut attestations: Vec<Vec<u8>> = Vec::new();
    for back in 0..8u64 {
        let mut bits: Vec<u8> = (0..PER_SLOT * MEMBERS / 8).map(|_| dice.next() as u8).collect();
        bits.push(1);
        let mut one = Vec::new();
        one.extend_from_slice(&236u32.to_le_bytes());
        one.extend_from_slice(&vote(slot - 1 - back));
        one.extend_from_slice(&[0x11u8; 96]);
        one.extend_from_slice(&[0xffu8; 8]);
        one.extend_from_slice(&bits);
        attestations.push(one);
    }
    let transactions: Vec<Vec<u8>> = (0..250).map(|_| (0..100 + dice.below(900)).map(|_| dice.next() as u8).collect()).collect();
    let transactions = listed(&transactions);
    let mut payload = Vec::new();
    payload.extend_from_slice(&[1u8; 32]);
    payload.extend_from_slice(&[2u8; 20]);
    payload.extend_from_slice(&[3u8; 32]);
    payload.extend_from_slice(&[4u8; 32]);
    payload.extend_from_slice(&[5u8; 256]);
    payload.extend_from_slice(&[6u8; 32]);
    payload.extend_from_slice(&(slot * 3).to_le_bytes());
    payload.extend_from_slice(&60_000_000u64.to_le_bytes());
    payload.extend_from_slice(&31_000_000u64.to_le_bytes());
    payload.extend_from_slice(&(GENESIS + slot * 12).to_le_bytes());
    payload.extend_from_slice(&528u32.to_le_bytes());
    payload.extend_from_slice(&[7u8; 32]);
    payload.extend_from_slice(&[8u8; 32]);
    payload.extend_from_slice(&528u32.to_le_bytes());
    payload.extend_from_slice(&((528 + transactions.len()) as u32).to_le_bytes());
    payload.extend_from_slice(&786_432u64.to_le_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(payload.len(), 528);
    payload.extend_from_slice(&transactions);
    for _ in 0..16 * 44 {
        payload.push(dice.next() as u8);
    }
    let attestations = listed(&attestations);
    let commitments = [0xc0u8; 6 * 48];
    let requests: Vec<u8> = [12u32, 12, 12].iter().flat_map(|at| at.to_le_bytes()).collect();
    let fixed = 396usize;
    let mut body = Vec::new();
    body.extend_from_slice(&[0x21u8; 96]);
    body.extend_from_slice(&[0x22u8; 72]);
    body.extend_from_slice(&[0x23u8; 32]);
    for at in [fixed, fixed, fixed, fixed + attestations.len(), fixed + attestations.len()] {
        body.extend_from_slice(&(at as u32).to_le_bytes());
    }
    body.extend_from_slice(&[0x24u8; 160]);
    let after = fixed + attestations.len();
    for at in [after, after + payload.len(), after + payload.len(), after + payload.len() + commitments.len()] {
        body.extend_from_slice(&(at as u32).to_le_bytes());
    }
    assert_eq!(body.len(), fixed);
    body.extend_from_slice(&attestations);
    body.extend_from_slice(&payload);
    body.extend_from_slice(&commitments);
    body.extend_from_slice(&requests);
    let mut out = Vec::new();
    out.extend_from_slice(&100u32.to_le_bytes());
    out.extend_from_slice(&[0x31u8; 96]);
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&5u64.to_le_bytes());
    out.extend_from_slice(&root_at(HEAD));
    out.extend_from_slice(&[0x32u8; 32]);
    out.extend_from_slice(&84u32.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn block_speed(path: Option<&str>) -> Result<(), String> {
    let bytes = match path {
        Some(path) => {
            let packed = std::fs::read(path).map_err(|fault| format!("{path}: {fault}"))?;
            let mut bytes = Vec::new();
            snappy::decompress(&packed, 1 << 30, &mut bytes).map_err(|_| "the block does not unpack".to_string())?;
            bytes
        }
        None => made_block(),
    };
    let config = Config::mainnet();
    let forms = Arc::new(Forms::new(&MAINNET, Fork::Fulu));
    let (parsed, _) = statetransition::views::parse_signed(&forms, &bytes).map_err(|fault| format!("block: {}", fault.reason))?;
    let rules = Rules::new(&config, &forms, GENESIS);
    let mut chain = PlainChain::new();
    let parent_slot = parsed.slot.saturating_sub(1) / SLOTS * SLOTS;
    chain.add(PlainBlock::new(parsed.parent_root, [0xffu8; 32], parent_slot, Status::Imported));
    chain.head = parsed.parent_root;
    chain.finalized_root = parsed.parent_root;
    chain.finalized_epoch = parent_slot / SLOTS;
    let key = g1_to_affine(&g1_mul_u64(&g1_from_affine(&G1_GENERATOR), 9));
    let count = parsed.proposer_index as usize + 1;
    let added: Vec<(u32, G1Affine)> = vec![(parsed.proposer_index as u32, key)];
    let nobody = Arc::new(SyncMembers { members: Vec::new() });
    let head = Epochs {
        epoch: parsed.slot / SLOTS,
        validator_count: count as u64,
        keys: KeyTable::new().grown(&added, count),
        genesis_validators_root: [0x42u8; 32],
        fork_previous: [6, 0, 0, 0],
        fork_current: [6, 0, 0, 0],
        fork_epoch: 0,
        fork_roots: [[1u8; 32], [1u8; 32]],
        committees: Vec::new(),
        proposers_epoch: parsed.slot / SLOTS,
        proposers: Vec::new(),
        proposer_decisions: [[0u8; 32]; 2],
        sync_current: nobody.clone(),
        sync_next: nobody,
        ptc_size: 0,
        ptc: Arc::new(Vec::new()),
    };
    let known = Known::new(Arc::new(head));
    let seen = Seen::new();
    let now_ms = rules.clock.genesis_ms + parsed.slot * rules.clock.slot_ms + 1_000;
    let view = View { rules: &rules, seen: &seen, chain: &chain, known: &known, now_ms };
    match block::look_block(&view, &bytes).look {
        Look::Claim(_) => {}
        Look::Done(verdict) => return Err(format!("the block gets no claim: {:?}", verdict)),
    }
    let each = fastest(7, || {
        for _ in 0..200 {
            std::hint::black_box(block::look_block(&view, std::hint::black_box(&bytes)));
        }
    }) / 200.0;
    println!("beacon block of {} bytes up to its claim: {:.1} us", bytes.len(), each * 1e6);
    let read = fastest(7, || {
        for _ in 0..200 {
            std::hint::black_box(statetransition::views::parse_signed(&forms, std::hint::black_box(&bytes)).is_ok());
        }
    }) / 200.0;
    println!("  of which reading the block and its hash tree root: {:.1} us", read * 1e6);
    let held = gossiprules::rooted::rooted(&parsed, bytes.len());
    let again = fastest(7, || {
        for _ in 0..200 {
            std::hint::black_box(gossiprules::rooted::reparse(&forms, std::hint::black_box(&bytes), &held).is_some());
        }
    }) / 200.0;
    println!("  the same block read for import with the roots gossip made: {:.2} us", again * 1e6);
    let blocks: Vec<[u8; 64]> = (0..4096u32).map(|at| [at as u8; 64]).collect();
    let one = fastest(7, || {
        for block in &blocks {
            std::hint::black_box(sha256::sha256_64(std::hint::black_box(block)));
        }
    }) / blocks.len() as f64;
    let mut out = Vec::with_capacity(blocks.len());
    let many = fastest(7, || {
        out.clear();
        roots::hash_blocks(std::hint::black_box(&blocks), &mut out);
    }) / blocks.len() as f64;
    println!("  one hash of two nodes: {:.1} ns alone, {:.1} ns in lanes of {}", one * 1e9, many * 1e9, sha256::PAIR_LANES);
    Ok(())
}

pub fn run(words: &[String]) -> bool {
    let mut count = 1000usize;
    let mut threads = 8usize;
    let mut given = false;
    let mut at = 0;
    while at < words.len() {
        match words[at].as_str() {
            "--block" => {
                at += 1;
                given = true;
                if let Err(fault) = block_speed(Some(&words[at])) {
                    eprintln!("{fault}");
                    return false;
                }
            }
            "--count" => {
                at += 1;
                count = words[at].parse().unwrap();
            }
            "--threads" => {
                at += 1;
                threads = words[at].parse().unwrap();
            }
            other => {
                eprintln!("unknown word {other}");
                return false;
            }
        }
        at += 1;
    }
    if !given {
        if let Err(fault) = block_speed(None) {
            eprintln!("{fault}");
            return false;
        }
    }
    let made = Instant::now();
    let world = world();
    let votes = singles(&world, 2000);
    println!("world of {} validators made in {:.1} s", VALIDATORS, made.elapsed().as_secs_f64());
    let now_ms = world.rules.clock.genesis_ms + HEAD * world.rules.clock.slot_ms + 4_000;

    let keys = &world.with_sums.head.keys;
    let mut dice = Dice(0x51de);
    let near: Vec<u64> = (0..4096u64).collect();
    let far: Vec<u64> = (0..4096).map(|_| dice.below(VALIDATORS)).collect();
    for (name, picked) in [("in a row", &near), ("picked at random", &far)] {
        let each = fastest(9, || {
            let mut total = bls12_381::g1::G1_INFINITY;
            for index in picked.iter() {
                total = bls12_381::g1::g1_add_affine(&total, &keys.point(*index).unwrap());
            }
            std::hint::black_box(total);
        }) / picked.len() as f64;
        println!("one key added to a sum, keys {name}: {:.0} ns", each * 1e9);
    }

    let mut sent: Vec<Vec<u8>> = Vec::new();
    for share in [100u64, 50, 75, 90, 97] {
        sent = aggregates(&world, count, share);
        for (name, known) in [("with committee sums", &world.with_sums), ("without committee sums", &world.without_sums)] {
            let seen = Seen::new();
            let view = View { rules: &world.rules, seen: &seen, chain: &world.chain, known, now_ms };
            claim_of(attestation::look_aggregate(&view, &sent[0]));
            let each = fastest(7, || {
                for bytes in &sent {
                    std::hint::black_box(attestation::look_aggregate(&view, std::hint::black_box(bytes)));
                }
            }) / sent.len() as f64;
            println!("new aggregate up to its claim, {share} of 100 voting, {name}: {:.1} us", each * 1e6);
        }
    }

    let empty = Seen::new();
    let view = View { rules: &world.rules, seen: &empty, chain: &world.chain, known: &world.with_sums, now_ms };
    claim_of(attestation::look_attestation(&view, &votes[0].0, votes[0].1));
    let each = fastest(7, || {
        for (bytes, subnet) in &votes {
            std::hint::black_box(attestation::look_attestation(&view, std::hint::black_box(bytes), *subnet));
        }
    }) / votes.len() as f64;
    println!("single vote up to its claim: {:.2} us", each * 1e6);

    let claims: Vec<Claim> = sent.iter().map(|bytes| claim_of(attestation::look_aggregate(&view, bytes))).collect();
    let mut seen = Seen::new();
    let start = Instant::now();
    let mut accepted = 0;
    for claim in &claims {
        if settle(&mut seen, claim, &Outcome::all()).is_accept() {
            accepted += 1;
        }
    }
    println!("settle of an aggregate whose signatures hold: {:.2} us ({} of {} accepted)", start.elapsed().as_secs_f64() * 1e6 / claims.len() as f64, accepted, claims.len());
    let view = View { rules: &world.rules, seen: &seen, chain: &world.chain, known: &world.with_sums, now_ms };
    let each = fastest(9, || {
        for bytes in &sent {
            std::hint::black_box(attestation::look_aggregate(&view, std::hint::black_box(bytes)));
        }
    }) / sent.len() as f64;
    let ignored = sent.iter().filter(|bytes| matches!(attestation::look_aggregate(&view, bytes), Look::Done(_))).count();
    println!("aggregate already seen, bytes to verdict: {:.2} us ({} of {} answered at once)", each * 1e6, ignored, sent.len());

    let sets: Vec<SignatureSet> = claims.iter().take(64).flat_map(|claim| claim.sets.iter().copied()).collect();
    let mut factors = Factors::new([7u8; 32]);
    let start = Instant::now();
    let mut prepared = batch::prepare(&sets, &mut factors);
    let reading = start.elapsed().as_secs_f64();
    let start = Instant::now();
    let held = prepared.judge();
    let pairing = start.elapsed().as_secs_f64();
    println!(
        "one batch of {} sets on one thread: {:.2} ms to read, hash to the curve and weigh ({:.0} us a set), {:.2} ms for the pairings; all hold: {}",
        sets.len(),
        reading * 1e3,
        reading * 1e6 / sets.len() as f64,
        pairing * 1e3,
        held.iter().all(|fine| *fine)
    );

    let start = Instant::now();
    let points: Vec<_> = sets.iter().map(|set| batch::signature_point(&set.signature).unwrap()).collect();
    let reading = start.elapsed().as_secs_f64() * 1e6 / sets.len() as f64;
    let start = Instant::now();
    for set in &sets {
        std::hint::black_box(hash_to_curve(&set.message));
    }
    let hashing = start.elapsed().as_secs_f64() * 1e6 / sets.len() as f64;
    let start = Instant::now();
    for (set, point) in sets.iter().zip(points.iter()) {
        std::hint::black_box(g1_mul_u64(&set.key, 0x9e37_79b9_7f4a_7c15));
        std::hint::black_box(g2_mul_u64(&g2_from_affine(point), 0x9e37_79b9_7f4a_7c15));
    }
    let weighing = start.elapsed().as_secs_f64() * 1e6 / sets.len() as f64;
    let different = sets.iter().map(|set| set.message).collect::<std::collections::BTreeSet<_>>().len();
    println!("  for each set: {:.0} us to read the signature and test its subgroup, {:.0} us to weigh key and signature; {:.0} us to hash a message to the curve, {} different messages", reading, weighing, hashing, different);

    for size in [16usize, 64, 125] {
        let chunk = (claims.len() + threads - 1) / threads;
        let start = Instant::now();
        let good: usize = std::thread::scope(|scope| {
            let mut running = Vec::new();
            for (which, part) in claims.chunks(chunk).enumerate() {
                let bytes = &sent[which * chunk..which * chunk + part.len()];
                running.push(scope.spawn(move || {
                    let mut factors = Factors::new([which as u8; 32]);
                    let mut good = 0;
                    for (group, messages) in part.chunks(size).zip(bytes.chunks(size)) {
                        let messages: Vec<&[u8]> = messages.iter().map(|message| message.as_slice()).collect();
                        let outcomes = batch::outcomes(group, &messages, None, &mut factors);
                        good += outcomes.iter().zip(group.iter()).filter(|(outcome, claim)| (0..claim.sets.len()).all(|at| outcome.signatures[at])).count();
                    }
                    good
                }));
            }
            running.into_iter().map(|thread| thread.join().unwrap()).sum()
        });
        let took = start.elapsed().as_secs_f64();
        println!("{} aggregates with signatures on {} threads in batches of {}: {:.1} ms, {:.0} us of wall time each, {} hold", claims.len(), threads, size, took * 1e3, took * 1e6 / claims.len() as f64, good);
    }

    let mut spoiled: Vec<SignatureSet> = sets.clone();
    spoiled[100].message[0] ^= 1;
    let mut factors = Factors::new([9u8; 32]);
    let start = Instant::now();
    let held = batch::verify(&spoiled, &mut factors);
    println!("the same batch with one bad set: {:.2} ms, {} sets fail", start.elapsed().as_secs_f64() * 1e3, held.iter().filter(|fine| !**fine).count());
    true
}
