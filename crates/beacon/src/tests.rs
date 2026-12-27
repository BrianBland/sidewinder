use crate::config::Fork;
use crate::config::Network;
use crate::config::MINIMAL_PRESET;
use crate::custody;
use crate::follow::Contradiction;
use crate::follow::Follower;
use crate::follow::Need;
use crate::follow::Notice;
use crate::follow::Refusal;
use crate::light;
use crate::rules;
use crate::rules::Facts;
use crate::rules::Fault;
use crate::rules::Signer;
use crate::roll::point_of;
use crate::roll::single_of;
use crate::roll::Roll;
use crate::roll::Singles;
use crate::store::Seated;
use crate::store::Store;
use crate::synthetic;
use crate::synthetic::plan;
use crate::synthetic::Plan;
use crate::types::Types;
use crate::vectors::*;
use crate::votes::vote_of;
use crate::votes::Votes;

fn forms() -> (Network, Types) {
    (synthetic::network(), Types::new(MINIMAL_PRESET, Fork::Gloas))
}

fn follower(checkpoints: &[(u64, u8)]) -> (Network, Types, Follower) {
    let (network, types) = forms();
    let made: Vec<(Vec<u8>, [u8; 32])> = checkpoints.iter().map(|(slot, salt)| synthetic::bootstrap(&types, *slot, *salt)).collect();
    let roots: Vec<[u8; 32]> = made.iter().map(|pair| pair.1).collect();
    let mut follower = Follower::new(network.clone(), roots.as_slice());
    for (bytes, root) in made.iter() {
        assert!(follower.need(80) == Need::Bootstrap(*root));
        follower.on_bootstrap(&light::bootstrap_of(&network, &types, bytes).unwrap()).unwrap();
    }
    (network, types, follower)
}

fn give(follower: &mut Follower, types: &Types, plan: &Plan, now: u64) -> Result<Vec<Notice>, Refusal> {
    let network = follower.network().clone();
    let bytes = synthetic::update(&network, types, plan);
    follower.on_update(&light::update_of(&network, types, &bytes.update).unwrap(), now)
}

#[test]
fn digests_match_the_live_networks() {
    for (network, epoch, digest, next) in [
        (Network::mainnet(), DIGESTS[0].0, DIGESTS[0].1, DIGESTS[0].2),
        (Network::sepolia(), DIGESTS[1].0, DIGESTS[1].1, DIGESTS[1].2),
        (Network::hoodi(), DIGESTS[2].0, DIGESTS[2].1, DIGESTS[2].2),
    ] {
        assert!(network.digest_at(epoch) == digest);
        assert!(network.next_digest_at(epoch) == next);
        assert!(network.fork_of_digest(digest) == Some(network.fork_at(epoch)));
    }
    assert!(Network::sepolia().digest_at(353_024) == [0x66, 0x9e, 0x6c, 0x11]);
}

#[test]
fn a_recorded_chain_is_followed_step_by_step() {
    let mut network = synthetic::network();
    network.genesis_validators_root = CHAIN_GENESIS;
    network.forks = vec![];
    for (index, fork) in [Fork::Phase0, Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas]
        .into_iter()
        .enumerate()
    {
        network.forks.push(crate::config::Scheduled { fork, epoch: 0, version: [index as u8, 0, 0, 1] });
    }
    let types = Types::new(MINIMAL_PRESET, Fork::Gloas);
    let bootstrap = light::bootstrap_of(&network, &types, CHAIN_BOOTSTRAP).unwrap();
    let mut wrong = CHAIN_ROOT;
    wrong[31] ^= 1;
    assert!(Store::new(&network, &wrong, &bootstrap).err() == Some(Fault::Header));
    let mut store = Store::new(&network, &CHAIN_ROOT, &bootstrap).unwrap();
    for (now, bytes, finalized, head) in CHAIN_STEPS {
        if bytes.is_empty() {
            assert!(store.force(&network, *now) == Ok(true));
        } else {
            let update = light::update_of(&network, &types, bytes).unwrap();
            assert!(light::update_of(&network, &types, &bytes[..bytes.len() - 1]).is_none());
            store.process(&network, &update, *now).unwrap();
        }
        assert!(store.finalized.beacon.root == *finalized && store.head.beacon.root == *head);
    }
}

fn facts() -> Facts {
    Facts {
        now: 700,
        signature_slot: 700,
        attested_slot: 699,
        finalized_slot: 680,
        store_slot: 650,
        head_slot: 690,
        period_slots: 64,
        next_known: true,
        signers: 342,
        committee: 512,
        threshold: 200,
        brings_committee: false,
        brings_finality: true,
        headers_hold: true,
        finality_holds: true,
        committee_holds: true,
        committee_matches: true,
        signature_holds: true,
    }
}

#[test]
fn two_thirds_and_nothing_less_finalize() {
    assert!(rules::decide(&facts()).unwrap().finalize);
    let mut few = facts();
    few.signers = 341;
    let step = rules::decide(&few).unwrap();
    assert!(!step.finalize && !step.apply && !step.learn && !step.rotate && step.head);
    for (bend, fault) in [
        ((|f: &mut Facts| f.signature_holds = false) as fn(&mut Facts), Fault::Signature),
        (|f| f.finality_holds = false, Fault::FinalityBranch),
        (|f| f.committee_holds = false, Fault::CommitteeBranch),
        (|f| f.headers_hold = false, Fault::Header),
        (|f| f.now = 699, Fault::Slots),
        (|f| f.attested_slot = 700, Fault::Slots),
        (|f| f.finalized_slot = 700, Fault::Slots),
        (|f| f.store_slot = 639 - 64, Fault::Period),
        (|f| f.store_slot = 704, Fault::Period),
        (|f| f.signers = 0, Fault::TooFewSigners),
        (|f| f.signers = 513, Fault::TooFewSigners),
        (|f| f.store_slot = 699, Fault::Irrelevant),
    ] {
        let mut bent = facts();
        bend(&mut bent);
        assert!(rules::decide(&bent) == Err(fault));
    }
    let mut later = facts();
    later.store_slot = 639;
    assert!(rules::signer_of(&later) == Some(Signer::Next));
    assert!(rules::decide(&later).unwrap().rotate);
    later.next_known = false;
    assert!(rules::signer_of(&later).is_none());
}

#[test]
fn a_chain_is_followed_over_periods() {
    let (network, types, mut follower) = follower(&[(16, 1)]);
    assert!(follower.need(80) == Need::Updates { from: 0, count: 2 });
    assert!(give(&mut follower, &types, &plan(40, 24), 41).unwrap().len() == 2);
    assert!(follower.need(41) == Need::Nothing && follower.is_ready(41));
    let notices = give(&mut follower, &types, &plan(100, 88), 101).unwrap();
    let bytes = synthetic::update(&network, &types, &plan(100, 88));
    match notices.as_slice() {
        [Notice::Head(head), Notice::Final(last)] => {
            assert!(head.slot == 100 && head.beacon_root == bytes.attested && head.signers == 22);
            assert!(last.slot == 88 && last.beacon_root == bytes.finalized);
            assert!(head.hash == synthetic::header(&types, 100, 1, None).hash);
        }
        _ => panic!("{notices:?}"),
    }
    assert!(give(&mut follower, &types, &plan(300, 280), 301) == Err(Refusal::Fault(Fault::Period)));
    assert!(follower.need(301) == Need::Updates { from: 1, count: 4 });
    for period in 2..4 {
        give(&mut follower, &types, &plan(64 * period + 40, 64 * period + 24), 301).unwrap();
    }
    assert!(give(&mut follower, &types, &plan(300, 280), 301).unwrap().len() == 2);
    assert!(follower.halted().is_none());
}

#[test]
fn a_bent_update_changes_nothing() {
    let (network, types, mut follower) = follower(&[(16, 1)]);
    let good = plan(40, 24);
    for (what, bend, refusal) in [
        ("341 of 512", (|p: &mut Plan| p.signers = 21) as fn(&mut Plan), Refusal::Weak),
        ("another committee", |p| p.tag = 2, Refusal::Fault(Fault::Signature)),
        ("another domain", |p| p.version_slot = 320, Refusal::Fault(Fault::Signature)),
        ("a future slot", |p| p.signature_slot = 43, Refusal::Fault(Fault::Slots)),
        ("off by one period", |p| p.signature_slot = 64, Refusal::Fault(Fault::Slots)),
        ("a foreign committee", |p| p.next = Some(9), Refusal::Fault(Fault::CommitteeBranch)),
    ] {
        let mut bent = good.clone();
        bend(&mut bent);
        assert!(give(&mut follower, &types, &bent, 42) == Err(refusal), "{what}");
    }
    let bytes = synthetic::update(&network, &types, &good).update;
    let end = bytes.len();
    let committee_branch = 112 + 32 + 352 + 48 * 33;
    let finality_branch = committee_branch + 352 + 496;
    for (what, at, fault) in [
        ("state root", 48, Fault::FinalityBranch),
        ("execution hash", 112, Fault::Header),
        ("execution branch", 144, Fault::Header),
        ("committee key", 500, Fault::CommitteeBranch),
        ("committee branch", committee_branch, Fault::CommitteeBranch),
        ("finalized header", committee_branch + 352, Fault::Header),
        ("finality branch", finality_branch, Fault::FinalityBranch),
        ("signature", end - 9, Fault::Signature),
    ] {
        let mut bent = bytes.clone();
        bent[at] ^= if what == "finalized header" { 0 } else { 1 };
        if what == "finalized header" {
            bent[at + 100] ^= 1;
        }
        let update = light::update_of(&network, &types, &bent).unwrap();
        assert!(follower.on_update(&update, 42) == Err(Refusal::Fault(fault)), "{what}");
    }
    let mut swapped = bytes.clone();
    for index in 0..32 {
        swapped.swap(finality_branch + index, finality_branch + 32 + index);
    }
    let update = light::update_of(&network, &types, &swapped).unwrap();
    assert!(follower.on_update(&update, 42) == Err(Refusal::Fault(Fault::FinalityBranch)));
    assert!(follower.head().is_none() && follower.finalized().is_none() && follower.halted().is_none());
    assert!(give(&mut follower, &types, &good, 42).unwrap().len() == 2);
}

#[test]
fn votes_of_two_thirds_confirm_a_block_in_its_own_slot() {
    let (network, types, mut follower) = follower(&[(16, 1)]);
    let read = |slot: u64, root: &[u8; 32], part: usize, count: usize| vote_of(&network, &synthetic::vote(&network, slot, root, part, count)).unwrap();
    let block = synthetic::header(&types, 41, 1, None);
    assert!(follower.vote_holds(&read(41, &block.root, 0, 8)) == Some(true));
    give(&mut follower, &types, &plan(40, 24), 41).unwrap();
    let header = light::header_of(&network, &types, &block.header).unwrap();
    let mut votes = Votes::new();
    for (part, count, takes) in [(0, 4, true), (0, 7, true), (0, 7, false), (0, 3, false), (3, 8, true), (1, 6, true)] {
        let vote = read(41, &block.root, part, count);
        assert!(votes.improves(&vote) == takes);
        if takes {
            assert!(follower.vote_holds(&vote) == Some(true));
            votes.take(vote);
        }
    }
    assert!(votes.signers() == 21);
    assert!(follower.on_update(&votes.update(&network, &header).unwrap(), 42) == Err(Refusal::Weak));
    votes.take(read(41, &block.root, 1, 7));
    let update = votes.update(&network, &header).unwrap();
    assert!(update.bits == [127, 127, 0, 255] && follower.on_update(&update, 41) == Err(Refusal::Fault(Fault::Slots)));
    match follower.on_update(&update, 42).unwrap().as_slice() {
        [Notice::Head(head)] => assert!(head.slot == 41 && head.beacon_root == block.root && head.hash == block.hash && head.signers == 22),
        other => panic!("{other:?}"),
    }
    assert!(!votes.improves(&read(40, &block.root, 2, 8)) && votes.improves(&read(42, &block.root, 0, 1)));
    votes.take(read(42, &block.root, 0, 1));
    assert!(votes.signers() == 1);
}

#[test]
fn a_bent_vote_is_refused() {
    let (network, types, mut follower) = follower(&[(16, 1)]);
    give(&mut follower, &types, &plan(40, 24), 41).unwrap();
    let root = [5; 32];
    let good = synthetic::vote(&network, 41, &root, 2, 8);
    assert!(follower.vote_holds(&vote_of(&network, &good).unwrap()) == Some(true));
    for (what, at, change) in [("slot of another period", 8, 361u64 ^ 41), ("root", 16, 1), ("part", 48, 1), ("bits", 56, 1), ("signature", 57 + 95, 1)] {
        let mut bent = good.clone();
        for (index, byte) in change.to_le_bytes().iter().enumerate().take(if at == 8 { 8 } else { 1 }) {
            bent[at + index] ^= byte;
        }
        let vote = vote_of(&network, &bent).unwrap();
        assert!(follower.vote_holds(&vote) != Some(true), "{what}");
    }
    let mut outside = good.clone();
    outside[48] = 4;
    let mut nobody = good.clone();
    nobody[56] = 0;
    for bytes in [&outside, &nobody, &good[..good.len() - 1].to_vec()] {
        assert!(vote_of(&network, bytes).is_none());
    }
    assert!(follower.vote_holds(&vote_of(&network, &synthetic::vote(&network, 63, &root, 0, 8)).unwrap()) == Some(true));
    assert!(follower.vote_holds(&vote_of(&network, &synthetic::vote(&network, 127, &root, 0, 8)).unwrap()).is_none());
}

fn vote_for(roll: &mut Roll, singles: &mut Singles, bytes: &[u8], from: u64) -> Option<bool> {
    let single = single_of(bytes).unwrap();
    let point = point_of(&single.signature).unwrap();
    let member = match roll.member(single.validator) {
        Some(member) => member,
        None => roll.name(singles, single.validator, &point)?,
    };
    Some(singles.take(roll, member, point, from))
}

#[test]
fn a_roll_learns_from_the_votes_whose_key_is_whose() {
    let network = synthetic::network();
    let mut bytes = synthetic::committee(1);
    for seat in [5, 31] {
        bytes.copy_within(0..48, 48 * seat);
    }
    let committee = light::Committee { bytes, root: [3; 32] };
    let seated = Seated { keys: committee.keys().unwrap(), committee };
    let root = [8; 32];
    let mut roll = Roll::new(&seated);
    let mut singles = Singles::new(&network, 41, &root);
    let validator = |seat: usize| 2_000 - 37 * seat as u64;
    let vote = |seat: usize, validator: u64| synthetic::single(&network, 41, &root, seat, validator);
    assert!(vote_for(&mut roll, &mut singles, &synthetic::single(&network, 41, &[9; 32], 0, 1), 0).is_none());
    for seat in (1..31).rev().filter(|seat| *seat != 5) {
        assert!(vote_for(&mut roll, &mut singles, &vote(seat, validator(seat)), 0) == Some(true));
        assert!(vote_for(&mut roll, &mut singles, &vote(seat, 5_000), 0).is_none());
    }
    assert!(singles.signers() == 29 && roll.named() == 29 && roll.member(2_000).is_none());
    assert!(vote_for(&mut roll, &mut singles, &vote(0, 2_000), 0) == Some(true));
    assert!(vote_for(&mut roll, &mut singles, &vote(0, 2_000), 0) == Some(true));
    assert!(singles.signers() == 32 && roll.named() == 30 && singles.weed(&roll).is_empty());
    for seat in 1..5 {
        assert!(roll.member(validator(seat)) == Some(seat));
    }
    let (_, types) = forms();
    let header = light::header_of(&network, &types, &synthetic::header(&types, 41, 1, None).header).unwrap();
    let update = singles.update(&roll, &header);
    assert!(update.bits == [255; 4] && update.signature_slot == 42);
    let message = crate::hash::hash_pair(&root, &network.domain([7, 0, 0, 0], network.version_at(5)));
    assert!(crate::signature::aggregate_holds(&seated.keys, &message, &update.signature));
}

#[test]
fn many_byte_lists_and_long_bytes_have_the_roots_of_one_at_a_time() {
    use crate::schema::{Kind, Schema};
    let mut dice: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        dice ^= dice << 13;
        dice ^= dice >> 7;
        dice ^= dice << 17;
        dice
    };
    for limit in [32u64, 33, 64, 100, 4096, 1 << 30] {
        let mut schema = Schema::new();
        let one = schema.add(Kind::ByteList(limit));
        let many = schema.add(Kind::List(one, 1 << 20));
        let sizes: Vec<usize> = [0usize, 1, 31, 32, 33, 63, 64, 65, 127, 128, 129, 0, 2047, 2048, 2049, 700, 64, 0, 5000]
            .iter()
            .map(|size| (*size).min(limit as usize))
            .collect();
        let items: Vec<Vec<u8>> = sizes.iter().map(|size| (0..*size).map(|_| next() as u8).collect()).collect();
        let mut bytes: Vec<u8> = Vec::new();
        let mut at = 4 * items.len();
        for item in items.iter() {
            bytes.extend_from_slice(&(at as u32).to_le_bytes());
            at += item.len();
        }
        for item in items.iter() {
            bytes.extend_from_slice(item);
        }
        let singly: Vec<[u8; 32]> = items.iter().map(|item| schema.root(one, item).unwrap()).collect();
        let mut count = [0u8; 32];
        count[0] = items.len() as u8;
        let expected = crate::hash::hash_pair(&schema.merkleize(singly, 20), &count);
        assert!(schema.root(many, &bytes) == Some(expected), "{limit}");
        let mut too_long = bytes.clone();
        too_long.extend_from_slice(&vec![1u8; limit as usize + 1]);
        assert!(limit > 5000 || schema.root(many, &too_long).is_none(), "{limit}");
    }
    let mut schema = Schema::new();
    let long = schema.add(Kind::ByteList(1 << 20));
    let number = schema.add(Kind::Uint(8));
    let numbers = schema.add(Kind::List(number, 1 << 17));
    for size in [0usize, 1, 1023, 1024, 1025, 1056, 1057, 1087, 1088, 4096, 4104, 70_001] {
        let bytes: Vec<u8> = (0..size).map(|_| next() as u8).collect();
        let chunks: Vec<[u8; 32]> = bytes.chunks(32).map(crate::hash::array32).collect();
        let mut length = [0u8; 32];
        length[0..8].copy_from_slice(&(size as u64).to_le_bytes());
        assert!(schema.root(long, &bytes) == Some(crate::hash::hash_pair(&schema.merkleize(chunks.clone(), 15), &length)), "{size}");
        if size % 8 == 0 {
            length[0..8].copy_from_slice(&(size as u64 / 8).to_le_bytes());
            assert!(schema.root(numbers, &bytes) == Some(crate::hash::hash_pair(&schema.merkleize(chunks, 15), &length)), "{size}");
        }
    }
}

#[test]
fn what_is_out_of_range_is_refused_and_stops_nothing() {
    let (mut network, types) = forms();
    let schema = &types.schema;
    assert!(crate::schema::Span { start: 2, end: 9 }.of(&[1, 2, 3]).is_empty() && crate::schema::Span { start: 9, end: 2 }.len() == 0);
    assert!(schema.root(usize::MAX, &[]).is_none() && schema.fields(usize::MAX, &[]).is_none() && schema.fixed_size(usize::MAX).is_none());
    assert!(schema.proof_index(types.header, &[9]).is_none() && schema.merkleize(Vec::new(), 66) == schema.merkleize(vec![[0; 32]], 66));
    let root = [8; 32];
    let mut vote = vote_of(&network, &synthetic::vote(&network, 41, &root, 3, 8)).unwrap();
    vote.part = 9;
    let mut votes = Votes::new();
    votes.take(vote.clone());
    vote.slot = 0;
    assert!(!votes.improves(&vote) && votes.signers() == 0);
    network.preset.slots_per_epoch = 0;
    network.slot_ms = 0;
    assert!(network.epoch_of(77) == 0 && network.slot_at(u64::MAX) == 0 && network.period_of(77) == 0);
}

#[test]
fn votes_held_under_one_committee_are_dropped_when_another_one_comes() {
    let network = synthetic::network();
    let seated_of = |bytes: Vec<u8>, root: u8| {
        let committee = light::Committee { bytes, root: [root; 32] };
        Seated { keys: committee.keys().unwrap(), committee }
    };
    let many = seated_of(synthetic::committee(1), 3);
    let mut same = synthetic::committee(1);
    for seat in 1..32 {
        same.copy_within(0..48, 48 * seat);
    }
    let one = seated_of(same, 4);
    let root = [8; 32];
    let mut roll = Roll::new(&many);
    let mut singles = Singles::new(&network, 41, &root);
    for seat in 8..32 {
        assert!(vote_for(&mut roll, &mut singles, &synthetic::single(&network, 41, &root, seat, seat as u64), 7) == Some(true));
    }
    assert!(singles.signers() == 24);
    let mut other = Roll::new(&one);
    let (_, types) = forms();
    let header = light::header_of(&network, &types, &synthetic::header(&types, 41, 1, None).header).unwrap();
    assert!(singles.update(&other, &header).bits == [0; 4]);
    assert!(singles.weed(&other).is_empty() && singles.signers() == 0);
    assert!(vote_for(&mut other, &mut singles, &synthetic::single(&network, 41, &root, 0, 0), 7) == Some(true));
    assert!(singles.signers() == 32 && singles.update(&other, &header).bits == [255; 4] && singles.weed(&other).is_empty());
    assert!(vote_for(&mut roll, &mut singles, &synthetic::single(&network, 41, &root, 9, 9), 7) == Some(true) && singles.signers() == 1);
}

#[test]
fn single_votes_confirm_a_block_whatever_a_few_of_them_say() {
    let (network, types, mut follower) = follower(&[(16, 1)]);
    give(&mut follower, &types, &plan(40, 24), 41).unwrap();
    let mut roll = Roll::new(follower.seated_at(42).unwrap());
    let before = [1; 32];
    let mut learnt = Singles::new(&network, 40, &before);
    for seat in 0..32 {
        assert!(vote_for(&mut roll, &mut learnt, &synthetic::single(&network, 40, &before, seat, 70 + seat as u64), 0) == Some(true));
    }
    let block = synthetic::header(&types, 41, 1, None);
    let header = light::header_of(&network, &types, &block.header).unwrap();
    let mut singles = Singles::new(&network, 41, &block.root);
    for seat in 0..24 {
        let mut bytes = synthetic::single(&network, 41, &block.root, seat, 70 + seat as u64);
        if seat == 7 || seat == 9 {
            bytes = synthetic::single(&network, 41, &[2; 32], seat, 70 + seat as u64);
        }
        assert!(vote_for(&mut roll, &mut singles, &bytes, 100 + seat as u64) == Some(true));
    }
    assert!(singles.signers() == 24 && singles.weed(&roll) == [107, 109] && singles.signers() == 22);
    let late = synthetic::single(&network, 41, &[2; 32], 30, 100);
    assert!(vote_for(&mut roll, &mut singles, &late, 0) == Some(false) && singles.signers() == 22);
    let update = singles.update(&roll, &header);
    match follower.on_update(&update, 42).unwrap().as_slice() {
        [Notice::Head(head)] => assert!(head.slot == 41 && head.beacon_root == block.root && head.signers == 22),
        other => panic!("{other:?}"),
    }
    assert!(roll.is_of(follower.seated_at(42).unwrap()) && !roll.is_of(follower.seated_at(64).unwrap()));
}

#[test]
fn contradictions_stop_the_follower() {
    let mut twin = plan(50, 24);
    twin.salt = 2;
    let mut forked = plan(52, 24);
    forked.final_salt = 3;
    for (second, forged) in [(twin.clone(), false), (forked, false), (twin, true)] {
        let (_, types, mut follower) = follower(&[(16, 1)]);
        assert!(give(&mut follower, &types, &plan(50, 24), 60).unwrap().len() == 2);
        let mut second = second;
        if forged {
            second.tag = 3;
            assert!(give(&mut follower, &types, &second, 60) == Err(Refusal::Fault(Fault::Signature)));
            assert!(follower.halted().is_none());
            continue;
        }
        assert!(give(&mut follower, &types, &second, 60) == Err(Refusal::Halted));
        match follower.halted().unwrap() {
            Contradiction::TwoHeads { slot, first, second } => assert!(slot == 50 && first != second),
            Contradiction::TwoFinals { slot, first, second } => assert!(slot == 24 && first != second),
            other => panic!("{other:?}"),
        }
        assert!(give(&mut follower, &types, &plan(56, 40), 60) == Err(Refusal::Halted));
        assert!(follower.need(60) == Need::Nothing && !follower.is_ready(60));
    }
}

#[test]
fn two_checkpoints_must_lead_to_one_chain() {
    let (_, types, mut same) = follower(&[(16, 1), (72, 1)]);
    assert!(give(&mut same, &types, &plan(40, 24), 101).unwrap().is_empty());
    assert!(give(&mut same, &types, &plan(100, 88), 101).unwrap().len() == 2);
    let (network, types, mut other) = follower(&[(16, 1), (24, 5)]);
    assert!(give(&mut other, &types, &plan(40, 24), 101) == Err(Refusal::Halted));
    assert!(matches!(other.halted(), Some(Contradiction::TwoFinals { slot: 24, .. })));
    let (_, types, mut apart) = follower(&[(16, 1), (72, synthetic::OTHER_CHAIN)]);
    assert!(give(&mut apart, &types, &plan(40, 24), 101) == Err(Refusal::Halted));
    assert!(matches!(apart.halted(), Some(Contradiction::TwoCommittees { period: 1, .. })) && apart.head().is_none());
    assert!(network.period_of(63) == 0 && network.period_of(64) == 1);
}

#[test]
fn custody_follows_the_recorded_groups() {
    for (node, count, expected) in CUSTODY {
        assert!(custody::groups(node, *count) == expected.to_vec());
    }
}

#[test]
fn a_checkpoint_steps_back_to_its_parent_until_it_has_begun() {
    let (network, types) = forms();
    let (bytes, root) = synthetic::bootstrap(&types, 16, 1);
    let mut follower = Follower::new(network.clone(), &[[7; 32]]);
    assert!(!follower.step_back(&[8; 32], &root));
    assert!(follower.need(80) == Need::Bootstrap([7; 32]));
    assert!(follower.step_back(&[7; 32], &root));
    assert!(follower.need(80) == Need::Bootstrap(root));
    follower.on_bootstrap(&light::bootstrap_of(&network, &types, &bytes).unwrap()).unwrap();
    assert!(!follower.step_back(&root, &[9; 32]) && follower.need(80) != Need::Bootstrap(root));
}

fn plain_tree(mut layer: Vec<[u8; 32]>, depth: usize) -> [u8; 32] {
    let mut zero = [0u8; 32];
    for _ in 0..depth {
        if layer.is_empty() {
            layer.push(zero);
        }
        if layer.len() % 2 == 1 {
            layer.push(zero);
        }
        layer = layer.chunks(2).map(|pair| crate::hash::hash_pair(&pair[0], &pair[1])).collect();
        zero = crate::hash::hash_pair(&zero, &zero);
    }
    if layer.is_empty() { zero } else { layer[0] }
}

fn plain_chunks(bytes: &[u8]) -> Vec<[u8; 32]> {
    bytes
        .chunks(32)
        .map(|piece| {
            let mut chunk = [0u8; 32];
            chunk[..piece.len()].copy_from_slice(piece);
            chunk
        })
        .collect()
}

fn length_of(count: usize) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    chunk[..8].copy_from_slice(&(count as u64).to_le_bytes());
    chunk
}

#[test]
fn a_list_of_byte_lists_hashed_in_lanes_has_the_root_of_the_plain_tree() {
    let mut schema = crate::schema::Schema::new();
    let element = schema.add(crate::schema::Kind::ByteList(1 << 20));
    let list = schema.add(crate::schema::Kind::List(element, 1 << 10));
    for count in [0usize, 1, 15, 16, 17, 40, 131] {
        let items: Vec<Vec<u8>> = (0..count)
            .map(|at| {
                let len = [0usize, 1, 31, 32, 33, 64, 65, 500, 4097][at % 9] + at / 9;
                (0..len).map(|index| (index * 7 + at * 13) as u8).collect()
            })
            .collect();
        let mut encoded: Vec<u8> = Vec::new();
        let mut offset = 4 * count;
        for item in items.iter() {
            encoded.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += item.len();
        }
        for item in items.iter() {
            encoded.extend_from_slice(item);
        }
        let roots: Vec<[u8; 32]> = items.iter().map(|item| crate::hash::hash_pair(&plain_tree(plain_chunks(item), 15), &length_of(item.len()))).collect();
        let wanted = crate::hash::hash_pair(&plain_tree(roots, 10), &length_of(count));
        assert_eq!(schema.root(list, &encoded), Some(wanted), "{count} items");
    }
    let mut blocks: Vec<[u8; 64]> = Vec::new();
    for at in 0..37u8 {
        blocks.push([at.wrapping_mul(29); 64]);
    }
    let mut hashed: Vec<[u8; 32]> = Vec::new();
    crate::hash::hash_pairs(&blocks, &mut hashed);
    assert_eq!(hashed.len(), 37);
    for (block, digest) in blocks.iter().zip(hashed.iter()) {
        assert_eq!(*digest, sha256::sha256(block));
    }
}
