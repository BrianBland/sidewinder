mod history;
mod maker;
mod model;
mod world;

use crate::config;
use crate::config::Config;
use crate::door;
use crate::door::Block;
use crate::door::Checkpoint;
use crate::door::Node;
use crate::door::PayloadVote;
use crate::door::Refusal;
use crate::door::Root;
use crate::door::Status;
use crate::door::Verdict;
use crate::door::Vote;
use crate::tests::history::history;
use crate::tests::history::setup_of;
use crate::tests::history::Run;
use crate::tests::history::Seen;
use crate::tests::history::Setup;
use crate::tests::history::Step;
use crate::stakes;
use crate::stakes::Balances;
use crate::store::Store;
use crate::units::component;
use crate::units::fraction;
use crate::units::raw_of;
use crate::units::voting_of;
use crate::units::INACTIVE;
use crate::units::SLASHED;
use crate::tests::world::root_of;
use crate::tests::world::Person;
use crate::tests::world::Rng;

fn rounds() -> u64 {
    std::env::var("FORKCHOICE_ROUNDS").ok().and_then(|text| text.parse().ok()).unwrap_or(0)
}

fn many(config: Config, picked: &[u64], from: u64, count: u64, length: usize) -> Seen {
    let mut all = Seen::default();
    for seed in picked.iter().copied().chain(from..from + count * rounds()) {
        let setup = setup_of(seed, config);
        match history(&setup, length) {
            Ok(seen) => all.add(&seen),
            Err(found) => panic!("{}", found),
        }
    }
    all
}

fn gloas(mut config: Config, epoch: u64) -> Config {
    config.gloas_epoch = epoch;
    config
}

fn covered(seen: &Seen, three: bool) {
    let basics = [
        seen.blocks,
        seen.refused,
        seen.votes,
        seen.votes_refused,
        seen.justified,
        seen.finalized,
        seen.pruned,
        seen.boosted,
        seen.reorgs,
        seen.invalidated,
        seen.equivocators,
        seen.unviable,
        seen.no_head,
        seen.optimistic,
        seen.late_blocks,
        seen.moved_votes,
    ];
    assert!(basics.iter().all(|count| *count > 0), "a path was never taken: {:?}", seen);
    if three {
        let gloas = [seen.boost_withheld, seen.full_heads, seen.empty_heads, seen.ptc_agreed];
        assert!(gloas.iter().all(|count| *count > 0), "a Gloas path was never taken: {:?}", seen);
    }
}

#[test]
fn histories_fulu_minimal() {
    let seen = many(Config::minimal(), &[1_032, 1_056, 1_037, 1_051, 1_000, 1_001, 1_003, 1_004], 1_000, 60, 300);
    covered(&seen, false);
}

#[test]
fn histories_gloas_minimal() {
    let seen = many(gloas(Config::minimal(), 0), &[2_035, 2_048, 2_005, 2_013, 2_026, 2_001, 2_002], 2_000, 60, 300);
    covered(&seen, true);
}

#[test]
fn histories_mixed_minimal() {
    let seen = many(gloas(Config::minimal(), 2), &[3_004, 3_015, 3_021, 3_033, 3_019, 3_002, 3_008, 3_001], 3_000, 40, 300);
    covered(&seen, true);
}

#[test]
fn histories_long_minimal() {
    let seen = many(Config::minimal(), &[4_005, 4_000], 4_000, 6, 1_500);
    assert!(seen.finalized > 0 && seen.pruned > 0, "{:?}", seen);
    let mut seen = many(gloas(Config::minimal(), 0), &[5_003], 0, 0, 600);
    seen.add(&many(gloas(Config::minimal(), 0), &[], 5_000, 6, 1_500));
    assert!(seen.finalized > 0 && seen.pruned > 0 && seen.full_heads > 0, "{:?}", seen);
}

fn tiny(mut config: Config, increment: u64) -> Config {
    config.increment = increment;
    config
}

#[test]
fn histories_tiny_increment() {
    let seen = many(tiny(Config::minimal(), 1), &[8_008, 8_024, 8_034, 8_018, 8_020, 8_011, 8_021, 8_001], 8_000, 40, 300);
    covered(&seen, false);
    let seen = many(tiny(gloas(Config::minimal(), 0), 3), &[9_026, 9_011, 9_014, 9_034, 9_033, 9_021, 9_000], 9_000, 40, 300);
    covered(&seen, true);
}

#[test]
fn histories_that_found_planted_bugs() {
    for (config, seed) in [(tiny(Config::minimal(), 1), 400_113), (gloas(Config::minimal(), 2), 300_086)] {
        if let Err(found) = history(&setup_of(seed, config), 300) {
            panic!("{}", found);
        }
    }
}

#[test]
fn histories_fulu_mainnet() {
    let seen = many(Config::mainnet(), &[6_000], 0, 0, 200);
    assert!(seen.blocks > 0 && seen.votes > 0, "{:?}", seen);
    if rounds() > 0 {
        let seen = many(Config::mainnet(), &[], 6_000, 3, 500);
        assert!(seen.blocks > 0 && seen.votes > 0 && seen.justified > 0, "{:?}", seen);
    }
}

#[test]
fn histories_gloas_mainnet() {
    let seen = many(gloas(Config::mainnet(), 0), &[7_001], 0, 0, 200);
    assert!(seen.blocks > 0 && seen.votes > 0 && seen.full_heads > 0 && seen.ptc_agreed > 0, "{:?}", seen);
    if rounds() > 0 {
        let seen = many(gloas(Config::mainnet(), 0), &[], 7_000, 3, 500);
        assert!(seen.blocks > 0 && seen.votes > 0 && seen.full_heads > 0, "{:?}", seen);
    }
}

fn component_of(config: &Config, basis_points: u64) -> u64 {
    component(basis_points, config.slot_ms)
}

fn fraction_of(config: &Config, total: u64, percent: u64) -> u64 {
    fraction(total, config.increment, config.slots_per_epoch, percent)
}

#[test]
fn slot_components() {
    let mainnet = Config::mainnet();
    assert_eq!(component_of(&mainnet, mainnet.attestation_due_bps), 4_000);
    assert_eq!(component_of(&mainnet, mainnet.attestation_due_bps_gloas), 3_000);
    assert_eq!(component_of(&mainnet, mainnet.payload_attestation_due_bps), 9_000);
    let minimal = Config::minimal();
    assert_eq!(component_of(&minimal, minimal.attestation_due_bps), 2_000);
    assert_eq!(component_of(&minimal, minimal.attestation_due_bps_gloas), 1_500);
    assert_eq!(component_of(&minimal, minimal.payload_attestation_due_bps), 4_500);
    let mut odd = Config::minimal();
    odd.slot_ms = 3_600_000;
    assert_eq!(component_of(&odd, 10_000), 3_600_000);
    odd.slot_ms = 1;
    assert_eq!(component_of(&odd, 4_999), 0);
    assert_eq!(component_of(&odd, 5_000), 1);
}

#[test]
fn committee_fractions() {
    let config = Config::mainnet();
    assert_eq!(fraction_of(&config, 0, 40), 12_500_000);
    assert_eq!(fraction_of(&config, 32, 40), 400_000_000);
    assert_eq!(fraction_of(&config, 33, 40), 412_500_000);
    assert_eq!(fraction_of(&config, 32_000_000, 20), 200_000_000_000_000);
    assert_eq!(fraction_of(&config, 32_000_000, 160), 1_600_000_000_000_000);
    let most = (i64::MAX as u64) / config.increment;
    assert_eq!(fraction_of(&config, most, 100), most * config.increment / 32);
    assert_eq!(fraction_of(&config, u64::MAX, 10_000), u64::MAX);
    let mut odd = config;
    odd.increment = 7;
    odd.slots_per_epoch = 3;
    assert_eq!(fraction_of(&odd, 14, 40), 12);
    assert_eq!(fraction_of(&odd, 2, 160), 6);
}

#[test]
fn stake_encoding() {
    let mut stake = 0u32;
    while stake <= u16::MAX as u32 {
        let raw = (stake & 0x3fff) as u64;
        let slashed = stake & 0x4000 != 0;
        let inactive = stake & 0x8000 != 0;
        assert_eq!(voting_of(stake as u16), if slashed || inactive { 0 } else { raw });
        assert_eq!(raw_of(stake as u16), raw);
        stake += 1;
    }
}

fn filled(increment: u64, rows: &[(u64, bool, bool)]) -> Option<Balances> {
    Balances::filled(increment, rows.len(), |who| rows[who])
}

#[test]
fn balances_keep_what_each_vote_weighs() {
    let gwei = 1_000_000_000;
    let rows = [(32 * gwei, true, false), (64 * gwei, true, true), (2_048 * gwei, false, false), (0, true, false), (16_383 * gwei, false, true)];
    let balances = filled(gwei, &rows).expect("whole increments");
    assert_eq!((0..6).map(|who| balances.vote_of(who)).collect::<Vec<u64>>(), vec![32 * gwei, 0, 0, 0, 0, 0]);
    assert_eq!((0..6).map(|who| balances.raw_of(who)).collect::<Vec<u64>>(), vec![32 * gwei, 64 * gwei, 2_048 * gwei, 0, 16_383 * gwei, 0]);
    assert_eq!((balances.units(), balances.len()), (32, 5));
    assert_eq!(filled(gwei, &[(32 * gwei + 1, true, false)]), None);
    assert_eq!(filled(gwei, &[(16_384 * gwei, true, false)]), None);
    assert_eq!(filled(1_000_000_000_000, &[(16_383 * 1_000_000_000_000, true, false); 600]), None);
    assert!(filled(1_000_000_000_000, &[(16_383 * 1_000_000_000_000, true, false); 500]).is_some());
    assert_eq!(filled(0, &[(0, true, false)]), None);
}

#[test]
fn the_marks_of_a_stake_lie_beside_its_balance() {
    assert_eq!((SLASHED | INACTIVE).count_ones(), 2);
    assert_eq!((raw_of(SLASHED | INACTIVE), voting_of(SLASHED), voting_of(INACTIVE)), (0, 0, 0));
}

fn plain() -> Setup {
    Setup { config: Config::minimal(), validators: 64, seed: 3, anchor_slot: 0, state_slot: 0, regular: false, verdicts: true, calm: true, ffg: 22 }
}

fn child(parent: &Block, slot: u64, number: u64) -> Block {
    Block {
        root: root_of(number, 99),
        parent: parent.root,
        slot,
        proposer: slot % 7,
        justified: parent.justified,
        finalized: parent.finalized,
        unrealized_justified: parent.unrealized_justified,
        unrealized_finalized: parent.unrealized_finalized,
        payload_hash: root_of(number, 98),
        parent_payload_hash: parent.payload_hash,
        payload_validated: true,
        attester_slashings: 0,
    }
}

fn tick(run: &Run, slot: u64, into: u64) -> Step {
    Step::Tick(run.model.genesis_time_ms + slot * run.setup.config.slot_ms + into)
}

fn ballot(run: &Run, block: &Block, slot: u64) -> (Vote, Vec<u32>) {
    let epoch = run.setup.config.epoch_of(slot);
    let target = Checkpoint { epoch, root: run.model.get_checkpoint_block(&block.root, epoch) };
    (Vote { slot, index: 0, block: block.root, target }, run.world.committee(&block.root, slot))
}

fn go(run: &mut Run, slot: u64, into: u64) -> Option<Refusal> {
    let step = tick(run, slot, into);
    done(run, step)
}

fn done(run: &mut Run, step: Step) -> Option<Refusal> {
    match run.apply(&step) {
        Ok(refused) => refused,
        Err(found) => panic!("{}", found),
    }
}

fn add(run: &mut Run, block: &Block) -> Option<Refusal> {
    done(run, Step::Block(*block, Vec::new()))
}

#[test]
fn blocks_are_refused_with_the_reason() {
    let mut setup = plain();
    setup.config.attester_slashings_disabled_epoch = 3;
    let mut run = Run::new(&setup);
    let anchor = run.anchor;
    let a1 = child(&anchor, 1, 1);
    assert_eq!(add(&mut run, &a1), Some(Refusal::FutureSlot));
    assert!(Refusal::FutureSlot.may_come_later());
    go(&mut run, 1, 0);
    assert_eq!(add(&mut run, &a1), None);
    assert_eq!(run.store.on_block(&a1, &mut run.world), Ok(false));
    let orphan = child(&child(&anchor, 1, 50), 1, 51);
    assert_eq!(add(&mut run, &orphan), Some(Refusal::UnknownParent));
    assert!(Refusal::UnknownParent.may_come_later());
    let mut far = child(&a1, u64::MAX, 52);
    assert_eq!(add(&mut run, &far), Some(Refusal::SlotTooLarge));
    far.slot = 0x7fff_fffc;
    assert_eq!(add(&mut run, &far), Some(Refusal::FutureSlot));
    go(&mut run, 2, 0);
    let b2 = child(&anchor, 2, 2);
    assert_eq!(add(&mut run, &b2), None);
    go(&mut run, 8, 0);
    let a8 = child(&a1, 8, 3);
    assert_eq!(add(&mut run, &a8), None);
    go(&mut run, 16, 0);
    let mut a16 = child(&a8, 16, 4);
    a16.justified = Checkpoint { epoch: 2, root: a16.root };
    a16.finalized = Checkpoint { epoch: 1, root: a8.root };
    a16.unrealized_justified = a16.justified;
    a16.unrealized_finalized = a16.finalized;
    assert_eq!(add(&mut run, &a16), None);
    assert_eq!(run.store.finalized(), Checkpoint { epoch: 1, root: a8.root });
    assert_eq!(run.store.justified(), Checkpoint { epoch: 2, root: a16.root });
    go(&mut run, 17, 0);
    assert_eq!(add(&mut run, &child(&b2, 17, 5)), Some(Refusal::NotFinalizedDescendant));
    assert!(!Refusal::NotFinalizedDescendant.may_come_later());
    assert_eq!(add(&mut run, &child(&a1, 8, 6)), Some(Refusal::BeforeFinalized));
    assert_eq!(add(&mut run, &child(&a1, 9, 7)), Some(Refusal::NotFinalizedDescendant));
    let mut known = child(&a16, 17, 8);
    known.justified = Checkpoint { epoch: 3, root: root_of(77, 77) };
    run.world.see(&known.root, &known.parent, known.slot, &[]);
    assert_eq!(run.store.on_block(&known, &mut run.world), Err(Refusal::UnknownCheckpoint));
    assert!(Refusal::UnknownCheckpoint.may_come_later());
    assert_eq!(run.store.knows(&known.root), false);
    go(&mut run, 24, 0);
    let mut slashing = child(&a16, 24, 9);
    slashing.attester_slashings = 1;
    assert_eq!(add(&mut run, &slashing), Some(Refusal::SlashingsDisabled));
    slashing.slot = 23;
    assert_eq!(add(&mut run, &slashing), None);
    assert_eq!(run.store.head(&mut run.world), Ok(Node { root: slashing.root, status: Status::Pending }));
}

#[test]
fn votes_are_refused_with_the_reason() {
    let mut run = Run::new(&plain());
    let anchor = run.anchor;
    go(&mut run, 9, 0);
    let a1 = child(&anchor, 1, 1);
    let a9 = child(&a1, 9, 2);
    add(&mut run, &a1);
    add(&mut run, &a9);
    let (vote, attesters) = ballot(&run, &a9, 9);
    assert_eq!(vote.target.root, a1.root);
    assert_eq!(done(&mut run, Step::Attest(vote, attesters.clone(), false)), Some(Refusal::FutureSlot));
    go(&mut run, 10, 0);
    let wrong = |change: &dyn Fn(&mut Vote)| {
        let mut other = vote;
        change(&mut other);
        other
    };
    let unknown = root_of(70, 70);
    let cases = [
        (wrong(&|vote| vote.block = unknown), Refusal::UnknownBlock),
        (wrong(&|vote| vote.target.root = unknown), Refusal::UnknownTarget),
        (wrong(&|vote| vote.target.root = a9.root), Refusal::TargetMismatch),
        (wrong(&|vote| vote.target.epoch = 0), Refusal::TargetNotOfSlot),
        (wrong(&|vote| vote.slot = 7), Refusal::TargetNotOfSlot),
        (wrong(&|vote| vote.slot = 8), Refusal::BlockAfterSlot),
        (wrong(&|vote| vote.slot = u64::MAX), Refusal::SlotTooLarge),
        (
            wrong(&|vote| {
                vote.slot = 16;
                vote.target.epoch = 2;
            }),
            Refusal::FutureEpoch,
        ),
        (
            wrong(&|vote| {
                vote.slot = 5;
                vote.target = Checkpoint { epoch: 0, root: anchor.root };
            }),
            Refusal::BlockAfterSlot,
        ),
    ];
    for (other, refusal) in cases {
        assert_eq!(done(&mut run, Step::Attest(other, attesters.clone(), false)), Some(refusal));
    }
    assert_eq!(run.store.on_attestation(&vote, &[run.setup.config.validators_most as u32], false), Err(Refusal::ValidatorTooLarge));
    assert_eq!(run.store.on_attester_slashing(&[u32::MAX]), Err(Refusal::ValidatorTooLarge));
    assert_eq!(run.store.ballots.len(), 64);
    assert_eq!(done(&mut run, Step::Attest(vote, attesters.clone(), false)), None);
    go(&mut run, 24, 0);
    assert_eq!(done(&mut run, Step::Attest(vote, attesters.clone(), false)), Some(Refusal::PastEpoch));
    assert!(!Refusal::PastEpoch.may_come_later());
    assert_eq!(done(&mut run, Step::Attest(vote, attesters, true)), None);
}

#[test]
fn payloads_and_their_votes_are_refused_with_the_reason() {
    let mut setup = plain();
    setup.config.gloas_epoch = 0;
    let mut run = Run::new(&setup);
    let anchor = run.anchor;
    go(&mut run, 1, 0);
    let mut a1 = child(&anchor, 1, 1);
    a1.parent_payload_hash = anchor.parent_payload_hash;
    assert_eq!(add(&mut run, &a1), None);
    assert_eq!(run.store.head(&mut run.world), Ok(Node { root: a1.root, status: Status::Empty }));
    let size = setup.config.ptc_size as u32;
    let vote = PayloadVote { block: a1.root, slot: 1, present: true, available: true };
    let all: Vec<u32> = (0..size).collect();
    assert_eq!(done(&mut run, Step::PayloadAttest(PayloadVote { block: root_of(70, 70), ..vote }, vec![0], false)), Some(Refusal::UnknownBlock));
    assert_eq!(done(&mut run, Step::PayloadAttest(vote, Vec::new(), false)), Some(Refusal::NotInCommittee));
    assert_eq!(done(&mut run, Step::PayloadAttest(vote, vec![size], false)), Some(Refusal::NotInCommittee));
    assert_eq!(run.store.on_payload_attestation(&PayloadVote { slot: 2, ..vote }, &[0], false), Ok(false));
    assert_eq!(done(&mut run, Step::PayloadAttest(vote, all.clone(), false)), None);
    assert_eq!(done(&mut run, Step::Payload(root_of(70, 70), true)), Some(Refusal::UnknownBlock));
    go(&mut run, 2, 0);
    assert_eq!(done(&mut run, Step::PayloadAttest(vote, vec![0], false)), Some(Refusal::NotCurrentSlot));
    assert_eq!(done(&mut run, Step::PayloadAttest(PayloadVote { present: false, ..vote }, vec![0], true)), None);
    let a2 = child(&a1, 2, 2);
    assert_eq!(add(&mut run, &a2), Some(Refusal::UnknownPayload));
    assert!(Refusal::UnknownPayload.may_come_later());
    let (mut ballot_full, attesters) = ballot(&run, &a1, 2);
    ballot_full.index = 1;
    go(&mut run, 3, 0);
    assert_eq!(done(&mut run, Step::Attest(ballot_full, attesters.clone(), false)), Some(Refusal::UnknownPayload));
    assert_eq!(done(&mut run, Step::Attest(Vote { index: 2, ..ballot_full }, attesters.clone(), false)), Some(Refusal::PayloadIndex));
    assert_eq!(done(&mut run, Step::Attest(Vote { slot: 1, ..ballot_full }, attesters.clone(), false)), Some(Refusal::PayloadIndex));
    assert_eq!(done(&mut run, Step::Payload(a1.root, false)), None);
    assert_eq!(run.store.is_optimistic(&Node { root: a1.root, status: Status::Full }), Ok(true));
    assert_eq!(run.store.is_optimistic(&Node { root: a1.root, status: Status::Empty }), Ok(false));
    assert_eq!(done(&mut run, Step::Attest(ballot_full, attesters, false)), None);
    assert_eq!(add(&mut run, &a2), None);
    assert_eq!(run.store.head(&mut run.world), Ok(Node { root: a2.root, status: Status::Empty }));
    assert_eq!(done(&mut run, Step::Verdict(a1.payload_hash, Verdict::Invalid(None))), None);
    assert_eq!(run.store.knows(&a2.root), false);
    assert_eq!(run.store.head(&mut run.world), Ok(Node { root: a1.root, status: Status::Empty }));
    assert_eq!(add(&mut run, &a2), Some(Refusal::InvalidPayload));
    assert_eq!(done(&mut run, Step::Payload(a1.root, true)), Some(Refusal::InvalidPayload));
    assert_eq!(add(&mut run, &child(&a1, 3, 3)), Some(Refusal::InvalidPayload));
    let mut empty = child(&a1, 3, 4);
    empty.parent_payload_hash = a1.parent_payload_hash;
    assert_eq!(add(&mut run, &empty), None);
    assert_eq!(done(&mut run, Step::Verdict(anchor.payload_hash, Verdict::Invalid(Some([0u8; 32])))), Some(Refusal::Poisoned));
    assert_eq!(run.store.head(&mut run.world), Ok(Node { root: empty.root, status: Status::Empty }));
}

#[test]
fn the_door_checks_its_configuration_and_the_clock() {
    let anchor = Run::new(&plain()).anchor;
    let mut config = Config::minimal();
    config.slots_per_epoch = 0;
    assert_eq!(Store::new(config, 0, &anchor, 0).err(), Some(Refusal::Config));
    config = Config::minimal();
    config.increment = 0;
    assert_eq!(Store::new(config, 0, &anchor, 0).err(), Some(Refusal::Config));
    config = Config::minimal();
    assert_eq!(Store::new(config, u64::MAX, &anchor, 1).err(), Some(Refusal::Config));
    assert_eq!(Store::new(config, 0, &anchor, u64::MAX).err(), Some(Refusal::Config));
    let mut late = anchor;
    late.slot = 9;
    assert_eq!(Store::new(config, 0, &late, 8).err(), Some(Refusal::Config));
    let mut store = Store::new(config, 1_000, &anchor, 0).ok().unwrap();
    assert_eq!(store.on_tick(999), Err(Refusal::BeforeGenesis));
    assert_eq!(store.on_tick(u64::MAX), Err(Refusal::SlotTooLarge));
    assert_eq!(store.time_ms(), 1_000);
    assert_eq!(store.on_tick(1_000 + 0x7fff_fffc * config.slot_ms), Ok(()));
    assert_eq!(store.now(), 0x7fff_fffc);
    assert!(Config::mainnet().sound() && Config::minimal().sound());
}

#[test]
fn a_silent_chain_is_a_refusal_and_changes_nothing() {
    let mut run = Run::new(&plain());
    let anchor = run.anchor;
    let a1 = child(&anchor, 1, 1);
    run.world.silent = true;
    run.world.see(&a1.root, &a1.parent, a1.slot, &[]);
    assert_eq!(run.store.on_tick(run.model.genesis_time_ms + run.setup.config.slot_ms), Ok(()));
    assert_eq!(run.store.on_block(&a1, &mut run.world), Err(Refusal::NoBalances));
    assert!(Refusal::NoBalances.may_come_later() && Refusal::NoCommittee.may_come_later());
    assert_eq!(run.store.knows(&a1.root), false);
    assert_eq!(run.store.head(&mut run.world), Err(Refusal::NoBalances));
    run.world.silent = false;
    go(&mut run, 1, 0);
    assert_eq!(add(&mut run, &a1), None);
    assert_eq!(run.store.proposer_boost_root(), a1.root);
}

#[test]
fn a_boost_that_hangs_on_a_committee_nobody_knows_is_a_refusal() {
    let mut setup = plain();
    setup.config.gloas_epoch = 0;
    let mut run = Run::new(&setup);
    let anchor = run.anchor;
    go(&mut run, 1, 0);
    let mut a1 = child(&anchor, 1, 1);
    a1.parent_payload_hash = anchor.parent_payload_hash;
    assert_eq!(add(&mut run, &a1), None);
    go(&mut run, 2, 0);
    let mut a2 = child(&a1, 2, 2);
    a2.parent_payload_hash = a1.parent_payload_hash;
    assert_eq!(add(&mut run, &a2), None);
    assert_eq!(run.store.proposer_boost_root(), a2.root);
    let asked = run.world.committees_asked;
    assert!(run.store.head(&mut run.world).is_ok());
    assert_eq!(run.world.committees_asked, asked);
    let committee = run.world.committee(&a1.root, 1);
    done(&mut run, Step::Slash(committee));
    run.world.silent = true;
    assert_eq!(run.store.head(&mut run.world), Err(Refusal::NoCommittee));
    run.world.silent = false;
    assert_eq!(run.store.head(&mut run.world), Ok(run.model.get_head(&run.world)));
}

fn even(balance: u64) -> Option<Vec<Person>> {
    Some(vec![Person { balance: balance * 1_000_000_000, active: true, slashed: false }; 64])
}

fn healthy(last: u64) -> (Run, Vec<Root>, Vec<Block>) {
    let mut setup = plain();
    setup.regular = true;
    let mut run = Run::new(&setup);
    run.world.fixed = even(32);
    let mut parent = run.anchor;
    let mut starts = vec![parent.root];
    let mut blocks = vec![parent];
    let mut slot = 1;
    while slot <= last {
        go(&mut run, slot, 0);
        if slot > 1 {
            let (vote, attesters) = ballot(&run, &parent, slot - 1);
            done(&mut run, Step::Attest(vote, attesters, false));
        }
        let mut block = child(&parent, slot, slot);
        let epoch = (slot / 8) as usize;
        if slot % 8 == 0 {
            starts.push(block.root);
        }
        let at = |epoch: usize| Checkpoint { epoch: epoch as u64, root: starts[epoch] };
        block.justified = at(epoch.saturating_sub(1));
        block.finalized = at(epoch.saturating_sub(2));
        block.unrealized_justified = at(epoch);
        block.unrealized_finalized = at(epoch.saturating_sub(1));
        add(&mut run, &block);
        blocks.push(block);
        parent = block;
        slot += 1;
    }
    (run, starts, blocks)
}

#[test]
fn votes_of_the_epoch_before_the_finalized_one_still_count() {
    let (mut run, starts, blocks) = healthy(40);
    assert_eq!(run.store.finalized(), Checkpoint { epoch: 3, root: starts[3] });
    assert_eq!(run.store.oldest(), Ok((starts[2], 16)));
    let vote = Vote { slot: 20, index: 0, block: blocks[20].root, target: Checkpoint { epoch: 2, root: starts[2] } };
    assert_eq!(done(&mut run, Step::Attest(vote, vec![5], false)), Some(Refusal::PastEpoch));
    assert_eq!(done(&mut run, Step::Attest(vote, vec![5], true)), None);
    let old = Vote { slot: 12, index: 0, block: blocks[12].root, target: Checkpoint { epoch: 1, root: starts[1] } };
    assert_eq!(done(&mut run, Step::Attest(old, vec![6], true)), Some(Refusal::UnknownTarget));
}

#[test]
fn the_chain_is_asked_rarely() {
    let (mut run, starts, _) = healthy(40);
    assert_eq!(run.store.finalized(), Checkpoint { epoch: 3, root: starts[3] });
    assert_eq!(run.store.blocks(), 25);
    let asked = (run.world.balances_asked, run.world.committees_asked);
    for _ in 0..50 {
        run.store.head(&mut run.world).ok().unwrap();
        run.store.viable(&mut run.world).ok().unwrap();
    }
    assert_eq!((run.world.balances_asked, run.world.committees_asked), asked);
    assert!(asked.0 <= 8, "balances asked {} times", asked.0);
}

#[test]
fn network_numbers_do_not_panic() {
    let mut rng = Rng(23);
    let mut round = 0;
    while round < 40 {
        round += 1;
        let mut setup = plain();
        setup.config.gloas_epoch = if round % 2 == 0 { 0 } else { u64::MAX };
        setup.config.validators_most = 4_096;
        let mut run = Run::new(&setup);
        let mut known: Vec<Block> = vec![run.anchor];
        let edges = [0u64, 1, 7, 8, 9, 63, 64, 255, 4_095, 4_096, 0x7fff_fffb, 0x7fff_fffc, 0x7fff_fffd, 0xffff_ffff, 0x1_0000_0000, u64::MAX - 1, u64::MAX];
        let mut step = 0;
        while step < 400 {
            step += 1;
            let number = |rng: &mut Rng| if rng.chance(60) { rng.below(12) } else { rng.pick(&edges) };
            let root = |rng: &mut Rng, known: &Vec<Block>| if rng.chance(80) { known[rng.below(known.len() as u64) as usize].root } else { root_of(rng.below(8), 1) };
            let checkpoint = |rng: &mut Rng, known: &Vec<Block>| Checkpoint { epoch: if rng.chance(80) { rng.below(3) } else { rng.pick(&edges) }, root: known[rng.below(known.len() as u64) as usize].root };
            match rng.below(8) {
                0 => {
                    let time = if rng.chance(85) { run.store.time_ms() + rng.below(20_000) } else { rng.pick(&edges) };
                    let _ = run.store.on_tick(time);
                }
                1 | 2 => {
                    let parent = known[rng.below(known.len() as u64) as usize];
                    let mut block = child(&parent, number(&mut rng), 1_000 + step);
                    if rng.chance(50) {
                        block.slot = run.store.now();
                    }
                    block.proposer = number(&mut rng);
                    if rng.chance(30) {
                        block.justified = checkpoint(&mut rng, &known);
                        block.finalized = checkpoint(&mut rng, &known);
                        block.unrealized_justified = checkpoint(&mut rng, &known);
                        block.unrealized_finalized = checkpoint(&mut rng, &known);
                    }
                    block.attester_slashings = number(&mut rng) as u32;
                    if rng.chance(30) {
                        block.parent_payload_hash = parent.parent_payload_hash;
                    }
                    run.world.see(&block.root, &block.parent, block.slot, &[]);
                    if run.store.on_block(&block, &mut run.world) == Ok(true) {
                        known.push(block);
                    }
                }
                3 | 4 => {
                    let vote = Vote { slot: number(&mut rng), index: number(&mut rng), block: root(&mut rng, &known), target: checkpoint(&mut rng, &known) };
                    let mut attesters = Vec::new();
                    while attesters.len() < rng.below(6) as usize {
                        attesters.push(number(&mut rng) as u32);
                    }
                    let _ = run.store.on_attestation(&vote, &attesters, rng.chance(50));
                }
                5 => {
                    let _ = run.store.on_attester_slashing(&[number(&mut rng) as u32, number(&mut rng) as u32]);
                }
                6 => {
                    let vote = PayloadVote { block: root(&mut rng, &known), slot: number(&mut rng), present: rng.chance(50), available: rng.chance(50) };
                    let _ = run.store.on_payload_attestation(&vote, &[number(&mut rng) as u32, number(&mut rng) as u32], rng.chance(50));
                    let _ = run.store.on_payload(&root(&mut rng, &known), rng.chance(50));
                }
                _ => {
                    let hash = known[rng.below(known.len() as u64) as usize].payload_hash;
                    let latest = if rng.chance(50) { None } else { Some(known[rng.below(known.len() as u64) as usize].payload_hash) };
                    let verdict = match rng.below(3) {
                        0 => Verdict::Valid,
                        1 => Verdict::NotValidated,
                        _ => Verdict::Invalid(latest),
                    };
                    if rng.chance(20) {
                        let _ = run.store.on_verdict(&hash, verdict);
                        known.retain(|block| run.store.knows(&block.root));
                    }
                }
            }
            let node = Node { root: root(&mut rng, &known), status: rng.pick(&[Status::Pending, Status::Empty, Status::Full]) };
            if let Ok(head) = run.store.head(&mut run.world) {
                    let _ = run.store.weight(&head, &mut run.world);
            }
            let _ = run.store.viable(&mut run.world);
            let _ = run.store.weight(&node, &mut run.world);
            let _ = run.store.is_optimistic(&node);
            let _ = run.store.payload_votes(&node.root);
            assert!(run.store.ballots.len() <= 4_096);
            assert!(run.store.blocks() <= known.len());
        }
    }
}

fn long_chain(config: Config, blocks: u64) -> (Run, Vec<Root>) {
    let mut setup = plain();
    setup.config = config;
    let mut run = Run::new(&setup);
    run.world.fixed = Some(vec![Person { balance: 32_000_000_000, active: true, slashed: false }; 64]);
    let mut roots = vec![run.anchor.root];
    let mut parent = run.anchor;
    let late = config.slot_ms - 1;
    let mut slot = 1;
    while slot <= blocks {
        run.store.on_tick(run.model.genesis_time_ms + slot * config.slot_ms + late).ok().unwrap();
        let mut block = child(&parent, slot, slot);
        if slot % 10 == 0 {
            block.parent = roots[(slot - 3) as usize];
        }
        run.world.see(&block.root, &block.parent, block.slot, &[]);
        assert_eq!(run.store.on_block(&block, &mut run.world), Ok(true));
        roots.push(block.root);
        if slot % 10 != 0 {
            parent = block;
        }
        slot += 1;
    }
    (run, roots)
}

#[test]
fn fifty_thousand_blocks_stay_cheap() {
    let (mut run, roots) = long_chain(Config::minimal(), 50_000);
    assert_eq!(run.store.blocks(), 50_001);
    let tip = roots[49_999];
    let side = roots[50_000];
    run.store.on_tick(run.model.genesis_time_ms + 50_001 * run.setup.config.slot_ms).ok().unwrap();
    let first = Vote { slot: 50_000, index: 0, block: tip, target: Checkpoint { epoch: 6_250, root: tip } };
    assert_eq!(run.store.on_attestation(&first, &[60, 61], false), Ok(()));
    assert_eq!(run.store.head(&mut run.world), Ok(Node { root: tip, status: Status::Pending }));
    let vote = Vote { slot: 50_000, index: 0, block: side, target: Checkpoint { epoch: 6_250, root: side } };
    let started = std::time::Instant::now();
    let mut times = 0u32;
    while times < 20 {
        assert_eq!(run.store.on_attestation(&vote, &[times], false), Ok(()));
        let expected = if times >= 2 { side } else { tip };
        assert_eq!(run.store.head(&mut run.world), Ok(Node { root: expected, status: Status::Pending }));
        times += 1;
    }
    println!("head over 50,001 blocks after a vote: {} us", started.elapsed().as_micros() / 20);
    assert!(started.elapsed().as_millis() < 2_000);
}

#[test]
fn a_forgotten_block_takes_what_stands_on_it_and_its_votes_but_never_what_the_choice_needs() {
    let mut run = Run::new(&plain());
    run.world.fixed = even(32);
    let anchor = run.anchor;
    go(&mut run, 1, 0);
    let a1 = child(&anchor, 1, 1);
    let b1 = child(&anchor, 1, 2);
    assert_eq!((add(&mut run, &a1), add(&mut run, &b1)), (None, None));
    go(&mut run, 2, 0);
    let a2 = child(&a1, 2, 3);
    let b2 = child(&b1, 2, 4);
    assert_eq!((add(&mut run, &a2), add(&mut run, &b2)), (None, None));
    go(&mut run, 3, 0);
    let b3 = child(&b2, 3, 5);
    let c3 = child(&b1, 3, 6);
    assert_eq!((add(&mut run, &b3), add(&mut run, &c3)), (None, None));
    let (vote, attesters) = ballot(&run, &a2, 2);
    assert_eq!(done(&mut run, Step::Attest(vote, attesters, false)), None);
    go(&mut run, 4, 0);
    let (vote, attesters) = ballot(&run, &b3, 3);
    assert_eq!(done(&mut run, Step::Attest(vote, attesters, false)), None);
    go(&mut run, 5, 0);
    let (vote, attesters) = ballot(&run, &b3, 4);
    assert_eq!(done(&mut run, Step::Attest(vote, attesters, false)), None);
    assert_eq!(run.store.head(&mut run.world).map(|head| head.root), Ok(b3.root));
    assert_eq!(run.store.forget(&[b3.root, b1.root, anchor.root, root_of(70, 70)]), Ok(Vec::<Root>::new()));
    assert_eq!(run.store.blocks(), 7);
    assert_eq!(run.store.forget(&[a1.root]), Ok(vec![a1.root, a2.root]));
    assert_eq!((run.store.blocks(), run.store.knows(&a1.root), run.store.knows(&a2.root), run.store.knows(&c3.root)), (5, false, false, true));
    assert_eq!(run.store.head(&mut run.world).map(|head| head.root), Ok(b3.root));
    assert_eq!(run.store.forget(&[c3.root, a2.root]), Ok(vec![c3.root]));
    assert_eq!(run.store.on_block(&child(&a1, 4, 7), &mut run.world), Err(Refusal::UnknownParent));
    let (vote, attesters) = ballot(&run, &a2, 4);
    assert_eq!(run.store.on_attestation(&vote, &attesters, false), Err(Refusal::UnknownBlock));
    assert_eq!(run.store.on_block(&a1, &mut run.world), Ok(true));
    assert_eq!(run.store.on_block(&a2, &mut run.world), Ok(true));
    assert_eq!(run.store.on_attestation(&vote, &attesters, false), Ok(()));
    assert_eq!((run.store.blocks(), run.store.head(&mut run.world).map(|head| head.root)), (6, Ok(b3.root)));
}

#[test]
fn a_full_tree_is_a_refusal_that_may_pass() {
    assert!(Refusal::TooManyBlocks.may_come_later());
    assert!(!Refusal::Broken.may_come_later());
    assert!(!Refusal::Poisoned.may_come_later());
}

#[test]
fn a_config_that_is_not_sound_divides_by_nothing() {
    let mut config = Config::minimal();
    config.slots_per_epoch = 0;
    config.slot_ms = 0;
    assert!(!config.sound());
    assert_eq!(config.epoch_of(77), 0);
    assert_eq!(component_of(&config, u64::MAX), 0);
    assert_eq!(fraction_of(&config, 1_000, 40), 0);
    assert_eq!(component_of(&Config::minimal(), u64::MAX), 0);
}
