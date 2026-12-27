use crate::config::Config;
use crate::confirm::turned;
use crate::door::Block;
use crate::door::Checkpoint;
use crate::door::Node;
use crate::door::PayloadVote;
use crate::door::Refusal;
use crate::door::Root;
use crate::door::Status;
use crate::door::Verdict;
use crate::door::Vote;
use crate::history::history;
use crate::history::setup_of;
use crate::history::Run;
use crate::history::Seen;
use crate::history::Setup;
use crate::history::Step;
use crate::stakes::active_of;
use crate::stakes::raw_of;
use crate::stakes::voting_of;
use crate::stakes::Balances;
use crate::stakes::INACTIVE;
use crate::stakes::SLASHED;
use crate::store::committee_fraction;
use crate::store::component_ms;
use crate::store::Store;
use crate::tree::Leaf;
use crate::tree::Tree;
use crate::tree::FINAL;
use crate::tree::FULL;
use crate::tree::THREE;
use crate::votes::stake_of;
use crate::votes::Votes;
use crate::votes::NONE;
use crate::world::root_of;
use crate::world::Person;
use crate::world::Rng;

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
        seen.proposer_reorgs,
        seen.confirmed,
        seen.confirmed_recent,
        seen.confirmed_current,
        seen.invalidated,
        seen.equivocators,
        seen.unviable,
        seen.no_head,
        seen.lost,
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
    let seen = many(gloas(Config::minimal(), 2), &[3_021, 3_033, 3_019, 3_002, 3_008, 3_001], 3_000, 40, 300);
    covered(&seen, true);
}

#[test]
fn histories_long_minimal() {
    let seen = many(Config::minimal(), &[4_005, 4_000], 4_000, 6, 1_500);
    assert!(seen.finalized > 0 && seen.pruned > 0 && seen.confirmed_current > 0, "{:?}", seen);
    let mut seen = many(gloas(Config::minimal(), 0), &[5_003], 0, 0, 600);
    seen.add(&many(gloas(Config::minimal(), 0), &[], 5_000, 6, 1_500));
    assert!(seen.finalized > 0 && seen.pruned > 0 && seen.confirmed_current > 0 && seen.full_heads > 0, "{:?}", seen);
}

fn tiny(mut config: Config, increment: u64) -> Config {
    config.increment = increment;
    config
}

#[test]
fn histories_tiny_increment() {
    let seen = many(tiny(Config::minimal(), 1), &[8_034, 8_018, 8_020, 8_011, 8_021, 8_001], 8_000, 40, 300);
    covered(&seen, false);
    let seen = many(tiny(gloas(Config::minimal(), 0), 3), &[9_014, 9_034, 9_033, 9_021, 9_000], 9_000, 40, 300);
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
    assert!(seen.blocks > 0 && seen.votes > 0 && seen.confirmed > 0, "{:?}", seen);
    if rounds() > 0 {
        let seen = many(Config::mainnet(), &[], 6_000, 3, 500);
        assert!(seen.blocks > 0 && seen.votes > 0 && seen.confirmed > 0 && seen.justified > 0, "{:?}", seen);
    }
}

#[test]
fn histories_gloas_mainnet() {
    let seen = many(gloas(Config::mainnet(), 0), &[7_001], 0, 0, 200);
    assert!(seen.blocks > 0 && seen.votes > 0 && seen.full_heads > 0 && seen.ptc_agreed > 0, "{:?}", seen);
    if rounds() > 0 {
        let seen = many(gloas(Config::mainnet(), 0), &[], 7_000, 3, 500);
        assert!(seen.blocks > 0 && seen.votes > 0 && seen.confirmed > 0 && seen.full_heads > 0, "{:?}", seen);
    }
}

#[test]
fn slot_components() {
    let mainnet = Config::mainnet();
    assert_eq!(component_ms(&mainnet, mainnet.attestation_due_bps), 4_000);
    assert_eq!(component_ms(&mainnet, mainnet.attestation_due_bps_gloas), 3_000);
    assert_eq!(component_ms(&mainnet, mainnet.payload_attestation_due_bps), 9_000);
    assert_eq!(component_ms(&mainnet, mainnet.proposer_reorg_cutoff_bps), 2_000);
    let minimal = Config::minimal();
    assert_eq!(component_ms(&minimal, minimal.attestation_due_bps), 2_000);
    assert_eq!(component_ms(&minimal, minimal.attestation_due_bps_gloas), 1_500);
    assert_eq!(component_ms(&minimal, minimal.payload_attestation_due_bps), 4_500);
    assert_eq!(component_ms(&minimal, minimal.proposer_reorg_cutoff_bps), 1_000);
    let mut odd = Config::minimal();
    odd.slot_ms = 3_600_000;
    assert_eq!(component_ms(&odd, 10_000), 3_600_000);
    odd.slot_ms = 1;
    assert_eq!(component_ms(&odd, 4_999), 0);
    assert_eq!(component_ms(&odd, 5_000), 1);
}

#[test]
fn committee_fractions() {
    let config = Config::mainnet();
    assert_eq!(committee_fraction(&config, 0, 40), 12_500_000);
    assert_eq!(committee_fraction(&config, 32, 40), 400_000_000);
    assert_eq!(committee_fraction(&config, 33, 40), 412_500_000);
    assert_eq!(committee_fraction(&config, 32_000_000, 20), 200_000_000_000_000);
    assert_eq!(committee_fraction(&config, 32_000_000, 160), 1_600_000_000_000_000);
    let most = (i64::MAX as u64) / config.increment;
    assert_eq!(committee_fraction(&config, most, 100), most * config.increment / 32);
    assert_eq!(committee_fraction(&config, u64::MAX, 10_000), u64::MAX);
    let mut odd = config;
    odd.increment = 7;
    odd.slots_per_epoch = 3;
    assert_eq!(committee_fraction(&odd, 14, 40), 12);
    assert_eq!(committee_fraction(&odd, 2, 160), 6);
}

#[test]
fn stake_encoding() {
    let mut stake = 0u32;
    while stake <= u16::MAX as u32 {
        let raw = (stake & 0x3fff) as u64;
        let slashed = stake & 0x4000 != 0;
        let inactive = stake & 0x8000 != 0;
        assert_eq!(voting_of(stake as u16), if slashed || inactive { 0 } else { raw });
        assert_eq!(active_of(stake as u16), if inactive { 0 } else { raw });
        assert_eq!(raw_of(stake as u16), raw);
        stake += 1;
    }
}

#[test]
fn balances_pushed() {
    let gwei = 1_000_000_000;
    let mut balances = Balances::new(gwei, 5);
    balances.push(32 * gwei, true, false);
    balances.push(64 * gwei, true, true);
    balances.push(2_048 * gwei, false, false);
    balances.push(0, true, false);
    balances.push(16_383 * gwei, false, true);
    assert_eq!(balances.stakes, vec![32, 64 | SLASHED, 2_048 | INACTIVE, 0, 16_383 | SLASHED | INACTIVE]);
    assert_eq!(balances.voting, 32);
    assert_eq!(balances.active, 96);
    assert!(balances.sound(5));
    assert!(!balances.sound(4));
    let mut uneven = Balances::new(gwei, 1);
    uneven.push(32 * gwei + 1, true, false);
    assert!(!uneven.sound(10));
    let mut large = Balances::new(gwei, 1);
    large.push(16_384 * gwei, true, false);
    assert!(!large.sound(10));
    let mut heavy = Balances::new(1_000_000_000_000, 0);
    let mut count = 0;
    while count < 600 {
        heavy.push(16_383 * 1_000_000_000_000, true, false);
        count += 1;
    }
    assert!(!heavy.sound(1_000));
    assert!(!Balances::new(0, 0).sound(10));
    assert!(!Balances::filled(0, 3, |_| (0, true, false)).sound(10));
    let mut rng = Rng(11);
    let mut round = 0;
    while round < 300 {
        round += 1;
        let increment = if rng.chance(50) { gwei } else { 1 + rng.below(5_000_000_000) };
        let count = rng.below(40) as usize;
        let mut rows: Vec<(u64, bool, bool)> = Vec::new();
        while rows.len() < count {
            let units = if rng.chance(3) { 16_000 + rng.below(800) } else { rng.below(3_000) };
            rows.push((units * increment + if rng.chance(2) { 1 } else { 0 }, rng.chance(70), rng.chance(10)));
        }
        let mut pushed = Balances::new(increment, count);
        for row in rows.iter() {
            pushed.push(row.0, row.1, row.2);
        }
        let filled = Balances::filled(increment, count, |index| rows[index]);
        assert_eq!(filled.sound(count), pushed.sound(count));
        if pushed.sound(count) {
            assert_eq!(filled, pushed);
        }
    }
}

#[test]
fn votes_counted_step_by_step_match_a_recount() {
    let mut rng = Rng(7);
    let increment = 1_000_000_000;
    let mut round = 0;
    while round < 150 {
        round += 1;
        let validators = 1 + rng.below(150) as usize;
        let blocks = 1 + rng.below(12) as usize;
        let nodes = 3 * blocks;
        let mut stakes: Vec<u16> = Vec::new();
        while stakes.len() < validators {
            stakes.push(rng.below(40) as u16 | if rng.chance(10) { SLASHED } else { 0 } | if rng.chance(10) { INACTIVE } else { 0 });
        }
        let mut base = if rng.chance(50) { 0 } else { rng.below(1 << 30) as u32 };
        let mut votes = Votes::starting(if rng.chance(50) { 0 } else { 0x03ff_ffef - rng.below(200) as u32 }, base);
        votes.grow(validators);
        let mut open = 0;
        while open < blocks {
            assert!(votes.opened());
            open += 1;
        }
        let mut direct = vec![0u64; nodes];
        votes.install(None, &stakes, &mut direct, increment);
        let mut step = 0;
        while step < 120 {
            step += 1;
            let roll = rng.below(14);
            if roll == 0 {
                let who = rng.below(validators as u64) as u32;
                let before = votes.equivocated(who);
                assert_eq!(votes.equivocate(who, &mut direct, increment), !before);
                assert!(votes.equivocated(who));
            } else if roll == 1 {
                let mut at = 0;
                while at < validators {
                    if rng.chance(30) {
                        stakes[at] = rng.below(16_384) as u16 | if rng.chance(10) { SLASHED } else { 0 };
                    }
                    at += 1;
                }
                votes.install(None, &stakes, &mut direct, increment);
            } else if roll == 2 {
                let old = stakes.clone();
                let mut at = 0;
                while at < validators {
                    if rng.chance(if step % 2 == 0 { 2 } else { 40 }) {
                        stakes[at] = rng.below(16_384) as u16 | if rng.chance(10) { SLASHED } else { 0 } | if rng.chance(10) { INACTIVE } else { 0 };
                    }
                    at += 1;
                }
                let cut = rng.below(validators as u64 + 1) as usize;
                match rng.below(3) {
                    0 => votes.install(Some(&old), &stakes, &mut direct, increment),
                    1 => {
                        votes.install(Some(&old), &old[..cut], &mut direct, increment);
                        votes.install(Some(&old[..cut]), &stakes, &mut direct, increment);
                    }
                    _ => {
                        votes.install(Some(&old), &stakes[..cut], &mut direct, increment);
                        votes.install(Some(&stakes[..cut]), &stakes, &mut direct, increment);
                    }
                }
            } else if roll == 3 {
                let mut places = vec![NONE; blocks];
                let mut order: Vec<u32> = Vec::new();
                let mut block = 0;
                while block < blocks {
                    if block == 0 || rng.chance(80) {
                        places[block] = order.len() as u32;
                        order.push(block as u32);
                    }
                    block += 1;
                }
                let mut kept = vec![0u64; nodes];
                for (to, &block) in order.iter().enumerate() {
                    kept[3 * to..3 * to + 3].copy_from_slice(&direct[3 * block as usize..3 * block as usize + 3]);
                }
                votes.moved(&places);
                let mut open = order.len();
                while open < blocks {
                    assert!(votes.opened());
                    open += 1;
                }
                direct = kept;
            } else if roll == 4 {
                let node = rng.below(nodes as u64) as u32;
                votes.dropped(node);
                direct[node as usize] = 0;
            } else if roll == 5 && rng.chance(20) {
                base += 0x0100_0000 + rng.below(1_000) as u32;
            } else {
                let mut attesters = Vec::new();
                let count = 1 + rng.below(validators as u64 + 2);
                while (attesters.len() as u64) < count {
                    attesters.push(rng.below(validators as u64 + 3) as u32);
                }
                let node = rng.below(nodes as u64) as u32;
                let when = base + 1 + rng.below(60) as u32;
                let bar = if rng.chance(50) { when } else { base + (when - base - 1) / 8 * 8 + 1 };
                let before: Vec<(u64, u32)> = votes.ballots.iter().map(|ballot| (votes.when(*ballot), votes.node(*ballot))).collect();
                let (moved, weighed) = votes.cast(&attesters, node, when, bar, &mut direct, increment);
                let mut any = false;
                let mut heavy = false;
                let mut at = 0;
                while at < validators {
                    let new = votes.ballots[at];
                    let should = attesters.contains(&(at as u32)) && before[at].0 < bar as u64;
                    if should {
                        any = true;
                        heavy |= voting_of(stakes[at]) != 0;
                        assert_eq!((votes.when(new), votes.node(new)), (when as u64, node));
                    } else {
                        assert_eq!(votes.node(new), before[at].1);
                    }
                    at += 1;
                }
                assert_eq!((moved, weighed), (any, heavy));
            }
            let mut naive = vec![0u64; nodes];
            let mut at = 0;
            while at < validators {
                assert_eq!(stake_of(votes.ballots[at]), voting_of(stakes[at]));
                let node = votes.node(votes.ballots[at]);
                if node != NONE {
                    naive[node as usize] += voting_of(stakes[at]) * increment;
                }
                at += 1;
            }
            assert_eq!(direct, naive);
            let mut again = vec![1u64; nodes];
            votes.tally(&stakes, &mut again, increment);
            assert_eq!(again, naive);
            let mut other: Vec<u16> = Vec::new();
            let length = if rng.chance(50) { validators } else { rng.below(validators as u64 + 20) as usize };
            while other.len() < length {
                let same = other.len() < validators && rng.chance(90);
                other.push(if same { stakes[other.len()] } else { rng.below(16_384) as u16 | if rng.chance(10) { SLASHED } else { 0 } });
            }
            let mut counted = vec![0u64; nodes];
            votes.tally(&other, &mut counted, increment);
            let mut shifted = direct.clone();
            votes.shift(&stakes, &other, &mut shifted, increment);
            assert_eq!(shifted, counted);
        }
    }
}

fn random_tree(rng: &mut Rng, blocks: usize) -> Tree {
    let mut tree = Tree::new();
    let mut at = 0;
    while at < blocks {
        let parent = if at == 0 { NONE } else { rng.below(at as u64) as u32 };
        let three = rng.chance(70);
        let side = if parent != NONE && tree.has(parent, THREE) && three { rng.below(2) as u32 } else { 0 };
        let slot = if parent == NONE { 0 } else { tree.slot[parent as usize] + 1 + rng.below(3) };
        tree.push(&Leaf {
            root: root_of(at as u64, 5),
            parent,
            side,
            slot,
            proposer: 0,
            flags: FINAL | if three { THREE | if rng.chance(60) { FULL } else { 0 } } else { 0 },
            justified_epoch: 0,
            unrealized: Checkpoint { epoch: 0, root: [0u8; 32] },
            target: NONE,
            payload_hash: [0u8; 32],
            parent_payload_hash: [0u8; 32],
        });
        at += 1;
    }
    tree
}

fn below(tree: &Tree, direct: &[u64], node: u32) -> u64 {
    let at = node / 3;
    let mut sum = direct[node as usize];
    if node % 3 == 0 {
        sum += below(tree, direct, node + 1) + below(tree, direct, node + 2);
        return sum;
    }
    let mut child = at as usize + 1;
    while child < tree.len() {
        if tree.parent[child] == at && tree.side(child as u32) == node % 3 - 1 {
            sum += below(tree, direct, 3 * child as u32);
        }
        child += 1;
    }
    sum
}

#[test]
fn committee_sums_follow_a_change_of_balances() {
    let mut rng = Rng(11);
    let mut round = 0;
    while round < 300 {
        round += 1;
        let validators = 1 + rng.below(300) as usize;
        let slots = 1 + rng.below(32) as usize;
        let mut place: Vec<u8> = Vec::new();
        let mut old: Vec<u16> = Vec::new();
        while old.len() < validators {
            place.push(if rng.chance(10) { u8::MAX } else { rng.below(slots as u64) as u8 });
            old.push(rng.below(16_384) as u16 | if rng.chance(20) { SLASHED } else { 0 } | if rng.chance(10) { INACTIVE } else { 0 });
        }
        let mut new = old.clone();
        for stake in new.iter_mut() {
            if rng.chance(if round % 2 == 0 { 3 } else { 50 }) {
                *stake = match rng.below(3) {
                    0 => *stake ^ SLASHED,
                    1 => *stake ^ INACTIVE,
                    _ => rng.below(16_384) as u16 | (*stake & (SLASHED | INACTIVE)),
                };
            }
        }
        let count = |stakes: &[u16]| {
            let mut weights = vec![0u64; slots];
            for (who, stake) in stakes.iter().enumerate() {
                if let Some(weight) = weights.get_mut(place[who] as usize) {
                    *weight += active_of(*stake);
                }
            }
            weights
        };
        let mut weights = count(&old);
        turned(&mut weights, &place, &old, &new);
        assert_eq!(weights, count(&new));
    }
}

#[test]
fn a_vote_from_before_the_time_base_counts_for_one_who_never_voted() {
    let increment = 1_000_000_000;
    let mut votes = Votes::starting(0, 1_000);
    votes.grow(2);
    assert!(votes.opened());
    let mut direct = vec![0u64; 3];
    votes.install(None, &[5, 7], &mut direct, increment);
    assert_eq!(votes.cast(&[0], 0, 1_010, 1_010, &mut direct, increment), (true, true));
    assert_eq!(votes.cast(&[0, 1], 1, 900, 900, &mut direct, increment), (true, true));
    assert_eq!(direct, vec![5 * increment, 7 * increment, 0]);
    assert_eq!(votes.cast(&[0, 1], 2, 1_011, 1_011, &mut direct, increment), (true, true));
    assert_eq!(direct, vec![0, 0, 12 * increment]);
}

#[test]
fn weight_is_the_sum_of_votes_on_a_node_and_below() {
    let mut rng = Rng(11);
    let mut round = 0;
    while round < 300 {
        round += 1;
        let blocks = 1 + rng.below(60) as usize;
        let mut tree = random_tree(&mut rng, blocks);
        let mut node = 0;
        while node < 3 * blocks {
            let lone = !tree.has((node / 3) as u32, THREE);
            tree.direct[node] = if lone && node % 3 != 0 { 0 } else { rng.below(1_000) };
            node += 1;
        }
        tree.weigh();
        tree.weigh();
        let direct = tree.direct.clone();
        let mut node = 0;
        while node < 3 * blocks {
            assert_eq!(tree.weight[node], below(&tree, &direct, node as u32), "node {} of {}", node, blocks);
            node += 1;
        }
    }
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
    assert_eq!(run.store.validators(), 64);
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
    assert_eq!(run.store.should_build_on_full(&Node { root: a2.root, status: Status::Pending }, 3), Err(Refusal::PendingNode));
    assert_eq!(run.store.should_build_on_full(&Node { root: root_of(70, 70), status: Status::Empty }, 3), Err(Refusal::UnknownBlock));
    assert_eq!(run.store.proposer_head(&Node { root: root_of(70, 70), status: Status::Empty }, 3, &mut run.world), Err(Refusal::UnknownBlock));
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
    assert_eq!(run.store.on_fast_confirmation(&mut run.world), Err(Refusal::NoBalances));
    run.world.silent = false;
    go(&mut run, 1, 0);
    assert_eq!(add(&mut run, &a1), None);
    assert_eq!(run.store.proposer_boost_root(), a1.root);
    go(&mut run, 2, 0);
    let a2 = child(&a1, 2, 2);
    add(&mut run, &a2);
    let committee = run.world.committee(&a2.root, 2);
    done(&mut run, Step::Slash(committee));
    go(&mut run, 3, 0);
    let head = Node { root: a2.root, status: Status::Pending };
    let asked = run.world.committees_asked;
    assert!(run.store.proposer_head(&head, 3, &mut run.world).is_ok());
    assert_eq!(run.world.committees_asked, asked);
    run.world.silent = true;
    assert_eq!(run.store.on_attester_slashing(&[63]), Ok(()));
    run.model.on_attester_slashing(&[63]);
    assert_eq!(run.store.proposer_head(&head, 3, &mut run.world), Err(Refusal::NoCommittee));
    let watch = run.store.confirm.watch;
    assert_eq!(run.store.on_fast_confirmation(&mut run.world), Err(Refusal::NoCommittee));
    assert_eq!(run.store.confirm.watch, watch);
    run.world.silent = false;
    let wanted = run.model.get_proposer_head(head, 3, &run.world).ok();
    assert_eq!(run.store.proposer_head(&head, 3, &mut run.world).ok(), wanted);
    done(&mut run, Step::Confirm);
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
        done(&mut run, Step::Confirm);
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
    assert_eq!(run.store.oldest(), (starts[2], 16));
    let vote = Vote { slot: 20, index: 0, block: blocks[20].root, target: Checkpoint { epoch: 2, root: starts[2] } };
    assert_eq!(done(&mut run, Step::Attest(vote, vec![5], false)), Some(Refusal::PastEpoch));
    assert_eq!(done(&mut run, Step::Attest(vote, vec![5], true)), None);
    let old = Vote { slot: 12, index: 0, block: blocks[12].root, target: Checkpoint { epoch: 1, root: starts[1] } };
    assert_eq!(done(&mut run, Step::Attest(old, vec![6], true)), Some(Refusal::UnknownTarget));
}

#[test]
fn support_equal_to_the_threshold_does_not_confirm() {
    for others in [9u64, 8] {
        let mut setup = plain();
        setup.regular = true;
        let mut run = Run::new(&setup);
        let anchor = run.anchor;
        let a1 = child(&anchor, 1, 1);
        run.world.see(&a1.root, &a1.parent, a1.slot, &[]);
        let mut people = even(others);
        if let Some(people) = &mut people {
            for who in run.world.committee(&a1.root, 1) {
                people[who as usize].balance = 7_000_000_000;
            }
        }
        run.world.fixed = people;
        go(&mut run, 1, 0);
        add(&mut run, &a1);
        go(&mut run, 2, 0);
        let (vote, attesters) = ballot(&run, &a1, 1);
        assert_eq!(attesters.len(), 8);
        done(&mut run, Step::Attest(vote, attesters, false));
        done(&mut run, Step::Confirm);
        assert_eq!(run.store.confirmed_root(), if others == 9 { anchor.root } else { a1.root });
    }
}

#[test]
fn a_late_weak_head_is_left_behind_until_the_cutoff() {
    let mut run = Run::new(&plain());
    run.world.fixed = even(32);
    let anchor = run.anchor;
    go(&mut run, 1, 0);
    let a1 = child(&anchor, 1, 1);
    add(&mut run, &a1);
    go(&mut run, 2, 0);
    let (vote, attesters) = ballot(&run, &a1, 1);
    done(&mut run, Step::Attest(vote, attesters, false));
    go(&mut run, 2, 2_000);
    let b2 = child(&a1, 2, 2);
    add(&mut run, &b2);
    assert_eq!(run.store.proposer_boost_root(), [0u8; 32]);
    go(&mut run, 3, 0);
    let (vote, attesters) = ballot(&run, &a1, 2);
    done(&mut run, Step::Attest(vote, attesters, false));
    let head = Node { root: b2.root, status: Status::Pending };
    assert_eq!(run.store.head(&mut run.world), Ok(head));
    go(&mut run, 3, 1_000);
    assert_eq!(run.store.proposer_head(&head, 3, &mut run.world), Ok(Node { root: a1.root, status: Status::Pending }));
    assert_eq!(run.store.proposer_head(&head, 4, &mut run.world), Ok(head));
    go(&mut run, 3, 1_001);
    assert_eq!(run.store.proposer_head(&head, 3, &mut run.world), Ok(head));
}

#[test]
fn the_chain_is_asked_rarely() {
    let (mut run, starts, _) = healthy(40);
    assert_eq!(run.store.finalized(), Checkpoint { epoch: 3, root: starts[3] });
    assert_eq!(run.store.blocks(), 25);
    let confirmed = run.store.confirmed_root();
    assert!(run.store.slot_of(&confirmed) >= Some(33), "confirmed slot {:?}", run.store.slot_of(&confirmed));
    run.store.on_fast_confirmation(&mut run.world).ok().unwrap();
    let asked = (run.world.balances_asked, run.world.committees_asked, run.world.slashed_asked);
    let mut times = 0;
    while times < 50 {
        run.store.head(&mut run.world).ok().unwrap();
        run.store.viable(&mut run.world).ok().unwrap();
        run.store.on_fast_confirmation(&mut run.world).ok().unwrap();
        times += 1;
    }
    assert_eq!((run.world.balances_asked, run.world.committees_asked), (asked.0, asked.1));
    println!("asked: balances {}, committees {}, slashed {}", asked.0, asked.1, asked.2);
    assert!(asked.0 <= 8, "balances asked {} times", asked.0);
    assert!(asked.1 <= 8 * 8, "committees asked {} times", asked.1);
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
            match rng.below(9) {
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
                7 => {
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
                _ => {
                    let _ = run.store.on_fast_confirmation(&mut run.world);
                }
            }
            let node = Node { root: root(&mut rng, &known), status: rng.pick(&[Status::Pending, Status::Empty, Status::Full]) };
            let slot = number(&mut rng);
            if let Ok(head) = run.store.head(&mut run.world) {
                let _ = run.store.proposer_head(&head, slot, &mut run.world);
                let _ = run.store.weight(&head, &mut run.world);
            }
            let _ = run.store.viable(&mut run.world);
            let _ = run.store.weight(&node, &mut run.world);
            let _ = run.store.proposer_head(&node, slot, &mut run.world);
            let _ = run.store.should_build_on_full(&node, slot);
            let _ = run.store.is_optimistic(&node);
            let _ = run.store.latest_verified_ancestor(&node);
            let _ = run.store.is_valid_dependent_root(&node.root, slot, &mut run.world);
            let _ = run.store.restart_resilient_confirmed_root(&node.root, &mut run.world);
            let _ = run.store.payload_votes(&node.root);
            let _ = (run.store.confirmed_root(), run.store.safe_execution_hash(), run.store.previous_slot_head(), run.store.current_slot_head());
            assert!(run.store.validators() <= 4_096);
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
fn a_read_outside_the_tables_is_counted_and_answered() {
    let mut tree = Tree::new();
    assert_eq!(tree.amiss.count(), 0);
    assert_eq!(tree.slot(7), 0);
    assert_eq!(tree.parent(7), NONE);
    assert_eq!(tree.amiss.count(), 2);
    tree.raise(7, FULL);
    assert_eq!(tree.amiss.count(), 4);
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
    assert_eq!(run.store.forget(&[b3.root, b1.root, anchor.root, root_of(70, 70)]), Vec::<Root>::new());
    assert_eq!(run.store.blocks(), 7);
    assert_eq!(run.store.forget(&[a1.root]), vec![a1.root, a2.root]);
    assert_eq!((run.store.blocks(), run.store.knows(&a1.root), run.store.knows(&a2.root), run.store.knows(&c3.root)), (5, false, false, true));
    assert_eq!(run.store.head(&mut run.world).map(|head| head.root), Ok(b3.root));
    assert_eq!(run.store.forget(&[c3.root, a2.root]), vec![c3.root]);
    assert_eq!(run.store.on_block(&child(&a1, 4, 7), &mut run.world), Err(Refusal::UnknownParent));
    let (vote, attesters) = ballot(&run, &a2, 4);
    assert_eq!(run.store.on_attestation(&vote, &attesters, false), Err(Refusal::UnknownBlock));
    assert_eq!(run.store.on_block(&a1, &mut run.world), Ok(true));
    assert_eq!(run.store.on_block(&a2, &mut run.world), Ok(true));
    assert_eq!(run.store.on_attestation(&vote, &attesters, false), Ok(()));
    assert_eq!((run.store.blocks(), run.store.head(&mut run.world).map(|head| head.root)), (6, Ok(b3.root)));
    assert_eq!(run.store.faults(), 0);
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
    assert_eq!(config.offset_of(77), 0);
    assert_eq!(component_ms(&config, u64::MAX), 0);
    assert_eq!(committee_fraction(&config, 1_000, 40), 0);
    assert_eq!(component_ms(&Config::minimal(), u64::MAX), 0);
}
