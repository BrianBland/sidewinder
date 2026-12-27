use keyed::HashSet;

use crate::plan::plan;
use crate::plan::Item;
use crate::plan::Plan;
use crate::plan::Space;

pub(crate) struct Dice(pub u64);

impl Dice {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        let mixed = (self.0 ^ self.0 >> 33).wrapping_mul(0xff51_afd7_ed55_8ccd);
        mixed ^ mixed >> 33
    }

    pub fn below(&mut self, most: u64) -> u64 {
        (self.next() >> 8) % most
    }
}

fn exact(chains: &[Vec<Item>], space: &Space) -> u128 {
    let mut seen: HashSet<Vec<u8>> = HashSet::default();
    let mut open: Vec<(Vec<u8>, Space, u128)> = vec![(vec![0; chains.len()], *space, 0)];
    let mut best = 0;
    while let Some((lengths, left, value)) = open.pop() {
        best = best.max(value);
        for (chain, items) in chains.iter().enumerate() {
            let Some(item) = items.get(lengths[chain] as usize) else { continue };
            if item.execution_limit > left.execution || item.state_limit > left.state || item.blobs > left.blobs {
                continue;
            }
            let mut next = lengths.clone();
            next[chain] += 1;
            if seen.insert(next.clone()) {
                let left = Space { execution: left.execution - item.execution, state: left.state - item.state, blobs: left.blobs - item.blobs };
                open.push((next, left, value + item.value));
            }
        }
    }
    best
}

fn check(chains: &[Vec<Item>], space: &Space, plan: &Plan) {
    let mut left = *space;
    let mut lengths = vec![0u32; chains.len()];
    let mut value = 0;
    for pick in plan.picks.iter() {
        let item = &chains[pick.chain as usize][pick.at as usize];
        assert!(lengths[pick.chain as usize] == pick.at, "a chain is out of order");
        assert!(item.execution_limit <= left.execution && item.state_limit <= left.state && item.blobs <= left.blobs, "a limit does not fit where it stands");
        left = Space { execution: left.execution - item.execution, state: left.state - item.state, blobs: left.blobs - item.blobs };
        lengths[pick.chain as usize] += 1;
        value += item.value;
    }
    assert!(value == plan.value && value as f64 <= plan.bound * 1.000_001 + 1.0, "{value} above the bound {}", plan.bound);
    assert!(plan.picks.len() + plan.spare.len() == chains.iter().map(|items| items.len()).sum::<usize>());
}

pub(crate) fn chains(dice: &mut Dice, senders: u64, longest: u64, amsterdam: bool, blobs: bool) -> Vec<Vec<Item>> {
    (0..senders)
        .map(|_| {
            let with_blobs = blobs && dice.below(3) == 0;
            (0..1 + dice.below(longest))
                .map(|_| {
                    let bits = dice.below(10);
                    let execution = 21_000 + dice.below(1 << (12 + bits));
                    let bits = dice.below(11);
                    let state = if amsterdam && dice.below(2) == 0 { dice.below(1 << (12 + bits)) } else { 0 };
                    let bits = dice.below(12);
                    let tip = 1 + dice.below(1 << bits) as u128;
                    let slack = if dice.below(3) == 0 { dice.below(2 * execution) } else { 0 };
                    let limit = if amsterdam { execution + state + slack } else { execution + slack };
                    Item {
                        value: tip * (execution + state) as u128,
                        tip,
                        execution,
                        state,
                        blobs: if with_blobs { 1 + dice.below(4) } else { 0 },
                        execution_limit: limit,
                        state_limit: if amsterdam { limit } else { 0 },
                    }
                })
                .collect()
        })
        .collect()
}

#[test]
fn a_plan_is_close_to_the_best_there_is() {
    let mut fine = true;
    for (name, amsterdam, blobs, effort, mean, worst) in [("one limit", false, false, 0, 0.005, 0.35), ("one limit, improved", false, false, 400, 0.005, 0.35), ("three limits", true, true, 0, 0.005, 0.35), ("three limits, improved", true, true, 400, 0.004, 0.35)] {
        let mut dice = Dice(7);
        let (mut sum, mut most, mut hits) = (0f64, 0f64, 0);
        let rounds = 400;
        for _ in 0..rounds {
            let (senders, room) = (3 + dice.below(5), 400_000 + dice.below(2_000_000));
            let chains = chains(&mut dice, senders, 3, amsterdam, blobs);
            let space = Space { execution: room, state: room, blobs: 3 + dice.below(4) };
            let made = plan(chains.as_slice(), &space, effort);
            check(chains.as_slice(), &space, &made);
            let best = exact(chains.as_slice(), &space);
            assert!(made.value <= best);
            let gap = if best == 0 { 0.0 } else { 1.0 - made.value as f64 / best as f64 };
            sum += gap;
            most = most.max(gap);
            hits += (made.value == best) as u32;
        }
        println!("{name}: mean gap {:.4} worst {most:.4} exact {hits}/{rounds}", sum / rounds as f64);
        fine &= sum / rounds as f64 <= mean && most <= worst;
    }
    assert!(fine, "further from the best than it was");
}

#[test]
fn a_full_block_is_within_a_hair_of_the_bound() {
    for (gas, amsterdam) in [(60_000_000u64, false), (200_000_000, false), (60_000_000, true), (200_000_000, true)] {
        let mut dice = Dice(gas + amsterdam as u64);
        let chains = chains(&mut dice, 4_000, 3, amsterdam, true);
        let space = Space { execution: gas, state: gas, blobs: 21 };
        let began = std::time::Instant::now();
        let made = plan(chains.as_slice(), &space, 0);
        let took = began.elapsed();
        check(chains.as_slice(), &space, &made);
        let gap = 1.0 - made.value as f64 / made.bound;
        println!("{gas} gas amsterdam {amsterdam}: {} of {} taken, gap to the bound {gap:.5}, {took:?}", made.picks.len(), made.picks.len() + made.spare.len());
        assert!(gap < 0.03, "{gap}");
    }
}

#[test]
fn a_child_that_pays_carries_its_parent() {
    let item = |tip: u128, gas: u64| Item { value: tip * gas as u128, tip, execution: gas, state: 0, blobs: 0, execution_limit: gas, state_limit: 0 };
    let chains = vec![vec![item(1, 50), item(100, 50)], vec![item(10, 50)], vec![item(9, 50)]];
    let made = plan(chains.as_slice(), &Space { execution: 100, state: 100, blobs: 0 }, 0);
    assert!(made.value == 5_050 && made.picks.len() == 2 && made.picks.iter().all(|pick| pick.chain == 0));
}

#[test]
fn a_large_limit_goes_first() {
    let item = |tip: u128, gas: u64, limit: u64| Item { value: tip * gas as u128, tip, execution: gas, state: 0, blobs: 0, execution_limit: limit, state_limit: 0 };
    let chains = vec![vec![item(9, 40, 40)], vec![item(8, 40, 40)], vec![item(1, 20, 100)]];
    let made = plan(chains.as_slice(), &Space { execution: 100, state: 100, blobs: 0 }, 0);
    assert!(made.picks.len() == 3 && made.picks[0].chain == 2 && made.picks[1].chain == 0);
}

#[test]
fn an_order_can_try_the_same_pool_once_more() {
    let mut planner = crate::Planner::new();
    assert!(planner.begin(7, false, true));
    planner.read(7);
    assert!(!planner.begin(7, false, false));
    assert!(!planner.begin(7, true, true));
    assert!(planner.begin(7, true, false));
    assert!(!planner.begin(7, true, false));
    assert!(planner.begin(8, true, false));
    planner.read(8);
    assert!(planner.begin(8, true, false));
    planner.missed(true);
    assert!(planner.begin(8, true, true));
}

#[test]
fn a_new_scene_can_work_after_repeated_failures() {
    let mut planner = crate::Planner::new();
    for _ in 0..8 {
        planner.missed(false);
    }
    assert!(!planner.stalled());
    planner.missed(true);
    assert!(planner.stalled());
    planner.restart();
    assert!(!planner.stalled());
    assert!(planner.begin(0, false, true));
}
