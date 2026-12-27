use std::sync::Arc;

use beaconstate::BeaconState;
use beaconstate::Config;
use beaconstate::Fork;
use beaconstate::Forms;
use beaconstate::place::flags;
use beaconstate::place::numbers;
use beaconstate::place::scalar;
use beaconstate::preset::MINIMAL;
use beaconstate::validators::ACTIVATION;
use beaconstate::validators::ELIGIBILITY;
use beaconstate::validators::EXIT;
use beaconstate::validators::WITHDRAWABLE;

use crate::Context;
use crate::Signatures;
use crate::access;
use crate::epoch;
use crate::math;
use crate::operations;
use crate::registry;
use crate::parts;
use crate::shuffle;

fn seed_of(tag: u8) -> [u8; 32] {
    let mut seed = [0u8; 32];
    let mut at: usize = 0;
    while at < 32 {
        seed[at] = tag.wrapping_mul(31).wrapping_add(at as u8 * 7);
        at += 1;
    }
    seed
}

#[test]
fn whole_list_shuffle_agrees_with_single_indices() {
    for (count, rounds, tag) in [(1usize, 10u8, 1u8), (2, 10, 2), (3, 90, 3), (255, 10, 4), (256, 10, 5), (257, 90, 6), (1000, 10, 7), (4097, 90, 8), (5000, 7, 9), (8191, 90, 10)] {
        let seed = seed_of(tag);
        let held = shuffle::pivots(count as u64, &seed, rounds);
        for threads in [1usize, 3, 8, 200] {
            let mut list: Vec<u32> = (0..count as u32).map(|index| index * 3 + 1).collect();
            shuffle::shuffle_list(list.as_mut_slice(), &seed, rounds, threads);
            for index in 0..count {
                let single = shuffle::shuffled_index(index as u64, count as u64, &seed, rounds).unwrap();
                assert_eq!(shuffle::shuffled_index_with(index as u64, &held), Some(single));
                assert_eq!(list[index], single as u32 * 3 + 1, "count {count} index {index} threads {threads}");
            }
        }
    }
}

#[test]
fn shuffled_index_is_a_permutation() {
    let seed = seed_of(9);
    let count = 513u64;
    let mut seen = vec![false; count as usize];
    for index in 0..count {
        let place = shuffle::shuffled_index(index, count, &seed, 90).unwrap() as usize;
        assert!(!seen[place]);
        seen[place] = true;
    }
    assert_eq!(shuffle::shuffled_index(count, count, &seed, 90), None);
}

#[test]
fn parts_cover_every_index_once_and_in_order() {
    for count in [0usize, 1, 2, 63, 64, 65, 1000] {
        for lanes in [1usize, 2, 3, 8, 64] {
            let made = parts::in_parts(count, lanes, |start: usize, end: usize| -> Vec<u32> { (start as u32..end as u32).collect() });
            let whole = parts::joined(made);
            let wanted: Vec<u32> = (0..count as u32).collect();
            assert_eq!(whole, wanted, "count {count} lanes {lanes}");
            let mut out = vec![0u64; count];
            let sums = parts::in_parts_into(out.as_mut_slice(), lanes, |start: usize, part: &mut [u64]| -> u64 {
                let mut sum = 0u64;
                for (at, place) in part.iter_mut().enumerate() {
                    *place = (start + at) as u64 * 3;
                    sum += *place;
                }
                sum
            })
            .expect("every lane ends");
            let total: u64 = sums.iter().sum();
            assert_eq!(total, (0..count as u64).map(|index| index * 3).sum::<u64>());
            for (index, value) in out.iter().enumerate() {
                assert_eq!(*value, index as u64 * 3);
            }
        }
    }
    assert_eq!(parts::lanes(8, 1000, 64), 8);
    assert_eq!(parts::lanes(8, 200, 64), 3);
    assert_eq!(parts::lanes(8, 10, 64), 1);
    assert_eq!(parts::lanes(0, 1000, 64), 1);
}

#[test]
fn effective_balance_moves_only_outside_its_band() {
    let band = math::band(1_000_000_000, 4, 1, 5).unwrap();
    assert_eq!(band.downward, 250_000_000);
    assert_eq!(band.upward, 1_250_000_000);
    let gwei = 1_000_000_000u64;
    assert_eq!(math::effective_balance_after(32 * gwei - 250_000_000, 32 * gwei, 32 * gwei, gwei, &band), Some(32 * gwei));
    assert_eq!(math::effective_balance_after(32 * gwei - 250_000_001, 32 * gwei, 32 * gwei, gwei, &band), Some(31 * gwei));
    assert_eq!(math::effective_balance_after(33 * gwei + 250_000_000, 32 * gwei, 2048 * gwei, gwei, &band), Some(32 * gwei));
    assert_eq!(math::effective_balance_after(33 * gwei + 250_000_001, 32 * gwei, 2048 * gwei, gwei, &band), Some(33 * gwei));
    assert_eq!(math::effective_balance_after(40 * gwei, 31 * gwei, 32 * gwei, gwei, &band), Some(32 * gwei));
    assert_eq!(math::effective_balance_after(u64::MAX, 32 * gwei, 32 * gwei, gwei, &band), None);
    assert!(math::band(gwei, 0, 1, 5).is_none());
}

fn is_root(n: u64, root: u64) -> bool {
    let root = root as u128;
    root * root <= n as u128 && (n as u128) < (root + 1) * (root + 1)
}

#[test]
fn the_square_root_is_the_largest_number_whose_square_fits() {
    let mut n: u64 = 0;
    while n < 70_000 {
        assert!(is_root(n, math::integer_squareroot(n)), "{n}");
        n += 1;
    }
    let mut bits: u32 = 17;
    while bits < 64 {
        let near = 1u64 << bits;
        for n in [near - 1, near, near + 1, near / 3 * 5] {
            assert!(is_root(n, math::integer_squareroot(n)), "{n}");
        }
        bits += 1;
    }
    let large: u64 = 4_294_967_295;
    for n in [large * large - 1, large * large, large * large + 1, u64::MAX - 1, u64::MAX] {
        assert!(is_root(n, math::integer_squareroot(n)), "{n}");
    }
}

fn stepped(earliest: u64, left: u64, soonest: u64, per_epoch: u64, balance: u64) -> Option<(u64, u64)> {
    math::churn_step(earliest, left, soonest, per_epoch, balance).map(|step| (step.epoch, step.left))
}

#[test]
fn churn_takes_whole_epochs_and_keeps_what_is_left() {
    assert_eq!(stepped(10, 5, 8, 100, 3), Some((10, 2)));
    assert_eq!(stepped(5, 5, 8, 100, 3), Some((8, 97)));
    assert_eq!(stepped(10, 5, 8, 100, 5), Some((10, 0)));
    assert_eq!(stepped(10, 5, 8, 100, 6), Some((11, 99)));
    assert_eq!(stepped(10, 5, 8, 100, 205), Some((12, 0)));
    assert_eq!(stepped(10, 5, 8, 100, 206), Some((13, 99)));
    assert_eq!(stepped(10, 5, 8, 0, 6), None);
    assert_eq!(stepped(10, 5, 8, 0, 5), Some((10, 0)));
    assert_eq!(stepped(u64::MAX, 5, 8, 100, 6), None);
    assert_eq!(math::balance_churn_limit(1000, 10, 4, 7), Some(245));
    assert_eq!(math::balance_churn_limit(20, 10, 4, 7), Some(7));
    assert_eq!(math::balance_churn_limit(20, 10, 0, 7), None);
    assert_eq!(math::share_in_increments(10_500_000_000, 1, 1_000_000_000), Some(10_000_000_000));
    assert_eq!(math::share_in_increments(10_500_000_000, 3, 1_000_000_000), Some(3_000_000_000));
    assert_eq!(math::share_in_increments(5, 0, 1), None);
    assert_eq!(math::share_in_increments(5, 1, 0), None);
}

#[test]
fn a_slashed_validator_is_counted_until_the_epoch_before_it_can_withdraw() {
    let far = u64::MAX;
    assert!(math::entitled(0, far, far, false, 5));
    assert!(math::entitled(5, 6, far, false, 5));
    assert!(!math::entitled(6, far, far, false, 5));
    assert!(!math::entitled(0, 5, 9, false, 5));
    assert!(math::entitled(0, 3, 7, true, 5));
    assert!(!math::entitled(0, 3, 6, true, 5));
    assert!(!math::entitled(0, 3, 5, true, 5));
    assert!(!math::entitled(0, 3, 7, false, 5));
    assert!(math::entitled(0, 3, far, true, far - 2));
    assert!(!math::entitled(0, 3, far, true, far - 1));
}

#[test]
fn two_thirds_exactly_are_enough() {
    assert_eq!(math::two_thirds(200, 300), Some(true));
    assert_eq!(math::two_thirds(199, 300), Some(false));
    assert_eq!(math::two_thirds(2, 3), Some(true));
    assert_eq!(math::two_thirds(1, 2), Some(false));
    assert_eq!(math::two_thirds(0, 0), Some(true));
    assert_eq!(math::two_thirds(u64::MAX, 1), None);
    assert_eq!(math::two_thirds(1, u64::MAX), None);
}

#[test]
fn the_partner_of_an_index_leads_back_to_it() {
    let mut count: u64 = 1;
    while count < 48 {
        let mut pivot: u64 = 0;
        while pivot < count {
            let mut at: u64 = 0;
            while at < count {
                let partner = math::flipped(pivot, at, count);
                assert_eq!(partner, (pivot + count - at) % count);
                assert_eq!(math::flipped(pivot, partner, count), at);
                at += 1;
            }
            pivot += 1;
        }
        count += 1;
    }
    assert_eq!(math::flipped(u64::MAX - 2, u64::MAX - 1, u64::MAX), u64::MAX - 1);
    assert_eq!(math::flipped(3, 9, 7), 9);
    assert_eq!(math::larger(4, 9), 9);
    assert_eq!(math::larger(9, 4), 9);
}

const GWEI: u64 = 1_000_000_000;

fn small_state(config: &Config, count: usize, slot: u64) -> (Context, BeaconState) {
    let forms = Arc::new(Forms::new(&MINIMAL, Fork::Fulu));
    let mut state = beaconstate::blank(&forms, 1).expect("a blank state");
    let ctx = Context::new(config);
    let mut index: usize = 0;
    while index < count {
        let mut key = [0u8; 48];
        key[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        let mut credentials = [0u8; 32];
        credentials[0] = access::ETH1_PREFIX;
        registry::add_validator_to_registry(&ctx, &mut state, &key, &credentials, 32 * GWEI).expect("room for a validator");
        state.set_epoch(ELIGIBILITY, index, 0);
        state.set_epoch(ACTIVATION, index, 0);
        index += 1;
    }
    state.set_scalar(scalar::SLOT, slot);
    (ctx, state)
}

fn attestation_of(slot: u64, target_epoch: u64, members: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&229u32.to_le_bytes());
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&[0u8; 80]);
    out.extend_from_slice(&target_epoch.to_le_bytes());
    out.extend_from_slice(&[0u8; 32]);
    out.extend_from_slice(&[0u8; 96]);
    out.push(1);
    let mut bits = vec![0u8; members / 8 + 1];
    let mut at: usize = 0;
    while at <= members {
        bits[at / 8] |= 1 << (at % 8);
        at += 1;
    }
    out.extend_from_slice(bits.as_slice());
    out
}

#[test]
fn an_attestation_counts_only_with_the_target_epoch_of_its_slot() {
    let config = Config::minimal();
    let (mut ctx, mut state) = small_state(&config, 64, 25);
    let committee = ctx.shuffling(&state, 2).expect("a shuffling").committee(&MINIMAL, 20, 0).expect("a committee").to_vec();
    assert!(!committee.is_empty());
    let mut sets = Signatures::new(false);
    let mark = state.mark();
    let wrong = attestation_of(20, 3, committee.len());
    assert!(operations::attestation(&mut ctx, &mut state, wrong.as_slice(), 0, &mut sets).is_err());
    assert!(state.undo_to(mark));
    ctx.refresh(&state);
    let right = attestation_of(20, 2, committee.len());
    assert!(operations::attestation(&mut ctx, &mut state, right.as_slice(), 0, &mut sets).is_ok());
    for member in committee.iter() {
        assert!(access::has_flag(state.flags(flags::PREVIOUS_PARTICIPATION)[*member as usize], access::TIMELY_TARGET));
    }
    let voters = state.flags(flags::PREVIOUS_PARTICIPATION).iter().filter(|held| **held != 0).count();
    assert_eq!(voters, committee.len());
}

#[test]
fn a_slashed_validator_that_is_ejected_pays_when_its_new_withdrawable_epoch_is_the_one_of_the_penalty() {
    let mut config = Config::minimal();
    config.min_validator_withdrawability_delay = MINIMAL.epochs_per_slashings_vector / 2 - 1 - MINIMAL.max_seed_lookahead;
    let (mut ctx, mut state) = small_state(&config, 64, 25);
    state.set_slashed(5, true);
    state.set_effective_balance(5, config.ejection_balance);
    state.set_number(numbers::BALANCES, 5, config.ejection_balance);
    state.set_number(numbers::SLASHINGS, 0, 63 * 32 * GWEI);
    epoch::validator_pass(&mut ctx, &mut state, epoch::STEP_REGISTRY | epoch::STEP_SLASHINGS).expect("an epoch pass");
    assert_eq!(state.epoch_of(EXIT, 5), 3 + 1 + MINIMAL.max_seed_lookahead);
    assert_eq!(state.epoch_of(WITHDRAWABLE, 5), 3 + MINIMAL.epochs_per_slashings_vector / 2);
    assert_eq!(state.numbers(numbers::BALANCES)[5], 0);
    assert_eq!(state.numbers(numbers::BALANCES)[6], 32 * GWEI);
    assert_eq!(state.epoch_of(EXIT, 6), u64::MAX);
}
