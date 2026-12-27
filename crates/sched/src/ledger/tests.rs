use super::Ledger;
use super::Reads;

fn key(seed: u64) -> u64 {
    (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29).wrapping_mul(0xbf58_476d_1ce4_e5b9)
}

#[test]
fn a_write_names_the_later_runs_that_read_it_and_a_run_learns_what_it_missed() {
    let ledger = Ledger::new(6);
    let mut doubtful = Vec::new();
    let began = ledger.length();
    assert_eq!(ledger.finish(1, began, &Reads::of(&[key(1), key(2)]), &[key(10)], &mut doubtful), Some(false));
    assert_eq!(ledger.finish(4, began, &Reads::of(&[key(2), key(3)]), &[], &mut doubtful), Some(false));
    assert_eq!(ledger.finish(2, began, &Reads::of(&[key(11)]), &[key(3)], &mut doubtful), Some(false));
    assert_eq!(std::mem::take(&mut doubtful), [4]);
    assert_eq!(ledger.finish(5, began, &Reads::of(&[key(10)]), &[key(1), key(2)], &mut doubtful), Some(true));
    assert_eq!(ledger.finish(5, ledger.length(), &Reads::of(&[key(10)]), &[], &mut doubtful), Some(false));
    assert_eq!(ledger.finish(0, began, &Reads::of(&[key(10)]), &[], &mut doubtful), Some(false));
    assert!(doubtful.is_empty());
    ledger.note(0, &[key(2)], &mut doubtful);
    assert_eq!(std::mem::take(&mut doubtful), [1, 4]);
    ledger.note(4, &[key(2), key(10)], &mut doubtful);
    assert_eq!(doubtful, [5]);
}

#[test]
fn a_filter_never_misses_a_read_and_seldom_claims_one() {
    for count in [1usize, 5, 40, 300] {
        let keys: Vec<u64> = (0..count as u64).map(key).collect();
        let reads = Reads::of(&keys);
        assert!(keys.iter().all(|key| crate::pages::holds(&reads.words, *key)));
        let claimed = (1_000_000..1_010_000).filter(|seed| crate::pages::holds(&reads.words, key(*seed))).count();
        assert!(claimed < 100, "{claimed} of 10000 at {count}");
    }
}
