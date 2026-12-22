use crate::retry::Attempt;
use crate::retry::Retry;

const MS: u64 = 1_000_000;

fn attempt(deferred: usize, unfinished: bool, reads: u64, progressed: bool) -> Attempt {
    Attempt { arrivals: 7, deferred, unfinished, reads, progressed }
}

#[test]
fn a_landed_read_wakes_only_a_chain_that_waits_for_one() {
    let mut retry = Retry::after_first(0, &attempt(2, true, 10, false));
    assert_eq!(retry.due_in(0, 7, 10, 1, 0), Some(MS));
    assert_eq!(retry.due_in(0, 7, 11, 1, 0), Some(0));
    retry.after(5 * MS, &attempt(2, false, 11, false));
    assert!(!retry.eager());
    assert_eq!(retry.due_in(5 * MS, 7, 40, 1, 0), Some(2 * MS));
    retry.after(7 * MS, &attempt(1, false, 40, true));
    assert_eq!(retry.due_in(7 * MS, 7, 41, 1, 0), Some(0));
    retry.after(8 * MS, &attempt(0, false, 41, true));
    assert_eq!(retry.due_in(8 * MS, 7, 42, 1, 0), None);
}

#[test]
fn invalid_chains_cost_sixty_attempts_a_second_whatever_the_store_does() {
    let mut now = 0;
    let mut retry = Retry::after_first(now, &attempt(2, false, 0, false));
    let mut attempts = 0u64;
    let mut reads = 0;
    while now < 1000 * MS {
        reads += 1;
        now += retry.due_in(now, 7, reads, 1, 0).unwrap();
        attempts += 1;
        now += MS / 10;
        reads += 1;
        retry.after(now, &attempt(2, false, reads, false));
    }
    assert!(attempts >= 60 && attempts <= 66, "{}", attempts);
}

#[test]
fn a_chain_that_never_finishes_stops_being_eager_until_something_commits() {
    let mut retry = Retry::after_first(0, &attempt(1, true, 0, false));
    let mut eager = 0u64;
    while retry.due_in(eager, 7, eager + 1, 1, 0) == Some(0) {
        eager += 1;
        retry.after(eager, &attempt(1, true, eager, false));
        assert!(eager < 1000);
    }
    assert_eq!(eager, 64);
    assert_eq!(retry.due_in(eager, 7, eager + 1, 1, 0), Some(16 * MS));
    assert_eq!(retry.due_in(eager, 8, eager, 1, 0), Some(0));
    retry.after(eager, &attempt(1, true, eager, true));
    assert_eq!(retry.due_in(eager, 7, eager + 1, 1, 0), Some(0));
}

#[test]
fn arrivals_gather_from_the_first_unsealed_one() {
    let mut retry = Retry::after_first(0, &attempt(0, false, 0, false));
    assert!(retry.idle(7));
    retry.arrived(10 * MS, 7);
    retry.arrived(12 * MS, 8);
    assert_eq!(retry.due_in(12 * MS, 9, 0, 3, 5 * MS), Some(3 * MS));
    assert_eq!(retry.due_in(12 * MS, 10, 0, 3, 5 * MS), Some(0));
    assert_eq!(retry.due_in(16 * MS, 9, 0, 3, 5 * MS), Some(0));
}
