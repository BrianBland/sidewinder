use beaconchain::gossip::Kind as Topic;
use gossiprules::Claim;
use gossiprules::claim::Mark;
use gossiprules::verdict::Verdict;

use crate::runner::Checks;
use crate::runner::Heard;
use crate::runner::MOST_URGENT;
use crate::runner::MOST_USUAL;
use crate::runner::Task;

fn heard(ticket: u64, kind: Topic) -> Heard {
    Heard { ticket: ticket, kind: kind, gloas: false, bytes: vec![ticket as u8] }
}

fn claim() -> Claim {
    Claim { sets: Vec::new(), cells: None, after_signatures: Verdict::Accept, after_cells: Verdict::Accept, mark: Mark::Nothing }
}

fn tickets(task: Option<Task>) -> Vec<u64> {
    match task {
        Some(Task::Heard(batch)) => batch.iter().map(|(heard, _)| heard.ticket).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn blocks_go_first_votes_go_in_shares_and_what_waited_too_long_is_handed_back() {
    let mut checks = Checks::new();
    for ticket in 0..40u64 {
        assert!(checks.add(heard(ticket, Topic::Attestation(3)), claim(), 1_000 + ticket * 100).is_none());
    }
    assert!(checks.add(heard(100, Topic::Block), claim(), 1_000).is_none());
    assert!(checks.add(heard(101, Topic::Payload), claim(), 1_000).is_none());
    assert_eq!(tickets(checks.next(4)), vec![100]);
    assert_eq!(tickets(checks.next(4)), vec![101]);
    assert_eq!(tickets(checks.next(4)), (0..16).collect::<Vec<u64>>());
    let stale: Vec<u64> = checks.stale(9_000).iter().map(|heard| heard.ticket).collect();
    assert_eq!(stale, (16..20).collect::<Vec<u64>>());
    assert_eq!(tickets(checks.next(1)), (20..40).collect::<Vec<u64>>());
    assert!(checks.next(1).is_none());
}

#[test]
fn a_full_queue_of_checks_turns_away_the_new_block_and_the_oldest_vote() {
    let mut checks = Checks::new();
    for ticket in 0..MOST_URGENT as u64 {
        assert!(checks.add(heard(ticket, Topic::Column(1)), claim(), 5).is_none());
    }
    assert_eq!(checks.add(heard(7_777_777, Topic::Block), claim(), 5).map(|heard| heard.ticket), Some(7_777_777));
    checks.add_sidecar(1, [0; 32], Vec::new(), Vec::new());
    assert_eq!(checks.urgent.len(), MOST_URGENT);
    checks.add_feed(false, vec![1]);
    assert_eq!(checks.urgent.len(), MOST_URGENT + 1);
    assert!(matches!(checks.next(1), Some(Task::Feed(false, _))));
    for ticket in 0..MOST_USUAL as u64 {
        assert!(checks.add(heard(ticket, Topic::Aggregate), claim(), 5).is_none());
    }
    assert_eq!(checks.add(heard(9_999_999, Topic::Aggregate), claim(), 5).map(|heard| heard.ticket), Some(0));
    assert_eq!(checks.add(heard(9_999_998, Topic::Exit), claim(), 5).map(|heard| heard.ticket), Some(1));
    assert_eq!(checks.usual.len(), MOST_USUAL);
    let forgotten = checks.forget();
    assert_eq!((forgotten.len(), checks.usual.len(), checks.urgent.len()), (MOST_USUAL + MOST_URGENT, 0, 0));
}
