use beacon::Network;
use forkchoice::Checkpoint;
use gossiprules::chain::Payload;
use gossiprules::chain::Status;

use crate::Root;
use crate::anchor;
use crate::anchor::Fault;
use crate::facts::Facts;
use crate::facts::Record;
use crate::gather::Gathering;
use crate::gather::MOST_GATHERED;
use crate::until::Until;
use crate::waiting::Waiting;

#[test]
fn bytes_that_are_no_state_of_this_network_are_refused_by_name() {
    let network = Network::hoodi();
    let mut bytes = vec![0u8; 47];
    assert_eq!(anchor::read(&network, &bytes, 1).err(), Some(Fault::TooShort));
    bytes.resize(10_000, 0);
    assert_eq!(anchor::read(&network, &bytes, 1).err(), Some(Fault::OtherNetwork));
    bytes[8..40].copy_from_slice(&network.genesis_validators_root);
    assert_eq!(anchor::read(&network, &bytes, 1).err(), Some(Fault::OldFork));
    let slot = network.fork_epoch(beacon::config::Fork::Gloas) * 32;
    bytes[40..48].copy_from_slice(&slot.to_le_bytes());
    assert_eq!(anchor::slot_in(&bytes), Some(slot));
    assert_eq!(anchor::read(&network, &bytes, 1).err(), Some(Fault::NotAState));
}

#[test]
fn what_waits_wakes_once_in_order_and_the_oldest_leaves_a_full_room() {
    let mut waiting: Waiting<u32> = Waiting::new(3, 100);
    assert!(waiting.put(Until::Block([1; 32]), 40, 500, 1).is_empty());
    assert!(waiting.put(Until::Slot(9), 40, 100, 2).is_empty());
    assert_eq!(waiting.put(Until::Block([1; 32]), 101, 500, 3), vec![3]);
    assert_eq!(waiting.put(Until::Payload([1; 32]), 30, 300, 4), vec![1]);
    assert!(waiting.put(Until::Slot(7), 30, 900, 5).is_empty());
    assert_eq!(waiting.put(Until::Slot(8), 0, 900, 6), vec![2]);
    assert_eq!((waiting.len(), waiting.bytes()), (3, 60));
    assert_eq!(waiting.untils(), vec![Until::Payload([1; 32]), Until::Slot(7), Until::Slot(8)]);
    assert!(waiting.woken(&Until::Block([1; 32])).is_empty() && waiting.woken(&Until::Slot(6)).is_empty());
    assert_eq!(waiting.woken(&Until::Slot(8)), vec![5, 6]);
    assert_eq!(waiting.expired(299), Vec::<u32>::new());
    assert_eq!(waiting.expired(300), vec![4]);
    assert!(waiting.is_empty() && waiting.bytes() == 0);
}

fn record(slot: u64, parent: u8, decisions: [Root; 3]) -> Record {
    Record { slot: slot, parent: [parent; 32], hash: [0; 32], parent_hash: [0; 32], decisions: decisions, slashed: vec![slot as u32], status: Status::Imported, payload: Payload::NotValidated, offer: None }
}

#[test]
fn a_block_names_the_same_deciding_blocks_after_the_chain_below_it_is_dropped() {
    let mut facts = Facts::new(32, Checkpoint { epoch: 0, root: [1; 32] });
    for (own, slot) in [(1u8, 0u64), (2, 31), (3, 63), (4, 64), (5, 95), (6, 100)] {
        let decided = |epoch: u64| {
            let before = facts.decision_slot(epoch);
            [(6u8, 100u64), (5, 95), (4, 64), (3, 63), (2, 31), (1, 0)].iter().find(|(_, at)| *at <= before && *at < slot).map_or([own; 32], |(root, _)| [*root; 32])
        };
        let epoch = slot / 32;
        let decisions = [decided(epoch.saturating_sub(1)), decided(epoch), decided(epoch + 1)];
        facts.put([own; 32], record(slot, own - 1, decisions));
    }
    let wanted: Vec<Root> = (2..6).map(|epoch| gossiprules::Chain::decision(&facts, &[6; 32], facts.decision_slot(epoch))).collect();
    assert_eq!(wanted, vec![[2; 32], [3; 32], [5; 32], [6; 32]]);
    assert_eq!(facts.dropped(|root| root[0] >= 5).len(), 4);
    let after: Vec<Root> = (2..6).map(|epoch| gossiprules::Chain::decision(&facts, &[6; 32], facts.decision_slot(epoch))).collect();
    assert_eq!(after, wanted);
    assert_eq!(gossiprules::Chain::ancestor(&facts, &[6; 32], 99), Some([5; 32]));
    assert_eq!(gossiprules::Chain::ancestor(&facts, &[6; 32], 94), None);
}

#[test]
fn a_valid_payload_vouches_for_its_ancestors_and_a_refused_block_is_remembered() {
    let mut facts = Facts::new(32, Checkpoint { epoch: 0, root: [1; 32] });
    for own in 1u8..6 {
        facts.put([own; 32], record(own as u64, own - 1, [[0; 32]; 3]));
    }
    facts.valid_from(&[3; 32]);
    let standings: Vec<bool> = (1u8..6).map(|own| gossiprules::Chain::payload(&facts, &[own; 32]) == Payload::Valid).collect();
    assert_eq!(standings, vec![true, true, true, false, false]);
    facts.fail(&[5; 32]);
    assert!(facts.has_failed(&[5; 32]) && gossiprules::Chain::status(&facts, &[5; 32]) == Status::Failed);
    assert_eq!(gossiprules::Chain::status(&facts, &[6; 32]), Status::Unknown);
    assert_eq!((facts.slashed_before(&[4; 32], 0), facts.slashed_before(&[4; 32], 1)), (vec![4], vec![]));
}

fn held(facts: &Facts, roots: std::ops::RangeInclusive<u8>) -> Vec<u8> {
    roots.filter(|root| facts.find(&[*root; 32]).is_some()).collect()
}

#[test]
fn a_full_house_of_records_loses_what_lies_beside_the_justified_block_and_then_the_oldest_side_blocks() {
    let mut facts = Facts::new(8, Checkpoint { epoch: 0, root: [1; 32] }).limited_to(12);
    facts.put([1; 32], record(0, 0, [[1; 32]; 3]));
    for own in 2..=7u8 {
        facts.put([own; 32], record(own as u64 - 1, own - 1, [[1; 32]; 3]));
    }
    for (own, parent, slot) in [(20u8, 2u8, 2u64), (21, 20, 3), (30, 5, 5), (31, 30, 6), (32, 31, 7)] {
        facts.put([own; 32], record(slot, parent, [[1; 32]; 3]));
    }
    assert_eq!(facts.len(), 12);
    facts.pinned[0] = Checkpoint { epoch: 0, root: [4; 32] };
    facts.head = [7; 32];
    facts.put([8; 32], record(7, 7, [[1; 32]; 3]));
    assert_eq!(held(&facts, 1..=40), vec![1, 2, 3, 4, 5, 6, 7, 8, 30, 31, 32]);
    facts.head = [8; 32];
    facts.put([9; 32], record(8, 8, [[1; 32]; 3]));
    facts.put([10; 32], record(9, 9, [[1; 32]; 3]));
    assert_eq!(held(&facts, 1..=40), vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 32]);
    facts.put([11; 32], record(10, 10, [[1; 32]; 3]));
    facts.put([12; 32], record(11, 11, [[1; 32]; 3]));
    assert_eq!(held(&facts, 1..=40), vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    for own in 13..=16u8 {
        facts.put([own; 32], record(own as u64 - 1, own - 1, [[1; 32]; 3]));
    }
    assert_eq!(held(&facts, 1..=40), (1..=16).collect::<Vec<u8>>());
}

#[test]
fn the_blocks_whose_columns_are_gathered_have_a_limit_and_the_oldest_slot_leaves() {
    let root = |slot: u64| {
        let mut root = [0u8; 32];
        root[..8].copy_from_slice(&slot.to_le_bytes());
        root
    };
    let mut gathering = Gathering::new(&[0, 1]);
    for slot in (1..=MOST_GATHERED as u64).rev() {
        assert!(!gathering.note(&root(slot), slot, 0));
    }
    assert_eq!((gathering.len(), gathering.missing(&root(1)), gathering.missing(&root(2))), (MOST_GATHERED, vec![1], vec![1]));
    assert!(!gathering.note(&root(9_000), 9_000, 1));
    assert_eq!((gathering.len(), gathering.missing(&root(1)), gathering.missing(&root(2))), (MOST_GATHERED, vec![0, 1], vec![1]));
    assert!(gathering.note(&root(2), 2, 1));
    assert_eq!(gathering.missing(&root(9_000)), vec![0]);
}
