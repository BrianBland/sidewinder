use crate::Arrival;
use crate::Inbox;
use crate::Memory;
use crate::Refusal;

#[test]
fn a_full_inbox_admits_one_more_after_a_take() {
    let mut inbox = Inbox::new();
    let arrival = |peer| Arrival { peer, raw: vec![2], cells: None };
    for peer in 0..8_192 {
        assert!(inbox.push(arrival(peer), None));
    }
    assert!(!inbox.push(arrival(8_192), None));
    assert!(inbox.take(0).is_empty());
    assert!(inbox.take(1)[0].0.peer == 0);
    assert!(inbox.push(arrival(8_193), Some([1; 32])));
    let rest = inbox.take(usize::MAX);
    assert!(rest.len() == 8_192 && rest[0].0.peer == 1);
    assert!(rest[8_191].0.peer == 8_193 && rest[8_191].1 == Some([1; 32]));
    assert!(inbox.is_empty());
}

#[test]
fn refusal_memory_expires_on_the_right_head() {
    let mut memory = Memory::new();
    let hashes = [[1; 32], [2; 32], [3; 32]];
    let origins = hashes.map(|hash| (1, Some(hash)));
    let refused = [Refusal::Signature, Refusal::Funds, Refusal::SidecarProof];
    for hash in hashes {
        assert!(memory.expect(hash));
    }
    assert_eq!(memory.remember(&origins, &refused.map(Err), &refused.map(Err)), (0, 3));
    assert!(memory.knows(&hashes[0]) && memory.knows(&hashes[1]) && !memory.knows(&hashes[2]));
    memory.turn(false, &[], vec![hashes[2]]);
    assert!(memory.knows(&hashes[0]) && !memory.knows(&hashes[1]) && memory.knows(&hashes[2]));
    memory.turn(true, &[], Vec::new());
    assert!(!memory.knows(&hashes[0]) && memory.knows(&hashes[2]));
}
