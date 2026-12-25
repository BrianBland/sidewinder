use crate::fetch::{goes_whole, whole_count, Blame, Fetcher, Known, Request, Told, MOST_BYTES, MOST_HASHES, MOST_KNOWN, MOST_LATE, MOST_PER_PEER, MOST_WAITING, WAIT_MS};

fn name(number: u64) -> [u8; 32] {
    let mut hash = [0u8; 32];
    let mut state = number.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    for part in hash.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        part.copy_from_slice(&state.to_le_bytes());
    }
    hash
}

fn told(number: u64, size: u32) -> Told {
    Told { hash: name(number), kind: 2, size: size }
}

fn plan(fetcher: &mut Fetcher, now: u64) -> (Vec<Request>, Vec<(u64, Blame)>) {
    let (mut requests, mut blamed) = (Vec::new(), Vec::new());
    fetcher.plan(now, &mut requests, &mut blamed);
    (requests, blamed)
}

#[test]
fn a_hash_is_asked_of_one_peer_and_of_the_next_only_after_the_first_failed() {
    let mut fetcher = Fetcher::new(100);
    assert_eq!(fetcher.told(7, &[told(1, 200)]), 1);
    assert_eq!(fetcher.told(9, &[told(1, 200)]), 1);
    let (requests, blamed) = plan(&mut fetcher, 1_000);
    assert_eq!(requests, vec![Request { peer: 7, id: 100, hashes: vec![name(1)] }]);
    assert!(blamed.is_empty());
    let (requests, _) = plan(&mut fetcher, 1_000 + WAIT_MS - 1);
    assert!(requests.is_empty());
    let (requests, blamed) = plan(&mut fetcher, 1_000 + WAIT_MS);
    assert_eq!(requests, vec![Request { peer: 9, id: 101, hashes: vec![name(1)] }]);
    assert!(blamed.is_empty());
    let mut fresh = Vec::new();
    assert_eq!(fetcher.delivered(7, 100, &[told(1, 200)], &mut fresh), Blame::Unasked);
    assert_eq!(fresh, vec![false]);
    assert_eq!(fetcher.delivered(9, 101, &[told(1, 200)], &mut fresh), Blame::Nothing);
    assert_eq!(fresh, vec![true]);
    assert_eq!(fetcher.waiting(), 0);
    let (requests, _) = plan(&mut fetcher, 60_000);
    assert!(requests.is_empty());
}

#[test]
fn a_request_holds_at_most_the_allowed_hashes_and_bytes() {
    let mut fetcher = Fetcher::new(1);
    let many: Vec<Told> = (0..300).map(|number| told(number, 100)).collect();
    assert_eq!(fetcher.told(3, &many), 300);
    let (requests, _) = plan(&mut fetcher, 0);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].hashes.len(), MOST_HASHES);
    assert_eq!(requests[0].hashes[0], name(0));
    let mut fresh = Vec::new();
    assert_eq!(fetcher.delivered(3, 1, &many[..MOST_HASHES], &mut fresh), Blame::Nothing);
    let (requests, _) = plan(&mut fetcher, 10);
    assert_eq!(requests[0].hashes.len(), 300 - MOST_HASHES);

    let mut fetcher = Fetcher::new(1);
    let heavy: Vec<Told> = (0..5).map(|number| told(1_000 + number, 50_000)).collect();
    fetcher.told(4, &heavy);
    let (requests, _) = plan(&mut fetcher, 0);
    assert_eq!(requests[0].hashes.len(), (MOST_BYTES / 50_000) as usize);
    fetcher.told(5, &[told(2_000, 900_000), told(2_001, 10)]);
    let (requests, _) = plan(&mut fetcher, 0);
    assert_eq!(requests, vec![Request { peer: 5, id: 2, hashes: vec![name(2_000)] }]);
}

#[test]
fn a_peer_cannot_make_us_remember_more_than_its_share() {
    let mut fetcher = Fetcher::new(1);
    let flood: Vec<Told> = (0..MOST_PER_PEER as u64 + 500).map(|number| told(number, 100)).collect();
    assert_eq!(fetcher.told(3, &flood), MOST_PER_PEER);
    assert_eq!(fetcher.told(3, &flood), 0);
    assert_eq!(fetcher.queued(3), MOST_PER_PEER);
    assert_eq!(fetcher.counts.refused, 500 + flood.len() as u64);
    let mut peer = 10;
    let mut next = 1_000_000u64;
    while fetcher.waiting() < MOST_WAITING {
        let more: Vec<Told> = (0..MOST_PER_PEER as u64).map(|number| told(next + number, 100)).collect();
        next += MOST_PER_PEER as u64;
        assert!(fetcher.told(peer, &more) > 0);
        peer += 1;
    }
    assert_eq!(fetcher.told(peer, &[told(5_000_000, 100)]), 0);
    assert_eq!(fetcher.waiting(), MOST_WAITING);
    fetcher.left(3);
    assert_eq!(fetcher.waiting(), MOST_WAITING - MOST_PER_PEER);
    assert_eq!(fetcher.told(0, &[told(6_000_000, 100)]), 0);
}

#[test]
fn what_a_peer_leaves_out_is_asked_of_another_announcer_and_never_of_it_again() {
    let mut fetcher = Fetcher::new(1);
    fetcher.told(3, &[told(1, 100), told(2, 100), told(3, 100)]);
    fetcher.told(4, &[told(2, 100)]);
    let (requests, _) = plan(&mut fetcher, 0);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].hashes, vec![name(1), name(2), name(3)]);
    let mut fresh = Vec::new();
    assert_eq!(fetcher.delivered(3, 1, &[told(1, 100)], &mut fresh), Blame::Nothing);
    assert_eq!(fetcher.waiting(), 1);
    assert_eq!(fetcher.counts.missing, 1);
    fetcher.told(3, &[told(9, 100)]);
    let (requests, _) = plan(&mut fetcher, 5);
    assert_eq!(requests, vec![Request { peer: 3, id: 2, hashes: vec![name(9)] }, Request { peer: 4, id: 3, hashes: vec![name(2)] }]);
}

#[test]
fn a_transaction_of_another_type_or_size_than_announced_is_a_lie() {
    let mut fetcher = Fetcher::new(1);
    fetcher.told(3, &[told(1, 100), told(2, 100), told(3, 100)]);
    fetcher.told(4, &[told(1, 100)]);
    let _ = plan(&mut fetcher, 0);
    let mut fresh = Vec::new();
    let other = Told { hash: name(1), kind: 3, size: 100 };
    assert_eq!(fetcher.delivered(3, 1, &[other, told(2, 108), Told { hash: name(77), kind: 2, size: 5 }], &mut fresh), Blame::Mismatch);
    assert_eq!(fresh, vec![false, true, false]);
    assert_eq!(fetcher.counts.mismatched, 1);
    fetcher.left(3);
    let (requests, _) = plan(&mut fetcher, 1);
    assert_eq!(requests, vec![Request { peer: 4, id: 2, hashes: vec![name(1)] }]);
    fetcher.told(5, &[told(4, 100)]);
    let _ = plan(&mut fetcher, 2);
    assert_eq!(fetcher.delivered(5, 3, &[told(4, 109)], &mut fresh), Blame::Mismatch);
    assert_eq!(fresh, vec![false]);
}

#[test]
fn a_peer_that_is_late_three_times_is_named_and_one_that_left_frees_its_hashes() {
    let mut fetcher = Fetcher::new(1);
    let mut now = 0;
    for round in 0..MOST_LATE as u64 {
        fetcher.told(3, &[told(round, 100)]);
        let (requests, blamed) = plan(&mut fetcher, now);
        assert_eq!(requests.len(), 1);
        assert!(blamed.is_empty());
        now += WAIT_MS;
        let (_, blamed) = plan(&mut fetcher, now);
        assert_eq!(blamed.len(), usize::from(round + 1 == MOST_LATE as u64));
    }
    assert_eq!(fetcher.waiting(), 0);
    fetcher.told(6, &[told(50, 100)]);
    fetcher.told(8, &[told(50, 100)]);
    let (requests, _) = plan(&mut fetcher, now);
    assert_eq!(requests[0].peer, 6);
    fetcher.left(6);
    assert_eq!(fetcher.flying(), 0);
    let (requests, _) = plan(&mut fetcher, now);
    assert_eq!(requests.len(), 1);
    assert_eq!((requests[0].peer, requests[0].hashes.clone()), (8, vec![name(50)]));
    fetcher.left(8);
    assert_eq!(fetcher.waiting(), 0);
}

#[test]
fn a_transaction_that_came_by_itself_is_not_asked_for() {
    let mut fetcher = Fetcher::new(1);
    fetcher.told(3, &[told(1, 100), told(2, 100)]);
    fetcher.arrived(&name(1));
    let (requests, _) = plan(&mut fetcher, 0);
    assert_eq!(requests, vec![Request { peer: 3, id: 1, hashes: vec![name(2)] }]);
    fetcher.failed(3, 1);
    assert_eq!(fetcher.waiting(), 0);
}

#[test]
fn no_hash_is_ever_in_two_requests_at_once_whatever_peers_do() {
    let mut fetcher = Fetcher::new(1);
    let mut open: Vec<(Request, u64)> = Vec::new();
    let mut numbers: keyed::HashMap<[u8; 32], u64> = keyed::HashMap::default();
    for number in 0..3_000u64 {
        numbers.insert(name(number), number);
    }
    let size_of = |number: u64| 50 + (number % 9_000) as u32;
    let mut state = 0x1234_5678_9abc_def1u64;
    let mut step = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (mut now, mut delivered, mut most_open) = (0u64, 0usize, 0usize);
    for _ in 0..20_000 {
        let peer = 1 + step() % 12;
        match step() % 7 {
            0 | 1 | 2 => {
                let mut items: Vec<Told> = Vec::new();
                for _ in 0..1 + step() % 40 {
                    let number = step() % 3_000;
                    items.push(told(number, size_of(number)));
                }
                fetcher.told(peer, &items);
            }
            3 => {
                if let Some(at) = open.iter().position(|(request, _)| request.peer == peer) {
                    let (request, _) = open.remove(at);
                    let mut some: Vec<Told> = Vec::new();
                    for hash in request.hashes.iter() {
                        if step() % 4 != 0 {
                            some.push(Told { hash: *hash, kind: 2, size: size_of(numbers[hash]) });
                        }
                    }
                    let mut fresh = Vec::new();
                    assert_eq!(fetcher.delivered(peer, request.id, &some, &mut fresh), Blame::Nothing);
                    delivered += fresh.iter().filter(|fresh| **fresh).count();
                }
            }
            4 => {
                fetcher.left(peer);
                open.retain(|(request, _)| request.peer != peer);
            }
            5 => now += step() % 3_000,
            _ => fetcher.arrived(&name(step() % 3_000)),
        }
        open.retain(|(_, sent)| now - *sent < WAIT_MS);
        let (requests, _) = plan(&mut fetcher, now);
        for request in requests {
            assert!(request.hashes.len() <= MOST_HASHES && !request.hashes.is_empty());
            assert!(!open.iter().any(|(other, _)| other.peer == request.peer), "two requests to one peer");
            open.push((request, now));
        }
        let mut seen: Vec<[u8; 32]> = Vec::new();
        for (request, _) in open.iter() {
            seen.extend_from_slice(&request.hashes);
        }
        let all = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(all, seen.len(), "a hash is asked of two peers at once");
        assert!(fetcher.flying() <= all);
        most_open = most_open.max(open.len());
    }
    assert!(delivered > 1_000 && most_open > 3);
}

#[test]
fn a_peer_is_told_once_and_the_oldest_is_forgotten_first() {
    let mut known = Known::new(77);
    assert!(known.add(&name(1)));
    assert!(!known.add(&name(1)));
    assert!(known.has(&name(1)) && !known.has(&name(2)));
    for number in 2..=MOST_KNOWN as u64 {
        assert!(known.add(&name(number)));
    }
    assert!(known.has(&name(1)));
    assert!(known.add(&name(900_000)));
    assert!(!known.has(&name(1)));
    assert!(known.has(&name(2)) && known.has(&name(900_000)));
    assert!(known.add(&name(900_001)));
    assert!(!known.has(&name(2)));
    assert!(known.has(&name(3)) && known.has(&name(900_000)) && known.has(&name(900_001)));
    assert_eq!(known.len(), MOST_KNOWN);
}

#[test]
fn small_transactions_go_whole_to_the_square_root_of_the_peers_and_blobs_to_none() {
    assert_eq!((whole_count(0), whole_count(1), whole_count(16), whole_count(17), whole_count(50)), (0, 1, 4, 5, 8));
    for number in 0..200u64 {
        let hash = name(number);
        for peers in [1usize, 2, 9, 25, 50] {
            let whole = (0..peers).filter(|place| goes_whole(&hash, 2, 300, *place, peers)).count();
            assert_eq!(whole, whole_count(peers));
            assert_eq!((0..peers).filter(|place| goes_whole(&hash, 3, 300, *place, peers)).count(), 0);
            assert_eq!((0..peers).filter(|place| goes_whole(&hash, 2, 4097, *place, peers)).count(), 0);
        }
    }
    let first: Vec<bool> = (0..25).map(|place| goes_whole(&name(1), 2, 300, place, 25)).collect();
    assert!((2..60u64).any(|number| (0..25).map(|place| goes_whole(&name(number), 2, 300, place, 25)).collect::<Vec<bool>>() != first));
    assert!(!goes_whole(&name(1), 2, 300, 25, 25));
}
