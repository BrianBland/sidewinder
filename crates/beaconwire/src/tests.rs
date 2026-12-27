use clnet::swarm::Now;
use keyops::KeyOps;
use keyops::Native;
use multiaddr::PeerId;

use crate::friends::Friends;
use crate::vectors::*;
use crate::wire;
use crate::wire::Asked;
use crate::wire::AskedKind;
use crate::wire::Metadata;
use crate::wire::Reading;

fn at(mono_ms: u64) -> Now {
    Now { mono_ms, wall_ms: mono_ms }
}

fn refused_everywhere_but_whole(kind: AskedKind, bytes: &[u8]) {
    for cut in 0..bytes.len() {
        let shorter = Asked::decode(kind, &bytes[..cut]);
        assert!(shorter.is_none() || shorter.unwrap().encode() == bytes[..cut]);
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(Asked::decode(kind, &longer).is_none_or(|read| read.encode() == longer));
}

#[test]
fn requests_are_what_another_encoder_writes() {
    for (start, count, blocks, envelopes) in RANGES {
        let asked = Asked::BlocksByRange { start: *start, count: *count };
        assert!(asked.encode() == *blocks && Asked::decode(AskedKind::BlocksByRange, blocks) == Some(asked));
        let asked = Asked::EnvelopesByRange { start: *start, count: *count };
        assert!(asked.encode() == *envelopes && Asked::decode(AskedKind::EnvelopesByRange, envelopes) == Some(asked));
        assert!(Asked::decode(AskedKind::BlocksByRange, envelopes).is_none() && Asked::decode(AskedKind::EnvelopesByRange, blocks).is_none());
    }
    for (start, count, columns, bytes) in COLUMN_RANGES {
        let asked = Asked::ColumnsByRange { start: *start, count: *count, columns: columns.to_vec() };
        assert!(asked.encode() == *bytes && asked.most_chunks() == count * columns.len() as u64);
        assert!(Asked::decode(AskedKind::ColumnsByRange, bytes) == Some(asked));
        refused_everywhere_but_whole(AskedKind::ColumnsByRange, bytes);
    }
    for (roots, bytes) in ROOT_LISTS {
        for kind in [AskedKind::BlocksByRoot, AskedKind::EnvelopesByRoot] {
            let read = Asked::decode(kind, bytes).unwrap();
            assert!(read.encode() == *bytes && read.most_chunks() == roots.len() as u64 && read.kind() == kind);
            refused_everywhere_but_whole(kind, bytes);
        }
        assert!(Asked::decode(AskedKind::BlocksByRoot, bytes) == Some(Asked::BlocksByRoot { roots: roots.to_vec() }));
    }
    for (wanted, bytes) in COLUMN_ROOTS {
        let asked = Asked::ColumnsByRoot { wanted: wanted.iter().map(|(root, columns)| (*root, columns.to_vec())).collect() };
        assert!(asked.encode() == *bytes && Asked::decode(AskedKind::ColumnsByRoot, bytes) == Some(asked));
        refused_everywhere_but_whole(AskedKind::ColumnsByRoot, bytes);
    }
}

#[test]
fn requests_beyond_their_limits_are_refused() {
    let roots = vec![[7u8; 32]; 129];
    assert!(Asked::decode(AskedKind::BlocksByRoot, &Asked::BlocksByRoot { roots: roots.clone() }.encode()).is_none());
    assert!(Asked::decode(AskedKind::EnvelopesByRoot, &Asked::EnvelopesByRoot { roots }.encode()).is_none());
    let twice = Asked::ColumnsByRange { start: 1, count: 1, columns: vec![5, 9, 5] }.encode();
    assert!(Asked::decode(AskedKind::ColumnsByRange, &twice).is_none());
    let beyond = Asked::ColumnsByRange { start: 1, count: 1, columns: vec![128] }.encode();
    assert!(Asked::decode(AskedKind::ColumnsByRange, &beyond).is_none());
    let mut moved = Asked::ColumnsByRange { start: 1, count: 1, columns: vec![1] }.encode();
    moved[16] = 21;
    assert!(Asked::decode(AskedKind::ColumnsByRange, &moved).is_none());
    let many = Asked::ColumnsByRoot { wanted: vec![([1u8; 32], vec![1]); 129] }.encode();
    assert!(Asked::decode(AskedKind::ColumnsByRoot, &many).is_none());
    let good = Asked::ColumnsByRoot { wanted: vec![([1u8; 32], vec![1, 2]), ([2u8; 32], vec![3])] }.encode();
    assert!(Asked::decode(AskedKind::ColumnsByRoot, &good).is_some());
    for (place, value) in [(0, 4u8), (0, 9), (4, 7), (4, 200), (40, 35), (40, 37)] {
        let mut bad = good.clone();
        bad[place] = value;
        assert!(Asked::decode(AskedKind::ColumnsByRoot, &bad).is_none(), "{place} {value}");
    }
}

#[test]
fn metadata_of_every_version() {
    for (seq, attnets, syncnets, custody, first, second, third) in METADATA {
        let metadata = Metadata { seq: *seq, attnets: *attnets, syncnets: *syncnets, custody: *custody };
        assert!(metadata.encode(1) == *first && metadata.encode(2) == *second && metadata.encode(3) == *third);
        assert!(Metadata::decode(third) == Some(metadata) && wire::custody_in(third) == Some(*custody));
        assert!(Metadata::decode(second) == Some(Metadata { custody: 0, ..metadata }));
        assert!(Metadata::decode(first) == Some(Metadata { custody: 0, syncnets: 0, ..metadata }));
        assert!(Metadata::decode(&third[..24]).is_none() && Metadata::decode(&first[..15]).is_none());
    }
}

#[test]
fn a_stored_chunk_is_an_answer_without_its_first_byte() {
    let mut plain: Vec<u8> = Vec::new();
    for index in 0..200_000u32 {
        plain.push((index.wrapping_mul(index) >> 9) as u8);
    }
    let mut sent = vec![wire::SUCCESS];
    sent.extend_from_slice(&wire::stored([9, 8, 7, 6], &plain));
    sent.push(wire::SUCCESS);
    sent.extend_from_slice(&wire::stored([1, 2, 3, 4], &plain[..5]));
    let mut reading = Reading::new(true, plain.len());
    let mut chunks = Vec::new();
    for piece in sent.chunks(977) {
        reading.feed(piece, &mut chunks).unwrap();
    }
    assert!(reading.is_clean() && chunks.len() == 2);
    assert!(chunks[0].plain == plain && chunks[0].digest == [9, 8, 7, 6] && chunks[1].plain == plain[..5] && chunks[1].digest == [1, 2, 3, 4]);
}

#[test]
fn a_peer_is_counted_and_struck() {
    let mut friends: Friends<u8> = Friends::new(3, 4, 1_000);
    let peer = PeerId::from_secp256k1(&Native::compress(&Native::public_key(&[3; 32]).unwrap()).unwrap());
    friends.meet::<Native>(7, [1, 2, 3, 4], &peer, at(50), 0);
    friends.meet::<Native>(8, [1, 2, 3, 5], &peer, at(50), 1);
    let index = friends.index(7).unwrap();
    for _ in 0..4 {
        assert!(friends.admit(index, at(900)));
    }
    assert!(!friends.admit(index, at(1_050)) && friends.admit(friends.index(8).unwrap(), at(1_050)));
    assert!(friends.admit(index, at(1_051)));
    assert!(!friends.strike(index) && !friends.strike(index) && friends.strike(index));
    assert!(friends.learn_custody(7, 128) && friends.list[index].columns.len() == 128);
    assert!(friends.learn_custody(7, 4) && friends.list[index].columns.len() == 4 && !friends.learn_custody(7, 129));
    let node = friends.list[index].node_id.unwrap();
    assert!(friends.list[index].columns == crate::friends::columns_of(&node, 8)[..].iter().copied().filter(|column| beacon::custody::groups(&node, 4).contains(column)).collect::<Vec<u64>>());
    assert!(friends.lose(7).unwrap().more == 0 && friends.index(7).is_none() && friends.list.len() == 1);
}
