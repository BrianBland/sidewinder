use crate::connection::Failure;
use crate::connection::Keys;
use crate::der::{decode_ecdsa_signature, encode_ecdsa_signature};
use crate::noise::{frame_at, identity_of, identity_payload, signing_digest, Handshake, Ours, Secured, Turn, MAX_PLAINTEXT_BYTES};
use crate::noise_vectors::{HandshakeCase, DER_MALFORMED, DER_SIGNATURES, HANDSHAKES, IDENTITY_CASES, SIGNING_DIGEST, SIGNING_STATIC_PUBLIC};
use crate::peer::PeerId;
use keyops::{KeyOps, Native};

fn ours(static_secret: &[u8; 32], ephemeral_secret: &[u8; 32], payload: &[u8]) -> Ours {
    Ours {
        static_secret: *static_secret,
        static_public: Native::x25519_public(static_secret),
        ephemeral_secret: *ephemeral_secret,
        ephemeral_public: Native::x25519_public(ephemeral_secret),
        payload: payload.to_vec(),
    }
}

fn dialer(case: &HandshakeCase) -> Handshake {
    let mut first = Vec::new();
    let dialer = Handshake::dial(ours(&case.initiator_static, &case.initiator_ephemeral, case.initiator_payload), &mut first);
    assert_eq!(first, case.first);
    dialer
}

fn acceptor(case: &HandshakeCase, first: &[u8]) -> Option<Handshake> {
    let mut second = Vec::new();
    let acceptor = Handshake::accept(ours(&case.responder_static, &case.responder_ephemeral, case.responder_payload));
    match acceptor.read::<Native>(&first[2..], &mut second)? {
        Turn::Next(next) => {
            assert_eq!(second == case.second, first == case.first);
            Some(next)
        }
        Turn::Done(_) => panic!("the acceptor waits for a third message"),
    }
}

fn done(handshake: Handshake, message: &[u8], out: &mut Vec<u8>) -> Option<Secured> {
    match handshake.read::<Native>(&message[2..], out)? {
        Turn::Done(secured) => Some(secured),
        Turn::Next(_) => panic!("the handshake is over"),
    }
}

fn complete(case: &HandshakeCase) -> (Secured, Secured) {
    let mut third = Vec::new();
    let dialed = done(dialer(case), case.second, &mut third).unwrap();
    assert_eq!(third, case.third);
    (dialed, done(acceptor(case, case.first).unwrap(), case.third, &mut third).unwrap())
}

#[test]
fn handshakes_and_transports_match_the_oracle_transcript() {
    for case in HANDSHAKES {
        let (mut dialed, mut accepted) = complete(case);
        assert_eq!((dialed.remote_static, dialed.payload.as_slice()), (case.responder_static_public, case.responder_payload));
        assert_eq!((accepted.remote_static, accepted.payload.as_slice()), (case.initiator_static_public, case.initiator_payload));
        exchange(case.to_responder, &mut dialed.transport, &mut accepted.transport);
        exchange(case.to_initiator, &mut accepted.transport, &mut dialed.transport);
    }
}

fn exchange(frames: &[(&[u8], &[u8])], sender: &mut crate::noise::Transport, receiver: &mut crate::noise::Transport) {
    for (plain, wire) in frames {
        let mut sealed = Vec::new();
        sender.seal(if plain.is_empty() { b"x" } else { plain }, &mut sealed).unwrap();
        assert!(plain.is_empty() || sealed == *wire);
        let mut opened = Vec::new();
        for cut in [0, 1, wire.len() - 1] {
            let mut part = wire[..cut].to_vec();
            receiver.open(&mut part, &mut opened).unwrap();
            assert!(opened.is_empty() && part.len() == cut);
        }
        let mut whole = wire.to_vec();
        receiver.open(&mut whole, &mut opened).unwrap();
        assert!(whole.is_empty());
        assert_eq!(opened, *plain);
    }
}

#[test]
fn every_tampered_byte_of_the_second_and_third_message_is_rejected() {
    let case = &HANDSHAKES[2];
    let mut out = Vec::new();
    for position in 2..case.second.len() {
        let mut tampered = case.second.to_vec();
        tampered[position] ^= 0x01;
        assert!(done(dialer(case), &tampered, &mut out).is_none());
    }
    for position in 2..case.third.len() {
        let mut tampered = case.third.to_vec();
        tampered[position] ^= 0x80;
        assert!(done(acceptor(case, case.first).unwrap(), &tampered, &mut out).is_none());
    }
    let mut tampered = case.first.to_vec();
    tampered[5] ^= 0x01;
    assert!(done(acceptor(case, &tampered).unwrap(), case.third, &mut out).is_none());
}

#[test]
fn degenerate_and_short_messages_are_rejected() {
    let case = &HANDSHAKES[0];
    let mut out = Vec::new();
    assert!(acceptor(case, &[[0, 32].as_slice(), &[0; 32]].concat()).is_none());
    assert!(acceptor(case, &[1; 33]).is_none());
    for cut in [2, 33, 81, 97] {
        assert!(done(dialer(case), &case.second[..cut], &mut out).is_none());
        assert!(done(acceptor(case, case.first).unwrap(), &case.third[..cut.min(65)], &mut out).is_none());
    }
    assert!(frame_at(&[0], 0).is_none() && frame_at(&[0, 2, 1], 0).is_none() && frame_at(&[0, 0], 3).is_none());
    assert_eq!(frame_at(&[9, 0, 1, 7, 8], 1), Some((&[7u8][..], 4)));
}

#[test]
fn transport_splits_large_writes_and_rejects_forgery_replay_and_reordering() {
    let case = &HANDSHAKES[3];
    let (mut dialed, mut accepted) = complete(case);
    let large: Vec<u8> = (0..2 * MAX_PLAINTEXT_BYTES + 5).map(|index| (index % 253) as u8).collect();
    let mut sealed = Vec::new();
    dialed.transport.seal(&large, &mut sealed).unwrap();
    assert_eq!(&sealed[0..2], &[0xff, 0xff]);
    assert_eq!(sealed.len(), large.len() + 3 * 18);
    let mut opened = Vec::new();
    accepted.transport.open(&mut sealed, &mut opened).unwrap();
    assert_eq!(opened, large);
    let mut one = Vec::new();
    dialed.transport.seal(b"one", &mut one).unwrap();
    let mut two = Vec::new();
    dialed.transport.seal(b"two", &mut two).unwrap();
    let mut sink = Vec::new();
    let (_, mut reordered) = complete(case);
    assert_eq!(reordered.transport.open(&mut two, &mut sink), Err(Failure::Transport));
    accepted.transport.open(&mut one.clone(), &mut sink).unwrap();
    assert_eq!(accepted.transport.open(&mut one, &mut sink), Err(Failure::Transport));
    let (_, mut short) = complete(case);
    assert_eq!(short.transport.open(&mut vec![0; 17], &mut sink), Err(Failure::Transport));
    assert_eq!(sink, b"one");
}

#[test]
fn der_signatures_match_the_oracle_and_reject_malformed_input() {
    for case in DER_SIGNATURES {
        let mut encoded = Vec::new();
        encode_ecdsa_signature(&case.0, &mut encoded);
        assert_eq!(encoded.as_slice(), case.1);
        assert_eq!(decode_ecdsa_signature(case.1), Some(case.0));
        for cut in 0..case.1.len() {
            assert_eq!(decode_ecdsa_signature(&case.1[0..cut]), None);
        }
    }
    for malformed in DER_MALFORMED {
        assert_eq!(decode_ecdsa_signature(malformed), None);
    }
}

#[test]
fn identity_payloads_match_cast_signatures() {
    assert_eq!(signing_digest(&SIGNING_STATIC_PUBLIC), SIGNING_DIGEST);
    for (index, (secret, static_public, key, expected)) in IDENTITY_CASES.iter().enumerate() {
        let peer = PeerId::from_protobuf(key).unwrap();
        let keys = Keys { identity_secret: *secret, peer, noise_static: [1; 32], noise_ephemeral: [2; 32] };
        assert_eq!(identity_payload::<Native>(&keys, static_public).unwrap(), *expected);
        assert_eq!(identity_of::<Native>(expected, static_public), Some(peer));
        let mut other_static = *static_public;
        other_static[index % 32] ^= 1;
        assert_eq!(identity_of::<Native>(expected, &other_static), None);
        for position in 0..expected.len() {
            let mut corrupted = expected.to_vec();
            corrupted[position] ^= 0x10;
            assert_eq!(identity_of::<Native>(&corrupted, static_public), None);
        }
        assert_eq!(identity_of::<Native>(&expected[..expected.len() - 1], static_public), None);
    }
}
