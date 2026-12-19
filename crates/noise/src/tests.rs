use crate::vectors::{HandshakeCase, DER_MALFORMED, DER_SIGNATURES, HANDSHAKES, PAYLOADS, SIGNING_DIGEST, SIGNING_MESSAGE, SIGNING_STATIC_PUBLIC};
use crate::{
    decode_ecdsa_signature, decode_handshake_payload, encode_ecdsa_signature, encode_handshake_payload, static_key_signing_digest,
    static_key_signing_message, Error, Handshake, Step, Transport, MAX_INITIATOR_PAYLOAD_BYTES, MAX_PLAINTEXT_BYTES, MAX_RESPONDER_PAYLOAD_BYTES,
};

fn pair(case: &HandshakeCase) -> (Handshake, Handshake) {
    (
        Handshake::initiator(&case.initiator_static, &case.initiator_ephemeral, case.initiator_payload).unwrap(),
        Handshake::responder(&case.responder_static, &case.responder_ephemeral, case.responder_payload).unwrap(),
    )
}

fn complete(case: &HandshakeCase) -> (Handshake, Handshake) {
    let (mut initiator, mut responder) = pair(case);
    let mut scratch = Vec::new();
    initiator.start(&mut scratch).unwrap();
    responder.receive(case.first, &mut scratch).unwrap();
    initiator.receive(case.second, &mut scratch).unwrap();
    responder.receive(case.third, &mut scratch).unwrap();
    (initiator, responder)
}

#[test]
fn handshake_messages_match_the_oracle_transcript() {
    for case in HANDSHAKES {
        let (mut initiator, mut responder) = pair(case);
        assert_eq!(initiator.static_public(), case.initiator_static_public);
        assert_eq!(responder.static_public(), case.responder_static_public);
        let mut first = Vec::new();
        initiator.start(&mut first).unwrap();
        assert_eq!(first.as_slice(), case.first);
        let mut second = Vec::new();
        assert_eq!(responder.receive(&first, &mut second), Ok(Step { consumed: first.len(), complete: false }));
        assert_eq!(second.as_slice(), case.second);
        assert_eq!(responder.remote_static(), None);
        let mut third = Vec::new();
        assert_eq!(initiator.receive(&second, &mut third), Ok(Step { consumed: second.len(), complete: true }));
        assert_eq!(third.as_slice(), case.third);
        let mut nothing = Vec::new();
        assert_eq!(responder.receive(&third, &mut nothing), Ok(Step { consumed: third.len(), complete: true }));
        assert!(nothing.is_empty());
        assert_eq!(initiator.remote_static(), Some(case.responder_static_public));
        assert_eq!(responder.remote_static(), Some(case.initiator_static_public));
        assert_eq!(initiator.remote_payload(), case.responder_payload);
        assert_eq!(responder.remote_payload(), case.initiator_payload);
        assert_eq!(initiator.handshake_hash(), case.handshake_hash);
        assert_eq!(responder.handshake_hash(), case.handshake_hash);
    }
}

#[test]
fn transport_frames_match_the_oracle_in_both_directions() {
    for case in HANDSHAKES {
        let (initiator, responder) = complete(case);
        let mut initiator = initiator.into_transport().unwrap();
        let mut responder = responder.into_transport().unwrap();
        for message in case.to_responder {
            let mut sealed = Vec::new();
            initiator.seal(message.0, &mut sealed).unwrap();
            assert_eq!(sealed.as_slice(), message.1);
            assert_eq!(sealed.len(), Transport::sealed_len(message.0.len()));
            let mut opened = Vec::new();
            assert_eq!(responder.open(&sealed, &mut opened), Ok(sealed.len()));
            assert_eq!(opened.as_slice(), message.0);
        }
        let mut stream = Vec::new();
        let mut expected = Vec::new();
        for message in case.to_initiator {
            let before = stream.len();
            responder.seal(message.0, &mut stream).unwrap();
            assert_eq!(&stream[before..], message.1);
            expected.extend_from_slice(message.0);
        }
        let mut opened = Vec::new();
        let mut held: Vec<u8> = Vec::new();
        for byte in &stream {
            held.push(*byte);
            let consumed = initiator.open(&held, &mut opened).unwrap();
            held = held.split_off(consumed);
        }
        assert!(held.is_empty());
        assert_eq!(opened, expected);
    }
}

#[test]
fn transport_built_from_oracle_keys_interoperates() {
    let case = &HANDSHAKES[0];
    let mut sender = Transport::from_keys(case.to_responder_key, case.to_initiator_key);
    let mut sealed = Vec::new();
    sender.seal(case.to_responder[3].0, &mut sealed).unwrap();
    let (_, responder) = complete(case);
    let mut receiver = responder.into_transport().unwrap();
    let mut opened = Vec::new();
    assert_eq!(receiver.open(&sealed, &mut opened), Ok(sealed.len()));
    assert_eq!(opened.as_slice(), case.to_responder[3].0);
}

#[test]
fn partial_handshake_frames_consume_nothing() {
    let case = &HANDSHAKES[1];
    let (mut initiator, mut responder) = pair(case);
    let mut out = Vec::new();
    initiator.start(&mut out).unwrap();
    for cut in 0..case.first.len() {
        assert_eq!(responder.receive(&case.first[0..cut], &mut out), Ok(Step { consumed: 0, complete: false }));
    }
    let mut joined = Vec::new();
    joined.extend_from_slice(case.first);
    joined.extend_from_slice(&case.third[0..case.third.len() - 1]);
    out.clear();
    assert_eq!(responder.receive(&joined, &mut out), Ok(Step { consumed: case.first.len(), complete: false }));
    assert_eq!(out.as_slice(), case.second);
    for cut in [0usize, 1, 2, 50, case.second.len() - 1] {
        assert_eq!(initiator.receive(&case.second[0..cut], &mut out), Ok(Step { consumed: 0, complete: false }));
    }
    let mut with_tail = Vec::new();
    with_tail.extend_from_slice(case.second);
    with_tail.extend_from_slice(&[0, 16, 1, 2, 3]);
    assert_eq!(initiator.receive(&with_tail, &mut out), Ok(Step { consumed: case.second.len(), complete: true }));
    assert_eq!(initiator.receive(&with_tail, &mut out), Err(Error::WrongState));
}

#[test]
fn every_tampered_byte_of_the_second_and_third_message_is_rejected() {
    let case = &HANDSHAKES[2];
    for position in 2..case.second.len() {
        let (mut initiator, _) = pair(case);
        let mut out = Vec::new();
        initiator.start(&mut out).unwrap();
        let mut tampered = Vec::new();
        tampered.extend_from_slice(case.second);
        tampered[position] ^= 0x01;
        let result = initiator.receive(&tampered, &mut out);
        assert!(result == Err(Error::DecryptionFailed) || result == Err(Error::InvalidPublicKey));
        assert_eq!(initiator.receive(case.second, &mut out), Err(Error::Failed));
        assert!(initiator.into_transport().is_err());
    }
    for position in 2..case.third.len() {
        let (_, mut responder) = pair(case);
        let mut out = Vec::new();
        responder.receive(case.first, &mut out).unwrap();
        let mut tampered = Vec::new();
        tampered.extend_from_slice(case.third);
        tampered[position] ^= 0x80;
        assert_eq!(responder.receive(&tampered, &mut out), Err(Error::DecryptionFailed));
    }
    let (_, mut responder) = pair(case);
    let mut out = Vec::new();
    let mut tampered = Vec::new();
    tampered.extend_from_slice(case.first);
    tampered[5] ^= 0x01;
    responder.receive(&tampered, &mut out).unwrap();
    assert_eq!(responder.receive(case.third, &mut out), Err(Error::DecryptionFailed));
}

#[test]
fn degenerate_and_short_messages_are_rejected() {
    let case = &HANDSHAKES[0];
    let (_, mut responder) = pair(case);
    let mut out = Vec::new();
    let mut zero_key = vec![0u8, 32];
    zero_key.extend_from_slice(&[0u8; 32]);
    assert_eq!(responder.receive(&zero_key, &mut out), Err(Error::InvalidPublicKey));
    assert!(out.is_empty());

    let (_, mut responder) = pair(case);
    assert_eq!(responder.receive(&[0, 31, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], &mut out), Err(Error::MessageTooShort));

    let (mut initiator, _) = pair(case);
    initiator.start(&mut out).unwrap();
    let mut short = vec![0u8, 95];
    short.extend_from_slice(&case.second[2..97]);
    assert_eq!(initiator.receive(&short, &mut out), Err(Error::MessageTooShort));

    let (mut initiator, mut responder) = pair(case);
    assert_eq!(initiator.receive(case.second, &mut out), Err(Error::WrongState));
    assert_eq!(responder.start(&mut out), Err(Error::WrongState));
    assert!(responder.into_transport().is_err());

    let key = [7u8; 32];
    assert!(Handshake::initiator(&key, &key, &vec![0u8; MAX_INITIATOR_PAYLOAD_BYTES]).is_ok());
    assert_eq!(Handshake::initiator(&key, &key, &vec![0u8; MAX_INITIATOR_PAYLOAD_BYTES + 1]).err(), Some(Error::PayloadTooLarge));
    assert_eq!(Handshake::responder(&key, &key, &vec![0u8; MAX_RESPONDER_PAYLOAD_BYTES + 1]).err(), Some(Error::PayloadTooLarge));
}

#[test]
fn largest_payloads_fit_one_frame_and_complete() {
    let initiator_payload = vec![0xa5u8; MAX_INITIATOR_PAYLOAD_BYTES];
    let responder_payload = vec![0x5au8; MAX_RESPONDER_PAYLOAD_BYTES];
    let mut initiator = Handshake::initiator(&[1u8; 32], &[2u8; 32], &initiator_payload).unwrap();
    let mut responder = Handshake::responder(&[3u8; 32], &[4u8; 32], &responder_payload).unwrap();
    let mut first = Vec::new();
    let mut second = Vec::new();
    let mut third = Vec::new();
    let mut nothing = Vec::new();
    initiator.start(&mut first).unwrap();
    responder.receive(&first, &mut second).unwrap();
    assert_eq!(second.len(), 2 + 65535);
    initiator.receive(&second, &mut third).unwrap();
    assert_eq!(third.len(), 2 + 65535);
    assert_eq!(responder.receive(&third, &mut nothing), Ok(Step { consumed: third.len(), complete: true }));
    assert_eq!(responder.remote_payload(), initiator_payload.as_slice());
    assert_eq!(initiator.remote_payload(), responder_payload.as_slice());
}

#[test]
fn transport_splits_large_writes_and_rejects_forgery_replay_and_reordering() {
    let case = &HANDSHAKES[3];
    let (initiator, responder) = complete(case);
    let mut sender = initiator.into_transport().unwrap();
    let mut receiver = responder.into_transport().unwrap();
    let mut large = Vec::new();
    for index in 0..(2 * MAX_PLAINTEXT_BYTES + 5) {
        large.push((index % 253) as u8);
    }
    let mut sealed = Vec::new();
    sender.seal(&large, &mut sealed).unwrap();
    assert_eq!(sealed.len(), Transport::sealed_len(large.len()));
    assert_eq!(&sealed[0..2], &[0xff, 0xff]);
    assert_eq!(sealed.len(), large.len() + 3 * 18);
    let mut opened = Vec::new();
    assert_eq!(receiver.open(&sealed, &mut opened), Ok(sealed.len()));
    assert_eq!(opened, large);
    assert_eq!(Transport::sealed_len(MAX_PLAINTEXT_BYTES), MAX_PLAINTEXT_BYTES + 18);
    assert_eq!(Transport::sealed_len(0), 18);

    let mut one = Vec::new();
    sender.seal(b"one", &mut one).unwrap();
    let mut two = Vec::new();
    sender.seal(b"two", &mut two).unwrap();
    let (_, replay_responder) = complete(case);
    let mut reordered = replay_responder.into_transport().unwrap();
    let mut sink = Vec::new();
    assert_eq!(reordered.open(&two, &mut sink), Err(Error::DecryptionFailed));
    assert_eq!(reordered.open(&one, &mut sink), Err(Error::Failed));
    assert!(sink.is_empty());

    assert_eq!(receiver.open(&one, &mut sink), Ok(one.len()));
    let mut replayed = receiver;
    assert_eq!(replayed.open(&one, &mut sink), Err(Error::DecryptionFailed));

    let (_, short_responder) = complete(case);
    let mut short = short_responder.into_transport().unwrap();
    assert_eq!(short.open(&[0, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &mut sink), Err(Error::MessageTooShort));
}

#[test]
fn handshake_payloads_match_the_oracle_encoding() {
    for case in PAYLOADS {
        let view = decode_handshake_payload(case.0).unwrap();
        assert_eq!(view.identity_key.of(case.0), case.1);
        assert_eq!(view.identity_sig.of(case.0), case.2);
        assert_eq!(view.stream_muxers.len(), case.3.len());
        for index in 0..case.3.len() {
            assert_eq!(view.stream_muxers[index].of(case.0), case.3[index]);
        }
        if case.3.is_empty() {
            let mut encoded = Vec::new();
            encode_handshake_payload(case.1, case.2, &mut encoded);
            assert_eq!(encoded.as_slice(), case.0);
        }
        assert_eq!(decode_handshake_payload(&case.0[0..case.1.len() + 3]), Err(Error::InvalidPayload));
        assert_eq!(decode_handshake_payload(&case.0[0..case.1.len() + 2]), Err(Error::InvalidPayload));
    }
    assert_eq!(decode_handshake_payload(&[]), Err(Error::InvalidPayload));
    assert_eq!(static_key_signing_message(&SIGNING_STATIC_PUBLIC).as_slice(), SIGNING_MESSAGE);
    assert_eq!(static_key_signing_digest(&SIGNING_STATIC_PUBLIC), SIGNING_DIGEST);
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
    let mut index = 0;
    while index < crate::vectors::IDENTITY_CASES.len() {
        let (secret, static_public, key, expected) = crate::vectors::IDENTITY_CASES[index];
        let mut payload = Vec::new();
        assert!(crate::encode_identity_payload(&secret, &static_public, &mut payload).is_ok());
        assert!(payload.as_slice() == expected);
        let peer = match crate::verify_identity_payload(expected, &static_public) {
            Ok(value) => value,
            Err(_) => panic!("identity rejected"),
        };
        assert!(peer.as_bytes() == multiaddr::PeerId::from_public_key_protobuf(key).as_bytes());
        let mut other_static = static_public;
        other_static[index % 32] ^= 1;
        assert!(crate::verify_identity_payload(expected, &other_static).is_err());
        let mut position = 0;
        while position < expected.len() {
            let mut corrupted = Vec::new();
            corrupted.extend_from_slice(expected);
            corrupted[position] ^= 0x10;
            if let Ok(other) = crate::verify_identity_payload(&corrupted, &static_public) {
                assert!(other.as_bytes() == peer.as_bytes());
            }
            position += 1;
        }
        index += 1;
    }
}
