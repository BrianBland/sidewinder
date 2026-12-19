use crate::vectors::MESSAGES;
use crate::{decode_identify, encode_identify, encode_identify_frame, ping_echo, ping_matches, Error, Identify, MAX_IDENTIFY_MESSAGE_BYTES};
use protobuf::Span;

fn optional<'a>(span: Option<Span>, input: &'a [u8]) -> &'a [u8] {
    match span {
        Some(span) => span.of(input),
        None => &[],
    }
}

#[test]
fn identify_messages_match_the_oracle() {
    for case in MESSAGES {
        let view = decode_identify(case.0).unwrap();
        assert_eq!(optional(view.public_key, case.0), case.1);
        assert_eq!(view.listen_addresses.len(), case.2.len());
        for index in 0..case.2.len() {
            assert_eq!(view.listen_addresses[index].of(case.0), case.2[index]);
        }
        assert_eq!(view.protocols.len(), case.3.len());
        for index in 0..case.3.len() {
            assert_eq!(view.protocols[index].of(case.0), case.3[index]);
        }
        assert_eq!(optional(view.observed_address, case.0), case.4);
        assert_eq!(optional(view.protocol_version, case.0), case.5);
        assert_eq!(optional(view.agent_version, case.0), case.6);
        assert_eq!(optional(view.signed_peer_record, case.0), case.7);
        if !case.8 && case.7.is_empty() {
            let message = Identify {
                public_key: case.1,
                listen_addresses: case.2,
                protocols: case.3,
                observed_address: case.4,
                protocol_version: case.5,
                agent_version: case.6,
            };
            let mut encoded = Vec::new();
            encode_identify(&message, &mut encoded);
            assert_eq!(encoded.as_slice(), case.0);
            let mut framed = Vec::new();
            encode_identify_frame(&message, &mut framed).unwrap();
            let span = protobuf::read_frame(&framed, 0, MAX_IDENTIFY_MESSAGE_BYTES).unwrap().unwrap();
            assert_eq!(span.of(&framed), case.0);
            assert_eq!(span.end, framed.len());
        }
    }
}

#[test]
fn malformed_and_oversized_identify_messages_are_rejected() {
    let sample = MESSAGES[0].0;
    assert_eq!(decode_identify(&sample[0..sample.len() - 1]), Err(Error::Malformed));
    assert_eq!(decode_identify(&sample[0..1]), Err(Error::Malformed));
    let oversized = vec![0u8; MAX_IDENTIFY_MESSAGE_BYTES + 1];
    assert_eq!(decode_identify(&oversized), Err(Error::TooLarge));
    let large_agent = vec![b'a'; MAX_IDENTIFY_MESSAGE_BYTES];
    let message =
        Identify { public_key: &[], listen_addresses: &[], protocols: &[], observed_address: &[], protocol_version: &[], agent_version: &large_agent };
    let mut out = Vec::new();
    assert_eq!(encode_identify_frame(&message, &mut out), Err(Error::TooLarge));
    assert!(out.is_empty());
}

#[test]
fn ping_echoes_whole_payloads_only() {
    let mut payload = [0u8; 32];
    for index in 0..32 {
        payload[index] = (index * 9 + 1) as u8;
    }
    let mut stream = Vec::new();
    stream.extend_from_slice(&payload);
    stream.extend_from_slice(&payload[0..31]);
    let mut echoed = Vec::new();
    assert_eq!(ping_echo(&stream, &mut echoed), 32);
    assert_eq!(echoed.as_slice(), payload.as_slice());
    assert_eq!(ping_echo(&stream[32..], &mut echoed), 0);
    assert_eq!(ping_matches(&payload, &echoed), Some(true));
    assert_eq!(ping_matches(&payload, &echoed[0..31]), None);
    echoed[31] ^= 1;
    assert_eq!(ping_matches(&payload, &echoed), Some(false));
}
