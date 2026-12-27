use crate::handshake::{self, Random, Secrets};
use crate::mac::KeccakState;
use crate::p2p::{self, Capability, LocalCapability, Session};
use crate::vectors::*;
use crate::{ecies, frame, Error, FrameCodec};

fn hex_digit(digit: u8) -> u8 {
    if digit >= b'0' && digit <= b'9' {
        digit - b'0'
    } else if digit >= b'a' && digit <= b'f' {
        digit - b'a' + 10
    } else {
        panic!("vector holds a character that is not a lowercase hex digit");
    }
}

fn unhex(text: &str) -> Vec<u8> {
    unhex_bytes(text.as_bytes())
}

fn unhex_bytes(digits: &[u8]) -> Vec<u8> {
    assert!(digits.len() % 2 == 0);
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    let mut index = 0;
    while index < digits.len() {
        bytes.push(hex_digit(digits[index]) * 16 + hex_digit(digits[index + 1]));
        index += 2;
    }
    bytes
}

fn unhex16(text: &str) -> [u8; 16] {
    let mut fixed = [0u8; 16];
    fixed.copy_from_slice(unhex(text).as_slice());
    fixed
}

fn unhex32(text: &str) -> [u8; 32] {
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(unhex(text).as_slice());
    fixed
}

fn unhex64(text: &str) -> [u8; 64] {
    let mut fixed = [0u8; 64];
    fixed.copy_from_slice(unhex(text).as_slice());
    fixed
}

fn key_of(secret: &str) -> [u8; 64] {
    secp256k1::public_key(&unhex32(secret)).unwrap()
}

fn error_name(error: Error) -> &'static str {
    match error {
        Error::NeedMore(_) => "NeedMore",
        Error::InvalidKey => "InvalidKey",
        Error::InvalidSecret => "InvalidSecret",
        Error::MacMismatch => "MacMismatch",
        Error::MalformedCiphertext => "MalformedCiphertext",
        Error::Rlp(_) => "Rlp",
        Error::MissingField => "MissingField",
        Error::InvalidSignature => "InvalidSignature",
        Error::EphemeralKeyMismatch => "EphemeralKeyMismatch",
        Error::FrameTooLarge => "FrameTooLarge",
        Error::InvalidFrameHeader => "InvalidFrameHeader",
        Error::InvalidMessageId => "InvalidMessageId",
        Error::Snappy(_) => "Snappy",
        Error::MessageTooLarge => "MessageTooLarge",
        Error::InvalidDisconnect => "InvalidDisconnect",
    }
}

fn pattern(length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(length);
    let mut index = 0;
    while index < length {
        bytes.push((index * 31 + 7) as u8);
        index += 1;
    }
    bytes
}

fn read_frame(codec: &mut FrameCodec, wire: &[u8]) -> Result<Vec<u8>, Error> {
    let mut header = [0u8; 32];
    header.copy_from_slice(&wire[0..32]);
    let payload_len = codec.read_header(&mut header)?;
    let mut body = Vec::new();
    body.extend_from_slice(&wire[32..]);
    codec.read_body(body.as_mut_slice(), payload_len)?;
    body.truncate(payload_len);
    Ok(body)
}

#[test]
fn keccak_state_digests_every_prefix_without_disturbing_the_stream() {
    let mut index = 0;
    while index < KECCAK_PREFIXES.len() {
        let (data, cuts, digests) = KECCAK_PREFIXES[index];
        let bytes = unhex(data);
        let mut state = KeccakState::new();
        let mut absorbed = 0;
        let mut cut = 0;
        while cut < cuts.len() {
            state.update(&bytes.as_slice()[absorbed..cuts[cut]]);
            absorbed = cuts[cut];
            assert!(state.digest() == unhex32(digests[cut]));
            assert!(state.digest() == unhex32(digests[cut]));
            cut += 1;
        }
        state.update(&bytes.as_slice()[absorbed..]);
        assert!(state.digest() == unhex32(digests[cuts.len()]));
        assert!(state.digest() == keccak::keccak256(bytes.as_slice()));
        index += 1;
    }
}

#[test]
fn ecies_matches_the_python_oracle_in_both_directions() {
    let mut index = 0;
    while index < ECIES.len() {
        let (secret, ephemeral, iv, plaintext, shared, message) = ECIES[index];
        let mut sealed = Vec::new();
        let plain = unhex(plaintext);
        let mac_data = unhex(shared);
        assert!(ecies::encrypt(&key_of(secret), &unhex32(ephemeral), &unhex16(iv), plain.as_slice(), mac_data.as_slice(), &mut sealed).is_ok());
        assert!(sealed == unhex(message));
        let mut opened = Vec::new();
        assert!(ecies::decrypt(&unhex32(secret), sealed.as_slice(), mac_data.as_slice(), &mut opened).is_ok());
        assert!(opened == plain);
        let mut position = 0;
        while position < sealed.len() {
            let mut mutated = sealed.clone();
            mutated[position] ^= 4;
            let mut garbage = Vec::new();
            assert!(ecies::decrypt(&unhex32(secret), mutated.as_slice(), mac_data.as_slice(), &mut garbage).is_err());
            position += 7;
        }
        let mut garbage = Vec::new();
        assert!(ecies::decrypt(&unhex32(secret), sealed.as_slice(), b"x", &mut garbage) == Err(Error::MacMismatch));
        assert!(ecies::decrypt(&unhex32(secret), &sealed.as_slice()[0..sealed.len() - 1], mac_data.as_slice(), &mut garbage).is_err());
        index += 1;
    }
}

fn auth_error(secret: &[u8; 32], wire: &[u8]) -> Option<Error> {
    match handshake::read_auth(secret, wire) {
        Ok(_) => None,
        Err(error) => Some(error),
    }
}

#[test]
fn eip8_auth_vectors_are_read_by_the_recipient() {
    let secret = unhex32(EIP8_STATIC_KEY_B);
    let cases = [(EIP8_AUTH_LEGACY, true, 4u64), (EIP8_AUTH_EIP8, false, 4u64), (EIP8_AUTH_EIP8_EXTRA, false, EIP8_AUTH_EXTRA_VERSION)];
    let mut index = 0;
    while index < cases.len() {
        let (wire, legacy, version) = cases[index];
        let bytes = unhex(wire);
        let auth = handshake::read_auth(&secret, bytes.as_slice()).unwrap();
        assert!(auth.remote_key == key_of(EIP8_STATIC_KEY_A));
        assert!(auth.remote_ephemeral_key == key_of(EIP8_EPHEMERAL_KEY_A));
        assert!(auth.remote_nonce == unhex32(EIP8_NONCE_A));
        assert!(auth.version == version);
        assert!(auth.legacy == legacy);
        assert!(auth.wire_len == bytes.len());
        let wrong_recipient = auth_error(&unhex32(EIP8_STATIC_KEY_A), bytes.as_slice());
        if legacy {
            assert!(wrong_recipient == Some(Error::NeedMore(handshake::eip8_packet_len(bytes.as_slice()))));
        } else {
            assert!(wrong_recipient == Some(Error::MacMismatch));
        }
        index += 1;
    }
    assert!(EIP8_AUTH_EXTRA_VERSION != 4);
}

#[test]
fn eip8_ack_vectors_are_read_by_the_initiator() {
    let secret = unhex32(EIP8_STATIC_KEY_A);
    let cases = [(EIP8_ACK_LEGACY, true, 4u64), (EIP8_ACK_EIP8, false, 4u64), (EIP8_ACK_EIP8_EXTRA, false, EIP8_ACK_EXTRA_VERSION)];
    let mut index = 0;
    while index < cases.len() {
        let (wire, legacy, version) = cases[index];
        let bytes = unhex(wire);
        let ack = handshake::read_ack(&secret, bytes.as_slice()).unwrap();
        assert!(ack.remote_ephemeral_key == key_of(EIP8_EPHEMERAL_KEY_B));
        assert!(ack.remote_nonce == unhex32(EIP8_NONCE_B));
        assert!(ack.version == version);
        assert!(ack.legacy == legacy);
        assert!(ack.wire_len == bytes.len());
        index += 1;
    }
}

#[test]
fn eip8_secrets_and_ingress_mac_match_the_specification() {
    let auth = unhex(EIP8_AUTH_EIP8);
    let ack = unhex(EIP8_ACK_EIP8);
    let secrets = handshake::derive_secrets(
        false,
        &unhex32(EIP8_EPHEMERAL_KEY_B),
        &key_of(EIP8_EPHEMERAL_KEY_A),
        &unhex32(EIP8_NONCE_A),
        &unhex32(EIP8_NONCE_B),
        auth.as_slice(),
        ack.as_slice(),
    );
    let secrets = match secrets {
        Ok(secrets) => secrets,
        Err(_) => panic!("secret derivation failed"),
    };
    assert!(secrets.aes_secret == unhex32(EIP8_AES_SECRET));
    assert!(secrets.mac_secret == unhex32(EIP8_MAC_SECRET));
    let mut ingress = secrets.ingress_mac;
    ingress.update(b"foo");
    assert!(ingress.digest() == unhex32(EIP8_INGRESS_MAC_FOO));
    let mut egress = secrets.egress_mac;
    egress.update(b"foo");
    assert!(egress.digest() != unhex32(EIP8_INGRESS_MAC_FOO));
}

fn random_of(ephemeral: &str, nonce: &str, ecies_secret: &str, iv: &str, padding: usize) -> Random {
    Random {
        ephemeral_secret: unhex32(ephemeral),
        nonce: unhex32(nonce),
        ecies_secret: unhex32(ecies_secret),
        ecies_iv: unhex16(iv),
        padding_len: padding,
    }
}

fn both_sides(case: usize) -> (Secrets, Secrets) {
    let (row, padding_a, padding_b) = HANDSHAKES[case];
    let random_a = random_of(row[2], row[4], row[6], row[7], padding_a);
    let random_b = random_of(row[3], row[5], row[8], row[9], padding_b);
    let mut auth = Vec::new();
    assert!(handshake::write_auth(&unhex32(row[0]), &key_of(row[1]), &random_a, &mut auth).is_ok());
    assert!(auth == unhex(row[10]));
    let seen = match handshake::read_auth(&unhex32(row[1]), auth.as_slice()) {
        Ok(seen) => seen,
        Err(_) => panic!("the responder could not read the auth packet"),
    };
    assert!(seen.remote_key == key_of(row[0]));
    assert!(seen.remote_ephemeral_key == key_of(row[2]));
    assert!(seen.remote_nonce == random_a.nonce);
    let mut ack = Vec::new();
    assert!(handshake::write_ack(&seen.remote_key, &random_b, &mut ack).is_ok());
    assert!(ack == unhex(row[11]));
    let answered = match handshake::read_ack(&unhex32(row[0]), ack.as_slice()) {
        Ok(answered) => answered,
        Err(_) => panic!("the initiator could not read the ack packet"),
    };
    assert!(answered.remote_ephemeral_key == key_of(row[3]));
    assert!(answered.remote_nonce == random_b.nonce);
    let initiator = handshake::derive_secrets(
        true,
        &random_a.ephemeral_secret,
        &answered.remote_ephemeral_key,
        &random_a.nonce,
        &answered.remote_nonce,
        auth.as_slice(),
        ack.as_slice(),
    );
    let responder = handshake::derive_secrets(
        false,
        &random_b.ephemeral_secret,
        &seen.remote_ephemeral_key,
        &seen.remote_nonce,
        &random_b.nonce,
        auth.as_slice(),
        ack.as_slice(),
    );
    match (initiator, responder) {
        (Ok(initiator), Ok(responder)) => {
            assert!(initiator.aes_secret == unhex32(row[12]));
            assert!(initiator.mac_secret == unhex32(row[13]));
            assert!(responder.aes_secret == unhex32(row[12]));
            assert!(responder.mac_secret == unhex32(row[13]));
            (initiator, responder)
        }
        _ => panic!("secret derivation failed"),
    }
}

#[test]
fn handshakes_and_frames_match_the_python_oracle() {
    let mut case = 0;
    while case < HANDSHAKES.len() {
        let (initiator, responder) = both_sides(case);
        let mut initiator_codec = FrameCodec::new(&initiator);
        let mut responder_codec = FrameCodec::new(&responder);
        let mut index = 0;
        while index < FRAMES.len() {
            let (owner, from_initiator, payload_hex, patterned, expected) = FRAMES[index];
            if owner == case {
                let payload = if patterned > 0 { pattern(patterned) } else { unhex(payload_hex) };
                let mut wire = Vec::new();
                wire.push(0xee);
                let written = if from_initiator {
                    initiator_codec.write_frame(payload.as_slice(), &mut wire)
                } else {
                    responder_codec.write_frame(payload.as_slice(), &mut wire)
                };
                assert!(written.is_ok());
                assert!(wire[0] == 0xee);
                assert!(wire.len() == 1 + frame::frame_wire_len(payload.len()));
                if patterned > 0 {
                    assert!(keccak::keccak256(&wire.as_slice()[1..]) == unhex32(expected));
                } else {
                    assert!(&wire.as_slice()[1..] == unhex(expected).as_slice());
                }
                let read = if from_initiator {
                    read_frame(&mut responder_codec, &wire.as_slice()[1..])
                } else {
                    read_frame(&mut initiator_codec, &wire.as_slice()[1..])
                };
                assert!(read == Ok(payload));
            }
            index += 1;
        }
        case += 1;
    }
}

#[test]
fn tampered_or_replayed_frames_fail_authentication() {
    let (initiator, responder) = both_sides(0);
    let mut writer = FrameCodec::new(&initiator);
    let mut wire = Vec::new();
    assert!(writer.write_frame(b"\x10hello frame", &mut wire).is_ok());
    let mut position = 0;
    while position < wire.len() {
        let mut reader = FrameCodec::new(&responder);
        let mut mutated = wire.clone();
        mutated[position] ^= 0x20;
        assert!(read_frame(&mut reader, mutated.as_slice()) == Err(Error::MacMismatch));
        position += 1;
    }
    let mut reader = FrameCodec::new(&responder);
    assert!(read_frame(&mut reader, wire.as_slice()).is_ok());
    assert!(read_frame(&mut reader, wire.as_slice()) == Err(Error::MacMismatch));
    let mut wrong_direction = FrameCodec::new(&initiator);
    assert!(read_frame(&mut wrong_direction, wire.as_slice()) == Err(Error::MacMismatch));
    let mut short_reader = FrameCodec::new(&responder);
    let mut header = [0u8; 32];
    header.copy_from_slice(&wire.as_slice()[0..32]);
    let payload_len = short_reader.read_header(&mut header).unwrap();
    assert!(payload_len == 12);
    let mut body = Vec::new();
    body.extend_from_slice(&wire.as_slice()[32..wire.len() - 1]);
    assert!(short_reader.read_body(body.as_mut_slice(), payload_len) == Err(Error::NeedMore(32)));
    let mut empty = Vec::new();
    let mut empty_writer = FrameCodec::new(&initiator);
    assert!(empty_writer.write_frame(b"", &mut empty).is_ok());
    let mut empty_reader = FrameCodec::new(&responder);
    assert!(read_frame(&mut empty_reader, empty.as_slice()) == Err(Error::InvalidFrameHeader));
}

#[test]
fn lengths_and_frame_starts_that_no_caller_sends_are_answered_and_never_stop_the_process() {
    assert!(handshake::eip8_packet_len(&[]) == 2);
    assert!(handshake::eip8_packet_len(&[1]) == 2);
    assert!(handshake::eip8_packet_len(&[1, 2, 3]) == 260);
    assert!(frame::padded_len(usize::MAX) % 16 == 0);
    assert!(frame::body_wire_len(usize::MAX) == usize::MAX);
    assert!(frame::frame_wire_len(usize::MAX) == usize::MAX);
    assert!(frame::frame_wire_len(17) == 32 + 32 + 16);
    let secrets = Secrets { aes_secret: [1u8; 32], mac_secret: [2u8; 32], egress_mac: KeccakState::new(), ingress_mac: KeccakState::new() };
    let mut codec = FrameCodec::new(&secrets);
    let mut out = vec![0u8; 40];
    assert!(codec.finish_frame(&mut out, 41) == Err(Error::InvalidFrameHeader));
    assert!(codec.finish_frame(&mut out, 9) == Err(Error::InvalidFrameHeader));
    assert!(out.len() == 40);
    let mut body = [0u8; 48];
    assert!(codec.read_body(&mut body, usize::MAX) == Err(Error::FrameTooLarge));
}

#[test]
fn malformed_auth_packets_are_rejected_with_the_expected_reason() {
    let secret = unhex32(AUTH_REJECTED_SECRET);
    let mut index = 0;
    while index < AUTH_REJECTED.len() {
        let (expected, wire) = AUTH_REJECTED[index];
        let bytes = unhex(wire);
        match handshake::read_auth(&secret, bytes.as_slice()) {
            Ok(auth) => {
                assert!(expected == "Accepted");
                assert!(auth.remote_key == unhex64(AUTH_REJECTED_INITIATOR));
                assert!(auth.remote_ephemeral_key == unhex64(AUTH_REJECTED_EPHEMERAL));
                assert!(auth.wire_len == AUTH_REJECTED_WIRE_LEN || auth.wire_len == bytes.len());
            }
            Err(error) => assert!(error_name(error) == expected),
        }
        index += 1;
    }
    let good = unhex(AUTH_REJECTED[0].1);
    let mut length = 0;
    while length < good.len() {
        let wanted = if length < 2 { 2 } else { good.len() };
        assert!(auth_error(&secret, &good.as_slice()[0..length]) == Some(Error::NeedMore(wanted)));
        length += 1;
    }
}

#[test]
fn hello_matches_the_python_oracle_and_the_eip8_vector() {
    let mut index = 0;
    while index < HELLOS.len() {
        let (client, capabilities, port, key, expected) = HELLOS[index];
        let mut names: Vec<Vec<u8>> = Vec::new();
        let mut at = 0;
        while at < capabilities.len() {
            names.push(unhex(capabilities[at].0));
            at += 1;
        }
        let mut offered: Vec<Capability> = Vec::new();
        at = 0;
        while at < capabilities.len() {
            offered.push(Capability { name: names[at].as_slice(), version: capabilities[at].1 });
            at += 1;
        }
        let mut encoded = Vec::new();
        p2p::encode_hello(unhex(client).as_slice(), offered.as_slice(), port, &unhex64(key), &mut encoded);
        assert!(encoded == unhex(expected));
        let hello = match p2p::decode_hello(encoded.as_slice()) {
            Ok(hello) => hello,
            Err(_) => panic!("hello did not decode"),
        };
        assert!(hello.protocol_version == p2p::PROTOCOL_VERSION);
        assert!(hello.client_id == unhex(client).as_slice());
        assert!(hello.listen_port == port as u64);
        assert!(hello.node_key == unhex64(key));
        let mut cursor = hello.capabilities;
        at = 0;
        loop {
            match cursor.next() {
                Some(Ok(capability)) => {
                    assert!(capability == offered[at]);
                    at += 1;
                }
                Some(Err(_)) => panic!("capability did not decode"),
                None => break,
            }
        }
        assert!(at == offered.len());
        index += 1;
    }
    let raw = unhex(EIP8_HELLO_V22);
    let hello = match p2p::decode_hello(raw.as_slice()) {
        Ok(hello) => hello,
        Err(_) => panic!("the EIP-8 hello did not decode"),
    };
    assert!(hello.protocol_version == EIP8_HELLO_VERSION);
    assert!(hello.client_id == unhex(EIP8_HELLO_CLIENT).as_slice());
    assert!(hello.listen_port == EIP8_HELLO_PORT);
    assert!(hello.node_key == unhex64(EIP8_HELLO_NODE_KEY));
    let mut cursor = hello.capabilities;
    let mut at = 0;
    loop {
        match cursor.next() {
            Some(Ok(capability)) => {
                assert!(capability.name == unhex(EIP8_HELLO_CAPABILITIES[at].0).as_slice());
                assert!(capability.version == EIP8_HELLO_CAPABILITIES[at].1);
                at += 1;
            }
            Some(Err(_)) => panic!("capability did not decode"),
            None => break,
        }
    }
    assert!(at == EIP8_HELLO_CAPABILITIES.len());
    index = 0;
    while index < HELLOS_REJECTED.len() {
        let (expected, raw) = HELLOS_REJECTED[index];
        match p2p::decode_hello(unhex(raw).as_slice()) {
            Ok(_) => panic!("a malformed hello was accepted"),
            Err(error) => assert!(error_name(error) == expected),
        }
        index += 1;
    }
}

#[test]
fn disconnect_reasons_decode_in_both_wire_shapes() {
    let mut index = 0;
    while index < DISCONNECTS.len() {
        let (raw, reason) = DISCONNECTS[index];
        match p2p::decode_disconnect(unhex(raw).as_slice()) {
            Ok(found) => assert!(found as i32 == reason),
            Err(_) => assert!(reason == -1),
        }
        index += 1;
    }
    let mut encoded = Vec::new();
    p2p::encode_disconnect(p2p::DISCONNECT_TOO_MANY_PEERS, &mut encoded);
    assert!(encoded == unhex(DISCONNECTS[1].0));
}

#[test]
fn capability_negotiation_matches_the_python_model() {
    let mut index = 0;
    while index < NEGOTIATIONS.len() {
        let (local_rows, remote_rows, expected) = NEGOTIATIONS[index];
        let mut names: Vec<Vec<u8>> = Vec::new();
        let mut at = 0;
        while at < local_rows.len() {
            names.push(unhex(local_rows[at].0));
            at += 1;
        }
        let mut local: Vec<LocalCapability> = Vec::new();
        at = 0;
        while at < local_rows.len() {
            local.push(LocalCapability { name: names[at].as_slice(), version: local_rows[at].1, message_count: local_rows[at].2 });
            at += 1;
        }
        let mut remote_names: Vec<Vec<u8>> = Vec::new();
        at = 0;
        while at < remote_rows.len() {
            remote_names.push(unhex(remote_rows[at].0));
            at += 1;
        }
        let mut remote: Vec<Capability> = Vec::new();
        at = 0;
        while at < remote_rows.len() {
            remote.push(Capability { name: remote_names[at].as_slice(), version: remote_rows[at].1 });
            at += 1;
        }
        let mut hello = Vec::new();
        p2p::encode_hello(b"peer", remote.as_slice(), 0, &[1u8; 64], &mut hello);
        let decoded = match p2p::decode_hello(hello.as_slice()) {
            Ok(decoded) => decoded,
            Err(_) => panic!("hello did not decode"),
        };
        let mut shared = Vec::new();
        p2p::negotiate(local.as_slice(), decoded.capabilities, &mut shared);
        assert!(shared.len() == expected.len());
        at = 0;
        while at < expected.len() {
            let (local_index, version, offset, message_count) = expected[at];
            assert!(shared[at] == p2p::SharedCapability { local_index: local_index, version: version, offset: offset, message_count: message_count });
            assert!(p2p::route(shared.as_slice(), offset) == Some((at, 0)));
            assert!(p2p::route(shared.as_slice(), offset + message_count - 1) == Some((at, message_count - 1)));
            at += 1;
        }
        assert!(p2p::route(shared.as_slice(), 15).is_none());
        let mut end = 16;
        if expected.len() > 0 {
            end = expected[expected.len() - 1].2 + expected[expected.len() - 1].3;
        }
        assert!(p2p::route(shared.as_slice(), end).is_none());
        index += 1;
    }
}

fn fixed_secrets(swap: bool) -> Secrets {
    let mut seeded = KeccakState::new();
    seeded.update(unhex(SNAPPY_MAC_SEED).as_slice());
    let other = KeccakState::new();
    if swap {
        Secrets { aes_secret: unhex32(SNAPPY_AES_SECRET), mac_secret: unhex32(SNAPPY_MAC_SECRET), egress_mac: other, ingress_mac: seeded }
    } else {
        Secrets { aes_secret: unhex32(SNAPPY_AES_SECRET), mac_secret: unhex32(SNAPPY_MAC_SECRET), egress_mac: seeded, ingress_mac: other }
    }
}

fn read_message(session: &mut Session, wire: &[u8], data: &mut Vec<u8>) -> Result<u64, Error> {
    let mut header = [0u8; 32];
    header.copy_from_slice(&wire[0..32]);
    let payload_len = session.read_header(&mut header)?;
    let mut body = Vec::new();
    body.extend_from_slice(&wire[32..]);
    session.read_body(body.as_mut_slice(), payload_len, data)
}

#[test]
fn compressed_messages_from_the_python_oracle_are_read_and_round_trip() {
    let mut reader = Session::new(&fixed_secrets(true));
    reader.enable_compression();
    let mut writer = Session::new(&fixed_secrets(false));
    writer.enable_compression();
    let mut echo_reader = Session::new(&fixed_secrets(true));
    echo_reader.enable_compression();
    let mut index = 0;
    while index < SNAPPY_FRAMES.len() {
        let (message_id, data, wire) = SNAPPY_FRAMES[index];
        let mut found = Vec::new();
        assert!(read_message(&mut reader, unhex_bytes(wire).as_slice(), &mut found) == Ok(message_id));
        assert!(found == unhex_bytes(data));
        let mut rewritten = Vec::new();
        assert!(writer.write_message(message_id, found.as_slice(), &mut rewritten).is_ok());
        let mut echoed = Vec::new();
        assert!(read_message(&mut echo_reader, rewritten.as_slice(), &mut echoed) == Ok(message_id));
        assert!(echoed == found);
        index += 1;
    }
    let mut out = Vec::new();
    assert!(writer.write_message(0x80, b"", &mut out) == Err(Error::InvalidMessageId));
    assert!(out.len() == 0);
}

#[test]
fn uncompressed_hello_then_compressed_traffic_and_corrupt_snappy() {
    let (initiator, responder) = both_sides(1);
    let mut alice = Session::new(&initiator);
    let mut bob = Session::new(&responder);
    let mut hello = Vec::new();
    p2p::encode_hello(b"sidewinder", &[Capability { name: b"eth", version: 69 }], 0, &[2u8; 64], &mut hello);
    let mut wire = Vec::new();
    assert!(alice.write_message(p2p::HELLO, hello.as_slice(), &mut wire).is_ok());
    let mut data = Vec::new();
    assert!(read_message(&mut bob, wire.as_slice(), &mut data) == Ok(p2p::HELLO));
    assert!(data == hello);
    alice.enable_compression();
    wire.clear();
    assert!(alice.write_message(p2p::PING, &[0xc0], &mut wire).is_ok());
    assert!(read_message(&mut bob, wire.as_slice(), &mut data) == Ok(p2p::PING));
    assert!(data.as_slice() != &[0xc0u8]);
    bob.enable_compression();
    wire.clear();
    let big = pattern(100_000);
    assert!(alice.write_message(0x20, big.as_slice(), &mut wire).is_ok());
    assert!(read_message(&mut bob, wire.as_slice(), &mut data) == Ok(0x20));
    assert!(data == big);
    let mut raw = FrameCodec::new(&responder);
    let mut bad = Vec::new();
    assert!(raw.write_frame(&[0x10, 0xff, 0xff, 0xff, 0xff, 0x7f], &mut bad).is_ok());
    let mut alice_reader = Session::new(&initiator);
    alice_reader.enable_compression();
    assert!(error_name(read_message(&mut alice_reader, bad.as_slice(), &mut data).unwrap_err()) == "Snappy");
    let mut bad_id = Vec::new();
    assert!(raw.write_frame(&[0x81, 0x80], &mut bad_id).is_ok());
    assert!(read_message(&mut alice_reader, bad_id.as_slice(), &mut data) == Err(Error::InvalidMessageId));
}

#[test]
fn a_small_message_cannot_claim_a_large_size_and_packed_bytes_go_out_as_they_are() {
    let (initiator, responder) = both_sides(1);
    let mut alice = Session::new(&initiator);
    let mut bob = Session::new(&responder);
    alice.enable_compression();
    bob.enable_compression();
    let mut raw = FrameCodec::new(&initiator);
    let mut bomb = Vec::new();
    assert!(raw.write_frame(&[0x10, 0x80, 0x80, 0x40, 0x00, 0x61, 0xfe, 0x01, 0x00, 0xfe, 0x01, 0x00], &mut bomb).is_ok());
    let mut data = Vec::new();
    assert!(read_message(&mut bob, bomb.as_slice(), &mut data) == Err(Error::Snappy(snappy::SnappyError::TooLarge)));
    assert!(data.capacity() < 4096);
    let mut bob = Session::new(&responder);
    bob.enable_compression();
    let zeros = vec![0u8; 100_000];
    let mut tight = Vec::new();
    snappy::compress(zeros.as_slice(), &mut tight).unwrap();
    assert!(tight.len() * p2p::MOST_GROWTH >= zeros.len());
    let mut wire = Vec::new();
    assert!(alice.write_packed(0x21, tight.as_slice(), &mut wire).is_ok());
    assert!(read_message(&mut bob, wire.as_slice(), &mut data) == Ok(0x21));
    assert!(data == zeros);
    let mut twin = Session::new(&initiator);
    twin.enable_compression();
    let mut same = Vec::new();
    assert!(twin.write_message(0x21, zeros.as_slice(), &mut same).is_ok());
    assert!(same == wire);
    let before = wire.len();
    assert!(alice.write_packed(0x80, tight.as_slice(), &mut wire) == Err(Error::InvalidMessageId));
    assert!(alice.write_packed(0x21, &[0xff, 0xff, 0xff, 0xff, 0x0f, 0x00], &mut wire) == Err(Error::MessageTooLarge));
    assert!(alice.write_packed(0x21, &[0x80], &mut wire) == Err(Error::Snappy(snappy::SnappyError::TruncatedLength)));
    assert!(wire.len() == before);
    let mut plain = Session::new(&initiator);
    let mut plain_reader = Session::new(&responder);
    let mut open = Vec::new();
    assert!(plain.write_packed(0x05, tight.as_slice(), &mut open).is_ok());
    assert!(read_message(&mut plain_reader, open.as_slice(), &mut data) == Ok(0x05));
    assert!(data == zeros);
}
