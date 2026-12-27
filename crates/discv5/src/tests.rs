use crate::contact::Contact;
use crate::endpoint::{Endpoint, Ip};
use crate::enr::Enr;
use crate::entropy::Entropy;
use crate::handshake;
use crate::keys;
use crate::lookup::{Lookup, LOOKUP_RESULT_SIZE};
use crate::message::{Message, RequestId};
use crate::packet::{self, PacketError, PacketKind, ProtocolIdentity, BASE_V0, DISCV5};
use crate::service::{lookup_distances, Config, Discv5, Event};
use crate::table::{InsertOutcome, RoutingTable, BUCKET_SIZE, MAX_REPLACEMENTS};
use crate::util::{bytes_equal, closer, log_distance};
use crate::vectors::*;
use aesgcm::Aes128Gcm;

fn identity_of(protocol_id: [u8; 6]) -> ProtocolIdentity {
    ProtocolIdentity { protocol_id: protocol_id, version: [0, 1] }
}

fn id_of_secret(secret: &[u8; 32]) -> [u8; 32] {
    keys::node_id(&secp256k1::public_key(secret).unwrap())
}

#[test]
fn ecdh_yields_the_compressed_shared_point() {
    let mut index: usize = 0;
    while index < ECDH_CASES.len() {
        let (secret, public, shared) = ECDH_CASES[index];
        assert!(keys::ecdh_compressed(&secret, &public) == Some(shared));
        index += 1;
    }
}

#[test]
fn compressed_keys_round_trip_and_invalid_ones_are_rejected() {
    let mut index: usize = 0;
    while index < DECOMPRESS_CASES.len() {
        let (compressed, full) = DECOMPRESS_CASES[index];
        assert!(keys::decompress(&compressed) == Some(full));
        assert!(keys::compress(&full) == Some(compressed));
        index += 1;
    }
    index = 0;
    while index < INVALID_COMPRESSED.len() {
        assert!(keys::decompress(&INVALID_COMPRESSED[index]) == None);
        index += 1;
    }
}

#[test]
fn session_keys_match_reference_derivation() {
    let mut index: usize = 0;
    while index < KEY_DERIVATION_CASES.len() {
        let (secret, public, initiator_id, recipient_id, challenge, initiator_key, recipient_key) =
            KEY_DERIVATION_CASES[index];
        let shared = keys::ecdh_compressed(&secret, &public).unwrap();
        let derived = handshake::derive_keys(&shared, challenge, &initiator_id, &recipient_id).unwrap();
        assert!(derived.initiator_key == initiator_key);
        assert!(derived.recipient_key == recipient_key);
        let swapped = handshake::derive_keys(&shared, challenge, &recipient_id, &initiator_id).unwrap();
        assert!(swapped.initiator_key != initiator_key);
        index += 1;
    }
}

#[test]
fn id_signatures_match_reference_and_verification_is_strict() {
    let mut index: usize = 0;
    while index < ID_SIGNATURE_CASES.len() {
        let (secret, public, challenge, ephemeral, recipient, signature, high_s) = ID_SIGNATURE_CASES[index];
        assert!(handshake::sign_id(&secret, challenge, &ephemeral, &recipient) == Some(signature));
        assert!(handshake::verify_id(&public, &signature, challenge, &ephemeral, &recipient));
        assert!(!handshake::verify_id(&public, &high_s, challenge, &ephemeral, &recipient));
        let mut other_recipient = recipient;
        other_recipient[31] ^= 1;
        assert!(!handshake::verify_id(&public, &signature, challenge, &ephemeral, &other_recipient));
        let mut other_ephemeral = ephemeral;
        other_ephemeral[32] ^= 1;
        assert!(!handshake::verify_id(&public, &signature, challenge, &other_ephemeral, &recipient));
        assert!(!handshake::verify_id(&public, &signature, &challenge[1..], &ephemeral, &recipient));
        let mut bit: usize = 0;
        while bit < 512 {
            let mut damaged = signature;
            damaged[bit / 8] ^= 1u8 << (bit % 8);
            assert!(!handshake::verify_id(&public, &damaged, challenge, &ephemeral, &recipient));
            bit += 37;
        }
        index += 1;
    }
}

#[test]
fn log_distance_matches_reference() {
    let mut index: usize = 0;
    while index < LOG_DISTANCE_CASES.len() {
        let (left, right, distance) = LOG_DISTANCE_CASES[index];
        assert!(log_distance(&left, &right) == distance);
        assert!(log_distance(&right, &left) == distance);
        index += 1;
    }
}

#[test]
fn spec_node_identities_derive_from_their_keys() {
    assert!(secp256k1::public_key(&NODE_A_KEY) == Some(NODE_A_PUBKEY));
    assert!(secp256k1::public_key(&NODE_B_KEY) == Some(NODE_B_PUBKEY));
    assert!(keys::node_id(&NODE_A_PUBKEY) == NODE_A_ID);
    assert!(keys::node_id(&NODE_B_PUBKEY) == NODE_B_ID);
}

#[test]
fn message_packets_decode_decrypt_and_reencode() {
    let mut index: usize = 0;
    while index < MESSAGE_PACKETS.len() {
        let (protocol, src, dest, iv, nonce, key, plaintext, bytes) = MESSAGE_PACKETS[index];
        let identity = identity_of(protocol);
        let decoded = match packet::decode(&dest, &identity, bytes) {
            Ok(value) => value,
            Err(_) => panic!(),
        };
        assert!(decoded.kind == PacketKind::Message { src_id: src });
        assert!(decoded.nonce == nonce);
        assert!(decoded.iv() == iv);
        let cipher = Aes128Gcm::new(&key);
        let mut opened: Vec<u8> = Vec::new();
        assert!(cipher.open(&decoded.nonce, decoded.authenticated(), decoded.message(), &mut opened).is_ok());
        assert!(bytes_equal(opened.as_slice(), plaintext));
        let rebuilt = packet::encode_message(&identity, &src, &dest, &iv, &nonce, &cipher, plaintext).unwrap();
        assert!(bytes_equal(rebuilt.as_slice(), bytes));
        let other = if protocol == DISCV5.protocol_id { BASE_V0 } else { DISCV5 };
        assert!(packet::decode(&dest, &other, bytes).err() == Some(PacketError::Protocol));
        assert!(packet::decode(&src, &identity, bytes).is_err());
        index += 1;
    }
}

#[test]
fn spec_ping_packet_carries_the_documented_ping() {
    let (_, _, dest, _, _, key, _, bytes) = MESSAGE_PACKETS[0];
    let decoded = match packet::decode(&dest, &DISCV5, bytes) {
        Ok(value) => value,
        Err(_) => panic!(),
    };
    let mut opened: Vec<u8> = Vec::new();
    assert!(Aes128Gcm::new(&key).open(&decoded.nonce, decoded.authenticated(), decoded.message(), &mut opened).is_ok());
    match Message::decode(opened.as_slice()) {
        Ok(Message::Ping { id, enr_seq }) => {
            assert!(bytes_equal(id.as_slice(), &[0, 0, 0, 1]));
            assert!(enr_seq == 2);
        }
        _ => panic!(),
    }
}

#[test]
fn whoareyou_packets_decode_and_reencode() {
    let mut index: usize = 0;
    while index < WHOAREYOU_PACKETS.len() {
        let (protocol, dest, iv, request_nonce, id_nonce, enr_seq, bytes, challenge) = WHOAREYOU_PACKETS[index];
        let identity = identity_of(protocol);
        let decoded = match packet::decode(&dest, &identity, bytes) {
            Ok(value) => value,
            Err(_) => panic!(),
        };
        assert!(decoded.kind == PacketKind::WhoAreYou { id_nonce: id_nonce, enr_seq: enr_seq });
        assert!(decoded.nonce == request_nonce);
        assert!(bytes_equal(decoded.authenticated(), challenge));
        assert!(decoded.message().len() == 0);
        let (rebuilt, rebuilt_challenge) =
            packet::encode_whoareyou(&identity, &dest, &iv, &request_nonce, &id_nonce, enr_seq);
        assert!(bytes_equal(rebuilt.as_slice(), bytes));
        assert!(bytes_equal(rebuilt_challenge.as_slice(), challenge));
        index += 1;
    }
}

#[test]
fn handshake_packets_are_accepted_and_reproduced() {
    let mut index: usize = 0;
    while index < HANDSHAKE_PACKETS.len() {
        let (protocol, src_secret, dest_secret, iv, nonce, challenge, ephemeral, record, initiator_key, recipient_key, plaintext, bytes) =
            HANDSHAKE_PACKETS[index];
        let identity = identity_of(protocol);
        let src_public = secp256k1::public_key(&src_secret).unwrap();
        let dest_public = secp256k1::public_key(&dest_secret).unwrap();
        let src_id = keys::node_id(&src_public);
        let dest_id = keys::node_id(&dest_public);
        let decoded = match packet::decode(&dest_id, &identity, bytes) {
            Ok(value) => value,
            Err(_) => panic!(),
        };
        assert!(decoded.nonce == nonce);
        assert!(bytes_equal(decoded.record(), record));
        let (signature, ephemeral_pubkey) = match decoded.kind {
            PacketKind::Handshake { src_id: claimed, signature, ephemeral_pubkey } => {
                assert!(claimed == src_id);
                (signature, ephemeral_pubkey)
            }
            _ => panic!(),
        };
        if record.len() > 0 {
            let attached = match Enr::decode(record) {
                Ok(value) => value,
                Err(_) => panic!(),
            };
            assert!(*attached.node_id() == src_id);
            assert!(*attached.public_key() == src_public);
        }
        let accepted =
            handshake::accept(&dest_secret, &dest_id, &src_public, &src_id, challenge, &signature, &ephemeral_pubkey)
                .unwrap();
        assert!(accepted.initiator_key == initiator_key);
        assert!(accepted.recipient_key == recipient_key);
        let mut opened: Vec<u8> = Vec::new();
        let read = Aes128Gcm::new(&accepted.initiator_key);
        assert!(read.open(&decoded.nonce, decoded.authenticated(), decoded.message(), &mut opened).is_ok());
        assert!(bytes_equal(opened.as_slice(), plaintext));
        assert!(Message::decode(opened.as_slice()).is_ok());

        let mut other_challenge: Vec<u8> = Vec::new();
        other_challenge.extend_from_slice(challenge);
        let last = other_challenge.len() - 1;
        other_challenge[last] ^= 1;
        assert!(handshake::accept(
            &dest_secret, &dest_id, &src_public, &src_id, other_challenge.as_slice(), &signature, &ephemeral_pubkey
        )
        .is_none());
        assert!(handshake::accept(
            &dest_secret, &dest_id, &dest_public, &src_id, challenge, &signature, &ephemeral_pubkey
        )
        .is_none());

        let initiation =
            handshake::initiate(&src_secret, &src_id, &dest_public, &dest_id, challenge, &ephemeral).unwrap();
        assert!(initiation.signature == signature);
        assert!(initiation.ephemeral_pubkey == ephemeral_pubkey);
        assert!(initiation.keys.initiator_key == initiator_key);
        assert!(initiation.keys.recipient_key == recipient_key);
        let rebuilt = packet::encode_handshake(
            &identity,
            &src_id,
            &dest_id,
            &iv,
            &nonce,
            &initiation.signature,
            &initiation.ephemeral_pubkey,
            record,
            &Aes128Gcm::new(&initiation.keys.initiator_key),
            plaintext,
        )
        .unwrap();
        assert!(bytes_equal(rebuilt.as_slice(), bytes));
        index += 1;
    }
}

#[test]
fn malformed_packets_are_rejected_and_boundary_packets_accepted() {
    let mut index: usize = 0;
    while index < MALFORMED_PACKETS.len() {
        let (_, bytes) = MALFORMED_PACKETS[index];
        assert!(packet::decode(&MALFORMED_DEST, &DISCV5, bytes).is_err());
        index += 1;
    }
    index = 0;
    while index < BOUNDARY_PACKETS.len() {
        let (_, bytes) = BOUNDARY_PACKETS[index];
        assert!(packet::decode(&MALFORMED_DEST, &DISCV5, bytes).is_ok());
        index += 1;
    }
}

#[test]
fn truncated_packets_never_authenticate() {
    let (_, _, dest, _, _, key, _, bytes) = MESSAGE_PACKETS[0];
    let cipher = Aes128Gcm::new(&key);
    let mut length: usize = 0;
    while length < bytes.len() {
        match packet::decode(&dest, &DISCV5, &bytes[0..length]) {
            Ok(decoded) => {
                let mut opened: Vec<u8> = Vec::new();
                assert!(cipher
                    .open(&decoded.nonce, decoded.authenticated(), decoded.message(), &mut opened)
                    .is_err());
            }
            Err(_) => {}
        }
        length += 1;
    }
    let (_, _, dest_secret, _, _, _, _, _, _, _, _, handshake_bytes) = HANDSHAKE_PACKETS[1];
    let dest_id = id_of_secret(&dest_secret);
    let full = match packet::decode(&dest_id, &DISCV5, handshake_bytes) {
        Ok(value) => value,
        Err(_) => panic!(),
    };
    let header_bytes = full.authenticated().len();
    length = 0;
    while length < header_bytes {
        assert!(packet::decode(&dest_id, &DISCV5, &handshake_bytes[0..length]).is_err());
        length += 1;
    }
}

fn request_id(bytes: &[u8]) -> RequestId {
    RequestId::from_slice(bytes).unwrap()
}

fn encoded(message: &Message) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    message.encode(&mut out);
    out
}

#[test]
fn ping_and_pong_messages_match_reference_encodings() {
    let mut index: usize = 0;
    while index < PING_CASES.len() {
        let (id, enr_seq, bytes) = PING_CASES[index];
        match Message::decode(bytes) {
            Ok(Message::Ping { id: got_id, enr_seq: got_seq }) => {
                assert!(bytes_equal(got_id.as_slice(), id));
                assert!(got_seq == enr_seq);
            }
            _ => panic!(),
        }
        let built = encoded(&Message::Ping { id: request_id(id), enr_seq: enr_seq });
        assert!(bytes_equal(built.as_slice(), bytes));
        index += 1;
    }
    index = 0;
    while index < PONG_CASES.len() {
        let (id, enr_seq, ip, port, bytes) = PONG_CASES[index];
        let address = Ip::from_slice(ip).unwrap();
        match Message::decode(bytes) {
            Ok(Message::Pong { id: got_id, enr_seq: got_seq, ip: got_ip, port: got_port }) => {
                assert!(bytes_equal(got_id.as_slice(), id));
                assert!(got_seq == enr_seq);
                assert!(got_ip == address);
                assert!(got_port == port);
            }
            _ => panic!(),
        }
        let built = encoded(&Message::Pong { id: request_id(id), enr_seq: enr_seq, ip: address, port: port });
        assert!(bytes_equal(built.as_slice(), bytes));
        index += 1;
    }
}

#[test]
fn findnode_and_nodes_messages_match_reference_encodings() {
    let mut index: usize = 0;
    while index < FINDNODE_CASES.len() {
        let (id, distances, bytes) = FINDNODE_CASES[index];
        match Message::decode(bytes) {
            Ok(Message::FindNode { id: got_id, distances: got }) => {
                assert!(bytes_equal(got_id.as_slice(), id));
                assert!(got.len() == distances.len());
                let mut item: usize = 0;
                while item < got.len() {
                    assert!(got[item] == distances[item]);
                    item += 1;
                }
            }
            _ => panic!(),
        }
        let mut owned: Vec<u16> = Vec::new();
        owned.extend_from_slice(distances);
        let built = encoded(&Message::FindNode { id: request_id(id), distances: owned });
        assert!(bytes_equal(built.as_slice(), bytes));
        index += 1;
    }
    index = 0;
    while index < NODES_CASES.len() {
        let (id, total, records, bytes) = NODES_CASES[index];
        match Message::decode(bytes) {
            Ok(Message::Nodes { id: got_id, total: got_total, records: got }) => {
                assert!(bytes_equal(got_id.as_slice(), id));
                assert!(got_total == total);
                assert!(got.len() == records.len());
                let mut item: usize = 0;
                while item < got.len() {
                    assert!(bytes_equal(got[item].raw(), records[item]));
                    item += 1;
                }
                let built = encoded(&Message::Nodes { id: got_id, total: got_total, records: got });
                assert!(bytes_equal(built.as_slice(), bytes));
            }
            _ => panic!(),
        }
        index += 1;
    }
}

#[test]
fn talk_messages_match_reference_encodings() {
    let mut index: usize = 0;
    while index < TALK_REQUEST_CASES.len() {
        let (id, protocol, payload, bytes) = TALK_REQUEST_CASES[index];
        match Message::decode(bytes) {
            Ok(Message::TalkRequest { id: got_id, protocol: got_protocol, payload: got_payload }) => {
                assert!(bytes_equal(got_id.as_slice(), id));
                assert!(bytes_equal(got_protocol.as_slice(), protocol));
                assert!(bytes_equal(got_payload.as_slice(), payload));
                let built =
                    encoded(&Message::TalkRequest { id: got_id, protocol: got_protocol, payload: got_payload });
                assert!(bytes_equal(built.as_slice(), bytes));
            }
            _ => panic!(),
        }
        index += 1;
    }
    index = 0;
    while index < TALK_RESPONSE_CASES.len() {
        let (id, payload, bytes) = TALK_RESPONSE_CASES[index];
        match Message::decode(bytes) {
            Ok(Message::TalkResponse { id: got_id, payload: got_payload }) => {
                assert!(bytes_equal(got_id.as_slice(), id));
                assert!(bytes_equal(got_payload.as_slice(), payload));
                let built = encoded(&Message::TalkResponse { id: got_id, payload: got_payload });
                assert!(bytes_equal(built.as_slice(), bytes));
            }
            _ => panic!(),
        }
        index += 1;
    }
}

#[test]
fn invalid_messages_are_rejected() {
    let mut index: usize = 0;
    while index < INVALID_MESSAGES.len() {
        assert!(Message::decode(INVALID_MESSAGES[index]).is_err());
        index += 1;
    }
    let (_, _, _, bytes) = NODES_CASES[NODES_CASES.len() - 1];
    let mut length: usize = 0;
    while length < bytes.len() {
        assert!(Message::decode(&bytes[0..length]).is_err());
        length += 1;
    }
}

#[test]
fn records_decode_to_reference_fields_and_round_trip_as_text() {
    let mut index: usize = 0;
    while index < ENR_CASES.len() {
        let (text, raw, seq, node_id, public_key, ip, udp, tcp, opstack) = ENR_CASES[index];
        let record = match Enr::decode(raw) {
            Ok(value) => value,
            Err(_) => panic!(),
        };
        assert!(record.seq() == seq);
        assert!(*record.node_id() == node_id);
        assert!(*record.public_key() == public_key);
        assert!(bytes_equal(record.raw(), raw));
        match record.ip4() {
            Some(address) => assert!(bytes_equal(address.as_slice(), ip)),
            None => assert!(ip.len() == 0),
        }
        assert!(record.udp4().unwrap_or(0) == udp);
        assert!(record.tcp4().unwrap_or(0) == tcp);
        match record.get(b"opstack") {
            Some(value) => assert!(bytes_equal(value, opstack)),
            None => assert!(opstack.len() == 0),
        }
        assert!(record.get(b"missing") == None);
        assert!(bytes_equal(record.get_bytes(b"id").unwrap(), b"v4"));
        if ip.len() == 4 && udp != 0 {
            assert!(record.udp_endpoint() == Some(Endpoint::v4([ip[0], ip[1], ip[2], ip[3]], udp)));
        } else {
            assert!(record.udp_endpoint() == None);
        }
        let mut written: Vec<u8> = Vec::new();
        record.to_text(&mut written);
        assert!(bytes_equal(written.as_slice(), text.as_bytes()));
        let parsed = match Enr::from_text(text.as_bytes()) {
            Ok(value) => value,
            Err(_) => panic!(),
        };
        assert!(bytes_equal(parsed.raw(), raw));
        let mut entry: usize = 1;
        while entry < record.entry_count() {
            let (previous, _) = record.entry(entry - 1).unwrap();
            let (current, _) = record.entry(entry).unwrap();
            assert!(crate::util::bytes_less(previous, current));
            entry += 1;
        }
        index += 1;
    }
}

#[test]
fn record_text_rejects_malformed_input() {
    let (text, _, _, _, _, _, _, _, _) = ENR_CASES[0];
    let bytes = text.as_bytes();
    assert!(Enr::from_text(&bytes[4..]).is_err());
    assert!(Enr::from_text(&bytes[0..bytes.len() - 1]).is_err());
    let mut padded: Vec<u8> = Vec::new();
    padded.extend_from_slice(bytes);
    padded.push(b'=');
    assert!(Enr::from_text(padded.as_slice()).is_err());
    let mut standard_alphabet: Vec<u8> = Vec::new();
    standard_alphabet.extend_from_slice(bytes);
    let mut index: usize = 4;
    let mut replaced = false;
    while index < standard_alphabet.len() {
        if standard_alphabet[index] == b'-' {
            standard_alphabet[index] = b'+';
            replaced = true;
        }
        if standard_alphabet[index] == b'_' {
            standard_alphabet[index] = b'/';
            replaced = true;
        }
        index += 1;
    }
    assert!(replaced);
    assert!(Enr::from_text(standard_alphabet.as_slice()).is_err());
    let mut dirty_tail: Vec<u8> = Vec::new();
    dirty_tail.extend_from_slice(bytes);
    let last = dirty_tail.len() - 1;
    assert!(dirty_tail[last] == b'8');
    dirty_tail[last] = b'9';
    assert!(Enr::from_text(dirty_tail.as_slice()).is_err());
}

#[test]
fn signing_reproduces_reference_records() {
    let mut index: usize = 0;
    while index < ENR_SIGN_CASES.len() {
        let (secret, seq, ip, udp, tcp, opstack, raw) = ENR_SIGN_CASES[index];
        let mut ip_value: Vec<u8> = Vec::new();
        rlp::encode_bytes(&mut ip_value, ip.as_slice());
        let mut udp_value: Vec<u8> = Vec::new();
        rlp::encode_u64(&mut udp_value, udp as u64);
        let mut tcp_value: Vec<u8> = Vec::new();
        rlp::encode_u64(&mut tcp_value, tcp as u64);
        let mut opstack_value: Vec<u8> = Vec::new();
        rlp::encode_bytes(&mut opstack_value, opstack);
        let mut entries: Vec<(&[u8], &[u8])> = Vec::new();
        entries.push((b"udp", udp_value.as_slice()));
        if tcp != 0 {
            entries.push((b"tcp", tcp_value.as_slice()));
        }
        entries.push((b"ip", ip_value.as_slice()));
        if opstack.len() > 0 {
            entries.push((b"opstack", opstack_value.as_slice()));
        }
        let record = match Enr::sign(&secret, seq, entries.as_slice()) {
            Ok(value) => value,
            Err(_) => panic!(),
        };
        assert!(bytes_equal(record.raw(), raw));
        assert!(record.seq() == seq);
        entries.push((b"ip", ip_value.as_slice()));
        assert!(Enr::sign(&secret, seq, entries.as_slice()).is_err());
        index += 1;
    }
    let zero = [0u8; 32];
    assert!(Enr::sign(&zero, 1, &[]).is_err());
}

#[test]
fn invalid_records_are_rejected_and_the_largest_valid_one_accepted() {
    let mut index: usize = 0;
    while index < ENR_INVALID.len() {
        let (_, raw) = ENR_INVALID[index];
        assert!(Enr::decode(raw).is_err());
        index += 1;
    }
    assert!(ENR_LARGEST.len() == 300);
    assert!(Enr::decode(ENR_LARGEST).is_ok());
    let (_, raw, _, _, _, _, _, _, _) = ENR_CASES[0];
    let mut bit: usize = 0;
    while bit < raw.len() * 8 {
        let mut damaged: Vec<u8> = Vec::new();
        damaged.extend_from_slice(raw);
        damaged[bit / 8] ^= 1u8 << (bit % 8);
        assert!(Enr::decode(damaged.as_slice()).is_err());
        bit += 1;
    }
}

#[test]
fn enode_urls_parse_to_reference_contacts() {
    let mut index: usize = 0;
    while index < ENODE_CASES.len() {
        let (url, public_key, node_id, ip, udp, _) = ENODE_CASES[index];
        let contact = match Contact::from_enode(url.as_bytes()) {
            Some(value) => value,
            None => panic!(),
        };
        assert!(contact.public_key == public_key);
        assert!(contact.node_id == node_id);
        assert!(contact.endpoint == Endpoint::v4(ip, udp));
        index += 1;
    }
    let (url, _, _, _, _, _) = ENODE_CASES[0];
    let bytes = url.as_bytes();
    let mut length: usize = 0;
    while length < bytes.len() - 4 {
        assert!(Contact::from_enode(&bytes[0..length]).is_none());
        length += 1;
    }
    let mut off_curve: Vec<u8> = Vec::new();
    off_curve.extend_from_slice(bytes);
    off_curve[8 + 127] = if off_curve[8 + 127] == b'0' { b'1' } else { b'0' };
    assert!(Contact::from_enode(off_curve.as_slice()).is_none());
    let rejected: [&[u8]; 6] = [
        b"@256.1.1.1:30303",
        b"@1.1.1:30303",
        b"@1.1.1.1:65536",
        b"@1.1.1.1:0",
        b"@01.1.1.1:30303",
        b"@1.1.1.1:30303?discport=",
    ];
    let mut item: usize = 0;
    while item < rejected.len() {
        let mut candidate: Vec<u8> = Vec::new();
        candidate.extend_from_slice(&bytes[0..8 + 128]);
        candidate.extend_from_slice(rejected[item]);
        assert!(Contact::from_enode(candidate.as_slice()).is_none());
        item += 1;
    }
}

fn test_secret(index: u32) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[0] = 0x5a;
    let tag = index.to_be_bytes();
    seed[28] = tag[0];
    seed[29] = tag[1];
    seed[30] = tag[2];
    seed[31] = tag[3];
    let mut entropy = Entropy::new(&seed);
    let (secret, _) = entropy.secret_key();
    secret
}

fn test_endpoint(index: u32) -> Endpoint {
    Endpoint::v4([10, 0, (index >> 8) as u8, index as u8], 30000 + (index as u16))
}

fn test_record(index: u32, seq: u64) -> Enr {
    let endpoint = test_endpoint(index);
    let mut ip_value: Vec<u8> = Vec::new();
    match endpoint.ip {
        Ip::V4(address) => rlp::encode_bytes(&mut ip_value, address.as_slice()),
        Ip::V6(_) => panic!(),
    }
    let mut udp_value: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut udp_value, endpoint.port as u64);
    let entries: [(&[u8], &[u8]); 2] = [(b"ip", ip_value.as_slice()), (b"udp", udp_value.as_slice())];
    match Enr::sign(&test_secret(index), seq, &entries) {
        Ok(value) => value,
        Err(_) => panic!(),
    }
}

fn contains_id(records: &Vec<Enr>, id: &[u8; 32]) -> bool {
    let mut index: usize = 0;
    while index < records.len() {
        if records[index].node_id() == id {
            return true;
        }
        index += 1;
    }
    false
}

fn sorted_by_distance(target: &[u8; 32], ids: &Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    let mut index: usize = 0;
    while index < ids.len() {
        let mut slot: usize = 0;
        while slot < out.len() && !closer(target, &ids[index], &out[slot]) {
            slot += 1;
        }
        out.insert(slot, ids[index]);
        index += 1;
    }
    out
}

#[test]
fn routing_table_buckets_evicts_and_orders_by_distance() {
    let local = test_record(0, 1);
    let local_id = *local.node_id();
    let mut table = RoutingTable::new(&local_id);
    assert!(table.insert(local.clone(), 5, true) == InsertOutcome::Rejected);
    let mut far: Vec<Enr> = Vec::new();
    let mut all_ids: Vec<[u8; 32]> = Vec::new();
    let mut index: u32 = 1;
    while far.len() < BUCKET_SIZE + MAX_REPLACEMENTS + 1 {
        let record = test_record(index, 1);
        let distance = log_distance(&local_id, record.node_id());
        if distance == 256 {
            let expected = if far.len() < BUCKET_SIZE { InsertOutcome::Added } else { InsertOutcome::Queued };
            assert!(table.insert(record.clone(), 10, true) == expected);
            if far.len() < BUCKET_SIZE {
                all_ids.push(*record.node_id());
            }
            far.push(record);
        } else {
            assert!(table.insert(record.clone(), 10, true) == InsertOutcome::Added);
            all_ids.push(*record.node_id());
            let mut found: Vec<Enr> = Vec::new();
            table.at_distance(distance, 64, &mut found);
            assert!(contains_id(&found, record.node_id()));
        }
        index += 1;
    }
    assert!(table.len() == all_ids.len());
    let mut bucket: Vec<Enr> = Vec::new();
    table.at_distance(256, 64, &mut bucket);
    assert!(bucket.len() == BUCKET_SIZE);
    assert!(table.get(far[BUCKET_SIZE].node_id()).is_none());
    assert!(table.get(far[0].node_id()).is_some());

    let target = *test_record(9000, 1).node_id();
    let expected = sorted_by_distance(&target, &all_ids);
    let closest = table.closest(&target, 7);
    assert!(closest.len() == 7);
    let mut position: usize = 0;
    while position < 7 {
        assert!(*closest[position].node_id() == expected[position]);
        position += 1;
    }
    assert!(table.closest(&target, 10_000).len() == all_ids.len());

    let newer = test_record(1, 2);
    let older_seq_kept = table.insert(newer.clone(), 20, true) == InsertOutcome::Updated;
    assert!(older_seq_kept);
    assert!(table.get(newer.node_id()).unwrap().seq() == 2);
    assert!(table.insert(test_record(1, 1), 21, true) == InsertOutcome::Updated);
    assert!(table.get(newer.node_id()).unwrap().seq() == 2);

    let victim = *far[3].node_id();
    let size_before = table.len();
    assert!(!table.mark_failed(&victim, 30));
    assert!(table.mark_seen(&victim, 31));
    assert!(!table.mark_failed(&victim, 32));
    assert!(table.mark_failed(&victim, 33));
    assert!(table.get(&victim).is_none());
    assert!(table.len() == size_before);
    let promoted = far[BUCKET_SIZE + MAX_REPLACEMENTS].node_id();
    assert!(table.get(promoted).is_some());
    assert!(table.get(far[BUCKET_SIZE].node_id()).is_none());

    let first_due = table.next_ping(1000, 500).unwrap();
    assert!(first_due.node_id() == promoted);
    assert!(table.next_ping(100, 500).is_none());
    let mut pinged: usize = 1;
    loop {
        match table.next_ping(1000, 500) {
            Some(_) => pinged += 1,
            None => break,
        }
    }
    assert!(pinged == table.len());
}

struct SimulatedNetwork {
    ids: Vec<[u8; 32]>,
    known: Vec<Vec<usize>>,
    dead: Vec<bool>,
}

fn simulated_network(size: usize, dead_every: usize) -> SimulatedNetwork {
    let mut entropy = Entropy::new(&[7u8; 32]);
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let mut index: usize = 0;
    while index < size {
        let mut id = [0u8; 32];
        entropy.fill(id.as_mut_slice());
        ids.push(id);
        index += 1;
    }
    let mut known: Vec<Vec<usize>> = Vec::new();
    let mut dead: Vec<bool> = Vec::new();
    index = 0;
    while index < size {
        let mut links: Vec<usize> = Vec::new();
        let mut distance: u16 = 1;
        while distance <= 256 {
            let mut taken: usize = 0;
            let mut other: usize = 0;
            while other < size && taken < 3 {
                if other != index && log_distance(&ids[index], &ids[other]) == distance {
                    links.push(other);
                    taken += 1;
                }
                other += 1;
            }
            distance += 1;
        }
        known.push(links);
        dead.push(dead_every != 0 && index % dead_every == 1);
        index += 1;
    }
    SimulatedNetwork { ids: ids, known: known, dead: dead }
}

fn run_lookup(network: &SimulatedNetwork, target: &[u8; 32], local: usize, seed: usize) -> Vec<[u8; 32]> {
    let mut lookup = Lookup::new(target, &network.ids[local]);
    lookup.add_candidate(&network.ids[seed]);
    let mut waiting: Vec<[u8; 32]> = Vec::new();
    let mut steps: usize = 0;
    while !lookup.is_finished() {
        steps += 1;
        assert!(steps < 10_000);
        loop {
            match lookup.next_query() {
                Some(peer) => waiting.push(peer),
                None => break,
            }
        }
        assert!(waiting.len() > 0 && waiting.len() <= crate::lookup::LOOKUP_PARALLELISM);
        let peer = waiting.remove(waiting.len() - 1);
        let mut position: usize = 0;
        while network.ids[position] != peer {
            position += 1;
        }
        if network.dead[position] {
            lookup.on_failure(&peer);
            continue;
        }
        let wanted = lookup_distances(&peer, target);
        let mut reply: Vec<[u8; 32]> = Vec::new();
        let mut link: usize = 0;
        while link < network.known[position].len() {
            let other = network.ids[network.known[position][link]];
            let distance = log_distance(&peer, &other);
            let mut wanted_index: usize = 0;
            while wanted_index < wanted.len() {
                if wanted[wanted_index] == distance {
                    reply.push(other);
                }
                wanted_index += 1;
            }
            link += 1;
        }
        lookup.on_success(&peer, reply.as_slice());
    }
    lookup.closest()
}

#[test]
fn lookup_converges_on_the_target_and_returns_only_live_nodes_in_order() {
    let network = simulated_network(300, 0);
    let mut trial: usize = 0;
    while trial < 20 {
        let target_index = 10 + trial * 13;
        let target = network.ids[target_index];
        let result = run_lookup(&network, &target, 0, 1 + trial);
        assert!(result.len() > 0 && result.len() <= LOOKUP_RESULT_SIZE);
        assert!(result[0] == target);
        let mut position: usize = 1;
        while position < result.len() {
            assert!(closer(&target, &result[position - 1], &result[position]));
            assert!(result[position] != network.ids[0]);
            position += 1;
        }
        trial += 1;
    }
    let faulty = simulated_network(300, 4);
    trial = 0;
    while trial < 20 {
        let target = faulty.ids[12 + trial * 8];
        let result = run_lookup(&faulty, &target, 0, 2 + trial * 4);
        let mut position: usize = 0;
        while position < result.len() {
            let mut at: usize = 0;
            while faulty.ids[at] != result[position] {
                at += 1;
            }
            assert!(!faulty.dead[at]);
            position += 1;
        }
        trial += 1;
    }
}

struct Net {
    nodes: Vec<Discv5>,
    endpoints: Vec<Endpoint>,
    delivered: usize,
}

fn net(count: u32, identities: &[ProtocolIdentity]) -> Net {
    let mut nodes: Vec<Discv5> = Vec::new();
    let mut endpoints: Vec<Endpoint> = Vec::new();
    let mut index: u32 = 0;
    while index < count {
        let identity = identities[(index as usize) % identities.len()];
        let mut seed = [0u8; 32];
        seed[0] = index as u8;
        seed[1] = 0xee;
        let node = Discv5::new(&test_secret(index), test_record(index, 1), Config::new(identity), &seed).unwrap();
        nodes.push(node);
        endpoints.push(test_endpoint(index));
        index += 1;
    }
    Net { nodes: nodes, endpoints: endpoints, delivered: 0 }
}

fn pump(network: &mut Net, now: u64) {
    loop {
        let mut moved = false;
        let mut sender: usize = 0;
        while sender < network.nodes.len() {
            let datagrams = network.nodes[sender].take_datagrams();
            let mut item: usize = 0;
            while item < datagrams.len() {
                moved = true;
                network.delivered += 1;
                assert!(datagrams[item].bytes.len() >= packet::MIN_PACKET_BYTES);
                assert!(datagrams[item].bytes.len() <= packet::MAX_PACKET_BYTES);
                let mut receiver: usize = 0;
                while receiver < network.nodes.len() {
                    if network.endpoints[receiver] == datagrams[item].to {
                        let from = network.endpoints[sender];
                        network.nodes[receiver].handle_datagram(from, datagrams[item].bytes.as_slice(), now);
                    }
                    receiver += 1;
                }
                item += 1;
            }
            sender += 1;
        }
        if !moved {
            break;
        }
    }
}

fn contact_of(network: &Net, index: usize) -> Contact {
    Contact::from_enr(network.nodes[index].local_record()).unwrap()
}

#[test]
fn ping_establishes_a_session_through_the_full_handshake() {
    let both: [ProtocolIdentity; 2] = [DISCV5, BASE_V0];
    let mut choice: usize = 0;
    while choice < 2 {
        let mut network = net(2, &both[choice..choice + 1]);
        let target = contact_of(&network, 1);
        let first = network.nodes[0].ping(&target, 100);
        pump(&mut network, 100);
        assert!(network.delivered == 4);
        let events = network.nodes[0].take_events();
        assert!(events.len() == 2);
        match &events[0] {
            Event::SessionEstablished { node_id, endpoint } => {
                assert!(*node_id == target.node_id);
                assert!(*endpoint == target.endpoint);
            }
            _ => panic!(),
        }
        match &events[1] {
            Event::Pong { request_id, node_id, enr_seq, ip, port } => {
                assert!(*request_id == first);
                assert!(*node_id == target.node_id);
                assert!(*enr_seq == 1);
                assert!(Endpoint { ip: *ip, port: *port } == network.endpoints[0]);
            }
            _ => panic!(),
        }
        let initiator_id = *network.nodes[0].local_id();
        assert!(network.nodes[1].table().get(&initiator_id).is_some());
        assert!(network.nodes[0].table().get(&target.node_id).is_some());
        assert!(network.nodes[0].pending_request_count() == 0);

        let second = network.nodes[0].ping(&target, 200);
        pump(&mut network, 200);
        assert!(network.delivered == 6);
        let events = network.nodes[0].take_events();
        assert!(events.len() == 1);
        match &events[0] {
            Event::Pong { request_id, .. } => assert!(*request_id == second && second != first),
            _ => panic!(),
        }

        let reverse = contact_of(&network, 0);
        network.nodes[1].take_events();
        network.nodes[1].ping(&reverse, 300);
        pump(&mut network, 300);
        assert!(network.delivered == 8);
        assert!(network.nodes[1].take_events().len() == 1);
        choice += 1;
    }
}

#[test]
fn nodes_with_different_protocol_ids_ignore_each_other() {
    let mixed: [ProtocolIdentity; 2] = [BASE_V0, DISCV5];
    let mut network = net(2, &mixed);
    let target = contact_of(&network, 1);
    let request = network.nodes[0].ping(&target, 100);
    pump(&mut network, 100);
    assert!(network.delivered == 1);
    assert!(network.nodes[0].take_events().len() == 0);
    network.nodes[0].tick(1099);
    assert!(network.nodes[0].take_events().len() == 0);
    network.nodes[0].tick(1100);
    let events = network.nodes[0].take_events();
    assert!(events.len() == 1);
    match &events[0] {
        Event::RequestFailed { request_id, node_id } => {
            assert!(*request_id == request);
            assert!(*node_id == target.node_id);
        }
        _ => panic!(),
    }
    assert!(network.nodes[0].session_count() == 0 && network.nodes[1].session_count() == 0);
}

#[test]
fn an_enode_contact_learns_the_record_after_the_handshake() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(2, &base);
    let record = network.nodes[1].local_record().clone();
    let bare = Contact::new(record.public_key(), network.endpoints[1]).unwrap();
    network.nodes[0].ping(&bare, 100);
    pump(&mut network, 100);
    let learned = network.nodes[0].table().get(record.node_id()).unwrap();
    assert!(bytes_equal(learned.raw(), record.raw()));
    assert!(network.nodes[0].pending_request_count() == 0);
}

#[test]
fn findnode_returns_exactly_the_records_at_the_requested_distances() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(40, &base);
    let server_id = *network.nodes[1].local_id();
    let mut index: usize = 2;
    while index < 40 {
        let record = network.nodes[index].local_record().clone();
        assert!(network.nodes[1].add_node(record, 50));
        index += 1;
    }
    let target = contact_of(&network, 1);
    let wanted: [u16; 3] = [256, 255, 0];
    let request = network.nodes[0].find_node(&target, &wanted, 100);
    let datagrams = network.nodes[0].take_datagrams();
    let mut item: usize = 0;
    while item < datagrams.len() {
        network.nodes[1].handle_datagram(network.endpoints[0], datagrams[item].bytes.as_slice(), 100);
        item += 1;
    }
    let mut round: usize = 0;
    while round < 4 {
        let outbound = network.nodes[1].take_datagrams();
        item = 0;
        while item < outbound.len() {
            assert!(outbound[item].bytes.len() <= packet::MAX_PACKET_BYTES);
            network.nodes[0].handle_datagram(network.endpoints[1], outbound[item].bytes.as_slice(), 100);
            item += 1;
        }
        let inbound = network.nodes[0].take_datagrams();
        item = 0;
        while item < inbound.len() {
            network.nodes[1].handle_datagram(network.endpoints[0], inbound[item].bytes.as_slice(), 100);
            item += 1;
        }
        round += 1;
    }
    let events = network.nodes[0].take_events();
    let mut records: Vec<Enr> = Vec::new();
    let mut seen = false;
    item = 0;
    while item < events.len() {
        match &events[item] {
            Event::Nodes { request_id, node_id, records: found } => {
                assert!(*request_id == request);
                assert!(*node_id == server_id);
                records = found.clone();
                seen = true;
            }
            _ => {}
        }
        item += 1;
    }
    assert!(seen);
    let mut expected: usize = 1;
    index = 2;
    while index < 40 {
        let id = *network.nodes[index].local_id();
        let distance = log_distance(&server_id, &id);
        let should_have = distance == 256 || distance == 255;
        if should_have && expected < 16 {
            expected += 1;
        }
        if !should_have {
            assert!(!contains_id(&records, &id));
        }
        index += 1;
    }
    assert!(contains_id(&records, &server_id));
    assert!(records.len() == expected);
    assert!(records.len() > 8);
}

#[test]
fn talk_requests_reach_the_application_and_responses_return() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(2, &base);
    let target = contact_of(&network, 1);
    let payload = [0x42u8; 900];
    let request = network.nodes[0].talk_request(&target, b"portal", payload.as_slice(), 100).unwrap();
    assert!(network.nodes[0].talk_request(&target, b"portal", &[0u8; 1200], 100).is_none());
    pump(&mut network, 100);
    let events = network.nodes[1].take_events();
    let mut answered = false;
    let mut item: usize = 0;
    while item < events.len() {
        match &events[item] {
            Event::TalkRequest { node_id, endpoint, request_id, protocol, payload: got } => {
                assert!(node_id == network.nodes[0].local_id());
                assert!(bytes_equal(protocol.as_slice(), b"portal"));
                assert!(bytes_equal(got.as_slice(), payload.as_slice()));
                assert!(network.nodes[1].talk_respond(node_id, *endpoint, *request_id, b"granted", 110));
                answered = true;
            }
            _ => {}
        }
        item += 1;
    }
    assert!(answered);
    pump(&mut network, 110);
    let events = network.nodes[0].take_events();
    let mut returned = false;
    item = 0;
    while item < events.len() {
        match &events[item] {
            Event::TalkResponse { request_id, payload: got, .. } => {
                assert!(*request_id == request);
                assert!(bytes_equal(got.as_slice(), b"granted"));
                returned = true;
            }
            _ => {}
        }
        item += 1;
    }
    assert!(returned);
    let stranger = [9u8; 32];
    assert!(!network.nodes[1].talk_respond(&stranger, network.endpoints[0], RequestId::from_u64(1), b"x", 120));
}

#[test]
fn undecryptable_packets_are_challenged_once_and_forgeries_change_nothing() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(3, &base);
    let target = contact_of(&network, 1);
    network.nodes[0].ping(&target, 100);
    pump(&mut network, 100);
    network.nodes[0].take_events();
    network.nodes[1].take_events();

    network.nodes[0].ping(&target, 200);
    let mut datagrams = network.nodes[0].take_datagrams();
    assert!(datagrams.len() == 1);
    let last = datagrams[0].bytes.len() - 1;
    datagrams[0].bytes[last] ^= 1;
    network.nodes[1].handle_datagram(network.endpoints[0], datagrams[0].bytes.as_slice(), 200);
    let challenges = network.nodes[1].take_datagrams();
    assert!(challenges.len() == 1);
    assert!(challenges[0].bytes.len() == 63);
    network.nodes[1].handle_datagram(network.endpoints[0], datagrams[0].bytes.as_slice(), 201);
    assert!(network.nodes[1].take_datagrams().len() == 0);
    assert!(network.nodes[1].take_events().len() == 0);
    assert!(network.nodes[1].session_count() == 1);

    network.nodes[1].handle_datagram(network.endpoints[2], datagrams[0].bytes.as_slice(), 202);
    let elsewhere = network.nodes[1].take_datagrams();
    assert!(elsewhere.len() == 1 && elsewhere[0].to == network.endpoints[2]);
    network.nodes[2].handle_datagram(network.endpoints[1], elsewhere[0].bytes.as_slice(), 202);
    assert!(network.nodes[2].take_datagrams().len() == 0);

    let mut entropy = Entropy::new(&[3u8; 32]);
    let mut size: usize = 0;
    while size < 400 {
        let mut noise: Vec<u8> = Vec::new();
        noise.resize(size, 0);
        entropy.fill(noise.as_mut_slice());
        network.nodes[1].handle_datagram(network.endpoints[0], noise.as_slice(), 203);
        size += 7;
    }
    assert!(network.nodes[1].take_datagrams().len() == 0);
    assert!(network.nodes[1].take_events().len() == 0);

    network.nodes[1].tick(1300);
    network.nodes[1].take_datagrams();
    network.nodes[0].handle_datagram(network.endpoints[1], challenges[0].bytes.as_slice(), 1300);
    pump(&mut network, 1300);
    let events = network.nodes[0].take_events();
    let mut ponged = false;
    let mut item: usize = 0;
    while item < events.len() {
        match &events[item] {
            Event::Pong { .. } => ponged = true,
            _ => {}
        }
        item += 1;
    }
    assert!(!ponged);
}

#[test]
fn a_stale_session_is_rebuilt_by_a_fresh_handshake() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(2, &base);
    let target = contact_of(&network, 1);
    network.nodes[0].ping(&target, 100);
    pump(&mut network, 100);
    network.nodes[0].take_events();
    let mut seed = [0u8; 32];
    seed[0] = 0x77;
    network.nodes[1] = Discv5::new(&test_secret(1), test_record(1, 2), Config::new(BASE_V0), &seed).unwrap();
    let request = network.nodes[0].ping(&target, 200);
    pump(&mut network, 200);
    let events = network.nodes[0].take_events();
    let mut ponged = false;
    let mut item: usize = 0;
    while item < events.len() {
        match &events[item] {
            Event::Pong { request_id, enr_seq, .. } => {
                assert!(*request_id == request);
                assert!(*enr_seq == 2);
                ponged = true;
            }
            _ => {}
        }
        item += 1;
    }
    assert!(ponged);
    assert!(network.nodes[0].table().get(&target.node_id).unwrap().seq() == 2);
}

#[test]
fn lookup_finds_a_node_known_only_to_other_peers() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(24, &base);
    let mut holder: usize = 1;
    while holder < 24 {
        let mut other: usize = 1;
        while other < 24 {
            if other != holder {
                let record = network.nodes[other].local_record().clone();
                network.nodes[holder].add_node(record, 10);
            }
            other += 1;
        }
        holder += 1;
    }
    let bootstrap = network.nodes[1].local_record().clone();
    assert!(network.nodes[0].add_node(bootstrap, 10));
    let mut wanted: usize = 2;
    while wanted < 24 {
        let target = *network.nodes[wanted].local_id();
        let lookup = network.nodes[0].start_lookup(&target, 100);
        pump(&mut network, 100);
        let events = network.nodes[0].take_events();
        let mut finished = false;
        let mut item: usize = 0;
        while item < events.len() {
            match &events[item] {
                Event::LookupFinished { lookup_id, closest } => {
                    assert!(*lookup_id == lookup);
                    assert!(closest.len() > 0);
                    assert!(*closest[0].node_id() == target);
                    let mut position: usize = 1;
                    while position < closest.len() {
                        assert!(closer(&target, closest[position - 1].node_id(), closest[position].node_id()));
                        position += 1;
                    }
                    finished = true;
                }
                _ => {}
            }
            item += 1;
        }
        assert!(finished);
        assert!(network.nodes[0].table().get(&target).is_some());
        wanted += 7;
    }
    assert!(network.nodes[0].pending_request_count() == 0);
}

#[test]
fn tick_revalidates_table_entries_and_drops_dead_ones() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(3, &base);
    let live = network.nodes[1].local_record().clone();
    let dead = test_record(77, 1);
    assert!(network.nodes[0].add_node(live.clone(), 10));
    assert!(network.nodes[0].add_node(dead.clone(), 10));
    let mut now: u64 = 100;
    while now < 3000 {
        network.nodes[0].tick(now);
        pump(&mut network, now);
        now += 100;
    }
    assert!(network.nodes[0].table().get(live.node_id()).is_some());
    assert!(network.nodes[0].table().get(dead.node_id()).is_none());
    assert!(network.nodes[0].take_events().len() == 1);
}
