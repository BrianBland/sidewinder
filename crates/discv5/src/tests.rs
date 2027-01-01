use crate::contact::{Contact, Seat};
use sys::net::Endpoint;
use crate::entropy::Entropy;
use crate::handshake::{self, Party};
use crate::lookup::{Lookup, LOOKUP_PARALLELISM, LOOKUP_RESULT_SIZE};
use crate::message::{Body, Message};
use crate::packet::{self, Packet, PacketKind, ProtocolIdentity, Way, BASE_V0, DISCV5};
use crate::service::{lookup_distances, Discv5, Event};
use crate::table::{RoutingTable, BUCKET_SIZE, MAX_REPLACEMENTS};
use crate::util::{distance, log_distance};
use enr::Enr;
use keyops::{KeyOps, Native};

fn bytes_equal(left: &[u8], right: &[u8]) -> bool {
    left == right
}
use crate::vectors::*;
use aesgcm::Aes128Gcm;

fn identity_of(protocol_id: [u8; 6]) -> ProtocolIdentity {
    let mut whole = [0, 0, 0, 0, 0, 0, 0, 1];
    whole[..6].copy_from_slice(&protocol_id);
    ProtocolIdentity(whole)
}

fn id_of_secret(secret: &[u8; 32]) -> [u8; 32] {
    keccak::keccak256_64(&secp256k1::public_key(secret).unwrap())
}

#[test]
fn ecdh_yields_the_compressed_shared_point() {
    let mut index: usize = 0;
    while index < ECDH_CASES.len() {
        let (secret, public, shared) = ECDH_CASES[index];
        assert!(Native::ecdh(&secret, &public) == Some(shared));
        index += 1;
    }
}

#[test]
fn compressed_keys_round_trip_and_invalid_ones_are_rejected() {
    let mut index: usize = 0;
    while index < DECOMPRESS_CASES.len() {
        let (compressed, full) = DECOMPRESS_CASES[index];
        assert!(Native::decompress(&compressed) == Some(full));
        assert!(Native::compress(&full) == Some(compressed));
        index += 1;
    }
    index = 0;
    while index < INVALID_COMPRESSED.len() {
        assert!(Native::decompress(&INVALID_COMPRESSED[index]) == None);
        index += 1;
    }
}

#[test]
fn session_keys_match_reference_derivation() {
    let mut index: usize = 0;
    while index < KEY_DERIVATION_CASES.len() {
        let (secret, public, initiator_id, recipient_id, challenge, initiator_key, recipient_key) =
            KEY_DERIVATION_CASES[index];
        let shared = Native::ecdh(&secret, &public).unwrap();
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
    for (secret, public, challenge, ephemeral, recipient, signature, high_s) in ID_SIGNATURE_CASES {
        let holds = |signature: &[u8; 64], challenge: &[u8], ephemeral: &[u8; 33], recipient: &[u8; 32]| {
            Native::verify(&handshake::id_signature_digest(challenge, ephemeral, recipient), signature, public)
        };
        let digest = handshake::id_signature_digest(challenge, ephemeral, recipient);
        assert!(Native::sign(secret, &digest) == Some(*signature));
        assert!(holds(signature, challenge, ephemeral, recipient));
        assert!(!Native::is_low_s(high_s.last_chunk().unwrap()));
        let mut other_recipient = *recipient;
        other_recipient[31] ^= 1;
        assert!(!holds(signature, challenge, ephemeral, &other_recipient));
        let mut other_ephemeral = *ephemeral;
        other_ephemeral[32] ^= 1;
        assert!(!holds(signature, challenge, &other_ephemeral, recipient));
        assert!(!holds(signature, &challenge[1..], ephemeral, recipient));
        for bit in (0..512).step_by(37) {
            let mut damaged = *signature;
            damaged[bit / 8] ^= 1u8 << (bit % 8);
            assert!(!holds(&damaged, challenge, ephemeral, recipient));
        }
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
    assert!(keccak::keccak256_64(&NODE_A_PUBKEY) == NODE_A_ID);
    assert!(keccak::keccak256_64(&NODE_B_PUBKEY) == NODE_B_ID);
}

fn way_of(identity: ProtocolIdentity, dest_id: [u8; 32], packet: &Packet) -> Way {
    Way { identity, dest_id, iv: *packet.authenticated.first_chunk().unwrap(), nonce: packet.nonce }
}

fn opened(key: &[u8; 16], packet: &Packet) -> Option<Vec<u8>> {
    let mut plaintext = Vec::new();
    Aes128Gcm::new(key).open(&packet.nonce, &packet.authenticated, &packet.message, &mut plaintext).ok()?;
    Some(plaintext)
}

#[test]
fn message_packets_decode_decrypt_and_reencode() {
    for (protocol, src, dest, iv, nonce, key, plaintext, bytes) in MESSAGE_PACKETS {
        let identity = identity_of(*protocol);
        let decoded = packet::decode(dest, &identity, bytes).unwrap();
        assert_eq!((&decoded.kind, &decoded.nonce), (&PacketKind::Message { src_id: *src }, nonce));
        assert!(decoded.authenticated.starts_with(iv));
        assert_eq!(opened(key, &decoded).unwrap(), *plaintext);
        let way = way_of(identity, *dest, &decoded);
        assert_eq!(way.sealed(&decoded.kind, &Aes128Gcm::new(key), plaintext).unwrap(), *bytes);
        assert_eq!(way.masked(&way.header(&decoded.kind), &decoded.message), *bytes);
        let other = if identity == DISCV5 { BASE_V0 } else { DISCV5 };
        assert!(packet::decode(dest, &other, bytes).is_none() && packet::decode(src, &identity, bytes).is_none());
    }
}

#[test]
fn spec_ping_packet_carries_the_documented_ping() {
    let (_, _, dest, _, _, key, _, bytes) = MESSAGE_PACKETS[0];
    let plaintext = opened(&key, &packet::decode(&dest, &DISCV5, bytes).unwrap()).unwrap();
    let message = Message::decode_by::<Native>(&plaintext).unwrap();
    assert!(message.id == [0, 0, 0, 1] && matches!(message.body, Body::Ping { enr_seq: 2 }));
}

#[test]
fn whoareyou_packets_decode_and_reencode() {
    for (protocol, dest, iv, request_nonce, id_nonce, enr_seq, bytes, challenge) in WHOAREYOU_PACKETS {
        let identity = identity_of(*protocol);
        let decoded = packet::decode(dest, &identity, bytes).unwrap();
        assert_eq!(decoded.kind, PacketKind::WhoAreYou { id_nonce: *id_nonce, enr_seq: *enr_seq });
        assert!(decoded.nonce == *request_nonce && decoded.authenticated.starts_with(iv) && decoded.message.is_empty());
        assert_eq!(decoded.authenticated, *challenge);
        let way = way_of(identity, *dest, &decoded);
        assert_eq!(way.header(&decoded.kind), *challenge);
        assert_eq!(way.masked(challenge, &[]), *bytes);
    }
}

#[test]
fn handshake_packets_are_accepted_and_reproduced() {
    for (protocol, src_secret, dest_secret, _, nonce, challenge, ephemeral, record, initiator_key, recipient_key, plaintext, bytes) in HANDSHAKE_PACKETS {
        let identity = identity_of(*protocol);
        let src_public = secp256k1::public_key(src_secret).unwrap();
        let dest_public = secp256k1::public_key(dest_secret).unwrap();
        let (src_id, dest_id) = (keccak::keccak256_64(&src_public), keccak::keccak256_64(&dest_public));
        let decoded = packet::decode(&dest_id, &identity, bytes).unwrap();
        assert!(decoded.nonce == *nonce);
        let PacketKind::Handshake { src_id: claimed, signature, ephemeral_pubkey, record: attached } = &decoded.kind else { panic!() };
        assert!(*claimed == src_id && attached == record);
        if !record.is_empty() {
            let attached = Enr::decode_by::<Native>(record).unwrap();
            assert!(*attached.node_id() == src_id && *attached.public_key() == src_public);
        }
        let party = Party { secret: dest_secret, id: &dest_id, remote_key: &src_public, remote_id: &src_id };
        let accepted = party.accept::<Native>(challenge, signature, ephemeral_pubkey).unwrap();
        assert!(accepted.initiator_key == *initiator_key && accepted.recipient_key == *recipient_key);
        assert_eq!(opened(initiator_key, &decoded).unwrap(), *plaintext);
        assert!(Message::decode_by::<Native>(plaintext).is_some());

        let mut other_challenge = challenge.to_vec();
        *other_challenge.last_mut().unwrap() ^= 1;
        assert!(party.accept::<Native>(&other_challenge, signature, ephemeral_pubkey).is_none());
        let impostor = Party { remote_key: &dest_public, ..party };
        assert!(impostor.accept::<Native>(challenge, signature, ephemeral_pubkey).is_none());

        let party = Party { secret: src_secret, id: &src_id, remote_key: &dest_public, remote_id: &dest_id };
        let initiation = party.initiate::<Native>(challenge, ephemeral).unwrap();
        assert!(initiation.signature == *signature && initiation.ephemeral_pubkey == *ephemeral_pubkey);
        assert!(initiation.keys.initiator_key == *initiator_key && initiation.keys.recipient_key == *recipient_key);
        let rebuilt = way_of(identity, dest_id, &decoded).sealed(&decoded.kind, &Aes128Gcm::new(initiator_key), plaintext);
        assert_eq!(rebuilt.unwrap(), *bytes);
    }
}

#[test]
fn a_signature_with_a_high_s_is_not_accepted() {
    for (_, public, challenge, ephemeral, recipient, signature, high_s) in ID_SIGNATURE_CASES {
        let party = Party { secret: &NODE_B_KEY, id: recipient, remote_key: public, remote_id: &NODE_A_ID };
        assert!(party.accept::<Native>(challenge, high_s, ephemeral).is_none());
        assert_eq!(party.accept::<Native>(challenge, signature, ephemeral).is_some(), Native::decompress(ephemeral).is_some());
    }
}

#[test]
fn malformed_packets_are_rejected_and_boundary_packets_accepted() {
    let mut index: usize = 0;
    while index < MALFORMED_PACKETS.len() {
        let (_, bytes) = MALFORMED_PACKETS[index];
        assert!(packet::decode(&MALFORMED_DEST, &DISCV5, bytes).is_none());
        index += 1;
    }
    index = 0;
    while index < BOUNDARY_PACKETS.len() {
        let (_, bytes) = BOUNDARY_PACKETS[index];
        assert!(packet::decode(&MALFORMED_DEST, &DISCV5, bytes).is_some());
        index += 1;
    }
}

#[test]
fn truncated_packets_never_authenticate() {
    let (_, _, dest, _, _, key, _, bytes) = MESSAGE_PACKETS[0];
    for length in 0..bytes.len() {
        assert!(packet::decode(&dest, &DISCV5, &bytes[..length]).is_none_or(|decoded| opened(&key, &decoded).is_none()));
    }
    let (_, _, dest_secret, _, _, _, _, _, _, _, _, bytes) = HANDSHAKE_PACKETS[1];
    let dest_id = id_of_secret(&dest_secret);
    let header_bytes = packet::decode(&dest_id, &DISCV5, bytes).unwrap().authenticated.len();
    for length in 0..header_bytes {
        assert!(packet::decode(&dest_id, &DISCV5, &bytes[..length]).is_none());
    }
}

fn message_of(bytes: &[u8], id: &[u8]) -> Body {
    let message = Message::decode_by::<Native>(bytes).unwrap();
    assert_eq!(message.id, id);
    assert!(matches!(message.body, Body::TalkRequest | Body::TalkResponse) || message.encode() == bytes);
    message.body
}

#[test]
fn messages_match_reference_encodings() {
    for (id, seq, bytes) in PING_CASES {
        assert!(matches!(message_of(bytes, id), Body::Ping { enr_seq } if enr_seq == *seq));
    }
    for (id, seq, address, at, bytes) in PONG_CASES {
        assert!(matches!(message_of(bytes, id), Body::Pong { enr_seq, ip, port } if enr_seq == *seq && ip == *address && port == *at));
    }
    for (id, wanted, bytes) in FINDNODE_CASES {
        assert!(matches!(message_of(bytes, id), Body::FindNode { distances } if distances == *wanted));
    }
    for (id, count, raws, bytes) in NODES_CASES {
        let Body::Nodes { total, records } = message_of(bytes, id) else { panic!() };
        assert!(total == *count && records.iter().map(|record| record.raw()).eq(raws.iter().copied()));
    }
    for (id, _, _, bytes) in TALK_REQUEST_CASES {
        assert!(matches!(message_of(bytes, id), Body::TalkRequest));
    }
    for (id, payload, bytes) in TALK_RESPONSE_CASES {
        assert!(matches!(message_of(bytes, id), Body::TalkResponse));
        assert_eq!(Message { id: id.to_vec(), body: Body::TalkResponse }.encode() == *bytes, payload.is_empty());
    }
}

#[test]
fn invalid_messages_are_rejected() {
    for bytes in INVALID_MESSAGES {
        assert!(Message::decode_by::<Native>(bytes).is_none());
    }
    let (_, _, _, bytes) = NODES_CASES[NODES_CASES.len() - 1];
    for length in 0..bytes.len() {
        assert!(Message::decode_by::<Native>(&bytes[..length]).is_none());
    }
}

#[test]
fn records_decode_to_reference_fields_and_round_trip_as_text() {
    let mut index: usize = 0;
    while index < ENR_CASES.len() {
        let (text, raw, seq, node_id, public_key, ip, udp, tcp, opstack) = ENR_CASES[index];
        let record = match Enr::decode_by::<Native>(raw) {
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
            assert!(crate::contact::udp_endpoint(&record) == Some(Endpoint { ip: [ip[0], ip[1], ip[2], ip[3]], port: udp }));
        } else {
            assert!(crate::contact::udp_endpoint(&record) == None);
        }
        let mut written: Vec<u8> = Vec::new();
        record.to_text(&mut written);
        assert!(bytes_equal(written.as_slice(), text.as_bytes()));
        let parsed = match Enr::from_text_by::<Native>(text.as_bytes()) {
            Ok(value) => value,
            Err(_) => panic!(),
        };
        assert!(bytes_equal(parsed.raw(), raw));
        index += 1;
    }
}

#[test]
fn record_text_rejects_malformed_input() {
    let (text, _, _, _, _, _, _, _, _) = ENR_CASES[0];
    let bytes = text.as_bytes();
    assert!(Enr::from_text_by::<Native>(&bytes[4..]).is_err());
    assert!(Enr::from_text_by::<Native>(&bytes[0..bytes.len() - 1]).is_err());
    let mut padded: Vec<u8> = Vec::new();
    padded.extend_from_slice(bytes);
    padded.push(b'=');
    assert!(Enr::from_text_by::<Native>(padded.as_slice()).is_err());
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
    assert!(Enr::from_text_by::<Native>(standard_alphabet.as_slice()).is_err());
    let mut dirty_tail: Vec<u8> = Vec::new();
    dirty_tail.extend_from_slice(bytes);
    let last = dirty_tail.len() - 1;
    assert!(dirty_tail[last] == b'8');
    dirty_tail[last] = b'9';
    assert!(Enr::from_text_by::<Native>(dirty_tail.as_slice()).is_err());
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
        let record = match Enr::sign_by::<Native>(&secret, seq, entries.as_slice()) {
            Ok(value) => value,
            Err(_) => panic!(),
        };
        assert!(bytes_equal(record.raw(), raw));
        assert!(record.seq() == seq);
        entries.push((b"ip", ip_value.as_slice()));
        assert!(Enr::sign_by::<Native>(&secret, seq, entries.as_slice()).is_err());
        index += 1;
    }
    let zero = [0u8; 32];
    assert!(Enr::sign_by::<Native>(&zero, 1, &[]).is_err());
}

#[test]
fn invalid_records_are_rejected_and_the_largest_valid_one_accepted() {
    let mut index: usize = 0;
    while index < ENR_INVALID.len() {
        let (_, raw) = ENR_INVALID[index];
        assert!(Enr::decode_by::<Native>(raw).is_err());
        index += 1;
    }
    assert!(ENR_LARGEST.len() == 300);
    assert!(Enr::decode_by::<Native>(ENR_LARGEST).is_ok());
    let (_, raw, _, _, _, _, _, _, _) = ENR_CASES[0];
    let mut bit: usize = 0;
    while bit < raw.len() * 8 {
        let mut damaged: Vec<u8> = Vec::new();
        damaged.extend_from_slice(raw);
        damaged[bit / 8] ^= 1u8 << (bit % 8);
        assert!(Enr::decode_by::<Native>(damaged.as_slice()).is_err());
        bit += 1;
    }
}

#[test]
fn enode_urls_parse_to_reference_contacts() {
    let mut index: usize = 0;
    while index < ENODE_CASES.len() {
        let (url, public_key, node_id, ip, udp, _) = ENODE_CASES[index];
        let contact = match Contact::from_enode_by::<Native>(url.as_bytes()) {
            Some(value) => value,
            None => panic!(),
        };
        assert!(contact.public_key == public_key);
        assert!(contact.seat == Seat { node_id, endpoint: Endpoint { ip, port: udp } });
        index += 1;
    }
    let (url, _, _, _, _, _) = ENODE_CASES[0];
    let bytes = url.as_bytes();
    let mut length: usize = 0;
    while length < bytes.len() - 4 {
        assert!(Contact::from_enode_by::<Native>(&bytes[0..length]).is_none());
        length += 1;
    }
    let mut off_curve: Vec<u8> = Vec::new();
    off_curve.extend_from_slice(bytes);
    off_curve[8 + 127] = if off_curve[8 + 127] == b'0' { b'1' } else { b'0' };
    assert!(Contact::from_enode_by::<Native>(off_curve.as_slice()).is_none());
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
        assert!(Contact::from_enode_by::<Native>(candidate.as_slice()).is_none());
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
    let (secret, _) = entropy.secret_key_by::<Native>();
    secret
}

fn test_endpoint(index: u32) -> Endpoint {
    Endpoint { ip: [10, 0, (index >> 8) as u8, index as u8], port: 30000 + (index as u16) }
}

fn test_record(index: u32, seq: u64) -> Enr {
    let endpoint = test_endpoint(index);
    let mut ip_value: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut ip_value, endpoint.ip.as_slice());
    let mut udp_value: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut udp_value, endpoint.port as u64);
    let entries: [(&[u8], &[u8]); 2] = [(b"ip", ip_value.as_slice()), (b"udp", udp_value.as_slice())];
    match Enr::sign_by::<Native>(&test_secret(index), seq, &entries) {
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

#[test]
fn routing_table_buckets_evicts_and_orders_by_distance() {
    let local_id = *test_record(0, 1).node_id();
    let mut table = RoutingTable::new(&local_id);
    table.insert(test_record(0, 1));
    assert_eq!(table.len(), 0);
    let mut far: Vec<Enr> = Vec::new();
    let mut all_ids: Vec<[u8; 32]> = Vec::new();
    let mut index: u32 = 1;
    while far.len() < BUCKET_SIZE + MAX_REPLACEMENTS + 1 {
        let record = test_record(index, 1);
        let bits = log_distance(&local_id, record.node_id());
        table.insert(record.clone());
        table.mark_seen(record.node_id(), 10);
        let has_room = bits != 256 || far.len() < BUCKET_SIZE;
        assert_eq!(table.get(record.node_id()).is_some(), has_room);
        if has_room {
            all_ids.push(*record.node_id());
            let mut found: Vec<Enr> = Vec::new();
            table.at_distance(bits, 64, &mut found);
            assert!(contains_id(&found, record.node_id()));
        }
        if bits == 256 {
            far.push(record);
        }
        index += 1;
    }
    assert!(table.len() == all_ids.len());
    let mut bucket: Vec<Enr> = Vec::new();
    table.at_distance(256, 64, &mut bucket);
    assert!(bucket.len() == BUCKET_SIZE);
    table.at_distance(256, BUCKET_SIZE + 3, &mut bucket);
    assert!(bucket.len() == BUCKET_SIZE + 3);

    let target = *test_record(9000, 1).node_id();
    all_ids.sort_by_key(|id| distance(&target, id));
    let closest: Vec<[u8; 32]> = table.closest(&target, 7).iter().map(|record| *record.node_id()).collect();
    assert_eq!(closest, all_ids[..7]);
    assert!(table.closest(&target, 10_000).len() == all_ids.len());

    let newer = test_record(1, 2);
    table.insert(newer.clone());
    assert!(table.get(newer.node_id()).unwrap().seq() == 2);
    table.insert(test_record(1, 1));
    assert!(table.get(newer.node_id()).unwrap().seq() == 2);

    let victim = *far[3].node_id();
    let size_before = table.len();
    table.mark_failed(&victim);
    table.mark_seen(&victim, 31);
    table.mark_failed(&victim);
    assert!(table.get(&victim).is_some());
    table.mark_failed(&victim);
    assert!(table.get(&victim).is_none() && table.len() == size_before);
    let promoted = far[BUCKET_SIZE + MAX_REPLACEMENTS].node_id();
    assert!(table.get(promoted).is_some() && table.get(far[BUCKET_SIZE].node_id()).is_none());

    assert!(table.next_ping(1000, 500).unwrap().node_id() == promoted);
    assert!(table.next_ping(100, 500).is_none());
    let mut pinged: usize = 1;
    while table.next_ping(1000, 500).is_some() {
        pinged += 1;
    }
    assert!(pinged == table.len());
}

struct SimulatedNetwork {
    records: Vec<Enr>,
    known: Vec<Vec<usize>>,
    dead_every: usize,
}

fn simulated_network(size: usize, dead_every: usize) -> SimulatedNetwork {
    let records: Vec<Enr> = (0..size).map(|index| test_record(index as u32, 1)).collect();
    let mut known: Vec<Vec<usize>> = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let mut taken = [0usize; 257];
        let mut links: Vec<usize> = Vec::new();
        for (other, far) in records.iter().enumerate() {
            let bits = log_distance(record.node_id(), far.node_id()) as usize;
            if other != index && taken[bits] < 3 {
                taken[bits] += 1;
                links.push(other);
            }
        }
        known.push(links);
    }
    SimulatedNetwork { records, known, dead_every }
}

impl SimulatedNetwork {
    fn is_dead(&self, index: usize) -> bool {
        self.dead_every != 0 && index % self.dead_every == 1
    }

    fn index_of(&self, id: &[u8; 32]) -> usize {
        self.records.iter().position(|record| record.node_id() == id).unwrap()
    }

    fn run_lookup(&self, target: &[u8; 32], local: usize, seed: usize) -> Vec<Enr> {
        let mut lookup = Lookup::new(1, target, self.records[local].node_id(), &[self.records[seed].clone()]);
        let mut waiting: Vec<[u8; 32]> = Vec::new();
        for _ in 0..10_000 {
            if lookup.is_finished() {
                return lookup.closest();
            }
            while let Some(peer) = lookup.next_query() {
                waiting.push(*peer.node_id());
            }
            assert!(waiting.len() <= LOOKUP_PARALLELISM);
            let peer = waiting.pop().unwrap();
            let index = self.index_of(&peer);
            if self.is_dead(index) {
                lookup.on_failure(&peer);
                continue;
            }
            let wanted = lookup_distances(&peer, target);
            let links = self.known[index].iter().map(|other| &self.records[*other]);
            let reply: Vec<Enr> = links.filter(|other| wanted.contains(&log_distance(&peer, other.node_id()))).cloned().collect();
            lookup.on_success(&peer, &reply);
        }
        panic!("the lookup does not end");
    }
}

#[test]
fn lookup_converges_on_the_target_and_returns_only_live_nodes_in_order() {
    let network = simulated_network(300, 0);
    for trial in 0..20 {
        let target = *network.records[10 + trial * 13].node_id();
        let result = network.run_lookup(&target, 0, 1 + trial);
        assert!(result.len() <= LOOKUP_RESULT_SIZE && *result[0].node_id() == target);
        assert!(result.is_sorted_by_key(|record| distance(&target, record.node_id())));
        assert!(!contains_id(&result, network.records[0].node_id()));
    }
    let faulty = simulated_network(300, 4);
    for trial in 0..20 {
        let target = *faulty.records[12 + trial * 8].node_id();
        for record in faulty.run_lookup(&target, 0, 2 + trial * 4) {
            assert!(!faulty.is_dead(faulty.index_of(record.node_id())));
        }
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
        let node = Discv5::new_by::<Native>(&test_secret(index), test_record(index, 1), identity, &seed).unwrap();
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
                        network.nodes[receiver].handle_datagram_by::<Native>(from, datagrams[item].bytes.as_slice(), now);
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
fn a_question_establishes_a_session_through_the_full_handshake() {
    for identity in [DISCV5, BASE_V0] {
        let mut network = net(2, &[identity]);
        let target = contact_of(&network, 1);
        let record = network.nodes[1].local_record().raw().to_vec();
        let is_answer = |event: &Event| matches!(event, Event::Nodes(records) if records.len() == 1 && records[0].raw() == record);
        network.nodes[0].find_node(&target, &[0], 100);
        pump(&mut network, 100);
        assert!(network.delivered == 4);
        let events = network.nodes[0].take_events();
        assert!(events.len() == 2 && is_answer(&events[1]));
        assert!(matches!(events[0], Event::Session(node_id) if node_id == target.seat.node_id));
        let initiator_id = *network.nodes[0].local_id();
        assert!(network.nodes[1].table().get(&initiator_id).is_some());
        assert!(network.nodes[0].table().get(&target.seat.node_id).is_some());

        network.nodes[0].find_node(&target, &[0], 200);
        pump(&mut network, 200);
        assert!(network.delivered == 6);
        let events = network.nodes[0].take_events();
        assert!(events.len() == 1 && is_answer(&events[0]));

        let reverse = contact_of(&network, 0);
        network.nodes[1].take_events();
        network.nodes[1].find_node(&reverse, &[0], 300);
        pump(&mut network, 300);
        assert!(network.delivered == 8);
        assert!(network.nodes[1].take_events().len() == 1);
    }
}

#[test]
fn nodes_with_different_protocol_ids_ignore_each_other() {
    let mixed: [ProtocolIdentity; 2] = [BASE_V0, DISCV5];
    let mut network = net(2, &mixed);
    let target = contact_of(&network, 1);
    network.nodes[0].find_node(&target, &[0], 100);
    pump(&mut network, 100);
    assert!(network.delivered == 1);
    assert!(network.nodes[0].take_events().len() == 0);
    network.nodes[0].tick(1100);
    assert!(network.nodes[0].take_events().len() == 0);
    assert!(network.nodes[0].session_count() == 0 && network.nodes[1].session_count() == 0);
}

#[test]
fn an_enode_contact_learns_the_record_after_the_handshake() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(2, &base);
    let record = network.nodes[1].local_record().clone();
    let bare = Contact::new_by::<Native>(record.public_key(), network.endpoints[1]).unwrap();
    network.nodes[0].find_node(&bare, &[0], 100);
    pump(&mut network, 100);
    let learned = network.nodes[0].table().get(record.node_id()).unwrap();
    assert!(bytes_equal(learned.raw(), record.raw()));
}

#[test]
fn findnode_returns_exactly_the_records_at_the_requested_distances() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(40, &base);
    let server_id = *network.nodes[1].local_id();
    let mut index: usize = 2;
    while index < 40 {
        let record = network.nodes[index].local_record().clone();
        network.nodes[1].add_node(record);
        index += 1;
    }
    let target = contact_of(&network, 1);
    let wanted: [u16; 3] = [256, 255, 0];
    network.nodes[0].find_node(&target, &wanted, 100);
    let datagrams = network.nodes[0].take_datagrams();
    let mut item: usize = 0;
    while item < datagrams.len() {
        network.nodes[1].handle_datagram_by::<Native>(network.endpoints[0], datagrams[item].bytes.as_slice(), 100);
        item += 1;
    }
    let mut round: usize = 0;
    while round < 4 {
        let outbound = network.nodes[1].take_datagrams();
        item = 0;
        while item < outbound.len() {
            assert!(outbound[item].bytes.len() <= packet::MAX_PACKET_BYTES);
            network.nodes[0].handle_datagram_by::<Native>(network.endpoints[1], outbound[item].bytes.as_slice(), 100);
            item += 1;
        }
        let inbound = network.nodes[0].take_datagrams();
        item = 0;
        while item < inbound.len() {
            network.nodes[1].handle_datagram_by::<Native>(network.endpoints[0], inbound[item].bytes.as_slice(), 100);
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
            Event::Nodes(found) => {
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
fn a_talk_request_gets_the_empty_answer_of_an_unknown_protocol() {
    let mut network = net(2, &[BASE_V0]);
    let target = contact_of(&network, 1);
    network.nodes[0].find_node(&target, &[0], 100);
    pump(&mut network, 100);
    network.nodes[1].take_events();
    let before = network.delivered;
    assert!(network.nodes[0].send_in_session(&target.seat, &Message { id: vec![7], body: Body::TalkRequest }, 110).is_some());
    pump(&mut network, 110);
    assert_eq!(network.delivered, before + 2);
    assert!(network.nodes[1].take_events().is_empty());
}

#[test]
fn undecryptable_packets_are_challenged_once_and_forgeries_change_nothing() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(3, &base);
    let target = contact_of(&network, 1);
    network.nodes[0].find_node(&target, &[0], 100);
    pump(&mut network, 100);
    network.nodes[0].take_events();
    network.nodes[1].take_events();

    network.nodes[0].find_node(&target, &[0], 200);
    let mut datagrams = network.nodes[0].take_datagrams();
    assert!(datagrams.len() == 1);
    let last = datagrams[0].bytes.len() - 1;
    datagrams[0].bytes[last] ^= 1;
    network.nodes[1].handle_datagram_by::<Native>(network.endpoints[0], datagrams[0].bytes.as_slice(), 200);
    let challenges = network.nodes[1].take_datagrams();
    assert!(challenges.len() == 1);
    assert!(challenges[0].bytes.len() == 63);
    network.nodes[1].handle_datagram_by::<Native>(network.endpoints[0], datagrams[0].bytes.as_slice(), 201);
    assert!(network.nodes[1].take_datagrams().len() == 0);
    assert!(network.nodes[1].take_events().len() == 0);
    assert!(network.nodes[1].session_count() == 1);

    network.nodes[1].handle_datagram_by::<Native>(network.endpoints[2], datagrams[0].bytes.as_slice(), 202);
    let elsewhere = network.nodes[1].take_datagrams();
    assert!(elsewhere.len() == 1 && elsewhere[0].to == network.endpoints[2]);
    network.nodes[2].handle_datagram_by::<Native>(network.endpoints[1], elsewhere[0].bytes.as_slice(), 202);
    assert!(network.nodes[2].take_datagrams().len() == 0);

    let mut entropy = Entropy::new(&[3u8; 32]);
    let mut size: usize = 0;
    while size < 400 {
        let mut noise: Vec<u8> = Vec::new();
        noise.resize(size, 0);
        entropy.fill(noise.as_mut_slice());
        network.nodes[1].handle_datagram_by::<Native>(network.endpoints[0], noise.as_slice(), 203);
        size += 7;
    }
    assert!(network.nodes[1].take_datagrams().len() == 0);
    assert!(network.nodes[1].take_events().len() == 0);

    network.nodes[1].tick(1300);
    network.nodes[1].take_datagrams();
    network.nodes[0].handle_datagram_by::<Native>(network.endpoints[1], challenges[0].bytes.as_slice(), 1300);
    pump(&mut network, 1300);
    let events = network.nodes[0].take_events();
    let mut answered = false;
    let mut item: usize = 0;
    while item < events.len() {
        match &events[item] {
            Event::Nodes(_) => answered = true,
            _ => {}
        }
        item += 1;
    }
    assert!(!answered);
}

#[test]
fn a_stale_session_is_rebuilt_by_a_fresh_handshake() {
    let mut network = net(2, &[BASE_V0]);
    let target = contact_of(&network, 1);
    network.nodes[0].find_node(&target, &[0], 100);
    pump(&mut network, 100);
    network.nodes[0].take_events();
    network.nodes[1] = Discv5::new_by::<Native>(&test_secret(1), test_record(1, 2), BASE_V0, &[0x77; 32]).unwrap();
    network.nodes[0].find_node(&target, &[0], 200);
    pump(&mut network, 200);
    assert!(network.nodes[0].take_events().iter().any(|event| matches!(event, Event::Nodes(records) if records[0].seq() == 2)));
    assert!(network.nodes[0].table().get(&target.seat.node_id).unwrap().seq() == 2);
}

#[test]
fn a_ping_that_tells_of_a_newer_record_makes_the_peer_ask_for_it() {
    let mut network = net(2, &[BASE_V0]);
    let target = contact_of(&network, 1);
    network.nodes[0].find_node(&target, &[0], 100);
    pump(&mut network, 100);
    assert!(network.nodes[1].set_local_record(test_record(1, 9)) && !network.nodes[1].set_local_record(test_record(1, 8)));
    network.nodes[1].tick(40_000);
    pump(&mut network, 40_000);
    assert!(network.nodes[0].table().get(&target.seat.node_id).unwrap().seq() == 9);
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
                network.nodes[holder].add_node(record);
            }
            other += 1;
        }
        holder += 1;
    }
    let bootstrap = network.nodes[1].local_record().clone();
    network.nodes[0].add_node(bootstrap);
    let mut wanted: usize = 2;
    while wanted < 24 {
        let target = *network.nodes[wanted].local_id();
        network.nodes[0].start_lookup(&target, 100);
        pump(&mut network, 100);
        let events = network.nodes[0].take_events();
        let mut finished = false;
        let mut item: usize = 0;
        while item < events.len() {
            match &events[item] {
                Event::LookupFinished(closest) => {
                    assert!(closest.len() > 0);
                    assert!(*closest[0].node_id() == target);
                    assert!(closest.is_sorted_by_key(|record| distance(&target, record.node_id())));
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
}

#[test]
fn tick_revalidates_table_entries_and_drops_dead_ones() {
    let base: [ProtocolIdentity; 1] = [BASE_V0];
    let mut network = net(3, &base);
    let live = network.nodes[1].local_record().clone();
    let dead = test_record(77, 1);
    network.nodes[0].add_node(live.clone());
    network.nodes[0].add_node(dead.clone());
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
