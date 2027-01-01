use clnet::connection::{ConnEvent, Connection, Keys, Origin, Terms};
use clnet::multistream::{put_line, HEADER};
use clnet::noise::{Handshake, Ours, Transport, Turn};
use clnet::stream::put_header;
use fuzz_engine::Digest;
use discv5::message::{Body, Message};
use discv5::packet::PacketKind;
use keyops::Native;

fn secret(tag: u8) -> [u8; 32] {
    let mut secret = [tag; 32];
    secret[0] = 1;
    secret
}

fn walk(item: &rlp::Rlp, depth: usize, digest: &mut Digest) {
    digest.bytes(item.raw());
    digest.text(&item.as_u64());
    digest.text(&item.as_u256_bytes());
    digest.text(&item.as_address());
    digest.text(&item.as_hash());
    digest.text(&item.as_bool());
    digest.text(&item.item_count());
    if depth == 0 {
        return;
    }
    if let Ok(mut cursor) = item.items() {
        while let Some(next) = cursor.next() {
            match next {
                Ok(child) => walk(&child, depth - 1, digest),
                Err(error) => {
                    digest.text(&error);
                    break;
                }
            }
        }
    }
}

pub fn rlp_walk(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    if let Ok(item) = rlp::decode_exact(input) {
        walk(&item, 24, &mut digest);
        assert_eq!(item.raw(), input);
    }
    digest.finish()
}

pub fn rlp_seeds() -> Vec<Vec<u8>> {
    vec![vec![0xc0], vec![0xc3, 0x01, 0x82, 0x03, 0x04], [vec![0xf8, 0x38], vec![0x80; 0x38]].concat(), [vec![0xb8, 0x40], vec![7; 0x40]].concat()]
}

fn receipts(block: &rlp::Rlp, digest: &mut Digest) {
    if let Ok(mut cursor) = ethwire::message::ReceiptCursor::of(block) {
        while let Some(Ok(receipt)) = cursor.next() {
            digest.word(receipt.succeeded() as u64);
            digest.text(&(receipt.deposit_receipt_version(), receipt.trailing));
        }
    }
}

fn hashes(mut cursor: ethwire::message::HashCursor, digest: &mut Digest) {
    digest.text(&cursor.count());
    while let Some(Ok(hash)) = cursor.next() {
        digest.bytes(&hash);
    }
}

fn envelopes(mut cursor: ethwire::message::TransactionCursor, digest: &mut Digest) {
    digest.text(&cursor.count());
    while let Some(Ok(raw)) = cursor.next() {
        digest.bytes(raw);
        if let Ok(transaction) = types::decode(raw) {
            digest.bytes(&transaction.hash());
        }
    }
}

pub fn ethwire_messages(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    match kind % 10 {
        0 => {
            if let Ok(status) = ethwire::message::decode_status(data) {
                let mut again = Vec::new();
                ethwire::message::encode_status(&status, &mut again);
                assert!(ethwire::message::decode_status(&again).is_ok());
                digest.bytes(&again);
            }
        }
        1 => {
            if let Ok(request) = ethwire::message::decode_get_block_headers(data) {
                let mut again = Vec::new();
                ethwire::message::encode_get_block_headers(&request, &mut again);
                digest.bytes(&again);
            }
        }
        2 => {
            if let Ok(request) = ethwire::message::decode_hash_request(data) {
                hashes(request.hashes, &mut digest);
            }
        }
        3 => {
            if let Ok(cursor) = ethwire::message::decode_transactions(data) {
                envelopes(cursor, &mut digest);
            }
        }
        4 => {
            if let Ok((id, cursor)) = ethwire::message::decode_pooled_transactions(data) {
                digest.word(id);
                envelopes(cursor, &mut digest);
            }
        }
        5 => {
            if let Ok(mut pooled) = ethwire::message::decode_new_pooled_transaction_hashes(data) {
                while let Some(Ok(size)) = pooled.sizes.next() {
                    digest.word(size);
                }
                hashes(pooled.hashes, &mut digest);
            }
        }
        6 => {
            if let Ok(update) = ethwire::message::decode_block_range_update(data) {
                let mut again = Vec::new();
                ethwire::message::encode_block_range_update(&update, &mut again);
                digest.bytes(&again);
            }
        }
        7 => {
            if let Ok(response) = ethwire::message::decode_response(data) {
                digest.word(response.request_id);
                let mut items = response.items;
                digest.text(&items.count());
                while let Some(Ok(item)) = items.next() {
                    receipts(&item, &mut digest);
                    if let Ok(body) = ethwire::message::decode_block_body(&item) {
                        envelopes(body.transactions, &mut digest);
                    }
                }
            }
        }
        8 => {
            digest.text(&rlpx::p2p::decode_disconnect(data));
            if let Ok(hello) = rlpx::p2p::decode_hello(data) {
                for version in 68..72 {
                    digest.word(hello.capabilities.offers(b"eth", version) as u64);
                }
            }
        }
        _ => {
            if let Ok(header) = elnet::chain::read_header(data) {
                digest.word(header.number);
                digest.bytes(&header.hash);
            }
        }
    }
    digest.finish()
}

fn list(parts: &[Vec<u8>]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = Vec::new();
    rlp::encode_list_header(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    rlp::encode_bytes(&mut out, bytes);
    out
}

fn number(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    rlp::encode_u64(&mut out, value);
    out
}

const HELLO_SEED: usize = 10;

pub fn ethwire_seeds() -> Vec<Vec<u8>> {
    let hash = string(&[9; 32]);
    let transaction = crate::chain::sample_transaction(2);
    let log = list(&[string(&[7; 20]), list(&[hash.clone(), hash.clone()]), string(&[1, 2, 3])]);
    let receipt = list(&[string(&[2]), number(1), number(21000), list(&[log]), number(5), number(1)]);
    let bodies = list(&[list(&[string(&transaction)]), list(&[]), list(&[])]);
    let hello = list(&[number(5), string(b"peer/1"), list(&[list(&[string(b"eth"), number(70)]), list(&[string(b"eth"), number(69)])]), number(30303), string(&[4; 64])]);
    let mut status = Vec::new();
    ethwire::message::encode_status(
        &ethwire::message::Status { version: 69, network_id: 8453, genesis_hash: [1; 32], fork_id: ethwire::ForkId { hash: [1, 2, 3, 4], next: 0 }, earliest_block: 1, latest_block: 2, latest_hash: [3; 32] },
        &mut status,
    );
    let with = |kind: u8, data: Vec<u8>| [vec![kind], data].concat();
    vec![
        with(0, status),
        with(1, list(&[number(7), list(&[number(100), number(64), number(0), number(1)])])),
        with(1, list(&[number(7), list(&[hash.clone(), number(64), number(0), number(1)])])),
        with(2, list(&[number(7), list(&[hash.clone(), hash.clone()])])),
        with(3, list(&[string(&transaction)])),
        with(4, list(&[number(7), list(&[string(&transaction)])])),
        with(5, list(&[string(&[2]), list(&[number(120)]), list(&[hash.clone()])])),
        with(6, list(&[number(1), number(9), hash.clone()])),
        with(7, list(&[number(7), list(&[list(&[receipt])])])),
        with(7, list(&[number(7), list(&[bodies])])),
        with(8, hello),
        with(9, crate::chain::sample_header()),
    ]
}

struct Peer {
    session: rlpx::p2p::Session,
    node: elnet::conn::Conn,
}

fn rlpx_pair(local: &elnet::conn::Local) -> Peer {
    let remote = secret(5);
    let local_key = secp256k1::public_key(local.secret).unwrap();
    let mut entropy = discv5::entropy::Entropy::new(&[3; 32]);
    let mut node = elnet::conn::Conn::new(1, -1, false, [0; 64], [127, 0, 0, 1], 1, 0, &mut entropy);
    let random = rlpx::handshake::Random { ephemeral_secret: secret(6), nonce: [8; 32], ecies_secret: secret(7), ecies_iv: [9; 16], padding_len: 120 };
    let mut auth = Vec::new();
    rlpx::handshake::write_auth_by::<keyops::Native>(&remote, &local_key, &random, &mut auth).unwrap();
    node.feed(&auth);
    let mut events = Vec::new();
    node.advance(local, &mut events);
    let wire = node.pending_output().to_vec();
    node.wrote(wire.len());
    let ack = rlpx::handshake::read_ack_by::<keyops::Native>(&remote, &wire).unwrap();
    let secrets = rlpx::handshake::derive_secrets_by::<keyops::Native>(true, &random.ephemeral_secret, &ack.remote_ephemeral_key, &random.nonce, &ack.remote_nonce, &auth, &wire[..ack.wire_len]).unwrap();
    Peer { session: rlpx::p2p::Session::new(&secrets), node }
}

pub fn rlpx_peer(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let node_secret = secret(4);
    let public_key = secp256k1::public_key(&node_secret).unwrap();
    let local = elnet::conn::Local { secret: &node_secret, public_key: &public_key, client_id: b"fuzz", listen_port: 1, versions: &[71, 70, 69], snap: elnet::config::Snap::Without };
    let mut peer = rlpx_pair(&local);
    let mut wire = Vec::new();
    if kind & 0x80 != 0 {
        let _ = peer.session.write_message(rlpx::p2p::HELLO, data, &mut wire);
    } else {
        let seeds = ethwire_seeds();
        let hello = &seeds[HELLO_SEED][1..];
        let _ = peer.session.write_message(rlpx::p2p::HELLO, hello, &mut wire);
        peer.session.enable_compression();
        let _ = peer.session.write_message((*kind & 0x1f) as u64, data, &mut wire);
        let _ = peer.session.write_message(16 + (*kind & 0x0f) as u64, data, &mut wire);
    }
    let mut events = Vec::new();
    for part in wire.chunks(1 + data.len() / 2 + (*kind as usize & 0x40)) {
        peer.node.feed(part);
        peer.node.advance(&local, &mut events);
    }
    for event in &events {
        match event {
            elnet::conn::ConnEvent::Hello { version } => digest.word(*version),
            elnet::conn::ConnEvent::Eth { code, data } => {
                digest.word(*code);
                digest.bytes(data);
            }
            elnet::conn::ConnEvent::Snap { code, data } => {
                digest.word(*code);
                digest.bytes(data);
            }
            elnet::conn::ConnEvent::Disconnected { reason } => digest.word(*reason as u64),
            elnet::conn::ConnEvent::Failed { fault } => digest.text(fault),
        }
    }
    digest.word(peer.node.pending_output().len() as u64);
    digest.finish()
}

pub fn rlpx_auth(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let node_secret = secret(4);
    let public_key = secp256k1::public_key(&node_secret).unwrap();
    let mut sealed = Vec::new();
    let wire = if kind & 1 == 0 {
        data
    } else {
        let size = (data.len() + 65 + 16 + 32) as u16;
        sealed.extend_from_slice(&size.to_be_bytes());
        let prefix = size.to_be_bytes();
        let _ = rlpx::ecies::encrypt_by::<keyops::Native>(&public_key, &secret(7), &[9; 16], data, &prefix, &mut sealed);
        sealed.as_slice()
    };
    if kind & 2 == 0 {
        if let Ok(auth) = rlpx::handshake::read_auth_by::<keyops::Native>(&node_secret, wire) {
            digest.bytes(&auth.remote_key);
            digest.bytes(&auth.remote_ephemeral_key);
            digest.word(auth.wire_len as u64);
        }
    } else if let Ok(ack) = rlpx::handshake::read_ack_by::<keyops::Native>(&node_secret, wire) {
        digest.bytes(&ack.remote_ephemeral_key);
        digest.word(ack.wire_len as u64);
    }
    digest.finish()
}

pub fn rlpx_auth_seeds() -> Vec<Vec<u8>> {
    let public_key = secp256k1::public_key(&secret(5)).unwrap();
    let auth = list(&[string(&[1; 65]), string(&public_key), string(&[8; 32]), number(4)]);
    let ack = list(&[string(&public_key), string(&[8; 32]), number(4)]);
    let node_key = secp256k1::public_key(&secret(4)).unwrap();
    let random = rlpx::handshake::Random { ephemeral_secret: secret(6), nonce: [8; 32], ecies_secret: secret(7), ecies_iv: [9; 16], padding_len: 120 };
    let mut whole = vec![0];
    rlpx::handshake::write_auth_by::<keyops::Native>(&secret(5), &node_key, &random, &mut whole).unwrap();
    let mut whole_ack = vec![2];
    rlpx::handshake::write_ack_by::<keyops::Native>(&node_key, &random, &mut whole_ack).unwrap();
    vec![[vec![1], auth].concat(), [vec![3], ack].concat(), whole, whole_ack]
}

fn sent(fetch: &mut elnet::blocks::BlockFetch, digest: &mut Digest) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    for order in fetch.take_orders() {
        match order {
            elnet::blocks::Order::Send { code, payload, .. } => {
                let outer = rlp::decode_exact(&payload).unwrap();
                let id = outer.items().unwrap().next().unwrap().unwrap().raw().to_vec();
                digest.bytes(&payload);
                out.push((code + 1, id));
            }
            elnet::blocks::Order::Drop { fault, .. } => digest.text(&fault),
        }
    }
    out
}

pub fn block_fetch(input: &[u8]) -> u64 {
    use elnet::blocks::{BlockFetch, Floor, Target, Want};
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let want = [Want::Bodies, Want::Receipts, Want::AccessLists][*kind as usize % 3];
    let header = crate::chain::sample_header();
    let mut fetch = BlockFetch::new(want, 1 << 20, Target { hash: keccak::keccak256(&header), number: None }, Floor::Count(1 + u64::from(kind >> 7)), 1);
    fetch.add_peer(1, 69 + u64::from(kind >> 2 & 3).min(2), 0, 1 << 40);
    fetch.poll(0);
    for (code, id) in sent(&mut fetch, &mut digest) {
        let answer = if kind & 16 == 0 { list(&[id, list(&[header.clone()])]) } else { list(&[id, data.to_vec()]) };
        fetch.hear(1, code, &answer, 1);
    }
    for now in [2, 3, 9_000] {
        fetch.poll(now);
        for (code, id) in sent(&mut fetch, &mut digest) {
            fetch.hear(1, code, &list(&[id, data.to_vec()]), now + 1);
        }
        fetch.hear(1, ethwire::message::BLOCK_BODIES, data, now + 1);
    }
    sent(&mut fetch, &mut digest);
    for block in fetch.take_blocks(u64::MAX) {
        digest.bytes(&block.body);
    }
    assert!(fetch.held() <= 2 * data.len() + 64, "more is held than came");
    if let Ok(item) = rlp::decode_exact(data) {
        digest.word(elnet::chain::read_body(&item).is_ok() as u64);
        if let Ok(encoded) = elnet::chain::encode_receipts(&item) {
            digest.bytes(&encoded.compact);
            digest.bytes(&encoded.root);
        }
    }
    digest.text(&fetch.stats());
    digest.finish()
}

pub fn block_fetch_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for seed in ethwire_seeds().iter().filter(|seed| seed[0] == 7) {
        let outer = rlp::decode_exact(&seed[1..]).unwrap();
        let mut items = outer.items().unwrap();
        items.next().unwrap().unwrap();
        let answer = items.next().unwrap().unwrap().raw().to_vec();
        for kind in 0..3u8 {
            seeds.push([vec![kind], answer.clone()].concat());
        }
        seeds.push([vec![1 | 8], number(1), answer].concat());
    }
    seeds.push([vec![16], list(&[crate::chain::sample_header()])].concat());
    seeds
}

fn endpoint4(tag: u8) -> discv4::Endpoint {
    discv4::Endpoint { ip: [10, 0, 0, tag], udp: 30303, tcp: 30303 }
}

fn sealed4(peer: &[u8; 32], message: discv4::packet::Outgoing) -> Vec<u8> {
    discv4::packet::encode_by::<Native>(peer, &message, 10_000, 3).unwrap().1
}

pub fn discv4_packets(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    if kind & 0x80 != 0 {
        digest.word(discv4::packet::decode_by::<Native>(data).is_some() as u64);
        return digest.finish();
    }
    let peer = secret(5);
    let mut crawler = discv4::Crawler::new_by::<Native>(secret(4), endpoint4(1), record5(4), 0).unwrap();
    crawler.add(&discv4::Node { endpoint: endpoint4(2), key: secp256k1::public_key(&peer).unwrap() });
    crawler.poll_by::<Native>(None, 1_000_000);
    let mut sent = crawler.take_datagrams();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&sent[0].bytes[..32]);
    let pong = sealed4(&peer, discv4::packet::Outgoing::Pong { to: endpoint4(1), ping_hash: hash });
    assert!(crawler.handle_by::<Native>(([10, 0, 0, 2], 30303), &pong, 1_000_010));
    crawler.poll_by::<Native>(Some(&[7; 64]), 1_000_600);
    if kind & 0x40 != 0 {
        crawler.poll_by::<Native>(Some(&[7; 64]), 1_001_700);
    }
    let now = if kind & 0x40 != 0 { 1_001_710 } else { 1_000_610 };
    let mut packet = vec![0u8; 97];
    packet.push(kind & 0x3f);
    packet.extend_from_slice(data);
    let (signature, recovery) = secp256k1::sign_recoverable(&peer, &keccak::keccak256(&packet[97..])).unwrap();
    packet[32..96].copy_from_slice(&signature);
    packet[96] = recovery;
    let seal = keccak::keccak256(&packet[32..]);
    packet[..32].copy_from_slice(&seal);
    digest.word(crawler.handle_by::<Native>(([10, 0, 0, 2], 30303), &packet, now) as u64);
    crawler.poll_by::<Native>(Some(&[8; 64]), 1_002_000);
    crawler.poll_by::<Native>(None, 1_100_000);
    sent.extend(crawler.take_datagrams());
    for one in &sent {
        digest.word(one.bytes.len() as u64);
    }
    digest.word(crawler.take_found().len() as u64);
    digest.finish()
}

pub fn discv4_seeds() -> Vec<Vec<u8>> {
    let peer = secret(5);
    let node = discv4::Node { endpoint: endpoint4(9), key: secp256k1::public_key(&secret(9)).unwrap() };
    let packets = [
        sealed4(&peer, discv4::packet::Outgoing::Ping { from: endpoint4(2), to: endpoint4(1) }),
        sealed4(&peer, discv4::packet::Outgoing::Pong { to: endpoint4(1), ping_hash: [1; 32] }),
        sealed4(&peer, discv4::packet::Outgoing::FindNode { target: [6; 64] }),
        sealed4(&peer, discv4::packet::Outgoing::Neighbors { nodes: &[node] }),
        sealed4(&peer, discv4::packet::Outgoing::EnrRequest),
    ];
    let mut seeds: Vec<Vec<u8>> = packets.iter().map(|packet| packet[97..].to_vec()).collect();
    seeds.push([vec![4 | 0x40], packets[3][98..].to_vec()].concat());
    let record = enr_seeds().remove(0);
    seeds.push([vec![6], list(&[string(&[2; 32]), record])].concat());
    seeds.push([vec![0x80], packets[0].clone()].concat());
    seeds
}

fn endpoint5(tag: u8) -> discv5::Endpoint {
    discv5::Endpoint { ip: [10, 0, 0, tag], port: 9000 }
}

fn record5(tag: u8) -> discv5::Enr {
    let ip = string(&[10, 0, 0, tag]);
    let port = number(9000);
    discv5::Enr::sign_by::<Native>(&secret(tag), 1, &[(b"ip", &ip), (b"tcp", &port), (b"udp", &port)]).unwrap()
}

fn absorb5(node: &mut discv5::Discv5, digest: &mut Digest) {
    for sent in node.take_datagrams() {
        digest.word(sent.bytes.len() as u64);
    }
    digest.word(node.take_events().len() as u64);
    digest.word(node.session_count() as u64);
}

pub fn discv5_packets(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut node = discv5::Discv5::new_by::<Native>(&secret(4), record5(4), discv5::DISCV5, &[1; 32]).unwrap();
    let mut peer = discv5::Discv5::new_by::<Native>(&secret(5), record5(5), discv5::DISCV5, &[2; 32]).unwrap();
    node.add_node(record5(5));
    peer.add_node(record5(4));
    let contact = discv5::Contact::from_enr(&record5(4)).unwrap();
    peer.find_node(&contact, &[0], 1000);
    let first = peer.take_datagrams();
    if kind & 1 == 0 {
        node.handle_datagram_by::<Native>(endpoint5(5), &first[0].bytes, 1000);
        if kind & 2 == 0 {
            for sent in node.take_datagrams() {
                peer.handle_datagram_by::<Native>(endpoint5(4), &sent.bytes, 1000);
            }
        }
    }
    let mut wire = match kind >> 2 & 3 {
        0 => first[0].bytes.clone(),
        1 => peer.take_datagrams().first().map(|sent| sent.bytes.clone()).unwrap_or_default(),
        _ => Vec::new(),
    };
    if kind & 0x20 != 0 || wire.is_empty() {
        wire = data.to_vec();
    } else {
        for (index, pair) in data.chunks(3).enumerate() {
            if pair.len() == 3 && !wire.is_empty() {
                let at = u16::from_be_bytes([pair[0], pair[1]]) as usize % wire.len();
                if index % 5 == 4 {
                    wire.truncate(at);
                } else {
                    wire[at] ^= pair[2];
                }
            }
        }
    }
    node.handle_datagram_by::<Native>(endpoint5(5), &wire, 1001);
    node.tick(3000);
    absorb5(&mut node, &mut digest);
    digest.word(same_packet5(&wire).unwrap_or(1));
    digest.finish()
}

fn masked5(clear: &[u8]) -> Vec<u8> {
    let mut wire = clear.to_vec();
    if wire.len() < 39 {
        return wire;
    }
    let iv: [u8; 16] = wire[..16].try_into().unwrap();
    let end = (39 + u16::from_be_bytes([wire[37], wire[38]]) as usize).min(wire.len());
    aes::Aes128Ctr::new(&[0; 16], &iv).apply_keystream(&mut wire[16..end]);
    wire
}

fn way5(dest_id: [u8; 32], nonce: [u8; 12]) -> discv5::packet::Way {
    discv5::packet::Way { identity: discv5::DISCV5, dest_id, iv: [3; 16], nonce }
}

fn same_packet5(wire: &[u8]) -> Option<u64> {
    let packet = discv5::packet::decode(&[0; 32], &discv5::DISCV5, wire)?;
    let way = discv5::packet::Way { iv: *packet.authenticated.first_chunk().unwrap(), ..way5([0; 32], packet.nonce) };
    let header = way.header(&packet.kind);
    assert_eq!(header, packet.authenticated);
    assert_eq!(way.masked(&header, &packet.message), wire, "an accepted packet does not encode back to itself");
    let mut digest = Digest::new();
    digest.bytes(&packet.authenticated);
    digest.bytes(&packet.message);
    Some(digest.finish())
}

pub fn discv5_headers(input: &[u8]) -> u64 {
    same_packet5(&masked5(input)).unwrap_or(1)
}

pub fn discv5_header_seeds() -> Vec<Vec<u8>> {
    let header = |flag: u8, authdata: &[u8], message: &[u8]| {
        [&[3u8; 16][..], b"discv5", &[0, 1, flag], &[1; 12], &(authdata.len() as u16).to_be_bytes(), authdata, message].concat()
    };
    let handshake = [&[7u8; 32][..], &[64, 33], &[8; 64], &[2; 33], record5(5).raw()].concat();
    vec![header(0, &[7; 32], &[9; 44]), header(1, &[2; 24], &[]), header(2, &handshake, &[9; 44])]
}

fn unmasked5(kind: PacketKind, rest: &[u8]) -> Vec<u8> {
    let way = way5([0; 32], [1; 12]);
    way.masked(&way.header(&kind), rest)
}

pub fn discv5_seeds() -> Vec<Vec<u8>> {
    let whoareyou = unmasked5(PacketKind::WhoAreYou { id_nonce: [2; 16], enr_seq: 5 }, &[]);
    let message = unmasked5(PacketKind::Message { src_id: [7; 32] }, &[9; 44]);
    vec![[vec![0x20], whoareyou].concat(), [vec![0x20], message].concat(), vec![0, 0, 20, 1], vec![4, 0, 60, 2], vec![6, 0, 0, 0]]
}

fn session5(node: &mut discv5::Discv5) -> Option<aesgcm::Aes128Gcm> {
    let (ours, theirs) = (record5(5), record5(4));
    let way = way5(*theirs.node_id(), [1; 12]);
    let opening = way.masked(&way.header(&PacketKind::Message { src_id: *ours.node_id() }), &[9; 44]);
    node.handle_datagram_by::<Native>(endpoint5(5), &opening, 1000);
    let reply = node.take_datagrams().pop()?;
    let packet = discv5::packet::decode(ours.node_id(), &discv5::DISCV5, &reply.bytes)?;
    let party = discv5::handshake::Party { secret: &secret(5), id: ours.node_id(), remote_key: theirs.public_key(), remote_id: theirs.node_id() };
    let start = party.initiate::<Native>(&packet.authenticated, &secret(6))?;
    let cipher = aesgcm::Aes128Gcm::new(&start.keys.initiator_key);
    let hello = Message { id: vec![1], body: Body::Ping { enr_seq: 1 } };
    let kind = PacketKind::Handshake { src_id: *ours.node_id(), signature: start.signature, ephemeral_pubkey: start.ephemeral_pubkey, record: ours.raw().to_vec() };
    let sealed = way5(*theirs.node_id(), [2; 12]).sealed(&kind, &cipher, &hello.encode())?;
    node.handle_datagram_by::<Native>(endpoint5(5), &sealed, 1001);
    Some(cipher)
}

pub fn discv5_messages(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut plain = vec![kind & 7];
    plain.extend_from_slice(data);
    if let Some(message) = Message::decode_by::<Native>(&plain) {
        let again = message.encode();
        digest.bytes(&again);
        assert_eq!(again, Message::decode_by::<Native>(&again).unwrap().encode());
    }
    let mut node = discv5::Discv5::new_by::<Native>(&secret(4), record5(4), discv5::DISCV5, &[1; 32]).unwrap();
    let cipher = session5(&mut node).unwrap();
    assert_eq!(node.session_count(), 1);
    absorb5(&mut node, &mut digest);
    let peer = discv5::Contact::from_enr(&record5(5)).unwrap();
    match kind >> 3 & 3 {
        0 => node.find_node(&peer, &[0], 1010),
        1 => node.find_node(&peer, &[256, 255, 0], 1010),
        2 => node.start_lookup(&[9; 32], 1010),
        _ => {
            node.tick(40_000);
        }
    }
    let _ = node.take_datagrams();
    let kind = PacketKind::Message { src_id: *record5(5).node_id() };
    let sealed = way5(*record5(4).node_id(), [5; 12]).sealed(&kind, &cipher, &plain).unwrap();
    node.handle_datagram_by::<Native>(endpoint5(5), &sealed, 1020);
    node.tick(1030);
    absorb5(&mut node, &mut digest);
    digest.finish()
}

pub fn discv5_message_seeds() -> Vec<Vec<u8>> {
    let id = string(&[1]);
    let record = enr_seeds().remove(0);
    let body = |kind: u8, parts: &[Vec<u8>]| [vec![kind], list(parts)].concat();
    vec![
        body(1, &[id.clone(), number(1)]),
        body(2, &[id.clone(), number(1), string(&[10, 0, 0, 1]), number(9000)]),
        body(3, &[id.clone(), list(&[number(256), number(255), number(0)])]),
        body(4 | 8, &[id.clone(), number(1), list(&[record.clone()])]),
        body(4 | 16, &[id.clone(), number(2), list(&[record])]),
        body(5, &[id.clone(), string(b"fuzz"), string(b"hello")]),
        body(6 | 24, &[id, string(b"hello")]),
    ]
}

pub fn enr_records(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let full = discv5::Enr::decode_by::<Native>(input);
    if let Ok(record) = &full {
        assert_eq!(record.raw(), input);
        digest.text(&(record.ip4(), record.udp4(), record.tcp4()));
        digest.text(&clnet::record::dialable::<Native>(record, &clnet::record::Chain::OpStack(8453)));
        digest.word(elnet::finder::fork_id_of(record).is_some() as u64);
        let mut text = Vec::new();
        record.to_text(&mut text);
        assert!(discv5::Enr::from_text_by::<Native>(&text).is_ok_and(|again| again.raw() == input));
    }
    digest.finish()
}

pub fn enr_seeds() -> Vec<Vec<u8>> {
    let ip = string(&[10, 0, 0, 7]);
    let port = number(9222);
    let stack = string(&[0x85, 0x42, 0]);
    let fork = list(&[list(&[string(&[1, 2, 3, 4]), number(0)])]);
    let rich = discv5::Enr::sign_by::<Native>(&secret(7), 3, &[(b"eth", &fork), (b"ip", &ip), (b"opstack", &stack), (b"tcp", &port), (b"udp", &port)]).unwrap();
    vec![rich.raw().to_vec(), record5(5).raw().to_vec()]
}

pub fn addresses(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut out = Vec::new();
    match kind % 4 {
        0 => {
            digest.word(discv5::Enr::from_text_by::<Native>(data).is_ok() as u64);
        }
        1 => digest.text(&elnet::config::parse_enode(data)),
        2 => digest.word(discv5::Contact::from_enode_by::<Native>(data).is_some() as u64),
        _ => {
            digest.word(enr::base64::decode_url(data, &mut out) as u64);
        }
    }
    digest.bytes(&out);
    digest.finish()
}

pub fn address_seeds() -> Vec<Vec<u8>> {
    let mut text = vec![0];
    record5(5).to_text(&mut text);
    let enode = [b"enode://".to_vec(), vec![b'a'; 128], b"@10.0.0.1:30303".to_vec()].concat();
    vec![text, [vec![1], enode.clone()].concat(), [vec![2], enode].concat(), b"\x03AAECAwQ".to_vec()]
}

fn keys(tag: u8) -> Keys {
    let peer = clnet::PeerId(secp256k1::compress_pubkey(&secp256k1::public_key(&secret(tag)).unwrap()).unwrap());
    Keys { identity_secret: secret(tag), peer, noise_static: [tag; 32], noise_ephemeral: [tag + 1; 32] }
}

fn connection(origin: Origin, tag: u8) -> Connection {
    Connection::new(Terms { origin, keys: keys(tag), remote: ([10, 0, 0, 1], 9222), gossip: &gossipsub::REFUSING, served: &[b"/served/1"] })
}

fn shuttle(from: &mut Connection, to: &mut Connection) -> usize {
    let bytes = from.take_output();
    to.receive(&bytes);
    bytes.len()
}

fn events_of(connection: &mut Connection, digest: &mut Digest) {
    for event in connection.take_events() {
        digest.text(&event);
    }
    digest.word(connection.take_output().len() as u64);
}

pub fn libp2p_open(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let (ours, theirs) = if kind & 1 != 0 { (Origin::Dialed(None), Origin::Accepted) } else { (Origin::Accepted, Origin::Dialed(None)) };
    let mut node = connection(ours, 20);
    let mut peer = connection(theirs, 30);
    for _ in 0..(kind >> 1 & 7) {
        shuttle(&mut node, &mut peer);
        shuttle(&mut peer, &mut node);
    }
    let split = data.len().min(1 + (*kind as usize >> 4) * 7);
    node.receive(&data[..split]);
    node.receive(&data[split..]);
    events_of(&mut node, &mut digest);
    digest.word(clnet::noise::identity_of::<keyops::Native>(data, &[1; 32]).is_some() as u64);
    digest.text(&clnet::der::decode_ecdsa_signature(data));
    digest.text(&clnet::stream::read_identify(data));
    digest.finish()
}

pub fn libp2p_open_seeds() -> Vec<Vec<u8>> {
    let payload = clnet::noise::identity_payload::<keyops::Native>(&keys(8), &[1; 32]).unwrap();
    let mut identity = vec![0x0e];
    for (number, body) in [(1, &[8, 2, 18, 1, 7][..]), (3, b"/meshsub/1.1.0"), (3, b"/ipfs/ping/1.0.0"), (4, &[4, 1, 1, 1, 1]), (6, b"peer")] {
        gossipsub::protobuf::put_bytes_field(&mut identity, number, body);
    }
    vec![
        [vec![0], line(HEADER), line(b"/noise")].concat(),
        [vec![1], line(HEADER), line(b"/noise")].concat(),
        [vec![1], line(HEADER), line(b"na")].concat(),
        [vec![2, 0, 32], vec![9; 32]].concat(),
        [vec![2], payload].concat(),
        identity,
    ]
}

fn line(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_line(&mut out, text);
    out
}

fn secured_node() -> (Connection, Transport) {
    let mut node = connection(Origin::Accepted, 20);
    node.receive(&[line(HEADER), line(b"/noise")].concat());
    node.take_output();
    let mut wire = Vec::new();
    let handshake = Handshake::dial(Ours::new::<keyops::Native>(&keys(30)).unwrap(), &mut wire);
    node.receive(&wire);
    wire.clear();
    let Some(Turn::Done(secured)) = handshake.read::<keyops::Native>(&node.take_output()[2..], &mut wire) else { panic!("the handshake ends with the second message") };
    let mut transport = secured.transport;
    transport.seal(&[line(HEADER), line(b"/yamux/1.0.0")].concat(), &mut wire).unwrap();
    node.receive(&wire);
    assert!(matches!(node.take_events()[..], [ConnEvent::Established { .. }]));
    node.take_output();
    (node, transport)
}

pub fn yamux_frames(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let (mut node, mut transport) = secured_node();
    let mut wire = Vec::new();
    for part in data.chunks(1 + data.len() / (1 + (*kind as usize >> 2))) {
        let _ = transport.seal(part, &mut wire);
    }
    let half = wire.len() / 2;
    node.receive(&wire[..half]);
    node.send_rpc(&[3, 1, 2, 3]);
    if let Some(stream) = node.ask(vec![(b"/asked/1", vec![1; 40])]) {
        if kind & 1 != 0 {
            node.abandon(stream);
        }
    }
    node.receive(&wire[half..]);
    for event in node.take_events() {
        digest.text(&event);
        if let ConnEvent::Request { stream, .. } = event {
            node.answer_part(stream, &[1; 300]);
            node.answer(stream, &[2; 300]);
        }
    }
    events_of(&mut node, &mut digest);
    digest.finish()
}

pub fn yamux_seeds() -> Vec<Vec<u8>> {
    let frame = |kind: u8, flags: u16, stream: u32, length: u32, body: &[u8]| {
        let mut out = Vec::new();
        put_header(&mut out, kind, flags, stream, length);
        out.extend_from_slice(body);
        out
    };
    let mut seeds = Vec::new();
    for kind in [0u8, 1, 60, 61] {
        for (stream, name) in [(1u32, &b"/meshsub/1.1.0"[..]), (2, b"/meshsub/1.2.0"), (7, b"/served/1")] {
            let hello = [line(HEADER), line(name)].concat();
            seeds.push(
                [
                    vec![kind],
                    frame(1, 1, stream, 0, &[]),
                    frame(0, 0, stream, hello.len() as u32, &hello),
                    frame(0, 4, stream, 3, &[2, 8, 1]),
                    frame(2, 1, 0, 77, &[]),
                    frame(1, 0, stream, 1000, &[]),
                    frame(3, 0, 0, 0, &[]),
                ]
                .concat(),
            );
        }
    }
    seeds
}

fn topic() -> Vec<u8> {
    let mut topic = Vec::new();
    payload::topic(payload::Version::V4, 8453, &mut topic);
    topic
}

pub fn gossip_rpc(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let tight = input.len() % 2 == 1;
    let wide = gossipsub::Config::OP_STACK;
    let config = if tight {
        gossipsub::Config { max_seen: 3, max_pending_validation: 2, refusals: Some(gossipsub::Refusals { least_bytes: 16, most_ids: 2 }), max_messages_per_heartbeat: 2, reject_penalty: 4, ..wide }
    } else {
        wide
    };
    let mut router = gossipsub::Router::new(config, 7);
    router.subscribe(&topic(), 0);
    for key in 1..=3 {
        router.add_peer(key, if key == 1 { gossipsub::Opener::Us } else { gossipsub::Opener::Them });
    }
    let split = input.first().map(|byte| *byte as usize % input.len()).unwrap_or(0);
    for (turn, body) in [input, &input[split..], input].into_iter().enumerate() {
        let Ok(rpc) = gossipsub::Rpc::decode(body) else { continue };
        digest.text(&rpc);
        let now = turn as u64 * 1500;
        for heard in router.handle_rpc(1 + turn as u64 % 2, &rpc, now) {
            digest.text(&heard);
            let verdict = [gossipsub::Validation::Accept, gossipsub::Validation::Reject, gossipsub::Validation::Ignore][turn];
            router.report_validation(&heard.id, heard.topic, heard.data, verdict, now);
        }
        digest.text(&router.take_penalties());
        assert!(router.seen_count() <= config.max_seen && router.held_count() <= config.max_pending_validation, "what is remembered and what is held stay bounded");
        router.heartbeat(now + 500);
    }
    digest.word(router.take_outbound().len() as u64);
    digest.finish()
}

pub fn gossip_rpc_seeds() -> Vec<Vec<u8>> {
    let field = |number: u32, body: &[u8]| {
        let mut out = Vec::new();
        gossipsub::protobuf::put_bytes_field(&mut out, number, body);
        out
    };
    let topic = topic();
    let mut data = Vec::new();
    snappy::compress(&[5; 90], &mut data).unwrap();
    let id = [7u8; 20];
    let control = [
        field(1, &[field(1, &topic), field(2, &id)].concat()),
        field(2, &field(1, &id)),
        field(3, &field(1, &topic)),
        field(4, &[field(1, &topic), field(2, &field(1, &id)), vec![0x18, 60]].concat()),
        field(5, &field(1, &id)),
    ];
    vec![
        field(1, &[vec![8, 1], field(2, &topic)].concat()),
        field(2, &[field(2, &data), field(4, &topic)].concat()),
        field(3, &control.concat()),
        field(3, &control[2]),
        [field(1, &[vec![8, 1], field(2, &topic)].concat()), field(3, &control[2]), field(2, &[field(2, &data), field(4, &topic)].concat())].concat(),
    ]
}

pub fn gossip_block(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let version = payload::Version::from_topic_index(kind & 3).unwrap_or(payload::Version::V4);
    let mut plain = Vec::new();
    if kind & 4 != 0 {
        if payload::decompress(data, &mut plain).is_err() {
            return 1;
        }
    } else {
        plain.extend_from_slice(data);
    }
    match payload::Envelope::decode(version, &plain) {
        Ok(envelope) => {
            digest.bytes(&envelope.payload_hash());
            digest.text(&envelope.check_block_hash());
            digest.text(&envelope.recover_signer(8453));
            digest.text(&clnet::node::base_time_millis_part(&envelope));
            digest.text(&envelope.validate(8453, &[1; 20], true));
            let block = &envelope.payload;
            digest.bytes(&block.transactions_root());
            digest.text(&block.header_withdrawals_root());
            digest.text(&(block.has_blob_transaction(), block.compute_block_hash(envelope.parent_beacon_block_root)));
            for index in 0..block.transaction_count() {
                if let Some(raw) = block.transaction(index) {
                    digest.word(types::decode(raw).is_ok() as u64);
                }
            }
        }
        Err(error) => digest.text(&error),
    }
    digest.finish()
}

pub fn gossip_block_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for kind in 0..4u8 {
        let plain = crate::chain::sample_envelope(kind);
        let mut packed = vec![kind | 4];
        payload::compress_envelope(&plain, &mut packed).unwrap();
        seeds.push(packed);
        seeds.push([vec![kind], plain].concat());
    }
    seeds
}

pub fn snappy_blocks(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let mut out = Vec::new();
    match snappy::decompress(input, 1 << 20, &mut out) {
        Ok(()) => digest.bytes(&out),
        Err(error) => digest.text(&error),
    }
    let (mut packed, mut again) = (Vec::new(), Vec::new());
    if snappy::compress(input, &mut packed).is_ok() {
        snappy::decompress(&packed, input.len(), &mut again).unwrap();
        assert_eq!(again, input);
    }
    digest.finish()
}

pub fn snappy_seeds() -> Vec<Vec<u8>> {
    let mut packed = Vec::new();
    let text: Vec<u8> = (0..600u32).map(|index| (index % 37) as u8 ^ (index / 100) as u8).collect();
    snappy::compress(&text, &mut packed).unwrap();
    vec![packed, vec![0], vec![4, 12, 1, 2, 3, 4], vec![8, 0, 1, 0x19, 1]]
}
