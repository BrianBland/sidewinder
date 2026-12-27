use fuzz_engine::Digest;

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

fn receipts(block: &rlp::Rlp, version: u64, digest: &mut Digest) {
    if let Ok(mut cursor) = ethwire::message::ReceiptCursor::over(block, version) {
        while let Some(Ok(receipt)) = cursor.next() {
            digest.word(receipt.succeeded() as u64);
            digest.text(&(receipt.deposit_nonce(), receipt.deposit_receipt_version(), receipt.trailing_u64(3)));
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
    match kind % 12 {
        0 => {
            if let Ok(status) = ethwire::message::decode_status(data) {
                let mut again = Vec::new();
                match &status {
                    ethwire::message::Status::WithTotalDifficulty(status) => ethwire::message::encode_status68(status, &mut again),
                    ethwire::message::Status::WithBlockRange(status) => ethwire::message::encode_status69(status, &mut again),
                }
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
            if let Ok(mut cursor) = ethwire::message::decode_new_block_hashes(data) {
                while let Some(Ok((hash, number))) = cursor.next() {
                    digest.bytes(&hash);
                    digest.word(number);
                }
            }
        }
        6 => {
            if let Ok(mut pooled) = ethwire::message::decode_new_pooled_transaction_hashes(data) {
                while let Some(Ok(size)) = pooled.sizes.next() {
                    digest.word(size);
                }
                hashes(pooled.hashes, &mut digest);
            }
        }
        7 => {
            if let Ok(update) = ethwire::message::decode_block_range_update(data) {
                let mut again = Vec::new();
                ethwire::message::encode_block_range_update(&update, &mut again);
                digest.bytes(&again);
            }
        }
        8 | 9 => {
            if let Ok(response) = ethwire::message::decode_response(data) {
                digest.word(response.request_id);
                let mut items = response.items;
                digest.text(&items.count());
                while let Some(Ok(item)) = items.next() {
                    receipts(&item, 60 + *kind as u64 % 12, &mut digest);
                    if let Ok(body) = ethwire::message::decode_block_body(&item) {
                        envelopes(body.transactions, &mut digest);
                    }
                }
            }
        }
        10 => {
            digest.text(&rlpx::p2p::decode_disconnect(data));
            if let Ok(hello) = rlpx::p2p::decode_hello(data) {
                let local = [
                    rlpx::p2p::LocalCapability { name: b"eth", version: 68, message_count: 17 },
                    rlpx::p2p::LocalCapability { name: b"eth", version: 69, message_count: 18 },
                ];
                let mut shared = Vec::new();
                rlpx::p2p::negotiate(&local, hello.capabilities, &mut shared);
                for (index, capability) in shared.iter().enumerate() {
                    digest.word(capability.version);
                    assert_eq!(rlpx::p2p::route(&shared, capability.offset), Some((index, 0)));
                }
            }
        }
        _ => {
            if let Ok(header) = elnet::chain::parse_header(data) {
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

pub fn ethwire_seeds() -> Vec<Vec<u8>> {
    let hash = string(&[9; 32]);
    let transaction = crate::chain::sample_transaction(2);
    let log = list(&[string(&[7; 20]), list(&[hash.clone(), hash.clone()]), string(&[1, 2, 3])]);
    let receipt69 = list(&[string(&[2]), number(1), number(21000), list(&[log.clone()]), number(5), number(1)]);
    let typed68 = [vec![2u8], list(&[number(1), number(21000), string(&[0; 256]), list(&[log])])].concat();
    let bodies = list(&[list(&[string(&transaction)]), list(&[]), list(&[])]);
    let hello = list(&[number(5), string(b"peer/1"), list(&[list(&[string(b"eth"), number(68)]), list(&[string(b"eth"), number(69)])]), number(30303), string(&[4; 64])]);
    let mut status = Vec::new();
    ethwire::message::encode_status69(
        &ethwire::message::Status69 { version: 69, network_id: 8453, genesis_hash: [1; 32], fork_id: ethwire::ForkId { hash: [1, 2, 3, 4], next: 0 }, earliest_block: 1, latest_block: 2, latest_hash: [3; 32] },
        &mut status,
    );
    let with = |kind: u8, data: Vec<u8>| [vec![kind], data].concat();
    vec![
        with(0, status),
        with(0, list(&[number(68), number(8453), number(1), hash.clone(), hash.clone(), list(&[string(&[1, 2, 3, 4]), number(0)])])),
        with(1, list(&[number(7), list(&[number(100), number(64), number(0), number(1)])])),
        with(1, list(&[number(7), list(&[hash.clone(), number(64), number(0), number(1)])])),
        with(2, list(&[number(7), list(&[hash.clone(), hash.clone()])])),
        with(3, list(&[string(&transaction)])),
        with(4, list(&[number(7), list(&[string(&transaction)])])),
        with(5, list(&[list(&[hash.clone(), number(5)])])),
        with(6, list(&[string(&[2]), list(&[number(120)]), list(&[hash.clone()])])),
        with(7, list(&[number(1), number(9), hash.clone()])),
        with(8, list(&[number(7), list(&[list(&[string(&typed68)])])])),
        with(9, list(&[number(7), list(&[list(&[receipt69])])])),
        with(8, list(&[number(7), list(&[bodies])])),
        with(10, hello),
        with(11, crate::chain::sample_header()),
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
    rlpx::handshake::write_auth(&remote, &local_key, &random, &mut auth).unwrap();
    node.feed(&auth);
    let mut events = Vec::new();
    node.advance(local, &mut events);
    let wire = node.pending_output().to_vec();
    node.wrote(wire.len());
    let ack = rlpx::handshake::read_ack(&remote, &wire).unwrap();
    let secrets = rlpx::handshake::derive_secrets(true, &random.ephemeral_secret, &ack.remote_ephemeral_key, &random.nonce, &ack.remote_nonce, &auth, &wire[..ack.wire_len]).unwrap();
    Peer { session: rlpx::p2p::Session::new(&secrets), node }
}

pub fn rlpx_peer(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let node_secret = secret(4);
    let public_key = secp256k1::public_key(&node_secret).unwrap();
    let local = elnet::conn::Local { secret: &node_secret, public_key: &public_key, client_id: b"fuzz", listen_port: 1, versions: &[69, 68], snap_versions: &[] };
    let mut peer = rlpx_pair(&local);
    let mut wire = Vec::new();
    if kind & 0x80 != 0 {
        let _ = peer.session.write_message(rlpx::p2p::HELLO, data, &mut wire);
    } else {
        let hello = &ethwire_seeds()[13][1..];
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
        let _ = rlpx::ecies::encrypt(&public_key, &secret(7), &[9; 16], data, &prefix, &mut sealed);
        sealed.as_slice()
    };
    if kind & 2 == 0 {
        if let Ok(auth) = rlpx::handshake::read_auth(&node_secret, wire) {
            digest.bytes(&auth.remote_key);
            digest.bytes(&auth.remote_ephemeral_key);
            digest.word(auth.wire_len as u64);
        }
    } else if let Ok(ack) = rlpx::handshake::read_ack(&node_secret, wire) {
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
    rlpx::handshake::write_auth(&secret(5), &node_key, &random, &mut whole).unwrap();
    let mut whole_ack = vec![2];
    rlpx::handshake::write_ack(&node_key, &random, &mut whole_ack).unwrap();
    vec![[vec![1], auth].concat(), [vec![3], ack].concat(), whole, whole_ack]
}

pub fn backfill(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut sched = elnet::Scheduler::new(1, 40, None, elnet::SchedConfig::new());
    sched.add_peer(1, 0, 1000);
    let mut commands = Vec::new();
    sched.poll(0, &mut commands);
    let code = match kind >> 1 & 3 {
        0 => ethwire::message::BLOCK_HEADERS,
        1 => ethwire::message::BLOCK_BODIES,
        2 => ethwire::message::RECEIPTS,
        _ => *kind as u64,
    };
    let mut wire = Vec::new();
    for command in &commands {
        if let elnet::sched::Command::Send { payload, .. } = command {
            if let Ok(outer) = rlp::decode_exact(payload) {
                if let Some(Ok(id)) = outer.items().ok().and_then(|mut items| items.next()) {
                    wire = list(&[id.raw().to_vec(), data.to_vec()]);
                    break;
                }
            }
        }
    }
    commands.clear();
    sched.on_response(1, code, &wire, 5, &mut commands);
    sched.on_response(1, code, data, 6, &mut commands);
    sched.poll(9000, &mut commands);
    for command in &commands {
        match command {
            elnet::sched::Command::Send { message, payload, .. } => {
                digest.word(*message);
                digest.bytes(payload);
            }
            elnet::sched::Command::Drop { fault, .. } => digest.text(fault),
        }
    }
    let header = elnet::chain::parse_header(&crate::chain::sample_header()).unwrap();
    if let Ok(item) = rlp::decode_exact(data) {
        digest.text(&elnet::chain::validate_body(&header, &item));
        for version in [68, 69] {
            if let Ok(encoded) = elnet::chain::encode_receipts(&item, version) {
                digest.word(encoded.count as u64);
                digest.bytes(&encoded.root);
            }
        }
    }
    digest.word(sched.verified_headers() as u64);
    digest.finish()
}

pub fn backfill_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = ethwire_seeds()[10..13]
        .iter()
        .enumerate()
        .filter_map(|(index, seed)| {
            let outer = rlp::decode_exact(&seed[1..]).ok()?;
            let mut items = outer.items().ok()?;
            items.next()?.ok()?;
            Some([vec![[4u8, 5, 2][index]], items.next()?.ok()?.raw().to_vec()].concat())
        })
        .collect();
    seeds.push([vec![0], list(&[crate::chain::sample_header()])].concat());
    seeds
}

fn endpoint4(tag: u8) -> discv4::Endpoint {
    discv4::Endpoint::v4([10, 0, 0, tag], 30303, 30303)
}

pub fn discv4_packets(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    if kind & 0x80 != 0 {
        digest.word(discv4::packet::decode(data).is_ok() as u64);
        return digest.finish();
    }
    let peer = secret(5);
    let mut engine = discv4::Engine::new(secret(4), endpoint4(1), discv4::Config::standard()).unwrap();
    let (mut out, mut events) = (Vec::new(), Vec::new());
    let remote = discv4::Node { endpoint: endpoint4(2), key: secp256k1::public_key(&peer).unwrap() };
    engine.ping(&remote, 1_000_000, &mut out);
    let token = out.first().map(|sent| sent.bytes[..32].to_vec()).unwrap_or_default();
    let mut pong = Vec::new();
    let mut hash = [0u8; 32];
    hash[..token.len()].copy_from_slice(&token);
    discv4::packet::encode_pong(&peer, &endpoint4(1), &hash, 10_000, Some(1), &mut pong).unwrap();
    let _ = engine.handle(&[10, 0, 0, 2], 30303, &pong, 1_000_010, &mut out, &mut events);
    engine.start_lookup([7; 64], 1_000_020, &mut out, &mut events);
    engine.request_record(&keccak::keccak256_64(&remote.key), 1_000_020, &mut out);
    let mut packet = vec![0u8; 97];
    packet.push(kind & 0x7f);
    packet.extend_from_slice(data);
    let (signature, recovery) = secp256k1::sign_recoverable(&peer, &keccak::keccak256(&packet[97..])).unwrap();
    packet[32..96].copy_from_slice(&signature);
    packet[96] = recovery;
    let seal = keccak::keccak256(&packet[32..]);
    packet[..32].copy_from_slice(&seal);
    digest.word(engine.handle(&[10, 0, 0, 2], 30303, &packet, 1_000_030, &mut out, &mut events).is_ok() as u64);
    engine.poll(1_000_500, &mut out, &mut events);
    engine.poll(1_100_000, &mut out, &mut events);
    for sent in &out {
        digest.word(sent.bytes.len() as u64);
    }
    digest.word(events.len() as u64);
    digest.finish()
}

pub fn discv4_seeds() -> Vec<Vec<u8>> {
    let peer = secret(5);
    let node = discv4::Node { endpoint: endpoint4(9), key: secp256k1::public_key(&secret(9)).unwrap() };
    let mut packets: Vec<Vec<u8>> = vec![Vec::new(); 6];
    discv4::packet::encode_ping(&peer, &endpoint4(2), &endpoint4(1), 10_000, Some(3), &mut packets[0]).unwrap();
    discv4::packet::encode_pong(&peer, &endpoint4(1), &[1; 32], 10_000, Some(3), &mut packets[1]).unwrap();
    discv4::packet::encode_find_node(&peer, &[6; 64], 10_000, &mut packets[2]).unwrap();
    discv4::packet::encode_neighbors(&peer, &[node], 10_000, &mut packets[3]).unwrap();
    discv4::packet::encode_enr_request(&peer, 10_000, &mut packets[4]).unwrap();
    let mut seeds: Vec<Vec<u8>> = packets[..5].iter().map(|packet| packet[97..].to_vec()).collect();
    let record = enr_seeds().remove(0);
    seeds.push([vec![6], list(&[string(&[2; 32]), record])].concat());
    seeds.push([vec![0x80], packets[0].clone()].concat());
    seeds
}

fn endpoint5(tag: u8) -> discv5::Endpoint {
    discv5::Endpoint { ip: discv5::Ip::V4([10, 0, 0, tag]), port: 9000 }
}

fn record5(tag: u8) -> discv5::Enr {
    let ip = string(&[10, 0, 0, tag]);
    let port = number(9000);
    discv5::Enr::sign(&secret(tag), 1, &[(b"ip", &ip), (b"tcp", &port), (b"udp", &port)]).unwrap()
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
    let config = discv5::Config::new(discv5::DISCV5);
    let mut node = discv5::Discv5::new(&secret(4), record5(4), config, &[1; 32]).unwrap();
    let mut peer = discv5::Discv5::new(&secret(5), record5(5), config, &[2; 32]).unwrap();
    node.add_node(record5(5), 1000);
    peer.add_node(record5(4), 1000);
    let contact = discv5::Contact::from_enr(&record5(4)).unwrap();
    peer.ping(&contact, 1000);
    let first = peer.take_datagrams();
    if kind & 1 == 0 {
        node.handle_datagram(endpoint5(5), &first[0].bytes, 1000);
        if kind & 2 == 0 {
            for sent in node.take_datagrams() {
                peer.handle_datagram(endpoint5(4), &sent.bytes, 1000);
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
    node.handle_datagram(endpoint5(5), &wire, 1001);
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

fn same_packet5(wire: &[u8]) -> Option<u64> {
    let packet = discv5::packet::decode(&[0; 32], &discv5::DISCV5, wire).ok()?;
    let again = match packet.kind {
        discv5::packet::PacketKind::Message { src_id } => discv5::packet::encode_unauthenticated(&discv5::DISCV5, &src_id, &[0; 32], &packet.iv(), &packet.nonce, packet.message()),
        discv5::packet::PacketKind::WhoAreYou { id_nonce, enr_seq } => discv5::packet::encode_whoareyou(&discv5::DISCV5, &[0; 32], &packet.iv(), &packet.nonce, &id_nonce, enr_seq).0,
        discv5::packet::PacketKind::Handshake { .. } => wire.to_vec(),
    };
    assert_eq!(again, wire, "an accepted packet does not encode back to itself");
    let mut digest = Digest::new();
    digest.bytes(packet.record());
    digest.bytes(packet.message());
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

pub fn discv5_seeds() -> Vec<Vec<u8>> {
    let iv = [3u8; 16];
    let (whoareyou, _) = discv5::packet::encode_whoareyou(&discv5::DISCV5, &[0; 32], &iv, &[1; 12], &[2; 16], 5);
    let message = discv5::packet::encode_unauthenticated(&discv5::DISCV5, &[7; 32], &[0; 32], &iv, &[1; 12], &[9; 44]);
    vec![[vec![0x20], whoareyou].concat(), [vec![0x20], message].concat(), vec![0, 0, 20, 1], vec![4, 0, 60, 2], vec![6, 0, 0, 0]]
}

fn session5(node: &mut discv5::Discv5) -> Option<aesgcm::Aes128Gcm> {
    let (ours, theirs) = (record5(5), record5(4));
    let iv = [3u8; 16];
    let opening = discv5::packet::encode_unauthenticated(&discv5::DISCV5, ours.node_id(), theirs.node_id(), &iv, &[1; 12], &[9; 44]);
    node.handle_datagram(endpoint5(5), &opening, 1000);
    let reply = node.take_datagrams().pop()?;
    let packet = discv5::packet::decode(ours.node_id(), &discv5::DISCV5, &reply.bytes).ok()?;
    let start = discv5::handshake::initiate(&secret(5), ours.node_id(), theirs.public_key(), theirs.node_id(), packet.authenticated(), &secret(6))?;
    let cipher = aesgcm::Aes128Gcm::new(&start.keys.initiator_key);
    let hello = discv5::Message::Ping { id: discv5::RequestId::from_u64(1), enr_seq: 1 };
    let mut plain = Vec::new();
    hello.encode(&mut plain);
    let sealed = discv5::packet::encode_handshake(&discv5::DISCV5, ours.node_id(), theirs.node_id(), &iv, &[2; 12], &start.signature, &start.ephemeral_pubkey, ours.raw(), &cipher, &plain)?;
    node.handle_datagram(endpoint5(5), &sealed, 1001);
    Some(cipher)
}

pub fn discv5_messages(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut plain = vec![kind & 7];
    plain.extend_from_slice(data);
    if let Ok(message) = discv5::Message::decode(&plain) {
        let mut again = Vec::new();
        message.encode(&mut again);
        digest.bytes(&again);
        let once_more = discv5::Message::decode(&again);
        assert!(once_more.is_ok());
        let mut third = Vec::new();
        if let Ok(message) = once_more {
            message.encode(&mut third);
        }
        assert_eq!(again, third);
    }
    let config = discv5::Config::new(discv5::DISCV5);
    let mut node = discv5::Discv5::new(&secret(4), record5(4), config, &[1; 32]).unwrap();
    let cipher = session5(&mut node).unwrap();
    assert_eq!(node.session_count(), 1);
    absorb5(&mut node, &mut digest);
    let peer = discv5::Contact::from_enr(&record5(5)).unwrap();
    match kind >> 3 & 3 {
        0 => {
            node.ping(&peer, 1010);
        }
        1 => {
            node.find_node(&peer, &[256, 255, 0], 1010);
        }
        2 => {
            node.start_lookup(&[9; 32], 1010);
        }
        _ => {
            node.talk_request(&peer, b"fuzz", &[1], 1010);
        }
    }
    let _ = node.take_datagrams();
    let sealed = discv5::packet::encode_message(&discv5::DISCV5, record5(5).node_id(), record5(4).node_id(), &[4; 16], &[5; 12], &cipher, &plain).unwrap();
    node.handle_datagram(endpoint5(5), &sealed, 1020);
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
    let light = enr::Record::decode(input);
    let full = discv5::Enr::decode(input);
    if let Ok(record) = &light {
        let mut pairs = record.pairs();
        while let Some((key, value)) = pairs.next() {
            digest.bytes(key);
            digest.bytes(value.raw());
        }
        digest.text(&record.ip4());
        let verified = record.verify();
        digest.word(verified.is_ok() as u64);
        if full.is_ok() {
            assert!(verified.is_ok());
        }
    }
    if let Ok(record) = &full {
        assert!(light.is_ok());
        assert_eq!(record.raw(), input);
        digest.text(&(record.ip4(), record.udp4(), record.tcp4()));
        digest.word(clnet::record::is_chain(record, 8453) as u64);
        digest.text(&clnet::record::dialable::<keyops::Native>(record, 8453));
        digest.word(elnet::node::enr_fork_id(record).is_some() as u64);
        let mut text = Vec::new();
        record.to_text(&mut text);
        assert!(discv5::Enr::from_text(&text).is_ok_and(|again| again.raw() == input));
    }
    digest.finish()
}

pub fn enr_seeds() -> Vec<Vec<u8>> {
    let ip = string(&[10, 0, 0, 7]);
    let port = number(9222);
    let stack = string(&[0x85, 0x42, 0]);
    let fork = list(&[list(&[string(&[1, 2, 3, 4]), number(0)])]);
    let rich = discv5::Enr::sign(&secret(7), 3, &[(b"eth", &fork), (b"ip", &ip), (b"opstack", &stack), (b"tcp", &port), (b"udp", &port)]).unwrap();
    vec![rich.raw().to_vec(), record5(5).raw().to_vec()]
}

pub fn addresses(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut out = Vec::new();
    match kind % 8 {
        0 => {
            if let Ok(address) = multiaddr::Multiaddr::parse(data) {
                digest.text(&address);
            }
        }
        1 => {
            if let Ok(address) = multiaddr::Multiaddr::decode(data) {
                digest.text(&address);
            }
        }
        2 => {
            if multiaddr::base58::decode(data, &mut out).is_ok() {
                let mut again = Vec::new();
                multiaddr::base58::encode(&out, &mut again);
                assert_eq!(again, data);
            }
        }
        3 => {
            digest.word(enr::from_text(data, &mut out).is_ok() as u64);
            digest.word(discv5::Enr::from_text(data).is_ok() as u64);
        }
        4 => digest.text(&elnet::node::parse_enode(data)),
        5 => digest.word(discv5::Contact::from_enode(data).is_some() as u64),
        6 => {
            digest.word(multiaddr::PeerId::from_multihash(data).is_ok() as u64);
            digest.word(multiaddr::decode_public_key(data).is_ok() as u64);
        }
        _ => {
            digest.word(enr::base64url::decode(data, &mut out).is_ok() as u64);
        }
    }
    digest.bytes(&out);
    digest.finish()
}

pub fn address_seeds() -> Vec<Vec<u8>> {
    let mut text = vec![3];
    enr::to_text(&enr_seeds()[0], &mut text);
    let peer = multiaddr::PeerId::from_secp256k1(&secp256k1::compress_pubkey(&secp256k1::public_key(&secret(3)).unwrap()).unwrap());
    let mut base58 = vec![2];
    multiaddr::base58::encode(peer.as_bytes(), &mut base58);
    let enode = [b"enode://".to_vec(), vec![b'a'; 128], b"@10.0.0.1:30303".to_vec()].concat();
    let p2p = [b"\x00/ip4/10.0.0.1/tcp/9222/p2p/".to_vec(), base58[1..].to_vec()].concat();
    vec![
        text,
        base58,
        p2p,
        b"\x00/dns4/example.org/udp/9000/quic-v1".to_vec(),
        b"\x00/ip6/2001:db8::1/tcp/9222".to_vec(),
        vec![1, 4, 10, 0, 0, 1, 6, 0x24, 6],
        [vec![4], enode.clone()].concat(),
        [vec![5], enode].concat(),
        [vec![6], peer.as_bytes().to_vec()].concat(),
        b"\x07AAECAwQ".to_vec(),
    ]
}

fn keys(tag: u8) -> clnet::connection::Keys {
    clnet::connection::Keys { identity_secret: secret(tag), noise_static: [tag; 32], noise_ephemeral: [tag + 1; 32] }
}

fn shuttle(from: &mut clnet::connection::Connection, to: &mut clnet::connection::Connection) -> usize {
    let bytes = from.take_output();
    to.receive(&bytes);
    bytes.len()
}

fn events_of(connection: &mut clnet::connection::Connection, digest: &mut Digest) {
    for event in connection.take_events() {
        digest.text(&event);
    }
    digest.word(connection.take_output().len() as u64);
}

pub fn libp2p_open(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut node = clnet::connection::Connection::new(kind & 1 != 0, keys(20), None, &[], b"fuzz");
    let mut peer = clnet::connection::Connection::new(kind & 1 == 0, keys(30), None, &[], b"peer");
    for _ in 0..(kind >> 1 & 7) {
        shuttle(&mut node, &mut peer);
        shuttle(&mut peer, &mut node);
    }
    let split = data.len().min(1 + (*kind as usize >> 4) * 7);
    node.receive(&data[..split]);
    node.receive(&data[split..]);
    events_of(&mut node, &mut digest);
    let mut out = Vec::new();
    let _ = noise::decode_handshake_payload(data);
    digest.word(noise::verify_identity_payload(data, &[1; 32]).is_ok() as u64);
    digest.text(&noise::decode_ecdsa_signature(data));
    if let Ok(view) = identify::decode_identify(data) {
        digest.text(&view);
    }
    digest.word(identify::ping_echo(data, &mut out) as u64);
    digest.bytes(&out);
    digest.finish()
}

pub fn libp2p_open_seeds() -> Vec<Vec<u8>> {
    let mut payload = vec![0x02];
    noise::encode_identity_payload(&secret(8), &[1; 32], &mut payload).unwrap();
    let mut identity = vec![0x0e];
    identify::encode_identify(
        &identify::Identify { protocol_version: b"ipfs/1.0.0", agent_version: b"peer", public_key: &[8, 2, 18, 1, 7], listen_addresses: &[&[4, 10, 0, 0, 1, 6, 1, 1]], observed_address: &[4, 1, 1, 1, 1], protocols: &[b"/meshsub/1.1.0", b"/ipfs/ping/1.0.0"] },
        &mut identity,
    );
    vec![
        [vec![0], line(b"/multistream/1.0.0"), line(b"/noise")].concat(),
        [vec![1], line(b"/multistream/1.0.0"), line(b"/noise")].concat(),
        [vec![1], line(b"/multistream/1.0.0"), line(b"na")].concat(),
        [vec![2, 0, 32], vec![9; 32]].concat(),
        payload,
        identity,
    ]
}

fn line(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    multistream::put_message(&mut out, text);
    out
}

fn secured_node() -> (clnet::connection::Connection, noise::Transport) {
    let mut node = clnet::connection::Connection::new(false, keys(20), None, &[], b"fuzz");
    node.receive(&[line(b"/multistream/1.0.0"), line(b"/noise")].concat());
    node.take_output();
    let ours = keys(30);
    let mut identity = Vec::new();
    noise::encode_identity_payload(&ours.identity_secret, &x25519::public_key(&ours.noise_static), &mut identity).unwrap();
    let mut handshake = noise::Handshake::initiator(&ours.noise_static, &ours.noise_ephemeral, &identity).unwrap();
    let mut wire = Vec::new();
    handshake.start(&mut wire).unwrap();
    node.receive(&wire);
    wire.clear();
    assert!(handshake.receive(&node.take_output(), &mut wire).unwrap().complete);
    let mut transport = handshake.into_transport().unwrap();
    transport.seal(&[line(b"/multistream/1.0.0"), line(b"/yamux/1.0.0")].concat(), &mut wire).unwrap();
    node.receive(&wire);
    node.take_events();
    node.take_output();
    assert!(node.is_established());
    (node, transport)
}

pub fn yamux_frames(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    if kind & 1 == 0 {
        let mut session = if kind & 2 == 0 { yamux::Session::server(yamux::Config::DEFAULT) } else { yamux::Session::client(yamux::Config::DEFAULT) }.unwrap();
        let mut out = Vec::new();
        let mut events = Vec::new();
        let stream = session.open(&mut out).unwrap();
        let _ = session.send(stream, &[7; 300], &mut out);
        for part in data.chunks(1 + (*kind as usize >> 2)) {
            digest.text(&session.receive(part, &mut events, &mut out));
        }
        let _ = session.close(stream, &mut out);
        digest.text(&events);
        digest.bytes(&out);
        digest.word(session.stream_count() as u64);
        return digest.finish();
    }
    let (mut node, mut transport) = secured_node();
    let mut wire = Vec::new();
    for part in data.chunks(1 + data.len() / (1 + (*kind as usize >> 6))) {
        let _ = transport.seal(part, &mut wire);
    }
    node.receive(&wire);
    node.send_rpc(&[3, 1, 2, 3]);
    events_of(&mut node, &mut digest);
    digest.finish()
}

pub fn yamux_seeds() -> Vec<Vec<u8>> {
    let frame = |frame_type: u8, flags: u16, stream: u32, length: u32, body: &[u8]| {
        let mut out = Vec::new();
        yamux::put_header(&mut out, yamux::Header { frame_type, flags, stream, length });
        out.extend_from_slice(body);
        out
    };
    let mut seeds = Vec::new();
    for kind in [0u8, 1, 2, 3, 60, 61] {
        for stream in [1u32, 2, 7] {
            let line = b"\x13/multistream/1.0.0\n\x10/meshsub/1.1.0\n";
            seeds.push(
                [
                    vec![kind],
                    frame(1, 1, stream, 0, &[]),
                    frame(0, 0, stream, line.len() as u32, line),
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
        gossipsub::Config { max_seen: 3, max_pending_validation: 2, idontwant_bytes: 16, max_idontwant: 2, max_messages_per_heartbeat: 2, reject_penalty: 4, ..wide }
    } else {
        wide
    };
    let mut router = gossipsub::Router::new(config, 7);
    let mut events = Vec::new();
    router.subscribe(&topic(), 0);
    for key in 1..=3 {
        router.add_peer(key, gossipsub::PeerKind::Gossipsub, key == 1);
    }
    let split = input.first().map(|byte| *byte as usize % input.len()).unwrap_or(0);
    for (turn, body) in [input, &input[split..], input].into_iter().enumerate() {
        let Ok(view) = gossipsub::decode_rpc(body) else { continue };
        digest.text(&view);
        let mut ids = Vec::new();
        let mut plain = Vec::new();
        for message in &view.messages {
            let topic = message.topic.map(|span| span.of(body)).unwrap_or_default();
            ids.push(gossipsub::op_stack::message_id(topic, message.data.of(body), &mut plain).0);
        }
        let now = turn as u64 * 1500;
        router.handle_rpc(1 + turn as u64 % 2, body, &view, &ids, now, &mut events);
        for event in std::mem::take(&mut events) {
            digest.text(&event);
            if let gossipsub::Event::Message { index, id, .. } = event {
                let message = view.messages[index];
                let topic = message.topic.map(|span| span.of(body)).unwrap_or_default();
                let verdict = [gossipsub::Validation::Accept, gossipsub::Validation::Reject, gossipsub::Validation::Ignore][turn];
                router.report_validation(&id, topic, message.data.of(body), verdict, now, &mut events);
            }
        }
        assert!(router.seen_count() <= config.max_seen && router.held_count() <= config.max_pending_validation, "what is remembered and what is held stay bounded");
        router.heartbeat(now + 500, &mut events);
    }
    let mut frames = Vec::new();
    router.take_outbound(&mut frames);
    digest.word(frames.len() as u64);
    digest.finish()
}

pub fn gossip_rpc_seeds() -> Vec<Vec<u8>> {
    let field = |number: u32, body: &[u8]| {
        let mut out = Vec::new();
        protobuf::put_bytes_field(&mut out, number, body);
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
            digest.text(&block.withdrawals_trie_root());
            digest.text(&(block.has_blob_transaction(), block.compute_block_hash(envelope.parent_beacon_block_root)));
            for index in 0..block.transaction_count() {
                if let Some(raw) = block.transaction(index) {
                    digest.word(types::decode(raw).is_ok() as u64);
                }
            }
            for index in 0..block.withdrawal_count() {
                digest.word(block.withdrawal(index).is_some() as u64);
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
