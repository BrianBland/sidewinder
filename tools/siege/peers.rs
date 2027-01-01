use crate::chain::{self, Made};
use elnet::serve;
use ethwire::message;

pub const SIGNER: [u8; 32] = [0x77; 32];

struct Peer {
    node: elnet::Node,
    blocks: Vec<Made>,
    name: String,
    mute: bool,
    late_ms: u64,
}

impl Peer {
    fn reply_to(&self, ask: &elnet::Ask) -> Vec<u8> {
        let (mut items, mut out): (Vec<&[u8]>, Vec<u8>) = (Vec::new(), Vec::new());
        let id = serve::request_id(ask.kind, ask.version, &ask.data).unwrap();
        if ask.kind == serve::Kind::Headers {
            let request = message::decode_get_block_headers(&ask.data).unwrap();
            let first = self.blocks.iter().position(|made| match request.start {
                message::BlockId::Hash(hash) => made.hash == hash,
                message::BlockId::Number(number) => made.number == number,
            });
            if let Some(first) = first {
                items.extend(self.blocks[..=first].iter().rev().take(request.limit as usize).map(|made| made.header.as_slice()));
            }
        } else if ask.kind == serve::Kind::Bodies {
            let mut hashes = message::decode_hash_request(&ask.data).unwrap().hashes;
            while let Some(Ok(hash)) = hashes.next() {
                items.extend(self.blocks.iter().find(|made| made.hash == hash).map(|made| made.body.as_slice()));
            }
        }
        message::encode_response(id, &items, &mut out);
        out
    }

    fn answer(&mut self) {
        for ask in self.node.take_asks() {
            let mut packed = Vec::new();
            serve::pack_literal(&self.reply_to(&ask), &mut packed);
            self.node.answer(ask.peer, ask.ticket, &packed, elnet::Cost { reads: 0, micros: 0 });
        }
    }
}

fn octets(text: &str) -> [u8; 4] {
    let parts: Vec<u8> = text.split('.').map(|part| part.parse().unwrap()).collect();
    [parts[0], parts[1], parts[2], parts[3]]
}

fn signer() -> [u8; 20] {
    let mut address = [0u8; 20];
    address.copy_from_slice(&keccak::keccak256(&secp256k1::public_key(&SIGNER).unwrap())[12..]);
    address
}

fn envelope_of(made: &Made, chain_id: u64) -> Vec<u8> {
    let header = types::decode_header(made.header.as_slice()).ok().unwrap();
    let transactions = node::transactions_of(made.body.as_slice()).unwrap();
    let mut ssz = Vec::new();
    payload::encode_payload(payload::Version::V4, &header, &made.hash, transactions.as_slice(), &mut ssz).ok().unwrap();
    let mut signature = [0u8; 65];
    let mut envelope = Vec::new();
    payload::encode_envelope(payload::Version::V4, &signature, header.parent_beacon_block_root, &ssz, &mut envelope).ok().unwrap();
    let hash = payload::Envelope::decode(payload::Version::V4, &envelope).ok().unwrap().signing_hash(chain_id);
    let (compact, parity) = secp256k1::sign_recoverable(&SIGNER, &hash).unwrap();
    signature[0..64].copy_from_slice(&compact);
    signature[64] = parity;
    envelope[0..65].copy_from_slice(&signature);
    envelope
}

struct Voice {
    reactor: clnet::reactor::Reactor,
    blocks: Vec<Made>,
    at: usize,
    every_ms: u64,
    cue: Option<String>,
    said_at: u64,
    chain_id: u64,
}

impl Voice {
    fn speak(&mut self) {
        self.reactor.run_once(1);
        self.reactor.take_events();
        let now = clnet::reactor::clock();
        let listening = {
            let node = self.reactor.node();
            node.swarm.mesh_size(&node.topic) > 0
        };
        if self.cue.as_ref().is_some_and(|cue| !std::path::Path::new(cue).exists()) {
            return;
        }
        self.cue = None;
        if !listening || self.at >= self.blocks.len() || now.mono_ms - self.said_at < self.every_ms {
            return;
        }
        let made = &self.blocks[self.at];
        let mut packed = Vec::new();
        payload::compress_envelope(&envelope_of(made, self.chain_id), &mut packed).ok().unwrap();
        let node = self.reactor.node_mut();
        let told = node.publish(&node.topic.clone(), &packed, now);
        println!("SAID {} 0x{} {:?}", made.number, chain::text(&made.hash), told);
        self.said_at = now.mono_ms;
        self.at += 1;
    }
}

pub fn serve(args: &[String]) {
    let genesis = genesis::decode(std::fs::read(chain::value(args, "--genesis").unwrap()).unwrap().as_slice()).unwrap();
    let mut peers: Vec<Peer> = Vec::new();
    for (index, spec) in chain::values(args, "--peer").iter().enumerate() {
        let parts: Vec<&str> = spec.split(',').collect();
        let upto: u64 = parts[2].parse().unwrap();
        let claim: u64 = parts[3].parse().unwrap();
        let mut config = elnet::Config::base_mainnet(&[index as u8 + 1; 32], &[index as u8 + 101; 32]);
        config.bind_ip = octets(parts[0]);
        config.tcp_port = Some(0);
        config.network_id = genesis.config.chain_id;
        config.genesis_hash = genesis.hash();
        config.genesis_timestamp = genesis.timestamp;
        config.time_forks = Vec::new();
        config.head_number = claim;
        config.head_timestamp = genesis.timestamp.saturating_add(claim);
        config.serve = Some(elnet::Limits::of(10_000, 1));
        let mut first = Made { number: 0, hash: genesis.hash(), header: Vec::new(), body: chain::block_body(&[]), receipts: vec![0xc0] };
        genesis.header(genesis::state_root(genesis.accounts.as_slice())).encode(&mut first.header);
        let blocks: Vec<Made> = std::iter::once(first).chain(chain::load(parts[1]).into_iter().filter(|made| made.number <= upto)).collect();
        config.head_hash = blocks.last().unwrap().hash;
        let node = elnet::Node::new(config).unwrap();
        println!("ENODE enode://{}@{}:{}", chain::text(node.public_key()), parts[0], node.tcp_port());
        peers.push(Peer { node, blocks, name: parts[0].to_string(), mute: parts.get(4) == Some(&"mute"), late_ms: parts.get(4).and_then(|text| text.strip_prefix("late")).map_or(0, |text| text.parse().unwrap()) });
    }
    let mut voices: Vec<Voice> = Vec::new();
    for (index, spec) in chain::values(args, "--voice").iter().enumerate() {
        let parts: Vec<&str> = spec.split(',').collect();
        let config = clnet::Config::new(genesis.config.chain_id, signer(), Vec::new());
        let from: u64 = parts[2].parse().unwrap();
        let node = clnet::Node::new(config, &[index as u8 + 1; 32]).unwrap();
        let reactor = clnet::reactor::Reactor::new(node, (octets(parts[0]), 0), Some((octets(parts[0]), 0))).ok().unwrap();
        println!("VOICE {}:{}", parts[0], reactor.tcp_port().unwrap());
        let blocks: Vec<Made> = chain::load(parts[1]).into_iter().filter(|made| made.number >= from).collect();
        voices.push(Voice { reactor, blocks, at: 0, every_ms: parts[3].parse().unwrap(), cue: parts.get(4).map(|text| text.to_string()), said_at: 0, chain_id: genesis.config.chain_id });
    }
    println!("SIGNER 0x{}", chain::text(&signer()));
    println!("SERVING");
    let mut met: Option<std::time::Instant> = None;
    loop {
        for peer in peers.iter_mut() {
            if (peer.mute && peer.node.stats().ready > 0) || (peer.late_ms > 0 && met.is_none_or(|met| met.elapsed().as_millis() < peer.late_ms as u128)) {
                continue;
            }
            peer.node.poll(0).unwrap();
            peer.answer();
            for event in peer.node.take_events() {
                match event {
                    elnet::Event::Ready { .. } => {
                        println!("READY {}", peer.name);
                        met.get_or_insert_with(std::time::Instant::now);
                    }
                    elnet::Event::Dropped { reason, ready: true, .. } => println!("DROPPED {} {:?}", peer.name, reason),
                    _ => {}
                }
            }
        }
        for voice in voices.iter_mut() {
            voice.speak();
        }
        std::thread::sleep(std::time::Duration::from_micros(300));
    }
}
