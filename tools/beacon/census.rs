use beacon::{ForkId, Network};
use discv5::{Contact, Discv5, Endpoint, Enr, Event, Ip};
use keyed::{HashMap, HashSet};
use std::collections::VecDeque;
use std::io::Write;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

const QUERIES_PER_SECOND: f64 = 60.0;

fn text(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn number(bytes: &[u8]) -> u64 {
    bytes.iter().take(8).fold(0, |total, byte| total << 8 | *byte as u64)
}

pub fn run(seconds: u64, seed: [u8; 32], bootnodes: Vec<Enr>, networks: &[(&str, Network)], out: &mut impl Write) {
    let mut entropy = discv5::entropy::Entropy::new(&seed);
    let (secret, _) = entropy.secret_key();
    let local = Enr::sign(&secret, 1, &[]).expect("local record");
    let mut config = discv5::Config::new(discv5::DISCV5);
    config.max_sessions = 4096;
    let mut service = Discv5::new(&secret, local, config, &entropy.secret_key().0).expect("discv5");
    let socket = UdpSocket::bind("0.0.0.0:0").expect("udp");
    socket.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    let started = Instant::now();
    let mut known: HashMap<[u8; 32], Enr> = HashMap::default();
    let mut waiting: VecDeque<[u8; 32]> = VecDeque::new();
    let mut answered: HashSet<[u8; 32]> = HashSet::default();
    for record in bootnodes {
        waiting.push_back(*record.node_id());
        known.insert(*record.node_id(), record);
    }
    let mut asked: u64 = 0;
    let mut buffer = [0u8; 2048];
    while started.elapsed().as_secs() < seconds {
        let now = started.elapsed().as_millis() as u64;
        while (asked as f64) < started.elapsed().as_secs_f64() * QUERIES_PER_SECOND {
            let Some(id) = waiting.pop_front() else { break };
            if let Some(contact) = Contact::from_enr(&known[&id]) {
                service.find_node(&contact, &[256, 255, 254], now);
                asked += 1;
            }
        }
        service.tick(now);
        for datagram in service.take_datagrams() {
            if let Ip::V4(ip) = datagram.to.ip {
                let _ = socket.send_to(&datagram.bytes, (std::net::Ipv4Addr::from(ip), datagram.to.port));
            }
        }
        if let Ok((length, std::net::SocketAddr::V4(from))) = socket.recv_from(&mut buffer) {
            service.handle_datagram(Endpoint { ip: Ip::V4(from.ip().octets()), port: from.port() }, &buffer[..length], now);
        }
        for event in service.take_events() {
            if let Event::Nodes { node_id, records, .. } = event {
                answered.insert(node_id);
                for record in records {
                    let id = *record.node_id();
                    match known.get(&id) {
                        Some(old) if old.seq() >= record.seq() => {}
                        Some(_) => {
                            known.insert(id, record);
                        }
                        None => {
                            waiting.push_back(id);
                            known.insert(id, record);
                        }
                    }
                }
            }
        }
    }
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let mut digests: Vec<(&str, [u8; 4])> = Vec::new();
    for (name, network) in networks {
        digests.push((name, network.digest_at(network.epoch_of(network.slot_at(wall)))));
    }
    writeln!(out, "I\tknown\t{}\tasked\t{}\tanswered\t{}\twaiting\t{}", known.len(), asked, answered.len(), waiting.len()).unwrap();
    for (id, record) in &known {
        let Some(fork) = record.get_bytes(b"eth2").and_then(ForkId::decode) else { continue };
        let name = digests.iter().find(|(_, digest)| *digest == fork.digest).map_or("other", |(name, _)| name);
        writeln!(
            out,
            "N\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            name,
            text(id),
            record.get_bytes(b"cgc").map_or(-1, |value| number(value) as i64),
            record.tcp4().is_some() && record.ip4().is_some(),
            record.get_bytes(b"quic").is_some(),
            answered.contains(id),
            text(&fork.digest),
            record.get_bytes(b"syncnets").map_or(0, number),
        )
        .unwrap();
    }
}
