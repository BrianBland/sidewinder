use clnet::Config;
use clnet::Event;
use clnet::Node;
use clnet::Reactor;
use std::io::Write;

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{:02x}", byte));
    }
    text
}

fn base58(peer: &multiaddr::PeerId) -> String {
    let mut out = Vec::new();
    peer.to_base58(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn argument(name: &str, default: u64) -> u64 {
    let args: Vec<String> = std::env::args().collect();
    let mut index = 1;
    while index + 1 < args.len() {
        if args[index] == name {
            return args[index + 1].parse().unwrap_or(default);
        }
        index += 2;
    }
    default
}

fn main() {
    let seconds = argument("--seconds", 180);
    let udp_port = argument("--udp-port", 0) as u16;
    let target = argument("--target-peers", 30) as usize;
    let mut seed = [0u8; 32];
    sys::file::fill_random(&mut seed).expect("getrandom");
    let mut config = if argument("--chain", 8453) == 84532 { Config::base_sepolia() } else { Config::base_mainnet() };
    config.target_peers = target;
    config.trace_rpc = argument("--trace", 0) != 0;
    config.relay = argument("--relay", 1) != 0;
    config.gossip.penalty_threshold = argument("--penalty-threshold", config.gossip.penalty_threshold as u64) as u32;
    if config.max_peers < target {
        config.max_peers = target;
    }
    let listen_port = argument("--listen-port", 0) as u16;
    if listen_port != 0 {
        config.advertise_tcp_port = Some(listen_port);
    }
    let static_port = argument("--static-port", 0) as u16;
    if static_port != 0 {
        config.discovery = false;
        config.bootnodes = Vec::new();
    }
    let mut node = Node::new(config, &seed).expect("node");
    if static_port != 0 {
        node.add_static_peer(None, [127, 0, 0, 1], static_port);
    }
    let listen = if listen_port != 0 { Some(([0, 0, 0, 0], listen_port)) } else { None };
    let mut reactor = Reactor::new(node, ([0, 0, 0, 0], udp_port), listen).expect("sockets");
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "I\tpeer\t{}\tudp\t{}", base58(&reactor.node().local_peer()), reactor.udp_port().unwrap_or(0)).unwrap();
    let started = clnet::reactor::clock();
    let mut next_stats = started.mono_ms + 5_000;
    loop {
        reactor.run_once(20);
        let now = clnet::reactor::clock();
        for event in reactor.take_events() {
            match event {
                Event::Block(block) => {
                    let millis = block.millis_part.map(|part| part as i64).unwrap_or(-1);
                    let slot_ms = block.timestamp as i64 * 1000 + if millis < 0 { 0 } else { millis };
                    writeln!(
                        out,
                        "B\t{}\t0x{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t0x{}",
                        block.number,
                        hex(&block.hash),
                        block.transaction_count,
                        block.timestamp,
                        millis,
                        block.received_wall_ms,
                        block.received_wall_ms as i64 - slot_ms,
                        block.conn,
                        block.gas_used,
                        hex(&block.parent_hash),
                    )
                    .unwrap();
                }
                Event::PeerConnected { conn, peer, ip, port, outbound } => {
                    writeln!(out, "P\tconnected\t{}\t{}\t{}.{}.{}.{}:{}\t{}\t{}", conn, base58(&peer), ip[0], ip[1], ip[2], ip[3], port, outbound, now.mono_ms - started.mono_ms).unwrap();
                }
                Event::PeerGossipReady { conn, legacy } => {
                    writeln!(out, "P\tgossip\t{}\t{}", conn, if legacy { "/meshsub/1.0.0" } else { "/meshsub/1.1.0" }).unwrap();
                }
                Event::PeerIdentified { conn, agent, gossip } => {
                    writeln!(out, "P\tidentified\t{}\t{}\t{}", conn, String::from_utf8_lossy(&agent), gossip).unwrap();
                }
                Event::PeerClosed { conn, reason, established, received_bytes } => {
                    writeln!(out, "P\tclosed\t{}\t{:?}\t{}\t{}\t{}", conn, reason, established, now.mono_ms - started.mono_ms, received_bytes).unwrap();
                }
                Event::Rejected { conn, error } => {
                    writeln!(out, "R\t{}\t{:?}", conn, error).unwrap();
                }
                Event::RpcTrace { conn, inbound, summary } => {
                    writeln!(out, "T\t{}\t{}\t{}\t{:?}", now.mono_ms - started.mono_ms, conn, if inbound { "in" } else { "out" }, summary).unwrap();
                }
                Event::ExternalAddress { ip, udp_port, advertised } => {
                    writeln!(out, "I\texternal\t{}.{}.{}.{}:{}\tadvertised\t{}", ip[0], ip[1], ip[2], ip[3], udp_port, advertised).unwrap();
                }
                Event::Ignored { conn, reason } => {
                    writeln!(out, "G\t{}\t{:?}", conn, reason).unwrap();
                }
            }
        }
        if now.mono_ms >= next_stats {
            next_stats = now.mono_ms + 5_000;
            let node = reactor.node();
            let topic = node.topic(0).to_vec();
            writeln!(
                out,
                "S\t{}\tpeers\t{}\tconns\t{}\tmesh\t{}\tcandidates\t{}\ttable\t{}\t{:?}",
                (now.mono_ms - started.mono_ms) / 1000,
                node.established_count(),
                node.connection_count(),
                node.mesh_size(&topic),
                node.candidate_count(),
                node.discovery_table_len(),
                node.stats(),
            )
            .unwrap();
        }
        out.flush().unwrap();
        if now.mono_ms - started.mono_ms >= seconds * 1000 {
            break;
        }
    }
    reactor.shutdown();
    writeln!(out, "I\tdone").unwrap();
}
