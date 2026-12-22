use std::io::Write;

use elnet::node::parse_enode;
use elnet::{Config, DropReason, Event, Node};
use ethwire::message::Status;
use ethwire::ForkId;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn unhex32(text: &str) -> [u8; 32] {
    let text = text.trim_start_matches("0x");
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).expect("hex");
    }
    out
}

fn fork(id: &ForkId) -> String {
    format!("{}/{}", hex(&id.hash), id.next)
}

fn ip(address: &[u8; 4]) -> String {
    format!("{}.{}.{}.{}", address[0], address[1], address[2], address[3])
}

fn now_ms() -> u64 {
    sys::time::monotonic_nanos() / 1_000_000
}

fn count_votes(node: &mut Node, from: u64, to: u64, every: u64, seats: usize) {
    let mut number = from;
    let mut asked = false;
    let mut seated: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    while number <= to {
        node.poll(20).expect("poll");
        for event in node.take_events() {
            match event {
                Event::Ready { peer } => {
                    seated.insert(peer);
                }
                Event::Dropped { peer, .. } => {
                    seated.remove(&peer);
                }
                _ => {}
            }
        }
        if !asked && seated.len() >= seats {
            node.start_vote(number);
            asked = true;
        } else if asked && !node.vote_open() {
            asked = false;
            match node.vote() {
                Some(outcome) if outcome.ranges >= 3 && outcome.ranges == outcome.voters => {
                    println!("M\t{}\t{}\t{}", number, hex(&outcome.hash), outcome.ranges);
                    number += every;
                }
                Some(outcome) => println!("I\tvote\t{}\t{}\t{}/{}", number, hex(&outcome.hash), outcome.ranges, outcome.voters),
                None => println!("I\tvote\t{}\tnone\tpeers={}", number, seated.len()),
            }
        }
    }
}

fn walk(node: &mut Node, first: u64, last: u64, anchor: [u8; 32]) {
    let began = now_ms();
    let mut started = false;
    while node.walked_parent().is_none() {
        node.poll(20).expect("poll");
        node.take_events();
        if !started && node.stats().ready >= 8 {
            println!("I\twalking\tt={}ms", now_ms() - began);
            started = true;
        }
        if node.walk_left().is_none() && started {
            node.start_walk(first, last, anchor);
        }
    }
    println!("W\t{}\t{}\tt={}ms", first - 1, hex(&node.walked_parent().unwrap()), now_ms() - began);
}

fn main() {
    let mut secret = [0u8; 32];
    let mut seed = [0u8; 32];
    sys::file::fill_random(&mut secret).expect("random");
    sys::file::fill_random(&mut seed).expect("random");
    let mut config = Config::base_mainnet(&secret, &seed);
    config.udp_port = Some(0);
    let mut first: u64 = 0;
    let mut last: u64 = 0;
    let mut anchor: Option<[u8; 32]> = None;
    let mut bootnodes: Vec<String> = Vec::new();
    let mut peers: Vec<String> = Vec::new();
    let mut duration_ms: u64 = 300_000;
    let mut discover_only_ms: u64 = 0;
    let mut vote_every: u64 = 0;
    let mut vote_seats: usize = 8;
    let mut walking = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().expect("missing value");
        match arg.as_str() {
            "--first" => first = value().parse().expect("first"),
            "--last" => last = value().parse().expect("last"),
            "--vote-every" => vote_every = value().parse().expect("vote every"),
            "--vote-seats" => vote_seats = value().parse().expect("vote seats"),
            "--walk" => walking = true,
            "--anchor" => anchor = Some(unhex32(&value())),
            "--head-number" => config.head_number = value().parse().expect("head number"),
            "--head-hash" => config.head_hash = unhex32(&value()),
            "--head-timestamp" => config.head_timestamp = value().parse().expect("head timestamp"),
            "--bootnode" => bootnodes.push(value()),
            "--peer" => peers.push(value()),
            "--sepolia" => {
                let head = (config.head_number, config.head_hash, config.head_timestamp);
                config = Config::base_sepolia(&secret, &seed);
                config.udp_port = Some(0);
                if head.0 != 0 {
                    config.head_number = head.0;
                    config.head_hash = head.1;
                    config.head_timestamp = head.2;
                }
            }
            "--no-discovery" => config.udp_port = None,
            "--no-adopt" => config.adopt_peer_fork_id = false,
            "--eth68" => config.versions = vec![68],
            "--target-peers" => config.target_peers = value().parse().expect("target"),
            "--max-peers" => config.max_peers = value().parse().expect("max"),
            "--inflight" => config.sched.inflight_per_peer = value().parse().expect("inflight"),
            "--body-batch" => config.sched.body_batch = value().parse().expect("batch"),
            "--receipt-batch" => config.sched.receipt_batch = value().parse().expect("batch"),
            "--timeout-ms" => config.sched.request_timeout_ms = value().parse().expect("timeout"),
            "--duration-ms" => duration_ms = value().parse().expect("duration"),
            "--discover-only-ms" => discover_only_ms = value().parse().expect("duration"),
            other => panic!("unknown argument {}", other),
        }
    }
    let mut node = Node::new(config).expect("node");
    let ours = node.local_fork_id();
    println!("I\tlocal_fork_id\t{}\tudp_port\t{}", fork(&ours), node.udp_port());
    for text in &bootnodes {
        match discv5::Contact::from_enode(text.as_bytes()) {
            Some(contact) => node.add_bootnode(contact),
            None => println!("I\tbad_bootnode\t{}", text),
        }
    }
    for text in &peers {
        match parse_enode(text.as_bytes()) {
            Some((key, address, port)) => {
                node.add_peer(&key, address, port);
            }
            None => println!("I\tbad_peer\t{}", text),
        }
    }
    if vote_every != 0 {
        return count_votes(&mut node, first, last, vote_every, vote_seats);
    }
    if walking {
        return walk(&mut node, first, last, anchor.expect("--walk needs --anchor"));
    }
    let started = now_ms();
    let mut backfill_started: Option<u64> = None;
    let mut first_block_at: Option<u64> = None;
    let mut last_report = started;
    let mut blocks: u64 = 0;
    let mut payload_bytes: u64 = 0;
    let mut transactions: u64 = 0;
    let mut hellos: u64 = 0;
    let mut statuses: u64 = 0;
    let mut mismatched: u64 = 0;
    let mut drops: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut forks: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut enr_forks: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut clients: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let out = std::io::stdout();
    if discover_only_ms == 0 && last >= first && last > 0 {
        node.start_backfill(first, last, anchor);
        backfill_started = Some(started);
    }
    loop {
        node.poll(20).expect("poll");
        let now = now_ms();
        let mut lock = out.lock();
        for event in node.take_events() {
            match event {
                Event::Discovered { public_key, ip: address, port, fork_id } => {
                    let label = match &fork_id {
                        Some(id) => fork(id),
                        None => "none".to_string(),
                    };
                    *enr_forks.entry(label.clone()).or_insert(0) += 1;
                    writeln!(lock, "D\t{}:{}\t{}\t{}", ip(&address), port, label, hex(&public_key[0..8])).unwrap();
                }
                Event::Hello { peer, ip: address, port, client_id, version } => {
                    hellos += 1;
                    let client = String::from_utf8_lossy(&client_id).to_string();
                    *clients.entry(client.split('/').take(2).collect::<Vec<_>>().join("/")).or_insert(0) += 1;
                    writeln!(lock, "H\t{}\t{}:{}\teth/{}\t{}", peer, ip(&address), port, version, client).unwrap();
                }
                Event::Status { peer, status, ours, sent, verdict } => {
                    statuses += 1;
                    let (theirs, detail) = match &status {
                        Status::WithBlockRange(s) => {
                            (s.fork_id, format!("range={}..{} latest={}", s.earliest_block, s.latest_block, hex(&s.latest_hash[0..6])))
                        }
                        Status::WithTotalDifficulty(s) => (s.fork_id, format!("head={}", hex(&s.head_hash[0..6]))),
                    };
                    if theirs != ours {
                        mismatched += 1;
                    }
                    *forks.entry(fork(&theirs)).or_insert(0) += 1;
                    let sent_label = match &sent {
                        Some(id) => fork(id),
                        None => "none".to_string(),
                    };
                    writeln!(
                        lock,
                        "S\t{}\ttheirs={}\tours={}\tsent={}\teip2124={:?}\t{}",
                        peer,
                        fork(&theirs),
                        fork(&ours),
                        sent_label,
                        verdict,
                        detail
                    )
                    .unwrap();
                }
                Event::Ready { peer } => {
                    writeln!(lock, "R\t{}\tt={}ms", peer, now - started).unwrap();
                }
                Event::Dropped { peer, ip: address, port, reason, ready } => {
                    let label = match reason {
                        DropReason::Remote(code) => format!("remote_disconnect_0x{:02x}", code),
                        DropReason::ConnectFailed(errno) => format!("connect_errno_{}", errno),
                        other => format!("{:?}", other),
                    };
                    *drops.entry(format!("{}{}", if ready { "ready:" } else { "pre:" }, label)).or_insert(0) += 1;
                    writeln!(lock, "X\t{}\t{}:{}\tready={}\t{}", peer, ip(&address), port, ready, label).unwrap();
                }
            }
        }
        for block in node.take_blocks() {
            if first_block_at.is_none() {
                first_block_at = Some(now);
            }
            blocks += 1;
            transactions += block.transaction_count as u64;
            let size = block.header.len() + block.body.len() + block.receipts.len();
            payload_bytes += size as u64;
            writeln!(lock, "B\t{}\t{}\t{}\t{}", block.number, hex(&block.hash), block.transaction_count, size).unwrap();
        }
        if now - last_report >= 1000 {
            last_report = now;
            let stats = node.stats();
            writeln!(
                lock,
                "P\tt={}ms\tpeers={}/{}\tcandidates={}\ttable={}\tsessions={}\tudp={}/{}\tdials={}\tdial_fail={}\theaders={}\tblocks={}\tbytes_in={}",
                now - started,
                stats.ready,
                stats.peers,
                stats.candidates,
                stats.table,
                stats.sessions,
                stats.datagrams_in,
                stats.datagrams_out,
                stats.dials,
                stats.dial_failures,
                node.verified_headers(),
                blocks,
                stats.bytes_in
            )
            .unwrap();
        }
        drop(lock);
        if backfill_started.is_none() && discover_only_ms > 0 && now - started >= discover_only_ms {
            break;
        }
        if backfill_started.is_some() && node.is_done() {
            break;
        }
        if now - started >= duration_ms {
            break;
        }
    }
    let finished = now_ms();
    let stats = node.stats();
    println!("F\tblocks\t{}", blocks);
    println!("F\ttransactions\t{}", transactions);
    println!("F\tpayload_bytes\t{}", payload_bytes);
    println!("F\twire_bytes_in\t{}", stats.bytes_in);
    println!("F\twire_bytes_out\t{}", stats.bytes_out);
    println!("F\telapsed_ms\t{}", finished - started);
    match first_block_at {
        Some(at) => {
            let fetch_ms = (finished - at).max(1);
            println!("F\ttime_to_first_block_ms\t{}", at - started);
            println!("F\tblocks_per_s_total\t{:.1}", blocks as f64 * 1000.0 / (finished - started).max(1) as f64);
            println!("F\tblocks_per_s_steady\t{:.1}", blocks as f64 * 1000.0 / fetch_ms as f64);
            println!("F\tpayload_mb_per_s_total\t{:.2}", payload_bytes as f64 / 1048576.0 * 1000.0 / (finished - started).max(1) as f64);
            println!("F\tpayload_mb_per_s_steady\t{:.2}", payload_bytes as f64 / 1048576.0 * 1000.0 / fetch_ms as f64);
        }
        None => {}
    }
    println!("F\tpeers_ready\t{}", stats.ready);
    println!("F\thellos\t{}", hellos);
    println!("F\tstatuses\t{}", statuses);
    println!("F\tstatus_fork_mismatch\t{}", mismatched);
    println!("F\thandshakes\t{}", stats.handshakes);
    println!("F\tdials\t{}", stats.dials);
    println!("F\tdial_failures\t{}", stats.dial_failures);
    println!("F\tdiscovered\t{}", stats.discovered);
    println!("F\tdiscv5_table\t{}", stats.table);
    println!("F\tdatagrams\t{}/{}", stats.datagrams_in, stats.datagrams_out);
    for (label, count) in &forks {
        println!("F\tstatus_fork_id\t{}\t{}", label, count);
    }
    for (label, count) in &enr_forks {
        println!("F\tenr_fork_id\t{}\t{}", label, count);
    }
    for (label, count) in &clients {
        println!("F\tclient\t{}\t{}", label, count);
    }
    for (label, count) in &drops {
        println!("F\tdrop\t{}\t{}", label, count);
    }
    match node.sched_stats() {
        Some(s) => {
            println!("F\trequests\theaders={} bodies={} receipts={}", s.requests[0], s.requests[1], s.requests[2]);
            println!("F\tdelivered\theaders={} bodies={} receipts={}", s.delivered[0], s.delivered[1], s.delivered[2]);
            println!("F\ttimeouts\theaders={} bodies={} receipts={}", s.timeouts[0], s.timeouts[1], s.timeouts[2]);
            println!("F\tempty\theaders={} bodies={} receipts={}", s.empty[0], s.empty[1], s.empty[2]);
            println!("F\tinvalid\theaders={} bodies={} receipts={}", s.invalid[0], s.invalid[1], s.invalid[2]);
            println!("F\tlate\t{}", s.late);
        }
        None => {}
    }
    for peer in node.peers() {
        println!(
            "F\tpeer\t{}\t{}:{}\teth/{}\tready={}\trange={}..{}\tin={}\tout={}",
            peer.id,
            ip(&peer.ip),
            peer.port,
            peer.version,
            peer.ready,
            peer.earliest,
            peer.latest,
            peer.bytes_in,
            peer.bytes_out
        );
    }
    node.shutdown();
}
