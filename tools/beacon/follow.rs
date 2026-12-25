use std::io::Write;
use std::time::Instant;

use beacon::Network;
use lightclient::{BlobSource, LightClient, HeadEvent, Service, Settings};

use crate::vectors::{hex, unhex};

pub struct Run {
    pub network: Network,
    pub bootnodes: Vec<discv5::Enr>,
    pub checkpoints: Vec<[u8; 32]>,
    pub seconds: u64,
    pub peers: usize,
    pub payloads: bool,
    pub port: Option<u16>,
    pub blobs: Option<String>,
    pub blob_out: Option<String>,
}

fn wall_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn root(text: &str) -> [u8; 32] {
    unhex(text).try_into().expect("32 bytes")
}

fn say(service: &mut Service, network: &Network, events: Vec<HeadEvent>) {
    let now = wall_ms();
    let mut out = std::io::stdout().lock();
    for note in service.take_notes() {
        match note {
            lightclient::Note::Goodbye { conn, code, agent } => {
                writeln!(out, "N\t{now}\tGoodbye {{ conn: {conn}, code: {code} }}\t{}", String::from_utf8_lossy(&agent)).unwrap();
            }
            _ => writeln!(out, "N\t{now}\t{note:?}").unwrap(),
        }
    }
    for event in events {
        match event {
            HeadEvent::Payload { hash, header, body, bal } => {
                writeln!(out, "P\t{now}\t{}\t{}\t{}\t{}", hex(&hash), header.len(), body.len(), bal.len()).unwrap();
            }
            HeadEvent::Confirmed(head) => {
                let late = now as i64 - network.slot_start_ms(head.slot) as i64;
                writeln!(out, "H\t{now}\t{}\t{}\t{}\t{}\t{late}", head.slot, hex(&head.beacon_root), hex(&head.hash), head.signers).unwrap();
            }
            HeadEvent::Revealed(head) => {
                let late = now as i64 - network.slot_start_ms(head.slot) as i64;
                writeln!(out, "R\t{now}\t{}\t{}\t{}\t{}\t{late}", head.slot, hex(&head.beacon_root), hex(&head.hash), head.signers).unwrap();
            }
            HeadEvent::Finalized(last) => {
                writeln!(out, "F\t{now}\t{}\t{}\t{}\t{}", last.slot, hex(&last.beacon_root), hex(&last.hash), last.signers).unwrap();
            }
        }
    }
}

fn drain(service: &mut Service) -> Vec<HeadEvent> {
    use lightclient::HeadSource;
    let mut events = Vec::new();
    while let Some(event) = service.poll() {
        events.push(event);
    }
    events
}

pub fn run(run: Run, seed: [u8; 32]) {
    let settings = Settings {
        network: run.network.clone(),
        checkpoints: run.checkpoints,
        bootnodes: run.bootnodes,
        target_peers: run.peers,
        payloads: run.payloads,
        discovery: true,
    };
    let node = LightClient::new(settings, &seed, clnet::reactor::clock()).expect("node");
    let any = [0, 0, 0, 0];
    let mut service = Service::new(node, (any, run.port.unwrap_or(0)), run.port.map(|port| (any, port))).expect("sockets");
    let started = Instant::now();
    let mut wanted: Vec<(u64, [u8; 32], Vec<[u8; 32]>)> = run
        .blobs
        .map(|path| {
            std::fs::read_to_string(path)
                .expect("blob list")
                .lines()
                .map(|line| {
                    let words: Vec<&str> = line.split_whitespace().collect();
                    (words[0].parse().unwrap(), root(words[1]), words[2].split(',').map(root).collect())
                })
                .collect()
        })
        .unwrap_or_default();
    wanted.reverse();
    let mut said = 0;
    while started.elapsed().as_secs() < run.seconds {
        let events = drain(&mut service);
        say(&mut service, &run.network, events);
        let second = started.elapsed().as_secs();
        if second >= said {
            said = second + 10;
            let node = service.node();
            println!(
                "S\t{}\tpeers\t{}\theavy\t{}\thead\t{:?}\tfinal\t{:?}\t{:?}\t{:?}",
                second,
                node.friend_count(),
                node.heavy_count(),
                node.follower().head().map(|head| head.slot),
                node.follower().finalized().map(|last| last.slot),
                node.tally,
                node.net_stats(),
            );
        }
        if service.node().heavy_count() >= 1 {
            if let Some((slot, block, versioned)) = wanted.pop() {
                let result = service.blobs(slot, &block, &versioned);
                let report = service.last_report();
                match result {
                    Ok(blobs) => {
                        println!("B\t{slot}\tok\t{report:?}");
                        if let Some(folder) = &run.blob_out {
                            std::fs::write(format!("{folder}/{slot}.bin"), blobs.concat()).expect("blob file");
                        }
                    }
                    Err(fault) => println!("B\t{slot}\t{fault:?}\t{report:?}"),
                }
                if wanted.is_empty() {
                    println!("B\tdone\t{}", started.elapsed().as_secs());
                }
            }
        }
    }
    service.shutdown();
    println!("I\tdone\t{}", started.elapsed().as_secs());
}
