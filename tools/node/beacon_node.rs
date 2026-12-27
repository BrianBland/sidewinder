use std::sync::mpsc::channel;
use std::sync::Arc;

use crate::beacon_chain::unix_ms;
use crate::beacon_full::{Full, Wish};
use crate::beacon_http;
use crate::consensus::{self, Consensus, Sight, Trust};
use crate::halt;

struct Asked {
    network: String,
    datadir: String,
    checkpoints: Vec<[u8; 32]>,
    sources: Vec<String>,
    port: u16,
    peers: usize,
    blocks_from: String,
    compare_with: String,
    chain_port: u16,
    chain_peers: usize,
    api_port: Option<u16>,
}

fn read(args: &[String]) -> Asked {
    let mut asked = Asked { network: String::from("mainnet"), datadir: String::from("beacon-data"), checkpoints: Vec::new(), sources: Vec::new(), port: 9_100, peers: 25, blocks_from: String::new(), compare_with: String::new(), chain_port: 9_110, chain_peers: 60, api_port: None };
    for pair in args.chunks(2) {
        let [name, value] = pair else { halt::stop(&format!("{} needs a value", pair.join(" "))) };
        match name.as_str() {
            "--network" => asked.network = value.clone(),
            "--datadir" => asked.datadir = value.clone(),
            "--checkpoint" => asked.checkpoints.extend(value.split(',').map(|text| consensus::root(name, text))),
            "--checkpoint-state" => asked.sources.push(value.clone()),
            "--blocks-from" => asked.blocks_from = value.clone(),
            "--compare-with" => asked.compare_with = value.clone(),
            "--chain-port" => asked.chain_port = value.parse().unwrap_or_else(|_| halt::stop("--chain-port takes a port")),
            "--chain-peers" => asked.chain_peers = value.parse().unwrap_or_else(|_| halt::stop("--chain-peers takes a number")),
            "--api-port" => asked.api_port = Some(value.parse().unwrap_or_else(|_| halt::stop("--api-port takes a port"))),
            "--beacon-port" => asked.port = value.parse().unwrap_or_else(|_| halt::stop("--beacon-port takes a port")),
            "--beacon-peers" => asked.peers = value.parse().unwrap_or_else(|_| halt::stop("--beacon-peers takes a number")),
            _ => halt::stop(&format!("consensus: unknown option {}", name)),
        }
    }
    asked
}

fn chain_id_of(network: &str) -> u64 {
    match network {
        "mainnet" => 1,
        "sepolia" => 11_155_111,
        "hoodi" => 560_048,
        _ => halt::stop(&format!("--network {}: mainnet, sepolia or hoodi", network)),
    }
}

pub fn main(args: Vec<String>) {
    let asked = read(&args);
    let chain_id = chain_id_of(&asked.network);
    let Some((network, name)) = consensus::network_of(chain_id) else { return };
    if let Err(error) = std::fs::create_dir_all(&asked.datadir) {
        halt::stop(&format!("{}: {}", asked.datadir, error));
    }
    let (trust, roots) = Trust::read(&asked.datadir, &asked.checkpoints, network.preset.slots_per_epoch, network.slot_at(unix_ms())).unwrap_or_else(|reason| halt::stop(&reason));
    let wish = Wish {
        network: network.clone(),
        name,
        chain_id,
        folder: asked.datadir.clone(),
        sources: asked.sources.clone(),
        blocks_from: asked.blocks_from.clone(),
        port: asked.chain_port,
        peers: asked.chain_peers,
        api: asked.api_port.map(|port| ([127, 0, 0, 1], port)),
        statics: Vec::new(),
    };
    let full = Arc::new(Full::start(wish, None).unwrap_or_else(|reason| halt::stop(&reason)));
    let settings = lightclient::Settings { network: network.clone(), checkpoints: roots, bootnodes: consensus::bootnodes_of(chain_id), target_peers: asked.peers, payloads: false, discovery: true };
    let (_orders, orders) = channel();
    let hearing = Arc::clone(&full);
    let tell = move |sight: Sight| hearing.hear(&sight);
    let mut light = Consensus::start(settings, crate::run::random(), asked.port, orders, trust, Box::new(tell)).unwrap_or_else(|reason| halt::stop(&reason));
    let source = if asked.compare_with.is_empty() { &asked.blocks_from } else { &asked.compare_with };
    beacon_http::compare(source, &network, &full.events);
    light.stop();
    full.stop();
}
