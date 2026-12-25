mod census;
mod follow;
mod vectors;

use beacon::Network;

fn argument(name: &str) -> Option<String> {
    let mut arguments = std::env::args().skip(2);
    while let Some(argument) = arguments.next() {
        if argument == name {
            return arguments.next();
        }
    }
    None
}

fn number(name: &str, default: u64) -> u64 {
    argument(name).map_or(default, |value| value.parse().unwrap_or_else(|_| panic!("{name} needs a number")))
}

fn seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    sys::file::fill_random(&mut seed).expect("getrandom");
    seed
}

fn network_named(name: &str) -> (Network, Vec<discv5::Enr>) {
    match name {
        "mainnet" => (Network::mainnet(), clnet::bootnodes::parse(&clnet::ethereum_bootnodes::MAINNET)),
        "sepolia" => (Network::sepolia(), clnet::bootnodes::parse(&clnet::ethereum_bootnodes::SEPOLIA)),
        "hoodi" => (Network::hoodi(), clnet::bootnodes::parse(&clnet::ethereum_bootnodes::HOODI)),
        _ => panic!("unknown network {name}"),
    }
}

fn check_bootstrap(network: &Network, path: &str) {
    let bytes = std::fs::read(path).expect("file");
    let slot = beacon::light::number(&bytes[if bytes.len() == 25_472 { 0..8 } else { 0..0 }]);
    let types = beacon::types::Types::new(network.preset, network.fork_of_slot(slot));
    let bootstrap = beacon::light::bootstrap_of(network, &types, &bytes).expect("it does not decode");
    let root = bootstrap.header.beacon.root;
    println!("slot {slot} {:?} root {} sound {}", types.fork, vectors::hex(&root), bootstrap.header.sound);
    match beacon::store::Store::new(network, &root, &bootstrap) {
        Ok(_) => println!("accepted"),
        Err(fault) => println!("refused: {fault:?}"),
    }
}

fn main() {
    let command = std::env::args().nth(1).unwrap_or_default();
    match command.as_str() {
        "census" => {
            let networks = [("mainnet", Network::mainnet()), ("sepolia", Network::sepolia()), ("hoodi", Network::hoodi())];
            let mut bootnodes = clnet::bootnodes::parse(&clnet::ethereum_bootnodes::MAINNET);
            bootnodes.extend(clnet::bootnodes::parse(&clnet::ethereum_bootnodes::SEPOLIA));
            bootnodes.extend(clnet::bootnodes::parse(&clnet::ethereum_bootnodes::HOODI));
            census::run(number("--seconds", 600), seed(), bootnodes, &networks, &mut std::io::stdout().lock());
        }
        "follow" => {
            let name = argument("--network").unwrap_or_else(|| "mainnet".to_string());
            let (network, bootnodes) = network_named(&name);
            let checkpoints = argument("--checkpoint").expect("follow needs --checkpoint ROOT[,ROOT]");
            let run = follow::Run {
                network,
                bootnodes,
                checkpoints: checkpoints.split(',').map(|text| vectors::unhex(text).try_into().expect("32 bytes")).collect(),
                seconds: number("--seconds", 600),
                peers: number("--peers", 24) as usize,
                payloads: !std::env::args().any(|argument| argument == "--no-payloads"),
                port: argument("--port").map(|port| port.parse().expect("port")),
                blobs: argument("--blobs"),
                blob_out: argument("--blob-out"),
            };
            follow::run(run, seed());
        }
        "bootstrap" => {
            let name = argument("--network").unwrap_or_else(|| "mainnet".to_string());
            check_bootstrap(&network_named(&name).0, &argument("--file").expect("bootstrap needs --file"));
        }
        "vectors" => {
            let root = argument("--root").expect("vectors needs --root");
            if !vectors::run(std::path::Path::new(&root), argument("--only")) {
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("usage: driver census [--seconds N] | follow --network NAME --checkpoint ROOT[,ROOT] [--seconds N] | bootstrap --network NAME --file SSZ | vectors --root DIR [--only KIND]");
            std::process::exit(2);
        }
    }
}
