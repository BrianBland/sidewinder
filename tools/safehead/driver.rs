#[path = "../node/l1.rs"]
mod l1;

use elnet::node::parse_enode;
use elnet::{Config, Node};
use l1::Verdict;
use safehead::Step;
use std::time::{Duration, Instant};

fn unhex32(text: &str) -> [u8; 32] {
    hex::decode_into_array::<32>(text.as_bytes()).expect("hash")
}

fn text(hash: &[u8; 32]) -> String {
    let mut out = Vec::new();
    hex::encode_prefixed(hash, &mut out);
    String::from_utf8(out).unwrap()
}

fn main() {
    let (mut secret, mut seed) = ([0u8; 32], [0u8; 32]);
    sys::file::fill_random(&mut secret).expect("random");
    sys::file::fill_random(&mut seed).expect("random");
    let mut config = Config::base_mainnet(&secret, &seed);
    config.udp_port = Some(0);
    let cfg = &chainspec::BASE_MAINNET;
    let (mut first, mut last, mut lead, mut seconds) = (0u64, 0u64, 10u64, 600u64);
    let mut anchor = [0u8; 32];
    let (mut execution, mut beacon) = (String::new(), String::new());
    let (mut bootnodes, mut peers) = (Vec::new(), Vec::new());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args.next().expect("missing value");
        match arg.as_str() {
            "--first" => first = value.parse().expect("first"),
            "--last" => last = value.parse().expect("last"),
            "--anchor" => anchor = unhex32(&value),
            "--timestamp" => config.head_timestamp = value.parse().expect("timestamp"),
            "--lead" => lead = value.parse().expect("lead"),
            "--seconds" => seconds = value.parse().expect("seconds"),
            "--l1" => execution = value,
            "--beacon" => beacon = value,
            "--bootnode" => bootnodes.push(value),
            "--peer" => peers.push(value),
            other => panic!("unknown argument {}", other),
        }
    }
    config.head_number = last;
    config.head_hash = anchor;
    let started = Instant::now();
    let deadline = Duration::from_secs(seconds);
    let mut node = Node::new(config).expect("node");
    for contact in bootnodes.iter().filter_map(|text| discv5::Contact::from_enode(text.as_bytes())) {
        node.add_bootnode(contact);
    }
    for (key, address, port) in peers.iter().filter_map(|text| parse_enode(text.as_bytes())) {
        node.add_peer(&key, address, port);
    }
    node.start_backfill(first, last, Some(anchor));
    let mut steps: Vec<Step> = Vec::new();
    while !node.is_done() {
        assert!(started.elapsed() < deadline, "peers sent only {} blocks", steps.len());
        node.poll(20).expect("poll");
        let _ = node.take_events();
        for block in node.take_blocks() {
            let transactions = node::transactions_of(&block.body).expect("body");
            let parent_hash = node::parse_header(&block.header).expect("header").parent_hash;
            steps.push(Step { number: block.number, hash: block.hash, parent_hash, header: block.header, first_transaction: transactions[0].to_vec() });
        }
    }
    node.shutdown();
    println!("F\tblocks\t{}\tms\t{}", steps.len(), started.elapsed().as_millis());
    let table: Vec<_> = steps.iter().map(|step| step.hash).collect();
    let watch = l1::start(cfg, l1::Access::Node { execution, beacon }, steps, first + lead, l1::Doubt { every: 0, above: 0 });
    let mut safe = first + lead;
    while started.elapsed() < deadline {
        let Some((_, verdict)) = watch.hear(0) else {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        };
        match verdict {
            Verdict::Safe(block, origin) => {
                assert!(block.hash == table[(block.number - first) as usize]);
                println!("S\t{}\t{}\tl1\t{}\tat_ms\t{}", block.number, text(&block.hash), origin, started.elapsed().as_millis());
                safe = block.number;
            }
            Verdict::Reset(block) => println!("X\t{}\t{}", block.number, text(&block.hash)),
            Verdict::Finalized(block) => println!("Z\t{}\t{}", block.number, text(&block.hash)),
            Verdict::Build(build) => {
                println!("B\t{}\treplaces\t{:?}\ttransactions\t{}", build.parent.number + 1, build.replaces, build.attributes.transactions.len());
                break;
            }
            Verdict::CaughtUp(number) => println!("C\tl1\t{}\tsafe\t{}\tat_ms\t{}", number, safe, started.elapsed().as_millis()),
            Verdict::Note(reason) => println!("N\t{}", reason),
            Verdict::Halted(reason) => {
                println!("H\t{}", reason);
                break;
            }
        }
    }
    println!("F\tsafe\t{}\tof\t{}..{}", safe, first, last);
}
