use std::io::Write;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use chainspec::{ChainConfig, Fork, BASE_MAINNET};
use derive::{L2BlockRef, PayloadAttributes, SystemConfig};
use evm::B256;
use lightclient::{Confirmed, HeadEvent};
use safehead::Step;
use types::Header;
use u256::U256;

use crate::blob_fetch::{Clock, Lack, Order};
use crate::consensus::Sight;
use crate::halt;
use crate::l1::{self, Access, Doubt, Told, Verdict, L1};
use crate::l1_net::{self, Net};
use crate::run::*;

struct Asked {
    l1: String,
    beacon: String,
    inbox: [u8; 20],
    batcher: [u8; 20],
    portal: [u8; 20],
    origin: u64,
    genesis: String,
    directory: String,
    fixed: Vec<String>,
}

fn address(text: &str) -> [u8; 20] {
    ::hex::decode_into_array::<20>(text.as_bytes()).unwrap_or_else(|_| halt::stop("an address must be 20 bytes in hex"))
}

impl Asked {
    fn read(args: Vec<String>) -> Asked {
        let mut asked = Asked { l1: String::new(), beacon: String::new(), inbox: [0; 20], batcher: [0; 20], portal: [0; 20], origin: 0, genesis: String::new(), directory: String::new(), fixed: Vec::new() };
        let mut args = args.into_iter();
        while let Some(name) = args.next() {
            let value = args.next().unwrap_or_else(|| halt::stop(&format!("{} needs a value", name)));
            match name.as_str() {
                "--l1" => asked.l1 = value,
                "--l1-beacon" => asked.beacon = value,
                "--inbox" => asked.inbox = address(&value),
                "--batcher" => asked.batcher = address(&value),
                "--portal" => asked.portal = address(&value),
                "--l1-genesis" => asked.genesis = value,
                "--directory" => asked.directory = value,
                "--l1-peer" => asked.fixed.push(value),
                "--origin" => asked.origin = value.parse().unwrap_or_else(|_| halt::stop("--origin takes a number")),
                _ => halt::stop(&format!("unknown argument {}", name)),
            }
        }
        asked
    }

    fn chain(&self) -> ChainConfig {
        let mut chain = BASE_MAINNET.clone();
        chain.block_time = 2;
        chain.bedrock_block = 0;
        chain.regolith_timestamp = 0;
        chain.canyon_timestamp = 0;
        chain.delta_timestamp = 0;
        chain.ecotone_timestamp = 0;
        chain.fjord_timestamp = 0;
        chain.granite_timestamp = 0;
        chain.holocene_timestamp = 0;
        chain.pectra_blob_schedule_timestamp = None;
        chain.isthmus_timestamp = 0;
        chain.jovian_timestamp = 0;
        chain.azul_timestamp = None;
        chain.beryl_timestamp = None;
        chain.cobalt_timestamp = None;
        chain.denim_timestamp = None;
        chain.everest_timestamp = None;
        chain.genesis_l1_number = self.origin;
        chain.genesis_l2_number = 0;
        chain.genesis_batcher_address = self.batcher;
        chain.batch_inbox_address = self.inbox;
        chain.deposit_contract_address = self.portal;
        chain
    }
}

fn told_what_is_confirmed(tell: Sender<Sight>) {
    for line in std::io::stdin().lines().map_while(Result::ok) {
        let (word, hash) = line.split_once(' ').unwrap_or((&line, ""));
        let block = Confirmed { hash: unhex32(hash), slot: 0, beacon_root: [0; 32], signers: 512 };
        let sight = match word {
            "head" => Sight::Head(HeadEvent::Confirmed(block)),
            "final" => Sight::Head(HeadEvent::Finalized(block)),
            _ => halt::stop(&format!("told {}", line)),
        };
        let _ = tell.send(sight);
    }
    std::thread::park();
}

fn blobs_from(directory: String, desk: Receiver<Order>) {
    for order in desk {
        let read = |name: &B256| std::fs::read(format!("{}/{}-{}-{}", directory, order.slot, hex(&order.beacon_root), hex(name))).ok();
        let blobs: Option<Vec<Vec<u8>>> = order.versioned.iter().map(read).collect();
        let _ = order.reply.send(blobs.ok_or(Lack::Unknown));
    }
}

fn private_network(asked: &Asked) -> Result<Net, String> {
    let text = std::fs::read(&asked.genesis).map_err(|error| format!("{}: {}", asked.genesis, error))?;
    let config = genesis::decode_ethereum(&text).map_err(|error| format!("{}: {:?}", asked.genesis, error))?.config;
    let (tell, sights) = channel();
    let (orders, desk) = channel();
    let blobs = format!("{}/blobs", asked.directory);
    let _ = std::thread::spawn(move || told_what_is_confirmed(tell));
    let _ = std::thread::spawn(move || blobs_from(blobs, desk));
    let settings = l1_net::Settings { directory: asked.directory.clone(), checkpoints: Vec::new(), fixed: asked.fixed.iter().map(|text| l1_net::fixed_peer(text)).collect(), peers: 2, beacon_peers: 0, p2p_port: 0, beacon_port: 0 };
    Net::told_by(sights, orders, Clock { genesis_time: config.genesis_time, seconds_per_slot: 12 }, &config, &settings)
}

fn name_of(parent: &B256, number: u64, origin: &B256) -> B256 {
    keccak::keccak256(&[&parent[..], &number.to_be_bytes(), origin].concat())
}

fn step_of(chain: &ChainConfig, parent: &L2BlockRef, wanted: &PayloadAttributes) -> Step {
    let number = parent.number + 1;
    let params = wanted.eip1559_params.unwrap_or([0; 8]);
    let part = |at: usize| u32::from_be_bytes([params[at], params[at + 1], params[at + 2], params[at + 3]]);
    let extra = chainspec::encode_jovian_extra_data(part(0), part(4), chain.base_fee_params(wanted.timestamp), wanted.min_base_fee.unwrap_or(0)).expect("extra data");
    let leaves: Vec<&[u8]> = wanted.transactions.iter().map(|raw| raw.as_slice()).collect();
    let header = Header {
        parent_hash: parent.hash,
        ommers_hash: [0; 32],
        beneficiary: wanted.suggested_fee_recipient,
        state_root: [0; 32],
        transactions_root: types::ordered_trie_root(&leaves),
        receipts_root: [0; 32],
        logs_bloom: [0; 256],
        difficulty: U256::ZERO,
        number,
        gas_limit: wanted.gas_limit,
        gas_used: 0,
        timestamp: wanted.timestamp,
        extra_data: &extra,
        mix_hash: wanted.prev_randao,
        nonce: [0; 8],
        base_fee: Some(U256::ONE),
        withdrawals_root: Some([0; 32]),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: wanted.parent_beacon_block_root,
        requests_hash: Some([0; 32]),
        block_access_list_hash: None,
        slot_number: None,
    };
    let mut raw = Vec::new();
    header.encode(&mut raw);
    Step { number, hash: name_of(&parent.hash, number, &wanted.l1_origin_hash), parent_hash: parent.hash, header: raw, first_transaction: wanted.transactions[0].clone() }
}

fn say(line: &str) {
    println!("{}", line);
    let _ = std::io::stdout().flush();
}

fn print_step(step: &Step, wanted: &PayloadAttributes) {
    let raws: Vec<String> = wanted.transactions.iter().map(|raw| format!("0x{}", hex(raw))).collect();
    say(&format!("built\t{}\t0x{}\t{}\t{}\t{}", step.number, hex(&step.hash), wanted.timestamp, wanted.l1_origin_number, raws.join(",")));
}

fn first_step(chain: &ChainConfig, origin: &derive::L1Epoch) -> (Step, PayloadAttributes) {
    let header = &origin.header;
    let genesis = L2BlockRef { number: 0, hash: chain.genesis_l2_hash, parent_hash: [0; 32], timestamp: chain.genesis_l2_time, l1_origin_number: header.number, l1_origin_hash: header.hash, sequence_number: 0 };
    let mut config = SystemConfig::genesis(chain);
    config.gas_limit = 60_000_000;
    config.eip1559_denominator = Some(250);
    config.eip1559_elasticity = Some(6);
    config.operator_fee_scalar = Some(0);
    config.operator_fee_constant = Some(0);
    config.min_base_fee = Some(7);
    config.da_footprint_gas_scalar = Some(139);
    let wanted = derive::prepare_payload_attributes(chain, &derive::ETHEREUM_MAINNET_BLOB_SCHEDULE, &genesis, &config, origin).expect("the first block");
    (step_of(chain, &genesis, &wanted), wanted)
}

fn blob_name(path: &str) {
    let blob = std::fs::read(path).unwrap_or_else(|error| halt::stop(&format!("{}: {}", path, error)));
    match kzg::Committer::new().commit(&blob) {
        Some(commitment) => {
            let hash = kzg::kzg_to_versioned_hash(&commitment);
            say(&format!("0x{}", hex(&hash)));
        }
        None => halt::stop("not a blob"),
    }
}

fn compare(args: &[String]) {
    let [network, execution, beacon, checkpoint, directory, first, count] = args else { halt::stop("compare NETWORK EXECUTION BEACON CHECKPOINT DIRECTORY FIRST COUNT") };
    let chain = chainspec::chain_config(if network == "base-sepolia" { chainspec::Chain::BaseSepolia } else { chainspec::Chain::BaseMainnet }).unwrap_or_else(|| halt::stop("no such chain"));
    let settings = l1_net::Settings { directory: directory.clone(), checkpoints: vec![unhex32(checkpoint)], fixed: Vec::new(), peers: 12, beacon_peers: 24, p2p_port: 0, beacon_port: 0 };
    let connected = Net::start(chain, &settings).and_then(|net| {
        let node = Access::Node { execution: execution.clone(), beacon: beacon.clone() };
        let node = if execution == "-" { None } else { Some(L1::connect(chain, &node)?) };
        Ok((L1::connect(chain, &Access::Network(Arc::new(net)))?, node))
    });
    let (network, node) = connected.unwrap_or_else(|reason| halt::stop(&reason));
    let (first, count): (u64, u64) = (first.parse().expect("first"), count.parse().expect("count"));
    let began = now_ns();
    let (mut same, mut number) = (0, first);
    while number < first + count {
        let asked = now_ns();
        let input = match network.input(number) {
            Ok(Some(input)) => input,
            Ok(None) => {
                std::thread::sleep(std::time::Duration::from_millis(500));
                continue;
            }
            Err(reason) => {
                say(&format!("wait\t{}\t{}", number, reason));
                continue;
            }
        };
        let took = (now_ns() - asked) / 1_000_000;
        let other = node.as_ref().map(|node| node.input(number).ok().flatten());
        let right = other.map(|other| other.is_some_and(|other| other.epoch == input.epoch && other.inbox == input.inbox));
        same += right.unwrap_or(false) as u64;
        say(&format!("block\t{}\t0x{}\tms={}\tinbox={}\tat={}\t{}", number, hex(&input.epoch.header.hash), took, input.inbox.len(), (now_ns() - began) / 1_000_000, match right { Some(true) => "same", Some(false) => "DIFFERENT", None => "read" }));
        number += 1;
    }
    say(&format!("final\t{:?}\tand\t{:?}", network.finalized().ok().flatten().map(|id| id.number), node.as_ref().and_then(|node| node.finalized().ok().flatten()).map(|id| id.number)));
    say(&format!("{} of {} the same", same, count));
}

pub fn main(args: Vec<String>) {
    if let [name, path] = args.as_slice() {
        if name == "blob-name" {
            return blob_name(path);
        }
    }
    if args.first().is_some_and(|word| word == "compare") {
        return compare(&args[1..]);
    }
    let asked = Asked::read(args);
    let mut chain = asked.chain();
    let access = match asked.l1.as_str() {
        "network" => Access::Network(Arc::new(private_network(&asked).unwrap_or_else(|reason| halt::stop(&reason)))),
        _ => Access::Node { execution: asked.l1.clone(), beacon: asked.beacon.clone() },
    };
    let input = L1::connect(chain.clone().leak(), &access).and_then(|source| source.input(asked.origin));
    let first = match input {
        Ok(Some(input)) => input.epoch,
        Ok(None) => halt::stop("the L1 node does not have the first block"),
        Err(reason) => halt::stop(&reason),
    };
    chain.genesis_l1_hash = first.header.hash;
    chain.genesis_l2_time = first.header.timestamp;
    chain.genesis_l2_hash = name_of(&[0; 32], 0, &first.header.hash);
    let chain = chain.leak();
    assert!(chain.is_active(Fork::Jovian, chain.genesis_l2_time));
    let (step, wanted) = first_step(chain, &first);
    print_step(&step, &wanted);
    let mut trail = vec![step.clone()];
    let watch = l1::start(chain, access, vec![step], 1, Doubt { every: 0, above: 0 });
    let mut turns = 0;
    loop {
        let Some((turn, verdict)) = watch.hear(turns) else {
            std::thread::sleep(std::time::Duration::from_millis(5));
            continue;
        };
        if turn != turns && !matches!(verdict, Verdict::Halted(_) | Verdict::Note(_)) {
            continue;
        }
        match verdict {
            Verdict::Build(build) => {
                let parent = build.parent.number;
                if trail[trail.len() - 1].number > parent {
                    trail.retain(|step| step.number <= parent);
                    turns += 1;
                    watch.tell(Told::Rewound(parent));
                    say(&format!("rewound\t{}", parent));
                }
                let step = step_of(chain, &build.parent, &build.attributes);
                print_step(&step, &build.attributes);
                trail.push(step.clone());
                watch.tell(Told::Block(step));
            }
            Verdict::Safe(block, l1) => say(&format!("safe\t{}\t0x{}\t{}", block.number, hex(&block.hash), l1)),
            Verdict::Reset(block) => say(&format!("reset\t{}", block.number)),
            Verdict::Finalized(block) => say(&format!("finalized\t{}\t0x{}", block.number, hex(&block.hash))),
            Verdict::CaughtUp(l1) => say(&format!("seen\t{}", l1)),
            Verdict::Note(text) => say(&format!("note\t{}", text)),
            Verdict::Halted(text) => {
                say(&format!("halted\t{}", text));
                std::process::exit(1);
            }
        }
    }
}

trait Leak {
    fn leak(self) -> &'static ChainConfig;
}

impl Leak for ChainConfig {
    fn leak(self) -> &'static ChainConfig {
        Box::leak(Box::new(self))
    }
}
