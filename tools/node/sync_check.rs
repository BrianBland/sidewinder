use std::io::Write;
use std::sync::mpsc::channel;
use std::time::Duration;

use chainspec::EthereumConfig;
use evm::B256;

use crate::consensus::Sight;
use crate::ethereum::Event;
use crate::halt;
use crate::made_chain;
use crate::peers::{Order, Peers, Settings};
use crate::run::*;
use crate::snap_sync;

const TXS: usize = 200;
const SERVER: [u8; 32] = [0x61; 32];
const CLIENT: [u8; 32] = [0x62; 32];

fn number_of(text: &str) -> u64 {
    text.parse().unwrap_or_else(|_| halt::stop(&format!("sync_check: {} is not a number", text)))
}

fn wire_config(config: &EthereumConfig, secret: &[u8; 32], port: Option<u16>) -> elnet::Config {
    let mut seed = *secret;
    seed[0] ^= 0x5a;
    let mut wire = elnet::Config::ethereum(secret, &seed, config.chain_id, &config.genesis_hash, config.genesis_time, &config.block_forks, &config.time_forks(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs()));
    wire.bind_ip = [127, 0, 0, 1];
    wire.tcp_port = port.or(Some(0));
    wire.udp_port = None;
    wire.relay = true;
    wire.target_peers = 4;
    wire.max_peers = 8;
    wire
}

fn serve(args: &[String]) {
    let [datadir, heads, port, block_ms, fillers, mbit] = args else { halt::stop("sync_check serve DATADIR HEADS PORT BLOCK_MS FILLERS MBIT") };
    let (fillers, slots) = (number_of(fillers) as usize, number_of(fillers) * 3);
    let made_chain::Opened { mut chain, serving, first, head: mut before } = made_chain::open(datadir, fillers, slots, 8);
    let config = made_chain::config_of(&first);
    let mut number = types::decode_header(&before).map_or(0, |header| header.number);
    let settings = Settings { directory: String::new(), config: wire_config(&config, &SERVER, Some(number_of(port) as u16)), bootnodes: Vec::new(), known: Vec::new(), serving: Some(serving), pool: None, serve_mbit: number_of(mbit), serve_threads: 1 };
    let peers = Peers::start(settings, Box::new(|_| {})).unwrap_or_else(|reason| halt::stop(&reason));
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(heads).unwrap_or_else(|error| halt::stop(&format!("{}: {}", heads, error)));
    if number == 0 {
        let _ = writeln!(file, "0\t{}\t{}", hex(&keccak::keccak256(&first)), hex(&first));
    }
    println!("SERVE\tstarted\tat={}\tfillers={}\tslots={}", number, fillers, slots);
    let (pause, mut told) = (Duration::from_millis(number_of(block_ms)), std::time::Instant::now());
    loop {
        let parent = types::decode_header(&before).expect("a header");
        let payload = made_chain::build(&mut chain, &parent, &made_chain::transactions(TXS, number as usize));
        let (hash, header) = (payload.hash, payload.header.clone());
        let began = std::time::Instant::now();
        made_chain::extend(&mut chain, payload);
        number += 1;
        println!("BLOCK\t{}\t{}", number, began.elapsed().as_micros());
        peers.order(Order::Head { number, hash, time: types::decode_header(&header).map_or(0, |header| header.timestamp) });
        let _ = writeln!(file, "{}\t{}\t{}", number, hex(&hash), hex(&header));
        let _ = file.flush();
        before = header;
        if told.elapsed() > Duration::from_secs(5) {
            told = std::time::Instant::now();
            println!("SERVE\tat={}\t{}", number, crate::metrics::peer_line());
        }
        if halt::asked() {
            println!("SERVE\tstopped\tat={}\t{}", number, crate::metrics::peer_line());
            return;
        }
        std::thread::sleep(pause);
    }
}

fn line_of(line: &str) -> Option<(u64, B256, Vec<u8>)> {
    let mut parts = line.split('\t');
    let number = parts.next()?.parse().ok()?;
    let hash: B256 = unhex(parts.next()?).try_into().ok()?;
    Some((number, hash, unhex(parts.next()?)))
}

fn sync(args: &[String]) {
    let [datadir, heads, port] = args else { halt::stop("sync_check sync DATADIR HEADS PORT") };
    let text = std::fs::read_to_string(heads).unwrap_or_else(|error| halt::stop(&format!("{}: {}", heads, error)));
    let Some((0, _, first)) = text.lines().next().and_then(line_of) else { halt::stop("sync_check: the heads file does not begin with block 0") };
    let config: &'static EthereumConfig = Box::leak(Box::new(made_chain::config_of(&first)));
    std::fs::create_dir_all(datadir).unwrap_or_else(|error| halt::stop(&format!("{}: {}", datadir, error)));
    let (events, inbox) = channel::<Event>();
    let path = heads.clone();
    let _ = std::thread::spawn(move || {
        let mut newest = 0;
        loop {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let whole = text.rfind('\n').map_or("", |end| &text[..end]);
            for (number, hash, header) in whole.lines().filter_map(line_of) {
                if number <= newest {
                    continue;
                }
                newest = number;
                let sent = events.send(Event::Sight(Sight::Payload { hash, header, body: Vec::new(), list: Vec::new() }));
                let confirmed = events.send(Event::Sight(Sight::Chosen { head: hash, safe: [0; 32], finalized: [0; 32] }));
                if sent.is_err() || confirmed.is_err() {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let server = secp256k1::public_key(&SERVER).expect("a key");
    let peers = Settings { directory: datadir.clone(), config: wire_config(config, &CLIENT, None), bootnodes: Vec::new(), known: vec![(server, [127, 0, 0, 1], number_of(port) as u16)], serving: None, pool: None, serve_mbit: 1, serve_threads: 1 };
    let settings = snap_sync::Settings { datadir: datadir.clone(), config, workers: 4, pool_mb: 1024, arena_mb: 1024, blocks: 64, history_gb: 1 };
    let began = std::time::Instant::now();
    snap_sync::run(settings, peers, &inbox);
    let anchor = std::fs::read(format!("{}/anchor", datadir)).unwrap_or_else(|error| halt::stop(&format!("sync_check: no anchor after the sync: {}", error)));
    let (number, root) = types::decode_header(&anchor).map(|header| (header.number, header.state_root)).unwrap_or_else(|_| halt::stop("sync_check: the anchor is not a header"));
    let text = std::fs::read_to_string(heads).unwrap_or_default();
    let told = text.lines().filter_map(line_of).find(|(at, _, _)| *at == number);
    let Some((_, hash, header)) = told else { halt::stop("sync_check: the block the sync ended at is not one the first node made") };
    if hash != keccak::keccak256(&anchor) || header != anchor {
        halt::stop("sync_check: the sync ended at another block than the first node made");
    }
    println!("SYNC\tdone\tblock={}\troot=0x{}\tseconds={:.1}\tsame_header_as_the_first_node=true", number, hex(&root), began.elapsed().as_secs_f64());
}

pub fn main(args: Vec<String>) {
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("sync") => sync(&args[1..]),
        _ => halt::stop("sync_check serve|sync ..."),
    }
}
