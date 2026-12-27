use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use beacon::Network;
use beaconchain::anchor::{self, Fault};
use beaconchain::{Anchor, Root};

use crate::fetch;

const MOST_BYTES: usize = 2 << 30;
const ACCEPT: &str = "application/octet-stream";
const PATH: &str = "/eth/v2/debug/beacon/states/finalized";
const HEAD: usize = 48;
const PAUSE: Duration = Duration::from_secs(20);
const PATIENCE: Duration = Duration::from_secs(480);
const THREADS: usize = 8;
const MOST_EPOCHS_BELOW: u64 = 64;

const MAINNET: [&str; 6] = [
    "https://mainnet.checkpoint.sigp.io",
    "https://beaconstate.ethstaker.cc",
    "https://sync-mainnet.beaconcha.in",
    "https://mainnet-checkpoint-sync.attestant.io",
    "https://mainnet-checkpoint-sync.stakely.io",
    "https://checkpointz.pietjepuk.net",
];
const SEPOLIA: [&str; 2] = ["https://checkpoint-sync.sepolia.ethpandaops.io", "https://sepolia.checkpoint-sync.ethpandaops.io"];
const HOODI: [&str; 3] = ["https://checkpoint-sync.hoodi.ethpandaops.io", "https://hoodi.checkpoint.sigp.io", "https://hoodi-checkpoint-sync.attestant.io"];

pub fn servers_of(name: &str) -> Vec<String> {
    let known: &[&str] = match name {
        "mainnet" => &MAINNET,
        "sepolia" => &SEPOLIA,
        "hoodi" => &HOODI,
        _ => &[],
    };
    known.iter().map(|server| server.to_string()).collect()
}

#[derive(Default)]
pub struct Finals(Mutex<Vec<(u64, Root)>>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Vouched,
    Below(u64, Root),
    Denied,
    NotYet,
}

pub struct Found {
    pub anchor: Anchor,
    pub bytes: Vec<u8>,
    pub standing: Standing,
}

impl Finals {
    pub fn add(&self, slot: u64, root: Root) {
        if let Ok(mut finals) = self.0.lock() {
            if !finals.contains(&(slot, root)) {
                finals.push((slot, root));
            }
        }
    }

    pub fn first(&self) -> Option<u64> {
        self.0.lock().ok().and_then(|finals| finals.iter().map(|(slot, _)| *slot).min())
    }

    pub fn standing(&self, slot: u64, root: &Root) -> Standing {
        let Ok(finals) = self.0.lock() else { return Standing::Denied };
        if finals.iter().any(|(_, last)| last == root) {
            return Standing::Vouched;
        }
        if finals.iter().any(|(last, _)| *last == slot) {
            return Standing::Denied;
        }
        match finals.iter().filter(|(last, _)| *last > slot).min() {
            Some((above, root)) => Standing::Below(*above, *root),
            None => Standing::NotYet,
        }
    }
}

struct Order {
    network: Network,
    source: String,
    finals: Arc<Finals>,
}

fn url_of(source: &str) -> String {
    let path = source.split_once("://").map_or("", |(_, rest)| rest.trim_end_matches('/'));
    if path.contains('/') { source.to_string() } else { format!("{}{}", source.trim_end_matches('/'), PATH) }
}

fn load(order: &Order) -> Result<Vec<u8>, String> {
    if !order.source.contains("://") {
        return std::fs::read(&order.source).map_err(|error| format!("{}: {}", order.source, error));
    }
    let mut bytes: Vec<u8> = Vec::new();
    let mut looked = false;
    fetch::get(&url_of(&order.source), ACCEPT, MOST_BYTES, &mut |length, piece| {
        if let (Some(length), true) = (length, bytes.is_empty()) {
            bytes.reserve_exact(length.min(MOST_BYTES));
        }
        bytes.extend_from_slice(piece);
        if !looked && bytes.len() >= HEAD {
            looked = true;
            let slot = anchor::slot_in(&bytes).unwrap_or(0);
            if bytes.get(8..40) != Some(order.network.genesis_validators_root.as_slice()) {
                return Err(format!("{}: a state of another network", order.source));
            }
            if order.finals.first().is_some_and(|first| slot.saturating_add(MOST_EPOCHS_BELOW.saturating_mul(order.network.preset.slots_per_epoch)) < first) {
                return Err(format!("{}: its last final state is an old one, of slot {}", order.source, slot));
            }
        }
        Ok(())
    })?;
    Ok(bytes)
}

fn words_of(fault: Fault) -> &'static str {
    match fault {
        Fault::TooShort | Fault::NotAState => "not a beacon state",
        Fault::OtherNetwork => "a state of another network",
        Fault::OldFork => "a state from before the Fulu fork",
        Fault::BetweenBlocks => "a state of an empty slot, which no block vouches for",
    }
}

fn read(order: &Order) -> Result<Found, String> {
    let started = Instant::now();
    let bytes = load(order)?;
    let loaded = started.elapsed();
    let anchor = anchor::read(&order.network, &bytes, THREADS).map_err(|fault| format!("{}: {}", order.source, words_of(fault)))?;
    println!("I\tcheckpoint\tstate\tslot={}\tbytes={}\tload_ms={}\tread_ms={}\t{}", anchor.slot, bytes.len(), loaded.as_millis(), (started.elapsed() - loaded).as_millis(), order.source);
    let waited = Instant::now();
    loop {
        match order.finals.standing(anchor.slot, &anchor.root) {
            standing @ (Standing::Vouched | Standing::Below(..)) => return Ok(Found { anchor, bytes, standing }),
            Standing::Denied => return Err(format!("{}: the state of slot {} is not one that this node's checkpoint leads to", order.source, anchor.slot)),
            Standing::NotYet if waited.elapsed() > PATIENCE => return Err(format!("{}: nothing vouches for slot {}", order.source, anchor.slot)),
            Standing::NotYet => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn seek(network: Network, sources: Vec<String>, finals: Arc<Finals>, tell: Sender<Found>) {
    loop {
        for source in &sources {
            match read(&Order { network: network.clone(), source: source.clone(), finals: Arc::clone(&finals) }) {
                Ok(found) => return drop(tell.send(found)),
                Err(reason) => crate::halt::say(&format!("E\tcheckpoint\t{}", reason)),
            }
        }
        std::thread::sleep(PAUSE);
    }
}

pub struct Search(Receiver<Found>);

impl Search {
    pub fn start(network: Network, sources: Vec<String>, finals: Arc<Finals>) -> Result<Search, String> {
        let (tell, found) = channel();
        std::thread::Builder::new().name(String::from("checkpoint")).spawn(move || seek(network, sources, finals, tell)).map_err(|error| format!("checkpoint thread {}", error))?;
        Ok(Search(found))
    }

    pub fn wait(&self, patience: Duration) -> Option<Found> {
        match self.0.recv_timeout(patience) {
            Ok(found) => Some(found),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => crate::halt::stop("the checkpoint thread has ended"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn only_a_state_that_a_final_block_names_is_vouched_for() {
        let finals = Finals::default();
        assert_eq!(finals.standing(100, &[1; 32]), Standing::NotYet);
        finals.add(96, [2; 32]);
        assert_eq!(finals.standing(100, &[1; 32]), Standing::NotYet);
        finals.add(100, [1; 32]);
        finals.add(128, [3; 32]);
        assert_eq!(finals.standing(100, &[1; 32]), Standing::Vouched);
        assert_eq!(finals.standing(100, &[4; 32]), Standing::Denied);
        assert_eq!(finals.standing(112, &[4; 32]), Standing::Below(128, [3; 32]));
        assert_eq!(finals.standing(90, &[4; 32]), Standing::Below(96, [2; 32]));
        assert_eq!(finals.standing(160, &[4; 32]), Standing::NotYet);
        assert_eq!(finals.first(), Some(96));
    }

    #[test]
    fn a_server_gets_the_usual_path_and_a_full_address_stays() {
        assert_eq!(url_of("https://a.example/"), "https://a.example/eth/v2/debug/beacon/states/finalized");
        assert_eq!(url_of("http://127.0.0.1:5052"), "http://127.0.0.1:5052/eth/v2/debug/beacon/states/finalized");
        assert_eq!(url_of("https://a.example/states/7"), "https://a.example/states/7");
    }

    #[test]
    fn an_old_or_foreign_state_is_not_read_to_its_end() {
        let network = Network::hoodi();
        for (genesis, slot, word) in [([9u8; 32], 5_000u64, "another network"), (network.genesis_validators_root, 7_951, "an old one")] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let source = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 1024];
                let asked = stream.read(&mut request).unwrap();
                assert!(request[..asked].starts_with(b"GET /eth/v2/debug/beacon/states/finalized HTTP/1.1\r\n"));
                let mut head = vec![0u8; 48];
                head[8..40].copy_from_slice(&genesis);
                head[40..48].copy_from_slice(&slot.to_le_bytes());
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 300000000\r\n\r\n").unwrap();
                stream.write_all(&head).unwrap();
                let piece = vec![0u8; 1 << 20];
                (0..300).take_while(|_| stream.write_all(&piece).is_ok()).count()
            });
            let finals = Arc::new(Finals::default());
            finals.add(10_000, [1; 32]);
            let fault = read(&Order { network: network.clone(), source, finals }).err().unwrap();
            assert!(fault.contains(word), "{fault}");
            assert!(server.join().unwrap() < 100);
        }
    }

    #[test]
    fn a_state_that_claims_the_last_slot_of_time_is_refused_without_a_crash() {
        let network = Network::hoodi();
        let genesis = network.genesis_validators_root;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let source = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).unwrap();
            let mut body = vec![0u8; 4096];
            body[8..40].copy_from_slice(&genesis);
            body[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n").unwrap();
            stream.write_all(&body).is_ok()
        });
        let finals = Arc::new(Finals::default());
        finals.add(10_000, [1; 32]);
        let fault = read(&Order { network: network.clone(), source, finals }).err().unwrap();
        assert!(fault.contains("not a beacon state"), "{fault}");
        assert!(server.join().unwrap());
    }
}
