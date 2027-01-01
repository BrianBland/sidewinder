use std::sync::mpsc::channel;
use std::sync::Arc;

use crate::beacon_chain::unix_ms;
use crate::beacon_exec::Tell;
use crate::beacon_full::{Full, Wish};
use crate::consensus::{self, Consensus, Trust};
use crate::network::EthereumNetwork;
use crate::halt;

pub struct Asked {
    pub network: EthereumNetwork,
    pub home: String,
    pub folder: String,
    pub checkpoints: Vec<[u8; 32]>,
    pub state: Option<String>,
    pub port: u16,
    pub peers: usize,
    pub chain_port: u16,
    pub chain_peers: usize,
}

pub struct Beacon {
    light: Consensus,
    pub full: Full,
}

pub struct Ready {
    asked: Asked,
    trust: Trust,
}

impl Asked {
    fn usual(network: EthereumNetwork, home: &str) -> Asked {
        Asked { network, home: String::from(home), folder: String::from(home), checkpoints: Vec::new(), state: None, port: 9_100, peers: 25, chain_port: 9_110, chain_peers: 60 }
    }

    pub fn ready(mut self) -> Ready {
        let network = self.network.beacon();
        let (trust, roots) = Trust::read(&self.home, &self.checkpoints, network.preset.slots_per_epoch, network.slot_at(unix_ms())).unwrap_or_else(|reason| halt::stop(&reason));
        self.checkpoints = roots;
        Ready { asked: self, trust }
    }
}

impl Ready {
    pub fn knows_a_root(&self) -> bool {
        !self.asked.checkpoints.is_empty()
    }

    pub fn start(self, tell: Option<Tell>) -> Beacon {
        self.started(tell).unwrap_or_else(|reason| halt::stop(&reason))
    }

    fn started(self, tell: Option<Tell>) -> Result<Beacon, String> {
        let Ready { asked, trust } = self;
        let (network, chain_id) = (asked.network.beacon(), asked.network.config().chain_id);
        let wish = Wish { network: network.clone(), name: asked.network.name(), chain_id, folder: asked.folder, state: asked.state, port: asked.chain_port, peers: asked.chain_peers, statics: Vec::new() };
        let full = Full::start(wish, tell.clone())?;
        let settings = lightclient::Settings { network, checkpoints: asked.checkpoints, bootnodes: asked.network.beacon_bootnodes(), target_peers: asked.peers, discovery: true, fixed: Vec::new() };
        let ear = Arc::clone(&full.ear);
        let hear = move |sight| {
            ear.hear(&sight);
            if let Some(tell) = &tell {
                tell(sight);
            }
        };
        let light = Consensus::start(settings, crate::run::random(), asked.port, channel().1, trust, Box::new(hear))?;
        Ok(Beacon { light, full })
    }
}

impl Beacon {
    pub fn stop(mut self) {
        self.light.stop();
        self.full.stop();
    }
}

fn read(args: &[String]) -> Asked {
    let Some(network) = args.chunks(2).rfind(|pair| pair.first().is_some_and(|name| name == "--network")).map_or(Some(EthereumNetwork::Mainnet), |pair| EthereumNetwork::named(pair.get(1)?)) else {
        halt::stop("--network takes ethereum, sepolia or hoodi")
    };
    let mut asked = Asked::usual(network, "beacon-data");
    for pair in args.chunks(2) {
        let [name, value] = pair else { halt::stop(&format!("{} needs a value", pair.join(" "))) };
        let number = || value.parse().unwrap_or_else(|_| halt::stop(&format!("{} takes a number", name)));
        match name.as_str() {
            "--network" => {}
            "--datadir" => (asked.home, asked.folder) = (value.clone(), value.clone()),
            "--checkpoint" => asked.checkpoints.extend(value.split(',').map(|text| consensus::root(name, text))),
            "--checkpoint-state" => asked.state = Some(value.clone()),
            "--chain-port" => asked.chain_port = number(),
            "--chain-peers" => asked.chain_peers = usize::from(number()),
            "--beacon-port" => asked.port = number(),
            "--beacon-peers" => asked.peers = usize::from(number()),
            _ => halt::stop(&format!("consensus: unknown option {}", name)),
        }
    }
    asked
}

pub fn main(args: Vec<String>) {
    let asked = read(&args);
    std::fs::create_dir_all(&asked.home).unwrap_or_else(|error| halt::stop(&format!("{}: {}", asked.home, error)));
    let beacon = asked.ready().start(None);
    while !halt::asked() {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    beacon.stop();
}
