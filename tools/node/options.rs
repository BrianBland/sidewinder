#[cfg(engine_fixtures)]
use crate::ReplayDrill;
use crate::halt::OrStop;
use crate::l1_net::{self, Place};
use crate::memory::{Asked, Kind, Sizes};
use crate::network::{BaseNetwork, EthereumNetwork};
use crate::rpc_service::parse_listen;
use crate::run::{beside, directory_of};
use crate::saver::PERSIST_NANOS;
use crate::{consensus, ethereum, halt};
use evm::B256;
use std::net::SocketAddrV4;
use std::num::NonZeroUsize;

pub type Address = ([u8; 4], u16);

pub const USAGE: &str = "\
usage: ./sidewinder run --datadir DIR [options]      start the node
       ./sidewinder check --datadir DIR [options]    say what would stop it, and start nothing
       ./sidewinder build                            build it and print the path of the program
       ./sidewinder state ethereum|sepolia|hoodi FILE   fetch a beacon state to start Ethereum from
       ./sidewinder import | frontier                make a snapshot of a reth database (--help)

docs/QUICKSTART.md is the short story, docs/NODE.md has the details.

  --network NAME           base-mainnet (without the option), base-sepolia, ethereum, sepolia or hoodi
  --datadir DIR            where the node keeps everything
  --memory-gb N            what it may use, otherwise what the machine or its container has
  --jobs N                 threads that execute, otherwise as many as suit the processor
  --checkpoint ROOT[,ROOT] root of a finalized beacon block that you trust: Ethereum starts from it, Base reads L1 with it
  --genesis FILE           a chain of your own; --network says of which kind
  --rpc-listen [IP:]PORT   answer JSON-RPC (docs/RPC.md)
  --rpc-cors ORIGIN        a browser origin that may ask, or *
  --rpc-history-gb N       disk for blocks and receipts
  --state-history-gb N     disk for the state at older blocks
  --engine-listen [IP:]PORT  take orders from a consensus client
  --engine-jwt FILE        its secret, otherwise DIR/jwt.hex, which the node writes
  --metrics [IP:]PORT      numbers for Prometheus (docs/METRICS.md)

Base only:
  --until N                stop at this block
  --peer ENODE             a peer to keep, any number of times
  --l1-peer ENODE|IP:PORT  an Ethereum node of yours, or its consensus client, as a peer for L1
  --coil S --overlay O --roots R [--persist P]  start from a snapshot (docs/NODE.md)

Ethereum only:
  --checkpoint-state FILE  the beacon state to start from, when none younger than a day is kept
  --p2p-port N             port of the execution network, 30303
  --beacon-port N          first of the two ports of the consensus network, 9000
";

pub enum Node {
    Base(Base),
    Ethereum(ethereum::Options),
    #[cfg(engine_fixtures)]
    Replay(Base, Recording),
}

pub struct Shared {
    pub home: String,
    pub genesis: Option<String>,
    pub asked: Asked,
    pub sizes: Sizes,
    pub checkpoints: Vec<B256>,
    pub rpc: Option<Address>,
    pub rpc_cors: String,
    pub engine: Option<Address>,
    pub engine_jwt: Option<String>,
    pub metrics: Option<Address>,
    pub knobs: Knobs,
}

pub struct Knobs {
    pub undo_blocks: Option<usize>,
    pub checkpoint_pages: usize,
    pub persist_every: u64,
    pub persist_apart: u64,
    pub rpc_history: usize,
    pub rpc_max_body_mb: usize,
    pub rpc_max_response_mb: usize,
    pub rpc_max_batch: usize,
    pub rpc_idle_timeout: u64,
    pub txpool_count: usize,
}

impl Knobs {
    pub fn of(kind: Kind) -> Self {
        let base = Self {
            undo_blocks: None,
            checkpoint_pages: 0,
            persist_every: 512,
            persist_apart: PERSIST_NANOS,
            rpc_history: 65_536,
            rpc_max_body_mb: 5,
            rpc_max_response_mb: 16,
            rpc_max_batch: rpc::PUBLIC_MAX_BATCH_CALLS,
            rpc_idle_timeout: 30,
            txpool_count: crate::base_pool::USUAL_COUNT,
        };
        match kind {
            Kind::Base => base,
            Kind::Ethereum => Self { undo_blocks: Some(1 << 10), persist_every: 32, rpc_history: 1 << 12, rpc_max_response_mb: 64, txpool_count: txpool::Limits::usual().count, ..base },
        }
    }
}

impl Shared {
    pub fn of(kind: Kind) -> Self {
        Self {
            home: String::new(),
            genesis: None,
            asked: Asked::default(),
            sizes: Sizes::default(),
            checkpoints: Vec::new(),
            rpc: None,
            rpc_cors: String::new(),
            engine: None,
            engine_jwt: None,
            metrics: None,
            knobs: Knobs::of(kind),
        }
    }
}

pub struct Snapshot {
    pub coil: String,
    pub overlay: String,
    pub roots: String,
    pub persist: String,
}

pub enum Goal {
    Follow,
    Until(u64),
    Sequence(Address),
}

pub struct Base {
    pub shared: Shared,
    pub network: BaseNetwork,
    pub snapshot: Option<Snapshot>,
    pub goal: Goal,
    pub peers: Vec<Place>,
    pub l1_peers: Vec<Place>,
    pub l1_beacon_peers: Vec<SocketAddrV4>,
    pub tuning: Tuning,
}

pub struct Tuning {
    pub duration_ms: u64,
    pub first_word_s: u64,
    pub milestones: Vec<(u64, B256)>,
    pub cl_peers: Vec<SocketAddrV4>,
    pub unsafe_signer: Option<[u8; 20]>,
    pub engine_workers: Option<usize>,
    pub picks_by_arrival: bool,
    pub block_time: u64,
}

impl Tuning {
    fn usual() -> Self {
        Self {
            duration_ms: u64::MAX,
            first_word_s: 20,
            milestones: Vec::new(),
            cl_peers: Vec::new(),
            unsafe_signer: None,
            engine_workers: None,
            picks_by_arrival: false,
            block_time: 2,
        }
    }
}

#[cfg(engine_fixtures)]
#[derive(Default)]
pub struct Recording {
    pub count: usize,
    pub chain: String,
    pub drill: ReplayDrill,
}

struct Arg<'a> {
    name: &'a str,
    words: &'a mut std::vec::IntoIter<String>,
}

impl Arg<'_> {
    fn value(&mut self) -> String {
        match self.words.next() {
            Some(value) if !value.starts_with("--") => value,
            Some(_) | None => halt::stop(&format!("{} needs a value", self.name)),
        }
    }

    fn number<T: std::str::FromStr>(&mut self) -> T {
        self.parsed("a number in range")
    }

    fn parsed<T: std::str::FromStr>(&mut self, kind: &str) -> T {
        let word = self.value();
        word.parse().unwrap_or_else(|_| halt::stop(&format!("{} takes {}, not {}", self.name, kind, word)))
    }

    fn bytes(&mut self, shift: u32) -> u64 {
        self.number::<u64>().checked_mul(1 << shift).or_stop(&format!("{} is out of range", self.name))
    }

    fn gigabytes(&mut self) -> u64 {
        self.bytes(30) >> 30
    }

    fn address(&mut self) -> Address {
        parse_listen(&self.value())
    }

    fn enode(&mut self) -> Place {
        l1_net::fixed_peer(self.name, &self.value())
    }
}

fn shared(name: &str, arg: &mut Arg, options: &mut Shared) -> bool {
    match name {
        "--datadir" => options.home = arg.value(),
        "--genesis" => options.genesis = Some(arg.value()),
        "--memory-gb" => options.asked.memory = Some(arg.bytes(30)),
        "--jobs" => options.asked.jobs = Some(arg.number::<NonZeroUsize>().get()),
        "--rpc-history-gb" => options.asked.rpc_history_gb = Some(arg.gigabytes()),
        "--state-history-gb" => options.asked.state_history_gb = Some(arg.gigabytes()),
        "--checkpoint" => options.checkpoints = arg.value().split(',').map(|text| consensus::root(name, text)).collect(),
        "--rpc-listen" => options.rpc = Some(arg.address()),
        "--rpc-cors" => options.rpc_cors = arg.value(),
        "--engine-listen" => options.engine = Some(arg.address()),
        "--engine-jwt" => options.engine_jwt = Some(arg.value()),
        "--metrics" => options.metrics = Some(arg.address()),
        #[cfg(engine_fixtures)]
        "--memory-mb" => options.asked.memory = Some(arg.bytes(20)),
        #[cfg(engine_fixtures)]
        _ => match crate::memory::exact(name) {
            Some(set) => options.asked.exact.push((set, arg.number())),
            None => return knob(name, arg, &mut options.knobs),
        },
        #[cfg(not(engine_fixtures))]
        _ => return false,
    }
    true
}

#[derive(Default)]
struct SnapshotDraft {
    coil: Option<String>,
    overlay: Option<String>,
    roots: Option<String>,
    persist: Option<String>,
}

impl SnapshotDraft {
    fn finish(self) -> Option<Snapshot> {
        match (self.coil, self.overlay, self.roots) {
            (Some(coil), Some(overlay), Some(roots)) => {
                let persist = self.persist.unwrap_or_else(|| beside(directory_of(&overlay), "rootd"));
                Some(Snapshot { coil, overlay, roots, persist })
            }
            (None, None, None) if self.persist.is_none() => None,
            _ => halt::stop("a snapshot needs --coil, --overlay and --roots"),
        }
    }
}

struct BaseDraft {
    base: Base,
    snapshot: SnapshotDraft,
    until: Option<u64>,
    #[cfg(engine_fixtures)]
    recording: Recording,
}

impl BaseDraft {
    fn new(network: BaseNetwork) -> Self {
        Self {
            base: Base { shared: Shared::of(Kind::Base), network, snapshot: None, goal: Goal::Follow, peers: Vec::new(), l1_peers: Vec::new(), l1_beacon_peers: Vec::new(), tuning: Tuning::usual() },
            snapshot: SnapshotDraft::default(),
            until: None,
            #[cfg(engine_fixtures)]
            recording: Recording::default(),
        }
    }

    fn flag(&mut self, name: &str, arg: &mut Arg) -> bool {
        match name {
            "--until" => self.until = Some(arg.number()),
            "--peer" => self.base.peers.push(arg.enode()),
            "--l1-peer" => {
                let text = arg.value();
                match text.parse() {
                    Ok(place) => self.base.l1_beacon_peers.push(place),
                    Err(_) => self.base.l1_peers.push(l1_net::fixed_peer(name, &text)),
                }
            }
            "--coil" => self.snapshot.coil = Some(arg.value()),
            "--overlay" => self.snapshot.overlay = Some(arg.value()),
            "--roots" => self.snapshot.roots = Some(arg.value()),
            "--persist" => self.snapshot.persist = Some(arg.value()),
            #[cfg(engine_fixtures)]
            _ => return base_fixture(name, arg, &mut self.base.tuning) || recording(name, arg, &mut self.recording),
            #[cfg(not(engine_fixtures))]
            _ => return false,
        }
        true
    }

    fn finish(self) -> Node {
        let mut base = self.base;
        let shared = &mut base.shared;
        base.snapshot = self.snapshot.finish();
        match &base.snapshot {
            Some(_) if shared.genesis.is_some() => halt::stop("--genesis and --coil choose different stores"),
            Some(snapshot) if shared.home.is_empty() => shared.home = String::from(directory_of(&snapshot.overlay)),
            Some(_) | None => {}
        }
        base.goal = match (self.until, shared.engine) {
            (None, None) => Goal::Follow,
            (Some(until), None) => Goal::Until(until),
            (None, Some(address)) => Goal::Sequence(address),
            (Some(_), Some(_)) => halt::stop("--until is for a node that fetches blocks itself, not with --engine-listen"),
        };
        #[cfg(engine_fixtures)]
        if !self.recording.chain.is_empty() {
            return Node::Replay(base, self.recording);
        }
        Node::Base(base)
    }
}

fn ethereum(name: &str, arg: &mut Arg, options: &mut ethereum::Options) -> bool {
    match name {
        "--beacon-port" => options.beacon_port = arg.number(),
        "--checkpoint-state" => options.checkpoint_state = Some(arg.value()),
        "--p2p-port" => options.p2p_port = arg.number(),
        #[cfg(engine_fixtures)]
        _ => return ethereum_fixture(name, arg, options),
        #[cfg(not(engine_fixtures))]
        _ => return false,
    }
    true
}

#[cfg(engine_fixtures)]
fn base_fixture(name: &str, arg: &mut Arg, tuning: &mut Tuning) -> bool {
    match name {
        "--duration-ms" => tuning.duration_ms = arg.number(),
        "--first-word-s" => tuning.first_word_s = arg.number(),
        "--milestone" => {
            let text = arg.value();
            let (number, hash) = text.split_once(':').or_stop("--milestone takes NUMBER:HASH");
            tuning.milestones.push((number.parse().or_stop("--milestone number"), digest("--milestone", hash)));
        }
        "--cl-peer" => tuning.cl_peers.push(arg.parsed("IP:PORT")),
        "--unsafe-signer" => tuning.unsafe_signer = Some(hex::decode_into_array(hex::strip_prefix(arg.value().as_bytes())).or_stop("--unsafe-signer takes an address")),
        "--engine-workers" => tuning.engine_workers = Some(arg.number::<NonZeroUsize>().get()),
        "--engine-order" => tuning.picks_by_arrival = crate::picks_by_arrival(&arg.value()),
        "--block-time" => tuning.block_time = arg.number(),
        _ => return false,
    }
    true
}

#[cfg(engine_fixtures)]
fn knob(name: &str, arg: &mut Arg, knobs: &mut Knobs) -> bool {
    match name {
        "--undo-blocks" => knobs.undo_blocks = Some(arg.number()),
        "--checkpoint-pages" => knobs.checkpoint_pages = arg.number(),
        "--persist-every" => knobs.persist_every = arg.number(),
        "--persist-seconds" => knobs.persist_apart = arg.number::<u64>().saturating_mul(1_000_000_000),
        "--rpc-history" => knobs.rpc_history = arg.number(),
        "--rpc-max-body-mb" => knobs.rpc_max_body_mb = arg.number(),
        "--rpc-max-response-mb" => knobs.rpc_max_response_mb = arg.number(),
        "--rpc-max-batch" => knobs.rpc_max_batch = arg.number(),
        "--rpc-idle-timeout" => knobs.rpc_idle_timeout = arg.number(),
        "--txpool-count" => knobs.txpool_count = arg.number(),
        _ => return false,
    }
    true
}

#[cfg(engine_fixtures)]
fn recording(name: &str, arg: &mut Arg, recording: &mut Recording) -> bool {
    match name {
        "--count" => recording.count = arg.number(),
        "--replay-chain" => recording.chain = arg.value(),
        "--replay-wait-ms" => recording.drill.wait_ms = arg.number(),
        "--replay-skip" => recording.drill.skip = arg.number(),
        "--replay-linger-ms" => recording.drill.linger_ms = arg.number(),
        "--replay-pace-ms" => recording.drill.pace_ms = arg.number(),
        "--replay-rewind-every" => recording.drill.rewind_every = arg.number(),
        "--replay-rewind-depth" => recording.drill.rewind_depth = arg.number(),
        "--replay-safe-lag" => recording.drill.safe_lag = arg.number(),
        _ => return false,
    }
    true
}

#[cfg(engine_fixtures)]
fn ethereum_fixture(name: &str, arg: &mut Arg, options: &mut ethereum::Options) -> bool {
    match name {
        "--serve-mbit" => options.serve_mbit = arg.number(),
        "--serve-threads" => options.serve_threads = arg.number(),
        "--peers" => options.peers = arg.number(),
        "--chain-peers" => options.chain_peers = arg.number(),
        "--min-tip" => options.least_tip = arg.number(),
        _ => return false,
    }
    true
}

enum Draft {
    Base(BaseDraft),
    Ethereum(ethereum::Options),
}

impl Draft {
    fn of(network: &str) -> Draft {
        match network {
            "base-mainnet" => Draft::Base(BaseDraft::new(BaseNetwork::Mainnet)),
            "base-sepolia" => Draft::Base(BaseDraft::new(BaseNetwork::Sepolia)),
            other => match EthereumNetwork::named(other) {
                Some(network) => Draft::Ethereum(ethereum::Options::usual(network)),
                None => halt::stop(&format!("--network {}: base-mainnet, base-sepolia, ethereum, sepolia and hoodi are known", other)),
            },
        }
    }

    fn flag(&mut self, name: &str, arg: &mut Arg) -> bool {
        match self {
            Draft::Base(draft) => draft.flag(name, arg),
            Draft::Ethereum(options) => ethereum(name, arg, options),
        }
    }

    fn shared(&mut self) -> &mut Shared {
        match self {
            Draft::Base(draft) => &mut draft.base.shared,
            Draft::Ethereum(options) => &mut options.shared,
        }
    }

    fn finish(self) -> Node {
        match self {
            Draft::Base(draft) => draft.finish(),
            Draft::Ethereum(options) => Node::Ethereum(options),
        }
    }
}

fn network_in(words: &[String]) -> &str {
    match words.iter().position(|word| word == "--network") {
        Some(at) => words.get(at + 1).or_stop("--network needs a value"),
        None => "base-mainnet",
    }
}

pub fn explain() -> ! {
    halt::write_line(&mut std::io::stdout(), USAGE);
    std::process::exit(0)
}

pub fn read(words: Vec<String>) -> Node {
    if words.iter().any(|word| word == "--help" || word == "-h") {
        explain();
    }
    let mut draft = Draft::of(network_in(&words));
    let mut words = words.into_iter();
    while let Some(name) = words.next() {
        let mut arg = Arg { name: &name, words: &mut words };
        if name == "--network" {
            let _ = arg.value();
        } else if !shared(&name, &mut arg, draft.shared()) && !draft.flag(&name, &mut arg) {
            halt::stop(&format!("there is no option {} for this network: see --help", name));
        }
    }
    let node = draft.finish();
    let home = match &node {
        Node::Base(base) => &base.shared.home,
        Node::Ethereum(options) => &options.shared.home,
        #[cfg(engine_fixtures)]
        Node::Replay(base, _) => &base.shared.home,
    };
    if home.is_empty() {
        halt::stop("--datadir names the directory where the node keeps everything");
    }
    node
}

#[cfg(engine_fixtures)]
fn digest(name: &str, text: &str) -> B256 {
    hex::decode_into_array(hex::strip_prefix(text.as_bytes())).or_stop(name)
}
