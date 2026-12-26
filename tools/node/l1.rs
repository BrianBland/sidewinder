use chainspec::ChainConfig;
use derive::{BlobSidecar, InboxKind, L1BlockInput, L1Epoch, L2BlockRef};
use l1rpc::{BlockId, Fault};
use safehead::{Action, Build, Follower, Step};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SECONDS_BLOBS_ARE_KEPT: u64 = 4096 * 32 * 12;
const FINALITY_POLL: Duration = Duration::from_secs(30);
const EMPTY_WAIT: Duration = Duration::from_millis(500);
const ERROR_WAIT: Duration = Duration::from_secs(3);

struct Endpoint {
    address: String,
    prefix: String,
}

impl Endpoint {
    fn parse(url: &str) -> Result<Endpoint, String> {
        let rest = url.strip_prefix("http://").ok_or_else(|| format!("{}: only plain http:// addresses are supported", url))?;
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let address = if host.contains(':') { host.to_string() } else { format!("{}:80", host) };
        let prefix = if path.trim_end_matches('/').is_empty() { String::new() } else { format!("/{}", path.trim_end_matches('/')) };
        Ok(Endpoint { address, prefix })
    }

    fn exchange(&self, method: &[u8], target: &[u8], body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        let fail = |what: &str, error: &dyn std::fmt::Display| format!("{} {}: {}", self.address, what, error);
        let mut stream = TcpStream::connect(self.address.as_str()).map_err(|error| fail("connect", &error))?;
        stream.set_read_timeout(Some(Duration::from_secs(20))).map_err(|error| fail("timeout", &error))?;
        let path = [self.prefix.as_bytes(), target].concat();
        let mut request = Vec::new();
        let headers: [(&[u8], &[u8]); 2] = [(b"Content-Type", b"application/json"), (b"Accept", b"application/json")];
        http::write_request(&mut request, method, &path, self.address.as_bytes(), &headers, body);
        stream.write_all(&request).map_err(|error| fail("write", &error))?;
        let mut data = Vec::new();
        let mut chunk = vec![0u8; 1 << 18];
        loop {
            let got = stream.read(&mut chunk).map_err(|error| fail("read", &error))?;
            if got == 0 {
                return Err(fail("read", &"the connection closed early"));
            }
            data.extend_from_slice(&chunk[..got]);
            match http::parse_response(&data, &http::DEFAULT_LIMITS) {
                Ok(Some(response)) => {
                    data.truncate(response.body.end);
                    data.drain(..response.body.start);
                    return Ok((response.status, data));
                }
                Ok(None) => {}
                Err(error) => return Err(format!("{} sent a reply we cannot read: {:?}", self.address, error)),
            }
        }
    }
}

#[derive(Clone)]
pub enum Access {
    Node { execution: String, beacon: String },
    Network(Arc<dyn Origin>),
}

pub trait Origin: Send + Sync {
    fn finalized(&self) -> Result<Option<BlockId>, String>;
    fn numbered(&self, number: u64) -> Result<Option<BlockId>, String>;
    fn block(&self, cfg: &ChainConfig, number: u64) -> Result<Found, String>;
}

struct Pair {
    execution: Endpoint,
    beacon: Endpoint,
    genesis_time: u64,
    seconds_per_slot: u64,
}

pub struct L1 {
    cfg: &'static ChainConfig,
    origin: Arc<dyn Origin>,
    ceremony: kzg::Committer,
}

pub type Found = Option<(l1rpc::Block, L1Epoch, Vec<Vec<u8>>)>;

impl Pair {
    fn connect(execution: &str, beacon: &str) -> Result<Pair, String> {
        let mut pair = Pair { execution: Endpoint::parse(execution)?, beacon: Endpoint::parse(beacon)?, genesis_time: 0, seconds_per_slot: 1 };
        pair.genesis_time = l1rpc::decode_genesis_time(&pair.beacon_get(b"/eth/v1/beacon/genesis")?.1).map_err(|fault| format!("beacon genesis: {:?}", fault))?;
        pair.seconds_per_slot = l1rpc::decode_seconds_per_slot(&pair.beacon_get(b"/eth/v1/config/spec")?.1).map_err(|fault| format!("beacon spec: {:?}", fault))?;
        Ok(pair)
    }

    fn beacon_get(&self, target: &[u8]) -> Result<(u16, Vec<u8>), String> {
        self.beacon.exchange(b"GET", target, b"")
    }

    fn call(&self, body: &[u8]) -> Result<Vec<u8>, String> {
        let (status, reply) = self.execution.exchange(b"POST", b"/", body)?;
        if status != 200 {
            return Err(format!("{} answered with status {}", self.execution.address, status));
        }
        Ok(reply)
    }

    fn id(&self, body: &[u8]) -> Result<Option<BlockId>, String> {
        match l1rpc::decode_block_id(&self.call(body)?) {
            Ok(id) => Ok(Some(id)),
            Err(Fault::Unknown) => Ok(None),
            Err(fault) => Err(format!("L1 block id: {:?}", fault)),
        }
    }
}

impl Origin for Pair {
    fn finalized(&self) -> Result<Option<BlockId>, String> {
        self.id(&l1rpc::block_by_tag(b"finalized", false))
    }

    fn numbered(&self, number: u64) -> Result<Option<BlockId>, String> {
        self.id(&l1rpc::block_by_number(number, false))
    }

    fn block(&self, cfg: &ChainConfig, number: u64) -> Result<Found, String> {
        let block = match l1rpc::decode_block(&self.call(&l1rpc::block_by_number(number, true))?) {
            Ok(block) => block,
            Err(Fault::Unknown) => return Ok(None),
            Err(fault) => return Err(format!("L1 block {}: {:?}", number, fault)),
        };
        if block.header.number != number {
            return Err(format!("asked for L1 block {}, got {}", number, block.header.number));
        }
        let epoch = match l1rpc::decode_epoch(&self.call(&l1rpc::receipts_by_hash(&block.header.hash))?, &block, cfg) {
            Ok(epoch) => epoch,
            Err(Fault::Unknown) => return Ok(None),
            Err(fault) => return Err(format!("L1 receipts of {}: {:?}", number, fault)),
        };
        let claims = block.blobs_sent_to(&cfg.batch_inbox_address);
        let mut blobs = Vec::new();
        if !claims.is_empty() {
            let slot = l1rpc::slot_at(self.genesis_time, self.seconds_per_slot, block.header.timestamp).ok_or_else(|| format!("L1 block {} is on no slot", number))?;
            let (status, reply) = self.beacon_get(&l1rpc::blobs_target(slot, &claims))?;
            if status == 200 {
                blobs = l1rpc::decode_blobs(&reply).map_err(|fault| format!("blobs of L1 block {}: {:?}", number, fault))?;
            }
        }
        Ok(Some((block, epoch, blobs)))
    }
}

pub fn too_old_for_blobs(block: &l1rpc::Block) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    now > block.header.timestamp + SECONDS_BLOBS_ARE_KEPT
}

impl L1 {
    pub fn connect(cfg: &'static ChainConfig, access: &Access) -> Result<L1, String> {
        let origin: Arc<dyn Origin> = match access {
            Access::Node { execution, beacon } => Arc::new(Pair::connect(execution, beacon)?),
            Access::Network(net) => Arc::clone(net),
        };
        Ok(L1 { cfg, origin, ceremony: kzg::Committer::new() })
    }

    pub fn finalized(&self) -> Result<Option<BlockId>, String> {
        self.origin.finalized()
    }

    pub fn numbered(&self, number: u64) -> Result<Option<BlockId>, String> {
        self.origin.numbered(number)
    }

    pub fn input(&self, number: u64) -> Result<Option<L1BlockInput>, String> {
        let Some((block, epoch, blobs)) = self.origin.block(self.cfg, number)? else { return Ok(None) };
        let inbox = &self.cfg.batch_inbox_address;
        let claims = block.blobs_sent_to(inbox);
        let commitments: Vec<[u8; 48]> = std::thread::scope(|scope| {
            let parts: Vec<_> = blobs.iter().map(|blob| scope.spawn(|| self.ceremony.commit(blob))).collect();
            parts.into_iter().map(|part| part.join().ok().flatten().unwrap_or([0u8; 48])).collect()
        });
        if let Some(claim) = l1rpc::missing_blob(&claims, &commitments) {
            if blobs.len() >= claims.len() {
                return Err(format!("the contents given for blob {} of L1 block {} are wrong", claim.index, number));
            }
            if too_old_for_blobs(&block) {
                return Err(format!("nobody keeps blob {} of L1 block {} any more", claim.index, number));
            }
            return Ok(None);
        }
        let views: Vec<BlobSidecar> = commitments.iter().zip(&blobs).map(|(commitment, blob)| BlobSidecar { commitment, blob }).collect();
        let items = derive::collect_inbox_data(&block.raw_transactions(), inbox, true, &views);
        if items.iter().any(|item| item.kind == InboxKind::MissingBlob) {
            return Ok(None);
        }
        Ok(Some(L1BlockInput { epoch, inbox: items }))
    }
}

pub enum Told {
    Block(Step),
    Rewound(u64),
    Refused,
}

pub enum Verdict {
    Safe(L2BlockRef, u64),
    Reset(L2BlockRef),
    Finalized(L2BlockRef),
    Build(Build),
    CaughtUp(u64),
    Note(String),
    Halted(String),
}

pub struct Watch {
    told: Sender<Told>,
    verdicts: Receiver<(u64, Verdict)>,
}

struct Voice {
    to: Sender<(u64, Verdict)>,
    turns: u64,
}

impl Voice {
    fn say(&self, verdict: Verdict) -> bool {
        self.to.send((self.turns, verdict)).is_ok()
    }
}

impl Watch {
    pub fn tell(&self, message: Told) {
        let _ = self.told.send(message);
    }

    pub fn hear(&self, turns: u64) -> Option<(u64, Verdict)> {
        match self.verdicts.try_recv() {
            Ok(verdict) => Some(verdict),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some((turns, Verdict::Halted("the L1 thread ended".to_string()))),
        }
    }
}

pub struct Doubt {
    pub every: u64,
    pub above: u64,
}

pub fn start(cfg: &'static ChainConfig, access: Access, steps: Vec<Step>, safe: u64, doubt: Doubt) -> Watch {
    let (tell, told) = channel::<Told>();
    let (say, verdicts) = channel::<(u64, Verdict)>();
    let voice = Voice { to: say, turns: 0 };
    let work = move || {
        let l1 = loop {
            match L1::connect(cfg, &access) {
                Ok(l1) => break l1,
                Err(reason) => {
                    if !voice.say(Verdict::Note(reason)) {
                        return;
                    }
                    std::thread::sleep(ERROR_WAIT);
                }
            }
        };
        let blocks: Option<Vec<_>> = steps.iter().map(|step| step.observed(cfg)).collect();
        drop(steps);
        match blocks.and_then(|blocks| Follower::new(cfg, blob_schedule(cfg.l1_chain_id), blocks, safe)) {
            Some(follower) => follow(&l1, follower, &told, voice, cfg, doubt),
            None => {
                voice.say(Verdict::Halted("the L2 blocks to start from do not link".to_string()));
            }
        }
    };
    std::thread::Builder::new().name("l1".to_string()).spawn(work).expect("l1 thread");
    Watch { told: tell, verdicts }
}

fn hear(follower: &mut Follower, told: Told, cfg: &ChainConfig, turns: &mut u64) -> Result<(), String> {
    match told {
        Told::Block(step) => {
            let number = step.number;
            let block = step.observed(cfg).ok_or_else(|| format!("block {} has no L1 info", number))?;
            if !follower.observe(block) {
                return Err(format!("block {} does not continue what the L1 follower has seen", number));
            }
        }
        Told::Rewound(number) => {
            *turns += 1;
            if !follower.rewind(number) {
                return Err(format!("cannot go back to {}, that is final", number));
            }
        }
        Told::Refused => follower.refuse(),
    }
    Ok(())
}

pub fn follow(l1: &L1, mut follower: Follower, told: &Receiver<Told>, mut voice: Voice, cfg: &ChainConfig, mut doubt: Doubt) {
    let mut finality_at: Option<Instant> = None;
    let mut asked: Option<Build> = None;
    let mut wait = Duration::ZERO;
    let mut resets = 0;
    let mut caught = 0;
    loop {
        if !wait.is_zero() {
            match told.recv_timeout(wait) {
                Ok(message) => {
                    if let Err(reason) = hear(&mut follower, message, cfg, &mut voice.turns) {
                        voice.say(Verdict::Halted(reason));
                        return;
                    }
                    asked = None;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            wait = Duration::ZERO;
        }
        loop {
            match told.try_recv() {
                Ok(message) => {
                    if let Err(reason) = hear(&mut follower, message, cfg, &mut voice.turns) {
                        voice.say(Verdict::Halted(reason));
                        return;
                    }
                    asked = None;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        if finality_at.is_none_or(|at| at.elapsed() >= FINALITY_POLL) {
            finality_at = Some(Instant::now());
            if let Ok(Some(id)) = l1.finalized() {
                if let Some(block) = follower.finalize(id.number) {
                    voice.say(Verdict::Finalized(block));
                }
            }
        }
        if follower.resets() != resets {
            resets = follower.resets();
            voice.say(Verdict::Reset(follower.safe()));
            wait = Duration::from_secs(1);
        }
        let sent = match follower.step() {
            Action::Fetch(number) => match l1.input(number) {
                Ok(Some(input)) => {
                    follower.provide(input);
                    true
                }
                Ok(None) => {
                    wait = EMPTY_WAIT;
                    let news = caught != number;
                    caught = number;
                    !news || voice.say(Verdict::CaughtUp(number - 1))
                }
                Err(reason) => {
                    wait = ERROR_WAIT;
                    voice.say(Verdict::Note(reason))
                }
            },
            Action::Check(number) => match l1.numbered(number) {
                Ok(Some(id)) => {
                    follower.canonical(number, &id.hash);
                    true
                }
                Ok(None) => {
                    follower.canonical(number, &[0; 32]);
                    true
                }
                Err(reason) => {
                    wait = ERROR_WAIT;
                    voice.say(Verdict::Note(reason))
                }
            },
            Action::Safe(block) => {
                if doubt.every != 0 && block.number > doubt.above && (block.number + 1) % doubt.every == 0 {
                    doubt.above = block.number;
                    follower.doubt(block.number + 1);
                }
                voice.say(Verdict::Safe(block, follower.l1_origin().map_or(0, |origin| origin.number)))
            }
            Action::Build(build) => {
                wait = Duration::from_millis(200);
                if asked.as_ref() == Some(&build) {
                    true
                } else {
                    asked = Some(build.clone());
                    voice.say(Verdict::Build(build))
                }
            }
            Action::Older(number) => voice.say(Verdict::Halted(format!("needs L2 blocks older than {}", number))),
            Action::Halted(reason) => {
                voice.say(Verdict::Halted(format!("{:?}", reason)));
                return;
            }
        };
        if !sent {
            return;
        }
    }
}

fn blob_schedule(l1_chain_id: u64) -> derive::L1BlobSchedule {
    let Some(config) = chainspec::EthereumConfig::by_chain_id(l1_chain_id) else { return derive::ETHEREUM_MAINNET_BLOB_SCHEDULE };
    let from = |params: chainspec::BlobParams| config.blobs.iter().find(|(_, held)| *held == params).map(|(time, _)| *time);
    derive::L1BlobSchedule { prague_timestamp: config.prague, osaka_timestamp: config.osaka, bpo1_timestamp: from(chainspec::BPO1_BLOBS), bpo2_timestamp: from(chainspec::BPO2_BLOBS) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_blob_prices_of_each_l1_come_from_its_own_forks() {
        assert!(blob_schedule(1) == derive::ETHEREUM_MAINNET_BLOB_SCHEDULE);
        let sepolia = blob_schedule(11_155_111);
        assert!(sepolia != derive::ETHEREUM_MAINNET_BLOB_SCHEDULE && sepolia.bpo2_timestamp > sepolia.bpo1_timestamp);
        for id in [8453, 84532] {
            assert!(chainspec::EthereumConfig::by_chain_id(chainspec::chain_config_by_id(id).unwrap().l1_chain_id).is_some());
        }
    }
}
