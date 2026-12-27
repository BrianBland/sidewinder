use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chainspec::{EthereumConfig, EthereumFork};
use engine::{BlobsWanted, EnvelopeVersion, EthereumAttributes, EthereumEnvelope};
use ethmaker::{Built, Maker, Settings};
use evm::{Address, B256};
use json::Writer;
use keyed::HashSet;
use poolservice::Door;
use txpool::{Law, Limits, Refusal, Step, Vetted};

use crate::ground::{HeadGround, Images, Ledger};
use crate::rpc_service::{Published, Shared};
use crate::run::{Natives, FORGE};
use crate::tx_gossip;

const WAIT: Duration = Duration::from_millis(100);
const POOL_NICE: i32 = 5;
const BUILD_NICE: i32 = 10;
const COLUMNS: usize = 128;
const BLOB_TEXT: usize = 262_144 + 13_312 + 64;
const CELL_TEXT: usize = 4_096 + 96 + 16;

#[derive(Clone)]
pub struct Options {
    pub limits: Limits,
    pub gas_limit: Option<u64>,
    pub extra_data: Vec<u8>,
    pub workers: usize,
    pub slot_seconds: u64,
}

impl Options {
    pub fn most_memory(&self) -> u64 {
        (self.limits.bytes + self.limits.blob_bytes) as u64
    }
}

pub fn limits_for(memory: u64) -> Limits {
    let usual = Limits::usual();
    Limits { bytes: usual.bytes.min((memory / 32) as usize), blob_bytes: usual.blob_bytes.min((memory / 16) as usize), ..usual }
}

pub enum Touched {
    These(Vec<Address>),
    Keys(HashSet<B256>),
    All,
}

pub struct Move {
    pub header: Vec<u8>,
    pub height: u64,
    pub finalized: Option<u64>,
    pub included: Vec<B256>,
    pub touched: Touched,
    pub returned: Vec<types::Bundle>,
}

pub struct ForPeers(pub Door);

fn told(door: &Door, note: &txpool::Note) -> tx_gossip::Note {
    let slim = if note.kind == 3 { door.raw(&note.hash).map_or(note.size, |packed| packed.elided_len() as u32) } else { note.size };
    tx_gossip::Note { hash: note.hash, kind: note.kind, size: note.size, slim, columns: note.columns, origin: note.origin, local: note.local }
}

impl tx_gossip::Pool for ForPeers {
    fn offer(&self, arrivals: Vec<tx_gossip::Arrival>) -> usize {
        let of = |arrival: tx_gossip::Arrival| txpool::Arrival { peer: arrival.peer, raw: arrival.raw, cells: arrival.cells.map(|(mask, cells)| txpool::Cells { mask, cells }) };
        self.0.offer(arrivals.into_iter().map(of).collect())
    }

    fn wants(&self, hashes: &[B256]) -> Vec<bool> {
        self.0.wants(hashes)
    }

    fn write(&self, hash: &B256, slim: bool, out: &mut Vec<u8>) -> bool {
        self.0.raw(hash).map(|packed| if slim { packed.write_elided(out) } else { packed.write(out) }).is_some()
    }

    fn cells(&self, hash: &B256, mask: u128) -> Option<(u128, Vec<u8>)> {
        self.0.cells(hash, mask)
    }

    fn known(&self, most: usize) -> Vec<tx_gossip::Note> {
        self.0.known(most).iter().map(|note| told(&self.0, note)).collect()
    }

    fn listen(&self, ear: Box<dyn Fn(&[tx_gossip::Note]) + Send + Sync>) {
        let door = self.0.clone();
        self.0.listen(Box::new(move |notes| ear(&notes.iter().map(|note| told(&door, note)).collect::<Vec<_>>())));
    }

    fn complain(&self, ear: Box<dyn Fn(u64, tx_gossip::Fault) + Send + Sync>) {
        self.0.complain(Box::new(move |peer, fault| {
            ear(peer, match fault {
                txpool::Fault::Malformed => tx_gossip::Fault::Malformed,
                txpool::Fault::Signature => tx_gossip::Fault::Signature,
                txpool::Fault::Sidecar => tx_gossip::Fault::Sidecar,
            })
        }));
    }

    fn follows(&self) -> bool {
        self.0.follows()
    }
}

pub struct PoolSide {
    pub door: Door,
    pub maker: Maker<HeadGround, Natives>,
    config: &'static EthereumConfig,
    images: Arc<Images>,
    moves: Mutex<Sender<Move>>,
    lawful: Arc<AtomicBool>,
}

pub fn law_after(config: &EthereumConfig, parent: &types::Header, slot_seconds: u64) -> Option<Law> {
    let rules = ethereum::Rules::at(config, parent.timestamp + slot_seconds).ok()?;
    let is_osaka = rules.fork >= EthereumFork::Osaka;
    let excess = ethereum::next_excess_blob_gas(parent, &rules.blobs, is_osaka);
    let blob_fee = ethereum::blob_base_fee(excess, rules.blobs.fraction);
    let base_fee = ethereum::next_base_fee(parent)?;
    Some(Law {
        chain_id: config.chain_id,
        spec: rules.spec,
        most_blobs: rules.blobs.max as usize,
        cell_proofs: is_osaka,
        gas_limit: parent.gas_limit,
        base_fee: if base_fee.bit_len() > 100 { 1 << 100 } else { base_fee.low_u128() },
        blob_fee: if blob_fee.bit_len() > 100 { 1 << 100 } else { blob_fee.low_u128() },
        rollup: false,
    })
}

fn no_law(config: &EthereumConfig) -> Law {
    Law { chain_id: config.chain_id, spec: evm::Spec::prague(), most_blobs: 0, cell_proofs: false, gas_limit: 0, base_fee: 1 << 100, blob_fee: 1 << 100, rollup: false }
}

fn keep_serving(name: &str, door: &Door, serve: impl Fn(&Door, &mut Ledger) + Send + 'static, shared: &Arc<Shared>) -> Result<(), String> {
    let (door, mut ledger) = (door.clone(), Ledger::new(Arc::clone(shared)));
    let work = move || {
        let _ = sysraw::thread::set_nice(0, POOL_NICE);
        while !door.closed() {
            serve(&door, &mut ledger);
        }
    };
    std::thread::Builder::new().name(String::from(name)).spawn(work).map(drop).map_err(|error| format!("{} thread {}", name, error))
}

fn follow(door: Door, mut ledger: Ledger, config: &'static EthereumConfig, slot_seconds: u64, lawful: Arc<AtomicBool>, moves: Receiver<Move>) {
    let _ = sysraw::thread::set_nice(0, POOL_NICE);
    while let Ok(moved) = moves.recv() {
        if door.closed() {
            return;
        }
        let Some(law) = types::decode_header(&moved.header).ok().and_then(|header| law_after(config, &header, slot_seconds)) else { continue };
        lawful.store(true, Ordering::Release);
        let touched = match moved.touched {
            Touched::These(touched) => touched,
            Touched::Keys(keys) => door.senders().into_iter().filter(|sender| keys.contains(&keccak::keccak256_20(sender))).collect(),
            Touched::All => door.senders(),
        };
        let returned = moved.returned.iter().flat_map(|block| block.iter().map(<[u8]>::to_vec)).collect();
        door.follow(&mut ledger, Step { law, height: moved.height, head: keccak::keccak256(&moved.header), finalized: moved.finalized.unwrap_or(0), included: moved.included, touched, returned });
    }
}

impl PoolSide {
    pub fn start(shared: &Arc<Shared>, config: &'static EthereumConfig, options: Options, header: Vec<u8>) -> Result<Arc<PoolSide>, String> {
        let law = types::decode_header(&header).ok().and_then(|header| law_after(config, &header, options.slot_seconds));
        let lawful = Arc::new(AtomicBool::new(law.is_some()));
        let door = Door::new(law.unwrap_or_else(|| no_law(config)), options.limits);
        let natives: Natives = forge::Compiled { inner: native::BaseNatives::new(chainspec::Fork::Bedrock, None), engine: FORGE.get().and_then(forge::Forge::engine) };
        let settings = Settings {
            config,
            workers: options.workers,
            slot_seconds: options.slot_seconds,
            extra_data: options.extra_data,
            gas_target: options.gas_limit,
            least_tip: options.limits.least_tip,
            worker_starts: || drop(sysraw::thread::set_nice(0, BUILD_NICE)),
            render,
        };
        let maker = Maker::start(settings, door.clone(), natives).map_err(|error| format!("build thread {}", error))?;
        keep_serving("pool", &door, |door, ledger| drop(door.serve_plain(ledger, WAIT)), shared)?;
        keep_serving("pool-blobs", &door, |door, ledger| drop(door.serve_blobs(ledger, WAIT)), shared)?;
        let (sender, moves) = channel();
        let (theirs, ledger, known, slot_seconds) = (door.clone(), Ledger::new(Arc::clone(shared)), Arc::clone(&lawful), options.slot_seconds);
        let _ = std::thread::Builder::new().name(String::from("pool-follow")).spawn(move || follow(theirs, ledger, config, slot_seconds, known, moves)).map_err(|error| format!("pool thread {}", error))?;
        let side = PoolSide { door, maker, config, images: Arc::default(), moves: Mutex::new(sender), lawful };
        side.stand(shared, shared.published(), header.clone());
        let height = shared.published().number;
        side.moved(Move { header, height, finalized: None, included: Vec::new(), touched: Touched::All, returned: Vec::new() });
        Ok(Arc::new(side))
    }

    pub fn stand(&self, shared: &Arc<Shared>, view: Arc<Published>, header: Vec<u8>) {
        let hash = view.hash;
        self.maker.stand(Arc::new(HeadGround::new(Arc::clone(shared), view, Arc::clone(&self.images))), header, hash);
    }

    pub fn moved(&self, step: Move) {
        let _ = self.moves.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).send(step);
    }

    pub fn follows(&self, follows: bool) {
        self.door.set_follows(follows && self.lawful.load(Ordering::Acquire));
    }

    pub fn order(&self, parent: B256, attributes: EthereumAttributes, version: u8, gas_limit: u64) -> [u8; 8] {
        let id = engine::ethereum_payload_id(&parent, &attributes, version);
        self.maker.order(
            id,
            parent,
            ethereum::Intent {
                timestamp: attributes.timestamp,
                prev_randao: attributes.prev_randao,
                fee_recipient: attributes.suggested_fee_recipient,
                withdrawals: attributes.withdrawals,
                parent_beacon_block_root: attributes.parent_beacon_block_root,
                slot_number: attributes.slot_number,
                gas_target: attributes.target_gas_limit.unwrap_or(gas_limit),
                extra_data: Vec::new(),
            },
        );
        id
    }

    pub fn payload(&self, version: EnvelopeVersion, id: &[u8; 8]) -> Result<Arc<Vec<u8>>, i32> {
        let time = self.maker.timestamp_of(id).ok_or(engine::UNKNOWN_PAYLOAD)?;
        if version_at(self.config, time) != Some(version) {
            return Err(engine::UNSUPPORTED_FORK);
        }
        let built = self.maker.payload(id).ok_or(engine::UNKNOWN_PAYLOAD)?;
        Ok(built.text(render))
    }

    pub fn blobs(&self, wanted: &BlobsWanted, version: u8) -> Result<Option<Vec<u8>>, i32> {
        let Some(hashes) = &wanted.hashes else { return Err(engine::TOO_LARGE_REQUEST) };
        if version == 1 && self.door.law().cell_proofs {
            return Err(engine::UNSUPPORTED_FORK);
        }
        if !self.door.follows() {
            return Ok(None);
        }
        let found = self.door.blobs(hashes);
        let whole = |found: &Option<txpool::Found>| found.as_ref().is_some_and(|found| found.sidecar.version == u8::from(version > 1) && (version == 4 || found.sidecar.whole()));
        let count = found.iter().filter(|found| whole(found)).count();
        if version == 2 && count < hashes.len() {
            return Ok(None);
        }
        let each = if version == 4 { wanted.columns.count_ones() as usize * CELL_TEXT + 64 } else { BLOB_TEXT };
        let mut out = Writer::with_capacity(count * each + 8 * hashes.len() + 16);
        out.begin_array();
        for found in found.iter() {
            let Some(found) = found.as_ref().filter(|_| whole(found)) else {
                out.null();
                continue;
            };
            let (sidecar, index) = (&found.sidecar, found.index);
            if version == 4 {
                let cells: Vec<Option<(&[u8], &[u8])>> = (0..COLUMNS).filter(|column| wanted.columns >> column & 1 == 1).map(|column| sidecar.cell(index, column).zip(sidecar.proof(index, column)).map(|(cell, proof)| (cell, proof.as_slice()))).collect();
                engine::write_cells_and_proofs(&mut out, &cells);
                continue;
            }
            let blob = sidecar.blob(index).unwrap_or(&[]);
            if version == 1 {
                engine::write_blob_and_proof(&mut out, blob, sidecar.proofs_of(index));
            } else {
                engine::write_blob_and_proofs(&mut out, blob, sidecar.proofs_of(index));
            }
        }
        out.end_array();
        Ok(Some(out.into_bytes()))
    }

    pub fn submit(&self, shared: &Arc<Shared>, raw: Vec<u8>) -> Result<B256, Refusal> {
        self.door.submit(&mut Ledger::new(Arc::clone(shared)), raw)
    }

    pub fn close(&self) {
        self.door.close();
        self.maker.close();
    }
}

fn version_at(config: &EthereumConfig, timestamp: u64) -> Option<EnvelopeVersion> {
    match config.fork_at(timestamp) {
        EthereumFork::Prague => Some(EnvelopeVersion::V4),
        EthereumFork::Osaka => Some(EnvelopeVersion::V5),
        EthereumFork::Amsterdam => Some(EnvelopeVersion::V6),
        _ => None,
    }
}

fn render(built: &Built) -> Vec<u8> {
    let Ok(header) = types::decode_header(&built.header) else { return b"null".to_vec() };
    let transactions: Vec<&[u8]> = built.transactions.iter().map(|tx| tx.raw.as_slice()).collect();
    let sidecars: Vec<&txpool::Sidecar> = built.transactions.iter().filter_map(|tx| tx.sidecar.as_deref()).collect();
    let commitments: Vec<&[u8]> = sidecars.iter().map(|sidecar| sidecar.commitments.as_slice()).collect();
    let proofs: Vec<&[u8]> = sidecars.iter().map(|sidecar| sidecar.proofs.as_slice()).collect();
    let blobs: Vec<&[u8]> = sidecars.iter().flat_map(|sidecar| (0..sidecar.count()).filter_map(|index| sidecar.blob(index))).collect();
    let version = match (built.list.is_some(), sidecars.iter().any(|sidecar| sidecar.version == 0)) {
        (true, _) => EnvelopeVersion::V6,
        (false, true) => EnvelopeVersion::V4,
        (false, false) => EnvelopeVersion::V5,
    };
    let list = built.list.as_deref().unwrap_or(&[]);
    let bytes = transactions.iter().map(|raw| raw.len() + 4).sum::<usize>() + blobs.len() * BLOB_TEXT / 2 + list.len() + built.withdrawals.len() * 128 + 2_048;
    let mut out = Writer::with_capacity(bytes * 2);
    engine::write_ethereum_envelope(
        &mut out,
        &EthereumEnvelope {
            version,
            header: &header,
            block_hash: built.hash,
            transactions: &transactions,
            withdrawals: &built.withdrawals,
            access_list: list,
            block_value: built.value.to_be_bytes(),
            requests: &built.requests,
            commitments: &commitments,
            proofs: &proofs,
            blobs: &blobs,
        },
    );
    out.into_bytes()
}

fn checksummed(address: &Address) -> String {
    let plain = crate::hex(address);
    let hash = keccak::keccak256(plain.as_bytes());
    let mut out = String::from("0x");
    for (at, digit) in plain.chars().enumerate() {
        let nibble = hash[at / 2] >> (4 * (1 - at % 2)) & 15;
        out.push(if nibble > 7 { digit.to_ascii_uppercase() } else { digit });
    }
    out
}

fn write_side(out: &mut Writer, name: &[u8], ready: bool, by_sender: bool, txs: &[(Arc<Vetted>, bool)], write: &impl Fn(&mut Writer, &Vetted), most: usize) -> bool {
    out.key(name);
    out.begin_object();
    let mut sender: Option<Address> = None;
    for (tx, _) in txs.iter().filter(|(_, is_ready)| *is_ready == ready) {
        if out.as_slice().len() > most {
            return false;
        }
        if by_sender && sender != Some(tx.sender) {
            if sender.is_some() {
                out.end_object();
            }
            out.key(checksummed(&tx.sender).as_bytes());
            out.begin_object();
            sender = Some(tx.sender);
        }
        out.key(tx.nonce.to_string().as_bytes());
        write(out, tx);
    }
    if sender.is_some() {
        out.end_object();
    }
    out.end_object();
    true
}

fn write_sides(mut txs: Vec<(Arc<Vetted>, bool)>, by_sender: bool, write: impl Fn(&mut Writer, &Vetted), most: usize) -> Option<Vec<u8>> {
    txs.sort_by(|(left, _), (right, _)| (left.sender, left.nonce).cmp(&(right.sender, right.nonce)));
    let mut out = Writer::new();
    out.begin_object();
    for (name, ready) in [(&b"pending"[..], true), (b"queued", false)] {
        if !write_side(&mut out, name, ready, by_sender, &txs, &write, most) {
            return None;
        }
    }
    out.end_object();
    Some(out.into_bytes())
}

pub fn write_waiting(out: &mut Writer, tx: &Vetted) {
    rpc::write_transaction_named(out, &tx.raw, &tx.hash, &tx.sender, None, None);
}

pub fn status(door: &Door) -> Vec<u8> {
    let status = door.status();
    status_of(status.pending, status.queued)
}

pub fn status_of(pending: u64, queued: u64) -> Vec<u8> {
    let mut out = Writer::new();
    out.begin_object();
    for (name, count) in [(&b"pending"[..], pending), (b"queued", queued)] {
        out.key(name);
        out.quantity_u64(count);
    }
    out.end_object();
    out.into_bytes()
}

pub fn content(door: &Door, sender: Option<&Address>, most: usize) -> Option<Vec<u8>> {
    match sender {
        Some(sender) => write_sides(door.of(sender), false, write_waiting, most),
        None => write_sides(door.all(), true, write_waiting, most),
    }
}

pub fn content_of(txs: Vec<(Arc<Vetted>, bool)>, by_sender: bool, most: usize) -> Option<Vec<u8>> {
    write_sides(txs, by_sender, write_waiting, most)
}

pub fn inspect(door: &Door, most: usize) -> Option<Vec<u8>> {
    inspect_of(door.all(), most)
}

pub fn inspect_of(txs: Vec<(Arc<Vetted>, bool)>, most: usize) -> Option<Vec<u8>> {
    let write = |out: &mut Writer, tx: &Vetted| {
        let decoded = types::decode(&tx.raw).ok();
        let (to, value) = decoded.map_or((None, u256::U256::ZERO), |tx| (tx.to, tx.value));
        let to = to.map_or(String::from("contract creation"), |to| checksummed(&to));
        out.string(format!("{}: {} wei + {} gas × {} wei", to, decimal(value), tx.gas_limit, tx.fee).as_bytes());
    };
    write_sides(txs, true, write, most)
}

fn decimal(mut value: u256::U256) -> String {
    let ten = u256::U256::from_u64(10);
    let mut digits = Vec::new();
    loop {
        let rest = value.div(ten);
        digits.push(b'0' + value.sub(rest.mul(ten)).low_u64() as u8);
        value = rest;
        if value.is_zero() {
            break;
        }
    }
    digits.iter().rev().map(|digit| *digit as char).collect()
}
