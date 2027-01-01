use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chainspec::{EthereumConfig, EthereumFork};
use evm::{Address, B256};
use json::Writer;
use keyed::HashSet;
use poolservice::Door;
use rpc::engine;
use rpc::{Answer, BlobsWanted, BlockRequest, PoolRequest};
use txpool::{Law, Limits, Refusal, Step, Vetted};

use crate::ground::Ledger;
use crate::worker::spawn;
use crate::rpc_service::Shared;
use crate::tx_gossip;

const WAIT: Duration = Duration::from_millis(100);
const POOL_NICE: i32 = 5;
const COLUMNS: usize = 128;
const BLOB_TEXT: usize = 262_144 + 13_312 + 64;
const CELL_TEXT: usize = 4_096 + 96 + 16;

const SLOT_SECONDS: u64 = 12;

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

impl tx_gossip::Pool for Door {
    fn offer(&self, arrivals: Vec<txpool::Arrival>) -> usize {
        Door::offer(self, arrivals)
    }

    fn wants(&self, hashes: &[B256]) -> Vec<bool> {
        Door::wants(self, hashes)
    }

    fn write(&self, hash: &B256, out: &mut Vec<u8>) -> bool {
        Door::write(self, hash, out)
    }

    fn known(&self, most: usize) -> Vec<txpool::Note> {
        Door::known(self, most)
    }

    fn listen(&self, ear: Box<dyn Fn(&[txpool::Note]) + Send + Sync>) {
        Door::listen(self, ear);
    }

    fn complain(&self, ear: Box<dyn Fn(u64, txpool::Fault) + Send + Sync>) {
        Door::complain(self, ear);
    }

    fn follows(&self) -> bool {
        Door::follows(self)
    }
}

pub struct PoolSide {
    pub door: Door,
    moves: Mutex<Sender<Move>>,
    lawful: Arc<AtomicBool>,
}

pub fn law_after(config: &EthereumConfig, parent: &types::Header) -> Option<Law> {
    let rules = ethereum::Rules::at(config, parent.timestamp + SLOT_SECONDS).ok()?;
    let is_osaka = rules.fork >= EthereumFork::Osaka;
    let excess = ethereum::next_excess_blob_gas(parent, &rules.blobs, is_osaka);
    let blob_fee = ethereum::blob_base_fee(excess, rules.blobs.fraction);
    let base_fee = ethereum::next_base_fee(parent)?;
    Some(Law {
        chain_id: config.chain_id,
        spec: rules.spec,
        most_blobs: rules.blobs.max as usize,
        gas_limit: parent.gas_limit,
        base_fee: if base_fee.bit_len() > 100 { 1 << 100 } else { base_fee.low_u128() },
        blob_fee: if blob_fee.bit_len() > 100 { 1 << 100 } else { blob_fee.low_u128() },
        rollup: false,
    })
}

fn no_law(config: &EthereumConfig) -> Law {
    Law { chain_id: config.chain_id, spec: evm::Spec::prague(), most_blobs: 0, gas_limit: 0, base_fee: 1 << 100, blob_fee: 1 << 100, rollup: false }
}

fn keep_serving(name: &str, door: &Door, serve: impl Fn(&Door, &mut Ledger) + Send + 'static, shared: &Arc<Shared>) -> Result<(), String> {
    let (door, mut ledger) = (door.clone(), Ledger::new(Arc::clone(shared)));
    let work = move || {
        let _ = sysraw::thread::set_nice(0, POOL_NICE);
        while !door.closed() {
            serve(&door, &mut ledger);
        }
    };
    spawn(name, work).map(drop)
}

fn follow(door: Door, mut ledger: Ledger, config: &'static EthereumConfig, lawful: Arc<AtomicBool>, moves: Receiver<Move>) {
    let _ = sysraw::thread::set_nice(0, POOL_NICE);
    while let Ok(moved) = moves.recv() {
        if door.closed() {
            return;
        }
        let Some(law) = types::decode_header(&moved.header).ok().and_then(|header| law_after(config, &header)) else { continue };
        lawful.store(true, Ordering::Release);
        let touched = match moved.touched {
            Touched::These(touched) => touched,
            Touched::Keys(keys) => door.senders().into_iter().filter(|sender| keys.contains(&keccak::keccak256_20(sender))).collect(),
            Touched::All => door.senders(),
        };
        let returned = moved.returned.iter().flat_map(|block| block.iter().map(<[u8]>::to_vec)).collect();
        door.follow(&mut ledger, Step { law, height: moved.height, finalized: moved.finalized.unwrap_or(0), included: moved.included, touched, returned });
    }
}

impl PoolSide {
    pub fn start(shared: &Arc<Shared>, config: &'static EthereumConfig, limits: Limits, header: Vec<u8>) -> Result<Arc<PoolSide>, String> {
        let law = types::decode_header(&header).ok().and_then(|header| law_after(config, &header));
        let lawful = Arc::new(AtomicBool::new(law.is_some()));
        let door = Door::new(law.unwrap_or_else(|| no_law(config)), limits);
        keep_serving("pool", &door, |door, ledger| drop(door.serve_plain(ledger, WAIT)), shared)?;
        keep_serving("pool-blobs", &door, |door, ledger| drop(door.serve_blobs(ledger, WAIT)), shared)?;
        let (sender, moves) = channel();
        let (theirs, ledger, known) = (door.clone(), Ledger::new(Arc::clone(shared)), Arc::clone(&lawful));
        let _ = spawn("pool-follow", move || follow(theirs, ledger, config, known, moves))?;
        let side = PoolSide { door, moves: Mutex::new(sender), lawful };
        let height = shared.published().number;
        side.moved(Move { header, height, finalized: None, included: Vec::new(), touched: Touched::All, returned: Vec::new() });
        Ok(Arc::new(side))
    }

    pub fn moved(&self, step: Move) {
        let _ = self.moves.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).send(step);
    }

    pub fn follows(&self, follows: bool) {
        self.door.set_follows(follows && self.lawful.load(Ordering::Acquire));
    }

    pub fn blobs(&self, hashes: Option<&[B256]>, wanted: BlobsWanted) -> Result<Option<Vec<u8>>, rpc::Refusal> {
        let Some(hashes) = hashes else { return Err(rpc::Refusal::of(rpc::TOO_LARGE_REQUEST)) };
        let each = match wanted {
            BlobsWanted::Proof => return Err(rpc::Refusal::of(rpc::UNSUPPORTED_FORK)),
            BlobsWanted::Cells(columns) => columns.count_ones() as usize * CELL_TEXT + 64,
            BlobsWanted::AllWithCellProofs | BlobsWanted::SomeWithCellProofs => BLOB_TEXT,
        };
        if !self.door.follows() {
            return Ok(None);
        }
        let found = self.door.blobs(hashes);
        let count = found.iter().flatten().count();
        if wanted == BlobsWanted::AllWithCellProofs && count < hashes.len() {
            return Ok(None);
        }
        let mut out = Writer::with_capacity(count * each + 8 * hashes.len() + 16);
        out.begin_array();
        for found in found.iter() {
            let Some(found) = found else {
                out.null();
                continue;
            };
            let (sidecar, index) = (&found.sidecar, found.index);
            let blob = sidecar.blob(index).unwrap_or(&[]);
            if let BlobsWanted::Cells(columns) = wanted {
                let cells: Vec<Option<(&[u8], &[u8])>> = (0..COLUMNS).filter(|column| columns >> column & 1 == 1).map(|column| sidecar.cell(index, column).zip(sidecar.proof(index, column)).map(|(cell, proof)| (cell, proof.as_slice()))).collect();
                engine::write_cells_and_proofs(&mut out, &cells);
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
    }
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

fn write_waiting(out: &mut Writer, tx: &Vetted) {
    rpc::write_transaction_named(out, &tx.raw, &tx.hash, &tx.sender, None, None);
}

pub fn waiting(asked: &BlockRequest, find: impl FnOnce(&B256) -> Option<Arc<Vetted>>) -> Option<Answer> {
    match asked {
        BlockRequest::TransactionByHash(hash) => {
            let mut out = Writer::new();
            write_waiting(&mut out, &*find(hash)?);
            Some(Answer::Json(out.into_bytes()))
        }
        BlockRequest::RawTransaction(hash) => Some(Answer::Data(find(hash)?.raw.clone())),
        _ => None,
    }
}

pub fn answer(asked: &PoolRequest, pending: u64, queued: u64, listed: impl FnOnce(Option<&Address>) -> Vec<(Arc<Vetted>, bool)>, most: usize) -> Answer {
    let text = match asked {
        PoolRequest::Status => Some(status(pending, queued)),
        PoolRequest::Content => write_sides(listed(None), true, write_waiting, most),
        PoolRequest::ContentFrom(address) => write_sides(listed(Some(address)), false, write_waiting, most),
        PoolRequest::Inspect => write_sides(listed(None), true, write_summary, most),
    };
    text.map_or_else(|| Answer::Refused(rpc::Refusal::new(rpc::LIMIT_EXCEEDED, "response too large")), Answer::Json)
}

fn status(pending: u64, queued: u64) -> Vec<u8> {
    let mut out = Writer::new();
    out.begin_object();
    for (name, count) in [(&b"pending"[..], pending), (b"queued", queued)] {
        out.key(name);
        out.quantity_u64(count);
    }
    out.end_object();
    out.into_bytes()
}

fn write_summary(out: &mut Writer, tx: &Vetted) {
    let decoded = types::decode(&tx.raw).ok();
    let (to, value) = decoded.map_or((None, u256::U256::ZERO), |tx| (tx.to, tx.value));
    let to = to.map_or(String::from("contract creation"), |to| checksummed(&to));
    out.string(format!("{}: {} wei + {} gas × {} wei", to, decimal(value), tx.gas_limit, tx.fee).as_bytes());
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
