use std::collections::HashMap;

use engine::EnvelopeVersion;
use engine::PayloadStatus;
use engine::Status;
use evm::Address;
use evm::B256;
use node::ExecHeader;
use payload::Payload;
use payload::Version;
use rpc::Handler;
use rpc::Reply;
use rpc::Request;

use crate::CoilRun;

const CLIENT: &[u8] = b"sidewinder";
const CANYON_DENOMINATOR: u32 = 250;
const CANYON_ELASTICITY: u32 = 6;
const PENDING_BLOCKS: u64 = 64;
const SERVER_ERROR: i32 = -32000;

enum Answer {
    Gas(u64),
    Output(Vec<u8>),
    Reverted(Vec<u8>),
    Failed(String),
    Rejected(executor::TxError),
}

fn rejection(error: executor::TxError) -> &'static [u8] {
    match error {
        executor::TxError::InsufficientFunds => b"insufficient funds for gas * price + value",
        executor::TxError::IntrinsicGasAboveLimit => b"intrinsic gas too low",
        executor::TxError::InitcodeTooLarge => b"max initcode size exceeded",
        executor::TxError::NonceOverflow => b"nonce has max value",
        _ => b"call rejected",
    }
}
const REORG_DEPTH: usize = 64;
const IDLE_BUDGET_NS: u64 = 4_000_000;
const SUGGESTED_TIP: u64 = 1_000_000;
const HISTORY_BLOCKS: usize = 1 << 16;
const RECOVER_SPLIT: usize = 16;
const RESEAL_LIMIT: u32 = 1024;

struct Built {
    receipts: Vec<crate::history::Receipt>,
    ssz: Vec<u8>,
    block_value: [u8; 32],
    parent_beacon_block_root: [u8; 32],
    hash: B256,
    state: Option<evm::StateDiff>,
    rendered: Vec<u8>,
    continuation: Option<(builder::Continuation, builder::Pool)>,
    reseals: u32,
}

struct Detached;

impl node::Backing for Detached {
    fn account(&mut self, _address: &Address) -> Option<evm::AccountInfo> {
        None
    }

    fn storage(&mut self, _address: &Address, _slot: &u256::U256) -> u256::U256 {
        u256::U256::ZERO
    }

    fn code(&mut self, _code_hash: &B256) -> Vec<u8> {
        Vec::new()
    }

    fn block_hash(&mut self, _number: u64) -> B256 {
        [0u8; 32]
    }
}

fn render_envelope(ssz: &[u8], block_value: [u8; 32], parent_beacon_block_root: [u8; 32]) -> Vec<u8> {
    match Payload::decode(Version::V4, ssz) {
        Ok(payload) => {
            let mut writer = json::Writer::new();
            engine::write_envelope(&mut writer, &engine::Envelope { version: EnvelopeVersion::V4, payload, block_value, should_override_builder: false, parent_beacon_block_root, execution_requests: &[] });
            writer.into_bytes()
        }
        Err(_) => Vec::new(),
    }
}

struct Sealed {
    id: [u8; 8],
    hash: B256,
    number: u64,
    prior: B256,
    root: B256,
    changes: coil::ChangeSet,
}

struct Open {
    id: [u8; 8],
    attributes: engine::PayloadAttributes,
    arrivals: u64,
}

struct Block {
    header: ExecHeader,
    header_rlp: Vec<u8>,
    hash: B256,
    transactions: Vec<Vec<u8>>,
    body: Vec<u8>,
}

struct Pending {
    raw: Vec<u8>,
    hash: B256,
    sender: Address,
    arrival: u64,
    height: u64,
}

pub struct Settings {
    pub workers: usize,
    pub budget_percent: u64,
    pub order: builder::PlanOrder,
}

pub struct Engine<'r> {
    run: &'r mut CoilRun,
    chain: &'static chainspec::ChainConfig,
    settings: Settings,
    head: ExecHeader,
    head_hash: B256,
    payloads: HashMap<[u8; 8], Built>,
    pending: Vec<Pending>,
    arrivals: u64,
    warmed: u64,
    system: Vec<u8>,
    error: Vec<u8>,
    stash: crate::ShadowStash,
    sealed: Option<Sealed>,
    canon: Vec<Block>,
    base: (B256, ExecHeader),
    side: HashMap<B256, Block>,
    guessed: Vec<Vec<u8>>,
    open: Option<Open>,
    history: crate::history::History,
    deferred: Option<([u8; 8], engine::PayloadAttributes)>,
    recovered: HashMap<B256, Address>,
    pending_hashes: std::collections::HashSet<B256>,
    layer: Option<node::Overlay<Detached>>,
}

fn recover_and_hash(raws: &[&[u8]]) -> (Vec<Option<Address>>, Vec<B256>) {
    let mut hashes: Vec<B256> = vec![[0u8; 32]; raws.len()];
    keccak::keccak256_many(raws, hashes.as_mut_slice());
    (executor::recover_senders(raws), hashes)
}

pub fn recover_parallel(raws: &[&[u8]]) -> (Vec<Option<Address>>, Vec<B256>) {
    let threads = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    let lanes = (raws.len() / RECOVER_SPLIT).clamp(1, threads);
    if lanes == 1 {
        return recover_and_hash(raws);
    }
    let per = raws.len().div_ceil(lanes);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(lanes);
        for chunk in raws.chunks(per) {
            handles.push(scope.spawn(move || recover_and_hash(chunk)));
        }
        let mut senders: Vec<Option<Address>> = Vec::with_capacity(raws.len());
        let mut hashes: Vec<B256> = Vec::with_capacity(raws.len());
        for handle in handles {
            let (chunk_senders, chunk_hashes) = handle.join().expect("recovery thread");
            senders.extend(chunk_senders);
            hashes.extend(chunk_hashes);
        }
        (senders, hashes)
    })
}

pub fn block_body(transactions: &[&[u8]]) -> Vec<u8> {
    let mut list: Vec<u8> = Vec::new();
    for raw in transactions.iter() {
        if !raw.is_empty() && raw[0] >= 0xc0 {
            list.extend_from_slice(raw);
        } else {
            rlp::encode_bytes(&mut list, raw);
        }
    }
    let mut payload: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut payload, list.len());
    payload.extend_from_slice(&list);
    payload.push(0xc0);
    payload.push(0xc0);
    let mut body: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut body, payload.len());
    body.extend_from_slice(&payload);
    body
}

fn decode_block(payload: &Payload, parent_beacon_block_root: [u8; 32]) -> Result<Block, String> {
    let header = match payload.to_header(Some(parent_beacon_block_root)) {
        Ok(header) => header,
        Err(error) => return Err(format!("header {:?}", error)),
    };
    let mut raw: Vec<u8> = Vec::new();
    header.encode(&mut raw);
    let parsed = match node::parse_header(raw.as_slice()) {
        Some(parsed) => parsed,
        None => return Err("header parse".to_string()),
    };
    let mut transactions: Vec<Vec<u8>> = Vec::with_capacity(payload.transaction_count());
    let mut index: usize = 0;
    while index < payload.transaction_count() {
        match payload.transaction(index) {
            Some(raw) => transactions.push(raw.to_vec()),
            None => return Err("payload transaction".to_string()),
        }
        index += 1;
    }
    let spans: Vec<&[u8]> = transactions.iter().map(|raw| raw.as_slice()).collect();
    let body = block_body(spans.as_slice());
    Ok(Block { header: parsed, header_rlp: raw, hash: payload.block_hash(), transactions, body })
}

fn sequencer_list(attributes: &engine::PayloadAttributes) -> Result<Vec<&[u8]>, String> {
    let mut sequencer: Vec<&[u8]> = Vec::new();
    if let Some(list) = &attributes.transactions {
        let mut index: usize = 0;
        while index < list.len() {
            match list.get(index) {
                Some(raw) => sequencer.push(raw),
                None => return Err("attributes transaction".to_string()),
            }
            index += 1;
        }
    }
    Ok(sequencer)
}

fn slot_attributes<'a>(head: &ExecHeader, attributes: &engine::PayloadAttributes, sequencer: &'a [&'a [u8]]) -> builder::PayloadAttributes<'a> {
    let (denominator, elasticity) = match attributes.eip1559_params {
        Some(params) if params != [0u8; 8] => (u32::from_be_bytes([params[0], params[1], params[2], params[3]]), u32::from_be_bytes([params[4], params[5], params[6], params[7]])),
        _ => (CANYON_DENOMINATOR, CANYON_ELASTICITY),
    };
    builder::PayloadAttributes {
        timestamp: attributes.timestamp,
        prev_randao: attributes.prev_randao,
        fee_recipient: attributes.suggested_fee_recipient,
        gas_limit: attributes.gas_limit.unwrap_or(head.gas_limit),
        eip1559_denominator: denominator,
        eip1559_elasticity: elasticity,
        min_base_fee: attributes.min_base_fee.unwrap_or(0),
        parent_beacon_block_root: attributes.parent_beacon_block_root,
        sequencer_transactions: sequencer,
        no_tx_pool: attributes.no_tx_pool.unwrap_or(false),
    }
}

fn status<'a>(status: Status, latest_valid_hash: Option<[u8; 32]>, validation_error: Option<&'a [u8]>) -> PayloadStatus<'a> {
    PayloadStatus { status, latest_valid_hash, validation_error }
}

impl<'r> Engine<'r> {
    pub fn new(run: &'r mut CoilRun, chain: &'static chainspec::ChainConfig, settings: Settings, head: ExecHeader, head_hash: B256, head_rlp: Vec<u8>) -> Engine<'r> {
        let base = (head_hash, head.clone());
        let mut history = crate::history::History::new(HISTORY_BLOCKS);
        history.insert(head.number, head_hash, head_rlp, Vec::new(), Vec::new(), Vec::new());
        Engine {
            run,
            chain,
            settings,
            head,
            head_hash,
            payloads: HashMap::new(),
            pending: Vec::new(),
            arrivals: 0,
            warmed: 0,
            system: Vec::new(),
            error: Vec::new(),
            stash: crate::ShadowStash::new(),
            sealed: None,
            canon: Vec::new(),
            base,
            side: HashMap::new(),
            guessed: Vec::new(),
            open: None,
            history,
            deferred: None,
            recovered: HashMap::new(),
            pending_hashes: std::collections::HashSet::new(),
            layer: None,
        }
    }

    pub fn unseal(&mut self) -> Result<(), String> {
        let sealed = match self.sealed.take() {
            Some(sealed) => sealed,
            None => return Ok(()),
        };
        match self.payloads.get(&sealed.id).and_then(|built| built.state.as_ref()) {
            Some(state) => crate::roots_revert(self.run, state, sealed.number - 1, &sealed.prior),
            None => Err("sealed payload lost its state".to_string()),
        }
    }

    fn build(&mut self, attributes: &engine::PayloadAttributes, cause: &str) -> Result<[u8; 8], String> {
        let started = crate::now_ns();
        let arrivals = self.arrivals;
        self.unseal()?;
        let sequencer = sequencer_list(attributes)?;
        let parent = builder::ParentHeader {
            hash: self.head_hash,
            number: self.head.number,
            timestamp: self.head.timestamp,
            gas_limit: self.head.gas_limit,
            gas_used: self.head.gas_used,
            base_fee: Some(self.head.base_fee.low_u64()),
            blob_gas_used: self.head.blob_gas_used,
            extra_data: self.head.extra_data.as_slice(),
        };
        let build_attributes = slot_attributes(&self.head, attributes, sequencer.as_slice());
        let build_settings = builder::BuildSettings { order: self.settings.order, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None };
        let mut pool = builder::Pool::new();
        if !build_attributes.no_tx_pool {
            for entry in self.pending.iter() {
                let _ = pool.insert_recovered(entry.raw.as_slice(), &entry.sender, entry.arrival);
            }
        }
        self.stash.hits.set(0);
        self.stash.unstamped.set(0);
        let clock = crate::ShadowClock { origin: std::time::Instant::now() };
        let natives = native::BaseNatives::for_chain(self.chain, attributes.timestamp);
        let (outcome, stats) = crate::shadow_run(self.run, self.chain, &natives, &clock, &parent, &build_attributes, &mut pool, &build_settings, self.settings.workers, self.settings.budget_percent, if build_attributes.no_tx_pool { crate::ShadowMode::Reuse } else { crate::ShadowMode::Extend }, &self.stash, 0, 0)?;
        let mut built = match outcome {
            builder::Outcome::Sealed(built) => built,
            builder::Outcome::Vetoed { candidate: _, reason } => return Err(format!("vetoed {}", reason.name())),
            builder::Outcome::Failed(error) => return Err(format!("build failed {:?}", error)),
        };
        let executed = crate::now_ns();
        let (state_root, withdrawals_root, rooted, prior, changes) = crate::seal_roots_applied(self.run, &built.state, self.head.number + 1)?;
        let reverted = crate::now_ns();
        let mut sealed = built.header;
        let receipts: Vec<crate::history::Receipt> = built.receipts.iter().map(crate::history::Receipt::from_executed).collect();
        let pooled = pool.len();
        let continuation = if build_attributes.no_tx_pool { None } else { Some((builder::Continuation::start(&mut built, stats.fees), pool)) };
        built.receipts.clear();
        let state = built.state;
        sealed.state_root = state_root;
        sealed.withdrawals_root = withdrawals_root;
        let hash = sealed.hash();
        let mut transactions: Vec<&[u8]> = Vec::with_capacity(built.transaction_spans.len());
        for (at, len) in built.transaction_spans.iter() {
            transactions.push(&built.transaction_bytes[*at..*at + *len]);
        }
        let mut ssz: Vec<u8> = Vec::new();
        if let Err(error) = payload::encode_payload(Version::V4, &sealed.header(), &hash, transactions.as_slice(), &mut ssz) {
            return Err(format!("encode payload {:?}", error));
        }
        let id = engine::payload_id(&self.head_hash, attributes, 3);
        let parent_beacon_block_root = attributes.parent_beacon_block_root.unwrap_or([0u8; 32]);
        let block_value = stats.fees.priority.to_be_bytes();
        let rendered = render_envelope(ssz.as_slice(), block_value, parent_beacon_block_root);
        self.layer = None;
        self.payloads.insert(id, Built { receipts, ssz, block_value, parent_beacon_block_root, hash, state: Some(state), rendered, continuation, reseals: 0 });
        self.sealed = Some(Sealed { id, hash, number: sealed.number, prior, root: state_root, changes });
        self.open = if build_attributes.no_tx_pool { None } else { Some(Open { id, attributes: attributes.clone(), arrivals }) };
        let encoded = crate::now_ns() - reverted;
        println!(
            "E\tbuild\t{}\t0x{}\tcause\t{}\tpool\t{}\ttxs\t{}\tgas\t{}\texec\t{:.3}\troot\t{:.3}\tencode\t{:.3}\ttotal\t{:.3}\treused\t{}\tplanned\t{}\tcommitted\t{}\tstale\t{}\tunstamped\t{}",
            sealed.number,
            crate::hex(&hash),
            cause,
            pooled,
            transactions.len(),
            sealed.gas_used,
            (executed - started) as f64 / 1e6,
            (rooted - executed) as f64 / 1e6,
            encoded as f64 / 1e6,
            (rooted - started + encoded) as f64 / 1e6,
            self.stash.hits.get(),
            stats.speculation.planned,
            stats.speculation.committed,
            stats.speculation.stale,
            self.stash.unstamped.get()
        );
        Ok(id)
    }

    fn import(&mut self, block: Block) -> Result<(), String> {
        let started = crate::now_ns();
        let natives = native::BaseNatives::for_chain(self.chain, block.header.timestamp);
        let matched = match &self.sealed {
            Some(sealed) => sealed.hash == block.hash,
            None => false,
        };
        if !matched {
            self.unseal()?;
        }
        let mut recover_nanos = 0u64;
        let mut tx_hashes: Vec<B256> = Vec::new();
        let mut reused: Option<evm::StateDiff> = None;
        let mut receipts: Vec<crate::history::Receipt> = Vec::new();
        for built in self.payloads.values_mut() {
            if built.hash == block.hash {
                reused = built.state.take();
                receipts = std::mem::take(&mut built.receipts);
            }
        }
        let mode = match reused {
            Some(state) => {
                let sealed = match self.sealed.take() {
                    Some(sealed) if sealed.hash == block.hash => Some((sealed.prior, sealed.root, sealed.changes)),
                    _ => None,
                };
                let mode = if sealed.is_some() { "sealed" } else { "built" };
                crate::coil_commit(self.run, self.chain, &natives, &block.header, &block.hash, block.body.as_slice(), None, &state, false, started, sealed)?;
                mode
            }
            None => {
                self.unseal()?;
                let raws: Vec<&[u8]> = block.transactions.iter().map(|raw| raw.as_slice()).collect();
                let recover_began = crate::now_ns();
                let (recovered, hashes) = recover_parallel(raws.as_slice());
                tx_hashes = hashes;
                recover_nanos = crate::now_ns() - recover_began;
                let mut senders: Vec<Address> = Vec::with_capacity(recovered.len());
                for sender in recovered.iter() {
                    match sender {
                        Some(sender) => senders.push(*sender),
                        None => break,
                    }
                }
                let known = if senders.len() == raws.len() { Some(senders.as_slice()) } else { None };
                let report = crate::coil_block(self.run, self.chain, &natives, &block.header, &block.hash, block.body.as_slice(), known)?;
                if !report.verified() {
                    return Err("block did not verify".to_string());
                }
                receipts = report.receipts.iter().map(crate::history::Receipt::from_summary).collect();
                "executed"
            }
        };
        let guess = if self.guessed.is_empty() {
            "none"
        } else if block.transactions.len() >= self.guessed.len() && self.guessed.iter().zip(block.transactions.iter()).all(|(guessed, real)| guessed == real) {
            "exact"
        } else {
            "differs"
        };
        self.guessed.clear();
        println!(
            "E\timport\t{}\t0x{}\t{}\ttxs\t{}\tgas\t{}\ttotal\t{:.3}\trecover\t{:.3}\texec\t{:.3}\troot\t{:.3}\tcommit\t{:.3}\tguess\t{}\twindow\t{}\tphases\t{:.3}/{:.3}/{:.3}/{:.3}\texecs\t{}\taborts\t{}",
            block.header.number,
            crate::hex(&block.hash),
            mode,
            block.transactions.len(),
            block.header.gas_used,
            (crate::now_ns() - started) as f64 / 1e6,
            recover_nanos as f64 / 1e6,
            self.run.phase[0] as f64 / 1e6,
            self.run.phase[1] as f64 / 1e6,
            self.run.phase[2] as f64 / 1e6,
            guess,
            self.canon.len(),
            self.run.par_phases[0] as f64 / 1e6,
            self.run.par_phases[1] as f64 / 1e6,
            self.run.par_phases[2] as f64 / 1e6,
            self.run.par_phases[3] as f64 / 1e6,
            self.run.block_work[1],
            self.run.block_work[2]
        );
        if tx_hashes.len() != block.transactions.len() {
            let raws: Vec<&[u8]> = block.transactions.iter().map(|raw| raw.as_slice()).collect();
            tx_hashes = vec![[0u8; 32]; raws.len()];
            keccak::keccak256_many(raws.as_slice(), tx_hashes.as_mut_slice());
        }
        let included: std::collections::HashSet<B256> = tx_hashes.iter().copied().collect();
        self.system.clear();
        if let Some(first) = block.transactions.first() {
            self.system.extend_from_slice(first);
        }
        let number = block.header.number;
        self.pending.retain(|entry| !included.contains(&entry.hash) && entry.height + PENDING_BLOCKS > number);
        self.pending_hashes.clear();
        for entry in self.pending.iter() {
            self.pending_hashes.insert(entry.hash);
        }
        self.history.insert(number, block.hash, block.header_rlp.clone(), block.transactions.clone(), tx_hashes, receipts);
        self.head = block.header.clone();
        self.head_hash = block.hash;
        self.payloads.clear();
        self.open = None;
        self.layer = None;
        self.stash.entries.borrow_mut().clear();
        self.canon.push(block);
        if self.canon.len() > REORG_DEPTH {
            let oldest = self.canon.remove(0);
            self.base = (oldest.hash, oldest.header);
            let floor = self.base.1.number;
            self.side.retain(|_, side| side.header.number > floor);
        }
        Ok(())
    }

    fn canonical(&self, hash: &B256) -> bool {
        self.base.0 == *hash || self.canon.iter().any(|block| block.hash == *hash)
    }

    fn unwind_head(&mut self) -> Result<(), String> {
        self.unseal()?;
        let block = match self.canon.pop() {
            Some(block) => block,
            None => return Err("reorg below the tracked window".to_string()),
        };
        let (parent_hash, parent) = match self.canon.last() {
            Some(parent) => (parent.hash, parent.header.clone()),
            None => (self.base.0, self.base.1.clone()),
        };
        if let Err(error) = crate::coil_unwind(self.run, &block.hash, &parent.state_root) {
            self.canon.push(block);
            return Err(error);
        }
        self.system = match self.canon.last() {
            Some(parent) => parent.transactions.first().cloned().unwrap_or_default(),
            None => Vec::new(),
        };
        self.history.truncate_from(block.header.number);
        self.head = parent;
        self.head_hash = parent_hash;
        self.payloads.clear();
        self.open = None;
        self.layer = None;
        self.stash.entries.borrow_mut().clear();
        println!("E\tunwind\t{}\t0x{}", block.header.number, crate::hex(&block.hash));
        for raw in block.transactions.iter() {
            if !raw.is_empty() && raw[0] != types::DEPOSIT_TX_TYPE {
                let _ = self.ingest(raw.as_slice());
            }
        }
        self.side.insert(block.hash, block);
        Ok(())
    }

    fn reorg(&mut self, target: &B256) -> Result<bool, String> {
        let mut path: Vec<B256> = Vec::new();
        let mut cursor = *target;
        while !self.canonical(&cursor) {
            match self.side.get(&cursor) {
                Some(block) => {
                    path.push(cursor);
                    cursor = block.header.parent_hash;
                }
                None => return Ok(false),
            }
            if path.len() > REORG_DEPTH {
                return Ok(false);
            }
        }
        while self.head_hash != cursor {
            self.unwind_head()?;
        }
        while let Some(hash) = path.pop() {
            match self.side.remove(&hash) {
                Some(block) => self.import(block)?,
                None => return Err("side block vanished".to_string()),
            }
        }
        Ok(true)
    }

    fn settle(&mut self, safe: &B256, finalized: &B256) -> bool {
        if self.side.contains_key(safe) || self.side.contains_key(finalized) {
            return false;
        }
        if let Some(position) = self.canon.iter().position(|block| block.hash == *finalized) {
            let floor = self.canon[position].header.number;
            let settled: Vec<Block> = self.canon.drain(..=position).collect();
            if let Some(last) = settled.into_iter().last() {
                self.base = (last.hash, last.header);
            }
            self.side.retain(|_, side| side.header.number > floor);
        }
        true
    }

    fn guessed_deposits(&self, number: u64, timestamp: u64) -> Vec<Vec<u8>> {
        let mut deposits: Vec<Vec<u8>> = Vec::with_capacity(2);
        let next = match types::decode(self.system.as_slice()) {
            Ok(tx) => match l1fee::parse_l1_info(tx.input()) {
                Ok(info) if info.version != l1fee::L1InfoVersion::Bedrock && tx.input().len() >= 20 => {
                    let mut calldata = tx.input().to_vec();
                    calldata[12..20].copy_from_slice(&(info.sequence_number + 1).to_be_bytes());
                    Some(derive::l1_info_deposit_tx(self.chain, calldata.as_slice(), &info.block_hash, info.sequence_number + 1, timestamp))
                }
                _ => None,
            },
            Err(_) => None,
        };
        deposits.push(next.unwrap_or_else(|| self.system.clone()));
        if self.chain.is_active(chainspec::Fork::Denim, timestamp) {
            if let Some(schedule) = self.chain.denim_schedule() {
                if let Some(tx) = derive::base_time_deposit_tx(self.chain, number, schedule.timestamp_parts_for_block(number).1) {
                    deposits.push(tx);
                }
            }
        }
        deposits
    }

    fn next_timestamp(&self) -> u64 {
        match self.chain.denim_schedule() {
            Some(schedule) => schedule.timestamp_parts_for_block(self.head.number + 1).0,
            None => self.head.timestamp + self.chain.block_time,
        }
    }

    fn extend(&mut self, id: &[u8; 8], cause: &str) -> Result<bool, String> {
        let (attributes, since) = match &self.open {
            Some(open) if open.id == *id && open.arrivals != self.arrivals => (open.attributes.clone(), open.arrivals),
            _ => return Ok(false),
        };
        if self.reseal(id, &attributes, since, cause)? {
            return Ok(true);
        }
        self.build(&attributes, cause)?;
        Ok(true)
    }

    fn restore_state(&mut self, id: &[u8; 8], state: evm::StateDiff) {
        if let Some(built) = self.payloads.get_mut(id) {
            built.state = Some(state);
        }
    }

    fn reseal(&mut self, id: &[u8; 8], attributes: &engine::PayloadAttributes, since: u64, cause: &str) -> Result<bool, String> {
        let started = crate::now_ns();
        let arrivals = self.arrivals;
        match &self.sealed {
            Some(sealed) if sealed.id == *id => {}
            _ => return Ok(false),
        }
        let sequencer = sequencer_list(attributes)?;
        let parent = builder::ParentHeader {
            hash: self.head_hash,
            number: self.head.number,
            timestamp: self.head.timestamp,
            gas_limit: self.head.gas_limit,
            gas_used: self.head.gas_used,
            base_fee: Some(self.head.base_fee.low_u64()),
            blob_gas_used: self.head.blob_gas_used,
            extra_data: self.head.extra_data.as_slice(),
        };
        let build_attributes = slot_attributes(&self.head, attributes, sequencer.as_slice());
        let settings = builder::BuildSettings { order: self.settings.order, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None };
        let ((mut continuation, mut pool), mut state) = match self.payloads.get_mut(id) {
            Some(built) if built.reseals < RESEAL_LIMIT && built.continuation.is_some() && built.state.as_ref().map(|state| state.simple()).unwrap_or(false) => {
                (built.continuation.take().unwrap(), built.state.take().unwrap())
            }
            _ => return Ok(false),
        };
        for entry in self.pending.iter() {
            if entry.arrival > since {
                let _ = pool.insert_recovered(entry.raw.as_slice(), &entry.sender, entry.arrival);
            }
        }
        let layer = match self.layer.take() {
            Some(layer) => layer,
            None => {
                let mut layer = node::Overlay::new(Detached);
                layer.apply(&state);
                layer
            }
        };
        let natives = native::BaseNatives::for_chain(self.chain, attributes.timestamp);
        let clock = crate::ShadowClock { origin: std::time::Instant::now() };
        let (db, _) = layer.rebind(follow::CoilBacking::new(&mut self.run.store, &self.run.hashes));
        let result = builder::extend(self.chain, db, &natives, &clock, &parent, &build_attributes, &mut continuation, &mut pool, &settings);
        let (delta, appended, layer) = match (result.outcome, result.db) {
            (builder::Extension::Extended { state: delta, appended }, Some(mut db)) => {
                if let Some(error) = db.backing_mut().failure.take() {
                    self.restore_state(id, state);
                    return Err(format!("reseal store read {:?}", error));
                }
                (delta, appended, db.rebind(Detached).0)
            }
            _ => {
                self.restore_state(id, state);
                return Ok(false);
            }
        };
        if !delta.simple() {
            self.restore_state(id, state);
            return Ok(false);
        }
        let executed = crate::now_ns();
        let mut layer = layer;
        layer.apply(&delta);
        if !state.absorb(delta) {
            self.restore_state(id, state);
            return Ok(false);
        }
        let number = self.head.number + 1;
        let (state_root, withdrawals_root, rooted, _, changes) = match crate::seal_roots_applied(self.run, &state, number) {
            Ok(sealed) => sealed,
            Err(error) => {
                self.restore_state(id, state);
                return Err(error);
            }
        };
        let mut header = continuation.header;
        header.state_root = state_root;
        header.withdrawals_root = withdrawals_root;
        let hash = header.hash();
        let mut transactions: Vec<&[u8]> = Vec::with_capacity(continuation.transaction_spans.len());
        for (at, len) in continuation.transaction_spans.iter() {
            transactions.push(&continuation.transaction_bytes[*at..*at + *len]);
        }
        let mut ssz: Vec<u8> = Vec::new();
        if let Err(error) = payload::encode_payload(Version::V4, &header.header(), &hash, transactions.as_slice(), &mut ssz) {
            return Err(format!("encode payload {:?}", error));
        }
        let count = transactions.len();
        drop(transactions);
        let block_value = continuation.fees.priority.to_be_bytes();
        let parent_beacon_block_root = attributes.parent_beacon_block_root.unwrap_or([0u8; 32]);
        let rendered = render_envelope(ssz.as_slice(), block_value, parent_beacon_block_root);
        let built = match self.payloads.get_mut(id) {
            Some(built) => built,
            None => return Err("reseal lost its payload".to_string()),
        };
        let receipts = continuation.receipts();
        let mut index = built.receipts.len();
        while index < receipts.len() {
            built.receipts.push(crate::history::Receipt::from_executed(&receipts[index]));
            index += 1;
        }
        built.ssz = ssz;
        built.block_value = block_value;
        built.hash = hash;
        built.rendered = rendered;
        built.state = Some(state);
        built.continuation = Some((continuation, pool));
        built.reseals += 1;
        let reseals = built.reseals;
        if let Some(sealed) = self.sealed.as_mut() {
            sealed.hash = hash;
            sealed.root = state_root;
            sealed.changes = changes;
        }
        if let Some(open) = self.open.as_mut() {
            open.arrivals = arrivals;
        }
        self.layer = Some(layer);
        let finished = crate::now_ns();
        println!(
            "E\treseal\t{}\t0x{}\tcause\t{}\tappended\t{}\ttxs\t{}\texec\t{:.3}\troot\t{:.3}\tencode\t{:.3}\ttotal\t{:.3}\treseals\t{}",
            number,
            crate::hex(&hash),
            cause,
            appended,
            count,
            (executed - started) as f64 / 1e6,
            (rooted - executed) as f64 / 1e6,
            (finished - rooted) as f64 / 1e6,
            (finished - started) as f64 / 1e6,
            reseals
        );
        Ok(true)
    }

    pub fn idle(&mut self) -> Result<(), String> {
        if let Some(open) = &self.open {
            if open.arrivals == self.arrivals {
                return Ok(());
            }
            let id = open.id;
            if let Err(error) = self.extend(&id, "extend") {
                self.open = None;
                return Err(error);
            }
            return Ok(());
        }
        if self.pending.is_empty() || self.warmed == self.arrivals || self.system.is_empty() {
            return Ok(());
        }
        let params = match chainspec::decode_jovian_extra_data(self.head.extra_data.as_slice()) {
            Ok(params) => params,
            Err(_) => return Ok(()),
        };
        let deposits = self.guessed_deposits(self.head.number + 1, self.next_timestamp());
        let system: Vec<&[u8]> = deposits.iter().map(|raw| raw.as_slice()).collect();
        self.guessed = deposits.clone();
        let attributes = builder::PayloadAttributes {
            timestamp: self.next_timestamp(),
            prev_randao: self.head.prevrandao,
            fee_recipient: self.head.coinbase,
            gas_limit: self.head.gas_limit,
            eip1559_denominator: params.denominator,
            eip1559_elasticity: params.elasticity,
            min_base_fee: params.min_base_fee.unwrap_or(0),
            parent_beacon_block_root: self.head.parent_beacon_block_root,
            sequencer_transactions: &system,
            no_tx_pool: false,
        };
        let arrivals = self.arrivals;
        let (covered, executions) = self.warm(&attributes)?;
        if covered || executions == 0 {
            self.warmed = arrivals;
        }
        Ok(())
    }

    fn warm(&mut self, attributes: &builder::PayloadAttributes) -> Result<(bool, u32), String> {
        let started = crate::now_ns();
        let parent = builder::ParentHeader {
            hash: self.head_hash,
            number: self.head.number,
            timestamp: self.head.timestamp,
            gas_limit: self.head.gas_limit,
            gas_used: self.head.gas_used,
            base_fee: Some(self.head.base_fee.low_u64()),
            blob_gas_used: self.head.blob_gas_used,
            extra_data: self.head.extra_data.as_slice(),
        };
        let settings = builder::BuildSettings { order: self.settings.order, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None };
        let mut pool = builder::Pool::new();
        for entry in self.pending.iter() {
            let _ = pool.insert_recovered(entry.raw.as_slice(), &entry.sender, entry.arrival);
        }
        let natives = native::BaseNatives::for_chain(self.chain, attributes.timestamp);
        let (_, warm_stats) = crate::shadow_run(self.run, self.chain, &natives, &crate::ShadowClock { origin: std::time::Instant::now() }, &parent, attributes, &mut pool, &settings, self.settings.workers, self.settings.budget_percent, crate::ShadowMode::Keep, &self.stash, 0, IDLE_BUDGET_NS)?;
        let kept = self.stash.hits.get();
        let speculated = crate::now_ns();
        let mut touches: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
        let covered = {
            let entries = self.stash.entries.borrow();
            for speculation in entries.values() {
                for write in speculation.writes.iter() {
                    let key = keccak::keccak256(&write.address);
                    touches.push((key, None));
                    for (slot, _) in write.storage.iter() {
                        touches.push((key, Some(keccak::keccak256(&slot.to_be_bytes()))));
                    }
                }
                for (address, _) in speculation.credits.iter() {
                    touches.push((keccak::keccak256(address), None));
                }
                for delta in speculation.deltas.iter() {
                    touches.push((keccak::keccak256(&delta.address), Some(keccak::keccak256(&delta.key.to_be_bytes()))));
                }
            }
            entries.len()
        };
        touches.sort_unstable();
        touches.dedup();
        self.run.roots.hint(&mut self.run.store, touches.as_slice());
        let hinted = crate::now_ns();
        loop {
            match self.run.store.prefetch_poll(true) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) => return Err(format!("warm prefetch {:?}", error)),
            }
        }
        let drained = crate::now_ns();
        println!(
            "E\twarm\t{}\tpool\t{}\tkept\t{}\texecuted\t{}\ttouches\t{}\tspeculate\t{:.3}\thint\t{:.3}\tdrain\t{:.3}\ttotal\t{:.3}",
            self.head.number + 1,
            pool.len(),
            kept,
            warm_stats.speculation.executions,
            touches.len(),
            (speculated - started) as f64 / 1e6,
            (hinted - speculated) as f64 / 1e6,
            (drained - hinted) as f64 / 1e6,
            (drained - started) as f64 / 1e6
        );
        Ok((covered >= pool.len(), warm_stats.speculation.executions))
    }

    fn resolve(&self, tag: rpc::BlockTag) -> Option<u64> {
        match tag {
            rpc::BlockTag::Number(number) => Some(number),
            rpc::BlockTag::Earliest => self.history.earliest(),
            _ => Some(self.head.number),
        }
    }

    fn at_head(&mut self, tag: rpc::BlockTag) -> Result<(), Reply<'static>> {
        match self.resolve(tag) {
            Some(number) if number == self.head.number => Ok(()),
            _ => Err(Reply::Error { code: SERVER_ERROR, message: b"state is only kept for the head block" }),
        }
    }

    fn account(&mut self, address: &[u8; 20]) -> Result<Option<coil::AccountValue>, Reply<'static>> {
        match self.run.store.account(address) {
            Ok(value) => Ok(value),
            Err(_) => Err(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
        }
    }

    fn pending_nonce(&self, address: &[u8; 20], floor: u64) -> u64 {
        let mut next = floor;
        loop {
            let found = self.pending.iter().any(|entry| entry.sender == *address && types::decode(entry.raw.as_slice()).map(|tx| tx.nonce == next).unwrap_or(false));
            if !found {
                return next;
            }
            next += 1;
        }
    }

    fn simulate<'a>(&'a mut self, call: &rpc::CallRequest, tag: rpc::BlockTag, estimate: bool) -> Reply<'a> {
        if let Err(reply) = self.at_head(tag) {
            return reply;
        }
        let basefee = self.head.base_fee;
        let gas_price = match (call.gas_price, call.max_fee_per_gas) {
            (Some(price), _) => u256::U256::from_be_bytes(&price),
            (None, Some(cap)) => {
                let cap = u256::U256::from_be_bytes(&cap);
                let tip = call.max_priority_fee_per_gas.map(|tip| u256::U256::from_be_bytes(&tip)).unwrap_or(u256::U256::ZERO);
                let offered = basefee.add(tip);
                if cap.lt(offered) { cap } else { offered }
            }
            (None, None) => u256::U256::ZERO,
        };
        let simulation = executor::Simulation {
            from: call.from.unwrap_or([0u8; 20]),
            to: call.to,
            value: u256::U256::from_be_bytes(&call.value),
            input: call.input.clone(),
            gas_price,
        };
        let block = evm::BlockEnv {
            number: self.head.number,
            coinbase: self.head.coinbase,
            timestamp: self.head.timestamp,
            gas_limit: self.head.gas_limit,
            basefee,
            prevrandao: self.head.prevrandao,
            blob_basefee: u256::U256::ONE,
        };
        let natives = native::BaseNatives::for_chain(self.chain, self.head.timestamp);
        let cache = std::mem::replace(&mut self.run.codes, node::CodeCache::new(0));
        let overlay = node::Overlay::with_cache(follow::CoilBacking::new(&mut self.run.store, &self.run.hashes), cache);
        let mut simulator = match executor::Simulator::new(self.chain, overlay, &natives, block) {
            Ok(simulator) => simulator,
            Err(_) => return Reply::Error { code: SERVER_ERROR, message: b"unsupported fork" },
        };
        let answer = if estimate {
            match simulator.estimate(&simulation, call.gas) {
                Ok(executor::Estimate::Gas(gas)) => Answer::Gas(gas),
                Ok(executor::Estimate::Revert(output)) => Answer::Reverted(output),
                Ok(executor::Estimate::Halt { reason: _, limit }) => Answer::Failed(format!("gas required exceeds allowance ({})", limit)),
                Err(error) => Answer::Rejected(error),
            }
        } else {
            let cap = simulator.gas_cap();
            let gas = match call.gas {
                Some(gas) if gas < cap => gas,
                _ => cap,
            };
            match simulator.run(&simulation, gas) {
                Ok(executor::Simulated::Success { gas_used: _, refund: _, output }) => Answer::Output(output),
                Ok(executor::Simulated::Revert { gas_used: _, output }) => Answer::Reverted(output),
                Ok(executor::Simulated::Halt { reason: evm::HaltReason::OutOfGas }) => Answer::Failed(String::from("out of gas")),
                Ok(executor::Simulated::Halt { reason }) => Answer::Failed(format!("execution halted: {:?}", reason)),
                Err(error) => Answer::Rejected(error),
            }
        };
        let mut overlay = simulator.into_db();
        self.run.codes = overlay.take_cache();
        if overlay.backing_mut().failure.take().is_some() {
            return Reply::Error { code: SERVER_ERROR, message: b"state read failed" };
        }
        match answer {
            Answer::Gas(gas) => Reply::Quantity(gas),
            Answer::Output(output) => {
                self.error = output;
                Reply::Data(self.error.as_slice())
            }
            Answer::Reverted(output) => {
                self.error = output;
                Reply::Reverted(self.error.as_slice())
            }
            Answer::Failed(message) => {
                self.error = message.into_bytes();
                Reply::Error { code: SERVER_ERROR, message: self.error.as_slice() }
            }
            Answer::Rejected(error) => Reply::Error { code: SERVER_ERROR, message: rejection(error) },
        }
    }

    fn query<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        match request {
            Request::Call { request, tag } => self.simulate(request, *tag, false),
            Request::EstimateGas { request, tag } => self.simulate(request, *tag, true),
            Request::BlockByNumber { tag, full } => match self.resolve(*tag) {
                Some(number) => match self.history.block_json(number, *full) {
                    Some(json) => Reply::Json(json),
                    None => Reply::Null,
                },
                None => Reply::Null,
            },
            Request::BlockByHash { hash, full } => match self.history.number_of(hash) {
                Some(number) => match self.history.block_json(number, *full) {
                    Some(json) => Reply::Json(json),
                    None => Reply::Null,
                },
                None => Reply::Null,
            },
            Request::TransactionReceipt(hash) => match self.history.receipt_json(hash) {
                Some(json) => Reply::Json(json),
                None => Reply::Null,
            },
            Request::TransactionByHash(hash) => match self.history.transaction_json(hash) {
                Some(json) => Reply::Json(json),
                None => Reply::Null,
            },
            Request::Balance { address, tag } => {
                if let Err(reply) = self.at_head(*tag) {
                    return reply;
                }
                match self.account(address) {
                    Ok(value) => Reply::Word(value.map(|account| account.balance.to_be_bytes()).unwrap_or([0u8; 32])),
                    Err(reply) => reply,
                }
            }
            Request::TransactionCount { address, tag } => {
                if let Err(reply) = self.at_head(*tag) {
                    return reply;
                }
                let nonce = match self.account(address) {
                    Ok(value) => value.map(|account| account.nonce).unwrap_or(0),
                    Err(reply) => return reply,
                };
                let count = if *tag == rpc::BlockTag::Pending { self.pending_nonce(address, nonce) } else { nonce };
                Reply::Word(u256::U256::from_u64(count).to_be_bytes())
            }
            Request::Code { address, tag } => {
                if let Err(reply) = self.at_head(*tag) {
                    return reply;
                }
                let code_hash = match self.account(address) {
                    Ok(Some(account)) => account.code_hash,
                    Ok(None) => return Reply::Data(&[]),
                    Err(reply) => return reply,
                };
                self.error.clear();
                if code_hash != evm::KECCAK_EMPTY {
                    match self.run.store.code(&code_hash, &mut self.error) {
                        Ok(_) => {}
                        Err(_) => return Reply::Error { code: SERVER_ERROR, message: b"code read failed" },
                    }
                }
                Reply::Data(self.error.as_slice())
            }
            Request::StorageAt { address, slot, tag } => {
                if let Err(reply) = self.at_head(*tag) {
                    return reply;
                }
                match self.run.store.storage(address, slot) {
                    Ok(value) => Reply::Word(value.to_be_bytes()),
                    Err(_) => Reply::Error { code: SERVER_ERROR, message: b"state read failed" },
                }
            }
            Request::GasPrice => Reply::Word(self.head.base_fee.add(u256::U256::from_u64(SUGGESTED_TIP)).to_be_bytes()),
            Request::MaxPriorityFeePerGas => Reply::Word(u256::U256::from_u64(SUGGESTED_TIP).to_be_bytes()),
            Request::Syncing => Reply::Flag(false),
            Request::NetVersion => {
                self.error = self.chain.chain_id.to_string().into_bytes();
                Reply::Text(self.error.as_slice())
            }
            _ => Reply::Error { code: jsonrpc::METHOD_NOT_FOUND, message: jsonrpc::message_for(jsonrpc::METHOD_NOT_FOUND) },
        }
    }

    fn ingest(&mut self, raw: &[u8]) -> Result<B256, String> {
        let hash = keccak::keccak256(raw);
        if self.pending_hashes.contains(&hash) {
            return Ok(hash);
        }
        let mut probe = builder::Pool::new();
        let inserted = match self.recovered.remove(&hash) {
            Some(sender) => probe.insert_recovered(raw, &sender, 0),
            None => probe.insert(raw, 0),
        };
        let id = match inserted {
            Ok(id) => id,
            Err(error) => return Err(format!("rejected {:?}", error)),
        };
        let sender = probe.candidate(id).sender;
        self.arrivals += 1;
        self.pending_hashes.insert(hash);
        self.pending.push(Pending { raw: raw.to_vec(), hash, sender, arrival: self.arrivals, height: self.head.number });
        Ok(hash)
    }

    fn finish_deferred(&mut self) {
        let (id, attributes) = match self.deferred.take() {
            Some(deferred) => deferred,
            None => return,
        };
        match self.build(&attributes, "fcu") {
            Ok(built) => {
                if built != id {
                    println!("E	build_error	{}	payload id drifted", self.head.number + 1);
                }
            }
            Err(error) => println!("E	build_error	{}	{}", self.head.number + 1, error),
        }
    }

    pub fn background(&mut self) {
        self.finish_deferred();
    }
}

impl<'r> Handler for Engine<'r> {
    fn prepare(&mut self, raws: &[&[u8]]) {
        if raws.len() < RECOVER_SPLIT {
            return;
        }
        let (recovered, hashes) = recover_parallel(raws);
        self.recovered.clear();
        for index in 0..raws.len() {
            if let Some(sender) = recovered[index] {
                self.recovered.insert(hashes[index], sender);
            }
        }
    }

    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        match request {
            Request::SendRawTransaction(_) | Request::ChainId | Request::BlockNumber | Request::ClientVersion => {}
            _ => self.finish_deferred(),
        }
        match request {
            Request::ClientVersion => Reply::ClientVersion(CLIENT),
            Request::ChainId => Reply::ChainId(self.chain.chain_id),
            Request::BlockNumber => Reply::BlockNumber(self.head.number),
            Request::ExchangeCapabilities { offered: _ } => Reply::Capabilities,
            Request::GetClientVersion(_) => Reply::ClientVersions(engine::ClientVersion { code: b"SW", name: CLIENT, version: b"0", commit: [0u8; 4] }),
            Request::ForkchoiceUpdated(update) => {
                if update.state.head_block_hash != self.head_hash {
                    match self.reorg(&update.state.head_block_hash) {
                        Ok(true) => {}
                        Ok(false) => return Reply::ForkchoiceUpdated { status: status(Status::Syncing, None, None), payload_id: None },
                        Err(error) => {
                            println!("E\treorg_error\t0x{}\t{}", crate::hex(&update.state.head_block_hash), error);
                            self.error = error.into_bytes();
                            return Reply::ForkchoiceUpdated { status: status(Status::Invalid, Some(self.head_hash), Some(self.error.as_slice())), payload_id: None };
                        }
                    }
                }
                if !self.settle(&update.state.safe_block_hash, &update.state.finalized_block_hash) {
                    return Reply::Error { code: engine::INVALID_FORKCHOICE_STATE, message: engine::message_for(engine::INVALID_FORKCHOICE_STATE) };
                }
                match &update.attributes {
                    None => Reply::ForkchoiceUpdated { status: status(Status::Valid, Some(self.head_hash), None), payload_id: None },
                    Some(attributes) => {
                        if attributes.timestamp <= self.head.timestamp {
                            self.error = b"payload timestamp must follow the head".to_vec();
                            return Reply::Error { code: engine::INVALID_PAYLOAD_ATTRIBUTES, message: self.error.as_slice() };
                        }
                        let forks = engine::AttributeForks {
                            canyon: self.chain.is_active(chainspec::Fork::Canyon, attributes.timestamp),
                            ecotone: self.chain.is_active(chainspec::Fork::Ecotone, attributes.timestamp),
                            holocene: self.chain.is_active(chainspec::Fork::Holocene, attributes.timestamp),
                            jovian: self.chain.is_active(chainspec::Fork::Jovian, attributes.timestamp),
                        };
                        if let Err(message) = engine::check_attributes(attributes, forks) {
                            self.error = message.to_vec();
                            return Reply::Error { code: engine::INVALID_PAYLOAD_ATTRIBUTES, message: self.error.as_slice() };
                        }
                        if let Err(error) = sequencer_list(attributes) {
                            self.error = error.into_bytes();
                            return Reply::Error { code: engine::INVALID_PAYLOAD_ATTRIBUTES, message: self.error.as_slice() };
                        }
                        let id = engine::payload_id(&self.head_hash, attributes, 3);
                        self.deferred = Some((id, attributes.clone()));
                        Reply::ForkchoiceUpdated { status: status(Status::Valid, Some(self.head_hash), None), payload_id: Some(id) }
                    }
                }
            }
            Request::GetPayload { version, id } => {
                if let Err(error) = self.extend(id, "get") {
                    println!("E\textend_error\t{}\t{}", self.head.number + 1, error);
                }
                if self.open.as_ref().map(|open| open.id == *id).unwrap_or(false) {
                    self.open = None;
                }
                match self.payloads.get(id) {
                    None => Reply::Error { code: engine::UNKNOWN_PAYLOAD, message: engine::message_for(engine::UNKNOWN_PAYLOAD) },
                    Some(built) => {
                        if version.payload_version() != Version::V4 {
                            return Reply::Error { code: engine::UNSUPPORTED_FORK, message: engine::message_for(engine::UNSUPPORTED_FORK) };
                        }
                        if *version == EnvelopeVersion::V4 && !built.rendered.is_empty() {
                            return Reply::Json(built.rendered.as_slice());
                        }
                        match Payload::decode(Version::V4, built.ssz.as_slice()) {
                            Ok(payload) => Reply::Payload(engine::Envelope {
                                version: *version,
                                payload,
                                block_value: built.block_value,
                                should_override_builder: false,
                                parent_beacon_block_root: built.parent_beacon_block_root,
                                execution_requests: &[],
                            }),
                            Err(_) => Reply::Error { code: jsonrpc::INTERNAL_ERROR, message: jsonrpc::message_for(jsonrpc::INTERNAL_ERROR) },
                        }
                    }
                }
            }
            Request::SendRawTransaction(raw) => match self.ingest(raw.as_slice()) {
                Ok(hash) => Reply::TransactionHash(hash),
                Err(error) => {
                    self.error = error.into_bytes();
                    Reply::Error { code: SERVER_ERROR, message: self.error.as_slice() }
                }
            },
            Request::BlockByNumber { .. }
            | Request::BlockByHash { .. }
            | Request::Balance { .. }
            | Request::TransactionCount { .. }
            | Request::Code { .. }
            | Request::StorageAt { .. }
            | Request::TransactionReceipt(_)
            | Request::TransactionByHash(_)
            | Request::GasPrice
            | Request::MaxPriorityFeePerGas
            | Request::Syncing
            | Request::NetVersion
            | Request::Call { .. }
            | Request::EstimateGas { .. } => self.query(request),
            Request::NewPayload(submitted) => {
                let arrived = crate::now_ns();
                let payload = match submitted.payload() {
                    Ok(payload) => payload,
                    Err(_) => return Reply::PayloadStatus(status(Status::Invalid, None, Some(b"undecodable payload"))),
                };
                if submitted.check_block_hash().is_err() {
                    return Reply::PayloadStatus(status(Status::Invalid, None, Some(b"block hash mismatch")));
                }
                let hash = payload.block_hash();
                if self.canonical(&hash) {
                    return Reply::PayloadStatus(status(Status::Valid, Some(hash), None));
                }
                if payload.parent_hash() != self.head_hash && self.side.contains_key(&hash) {
                    return Reply::PayloadStatus(status(Status::Accepted, None, None));
                }
                self.side.remove(&hash);
                let block = match decode_block(&payload, submitted.parent_beacon_block_root) {
                    Ok(block) => block,
                    Err(error) => {
                        self.error = error.into_bytes();
                        return Reply::PayloadStatus(status(Status::Invalid, None, Some(self.error.as_slice())));
                    }
                };
                println!("E\tpayload\t{}\tdecode\t{:.3}", block.header.number, (crate::now_ns() - arrived) as f64 / 1e6);
                let parent = block.header.parent_hash;
                if parent != self.head_hash {
                    if self.canonical(&parent) || self.side.contains_key(&parent) {
                        println!("E\tside\t{}\t0x{}", block.header.number, crate::hex(&hash));
                        self.side.insert(hash, block);
                        return Reply::PayloadStatus(status(Status::Accepted, None, None));
                    }
                    return Reply::PayloadStatus(status(Status::Syncing, None, None));
                }
                match self.import(block) {
                    Ok(()) => Reply::PayloadStatus(status(Status::Valid, Some(hash), None)),
                    Err(error) => {
                        println!("E\timport_error\t{}\t{}", payload.block_number(), error);
                        self.error = error.into_bytes();
                        Reply::PayloadStatus(status(Status::Invalid, Some(parent), Some(self.error.as_slice())))
                    }
                }
            }
        }
    }
}
