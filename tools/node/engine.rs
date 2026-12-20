use std::collections::HashMap;

use engine::EnvelopeVersion;
use engine::PayloadStatus;
use engine::Status;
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

struct Built {
    ssz: Vec<u8>,
    block_value: [u8; 32],
    parent_beacon_block_root: [u8; 32],
    hash: B256,
    state: Option<evm::StateDiff>,
}

pub struct Settings {
    pub workers: usize,
    pub budget_percent: u64,
}

pub struct Engine<'r> {
    run: &'r mut CoilRun,
    chain: &'static chainspec::ChainConfig,
    settings: Settings,
    head: ExecHeader,
    head_hash: B256,
    payloads: HashMap<[u8; 8], Built>,
    error: Vec<u8>,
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

fn status<'a>(status: Status, latest_valid_hash: Option<[u8; 32]>, validation_error: Option<&'a [u8]>) -> PayloadStatus<'a> {
    PayloadStatus { status, latest_valid_hash, validation_error }
}

impl<'r> Engine<'r> {
    pub fn new(run: &'r mut CoilRun, chain: &'static chainspec::ChainConfig, settings: Settings, head: ExecHeader, head_hash: B256) -> Engine<'r> {
        Engine { run, chain, settings, head, head_hash, payloads: HashMap::new(), error: Vec::new() }
    }

    fn build(&mut self, attributes: &engine::PayloadAttributes) -> Result<[u8; 8], String> {
        let started = crate::now_ns();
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
        let (denominator, elasticity) = match attributes.eip1559_params {
            Some(params) if params != [0u8; 8] => (u32::from_be_bytes([params[0], params[1], params[2], params[3]]), u32::from_be_bytes([params[4], params[5], params[6], params[7]])),
            _ => (CANYON_DENOMINATOR, CANYON_ELASTICITY),
        };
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
        let build_attributes = builder::PayloadAttributes {
            timestamp: attributes.timestamp,
            prev_randao: attributes.prev_randao,
            fee_recipient: attributes.suggested_fee_recipient,
            gas_limit: attributes.gas_limit.unwrap_or(self.head.gas_limit),
            eip1559_denominator: denominator,
            eip1559_elasticity: elasticity,
            min_base_fee: attributes.min_base_fee.unwrap_or(0),
            parent_beacon_block_root: attributes.parent_beacon_block_root,
            sequencer_transactions: sequencer.as_slice(),
            no_tx_pool: attributes.no_tx_pool.unwrap_or(false),
        };
        let build_settings = builder::BuildSettings { order: builder::PlanOrder::TipDescending, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None };
        let mut pool = builder::Pool::new();
        let stash = crate::ShadowStash { entries: std::cell::RefCell::new(HashMap::new()) };
        let clock = crate::ShadowClock { origin: std::time::Instant::now() };
        let natives = native::BaseNatives::for_chain(self.chain, attributes.timestamp);
        let (outcome, stats) = crate::shadow_run(self.run, self.chain, &natives, &clock, &parent, &build_attributes, &mut pool, &build_settings, self.settings.workers, self.settings.budget_percent, crate::ShadowMode::Speculate, &stash, 0)?;
        let built = match outcome {
            builder::Outcome::Sealed(built) => built,
            builder::Outcome::Vetoed { candidate: _, reason } => return Err(format!("vetoed {}", reason.name())),
            builder::Outcome::Failed(error) => return Err(format!("build failed {:?}", error)),
        };
        let executed = crate::now_ns();
        let (state_root, withdrawals_root, rooted) = crate::seal_roots(self.run, &built.state, self.head.number + 1)?;
        let reverted = crate::now_ns();
        let mut sealed = built.header;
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
        self.payloads.insert(id, Built { ssz, block_value: stats.fees.priority.to_be_bytes(), parent_beacon_block_root, hash, state: Some(state) });
        let encoded = crate::now_ns() - reverted;
        println!(
            "E\tbuild\t{}\t0x{}\ttxs\t{}\tgas\t{}\texec\t{:.3}\troot\t{:.3}\tencode\t{:.3}\ttotal\t{:.3}",
            sealed.number,
            crate::hex(&hash),
            transactions.len(),
            sealed.gas_used,
            (executed - started) as f64 / 1e6,
            (rooted - executed) as f64 / 1e6,
            encoded as f64 / 1e6,
            (rooted - started + encoded) as f64 / 1e6
        );
        Ok(id)
    }

    fn import(&mut self, payload: &Payload, parent_beacon_block_root: [u8; 32]) -> Result<(), String> {
        let header = match payload.to_header(Some(parent_beacon_block_root)) {
            Ok(header) => header,
            Err(error) => return Err(format!("header {:?}", error)),
        };
        let mut raw: Vec<u8> = Vec::new();
        header.encode(&mut raw);
        let exec = match node::parse_header(raw.as_slice()) {
            Some(exec) => exec,
            None => return Err("header parse".to_string()),
        };
        let hash = payload.block_hash();
        let mut transactions: Vec<&[u8]> = Vec::with_capacity(payload.transaction_count());
        let mut index: usize = 0;
        while index < payload.transaction_count() {
            match payload.transaction(index) {
                Some(raw) => transactions.push(raw),
                None => return Err("payload transaction".to_string()),
            }
            index += 1;
        }
        let body = block_body(transactions.as_slice());
        let started = crate::now_ns();
        let natives = native::BaseNatives::for_chain(self.chain, exec.timestamp);
        let mut reused: Option<evm::StateDiff> = None;
        for built in self.payloads.values_mut() {
            if built.hash == hash {
                reused = built.state.take();
            }
        }
        let mode = match reused {
            Some(state) => {
                crate::coil_commit(self.run, self.chain, &natives, &exec, &hash, body.as_slice(), None, &state, false, started)?;
                "built"
            }
            None => {
                let report = crate::coil_block(self.run, self.chain, &natives, &exec, &hash, body.as_slice(), None)?;
                if !report.verified() {
                    return Err("block did not verify".to_string());
                }
                "executed"
            }
        };
        println!("E\timport\t{}\t0x{}\t{}\ttxs\t{}\tgas\t{}\ttotal\t{:.3}", exec.number, crate::hex(&hash), mode, transactions.len(), exec.gas_used, (crate::now_ns() - started) as f64 / 1e6);
        self.head = exec;
        self.head_hash = hash;
        self.payloads.clear();
        Ok(())
    }
}

impl<'r> Handler for Engine<'r> {
    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        match request {
            Request::ClientVersion => Reply::ClientVersion(CLIENT),
            Request::ChainId => Reply::ChainId(self.chain.chain_id),
            Request::BlockNumber => Reply::BlockNumber(self.head.number),
            Request::ExchangeCapabilities { offered: _ } => Reply::Capabilities,
            Request::GetClientVersion(_) => Reply::ClientVersions(engine::ClientVersion { code: b"SW", name: CLIENT, version: b"0", commit: [0u8; 4] }),
            Request::ForkchoiceUpdated(update) => {
                if update.state.head_block_hash != self.head_hash {
                    return Reply::ForkchoiceUpdated { status: status(Status::Syncing, None, None), payload_id: None };
                }
                match &update.attributes {
                    None => Reply::ForkchoiceUpdated { status: status(Status::Valid, Some(self.head_hash), None), payload_id: None },
                    Some(attributes) => match self.build(attributes) {
                        Ok(id) => Reply::ForkchoiceUpdated { status: status(Status::Valid, Some(self.head_hash), None), payload_id: Some(id) },
                        Err(error) => {
                            println!("E\tbuild_error\t{}\t{}", self.head.number + 1, error);
                            self.error = error.into_bytes();
                            Reply::Error { code: engine::INVALID_PAYLOAD_ATTRIBUTES, message: self.error.as_slice() }
                        }
                    },
                }
            }
            Request::GetPayload { version, id } => match self.payloads.get(id) {
                None => Reply::Error { code: engine::UNKNOWN_PAYLOAD, message: engine::message_for(engine::UNKNOWN_PAYLOAD) },
                Some(built) => {
                    if version.payload_version() != Version::V4 {
                        return Reply::Error { code: engine::UNSUPPORTED_FORK, message: engine::message_for(engine::UNSUPPORTED_FORK) };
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
            },
            Request::NewPayload(submitted) => {
                let payload = match submitted.payload() {
                    Ok(payload) => payload,
                    Err(_) => return Reply::PayloadStatus(status(Status::Invalid, None, Some(b"undecodable payload"))),
                };
                if submitted.check_block_hash().is_err() {
                    return Reply::PayloadStatus(status(Status::Invalid, None, Some(b"block hash mismatch")));
                }
                let hash = payload.block_hash();
                if hash == self.head_hash {
                    return Reply::PayloadStatus(status(Status::Valid, Some(hash), None));
                }
                if payload.parent_hash() != self.head_hash {
                    return Reply::PayloadStatus(status(Status::Syncing, None, None));
                }
                let parent = self.head_hash;
                match self.import(&payload, submitted.parent_beacon_block_root) {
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
