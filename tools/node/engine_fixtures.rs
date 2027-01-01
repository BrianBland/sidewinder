use std::io::Write;

use chainspec::{BlobParams, EthereumConfig};
use rpc::engine::{self, EthereumForkchoice, Era, Status};
use evm::B256;
use genesis::{Account, EthereumGenesis};
use json::{Document, Value};
use http::Scope;
use rpc::{Answer, Call, Request};
use types::Header;
use u256::U256;

use crate::chain::{Chain, Choice, Payload, Verdict};
use crate::ethereum::{self, Options, Start};
use crate::memory::{Kind, Sizes};
use crate::network::EthereumNetwork;
use crate::options::{Knobs, Shared};
use crate::run::start_jit;
use crate::halt;
use crate::run::*;

const TRANSITION: u64 = 15_000;

struct Asked {
    files: String,
    room: String,
    part: usize,
    parts: usize,
    every: usize,
    only: String,
    reopen: usize,
    options: Options,
}

#[derive(Default)]
struct Tally {
    tests: u64,
    payloads: u64,
    valid: u64,
    invalid: u64,
    children: u64,
    errors: u64,
    slots: u64,
    undone: u64,
    reopened: u64,
    faults: u64,
}

fn text(value: &Value) -> String {
    String::from_utf8_lossy(value.as_str_raw().unwrap_or(b"")).to_string()
}

fn bytes_at(value: &Value, name: &[u8]) -> Vec<u8> {
    value.get(name).map_or(Vec::new(), |field| unhex(&text(&field)))
}

fn word_of(bytes: &[u8]) -> U256 {
    let from = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    U256::from_be_slice(&bytes[from..])
}

fn number_of(value: Option<Value>) -> Option<u64> {
    value.map(|field| word_of(&unhex(&text(&field))).low_u64())
}

fn hash_at(value: &Value, name: &[u8]) -> Option<B256> {
    value.get(name).map(|field| unhex32(&text(&field)))
}

fn config_of(test: &Value) -> Option<EthereumConfig> {
    let network = text(&test.get(b"network")?);
    let (first, second) = match network.strip_suffix("AtTime15k") {
        Some(names) => names.split_once("To")?,
        None => (network.as_str(), ""),
    };
    let settings = test.get(b"config")?;
    let schedule = settings.get(b"blobSchedule")?;
    let mut config = EthereumConfig::mainnet();
    config.chain_id = number_of(settings.get(b"chainid"))?;
    (config.shanghai, config.cancun, config.prague, config.osaka, config.amsterdam) = (Some(0), Some(0), Some(0), None, None);
    config.blobs = Vec::new();
    for (name, from) in [(first, 0), (second, TRANSITION)] {
        if name.is_empty() {
            continue;
        }
        if !["Prague", "Osaka", "Amsterdam", "BPO1", "BPO2", "BPOIncrease", "BPODecrease", "AmsterdamBPOIncrease", "AmsterdamBPODecrease"].contains(&name) {
            return None;
        }
        if name != "Prague" {
            config.osaka = config.osaka.or(Some(from));
        }
        if name.starts_with("Amsterdam") || first.starts_with("Amsterdam") {
            config.amsterdam = config.amsterdam.or(Some(from));
        }
        let entry = schedule.get(name.as_bytes()).or_else(|| schedule.get(format!("Amsterdam{}", name).as_bytes()))?;
        config.blobs.push((from, BlobParams { target: number_of(entry.get(b"target"))?, max: number_of(entry.get(b"max"))?, fraction: number_of(entry.get(b"baseFeeUpdateFraction"))? }));
    }
    Some(config)
}

fn accounts_of(pre: &Value) -> Vec<Account> {
    let mut accounts = Vec::new();
    let mut entries = pre.iter_object();
    while let Some((name, account)) = entries.next() {
        let mut storage = Vec::new();
        if let Some(slots) = account.get(b"storage") {
            let mut slots = slots.iter_object();
            while let Some((key, value)) = slots.next() {
                let value = unhex32(&text(&value));
                if value != [0; 32] {
                    storage.push((unhex32(&text(&key)), value));
                }
            }
        }
        let address: [u8; 20] = unhex(&text(&name)).as_slice().try_into().expect("an address");
        accounts.push(Account { address, nonce: number_of(account.get(b"nonce")).unwrap_or(0), balance: word_of(&bytes_at(&account, b"balance")), code: bytes_at(&account, b"code"), storage });
    }
    accounts
}

fn header_of(fields: &Value) -> Vec<u8> {
    let number = |name: &[u8]| number_of(fields.get(name));
    let hash = |name: &[u8]| hash_at(fields, name).unwrap_or([0; 32]);
    let extra = bytes_at(fields, b"extraData");
    let header = Header {
        parent_hash: hash(b"parentHash"),
        ommers_hash: hash(b"uncleHash"),
        beneficiary: bytes_at(fields, b"coinbase").as_slice().try_into().expect("coinbase"),
        state_root: hash(b"stateRoot"),
        transactions_root: hash(b"transactionsTrie"),
        receipts_root: hash(b"receiptTrie"),
        logs_bloom: bytes_at(fields, b"bloom").as_slice().try_into().expect("bloom"),
        difficulty: word_of(&bytes_at(fields, b"difficulty")),
        number: number(b"number").unwrap_or(0),
        gas_limit: number(b"gasLimit").unwrap_or(0),
        gas_used: number(b"gasUsed").unwrap_or(0),
        timestamp: number(b"timestamp").unwrap_or(0),
        extra_data: &extra,
        mix_hash: hash(b"mixHash"),
        nonce: bytes_at(fields, b"nonce").as_slice().try_into().expect("nonce"),
        base_fee: fields.get(b"baseFeePerGas").map(|_| word_of(&bytes_at(fields, b"baseFeePerGas"))),
        withdrawals_root: hash_at(fields, b"withdrawalsRoot"),
        blob_gas_used: number(b"blobGasUsed"),
        excess_blob_gas: number(b"excessBlobGas"),
        parent_beacon_block_root: hash_at(fields, b"parentBeaconBlockRoot"),
        requests_hash: hash_at(fields, b"requestsHash"),
        block_access_list_hash: hash_at(fields, b"blockAccessListHash"),
        slot_number: number(b"slotNumber"),
    };
    let mut raw = Vec::new();
    header.encode(&mut raw);
    raw
}

enum Heard {
    Payload(Status, Option<B256>),
    Code(String),
}

fn ask(chain: &mut Chain, version: &str, params: &[u8]) -> Result<Heard, String> {
    let mut body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV{}\",\"params\":", version).into_bytes();
    body.extend_from_slice(params);
    body.push(b'}');
    let mut calls = rpc::decode_body(Scope::EthereumEngine, &body, 1).calls;
    Ok(match calls.pop() {
        Some(Call::Open { request: Request::NewEthereumPayload(payload), .. }) => match ethereum::new_payload(chain, payload)? {
            Answer::Payload(standing) => Heard::Payload(standing.status, standing.latest_valid_hash),
            Answer::Refused(refusal) => Heard::Code(refusal.code.to_string()),
            _ => return Err(String::from("an answer of another kind")),
        },
        Some(Call::Settled(reply)) => {
            let reply: Vec<u8> = reply.iter().flat_map(|chunk| chunk.bytes().iter().copied()).collect();
            let document = Document::parse(&reply).map_err(|_| String::from("the reply is not JSON"))?;
            let code = document.root().get(b"error").and_then(|error| error.get(b"code"));
            Heard::Code(code.map_or(String::from("none"), |code| String::from_utf8_lossy(code.as_number_raw().unwrap_or(b"")).to_string()))
        }
        _ => return Err(String::from("the request was not understood")),
    })
}

fn choose(chain: &mut Chain, head: B256) -> Result<(), String> {
    let wish = EthereumForkchoice { state: engine::ForkchoiceState { head_block_hash: head, safe_block_hash: [0; 32], finalized_block_hash: [0; 32] }, wants_payload: false };
    match ethereum::forkchoice(chain, wish, None)? {
        Answer::Forkchoice(standing, _) if standing.status == Status::Valid && standing.latest_valid_hash == Some(head) => Ok(()),
        Answer::Forkchoice(standing, _) => Err(format!("the head was not taken: {:?} {:?}", standing.status, standing.validation_error)),
        _ => Err(String::from("the head was refused")),
    }
}

fn refuse_child(chain: &mut Chain, bad: B256, latest: B256) -> Result<(), String> {
    let mut hash = bad;
    hash[31] ^= 1;
    let child = Payload { number: 0, hash, parent: bad, header: Vec::new(), body: Vec::new(), list: None };
    match chain.take(child)? {
        Verdict::Invalid(blame) if blame.latest == Some(latest) => {}
        _ => return Err(String::from("its child is not refused")),
    }
    match chain.choose(&hash, &[0; 32], &[0; 32])? {
        Choice::Invalid(blame) if blame.latest == Some(latest) => Ok(()),
        _ => Err(String::from("its child may be the head")),
    }
}

fn mark_a_stranger(chain: &mut Chain, head: B256, may_be_older: bool) -> Result<(), String> {
    match chain.choose(&head, &[0; 32], &[0x55; 32])? {
        Choice::Apart if !may_be_older => Ok(()),
        Choice::Valid if may_be_older && chain.proven() == (None, None) => Ok(()),
        other => Err(format!("an unknown final block: {:?}", other)),
    }
}

fn compare(chain: &mut Chain, expected: &[Account], others: &[Account], tally: &mut Tally) -> Result<(), String> {
    let store = &mut chain.run.store;
    let fault = |error: coil::Error| format!("the store: {:?}", error);
    for account in expected {
        let held = store.account(&account.address).map_err(fault)?.ok_or_else(|| format!("0x{} is missing", hex(&account.address)))?;
        let code_hash = if account.code.is_empty() { evm::KECCAK_EMPTY } else { keccak::keccak256(&account.code) };
        if held.nonce != account.nonce || held.balance != account.balance || held.code_hash != code_hash {
            return Err(format!("0x{} differs", hex(&account.address)));
        }
        let mut code = Vec::new();
        if !account.code.is_empty() && (!store.code(&code_hash, &mut code).map_err(fault)? || code != account.code) {
            return Err(format!("the code of 0x{} differs", hex(&account.address)));
        }
        for (slot, value) in account.storage.iter() {
            tally.slots += 1;
            if store.storage(&account.address, slot).map_err(fault)?.to_be_bytes() != *value {
                return Err(format!("slot 0x{} of 0x{} differs", hex(slot), hex(&account.address)));
            }
        }
    }
    for other in others {
        let same = expected.iter().find(|account| account.address == other.address);
        if same.is_none() && store.account(&other.address).map_err(fault)?.is_some() {
            return Err(format!("0x{} should be gone", hex(&other.address)));
        }
        for (slot, _) in other.storage.iter() {
            let kept = same.is_some_and(|account| account.storage.iter().any(|(name, _)| name == slot));
            if !kept && !store.storage(&other.address, slot).map_err(fault)?.is_zero() {
                return Err(format!("slot 0x{} of 0x{} should be empty", hex(slot), hex(&other.address)));
            }
        }
    }
    Ok(())
}

fn open(asked: &Asked, start: &Start) -> Chain {
    Chain::new(ethereum::open(&asked.options, start), start.config, start.header.clone(), asked.options.shared.sizes.jobs)
}

fn run(asked: &Asked, test: &Value, tally: &mut Tally) -> Result<bool, String> {
    let Some(config) = config_of(test) else { return Ok(false) };
    let alloc = test.get(b"pre").ok_or("no pre")?;
    let pre = accounts_of(&alloc);
    let fields = test.get(b"genesisBlockHeader").ok_or("no genesis")?;
    let header = header_of(&fields);
    let first = keccak::keccak256(&header);
    if Some(first) != hash_at(&fields, b"hash") {
        return Err(String::from("the hash of the genesis header"));
    }
    let start = ethereum::from_genesis(&asked.options.shared.home, EthereumGenesis { config: config.clone(), accounts: accounts_of(&alloc), header: header.clone() });
    let mut chain = open(asked, &start);
    let mut head = first;
    let mut payloads = test.get(b"engineNewPayloads").ok_or("no payloads")?.iter_array();
    while let Some(entry) = payloads.next() {
        tally.payloads += 1;
        let params = entry.get(b"params").ok_or("no params")?;
        let hash = hash_at(&params.index(0).ok_or("no payload")?, b"blockHash").ok_or("no hash")?;
        let heard = ask(&mut chain, &text(&entry.get(b"newPayloadVersion").ok_or("no version")?), params.raw())?;
        let reason = entry.get(b"validationError").map(|error| text(&error));
        match (heard, entry.get(b"errorCode").map(|code| text(&code)), reason) {
            (Heard::Code(code), Some(wanted), _) if code == wanted => tally.errors += 1,
            (Heard::Payload(Status::Invalid, latest), None, Some(reason)) => {
                let early = latest.is_none() && ["INVALID_BLOCK_HASH", "INVALID_VERSIONED_HASHES", "INCORRECT_BLOCK_FORMAT", "TYPE_3_TX", "RLP_", "INVALID_LOG_BLOOM"].iter().any(|name| reason.contains(name));
                let list = params.index(0).and_then(|payload| payload.get(b"blockAccessList")).map(|list| unhex(&text(&list)));
                let no_list = list.is_some_and(|list| !rlp::decode_exact(&list).is_ok_and(|item| item.is_list()));
                if no_list && latest.is_some() {
                    return Err(format!("{}: a list that is no list names {:?}", reason, latest.map(|hash| hex(&hash))));
                }
                if latest != Some(head) && !early && !no_list {
                    return Err(format!("{}: refused with latest {:?}", reason, latest.map(|hash| hex(&hash))));
                }
                tally.invalid += 1;
                if latest == Some(head) {
                    refuse_child(&mut chain, hash, head).map_err(|told| format!("{}: {}", reason, told))?;
                    tally.children += 1;
                }
            }
            (Heard::Payload(Status::Valid, latest), None, None) if latest == Some(hash) => {
                choose(&mut chain, hash)?;
                head = hash;
                tally.valid += 1;
            }
            (Heard::Code(code), wanted, reason) => return Err(format!("code {} instead of {:?} {:?}", code, wanted, reason)),
            (Heard::Payload(status, _), wanted, reason) => return Err(format!("{:?} instead of {:?} {:?}", status, wanted, reason)),
        }
        while chain.has_work() {
            chain.work()?;
        }
    }
    if hash_at(test, b"lastblockhash") != Some(head) {
        return Err(String::from("the last block is another"));
    }
    mark_a_stranger(&mut chain, head, false)?;
    let post = test.get(b"postState").map(|state| accounts_of(&state));
    if let Some(post) = &post {
        compare(&mut chain, post, &pre, tally).map_err(|reason| format!("after the last block: {}", reason))?;
    }
    if head != first {
        choose(&mut chain, first).map_err(|reason| format!("back to the first block: {}", reason))?;
        compare(&mut chain, &pre, post.as_deref().unwrap_or(&[]), tally).map_err(|reason| format!("back at the first block: {}", reason))?;
        choose(&mut chain, head).map_err(|reason| format!("forth to the last block: {}", reason))?;
        if let Some(post) = &post {
            compare(&mut chain, post, &pre, tally).map_err(|reason| format!("back at the last block: {}", reason))?;
        }
        tally.undone += 1;
        if tally.tests % asked.reopen.max(1) as u64 == 0 {
            chain.close()?;
            let start = ethereum::from_genesis(&asked.options.shared.home, EthereumGenesis { config, accounts: accounts_of(&alloc), header });
            if start.anchor.hash != head {
                return Err(String::from("another head after closing and opening"));
            }
            let mut chain = open(asked, &start);
            if let Some(post) = &post {
                compare(&mut chain, post, &pre, tally).map_err(|reason| format!("opened again: {}", reason))?;
            }
            let newest = chain.run.store.head();
            let time = chain.run.recent.time(newest.number).ok_or("the time of the head")?;
            chain.run.recent = Recent::starting_at(Anchor { number: newest.number, hash: newest.hash, time });
            mark_a_stranger(&mut chain, head, true)?;
            tally.reopened += 1;
        }
    }
    Ok(true)
}

fn read(args: Vec<String>) -> Asked {
    let sizes = Sizes { pool_mb: 32, arena_mb: 256, value_mb: 1, memo_mb: 1, root_lanes: 1, jobs: 2, ..Sizes::default() };
    let options = Options { shared: Shared { sizes, knobs: Knobs { undo_blocks: Some(512), persist_every: 1 << 40, ..Knobs::of(Kind::Ethereum) }, ..Shared::of(Kind::Ethereum) }, ..Options::usual(EthereumNetwork::Mainnet) };
    let mut asked = Asked { files: String::new(), room: String::new(), part: 0, parts: 1, every: 1, only: String::new(), reopen: 16, options };
    let mut args = args.into_iter();
    while let Some(name) = args.next() {
        let value = args.next().unwrap_or_else(|| halt::stop(&format!("{} needs a value", name)));
        let count = || value.parse::<usize>().unwrap_or_else(|_| halt::stop(&format!("{} does not take {}", name, value)));
        match name.as_str() {
            "--files" => asked.files = value,
            "--room" => asked.room = value,
            "--part" => asked.part = count(),
            "--parts" => asked.parts = count(),
            "--every" => asked.every = count(),
            "--only" => asked.only = value,
            "--reopen" => asked.reopen = count(),
            "--workers" => asked.options.shared.sizes.jobs = count(),
            "--jit" => asked.options.shared.sizes.jit = count() as u16,
            other => halt::stop(&format!("unknown argument {}", other)),
        }
    }
    asked
}

pub fn main(args: Vec<String>) {
    let mut asked = read(args);
    start_jit(asked.options.shared.sizes.jit, 64);
    let listing = std::fs::read_to_string(&asked.files).unwrap_or_else(|error| halt::stop(&format!("{}: {}", asked.files, error)));
    let log = std::fs::File::create(format!("{}/log-{}", asked.room, asked.part)).unwrap_or_else(|error| halt::stop(&format!("{}: {}", asked.room, error)));
    let mut log = std::io::BufWriter::new(log);
    let mut tally = Tally::default();
    let mut seen = 0usize;
    for path in listing.lines().skip(asked.part).step_by(asked.parts) {
        let bytes = std::fs::read(path).unwrap_or_else(|error| halt::stop(&format!("{}: {}", path, error)));
        let document = Document::parse(&bytes).unwrap_or_else(|_| halt::stop(&format!("{} is not JSON", path)));
        let mut tests = document.root().iter_object();
        while let Some((name, test)) = tests.next() {
            let name = text(&name);
            seen += 1;
            if !name.contains(&asked.only) || seen % asked.every != 0 {
                continue;
            }
            asked.options.shared.home = format!("{}/part-{}", asked.room, asked.part);
            let _ = std::fs::remove_dir_all(&asked.options.shared.home);
            std::fs::create_dir_all(&asked.options.shared.home).unwrap_or_else(|error| halt::stop(&format!("{}: {}", asked.options.shared.home, error)));
            let _ = writeln!(log, "{}", name).and_then(|()| log.flush());
            match run(&asked, &test, &mut tally) {
                Ok(true) => tally.tests += 1,
                Ok(false) => {}
                Err(reason) => {
                    tally.tests += 1;
                    tally.faults += 1;
                    println!("X\t{}\t{}", name, reason);
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&asked.options.shared.home);
    println!(
        "D\ttests={}\tpayloads={}\tvalid={}\tinvalid={}\tchildren={}\terrors={}\tslots={}\tundone={}\treopened={}\tfaults={}",
        tally.tests, tally.payloads, tally.valid, tally.invalid, tally.children, tally.errors, tally.slots, tally.undone, tally.reopened, tally.faults
    );
}
