use std::cell::RefCell;

use chainspec::EthereumConfig;
use ethereum::{build_list, requests_hash, EthBlock, Rules};
use evm::{AccountInfo, Address, NoNatives, B256};
use executor::Senders;
use genesis::{Account, EthereumGenesis};
use sched::StateReader;
use types::Header;
use u256::U256;

use crate::chain::{Chain, Choice, Payload, Verdict};
use crate::ethereum::{self as node_of, Options};
use crate::memory::{Kind, Sizes};
use crate::network::EthereumNetwork;
use crate::options::{self, Knobs};
use crate::rpc_service::Shared;
use crate::halt;
use crate::run::*;

const GAS_LIMIT: u64 = 200_000_000;
const PEOPLE: usize = 2_000;
const CONTRACTS: usize = 400;
pub(crate) const OTHERS: usize = PEOPLE + CONTRACTS + 5;
const SLOTS: u64 = 64;
const SLOTS_REWRITTEN: u8 = 20;
const FIRST_TIME: u64 = 1_800_000_000;
const NOBODY: [u8; 32] = [0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21];
const NO_OMMERS: [u8; 32] = [0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47];

struct Stored<'s> {
    store: RefCell<&'s mut coil::Store>,
}

impl StateReader for Stored<'_> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        let held = self.store.borrow_mut().account(address).ok()?;
        Some(held.map(|value| AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash }))
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.store.borrow_mut().storage(address, &slot.to_be_bytes()).ok()
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        let mut code = Vec::new();
        self.store.borrow_mut().code(code_hash, &mut code).ok()?.then_some(code)
    }

    fn block_hash(&self, _number: u64) -> Option<B256> {
        Some([0; 32])
    }
}

pub(crate) fn name_of(kind: u64, at: usize) -> Address {
    keccak::keccak256(&(((kind) << 40) + at as u64).to_be_bytes())[..20].try_into().expect("20 bytes")
}

fn secret_of(at: usize) -> [u8; 32] {
    keccak::keccak256(&((7u64 << 40) + at as u64).to_be_bytes())
}

fn person(at: usize) -> Address {
    let key = secp256k1::public_key(&secret_of(at)).expect("a key");
    keccak::keccak256(&key)[12..].try_into().expect("20 bytes")
}

fn rewrite_code() -> Vec<u8> {
    let mut code: Vec<u8> = Vec::new();
    for slot in 0..SLOTS_REWRITTEN {
        code.extend([0x5f, 0x35, 0x60, slot, 0x01, 0x80, 0x54, 0x60, 0x01, 0x01, 0x90, 0x55]);
    }
    code.push(0x00);
    code
}

fn world(fillers: usize, huge: u64) -> Vec<Account> {
    let account = |address: Address, balance: u128, code: Vec<u8>, storage: Vec<([u8; 32], [u8; 32])>| Account { address, nonce: u64::from(!code.is_empty()), balance: U256::from_u128(balance), code, storage };
    let word = |number: u64| U256::from_u64(number).to_be_bytes();
    let mut out: Vec<Account> = (0..PEOPLE).map(|at| account(person(at), 10u128.pow(24), Vec::new(), Vec::new())).collect();
    out.extend((0..fillers).map(|at| account(name_of(1, at), 1 + at as u128, Vec::new(), Vec::new())));
    for name in ["00000961ef480eb55e80d19ad83579a64c007002", "0000bbddc7ce488642fb579f8b00f3a590007251", "0000bff46984e3725691fa540a8c7589300d8282", "000064d678505ad48f8ccb093bc65613800e8282"] {
        out.push(account(unhex(name).as_slice().try_into().expect("an address"), 0, vec![0x00], Vec::new()));
    }
    out.extend((0..CONTRACTS).map(|at| account(name_of(2, at), 0, rewrite_code(), (0..SLOTS).map(|slot| (word(slot), word(1 << 60))).collect())));
    out.push(account(name_of(3, 0), 0, vec![0x00], (0..huge).map(|slot| (word(slot), word(slot + 1))).collect()));
    out
}

fn sent(from: usize, nonce: u64, to: &Address, data: &[u8]) -> Vec<u8> {
    let write = |signature: Option<(&[u8; 64], u8)>| {
        let mut out: Vec<u8> = vec![2];
        let whole = rlp::begin_list(&mut out);
        for number in [1, nonce, 1, 10_000_000_000, 1_000_000] {
            rlp::encode_u64(&mut out, number);
        }
        rlp::encode_bytes(&mut out, to);
        rlp::encode_u64(&mut out, 0);
        rlp::encode_bytes(&mut out, data);
        let accesses = rlp::begin_list(&mut out);
        rlp::end_list(&mut out, accesses);
        if let Some((parts, parity)) = signature {
            rlp::encode_u64(&mut out, parity as u64);
            for part in [&parts[..32], &parts[32..]] {
                let from = part.iter().position(|byte| *byte != 0).unwrap_or(32);
                rlp::encode_bytes(&mut out, &part[from..]);
            }
        }
        rlp::end_list(&mut out, whole);
        out
    };
    let (parts, parity) = secp256k1::sign_recoverable(&secret_of(from), &keccak::keccak256(&write(None))).expect("a signature");
    write(Some((&parts, parity)))
}

pub(crate) fn transactions(count: usize, turn: usize) -> Vec<Vec<u8>> {
    let one = |mix: usize| sent(mix % PEOPLE, (mix / PEOPLE) as u64, &name_of(2, mix % CONTRACTS), &U256::from_u64(mix as u64 * 104_729 % (SLOTS - u64::from(SLOTS_REWRITTEN))).to_be_bytes());
    (turn * count..(turn + 1) * count).map(one).collect()
}

fn body_of(raws: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    let whole = rlp::begin_list(&mut body);
    let list = rlp::begin_list(&mut body);
    for raw in raws {
        rlp::encode_bytes(&mut body, raw);
    }
    rlp::end_list(&mut body, list);
    for _ in 0..2 {
        let empty = rlp::begin_list(&mut body);
        rlp::end_list(&mut body, empty);
    }
    rlp::end_list(&mut body, whole);
    body
}

fn header_after(number: u64, parent: B256) -> Header<'static> {
    Header {
        parent_hash: parent,
        ommers_hash: NO_OMMERS,
        beneficiary: [0xcb; 20],
        state_root: [0; 32],
        transactions_root: NOBODY,
        receipts_root: NOBODY,
        logs_bloom: [0; 256],
        difficulty: U256::ZERO,
        number,
        gas_limit: GAS_LIMIT,
        gas_used: 0,
        timestamp: FIRST_TIME + 12 * number,
        extra_data: &[],
        mix_hash: [6; 32],
        nonce: [0; 8],
        base_fee: Some(U256::from_u64(1_000_000_000)),
        withdrawals_root: Some(NOBODY),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some([8; 32]),
        requests_hash: Some(requests_hash(&[])),
        block_access_list_hash: Some(keccak::keccak256(&[0xc0])),
        slot_number: Some(number),
    }
}

pub(crate) fn build(chain: &mut Chain, parent: &Header, raws: &[Vec<u8>]) -> Payload {
    let mut encoded = Vec::new();
    parent.encode(&mut encoded);
    let hash = keccak::keccak256(&encoded);
    let mut header = header_after(parent.number + 1, hash);
    header.base_fee = ::ethereum::next_base_fee(parent);
    let rules = Rules::at(chain.config(), header.timestamp).expect("Amsterdam");
    let mut block = EthBlock::assemble(header, raws.iter().map(Vec::as_slice).collect(), Vec::new());
    let output = build_list(&rules, &Stored { store: RefCell::new(&mut chain.run.store) }, &NoNatives, &block, Senders::Unknown).unwrap_or_else(|error| halt::stop(&format!("the block cannot be built: {:?}", error)));
    if let Some(at) = output.receipts.iter().position(|receipt| !receipt.success) {
        halt::stop(&format!("transaction {} failed after {} gas", at, output.receipts[at].gas_used));
    }
    let list = output.list.expect("a list");
    block.header.gas_used = output.gas_used;
    block.header.receipts_root = output.receipts_root;
    block.header.logs_bloom = output.logs_bloom;
    block.header.requests_hash = Some(requests_hash(&output.requests));
    block.header.transactions_root = block.transactions_root();
    block.header.block_access_list_hash = Some(keccak::keccak256(&list));
    let mut payload = Payload { number: block.header.number, hash: [0; 32], parent: hash, header: Vec::new(), body: body_of(raws), list: Some(list) };
    let mut seal = |header: &Header| {
        payload.header.clear();
        header.encode(&mut payload.header);
        payload.hash = keccak::keccak256(&payload.header);
        Payload { header: payload.header.clone(), body: payload.body.clone(), list: payload.list.clone(), ..payload }
    };
    let Ok(Verdict::Invalid(blame)) = chain.take(seal(&block.header)) else { halt::stop("a block with a wrong state root was not refused") };
    let root = blame.reason.strip_prefix("StateRoot computed 0x").and_then(|rest| rest.split(' ').next()).unwrap_or_else(|| halt::stop(&blame.reason));
    block.header.state_root = unhex32(root);
    seal(&block.header)
}

pub(crate) fn config_of(first: &[u8]) -> EthereumConfig {
    let mut config = EthereumConfig::mainnet();
    let params = config.blobs_at(FIRST_TIME).expect("blob parameters");
    (config.shanghai, config.cancun, config.prague, config.osaka, config.amsterdam) = (Some(0), Some(0), Some(0), Some(0), Some(0));
    config.blobs = vec![(0, params)];
    config.genesis_hash = keccak::keccak256(first);
    config.genesis_time = FIRST_TIME;
    config
}

pub(crate) struct Opened {
    pub(crate) chain: Chain,
    pub(crate) serving: std::sync::Arc<Shared>,
    pub(crate) first: Vec<u8>,
    pub(crate) head: Vec<u8>,
}

pub(crate) fn open(home: &str, fillers: usize, huge: u64, persist_every: u64) -> Opened {
    let path = format!("{}/first_header", home);
    let first = std::fs::read(&path).unwrap_or_else(|_| {
        let accounts = world(fillers, huge);
        let mut header = header_after(0, [0; 32]);
        header.state_root = genesis::state_root(&accounts);
        let mut first = Vec::new();
        header.encode(&mut first);
        drop(node_of::from_genesis(home, EthereumGenesis { config: config_of(&first), accounts, header: first.clone() }));
        std::fs::write(&path, &first).unwrap_or_else(|error| halt::stop(&format!("{}: {}", path, error)));
        first
    });
    let sizes = Sizes { pool_mb: 1024, arena_mb: 1024, value_mb: 64, memo_mb: 64, root_lanes: 4, jobs: 4, rpc_history_gb: 1, state_history_gb: 1, ..Sizes::default() };
    let knobs = Knobs { undo_blocks: Some(256), persist_every, ..Knobs::of(Kind::Ethereum) };
    let options = Options { shared: options::Shared { home: String::from(home), sizes, knobs, ..options::Shared::of(Kind::Ethereum) }, ..Options::usual(EthereumNetwork::Mainnet) };
    let mut start = node_of::from_genesis(home, EthereumGenesis { config: config_of(&first), accounts: Vec::new(), header: first.clone() });
    let mut run = node_of::open(&options, &start);
    let rpc = node_of::serve(&mut run, &mut start, node_of::rpc_config(&options.shared, &options.shared.sizes));
    run.roots.keep_olds();
    let serving = rpc.serving();
    let mut chain = Chain::new(run, start.config, start.header.clone(), options.shared.sizes.jobs);
    chain.serve(rpc);
    Opened { chain, serving, first, head: start.header }
}

pub(crate) fn extend(chain: &mut Chain, payload: Payload) {
    let hash = payload.hash;
    if chain.take(payload) != Ok(Verdict::Valid) || chain.choose(&hash, &[0; 32], &[0; 32]) != Ok(Choice::Valid) {
        halt::stop("the block was refused");
    }
}
