use std::cell::RefCell;

use chainspec::EthereumConfig;
use ethereum::{build_list, requests_hash, BlockError, EthBlock, Rules};
use evm::{AccountInfo, Address, NoNatives, B256};
use executor::Senders;
use genesis::{Account, EthereumGenesis};
use sched::StateReader;
use types::Header;
use u256::U256;

use crate::chain::{Chain, Choice, Payload, Verdict};
use crate::ethereum::{self as node_of, Options, Start};
use crate::halt;
use crate::run::*;

const GAS_LIMIT: u64 = 200_000_000;
const PEOPLE: usize = 2_000;
const CONTRACTS: usize = 400;
pub(crate) const FIRST_TIME: u64 = 1_800_000_000;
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

fn swap_code() -> Vec<u8> {
    let price = [0x5fu8, 0x35, 0x60, 0x08, 0x54, 0x60, 0x09, 0x54, 0x82, 0x82, 0x01, 0x80, 0x60, 0x08, 0x55, 0x83, 0x82, 0x02, 0x04, 0x90, 0x03, 0x60, 0x09, 0x55];
    let mut code: Vec<u8> = price.to_vec();
    for token in [3u8, 4] {
        for owner in [0x33u8, 0x30] {
            code.extend([owner, 0x5f, 0x52, 0x60, token, 0x60, 0x20, 0x52, 0x60, 0x40, 0x5f, 0x20, 0x80, 0x54, 0x5f, 0x35, 0x01, 0x90, 0x55]);
        }
        code.extend([0x60, 0x40, 0x5f, 0x33, 0x30, 0x60, token, 0x60, 0x40, 0x5f, 0xa4, 0x50, 0x50]);
    }
    code.push(0x00);
    code
}

fn rewrite_code(slots: u8) -> Vec<u8> {
    let mut code: Vec<u8> = Vec::new();
    for slot in 0..slots {
        code.extend([0x5f, 0x35, 0x60, slot, 0x01, 0x80, 0x54, 0x60, 0x01, 0x01, 0x90, 0x55]);
    }
    code.push(0x00);
    code
}

pub(crate) struct Kind {
    pub(crate) count: usize,
    pub(crate) limit: u64,
}

pub(crate) fn kind_of(name: &str) -> Kind {
    match name {
        "transfers" => Kind { count: 20_000, limit: 21_000 },
        "swaps" => Kind { count: 4_000, limit: 1_000_000 },
        "rewrites" => Kind { count: 1_000, limit: 1_000_000 },
        _ => halt::stop("the kind is one of transfers, swaps, rewrites"),
    }
}

pub(crate) fn world(kind: &str, fillers: usize, slots: usize) -> Vec<Account> {
    let account = |address: Address, balance: u128, code: Vec<u8>, storage: Vec<([u8; 32], [u8; 32])>| Account { address, nonce: u64::from(!code.is_empty()), balance: U256::from_u128(balance), code, storage };
    let word = |number: u64| U256::from_u64(number).to_be_bytes();
    let mut out: Vec<Account> = (0..PEOPLE).map(|at| account(person(at), 10u128.pow(24), Vec::new(), Vec::new())).collect();
    out.extend((0..fillers).map(|at| account(name_of(1, at), 1 + at as u128, Vec::new(), Vec::new())));
    for name in ["00000961ef480eb55e80d19ad83579a64c007002", "0000bbddc7ce488642fb579f8b00f3a590007251", "0000bff46984e3725691fa540a8c7589300d8282", "000064d678505ad48f8ccb093bc65613800e8282"] {
        out.push(account(unhex(name).as_slice().try_into().expect("an address"), 0, vec![0x00], Vec::new()));
    }
    let code = if kind == "swaps" { swap_code() } else { rewrite_code(20) };
    for at in 0..CONTRACTS {
        let mut storage: Vec<([u8; 32], [u8; 32])> = (0..slots as u64).map(|slot| (word(slot), word(1 << 60))).collect();
        for owner in 0..PEOPLE {
            if kind != "swaps" || owner % CONTRACTS != at {
                continue;
            }
            for token in [3u8, 4] {
                let mut text = [0u8; 64];
                text[12..32].copy_from_slice(&person(owner));
                text[63] = token;
                storage.push((keccak::keccak256(&text), word(1 << 50)));
            }
        }
        out.push(account(name_of(2, at), 0, code.clone(), storage));
    }
    out
}

fn sent(from: usize, nonce: u64, to: &Address, value: u64, limit: u64, data: &[u8]) -> Vec<u8> {
    let write = |signature: Option<(&[u8; 64], u8)>| {
        let mut out: Vec<u8> = vec![2];
        let whole = rlp::begin_list(&mut out);
        for number in [1, nonce, 1, 10_000_000_000, limit] {
            rlp::encode_u64(&mut out, number);
        }
        rlp::encode_bytes(&mut out, to);
        rlp::encode_u64(&mut out, value);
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

pub(crate) fn transactions(name: &str, kind: &Kind, fillers: usize, slots: usize, turn: usize) -> Vec<Vec<u8>> {
    let one = |at: usize| {
        let mix = turn * kind.count + at;
        let (from, nonce) = (mix % PEOPLE, (mix / PEOPLE) as u64);
        match name {
            "transfers" => sent(from, nonce, &name_of(1, mix.wrapping_mul(7_919) % fillers), 5, kind.limit, &[]),
            "swaps" => sent(from, nonce, &name_of(2, from % CONTRACTS), 0, kind.limit, &U256::from_u64(77 + mix as u64).to_be_bytes()),
            _ => sent(from, nonce, &name_of(2, mix % CONTRACTS), 0, kind.limit, &U256::from_u64((mix.wrapping_mul(104_729) % (slots - 20)) as u64).to_be_bytes()),
        }
    };
    (0..kind.count).map(one).collect()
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

pub(crate) fn header_after(number: u64, parent: B256) -> Header<'static> {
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

pub(crate) fn build(chain: &mut Chain, parent: &Header, raws: &[Vec<u8>]) -> Result<Payload, usize> {
    let mut encoded = Vec::new();
    parent.encode(&mut encoded);
    let hash = keccak::keccak256(&encoded);
    let mut header = header_after(parent.number + 1, hash);
    header.base_fee = ::ethereum::next_base_fee(parent);
    let rules = Rules::at(chain.config(), header.timestamp).expect("Amsterdam");
    let mut block = EthBlock::assemble(header, raws.iter().map(Vec::as_slice).collect(), Vec::new());
    let output = match build_list(&rules, &Stored { store: RefCell::new(&mut chain.run.store) }, &NoNatives, &block, Senders::Unknown) {
        Ok(output) => output,
        Err(BlockError::Transaction { index, error: executor::TxError::GasLimitAboveBlockRemainder }) => return Err(index as usize),
        Err(error) => halt::stop(&format!("the block cannot be built: {:?}", error)),
    };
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
    Ok(seal(&block.header))
}

fn reopen(options: &Options, config: &EthereumConfig, header: &[u8]) -> Chain {
    let start: Start = node_of::from_genesis(&options.datadir, EthereumGenesis { config: config.clone(), accounts: Vec::new(), header: header.to_vec() }, "");
    Chain::new(node_of::open(options, &start), start.config, start.header.clone(), options.workers)
}

pub fn main(args: Vec<String>) {
    let [datadir, name, fillers, slots, blocks, turns, workers, jit] = args.as_slice() else {
        halt::stop("block_speed DATADIR transfers|swaps|rewrites ACCOUNTS SLOTS BLOCKS TURNS WORKERS JIT")
    };
    let number = |text: &String| text.parse::<usize>().unwrap_or_else(|_| halt::stop(&format!("{} is not a number", text)));
    let (fillers, slots, blocks, turns, workers, jit) = (number(fillers), number(slots).max(21), number(blocks), number(turns), number(workers), number(jit));
    let options = Options { datadir: datadir.clone(), pool_mb: 1024, arena_mb: 1024, value_mb: 64, memo_mb: 64, root_lanes: workers.min(8), workers, undo_blocks: 256, persist_every: 1 << 40, jit: jit as u16, ..Options::default() };
    node_of::start_jit(options.jit, 64);
    let mut config = EthereumConfig::mainnet();
    let params = config.blobs_at(FIRST_TIME).expect("blob parameters");
    (config.shanghai, config.cancun, config.prague, config.osaka, config.amsterdam) = (Some(0), Some(0), Some(0), Some(0), Some(0));
    config.blobs = vec![(0, params)];
    let accounts = world(name, fillers, slots);
    let mut parent = header_after(0, [0; 32]);
    parent.state_root = genesis::state_root(&accounts);
    let mut first = Vec::new();
    parent.encode(&mut first);
    let first_hash = keccak::keccak256(&first);
    drop(node_of::from_genesis(datadir, EthereumGenesis { config: config.clone(), accounts, header: first.clone() }, ""));
    let mut kind = kind_of(name);
    let mut made: Vec<Payload> = Vec::new();
    let mut chain = reopen(&options, &config, &first);
    for turn in 0..blocks {
        let before = made.last().map(|payload| payload.header.clone()).unwrap_or(first.clone());
        let parent = types::decode_header(&before).expect("a header");
        let payload = loop {
            match build(&mut chain, &parent, &transactions(name, &kind, fillers, slots, turn)) {
                Ok(payload) => break payload,
                Err(room) => kind.count = room,
            }
        };
        let copy = Payload { header: payload.header.clone(), body: payload.body.clone(), list: payload.list.clone(), ..payload };
        if chain.take(copy) != Ok(Verdict::Valid) {
            halt::stop("the block was refused");
        }
        let gas = types::decode_header(&payload.header).expect("a header").gas_used;
        println!("M\t{}\t{}\ttxs={}\tgas={}\tbody={}\tlist={}", name, payload.number, kind.count, gas, payload.body.len(), payload.list.as_ref().map_or(0, Vec::len));
        made.push(payload);
    }
    for turn in 0..turns {
        if chain.choose(&first_hash, &[0; 32], &[0; 32]) != Ok(Choice::Valid) {
            halt::stop("the first block was not taken as head");
        }
        chain.close().unwrap_or_else(|reason| halt::stop(&reason));
        chain = reopen(&options, &config, &first);
        for payload in made.iter() {
            let copy = Payload { header: payload.header.clone(), body: payload.body.clone(), list: payload.list.clone(), ..*payload };
            let began = now_ns();
            let verdict = chain.take(copy);
            let whole = now_ns() - began;
            if verdict != Ok(Verdict::Valid) {
                halt::stop("the block was refused");
            }
            let split = chain.last;
            let ms = |nanos: u64| nanos as f64 / 1e6;
            println!(
                "S\t{}\tturn={}\tblock={}\twhole={:.2}\tdecode={:.2}\treads={:.2}\texecute={:.2}\troot={:.2}\tcommit={:.2}",
                name,
                turn,
                payload.number,
                ms(whole),
                ms(split.decode),
                ms(split.reads),
                ms(split.execute),
                ms(split.root),
                ms(split.commit)
            );
        }
        let last = made.last().map_or(first_hash, |payload| payload.hash);
        if chain.choose(&last, &[0; 32], &[0; 32]) != Ok(Choice::Valid) {
            halt::stop("the last block was not taken as head");
        }
    }
    let _ = chain.close();
}
