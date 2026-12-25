use std::hint::black_box;
use std::time::Instant;

use bal::Bal;
use chainspec::EthereumConfig;
use ethereum::{build_list, execute_block, requests_hash, EthBlock, Rules};
use evm::{AccountInfo, Address, NoNatives, KECCAK_EMPTY};
use executor::Senders;
use sched::{SharedNatives, StateReader};
use types::Header;
use u256::U256;

use crate::world::{Holding, World};

const GAS: u64 = 200_000_000;
const PEOPLE: usize = 4_000;
const POOLS: usize = 200;

fn person(at: usize) -> Address {
    let hash = keccak::keccak256(&(at as u64).to_be_bytes());
    hash[..20].try_into().unwrap()
}

fn pool(at: usize) -> Address {
    let hash = keccak::keccak256(&(at as u64 + (1 << 40)).to_be_bytes());
    hash[..20].try_into().unwrap()
}

fn raw(nonce: u64, to: &Address, value: u64, gas_limit: u64, data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = vec![2];
    let whole = rlp::begin_list(&mut out);
    for number in [1, nonce, 1, 100, gas_limit] {
        rlp::encode_u64(&mut out, number);
    }
    rlp::encode_bytes(&mut out, to);
    rlp::encode_u64(&mut out, value);
    rlp::encode_bytes(&mut out, data);
    let accesses = rlp::begin_list(&mut out);
    rlp::end_list(&mut out, accesses);
    for number in [0, 1, 1] {
        rlp::encode_u64(&mut out, number);
    }
    rlp::end_list(&mut out, whole);
    out
}

fn swap_code() -> Vec<u8> {
    let balance_slot = [0x60u8, 0x20, 0x52, 0x60, 0x40, 0x5f, 0x20];
    let mut code: Vec<u8> = vec![0x5f, 0x35, 0x60, 0x08, 0x54, 0x60, 0x09, 0x54, 0x82, 0x82, 0x01, 0x80, 0x60, 0x08, 0x55];
    code.extend([0x83, 0x82, 0x02, 0x04, 0x90, 0x03, 0x60, 0x09, 0x55]);
    for token in [3u8, 4] {
        for owner in [0x33u8, 0x30] {
            code.extend([owner, 0x5f, 0x52, 0x60, token]);
            code.extend(balance_slot);
            code.extend([0x80, 0x54, 0x5f, 0x35, 0x01, 0x90, 0x55]);
        }
        code.extend([0x60, 0x40, 0x5f, 0x33, 0x30, 0x60, token, 0x60, 0x40, 0x5f, 0xa4, 0x50, 0x50]);
    }
    code.push(0x00);
    code
}

fn writes_code() -> Vec<u8> {
    let mut code: Vec<u8> = Vec::new();
    for slot in 0..20u8 {
        code.extend([0x5f, 0x35, 0x60, slot, 0x01, 0x5f, 0x35, 0x60, slot, 0x01, 0x55]);
    }
    code.push(0x00);
    code
}

fn deploy(world: &mut World, address: Address, code: &[u8]) {
    let code_hash = keccak::keccak256(code);
    world.codes.insert(code_hash, code.to_vec());
    let mut holding = Holding { info: Some(AccountInfo { balance: U256::ZERO, nonce: 1, code_hash }), slots: Default::default() };
    for (slot, value) in [(8u64, 1u64 << 60), (9, 1 << 60)] {
        holding.slots.insert(U256::from_u64(slot).to_be_bytes(), U256::from_u64(value));
    }
    world.accounts.insert(address, holding);
}

fn block_of(kind: &str) -> (World, Vec<Vec<u8>>, Vec<Address>) {
    let mut world = World::default();
    for at in 0..PEOPLE {
        let info = AccountInfo { balance: U256::from_u128(10u128.pow(24)), nonce: 0, code_hash: KECCAK_EMPTY };
        world.accounts.insert(person(at), Holding { info: Some(info), slots: Default::default() });
    }
    for (address, code) in [(0x7002u16, vec![0u8]), (0x7251, vec![0])] {
        let head: [u8; 18] = if address == 0x7002 {
            [0x00, 0x00, 0x09, 0x61, 0xef, 0x48, 0x0e, 0xb5, 0x5e, 0x80, 0xd1, 0x9a, 0xd8, 0x35, 0x79, 0xa6, 0x4c, 0x00]
        } else {
            [0x00, 0x00, 0xbb, 0xdd, 0xc7, 0xce, 0x48, 0x86, 0x42, 0xfb, 0x57, 0x9f, 0x8b, 0x00, 0xf3, 0xa5, 0x90, 0x00]
        };
        deploy(&mut world, [head.as_slice(), &address.to_be_bytes()].concat().try_into().unwrap(), &code);
    }
    let code = if kind == "swaps" { swap_code() } else { writes_code() };
    for at in 0..POOLS {
        deploy(&mut world, pool(at), &code);
    }
    let (count, limit) = match kind {
        "transfers" => (9_500, 21_000),
        "swaps" => (1_250, 160_000),
        _ => (425, 470_000),
    };
    let mut raws: Vec<Vec<u8>> = Vec::new();
    let mut senders: Vec<Address> = Vec::new();
    for at in 0..count {
        let nonce = (at / PEOPLE) as u64;
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&(at as u64 * 1_000 + 77).to_be_bytes());
        raws.push(match kind {
            "transfers" => raw(nonce, &person((at * 7 + 1) % (2 * PEOPLE)), 5, limit, &[]),
            _ => raw(nonce, &pool(at * at % POOLS), 0, limit, &word),
        });
        senders.push(person(at % PEOPLE));
    }
    (world, raws, senders)
}

pub fn run(repeats: usize, only: &str, way: &str, most: usize) {
    let mut config = EthereumConfig::mainnet();
    config.amsterdam = None;
    let rules = Rules::at(&config, 1_790_000_000).unwrap();
    println!("{:<10} {:>6} {:>6} {:>5}  {:>10} {:>10}", "block", "txs", "Mgas", "cores", "listed ms", "sched ms");
    for kind in ["transfers", "swaps", "writes"].into_iter().filter(|kind| kind.contains(only)) {
        let (world, raws, senders) = block_of(kind);
        let known = Senders::Known(&senders);
        let header = Header {
            parent_hash: [1; 32],
            ommers_hash: [0; 32],
            beneficiary: [0xcb; 20],
            state_root: [0; 32],
            transactions_root: [0; 32],
            receipts_root: [0; 32],
            logs_bloom: [0; 256],
            difficulty: U256::ZERO,
            number: 9,
            gas_limit: GAS,
            gas_used: 0,
            timestamp: 1_790_000_000,
            extra_data: &[],
            mix_hash: [6; 32],
            nonce: [0; 8],
            base_fee: Some(U256::from_u64(10)),
            withdrawals_root: Some([0; 32]),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some([8; 32]),
            requests_hash: Some([0; 32]),
            block_access_list_hash: None,
            slot_number: None,
        };
        let mut block = EthBlock::assemble(header, raws.iter().map(Vec::as_slice).collect(), Vec::new());
        let mut built = build_list(&rules, &world, &NoNatives, &block, known).unwrap();
        block.header.gas_used = built.gas_used;
        block.header.receipts_root = built.receipts_root;
        block.header.logs_bloom = built.logs_bloom;
        block.header.requests_hash = Some(requests_hash(&built.requests));
        assert!(built.receipts.iter().all(|receipt| receipt.success), "{kind}: a transaction failed");
        let raw_list = built.list.take().unwrap();
        assert!(world.account(&person(0)).is_some());
        for cores in [1usize, 8, 16].into_iter().filter(|cores| *cores <= most) {
            let mut best = [f64::MAX; 2];
            for _ in 0..repeats {
                for (way, best) in best.iter_mut().enumerate().filter(|(at, _)| ["listed", "scheduled"][*at].contains(way)) {
                    let began = Instant::now();
                    let list = (way == 0).then(|| Bal::parse(&raw_list, block.transactions.len(), u64::MAX / 2).unwrap());
                    let output = execute_block(&rules, &world, &NoNatives, &SharedNatives { natives: &NoNatives }, &block, list.as_ref(), known, cores);
                    *best = best.min(began.elapsed().as_secs_f64() * 1e3);
                    black_box(output.unwrap_or_else(|error| panic!("{error:?}")).gas_used);
                }
            }
            println!("{kind:<10} {:>6} {:>6.1} {cores:>5}  {:>10.2} {:>10.2}", block.transactions.len(), built.gas_used as f64 / 1e6, best[0], best[1]);
        }
    }
}
