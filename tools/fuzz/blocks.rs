use std::cell::RefCell;

use evm::{AccountInfo, Address, B256, KECCAK_EMPTY};
use executor::{BlockInput, BlockOutput, Senders};
use fuzz_engine::Digest;
use keyed::HashMap;
use u256::U256;

use crate::chain::LATEST;

pub const WORDS: &[&[u8]] = &[
    &[0x73, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0],
    &[0x73, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1],
    &[0x5f, 0x5f, 0x5f, 0x5f, 0x5f],
    &[0x5f, 0x5f, 0x5f, 0x5f, 0x60, 1, 0x73],
    &[0x5a, 0xf1],
    &[0x5a, 0xf4],
    &[0x5a, 0xfa],
    &[0x5a, 0xf2],
    &[0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55],
    &[0x33, 0xff],
    &[0x61, 0x33, 0xff, 0x5f, 0x52, 0x5f, 0x60, 2, 0x60, 30, 0x5f, 0xf5],
    &[0x5f, 0x35],
    &[0x36, 0x5f, 0x5f, 0x37],
    &[0x3d, 0x5f, 0x5f, 0x3e, 0x3d, 0x5f, 0xf3],
    &[0x3d, 0x5f, 0x5f, 0x3e, 0x3d, 0x5f, 0xfd],
    &[0x5b, 0x5a, 0x61, 0x10, 0, 0x10, 0x57],
    &[0x5f, 0x5c, 0x60, 1, 0x01, 0x5f, 0x5d],
    &[0x33, 0x31],
    &[0x47],
    &[0x48, 0x3a, 0x42, 0x43, 0x44, 0x45, 0x46],
    &[0x60, 0xff, 0x5f, 0x5f, 0xa1],
    &[0x5e],
    &[0x20],
];

const SPECIAL: [Address; 6] = [native::ACTIVATION_REGISTRY, native::POLICY_REGISTRY, native::B20_FACTORY, native::NONCE_MANAGER, native::TX_CONTEXT, chainspec::BASE_TIME];

#[derive(Clone)]
struct State {
    slots: HashMap<(Address, [u64; 4]), U256>,
    accounts: HashMap<Address, AccountInfo>,
    codes: HashMap<B256, Vec<u8>>,
    wild: Option<u8>,
    coins: HashMap<B256, U256>,
}

fn token(tag: u8) -> Address {
    let mut address = [0u8; 20];
    address[0] = 0xb2;
    address[10] = tag & 1;
    address[19] = tag;
    address
}

impl State {
    fn new() -> State {
        State { slots: HashMap::default(), accounts: HashMap::default(), codes: HashMap::default(), wild: None, coins: HashMap::default() }
    }

    fn put(&mut self, address: Address, balance: u64, nonce: u64, code: &[u8]) {
        let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(code) };
        self.codes.insert(code_hash, code.to_vec());
        self.accounts.insert(address, AccountInfo { balance: U256::from_u64(balance), nonce, code_hash });
    }
}

impl sched::StateReader for State {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        Some(self.accounts.get(address).copied())
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        if let Some(value) = self.slots.get(&(*address, slot.0)) {
            return Some(*value);
        }
        if *address == native::ACTIVATION_REGISTRY && (self.wild.is_some() || !self.coins.is_empty()) {
            return Some(U256::from_u64(1));
        }
        let Some(wild) = self.wild else { return Some(self.coins.get(&slot.to_be_bytes()).copied().filter(|_| address[0] == 0xb2).unwrap_or(U256::ZERO)) };
        if address[0] != 0xb2 && !SPECIAL.contains(address) {
            return Some(U256::ZERO);
        }
        let roll = keccak::keccak256(&[address.as_slice(), &slot.to_be_bytes(), &[wild]].concat());
        Some(match roll[0] % 8 {
            0 | 1 => U256::ZERO,
            2 | 3 => U256::from_u64(1),
            4 => U256::from_u64(u64::from_le_bytes(roll[8..16].try_into().unwrap()) >> (roll[1] % 64)),
            5 => U256::from_be_slice(&[roll[2] % 34]),
            6 => U256::from_be_slice(&[0xa0; 20]),
            _ => U256::from_be_slice(&roll),
        })
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        Some(self.codes.get(code_hash).cloned().unwrap_or_default())
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        Some(keccak::keccak256(&number.to_be_bytes()))
    }
}

struct Delayed<'a> {
    state: &'a State,
    clock: u64,
    due: HashMap<Vec<u8>, u64>,
    salt: u8,
}

impl<'a> Delayed<'a> {
    fn arrived(&mut self, key: Vec<u8>) -> bool {
        let wait = key.iter().fold(self.salt as u64, |mixed, byte| mixed.wrapping_mul(31).wrapping_add(*byte as u64)) % 7;
        let clock = self.clock;
        *self.due.entry(key).or_insert(clock + wait) <= clock
    }
}

impl<'a> sched::Source for Delayed<'a> {
    fn account(&mut self, address: &Address) -> sched::Fetch<Option<Option<AccountInfo>>> {
        if self.arrived(address.to_vec()) { sched::Fetch::Ready(sched::StateReader::account(self.state, address)) } else { sched::Fetch::Pending(0) }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> sched::Fetch<Option<U256>> {
        let key = [address.as_slice(), &slot.to_be_bytes()].concat();
        if self.arrived(key) { sched::Fetch::Ready(sched::StateReader::storage(self.state, address, slot)) } else { sched::Fetch::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> sched::Fetch<Option<Vec<u8>>> {
        if self.arrived(code_hash.to_vec()) { sched::Fetch::Ready(sched::StateReader::code(self.state, code_hash)) } else { sched::Fetch::Pending(0) }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        sched::StateReader::block_hash(self.state, number)
    }

    fn progress(&mut self, _wait: bool) -> bool {
        self.clock += 1;
        true
    }
}

fn l1_deposit() -> Vec<u8> {
    let config = &chainspec::BASE_MAINNET;
    let l1 = derive::L1Header { number: 9, hash: [1; 32], parent_hash: [2; 32], timestamp: LATEST - 20, base_fee: 1_000_000_000, excess_blob_gas: Some(0), mix_hash: [3; 32], parent_beacon_block_root: Some([4; 32]) };
    let system = derive::SystemConfig {
        batcher_address: [5; 20],
        overhead: [0; 32],
        scalar: [0; 32],
        gas_limit: 400_000_000,
        eip1559_denominator: Some(125),
        eip1559_elasticity: Some(6),
        operator_fee_scalar: Some(0),
        operator_fee_constant: Some(0),
        min_base_fee: Some(0),
        da_footprint_gas_scalar: Some(100),
    };
    let calldata = derive::encode_l1_info_calldata(config, &derive::ETHEREUM_MAINNET_BLOB_SCHEDULE, &system, 0, &l1, LATEST - 1, LATEST);
    derive::l1_info_deposit_tx(config, &calldata, &l1.hash, 0, LATEST)
}

struct Call {
    to: Option<Address>,
    value: u64,
    data: Vec<u8>,
    gas: u64,
    tip: u64,
}

fn transaction(call: &Call) -> Vec<u8> {
    let mut body = Vec::new();
    rlp::encode_u64(&mut body, chainspec::BASE_MAINNET.chain_id);
    rlp::encode_u64(&mut body, 0);
    rlp::encode_u64(&mut body, call.tip);
    rlp::encode_u64(&mut body, 100_000);
    rlp::encode_u64(&mut body, call.gas);
    rlp::encode_bytes(&mut body, call.to.as_ref().map(|to| to.as_slice()).unwrap_or(&[]));
    rlp::encode_u64(&mut body, call.value);
    rlp::encode_bytes(&mut body, &call.data);
    rlp::encode_list_header(&mut body, 0);
    rlp::encode_u64(&mut body, 0);
    rlp::encode_u64(&mut body, 1);
    rlp::encode_u64(&mut body, 1);
    let mut raw = vec![2];
    rlp::encode_list_header(&mut raw, body.len());
    raw.extend_from_slice(&body);
    raw
}

struct Scene {
    state: State,
    raws: Vec<Vec<u8>>,
    senders: Vec<Address>,
}

impl Scene {
    fn new(mut state: State, calls: &[Call]) -> Scene {
        let mut raws = vec![l1_deposit()];
        let mut senders = vec![chainspec::BASE_MAINNET.depositor_account];
        for (index, call) in calls.iter().enumerate() {
            let sender: Address = [0x61 + index as u8; 20];
            state.put(sender, 1_000_000_000_000_000_000, 0, &[]);
            raws.push(transaction(call));
            senders.push(sender);
        }
        Scene { state, raws, senders }
    }

    fn input<'a>(&'a self, transactions: &'a [&'a [u8]]) -> BlockInput<'a> {
        BlockInput {
            number: 70_000_000,
            timestamp: LATEST,
            gas_limit: 400_000_000,
            base_fee: U256::from_u64(1000),
            coinbase: chainspec::SEQUENCER_FEE_VAULT,
            prevrandao: [6; 32],
            parent_hash: [7; 32],
            parent_beacon_block_root: Some([8; 32]),
            transactions,
            senders: Senders::Known(&self.senders),
        }
    }

    fn serial(&self) -> Result<BlockOutput, executor::BlockError> {
        let transactions: Vec<&[u8]> = self.raws.iter().map(|raw| raw.as_slice()).collect();
        let natives = native::BaseNatives::for_chain(&chainspec::BASE_MAINNET, LATEST);
        executor::execute_block(&chainspec::BASE_MAINNET, sched::ReaderDb::new(&self.state), &natives, &self.input(&transactions)).map(|(output, _)| output)
    }

    fn parallel(&self, workers: usize, salt: u8) -> Result<BlockOutput, executor::BlockError> {
        let transactions: Vec<&[u8]> = self.raws.iter().map(|raw| raw.as_slice()).collect();
        let natives = native::BaseNatives::for_chain(&chainspec::BASE_MAINNET, LATEST);
        let lanes = sched::SharedNatives { natives: &natives };
        let parked = sched::Parked::new();
        parked.set_ahead(salt & 1 != 0);
        parked.set_scouts(salt & 2 != 0);
        let source = RefCell::new(Delayed { state: &self.state, clock: 0, due: HashMap::default(), salt });
        sched::execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &self.input(&transactions), workers, 0).map(|(output, _)| output)
    }
}

fn describe(output: &BlockOutput) -> u64 {
    let mut digest = Digest::new();
    digest.word(output.gas_used);
    digest.bytes(&output.receipts_root);
    digest.bytes(&output.logs_bloom);
    for receipt in &output.receipts {
        digest.word(receipt.success as u64);
        digest.word(receipt.gas_used);
    }
    let mut accounts: Vec<_> = output.state.accounts.iter().collect();
    accounts.sort_by_key(|account| account.address);
    for account in accounts {
        digest.bytes(&account.address);
        digest.word(account.info.nonce);
        digest.bytes(&account.info.balance.to_be_bytes());
        digest.bytes(&account.info.code_hash);
        digest.word(account.storage_wiped as u64);
        let mut storage: Vec<_> = account.storage.iter().map(|(slot, value)| (slot.to_be_bytes(), value.to_be_bytes())).collect();
        storage.sort();
        for (slot, value) in storage {
            digest.bytes(&slot);
            digest.bytes(&value);
        }
    }
    let mut destroyed = output.state.destroyed.clone();
    destroyed.sort();
    for address in destroyed {
        digest.bytes(&address);
    }
    let mut code: Vec<_> = output.state.code.iter().map(|entry| entry.0).collect();
    code.sort();
    for hash in code {
        digest.bytes(&hash);
    }
    digest.finish()
}

fn agree(scene: &Scene, workers: usize, salt: u8) -> u64 {
    match (scene.serial(), scene.parallel(workers, salt)) {
        (Ok(serial), Ok(parallel)) => {
            let (one, two) = (describe(&serial), describe(&parallel));
            assert_eq!(one, two, "the parallel block differs from the serial one");
            one
        }
        (Err(serial), Err(parallel)) => {
            assert_eq!((serial.transaction_index, serial.error), (parallel.transaction_index, parallel.error));
            2
        }
        (serial, parallel) => panic!("one side refused the block: serial {:?} parallel {:?}", serial.err(), parallel.err()),
    }
}

struct Take<'a>(&'a [u8]);

impl<'a> Take<'a> {
    fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else { return 0 };
        self.0 = rest;
        *first
    }

    fn piece(&mut self, len: usize) -> &'a [u8] {
        let (piece, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        piece
    }
}

pub fn one_call(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let data_len = take.byte() as usize;
    let data = take.piece(data_len).to_vec();
    let mut state = State::new();
    state.put([0xc0; 20], 5000, 1, take.0);
    let scene = Scene::new(state, &[Call { to: Some([0xc0; 20]), value: 3, data, gas: 1_000_000, tip: 1 }]);
    match scene.serial() {
        Ok(output) => describe(&output),
        Err(error) => panic!("a valid transaction was refused: {error:?}"),
    }
}

pub fn call_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = programs().into_iter().map(|code| [vec![4, 0, 0, 0, 7], code].concat()).collect();
    for op in 0..=255u8 {
        seeds.push(vec![0, 0x60, 3, 0x60, 2, 0x60, 1, 0x60, 1, 0x60, 1, 0x60, 1, 0x60, 1, op, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3]);
    }
    seeds
}

fn programs() -> Vec<Vec<u8>> {
    let call = |to: u8, kind: u8| [vec![0x5f, 0x5f, 0x5f, 0x5f], if kind == 0xf1 { vec![0x60, 1] } else { vec![] }, vec![0x73], vec![to; 20], vec![0x5a, kind, 0x50]].concat();
    vec![
        vec![0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55],
        vec![0x5f, 0x35, 0x80, 0x54, 0x60, 1, 0x01, 0x90, 0x55, 0x33, 0x54, 0x33, 0x55],
        vec![0x61, 0x33, 0xff, 0x5f, 0x52, 0x5f, 0x60, 2, 0x60, 30, 0x5f, 0xf5, 0x5f, 0x5f, 0x5f, 0x5f, 0x60, 1, 0x85, 0x5a, 0xf1],
        [call(0xc1, 0xf1), call(0xc1, 0xfa), call(0xc0, 0xf4), vec![0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55]].concat(),
        vec![0x60, 40, 0x5b, 0x80, 0x31, 0x50, 0x80, 0x80, 0x55, 0x60, 1, 0x90, 0x03, 0x80, 0x60, 2, 0x57, 0x00],
        vec![0x36, 0x5f, 0x5f, 0x37, 0x36, 0x5f, 0x20, 0x54, 0x60, 1, 0x01, 0x36, 0x5f, 0x20, 0x55, 0x60, 1, 0x5f, 0x5f, 0xa1],
        vec![0x5f, 0x5c, 0x60, 1, 0x01, 0x5f, 0x5d, 0x5f, 0x54, 0x47, 0x01, 0x5f, 0x55, 0x32, 0xff],
        vec![0x60, 0x80, 0x5f, 0x5f, 0x5e, 0x60, 0x40, 0x5f, 0x60, 0x20, 0x5e, 0x5f, 0x5f, 0xfd],
        vault(),
    ]
}

fn vault() -> Vec<u8> {
    let amount = [0x5f, 0x35, 0x60, 0xf8, 0x1c];
    let deposit = [0x80, 0x60, 1, 0x16, 0x60, 20, 0x57, 0x5f, 0x54, 0x01, 0x5f, 0x55, 0x00, 0xfe, 0xfe];
    let withdraw = [0x5b, 0x80, 0x5f, 0x54, 0x10, 0x60, 35, 0x57, 0x5f, 0x54, 0x03, 0x5f, 0x55, 0x00, 0xfe];
    let refuse = [0x5b, 0x50, 0x60, 1, 0x54, 0x60, 1, 0x01, 0x60, 1, 0x55, 0x00];
    [amount.as_slice(), &deposit, &withdraw, &refuse].concat()
}

fn check_stride(scene: &Scene, workers: usize, salt: u8) {
    let config = &chainspec::BASE_MAINNET;
    let cut = 1 + salt as usize % (scene.raws.len() - 1);
    let raws: Vec<_> = scene.raws.iter().map(Vec::as_slice).collect();
    let second: Vec<_> = [&raws[..1], &raws[cut..]].concat();
    let senders = [&scene.senders[..1], &scene.senders[cut..]].concat();
    let mut blocks = [scene.input(&raws[..cut]), scene.input(&second)];
    blocks[0].senders = Senders::Known(&scene.senders[..cut]);
    blocks[1].senders = Senders::Known(&senders);
    blocks[1].number += 1;
    blocks[1].timestamp += 2;
    blocks[1].parent_hash = keccak::keccak256(&blocks[0].number.to_be_bytes());
    let natives = blocks.each_ref().map(|block| native::BaseNatives::for_chain(config, block.timestamp));
    let parked = std::sync::Arc::new(sched::Parked::new());
    parked.set_ahead(salt & 1 != 0);
    let crew = sched::Crew::new(parked);
    let source = RefCell::new(Delayed { state: &scene.state, clock: 0, due: HashMap::default(), salt });
    let below = node::Overlay::new(follow::Beneath(crew.base().settled(&source)));
    let mut done = Vec::new();
    let stride = sched::Plan::new(config, &blocks, &natives).and_then(|plan| {
        sched::execute_stride(config, &crew, &source, &blocks, &natives, plan, workers, below, |overlay, index, diff, pending| {
            overlay.apply(&diff);
            overlay.set_block_hash(blocks[index].number, &blocks[1].parent_hash);
            done.push((diff, pending));
        })
    });
    let mut state = scene.state.clone();
    let refused = match stride {
        Ok(_) => None,
        Err(sched::StrideError::Block { index, error }) => Some((index, error.transaction_index, error.error)),
        Err(sched::StrideError::Shape) => panic!("a stride of two blocks was refused"),
    };
    let mut done = if refused.is_some() { Vec::new() } else { done }.into_iter();
    for (index, (block, native)) in blocks.iter().zip(&natives).enumerate() {
        let expected = match executor::execute_block(config, sched::ReaderDb::new(&state), native, block) {
            Ok((expected, _)) => expected,
            Err(error) => {
                assert_eq!(refused, Some((index, error.transaction_index, error.error)));
                return;
            }
        };
        if let Some((diff, pending)) = done.next() {
            let result = pending.finish(diff);
            assert_eq!(expected.blob_gas_used, result.blob_gas_used);
            assert_eq!(describe(&expected), describe(&result), "stride differs at {}", block.number);
        } else {
            assert!(refused.is_some_and(|(at, _, _)| at > index), "only one executor rejected block {}", block.number);
        }
        let diff = expected.state;
        for address in diff.destroyed {
            state.accounts.remove(&address);
            state.slots.retain(|(owner, _), _| owner != &address);
        }
        for account in diff.accounts {
            state.accounts.insert(account.address, account.info);
            if account.storage_wiped {
                state.slots.retain(|(owner, _), _| owner != &account.address);
            }
            for (slot, value) in account.storage {
                state.slots.insert((account.address, slot.0), value);
            }
        }
        for (hash, code) in diff.code {
            state.codes.insert(hash, code.bytes().to_vec());
        }
    }
}

pub fn whole_blocks(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let flags = take.byte();
    let count = 1 + (take.byte() & 3) as usize;
    let mut state = State::new();
    for index in 0..count {
        let len = u16::from_be_bytes([take.byte(), take.byte()]) as usize % 1024;
        state.put([0xc0 + index as u8; 20], 5000, 1, take.piece(len));
    }
    let mut calls = Vec::new();
    while !take.0.is_empty() && calls.len() < 20 {
        let (to, value) = (take.byte(), take.byte());
        let len = take.byte() as usize;
        let data = take.piece(len).to_vec();
        let to = match to & 15 {
            0..=9 => Some([0xc0 + (to as usize % count) as u8; 20]),
            10 => Some([0x61 + (to >> 4); 20]),
            11 => Some(evm::create2_address(&[0xc0; 20], U256::ZERO, &keccak::keccak256(&[0x33, 0xff]))),
            12 => Some(precompiles::address_of(1 + (to >> 4) as u16)),
            13 => Some([0xc0; 20]),
            14 => Some(chainspec::SEQUENCER_FEE_VAULT),
            _ => None,
        };
        calls.push(Call { to, value: value as u64, data, gas: 400_000, tip: (value & 3) as u64 });
    }
    let scene = Scene::new(state, &calls);
    let workers = 2 + (flags & 3) as usize;
    let digest = agree(&scene, workers, flags >> 2);
    if !calls.is_empty() {
        check_stride(&scene, workers, flags >> 2);
    }
    digest
}

pub fn shared_vault(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let flags = take.byte();
    let mut state = State::new();
    state.put([0xc0; 20], 0, 1, &vault());
    let calls: Vec<Call> = take.0.iter().take(24).map(|amount| Call { to: Some([0xc0; 20]), value: 0, data: vec![*amount], gas: 100_000, tip: 0 }).collect();
    if calls.is_empty() {
        return 0;
    }
    agree(&Scene::new(state, &calls), 2 + (flags & 3) as usize, flags >> 2)
}

pub fn vault_seeds() -> Vec<Vec<u8>> {
    vec![vec![1, 40, 21, 21, 2, 3, 60, 41, 1], vec![6, 2, 2, 2, 5, 3, 3, 8, 7], vec![15, 200, 101, 101, 100, 101, 1, 1, 1]]
}

pub fn block_seeds() -> Vec<Vec<u8>> {
    let programs = programs();
    let mut seeds = Vec::new();
    for flags in [0u8, 5, 15] {
        for amounts in [[40u8, 21, 21, 2, 3, 60, 41, 1], [2, 2, 2, 5, 3, 3, 8, 7], [200, 101, 101, 100, 101, 1, 1, 1]] {
            let vault = vault();
            let mut seed = vec![flags, 0];
            seed.extend_from_slice(&(vault.len() as u16).to_be_bytes());
            seed.extend_from_slice(&vault);
            for amount in amounts {
                seed.extend_from_slice(&[0, 0, 1, amount]);
            }
            seeds.push(seed);
        }
    }
    for first in 0..programs.len() {
        for flags in [0u8, 7] {
            let second = &programs[(first + 3) % programs.len()];
            let mut seed = vec![flags, 1];
            for code in [&programs[first], second] {
                seed.extend_from_slice(&(code.len() as u16).to_be_bytes());
                seed.extend_from_slice(code);
            }
            for index in 0..8u8 {
                seed.extend_from_slice(&[[0, 1, 0, 11, 0, 0x1a, 1, 14][index as usize], index, 2, 0, index & 1]);
            }
            seeds.push(seed);
        }
    }
    seeds
}

const LEDGER: [u8; 32] = [0xc7, 0x8b, 0x71, 0xfe, 0xe7, 0x95, 0xdd, 0xd7, 0x4a, 0xff, 0x64, 0xea, 0x9b, 0x24, 0x74, 0x19, 0x4c, 0x93, 0x8c, 0x31, 0x96, 0x43, 0x0e, 0x10, 0xbb, 0x5f, 0x01, 0xed, 0x48, 0x43, 0x40, 0x00];

fn ledger_slot(who: &Address, map: B256) -> B256 {
    keccak::keccak256(&[[0u8; 12].as_slice(), who.as_slice(), &map].concat())
}

fn ledger_map(index: u64) -> B256 {
    U256::from_be_bytes(&LEDGER).add(U256::from_u64(index)).to_be_bytes()
}

pub fn token_transfers(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let flags = take.byte();
    let mut state = State::new();
    for tag in 0..2 {
        state.put(token(tag), 0, 1, &[0xef]);
    }
    for index in 0..12u8 {
        let coins = take.byte() as u64;
        let held = if coins < 128 { U256::from_u64(coins) } else { U256::MAX.sub(U256::from_u64(coins - 128)) };
        state.coins.insert(ledger_slot(&holder(index), ledger_map(4)), held);
    }
    for owner in 0..2u8 {
        let allowed = take.byte() as u64;
        for spender in 0..24u8 {
            let slot = ledger_slot(&[0x61 + spender; 20], ledger_slot(&holder(owner), ledger_map(5)));
            state.coins.insert(slot, if allowed < 128 { U256::from_u64(allowed) } else { U256::MAX });
        }
    }
    let word = |address: Address| [[0u8; 12].as_slice(), address.as_slice()].concat();
    let mut calls = Vec::new();
    while !take.0.is_empty() && calls.len() < 24 {
        let (route, amount, how) = (take.byte(), take.byte(), take.byte());
        let (to, amount) = (word(holder(route & 15)), U256::from_u64(amount as u64).to_be_bytes());
        let data = match how >> 6 {
            0 | 1 => [0xa9059cbbu32.to_be_bytes().as_slice(), to.as_slice(), &amount].concat(),
            2 => [0x095ea7b3u32.to_be_bytes().as_slice(), to.as_slice(), &amount].concat(),
            _ => [0x23b872ddu32.to_be_bytes().as_slice(), word(holder(how & 15)).as_slice(), to.as_slice(), &amount].concat(),
        };
        calls.push(Call { to: Some(token(route >> 7)), value: 0, data, gas: 300_000, tip: 1 });
    }
    agree(&Scene::new(state, &calls), 2 + (flags & 3) as usize, flags >> 2)
}

fn holder(index: u8) -> Address {
    [0x61 + index % 12; 20]
}

pub fn transfer_seeds() -> Vec<Vec<u8>> {
    let block = |flags: u8, coins: [u8; 12], calls: &[[u8; 3]]| [vec![flags], coins.to_vec(), vec![255, 100], calls.concat()].concat();
    let each = |call: fn(u8) -> [u8; 3]| (0..12u8).map(call).collect::<Vec<_>>();
    vec![
        block(5, [10; 12], &each(|index| [index + 1, 10 + index, 0])),
        block(7, [200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &each(|index| [index + 1, 100 - index, 0])),
        block(14, [30; 12], &[each(|index| [index % 2, 3 * index, 0]), each(|index| [index % 2, index, 0])].concat()),
        block(3, [90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 178], &each(|_| [11, 20, 0])),
        block(7, [100; 12], &each(|index| [index + 2, 30, 192])),
        block(2, [100; 12], &each(|index| [index + 2, 45, 192 + index % 2])),
    ]
}

pub fn native_calls(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let flags = take.byte();
    let mut state = State::new();
    state.wild = Some(take.byte());
    for tag in 0..4 {
        state.put(token(tag), 0, 1, &[0xef]);
    }
    for address in SPECIAL {
        state.put(address, 0, 1, &[0xef]);
    }
    let mut calls = Vec::new();
    while !take.0.is_empty() && calls.len() < 8 {
        let to = take.byte() as usize % 10;
        let len = u16::from_be_bytes([take.byte(), take.byte()]) as usize % 2048;
        let to = if to < SPECIAL.len() { SPECIAL[to] } else { token((to - SPECIAL.len()) as u8) };
        calls.push(Call { to: Some(to), value: 0, data: take.piece(len).to_vec(), gas: 3_000_000, tip: 1 });
    }
    agree(&Scene::new(state, &calls), 2 + (flags & 3) as usize, flags >> 2)
}

pub fn native_seeds() -> Vec<Vec<u8>> {
    let mut selectors = Vec::new();
    for line in include_str!("../../crates/native/src/sigs.rs").lines() {
        if let Some((_, text)) = line.split_once("pub const F_").and_then(|(_, rest)| rest.split_once("u32 = 0x")) {
            if let Some(selector) = text.get(..8).and_then(|digits| u32::from_str_radix(digits, 16).ok()) {
                selectors.push(selector);
            }
        }
    }
    let word = |value: u64| U256::from_u64(value).to_be_bytes().to_vec();
    let who = [vec![0u8; 12], vec![0x61; 20]].concat();
    let mut seeds = Vec::new();
    for selector in &selectors {
        for (wild, arguments) in [
            (1u8, [who.clone(), word(1), word(0), word(0)].concat()),
            (2, [word(1), who.clone(), word(1), word(1)].concat()),
            (3, [who.clone(), who.clone(), word(1), word(1), word(27), word(1), word(1)].concat()),
            (4, [word(0x40), word(0x80), word(1), word(1), word(1), word(1)].concat()),
            (5, [word(0), word(5), word(0x80), word(0x100), word(0x60), word(0x60), word(0), word(0), word(0)].concat()),
        ] {
            let data = [selector.to_be_bytes().to_vec(), arguments].concat();
            let mut seed = vec![0, wild];
            for to in 0..10u8 {
                if (to < 6) == (wild & 1 == 0) {
                    seed.push(to);
                    seed.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    seed.extend_from_slice(&data);
                }
            }
            seeds.push(seed);
        }
    }
    seeds
}
