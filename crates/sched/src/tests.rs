use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use keyed::HashMap;
use keyed::HashSet;

use crate::execute_block;
use crate::execute_block_served;
use crate::park::HINT_CREDIT;
use crate::Fetch;
use crate::Lens;
use crate::Parked;
use crate::Sight;
use crate::Source;
use crate::vectors::BlockVector;
use crate::vectors::BLOCKS;
use crate::vectors::CODES;
use crate::vectors::NO_CODE;
use crate::SharedNatives;
use crate::StateReader;
use evm::AccountInfo;
use evm::Address;
use evm::InMemoryDb;
use evm::NoNatives;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::BlockInput;
use executor::BlockOutput;
use executor::Senders;
use u256::U256;

fn hex_digit(byte: u8) -> u8 {
    if byte >= 0x30 && byte <= 0x39 {
        byte - 0x30
    } else {
        byte - 0x61 + 10
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 2 + 1);
    let mut index: usize = 0;
    if bytes.len() % 2 == 1 {
        out.push(hex_digit(bytes[0]));
        index = 1;
    }
    while index + 1 < bytes.len() {
        out.push((hex_digit(bytes[index]) << 4) | hex_digit(bytes[index + 1]));
        index += 2;
    }
    out
}

fn base64_value(byte: u8) -> u32 {
    if byte >= 0x41 && byte <= 0x5a {
        (byte - 0x41) as u32
    } else if byte >= 0x61 && byte <= 0x7a {
        (byte - 0x61 + 26) as u32
    } else if byte >= 0x30 && byte <= 0x39 {
        (byte - 0x30 + 52) as u32
    } else if byte == 0x2b {
        62
    } else {
        63
    }
}

fn unbase64(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut index: usize = 0;
    while index + 3 < bytes.len() {
        let mut group: u32 = 0;
        let mut padding: usize = 0;
        let mut at: usize = 0;
        while at < 4 {
            group <<= 6;
            if bytes[index + at] == 0x3d {
                padding += 1;
            } else {
                group |= base64_value(bytes[index + at]);
            }
            at += 1;
        }
        out.push((group >> 16) as u8);
        if padding < 2 {
            out.push((group >> 8) as u8);
        }
        if padding < 1 {
            out.push(group as u8);
        }
        index += 4;
    }
    out
}

pub(crate) fn address(text: &str) -> Address {
    let bytes = unhex(text);
    let mut out = [0u8; 20];
    out.copy_from_slice(bytes.as_slice());
    out
}

fn hash(text: &str) -> B256 {
    let bytes = unhex(text);
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.as_slice());
    out
}

pub(crate) fn word(text: &str) -> U256 {
    U256::from_be_slice(unhex(text).as_slice())
}

fn prestate(vector: &BlockVector) -> InMemoryDb {
    let mut db = InMemoryDb::new();
    let mut index: usize = 0;
    while index < vector.accounts.len() {
        let account = &vector.accounts[index];
        let key = address(account.0);
        db.set_account(&key, word(account.1), account.2);
        if account.3 != NO_CODE {
            let _ = db.set_code(&key, unbase64(CODES[account.3]).as_slice());
        }
        index += 1;
    }
    index = 0;
    while index < vector.storage.len() {
        let entry = &vector.storage[index];
        let value = word(entry.2);
        if !value.is_zero() {
            db.set_storage(&address(entry.0), word(entry.1), value);
        }
        index += 1;
    }
    index = 0;
    while index < vector.block_hashes.len() {
        db.set_block_hash(vector.block_hashes[index].0, hash(vector.block_hashes[index].1));
        index += 1;
    }
    db
}

pub(crate) fn raw_transactions(vector: &BlockVector) -> Vec<Vec<u8>> {
    let mut raws: Vec<Vec<u8>> = Vec::with_capacity(vector.transactions.len());
    let mut index: usize = 0;
    while index < vector.transactions.len() {
        raws.push(unbase64(vector.transactions[index]));
        index += 1;
    }
    raws
}

fn header_matches(vector: &BlockVector, output: &BlockOutput) -> bool {
    output.gas_used == vector.gas_used
        && output.blob_gas_used == Some(vector.blob_gas_used)
        && output.receipts_root == hash(vector.receipts_root)
        && output.logs_bloom.as_slice() == unhex(vector.logs_bloom).as_slice()
}

fn receipts_match(vector: &BlockVector, output: &BlockOutput) -> bool {
    if output.receipts.len() != vector.receipts.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < vector.receipts.len() {
        let expected = &vector.receipts[index];
        let receipt = &output.receipts[index];
        let nonce = match receipt.deposit_nonce {
            Some(nonce) => nonce as i64,
            None => -1,
        };
        let version = match receipt.deposit_receipt_version {
            Some(version) => version as i64,
            None => -1,
        };
        if receipt.type_byte != expected.0
            || receipt.success != expected.1
            || receipt.cumulative_gas_used != expected.2
            || nonce != expected.3
            || version != expected.4
        {
            return false;
        }
        index += 1;
    }
    true
}

fn post_state_mismatches(vector: &BlockVector, db: &InMemoryDb) -> usize {
    let mut mismatches: usize = 0;
    let mut index: usize = 0;
    while index < vector.accounts.len() + vector.absent.len() {
        let mut expected_balance = U256::ZERO;
        let mut expected_nonce: u64 = 0;
        let mut expected_code_hash = KECCAK_EMPTY;
        let key = if index < vector.accounts.len() {
            let account = &vector.accounts[index];
            expected_balance = word(account.1);
            expected_nonce = account.2;
            if account.3 != NO_CODE {
                expected_code_hash = keccak::keccak256(unbase64(CODES[account.3]).as_slice());
            }
            account.0
        } else {
            vector.absent[index - vector.accounts.len()]
        };
        let mut at: usize = 0;
        while at < vector.post_accounts.len() {
            if vector.post_accounts[at].0 == key {
                expected_balance = word(vector.post_accounts[at].1);
                expected_nonce = vector.post_accounts[at].2;
                expected_code_hash = hash(vector.post_accounts[at].3);
            }
            at += 1;
        }
        let (balance, nonce, code_hash) = match db.account_info(&address(key)) {
            Some(info) => (info.balance, info.nonce, info.code_hash),
            None => (U256::ZERO, 0, KECCAK_EMPTY),
        };
        if balance != expected_balance || nonce != expected_nonce || code_hash != expected_code_hash {
            mismatches += 1;
        }
        index += 1;
    }
    index = 0;
    while index < vector.storage.len() {
        let entry = &vector.storage[index];
        let mut expected = word(entry.2);
        let mut at: usize = 0;
        while at < vector.post_storage.len() {
            if vector.post_storage[at].0 == entry.0 && vector.post_storage[at].1 == entry.1 {
                expected = word(vector.post_storage[at].2);
            }
            at += 1;
        }
        if db.storage_value(&address(entry.0), word(entry.1)) != expected {
            mismatches += 1;
        }
        index += 1;
    }
    mismatches
}

pub(crate) fn block_input<'a>(vector: &BlockVector, transactions: &'a [&'a [u8]]) -> BlockInput<'a> {
    BlockInput {
        number: vector.number,
        timestamp: vector.timestamp,
        gas_limit: vector.gas_limit,
        base_fee: word(vector.base_fee),
        coinbase: address(vector.coinbase),
        prevrandao: hash(vector.prevrandao),
        parent_hash: hash(vector.parent_hash),
        parent_beacon_block_root: Some(hash(vector.parent_beacon_block_root)),
        transactions,
        senders: Senders::Unknown,
    }
}

#[derive(Default)]
pub(crate) struct VectorState {
    pub(crate) accounts: HashMap<Address, Option<AccountInfo>>,
    storage: HashMap<(Address, [u64; 4]), U256>,
    pub(crate) codes: HashMap<B256, Vec<u8>>,
    hashes: HashMap<u64, B256>,
}

impl StateReader for VectorState {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.accounts.get(address) {
            Some(found) => Some(*found),
            None => None,
        }
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        match self.storage.get(&(*address, slot.0)) {
            Some(value) => Some(*value),
            None => None,
        }
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        match self.codes.get(code_hash) {
            Some(code) => Some(code.clone()),
            None => None,
        }
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        match self.hashes.get(&number) {
            Some(hash) => Some(*hash),
            None => None,
        }
    }
}

impl VectorState {
    fn put(&mut self, diff: &evm::StateDiff) {
        for address in &diff.destroyed {
            self.accounts.insert(*address, None);
            self.storage.retain(|(owner, _), _| owner != address);
        }
        for account in &diff.accounts {
            self.accounts.insert(account.address, Some(account.info));
            if account.storage_wiped {
                self.storage.retain(|(owner, _), _| *owner != account.address);
            }
            self.storage.extend(account.storage.iter().map(|(slot, value)| ((account.address, slot.0), *value)));
        }
        self.codes.extend(diff.code.iter().map(|(hash, code)| (*hash, code.bytes().to_vec())));
    }
}

struct Layered<S> {
    base: S,
    over: VectorState,
    wiped: HashSet<Address>,
}

impl<S: StateReader> evm::Database for Layered<S> {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.over.account(address).unwrap_or_else(|| self.base.account(address).flatten())
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<evm::Bytecode> {
        if *code_hash == KECCAK_EMPTY {
            return Rc::new(evm::Bytecode::empty());
        }
        Rc::new(evm::Bytecode::new(&self.over.code(code_hash).or_else(|| self.base.code(code_hash)).unwrap()))
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        let beneath = || if self.wiped.contains(address) { None } else { self.base.storage(address, slot) };
        self.over.storage(address, slot).or_else(beneath).unwrap_or(U256::ZERO)
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.over.block_hash(number).or_else(|| self.base.block_hash(number)).unwrap()
    }

    fn has_storage(&mut self, _address: &Address) -> bool {
        false
    }

    fn basic_since(&mut self, address: &Address, base: Option<AccountInfo>) -> Option<AccountInfo> {
        self.over.account(address).unwrap_or(base)
    }

    fn storage_since(&mut self, address: &Address, slot: &U256, base: U256) -> U256 {
        let beneath = if self.wiped.contains(address) { U256::ZERO } else { base };
        self.over.storage(address, slot).unwrap_or(beneath)
    }
}

pub(crate) fn shared_state(vector: &BlockVector) -> VectorState {
    let mut state = VectorState::default();
    let mut index: usize = 0;
    while index < vector.accounts.len() {
        let account = &vector.accounts[index];
        let mut code_hash = KECCAK_EMPTY;
        if account.3 != NO_CODE {
            let code = unbase64(CODES[account.3]);
            code_hash = keccak::keccak256(code.as_slice());
            state.codes.insert(code_hash, code);
        }
        state.accounts.insert(address(account.0), Some(AccountInfo { balance: word(account.1), nonce: account.2, code_hash }));
        index += 1;
    }
    index = 0;
    while index < vector.absent.len() {
        state.accounts.insert(address(vector.absent[index]), None);
        index += 1;
    }
    index = 0;
    while index < vector.storage.len() {
        let entry = &vector.storage[index];
        state.storage.insert((address(entry.0), word(entry.1).0), word(entry.2));
        index += 1;
    }
    index = 0;
    while index < vector.block_hashes.len() {
        state.hashes.insert(vector.block_hashes[index].0, hash(vector.block_hashes[index].1));
        index += 1;
    }
    state
}

struct LaggingSource<'a> {
    state: &'a VectorState,
    issued: HashSet<Vec<u8>>,
    landed: HashSet<Vec<u8>>,
    progressed: u64,
}

impl<'a> LaggingSource<'a> {
    fn arrived(&mut self, key: Vec<u8>) -> bool {
        if self.landed.contains(&key) {
            return true;
        }
        self.issued.insert(key);
        false
    }
}

impl<'a> Source for LaggingSource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        let mut key = vec![0u8];
        key.extend_from_slice(address);
        if self.arrived(key) { Fetch::Ready(self.state.account(address)) } else { Fetch::Pending(0) }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        let mut key = vec![1u8];
        key.extend_from_slice(address);
        key.extend_from_slice(&slot.to_be_bytes());
        if self.arrived(key) { Fetch::Ready(self.state.storage(address, slot)) } else { Fetch::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        if self.arrived(code_key(code_hash)) { Fetch::Ready(self.state.code(code_hash)) } else { Fetch::Pending(0) }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.state.block_hash(number)
    }

    fn progress(&mut self, _wait: bool) -> bool {
        self.progressed += 1;
        let landed = self.issued.len() > 0;
        for key in self.issued.drain() {
            self.landed.insert(key);
        }
        landed
    }
}

fn replays_to_node(workers: usize) {
    assert_eq!(replays(workers, false, 0), 0);
}

fn replays(workers: usize, served: bool, probe_rounds: u32) -> usize {
    assert!(BLOCKS.len() >= 2);
    let mut converged: usize = 0;
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        let vector = &BLOCKS[index];
        let raws = raw_transactions(vector);
        let mut transactions: Vec<&[u8]> = Vec::with_capacity(raws.len());
        let mut at: usize = 0;
        while at < raws.len() {
            transactions.push(raws[at].as_slice());
            at += 1;
        }
        let input = block_input(vector, transactions.as_slice());
        let state = shared_state(vector);
        let natives = NoNatives;
        let lanes = SharedNatives { natives: &natives };
        let parked = Parked::new();
        let source =
            RefCell::new(LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
        let result = if served {
            execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &input, workers, probe_rounds)
        } else {
            execute_block(&chainspec::BASE_MAINNET, &state, &natives, &lanes, &input, workers)
        };
        let (output, report) = match result {
            Ok(done) => done,
            Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
        };
        if served && probe_rounds == 0 {
            assert!(parked.stats().parks > 0, "no worker parked in block {}", vector.number);
        }
        if served && probe_rounds > 0 {
            let stats = parked.stats();
            assert!(report.probes >= 1 && report.probes <= probe_rounds);
            if report.probes < probe_rounds {
                assert_eq!(stats.probes, report.probes as u64 + 1);
                assert_eq!(stats.parks, 0);
                converged += 1;
            } else {
                assert_eq!(stats.probes, probe_rounds as u64);
            }
        }
        if served {
            assert!(source.borrow().progressed > 0);
            assert_eq!(source.borrow().issued.len(), 0);
        }
        assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
        assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
        let mut db = prestate(vector);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
        assert_eq!(report.fallbacks, 0, "speculation discarded in block {}", vector.number);
        assert_eq!(report.tainted, 0);
        assert!(report.executions + report.led >= report.transactions);
        index += 1;
    }
    converged
}

#[test]
fn one_worker_replays_mainnet_blocks_to_node_receipts_and_state() {
    replays_to_node(1);
}

#[test]
fn four_workers_replay_mainnet_blocks_to_node_receipts_and_state() {
    replays_to_node(4);
}

#[test]
fn sixteen_workers_replay_mainnet_blocks_to_node_receipts_and_state() {
    replays_to_node(16);
}

#[test]
fn workers_parked_on_lagging_reads_replay_mainnet_blocks_to_node_receipts_and_state() {
    assert_eq!(replays(4, true, 0), 0);
    assert_eq!(replays(16, true, 0), 0);
}

#[test]
fn probe_rounds_prefetch_without_parking_and_replay_mainnet_blocks_to_node_receipts_and_state() {
    assert_eq!(replays(8, true, 1), 0);
    assert!(replays(8, true, 64) > 0);
}

#[test]
fn stale_speculation_is_refused_at_commit_and_serial_result_stands() {
    let vector = &BLOCKS[0];
    let raws = raw_transactions(vector);
    let mut transactions: Vec<&[u8]> = Vec::with_capacity(raws.len());
    let mut at: usize = 0;
    while at < raws.len() {
        transactions.push(raws[at].as_slice());
        at += 1;
    }
    let input = block_input(vector, transactions.as_slice());
    let state = shared_state(vector);
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let l1_info = match types::decode(transactions[0]) {
        Ok(first) => match l1fee::parse_l1_info(first.input()) {
            Ok(info) => Some(info),
            Err(_) => None,
        },
        Err(_) => None,
    };
    let mut block_executor = match executor::BlockExecutor::new(
        &chainspec::BASE_MAINNET,
        crate::ReaderDb::new(&state),
        &natives,
        &input,
        l1_info,
    ) {
        Ok(block_executor) => block_executor,
        Err(_) => panic!("unsupported fork"),
    };
    let (speculations, _) = crate::speculate_all(
        block_executor.context(),
        &state,
        &lanes,
        &[],
        &[],
        transactions.as_slice(),
        None,
        4,
    );
    let prefix = crate::serial_prefix(transactions.as_slice());
    assert!(prefix >= 1 && prefix < transactions.len());
    let mut position: usize = 0;
    for speculation in speculations {
        if position == prefix {
            assert_eq!(block_executor.execute(transactions[position], None), Ok(()));
            match speculation {
                Some(speculation) => assert!(!block_executor.commit(speculation)),
                None => panic!("first signed transaction was not speculated"),
            }
        } else {
            let committed = match speculation {
                Some(speculation) => block_executor.commit(speculation),
                None => false,
            };
            if !committed {
                assert_eq!(block_executor.execute(transactions[position], None), Ok(()));
            }
        }
        position += 1;
    }
    let (output, _) = block_executor.finish();
    assert!(header_matches(vector, &output));
    assert!(receipts_match(vector, &output));
    let mut db = prestate(vector);
    db.apply(&output.state);
    assert_eq!(post_state_mismatches(vector, &db), 0);
}

#[test]
fn warm_readers_share_parked_cells_without_changing_results_and_stop_when_stale() {
    let first = &BLOCKS[0];
    let next = &BLOCKS[1];
    let first_raws = raw_transactions(first);
    let next_raws = raw_transactions(next);
    let first_transactions: Vec<&[u8]> = first_raws.iter().map(|raw| raw.as_slice()).collect();
    let next_transactions: Vec<&[u8]> = next_raws.iter().map(|raw| raw.as_slice()).collect();
    let first_input = block_input(first, first_transactions.as_slice());
    let next_input = block_input(next, next_transactions.as_slice());
    let replay_input = block_input(first, first_transactions.as_slice());
    let state = shared_state(first);
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let parked = Parked::new();
    let head = std::sync::atomic::AtomicU64::new(0);
    let source =
        RefCell::new(LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
    std::thread::scope(|scope| {
        let parked_ref = &parked;
        let head_ref = &head;
        let natives_ref = &natives;
        let lanes_ref = &lanes;
        let next_ref = &next_input;
        let replay_ref = &replay_input;
        let warmers = [
            scope.spawn(move || {
                let warm = crate::Warm::new(parked_ref, head_ref, 1, &[], &[]);
                let _ = execute_block(&chainspec::BASE_MAINNET, &warm, natives_ref, lanes_ref, replay_ref, 4);
            }),
            scope.spawn(move || {
                let warm = crate::Warm::new(parked_ref, head_ref, 1, &[], &[]);
                let _ = execute_block(&chainspec::BASE_MAINNET, &warm, natives_ref, lanes_ref, next_ref, 4);
            }),
        ];
        let (output, report) =
            match execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &first_input, 4, 0) {
                Ok(done) => done,
                Err(error) => panic!("block failed at {}: {:?}", error.transaction_index, error.error),
            };
        assert!(header_matches(first, &output));
        assert!(receipts_match(first, &output));
        let mut db = prestate(first);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(first, &db), 0);
        assert_eq!(report.fallbacks, 0);
        head.store(1, std::sync::atomic::Ordering::Release);
        parked.wake();
        for warmer in warmers {
            assert!(warmer.join().is_ok());
        }
        parked.clear();
        let parks_before = parked.stats().parks;
        let stranded = scope.spawn(move || {
            let warm = crate::Warm::new(parked_ref, head_ref, 2, &[], &[]);
            let _ = execute_block(&chainspec::BASE_MAINNET, &warm, natives_ref, lanes_ref, next_ref, 4);
        });
        while parked.stats().parks == parks_before {
            std::thread::yield_now();
        }
        assert!(!stranded.is_finished());
        head.store(2, std::sync::atomic::Ordering::Release);
        parked.wake();
        assert!(stranded.join().is_ok());
    });
    assert!(parked.stats().reads > 0);
}

#[test]
fn a_warm_run_foresees_every_read_of_a_block_whose_senders_are_behind() {
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    for vector in BLOCKS {
        let raws = raw_transactions(vector);
        let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
        let senders: Vec<Address> = executor::recover_senders(transactions.as_slice()).into_iter().map(|sender| sender.unwrap()).collect();
        let mut input = block_input(vector, transactions.as_slice());
        input.senders = Senders::Known(senders.as_slice());
        let state = shared_state(vector);
        let mut behind = shared_state(vector);
        for (raw, sender) in transactions.iter().zip(senders.iter()) {
            if raw[0] != types::DEPOSIT_TX_TYPE {
                let empty = behind.accounts.get(sender).and_then(|held| *held).map(|held| AccountInfo { balance: U256::ZERO, nonce: 0, ..held });
                behind.accounts.insert(*sender, empty);
            }
        }
        let read = |state: &VectorState, fronts: &[Address], workers: usize| {
            let source = RefCell::new(LaggingSource { state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
            let parked = Parked::new();
            let head = std::sync::atomic::AtomicU64::new(0);
            std::thread::scope(|scope| {
                let (parked, head, input) = (&parked, &head, &input);
                let (natives, lanes) = (&natives, &lanes);
                scope.spawn(move || {
                    let warm = crate::Warm::new(parked, head, 1, input.transactions, fronts);
                    let _ = execute_block(&chainspec::BASE_MAINNET, &warm, natives, lanes, input, workers);
                    parked.leave();
                });
                parked.serve(&source, 1, &mut |_| false);
            });
            source.into_inner().landed
        };
        let known = read(&state, &[], 1);
        let foreseen = read(&behind, senders.as_slice(), 4);
        assert!(known.len() > transactions.len());
        assert!(known.iter().all(|key| foreseen.contains(key)));
    }
}

fn rides_of(parked: &Parked, vector: &BlockVector, slow: bool) -> (Vec<Vec<u8>>, Vec<crate::Ride<Activated>>) {
    let raws = raw_transactions(vector);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let senders: Vec<Address> = executor::recover_senders(transactions.as_slice()).into_iter().map(|sender| sender.unwrap()).collect();
    for raw in transactions.iter().filter(|_| slow) {
        parked.habits.learn(raw, 1_000_000);
    }
    let input = BlockInput { senders: Senders::Known(senders.as_slice()), ..block_input(vector, transactions.as_slice()) };
    let Ok(plan) = crate::Plan::new(&chainspec::BASE_MAINNET, &[input], &[Activated(false)]) else { panic!("plan of {}", vector.number) };
    let rides = plan.rides(parked);
    (raws, rides)
}

fn ridden(parked: &Parked, state: &VectorState, rides: Vec<crate::Ride<Activated>>, head: u64) -> HashSet<Vec<u8>> {
    let source = RefCell::new(LaggingSource { state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
    let head = AtomicU64::new(head);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut rides = rides.into_iter();
            crate::ride_out(parked, &head, || rides.next());
            parked.leave();
        });
        parked.serve(&source, 1, &mut |_| false);
    });
    source.into_inner().landed
}

#[test]
fn an_outrider_asks_for_what_the_transactions_that_wait_will_read() {
    let mut whole = 0;
    let mut missed = 0;
    for vector in BLOCKS {
        let state = shared_state(vector);
        let parked = Parked::new();
        assert!(rides_of(&parked, vector, false).1.is_empty());
        let (raws, rides) = rides_of(&parked, vector, true);
        assert!(rides.len() > raws.len() / 2);
        let count = rides.len() as u64;
        let foreseen = ridden(&parked, &state, rides, vector.number - 1);
        assert_eq!(parked.rides().0, count);
        assert!(parked.rides().1 > 0);
        let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
        let input = block_input(vector, transactions.as_slice());
        let source = RefCell::new(LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
        let natives = NoNatives;
        let lanes = SharedNatives { natives: &natives };
        let Ok(_) = execute_block_served(&chainspec::BASE_MAINNET, &Parked::new(), &source, &natives, &lanes, &input, 1, 0) else { panic!("block {}", vector.number) };
        let read = source.into_inner().landed;
        whole += read.len();
        missed += read.iter().filter(|key| !foreseen.contains(*key)).count();
    }
    assert!(whole > 500 && missed * 7 < whole, "{missed} of {whole}");
}

#[test]
fn an_outrider_that_comes_too_late_asks_for_nothing() {
    let vector = &BLOCKS[0];
    let parked = Parked::new();
    let (_, rides) = rides_of(&parked, vector, true);
    assert!(!rides.is_empty());
    assert!(ridden(&parked, &shared_state(vector), rides, vector.number).is_empty());
    assert_eq!(parked.rides(), (0, 0));
}

#[test]
fn only_calls_that_wait_for_long_are_ridden_and_a_call_that_stops_waiting_is_let_go() {
    let parked = Parked::new();
    let to: Address = [0xaa; 20];
    let fee = U256::from_u64(1);
    let call = |to: &Address, data: &[u8]| call_tx(0, fee, to, U256::ZERO, 100_000, data);
    let slow = call(&to, &[1, 2, 3, 4, 9, 9]);
    let same = call(&to, &[1, 2, 3, 4, 7]);
    let other = call(&to, &[1, 2, 3, 5, 9, 9]);
    let elsewhere = call(&[0xab; 20], &[1, 2, 3, 4, 9, 9]);
    for _ in 0..4 {
        StateReader::waited(&parked, &slow, 300_000);
    }
    assert!(!parked.habits.waits(&slow));
    parked.habits.ask();
    StateReader::waited(&parked, &slow, 300_000);
    assert!(!parked.habits.waits(&slow));
    StateReader::waited(&parked, &slow, 300_000);
    assert!(parked.habits.waits(&slow) && parked.habits.waits(&same));
    assert!(!parked.habits.waits(&other) && !parked.habits.waits(&elsewhere));
    for _ in 0..4 {
        parked.habits.learn(&slow, 0);
    }
    assert!(!parked.habits.waits(&slow));
}

struct DrySource<'a> {
    inner: LaggingSource<'a>,
    zeros: bool,
    asked: HashSet<(Address, [u64; 4])>,
}

impl<'a> Source for DrySource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        self.asked.insert((*address, slot.0));
        if self.zeros { Fetch::Ready(Some(U256::ZERO)) } else { Fetch::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        self.inner.code(code_hash)
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.inner.block_hash(number)
    }

    fn progress(&mut self, wait: bool) -> bool {
        self.inner.progress(wait)
    }
}

#[test]
fn a_hasty_warm_run_ends_without_storage_and_asks_for_what_a_run_on_zeros_reads() {
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    for vector in BLOCKS {
        let raws = raw_transactions(vector);
        let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
        let senders: Vec<Address> = executor::recover_senders(transactions.as_slice()).into_iter().map(|sender| sender.unwrap()).collect();
        let input = block_input(vector, transactions.as_slice());
        let state = shared_state(vector);
        let asked = |hasty: bool| {
            let inner = LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 };
            let source = RefCell::new(DrySource { inner, zeros: !hasty, asked: HashSet::default() });
            let parked = Parked::new();
            let head = AtomicU64::new(0);
            std::thread::scope(|scope| {
                let (parked, head, input, natives, lanes, senders) = (&parked, &head, &input, &natives, &lanes, senders.as_slice());
                scope.spawn(move || {
                    let warm = crate::Warm::new(parked, head, 1, input.transactions, senders).hasty(hasty);
                    let _ = execute_block(&chainspec::BASE_MAINNET, &warm, natives, lanes, input, 1);
                    parked.leave();
                });
                parked.serve(&source, 1, &mut |_| false);
            });
            source.into_inner().asked
        };
        let hasty = asked(true);
        let slow = asked(false);
        assert!(hasty.len() > 10);
        assert_eq!(hasty, slow);
    }
}

#[test]
fn a_warm_run_asks_again_for_a_value_cleared_before_it_woke() {
    let reads = 3000;
    let mut state = shared_state(&BLOCKS[0]);
    state.storage.extend((0..reads).map(|slot| (([7; 20], U256::from_u64(slot).0), U256::ONE)));
    let source = RefCell::new(LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
    let parked = Parked::new();
    let head = AtomicU64::new(0);
    let read = AtomicU64::new(0);
    std::thread::scope(|scope| {
        let (parked, head, read) = (&parked, &head, &read);
        scope.spawn(move || {
            let warm = crate::Warm::new(parked, head, 1, &[], &[]);
            for slot in 0..reads {
                if warm.storage(&[7; 20], &U256::from_u64(slot)).is_some() {
                    read.fetch_add(1, Ordering::Release);
                }
            }
            head.store(1, Ordering::Release);
        });
        scope.spawn(move || {
            while head.load(Ordering::Acquire) == 0 {
                parked.leave();
                std::thread::sleep(std::time::Duration::from_micros(20));
            }
            parked.leave();
        });
        let began = std::time::Instant::now();
        while head.load(Ordering::Acquire) == 0 {
            if began.elapsed().as_secs() > 20 {
                head.store(1, Ordering::Release);
                parked.wake();
            }
            parked.serve(&source, 1, &mut |_| false);
            parked.clear();
        }
    });
    assert_eq!(read.load(Ordering::Acquire), reads);
}

#[test]
fn published_code_images_carry_across_blocks_and_replay_to_node_results() {
    let vector = &BLOCKS[0];
    let raws = raw_transactions(vector);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let input = block_input(vector, transactions.as_slice());
    let state = shared_state(vector);
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let parked = Parked::new();
    let mut round = 0;
    while round < 2 {
        parked.clear();
        let source =
            RefCell::new(LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
        let thaws_before = parked.stats().thaws;
        let (output, report) =
            match execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &input, 4, 0) {
                Ok(done) => done,
                Err(error) => panic!("block failed at {}: {:?}", error.transaction_index, error.error),
            };
        assert!(header_matches(vector, &output));
        assert!(receipts_match(vector, &output));
        let mut db = prestate(vector);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0);
        assert_eq!(report.fallbacks, 0);
        assert!(parked.images() > 0);
        if round == 1 {
            assert!(parked.stats().thaws > thaws_before);
        }
        round += 1;
    }
}

#[test]
fn code_images_carry_across_blocks_of_every_fork() {
    let vector = &BLOCKS[0];
    let raws = raw_transactions(vector);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).filter(|raw| raw[0] != 4).collect();
    let state = shared_state(vector);
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let chain = &chainspec::BASE_MAINNET;
    for timestamp in [chain.canyon_timestamp - 2, chain.canyon_timestamp + 2, chain.ecotone_timestamp + 2, chain.isthmus_timestamp + 2] {
        let mut input = block_input(vector, transactions.as_slice());
        input.timestamp = timestamp;
        let parked = Parked::new();
        let mut run = || {
            parked.clear();
            let source = RefCell::new(LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
            let done = execute_block_served(chain, &parked, &source, &natives, &lanes, &input, 4, 0);
            let codes = source.borrow().landed.iter().filter(|key| key.len() == code_key(&[0; 32]).len()).count();
            (done.map(|(output, _)| output.gas_used).map_err(|error| error.transaction_index), codes)
        };
        let (first, codes) = run();
        let (second, again) = run();
        assert_eq!(first, second);
        assert!(first.unwrap() > 0);
        assert!(codes > 10 && again * 4 < codes, "{timestamp} {codes} {again}");
    }
}

struct SlowSource<'a> {
    inner: LaggingSource<'a>,
}

impl<'a> Source for SlowSource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        self.inner.code(code_hash)
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.inner.block_hash(number)
    }

    fn progress(&mut self, wait: bool) -> bool {
        if self.inner.issued.len() > 0 {
            std::thread::sleep(std::time::Duration::from_micros(400));
        }
        self.inner.progress(wait)
    }
}

#[test]
fn impatient_workers_run_ahead_past_slow_reads_wait_for_them_together_and_never_fall_back() {
    let mut hastened: u64 = 0;
    let mut fallbacks: u32 = 0;
    let mut rounds: u32 = 0;
    let mut settled: u32 = 0;
    for vector in BLOCKS.iter() {
        let raws = raw_transactions(vector);
        let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
        let input = block_input(vector, transactions.as_slice());
        let state = shared_state(vector);
        let natives = NoNatives;
        let lanes = SharedNatives { natives: &natives };
        let parked = Parked::new();
        parked.set_patience(1);
        let source = RefCell::new(SlowSource {
            inner: LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 },
        });
        let (output, report) =
            match execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &input, 4, 0) {
                Ok(done) => done,
                Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
            };
        assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
        assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
        let mut db = prestate(vector);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
        hastened += parked.hastened();
        fallbacks += report.fallbacks;
        rounds += report.rounds;
        settled += report.settled;
    }
    assert!(settled > 0);
    assert!(hastened > 0);
    assert!(rounds > 0);
    assert_eq!(fallbacks, 0);
}

#[derive(Clone)]
struct ThreadLanes {
    seen: std::sync::Arc<std::sync::Mutex<HashSet<std::thread::ThreadId>>>,
    poison: std::sync::Arc<std::sync::atomic::AtomicBool>,
    callers: std::sync::Arc<std::sync::Mutex<HashSet<std::thread::ThreadId>>>,
}

impl crate::Lanes for ThreadLanes {
    type Lane = crate::OwnedNatives<NoNatives>;

    fn open(&self) -> crate::OwnedNatives<NoNatives> {
        let thread = std::thread::current().id();
        if !self.callers.lock().unwrap().contains(&thread) && self.poison.swap(false, std::sync::atomic::Ordering::AcqRel) {
            panic!("poisoned lane");
        }
        self.seen.lock().unwrap().insert(thread);
        crate::OwnedNatives { natives: NoNatives }
    }
}

fn crewed_replays(crew: &crate::Crew<Parked, ThreadLanes>, lanes: &ThreadLanes, repeats: usize) {
    lanes.callers.lock().unwrap().insert(std::thread::current().id());
    let mut repeat: usize = 0;
    while repeat < repeats {
        for vector in BLOCKS.iter() {
            let raws = raw_transactions(vector);
            let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
            let input = block_input(vector, transactions.as_slice());
            let state = shared_state(vector);
            crew.base().clear();
            let source =
                RefCell::new(LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
            let (output, _) =
                match crate::execute_block_crewed(&chainspec::BASE_MAINNET, crew, &source, &NoNatives, lanes, &input, 4, 1) {
                    Ok(done) => done,
                    Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
                };
            assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
            assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
            let mut db = prestate(vector);
            db.apply(&output.state);
            assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
        }
        repeat += 1;
    }
}

fn thread_lanes() -> ThreadLanes {
    ThreadLanes {
        seen: std::sync::Arc::new(std::sync::Mutex::new(HashSet::default())),
        poison: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        callers: std::sync::Arc::new(std::sync::Mutex::new(HashSet::default())),
    }
}

#[test]
fn crew_threads_persist_across_blocks_and_replay_to_node_results() {
    let lanes = thread_lanes();
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    crewed_replays(&crew, &lanes, 2);
    assert_eq!(crew.spawned(), 4);
    let seen = lanes.seen.lock().unwrap();
    assert!(seen.contains(&std::thread::current().id()));
    assert_eq!(seen.difference(&lanes.callers.lock().unwrap()).count(), 4);
}

#[cfg(not(feature = "rattle"))]
#[test]
fn crew_reports_a_panicked_worker_and_replaces_it_for_the_next_block() {
    let lanes = thread_lanes();
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    crewed_replays(&crew, &lanes, 1);
    assert_eq!(crew.spawned(), 4);
    lanes.poison.store(true, std::sync::atomic::Ordering::Release);
    let crew_ref = &crew;
    let lanes_ref = &lanes;
    let failed = std::thread::scope(|scope| scope.spawn(move || crewed_replays(crew_ref, lanes_ref, 1)).join());
    assert!(failed.is_err());
    crewed_replays(&crew, &lanes, 1);
    assert_eq!(crew.spawned(), 5);
    let callers = lanes.callers.lock().unwrap();
    assert_eq!(callers.len(), 2);
    assert_eq!(lanes.seen.lock().unwrap().difference(&callers).count(), 5);
}

fn transfer_tx(nonce: u64, max_fee: U256, to: &Address, value: U256, gas: u64) -> Vec<u8> {
    call_tx(nonce, max_fee, to, value, gas, &[])
}

pub(crate) fn call_tx(nonce: u64, max_fee: U256, to: &Address, value: U256, gas: u64, data: &[u8]) -> Vec<u8> {
    dynamic_fee_tx(nonce, max_fee, to, value, gas, data, &[])
}

fn listed_call_tx(nonce: u64, max_fee: U256, to: &Address, listed: &Address, slot: &U256) -> Vec<u8> {
    let mut slots: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut slots, &slot.to_be_bytes());
    let mut entry: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut entry, listed);
    rlp::encode_list_header(&mut entry, slots.len());
    entry.extend_from_slice(&slots);
    let mut list: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut list, entry.len());
    list.extend_from_slice(&entry);
    dynamic_fee_tx(nonce, max_fee, to, U256::ZERO, 400_000, &[], &list)
}

fn dynamic_fee_tx(nonce: u64, max_fee: U256, to: &Address, value: U256, gas: u64, data: &[u8], list: &[u8]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut body, chainspec::BASE_MAINNET.chain_id);
    rlp::encode_u64(&mut body, nonce);
    rlp::encode_u64(&mut body, 0);
    rlp::encode_be_trimmed(&mut body, &max_fee.to_be_bytes());
    rlp::encode_u64(&mut body, gas);
    rlp::encode_bytes(&mut body, to);
    rlp::encode_be_trimmed(&mut body, &value.to_be_bytes());
    rlp::encode_bytes(&mut body, data);
    rlp::encode_list_header(&mut body, list.len());
    body.extend_from_slice(list);
    rlp::encode_u64(&mut body, 0);
    rlp::encode_u64(&mut body, 1);
    rlp::encode_u64(&mut body, 1);
    let mut raw: Vec<u8> = vec![2];
    rlp::encode_list_header(&mut raw, body.len());
    raw.extend_from_slice(body.as_slice());
    raw
}

struct CreditBlock {
    state: VectorState,
    db: InMemoryDb,
    raws: Vec<Vec<u8>>,
    senders: Vec<Address>,
    hot: Address,
    void: Address,
    fresh: Address,
}

fn credit_block() -> CreditBlock {
    let vector = &BLOCKS[0];
    let deposit = raw_transactions(vector).remove(0);
    let mut state = shared_state(vector);
    let mut db = prestate(vector);
    let ether = U256::from_u64(1_000_000_000_000_000_000);
    let hot: Address = [0xd2; 20];
    let void: Address = [0xd3; 20];
    let sink: Address = [0xd4; 20];
    let fresh: Address = [0xd5; 20];
    let mut code: Vec<u8> = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 1, 0x73];
    code.extend_from_slice(&fresh);
    code.extend_from_slice(&[0x5a, 0xf1, 0x00]);
    let code_hash = keccak::keccak256(code.as_slice());
    state.codes.insert(code_hash, code.clone());
    let payers: [Address; 2] = [[0xc0; 20], [0xc1; 20]];
    for payer in payers.iter() {
        state.accounts.insert(*payer, Some(AccountInfo { balance: ether, nonce: 1, code_hash }));
        db.set_account(payer, ether, 1);
        let _ = db.set_code(payer, code.as_slice());
    }
    state.accounts.insert(hot, Some(AccountInfo { balance: U256::from_u64(1), nonce: 1, code_hash: KECCAK_EMPTY }));
    db.set_account(&hot, U256::from_u64(1), 1);
    for absent in [void, sink, fresh] {
        state.accounts.insert(absent, None);
    }
    let max_fee = word(vector.base_fee).add(word(vector.base_fee));
    let first = match types::decode(deposit.as_slice()) {
        Ok(first) => first.from,
        Err(_) => panic!("deposit does not decode"),
    };
    let mut raws: Vec<Vec<u8>> = vec![deposit];
    let mut senders: Vec<Address> = vec![first];
    let mut index: u8 = 0;
    while index < 9 {
        let sender: Address = [0x50 + index; 20];
        state.accounts.insert(sender, Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
        db.set_account(&sender, ether, 0);
        let (to, gas) = if index < 5 {
            (hot, 21000)
        } else if index < 7 {
            (void, 21000)
        } else {
            (payers[index as usize - 7], 100000)
        };
        raws.push(transfer_tx(0, max_fee, &to, U256::from_u64(1_000_000_000_000_000 * (index as u64 + 1)), gas));
        senders.push(sender);
        index += 1;
    }
    raws.push(transfer_tx(1, max_fee, &sink, U256::from_u64(2_000_000_000_000_000), 21000));
    senders.push(hot);
    CreditBlock { state, db, raws, senders, hot, void, fresh }
}

fn credit_executor<'a>(
    block: &'a CreditBlock,
    input: &'a BlockInput<'a>,
    natives: &'a NoNatives,
) -> executor::BlockExecutor<'a, crate::ReaderDb<'a, VectorState>, NoNatives> {
    let l1_info = match types::decode(block.raws[0].as_slice()) {
        Ok(first) => l1fee::parse_l1_info(first.input()).ok(),
        Err(_) => None,
    };
    match executor::BlockExecutor::new(&chainspec::BASE_MAINNET, crate::ReaderDb::new(&block.state), natives, input, l1_info) {
        Ok(executor) => executor,
        Err(_) => panic!("unsupported fork"),
    }
}

#[test]
fn transfers_to_one_recipient_commute_as_credits_and_match_serial_execution() {
    let block = credit_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let mut serial = credit_executor(&block, &input, &natives);
    let mut position: usize = 0;
    while position < transactions.len() {
        assert_eq!(serial.execute(transactions[position], Some(&block.senders[position])), Ok(()));
        position += 1;
    }
    let (expected, _) = serial.finish();
    let (parallel, _) = match execute_block(&chainspec::BASE_MAINNET, &block.state, &natives, &lanes, &input, 4) {
        Ok(done) => done,
        Err(error) => panic!("parallel block failed at {}: {:?}", error.transaction_index, error.error),
    };
    assert_eq!(parallel.receipts_root, expected.receipts_root);
    assert_eq!(parallel.gas_used, expected.gas_used);
    let mut expected_db = credit_block().db;
    let mut parallel_db = credit_block().db;
    expected_db.apply(&expected.state);
    parallel_db.apply(&parallel.state);
    for address in block.senders.iter().chain([block.hot, block.void, block.fresh].iter()) {
        assert_eq!(evm::Database::basic(&mut parallel_db, address), evm::Database::basic(&mut expected_db, address));
    }
    let void_after = evm::Database::basic(&mut parallel_db, &block.void).map(|info| info.balance);
    assert_eq!(void_after, Some(U256::from_u64(13_000_000_000_000_000)));
    let fresh_after = evm::Database::basic(&mut parallel_db, &block.fresh).map(|info| info.balance);
    assert_eq!(fresh_after, Some(U256::from_u64(2)));
}

#[test]
fn credits_speculated_against_the_same_base_commit_in_order_unless_the_recipient_comes_alive() {
    let block = credit_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let mut executor = credit_executor(&block, &input, &natives);
    assert_eq!(executor.execute(transactions[0], Some(&block.senders[0])), Ok(()));
    let mut alone: Vec<Option<executor::Speculation>> = Vec::new();
    for position in 1..10 {
        let (mut speculations, _) = crate::speculate_all(
            executor.context(),
            &block.state,
            &lanes,
            &[],
            &[],
            &transactions[position..position + 1],
            Some(&block.senders[position..position + 1]),
            1,
        );
        alone.push(speculations.remove(0));
    }
    let mut committed: Vec<bool> = Vec::new();
    for speculation in alone {
        committed.push(match speculation {
            Some(speculation) => executor.commit(speculation),
            None => false,
        });
    }
    assert_eq!(committed, vec![true, true, true, true, true, true, true, true, false]);
}

const LEDGER: Address = [0xe0; 20];

#[derive(Clone, Copy)]
struct Ledger;

fn ledger_key(address: &Address) -> U256 {
    let mut bytes = [0u8; 32];
    bytes[12..].copy_from_slice(address);
    U256::from_be_bytes(&bytes)
}

fn ledger_store_gas(state: evm::SstoreState, value: U256) -> u64 {
    if state.present == value {
        100
    } else if state.original == state.present {
        if state.original.is_zero() {
            20000
        } else {
            2900
        }
    } else {
        100
    }
}

fn ledger_fail(status: evm::PrecompileStatus, balance: U256) -> evm::PrecompileResult {
    evm::PrecompileResult { status, gas_used: 1000, output: balance.to_be_bytes().to_vec() }
}

impl evm::NativeSet for Ledger {
    fn contains(&self, address: &Address) -> bool {
        *address == LEDGER
    }

    fn run<D: evm::Database>(
        &self,
        journal: &mut evm::Journal<D>,
        _env: &evm::Env,
        _spec: &evm::Spec,
        call: &evm::NativeCall,
        input: &[u8],
    ) -> evm::PrecompileResult {
        let mut to: Address = [0u8; 20];
        to.copy_from_slice(&input[12..32]);
        let amount = U256::from_be_slice(&input[32..64]);
        let account = journal.load_account(&LEDGER);
        let from_key = ledger_key(&call.caller);
        let to_key = ledger_key(&to);
        let (from_balance, _, from_tag) = journal.sload_traced(account, from_key);
        let short = from_balance.lt(amount);
        journal.trace_test(from_tag, evm::Test::Lt, from_balance, evm::Side::Concrete(amount), short);
        if short {
            journal.trace_pin(from_tag);
            return ledger_fail(evm::PrecompileStatus::Revert, from_balance);
        }
        let left = from_balance.sub(amount);
        let mut gas = 1000 + ledger_store_gas(journal.trace_store(account, from_key, left, from_tag), left);
        let (to_balance, _, to_tag) = journal.sload_traced(account, to_key);
        let (sum, overflow) = to_balance.overflowing_add(amount);
        journal.trace_test(to_tag, evm::Test::Gt, to_balance, evm::Side::Concrete(U256::MAX.sub(amount)), overflow);
        if overflow {
            return ledger_fail(evm::PrecompileStatus::Failure, U256::ZERO);
        }
        gas += ledger_store_gas(journal.trace_store(account, to_key, sum, to_tag), sum);
        evm::PrecompileResult { status: evm::PrecompileStatus::Success, gas_used: gas, output: Vec::new() }
    }
}

struct LedgerBlock {
    state: VectorState,
    db: InMemoryDb,
    raws: Vec<Vec<u8>>,
    senders: Vec<Address>,
    holders: Vec<Address>,
}

fn ledger_block() -> LedgerBlock {
    let vector = &BLOCKS[0];
    let deposit = raw_transactions(vector).remove(0);
    let mut state = shared_state(vector);
    let mut db = prestate(vector);
    let ether = U256::from_u64(1_000_000_000_000_000_000);
    let pool: Address = [0xe1; 20];
    let fresh: Address = [0xe2; 20];
    state.accounts.insert(LEDGER, Some(AccountInfo { balance: U256::ZERO, nonce: 1, code_hash: KECCAK_EMPTY }));
    db.set_account(&LEDGER, U256::ZERO, 1);
    let fund = |state: &mut VectorState, db: &mut InMemoryDb, holder: &Address, units: u64| {
        let key = ledger_key(holder);
        state.storage.insert((LEDGER, key.0), U256::from_u64(units));
        db.set_storage(&LEDGER, key, U256::from_u64(units));
    };
    fund(&mut state, &mut db, &pool, 1000);
    state.storage.insert((LEDGER, ledger_key(&fresh).0), U256::ZERO);
    let max_fee = word(vector.base_fee).add(word(vector.base_fee));
    let first = match types::decode(deposit.as_slice()) {
        Ok(first) => first.from,
        Err(_) => panic!("deposit does not decode"),
    };
    let mut raws: Vec<Vec<u8>> = vec![deposit];
    let mut senders: Vec<Address> = vec![first];
    let mut holders: Vec<Address> = vec![pool, fresh];
    let mut index: u8 = 0;
    while index < 9 {
        let sender: Address = [0x70 + index; 20];
        state.accounts.insert(sender, Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
        db.set_account(&sender, ether, 0);
        fund(&mut state, &mut db, &sender, if index == 8 { 1 } else { 100 });
        let (to, units) = if index < 6 {
            (pool, index as u64 + 1)
        } else if index < 8 {
            (fresh, 10 + index as u64)
        } else {
            (pool, 50)
        };
        let mut data = ledger_key(&to).to_be_bytes().to_vec();
        data.extend_from_slice(&U256::from_u64(units).to_be_bytes());
        raws.push(call_tx(0, max_fee, &LEDGER, U256::ZERO, 100000, data.as_slice()));
        senders.push(sender);
        holders.push(sender);
        index += 1;
    }
    state.accounts.insert(pool, Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
    db.set_account(&pool, ether, 0);
    let mut data = ledger_key(&holders[2]).to_be_bytes().to_vec();
    data.extend_from_slice(&U256::from_u64(2000).to_be_bytes());
    raws.push(call_tx(0, max_fee, &LEDGER, U256::ZERO, 100000, data.as_slice()));
    senders.push(pool);
    LedgerBlock { state, db, raws, senders, holders }
}

fn ledger_executor<'a>(
    block: &'a LedgerBlock,
    input: &'a BlockInput<'a>,
    natives: &'a Ledger,
) -> executor::BlockExecutor<'a, crate::ReaderDb<'a, VectorState>, Ledger> {
    let l1_info = match types::decode(block.raws[0].as_slice()) {
        Ok(first) => l1fee::parse_l1_info(first.input()).ok(),
        Err(_) => None,
    };
    match executor::BlockExecutor::new(&chainspec::BASE_MAINNET, crate::ReaderDb::new(&block.state), natives, input, l1_info) {
        Ok(executor) => executor,
        Err(_) => panic!("unsupported fork"),
    }
}

#[test]
fn ledger_transfers_into_one_balance_commute_as_slot_deltas_and_match_serial_execution() {
    let block = ledger_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = Ledger;
    let lanes = SharedNatives { natives: &natives };
    let mut serial = ledger_executor(&block, &input, &natives);
    let mut position: usize = 0;
    while position < transactions.len() {
        assert_eq!(serial.execute(transactions[position], Some(&block.senders[position])), Ok(()));
        position += 1;
    }
    let (expected, _) = serial.finish();
    let (parallel, report) = match execute_block(&chainspec::BASE_MAINNET, &block.state, &natives, &lanes, &input, 4) {
        Ok(done) => done,
        Err(error) => panic!("parallel block failed at {}: {:?}", error.transaction_index, error.error),
    };
    assert_eq!(parallel.receipts_root, expected.receipts_root);
    assert_eq!(parallel.gas_used, expected.gas_used);
    assert_eq!(report.fallbacks, 0);
    let pool_key = ledger_key(&block.holders[0]);
    assert!(report.conflicts.iter().all(|conflict| !(conflict.guard && conflict.slot == Some(pool_key))));
    let mut expected_db = ledger_block().db;
    let mut parallel_db = ledger_block().db;
    expected_db.apply(&expected.state);
    parallel_db.apply(&parallel.state);
    for holder in block.holders.iter() {
        let key = ledger_key(holder);
        assert_eq!(parallel_db.storage_value(&LEDGER, key), expected_db.storage_value(&LEDGER, key));
    }
    assert_eq!(parallel_db.storage_value(&LEDGER, pool_key), U256::from_u64(1021));
    assert_eq!(parallel_db.storage_value(&LEDGER, ledger_key(&block.holders[2])), U256::from_u64(99));
    assert_eq!(parallel_db.storage_value(&LEDGER, ledger_key(&block.holders[1])), U256::from_u64(33));
    assert_eq!(parallel_db.storage_value(&LEDGER, ledger_key(&block.holders[10])), U256::from_u64(1));
}

#[test]
fn ledger_speculations_against_one_base_commit_unless_a_guard_on_the_shared_balance_breaks() {
    let block = ledger_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = Ledger;
    let lanes = SharedNatives { natives: &natives };
    let mut executor = ledger_executor(&block, &input, &natives);
    assert_eq!(executor.execute(transactions[0], Some(&block.senders[0])), Ok(()));
    let mut alone: Vec<executor::Speculation> = Vec::new();
    for position in 1..11 {
        let (mut speculations, _) = crate::speculate_all(
            executor.context(),
            &block.state,
            &lanes,
            &[],
            &[],
            &transactions[position..position + 1],
            Some(&block.senders[position..position + 1]),
            1,
        );
        match speculations.remove(0) {
            Some(speculation) => alone.push(speculation),
            None => panic!("speculation tainted"),
        }
    }
    let pool_key = ledger_key(&block.holders[0]);
    let first = &alone[0];
    assert!(first.reads.storage.iter().all(|read| read.slot != pool_key));
    assert!(first.guards.iter().any(|guard| guard.key == pool_key));
    assert_eq!(first.deltas.iter().filter(|delta| delta.key == pool_key).count(), 1);
    assert!(first.writes.iter().all(|write| write.storage.iter().all(|slot| slot.key != pool_key)));
    assert!(alone[8].deltas.len() == 0 && alone[8].reads.storage.iter().any(|read| read.slot == ledger_key(&block.senders[9])));
    let mut committed: Vec<bool> = Vec::new();
    for speculation in alone {
        committed.push(executor.commit(speculation));
    }
    assert_eq!(committed, vec![true, true, true, true, true, true, true, false, true, false]);
}

#[test]
fn a_contract_exists_whatever_an_aborted_writer_does_to_its_balance() {
    let mut state = VectorState::default();
    let coin = AccountInfo { balance: U256::from_u64(9), nonce: 0, code_hash: [7; 32] };
    let wallet = AccountInfo { code_hash: KECCAK_EMPTY, nonce: 3, ..coin };
    let stranger = AccountInfo { nonce: 0, ..wallet };
    for (tag, info, exists) in [(1u8, coin, true), (2, wallet, true), (3, stranger, false)] {
        let address = [tag; 20];
        state.accounts.insert(address, Some(info));
        let memory = crate::shared::Memory::new();
        let write = executor::AccountWrite { address, balance: Some(U256::ZERO), nonce: None, code: None, cleared: false, storage: Vec::new() };
        let mut locations: Vec<crate::Location> = Vec::new();
        let changed = memory.record(1, 0, &[write], &[], &[], &[], &mut locations);
        let _ = memory.mark(1, &locations);
        for (fields, floor, blocks) in [(evm::FIELD_LIVE, 0, !exists), (evm::FIELD_LIVE | evm::FIELD_CODE, 0, !exists), (evm::FIELD_LIVE, 1, true), (evm::FIELD_BALANCE, 0, true)] {
            let read = evm::AccountRead { address, info: Some(info), fields, floor: U256::from_u64(floor), from_base: true };
            let reads = evm::ReadSet { accounts: vec![read], storage: Vec::new() };
            assert_eq!(matches!(memory.check(&state, &reads, &[], 2, true), crate::checking::Check::Blocked(1, _)), blocks, "{tag} {fields} {floor}");
            let mut view = crate::shared::View::new(&memory, &state);
            view.begin(2);
            let _ = evm::Database::basic(&mut view, &address);
            assert_eq!(view.blocker(&reads).is_some(), blocks, "{tag} {fields} {floor}");
            let ledger = crate::ledger::Ledger::new(2);
            ledger.finish(1, 0, &memory.reads_of(&reads, &[]), &[], &mut Vec::new());
            let mut readers = Vec::new();
            ledger.note(0, &changed, &mut readers);
            assert_eq!(!readers.is_empty(), blocks, "{tag} {fields} {floor}");
        }
    }
}

#[test]
fn guarded_readers_read_through_aborted_delta_writers_but_exact_readers_and_absolute_estimates_block() {
    let pool: Address = [0xe1; 20];
    let key = U256::from_u64(9);
    let mut state =
        VectorState { accounts: HashMap::default(), storage: HashMap::default(), codes: HashMap::default(), hashes: HashMap::default() };
    state.storage.insert((pool, key.0), U256::from_u64(100));
    let memory = crate::shared::Memory::new();
    let mut locations: Vec<crate::Location> = Vec::new();
    let delta = executor::SlotDelta { address: pool, key, delta: U256::from_u64(5) };
    let _ = memory.record(2, 0, &[], &[], &[], &[delta], &mut locations);
    let _ = memory.mark(2, locations.as_slice());
    let guard = executor::SlotGuard {
        address: pool,
        key,
        predicate: evm::Predicate {
            symbol: 1,
            test: evm::Test::Lt,
            offset: U256::ZERO,
            operand: U256::from_u64(50),
            same: false,
            holds: false,
        },
    };
    let empty = evm::ReadSet { accounts: Vec::new(), storage: Vec::new() };
    let exact = evm::ReadSet {
        accounts: Vec::new(),
        storage: vec![evm::StorageRead { address: pool, slot: key, value: U256::from_u64(105), from_base: false }],
    };
    let guards = [guard];
    assert_eq!(memory.check(&state, &empty, &guards, 4, false), crate::checking::Check::Holds);
    let mut view = crate::shared::View::new(&memory, &state);
    view.begin(4);
    assert_eq!(evm::Database::storage(&mut view, &pool, &key), U256::from_u64(105));
    assert_eq!(view.blocker(&empty), None);
    assert_eq!(view.blocker(&exact), Some(2));
    let blocked_exact = match memory.check(&state, &exact, &[], 4, false) {
        crate::checking::Check::Blocked(blocker, _) => blocker,
        _ => 0,
    };
    assert_eq!(blocked_exact, 2);
    let breaking = executor::SlotGuard { predicate: evm::Predicate { operand: U256::from_u64(200), ..guard.predicate }, ..guard };
    let failed = match memory.check(&state, &empty, &[breaking], 4, false) {
        crate::checking::Check::Fails(_) => true,
        _ => false,
    };
    assert!(failed);
    let mut absolute: Vec<crate::Location> = Vec::new();
    let write = executor::AccountWrite {
        address: pool,
        balance: None,
        nonce: None,
        code: None,
        cleared: false,
        storage: vec![executor::SlotWrite { key, value: U256::from_u64(70), start: None, from_base: false }],
    };
    let _ = memory.record(1, 0, &[write], &[], &[], &[], &mut absolute);
    let _ = memory.mark(1, absolute.as_slice());
    let blocked_guard = match memory.check(&state, &empty, &guards, 4, false) {
        crate::checking::Check::Blocked(blocker, _) => blocker,
        _ => 0,
    };
    assert_eq!(blocked_guard, 1);
    let wiped = crate::shared::Memory::new();
    let mut cleared: Vec<crate::Location> = Vec::new();
    let clear = executor::AccountWrite { address: pool, balance: None, nonce: Some(1), code: None, cleared: true, storage: Vec::new() };
    let _ = wiped.record(1, 0, &[clear], &[], &[], &[delta], &mut cleared);
    let _ = wiped.mark(1, cleared.as_slice());
    let blocked_by_clear = match wiped.check(&state, &empty, &guards, 4, false) {
        crate::checking::Check::Blocked(blocker, _) => blocker,
        _ => 0,
    };
    assert_eq!(blocked_by_clear, 1);
}

#[test]
fn a_slot_that_grows_by_the_same_step_from_any_start_is_foretold() {
    let number = U256::from_u64;
    let read = |runs: &[(u32, u64, u64)], tx: u32| {
        let mut shard = crate::memory::SlotShard::new();
        for (round, (tx, start, value)) in runs.iter().enumerate() {
            let _ = shard.put(*tx, round as u32, &[0x51; 20], &executor::SlotWrite { key: U256::ONE, value: number(*value), start: Some(number(*start)), from_base: false }, &crate::Cast::new(Vec::new()));
            shard.mark(*tx, &[0x51; 20], &U256::ONE);
        }
        let view = shard.slot(&[0x51; 20], &U256::ONE, tx, 0, &crate::Cast::new(Vec::new()), None);
        (view.value, view.delta, view.blocker)
    };
    let from_one_start = [(1, 10, 15), (2, 10, 15), (3, 10, 17)];
    let with = |again: (u32, u64, u64)| [from_one_start.as_slice(), &[again]].concat();
    assert_eq!(read(&from_one_start, 4), (Some(number(17)), U256::ZERO, Some(3)));
    assert_eq!(read(&with((2, 15, 20)), 4), (None, number(17), None));
    assert_eq!(read(&with((2, 15, 20)), 2), (None, number(5), None));
    assert_eq!(read(&with((2, 15, 15)), 4), (Some(number(17)), U256::ZERO, Some(3)));
    assert_eq!(read(&with((2, 15, 21)), 4), (Some(number(17)), U256::ZERO, Some(3)));
    let doubted = [with((2, 15, 20)).as_slice(), &[(3, 20, 21)]].concat();
    assert_eq!(read(&doubted, 4), (Some(number(21)), U256::ZERO, Some(3)));
}

#[test]
fn a_slot_known_to_climb_is_foretold_from_the_first_run() {
    let number = U256::from_u64;
    let address: Address = [0x52; 20];
    let empty = VectorState { accounts: HashMap::default(), storage: HashMap::default(), codes: HashMap::default(), hashes: HashMap::default() };
    let run = |memory: &crate::Memory, tx: u32, round: u32, start: u64, value: u64| {
        let slot = executor::SlotWrite { key: U256::ONE, value: number(value), start: Some(number(start)), from_base: false };
        let write = executor::AccountWrite { address, balance: None, nonce: None, code: None, cleared: false, storage: vec![slot] };
        let mut locations = Vec::new();
        memory.record(tx, round, &[write], &[], &[], &[], &mut locations)
    };
    let read = |memory: &crate::Memory, tx: u32| memory.resolve_slot(&empty, &address, &U256::ONE, tx, &mut crate::state::Wait::patient()).value;
    let mut climbers = crate::Climbers::new();
    let first = crate::Memory::new();
    first.expect(&climbers);
    let _ = (run(&first, 1, 0, 10, 15), run(&first, 2, 0, 10, 13));
    assert_eq!((read(&first, 3), first.lessons()), (number(13), 0));
    let _ = run(&first, 2, 1, 15, 18);
    assert_eq!((read(&first, 3), first.lessons()), (number(8), 1));
    first.settle(1);
    assert_eq!(read(&first, 3), number(18));
    first.renew(&mut climbers);
    assert_eq!(climbers.slots().len(), 1);

    let second = crate::Memory::new();
    second.expect(&climbers);
    let _ = (run(&second, 1, 0, 20, 25), run(&second, 2, 0, 20, 23));
    assert_eq!((read(&second, 2), read(&second, 3), second.lessons()), (number(5), number(8), 0));
    let _ = run(&second, 2, 1, 25, 29);
    assert_eq!(read(&second, 3), number(29));
    second.renew(&mut climbers);
    assert_eq!(climbers.slots().len(), 0);
}

#[test]
fn calls_that_have_not_run_yet_are_counted_by_what_their_function_did_before() {
    let number = U256::from_u64;
    let address: Address = [0x53; 20];
    let empty = VectorState { accounts: HashMap::default(), storage: HashMap::default(), codes: HashMap::default(), hashes: HashMap::default() };
    let run = |memory: &crate::Memory, tx: u32, round: u32, start: u64, value: u64| {
        let slot = executor::SlotWrite { key: U256::ONE, value: number(value), start: Some(number(start)), from_base: false };
        let write = executor::AccountWrite { address, balance: None, nonce: None, code: None, cleared: false, storage: vec![slot] };
        let _ = memory.record(tx, round, &[write], &[], &[], &[], &mut Vec::new());
        memory.ran(tx);
    };
    let read = |memory: &crate::Memory, tx: u32| memory.resolve_slot(&empty, &address, &U256::ONE, tx, &mut crate::state::Wait::patient()).value;
    let mut climbers = crate::Climbers::new();
    let first = crate::Memory::with(crate::Cast::new(vec![7, 7, 9]));
    for (tx, round, start, value) in [(1, 0, 10, 15), (2, 0, 10, 15), (2, 1, 15, 20), (3, 0, 20, 22)] {
        run(&first, tx, round, start, value);
    }
    first.renew(&mut climbers);
    assert_eq!(climbers.slots()[0].steps, vec![(9, number(2)), (7, number(5))]);

    let second = crate::Memory::with(crate::Cast::new(vec![0, 7, 9, 7, 8, 7]));
    second.expect(&climbers);
    assert_eq!((read(&second, 2), read(&second, 3), read(&second, 6)), (number(0), number(5), number(12)));
    second.ran(2);
    assert_eq!(read(&second, 6), number(7));
    run(&second, 3, 0, 0, 3);
    assert_eq!(read(&second, 6), number(8));
    second.settle(3);
    assert_eq!(read(&second, 6), number(8));
    run(&second, 4, 0, 3, 8);
    assert_eq!((read(&second, 5), read(&second, 6), read(&second, 7)), (number(8), number(8), number(13)));
}

#[test]
fn a_senders_transactions_run_side_by_side() {
    let vector = &BLOCKS[0];
    let deposit = raw_transactions(vector).remove(0);
    let mut state = shared_state(vector);
    let ether = U256::from_u64(1_000_000_000_000_000_000);
    let max_fee = word(vector.base_fee).add(word(vector.base_fee));
    let first = match types::decode(deposit.as_slice()) {
        Ok(first) => first.from,
        Err(_) => panic!("deposit does not decode"),
    };
    let chained: Address = [0x61; 20];
    let other: Address = [0x62; 20];
    for sender in [chained, other] {
        state.accounts.insert(sender, Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
    }
    let mut raws: Vec<Vec<u8>> = vec![deposit];
    let mut senders: Vec<Address> = vec![first];
    for nonce in 0..8u64 {
        let to: Address = [0x90 + nonce as u8; 20];
        state.accounts.insert(to, None);
        raws.push(transfer_tx(nonce, max_fee, &to, U256::from_u64(1000 + nonce), 30000));
        senders.push(chained);
        if nonce == 3 {
            raws.push(transfer_tx(0, max_fee, &[0x9f; 20], U256::from_u64(7), 30000));
            senders.push(other);
        }
    }
    state.accounts.insert([0x9f; 20], None);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(senders.as_slice());
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let (serial, _) = match execute_block(&chainspec::BASE_MAINNET, &state, &natives, &lanes, &input, 1) {
        Ok(done) => done,
        Err(error) => panic!("serial block failed at {}: {:?}", error.transaction_index, error.error),
    };
    let (parallel, report) = match execute_block(&chainspec::BASE_MAINNET, &state, &natives, &lanes, &input, 4) {
        Ok(done) => done,
        Err(error) => panic!("parallel block failed at {}: {:?}", error.transaction_index, error.error),
    };
    assert_eq!(parallel.receipts_root, serial.receipts_root);
    assert_eq!(parallel.gas_used, serial.gas_used);
    assert_eq!(parallel.receipts.len(), 10);
    assert_eq!((report.fallbacks, report.aborts, report.suspensions), (0, 0, 0));
    let gap = transfer_tx(9, max_fee, &[0x90; 20], U256::from_u64(1), 30000);
    raws.push(gap);
    senders.push(chained);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(senders.as_slice());
    for workers in [1, 4] {
        let error = execute_block(&chainspec::BASE_MAINNET, &state, &natives, &lanes, &input, workers).err().map(|error| (error.transaction_index, error.error));
        assert_eq!(error, Some((10, executor::TxError::NonceMismatch)));
    }
}

fn chase(patience: u32, waits: u32, ahead: bool) -> crate::Report {
    let vector = &BLOCKS[0];
    let deposit = raw_transactions(vector).remove(0);
    let mut state = shared_state(vector);
    let mut db = prestate(vector);
    let ether = U256::from_u64(1_000_000_000_000_000_000);
    let chaser: Address = [0xe1; 20];
    let sender: Address = [0x61; 20];
    let code: Vec<u8> = vec![0x60, 0, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x60, 100, 0x55, 0x00];
    let code_hash = keccak::keccak256(code.as_slice());
    state.codes.insert(code_hash, code.clone());
    state.accounts.insert(chaser, Some(AccountInfo { balance: U256::from_u64(0), nonce: 1, code_hash }));
    db.set_account(&chaser, U256::from_u64(0), 1);
    let _ = db.set_code(&chaser, code.as_slice());
    let mut level: u64 = 0;
    while level < 6 {
        state.storage.insert((chaser, U256::from_u64(level).0), U256::from_u64(level + 1));
        db.set_storage(&chaser, U256::from_u64(level), U256::from_u64(level + 1));
        level += 1;
    }
    state.storage.insert((chaser, U256::from_u64(100).0), U256::from_u64(0));
    state.accounts.insert(sender, Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
    db.set_account(&sender, ether, 0);
    let max_fee = word(vector.base_fee).add(word(vector.base_fee));
    let first = match types::decode(deposit.as_slice()) {
        Ok(first) => first.from,
        Err(_) => panic!("deposit does not decode"),
    };
    let l1_info = match types::decode(deposit.as_slice()) {
        Ok(first) => l1fee::parse_l1_info(first.input()).ok(),
        Err(_) => None,
    };
    let raws: Vec<Vec<u8>> = vec![deposit, call_tx(0, max_fee, &chaser, U256::from_u64(0), 200000, &[])];
    let senders: Vec<Address> = vec![first, sender];
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(senders.as_slice());
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let mut serial =
        match executor::BlockExecutor::new(&chainspec::BASE_MAINNET, crate::ReaderDb::new(&state), &natives, &input, l1_info) {
            Ok(executor) => executor,
            Err(_) => panic!("unsupported fork"),
        };
    let mut position: usize = 0;
    while position < transactions.len() {
        assert_eq!(serial.execute(transactions[position], Some(&senders[position])), Ok(()));
        position += 1;
    }
    let (expected, _) = serial.finish();
    let parked = Parked::new();
    parked.set_patience(patience);
    parked.set_waits(waits);
    parked.set_ahead(ahead);
    let source = RefCell::new(SlowSource {
        inner: LaggingSource { state: &state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 },
    });
    let (parallel, report) =
        match execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &input, 4, 0) {
            Ok(done) => done,
            Err(error) => panic!("parallel block failed at {}: {:?}", error.transaction_index, error.error),
        };
    assert_eq!(parallel.receipts_root, expected.receipts_root);
    assert_eq!(parallel.gas_used, expected.gas_used);
    db.apply(&parallel.state);
    assert_eq!(db.storage_value(&chaser, U256::from_u64(100)), U256::from_u64(6));
    assert_eq!(report.fallbacks, 0);
    report
}

#[test]
fn a_pointer_chase_deeper_than_the_miss_rounds_blocks_on_the_run_after_them_and_finishes_there() {
    let used_every_round = (0..50).any(|_| {
        let report = chase(4, 0, false);
        assert!(report.rounds <= 4);
        assert_eq!(report.executions, report.rounds + 1);
        report.rounds == 4
    });
    assert!(used_every_round);
}

#[test]
fn a_pointer_chase_within_its_wait_budget_never_runs_ahead() {
    let report = chase(4, 100, false);
    assert_eq!(report.rounds, 0);
    assert_eq!(report.executions, 1);
    let ran_out = (0..50).any(|_| {
        let late = chase(4, 3, false);
        assert!(late.rounds <= 4);
        late.rounds > 0
    });
    assert!(ran_out);
}

#[test]
fn the_longest_attempt_reports_the_part_of_its_time_spent_waiting() {
    let (sender_contract_and_coinbase, codes, chained_slots, written_slots) = (3, 1, 6, 1);
    let every_read = sender_contract_and_coinbase + codes + chained_slots + written_slots;
    for ahead in [false, true] {
        let waited_for_each = (0..50).any(|_| {
            let report = chase(4, 100, ahead);
            assert_eq!(report.executions, 1);
            assert!(report.longest_stops <= every_read);
            assert!(report.longest_wait_nanos <= report.longest_nanos);
            report.longest_stops >= chained_slots && report.longest_wait_nanos > 0
        });
        assert!(waited_for_each);
    }
}

#[test]
fn a_pointer_chase_with_a_copy_running_ahead_executes_once_and_ignores_patience() {
    let report = chase(4, 0, true);
    assert_eq!(report.rounds, 0);
    assert_eq!(report.executions, 1);
}

#[test]
fn reads_nobody_uses_spend_a_block_s_credit_and_used_ones_return_it() {
    let parked = Parked::new();
    let address: Address = [0xe5; 20];
    let post = |from: u64, count: u64| {
        for slot in from..from + count {
            assert_eq!(parked.glimpse_storage(&address, &U256::from_u64(slot)), None);
        }
        parked.ahead_stats().posted
    };
    let credit = HINT_CREDIT as u64;
    assert_eq!(post(0, credit + 500), credit);
    for slot in 0..10 {
        parked.put_slot(&address, &U256::from_u64(slot), U256::ONE);
        assert_eq!(StateReader::storage(&parked, &address, &U256::from_u64(slot)), Some(U256::ONE));
    }
    assert_eq!(post(10_000, 100), credit + 10);
    parked.clear();
    assert_eq!(post(20_000, 100), credit + 110);
}

struct JitterSource<'a> {
    state: &'a VectorState,
    seed: u64,
    clock: u64,
    due: HashMap<Vec<u8>, u64>,
    asked: Vec<Vec<u8>>,
    held: Option<(Vec<u8>, Vec<Vec<u8>>)>,
    release: Option<Vec<Vec<u8>>>,
    stuck: HashSet<Vec<u8>>,
    watched: Option<Streak>,
}

struct Streak {
    key: Vec<u8>,
    first: u64,
    last: u64,
    length: u64,
}

impl Streak {
    fn new(key: Vec<u8>) -> Streak {
        Streak { key, first: 0, last: 0, length: 0 }
    }

    fn poll(&mut self, clock: u64) -> bool {
        if self.length == 0 {
            self.first = clock;
        }
        if self.length > 0 && clock == self.last + 1 {
            self.length += 1;
        } else if self.length == 0 || clock != self.last {
            self.length = 1;
        }
        self.last = clock;
        self.length >= 40 || clock > self.first + 200_000
    }
}

fn account_key(address: &Address) -> Vec<u8> {
    let mut key = vec![0u8];
    key.extend_from_slice(address);
    key
}

fn slot_key(address: &Address, slot: &U256) -> Vec<u8> {
    let mut key = vec![1u8];
    key.extend_from_slice(address);
    key.extend_from_slice(&slot.to_be_bytes());
    key
}

fn code_key(code_hash: &B256) -> Vec<u8> {
    let mut key = vec![2u8];
    key.extend_from_slice(code_hash);
    key
}

impl<'a> JitterSource<'a> {
    fn new(state: &'a VectorState, seed: u64) -> JitterSource<'a> {
        JitterSource { state, seed, clock: 0, due: HashMap::default(), asked: Vec::new(), held: None, release: None, stuck: HashSet::default(), watched: None }
    }

    fn roll(&mut self) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed >> 11
    }

    fn arrived(&mut self, key: Vec<u8>) -> bool {
        let due = match self.due.get(&key) {
            Some(due) => *due,
            None => {
                let roll = self.roll();
                let due = if roll % 4 == 0 { 0 } else { self.clock + 1 + roll / 4 % 30 };
                self.asked.push(key.clone());
                self.due.insert(key.clone(), due);
                due
            }
        };
        if let Some((held, awaited)) = &self.held {
            if *held == key && self.clock < 40_000 {
                if !awaited.iter().all(|other| self.asked.contains(other)) {
                    return false;
                }
                if self.release.is_none() {
                    self.release = Some(self.asked.clone());
                }
            }
        }
        if self.stuck.contains(&key) {
            return false;
        }
        if let Some(watched) = &mut self.watched {
            if watched.key == key {
                return watched.poll(self.clock);
            }
        }
        due <= self.clock
    }
}

impl<'a> Source for JitterSource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        if self.arrived(account_key(address)) { Fetch::Ready(self.state.account(address)) } else { Fetch::Pending(0) }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        if self.arrived(slot_key(address, slot)) { Fetch::Ready(self.state.storage(address, slot)) } else { Fetch::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        if self.arrived(code_key(code_hash)) { Fetch::Ready(self.state.code(code_hash)) } else { Fetch::Pending(0) }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.state.block_hash(number)
    }

    fn progress(&mut self, _wait: bool) -> bool {
        self.clock += 1;
        let nap = self.roll() % 50;
        std::thread::sleep(std::time::Duration::from_micros(nap));
        true
    }
}

#[test]
fn copies_running_ahead_of_jittered_reads_leave_mainnet_blocks_at_node_receipts_and_state() {
    assert_eq!(run_ahead_on_mainnet_blocks(false), crate::ScoutStats::NONE);
}

#[test]
fn scouts_leave_mainnet_blocks_at_node_receipts_and_state() {
    let scouts = run_ahead_on_mainnet_blocks(true);
    assert!(scouts.run > 0 && scouts.run <= scouts.posted, "{scouts:?}");
}

fn run_ahead_on_mainnet_blocks(scouts: bool) -> crate::ScoutStats {
    let mut sent = crate::ScoutStats::NONE;
    let parked = Parked::new();
    parked.set_ahead(true);
    parked.set_scouts(scouts);
    let mut seed: u64 = 1;
    while seed <= 3 {
        for vector in BLOCKS.iter() {
            for workers in [1usize, 4, 16] {
                let raws = raw_transactions(vector);
                let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
                let input = block_input(vector, transactions.as_slice());
                let state = shared_state(vector);
                let natives = NoNatives;
                let lanes = SharedNatives { natives: &natives };
                let source = RefCell::new(JitterSource::new(&state, seed * 7919 + workers as u64));
                parked.clear();
                let (output, report) =
                    match execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &input, workers, 0) {
                        Ok(done) => done,
                        Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
                    };
                assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
                assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
                let mut db = prestate(vector);
                db.apply(&output.state);
                assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
                assert_eq!(report.fallbacks, 0);
                assert_eq!(report.tainted, 0);
                assert_eq!(report.rounds, 0);
                sent.posted += report.scouts.posted;
                sent.run += report.scouts.run;
            }
        }
        seed += 1;
    }
    let ahead = parked.ahead_stats();
    assert!(ahead.runs > 100 && ahead.used > 100, "{ahead:?}");
    assert!(ahead.used <= ahead.posted && ahead.cold_used <= ahead.cold_posted, "{ahead:?}");
    sent
}

struct PartialLens {
    state: VectorState,
    salt: u8,
    answers: AtomicU64,
}

impl PartialLens {
    fn holds(&self, key: &[u8]) -> bool {
        key.iter().fold(self.salt, |sum, byte| sum.rotate_left(3) ^ *byte) % 3 != 0
    }
}

impl Lens for PartialLens {
    fn account(&self, _stripe: usize, address: &Address) -> Sight<Option<AccountInfo>> {
        if !self.holds(address) {
            return Sight::Away;
        }
        self.answers.fetch_add(1, Ordering::Relaxed);
        match self.state.account(address) {
            Some(value) => Sight::Held(value),
            None => Sight::Away,
        }
    }

    fn storage(&self, _stripe: usize, address: &Address, slot: &U256) -> Sight<U256> {
        if !self.holds(&slot.to_be_bytes()) {
            return Sight::Away;
        }
        self.answers.fetch_add(1, Ordering::Relaxed);
        match self.state.storage(address, slot) {
            Some(value) => Sight::Held(value),
            None => Sight::Away,
        }
    }
}

struct LendingSource<'a> {
    inner: JitterSource<'a>,
    lens: Arc<PartialLens>,
    lent: bool,
    loans: u64,
    hunger: u64,
}

impl<'a> Source for LendingSource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        self.inner.code(code_hash)
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.inner.block_hash(number)
    }

    fn progress(&mut self, wait: bool) -> bool {
        self.hunger += 1;
        self.inner.progress(wait)
    }

    fn lend(&mut self) -> Option<Arc<dyn Lens>> {
        assert!(!self.lent);
        self.loans += 1;
        if self.loans % 5 == 0 {
            return None;
        }
        self.lent = true;
        let lens: Arc<dyn Lens> = Arc::<PartialLens>::clone(&self.lens);
        Some(lens)
    }

    fn starving(&mut self) -> bool {
        self.lent && self.hunger % 40 == 39
    }

    fn recall(&mut self) {
        assert_eq!(Arc::strong_count(&self.lens), 1);
        self.lent = false;
    }
}

struct Heeding<S> {
    inner: S,
    touches: HashSet<crate::Touch>,
}

impl<S: Source> Source for Heeding<S> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        self.inner.code(code_hash)
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.inner.block_hash(number)
    }

    fn progress(&mut self, wait: bool) -> bool {
        self.inner.progress(wait)
    }

    fn lend(&mut self) -> Option<Arc<dyn Lens>> {
        self.inner.lend()
    }

    fn starving(&mut self) -> bool {
        self.inner.starving()
    }

    fn recall(&mut self) {
        self.inner.recall();
    }

    fn heeds_writes(&self) -> bool {
        true
    }

    fn written(&mut self, touches: &mut Vec<crate::Touch>) {
        self.touches.extend(touches.drain(..));
    }
}

fn heard<S: Source>(stage: &Stage, source: S, workers: usize) -> (BlockOutput, crate::Report, HashSet<crate::Touch>) {
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.gas_limit = 1 << 40;
    input.senders = Senders::Known(stage.senders.as_slice());
    let source = RefCell::new(Heeding { inner: source, touches: HashSet::default() });
    let parked = Parked::new();
    crate::Serve::keep_habit(&mut crate::Server { parked: &parked, source: &source }, crate::Habit { wait: 64, ..crate::Habit::new() });
    let (output, report) = execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &NoNatives, &SharedNatives { natives: &NoNatives }, &input, workers, 0).map_err(|error| error.transaction_index).unwrap();
    (output, report, source.into_inner().touches)
}

fn silent(output: &BlockOutput, touches: &HashSet<crate::Touch>, address: &Address) -> usize {
    let account = output.state.accounts.iter().find(|account| account.address == *address).unwrap();
    let key = keccak::keccak256(address);
    assert!(account.storage.iter().count() > 0);
    account.storage.iter().filter(|(slot, _)| !touches.contains(&(key, Some(keccak::keccak256(&slot.to_be_bytes()))))).count()
}

const COUNT_THEN_WRITE_CALLERS_SLOT: [u8; 16] = [0x61, 0x20, 0x00, 0x5b, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x03, 0x57, 0x33, 0x33, 0x55, 0x00];
const HISTORY: Address = [0x00, 0x00, 0xf9, 0x08, 0x27, 0xf1, 0xc5, 0x3a, 0x10, 0xcb, 0x7a, 0x02, 0x33, 0x5b, 0x17, 0x53, 0x20, 0x00, 0x29, 0x35];

#[test]
fn a_source_that_heeds_writes_hears_of_what_workers_and_the_block_itself_write() {
    let target: Address = [0xd1; 20];
    for workers in [1usize, 4] {
        let mut stage = stage(&[(target, COUNT_THEN_WRITE_CALLERS_SLOT.to_vec(), Vec::new())], &[]);
        let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
        for index in 0..60u8 {
            let sender: Address = [0x20 + index; 20];
            stage.state.accounts.insert(sender, Some(AccountInfo { balance: U256::from_u64(1_000_000_000_000_000_000), nonce: 0, code_hash: KECCAK_EMPTY }));
            stage.state.storage.insert((target, U256::from_be_slice(&sender).0), U256::ZERO);
            stage.raws.push(call_tx(0, max_fee, &target, U256::ZERO, 4_000_000, &[]));
            stage.senders.push(sender);
        }
        let (output, report, touches) = heard(&stage, JitterSource::new(&stage.state, 7), workers);
        assert_eq!(report.fallbacks, 0);
        assert_eq!(silent(&output, &touches, &target), 0);
        assert_eq!(silent(&output, &touches, &HISTORY), 0);
        assert!(stage.senders[1..].iter().all(|sender| touches.contains(&(keccak::keccak256(sender), None))));
    }
}

#[test]
fn a_source_that_heeds_writes_hears_of_a_transfer_before_a_slower_transaction_ends() {
    let target: Address = [0xd1; 20];
    let mut stage = stage(&[(target, COUNT_THEN_WRITE_CALLERS_SLOT.to_vec(), Vec::new())], &[]);
    let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
    for (from, to, gas) in [([0x21; 20], [0x22; 20], 21_000), ([0x23; 20], target, 4_000_000)] {
        stage.state.accounts.insert(from, Some(AccountInfo { balance: U256::from_u64(1_000_000_000_000_000_000), nonce: 0, code_hash: KECCAK_EMPTY }));
        stage.state.accounts.entry(to).or_insert(None);
        stage.raws.push(call_tx(0, max_fee, &to, U256::ZERO, gas, &[]));
        stage.senders.push(from);
    }
    let source = LaggingSource { state: &stage.state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 };
    let (_, report, touches) = heard(&stage, source, 2);
    assert!(report.fallbacks == 0 && report.led > 0);
    assert!(touches.contains(&(keccak::keccak256(&[0x21; 20]), None)));
}

#[test]
fn a_reader_releases_the_lens_between_blocks_and_bypasses_cells_on_hits() {
    let parked = Parked::new();
    let mut wait = crate::state::Wait::patient();
    let address = [0; 20];
    let slot = U256::ZERO;
    let state = shared_state(&BLOCKS[0]);
    for nonce in [1, 2] {
        let mut changed = shared_state(&BLOCKS[0]);
        let info = AccountInfo { nonce, ..AccountInfo::empty() };
        let value = U256::from_u64(nonce);
        changed.accounts.insert(address, Some(info));
        changed.storage.insert((address, slot.0), value);
        let lens = Arc::new(PartialLens { state: changed, salt: 1, answers: AtomicU64::new(0) });
        let source = RefCell::new(LendingSource { inner: JitterSource::new(&state, nonce), lens, lent: false, loans: 0, hunger: 0 });
        parked.clear();
        parked.serve(&source, 0, &mut |_| {
            assert_eq!(parked.account_within(&address, &mut wait), Some(Some(info)));
            assert_eq!(parked.storage_within(&address, &slot, &mut wait), Some(value));
            false
        });
        assert_eq!(parked.stats().reads, 0);
        assert_eq!(source.borrow().lens.answers.load(Ordering::Relaxed), 2);
    }
}

#[test]
fn workers_reading_through_a_lens_leave_mainnet_blocks_at_node_receipts_and_state() {
    let mut answers = 0u64;
    let mut loans = 0u64;
    for ahead in [false, true] {
        let parked = Parked::new();
        parked.set_ahead(ahead);
        for (index, vector) in BLOCKS.iter().enumerate() {
            for (workers, probes) in [(1usize, 0u32), (4, 0), (16, 0), (8, 3)] {
                let raws = raw_transactions(vector);
                let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
                let input = block_input(vector, transactions.as_slice());
                let state = shared_state(vector);
                let natives = NoNatives;
                let lanes = SharedNatives { natives: &natives };
                let lens = Arc::new(PartialLens { state: shared_state(vector), salt: (index * 16 + workers) as u8, answers: AtomicU64::new(0) });
                let source = RefCell::new(LendingSource { inner: JitterSource::new(&state, 31 + workers as u64), lens, lent: false, loans: 0, hunger: 0 });
                parked.clear();
                let (output, report) =
                    match execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &input, workers, probes) {
                        Ok(done) => done,
                        Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
                    };
                assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
                assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
                let mut db = prestate(vector);
                db.apply(&output.state);
                assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
                assert_eq!(report.fallbacks, 0);
                let source = source.into_inner();
                assert!(!source.lent && Arc::strong_count(&source.lens) == 1);
                answers += source.lens.answers.load(Ordering::Relaxed);
                loans += source.loans;
            }
        }
    }
    assert!(answers > 1_000 && loans > 50, "answers {answers} loans {loans}");
}

struct QueuedSource<'a> {
    state: &'a VectorState,
    tokens: HashMap<Address, u64>,
    inflight: VecDeque<Address>,
    held: HashSet<Address>,
    landed: Vec<u64>,
    fetches: u64,
}

impl<'a> Source for QueuedSource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.fetches += 1;
        if self.held.contains(address) {
            return Fetch::Ready(self.state.account(address));
        }
        let next = self.tokens.len() as u64 + 1;
        self.tokens.insert(*address, next);
        self.inflight.push_back(*address);
        Fetch::Pending(next)
    }

    fn storage(&mut self, _address: &Address, _slot: &U256) -> Fetch<Option<U256>> {
        Fetch::Ready(None)
    }

    fn code(&mut self, _code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        Fetch::Ready(None)
    }

    fn block_hash(&mut self, _number: u64) -> Option<B256> {
        None
    }

    fn progress(&mut self, _wait: bool) -> bool {
        match self.inflight.pop_front() {
            Some(address) => {
                self.landed.push(self.tokens[&address]);
                self.held.insert(address);
                true
            }
            None => false,
        }
    }

    fn landed(&mut self, tokens: &mut Vec<u64>) -> bool {
        tokens.append(&mut self.landed);
        true
    }
}

fn state_of(vector: &BlockVector, address: &Address) -> Option<Option<AccountInfo>> {
    shared_state(vector).account(address)
}

struct BlankLens;

impl Lens for BlankLens {
    fn account(&self, _stripe: usize, _address: &Address) -> Sight<Option<AccountInfo>> {
        Sight::Away
    }

    fn storage(&self, _stripe: usize, _address: &Address, _slot: &U256) -> Sight<U256> {
        Sight::Away
    }
}

struct OnePageSource<'a> {
    state: &'a VectorState,
    held: Option<Vec<u8>>,
    loading: Option<(Vec<u8>, u64)>,
    spare: bool,
    lent: bool,
    reads: u64,
    fetches: u64,
    polls: u64,
    landed: Vec<u64>,
}

impl<'a> OnePageSource<'a> {
    fn ask(&mut self, key: Vec<u8>) -> Option<u64> {
        self.fetches += 1;
        if self.held.as_ref() == Some(&key) || self.polls > 300_000 {
            return None;
        }
        if let Some((loading, token)) = &self.loading {
            return Some(if *loading == key { *token } else { 0 });
        }
        if !self.lent {
            self.evict();
        }
        if !self.spare {
            return Some(0);
        }
        self.spare = false;
        self.reads += 1;
        self.loading = Some((key, self.reads));
        Some(self.reads)
    }

    fn evict(&mut self) {
        self.held = None;
        self.spare = self.loading.is_none();
    }
}

impl<'a> Source for OnePageSource<'a> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        match self.ask(account_key(address)) {
            None => Fetch::Ready(self.state.account(address)),
            Some(token) => Fetch::Pending(token),
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        match self.ask(slot_key(address, slot)) {
            None => Fetch::Ready(self.state.storage(address, slot)),
            Some(token) => Fetch::Pending(token),
        }
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        match self.ask(code_key(code_hash)) {
            None => Fetch::Ready(self.state.code(code_hash)),
            Some(token) => Fetch::Pending(token),
        }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.state.block_hash(number)
    }

    fn progress(&mut self, _wait: bool) -> bool {
        self.polls += 1;
        match self.loading.take() {
            Some((key, token)) => {
                self.held = Some(key);
                self.landed.push(token);
                true
            }
            None => false,
        }
    }

    fn landed(&mut self, tokens: &mut Vec<u64>) -> bool {
        if self.fetches % 3 == 0 {
            self.landed.clear();
            return false;
        }
        tokens.append(&mut self.landed);
        true
    }

    fn lend(&mut self) -> Option<Arc<dyn Lens>> {
        self.evict();
        self.lent = true;
        Some(Arc::new(BlankLens))
    }

    fn starving(&mut self) -> bool {
        self.lent && !self.spare
    }

    fn recall(&mut self) {
        self.lent = false;
    }
}

#[test]
fn a_source_with_room_for_one_page_answers_every_read() {
    for vector in BLOCKS.iter() {
        for workers in [1usize, 8] {
            let raws = raw_transactions(vector);
            let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
            let input = block_input(vector, transactions.as_slice());
            let state = shared_state(vector);
            let natives = NoNatives;
            let lanes = SharedNatives { natives: &natives };
            let parked = Parked::new();
            let source = RefCell::new(OnePageSource { state: &state, held: None, loading: None, spare: true, lent: false, reads: 0, fetches: 0, polls: 0, landed: Vec::new() });
            let output = match execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &natives, &lanes, &input, workers, 0) {
                Ok((output, _)) => output,
                Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
            };
            assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
            let source = source.into_inner();
            assert!(source.polls <= 300_000, "stuck after {} reads", source.reads);
            assert!(source.reads > 20);
        }
    }
}

#[test]
fn a_landing_revisits_only_the_reads_it_answers() {
    let vector = &BLOCKS[0];
    let state = shared_state(vector);
    let mut addresses: Vec<Address> = Vec::new();
    for (address, _) in state.accounts.iter().take(64) {
        addresses.push(*address);
    }
    let count = addresses.len() as u64;
    assert!(count > 40);
    let parked = Parked::new();
    let source = RefCell::new(QueuedSource { state: &state, tokens: HashMap::default(), inflight: VecDeque::new(), held: HashSet::default(), landed: Vec::new(), fetches: 0 });
    std::thread::scope(|scope| {
        for address in addresses.iter() {
            let parked = &parked;
            scope.spawn(move || {
                assert_eq!(StateReader::account(parked, address), state_of(vector, address));
                parked.leave();
            });
        }
        parked.serve(&source, count as u32, &mut |_| false);
    });
    let source = source.into_inner();
    assert_eq!(source.held.len() as u64, count);
    assert_eq!(source.fetches, 2 * count);
}

struct Stage {
    state: VectorState,
    db: InMemoryDb,
    raws: Vec<Vec<u8>>,
    senders: Vec<Address>,
}

fn stage(contracts: &[(Address, Vec<u8>, Vec<(u64, u64)>)], calls: &[Address]) -> Stage {
    let vector = &BLOCKS[0];
    let deposit = raw_transactions(vector).remove(0);
    let mut state = shared_state(vector);
    let mut db = prestate(vector);
    let ether = U256::from_u64(1_000_000_000_000_000_000);
    for (address, code, storage) in contracts.iter() {
        let code_hash = db.set_code(address, code.as_slice());
        db.set_account(address, U256::from_u64(5000), 1);
        state.codes.insert(code_hash, code.clone());
        state.accounts.insert(*address, Some(AccountInfo { balance: U256::from_u64(5000), nonce: 1, code_hash }));
        for (slot, value) in storage.iter() {
            state.storage.insert((*address, U256::from_u64(*slot).0), U256::from_u64(*value));
            db.set_storage(address, U256::from_u64(*slot), U256::from_u64(*value));
        }
    }
    let first = match types::decode(deposit.as_slice()) {
        Ok(first) => first.from,
        Err(_) => panic!("deposit does not decode"),
    };
    let max_fee = word(vector.base_fee).add(word(vector.base_fee));
    let mut raws: Vec<Vec<u8>> = vec![deposit];
    let mut senders: Vec<Address> = vec![first];
    for (index, to) in calls.iter().enumerate() {
        let sender: Address = [0x61 + index as u8; 20];
        state.accounts.insert(sender, Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
        db.set_account(&sender, ether, 0);
        raws.push(call_tx(0, max_fee, to, U256::from_u64(3), 400_000, &[]));
        senders.push(sender);
    }
    Stage { state, db, raws, senders }
}

fn serial_output(stage: &Stage) -> BlockOutput {
    let vector = &BLOCKS[0];
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(stage.senders.as_slice());
    let l1_info = match types::decode(transactions[0]) {
        Ok(first) => l1fee::parse_l1_info(first.input()).ok(),
        Err(_) => None,
    };
    let natives = NoNatives;
    let mut serial =
        match executor::BlockExecutor::new(&chainspec::BASE_MAINNET, crate::ReaderDb::new(&stage.state), &natives, &input, l1_info) {
            Ok(executor) => executor,
            Err(_) => panic!("unsupported fork"),
        };
    let mut position: usize = 0;
    while position < transactions.len() {
        assert_eq!(serial.execute(transactions[position], Some(&stage.senders[position])), Ok(()));
        position += 1;
    }
    serial.finish().0
}

fn play_ahead(stage: &Stage, parked: &Parked, source: &RefCell<JitterSource<'_>>, workers: usize) -> BlockOutput {
    let vector = &BLOCKS[0];
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(stage.senders.as_slice());
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    match execute_block_served(&chainspec::BASE_MAINNET, parked, source, &natives, &lanes, &input, workers, 0) {
        Ok((output, report)) => {
            assert_eq!(report.fallbacks, 0);
            assert_eq!(report.tainted, 0);
            output
        }
        Err(error) => panic!("block failed at {}: {:?}", error.transaction_index, error.error),
    }
}

fn calls_each(target: &Address, words: impl Iterator<Item = u8>) -> Vec<u8> {
    let mut code: Vec<u8> = Vec::new();
    for word in words {
        code.extend_from_slice(&[0x60, word, 0x5f, 0x52, 0x5f, 0x5f, 0x60, 0x20, 0x5f, 0x5f, 0x73]);
        code.extend_from_slice(target);
        code.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    }
    code.push(0x00);
    code
}

fn play_scouted<S: Source>(stage: &Stage, source: S, scouts: bool) -> (S, crate::Report) {
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(stage.senders.as_slice());
    let lanes = SharedNatives { natives: &NoNatives };
    let parked = Parked::new();
    parked.set_ahead(true);
    parked.set_scouts(scouts);
    let source = RefCell::new(source);
    let (output, report) = match execute_block_served(&chainspec::BASE_MAINNET, &parked, &source, &NoNatives, &lanes, &input, 8, 0) {
        Ok(done) => done,
        Err(error) => panic!("block failed at {}: {:?}", error.transaction_index, error.error),
    };
    assert_eq!(output.receipts_root, serial_output(stage).receipts_root);
    assert_eq!((report.fallbacks, report.tainted, report.rounds), (0, 0, 0));
    (source.into_inner(), report)
}

#[test]
fn idle_workers_run_the_calls_still_to_come_and_the_transaction_waits_for_fewer_reads() {
    let (batch, chain, idle): (Address, Address, Address) = ([0xe3; 20], [0xe4; 20], [0xe5; 20]);
    let links = (0..8u64).flat_map(|call| (0..6u64).map(move |link| (call + 20 * link, call + 20 * (link + 1)))).collect();
    let code = vec![0x5f, 0x35, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x50, 0x00];
    let stage = stage(&[(batch, calls_each(&chain, 0..8), Vec::new()), (chain, code, links), (idle, vec![0x00], Vec::new())], &[idle, idle, idle, idle, idle, idle, idle, batch]);
    let slow = || SlowSource { inner: LaggingSource { state: &stage.state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 } };
    let helped = (0..60).any(|_| {
        let (_, alone) = play_scouted(&stage, slow(), false);
        assert_eq!(alone.scouts, crate::ScoutStats::NONE);
        let (_, report) = play_scouted(&stage, slow(), true);
        assert!(report.scouts.posted <= 7);
        alone.longest_stops >= 16 && report.scouts.run >= 5 && report.longest_stops <= alone.longest_stops * 2 / 3
    });
    assert!(helped);
}

#[test]
fn a_call_that_fails_alone_is_run_again_after_the_calls_before_it() {
    let (batch, vault, idle): (Address, Address, Address) = ([0xe3; 20], [0xe4; 20], [0xe5; 20]);
    let links = (0..6u64).flat_map(|call| (0..6u64).map(move |link| (call + 20 * link, call + 20 * (link + 1)))).collect();
    let code = vec![
        0x5f, 0x35, 0x80, 0x60, 0x80, 0x16, 0x60, 0x1d, 0x57, 0x80, 0x60, 0x80, 0x01, 0x54, 0x60, 0x14, 0x57, 0x5f, 0x5f, 0xfd,
        0x5b, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x50, 0x00, 0x5b, 0x60, 0x01, 0x90, 0x55, 0x00,
    ];
    let allowed_then_spent = (0..6u8).flat_map(|call| [0x80 + call, call]);
    let stage = stage(&[(batch, calls_each(&vault, allowed_then_spent), Vec::new()), (vault, code, links), (idle, vec![0x00], Vec::new())], &[idle, idle, idle, idle, idle, idle, idle, batch]);
    let slow = || SlowSource { inner: LaggingSource { state: &stage.state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 } };
    let helped = (0..60).any(|_| {
        let (_, alone) = play_scouted(&stage, slow(), false);
        let (_, report) = play_scouted(&stage, slow(), true);
        assert!(report.scouts.mended <= report.scouts.again && report.scouts.again <= 2 * report.scouts.posted, "{:?}", report.scouts);
        alone.longest_stops >= 18 && report.scouts.mended >= 4 && report.longest_stops <= alone.longest_stops * 2 / 3
    });
    assert!(helped);
}

#[test]
fn a_scout_waiting_for_a_read_that_never_lands_is_called_back_when_its_transaction_ends() {
    let (batch, gate, idle): (Address, Address, Address) = ([0xe3; 20], [0xe4; 20], [0xe5; 20]);
    let code = vec![0x5f, 0x35, 0x60, 0x10, 0x57, 0x60, 0x01, 0x54, 0x54, 0x54, 0x50, 0x60, 0x01, 0x5f, 0x55, 0x00, 0x5b, 0x5f, 0x54, 0x60, 0x1a, 0x57, 0x60, 0x63, 0x54, 0x50, 0x5b, 0x00];
    let stage = stage(&[(batch, calls_each(&gate, 0..2), Vec::new()), (gate, code, vec![(1, 2), (2, 3), (3, 4)]), (idle, vec![0x00], Vec::new())], &[idle, idle, idle, idle, idle, idle, idle, batch]);
    let lost = slot_key(&gate, &U256::from_u64(99));
    let called_back = (0..40u64).any(|seed| {
        let mut source = JitterSource::new(&stage.state, 7 + seed * 31);
        source.stuck.insert(lost.clone());
        let began = std::time::Instant::now();
        let (source, report) = play_scouted(&stage, source, true);
        report.scouts.run > 0 && source.asked.contains(&lost) && began.elapsed().as_millis() < 500
    });
    assert!(called_back);
}

#[test]
fn reads_that_do_not_need_the_missing_value_are_posted_before_it_lands() {
    let reader: Address = [0xe2; 20];
    let mut code: Vec<u8> = vec![0x5f, 0x54, 0x54, 0x50];
    for slot in 1..=5u8 {
        code.extend_from_slice(&[0x60, slot, 0x54, 0x50]);
    }
    code.push(0x00);
    let storage: Vec<(u64, u64)> = vec![(0, 77), (77, 1), (1, 1), (2, 1), (3, 1), (4, 1), (5, 1)];
    let stage = stage(&[(reader, code, storage)], &[reader]);
    let parked = Parked::new();
    parked.set_ahead(true);
    let source = RefCell::new(JitterSource::new(&stage.state, 99));
    let slot = |number: u64| slot_key(&reader, &U256::from_u64(number));
    source.borrow_mut().held = Some((slot(0), (1..=5).map(slot).collect()));
    let output = play_ahead(&stage, &parked, &source, 2);
    assert_eq!(output.receipts_root, serial_output(&stage).receipts_root);
    let source = source.into_inner();
    let before = match &source.release {
        Some(before) => before,
        None => panic!("the held read landed without the others being asked for"),
    };
    assert!(before.contains(&slot(0)));
    assert!(!before.contains(&slot(77)));
    assert!(source.asked.contains(&slot(77)));
}

#[test]
fn the_code_of_a_contract_a_copy_could_not_enter_is_read_before_the_blocked_read_lands() {
    let caller: Address = [0xe6; 20];
    let callee: Address = [0xe7; 20];
    let mut code: Vec<u8> = vec![0x5f, 0x54, 0x50, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
    code.extend_from_slice(&callee);
    code.extend_from_slice(&[0x5a, 0xf1, 0x00]);
    let inner: Vec<u8> = vec![0x60, 1, 0x54, 0x00];
    let inner_hash = keccak::keccak256(&inner);
    let stage = stage(&[(caller, code, vec![(0, 9)]), (callee, inner, vec![(1, 4)])], &[caller]);
    let parked = Parked::new();
    parked.set_ahead(true);
    let source = RefCell::new(JitterSource::new(&stage.state, 41));
    source.borrow_mut().held = Some((slot_key(&caller, &U256::ZERO), vec![account_key(&callee), code_key(&inner_hash)]));
    let output = play_ahead(&stage, &parked, &source, 2);
    assert_eq!(output.receipts_root, serial_output(&stage).receipts_root);
    assert!(source.into_inner().release.is_some());
}

#[test]
fn what_the_transactions_name_is_read_while_the_first_one_still_waits_for_its_sender() {
    let (plain, proxy, target, one, other): (Address, Address, Address, Address, Address) =
        ([0xd1; 20], [0xd2; 20], [0xd3; 20], [0xd4; 20], [0xd5; 20]);
    let pointer = |to: &Address| {
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(to);
        code
    };
    let (plain_code, target_code) = (vec![0x60, 1, 0x50, 0x00], vec![0x60, 2, 0x50, 0x00]);
    let contracts = [
        (plain, plain_code.clone(), vec![]),
        (proxy, pointer(&target), vec![]),
        (target, target_code.clone(), vec![(6, 1)]),
        (one, pointer(&other), vec![]),
        (other, pointer(&one), vec![]),
    ];
    let mut stage = stage(&contracts, &[plain, proxy, one]);
    let listed = listed_call_tx(1, word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee)), &plain, &target, &U256::from_u64(6));
    stage.raws.push(listed);
    stage.senders.push(stage.senders[1]);
    let mut awaited: Vec<Vec<u8>> = stage.senders[2..4].iter().map(account_key).collect();
    awaited.extend([plain, proxy, target, one, other].iter().map(account_key));
    awaited.push(slot_key(&target, &U256::from_u64(6)));
    let decoded = awaited.clone();
    let codes = [&plain_code, &pointer(&target), &target_code, &pointer(&other), &pointer(&one)].map(|code| code_key(&keccak::keccak256(code)));
    awaited.extend(codes.iter().cloned());
    let serial = serial_output(&stage);
    for seed in 1..20 {
        let parked = Parked::new();
        parked.set_ahead(true);
        let source = RefCell::new(JitterSource::new(&stage.state, seed));
        source.borrow_mut().held = Some((account_key(&stage.senders[1]), awaited.clone()));
        let output = play_ahead(&stage, &parked, &source, 1);
        assert_eq!(output.receipts_root, serial.receipts_root);
        assert!(source.into_inner().release.is_some(), "seed {seed}");
        parked.clear();
        let source = RefCell::new(JitterSource::new(&stage.state, 100 + seed));
        source.borrow_mut().held = Some((account_key(&stage.senders[1]), decoded.clone()));
        let output = play_ahead(&stage, &parked, &source, 1);
        assert_eq!(output.receipts_root, serial.receipts_root);
        let source = source.into_inner();
        assert!(source.release.is_some(), "seed {seed} with every contract decoded");
        assert!(codes.iter().all(|code| !source.asked.contains(code)));
    }
}

#[test]
fn a_wrong_guess_leaves_no_write_log_or_value_behind() {
    let judge: Address = [0xe3; 20];
    let helper: Address = [0xe4; 20];
    let mut wasted: u64 = 0;
    for salt in 1..=24u8 {
        let mut wrong: Vec<u8> = Vec::new();
        wrong.extend_from_slice(&[0x60, 0xde, 0x60, 10, 0x55]);
        wrong.extend_from_slice(&[0x60, 0xad, 0x5f, 0x5d]);
        wrong.extend_from_slice(&[0x60, 0x20, 0x5f, 0xa0]);
        wrong.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0x60, 9, 0x73]);
        wrong.extend_from_slice(&helper);
        wrong.extend_from_slice(&[0x61, 0xff, 0xff, 0xf1, 0x50]);
        wrong.extend_from_slice(&[0x60, 20, 0x54, 0x60, 0x40, 0x52, 0x00]);
        let mut code: Vec<u8> = vec![0x60, salt, 0x50, 0x5f, 0x54, 0x60, 0, 0x57];
        code.extend_from_slice(wrong.as_slice());
        let target = code.len() as u8;
        code[6] = target;
        code.push(0x5b);
        code.extend_from_slice(&[0x60, 10, 0x54, 0x5f, 0x5c, 0x01, 0x60, 0x40, 0x51, 0x01, 0x47, 0x01, 0x60, 11, 0x55]);
        code.extend_from_slice(&[0x60, 0x20, 0x60, 0x40, 0xa0]);
        code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73]);
        code.extend_from_slice(&helper);
        code.extend_from_slice(&[0x5a, 0xf1, 0x60, 12, 0x55, 0x00]);
        let helped: Vec<u8> = vec![0x60, 30, 0x54, 0x60, 1, 0x01, 0x60, 30, 0x55, 0x00];
        let storage: Vec<(u64, u64)> = vec![(0, 1), (10, 4), (11, 0), (12, 0), (20, 6)];
        let stage = stage(&[(judge, code, storage), (helper, helped, vec![(30, 8)])], &[judge, helper, judge]);
        let parked = Parked::new();
        parked.set_ahead(true);
        let source = RefCell::new(JitterSource::new(&stage.state, 1000 + salt as u64));
        source.borrow_mut().held = Some((slot_key(&judge, &U256::ZERO), vec![slot_key(&judge, &U256::from_u64(20))]));
        let output = play_ahead(&stage, &parked, &source, 2);
        let expected = serial_output(&stage);
        assert_eq!(output.receipts_root, expected.receipts_root);
        assert_eq!(output.gas_used, expected.gas_used);
        let mut db = stage.db;
        db.apply(&output.state);
        assert_eq!(db.storage_value(&judge, U256::from_u64(10)), U256::from_u64(4));
        assert_eq!(db.storage_value(&judge, U256::from_u64(12)), U256::ONE);
        assert_eq!(db.storage_value(&helper, U256::from_u64(30)), U256::from_u64(11));
        for read in output.receipts.iter() {
            assert!(read.logs.len() <= 1);
        }
        assert!(source.borrow().release.is_some(), "the copy never took the wrong side");
        wasted += parked.ahead_stats().posted - parked.ahead_stats().used;
    }
    assert!(wasted >= 24, "{wasted}");
}

fn forked(wrong: &[u8], right: &[u8]) -> Vec<u8> {
    let mut code: Vec<u8> = vec![0x5f, 0x54, 0x61, 0, 0, 0x57];
    code.extend_from_slice(wrong);
    code.push(0x00);
    let target = code.len();
    code[3] = (target >> 8) as u8;
    code[4] = target as u8;
    code.push(0x5b);
    code.extend_from_slice(right);
    code.push(0x00);
    code
}

#[test]
fn a_read_a_copy_abandoned_in_one_block_still_lands_in_the_next() {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let judge: Address = [0xe5; 20];
        let code = forked(&[0x60, 20, 0x54, 0x60, 21, 0x55], &[]);
        let parked = Parked::new();
        parked.set_ahead(true);
        let slot = |number: u64| slot_key(&judge, &U256::from_u64(number));
        let first = stage(&[(judge, code.clone(), vec![(0, 1), (20, 6), (21, 0)])], &[judge]);
        let source = RefCell::new(JitterSource::new(&first.state, 5));
        source.borrow_mut().held = Some((slot(0), vec![slot(20)]));
        source.borrow_mut().stuck.insert(slot(20));
        let output = play_ahead(&first, &parked, &source, 2);
        assert_eq!(output.receipts_root, serial_output(&first).receipts_root);
        assert!(source.borrow().release.is_some());
        parked.clear();
        let second = stage(&[(judge, code, vec![(0, 0), (20, 6), (21, 0)])], &[judge]);
        let source = RefCell::new(JitterSource::new(&second.state, 6));
        let output = play_ahead(&second, &parked, &source, 2);
        assert_eq!(output.receipts_root, serial_output(&second).receipts_root);
        let mut db = second.db;
        db.apply(&output.state);
        done.send(db.storage_value(&judge, U256::from_u64(21))).unwrap();
    });
    assert_eq!(finished.recv_timeout(std::time::Duration::from_secs(60)), Ok(U256::from_u64(6)));
}

#[test]
fn what_a_block_of_deposits_asked_for_still_lands_in_the_next() {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let deposits = stage(&[], &[]);
        let called = types::decode(deposits.raws[0].as_slice()).ok().and_then(|deposit| deposit.to).unwrap();
        let reader: Address = [0xe7; 20];
        let mut code: Vec<u8> = vec![0x73];
        code.extend_from_slice(&called);
        code.extend_from_slice(&[0x31, 0x5f, 0x55, 0x00]);
        let calls = stage(&[(reader, code, Vec::new())], &[reader]);
        let (first, second) = (serial_output(&deposits), serial_output(&calls));
        for seed in 1..20 {
            let parked = Parked::new();
            parked.set_ahead(true);
            let source = RefCell::new(JitterSource::new(&deposits.state, seed));
            assert_eq!(play_ahead(&deposits, &parked, &source, 1).receipts_root, first.receipts_root);
            parked.clear();
            let source = RefCell::new(JitterSource::new(&calls.state, 100 + seed));
            assert_eq!(play_ahead(&calls, &parked, &source, 1).receipts_root, second.receipts_root);
            assert_eq!(parked.stats().repeats, 0);
        }
        done.send(()).unwrap();
    });
    assert_eq!(finished.recv_timeout(std::time::Duration::from_secs(20)), Ok(()));
}

struct Forgetful<'a> {
    state: &'a VectorState,
    asked: u32,
}

impl Source for Forgetful<'_> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.asked += 1;
        if self.asked == 1 { Fetch::Pending(7) } else { Fetch::Ready(self.state.account(address)) }
    }

    fn storage(&mut self, _address: &Address, _slot: &U256) -> Fetch<Option<U256>> {
        Fetch::Ready(None)
    }

    fn code(&mut self, _code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        Fetch::Ready(None)
    }

    fn block_hash(&mut self, _number: u64) -> Option<B256> {
        None
    }

    fn progress(&mut self, _wait: bool) -> bool {
        false
    }
}

#[test]
fn a_reader_that_gets_no_answer_asks_again() {
    let state = shared_state(&BLOCKS[0]);
    let address = *state.accounts.keys().next().unwrap();
    let parked = Parked::new();
    let source = RefCell::new(Forgetful { state: &state, asked: 0 });
    std::thread::scope(|scope| {
        scope.spawn(|| {
            assert_eq!(StateReader::account(&parked, &address), state.account(&address));
            parked.leave();
        });
        parked.serve(&source, 1, &mut |_| false);
    });
    assert!(source.borrow().asked >= 2 && parked.stats().repeats >= 1);
}

fn longest_streak(judge: Address, read: &[u8], right: &[u8], calls: &[Address], watched: Vec<u8>) -> u64 {
    let mut wrong: Vec<u8> = Vec::new();
    for number in 100..250u8 {
        wrong.extend_from_slice(&[0x60, number, 0x54, 0x50]);
    }
    wrong.extend_from_slice(read);
    let code = forked(wrong.as_slice(), right);
    let stage = stage(&[(judge, code, vec![(0, 1), (1, 9), (2, 0)])], calls);
    let parked = Parked::new();
    parked.set_ahead(true);
    let slot = |number: u64| slot_key(&judge, &U256::from_u64(number));
    let mut jitter = JitterSource::new(&stage.state, 7);
    let mut awaited: Vec<Vec<u8>> = (100..250).map(slot).collect();
    awaited.push(watched.clone());
    jitter.held = Some((slot(0), awaited));
    jitter.stuck.extend((100..250).map(slot));
    jitter.watched = Some(Streak::new(watched));
    let source = RefCell::new(jitter);
    let output = play_ahead(&stage, &parked, &source, 1);
    assert_eq!(output.receipts_root, serial_output(&stage).receipts_root);
    let source = source.into_inner();
    assert!((100..250).all(|number| source.asked.contains(&slot(number))));
    source.watched.unwrap().length
}

#[test]
fn a_hinted_slot_is_polled_every_round_once_the_transaction_waits_on_it() {
    let judge: Address = [0xe6; 20];
    let watched = slot_key(&judge, &U256::ONE);
    let length = longest_streak(judge, &[0x60, 1, 0x54, 0x50], &[0x60, 1, 0x54, 0x60, 2, 0x55], &[judge], watched);
    assert!(length >= 40, "{length}");
}

#[test]
fn a_hinted_sender_is_polled_every_round_once_its_transaction_waits_on_it() {
    let judge: Address = [0xe7; 20];
    let sender: Address = [0x62; 20];
    let mut read: Vec<u8> = vec![0x73];
    read.extend_from_slice(&sender);
    read.extend_from_slice(&[0x31, 0x50]);
    let length = longest_streak(judge, read.as_slice(), &[], &[judge, judge], account_key(&sender));
    assert!(length >= 40, "{length}");
}

fn stamped_commits(alter: fn(&mut executor::BlockContext)) -> Vec<bool> {
    let vector = &BLOCKS[0];
    let deposit = raw_transactions(vector).remove(0);
    let mut state = shared_state(vector);
    let ether = U256::from_u64(1_000_000_000_000_000_000);
    let clock: Address = [0xe7; 20];
    let sink: Address = [0xe8; 20];
    let code: Vec<u8> = vec![0x42, 0x5f, 0x55, 0x00];
    let code_hash = keccak::keccak256(code.as_slice());
    state.codes.insert(code_hash, code);
    state.accounts.insert(clock, Some(AccountInfo { balance: U256::ZERO, nonce: 1, code_hash }));
    state.storage.insert((clock, U256::ZERO.0), U256::ZERO);
    state.accounts.insert(sink, None);
    let senders: [Address; 3] = [
        match types::decode(deposit.as_slice()) {
            Ok(first) => first.from,
            Err(_) => panic!("deposit does not decode"),
        },
        [0x70; 20],
        [0x71; 20],
    ];
    state.accounts.insert(senders[1], Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
    state.accounts.insert(senders[2], Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
    let max_fee = word(vector.base_fee).add(word(vector.base_fee));
    let raws: Vec<Vec<u8>> =
        vec![deposit, call_tx(0, max_fee, &clock, U256::ZERO, 100000, &[]), transfer_tx(0, max_fee, &sink, U256::from_u64(1), 21000)];
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(&senders);
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let l1_info = match types::decode(transactions[0]) {
        Ok(first) => l1fee::parse_l1_info(first.input()).ok(),
        Err(_) => None,
    };
    let mut executor = match executor::BlockExecutor::new(&chainspec::BASE_MAINNET, crate::ReaderDb::new(&state), &natives, &input, l1_info) {
        Ok(executor) => executor,
        Err(_) => panic!("unsupported fork"),
    };
    assert_eq!(executor.execute(transactions[0], Some(&senders[0])), Ok(()));
    let mut guessed = executor.context().clone();
    alter(&mut guessed);
    let mut committed: Vec<bool> = Vec::new();
    for position in 1..3 {
        let (mut speculations, _) =
            crate::speculate_all(&guessed, &state, &lanes, &[], &[], &transactions[position..position + 1], Some(&senders[position..position + 1]), 1);
        committed.push(match speculations.remove(0) {
            Some(speculation) => executor.commit(speculation),
            None => false,
        });
    }
    committed
}

#[test]
fn speculations_commit_only_when_the_block_context_they_depended_on_holds() {
    assert_eq!(stamped_commits(|_| {}), vec![true, true]);
    assert_eq!(stamped_commits(|context| context.block.timestamp += 2), vec![false, true]);
    assert_eq!(stamped_commits(|context| context.block.number += 1), vec![true, true]);
    assert_eq!(stamped_commits(|context| context.block.prevrandao[0] ^= 1), vec![true, true]);
    assert_eq!(stamped_commits(|context| context.block.basefee = context.block.basefee.add(U256::from_u64(1))), vec![false, false]);
    assert_eq!(stamped_commits(|context| context.block.coinbase[0] ^= 1), vec![false, false]);
    assert_eq!(
        stamped_commits(|context| match &mut context.l1_info {
            Some(info) => info.base_fee_scalar += 1,
            None => panic!("no l1 info"),
        }),
        vec![false, false]
    );
}

fn commit_credit_block(block: &CreditBlock, input: &BlockInput<'_>, speculations: Vec<Option<executor::Speculation>>) -> Vec<bool> {
    let natives = NoNatives;
    let mut executor = credit_executor(block, input, &natives);
    assert_eq!(executor.execute(block.raws[0].as_slice(), Some(&block.senders[0])), Ok(()));
    speculations
        .into_iter()
        .map(|speculation| match speculation {
            Some(speculation) => executor.commit(speculation),
            None => false,
        })
        .collect()
}

#[test]
fn known_speculations_stand_in_for_execution_and_later_transactions_read_through_their_credits() {
    let block = credit_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let context = credit_executor(&block, &input, &natives).context().clone();
    let batch = |known: Vec<Option<executor::Speculation>>| {
        crate::speculate_served::<_, _, crate::Unserved>(&context, &block.state, &lanes, &[], &[], &transactions[1..], Some(&block.senders[1..]), known, 0, 4, None, None)
    };
    let (full, _) = batch(Vec::new());
    assert_eq!(commit_credit_block(&block, &input, full.clone()), vec![true; 10]);

    let (topped, report) = batch(full[..9].to_vec());
    assert_eq!(report.executions, 1);
    assert_eq!(commit_credit_block(&block, &input, topped), vec![true; 10]);

    let (mut alone, _) = crate::speculate_all(&context, &block.state, &lanes, &[], &[], &transactions[10..], Some(&block.senders[10..]), 1);
    assert_eq!(commit_credit_block(&block, &input, (0..9).map(|_| None).chain(alone.clone()).collect())[9], false);
    let mut known: Vec<Option<executor::Speculation>> = full[..9].to_vec();
    known.push(alone.remove(0));
    let (refreshed, report) = batch(known);
    assert_eq!(report.executions, 1);
    assert_eq!(report.aborts, 1);
    assert_eq!(commit_credit_block(&block, &input, refreshed), vec![true; 10]);
}

#[test]
fn a_passed_deadline_stops_new_executions_and_returns_only_executed_speculations() {
    let block = credit_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let context = credit_executor(&block, &input, &natives).context().clone();
    let batch = |known: Vec<Option<executor::Speculation>>, deadline: u64| {
        crate::speculate_served::<_, _, crate::Unserved>(&context, &block.state, &lanes, &[], &[], &transactions[1..], Some(&block.senders[1..]), known, deadline, 4, None, None)
    };
    let (full, _) = batch(Vec::new(), 0);
    let (halted, report) = batch(full[..5].to_vec(), 1);
    assert_eq!(report.executions, 0);
    assert_eq!(halted.iter().map(|speculation| speculation.is_some()).collect::<Vec<bool>>(), vec![true, true, true, true, true, false, false, false, false, false]);
    let (resumed, report) = batch(halted, 0);
    assert!(report.executions >= 5 && report.executions < 10);
    assert_eq!(commit_credit_block(&block, &input, resumed), vec![true; 10]);
}

struct Patient<'a> {
    state: &'a VectorState,
    asked: AtomicU64,
}

impl StateReader for Patient<'_> {
    fn expired(&self) -> bool {
        self.asked.fetch_add(1, Ordering::AcqRel) >= 4
    }

    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.state.account(address)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.state.storage(address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.state.code(code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.state.block_hash(number)
    }
}

#[test]
fn a_reader_that_expires_during_the_batch_stops_new_executions() {
    let block = credit_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let context = credit_executor(&block, &input, &natives).context().clone();
    let patient = Patient { state: &block.state, asked: AtomicU64::new(0) };
    let (speculations, report) = crate::speculate_all(&context, &patient, &lanes, &[], &[], &transactions[1..], Some(&block.senders[1..]), 1);
    assert!(report.executions >= 1 && report.executions <= 4);
    assert_eq!(speculations.iter().filter(|speculation| speculation.is_some()).count() as u32, report.executions);
}

struct Beat {
    progressed: Arc<AtomicU64>,
}

impl Source for Beat {
    fn account(&mut self, _address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        Fetch::Ready(None)
    }

    fn storage(&mut self, _address: &Address, _slot: &U256) -> Fetch<Option<U256>> {
        Fetch::Ready(None)
    }

    fn code(&mut self, _code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        Fetch::Ready(None)
    }

    fn block_hash(&mut self, _number: u64) -> Option<B256> {
        None
    }

    fn progress(&mut self, _wait: bool) -> bool {
        let _ = self.progressed.fetch_add(1, Ordering::AcqRel);
        false
    }
}

#[test]
fn a_nudge_makes_a_sleeping_server_look_again() {
    let parked = Parked::new();
    let progressed = Arc::new(AtomicU64::new(0));
    let source = RefCell::new(Beat { progressed: progressed.clone() });
    std::thread::scope(|scope| {
        let parked = &parked;
        scope.spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let before = progressed.load(Ordering::Acquire);
            parked.nudge();
            let began = sys::time::monotonic_nanos();
            while progressed.load(Ordering::Acquire) == before && sys::time::monotonic_nanos() - began < 5_000_000_000 {
                std::thread::yield_now();
            }
            let after = progressed.load(Ordering::Acquire);
            parked.leave();
            assert!(after > before);
        });
        parked.serve(&source, 1, &mut |_| false);
    });
}

#[test]
fn parked_reads_give_up_at_the_cutoff_and_find_the_value_once_it_lands() {
    let parked = Parked::new();
    let address: Address = [0x5c; 20];
    let info = AccountInfo { balance: U256::from_u64(7), nonce: 3, code_hash: KECCAK_EMPTY };
    let began = sys::time::monotonic_nanos();
    parked.set_cutoff(began + 2_000_000);
    let (seen, finished) = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| (parked.account(&address), sys::time::monotonic_nanos()));
        std::thread::sleep(std::time::Duration::from_millis(300));
        parked.put_account(&address, Some(info));
        parked.wake();
        match waiting.join() {
            Ok(done) => done,
            Err(_) => panic!("reader panicked"),
        }
    });
    assert_eq!(seen, None);
    assert!(finished - began < 250_000_000);
    assert_eq!(parked.account(&address), Some(Some(info)));
    parked.set_cutoff(0);
    assert_eq!(parked.account(&address), Some(Some(info)));
}

#[test]
fn chunked_credits_answer_ranges_like_a_sorted_ledger() {
    let mut state: u64 = 0x9e3779b97f4a7c15;
    let mut next = move |bound: u64| -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    let mut credits = crate::credits::Credits::new();
    let mut model: std::collections::BTreeMap<u32, (u32, U256, bool)> = std::collections::BTreeMap::new();
    let mut promoted_queries = 0u32;
    let mut operation = 0u32;
    while operation < 20000 {
        let tx = next(700) as u32;
        let round = next(3) as u32;
        match next(8) {
            0 => {
                credits.mark(tx);
                if let Some(entry) = model.get_mut(&tx) {
                    entry.2 = true;
                }
            }
            1 => {
                let stale = model.get(&tx).is_some_and(|entry| entry.0 != round);
                assert!(credits.sweep(tx, round) == stale);
                if stale {
                    model.remove(&tx);
                }
            }
            2 | 3 => {
                let from = next(720) as u32;
                let to = from + next(720 - from as u64 + 1) as u32;
                let found = credits.range(from, to);
                let mut sum = U256::ZERO;
                let mut any = false;
                let mut estimate: Option<u32> = None;
                for (at, entry) in model.range(from..to) {
                    sum = sum.add(entry.1);
                    any = true;
                    if entry.2 {
                        estimate = Some(*at);
                    }
                }
                assert!(found.sum == sum && found.any == any && found.estimate == estimate, "operation {}", operation);
                if model.len() > 32 {
                    promoted_queries += 1;
                }
            }
            _ => {
                let value = U256::from_u64(next(1 << 40)).shl_bits(next(200) as u32);
                let changed = credits.put(tx, round, value);
                assert!(changed == !model.get(&tx).is_some_and(|entry| entry.1 == value));
                model.insert(tx, (round, value, false));
            }
        }
        operation += 1;
    }
    assert!(promoted_queries > 1000);
}

fn ordered(state: &evm::StateDiff) -> (Vec<(Address, AccountInfo, Vec<([u64; 4], U256)>, bool)>, Vec<Address>) {
    let mut accounts: Vec<_> = state
        .accounts
        .iter()
        .map(|account| {
            let mut storage: Vec<([u64; 4], U256)> = account.storage.iter().map(|(slot, value)| (slot.0, *value)).collect();
            storage.sort_by_key(|entry| entry.0);
            (account.address, account.info, storage, account.storage_wiped)
        })
        .collect();
    accounts.sort_by_key(|account| account.0);
    let mut destroyed = state.destroyed.clone();
    destroyed.sort();
    (accounts, destroyed)
}

#[test]
fn an_address_destroyed_and_paid_again_in_one_block_ends_the_same_at_any_worker_count() {
    let factory: Address = [0xe5; 20];
    let initcode: [u8; 2] = [0x33, 0xff];
    let child = evm::create2_address(&factory, U256::ZERO, &keccak::keccak256(&initcode));
    let code: Vec<u8> = vec![0x61, 0x33, 0xff, 0x5f, 0x52, 0x5f, 0x60, 2, 0x60, 30, 0x5f, 0xf5, 0x00];
    let funded = AccountInfo { balance: U256::from_u64(5), nonce: 0, code_hash: KECCAK_EMPTY };
    let cases: [(&[Address], Option<u64>, u64); 4] = [
        (&[factory, child], Some(3), 5),
        (&[child, factory], None, 8),
        (&[factory, child, factory, child], Some(3), 8),
        (&[factory, factory], None, 5),
    ];
    for (calls, left, collected) in cases {
        let mut stage = stage(&[(factory, code.clone(), Vec::new())], calls);
        stage.state.accounts.insert(child, Some(funded));
        stage.db.set_account(&child, funded.balance, funded.nonce);
        let expected = serial_output(&stage);
        let (accounts, destroyed) = ordered(&expected.state);
        let found = accounts.iter().find(|account| account.0 == child);
        match left {
            Some(balance) => {
                let info = AccountInfo { balance: U256::from_u64(balance), nonce: 0, code_hash: KECCAK_EMPTY };
                assert_eq!(found, Some(&(child, info, Vec::new(), true)));
                assert!(destroyed.is_empty());
            }
            None => {
                assert!(found.is_none());
                assert_eq!(destroyed, vec![child]);
            }
        }
        let factories = calls.iter().filter(|to| **to == factory).count() as u64;
        let holder = accounts.iter().find(|account| account.0 == factory).unwrap();
        assert_eq!(holder.1.balance, U256::from_u64(5000 + 3 * factories + collected));
        for workers in [1usize, 2, 4, 8] {
            let parked = Parked::new();
            let source = RefCell::new(JitterSource::new(&stage.state, 77 + workers as u64));
            let output = play_ahead(&stage, &parked, &source, workers);
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
        }
    }
}

fn played(crew: &crate::Crew<Parked, ThreadLanes>, stage: &Stage, seed: u64, workers: usize) -> Result<(BlockOutput, crate::Report), (usize, executor::TxError)> {
    played_in(crew, &thread_lanes(), stage, seed, workers)
}

fn played_in<L: crate::Lanes + Clone + Send + Sync + 'static>(
    crew: &crate::Crew<Parked, L>,
    lanes: &L,
    stage: &Stage,
    seed: u64,
    workers: usize,
) -> Result<(BlockOutput, crate::Report), (usize, executor::TxError)> {
    crew.base().clear();
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(stage.senders.as_slice());
    let source = RefCell::new(JitterSource::new(&stage.state, seed));
    crate::execute_block_crewed(&chainspec::BASE_MAINNET, crew, &source, &NoNatives, lanes, &input, workers, 0)
        .map_err(|error| (error.transaction_index, error.error))
}

#[test]
fn a_block_ends_as_in_order_whether_the_forecast_of_a_slot_was_right_or_wrong() {
    let meter: Address = [0xe9; 20];
    let multiply_add_and_mark_the_old_value: Vec<u8> = vec![
        0x5f, 0x54, 0x80, 0x5f, 0x35, 0x02, 0x60, 0x20, 0x35, 0x01, 0x5f, 0x55, 0x60, 0x20, 0x35, 0x90, 0x60, 0xff, 0x16, 0x61, 0x10, 0x00, 0x01, 0x55, 0x00,
    ];
    let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
    let mut slots: Vec<(u64, u64)> = (0..256).map(|slot| (0x1000 + slot, 0)).collect();
    slots.push((0, 5));
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    let mut dice: u64 = 0x2545f4914f6cdd1d;
    let mut roll = move |bound: u64| {
        dice ^= dice << 13;
        dice ^= dice >> 7;
        dice ^= dice << 17;
        dice % bound
    };
    let (mut foretold, mut refuted) = (0u32, 0u32);
    for block in 0..100u64 {
        let one_odd_call_in = [0, 0, 0, 16, 4][block as usize % 5];
        let mut stage = stage(&[(meter, multiply_add_and_mark_the_old_value.clone(), slots.clone())], &[meter; 32]);
        for raw in stage.raws.iter_mut().skip(1) {
            let odd = one_odd_call_in > 0 && roll(one_odd_call_in) == 0;
            let (factor, amount) = if odd { (roll(3), roll(9)) } else { (1, 7) };
            let gas = if odd && roll(3) == 0 { 25_000 } else { 400_000 };
            let data = [U256::from_u64(factor).to_be_bytes(), U256::from_u64(amount).to_be_bytes()].concat();
            *raw = call_tx(0, max_fee, &meter, U256::ZERO, gas, data.as_slice());
        }
        let expected = serial_output(&stage);
        let (output, report) = played(&crew, &stage, block, 4).unwrap();
        assert_eq!(output.receipts_root, expected.receipts_root, "block {}", block);
        assert_eq!(ordered(&output.state), ordered(&expected.state), "block {}", block);
        if one_odd_call_in == 0 {
            foretold += (report.executions == 32 && report.aborts == 0) as u32;
        } else {
            refuted += report.aborts;
        }
    }
    assert!(foretold > 10 && refuted > 0, "{} {}", foretold, refuted);
}

#[test]
fn transfers_run_in_line_and_calls_after_them_see_what_they_moved() {
    let counter: Address = [0xe6; 20];
    let holder: Address = [0xe7; 20];
    let poor: Address = [0xe8; 20];
    let mut stage = stage(&[(counter, vec![0x47, 0x5f, 0x54, 0x01, 0x5f, 0x55, 0x00], Vec::new()), (holder, vec![0x33, 0x31, 0x5f, 0x55, 0x00], Vec::new())], &[counter, holder]);
    let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
    let payer: Address = [0x61; 20];
    stage.state.accounts.insert(poor, None);
    let gift = U256::from_u64(100_000_000_000_000_000);
    for index in 0..48u8 {
        stage.state.accounts.entry([0x20 + index; 20]).or_insert(None);
    }
    let mut transfer = |nonce: u64, from: Address, to: Address, value: U256, gas: u64| {
        stage.raws.push(transfer_tx(nonce, max_fee, &to, value, gas));
        stage.senders.push(from);
    };
    transfer(1, payer, poor, gift, 21_000);
    transfer(0, poor, holder, U256::from_u64(1), 90_000);
    transfer(2, payer, counter, U256::from_u64(9), 21_000);
    transfer(3, payer, payer, U256::from_u64(4), 21_000);
    transfer(4, payer, counter, U256::from_u64(9), 90_000);
    for index in 0..40u64 {
        transfer(5 + index, payer, [0x20 + index as u8; 20], U256::from_u64(50 + index), 21_000);
    }
    transfer(45, payer, holder, U256::from_u64(2), 90_000);
    let expected = serial_output(&stage);
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    for workers in [1usize, 2, 4, 8] {
        for seed in 0..12u64 {
            let (output, report) = played(&crew, &stage, seed, workers).unwrap();
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
            assert_eq!((report.fallbacks, report.tainted), (0, 0));
            assert!(report.settled as usize >= stage.raws.len() - 2);
        }
    }
    stage.raws.push(transfer_tx(99, max_fee, &poor, U256::from_u64(1), 21_000));
    stage.senders.push(payer);
    for index in 0..4u64 {
        stage.raws.push(transfer_tx(46 + index, max_fee, &holder, U256::from_u64(1), 90_000));
        stage.senders.push(payer);
    }
    let failed = stage.raws.len() - 5;
    for workers in [1usize, 4] {
        assert_eq!(played(&crew, &stage, 5, workers).err(), Some((failed, executor::TxError::NonceMismatch)));
    }
}

#[test]
fn a_call_that_cannot_run_before_a_transfer_kept_for_the_caller_fails_the_block() {
    let counter: Address = [0xe6; 20];
    let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    for gas in [400_000u64, 4_000_000] {
        let mut stage = stage(&[(counter, vec![0x5f, 0x54, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x00], Vec::new())], &[counter; 4]);
        stage.raws[2] = call_tx(9, max_fee, &counter, U256::ZERO, gas, &[]);
        stage.raws[3] = transfer_tx(0, max_fee, &[0x20; 20], U256::from_u64(1), 21_000);
        stage.state.accounts.insert([0x20; 20], None);
        for workers in [1usize, 2, 4] {
            for seed in 0..8u64 {
                assert_eq!(played(&crew, &stage, seed, workers).err(), Some((2, executor::TxError::NonceMismatch)));
            }
        }
    }
}

#[test]
fn a_transfer_whose_accounts_the_store_cannot_read_does_not_hold_the_block() {
    let counter: Address = [0xe6; 20];
    let coded: Address = [0xe9; 20];
    let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    for to in [[0x20; 20], coded] {
        let mut stage = stage(&[(counter, vec![0x5f, 0x54, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x00], Vec::new())], &[counter; 6]);
        stage.raws[2] = transfer_tx(0, max_fee, &to, U256::from_u64(1), 21_000);
        stage.state.accounts.insert(coded, Some(AccountInfo { nonce: 1, balance: U256::ZERO, code_hash: [0x77; 32] }));
        for workers in [1usize, 2, 4] {
            for seed in 0..8u64 {
                let (_, report) = played(&crew, &stage, seed, workers).unwrap();
                assert!(report.settled <= 2 || report.led > 0);
            }
        }
    }
}

#[derive(Clone)]
struct SmudgedLanes;

struct SmudgedLane;

impl evm::NativeSet for SmudgedLane {
    fn contains(&self, _address: &Address) -> bool {
        false
    }

    fn run<D: evm::Database>(&self, _journal: &mut evm::Journal<D>, _env: &evm::Env, _spec: &evm::Spec, _call: &evm::NativeCall, _input: &[u8]) -> evm::PrecompileResult {
        panic!("no natives here");
    }
}

impl crate::Lane for SmudgedLane {
    fn begin(&self) {}

    fn tainted(&self) -> bool {
        true
    }
}

impl crate::Lanes for SmudgedLanes {
    type Lane = SmudgedLane;

    fn open(&self) -> SmudgedLane {
        SmudgedLane
    }
}

#[test]
fn calls_no_worker_can_vouch_for_run_in_order_before_transfers_kept_for_the_caller() {
    let counter: Address = [0xe6; 20];
    let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
    let mut stage = stage(&[(counter, vec![0x5f, 0x54, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x00], Vec::new())], &[counter; 7]);
    stage.state.accounts.insert([0x20; 20], None);
    for (tx, gas) in [(1usize, 4_000_000u64), (4, 4_000_000), (5, 21_000), (7, 4_000_000)] {
        stage.raws[tx] = call_tx(0, max_fee, if gas == 21_000 { &[0x20; 20] } else { &counter }, U256::from_u64(1), gas, &[]);
    }
    let expected = serial_output(&stage);
    let crew: crate::Crew<Parked, SmudgedLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    for workers in [1usize, 2, 4] {
        for seed in 0..12u64 {
            let (output, _) = played_in(&crew, &SmudgedLanes, &stage, seed, workers).unwrap();
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
        }
    }
}

#[test]
fn a_chain_of_conflicting_calls_ends_as_in_order_and_the_caller_takes_part() {
    let counter: Address = [0xe6; 20];
    let code: Vec<u8> = vec![0x5f, 0x54, 0x61, 0x02, 0x00, 0x5b, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x05, 0x57, 0x50, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x00];
    let stage = stage(&[(counter, code, vec![(0, 7)])], &[counter; 60]);
    let expected = serial_output(&stage);
    let counted = ordered(&expected.state).0.into_iter().find(|account| account.0 == counter).unwrap();
    assert_eq!(counted.2, vec![(U256::ZERO.0, U256::from_u64(67))]);
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    let mut led: u32 = 0;
    for workers in [1usize, 2, 4, 8] {
        for seed in 0..12u64 {
            let (output, report) = played(&crew, &stage, seed, workers).unwrap();
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
            assert_eq!(report.fallbacks, 0);
            led += report.led;
        }
    }
    assert!(led > 0);
}

#[test]
fn workers_rest_while_the_caller_is_quicker_alone_and_the_block_ends_as_in_order() {
    let mover: Address = [0xe6; 20];
    let stage = hand_over_hand();
    let expected = serial_output(&stage);
    let moved = ordered(&expected.state).0.into_iter().find(|account| account.0 == mover).unwrap();
    assert_eq!(moved.2.len(), 601);
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    let mut rests: u32 = 0;
    for workers in [1usize, 4, 8] {
        for seed in 0..4u64 {
            let (output, report) = played(&crew, &stage, seed, workers).unwrap();
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
            assert_eq!(report.fallbacks, 0);
            rests += report.rests;
        }
    }
    assert!(rests > 0);
}

struct Busy<S> {
    inner: S,
}

impl<S: Source> Source for Busy<S> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        self.inner.code(code_hash)
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.inner.block_hash(number)
    }

    fn progress(&mut self, wait: bool) -> bool {
        self.inner.progress(wait)
    }

    fn chores(&mut self) -> bool {
        true
    }
}

fn hand_over_hand() -> Stage {
    let mover: Address = [0xe6; 20];
    let code: Vec<u8> = vec![
        0x5f, 0x54, 0x60, 0x0a, 0x5b, 0x90, 0x60, 0x01, 0x01, 0x80, 0x80, 0x61, 0x10, 0x00, 0x01, 0x55, 0x90, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x04, 0x57, 0x50, 0x5f, 0x55, 0x00,
    ];
    let mut stage = stage(&[(mover, code, vec![(0, 7)])], &[mover; 60]);
    for slot in 0..1_000u64 {
        stage.state.storage.insert((mover, U256::from_u64(0x1000 + slot).0), U256::ZERO);
    }
    stage
}

#[test]
fn a_caller_that_always_has_reads_to_watch_still_takes_its_part() {
    let stage = hand_over_hand();
    let expected = serial_output(&stage);
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(stage.senders.as_slice());
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    let mut rests: u32 = 0;
    for workers in [1usize, 4, 8] {
        for seed in 0..4u64 {
            crew.base().clear();
            let source = RefCell::new(Busy { inner: JitterSource::new(&stage.state, seed) });
            let result = crate::execute_block_crewed(&chainspec::BASE_MAINNET, &crew, &source, &NoNatives, &thread_lanes(), &input, workers, 0);
            let Ok((output, report)) = result else { panic!("{workers} workers, seed {seed}") };
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
            rests += report.rests;
        }
    }
    assert!(rests > 0);
}

#[test]
fn the_workers_of_a_stride_go_on_where_a_block_would_let_them_rest() {
    let stage = hand_over_hand();
    let expected = serial_output(&stage);
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(stage.senders.as_slice());
    let blocks = [input];
    let natives = [Activated(false)];
    let crew = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    for workers in [1usize, 4, 8] {
        for seed in 0..4u64 {
            crew.base().clear();
            let source = RefCell::new(Busy { inner: JitterSource::new(&stage.state, seed) });
            let below = Layered { base: crew.base().settled(&source), over: VectorState::default(), wiped: HashSet::default() };
            let Ok(plan) = crate::Plan::new(&chainspec::BASE_MAINNET, &blocks, &natives) else { panic!("plan") };
            let mut sealed = Vec::new();
            let result = crate::execute_stride(&chainspec::BASE_MAINNET, &crew, &source, &blocks, &natives, plan, workers, below, |_, _, diff, receipts| sealed.push((diff, receipts)));
            let Ok(stride) = result else { panic!("{workers} workers, seed {seed}") };
            assert_eq!(stride.report.rests, 0);
            let (diff, pending) = sealed.pop().unwrap();
            let output = pending.finish(diff);
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
        }
    }
}

#[test]
fn a_resting_scheduler_hands_out_nothing_and_resumes_where_it_stood() {
    use crate::Task;
    let mut scheduler = crate::Scheduler::new(3);
    assert_eq!(scheduler.next_task(), Task::Execute { tx: 0, incarnation: 0 });
    assert_eq!(scheduler.next_task(), Task::Execute { tx: 1, incarnation: 0 });
    scheduler.rest();
    assert_eq!(scheduler.next_task(), Task::Wait);
    assert_eq!(scheduler.finish_execution(1, 0, false, &[]), Task::Wait);
    assert_eq!(scheduler.claim(0, true), Some(1));
    scheduler.land(0, &[1]);
    scheduler.withdraw();
    assert_eq!(scheduler.next_task(), Task::Wait);
    scheduler.resume_after(None);
    assert_eq!(scheduler.next_task(), Task::Validate { tx: 1, incarnation: 0 });
    scheduler.rest();
    assert!(scheduler.try_validation_abort(1, 0));
    assert_eq!(scheduler.finish_validation(1, true), Task::Wait);
    assert_eq!(scheduler.next_task(), Task::Wait);
    scheduler.resume_after(None);
    assert_eq!(scheduler.next_task(), Task::Execute { tx: 1, incarnation: 1 });
    assert_eq!(scheduler.next_task(), Task::Execute { tx: 2, incarnation: 0 });
    assert_eq!(scheduler.finish_execution(2, 0, false, &[]), Task::Wait);
    scheduler.rest();
    assert_eq!(scheduler.next_task(), Task::Wait);
    scheduler.resume_after(Some(1));
    assert_eq!(scheduler.next_task(), Task::Validate { tx: 2, incarnation: 0 });
    assert_eq!(scheduler.finish_validation(2, false), Task::Wait);
    assert_eq!(scheduler.finish_execution(1, 1, false, &[]), Task::Wait);
    assert_eq!(scheduler.next_task(), Task::Done);
}

#[test]
fn a_run_beyond_a_resumed_one_is_checked_when_the_rest_ends() {
    use crate::Task;
    let mut scheduler = crate::Scheduler::new(3);
    for tx in 0..3 {
        assert_eq!(scheduler.next_task(), Task::Execute { tx, incarnation: 0 });
    }
    assert!(scheduler.add_dependency(1, 0, 0));
    assert_eq!(scheduler.finish_execution(2, 0, false, &[]), Task::Wait);
    scheduler.rest();
    assert_eq!(scheduler.claim(0, true), Some(1));
    scheduler.withdraw();
    scheduler.land(0, &[]);
    scheduler.resume_after(Some(0));
    assert!(scheduler.doubted(2));
    assert_eq!(scheduler.next_task(), Task::Execute { tx: 1, incarnation: 1 });
    assert_eq!(scheduler.next_task(), Task::Validate { tx: 2, incarnation: 0 });
}

#[test]
fn a_run_stays_in_doubt_until_its_check_has_ended() {
    use crate::Task;
    let mut scheduler = crate::Scheduler::new(1);
    assert_eq!(scheduler.next_task(), Task::Execute { tx: 0, incarnation: 0 });
    assert_eq!(scheduler.finish_execution(0, 0, false, &[]), Task::Wait);
    assert!(!scheduler.doubted(0));
    scheduler.doubt(0);
    assert_eq!(scheduler.next_task(), Task::Validate { tx: 0, incarnation: 0 });
    scheduler.doubt(0);
    assert_eq!(scheduler.next_task(), Task::Validate { tx: 0, incarnation: 0 });
    assert_eq!(scheduler.finish_validation(0, false), Task::Wait);
    assert!(scheduler.doubted(0));
    assert_eq!(scheduler.finish_validation(0, false), Task::Wait);
    assert!(!scheduler.doubted(0));
}

#[test]
fn a_run_is_checked_again_only_when_something_it_read_has_changed() {
    use crate::Task;
    let mut scheduler = crate::Scheduler::new(4);
    for tx in 0..4 {
        assert_eq!(scheduler.next_task(), Task::Execute { tx, incarnation: 0 });
    }
    assert_eq!(scheduler.finish_execution(3, 0, false, &[]), Task::Wait);
    assert_eq!(scheduler.finish_execution(1, 0, true, &[]), Task::Validate { tx: 1, incarnation: 0 });
    assert_eq!(scheduler.finish_validation(1, false), Task::Wait);
    assert_eq!(scheduler.finish_execution(0, 0, false, &[2, 3]), Task::Wait);
    assert_eq!(scheduler.next_task(), Task::Validate { tx: 3, incarnation: 0 });
    scheduler.doubt(3);
    assert_eq!(scheduler.finish_validation(3, false), Task::Wait);
    assert_eq!(scheduler.next_task(), Task::Validate { tx: 3, incarnation: 0 });
    assert!(scheduler.try_validation_abort(3, 0));
    assert_eq!(scheduler.finish_validation(3, true), Task::Execute { tx: 3, incarnation: 1 });
    assert_eq!(scheduler.finish_execution(2, 0, false, &[]), Task::Validate { tx: 2, incarnation: 0 });
    assert_eq!(scheduler.finish_validation(2, false), Task::Wait);
    assert_eq!(scheduler.finish_execution(3, 1, false, &[]), Task::Wait);
    assert_eq!(scheduler.next_task(), Task::Done);
}

#[test]
fn a_block_that_ends_in_transfers_reads_their_accounts_ahead_and_ends_as_in_order() {
    let counter: Address = [0xe6; 20];
    for calls in [0usize, 3] {
        let mut stage = stage(&[(counter, vec![0x5f, 0x54, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x00], Vec::new())], &vec![counter; calls]);
        let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
        for index in 0..600u64 {
            let mut from: Address = [0xc1; 20];
            from[..2].copy_from_slice(&(index as u16).to_be_bytes());
            let mut to = from;
            to[2] = 0xc2;
            stage.state.accounts.insert(from, Some(AccountInfo { balance: U256::from_u64(1_000_000_000_000_000_000), nonce: 4, code_hash: KECCAK_EMPTY }));
            stage.state.accounts.insert(to, None);
            stage.raws.push(transfer_tx(4, max_fee, &to, U256::from_u64(1 + index), 21_000));
            stage.senders.push(from);
        }
        let expected = serial_output(&stage);
        let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
        let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
        let mut input = block_input(&BLOCKS[0], transactions.as_slice());
        input.senders = Senders::Known(stage.senders.as_slice());
        let source = RefCell::new(LaggingSource { state: &stage.state, issued: HashSet::default(), landed: HashSet::default(), progressed: 0 });
        let (output, report) = crate::execute_block_crewed(&chainspec::BASE_MAINNET, &crew, &source, &NoNatives, &thread_lanes(), &input, 4, 0).map_err(|error| error.transaction_index).unwrap();
        assert_eq!(output.receipts_root, expected.receipts_root);
        assert_eq!(ordered(&output.state), ordered(&expected.state));
        assert_eq!((report.fallbacks, report.transactions as usize), (0, calls));
        assert!(report.led >= 600);
        assert!(source.borrow().progressed < 100, "{}", source.borrow().progressed);
    }
}

#[derive(Clone, Copy)]
struct Activated(bool);

impl evm::NativeSet for Activated {
    fn contains(&self, address: &Address) -> bool {
        self.0 && address == &[0xd9; 20]
    }

    fn run<D: evm::Database>(
        &self,
        _journal: &mut evm::Journal<D>,
        _env: &evm::Env,
        _spec: &evm::Spec,
        _call: &evm::NativeCall,
        _input: &[u8],
    ) -> evm::PrecompileResult {
        evm::PrecompileResult { status: evm::PrecompileStatus::Success, gas_used: 1324, output: Vec::new() }
    }
}

#[test]
fn strides_across_isthmus_match_both_single_block_executors() {
    let crew = crate::Crew::new(Arc::new(Parked::new()));
    let mut seed = 4913u64;
    let mut next = |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize % bound
    };
    let (mut made, mut rerun) = (0, 0);
    for run in 0..64 {
        let factory: Address = [0xe5; 20];
        let child = evm::create2_address(&factory, U256::ZERO, &keccak::keccak256(&[0x33, 0xff]));
        let counter = [0xca; 20];
        let hash = [0xcc; 20];
        let native = [0xd9; 20];
        let mut calls = Vec::new();
        let mut borders = vec![0];
        let count = 3 + next(6);
        for i in 0..count {
            calls.push(if i % 2 == 0 { factory } else { child });
            calls.push(hash);
            calls.push(native);
            calls.push(counter);
            for _ in 0..next(5) {
                calls.push([factory, child, counter, hash, native][next(5)]);
            }
            borders.push(calls.len());
        }
        let contracts = [
            (factory, unhex("6133ff5f525f6002601e5ff500"), Vec::new()),
            (counter, unhex("5f546001015f555f5fa000"), vec![(0, 9)]),
            (hash, unhex("60014303405f5500"), vec![(0, 1)]),
            (native, unhex("5f5ffd"), Vec::new()),
            (executor::HISTORY_STORAGE_ADDRESS, unhex("5f355f5500"), vec![(0, 1)]),
            (executor::BEACON_ROOTS_ADDRESS, unhex("5f355f5500"), vec![(0, 1)]),
        ];
        let mut stage = stage(&contracts, &calls);
        stage.state.accounts.insert(child, Some(AccountInfo { balance: U256::from_u64(7), nonce: 0, code_hash: KECCAK_EMPTY }));
        for byte in 0..50 {
            stage.state.accounts.entry([byte; 20]).or_insert(None);
        }
        let chain = chainspec::BASE_MAINNET.clone();
        let timestamp = chain.isthmus_timestamp - 2;
        let mut raw = Vec::new();
        let mut known = Vec::new();
        let mut natives = Vec::new();
        for i in 0..count {
            let mut txs = vec![stage.raws[0].as_slice()];
            let mut senders = vec![stage.senders[0]];
            for j in borders[i]..borders[i + 1] {
                txs.push(stage.raws[j + 1].as_slice());
                senders.push(stage.senders[j + 1]);
            }
            raw.push(txs);
            known.push(senders);
            natives.push(Activated(i > 0));
        }
        let mut blocks = Vec::new();
        for i in 0..count {
            let mut input = block_input(&BLOCKS[0], &raw[i]);
            input.senders = Senders::Known(&known[i]);
            input.number += i as u64;
            input.timestamp = timestamp + 2 * i as u64;
            input.parent_beacon_block_root = Some([0x50 + i as u8; 32]);
            input.parent_hash = [0x20 + i as u8; 32];
            input.coinbase = [next(50) as u8; 20];
            blocks.push(input);
        }
        stage.state.hashes.insert(blocks[0].number - 1, blocks[0].parent_hash);
        let workers = [1, 2, 4, 8][run % 4];
        crew.base().clear();
        crew.base().set_ahead(run % 3 != 0);
        let (done, report) = {
            let source = RefCell::new(JitterSource::new(&stage.state, 1 + next(1024) as u64));
            let mut sealed = Vec::new();
            let below = Layered { base: crew.base().settled(&source), over: VectorState::default(), wiped: HashSet::default() };
            let Ok(mut plan) = crate::Plan::new(&chain, &blocks, &natives) else { panic!("plan {run}") };
            if run % 2 == 1 {
                let before = crew.base().ahead_stats().posted;
                plan.foresee(crew.base(), &blocks);
                assert_eq!(crew.base().ahead_stats().posted > before, run % 3 != 0);
            }
            let result = crate::execute_stride(&chain, &crew, &source, &blocks, &natives, plan, workers, below, |db, index, diff, receipts| {
                assert_eq!(index, sealed.len());
                db.over.put(&diff);
                db.wiped.extend(&diff.destroyed);
                db.wiped.extend(diff.accounts.iter().filter(|account| account.storage_wiped).map(|account| account.address));
                if let Some(next) = blocks.get(index + 1) {
                    db.over.hashes.insert(blocks[index].number, next.parent_hash);
                }
                sealed.push((diff, receipts));
            });
            let Ok(stride) = result else { panic!("stride {run}") };
            assert_eq!(sealed.len(), blocks.len());
            (sealed, stride.report)
        };
        assert_eq!(done.len(), blocks.len());
        made += report.settled as usize;
        rerun += report.fallbacks as usize;
        for ((i, block), (diff, pending)) in blocks.iter().enumerate().zip(done) {
            let db = crate::ReaderDb::new(&stage.state);
            let (expected, _) =
                executor::execute_block(&chain, db, &natives[i], block).unwrap_or_else(|e| panic!("serial {i} {} {:?}", e.transaction_index, e.error));
            let (single, _) = crate::execute_block(&chain, &stage.state, &natives[i], &SharedNatives { natives: &natives[i] }, block, workers)
                .unwrap_or_else(|e| panic!("single {i} {} {:?}", e.transaction_index, e.error));
            let many = pending.finish(diff);
            for result in [&many, &single] {
                assert_eq!(expected.receipts_root, result.receipts_root);
                assert_eq!(expected.gas_used, result.gas_used);
                assert_eq!(expected.logs_bloom, result.logs_bloom);
                assert_eq!(expected.blob_gas_used, result.blob_gas_used);
                assert_eq!(ordered(&expected.state), ordered(&result.state));
            }
            let value = |address| {
                expected.state.accounts.iter().find(|a| a.address == address).and_then(|a| a.storage.iter().find(|(key, _)| key.is_zero())).map(|(_, v)| *v)
            };
            assert_eq!(value(hash), Some(U256::from_be_bytes(&block.parent_hash)));
            assert_eq!(value(executor::BEACON_ROOTS_ADDRESS), Some(U256::from_be_bytes(&block.parent_beacon_block_root.unwrap())));
            if i > 0 {
                assert_eq!(value(executor::HISTORY_STORAGE_ADDRESS), Some(U256::from_be_bytes(&block.parent_hash)));
            }
            assert_eq!(expected.receipts[3].success, i > 0);
            assert!(expected.state.accounts.iter().any(|account| account.address == chainspec::BASE_FEE_VAULT));
            if let Some(next) = blocks.get(i + 1) {
                stage.state.hashes.insert(block.number, next.parent_hash);
            }
            stage.state.put(&expected.state);
        }
    }
    assert!(made > 1000 && rerun < made / 20, "{made} settled, {rerun} of them run again in order");
}

#[test]
fn unserved_hints_do_not_leave_a_waiting_cell_for_the_next_stride() {
    let parked = Parked::new();
    parked.set_ahead(true);
    let state = shared_state(&BLOCKS[0]);
    let sender = [0x31; 20];
    let transaction = transfer_tx(0, U256::ONE, &[0xa1; 20], U256::ONE, 21000);
    for seed in [7, 11] {
        parked.clear();
        let mut source = JitterSource::new(&state, seed);
        source.stuck.insert(account_key(&sender));
        let source = RefCell::new(source);
        parked.expect(&source, &[transaction.as_slice()], Senders::Known(&[sender]));
        assert!(source.borrow().asked.contains(&account_key(&sender)));
    }
}

struct Compiling(std::sync::atomic::AtomicUsize);

impl evm::NativeSet for Compiling {
    const COMPILES: bool = true;

    fn ready(&self, _script: &evm::Script, _cell: u32) -> u32 {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        0
    }

    fn board<D: evm::Database>(&self, _script: &evm::Script, _gate: &mut evm::Gate) -> bool {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    }

    fn contains(&self, _address: &Address) -> bool {
        false
    }

    fn run<D: evm::Database>(
        &self,
        journal: &mut evm::Journal<D>,
        env: &evm::Env,
        spec: &evm::Spec,
        call: &evm::NativeCall,
        input: &[u8],
    ) -> evm::PrecompileResult {
        evm::NoNatives.run(journal, env, spec, call, input)
    }
}

#[test]
fn every_lane_reaches_the_compiler_behind_it() {
    let (caller, target) = ([0x11u8; 20], [0x22u8; 20]);
    let env = evm::Env {
        chain_id: 1,
        block: evm::BlockEnv {
            number: 1,
            coinbase: [0; 20],
            timestamp: 1,
            gas_limit: 30_000_000,
            basefee: U256::ZERO,
            prevrandao: [0; 32],
            blob_basefee: U256::ZERO,
            slot_number: 0,
        },
        tx: evm::TxEnv { origin: caller, gas_price: U256::ZERO, blob_hashes: Vec::new() },
    };
    let run = |natives: &dyn Fn(&mut evm::Journal<evm::InMemoryDb>, &evm::Message)| {
        let mut db = evm::InMemoryDb::new();
        db.set_code(&target, &[0x5b, 0x5f, 0x50, 0x00]);
        let message = evm::Message { caller, to: Some(target), value: U256::ZERO, input: &[], gas_limit: 100_000 };
        natives(&mut evm::Journal::new(db), &message);
    };
    let spec = evm::Spec::osaka();
    let shared = Compiling(Default::default());
    let lane = crate::Lanes::open(&crate::SharedNatives { natives: &shared });
    run(&|journal, message| drop(evm::transact_call(journal, &env, &spec, &evm::NoPrecompiles, &lane, message)));
    assert!(shared.0.load(std::sync::atomic::Ordering::Relaxed) > 0);
    let owned = crate::OwnedNatives { natives: Compiling(Default::default()) };
    run(&|journal, message| drop(evm::transact_call(journal, &env, &spec, &evm::NoPrecompiles, &owned, message)));
    assert!(owned.natives.0.load(std::sync::atomic::Ordering::Relaxed) > 0);
}
