use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::HashSet;

use crate::execute_block;
use crate::execute_block_served;
use crate::Fetch;
use crate::Parked;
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

fn address(text: &str) -> Address {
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

fn word(text: &str) -> U256 {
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

fn raw_transactions(vector: &BlockVector) -> Vec<Vec<u8>> {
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

fn block_input<'a>(vector: &BlockVector, transactions: &'a [&'a [u8]]) -> BlockInput<'a> {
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
        senders: None,
    }
}

struct VectorState {
    accounts: HashMap<Address, Option<AccountInfo>>,
    storage: HashMap<(Address, [u64; 4]), U256>,
    codes: HashMap<B256, Vec<u8>>,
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

fn shared_state(vector: &BlockVector) -> VectorState {
    let mut state =
        VectorState { accounts: HashMap::new(), storage: HashMap::new(), codes: HashMap::new(), hashes: HashMap::new() };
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
        if self.arrived(key) { Fetch::Ready(self.state.account(address)) } else { Fetch::Pending }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        let mut key = vec![1u8];
        key.extend_from_slice(address);
        key.extend_from_slice(&slot.to_be_bytes());
        if self.arrived(key) { Fetch::Ready(self.state.storage(address, slot)) } else { Fetch::Pending }
    }

    fn code(&mut self, code_hash: &B256) -> Option<Vec<u8>> {
        self.state.code(code_hash)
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
            RefCell::new(LaggingSource { state: &state, issued: HashSet::new(), landed: HashSet::new(), progressed: 0 });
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
        assert!(report.executions >= report.transactions);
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
        RefCell::new(LaggingSource { state: &state, issued: HashSet::new(), landed: HashSet::new(), progressed: 0 });
    std::thread::scope(|scope| {
        let parked_ref = &parked;
        let head_ref = &head;
        let natives_ref = &natives;
        let lanes_ref = &lanes;
        let next_ref = &next_input;
        let replay_ref = &replay_input;
        let warmers = [
            scope.spawn(move || {
                let warm = crate::Warm::new(parked_ref, head_ref, 1);
                let _ = execute_block(&chainspec::BASE_MAINNET, &warm, natives_ref, lanes_ref, replay_ref, 4);
            }),
            scope.spawn(move || {
                let warm = crate::Warm::new(parked_ref, head_ref, 1);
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
            let warm = crate::Warm::new(parked_ref, head_ref, 2);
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
            RefCell::new(LaggingSource { state: &state, issued: HashSet::new(), landed: HashSet::new(), progressed: 0 });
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

    fn code(&mut self, code_hash: &B256) -> Option<Vec<u8>> {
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
fn impatient_workers_run_ahead_past_slow_reads_and_still_replay_to_node_results() {
    let mut hastened: u64 = 0;
    let mut fallbacks: u32 = 0;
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
            inner: LaggingSource { state: &state, issued: HashSet::new(), landed: HashSet::new(), progressed: 0 },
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
        assert!(report.fallbacks >= report.tainted);
        hastened += parked.hastened();
        fallbacks += report.fallbacks;
    }
    assert!(hastened > 0);
    assert!(fallbacks > 0);
}

#[derive(Clone)]
struct ThreadLanes {
    seen: std::sync::Arc<std::sync::Mutex<HashSet<std::thread::ThreadId>>>,
    poison: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl crate::Lanes for ThreadLanes {
    type Lane = crate::OwnedNatives<NoNatives>;

    fn open(&self) -> crate::OwnedNatives<NoNatives> {
        if self.poison.swap(false, std::sync::atomic::Ordering::AcqRel) {
            panic!("poisoned lane");
        }
        self.seen.lock().unwrap().insert(std::thread::current().id());
        crate::OwnedNatives { natives: NoNatives }
    }
}

fn crewed_replays(crew: &crate::Crew<Parked, ThreadLanes>, lanes: &ThreadLanes, repeats: usize) {
    let mut repeat: usize = 0;
    while repeat < repeats {
        for vector in BLOCKS.iter() {
            let raws = raw_transactions(vector);
            let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
            let input = block_input(vector, transactions.as_slice());
            let state = shared_state(vector);
            crew.base().clear();
            let source =
                RefCell::new(LaggingSource { state: &state, issued: HashSet::new(), landed: HashSet::new(), progressed: 0 });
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
        seen: std::sync::Arc::new(std::sync::Mutex::new(HashSet::new())),
        poison: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    }
}

#[test]
fn crew_threads_persist_across_blocks_and_replay_to_node_results() {
    let lanes = thread_lanes();
    let crew: crate::Crew<Parked, ThreadLanes> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    crewed_replays(&crew, &lanes, 2);
    assert_eq!(crew.spawned(), 4);
    let seen = lanes.seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert!(!seen.contains(&std::thread::current().id()));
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
    assert_eq!(lanes.seen.lock().unwrap().len(), 5);
}
