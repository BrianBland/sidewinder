use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use keyed::HashMap;
use keyed::HashSet;

use crate::execute_block;
use crate::Read;
use crate::Lens;
use crate::Parked;
use crate::Source;
use crate::vectors::BlockVector;
use crate::vectors::BLOCKS;
use crate::vectors::CODES;
use crate::vectors::NO_CODE;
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

fn served<S: Source, N: evm::NativeSet + Clone + Send + Sync + 'static>(
    parked: &Arc<Parked>,
    source: &RefCell<S>,
    natives: &N,
    input: &BlockInput,
    workers: usize,
) -> Result<(BlockOutput, crate::Report), executor::BlockError> {
    crate::execute_block_crewed(&chainspec::BASE_MAINNET, &crate::Crew::new(parked.clone()), source, natives, input, workers)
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
    waits: u64,
}

impl<'a> LaggingSource<'a> {
    fn new(state: &'a VectorState) -> Self {
        LaggingSource { state, issued: HashSet::default(), landed: HashSet::default(), waits: 0 }
    }

    fn arrived(&mut self, key: Vec<u8>) -> bool {
        if self.landed.contains(&key) {
            return true;
        }
        self.issued.insert(key);
        false
    }
}

impl<'a> Source for LaggingSource<'a> {
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        let mut key = vec![0u8];
        key.extend_from_slice(address);
        if self.arrived(key) { Read::of(self.state.account(address)) } else { Read::Pending(0) }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        let mut key = vec![1u8];
        key.extend_from_slice(address);
        key.extend_from_slice(&slot.to_be_bytes());
        if self.arrived(key) { Read::of(self.state.storage(address, slot)) } else { Read::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
        if self.arrived(code_key(code_hash)) { Read::of(self.state.code(code_hash)) } else { Read::Pending(0) }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.state.block_hash(number)
    }

    fn progress(&mut self, wait: bool) -> bool {
        self.waits += u64::from(wait);
        let landed = self.issued.len() > 0;
        for key in self.issued.drain() {
            self.landed.insert(key);
        }
        landed
    }
}

fn replays_to_node(workers: usize) {
    replays(workers, false);
}

fn replays(workers: usize, served: bool) {
    assert!(BLOCKS.len() >= 2);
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
        let parked = Arc::new(Parked::new());
        let source =
            RefCell::new(LaggingSource::new(&state));
        let result = if served {
            self::served(&parked, &source, &natives, &input, workers)
        } else {
            execute_block(&chainspec::BASE_MAINNET, &state, &natives, &input, workers)
        };
        let (output, report) = match result {
            Ok(done) => done,
            Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
        };
        if served {
            assert!(parked.stats().parks > 0, "no worker parked in block {}: {} workers, {:?}", vector.number, workers, report);
        }
        if served {
            assert_eq!(source.borrow().issued.len(), 0);
        }
        assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
        assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
        let mut db = prestate(vector);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
        assert!(report.executions == 0 || workers > 1);
        assert!(report.executions + report.led >= report.transactions);
        index += 1;
    }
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
    replays(4, true);
    replays(16, true);
}

#[test]
fn a_block_is_planned_before_its_senders_are_known_and_ends_as_the_node_says() {
    for vector in BLOCKS.iter() {
        let raws = raw_transactions(vector);
        let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
        let roll = Arc::new(executor::Roll::new(types::Bundle::gather(transactions.iter().copied()), vector.gas_used));
        let mut input = block_input(vector, transactions.as_slice());
        input.senders = Senders::Arriving(&roll);
        let context = executor::block_context(&chainspec::BASE_MAINNET, &input, executor::l1_info_from_first_transaction(input.transactions)).unwrap();
        let _ = crate::Plan::new(vec![context], std::slice::from_ref(&input), &[NoNatives]);
        assert!((0..raws.len()).all(|at| input.senders.known(at).is_none()));
        let state = shared_state(vector);
        let source = RefCell::new(LaggingSource::new(&state));
        let (output, _) = served(&Arc::new(Parked::new()), &source, &NoNatives, &input, 4).unwrap_or_else(|error| panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error));
        assert!(header_matches(vector, &output) && receipts_match(vector, &output), "block {}", vector.number);
        let mut db = prestate(vector);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
    }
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
    let (speculations, _) = crate::speculate_all(block_executor.context().clone(), &state, natives, (&[], &[]),
        transactions.as_slice(),
        &executor::recover_senders(transactions.as_slice()).into_iter().flatten().collect::<Vec<Address>>(),
        4,
    );
    let prefix = transactions.iter().take_while(|raw| raw[0] == types::DEPOSIT_TX_TYPE).count();
    assert!(prefix >= 1 && prefix < transactions.len());
    let mut position: usize = 0;
    for speculation in speculations {
        if position == prefix {
            assert_eq!(block_executor.execute(transactions[position], None), Ok(()));
            match speculation {
                Some(speculation) => assert!(!block_executor.commit(speculation, executor::Base::Moved)),
                None => panic!("first signed transaction was not speculated"),
            }
        } else {
            let committed = match speculation {
                Some(speculation) => block_executor.commit(speculation, executor::Base::Moved),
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
fn published_code_images_carry_across_blocks_and_replay_to_node_results() {
    let vector = &BLOCKS[0];
    let raws = raw_transactions(vector);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let input = block_input(vector, transactions.as_slice());
    let state = shared_state(vector);
    let natives = NoNatives;
    let parked = Arc::new(Parked::new());
    let mut round = 0;
    while round < 2 {
        parked.clear();
        let source =
            RefCell::new(LaggingSource::new(&state));
        let thaws_before = parked.stats().thaws;
        let (output, _) =
            match served(&parked, &source, &natives, &input, 4) {
                Ok(done) => done,
                Err(error) => panic!("block failed at {}: {:?}", error.transaction_index, error.error),
            };
        assert!(header_matches(vector, &output));
        assert!(receipts_match(vector, &output));
        let mut db = prestate(vector);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0);
        assert!(parked.images() > 0);
        if round == 1 {
            assert!(parked.stats().thaws > thaws_before);
        }
        round += 1;
    }
}

#[test]
fn code_that_was_loaded_but_never_analyzed_stays_in_memory() {
    let (parked, hash) = (Parked::new(), [7u8; 32]);
    let mut codes = keyed::lawful::HashMap::default();
    codes.insert(hash, Rc::new(evm::Bytecode::new(&[0x60, 0x00, 0x56])));
    crate::publish_codes(&parked, &codes);
    assert!(crate::StateReader::image(&parked, &hash).is_some_and(|image| evm::Bytecode::thaw(&image).bytes() == [0x60, 0x00, 0x56]));
}

#[test]
fn code_images_carry_across_blocks_of_every_fork() {
    let vector = &BLOCKS[0];
    let raws = raw_transactions(vector);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).filter(|raw| raw[0] != 4).collect();
    let state = shared_state(vector);
    let natives = NoNatives;
    let chain = &chainspec::BASE_MAINNET;
    for timestamp in [chain.canyon_timestamp - 2, chain.canyon_timestamp + 2, chain.ecotone_timestamp + 2, chain.isthmus_timestamp + 2] {
        let mut input = block_input(vector, transactions.as_slice());
        input.timestamp = timestamp;
        let parked = Arc::new(Parked::new());
        let mut run = || {
            parked.clear();
            let source = RefCell::new(LaggingSource::new(&state));
            let done = crate::execute_block_crewed(chain, &crate::Crew::new(parked.clone()), &source, &natives, &input, 4);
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
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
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

type Threads = Arc<std::sync::Mutex<HashSet<std::thread::ThreadId>>>;

#[derive(Clone)]
struct Seen {
    threads: Threads,
    caller: std::thread::ThreadId,
    poison: Arc<std::sync::atomic::AtomicBool>,
}

impl evm::NativeSet for Seen {
    fn contains(&self, _address: &Address) -> bool {
        let thread = std::thread::current().id();
        if thread != self.caller {
            self.threads.lock().unwrap().insert(thread);
            assert!(!self.poison.swap(false, Ordering::AcqRel), "poisoned worker");
        }
        false
    }

    fn run<D: evm::Database>(&self, _: &mut evm::Journal<D>, _: &evm::Env, _: &evm::Spec, _: &evm::NativeCall, _: &[u8]) -> evm::NativeResult {
        panic!("no natives here");
    }
}

fn seen(threads: &Threads, poisoned: bool) -> Seen {
    Seen { threads: threads.clone(), caller: std::thread::current().id(), poison: Arc::new(std::sync::atomic::AtomicBool::new(poisoned)) }
}

fn crewed_replays(crew: &crate::Crew<Seen>, natives: &Seen, repeats: usize) {
    for vector in BLOCKS.iter().cycle().take(BLOCKS.len() * repeats) {
        let raws = raw_transactions(vector);
        let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
        let input = block_input(vector, transactions.as_slice());
        let state = shared_state(vector);
        crew.base().clear();
        let source = RefCell::new(LaggingSource::new(&state));
        let (output, _) = match crate::execute_block_crewed(&chainspec::BASE_MAINNET, crew, &source, natives, &input, 4) {
            Ok(done) => done,
            Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
        };
        assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
        assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
        let mut db = prestate(vector);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
    }
}

#[test]
fn crew_threads_persist_across_blocks_and_replay_to_node_results() {
    let threads = Threads::default();
    let crew = crate::Crew::new(Arc::new(Parked::new()));
    let empty = Arc::new(executor::Roll::new(types::Bundle::gather([]), 0));
    crew.sign(4, &empty);
    crewed_replays(&crew, &seen(&threads, false), 2);
    assert!((1..=4).contains(&threads.lock().unwrap().len()));
}

#[cfg(not(feature = "rattle"))]
#[test]
fn crew_reports_a_panicked_worker_and_replaces_it_for_the_next_block() {
    let threads = Threads::default();
    let crew = crate::Crew::new(Arc::new(Parked::new()));
    crewed_replays(&crew, &seen(&threads, false), 1);
    let failed = std::thread::scope(|scope| scope.spawn(|| crewed_replays(&crew, &seen(&threads, true), 1)).join());
    assert!(failed.is_err());
    crewed_replays(&crew, &seen(&threads, false), 2);
    assert!((1..=5).contains(&threads.lock().unwrap().len()));
}

fn transfer_tx(nonce: u64, max_fee: U256, to: &Address, value: U256, gas: u64) -> Vec<u8> {
    call_tx(nonce, max_fee, to, value, gas, &[])
}

pub(crate) fn call_tx(nonce: u64, max_fee: U256, to: &Address, value: U256, gas: u64, data: &[u8]) -> Vec<u8> {
    dynamic_fee_tx(nonce, max_fee, to, value, gas, data, &[])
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
    let mut serial = credit_executor(&block, &input, &natives);
    let mut position: usize = 0;
    while position < transactions.len() {
        assert_eq!(serial.execute(transactions[position], Some(&block.senders[position])), Ok(()));
        position += 1;
    }
    let (expected, _) = serial.finish();
    let (parallel, _) = match execute_block(&chainspec::BASE_MAINNET, &block.state, &natives, &input, 4) {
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
    let mut executor = credit_executor(&block, &input, &natives);
    assert_eq!(executor.execute(transactions[0], Some(&block.senders[0])), Ok(()));
    let mut alone: Vec<Option<executor::Speculation>> = Vec::new();
    for position in 1..10 {
        let (mut speculations, _) = crate::speculate_all(executor.context().clone(), &block.state, natives, (&[], &[]),
            &transactions[position..position + 1],
            &block.senders[position..position + 1],
            1,
        );
        alone.push(speculations.remove(0));
    }
    let mut committed: Vec<bool> = Vec::new();
    for speculation in alone {
        committed.push(match speculation {
            Some(speculation) => executor.commit(speculation, executor::Base::Moved),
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

fn ledger_fail(status: evm::PrecompileStatus, balance: U256) -> evm::NativeResult {
    evm::NativeResult { status, gas_used: 1000, gas_refund: 0, output: balance.to_be_bytes().to_vec() }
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
    ) -> evm::NativeResult {
        let mut to: Address = [0u8; 20];
        to.copy_from_slice(&input[12..32]);
        let amount = U256::from_be_slice(&input[32..64]);
        let account = journal.load_account(&LEDGER);
        let from_key = ledger_key(&call.caller);
        let to_key = ledger_key(&to);
        let (from_balance, _) = journal.sload(account, from_key);
        if from_balance.lt(amount) {
            return ledger_fail(evm::PrecompileStatus::Revert, from_balance);
        }
        let left = from_balance.sub(amount);
        let mut gas = 1000 + ledger_store_gas(journal.sstore(account, from_key, left), left);
        let (to_balance, _) = journal.sload(account, to_key);
        let (sum, overflow) = to_balance.overflowing_add(amount);
        if overflow {
            return ledger_fail(evm::PrecompileStatus::Failure, U256::ZERO);
        }
        gas += ledger_store_gas(journal.sstore(account, to_key, sum), sum);
        evm::NativeResult { status: evm::PrecompileStatus::Success, gas_used: gas, gas_refund: 0, output: Vec::new() }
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
fn ledger_transfers_into_one_balance_match_serial_execution() {
    let block = ledger_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = Ledger;
    let mut serial = ledger_executor(&block, &input, &natives);
    let mut position: usize = 0;
    while position < transactions.len() {
        assert_eq!(serial.execute(transactions[position], Some(&block.senders[position])), Ok(()));
        position += 1;
    }
    let (expected, _) = serial.finish();
    let (parallel, _) = match execute_block(&chainspec::BASE_MAINNET, &block.state, &natives, &input, 4) {
        Ok(done) => done,
        Err(error) => panic!("parallel block failed at {}: {:?}", error.transaction_index, error.error),
    };
    assert_eq!(parallel.receipts_root, expected.receipts_root);
    assert_eq!(parallel.gas_used, expected.gas_used);
    let pool_key = ledger_key(&block.holders[0]);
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
fn ledger_speculations_against_one_base_commit_unless_the_shared_balance_moved() {
    let block = ledger_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = Ledger;
    let mut executor = ledger_executor(&block, &input, &natives);
    assert_eq!(executor.execute(transactions[0], Some(&block.senders[0])), Ok(()));
    let mut alone: Vec<executor::Speculation> = Vec::new();
    for position in 1..11 {
        let (mut speculations, _) = crate::speculate_all(executor.context().clone(), &block.state, natives, (&[], &[]),
            &transactions[position..position + 1],
            &block.senders[position..position + 1],
            1,
        );
        match speculations.remove(0) {
            Some(speculation) => alone.push(speculation),
            None => panic!("speculation tainted"),
        }
    }
    let pool_key = ledger_key(&block.holders[0]);
    assert!(alone[0].reads.storage.iter().any(|read| read.slot == pool_key));
    assert!(alone[8].reads.storage.iter().all(|read| read.slot != pool_key));
    let mut committed: Vec<bool> = Vec::new();
    for speculation in alone {
        committed.push(executor.commit(speculation, executor::Base::Moved));
    }
    assert_eq!(committed, vec![true, false, false, false, false, false, true, false, true, false]);
}

#[test]
fn a_reader_sees_the_latest_earlier_value_with_the_credits_since() {
    use crate::memory::{Memory, Written};
    let number = U256::from_u64;
    let (address, key) = ([0xe1; 20], number(9));
    let memory = Memory::new();
    let put = |version: u32, writes: &[executor::AccountWrite], credits: &[(Address, U256)]| {
        let mut shown = Vec::new();
        memory.replace(version, &mut shown, Written { writes, codes: &[], credits });
        shown
    };
    let same = executor::AccountWrite { address, balance: None, nonce: None, code: None, cleared: false, storage: Vec::new() };
    let set = |value: u64| executor::AccountWrite { storage: vec![executor::SlotWrite { key, value: number(value), start: None, from_base: false }], ..same.clone() };
    let slot = |version: u32| memory.slot(&address, &key, version, || Some(number(100))).unwrap();
    let mut first = put(1, &[set(70)], &[]);
    put(3, &[set(75)], &[]);
    put(5, &[executor::AccountWrite { cleared: true, ..same.clone() }], &[]);
    put(6, &[executor::AccountWrite { cleared: true, ..set(1) }], &[]);
    assert_eq!([1, 2, 4, 6, 7].map(slot), [(number(100), true), (number(70), false), (number(75), false), (U256::ZERO, false), (number(1), false)]);
    memory.replace(1, &mut first, Written { writes: &[], codes: &[], credits: &[] });
    assert_eq!([2, 4, 7].map(slot), [(number(100), true), (number(75), false), (number(1), false)]);
    assert!(memory.slot(&address, &key, 2, || None).is_none());

    let payee = [0xe2; 20];
    let base = AccountInfo { balance: number(9), nonce: 3, code_hash: KECCAK_EMPTY };
    let account = |version: u32| memory.account(&payee, version, || Some(Some(base))).unwrap().0.map(|info| (info.balance, info.nonce));
    put(1, &[executor::AccountWrite { address: payee, balance: Some(number(4)), ..same.clone() }], &[]);
    put(2, &[], &[(payee, number(3)), (payee, number(2))]);
    put(3, &[executor::AccountWrite { address: payee, nonce: Some(8), ..same.clone() }], &[]);
    put(4, &[executor::AccountWrite { address: payee, balance: Some(U256::ZERO), nonce: Some(0), cleared: true, ..same }], &[]);
    assert_eq!([1, 2, 3, 4].map(account), [Some((number(9), 3)), Some((number(4), 3)), Some((number(9), 3)), Some((number(9), 8))]);
    assert_eq!(account(5), None);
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
    let (serial, _) = match execute_block(&chainspec::BASE_MAINNET, &state, &natives, &input, 1) {
        Ok(done) => done,
        Err(error) => panic!("serial block failed at {}: {:?}", error.transaction_index, error.error),
    };
    let (parallel, _) = match execute_block(&chainspec::BASE_MAINNET, &state, &natives, &input, 4) {
        Ok(done) => done,
        Err(error) => panic!("parallel block failed at {}: {:?}", error.transaction_index, error.error),
    };
    assert_eq!(parallel.receipts_root, serial.receipts_root);
    assert_eq!(parallel.gas_used, serial.gas_used);
    assert_eq!(parallel.receipts.len(), 10);
    let gap = transfer_tx(9, max_fee, &[0x90; 20], U256::from_u64(1), 30000);
    raws.push(gap);
    senders.push(chained);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(senders.as_slice());
    for workers in [1, 4] {
        let error = execute_block(&chainspec::BASE_MAINNET, &state, &natives, &input, workers).err().map(|error| (error.transaction_index, error.error));
        assert_eq!(error, Some((10, executor::TxError::NonceMismatch)));
    }
}

#[test]
fn a_pointer_chase_over_late_answers_executes_each_transaction_once() {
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
    let parked = Arc::new(Parked::new());
    let source = RefCell::new(SlowSource {
        inner: LaggingSource::new(&state),
    });
    let (parallel, report) =
        match served(&parked, &source, &natives, &input, 4) {
            Ok(done) => done,
            Err(error) => panic!("parallel block failed at {}: {:?}", error.transaction_index, error.error),
        };
    assert_eq!(parallel.receipts_root, expected.receipts_root);
    assert_eq!(parallel.gas_used, expected.gas_used);
    db.apply(&parallel.state);
    assert_eq!(db.storage_value(&chaser, U256::from_u64(100)), U256::from_u64(6));
    assert_eq!(report.executions + report.led + report.refused, 2);
}

const FAR_SLOT: u64 = 15;

#[derive(Clone, Copy, PartialEq)]
enum Sign {
    Asked(U256),
    Written(U256),
}

struct WithheldSource<'a> {
    inner: LaggingSource<'a>,
    withheld: (Address, U256),
    until: Sign,
    released: bool,
    patience: std::time::Instant,
}

impl<'a> Source for WithheldSource<'a> {
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        self.released |= self.until == Sign::Asked(*slot);
        if (*address, *slot) == self.withheld && !self.released && self.patience.elapsed().as_secs() < 20 {
            return Read::Pending(0);
        }
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
        self.inner.code(code_hash)
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.inner.block_hash(number)
    }

    fn progress(&mut self, wait: bool) -> bool {
        self.inner.progress(wait) || !self.released
    }

    fn written(&mut self, places: &[crate::park::Place]) {
        self.released |= places.iter().any(|(_, slot)| slot.is_some_and(|slot| self.until == Sign::Written(U256(slot))));
    }
}

fn stored_while_withheld(contracts: [(Address, Vec<u8>); 2], slots: &[(Address, u64, u64)], withheld: (Address, u64), until: Sign) -> U256 {
    let vector = &BLOCKS[0];
    let deposit = raw_transactions(vector).remove(0);
    let mut state = shared_state(vector);
    let caller = contracts[0].0;
    let sender: Address = [0x61; 20];
    for (address, code) in contracts {
        let code_hash = keccak::keccak256(code.as_slice());
        state.codes.insert(code_hash, code);
        state.accounts.insert(address, Some(AccountInfo { balance: U256::from_u64(0), nonce: 1, code_hash }));
    }
    for (address, slot, value) in slots {
        state.storage.insert((*address, U256::from_u64(*slot).0), U256::from_u64(*value));
    }
    let ether = U256::from_u64(1_000_000_000_000_000_000);
    state.accounts.insert(sender, Some(AccountInfo { balance: ether, nonce: 0, code_hash: KECCAK_EMPTY }));
    let max_fee = word(vector.base_fee).add(word(vector.base_fee));
    let first = match types::decode(deposit.as_slice()) {
        Ok(first) => first.from,
        Err(_) => panic!("deposit does not decode"),
    };
    let raws: Vec<Vec<u8>> = vec![deposit, call_tx(0, max_fee, &caller, U256::from_u64(0), 200000, &[])];
    let senders: Vec<Address> = vec![first, sender];
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(senders.as_slice());
    let (serial, _) = match execute_block(&chainspec::BASE_MAINNET, &state, &NoNatives, &input, 1) {
        Ok(done) => done,
        Err(error) => panic!("serial block failed at {}: {:?}", error.transaction_index, error.error),
    };
    let source = RefCell::new(WithheldSource {
        inner: LaggingSource::new(&state),
        withheld: (withheld.0, U256::from_u64(withheld.1)),
        until,
        released: false,
        patience: std::time::Instant::now(),
    });
    let (parallel, _) = match served(&Arc::new(Parked::new()), &source, &NoNatives, &input, 4) {
        Ok(done) => done,
        Err(error) => panic!("parallel block failed at {}: {:?}", error.transaction_index, error.error),
    };
    assert_eq!(parallel.receipts_root, serial.receipts_root);
    assert!(source.borrow().patience.elapsed().as_secs() < 20, "the sign never came while the slot was withheld");
    let mut db = prestate(vector);
    db.apply(&parallel.state);
    db.storage_value(&caller, U256::from_u64(100))
}

#[test]
fn a_slot_behind_a_failed_check_is_asked_for_while_the_transaction_still_waits() {
    let (caller, checker): (Address, Address) = ([0xe1; 20], [0xe2; 20]);
    let mut calling: Vec<u8> = (0..8u8).flat_map(|slot| [0x60, slot, 0x54, 0x50]).chain([0x60, 0].repeat(5)).chain([0x73]).collect();
    calling.extend_from_slice(&checker);
    calling.extend_from_slice(&[0x5a, 0xf1, 0x60, 73, 0x57, 0x60, 0, 0x60, 0, 0xfd, 0x5b, 0x60, FAR_SLOT as u8, 0x54, 0x60, 100, 0x55, 0x00]);
    let checking = vec![0x60, 0, 0x54, 0x60, 11, 0x57, 0x60, 0, 0x60, 0, 0xfd, 0x5b, 0x00];
    let slots: Vec<(Address, u64, u64)> = (0..8).map(|slot| (caller, slot, 0)).chain([(caller, FAR_SLOT, 77), (caller, 100, 0), (checker, 0, 1)]).collect();
    let stored = stored_while_withheld([(caller, calling), (checker, checking)], &slots, (checker, 0), Sign::Asked(U256::from_u64(FAR_SLOT)));
    assert_eq!(stored, U256::from_u64(77));
}

#[test]
fn a_changed_slot_is_reported_while_its_transaction_still_waits() {
    let (writer, idle): (Address, Address) = ([0xe1; 20], [0xe2; 20]);
    let writing = vec![0x60, 5, 0x60, 1, 0x55, 0x60, FAR_SLOT as u8, 0x54, 0x60, 100, 0x55, 0x00];
    let slots = [(writer, 1, 4), (writer, FAR_SLOT, 77), (writer, 100, 0)];
    let stored = stored_while_withheld([(writer, writing), (idle, vec![0x00])], &slots, (writer, FAR_SLOT), Sign::Written(U256::from_u64(1)));
    assert_eq!(stored, U256::from_u64(77));
}

struct JitterSource<'a> {
    state: &'a VectorState,
    seed: u64,
    clock: u64,
    due: HashMap<Vec<u8>, u64>,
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
        JitterSource { state, seed, clock: 0, due: HashMap::default() }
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
                self.due.insert(key, due);
                due
            }
        };
        due <= self.clock
    }
}

impl<'a> Source for JitterSource<'a> {
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        if self.arrived(account_key(address)) { Read::of(self.state.account(address)) } else { Read::Pending(0) }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        if self.arrived(slot_key(address, slot)) { Read::of(self.state.storage(address, slot)) } else { Read::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
        if self.arrived(code_key(code_hash)) { Read::of(self.state.code(code_hash)) } else { Read::Pending(0) }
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
fn jittered_reads_leave_mainnet_blocks_at_node_receipts_and_state() {
    let parked = Arc::new(Parked::new());
    let mut seed: u64 = 1;
    while seed <= 3 {
        for vector in BLOCKS.iter() {
            for workers in [1usize, 4, 16] {
                let raws = raw_transactions(vector);
                let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
                let input = block_input(vector, transactions.as_slice());
                let state = shared_state(vector);
                let natives = NoNatives;
                let source = RefCell::new(JitterSource::new(&state, seed * 7919 + workers as u64));
                parked.clear();
                let (output, _) =
                    match served(&parked, &source, &natives, &input, workers) {
                        Ok(done) => done,
                        Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
                    };
                assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
                assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
                let mut db = prestate(vector);
                db.apply(&output.state);
                assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
            }
        }
        seed += 1;
    }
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
    fn account(&self, _stripe: usize, address: &Address) -> Option<Option<AccountInfo>> {
        if !self.holds(address) {
            return None;
        }
        self.answers.fetch_add(1, Ordering::Relaxed);
        match self.state.account(address) {
            Some(value) => Some(value),
            None => None,
        }
    }

    fn storage(&self, _stripe: usize, address: &Address, slot: &U256) -> Option<U256> {
        if !self.holds(&slot.to_be_bytes()) {
            return None;
        }
        self.answers.fetch_add(1, Ordering::Relaxed);
        match self.state.storage(address, slot) {
            Some(value) => Some(value),
            None => None,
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
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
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

#[test]
fn a_reader_releases_the_lens_between_blocks_and_bypasses_cells_on_hits() {
    let parked = Arc::new(Parked::new());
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
        parked.serve(&source, 0, &mut || {
            assert_eq!(parked.within(&crate::Key::Account(address), &mut wait).and_then(crate::Value::account), Some(Some(info)));
            assert_eq!(parked.within(&crate::Key::Slot(address, slot.0), &mut wait).and_then(crate::Value::slot), Some(value));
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
    let parked = Arc::new(Parked::new());
    for (index, vector) in BLOCKS.iter().enumerate() {
        for workers in [1usize, 4, 8, 16] {
            let raws = raw_transactions(vector);
            let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
            let input = block_input(vector, transactions.as_slice());
            let state = shared_state(vector);
            let natives = NoNatives;
            let lens = Arc::new(PartialLens { state: shared_state(vector), salt: (index * 16 + workers) as u8, answers: AtomicU64::new(0) });
            let source = RefCell::new(LendingSource { inner: JitterSource::new(&state, 31 + workers as u64), lens, lent: false, loans: 0, hunger: 0 });
            parked.clear();
            let (output, _) =
                match served(&parked, &source, &natives, &input, workers) {
                    Ok(done) => done,
                    Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
                };
            assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
            assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
            let mut db = prestate(vector);
            db.apply(&output.state);
            assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
            let source = source.into_inner();
            assert!(!source.lent && Arc::strong_count(&source.lens) == 1);
            answers += source.lens.answers.load(Ordering::Relaxed);
            loans += source.loans;
        }
    }
    assert!(answers > 500 && loans as usize >= 4 * BLOCKS.len(), "answers {answers} loans {loans}");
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
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        self.fetches += 1;
        if self.held.contains(address) {
            return Read::of(self.state.account(address));
        }
        let next = self.tokens.len() as u64 + 1;
        self.tokens.insert(*address, next);
        self.inflight.push_back(*address);
        Read::Pending(next)
    }

    fn storage(&mut self, _address: &Address, _slot: &U256) -> Read<U256> {
        Read::Failed
    }

    fn code(&mut self, _code_hash: &B256) -> Read<Vec<u8>> {
        Read::Failed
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
    fn account(&self, _stripe: usize, _address: &Address) -> Option<Option<AccountInfo>> {
        None
    }

    fn storage(&self, _stripe: usize, _address: &Address, _slot: &U256) -> Option<U256> {
        None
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
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        match self.ask(account_key(address)) {
            None => Read::of(self.state.account(address)),
            Some(token) => Read::Pending(token),
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        match self.ask(slot_key(address, slot)) {
            None => Read::of(self.state.storage(address, slot)),
            Some(token) => Read::Pending(token),
        }
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
        match self.ask(code_key(code_hash)) {
            None => Read::of(self.state.code(code_hash)),
            Some(token) => Read::Pending(token),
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
            let parked = Arc::new(Parked::new());
            let source = RefCell::new(OnePageSource { state: &state, held: None, loading: None, spare: true, lent: false, reads: 0, fetches: 0, polls: 0, landed: Vec::new() });
            let output = match served(&parked, &source, &natives, &input, workers) {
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
    let parked = Arc::new(Parked::new());
    let source = RefCell::new(QueuedSource { state: &state, tokens: HashMap::default(), inflight: VecDeque::new(), held: HashSet::default(), landed: Vec::new(), fetches: 0 });
    std::thread::scope(|scope| {
        for address in addresses.iter() {
            let parked = &parked;
            scope.spawn(move || {
                assert_eq!(StateReader::account(parked.as_ref(), address), state_of(vector, address));
                parked.leave();
            });
        }
        parked.serve(&source, count as u32, &mut || false);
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

fn play(stage: &Stage, parked: &Arc<Parked>, source: &RefCell<JitterSource<'_>>, workers: usize) -> BlockOutput {
    let vector = &BLOCKS[0];
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(vector, transactions.as_slice());
    input.senders = Senders::Known(stage.senders.as_slice());
    let natives = NoNatives;
    match served(parked, source, &natives, &input, workers) {
        Ok((output, _)) => output,
        Err(error) => panic!("block failed at {}: {:?}", error.transaction_index, error.error),
    }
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
            let parked = Arc::new(Parked::new());
            let source = RefCell::new(JitterSource::new(&deposits.state, seed));
            assert_eq!(play(&deposits, &parked, &source, 1).receipts_root, first.receipts_root);
            parked.clear();
            let source = RefCell::new(JitterSource::new(&calls.state, 100 + seed));
            assert_eq!(play(&calls, &parked, &source, 1).receipts_root, second.receipts_root);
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
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        self.asked += 1;
        if self.asked == 1 { Read::Pending(7) } else { Read::of(self.state.account(address)) }
    }

    fn storage(&mut self, _address: &Address, _slot: &U256) -> Read<U256> {
        Read::Failed
    }

    fn code(&mut self, _code_hash: &B256) -> Read<Vec<u8>> {
        Read::Failed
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
    let parked = Arc::new(Parked::new());
    let source = RefCell::new(Forgetful { state: &state, asked: 0 });
    std::thread::scope(|scope| {
        scope.spawn(|| {
            assert_eq!(StateReader::account(parked.as_ref(), &address), state.account(&address));
            parked.leave();
        });
        parked.serve(&source, 1, &mut || false);
    });
    assert!(source.borrow().asked >= 2 && parked.stats().repeats >= 1);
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
            crate::speculate_all(guessed.clone(), &state, natives, (&[], &[]), &transactions[position..position + 1], &senders[position..position + 1], 1);
        committed.push(match speculations.remove(0) {
            Some(speculation) => executor.commit(speculation, executor::Base::Moved),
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
            Some(speculation) => executor.commit(speculation, executor::Base::Moved),
            None => false,
        })
        .collect()
}

#[test]
fn a_passed_deadline_stops_new_executions_and_returns_only_executed_speculations() {
    let block = credit_block();
    let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(block.senders.as_slice());
    let natives = NoNatives;
    let context = credit_executor(&block, &input, &natives).context().clone();
    let crew = crate::Crew::new(Arc::new(Parked::new()));
    let source = RefCell::new(JitterSource::new(&block.state, 1));
    let batch = |limit: Option<u64>| {
        crew.base().limit(limit);
        crew.speculate(context.clone(), natives, (&[], &[]), &transactions[1..], &block.senders[1..], &source, 4)
    };
    let (halted, report) = batch(Some(0));
    assert_eq!(report.executions, 0);
    assert!(halted.iter().all(Option::is_none));
    let (resumed, _) = batch(None);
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
    let context = credit_executor(&block, &input, &natives).context().clone();
    let patient = Patient { state: &block.state, asked: AtomicU64::new(0) };
    let (speculations, report) = crate::speculate_all(context.clone(), &patient, natives, (&[], &[]), &transactions[1..], &block.senders[1..], 1);
    assert!(report.executions >= 1 && report.executions <= 4);
    assert_eq!(speculations.iter().filter(|speculation| speculation.is_some()).count() as u32, report.executions);
}

#[derive(Default)]
struct Beat {
    progressed: Arc<AtomicU64>,
    written: Arc<AtomicU64>,
}

impl Source for Beat {
    fn account(&mut self, _address: &Address) -> Read<Option<AccountInfo>> {
        Read::Failed
    }

    fn storage(&mut self, _address: &Address, _slot: &U256) -> Read<U256> {
        Read::Failed
    }

    fn code(&mut self, _code_hash: &B256) -> Read<Vec<u8>> {
        Read::Failed
    }

    fn block_hash(&mut self, _number: u64) -> Option<B256> {
        None
    }

    fn written(&mut self, places: &[crate::park::Place]) {
        let _ = self.written.fetch_add(places.len() as u64, Ordering::AcqRel);
    }

    fn progress(&mut self, _wait: bool) -> bool {
        let _ = self.progressed.fetch_add(1, Ordering::AcqRel);
        false
    }
}

fn woken(heard: &Arc<AtomicU64>, source: Beat, wake: impl Fn(&Parked) + Send) {
    let parked = Arc::new(Parked::new());
    let source = RefCell::new(source);
    std::thread::scope(|scope| {
        let parked = &parked;
        scope.spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let before = heard.load(Ordering::Acquire);
            wake(parked);
            let began = sys::time::monotonic_nanos();
            while heard.load(Ordering::Acquire) == before && sys::time::monotonic_nanos() - began < 5_000_000_000 {
                std::thread::yield_now();
            }
            let after = heard.load(Ordering::Acquire);
            parked.leave();
            assert!(after > before);
        });
        parked.serve(&source, 1, &mut || false);
    });
}

#[test]
fn a_nudge_makes_a_sleeping_server_look_again() {
    let beat = Beat::default();
    woken(&beat.progressed.clone(), beat, |parked| parked.nudge());
}

#[test]
fn an_announced_write_wakes_a_sleeping_server() {
    let beat = Beat::default();
    woken(&beat.written.clone(), beat, |parked| parked.will_write(&[0x5d; 20], &U256::from_u64(3)));
}

#[test]
fn parked_reads_give_up_at_the_cutoff_and_find_the_value_once_it_lands() {
    let parked = Arc::new(Parked::new());
    let address: Address = [0x5c; 20];
    let info = AccountInfo { balance: U256::from_u64(7), nonce: 3, code_hash: KECCAK_EMPTY };
    assert!(!parked.expired());
    parked.limit(Some(0));
    assert!(parked.expired());
    parked.limit(Some(2_000_000));
    assert_eq!(parked.account(&address), None);
    parked.put(&crate::Key::Account(address), crate::Value::Account(Some(info)));
    parked.wake();
    assert_eq!(parked.account(&address), Some(Some(info)));
    parked.limit(None);
    assert!(!parked.expired());
    assert_eq!(parked.account(&address), Some(Some(info)));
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
            let parked = Arc::new(Parked::new());
            let source = RefCell::new(JitterSource::new(&stage.state, 77 + workers as u64));
            let output = play(&stage, &parked, &source, workers);
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
        }
    }
}

fn played(crew: &crate::Crew<NoNatives>, stage: &Stage, seed: u64, workers: usize) -> Result<(BlockOutput, crate::Report), (usize, executor::TxError)> {
    crew.base().clear();
    let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
    let mut input = block_input(&BLOCKS[0], transactions.as_slice());
    input.senders = Senders::Known(stage.senders.as_slice());
    let source = RefCell::new(JitterSource::new(&stage.state, seed));
    crate::execute_block_crewed(&chainspec::BASE_MAINNET, crew, &source, &NoNatives, &input, workers).map_err(|error| (error.transaction_index, error.error))
}

#[test]
fn a_block_whose_calls_all_change_one_slot_ends_as_in_order() {
    let meter: Address = [0xe9; 20];
    let multiply_add_and_mark_the_old_value: Vec<u8> = vec![
        0x5f, 0x54, 0x80, 0x5f, 0x35, 0x02, 0x60, 0x20, 0x35, 0x01, 0x5f, 0x55, 0x60, 0x20, 0x35, 0x90, 0x60, 0xff, 0x16, 0x61, 0x10, 0x00, 0x01, 0x55, 0x00,
    ];
    let max_fee = word(BLOCKS[0].base_fee).add(word(BLOCKS[0].base_fee));
    let mut slots: Vec<(u64, u64)> = (0..256).map(|slot| (0x1000 + slot, 0)).collect();
    slots.push((0, 5));
    let crew: crate::Crew<NoNatives> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    let mut dice: u64 = 0x2545f4914f6cdd1d;
    let mut roll = move |bound: u64| {
        dice ^= dice << 13;
        dice ^= dice >> 7;
        dice ^= dice << 17;
        dice % bound
    };
    let mut refused: u32 = 0;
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
        refused += report.refused;
    }
    assert!(refused < 3_200 / 4, "{refused} of 3200 calls run again in order");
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
    let crew: crate::Crew<NoNatives> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    for workers in [1usize, 2, 4, 8] {
        for seed in 0..12u64 {
            let (output, _) = played(&crew, &stage, seed, workers).unwrap();
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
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
    let crew: crate::Crew<NoNatives> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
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
    let crew: crate::Crew<NoNatives> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    for to in [[0x20; 20], coded] {
        let mut stage = stage(&[(counter, vec![0x5f, 0x54, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x00], Vec::new())], &[counter; 6]);
        stage.raws[2] = transfer_tx(0, max_fee, &to, U256::from_u64(1), 21_000);
        stage.state.accounts.insert(coded, Some(AccountInfo { nonce: 1, balance: U256::ZERO, code_hash: [0x77; 32] }));
        for workers in [1usize, 2, 4] {
            for seed in 0..8u64 {
                let (_, report) = played(&crew, &stage, seed, workers).unwrap();
                assert!(report.led > 0);
            }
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
    let crew: crate::Crew<NoNatives> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    let mut led: u32 = 0;
    for workers in [1usize, 2, 4, 8] {
        for seed in 0..12u64 {
            let (output, report) = played(&crew, &stage, seed, workers).unwrap();
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
            led += report.led;
        }
    }
    assert!(led > 0);
}

struct Busy<S> {
    inner: S,
}

impl<S: Source> Source for Busy<S> {
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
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
    let crew: crate::Crew<NoNatives> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
    for workers in [1usize, 4, 8] {
        for seed in 0..4u64 {
            crew.base().clear();
            let source = RefCell::new(Busy { inner: JitterSource::new(&stage.state, seed) });
            let result = crate::execute_block_crewed(&chainspec::BASE_MAINNET, &crew, &source, &NoNatives, &input, workers);
            let Ok((output, _)) = result else { panic!("{workers} workers, seed {seed}") };
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
        }
    }
}

#[test]
fn a_stride_of_one_block_ends_as_in_order() {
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
            let Ok(plan) = crate::plan_stride(&chainspec::BASE_MAINNET, &blocks, &natives) else { panic!("plan") };
            let mut sealed = Vec::new();
            let result = crate::execute_stride(&chainspec::BASE_MAINNET, &crew, &source, &blocks, &natives, plan, workers, below, |_, _, diff, receipts| sealed.push((diff, receipts)));
            let Ok(_) = result else { panic!("{workers} workers, seed {seed}") };
            let (diff, pending) = sealed.pop().unwrap();
            let output = pending.finish(diff);
            assert_eq!(output.receipts_root, expected.receipts_root);
            assert_eq!(ordered(&output.state), ordered(&expected.state));
        }
    }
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
        let crew: crate::Crew<NoNatives> = crate::Crew::new(std::sync::Arc::new(Parked::new()));
        let transactions: Vec<&[u8]> = stage.raws.iter().map(|raw| raw.as_slice()).collect();
        let mut input = block_input(&BLOCKS[0], transactions.as_slice());
        input.senders = Senders::Known(stage.senders.as_slice());
        let source = RefCell::new(LaggingSource::new(&stage.state));
        let (output, report) = crate::execute_block_crewed(&chainspec::BASE_MAINNET, &crew, &source, &NoNatives, &input, 4).map_err(|error| error.transaction_index).unwrap();
        assert_eq!(output.receipts_root, expected.receipts_root);
        assert_eq!(ordered(&output.state), ordered(&expected.state));
        assert_eq!(report.transactions as usize, 1 + calls);
        assert!(source.borrow().waits < 20, "{} waits", source.borrow().waits);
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
    ) -> evm::NativeResult {
        evm::NativeResult { status: evm::PrecompileStatus::Success, gas_used: 1324, gas_refund: 0, output: Vec::new() }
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
        let (done, report) = {
            let source = RefCell::new(JitterSource::new(&stage.state, 1 + next(1024) as u64));
            let mut sealed = Vec::new();
            let below = Layered { base: crew.base().settled(&source), over: VectorState::default(), wiped: HashSet::default() };
            let Ok(plan) = crate::plan_stride(&chain, &blocks, &natives) else { panic!("plan {run}") };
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
        made += report.transactions as usize;
        rerun += report.refused as usize;
        for ((i, block), (diff, pending)) in blocks.iter().enumerate().zip(done) {
            let db = crate::ReaderDb::new(&stage.state);
            let (expected, _) =
                executor::execute_block(&chain, db, &natives[i], block).unwrap_or_else(|e| panic!("serial {i} {} {:?}", e.transaction_index, e.error));
            let (single, _) = crate::execute_block(&chain, &stage.state, &natives[i], block, workers)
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
fn hints_nobody_served_leave_no_waiting_cell_and_more_than_the_queue_holds_still_read_right() {
    let parked = Parked::new();
    let holder: Address = [0xe5; 20];
    let mut state = shared_state(&BLOCKS[0]);
    let slots: Vec<U256> = (0..3000).map(U256::from_u64).collect();
    for slot in slots.iter() {
        state.storage.insert((holder, slot.0), slot.add(U256::ONE));
    }
    for _ in 0..2 {
        parked.clear();
        let source = RefCell::new(LaggingSource::new(&state));
        parked.ask_for(&source, slots.iter().map(|slot| crate::Key::Slot(holder, slot.0)));
        assert_eq!(source.borrow().landed.len(), slots.len());
    }
    parked.clear();
    let source = RefCell::new(JitterSource::new(&state, 7));
    parked.ask_for(&source, slots.iter().map(|slot| crate::Key::Slot(holder, slot.0)));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for slot in slots.iter().rev() {
                assert_eq!(StateReader::storage(&parked, &holder, slot), Some(slot.add(U256::ONE)));
            }
            parked.leave();
        });
        parked.serve(&source, 1, &mut || false);
    });
}
