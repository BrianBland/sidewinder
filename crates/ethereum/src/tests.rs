use std::cell::RefCell;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

use bal::Bal;
use chainspec::EthereumConfig;
use evm::AccountInfo;
use evm::Address;
use evm::NativeSet;
use evm::NoNatives;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::Senders;
use executor::TxError;
use keyed::HashMap;
use keyed::HashSet;
use payload::Withdrawal;
use sched::Fetch;
use sched::Lane;
use sched::Lanes;
use sched::OwnedNatives;
use sched::Parked;
use sched::SharedNatives;
use sched::Source;
use sched::StateReader;
use types::Header;
use u256::U256;

use crate::blob_base_fee;
use crate::build_list;
use crate::check_body;
use crate::check_header;
use crate::execute_block;
use crate::execute_block_served;
use crate::foretell;
use crate::groups::BUILDER_DEPOSITS_ADDRESS;
use crate::groups::BUILDER_EXITS_ADDRESS;
use crate::groups::WITHDRAWALS_ADDRESS;
use crate::next_excess_blob_gas;
use crate::read_list;
use crate::requests::add_deposits;
use crate::requests_hash;
use crate::BlockError;
use crate::EthBlock;
use crate::EthOutput;
use crate::Rules;

pub(crate) const COUNTER: Address = [0xc0; 20];
pub(crate) const COINBASE: Address = [0xcb; 20];
const LARGE: u128 = 1_000_000_000_000_000_000_000;

#[derive(Default)]
pub(crate) struct World {
    pub(crate) accounts: HashMap<Address, AccountInfo>,
    pub(crate) slots: HashMap<(Address, [u64; 4]), U256>,
    codes: HashMap<B256, Vec<u8>>,
    lost: OnceLock<Address>,
}

impl World {
    pub(crate) fn deploy(&mut self, address: Address, code: &[u8]) {
        let code_hash = keccak::keccak256(code);
        self.codes.insert(code_hash, code.to_vec());
        self.accounts.insert(address, AccountInfo { balance: U256::ZERO, nonce: 1, code_hash });
    }
}

impl StateReader for World {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        if self.lost.get() == Some(address) { None } else { Some(self.accounts.get(address).copied()) }
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        Some(self.slots.get(&(*address, slot.0)).copied().unwrap_or(U256::ZERO))
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.codes.get(code_hash).cloned()
    }

    fn block_hash(&self, _number: u64) -> Option<B256> {
        Some([9u8; 32])
    }
}

pub(crate) fn person(at: usize) -> Address {
    let mut address = [0xaau8; 20];
    address[18] = (at >> 8) as u8;
    address[19] = at as u8;
    address
}

pub(crate) fn signed(nonce: u64, to: &Address, value: u64, gas_limit: u64, data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = vec![2];
    let whole = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, 1);
    rlp::encode_u64(&mut out, nonce);
    rlp::encode_u64(&mut out, 2);
    rlp::encode_u64(&mut out, 1_000);
    rlp::encode_u64(&mut out, gas_limit);
    rlp::encode_bytes(&mut out, to.as_slice());
    rlp::encode_u64(&mut out, value);
    rlp::encode_bytes(&mut out, data);
    let accesses = rlp::begin_list(&mut out);
    rlp::end_list(&mut out, accesses);
    rlp::encode_u64(&mut out, 0);
    rlp::encode_u64(&mut out, 1);
    rlp::encode_u64(&mut out, 1);
    rlp::end_list(&mut out, whole);
    out
}

pub(crate) struct Scene {
    pub(crate) world: World,
    pub(crate) raws: Vec<Vec<u8>>,
    pub(crate) senders: Vec<Address>,
    pub(crate) withdrawals: Vec<Withdrawal>,
}

pub(crate) fn increments() -> Vec<u8> {
    vec![0x5f, 0x54, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x33, 0x54, 0x50, 0x43, 0x33, 0x55, 0x60, 0x20, 0x5f, 0xa0, 0x00]
}

pub(crate) fn scene(count: usize) -> Scene {
    let mut world = World::default();
    world.deploy(COUNTER, increments().as_slice());
    world.deploy(WITHDRAWALS_ADDRESS, &[0x60, 0x03, 0x5f, 0xf3]);
    world.deploy([0x00, 0x00, 0xbb, 0xdd, 0xc7, 0xce, 0x48, 0x86, 0x42, 0xfb, 0x57, 0x9f, 0x8b, 0x00, 0xf3, 0xa5, 0x90, 0x00, 0x72, 0x51], &[0x00]);
    let mut raws: Vec<Vec<u8>> = Vec::new();
    let mut senders: Vec<Address> = Vec::new();
    let mut nonces: HashMap<Address, u64> = HashMap::default();
    for at in 0..count {
        let sender = person(at % (count / 2 + 1));
        world.accounts.insert(sender, AccountInfo { balance: U256::from_u128(LARGE), nonce: 0, code_hash: KECCAK_EMPTY });
        let nonce = nonces.get(&sender).copied().unwrap_or(0);
        nonces.insert(sender, nonce + 1);
        raws.push(match at % 3 {
            0 => signed(nonce, &COUNTER, 0, 200_000, &[]),
            1 => signed(nonce, &person(at + 1), 5, 21_000, &[]),
            _ => signed(nonce, &[0x77; 20], 7, 30_000, &[]),
        });
        senders.push(sender);
    }
    let withdrawals = vec![
        Withdrawal { index: 4, validator_index: 5, address: [0x77; 20], amount: 3 },
        Withdrawal { index: 5, validator_index: 5, address: [0x78; 20], amount: 0 },
        Withdrawal { index: 6, validator_index: 6, address: person(0), amount: 1 },
    ];
    Scene { world, raws, senders, withdrawals }
}

pub(crate) fn plain_header<'a>() -> Header<'a> {
    Header {
        parent_hash: [1u8; 32],
        ommers_hash: keccak::keccak256(&[0xc0]),
        beneficiary: COINBASE,
        state_root: [2u8; 32],
        transactions_root: [0u8; 32],
        receipts_root: [0u8; 32],
        logs_bloom: [0u8; 256],
        difficulty: U256::ZERO,
        number: 100,
        gas_limit: 60_000_000,
        gas_used: 0,
        timestamp: 1_770_000_012,
        extra_data: b"lode",
        mix_hash: [6u8; 32],
        nonce: [0u8; 8],
        base_fee: Some(U256::from_u64(100)),
        withdrawals_root: Some([0u8; 32]),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some([8u8; 32]),
        requests_hash: Some([0u8; 32]),
        block_access_list_hash: None,
        slot_number: None,
    }
}

fn rules() -> Rules {
    Rules::at(&EthereumConfig::mainnet(), 1_770_000_012).unwrap()
}

impl Scene {
    fn block(&self) -> EthBlock<'_> {
        EthBlock::assemble(plain_header(), self.raws.iter().map(|raw| raw.as_slice()).collect(), self.withdrawals.clone())
    }

    fn sealed(&self) -> (EthBlock<'_>, Vec<u8>, EthOutput) {
        let mut block = self.block();
        let mut output = build_list(&rules(), &self.world, &NoNatives, &block, Senders::Known(self.senders.as_slice())).unwrap();
        block.header.gas_used = output.gas_used;
        block.header.receipts_root = output.receipts_root;
        block.header.logs_bloom = output.logs_bloom;
        block.header.requests_hash = Some(requests_hash(output.requests.as_slice()));
        let list = output.list.take().unwrap();
        (block, list, output)
    }

    fn run(&self, block: &EthBlock, list: Option<&Bal>, workers: usize) -> Result<EthOutput, BlockError> {
        execute_block(&rules(), &self.world, &NoNatives, &SharedNatives { natives: &NoNatives }, block, list, Senders::Known(self.senders.as_slice()), workers)
    }
}

fn parse<'a>(raw: &'a [u8], block: &EthBlock) -> Bal<'a> {
    Bal::parse(raw, block.transactions.len(), u64::MAX / 2).unwrap()
}

#[test]
fn every_way_to_run_a_block_gives_the_same_receipts_and_state() {
    for count in [0usize, 1, 2, 47] {
        let scene = scene(count);
        let (block, raw, serial) = scene.sealed();
        let list = parse(raw.as_slice(), &block);
        assert_eq!(serial.requests, vec![vec![1u8, 0, 0, 0]]);
        for workers in [1usize, 2, 7] {
            let listed = scene.run(&block, Some(&list), workers).unwrap();
            let scheduled = scene.run(&block, None, workers).unwrap();
            for output in [&listed, &scheduled] {
                assert_eq!(output.receipts_root, serial.receipts_root);
                assert_eq!(output.receipts.len(), count);
                assert_eq!(output.requests, serial.requests);
            }
            let after = list.at(block.last_index() + 1, &scene.world);
            for change in scheduled.state.unwrap().accounts.iter() {
                assert_eq!(after.account(&change.address), Some(Some(change.info)));
                for (key, value) in change.storage.iter() {
                    assert_eq!(after.storage(&change.address, key), Some(*value));
                }
            }
        }
    }
}

fn amsterdam(requests: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<bool>), BlockError> {
    let mut scene = scene(0);
    for target in [BUILDER_DEPOSITS_ADDRESS, BUILDER_EXITS_ADDRESS] {
        scene.world.deploy(target, &[0x00]);
    }
    scene.world.deploy(WITHDRAWALS_ADDRESS, requests);
    scene.withdrawals.push(Withdrawal { index: 7, validator_index: 7, address: WITHDRAWALS_ADDRESS, amount: 2 });
    let mut block = scene.block();
    block.header.slot_number = Some(9);
    let rules = Rules::at(&EthereumConfig::mainnet(), 1_900_000_000).unwrap();
    let output = build_list(&rules, &scene.world, &NoNatives, &block, Senders::Known(&[]))?;
    let raw = output.list.unwrap();
    let list = parse(raw.as_slice(), &block);
    Ok((output.requests, [0x77u8, 0x78, 0x79].iter().map(|byte| list.place(&[*byte; 20]).is_some()).collect()))
}

#[test]
fn a_withdrawal_of_nothing_is_in_the_list() {
    assert_eq!(amsterdam(&[0x00]).unwrap(), (Vec::new(), vec![true, true, false]));
}

#[test]
fn requests_are_collected_after_the_withdrawals_are_paid() {
    let (requests, _) = amsterdam(&[0x47, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]).unwrap();
    let mut body = vec![1u8];
    body.extend_from_slice(&[0; 28]);
    body.extend_from_slice(&2_000_000_000u32.to_be_bytes());
    assert_eq!(requests, vec![body]);
}

#[test]
fn a_block_whose_request_call_fails_is_refused() {
    assert!(matches!(amsterdam(&[0xfe]), Err(BlockError::SystemCall { target: WITHDRAWALS_ADDRESS, .. })));
}

#[test]
fn a_list_of_another_block_or_length_is_refused() {
    let long = scene(9);
    let (block, raw, _) = long.sealed();
    let short = scene(8);
    let (other, other_raw, _) = short.sealed();
    assert_eq!(long.run(&block, Some(&parse(other_raw.as_slice(), &other)), 2).err(), Some(BlockError::ListIndices));
    assert_eq!(short.run(&other, Some(&parse(raw.as_slice(), &block)), 2).err(), Some(BlockError::ListIndices));
    let mut swapped = scene(9);
    swapped.raws[1] = signed(0, &person(2), 6, 21_000, &[]);
    let (changed, _, _) = swapped.sealed();
    let fault = swapped.run(&changed, Some(&parse(raw.as_slice(), &changed)), 2).err();
    assert!(matches!(fault, Some(BlockError::ListMismatch { .. })), "{fault:?}");
}

#[test]
fn execution_stops_when_the_gas_of_the_header_is_spent() {
    let scene = scene(40);
    let (mut block, raw, _) = scene.sealed();
    block.header.gas_used = 21_000 * 3;
    let list = parse(raw.as_slice(), &block);
    assert_eq!(scene.run(&block, Some(&list), 1).err(), Some(BlockError::GasUsed));
    assert_eq!(scene.run(&block, Some(&list), 4).err(), Some(BlockError::GasUsed));
    assert_eq!(scene.run(&block, None, 4).err(), Some(BlockError::GasUsed));
}

#[test]
fn a_state_that_cannot_be_read_is_not_a_verdict() {
    let scene = scene(12);
    let (block, raw, _) = scene.sealed();
    scene.world.lost.set(scene.senders[5]).unwrap();
    let list = parse(raw.as_slice(), &block);
    for list in [Some(&list), None] {
        let fault = scene.run(&block, list, 3).err().unwrap();
        assert_eq!(fault, BlockError::StateUnavailable);
        assert!(!fault.is_verdict());
    }
}

#[test]
fn a_transaction_that_cannot_run_is_named() {
    let mut scene = scene(12);
    scene.raws[7] = signed(77, &COUNTER, 0, 200_000, &[]);
    let block = scene.block();
    let fault = Some(BlockError::Transaction { index: 7, error: TxError::NonceMismatch });
    assert_eq!(build_list(&rules(), &scene.world, &NoNatives, &block, Senders::Known(scene.senders.as_slice())).err(), fault);
    assert_eq!(scene.run(&block, None, 3).err(), fault);
}

struct Slow<'w> {
    world: &'w World,
    landed: HashSet<Vec<u8>>,
    issued: Vec<Vec<u8>>,
}

impl Slow<'_> {
    fn arrived(&mut self, key: &[u8]) -> bool {
        if self.landed.contains(key) {
            return true;
        }
        self.issued.push(key.to_vec());
        false
    }
}

impl Source for Slow<'_> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        if self.arrived(address.as_slice()) { Fetch::Ready(self.world.account(address)) } else { Fetch::Pending(0) }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        let key = [address.as_slice(), slot.to_be_bytes().as_slice()].concat();
        if self.arrived(key.as_slice()) { Fetch::Ready(self.world.storage(address, slot)) } else { Fetch::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        if self.arrived(code_hash.as_slice()) { Fetch::Ready(self.world.code(code_hash)) } else { Fetch::Pending(0) }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.world.block_hash(number)
    }

    fn progress(&mut self, _wait: bool) -> bool {
        let any = !self.issued.is_empty();
        self.landed.extend(self.issued.drain(..));
        any
    }
}

#[test]
fn workers_over_a_slow_store_give_the_same_receipts_and_every_name_is_asked_for_first() {
    let scene = scene(40);
    let (block, raw, serial) = scene.sealed();
    let list = parse(raw.as_slice(), &block);
    let senders = Senders::Known(scene.senders.as_slice());
    let lanes = SharedNatives { natives: &NoNatives };
    for workers in [1usize, 4] {
        let source = RefCell::new(Slow { world: &scene.world, landed: HashSet::default(), issued: Vec::new() });
        let parked = Parked::new();
        foretell(&parked, &source, &list);
        for entry in list.accounts() {
            assert!(source.borrow().landed.contains(entry.address.as_slice()));
            for key in list.reads_of(entry).iter().chain(list.slots_of(entry).iter().map(|slot| &slot.key)) {
                assert!(source.borrow().landed.contains([entry.address.as_slice(), key.to_be_bytes().as_slice()].concat().as_slice()));
            }
        }
        let output = execute_block_served(&rules(), &parked, &source, &NoNatives, &lanes, &block, &list, senders, workers).unwrap();
        assert_eq!(output.receipts_root, serial.receipts_root);
    }
    scene.world.lost.set(scene.senders[5]).unwrap();
    let source = RefCell::new(Slow { world: &scene.world, landed: HashSet::default(), issued: Vec::new() });
    let fault = execute_block_served(&rules(), &Parked::new(), &source, &NoNatives, &lanes, &block, &list, senders, 3).err();
    assert_eq!(fault, Some(BlockError::StateUnavailable));
}

struct Doubtful {
    asked: AtomicU32,
}

struct DoubtfulLane<'a> {
    inner: OwnedNatives<NoNatives>,
    asked: &'a AtomicU32,
}

impl NativeSet for DoubtfulLane<'_> {
    fn contains(&self, address: &Address) -> bool {
        self.inner.contains(address)
    }

    fn run<D: evm::Database>(&self, journal: &mut evm::Journal<D>, env: &evm::Env, spec: &evm::Spec, call: &evm::NativeCall, input: &[u8]) -> evm::PrecompileResult {
        self.inner.run(journal, env, spec, call, input)
    }
}

impl Lane for DoubtfulLane<'_> {
    fn begin(&self) {}

    fn tainted(&self) -> bool {
        self.asked.fetch_add(1, Ordering::Relaxed) % 3 == 0
    }
}

struct DoubtfulLanes<'a>(&'a Doubtful);

impl<'a> Lanes for DoubtfulLanes<'a> {
    type Lane = DoubtfulLane<'a>;

    fn open(&self) -> DoubtfulLane<'a> {
        DoubtfulLane { inner: OwnedNatives { natives: NoNatives }, asked: &self.0.asked }
    }
}

#[test]
fn a_unit_a_lane_doubts_runs_again_and_counts_once() {
    let scene = scene(30);
    let (block, raw, serial) = scene.sealed();
    let list = parse(raw.as_slice(), &block);
    let doubtful = Doubtful { asked: AtomicU32::new(0) };
    let senders = Senders::Known(scene.senders.as_slice());
    let output = execute_block(&rules(), &scene.world, &NoNatives, &DoubtfulLanes(&doubtful), &block, Some(&list), senders, 3).unwrap();
    assert_eq!(output.receipts_root, serial.receipts_root);
    assert_eq!(doubtful.asked.load(Ordering::Relaxed), 32);
}

#[test]
fn units_past_the_gas_of_the_header_do_not_run() {
    let scene = scene(40);
    let (mut block, raw, _) = scene.sealed();
    block.header.gas_used = 21_000 * 3;
    let list = parse(raw.as_slice(), &block);
    let doubtful = Doubtful { asked: AtomicU32::new(1) };
    let senders = Senders::Known(scene.senders.as_slice());
    let output = execute_block(&rules(), &scene.world, &NoNatives, &DoubtfulLanes(&doubtful), &block, Some(&list), senders, 1);
    assert_eq!(output.err(), Some(BlockError::GasUsed));
    assert!(doubtful.asked.load(Ordering::Relaxed) < 12);
}

#[test]
fn a_transaction_must_fit_in_what_is_left_of_the_block() {
    let scene = scene(4);
    let (mut block, raw, _) = scene.sealed();
    block.header.gas_limit = 200_000;
    let fault = |index| Some(BlockError::Transaction { index, error: TxError::GasLimitAboveBlockRemainder });
    let senders = Senders::Known(scene.senders.as_slice());
    assert_eq!(build_list(&rules(), &scene.world, &NoNatives, &block, senders).err(), fault(3));
    assert_eq!(scene.run(&block, None, 2).err(), fault(3));
    assert_eq!(scene.run(&block, Some(&parse(raw.as_slice(), &block)), 2).err(), fault(3));
}

#[test]
fn only_the_list_the_header_names_is_read() {
    let scene = scene(4);
    let (mut block, raw, _) = scene.sealed();
    assert_eq!(read_list(&block, raw.as_slice()).err(), Some(BlockError::ListHash));
    block.header.block_access_list_hash = Some(Bal::hash(raw.as_slice()));
    assert_eq!(read_list(&block, raw.as_slice()).unwrap().last_index(), block.last_index());
}

fn heir<'a>(parent: &Header, parent_hash: &B256) -> Header<'a> {
    let mut header = plain_header();
    header.parent_hash = *parent_hash;
    header.number = parent.number + 1;
    header.timestamp = parent.timestamp + 12;
    header.base_fee = crate::next_base_fee(parent);
    header
}

#[test]
fn a_header_must_follow_from_its_parent() {
    let config = EthereumConfig::mainnet();
    let parent = plain_header();
    let hash = parent.hash();
    let judge = |change: &dyn Fn(&mut Header)| {
        let mut header = heir(&parent, &hash);
        change(&mut header);
        check_header(&config, &parent, &hash, &header).err()
    };
    assert_eq!(judge(&|_| {}), None);
    assert_eq!(judge(&|header| header.parent_hash[0] ^= 1), Some(BlockError::ParentHash));
    assert_eq!(judge(&|header| header.number += 1), Some(BlockError::Number));
    assert_eq!(judge(&|header| header.timestamp -= 12), Some(BlockError::Timestamp));
    assert_eq!(judge(&|header| header.gas_limit += 60_000_000 / 1024 - 1), None);
    assert_eq!(judge(&|header| header.gas_limit += 60_000_000 / 1024), Some(BlockError::GasLimit));
    assert_eq!(judge(&|header| header.gas_limit -= 60_000_000 / 1024), Some(BlockError::GasLimit));
    assert_eq!(judge(&|header| header.gas_used = 60_000_001), Some(BlockError::GasAboveLimit));
    assert_eq!(judge(&|header| header.base_fee = Some(U256::from_u64(100))), Some(BlockError::BaseFee));
    assert_eq!(judge(&|header| header.extra_data = &[0u8; 33]), Some(BlockError::ExtraData));
    assert_eq!(judge(&|header| header.difficulty = U256::ONE), Some(BlockError::Difficulty));
    assert_eq!(judge(&|header| header.nonce[7] = 1), Some(BlockError::Nonce));
    assert_eq!(judge(&|header| header.ommers_hash[7] ^= 1), Some(BlockError::Ommers));
    assert_eq!(judge(&|header| header.excess_blob_gas = Some(1)), Some(BlockError::ExcessBlobGas));
    assert_eq!(judge(&|header| header.blob_gas_used = Some(22 * 131_072)), Some(BlockError::BlobGasUsed));
    assert_eq!(judge(&|header| header.requests_hash = None), Some(BlockError::Shape));
    assert_eq!(judge(&|header| header.slot_number = Some(1)), Some(BlockError::Shape));
    assert_eq!(judge(&|header| header.timestamp = 1_800_974_423), Some(BlockError::Shape));
    let late = |header: &mut Header| {
        header.timestamp = 1_800_974_423;
        header.block_access_list_hash = Some([0u8; 32]);
        header.slot_number = Some(1);
    };
    assert_eq!(judge(&late), None);
}

#[test]
fn a_body_must_have_the_roots_of_its_header() {
    let scene = scene(5);
    let mut block = scene.block();
    assert_eq!(check_body(&rules(), &block), Err(BlockError::TransactionsRoot));
    block.header.transactions_root = block.transactions_root();
    assert_eq!(check_body(&rules(), &block), Err(BlockError::WithdrawalsRoot));
    block.header.withdrawals_root = Some(block.withdrawals_root());
    assert_eq!(check_body(&rules(), &block), Ok(()));
    let mut raw: Vec<u8> = Vec::new();
    block.encode(&mut raw);
    let read = EthBlock::decode(raw.as_slice()).unwrap();
    assert_eq!((read.size, block.size), (raw.len(), raw.len()));
    assert_eq!(check_body(&rules(), &read), Ok(()));
    assert_eq!(read.withdrawals, scene.withdrawals);
    assert!(EthBlock::decode(&raw[..raw.len() - 1]).is_err());
    let mut longer: Vec<u8> = Vec::new();
    let marker = rlp::begin_list(&mut longer);
    longer.extend_from_slice(rlp::decode_exact(raw.as_slice()).unwrap().payload());
    longer.push(0x80);
    rlp::end_list(&mut longer, marker);
    assert!(EthBlock::decode(longer.as_slice()).is_err());
    block.size = crate::LARGEST_BLOCK + 1;
    assert_eq!(check_body(&rules(), &block), Err(BlockError::TooLarge));
}

#[test]
fn blob_fees_follow_the_formula_of_the_protocol() {
    for (excess, fraction, fee) in [
        (0u64, 3_338_477u64, 1u64),
        (2_314_057, 3_338_477, 1),
        (2_314_058, 3_338_477, 2),
        (10 * 1024 * 1024, 3_338_477, 23),
        (131_072 * 100, 11_684_671, 3),
    ] {
        assert_eq!(blob_base_fee(excess, fraction), U256::from_u64(fee));
    }
    assert_eq!(blob_base_fee(u64::MAX, 3_338_477), U256::MAX);
    let mut parent = plain_header();
    let blobs = chainspec::BPO2_BLOBS;
    parent.base_fee = Some(U256::from_u64(1));
    parent.excess_blob_gas = Some(10 * 131_072);
    parent.blob_gas_used = Some(3 * 131_072);
    assert_eq!(next_excess_blob_gas(&parent, &blobs, true), 0);
    parent.blob_gas_used = Some(6 * 131_072);
    assert_eq!(next_excess_blob_gas(&parent, &blobs, true), 2 * 131_072);
    parent.base_fee = Some(U256::from_u64(16));
    assert_eq!(next_excess_blob_gas(&parent, &blobs, true), 2 * 131_072);
    parent.base_fee = Some(U256::from_u64(17));
    assert_eq!(next_excess_blob_gas(&parent, &blobs, true), 12 * 131_072);
    assert_eq!(next_excess_blob_gas(&parent, &blobs, false), 2 * 131_072);
}

fn deposit_log(change: usize) -> evm::Log {
    let mut data = vec![0u8; 576];
    for (field, (offset, size)) in [(160usize, 48usize), (256, 32), (320, 8), (384, 96), (512, 8)].iter().enumerate() {
        data[field * 32 + 30..field * 32 + 32].copy_from_slice(&(*offset as u16).to_be_bytes());
        data[offset + 31] = *size as u8;
        for at in 0..*size {
            data[offset + 32 + at] = field as u8 + 1;
        }
    }
    if change < data.len() {
        data[change] ^= 1;
    }
    let topic = keccak::keccak256(b"DepositEvent(bytes,bytes,bytes,bytes,bytes)");
    evm::Log { address: [0xdd; 20], topics: [topic, [0u8; 32], [0u8; 32], [0u8; 32]], topic_count: 1, data }
}

#[test]
fn deposits_are_read_from_their_logs_and_odd_ones_refused() {
    let mut out: Vec<u8> = Vec::new();
    assert!(add_deposits(&[0xdd; 20], &[deposit_log(usize::MAX), deposit_log(usize::MAX)], &mut out));
    assert_eq!(out.len(), 2 * 192);
    assert_eq!((out[0], out[47], out[48], out[80], out[88], out[184], out[191]), (1, 1, 2, 3, 4, 5, 5));
    out.clear();
    assert!(add_deposits(&[0xde; 20], &[deposit_log(0)], &mut out) && out.is_empty());
    for wrong in [0usize, 31, 159, 191, 287, 351, 415, 543] {
        assert!(!add_deposits(&[0xdd; 20], &[deposit_log(wrong)], &mut out), "{wrong}");
    }
    assert_eq!(requests_hash(&[])[..4], [0xe3, 0xb0, 0xc4, 0x42]);
}
