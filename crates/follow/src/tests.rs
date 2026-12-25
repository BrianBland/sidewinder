use std::collections::BTreeMap;
use keyed::HashMap;
use std::rc::Rc;

use coil::io::path;
use coil::BlockInfo;
use coil::ChangeSet;
use coil::Store;
use evm::AccountDiff;
use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::StateDiff;
use evm::B256;
use evm::KECCAK_EMPTY;
use node::Backing;
use rootd::RootState;
use sys::numbers::AT_FDCWD;
use sysraw::PageBacking;
use trie::HashBuilder;
use u256::U256;

use crate::backing::CoilBacking;
use crate::commit::changes_from_diff;
use crate::commit::commit_block;
use crate::commit::CommitError;

fn prefix(tag: u32) -> Vec<u8> {
    format!("/tmp/follow-test-{}-{}", sys::thread::getpid(), tag).into_bytes()
}

fn remove_files(prefix: &[u8]) {
    for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code", ".cidx"] {
        let name = path(prefix, suffix.as_bytes());
        let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
    }
    let mut seq = 1u64;
    while seq < 64 {
        coil::wal::remove_segment(prefix, seq);
        seq += 1;
    }
}

fn store_config() -> coil::Config {
    let mut config = coil::Config::new();
    config.pool_pages = 2048;
    config.ring_entries = 32;
    config.backing = PageBacking::Base;
    config.account_bits = 1;
    config.small_bits = 0;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 4;
    config.wal_segment_bytes = 1 << 20;
    config
}

fn root_config() -> rootd::Config {
    let mut config = rootd::Config::new();
    config.account_leaves = 2;
    config.storage_leaves = 2;
    config.arena_bytes = 64 << 20;
    config.backing = PageBacking::Base;
    config
}

struct Model {
    accounts: BTreeMap<Address, (AccountInfo, BTreeMap<[u8; 32], U256>)>,
}

impl Model {
    fn apply(&mut self, diff: &StateDiff) {
        for address in diff.destroyed.iter() {
            self.accounts.remove(address);
        }
        for account in diff.accounts.iter() {
            let mut slots = match self.accounts.remove(&account.address) {
                Some((_, slots)) if !account.storage_wiped => slots,
                _ => BTreeMap::new(),
            };
            for (slot, value) in account.storage.iter() {
                if value.is_zero() {
                    slots.remove(&slot.to_be_bytes());
                } else {
                    slots.insert(slot.to_be_bytes(), *value);
                }
            }
            self.accounts.insert(account.address, (account.info, slots));
        }
    }

    fn root(&self) -> [u8; 32] {
        let mut hashed: BTreeMap<[u8; 32], (AccountInfo, [u8; 32])> = BTreeMap::new();
        for (address, (info, slots)) in self.accounts.iter() {
            let mut sorted: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
            for (slot, value) in slots.iter() {
                let bytes = value.to_be_bytes();
                let mut skip = 0usize;
                while skip < 31 && bytes[skip] == 0 {
                    skip += 1;
                }
                let mut leaf = Vec::new();
                rlp::encode_bytes(&mut leaf, &bytes[skip..32]);
                sorted.insert(keccak::keccak256(slot.as_slice()), leaf);
            }
            let mut builder = HashBuilder::new();
            for (key, leaf) in sorted.iter() {
                builder.add_leaf(key.as_slice(), leaf.as_slice()).unwrap();
            }
            hashed.insert(keccak::keccak256(address.as_slice()), (*info, builder.root()));
        }
        let mut top = HashBuilder::new();
        for (key, (info, storage_root)) in hashed.iter() {
            let balance = info.balance.to_be_bytes();
            let mut skip = 0usize;
            while skip < 32 && balance[skip] == 0 {
                skip += 1;
            }
            let mut leaf = Vec::new();
            let marker = rlp::begin_list(&mut leaf);
            rlp::encode_u64(&mut leaf, info.nonce);
            rlp::encode_bytes(&mut leaf, &balance[skip..32]);
            rlp::encode_bytes(&mut leaf, storage_root.as_slice());
            rlp::encode_bytes(&mut leaf, info.code_hash.as_slice());
            rlp::end_list(&mut leaf, marker);
            top.add_leaf(key.as_slice(), leaf.as_slice()).unwrap();
        }
        top.root()
    }
}

fn account(address: Address, nonce: u64, balance: u64, code_hash: B256, slots: &[(u64, u64)]) -> AccountDiff {
    AccountDiff {
        address,
        info: AccountInfo { balance: U256::from_u64(balance), nonce, code_hash },
        storage: slots.iter().map(|(slot, value)| (U256::from_u64(*slot), U256::from_u64(*value))).collect(),
        storage_wiped: false,
    }
}

fn block(number: u64) -> BlockInfo {
    let mut hash = [0u8; 32];
    hash[0..8].copy_from_slice(&number.to_le_bytes());
    let mut parent_hash = [0u8; 32];
    parent_hash[0..8].copy_from_slice(&(number - 1).to_le_bytes());
    BlockInfo { number, hash, parent_hash }
}

fn step(store: &mut Store, roots: &mut RootState, diff: &StateDiff, number: u64, root: &[u8; 32]) -> Result<[u8; 32], CommitError> {
    let mut changes = ChangeSet::new();
    changes_from_diff(diff, &mut changes);
    commit_block(store, roots, &mut changes, &block(number), root)
}

#[test]
fn diffs_commit_against_header_roots_and_read_back() {
    let prefix = prefix(1);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let a = [0x11u8; 20];
    let b = [0x22u8; 20];
    let c = [0x33u8; 20];
    let d = [0x44u8; 20];
    let code: Vec<u8> = vec![0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    let code_hash = keccak::keccak256(code.as_slice());
    let first = StateDiff {
        accounts: vec![
            account(a, 1, 1_000, KECCAK_EMPTY, &[(1, 7), (2, 9), (3, 11)]),
            account(b, 1, 0, code_hash, &[(5, 1)]),
            account(c, 0, 5, KECCAK_EMPTY, &[]),
        ],
        destroyed: vec![],
        code: vec![(code_hash, Rc::new(Bytecode::new(code.as_slice())))],
    };
    model.apply(&first);
    let expected = model.root();
    assert_eq!(step(&mut store, &mut roots, &first, 1, &expected), Ok(expected));
    let mut hashes: HashMap<u64, B256> = HashMap::default();
    hashes.insert(1, block(1).hash);
    {
        let mut backing = CoilBacking::new(&mut store, &hashes);
        assert_eq!(backing.account(&a), Some(AccountInfo { balance: U256::from_u64(1_000), nonce: 1, code_hash: KECCAK_EMPTY }));
        assert_eq!(backing.account(&b).unwrap().code_hash, code_hash);
        assert_eq!(backing.account(&d), None);
        assert_eq!(backing.storage(&a, &U256::from_u64(2)), U256::from_u64(9));
        assert_eq!(backing.storage(&a, &U256::from_u64(4)), U256::ZERO);
        assert!(backing.code(&code_hash) == code);
        assert_eq!(backing.block_hash(1), block(1).hash);
        assert!(backing.failure.is_none());
        assert_eq!(backing.block_hash(2), [0u8; 32]);
        assert_eq!(backing.failure, Some(coil::Error::Missing));
    }
    let second = StateDiff {
        accounts: vec![
            account(a, 2, 900, KECCAK_EMPTY, &[(1, 0), (3, 12), (4, 13)]),
            account(c, 0, 6, KECCAK_EMPTY, &[]),
            account(d, 0, 1, KECCAK_EMPTY, &[(9, 9)]),
        ],
        destroyed: vec![b],
        code: vec![],
    };
    model.apply(&second);
    let expected = model.root();
    assert_eq!(step(&mut store, &mut roots, &second, 2, &expected), Ok(expected));
    assert_eq!(store.account(&b).unwrap(), None);
    assert_eq!(store.storage(&b, &U256::from_u64(5).to_be_bytes()).unwrap(), U256::ZERO);
    assert_eq!(store.account(&a).unwrap().unwrap().storage_root, {
        let mut builder = HashBuilder::new();
        let mut sorted: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        for (slot, value) in model.accounts.get(&a).unwrap().1.iter() {
            let mut leaf = Vec::new();
            rlp::encode_bytes(&mut leaf, &value.to_be_bytes()[31..32]);
            sorted.insert(keccak::keccak256(slot.as_slice()), leaf);
        }
        for (key, leaf) in sorted.iter() {
            builder.add_leaf(key.as_slice(), leaf.as_slice()).unwrap();
        }
        builder.root()
    });
    let third = StateDiff { accounts: vec![account(c, 1, 6, KECCAK_EMPTY, &[])], destroyed: vec![], code: vec![] };
    let wrong = [0xabu8; 32];
    model.apply(&third);
    assert_eq!(step(&mut store, &mut roots, &third, 3, &wrong), Err(CommitError::RootMismatch(model.root())));
    assert_eq!(store.lsn(), 2);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn an_address_destroyed_and_used_again_in_one_block_is_committed() {
    let prefix = prefix(67);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let paid: Address = [0xd1; 20];
    let holder: Address = [0xc1; 20];
    let first = StateDiff {
        accounts: vec![account(paid, 0, 5, KECCAK_EMPTY, &[]), account(holder, 1, 7, KECCAK_EMPTY, &[(1, 11), (2, 22)])],
        destroyed: vec![],
        code: vec![],
    };
    model.apply(&first);
    assert_eq!(step(&mut store, &mut roots, &first, 1, &model.root()), Ok(model.root()));
    let mut again = account(paid, 1, 3, KECCAK_EMPTY, &[(3, 9)]);
    again.storage_wiped = true;
    let second = StateDiff { accounts: vec![again], destroyed: vec![], code: vec![] };
    model.apply(&second);
    assert_eq!(step(&mut store, &mut roots, &second, 2, &model.root()), Ok(model.root()));
    assert_eq!(store.account(&paid).unwrap().unwrap().balance, U256::from_u64(3));
    assert_eq!(store.storage(&paid, &U256::from_u64(3).to_be_bytes()).unwrap(), U256::from_u64(9));
    let mut renewed = account(holder, 1, 8, KECCAK_EMPTY, &[(2, 5), (4, 6)]);
    renewed.storage_wiped = true;
    let third = StateDiff { accounts: vec![renewed], destroyed: vec![], code: vec![] };
    model.apply(&third);
    assert_eq!(step(&mut store, &mut roots, &third, 3, &model.root()), Ok(model.root()));
    let read = |store: &mut Store, slot: u64| store.storage(&holder, &U256::from_u64(slot).to_be_bytes()).unwrap().low_u64();
    assert_eq!([1, 2, 3, 4].map(|slot| read(&mut store, slot)), [0, 5, 0, 6]);
    store.unwind().unwrap();
    assert_eq!([1, 2, 3, 4].map(|slot| read(&mut store, slot)), [11, 22, 0, 0]);
    drop(store);
    remove_files(prefix.as_slice());
}

struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 8) % limit
    }
}

#[test]
fn accounts_destroyed_and_used_again_at_random_leave_nothing_behind() {
    let prefix = prefix(68);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let mut dice = Dice(0x9d17_c0de);
    let mut wiped_with_slots = 0u32;
    let mut number = 1u64;
    while number <= 120 {
        let mut diff = StateDiff { accounts: vec![], destroyed: vec![], code: vec![] };
        for index in 0..5u8 {
            let address: Address = [index + 1; 20];
            let stored = model.accounts.get(&address).map(|held| held.1.len());
            match dice.below(4) {
                0 => {}
                1 if stored.is_some() && dice.below(2) == 0 => diff.destroyed.push(address),
                choice => {
                    let most = [6, 6, 40, 400][dice.below(4) as usize];
                    let slots: BTreeMap<u64, u64> = (0..dice.below(most)).map(|_| (dice.below(most * 2), dice.below(3))).collect();
                    let mut change = account(address, number, dice.below(1_000), KECCAK_EMPTY, slots.into_iter().collect::<Vec<(u64, u64)>>().as_slice());
                    change.storage_wiped = choice == 1;
                    wiped_with_slots += (choice == 1 && stored.is_some_and(|count| count > 0)) as u32;
                    diff.accounts.push(change);
                }
            }
        }
        model.apply(&diff);
        assert_eq!(step(&mut store, &mut roots, &diff, number, &model.root()), Ok(model.root()), "block {}", number);
        for (address, (_, slots)) in model.accounts.iter() {
            let mut left = 0usize;
            store.scan_storage(&keccak::keccak256(address.as_slice()), &[0u8; 32], None, |_, _| {
                left += 1;
                true
            }).unwrap();
            assert_eq!(left, slots.len(), "block {}", number);
            for slot in 0..12u64 {
                let key = U256::from_u64(slot).to_be_bytes();
                assert_eq!(store.storage(address, &key).unwrap(), slots.get(&key).copied().unwrap_or(U256::ZERO));
            }
        }
        number += 1;
    }
    assert!(wiped_with_slots > 20, "{}", wiped_with_slots);
    drop(store);
    remove_files(prefix.as_slice());
}

fn unsigned_header<'a>(extra: &'a [u8]) -> types::Header<'a> {
    types::Header {
        parent_hash: [3u8; 32],
        ommers_hash: payload::EMPTY_OMMERS_HASH,
        beneficiary: [0x42u8; 20],
        state_root: [4u8; 32],
        transactions_root: [0u8; 32],
        receipts_root: [5u8; 32],
        logs_bloom: [0u8; 256],
        difficulty: types::U256([0u64; 4]),
        number: 72_500_000,
        gas_limit: 150_000_000,
        gas_used: 21_000,
        timestamp: 1_797_700_000,
        extra_data: extra,
        mix_hash: [6u8; 32],
        nonce: [0u8; 8],
        base_fee: Some(types::U256([1_000_000u64, 0, 0, 0])),
        withdrawals_root: Some(payload::EMPTY_TRIE_ROOT),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some([7u8; 32]),
        requests_hash: Some(payload::EMPTY_REQUESTS_HASH),
        block_access_list_hash: None,
        slot_number: None,
    }
}

fn envelope_of(transactions: &[&[u8]], block_hash: &[u8; 32]) -> Vec<u8> {
    let extra = [0u8, 0, 0, 0, 50, 0, 0, 0, 6];
    let header = unsigned_header(extra.as_slice());
    let mut ssz = Vec::new();
    payload::encode_payload(payload::Version::V4, &header, block_hash, transactions, &mut ssz).unwrap();
    let mut out = Vec::new();
    payload::encode_envelope(payload::Version::V4, &[0u8; 65], Some([7u8; 32]), ssz.as_slice(), &mut out).unwrap();
    out
}

#[test]
fn gossip_envelope_becomes_hash_checked_header_and_body() {
    let legacy: [u8; 3] = [0xc2, 0x01, 0x02];
    let typed: [u8; 4] = [0x02, 0xc2, 0x05, 0x06];
    let transactions: [&[u8]; 2] = [legacy.as_slice(), typed.as_slice()];
    let draft = envelope_of(transactions.as_slice(), &[0u8; 32]);
    let decoded = payload::Envelope::decode(payload::Version::V4, draft.as_slice()).unwrap();
    let hash = decoded.payload.compute_block_hash(decoded.parent_beacon_block_root).unwrap();
    let plain = envelope_of(transactions.as_slice(), &hash);
    let block = crate::block_from_envelope(payload::Version::V4, plain.as_slice()).unwrap();
    assert!(block.hash == hash && block.number == 72_500_000 && block.parent_hash == [3u8; 32]);
    assert!(keccak::keccak256(block.header.as_slice()) == hash);
    let header = node::parse_header(block.header.as_slice()).unwrap();
    assert!(header.number == 72_500_000 && header.gas_used == 21_000 && header.state_root == [4u8; 32]);
    assert!(header.parent_beacon_block_root == Some([7u8; 32]) && header.coinbase == [0x42u8; 20]);
    let body = node::transactions_of(block.body.as_slice()).unwrap();
    assert!(body.len() == 2 && body[0] == legacy.as_slice() && body[1] == typed.as_slice());
    let mut wrong = hash;
    wrong[0] ^= 1;
    let forged = envelope_of(transactions.as_slice(), &wrong);
    assert!(crate::block_from_envelope(payload::Version::V4, forged.as_slice()).is_none());
}

fn mixed(seed: u64) -> u64 {
    let mut value = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xd1b5_4a32_d192_ed03;
    value ^= value >> 29;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^ (value >> 32)
}

#[test]
fn parked_workers_read_cold_coil_state_through_the_serving_thread() {
    let prefix = prefix(41);
    remove_files(prefix.as_slice());
    let mut config = store_config();
    config.account_bits = 6;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut addresses: Vec<Address> = Vec::new();
    let mut values: Vec<coil::AccountValue> = Vec::new();
    let mut at = 0u64;
    while at < 256 {
        let mut address = [0u8; 20];
        address[0..8].copy_from_slice(&mixed(at).to_le_bytes());
        address[8..16].copy_from_slice(&mixed(at + 1000).to_le_bytes());
        let mut value = coil::AccountValue::empty();
        value.nonce = mixed(at + 2000) >> 40;
        value.balance = U256::from_u64(mixed(at + 3000));
        changes.set_account(&address, &value);
        addresses.push(address);
        values.push(value);
        at += 1;
    }
    let holder = addresses[0];
    let mut slots: Vec<U256> = Vec::new();
    let mut words: Vec<U256> = Vec::new();
    at = 0;
    while at < 200 {
        let slot = U256::from_u64(mixed(at + 4000));
        let word = U256::from_u64(mixed(at + 5000) | 1);
        changes.set_slot(&holder, &slot.to_be_bytes(), word);
        slots.push(slot);
        words.push(word);
        at += 1;
    }
    store.commit(&block(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let mut hashes: HashMap<u64, B256> = HashMap::default();
    hashes.insert(1, block(1).hash);
    let parked = sched::Parked::new();
    let source = std::cell::RefCell::new(crate::CoilSource::new(&mut store, &hashes));
    let workers = 8usize;
    let mut absent = [0u8; 20];
    absent[0] = 0xee;
    let results: Vec<std::sync::Mutex<Vec<(usize, Option<Option<AccountInfo>>, Option<U256>)>>> =
        (0..workers).map(|_| std::sync::Mutex::new(Vec::new())).collect();
    std::thread::scope(|scope| {
        let mut worker = 0usize;
        while worker < workers {
            let parked = &parked;
            let results = &results;
            let addresses = &addresses;
            let slots = &slots;
            let _ = scope.spawn(move || {
                let mut index = worker;
                while index < addresses.len() {
                    let account = sched::StateReader::account(parked, &addresses[index]);
                    let slot = if index < slots.len() {
                        sched::StateReader::storage(parked, &holder, &slots[index])
                    } else {
                        None
                    };
                    results[worker].lock().unwrap().push((index, account, slot));
                    index += workers;
                }
                assert_eq!(sched::StateReader::account(parked, &absent), Some(None));
                assert_eq!(sched::StateReader::block_hash(parked, 1), Some(block(1).hash));
                sched::StateReader::leave(parked);
            });
            worker += 1;
        }
        parked.serve(&source, workers as u32, &mut |_| false);
    });
    let mut seen = 0usize;
    for list in results.iter() {
        for (index, account, slot) in list.lock().unwrap().iter() {
            let value = values[*index];
            assert_eq!(*account, Some(Some(AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash })));
            if *index < slots.len() {
                assert_eq!(*slot, Some(words[*index]));
            }
            seen += 1;
        }
    }
    assert_eq!(seen, addresses.len());
    let source = source.into_inner();
    assert!(source.failure.is_none());
    assert!(source.deferred > 0);
    assert!(parked.stats().parks > 0);
    drop(source);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_read_that_lands_during_other_work_still_counts_as_landed() {
    let prefix = prefix(43);
    remove_files(prefix.as_slice());
    let mut config = store_config();
    config.account_bits = 6;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut addresses: Vec<Address> = Vec::new();
    for at in 0..256u64 {
        let mut address = [0u8; 20];
        address[0..8].copy_from_slice(&mixed(at).to_le_bytes());
        let mut value = coil::AccountValue::empty();
        value.nonce = at + 1;
        changes.set_account(&address, &value);
        addresses.push(address);
    }
    store.commit(&block(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let hashes: HashMap<u64, B256> = HashMap::default();
    let mut source = crate::CoilSource::new(&mut store, &hashes);
    let mut slow = 0usize;
    for pair in addresses.chunks_exact(2) {
        let token = match sched::Source::account(&mut source, &pair[0]) {
            sched::Fetch::Pending(token) => token,
            sched::Fetch::Ready(_) => continue,
        };
        while source.store.reads_inflight() > 0 {
            source.store.prefetch_poll(true).unwrap();
        }
        if let sched::Fetch::Pending(_) = sched::Source::account(&mut source, &pair[1]) {
            slow += (source.store.reads_inflight() > 0) as usize;
        }
        assert!(sched::Source::progress(&mut source, false));
        let mut landed: Vec<u64> = Vec::new();
        assert!(sched::Source::landed(&mut source, &mut landed));
        assert!(landed.contains(&token));
        match sched::Source::account(&mut source, &pair[0]) {
            sched::Fetch::Ready(Some(Some(info))) => assert!(info.nonce > 0),
            _ => panic!("a landed account is there"),
        }
    }
    assert!(slow > 8);
    drop(source);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn storage_roots_kept_from_earlier_seals_replace_the_ones_a_final_diff_lacks() {
    let addresses = [[1u8; 20], [2u8; 20], [3u8; 20]];
    let value = coil::AccountValue { nonce: 1, balance: U256::ONE, code_hash: KECCAK_EMPTY, storage_root: coil::EMPTY_STORAGE_ROOT };
    let mut changes = ChangeSet::new();
    changes.set_account(&addresses[0], &value);
    changes.set_account(&addresses[1], &value);
    changes.delete_account(&addresses[2]);
    let mut places: keyed::HashMap<[u8; 32], [u8; 32]> = keyed::HashMap::default();
    places.insert(keccak::keccak256(addresses[0].as_slice()), [7u8; 32]);
    assert!(!crate::adopt_storage_roots(&mut changes, &places));
    places.insert(keccak::keccak256(addresses[1].as_slice()), [8u8; 32]);
    assert!(crate::adopt_storage_roots(&mut changes, &places));
    for change in changes.accounts.iter() {
        let expected = [Some([7u8; 32]), Some([8u8; 32]), None][change.address[0] as usize - 1];
        assert_eq!(change.value.map(|value| value.storage_root), expected);
    }
}

#[test]
fn relaid_accounts_recompute_the_storage_roots_rootd_committed() {
    let prefix = prefix(7);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    store.record_relaid(true);
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let mut seed = 0x7e1a1du64;
    let mut relaid_total = 0usize;
    let mut check = crate::RelaidCheck::new();
    let mut asked = 0u64;
    let mut number = 1u64;
    while number <= 160 {
        let mut accounts = Vec::new();
        let mut destroyed = Vec::new();
        let mut owner = 0u8;
        while owner < 6 {
            seed = mixed(seed);
            let address = [0x40 + owner; 20];
            let present = model.accounts.contains_key(&address);
            if present && seed % 23 == 0 {
                destroyed.push(address);
            } else if seed % 3 != 0 {
                let width = [4u64, 40, 400, 4000][(owner % 4) as usize];
                let mut slots = Vec::new();
                let shrink = (number / 40) % 2 == 1;
                let count = 1 + mixed(seed) % if owner < 2 { 60 } else { 6 };
                let mut at = 0u64;
                while at < count {
                    seed = mixed(seed);
                    let slot = seed % width;
                    let value = if shrink && seed % 4 != 0 { 0 } else { 1 + (seed >> 40) };
                    slots.push((slot, value));
                    at += 1;
                }
                slots.sort();
                slots.dedup_by(|left, right| left.0 == right.0);
                accounts.push(account(address, number, number, KECCAK_EMPTY, slots.as_slice()));
            }
            owner += 1;
        }
        let diff = StateDiff { accounts, destroyed, code: vec![] };
        model.apply(&diff);
        let expected = model.root();
        assert_eq!(step(&mut store, &mut roots, &diff, number, &expected), Ok(expected));
        let (relaid, _) = store.take_relaid();
        relaid_total += relaid.len();
        assert!(matches!(crate::verify_storage_roots(&mut store, relaid.as_slice()), Ok(Ok(_))));
        let waiting = check.waiting();
        check.add(relaid.as_slice(), 1);
        asked += (check.waiting() - waiting) as u64;
        assert!(matches!(check.step(&mut store, 5), Ok(None)));
        number += 1;
    }
    assert!(relaid_total > 12);
    assert!(check.waiting() > 0 && check.accounts > 0);
    while check.waiting() > 0 {
        assert!(matches!(check.step(&mut store, 7), Ok(None)));
    }
    assert_eq!(check.accounts, asked);
    let all: Vec<[u8; 32]> = model.accounts.keys().map(|address| keccak::keccak256(address.as_slice())).collect();
    let mut slots = 0u64;
    for (_, (_, storage)) in model.accounts.iter() {
        slots += storage.len() as u64;
    }
    assert!(matches!(crate::verify_storage_roots(&mut store, all.as_slice()), Ok(Ok(found)) if found == slots));
    let (victim, _) = model.accounts.iter().find(|(_, (_, storage))| storage.len() > 1).unwrap();
    let victim = *victim;
    let key = keccak::keccak256(victim.as_slice());
    let (lost, _) = model.accounts.get(&victim).unwrap().1.iter().next().unwrap();
    let mut changes = ChangeSet::new();
    changes.set_slot(&victim, lost, U256::ZERO);
    store.commit(&block(number), &mut changes).unwrap();
    match crate::verify_storage_roots(&mut store, &[key]) {
        Ok(Err(mismatch)) => {
            assert!(mismatch.account_key == key);
            assert!(mismatch.stored == roots_of(&model, &victim));
            assert!(mismatch.computed != mismatch.stored);
        }
        _ => panic!("corrupted storage verified"),
    }
    check.add(&[key], 1);
    let mut steps = 0u64;
    let mismatch = loop {
        steps += 1;
        if let Some(mismatch) = check.step(&mut store, 1).unwrap() {
            break mismatch;
        }
    };
    assert!(mismatch.stored == roots_of(&model, &victim) && mismatch.computed != mismatch.stored);
    assert!(steps >= mismatch.slots && check.waiting() == 0);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_cold_check_of_relaid_accounts_asks_for_the_next_accounts_pages_ahead() {
    let prefix = prefix(31);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let mut accounts = Vec::new();
    let mut slots = Vec::new();
    for slot in 0..300u64 {
        slots.push((slot, slot + 1));
    }
    for owner in 0..60u8 {
        accounts.push(account([0x40 + owner; 20], 1, 1, KECCAK_EMPTY, slots.as_slice()));
    }
    let keys: Vec<[u8; 32]> = accounts.iter().map(|owner| keccak::keccak256(owner.address.as_slice())).collect();
    let many: Vec<(u64, u64)> = (0..3000u64).map(|slot| (slot, slot + 1)).collect();
    accounts.insert(0, account([0x3f; 20], 1, 1, KECCAK_EMPTY, many.as_slice()));
    let large = keccak::keccak256([0x3f; 20].as_slice());
    let diff = StateDiff { accounts, destroyed: vec![], code: vec![] };
    model.apply(&diff);
    let expected = model.root();
    assert_eq!(step(&mut store, &mut roots, &diff, 1, &expected), Ok(expected));
    store.checkpoint().unwrap();
    drop(roots);
    drop(store);
    let mut plain = Store::open(prefix.as_slice(), store_config()).unwrap();
    assert!(matches!(crate::verify_storage_roots(&mut plain, keys.as_slice()), Ok(Ok(18_000))));
    let one_by_one = plain.stats().page_misses;
    drop(plain);
    let mut store = Store::open(prefix.as_slice(), store_config()).unwrap();
    let mut check = crate::RelaidCheck::new();
    check.add(keys.as_slice(), 1);
    check.add(&keys[20..40], 1);
    assert_eq!(check.waiting(), 60);
    while check.waiting() > 0 {
        assert!(matches!(check.step(&mut store, 100), Ok(None)));
    }
    assert_eq!((check.accounts, check.slots, check.passed), (60, 18_000, 0));
    let ahead = store.stats().page_misses;
    assert!(one_by_one >= 60 && ahead * 10 < one_by_one, "{ahead} of {one_by_one}");
    check.add(keys.as_slice(), 8);
    assert_eq!((check.waiting(), check.passed), (7, 53));
    while check.waiting() > 0 {
        assert!(matches!(check.step(&mut store, 1000), Ok(None)));
    }
    check.most = 1000;
    check.add(&[large], 1);
    assert!(matches!(check.step(&mut store, 1), Ok(None)));
    assert_eq!((check.waiting(), check.passed, check.accounts, check.slots), (0, 54, 67, 20_100));
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_state_root_beside_execution_asks_for_its_pages_in_portions() {
    let prefix = prefix(33);
    remove_files(prefix.as_slice());
    let mut config = store_config();
    config.ring_entries = 256;
    let mut store = Store::create(prefix.as_slice(), config.clone()).unwrap();
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let owners = |every: usize, bump: u64| {
        let slots: Vec<(u64, u64)> = (0..600u64).step_by(every).map(|slot| (slot, slot + bump)).collect();
        let accounts = (0..60u8).map(|owner| account([0x40 + owner; 20], bump, 1, KECCAK_EMPTY, slots.as_slice())).collect();
        StateDiff { accounts, destroyed: vec![], code: vec![] }
    };
    let first = owners(1, 1);
    model.apply(&first);
    let expected = model.root();
    assert_eq!(step(&mut store, &mut roots, &first, 1, &expected), Ok(expected));
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let second = owners(5, 2);
    model.apply(&second);
    let beside = crate::Beside::new();
    let mut changes = ChangeSet::new();
    changes_from_diff(&second, &mut changes);
    let mut most = 0u32;
    let root = std::thread::scope(|scope| {
        let job = scope.spawn(|| beside.work_out(&mut roots, &mut changes, 2, &|| {}, |_| {}));
        while !beside.done() {
            let _ = beside.lend(&mut store);
            beside.serve(&mut store).unwrap();
            most = most.max(store.reads_inflight());
            store.prefetch_poll(false).unwrap();
            if store.starving() {
                beside.recall(&mut store).unwrap();
            }
        }
        beside.attend(&mut store).unwrap();
        job.join().unwrap().unwrap()
    });
    assert_eq!(root, model.root());
    let read = store.stats().page_prefetches;
    assert!(read > 400 && most > 0 && most <= 192, "{read} pages, {most} at once");
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn an_access_list_gives_the_root_and_the_changes_of_its_block() {
    let prefix = prefix(34);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let slots: Vec<(u64, u64)> = (0..200u64).map(|slot| (slot, slot + 1)).collect();
    let mut accounts: Vec<AccountDiff> = (0..40u8).map(|owner| account([0x40 + owner; 20], 1, 5, KECCAK_EMPTY, slots.as_slice())).collect();
    accounts.push(account([0x90; 20], 0, 7, KECCAK_EMPTY, &[]));
    let first = StateDiff { accounts, destroyed: vec![], code: vec![] };
    model.apply(&first);
    let expected = model.root();
    assert_eq!(step(&mut store, &mut roots, &first, 1, &expected), Ok(expected));
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), store_config()).unwrap();

    let code = vec![0x60u8, 0x01, 0x60, 0x02];
    let code_hash = keccak::keccak256(&code);
    let word = U256::from_u64;
    let write = |address: [u8; 20], balance: Option<u64>, nonce: Option<u64>, code: Option<B256>, slots: &[(u64, u64)]| executor::AccountWrite {
        address,
        balance: balance.map(word),
        nonce,
        code,
        cleared: false,
        storage: slots.iter().map(|(key, value)| executor::SlotWrite { key: word(*key), value: word(*value), start: None, from_base: false }).collect(),
    };
    let mut builder = bal::Builder::new();
    builder.touched_account(&[0x41; 20]);
    builder.touched_slot(&[0x42; 20], &word(9));
    let codes = [(code_hash, code.clone())];
    builder.writes(1, &[write([0x43; 20], Some(9), None, None, &[(3, 0), (500, 8)]), write([0x90; 20], Some(0), None, None, &[])], &codes);
    builder.writes(2, &[write([0x43; 20], Some(11), Some(2), None, &[(3, 77)]), write([0xa0; 20], Some(1), Some(1), Some(code_hash), &[(1, 2)])], &codes);
    builder.writes(3, &[write([0x44; 20], None, None, None, &[(7, 0)])], &codes);
    let raw = builder.finish();
    let list = bal::Bal::parse(&raw, 2, 30_000_000).unwrap();

    let second = StateDiff {
        accounts: vec![
            account([0x43; 20], 2, 11, KECCAK_EMPTY, &[(3, 77), (500, 8)]),
            account([0x44; 20], 1, 5, KECCAK_EMPTY, &[(7, 0)]),
            account([0xa0; 20], 1, 1, code_hash, &[(1, 2)]),
        ],
        destroyed: vec![[0x90; 20]],
        code: vec![],
    };
    model.apply(&second);
    let beside = crate::Beside::new();
    let (root, mut changes, written) = std::thread::scope(|scope| {
        let job = scope.spawn(|| beside.work_out_list(&mut roots, &list, 2, &|| {}));
        while !beside.done() {
            let _ = beside.lend(&mut store);
            beside.serve(&mut store).unwrap();
            store.prefetch_poll(false).unwrap();
            if store.starving() {
                beside.recall(&mut store).unwrap();
            }
        }
        beside.attend(&mut store).unwrap();
        job.join().unwrap().unwrap()
    });
    assert_eq!(root, model.root());
    let mut again = ChangeSet::new();
    written.clone().write_into(&mut again);
    assert_eq!((again.accounts.len(), again.slots.len(), again.codes.len()), (4, 4, 1));
    let back = written.diff();
    assert_eq!(back.destroyed, second.destroyed);
    assert_eq!(back.code[0].0, code_hash);
    for (found, wanted) in back.accounts.iter().zip(second.accounts.iter()) {
        assert!(found.address == wanted.address && found.info == wanted.info && found.storage == wanted.storage);
    }
    store.commit(&block(2), &mut changes).unwrap();
    assert_eq!(store.account(&[0x90; 20]).unwrap(), None);
    assert_eq!(store.storage(&[0x43; 20], &word(3).to_be_bytes()).unwrap(), word(77));
    drop(store);
    remove_files(prefix.as_slice());
}

fn roots_of(model: &Model, address: &Address) -> [u8; 32] {
    let mut sorted: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    for (slot, value) in model.accounts.get(address).unwrap().1.iter() {
        let bytes = value.to_be_bytes();
        let mut skip = 0usize;
        while skip < 31 && bytes[skip] == 0 {
            skip += 1;
        }
        let mut leaf = Vec::new();
        rlp::encode_bytes(&mut leaf, &bytes[skip..32]);
        sorted.insert(keccak::keccak256(slot.as_slice()), leaf);
    }
    let mut builder = HashBuilder::new();
    for (key, leaf) in sorted.iter() {
        builder.add_leaf(key.as_slice(), leaf.as_slice()).unwrap();
    }
    builder.root()
}

#[test]
fn scrubber_passes_clean_state_and_reports_a_slot_lost_behind_rootd() {
    let prefix = prefix(8);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let mut seed = 0x5c4bu64;
    let mut number = 1u64;
    while number <= 60 {
        let mut accounts = Vec::new();
        let mut owner = 0u8;
        while owner < 8 {
            seed = mixed(seed);
            if seed % 2 == 0 {
                let mut slots = Vec::new();
                let mut at = 0u64;
                while at < 1 + seed % if owner < 2 { 40 } else { 4 } {
                    seed = mixed(seed);
                    slots.push((seed % 2000, 1 + (seed >> 48)));
                    at += 1;
                }
                slots.sort();
                slots.dedup_by(|left, right| left.0 == right.0);
                accounts.push(account([0x60 + owner; 20], number, number, KECCAK_EMPTY, slots.as_slice()));
            }
            owner += 1;
        }
        let diff = StateDiff { accounts, destroyed: vec![], code: vec![] };
        model.apply(&diff);
        let expected = model.root();
        assert_eq!(step(&mut store, &mut roots, &diff, number, &expected), Ok(expected));
        number += 1;
    }
    let mut scrubber = crate::Scrubber::new();
    let passes = store.scrub_passes();
    while store.scrub_passes() == passes {
        scrubber.step(&mut store, 4, 1 << 16).unwrap();
    }
    let slots: u64 = model.accounts.values().map(|(_, storage)| storage.len() as u64).sum();
    assert_eq!(scrubber.totals.slots, slots);
    assert_eq!(scrubber.totals.storage_accounts, model.accounts.values().filter(|(_, storage)| !storage.is_empty()).count() as u64);
    assert!(scrubber.findings().is_empty());
    let (victim, (_, storage)) = model.accounts.iter().max_by_key(|(_, (_, storage))| storage.len()).unwrap();
    let victim = *victim;
    let lost = *storage.keys().next().unwrap();
    let mut changes = ChangeSet::new();
    changes.set_slot(&victim, &lost, U256::ZERO);
    store.commit(&block(number), &mut changes).unwrap();
    let passes = store.scrub_passes();
    while store.scrub_passes() == passes {
        scrubber.step(&mut store, 1, 1).unwrap();
    }
    assert!(scrubber.totals.big_done > 0);
    let findings = scrubber.drain();
    assert_eq!(findings.len(), 1);
    assert!(findings[0].account_key == keccak::keccak256(victim.as_slice()));
    assert!(findings[0].stored == roots_of(&model, &victim));
    assert_eq!(findings[0].slots, storage.len() as u64 - 1);
    drop(store);
    remove_files(prefix.as_slice());
}

fn legacy_call(nonce: u64, to: &Address, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let marker = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, nonce);
    rlp::encode_u64(&mut out, 1);
    rlp::encode_u64(&mut out, 200_000);
    rlp::encode_bytes(&mut out, to.as_slice());
    rlp::encode_u64(&mut out, 0);
    rlp::encode_bytes(&mut out, input);
    rlp::encode_u64(&mut out, 27);
    rlp::encode_u64(&mut out, 1);
    rlp::encode_u64(&mut out, 1);
    rlp::end_list(&mut out, marker);
    out
}

fn prewarm_header() -> node::ExecHeader {
    node::ExecHeader {
        parent_hash: block(1).hash,
        coinbase: [0x42; 20],
        state_root: [0u8; 32],
        receipts_root: [0u8; 32],
        logs_bloom: [0u8; 256],
        number: 2,
        gas_limit: 60_000_000,
        gas_used: 0,
        timestamp: 1_765_000_000,
        prevrandao: [0x07; 32],
        base_fee: U256::ONE,
        blob_gas_used: Some(0),
        parent_beacon_block_root: Some([0u8; 32]),
        extra_data: Vec::new(),
        withdrawals_root: None,
    }
}

#[test]
fn prewarm_reads_pre_block_state_and_warms_only_absent_hot_entries() {
    let prefix = prefix(53);
    remove_files(prefix.as_slice());
    let mut config = store_config();
    config.hot_account_sets = 256;
    config.hot_slot_sets = 256;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let sender: Address = [0x11; 20];
    let contract: Address = [0xc0; 20];
    let code: Vec<u8> = vec![0x60, 0x00, 0x35, 0x54, 0x50, 0x60, 0x20, 0x35, 0x54, 0x50, 0x00];
    let code_hash = keccak::keccak256(code.as_slice());
    let mut changes = ChangeSet::new();
    let mut funded = coil::AccountValue::empty();
    funded.nonce = 3;
    funded.balance = U256::from_u64(1 << 40);
    changes.set_account(&sender, &funded);
    let mut deployed = coil::AccountValue::empty();
    deployed.nonce = 1;
    deployed.code_hash = code_hash;
    changes.set_account(&contract, &deployed);
    changes.add_code(&code_hash, code.as_slice());
    let mut words: BTreeMap<u64, U256> = BTreeMap::new();
    let mut at = 0u64;
    while at < 24 {
        let word = U256::from_u64(mixed(at + 7000) | 1);
        changes.set_slot(&contract, &U256::from_u64(at * 3).to_be_bytes(), word);
        words.insert(at * 3, word);
        at += 1;
    }
    store.commit(&block(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let mut raws: Vec<Vec<u8>> = Vec::new();
    let mut read_slots: Vec<u64> = Vec::new();
    at = 0;
    while at < 8 {
        let first = at * 9;
        let second = at * 9 + 1;
        let mut input = U256::from_u64(first).to_be_bytes().to_vec();
        input.extend_from_slice(&U256::from_u64(second).to_be_bytes());
        raws.push(legacy_call(funded.nonce + at, &contract, input.as_slice()));
        read_slots.push(first);
        read_slots.push(second);
        at += 1;
    }
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let senders: Vec<Address> = vec![sender; transactions.len()];
    let chain = chainspec::chain_config_by_id(8453).unwrap();
    let header = prewarm_header();
    let hashes: HashMap<u64, B256> = HashMap::default();
    let mirror = crate::CodeMirror::new(64);
    let cold = crate::prewarm(chain, &store.reader(), &mirror, &hashes, &evm::NoNatives, &header, transactions.as_slice(), senders.as_slice(), 4);
    assert!(cold.misses > 0);
    assert!(cold.accounts.iter().all(|account| account.value.is_some()));
    assert!(cold.slots.is_empty());
    store.prefetch_account(&keccak::keccak256(sender.as_slice())).unwrap();
    store.prefetch_account(&keccak::keccak256(contract.as_slice())).unwrap();
    store.prefetch_account(&keccak::keccak256(header.coinbase.as_slice())).unwrap();
    for slot in read_slots.iter() {
        store.prefetch_slot(&keccak::keccak256(contract.as_slice()), &keccak::keccak256(U256::from_u64(*slot).to_be_bytes().as_slice())).unwrap();
    }
    while store.prefetch_poll(true).unwrap() > 0 {}
    let codeless = crate::prewarm(chain, &store.reader(), &mirror, &hashes, &evm::NoNatives, &header, transactions.as_slice(), senders.as_slice(), 4);
    assert_eq!(codeless.misses, 0);
    assert_eq!(codeless.runs, transactions.len() as u64);
    assert!(codeless.slots.is_empty());
    assert!(codeless.missing_codes.contains(&code_hash));
    let mut fetched = Vec::new();
    assert!(store.code(&code_hash, &mut fetched).unwrap());
    mirror.put(&code_hash, fetched);
    let warmed = crate::prewarm(chain, &store.reader(), &mirror, &hashes, &evm::NoNatives, &header, transactions.as_slice(), senders.as_slice(), 4);
    assert_eq!(warmed.misses, 0);
    assert!(warmed.missing_codes.is_empty());
    let mut seen: Vec<u64> = Vec::new();
    for slot in warmed.slots.iter() {
        assert_eq!(slot.address, contract);
        let number = U256::from_be_bytes(&slot.slot).low_u64();
        let expected = match words.get(&number) {
            Some(word) => *word,
            None => U256::ZERO,
        };
        assert_eq!(slot.value, expected);
        seen.push(number);
    }
    seen.sort();
    let mut wanted = read_slots.clone();
    wanted.sort();
    assert_eq!(seen, wanted);
    let held = read_slots[0];
    let held_bytes = U256::from_u64(held).to_be_bytes();
    let truth = store.storage(&contract, &held_bytes).unwrap();
    for account in warmed.accounts.iter() {
        let expected = if account.address == sender {
            Some(funded)
        } else if account.address == contract {
            Some(deployed)
        } else {
            None
        };
        assert_eq!(account.value.map(|value| (value.nonce, value.balance, value.code_hash)), expected.map(|value| (value.nonce, value.balance, value.code_hash)));
        store.warm_account(&account.address, &account.key, account.value);
    }
    for slot in warmed.slots.iter() {
        let value = if slot.slot == held_bytes { truth.add(U256::ONE) } else { slot.value };
        store.warm_slot(&slot.address, &slot.slot, value);
    }
    let before = store.stats();
    for slot in read_slots.iter() {
        let expected = match words.get(slot) {
            Some(word) => *word,
            None => U256::ZERO,
        };
        assert_eq!(store.storage(&contract, &U256::from_u64(*slot).to_be_bytes()).unwrap(), expected);
    }
    assert_eq!(store.account(&sender).unwrap().map(|value| value.nonce), Some(funded.nonce));
    let after = store.stats();
    assert_eq!(after.hot_slot_hits - before.hot_slot_hits, read_slots.len() as u64);
    assert_eq!(after.hot_slot_misses, before.hot_slot_misses);
    assert_eq!(after.hot_account_misses, before.hot_account_misses);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn prewarm_composes_counter_deltas_to_reach_the_slots_later_transactions_read() {
    let prefix = prefix(59);
    remove_files(prefix.as_slice());
    let mut config = store_config();
    config.hot_account_sets = 256;
    config.hot_slot_sets = 256;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let sender: Address = [0x12; 20];
    let contract: Address = [0xc1; 20];
    let code: Vec<u8> = vec![0x60, 0x00, 0x54, 0x80, 0x61, 0x03, 0xe8, 0x01, 0x54, 0x50, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00];
    let code_hash = keccak::keccak256(code.as_slice());
    let cursor = 5u64;
    let mut changes = ChangeSet::new();
    let mut funded = coil::AccountValue::empty();
    funded.balance = U256::from_u64(1 << 40);
    changes.set_account(&sender, &funded);
    let mut deployed = coil::AccountValue::empty();
    deployed.nonce = 1;
    deployed.code_hash = code_hash;
    changes.set_account(&contract, &deployed);
    changes.add_code(&code_hash, code.as_slice());
    changes.set_slot(&contract, &U256::ZERO.to_be_bytes(), U256::from_u64(cursor));
    let mut at = 0u64;
    while at < 16 {
        changes.set_slot(&contract, &U256::from_u64(1000 + cursor + at).to_be_bytes(), U256::from_u64(mixed(at) | 1));
        at += 1;
    }
    store.commit(&block(1), &mut changes).unwrap();
    let raws: Vec<Vec<u8>> = (0..8u64).map(|nonce| legacy_call(nonce, &contract, &[0x01])).collect();
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let senders: Vec<Address> = vec![sender; transactions.len()];
    let chain = chainspec::chain_config_by_id(8453).unwrap();
    let header = prewarm_header();
    let hashes: HashMap<u64, B256> = HashMap::default();
    let mirror = crate::CodeMirror::new(64);
    mirror.put(&code_hash, code.clone());
    let warmed = crate::prewarm(chain, &store.reader(), &mirror, &hashes, &evm::NoNatives, &header, transactions.as_slice(), senders.as_slice(), 3);
    assert_eq!(warmed.misses, 0);
    assert_eq!(warmed.chained, transactions.len() as u64 - 1);
    let mut read: Vec<u64> = warmed.slots.iter().map(|slot| U256::from_be_bytes(&slot.slot).low_u64()).filter(|slot| *slot >= 1000).collect();
    read.sort();
    read.dedup();
    let wanted: Vec<u64> = (0..transactions.len() as u64).map(|offset| 1000 + cursor + offset).collect();
    assert_eq!(read, wanted);
    for slot in warmed.slots.iter() {
        let number = U256::from_be_bytes(&slot.slot).low_u64();
        assert_eq!(slot.value, store.storage(&contract, &slot.slot).unwrap(), "slot {}", number);
    }
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn prewarm_store_fetches_what_a_cold_pool_missed_until_every_read_is_hot() {
    let prefix = prefix(61);
    remove_files(prefix.as_slice());
    let mut config = store_config();
    config.hot_account_sets = 256;
    config.hot_slot_sets = 256;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let sender: Address = [0x13; 20];
    let contract: Address = [0xc2; 20];
    let code: Vec<u8> = vec![0x60, 0x00, 0x35, 0x54, 0x50, 0x60, 0x20, 0x35, 0x54, 0x50, 0x00];
    let code_hash = keccak::keccak256(code.as_slice());
    let mut changes = ChangeSet::new();
    let mut funded = coil::AccountValue::empty();
    funded.balance = U256::from_u64(1 << 40);
    changes.set_account(&sender, &funded);
    let mut deployed = coil::AccountValue::empty();
    deployed.nonce = 1;
    deployed.code_hash = code_hash;
    changes.set_account(&contract, &deployed);
    changes.add_code(&code_hash, code.as_slice());
    let mut at = 0u64;
    while at < 40 {
        changes.set_slot(&contract, &U256::from_u64(at).to_be_bytes(), U256::from_u64(mixed(at + 900) | 1));
        at += 1;
    }
    store.commit(&block(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let mut raws: Vec<Vec<u8>> = Vec::new();
    let mut read_slots: Vec<u64> = Vec::new();
    at = 0;
    while at < 6 {
        let mut input = U256::from_u64(at * 5).to_be_bytes().to_vec();
        input.extend_from_slice(&U256::from_u64(at * 5 + 2).to_be_bytes());
        raws.push(legacy_call(at, &contract, input.as_slice()));
        read_slots.push(at * 5);
        read_slots.push(at * 5 + 2);
        at += 1;
    }
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let senders: Vec<Address> = vec![sender; transactions.len()];
    let chain = chainspec::chain_config_by_id(8453).unwrap();
    let header = prewarm_header();
    let hashes: HashMap<u64, B256> = HashMap::default();
    let mirror = crate::CodeMirror::new(64);
    let warming = crate::prewarm_store(&mut store, chain, &mirror, &hashes, &evm::NoNatives, &header, transactions.as_slice(), senders.as_slice(), 3, 6).unwrap();
    assert!(warming.misses > 0);
    assert!(warming.fetched > 0);
    assert_eq!(warming.codes, 1);
    assert!(warming.rounds >= 3);
    assert!(warming.rounds < 6);
    let before = store.stats();
    for slot in read_slots.iter() {
        let expected = U256::from_u64(mixed(*slot + 900) | 1);
        assert_eq!(store.storage(&contract, &U256::from_u64(*slot).to_be_bytes()).unwrap(), expected);
    }
    let after = store.stats();
    assert_eq!(after.hot_slot_hits - before.hot_slot_hits, read_slots.len() as u64);
    assert_eq!(after.hot_slot_misses, before.hot_slot_misses);
    drop(store);
    remove_files(prefix.as_slice());
}

fn varied(draw: &mut u64, bound: u64) -> u64 {
    *draw += 1;
    mixed(*draw) % bound
}

fn seal_delta(draw: &mut u64) -> StateDiff {
    let mut chosen: BTreeMap<u64, AccountDiff> = BTreeMap::new();
    for _ in 0..1 + varied(draw, 4) {
        let index = varied(draw, 120);
        let mut address = [0u8; 20];
        address[0..8].copy_from_slice(&mixed(index).to_le_bytes());
        let mut slots: BTreeMap<u64, u64> = BTreeMap::new();
        for _ in 0..varied(draw, 5) {
            slots.insert(varied(draw, 24), varied(draw, 7));
        }
        let slots: Vec<(u64, u64)> = slots.into_iter().collect();
        chosen.insert(index, account(address, varied(draw, 50), 1 + varied(draw, 1 << 30), evm::KECCAK_EMPTY, slots.as_slice()));
    }
    StateDiff { accounts: chosen.into_values().collect(), destroyed: Vec::new(), code: Vec::new() }
}

#[test]
fn reseals_and_retreats_keep_rootd_on_the_roots_of_a_full_recompute() {
    let prefix = prefix(9);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    let mut config = root_config();
    config.memo_bytes = 4096;
    let mut roots = RootState::build(&mut store, config, 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let mut draw = 0u64;
    let mut retreats = 0u32;
    for number in 1..=40u64 {
        let first = seal_delta(&mut draw);
        let mut sealed = Model { accounts: model.accounts.clone() };
        sealed.apply(&first);
        let mut changes = ChangeSet::new();
        changes_from_diff(&first, &mut changes);
        assert!(roots.apply(&mut store, &mut changes, number).unwrap() == sealed.root());
        let mut state = builder::Cumulative::new(first);
        for _ in 0..12 {
            let before = Model { accounts: sealed.accounts.clone() };
            let delta = seal_delta(&mut draw);
            sealed.apply(&delta);
            assert!(state.absorb(delta));
            let depth = roots.account_trie().depth;
            let mut changes = crate::reseal_changes(&mut state, depth);
            assert!(roots.apply(&mut store, &mut changes, number).unwrap() == sealed.root());
            if varied(&mut draw, 3) == 0 && roots.account_trie().depth == depth {
                let (mut changes, _) = crate::retreat_changes(&mut state, depth, &mut store).unwrap();
                assert!(roots.apply(&mut store, &mut changes, number).unwrap() == before.root());
                sealed = before;
                retreats += 1;
            }
        }
        let mut whole = ChangeSet::new();
        changes_from_diff(state.diff(), &mut whole);
        let root = sealed.root();
        assert!(commit_block(&mut store, &mut roots, &mut whole, &block(number), &root).unwrap() == root);
        model = sealed;
    }
    assert!(retreats > 100);
    assert!(roots.stats().memo_misses > 1000);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn warmth_reports_cold_ranges_until_rootd_can_apply_without_a_read() {
    let prefix = prefix(10);
    remove_files(prefix.as_slice());
    let mut spacious = store_config();
    spacious.account_bits = 5;
    let mut store = Store::create(prefix.as_slice(), spacious).unwrap();
    let mut changes = ChangeSet::new();
    let mut funded = coil::AccountValue::empty();
    let mut at = 0u64;
    while at < 4000 {
        let mut address: Address = [0u8; 20];
        address[0..8].copy_from_slice(&mixed(at).to_be_bytes());
        funded.balance = U256::from_u64(at + 1);
        changes.set_account(&address, &funded);
        at += 1;
    }
    let contract: Address = [0xc3; 20];
    funded.nonce = 1;
    changes.set_account(&contract, &funded);
    at = 0;
    while at < 8000 {
        changes.set_slot(&contract, &U256::from_u64(at).to_be_bytes(), U256::from_u64(at + 7));
        at += 1;
    }
    store.commit(&block(1), &mut changes).unwrap();
    let mut config = root_config();
    config.memo_bytes = 4096;
    config.eager_storage = false;
    let mut roots = RootState::build(&mut store, config, 1).unwrap();
    assert!(roots.account_trie().depth > 0);
    assert!(roots.storage_trie(&keccak::keccak256(&contract)).is_none());
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), spacious).unwrap();

    let mut touched: Vec<Address> = Vec::new();
    at = 0;
    while at < 5 {
        let mut address: Address = [0u8; 20];
        address[0..8].copy_from_slice(&mixed(at * 700).to_be_bytes());
        touched.push(address);
        at += 1;
    }
    touched.push(contract);
    let mut changes = ChangeSet::new();
    let mut touches: Vec<crate::Touch> = Vec::new();
    for address in touched.iter() {
        funded.nonce += 1;
        changes.set_account(address, &funded);
        touches.push((keccak::keccak256(address), None));
    }
    at = 0;
    while at < 6 {
        let slot = U256::from_u64(at * 300).to_be_bytes();
        changes.set_slot(&contract, &slot, U256::from_u64(at + 5000));
        touches.push((keccak::keccak256(&contract), Some(keccak::keccak256(&slot))));
        at += 1;
    }
    let mut warmth = crate::Warmth::new();
    assert!(!warmth.warm(&mut store, &roots, touches.as_slice()));
    let mut rounds = 0;
    while !warmth.warm(&mut store, &roots, touches.as_slice()) {
        let landed = store.reads_completed();
        while store.reads_completed() == landed && store.reads_inflight() > 0 {
            store.prefetch_poll(true).unwrap();
        }
        rounds += 1;
        assert!(rounds < 1000);
    }
    let before = store.reads_completed();
    assert!(store.reads_inflight() == 0);
    roots.apply(&mut store, &mut changes, 2).unwrap();
    assert!(store.reads_completed() == before);
    drop(store);
    remove_files(prefix.as_slice());
}
