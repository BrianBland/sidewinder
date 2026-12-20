use std::collections::BTreeMap;
use std::collections::HashMap;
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
    for suffix in [".pages", ".dwb", ".journal", ".meta", ".code"] {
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
                Some((_, slots)) => slots,
                None => BTreeMap::new(),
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
    changes_from_diff(diff, &mut changes)?;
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
    let mut hashes: HashMap<u64, B256> = HashMap::new();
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
    let mut wiped = account(d, 0, 2, KECCAK_EMPTY, &[]);
    wiped.storage_wiped = true;
    let fourth = StateDiff { accounts: vec![wiped], destroyed: vec![], code: vec![] };
    let mut changes = ChangeSet::new();
    assert_eq!(changes_from_diff(&fourth, &mut changes), Err(CommitError::WipedAndRecreated(d)));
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
    let mut hashes: HashMap<u64, B256> = HashMap::new();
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
        parked.serve(&source, workers as u32);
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
fn relaid_accounts_recompute_the_storage_roots_rootd_committed() {
    let prefix = prefix(7);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
    store.record_relaid(true);
    let mut roots = RootState::build(&mut store, root_config(), 0).unwrap();
    let mut model = Model { accounts: BTreeMap::new() };
    let mut seed = 0x7e1a1du64;
    let mut relaid_total = 0usize;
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
        number += 1;
    }
    assert!(relaid_total > 12);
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
