use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use bal::{Audit, Bal, Builder, Sink};
use beacon::config::{Fork, MINIMAL_PRESET};
use beacon::types::Types;
use chainspec::EthereumConfig;
use ethereum::{
    build_list, check_body, check_header, execute_block, execute_block_crewed, execute_block_served, foretell, next_base_fee,
    next_excess_blob_gas, read_list, requests_hash, EthBlock, EthOutput, Rules,
};
use evm::{AccountInfo, Address, NoNatives, B256, KECCAK_EMPTY};
use executor::{AccountWrite, Senders, SlotWrite, BEACON_ROOTS_ADDRESS, HISTORY_STORAGE_ADDRESS};
use fuzz_engine::Digest;
use payload::Withdrawal;
use record::account::{AccountValue, EMPTY_STORAGE_ROOT};
use sched::{Crew, Lanes, OwnedNatives, Parked, SharedNatives, StateReader};
use types::Header;
use u256::U256;

use crate::bal_vectors;
use crate::world::{programs, vault, Delayed, State, Take};

const WITHDRAWALS_ADDR: Address = [
    0x00, 0x00, 0x09, 0x61, 0xef, 0x48, 0x0e, 0xb5, 0x5e, 0x80, 0xd1, 0x9a, 0xd8, 0x35, 0x79, 0xa6, 0x4c, 0x00, 0x70, 0x02,
];
const CONSOLIDATIONS_ADDR: Address = [
    0x00, 0x00, 0xbb, 0xdd, 0xc7, 0xce, 0x48, 0x86, 0x42, 0xfb, 0x57, 0x9f, 0x8b, 0x00, 0xf3, 0xa5, 0x90, 0x00, 0x72, 0x51,
];
const BUILDER_DEPOSITS_ADDR: Address = [
    0x00, 0x00, 0xbf, 0xf4, 0x69, 0x84, 0xe3, 0x72, 0x56, 0x91, 0xfa, 0x54, 0x0a, 0x8c, 0x75, 0x89, 0x30, 0x0d, 0x82, 0x82,
];
const BUILDER_EXITS_ADDR: Address = [
    0x00, 0x00, 0x64, 0xd6, 0x78, 0x50, 0x5a, 0xd4, 0x8f, 0x8c, 0xcb, 0x09, 0x3b, 0xc6, 0x56, 0x13, 0x80, 0x0e, 0x82, 0x82,
];
const EMPTY_OMMERS: [u8; 32] = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a,
    0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];
const DEPOSIT_TOPIC: [u8; 32] = [
    0x64, 0x9b, 0xbc, 0x62, 0xd0, 0xe3, 0x13, 0x42, 0xaf, 0xea, 0x4e, 0x5c, 0xd8, 0x2d, 0x40, 0x49, 0xe7, 0xe1, 0xee, 0x91, 0x2f, 0xc0,
    0x88, 0x9a, 0xa7, 0x90, 0x80, 0x3b, 0xe3, 0x90, 0x38, 0xc5,
];

#[derive(Clone)]
struct PlainAccount {
    address: Address,
    changes: Vec<(U256, Vec<(u32, U256)>)>,
    reads: Vec<U256>,
    balances: Vec<(u32, U256)>,
    nonces: Vec<(u32, u64)>,
    codes: Vec<(u32, Vec<u8>)>,
}

fn rlp_fields<'a>(item: rlp::Rlp<'a>) -> Vec<rlp::Rlp<'a>> {
    let mut cursor = item.items().unwrap();
    let mut out = Vec::new();
    while let Some(field) = cursor.next() {
        out.push(field.unwrap());
    }
    out
}

fn rlp_word(item: &rlp::Rlp) -> U256 {
    U256::from_be_bytes(&item.as_u256_bytes().unwrap())
}

fn rlp_changes<'a, T>(item: rlp::Rlp<'a>, read: impl Fn(&rlp::Rlp<'a>) -> T) -> Vec<(u32, T)> {
    rlp_fields(item)
        .into_iter()
        .map(rlp_fields)
        .map(|pair| (pair[0].as_u64().unwrap() as u32, read(&pair[1])))
        .collect()
}

fn decode_plain_bal(raw: &[u8]) -> Vec<PlainAccount> {
    rlp_fields(rlp::decode_exact(raw).unwrap())
        .into_iter()
        .map(|entry| {
            let parts = rlp_fields(entry);
            PlainAccount {
                address: parts[0].as_address().unwrap(),
                changes: rlp_fields(parts[1])
                    .into_iter()
                    .map(rlp_fields)
                    .map(|slot| (rlp_word(&slot[0]), rlp_changes(slot[1], rlp_word)))
                    .collect(),
                reads: rlp_fields(parts[2]).iter().map(rlp_word).collect(),
                balances: rlp_changes(parts[3], rlp_word),
                nonces: rlp_changes(parts[4], |item| item.as_u64().unwrap()),
                codes: rlp_changes(parts[5], |item| item.as_bytes().unwrap().to_vec()),
            }
        })
        .collect()
}

fn put_word(out: &mut Vec<u8>, word: &U256) {
    rlp::encode_be_trimmed(out, &word.to_be_bytes());
}

fn put_changes<T>(out: &mut Vec<u8>, changes: &[(u32, T)], put: impl Fn(&mut Vec<u8>, &T)) {
    let whole = rlp::begin_list(out);
    for (index, value) in changes {
        let one = rlp::begin_list(out);
        rlp::encode_u64(out, *index as u64);
        put(out, value);
        rlp::end_list(out, one);
    }
    rlp::end_list(out, whole);
}

fn encode_plain_bal(accounts: &[PlainAccount]) -> Vec<u8> {
    let mut out = Vec::new();
    let whole = rlp::begin_list(&mut out);
    for entry in accounts {
        let one = rlp::begin_list(&mut out);
        rlp::encode_bytes(&mut out, &entry.address);
        let changes = rlp::begin_list(&mut out);
        for (key, values) in &entry.changes {
            let slot = rlp::begin_list(&mut out);
            put_word(&mut out, key);
            put_changes(&mut out, values, put_word);
            rlp::end_list(&mut out, slot);
        }
        rlp::end_list(&mut out, changes);
        let reads = rlp::begin_list(&mut out);
        for key in &entry.reads {
            put_word(&mut out, key);
        }
        rlp::end_list(&mut out, reads);
        put_changes(&mut out, &entry.balances, put_word);
        put_changes(&mut out, &entry.nonces, |out, nonce| rlp::encode_u64(out, *nonce));
        put_changes(&mut out, &entry.codes, |out, code| rlp::encode_bytes(out, code));
        rlp::end_list(&mut out, one);
    }
    rlp::end_list(&mut out, whole);
    out
}

fn scan_before<T: Clone>(changes: &[(u32, T)], index: u32) -> Option<T> {
    let mut found = None;
    for (at, value) in changes {
        if *at < index {
            found = Some(value.clone());
        }
    }
    found
}

fn scan_account(plain: &[PlainAccount], address: &Address, index: u32, base: Option<AccountInfo>) -> Option<AccountInfo> {
    let Some(entry) = plain.iter().find(|entry| entry.address == *address) else {
        return base;
    };
    let balance = scan_before(&entry.balances, index);
    let nonce = scan_before(&entry.nonces, index);
    let code = scan_before(&entry.codes, index).map(|bytes| keccak::keccak256(&bytes));
    if balance.is_none() && nonce.is_none() && code.is_none() {
        return base;
    }
    let mut info = base.unwrap_or(AccountInfo::EMPTY);
    if let Some(balance) = balance {
        info.balance = balance;
    }
    if let Some(nonce) = nonce {
        info.nonce = nonce;
    }
    if let Some(code) = code {
        info.code_hash = code;
    }
    if info == AccountInfo::EMPTY { None } else { Some(info) }
}

fn scan_storage(plain: &[PlainAccount], address: &Address, slot: &U256, index: u32, base: U256) -> U256 {
    if let Some(entry) = plain.iter().find(|entry| entry.address == *address) {
        if let Some((_, values)) = entry.changes.iter().find(|(key, _)| *key == *slot) {
            if let Some(value) = scan_before(values, index) {
                return value;
            }
        }
    }
    base
}

fn scan_has_storage(plain: &[PlainAccount], address: &Address, index: u32, base_has: bool) -> bool {
    if let Some(entry) = plain.iter().find(|entry| entry.address == *address) {
        for (_, values) in &entry.changes {
            if scan_before(values, index).is_some_and(|v| !v.is_zero()) {
                return true;
            }
        }
    }
    base_has
}

#[derive(Default, PartialEq, Eq, Debug)]
struct RecordedChanges {
    accounts: BTreeMap<Address, Option<AccountInfo>>,
    slots: BTreeMap<(Address, [u8; 32]), U256>,
    codes: BTreeMap<B256, Vec<u8>>,
}

impl Sink for RecordedChanges {
    fn account(&mut self, address: &Address, value: Option<&AccountValue>) {
        self.accounts.insert(
            *address,
            value.map(|v| AccountInfo { balance: v.balance, nonce: v.nonce, code_hash: v.code_hash }),
        );
    }

    fn slot(&mut self, address: &Address, key: &U256, value: U256) {
        self.slots.insert((*address, key.to_be_bytes()), value);
    }

    fn code(&mut self, hash: &B256, code: &[u8]) {
        self.codes.insert(*hash, code.to_vec());
    }
}

fn writes_for_index(plain: &[PlainAccount], index: u32) -> (Vec<AccountWrite>, Vec<(B256, Vec<u8>)>) {
    let mut writes = Vec::new();
    let mut codes = Vec::new();
    for entry in plain {
        let balance = entry.balances.iter().find(|(at, _)| *at == index).map(|(_, v)| *v);
        let nonce = entry.nonces.iter().find(|(at, _)| *at == index).map(|(_, v)| *v);
        let code = entry.codes.iter().find(|(at, _)| *at == index).map(|(_, bytes)| {
            let hash = keccak::keccak256(bytes);
            codes.push((hash, bytes.clone()));
            hash
        });
        let mut storage = Vec::new();
        for (key, values) in &entry.changes {
            if let Some((_, value)) = values.iter().find(|(at, _)| *at == index) {
                storage.push(SlotWrite { key: *key, value: *value, start: None, from_base: false });
            }
        }
        if balance.is_some() || nonce.is_some() || code.is_some() || !storage.is_empty() {
            writes.push(AccountWrite { address: entry.address, balance, nonce, code, cleared: false, storage });
        }
    }
    (writes, codes)
}

pub fn access_list(input: &[u8]) -> u64 {
    if input.len() < 4 {
        return 0;
    }
    let tx_count = (input[0] as usize) | (((input[1] & 3) as usize) << 8);
    let gas_limit = match input[2] & 7 {
        0 => 0,
        1 => 1_999,
        2 => 2_000,
        3 => (input[2] as u64) * 2_000,
        4 => 60_000_000,
        5 => 334_862_111,
        _ => u64::MAX / 2,
    };
    let query_hint = input[3] as u32;
    let raw = &input[4..];
    let mut digest = Digest::new();
    let list = match Bal::parse(raw, tx_count, gas_limit) {
        Ok(list) => list,
        Err(error) => {
            digest.text(&error);
            return digest.finish();
        }
    };
    let plain = decode_plain_bal(raw);
    assert_eq!(encode_plain_bal(&plain), raw, "accepted BAL does not re-encode identically");

    let mut all_indices = BTreeSet::new();
    let mut builder = Builder::new();
    for entry in &plain {
        builder.touched_account(&entry.address);
        for key in &entry.reads {
            builder.touched_slot(&entry.address, key);
        }
        for (_, values) in &entry.changes {
            for (idx, _) in values {
                all_indices.insert(*idx);
            }
        }
        for (idx, _) in &entry.balances {
            all_indices.insert(*idx);
        }
        for (idx, _) in &entry.nonces {
            all_indices.insert(*idx);
        }
        for (idx, _) in &entry.codes {
            all_indices.insert(*idx);
        }
    }
    for &idx in &all_indices {
        let (writes, codes) = writes_for_index(&plain, idx);
        builder.writes(idx, &writes, &codes);
    }
    assert_eq!(builder.finish(), raw, "Builder did not reproduce accepted BAL byte for byte");

    let last = list.last_index();
    assert_eq!(last, tx_count as u32 + 1);
    assert_eq!(list.accounts().len(), plain.len());
    assert!(list.items() as u64 <= gas_limit / bal::GAS_PER_ITEM, "BAL exceeded item limit");
    assert!(raw.len() as u64 <= (gas_limit / 16).saturating_add(1_048_576), "BAL exceeded byte limit");
    if list.items() > 0 {
        let tight = (list.items() as u64 - 1).saturating_mul(bal::GAS_PER_ITEM);
        assert!(Bal::parse(raw, tx_count, tight).is_err(), "BAL accepted above TooManyItems limit");
    }
    digest.bytes(&Bal::hash(raw));
    digest.word(list.items() as u64);

    let mut base = State::new();
    for (pos, entry) in plain.iter().enumerate() {
        if pos % 2 == 0 {
            base.put(entry.address, 1000 + pos as u64, 1, &[0x60, 0x01]);
            if let Some((key, _)) = entry.changes.first() {
                base.slots.insert((entry.address, key.0), U256::from_u64(77));
            }
            if let Some(key) = entry.reads.first() {
                base.slots.insert((entry.address, key.0), U256::from_u64(88));
            }
        }
    }
    let mut absent = [0xee; 20];
    while plain.iter().any(|e| e.address == absent) {
        absent[19] = absent[19].wrapping_add(1);
        if absent[19] == 0xee {
            absent[18] = absent[18].wrapping_add(1);
        }
    }
    base.put(absent, 500, 2, &[]);

    let mut check_indices = vec![0u32, 1, last, last + 1];
    if last > 0 {
        check_indices.push(query_hint % (last + 1));
    }
    for idx in check_indices {
        let layered = list.at(idx, &base);
        assert_eq!(layered.account(&absent), Some(scan_account(&plain, &absent, idx, base.account(&absent).unwrap())));
        for entry in &plain {
            let expected_acc = scan_account(&plain, &entry.address, idx, base.account(&entry.address).unwrap());
            assert_eq!(layered.account(&entry.address), Some(expected_acc), "at().account differs from scan");
            let base_has = base.has_storage(&entry.address);
            assert_eq!(layered.has_storage(&entry.address), scan_has_storage(&plain, &entry.address, idx, base_has));
            for (key, _) in &entry.changes {
                let base_val = base.storage(&entry.address, key).unwrap();
                assert_eq!(layered.storage(&entry.address, key), Some(scan_storage(&plain, &entry.address, key, idx, base_val)));
            }
            for key in &entry.reads {
                let base_val = base.storage(&entry.address, key).unwrap();
                assert_eq!(layered.storage(&entry.address, key), Some(base_val));
            }
            let miss = U256::from_u64(0xdead_beef);
            assert_eq!(layered.storage(&entry.address, &miss), base.storage(&entry.address, &miss));
            for (_, code) in &entry.codes {
                let hash = keccak::keccak256(code);
                assert_eq!(list.code(&hash), Some(code.as_slice()));
                assert_eq!(layered.code(&hash), Some(code.clone()));
            }
        }
    }

    let mut got_changes = RecordedChanges::default();
    let old_of = |addr: &Address| {
        base.accounts.get(addr).map(|info| AccountValue {
            nonce: info.nonce,
            balance: info.balance,
            code_hash: info.code_hash,
            storage_root: EMPTY_STORAGE_ROOT,
        })
    };
    list.changes(old_of, &mut got_changes);
    let mut want_changes = RecordedChanges::default();
    for entry in &plain {
        let changes_info = !entry.balances.is_empty() || !entry.nonces.is_empty() || !entry.codes.is_empty();
        if entry.changes.is_empty() && !changes_info {
            continue;
        }
        let was = base.accounts.get(&entry.address).copied();
        match scan_account(&plain, &entry.address, last + 1, was) {
            Some(info) => {
                want_changes.accounts.insert(entry.address, Some(info));
            }
            None => {
                if was.is_some() {
                    want_changes.accounts.insert(entry.address, None);
                }
            }
        }
        for (key, values) in &entry.changes {
            want_changes.slots.insert((entry.address, key.to_be_bytes()), values.last().unwrap().1);
        }
        if let Some((_, code)) = entry.codes.last() {
            if !code.is_empty() {
                want_changes.codes.insert(keccak::keccak256(code), code.clone());
            }
        }
    }
    assert_eq!(got_changes, want_changes, "Bal::changes differs from plain scan");

    let audit = Audit::new(&list);
    assert!(!audit.writes(last + 1, &[]));
    let mut check_audit = all_indices.clone();
    check_audit.insert(0);
    check_audit.insert(last);
    for idx in check_audit {
        let (writes, _) = writes_for_index(&plain, idx);
        assert!(audit.writes(idx, &writes), "Audit::writes rejected exact writes");
        if !writes.is_empty() {
            assert!(!audit.writes(idx, &writes[1..]), "Audit::writes accepted incomplete writes");
        }
    }
    assert!(!audit.touched_account(&absent));
    for entry in &plain {
        assert!(audit.touched_account(&entry.address));
        for (key, _) in &entry.changes {
            assert!(audit.touched_slot(&entry.address, key));
        }
        for key in &entry.reads {
            assert!(audit.touched_slot(&entry.address, key));
        }
    }
    assert!(audit.complete(), "Audit::complete false after touching all entries");
    digest.finish()
}

pub fn access_list_seeds() -> Vec<Vec<u8>> {
    let mut seeds = vec![vec![4, 0, 5, 1, 0xc0]];
    for case in bal_vectors::CASES {
        let tx = case.transactions.min(1023);
        let mut seed = vec![(tx & 0xff) as u8, ((tx >> 8) & 3) as u8, 5, 1];
        seed.extend_from_slice(case.raw);
        seeds.push(seed);
    }
    let sample = vec![
        PlainAccount {
            address: [0x11; 20],
            changes: vec![(U256::from_u64(1), vec![(0, U256::from_u64(5)), (2, U256::from_u64(9))])],
            reads: vec![U256::from_u64(2), U256::from_u64(7)],
            balances: vec![(1, U256::from_u64(100)), (3, U256::ZERO)],
            nonces: vec![(1, 1), (3, 0)],
            codes: vec![(1, vec![0x60, 0x00, 0x5f, 0xf3]), (3, vec![])],
        },
        PlainAccount {
            address: [0x22; 20],
            changes: vec![],
            reads: vec![],
            balances: vec![(2, U256::from_u64(50))],
            nonces: vec![],
            codes: vec![],
        },
    ];
    let mut seed = vec![2, 0, 4, 2];
    seed.extend_from_slice(&encode_plain_bal(&sample));
    seeds.push(seed);
    let tiny = vec![PlainAccount {
        address: [0x11; 20],
        changes: vec![],
        reads: vec![],
        balances: vec![(1, U256::from_u64(10))],
        nonces: vec![],
        codes: vec![],
    }];
    let mut seed2 = vec![2, 0, 2, 1];
    seed2.extend_from_slice(&encode_plain_bal(&tiny));
    seeds.push(seed2);
    seeds
}

fn beacon_exec_types(gloas: bool) -> &'static Types {
    static FULU: OnceLock<Types> = OnceLock::new();
    static GLOAS: OnceLock<Types> = OnceLock::new();
    if gloas {
        GLOAS.get_or_init(|| Types::new(MINIMAL_PRESET, Fork::Gloas))
    } else {
        FULU.get_or_init(|| Types::new(MINIMAL_PRESET, Fork::Fulu))
    }
}

fn copy_header<'a>(h: &Header<'a>) -> Header<'a> {
    Header {
        parent_hash: h.parent_hash,
        ommers_hash: h.ommers_hash,
        beneficiary: h.beneficiary,
        state_root: h.state_root,
        transactions_root: h.transactions_root,
        receipts_root: h.receipts_root,
        logs_bloom: h.logs_bloom,
        difficulty: h.difficulty,
        number: h.number,
        gas_limit: h.gas_limit,
        gas_used: h.gas_used,
        timestamp: h.timestamp,
        extra_data: h.extra_data,
        mix_hash: h.mix_hash,
        nonce: h.nonce,
        base_fee: h.base_fee,
        withdrawals_root: h.withdrawals_root,
        blob_gas_used: h.blob_gas_used,
        excess_blob_gas: h.excess_blob_gas,
        parent_beacon_block_root: h.parent_beacon_block_root,
        requests_hash: h.requests_hash,
        block_access_list_hash: h.block_access_list_hash,
        slot_number: h.slot_number,
    }
}

fn sample_eth_header(timestamp: u64, amsterdam: bool) -> Header<'static> {
    Header {
        parent_hash: [1u8; 32],
        ommers_hash: EMPTY_OMMERS,
        beneficiary: [0xcb; 20],
        state_root: [2u8; 32],
        transactions_root: payload::EMPTY_TRIE_ROOT,
        receipts_root: payload::EMPTY_TRIE_ROOT,
        logs_bloom: [0u8; 256],
        difficulty: U256::ZERO,
        number: 100,
        gas_limit: 60_000_000,
        gas_used: 0,
        timestamp,
        extra_data: b"eth",
        mix_hash: [6u8; 32],
        nonce: [0u8; 8],
        base_fee: Some(U256::from_u64(100)),
        withdrawals_root: Some(payload::EMPTY_TRIE_ROOT),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some([8u8; 32]),
        requests_hash: Some(payload::EMPTY_REQUESTS_HASH),
        block_access_list_hash: amsterdam.then_some(Bal::hash(&[0xc0])),
        slot_number: amsterdam.then_some(500),
    }
}

fn matching_parent(config: &EthereumConfig, header: &Header<'_>) -> (Header<'static>, [u8; 32]) {
    let mut parent = sample_eth_header(header.timestamp.saturating_sub(12), false);
    parent.number = header.number.saturating_sub(1);
    parent.gas_limit = header.gas_limit;
    parent.gas_used = header.gas_limit / 2;
    parent.base_fee = header.base_fee;
    parent.excess_blob_gas = header.excess_blob_gas;
    parent.blob_gas_used = Some(0);
    let _ = config;
    (parent, header.parent_hash)
}

fn check_execution_result(exec: &beacon::execution::Execution, pbr: &[u8; 32], digest: &mut Digest) {
    assert_eq!(keccak::keccak256(&exec.header), exec.hash, "execution hash mismatch");
    let hdr = types::decode_header(&exec.header).expect("beacon::execution header must decode");
    assert_eq!(hdr.parent_beacon_block_root, Some(*pbr));
    digest.bytes(&exec.hash);
    digest.bytes(&exec.body);
    digest.bytes(&exec.access_list);
    if let Ok(body_rlp) = rlp::decode_exact(&exec.body) {
        if let Ok(mut items) = body_rlp.items() {
            let mut full = Vec::new();
            let list = rlp::begin_list(&mut full);
            full.extend_from_slice(&exec.header);
            while let Some(Ok(part)) = items.next() {
                full.extend_from_slice(part.raw());
            }
            rlp::end_list(&mut full, list);
            if let Ok(block) = EthBlock::decode(&full) {
                digest.bytes(&block.transactions_root());
                digest.bytes(&block.withdrawals_root());
            }
        }
    }
}

pub fn eth_block(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((&flags, data)) = input.split_first() else { return 0 };
    if flags % 3 == 2 {
        let gloas = (flags & 4) != 0;
        let types = beacon_exec_types(gloas);
        if data.len() < 34 {
            return 0;
        }
        let req_len = u16::from_le_bytes([data[0], data[1]]) as usize % (data.len() - 33).max(1);
        let mut pbr = [0u8; 32];
        pbr.copy_from_slice(&data[2..34]);
        let rest = &data[34..];
        let cut = req_len.min(rest.len());
        let (requests, payload) = rest.split_at(cut);
        if let Some(exec) = beacon::execution::read(types, payload, requests, &pbr) {
            if let Some(spans) = types.schema.fields(types.payload, payload) {
                assert_eq!(exec.hash.as_slice(), spans[12].of(payload), "execution hash does not match payload field");
            }
            check_execution_result(&exec, &pbr, &mut digest);
        }
        if (flags & 8) != 0 {
            if let Some(spans) = types.schema.fields(types.payload, payload) {
                if spans[12].len() == 32 {
                    let mut patched = payload.to_vec();
                    if let Some(exec) = beacon::execution::read(types, &patched, requests, &pbr) {
                        check_execution_result(&exec, &pbr, &mut digest);
                    } else if let Some(hash) = compute_exec_header_hash(types, payload, requests, &pbr) {
                        patched[spans[12].start..spans[12].end].copy_from_slice(&hash);
                        if let Some(exec) = beacon::execution::read(types, &patched, requests, &pbr) {
                            check_execution_result(&exec, &pbr, &mut digest);
                        }
                    }
                }
            }
        }
        return digest.finish();
    }

    let config = match (flags >> 2) % 3 {
        0 => EthereumConfig::mainnet(),
        1 => EthereumConfig::sepolia(),
        _ => EthereumConfig::hoodi(),
    };
    match EthBlock::decode(data) {
        Ok(block) => {
            let mut again = Vec::new();
            block.encode(&mut again);
            if block.ommers == 0 {
                assert_eq!(again, data, "EthBlock::encode does not match decode");
                let assembled = EthBlock::assemble(copy_header(&block.header), block.transactions.clone(), block.withdrawals.clone());
                assert_eq!(assembled.size, block.size, "EthBlock::assemble size mismatch");
            }
            digest.bytes(&block.transactions_root());
            digest.bytes(&block.withdrawals_root());
            digest.word(block.ommers as u64);
            let (mut parent, parent_hash) = matching_parent(&config, &block.header);
            if let Some(rules) = Rules::at(&config, block.header.timestamp).ok() {
                if flags & 16 != 0 {
                    parent.excess_blob_gas = Some(0);
                    parent.blob_gas_used = Some(0);
                }
                let hdr_res = check_header(&config, &parent, &parent_hash, &block.header);
                if hdr_res.is_ok() {
                    assert!(block.header.extra_data.len() <= 32, "accepted header with overlong extra_data");
                    assert!(block.header.gas_used <= block.header.gas_limit, "accepted header with gas_used > gas_limit");
                }
                digest.text(&hdr_res.is_ok());
                let body_res = check_body(&rules, &block);
                digest.text(&body_res);
                if block.ommers != 0 {
                    assert!(matches!(body_res, Err(ethereum::BlockError::Ommers | ethereum::BlockError::TooLarge)));
                }
            } else {
                let hdr_res = check_header(&config, &parent, &parent_hash, &block.header);
                digest.text(&hdr_res.is_err());
            }
        }
        Err(error) => digest.text(&error),
    }
    digest.finish()
}

fn compute_exec_header_hash(types: &Types, payload: &[u8], requests: &[u8], pbr: &[u8; 32]) -> Option<[u8; 32]> {
    let spans = types.schema.fields(types.payload, payload)?;
    let tx_bytes = spans[13].of(payload);
    let places = types.schema.items(types.transactions, tx_bytes)?;
    let mut txs: Vec<&[u8]> = Vec::with_capacity(places.len());
    for place in &places {
        let raw = place.of(tx_bytes);
        if raw.is_empty() {
            return None;
        }
        txs.push(raw);
    }
    let w_bytes = spans[14].of(payload);
    if w_bytes.len() % 44 != 0 {
        return None;
    }
    let mut ws = Vec::new();
    for chunk in w_bytes.chunks_exact(44) {
        let mut plain = Vec::new();
        rlp::encode_u64(&mut plain, beacon::light::number(&chunk[0..8]));
        rlp::encode_u64(&mut plain, beacon::light::number(&chunk[8..16]));
        rlp::encode_bytes(&mut plain, &chunk[16..36]);
        rlp::encode_u64(&mut plain, beacon::light::number(&chunk[36..44]));
        let mut entry = Vec::new();
        rlp::encode_list_header(&mut entry, plain.len());
        entry.extend_from_slice(&plain);
        ws.push(entry);
    }
    let w_slices: Vec<&[u8]> = ws.iter().map(Vec::as_slice).collect();
    let req_spans = types.schema.fields(types.requests, requests)?;
    let mut digests = Vec::new();
    for (kind, span) in req_spans.iter().enumerate() {
        let data = span.of(requests);
        if !data.is_empty() {
            let mut one = Vec::with_capacity(data.len() + 1);
            one.push(kind as u8);
            one.extend_from_slice(data);
            digests.extend_from_slice(&sha256::sha256(&one));
        }
    }
    let req_hash = sha256::sha256(&digests);
    let mut price = beacon::hash::array32(spans[11].of(payload));
    price.reverse();
    let mut fields = Vec::new();
    rlp::encode_bytes(&mut fields, spans[0].of(payload));
    rlp::encode_bytes(&mut fields, &EMPTY_OMMERS);
    rlp::encode_bytes(&mut fields, spans[1].of(payload));
    rlp::encode_bytes(&mut fields, spans[2].of(payload));
    rlp::encode_bytes(&mut fields, &types::ordered_trie_root(&txs));
    rlp::encode_bytes(&mut fields, spans[3].of(payload));
    rlp::encode_bytes(&mut fields, spans[4].of(payload));
    rlp::encode_u64(&mut fields, 0);
    rlp::encode_u64(&mut fields, beacon::light::number(spans[6].of(payload)));
    rlp::encode_u64(&mut fields, beacon::light::number(spans[7].of(payload)));
    rlp::encode_u64(&mut fields, beacon::light::number(spans[8].of(payload)));
    rlp::encode_u64(&mut fields, beacon::light::number(spans[9].of(payload)));
    rlp::encode_bytes(&mut fields, spans[10].of(payload));
    rlp::encode_bytes(&mut fields, spans[5].of(payload));
    rlp::encode_bytes(&mut fields, &[0u8; 8]);
    rlp::encode_be_trimmed(&mut fields, &price);
    rlp::encode_bytes(&mut fields, &types::ordered_trie_root(&w_slices));
    rlp::encode_u64(&mut fields, beacon::light::number(spans[15].of(payload)));
    rlp::encode_u64(&mut fields, beacon::light::number(spans[16].of(payload)));
    rlp::encode_bytes(&mut fields, pbr);
    rlp::encode_bytes(&mut fields, &req_hash);
    if types.fork.at_least(Fork::Gloas) {
        rlp::encode_bytes(&mut fields, &keccak::keccak256(spans[17].of(payload)));
        rlp::encode_u64(&mut fields, beacon::light::number(spans[18].of(payload)));
    }
    let mut header = Vec::new();
    rlp::encode_list_header(&mut header, fields.len());
    header.extend_from_slice(&fields);
    Some(keccak::keccak256(&header))
}

fn build_sample_payload(gloas: bool, tx: &[u8]) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let types = beacon_exec_types(gloas);
    let pbr = [8u8; 32];
    let requests = if gloas { vec![20, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0] } else { vec![12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0] };
    let fixed_len: usize = 32 + 20 + 32 + 32 + 256 + 32 + 8 + 8 + 8 + 8 + 4 + 32 + 32 + 4 + 4 + 8 + 8 + if gloas { 4 + 8 } else { 0 };
    let extra = b"hi";
    let mut txs_ssz = Vec::new();
    txs_ssz.extend_from_slice(&4u32.to_le_bytes());
    txs_ssz.extend_from_slice(tx);
    let mut w = Vec::with_capacity(44);
    w.extend_from_slice(&1u64.to_le_bytes());
    w.extend_from_slice(&2u64.to_le_bytes());
    w.extend_from_slice(&[0x77; 20]);
    w.extend_from_slice(&3u64.to_le_bytes());
    let bal_bytes = [0xc0u8];
    let off_extra = fixed_len as u32;
    let off_txs = off_extra + extra.len() as u32;
    let off_w = off_txs + txs_ssz.len() as u32;
    let off_bal = off_w + w.len() as u32;

    let mut payload = Vec::new();
    payload.extend_from_slice(&[1; 32]);
    payload.extend_from_slice(&[0xcb; 20]);
    payload.extend_from_slice(&[2; 32]);
    payload.extend_from_slice(&[3; 32]);
    payload.extend_from_slice(&[0; 256]);
    payload.extend_from_slice(&[6; 32]);
    payload.extend_from_slice(&100u64.to_le_bytes());
    payload.extend_from_slice(&60_000_000u64.to_le_bytes());
    payload.extend_from_slice(&21_000u64.to_le_bytes());
    payload.extend_from_slice(&1_850_000_000u64.to_le_bytes());
    payload.extend_from_slice(&off_extra.to_le_bytes());
    let mut bf = [0u8; 32];
    bf[0] = 100;
    payload.extend_from_slice(&bf);
    let hash_pos = payload.len();
    payload.extend_from_slice(&[0; 32]);
    payload.extend_from_slice(&off_txs.to_le_bytes());
    payload.extend_from_slice(&off_w.to_le_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes());
    if gloas {
        payload.extend_from_slice(&off_bal.to_le_bytes());
        payload.extend_from_slice(&500u64.to_le_bytes());
    }
    payload.extend_from_slice(extra);
    payload.extend_from_slice(&txs_ssz);
    payload.extend_from_slice(&w);
    if gloas {
        payload.extend_from_slice(&bal_bytes);
    }
    let hash = compute_exec_header_hash(types, &payload, &requests, &pbr).unwrap();
    payload[hash_pos..hash_pos + 32].copy_from_slice(&hash);
    (requests, payload, pbr)
}

pub fn eth_block_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let tx0 = crate::chain::sample_transaction(0);
    let tx2 = crate::chain::sample_transaction(2);
    let withdrawals = vec![Withdrawal { index: 1, validator_index: 2, address: [0x77; 20], amount: 5 }];
    for (flags, ts, amsterdam) in [(0u8, 1_750_000_000u64, false), (1, 1_770_000_000, false), (0, 1_850_000_000, true)] {
        let mut header = sample_eth_header(ts, amsterdam);
        let mut block = EthBlock::assemble(copy_header(&header), vec![tx0.as_slice(), tx2.as_slice()], withdrawals.clone());
        header.transactions_root = block.transactions_root();
        header.withdrawals_root = Some(block.withdrawals_root());
        block.header = header;
        let mut raw = vec![flags];
        block.encode(&mut raw);
        seeds.push(raw);
    }
    for (flags, gloas) in [(2u8, false), (2 | 4, true), (2 | 8, false), (2 | 4 | 8, true)] {
        let (requests, payload, pbr) = build_sample_payload(gloas, &tx2);
        let mut seed = vec![flags];
        seed.extend_from_slice(&(requests.len() as u16).to_le_bytes());
        seed.extend_from_slice(&pbr);
        seed.extend_from_slice(&requests);
        seed.extend_from_slice(&payload);
        seeds.push(seed);
    }
    seeds
}

fn authority_keys() -> &'static [([u8; 32], Address); 4] {
    static KEYS: OnceLock<[([u8; 32], Address); 4]> = OnceLock::new();
    KEYS.get_or_init(|| {
        std::array::from_fn(|index| {
            let mut secret = [0u8; 32];
            secret[31] = (index + 1) as u8;
            let pubkey = secp256k1::public_key(&secret).unwrap();
            let digest = keccak::keccak256(&pubkey);
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&digest[12..32]);
            (secret, addr)
        })
    })
}

fn sign_auth(secret: &[u8; 32], chain_id: u64, target: &Address, nonce: u64) -> Vec<u8> {
    let mut payload = vec![0x05];
    let body = rlp::begin_list(&mut payload);
    rlp::encode_u64(&mut payload, chain_id);
    rlp::encode_bytes(&mut payload, target);
    rlp::encode_u64(&mut payload, nonce);
    rlp::end_list(&mut payload, body);
    let msg = keccak::keccak256(&payload);
    let (sig, recid) = secp256k1::sign_recoverable(secret, &msg).unwrap();
    let mut out = Vec::new();
    let item = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, chain_id);
    rlp::encode_bytes(&mut out, target);
    rlp::encode_u64(&mut out, nonce);
    rlp::encode_u64(&mut out, (recid & 1) as u64);
    rlp::encode_be_trimmed(&mut out, &sig[0..32]);
    rlp::encode_be_trimmed(&mut out, &sig[32..64]);
    rlp::end_list(&mut out, item);
    out
}

fn deposit_emitter() -> Vec<u8> {
    let mut code = Vec::new();
    let pairs: [(u16, u16); 10] = [
        (0, 160),
        (32, 256),
        (64, 320),
        (96, 384),
        (128, 512),
        (160, 48),
        (256, 32),
        (320, 8),
        (384, 96),
        (512, 8),
    ];
    for (offset, value) in pairs {
        code.extend_from_slice(&[0x61, (value >> 8) as u8, value as u8, 0x61, (offset >> 8) as u8, offset as u8, 0x52]);
    }
    code.push(0x7f);
    code.extend_from_slice(&DEPOSIT_TOPIC);
    code.extend_from_slice(&[0x61, 0x02, 0x40, 0x5f, 0xa1, 0x00]);
    code
}

fn sys_writer() -> Vec<u8> {
    vec![0x5f, 0x35, 0x43, 0x55, 0x00]
}

fn sys_requester(tag: u8) -> Vec<u8> {
    vec![0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55, 0x60, tag, 0x5f, 0x52, 0x60, 8, 0x60, 24, 0xf3]
}

fn encode_access_list(out: &mut Vec<u8>, entries: &[(Address, Vec<[u8; 32]>)]) {
    let list = rlp::begin_list(out);
    for (addr, keys) in entries {
        let one = rlp::begin_list(out);
        rlp::encode_bytes(out, addr);
        let slots = rlp::begin_list(out);
        for key in keys {
            rlp::encode_bytes(out, key);
        }
        rlp::end_list(out, slots);
        rlp::end_list(out, one);
    }
    rlp::end_list(out, list);
}

fn encode_eth_tx(
    kind: u8,
    nonce: u64,
    to: Option<Address>,
    value: u64,
    gas: u64,
    tip: u64,
    data: &[u8],
    access: &[(Address, Vec<[u8; 32]>)],
    blobs: &[[u8; 32]],
    auths: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = Vec::new();
    if kind != 0 {
        out.push(kind);
    }
    let whole = rlp::begin_list(&mut out);
    match kind {
        0 => {
            rlp::encode_u64(&mut out, nonce);
            rlp::encode_u64(&mut out, 2_000 + tip);
            rlp::encode_u64(&mut out, gas);
            rlp::encode_bytes(&mut out, to.as_ref().map(|a| a.as_slice()).unwrap_or(&[]));
            rlp::encode_u64(&mut out, value);
            rlp::encode_bytes(&mut out, data);
            rlp::encode_u64(&mut out, 37);
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, 1);
        }
        1 => {
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, nonce);
            rlp::encode_u64(&mut out, 2_000 + tip);
            rlp::encode_u64(&mut out, gas);
            rlp::encode_bytes(&mut out, to.as_ref().map(|a| a.as_slice()).unwrap_or(&[]));
            rlp::encode_u64(&mut out, value);
            rlp::encode_bytes(&mut out, data);
            encode_access_list(&mut out, access);
            rlp::encode_u64(&mut out, 0);
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, 1);
        }
        3 => {
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, nonce);
            rlp::encode_u64(&mut out, tip);
            rlp::encode_u64(&mut out, 5_000);
            rlp::encode_u64(&mut out, gas);
            rlp::encode_bytes(&mut out, to.as_ref().map(|a| a.as_slice()).unwrap_or(&[0xc0; 20]));
            rlp::encode_u64(&mut out, value);
            rlp::encode_bytes(&mut out, data);
            encode_access_list(&mut out, access);
            rlp::encode_u64(&mut out, 1_000);
            let hashes = rlp::begin_list(&mut out);
            for hash in blobs {
                rlp::encode_bytes(&mut out, hash);
            }
            rlp::end_list(&mut out, hashes);
            rlp::encode_u64(&mut out, 0);
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, 1);
        }
        4 => {
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, nonce);
            rlp::encode_u64(&mut out, tip);
            rlp::encode_u64(&mut out, 5_000);
            rlp::encode_u64(&mut out, gas);
            rlp::encode_bytes(&mut out, to.as_ref().map(|a| a.as_slice()).unwrap_or(&[0xc0; 20]));
            rlp::encode_u64(&mut out, value);
            rlp::encode_bytes(&mut out, data);
            encode_access_list(&mut out, access);
            let list = rlp::begin_list(&mut out);
            for auth in auths {
                out.extend_from_slice(auth);
            }
            rlp::end_list(&mut out, list);
            rlp::encode_u64(&mut out, 0);
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, 1);
        }
        _ => {
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, nonce);
            rlp::encode_u64(&mut out, tip);
            rlp::encode_u64(&mut out, 5_000);
            rlp::encode_u64(&mut out, gas);
            rlp::encode_bytes(&mut out, to.as_ref().map(|a| a.as_slice()).unwrap_or(&[]));
            rlp::encode_u64(&mut out, value);
            rlp::encode_bytes(&mut out, data);
            encode_access_list(&mut out, access);
            rlp::encode_u64(&mut out, 0);
            rlp::encode_u64(&mut out, 1);
            rlp::encode_u64(&mut out, 1);
        }
    }
    rlp::end_list(&mut out, whole);
    out
}

fn describe_output(output: &EthOutput) -> u64 {
    let mut digest = Digest::new();
    digest.word(output.gas_used);
    digest.word(output.blob_gas_used);
    digest.bytes(&output.receipts_root);
    digest.bytes(&output.logs_bloom);
    digest.word(output.receipts.len() as u64);
    for receipt in &output.receipts {
        digest.word(receipt.type_byte as u64);
        digest.word(receipt.success as u64);
        digest.word(receipt.gas_used);
        digest.word(receipt.cumulative_gas_used);
        digest.word(receipt.logs.len() as u64);
        for log in &receipt.logs {
            digest.bytes(&log.address);
            for topic in log.topics() {
                digest.bytes(topic);
            }
            digest.bytes(&log.data);
        }
    }
    digest.word(output.requests.len() as u64);
    for req in &output.requests {
        digest.bytes(req);
    }
    digest.finish()
}

fn apply_diff(base: &State, diff: &evm::StateDiff) -> State {
    let mut next = base.clone();
    for addr in &diff.destroyed {
        next.accounts.remove(addr);
        next.slots.retain(|(owner, _), _| owner != addr);
    }
    for acc in &diff.accounts {
        if acc.info == AccountInfo::EMPTY {
            next.accounts.remove(&acc.address);
        } else {
            next.accounts.insert(acc.address, acc.info);
        }
        if acc.storage_wiped {
            next.slots.retain(|(owner, _), _| owner != &acc.address);
        }
        for (slot, value) in &acc.storage {
            if value.is_zero() {
                next.slots.remove(&(acc.address, slot.0));
            } else {
                next.slots.insert((acc.address, slot.0), *value);
            }
        }
    }
    for (hash, code) in &diff.code {
        next.codes.insert(*hash, code.bytes().to_vec());
    }
    next
}

fn state_agrees(base: &State, list: &Bal, diff: &evm::StateDiff) {
    let sched_state = apply_diff(base, diff);
    let mut recorded = RecordedChanges::default();
    let old_of = |addr: &Address| {
        base.accounts.get(addr).map(|info| AccountValue {
            nonce: info.nonce,
            balance: info.balance,
            code_hash: info.code_hash,
            storage_root: EMPTY_STORAGE_ROOT,
        })
    };
    list.changes(old_of, &mut recorded);
    let mut bal_state = base.clone();
    for (addr, info) in &recorded.accounts {
        match info {
            Some(info) if *info != AccountInfo::EMPTY => {
                bal_state.accounts.insert(*addr, *info);
            }
            _ => {
                bal_state.accounts.remove(addr);
            }
        }
    }
    for ((addr, key_bytes), value) in &recorded.slots {
        let key = U256::from_be_bytes(key_bytes);
        if value.is_zero() {
            bal_state.slots.remove(&(*addr, key.0));
        } else {
            bal_state.slots.insert((*addr, key.0), *value);
        }
    }
    let mut addrs = BTreeSet::new();
    for addr in sched_state.accounts.keys().chain(bal_state.accounts.keys()) {
        addrs.insert(*addr);
    }
    let after = list.at(list.last_index() + 1, base);
    for addr in addrs {
        let left = sched_state.accounts.get(&addr).copied().filter(|i| *i != AccountInfo::EMPTY);
        let right = bal_state.accounts.get(&addr).copied().filter(|i| *i != AccountInfo::EMPTY);
        assert_eq!(left, right, "account state differs between scheduler and BAL for {addr:02x?}");
        assert_eq!(after.account(&addr), Some(right), "Bal::at differs from Bal::changes for {addr:02x?}");
    }
    let mut slot_keys = BTreeSet::new();
    for &(addr, key) in sched_state.slots.keys().chain(bal_state.slots.keys()) {
        slot_keys.insert((addr, key));
    }
    for (addr, limbs) in slot_keys {
        let key = U256(limbs);
        let left = sched_state.slots.get(&(addr, limbs)).copied().unwrap_or(U256::ZERO);
        let right = bal_state.slots.get(&(addr, limbs)).copied().unwrap_or(U256::ZERO);
        assert_eq!(left, right, "storage slot differs between scheduler and BAL");
        assert_eq!(after.storage(&addr, &key), Some(right));
    }
}

fn mutate_bal_once(honest: &[PlainAccount], last: u32, kind: u8, pick_byte: u8) -> Option<Vec<PlainAccount>> {
    if honest.is_empty() {
        return None;
    }
    let mut told = honest.to_vec();
    let pick = pick_byte as usize;
    let sort_entry = |entry: &mut PlainAccount| {
        entry.reads.sort_by_key(|k| k.to_be_bytes());
        entry.changes.sort_by_key(|(k, _)| k.to_be_bytes());
    };
    let unused_slot = |entry: &PlainAccount, seed: u64| {
        let mut key = U256::from_u64(seed + 100);
        while entry.reads.contains(&key) || entry.changes.iter().any(|(other, _)| *other == key) {
            key = key.add(U256::ONE);
        }
        key
    };
    match kind % 20 {
        0 => {
            told.remove(pick % told.len());
        }
        1 => {
            let mut addr = [0x99u8; 20];
            addr[19] = pick_byte;
            if told.iter().any(|e| e.address == addr) {
                addr[18] ^= 1;
            }
            told.push(PlainAccount { address: addr, changes: vec![], reads: vec![], balances: vec![], nonces: vec![], codes: vec![] });
            told.sort_by_key(|e| e.address);
        }
        2 => {
            let at = pick % told.len();
            let key = unused_slot(&told[at], pick as u64);
            told[at].reads.push(key);
            sort_entry(&mut told[at]);
        }
        3 => {
            let entry = told.iter_mut().find(|e| !e.reads.is_empty())?;
            entry.reads.remove(pick % entry.reads.len());
        }
        4 => {
            let at = pick % told.len();
            let key = unused_slot(&told[at], pick as u64);
            told[at].changes.push((key, vec![(pick as u32 % (last + 1), U256::from_u64(7))]));
            sort_entry(&mut told[at]);
        }
        5 => {
            let entry = told.iter_mut().find(|e| !e.changes.is_empty())?;
            entry.changes.remove(pick % entry.changes.len());
        }
        6 => {
            let entry = told.iter_mut().find(|e| !e.changes.is_empty())?;
            let (key, _) = entry.changes.remove(pick % entry.changes.len());
            entry.reads.push(key);
            sort_entry(entry);
        }
        7 => {
            let entry = told.iter_mut().find(|e| !e.reads.is_empty())?;
            let key = entry.reads.remove(pick % entry.reads.len());
            entry.changes.push((key, vec![(pick as u32 % (last + 1), U256::from_u64(9))]));
            sort_entry(entry);
        }
        8 => {
            let entry = told.iter_mut().find(|e| !e.changes.is_empty())?;
            let clen = entry.changes.len();
            let slot = &mut entry.changes[pick % clen];
            let which = pick % slot.1.len();
            slot.1[which].1 = slot.1[which].1.add(U256::ONE);
        }
        9 => {
            let entry = told.iter_mut().find(|e| e.changes.iter().any(|(_, v)| v.last().unwrap().0 < last))?;
            let (_, values) = entry.changes.iter_mut().find(|(_, v)| v.last().unwrap().0 < last)?;
            values.last_mut()?.0 += 1;
        }
        10 => {
            let entry = told.iter_mut().find(|e| e.changes.iter().any(|(_, v)| v[0].0 > 0))?;
            let (_, values) = entry.changes.iter_mut().find(|(_, v)| v[0].0 > 0)?;
            values[0].0 -= 1;
        }
        11 => {
            let entry = told.iter_mut().find(|e| !e.balances.is_empty())?;
            let which = pick % entry.balances.len();
            entry.balances[which].1 = entry.balances[which].1.add(U256::ONE);
        }
        12 => {
            let entry = told.iter_mut().find(|e| !e.balances.is_empty())?;
            let which = pick % entry.balances.len();
            entry.balances[which].1 = U256::MAX.sub(U256::from_u64((pick & 3) as u64));
        }
        13 => {
            let entry = told.iter_mut().find(|e| !e.balances.is_empty())?;
            entry.balances.remove(pick % entry.balances.len());
        }
        14 => {
            let entry = told.iter_mut().find(|e| !e.balances.is_empty())?;
            let which = pick % entry.balances.len();
            let other = (entry.balances[which].0 + 1) % (last + 1);
            if entry.balances.iter().any(|(i, _)| *i == other) {
                return None;
            }
            entry.balances[which].0 = other;
            entry.balances.sort_by_key(|(i, _)| *i);
        }
        15 => {
            let entry = told.iter_mut().find(|e| !e.nonces.is_empty())?;
            let which = pick % entry.nonces.len();
            entry.nonces[which].1 = entry.nonces[which].1.wrapping_add(1);
        }
        16 => {
            let entry = told.iter_mut().find(|e| !e.nonces.is_empty())?;
            entry.nonces.remove(pick % entry.nonces.len());
        }
        17 => {
            let entry = told.iter_mut().find(|e| e.codes.iter().any(|(_, c)| !c.is_empty()))?;
            let (_, code) = entry.codes.iter_mut().find(|(_, c)| !c.is_empty())?;
            let at = pick % code.len();
            code[at] ^= 1;
        }
        18 => {
            let entry = told.iter_mut().find(|e| !e.codes.is_empty())?;
            entry.codes.remove(0);
        }
        _ => {
            let entry = told.iter_mut().find(|e| e.changes.iter().any(|(_, v)| v.last().unwrap().0 < last))?;
            let (_, values) = entry.changes.iter_mut().find(|(_, v)| v.last().unwrap().0 < last)?;
            let val = values.last()?.1;
            values.push((last, val));
        }
    }
    Some(told)
}

#[derive(Clone, Copy)]
struct PlainLanes;

impl Lanes for PlainLanes {
    type Lane = OwnedNatives<NoNatives>;

    fn open(&self) -> OwnedNatives<NoNatives> {
        OwnedNatives { natives: NoNatives }
    }
}

pub fn eth_blocks(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let flags = take.byte();
    let sys_mask = take.byte();
    let lie_kind = take.byte();
    let lie_pick = take.byte();

    let config = EthereumConfig::mainnet();
    let (timestamp, amsterdam) = match flags % 3 {
        0 => (1_750_000_000u64, false),
        1 => (1_770_000_000u64, false),
        _ => (1_850_000_000u64, true),
    };
    let rules = Rules::at(&config, timestamp).unwrap();
    let workers = 2 + ((flags >> 2) & 3) as usize;
    let salt = flags >> 4;

    let mut state = State::new();
    let sys_contracts: [(u8, Address, Vec<u8>); 7] = [
        (1, BEACON_ROOTS_ADDRESS, sys_writer()),
        (2, HISTORY_STORAGE_ADDRESS, sys_writer()),
        (4, WITHDRAWALS_ADDR, sys_requester(0x11)),
        (8, CONSOLIDATIONS_ADDR, sys_requester(0x22)),
        (16, BUILDER_DEPOSITS_ADDR, sys_requester(0x33)),
        (32, BUILDER_EXITS_ADDR, sys_requester(0x44)),
        (64, config.deposit_contract, deposit_emitter()),
    ];
    for (bit, addr, code) in sys_contracts {
        if sys_mask & bit != 0 {
            state.put(addr, 0, 1, &code);
        }
    }

    let auths = authority_keys();
    for (_, addr) in auths {
        state.put(*addr, 1_000_000_000, 0, &[]);
    }

    let count = 1 + (take.byte() & 3) as usize;
    for index in 0..count {
        let len = u16::from_be_bytes([take.byte(), take.byte()]) as usize % 512;
        state.put([0xc0 + index as u8; 20], 50_000, 1, take.piece(len));
    }

    let w_count = (take.byte() & 3) as usize;
    let mut withdrawals = Vec::with_capacity(w_count);
    for idx in 0..w_count {
        let who = take.byte();
        let amount = take.byte() as u64;
        let address = match who & 7 {
            0..=3 => [0xc0 + ((who as usize) % count) as u8; 20],
            4 => [0x61 + ((who >> 4) & 7); 20],
            5 => [0xcb; 20],
            6 => WITHDRAWALS_ADDR,
            _ => [0x70 + (who >> 4); 20],
        };
        withdrawals.push(Withdrawal { index: idx as u64, validator_index: idx as u64 + 10, address, amount });
    }

    let mut raws = Vec::new();
    let mut senders = Vec::new();
    let mut nonces = [0u64; 16];
    let mut auth_nonces = [0u64; 4];
    for index in 0..16u8 {
        state.put_u256([0x61 + index; 20], U256::from_u128(1_000_000_000_000_000_000_000), 0, &[]);
    }
    let mut blobs_in_block = 0u64;
    while !take.0.is_empty() && raws.len() < 16 {
        let meta = take.byte();
        let to_byte = take.byte();
        let value = take.byte() as u64;
        let data_len = take.byte() as usize;
        let data = take.piece(data_len);
        let sender_idx = if meta & 64 == 0 { raws.len() } else { ((meta >> 4) & 3) as usize };
        let sender = [0x61 + sender_idx as u8; 20];
        let nonce = nonces[sender_idx];
        nonces[sender_idx] += 1;

        let mut kind = meta % 5;
        if kind == 3 && blobs_in_block >= rules.blobs.max {
            kind = 2;
        }
        let to = match to_byte & 15 {
            0..=6 => Some([0xc0 + ((to_byte as usize) % count) as u8; 20]),
            7 => Some([0x61 + ((to_byte >> 4) & 7); 20]),
            8 => Some(auths[((to_byte >> 4) & 3) as usize].1),
            9 => Some(evm::create2_address(&[0xc0; 20], U256::ZERO, &keccak::keccak256(&[0x33, 0xff]))),
            10 => Some(precompiles::address_of(1 + ((to_byte >> 4) & 7) as u16)),
            11 => Some(config.deposit_contract),
            12 => Some(WITHDRAWALS_ADDR),
            13 => Some([0xcb; 20]),
            _ => if kind == 3 || kind == 4 { Some([0xc0; 20]) } else { None },
        };
        let mut access = Vec::new();
        if kind == 1 || (meta & 8 != 0) {
            let addr = [0xc0 + ((to_byte as usize) % count) as u8; 20];
            access.push((addr, vec![[0; 32], U256::from_u64(1).to_be_bytes()]));
        }
        let mut tx_blobs = Vec::new();
        if kind == 3 {
            let n = (1 + (value as usize % 2)).min((rules.blobs.max - blobs_in_block) as usize).max(1);
            blobs_in_block += n as u64;
            for b in 0..n {
                let mut h = [0u8; 32];
                h[0] = 0x01;
                h[31] = (raws.len() * 4 + b) as u8;
                tx_blobs.push(h);
            }
        }
        let mut tx_auths = Vec::new();
        if kind == 4 {
            let who = ((to_byte >> 4) & 3) as usize;
            let delegate_to = if value & 1 == 0 { [0xc0 + ((value as usize >> 1) % count) as u8; 20] } else { [0u8; 20] };
            let chain_id = if value & 4 == 0 { 1 } else { 0 };
            let anonce = auth_nonces[who];
            if value & 8 == 0 {
                auth_nonces[who] += 1;
            }
            tx_auths.push(sign_auth(&auths[who].0, chain_id, &delegate_to, anonce));
        }
        let gas = 500_000u64;
        let tip = (value & 7) as u64;
        raws.push(encode_eth_tx(kind, nonce, to, value, gas, tip, data, &access, &tx_blobs, &tx_auths));
        senders.push(sender);
    }

    let mut header = sample_eth_header(timestamp, amsterdam);
    header.gas_limit = 60_000_000;
    let mut block = EthBlock::assemble(header, raws.iter().map(Vec::as_slice).collect(), withdrawals);
    block.header.transactions_root = block.transactions_root();
    block.header.withdrawals_root = Some(block.withdrawals_root());

    let known = Senders::Known(senders.as_slice());
    let lanes = SharedNatives { natives: &NoNatives };
    let serial = match build_list(&rules, &state, &NoNatives, &block, known) {
        Ok(output) => output,
        Err(serial_err) => {
            if !rules.has_list() {
                let sched_err = execute_block(&rules, &state, &NoNatives, &lanes, &block, None, known, workers).err();
                assert_eq!(sched_err, Some(serial_err), "scheduler error differs from serial");
            }
            let mut digest = Digest::new();
            digest.text(&serial_err);
            return digest.finish();
        }
    };

    let raw_list = serial.list.as_ref().expect("build_list must emit BAL").clone();
    block.header.gas_used = serial.gas_used;
    block.header.blob_gas_used = Some(serial.blob_gas_used);
    block.header.receipts_root = serial.receipts_root;
    block.header.logs_bloom = serial.logs_bloom;
    block.header.requests_hash = Some(requests_hash(&serial.requests));
    if amsterdam {
        block.header.block_access_list_hash = Some(Bal::hash(&raw_list));
    }
    assert_eq!(check_body(&rules, &block), Ok(()));

    let list = if amsterdam {
        read_list(&block, &raw_list).expect("read_list must accept honest BAL")
    } else {
        Bal::parse(&raw_list, block.transactions.len(), block.header.gas_limit).expect("Bal::parse must accept honest BAL")
    };
    let expected = describe_output(&serial);

    let listed = execute_block(&rules, &state, &NoNatives, &lanes, &block, Some(&list), known, workers)
        .expect("listed execution refused honest block");
    assert_eq!(describe_output(&listed), expected, "listed differs from serial");

    let parked = Parked::new();
    parked.set_ahead(salt & 1 != 0);
    let source = RefCell::new(Delayed::new(&state, salt));
    if salt & 2 != 0 {
        foretell(&parked, &source, &list);
    }
    let served = execute_block_served(&rules, &parked, &source, &NoNatives, &lanes, &block, &list, known, workers)
        .expect("served listed execution refused honest block");
    assert_eq!(describe_output(&served), expected, "served listed differs from serial");

    if !rules.has_list() {
        let scheduled = execute_block(&rules, &state, &NoNatives, &lanes, &block, None, known, workers)
            .expect("scheduled execution refused honest block");
        assert_eq!(describe_output(&scheduled), expected, "scheduled differs from serial");
        state_agrees(&state, &list, scheduled.state.as_ref().unwrap());

        let parked2 = Arc::new(Parked::new());
        parked2.set_ahead(salt & 1 != 0);
        parked2.set_scouts(salt & 4 != 0);
        let crew = Crew::new(parked2);
        let source2 = RefCell::new(Delayed::new(&state, salt.wrapping_add(1)));
        let owned_lanes = PlainLanes;
        let (crewed, _) = execute_block_crewed(&rules, &crew, &source2, &NoNatives, &owned_lanes, &block, known, workers)
            .expect("crewed scheduled execution refused honest block");
        assert_eq!(describe_output(&crewed), expected, "crewed scheduled differs from serial");
        state_agrees(&state, &list, crewed.state.as_ref().unwrap());
    } else {
        let serial2 = execute_block(&rules, &state, &NoNatives, &lanes, &block, None, known, workers)
            .expect("amsterdam serial execute_block refused honest block");
        assert_eq!(describe_output(&serial2), expected);
        assert_eq!(serial2.list.as_deref(), Some(raw_list.as_slice()), "amsterdam list differs");
    }

    let honest_plain = decode_plain_bal(&raw_list);
    if let Some(lying_plain) = mutate_bal_once(&honest_plain, block.last_index(), lie_kind, lie_pick) {
        let lying_raw = encode_plain_bal(&lying_plain);
        if lying_raw != raw_list {
            if let Ok(lying_list) = Bal::parse(&lying_raw, block.transactions.len(), block.header.gas_limit) {
                let mut lying_block = EthBlock {
                    header: copy_header(&block.header),
                    transactions: block.transactions.clone(),
                    withdrawals: block.withdrawals.clone(),
                    ommers: 0,
                    size: block.size,
                };
                if amsterdam {
                    lying_block.header.block_access_list_hash = Some(Bal::hash(&lying_raw));
                }
                let err = execute_block(&rules, &state, &NoNatives, &lanes, &lying_block, Some(&lying_list), known, workers)
                    .err()
                    .expect("lying BAL was accepted by execute_block");
                assert!(err.is_verdict(), "lying BAL gave non-verdict error {err:?}");
                if salt & 1 != 0 {
                    let parked3 = Parked::new();
                    let source3 = RefCell::new(Delayed::new(&state, salt));
                    let err2 = execute_block_served(&rules, &parked3, &source3, &NoNatives, &lanes, &lying_block, &lying_list, known, workers)
                        .err()
                        .expect("lying BAL was accepted by execute_block_served");
                    assert!(err2.is_verdict(), "lying BAL gave non-verdict served error {err2:?}");
                }
            }
        }
    }

    let mut digest = Digest::new();
    digest.word(expected);
    digest.bytes(&Bal::hash(&raw_list));
    digest.finish()
}

pub fn eth_blocks_seeds() -> Vec<Vec<u8>> {
    let progs = programs();
    let v = vault();
    let mut seeds = Vec::new();
    for (fork, sys_mask, lie_kind) in [(0u8, 0x7fu8, 0u8), (1, 0x7f, 8), (2, 0x7f, 11), (2, 0x00, 15), (0, 0x45, 9), (1, 0x0f, 17)] {
        let flags = fork | (1 << 2) | (3 << 4);
        let mut seed = vec![flags, sys_mask, lie_kind, 3, 1];
        for code in [&progs[0], &progs[2]] {
            seed.extend_from_slice(&(code.len() as u16).to_be_bytes());
            seed.extend_from_slice(code);
        }
        seed.push(2);
        seed.extend_from_slice(&[0, 5, 4, 0]);
        for idx in 0..8u8 {
            let kind = idx % 5;
            let meta = kind | ((idx & 3) << 4) | if idx % 2 == 0 { 8 } else { 0 };
            let to = match idx {
                0 => 0,
                1 => 1,
                2 => 9,
                3 => 11,
                4 => 8,
                5 => 15,
                6 => 12,
                _ => 0,
            };
            seed.extend_from_slice(&[meta, to, idx + 1, 2, 0, idx]);
        }
        seeds.push(seed);
    }
    for fork in 0..3u8 {
        let mut seed = vec![fork | (3 << 2) | (5 << 4), 0x7f, 10 + fork, 1, 0];
        seed.extend_from_slice(&(v.len() as u16).to_be_bytes());
        seed.extend_from_slice(&v);
        seed.push(1);
        seed.extend_from_slice(&[5, 3]);
        for amount in [40u8, 21, 21, 2, 60, 41, 1] {
            seed.extend_from_slice(&[2, 0, 0, 1, amount]);
        }
        seeds.push(seed);
    }
    for first in [1usize, 3, 5, 6] {
        let mut seed = vec![(first as u8 % 3) | (2 << 2) | (2 << 4), 0x7f, first as u8, 2, 1];
        for code in [&progs[first], &progs[(first + 2) % progs.len()]] {
            seed.extend_from_slice(&(code.len() as u16).to_be_bytes());
            seed.extend_from_slice(code);
        }
        seed.push(2);
        seed.extend_from_slice(&[0, 10, 6, 2]);
        for idx in 0..6u8 {
            seed.extend_from_slice(&[(idx % 5) | ((idx & 1) << 4), idx % 10, idx + 2, 2, 0, idx]);
        }
        seeds.push(seed);
    }
    let _ = (next_base_fee, next_excess_blob_gas);
    seeds
}
