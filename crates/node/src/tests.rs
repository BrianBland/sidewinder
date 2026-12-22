use std::rc::Rc;

use evm::AccountDiff;
use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::StateDiff;
use evm::B256;
use u256::U256;

use crate::header::parse_header;
use crate::recover::senders_of;
use crate::recover::Recovery;
use crate::state::Backing;
use crate::state::CodeCache;
use crate::state::Overlay;
use crate::sync::transactions_of;
use crate::vectors;

struct Fixed {
    storage_reads: u64,
}

const HELD: Address = [7u8; 20];
const ABSENT: Address = [9u8; 20];

fn word(value: u64) -> U256 {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    U256::from_be_bytes(&bytes)
}

impl Backing for Fixed {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        if *address == HELD {
            Some(AccountInfo { balance: word(1000), nonce: 5, code_hash: evm::KECCAK_EMPTY })
        } else {
            None
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.storage_reads += 1;
        if *address == HELD {
            *slot
        } else {
            U256::ZERO
        }
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        vec![code_hash[0], 0x00]
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        let mut hash = [0u8; 32];
        hash[0] = number as u8;
        hash
    }
}

#[test]
fn header_fields_match_mainnet_block() {
    assert!(keccak::keccak256(vectors::HEADER_RAW).as_slice() == vectors::HEADER_HASH);
    let header = parse_header(vectors::HEADER_RAW).unwrap();
    assert!(header.parent_hash.as_slice() == vectors::HEADER_PARENT);
    assert!(header.coinbase.as_slice() == vectors::HEADER_COINBASE);
    assert!(header.state_root.as_slice() == vectors::HEADER_STATE_ROOT);
    assert!(header.receipts_root.as_slice() == vectors::HEADER_RECEIPTS_ROOT);
    assert!(header.logs_bloom.as_slice() == vectors::HEADER_BLOOM);
    assert!(header.prevrandao.as_slice() == vectors::HEADER_PREVRANDAO);
    assert!(header.base_fee.to_be_bytes().as_slice() == vectors::HEADER_BASE_FEE);
    assert!(header.number == vectors::HEADER_NUMBER);
    assert!(header.gas_limit == vectors::HEADER_GAS_LIMIT);
    assert!(header.gas_used == vectors::HEADER_GAS_USED);
    assert!(header.timestamp == vectors::HEADER_TIMESTAMP);
    assert!(header.blob_gas_used == Some(vectors::HEADER_BLOB_GAS_USED));
    assert!(header.extra_data.as_slice() == vectors::HEADER_EXTRA_DATA);
    match header.withdrawals_root {
        Some(root) => assert!(root.as_slice() == vectors::HEADER_WITHDRAWALS_ROOT),
        None => assert!(false),
    }
    match header.parent_beacon_block_root {
        Some(root) => assert!(root.as_slice() == vectors::HEADER_BEACON_ROOT),
        None => assert!(false),
    }
}

#[test]
fn truncated_header_is_rejected() {
    let raw = vectors::HEADER_RAW;
    assert!(parse_header(&raw[0..raw.len() - 1]).is_none());
    assert!(parse_header(&raw[0..40]).is_none());
    assert!(parse_header(&[0xc0u8]).is_none());
}

#[test]
fn overlay_shadows_backing_after_diff() {
    let mut overlay = Overlay::new(Fixed { storage_reads: 0 });
    assert!(overlay.storage(&HELD, &word(3)) == word(3));
    assert!(overlay.storage(&HELD, &word(3)) == word(3));
    assert!(overlay.backing_mut().storage_reads == 1);
    assert!(overlay.basic(&ABSENT).is_none());
    let created = AccountInfo { balance: word(1), nonce: 1, code_hash: [0xabu8; 32] };
    let diff = StateDiff {
        accounts: vec![
            AccountDiff { address: HELD, info: AccountInfo { balance: word(900), nonce: 6, code_hash: evm::KECCAK_EMPTY }, storage: vec![(word(3), word(77)), (word(4), U256::ZERO)], storage_wiped: false },
            AccountDiff { address: ABSENT, info: created, storage: Vec::new(), storage_wiped: false },
        ],
        destroyed: Vec::new(),
        code: vec![([0xabu8; 32], Rc::new(Bytecode::new(&[0x60u8, 0x01])))],
    };
    overlay.apply(&diff);
    assert!(overlay.storage(&HELD, &word(3)) == word(77));
    assert!(overlay.storage(&HELD, &word(4)) == U256::ZERO);
    assert!(overlay.storage(&HELD, &word(5)) == word(5));
    match overlay.basic(&HELD) {
        Some(info) => assert!(info.nonce == 6 && info.balance == word(900)),
        None => assert!(false),
    }
    assert!(overlay.basic(&ABSENT) == Some(created));
    assert!(overlay.code_by_hash(&[0xabu8; 32]).bytes() == [0x60u8, 0x01].as_slice());
    assert!(overlay.code_by_hash(&[0x5bu8; 32]).bytes() == [0x5bu8, 0x00].as_slice());
    assert!(overlay.code_by_hash(&evm::KECCAK_EMPTY).bytes().len() == 0);
}

#[test]
fn code_cache_survives_overlays_and_ages_out_cold_code() {
    let unit = Bytecode::new(&[0u8, 0u8]).padded().len() * 2;
    let mut first = Overlay::with_cache(Fixed { storage_reads: 0 }, CodeCache::new(unit * 6));
    let a = first.code_by_hash(&[1u8; 32]);
    first.code_by_hash(&[2u8; 32]);
    assert!(first.backing_code_reads == 2);
    let mut second = Overlay::with_cache(Fixed { storage_reads: 0 }, first.take_cache());
    assert!(Rc::ptr_eq(&second.code_by_hash(&[1u8; 32]), &a));
    second.code_by_hash(&[3u8; 32]);
    second.code_by_hash(&[4u8; 32]);
    assert!(second.backing_code_reads == 2);
    let mut third = Overlay::with_cache(Fixed { storage_reads: 0 }, second.take_cache());
    assert!(Rc::ptr_eq(&third.code_by_hash(&[1u8; 32]), &a));
    let mut key: u8 = 5;
    while key <= 8 {
        third.code_by_hash(&[key; 32]);
        key += 1;
    }
    assert!(third.backing_code_reads == 4);
    let mut fourth = Overlay::with_cache(Fixed { storage_reads: 0 }, third.take_cache());
    assert!(Rc::ptr_eq(&fourth.code_by_hash(&[1u8; 32]), &a));
    assert!(fourth.code_by_hash(&[8u8; 32]).bytes() == [8u8, 0u8].as_slice());
    assert!(fourth.backing_code_reads == 0);
    assert!(fourth.code_by_hash(&[2u8; 32]).bytes() == [2u8, 0u8].as_slice());
    assert!(fourth.backing_code_reads == 1);
    let cache = fourth.take_cache();
    assert!(cache.hits == 4 && cache.misses == 9);
}

#[test]
fn destroyed_account_hides_backing_storage() {
    let mut overlay = Overlay::new(Fixed { storage_reads: 0 });
    assert!(overlay.storage(&HELD, &word(8)) == word(8));
    let diff = StateDiff { accounts: Vec::new(), destroyed: vec![HELD], code: Vec::new() };
    overlay.apply(&diff);
    assert!(overlay.basic(&HELD).is_none());
    assert!(overlay.storage(&HELD, &word(8)) == U256::ZERO);
    assert!(overlay.storage(&HELD, &word(12)) == U256::ZERO);
    let reborn = StateDiff {
        accounts: vec![AccountDiff { address: HELD, info: AccountInfo { balance: U256::ZERO, nonce: 1, code_hash: evm::KECCAK_EMPTY }, storage: vec![(word(12), word(1))], storage_wiped: true }],
        destroyed: Vec::new(),
        code: Vec::new(),
    };
    overlay.apply(&reborn);
    assert!(overlay.storage(&HELD, &word(12)) == word(1));
    assert!(overlay.storage(&HELD, &word(8)) == U256::ZERO);
}

#[test]
fn block_hashes_prefer_recorded_chain() {
    let mut overlay = Overlay::new(Fixed { storage_reads: 0 });
    assert!(overlay.block_hash(4)[0] == 4);
    overlay.set_block_hash(6, &[0xeeu8; 32]);
    assert!(overlay.block_hash(6) == [0xeeu8; 32]);
}

#[test]
fn body_transactions_split_legacy_and_typed() {
    let body: [u8; 9] = [0xc8, 0xc5, 0xc1, 0x05, 0x82, 0x02, 0x07, 0xc0, 0xc0];
    let transactions = transactions_of(body.as_slice()).unwrap();
    assert!(transactions.len() == 2);
    assert!(transactions[0] == [0xc1u8, 0x05].as_slice());
    assert!(transactions[1] == [0x02u8, 0x07].as_slice());
    assert!(transactions_of(&body[0..8]).is_none());
    assert!(transactions_of(&[0x80u8]).is_none());
}

fn legacy_fields(out: &mut Vec<u8>, nonce: u64) {
    rlp::encode_u64(out, nonce);
    rlp::encode_u64(out, 1_000_000);
    rlp::encode_u64(out, 21_000);
    rlp::encode_bytes(out, &[0x11u8; 20]);
    rlp::encode_u64(out, 5);
    rlp::encode_bytes(out, &[]);
}

fn legacy_transaction(secret: &[u8; 32], nonce: u64, broken: bool) -> Vec<u8> {
    let mut unsigned: Vec<u8> = Vec::new();
    let marker = rlp::begin_list(&mut unsigned);
    legacy_fields(&mut unsigned, nonce);
    rlp::encode_u64(&mut unsigned, 8453);
    rlp::encode_u64(&mut unsigned, 0);
    rlp::encode_u64(&mut unsigned, 0);
    rlp::end_list(&mut unsigned, marker);
    let digest = keccak::keccak256(unsigned.as_slice());
    let (signature, recid) = secp256k1::sign_recoverable(secret, &digest).unwrap();
    let mut signed: Vec<u8> = Vec::new();
    let marker = rlp::begin_list(&mut signed);
    legacy_fields(&mut signed, nonce);
    rlp::encode_u64(&mut signed, recid as u64 + 35 + 2 * 8453);
    if broken {
        rlp::encode_be_trimmed(&mut signed, &[0u8; 32]);
    } else {
        rlp::encode_be_trimmed(&mut signed, &signature[0..32]);
    }
    rlp::encode_be_trimmed(&mut signed, &signature[32..64]);
    rlp::end_list(&mut signed, marker);
    signed
}

fn signer(seed: u64) -> ([u8; 32], Address) {
    let mut secret = [0u8; 32];
    secret[24..32].copy_from_slice(&(seed * 0x9e37_79b9 + 1).to_be_bytes());
    let public = secp256k1::public_key(&secret).unwrap();
    let hash = keccak::keccak256(&public);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..32]);
    (secret, address)
}

fn body_of(transactions: &[Vec<u8>]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    let outer = rlp::begin_list(&mut body);
    let inner = rlp::begin_list(&mut body);
    let mut index = 0usize;
    while index < transactions.len() {
        body.extend_from_slice(transactions[index].as_slice());
        index += 1;
    }
    rlp::end_list(&mut body, inner);
    let ommers = rlp::begin_list(&mut body);
    rlp::end_list(&mut body, ommers);
    let withdrawals = rlp::begin_list(&mut body);
    rlp::end_list(&mut body, withdrawals);
    rlp::end_list(&mut body, outer);
    body
}

#[test]
fn pipelined_recovery_returns_each_blocks_signers_in_order() {
    let mut recovery = Recovery::new(3);
    let mut expected: Vec<Vec<Address>> = Vec::new();
    let mut number = 0u64;
    while number < 12 {
        let mut transactions: Vec<Vec<u8>> = Vec::new();
        let mut senders: Vec<Address> = Vec::new();
        let mut index = 0u64;
        while index < number % 5 + 1 {
            let (secret, address) = signer(number * 7 + index);
            transactions.push(legacy_transaction(&secret, index, false));
            senders.push(address);
            index += 1;
        }
        recovery.submit(100 + number, body_of(transactions.as_slice()).as_slice());
        expected.push(senders);
        number += 1;
    }
    let (secret, _) = signer(99);
    let good = legacy_transaction(&secret, 0, false);
    let bad = legacy_transaction(&secret, 1, true);
    recovery.submit(200, body_of(&[good.clone(), bad]).as_slice());
    recovery.submit(201, &[0x80u8]);
    number = 0;
    while number < 12 {
        assert_eq!(recovery.take(100 + number), Some(expected[number as usize].clone()));
        number += 1;
    }
    assert_eq!(recovery.take(201), None);
    assert_eq!(recovery.take(200), None);
    assert_eq!(recovery.take(300), None);
    assert_eq!(recovery.take(100), None);
    assert_eq!((recovery.hits, recovery.misses), (12, 4));
    assert_eq!(senders_of(body_of(&[good]).as_slice()), Some(vec![signer(99).1]));
    let mut idle = Recovery::new(0);
    idle.submit(1, body_of(&[legacy_transaction(&secret, 0, false)]).as_slice());
    assert_eq!(idle.take(1), None);
}

#[test]
fn a_block_handed_in_again_never_mixes_with_its_first_copy() {
    let mut recovery = Recovery::new(4);
    let mut round = 0u64;
    while round < 40 {
        let mut first: Vec<Vec<u8>> = Vec::new();
        let mut second: Vec<Vec<u8>> = Vec::new();
        let mut first_senders: Vec<Address> = Vec::new();
        let mut second_senders: Vec<Address> = Vec::new();
        let mut index = 0u64;
        while index < 40 {
            let (secret, address) = signer(2000 + index);
            first.push(legacy_transaction(&secret, round, false));
            first_senders.push(address);
            let (secret, address) = signer(3000 + index);
            second.push(legacy_transaction(&secret, round, false));
            second_senders.push(address);
            index += 1;
        }
        let body = body_of(first.as_slice());
        recovery.submit(round, body.as_slice());
        recovery.submit(round, body.as_slice());
        assert_eq!(recovery.waiting(), 1);
        assert_eq!(recovery.take(round), Some(first_senders));
        recovery.submit(round, body.as_slice());
        recovery.forget(round);
        assert_eq!(recovery.waiting(), 0);
        recovery.submit(round, body_of(second.as_slice()).as_slice());
        assert_eq!(recovery.take(round), Some(second_senders));
        round += 1;
    }
}

#[test]
fn chunked_recovery_keeps_order_across_threads_and_fails_whole_blocks() {
    let mut recovery = Recovery::new(4);
    let mut transactions: Vec<Vec<u8>> = Vec::new();
    let mut senders: Vec<Address> = Vec::new();
    let mut index = 0u64;
    while index < 29 {
        let (secret, address) = signer(500 + index);
        transactions.push(legacy_transaction(&secret, index, false));
        senders.push(address);
        index += 1;
    }
    let mut broken = transactions.clone();
    let (secret, _) = signer(700);
    broken[20] = legacy_transaction(&secret, 0, true);
    recovery.submit(1, body_of(transactions.as_slice()).as_slice());
    recovery.submit(2, body_of(broken.as_slice()).as_slice());
    recovery.submit(3, body_of(&transactions[0..9]).as_slice());
    assert_eq!(recovery.take(2), None);
    assert_eq!(recovery.take(1), Some(senders.clone()));
    assert_eq!(recovery.take(3), Some(senders[0..9].to_vec()));
    assert_eq!(senders_of(body_of(transactions.as_slice()).as_slice()), Some(senders));
}

#[test]
fn ready_take_abandons_a_block_still_in_flight_without_disturbing_later_blocks() {
    let mut recovery = Recovery::new(1);
    let mut heavy: Vec<Vec<u8>> = Vec::new();
    let mut heavy_senders: Vec<Address> = Vec::new();
    let mut index = 0u64;
    while index < 400 {
        let (secret, address) = signer(900 + index);
        heavy.push(legacy_transaction(&secret, index, false));
        heavy_senders.push(address);
        index += 1;
    }
    let (secret, address) = signer(1400);
    let light = body_of(&[legacy_transaction(&secret, 0, false)]);
    recovery.submit(1, body_of(heavy.as_slice()).as_slice());
    recovery.submit(2, light.as_slice());
    assert_eq!(recovery.take_ready(2), None);
    assert_eq!(recovery.late, 1);
    assert_eq!(recovery.take(1), Some(heavy_senders));
    recovery.submit(3, light.as_slice());
    assert_eq!(recovery.take(3), Some(vec![address]));
    assert_eq!(recovery.take(2), None);
    recovery.submit(4, light.as_slice());
    let _ = recovery.take(4);
    recovery.submit(5, light.as_slice());
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(recovery.take_ready(5), Some(vec![address]));
    assert_eq!(recovery.late, 1);
}
