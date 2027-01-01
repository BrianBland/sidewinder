use std::rc::Rc;
use std::sync::Arc;

use evm::AccountDiff;
use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::StateDiff;
use evm::B256;
use u256::U256;

use crate::header::parse_header;
use crate::recover::{Recovery, Signers};
use crate::state::Backing;
use crate::state::CodeCache;
use crate::state::Overlay;
use crate::sync::transactions_of;
use crate::vectors;

#[derive(Default)]
struct Fixed {
    storage_reads: u64,
    code_reads: u64,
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
        self.code_reads += 1;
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
    let mut overlay = Overlay::new(Fixed::default());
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
    let mut first = Overlay::with_cache(Fixed::default(), CodeCache::new(unit * 6));
    let a = first.code_by_hash(&[1u8; 32]);
    first.code_by_hash(&[2u8; 32]);
    assert!(first.backing().code_reads == 2);
    let mut second = Overlay::with_cache(Fixed::default(), first.take_cache());
    assert!(Rc::ptr_eq(&second.code_by_hash(&[1u8; 32]), &a));
    second.code_by_hash(&[3u8; 32]);
    second.code_by_hash(&[4u8; 32]);
    assert!(second.backing().code_reads == 2);
    let mut third = Overlay::with_cache(Fixed::default(), second.take_cache());
    assert!(Rc::ptr_eq(&third.code_by_hash(&[1u8; 32]), &a));
    let mut key: u8 = 5;
    while key <= 8 {
        third.code_by_hash(&[key; 32]);
        key += 1;
    }
    assert!(third.backing().code_reads == 4);
    let mut fourth = Overlay::with_cache(Fixed::default(), third.take_cache());
    assert!(Rc::ptr_eq(&fourth.code_by_hash(&[1u8; 32]), &a));
    assert!(fourth.code_by_hash(&[8u8; 32]).bytes() == [8u8, 0u8].as_slice());
    assert!(fourth.backing().code_reads == 0);
    assert!(fourth.code_by_hash(&[2u8; 32]).bytes() == [2u8, 0u8].as_slice());
    assert!(fourth.backing().code_reads == 1);
}

#[test]
fn destroyed_account_hides_backing_storage() {
    let mut overlay = Overlay::new(Fixed::default());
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
    let mut overlay = Overlay::new(Fixed::default());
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

fn recovered(signers: &Signers) -> Option<Vec<Address>> {
    for _ in 0..2000 {
        if let Some(senders) = signers.ready() {
            return Some(senders);
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    None
}

#[test]
fn recovery_returns_each_blocks_signers_in_order_and_none_for_a_block_with_a_bad_signature() {
    let recovery = Recovery::new(3);
    let blocks: Vec<(Arc<Vec<u8>>, Vec<Address>)> = [0u64, 1, 2, 7, 8, 9, 40, 400].into_iter().enumerate().map(|(block, count)| {
        let (raws, senders): (Vec<Vec<u8>>, Vec<Address>) = (0..count).map(|index| {
            let (secret, address) = signer(block as u64 * 1000 + index);
            (legacy_transaction(&secret, index, false), address)
        }).unzip();
        (Arc::new(body_of(raws.as_slice())), senders)
    }).collect();
    let asked: Vec<Arc<Signers>> = blocks.iter().map(|(body, _)| recovery.submit(body).unwrap()).collect();
    let (secret, _) = signer(99);
    let mut raws: Vec<Vec<u8>> = (0..29).map(|index| legacy_transaction(&secret, index, false)).collect();
    raws[20] = legacy_transaction(&secret, 20, true);
    let bad = recovery.submit(&Arc::new(body_of(raws.as_slice()))).unwrap();
    for (signers, (_, senders)) in asked.iter().zip(blocks.iter()) {
        assert_eq!(recovered(signers).as_ref(), Some(senders));
    }
    let last = recovery.submit(&blocks[1].0).unwrap();
    assert_eq!(recovered(&last).as_ref(), Some(&blocks[1].1));
    assert_eq!(bad.ready(), None);
    assert!(recovery.submit(&Arc::new(vec![0x80u8])).is_none());
}

#[test]
fn a_block_still_in_flight_is_not_waited_for() {
    let recovery = Recovery::new(0);
    let (secret, _) = signer(1400);
    let signers = recovery.submit(&Arc::new(body_of(&[legacy_transaction(&secret, 0, false)]))).unwrap();
    assert_eq!(signers.ready(), None);
}
