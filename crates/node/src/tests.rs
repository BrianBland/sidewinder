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
use crate::state::Backing;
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
