use crate::execute_block;
use crate::recover_sender;
use crate::vectors::BlockVector;
use crate::vectors::BLOCKS;
use crate::vectors::CODES;
use crate::vectors::NO_CODE;
use crate::BlockExecutor;
use crate::BlockInput;
use crate::BlockOutput;
use crate::TxError;
use evm::Address;
use evm::InMemoryDb;
use evm::NoNatives;
use evm::B256;
use evm::KECCAK_EMPTY;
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

#[test]
fn mainnet_blocks_replay_to_node_receipts_and_state() {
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
        let (output, mut db) = match execute_block(&chainspec::BASE_MAINNET, prestate(vector), &NoNatives, &input) {
            Ok(done) => done,
            Err(error) => panic!("block {} failed at {}: {:?}", vector.number, error.transaction_index, error.error),
        };
        assert!(header_matches(vector, &output), "header fields of block {}", vector.number);
        assert!(receipts_match(vector, &output), "receipts of block {}", vector.number);
        assert!(vector.post_accounts.len() > 4 && vector.post_storage.len() > 4);
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0, "post-state of block {}", vector.number);
        index += 1;
    }
}

#[test]
fn recovered_senders_match_node_senders() {
    let mut checked: usize = 0;
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        let vector = &BLOCKS[index];
        let raws = raw_transactions(vector);
        let mut at: usize = 0;
        while at < raws.len() {
            let tx = match types::decode(raws[at].as_slice()) {
                Ok(tx) => tx,
                Err(_) => panic!("undecodable transaction"),
            };
            assert_eq!(recover_sender(&tx), Some(address(vector.senders[at])));
            checked += 1;
            at += 1;
        }
        index += 1;
    }
    assert!(checked > 20);
}

#[test]
fn stale_prestate_is_rejected_by_validation() {
    let vector = &BLOCKS[0];
    let raws = raw_transactions(vector);
    let mut transactions: Vec<&[u8]> = Vec::with_capacity(raws.len());
    let mut at: usize = 0;
    while at < raws.len() {
        transactions.push(raws[at].as_slice());
        at += 1;
    }
    let input = block_input(vector, transactions.as_slice());
    let mut first_signed: usize = 0;
    while vector.receipts[first_signed].0 == 0x7e {
        first_signed += 1;
    }
    let sender = address(vector.senders[first_signed]);

    let mut bumped = prestate(vector);
    let info = bumped.account_info(&sender).unwrap();
    bumped.set_account(&sender, info.balance, info.nonce + 1);
    match execute_block(&chainspec::BASE_MAINNET, bumped, &NoNatives, &input) {
        Ok(_) => panic!("stale nonce accepted"),
        Err(error) => {
            assert_eq!(error.transaction_index, first_signed);
            assert_eq!(error.error, TxError::NonceMismatch);
        }
    }

    let mut drained = prestate(vector);
    drained.set_account(&sender, U256::ZERO, info.nonce);
    match execute_block(&chainspec::BASE_MAINNET, drained, &NoNatives, &input) {
        Ok(_) => panic!("unfunded sender accepted"),
        Err(error) => {
            assert_eq!(error.transaction_index, first_signed);
            assert_eq!(error.error, TxError::InsufficientFunds);
        }
    }
}

#[test]
fn rejected_transaction_leaves_incremental_execution_unchanged() {
    let vector = &BLOCKS[0];
    let raws = raw_transactions(vector);
    let mut transactions: Vec<&[u8]> = Vec::with_capacity(raws.len());
    let mut at: usize = 0;
    while at < raws.len() {
        transactions.push(raws[at].as_slice());
        at += 1;
    }
    let input = block_input(vector, transactions.as_slice());
    let l1_info = match types::decode(transactions[0]) {
        Ok(first) => match l1fee::parse_l1_info(first.input()) {
            Ok(info) => Some(info),
            Err(_) => None,
        },
        Err(_) => None,
    };
    let natives = NoNatives;
    let mut executor = match BlockExecutor::new(&chainspec::BASE_MAINNET, prestate(vector), &natives, &input, l1_info) {
        Ok(executor) => executor,
        Err(_) => panic!("unsupported fork"),
    };
    let mut first_signed: usize = 0;
    while vector.receipts[first_signed].0 == 0x7e {
        first_signed += 1;
    }
    at = 0;
    while at < transactions.len() {
        if at == first_signed + 1 {
            assert_eq!(executor.execute(transactions[first_signed], None), Err(TxError::NonceMismatch));
        }
        assert_eq!(executor.execute(transactions[at], None), Ok(()));
        at += 1;
    }
    let (output, mut db) = executor.finish();
    assert!(header_matches(vector, &output));
    assert!(receipts_match(vector, &output));
    db.apply(&output.state);
    assert_eq!(post_state_mismatches(vector, &db), 0);
}

fn bare_block_at(timestamp: u64, number: u64) -> BlockInput<'static> {
    BlockInput {
        number,
        timestamp,
        gas_limit: 30_000_000,
        base_fee: U256::from_u64(50),
        coinbase: chainspec::SEQUENCER_FEE_VAULT,
        prevrandao: [7u8; 32],
        parent_hash: [1u8; 32],
        parent_beacon_block_root: None,
        transactions: &[],
        senders: None,
    }
}

#[test]
fn canyon_deploys_the_create2_deployer_once() {
    let canyon = chainspec::BASE_MAINNET.canyon_timestamp;
    assert_eq!(keccak::keccak256(crate::CREATE2_DEPLOYER_CODE.as_slice()), crate::CREATE2_DEPLOYER_CODE_HASH);
    for (timestamp, deployed) in [(canyon - 2, false), (canyon, true), (canyon + 2, false)] {
        let output = match execute_block(&chainspec::BASE_MAINNET, InMemoryDb::new(), &NoNatives, &bare_block_at(timestamp, 9_101_527)) {
            Ok((output, _)) => output,
            Err(_) => panic!("an empty block was refused"),
        };
        assert_eq!(output.state.accounts.len(), deployed as usize);
        if deployed {
            let account = &output.state.accounts[0];
            assert_eq!(account.address, crate::CREATE2_DEPLOYER_ADDRESS);
            assert_eq!(account.info.code_hash, crate::CREATE2_DEPLOYER_CODE_HASH);
            assert_eq!(account.info.nonce, 0);
            assert!(output.state.code.len() == 1 && output.state.code[0].1.bytes() == crate::CREATE2_DEPLOYER_CODE.as_slice());
        }
    }
}

#[test]
fn deposit_receipts_carry_a_version_from_canyon_on() {
    let mut body: Vec<u8> = Vec::new();
    let list = rlp_list(&[&[3u8; 32], &[0x55; 20], &[0x66; 20], &[], &[], &[0x01, 0x86, 0xa0], &[], &[]]);
    body.push(0x7e);
    body.extend_from_slice(list.as_slice());
    let canyon = chainspec::BASE_MAINNET.canyon_timestamp;
    let mut roots: Vec<B256> = Vec::new();
    for (timestamp, version) in [(canyon - 2, None), (canyon + 2, Some(1u64))] {
        let transactions = [body.as_slice()];
        let mut block = bare_block_at(timestamp, 9_101_520);
        block.transactions = &transactions;
        let output = match execute_block(&chainspec::BASE_MAINNET, InMemoryDb::new(), &NoNatives, &block) {
            Ok((output, _)) => output,
            Err(error) => panic!("deposit refused {:?}", error),
        };
        assert!(output.receipts[0].success);
        assert_eq!(output.receipts[0].deposit_nonce, Some(0));
        assert_eq!(output.receipts[0].deposit_receipt_version, version);
        roots.push(output.receipts_root);
    }
    assert!(roots[0] != roots[1]);
}

fn rlp_list(fields: &[&[u8]]) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    for field in fields {
        if field.len() == 1 && field[0] < 0x80 {
            payload.push(field[0]);
        } else {
            payload.push(0x80 + field.len() as u8);
            payload.extend_from_slice(field);
        }
    }
    let mut out: Vec<u8> = Vec::new();
    if payload.len() > 55 {
        out.push(0xf8);
        out.push(payload.len() as u8);
    } else {
        out.push(0xc0 + payload.len() as u8);
    }
    out.extend_from_slice(payload.as_slice());
    out
}
