use crate::execute_block;
use crate::recover_sender;
use crate::vectors::BlockVector;
use crate::vectors::BLOCKS;
use crate::vectors::CODES;
use crate::vectors::NO_CODE;
use crate::BlockExecutor;
use crate::BlockInput;
use crate::Senders;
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
        senders: Senders::Unknown,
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
        senders: Senders::Unknown,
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
fn a_touched_account_that_was_never_there_leaves_no_write() {
    let (absent, emptied, made): (Address, Address, Address) = ([0x11; 20], [0x12; 20], [0x13; 20]);
    let mut db = InMemoryDb::new();
    db.set_account(&emptied, U256::ONE, 0);
    let mut journal = evm::Journal::new(db);
    journal.set_trailing(true);
    for address in [absent, emptied, made] {
        let account = journal.load_account(&address);
        journal.touch(account);
        if address == emptied {
            journal.set_balance(account, U256::ZERO);
        }
        if address == made {
            journal.mark_created(account);
            journal.set_nonce(account, 1);
        }
    }
    journal.end_tx();
    let seen = |writes: &[crate::AccountWrite]| -> Vec<(Address, bool)> {
        let mut seen: Vec<(Address, bool)> = writes.iter().map(|write| (write.address, write.cleared)).collect();
        seen.sort();
        seen
    };
    let captured = crate::capture_writes(&journal, &mut Vec::new(), None);
    assert_eq!(seen(&captured), [(emptied, true), (made, true)]);
    assert_eq!(seen(&crate::speculative::trail_changes(&journal).writes), [(emptied, false), (made, true)]);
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

fn long_frame(base: u8, payload: &[u8]) -> Vec<u8> {
    let size = payload.len();
    let mut out: Vec<u8> = vec![base + 58, (size >> 16) as u8, (size >> 8) as u8, size as u8];
    if size < 1 << 16 {
        out = vec![base + 57, (size >> 8) as u8, size as u8];
    }
    out.extend_from_slice(payload);
    out
}

fn creating_deposit(input: &[u8], gas_limit: u64) -> Vec<u8> {
    let mut fields: Vec<u8> = vec![0xa0];
    fields.extend_from_slice(&[3u8; 32]);
    fields.push(0x94);
    fields.extend_from_slice(&[0x55; 20]);
    fields.extend_from_slice(&[0x80, 0x80, 0x80]);
    rlp_number(&mut fields, gas_limit as u128);
    fields.push(0x80);
    fields.extend_from_slice(&long_frame(0x80, input));
    let mut out: Vec<u8> = vec![0x7e];
    out.extend_from_slice(&long_frame(0xc0, &fields));
    out
}

#[test]
fn a_deposit_may_carry_initcode_of_any_size() {
    let far: usize = 70_000;
    for size in [49_152usize, 49_153, 120_000] {
        let mut initcode = vec![0u8; size];
        if size > far {
            initcode[0..5].copy_from_slice(&[0x62, 0x01, 0x11, 0x70, 0x56]);
            initcode[far..far + 6].copy_from_slice(&[0x5b, 0x60, 0x01, 0x60, 0x00, 0xf3]);
        } else {
            initcode[0..5].copy_from_slice(&[0x60, 0x01, 0x60, 0x00, 0xf3]);
        }
        let body = creating_deposit(&initcode, 10_000_000);
        let transactions = [body.as_slice()];
        for timestamp in [chainspec::BASE_MAINNET.canyon_timestamp + 2, chainspec::BASE_MAINNET.jovian_timestamp + 2, chainspec::BASE_MAINNET.denim_timestamp.unwrap() + 2] {
            let mut block = bare_block_at(timestamp, 9_101_520);
            block.transactions = &transactions;
            let output = match execute_block(&chainspec::BASE_MAINNET, InMemoryDb::new(), &NoNatives, &block) {
                Ok((output, _)) => output,
                Err(error) => panic!("deposit refused {:?}", error),
            };
            assert!(output.receipts[0].success, "{} bytes at {}", size, timestamp);
            assert!(output.receipts[0].gas_used < 10_000_000);
            assert!(output.state.code.len() == 1 && output.state.code[0].1.bytes() == [0u8]);
        }
    }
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

struct Dice(u64);

impl Dice {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (self.0 >> 33) % bound
    }
}

fn rlp_number(out: &mut Vec<u8>, value: u128) {
    let bytes = value.to_be_bytes();
    let bytes = &bytes[(value.leading_zeros() / 8) as usize..];
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
    } else {
        out.push(0x80 + bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
}

struct Sent {
    kind: u8,
    chain: u64,
    nonce: u64,
    tip: u128,
    cap: u128,
    gas: u64,
    to: Address,
    value: u128,
    data: bool,
}

fn body_of(sent: &Sent) -> Vec<u8> {
    let mut fields: Vec<u8> = Vec::new();
    if sent.kind != 0 {
        rlp_number(&mut fields, sent.chain as u128);
    }
    rlp_number(&mut fields, sent.nonce as u128);
    if sent.kind == 2 {
        rlp_number(&mut fields, sent.tip);
    }
    rlp_number(&mut fields, sent.cap);
    rlp_number(&mut fields, sent.gas as u128);
    fields.push(0x94);
    fields.extend_from_slice(&sent.to);
    rlp_number(&mut fields, sent.value);
    fields.push(if sent.data { 7 } else { 0x80 });
    if sent.kind == 0 {
        rlp_number(&mut fields, if sent.nonce % 5 == 0 { 27 } else { 35 + 2 * sent.chain as u128 + (sent.nonce & 1) as u128 });
    } else {
        fields.extend_from_slice(&[0xc0, if sent.nonce & 1 == 0 { 0x80 } else { 1 }]);
    }
    for seed in [0x51u8, 0x17] {
        fields.push(0xa0);
        fields.extend_from_slice(&keccak::keccak256(&[seed, sent.nonce as u8, sent.to[19]])[..]);
        let first = fields.len() - 32;
        fields[first] |= 1;
    }
    let mut out: Vec<u8> = if sent.kind == 0 { Vec::new() } else { vec![sent.kind] };
    out.extend_from_slice(&[0xf8, fields.len() as u8]);
    out.extend_from_slice(&fields);
    out
}

fn sorted(mut writes: Vec<crate::AccountWrite>) -> Vec<crate::AccountWrite> {
    writes.sort_by_key(|write| write.address);
    writes
}

fn town(vector: &BlockVector, coinbase: Address, dice: &mut Dice) -> (Vec<Address>, InMemoryDb) {
    let mut db = prestate(vector);
    let mut people: Vec<Address> = (0..14u8).map(|index| [0x90 + index; 20]).collect();
    for (index, person) in people.iter().enumerate().take(10) {
        let wealth = if index < 6 { 1u128 << 90 } else { dice.below(1 << 50) as u128 };
        db.set_account(person, U256::from_u128(wealth), dice.below(3) * 200);
    }
    db.set_account(&people[10], U256::ZERO, 0);
    let _ = db.set_code(&people[4], &[0x60, 0, 0x60, 0, 0xfd]);
    let mut pointer = vec![0xef, 1, 0];
    pointer.extend_from_slice(&people[4]);
    let _ = db.set_code(&people[5], &pointer);
    let mut low = [0u8; 20];
    low[19] = 2;
    people.extend_from_slice(&[low, coinbase, chainspec::L1_FEE_VAULT, chainspec::BASE_FEE_VAULT, chainspec::OPERATOR_FEE_VAULT]);
    for vault in &people[15..] {
        db.set_account(vault, U256::from_u64(1 << 60), 0);
    }
    (people, db)
}

#[test]
fn transfers_in_the_short_lane_end_as_in_the_general_path() {
    let mut dice = Dice(0x7a5f);
    let mut short = 0usize;
    let mut refused = 0usize;
    for vector in BLOCKS.iter().cycle().take(BLOCKS.len().max(8)) {
        let raws = raw_transactions(vector);
        let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
        let input = block_input(vector, &transactions);
        let info = crate::l1_info_from_first_transaction(&transactions);
        let first = dice.0;
        let (people, db) = town(vector, input.coinbase, &mut dice);
        let (_, twin) = town(vector, input.coinbase, &mut Dice(first));
        let natives = NoNatives;
        let mut nonces: std::collections::BTreeMap<Address, u64> = people.iter().map(|person| (*person, db.account_info(person).map_or(0, |info| info.nonce))).collect();
        let mut quick = BlockExecutor::new(&chainspec::BASE_MAINNET, db, &natives, &input, info).ok().unwrap();
        let mut plain = BlockExecutor::new(&chainspec::BASE_MAINNET, twin, &natives, &input, info).ok().unwrap();
        let base_fee = input.base_fee.low_u128();
        for _ in 0..500 {
            let callers = if dice.below(9) == 0 { 19 } else { 8 };
            let targets = if dice.below(4) == 0 { 19 } else { 13 };
            let sender = people[dice.below(callers) as usize];
            let odd = |dice: &mut Dice| dice.below(40) == 0;
            let cap = if odd(&mut dice) { base_fee / 2 } else { base_fee + dice.below(1 << 24) as u128 };
            let sent = Sent {
                kind: dice.below(3) as u8,
                chain: if odd(&mut dice) { 1 } else { 8453 },
                nonce: nonces[&sender] + odd(&mut dice) as u64,
                tip: if odd(&mut dice) { cap + 1 } else { dice.below(1 << 22).min(cap as u64) as u128 },
                cap,
                gas: if odd(&mut dice) { 20_999 + dice.below(9000) } else { 21_000 },
                to: people[dice.below(targets) as usize],
                value: if odd(&mut dice) { 0 } else { (dice.below(1 << 30) as u128) << dice.below(24) },
                data: odd(&mut dice),
            };
            let raw = body_of(&sent);
            let before = quick.trips();
            if dice.below(2) == 0 {
                let ours = quick.execute_trailed(&raw, Some(&sender));
                let theirs = plain.perform_trailed(&raw, Some(&sender));
                match (ours, theirs) {
                    (Ok(ours), Ok(theirs)) => {
                        assert_eq!((&ours.writes, &ours.credits), (&theirs.writes, &theirs.credits));
                        *nonces.get_mut(&sender).unwrap() += 1;
                    }
                    (Err(ours), Err(theirs)) => {
                        assert_eq!(ours, theirs);
                        refused += 1;
                    }
                    _ => panic!("one path refused what the other took"),
                }
            } else {
                let foreseen = quick.gas_used() + if dice.below(5) == 0 { 20_000 } else { 21_000 };
                let roll = crate::Roll::new(types::Bundle::gather([raw.as_slice()]), foreseen);
                let prepared = if dice.below(4) == 0 { None } else { roll.prepared(0) };
                let ours = quick.execute_prepared(&raw, Some(&sender), prepared);
                assert_eq!(ours, plain.perform(&raw, Some(&sender), None, None));
                *nonces.get_mut(&sender).unwrap() += ours.is_ok() as u64;
                refused += ours.is_err() as usize;
            }
            short += (quick.trips() > before) as usize;
            assert_eq!((quick.gas_used(), quick.da_footprint_used()), (plain.gas_used(), plain.da_footprint_used()));
            if dice.below(60) == 0 {
                let (mut ours, mut theirs) = (Vec::new(), Vec::new());
                assert_eq!(sorted(quick.overlay(&mut ours)), sorted(plain.overlay(&mut theirs)));
            }
        }
        let ((mut ours, _), (mut theirs, _)) = (quick.finish(), plain.finish());
        assert_eq!((ours.receipts_root, ours.gas_used, ours.blob_gas_used, ours.logs_bloom), (theirs.receipts_root, theirs.gas_used, theirs.blob_gas_used, theirs.logs_bloom));
        ours.state.accounts.sort_by_key(|account| account.address);
        theirs.state.accounts.sort_by_key(|account| account.address);
        assert_eq!(ours.state.accounts.len(), theirs.state.accounts.len());
        for (left, right) in ours.state.accounts.iter().zip(theirs.state.accounts.iter()) {
            assert_eq!((left.address, left.info, &left.storage, left.storage_wiped), (right.address, right.info, &right.storage, right.storage_wiped));
        }
        assert_eq!(ours.state.destroyed, theirs.state.destroyed);
    }
    assert!(short > 1500 && refused > 200, "{} {}", short, refused);
}

#[test]
fn a_roll_foresees_the_receipts_of_the_transfers_that_end_a_block() {
    let mut dice = Dice(0x5eed_0f_0a_11);
    for count in [0usize, 1, 5, 64, 65, 130, 400] {
        for busy in [0, count / 3, count.saturating_sub(1), count] {
            let mut raws: Vec<Vec<u8>> = Vec::new();
            let mut kinds: Vec<u8> = Vec::new();
            for index in 0..count {
                let kind = dice.below(3) as u8;
                let gas = if index + 1 == busy { 21_001 } else { 21_000 };
                raws.push(body_of(&Sent { kind, chain: 8453, nonce: index as u64, tip: 1, cap: 1 << 20, gas, to: [7; 20], value: 5, data: false }));
                kinds.push(kind);
            }
            let gas_used = 1_000_000 + 21_000 * count as u64;
            let roll = crate::Roll::new(types::Bundle::gather(raws.iter().map(|raw| raw.as_slice())), gas_used);
            assert_eq!(roll.busy_end(), busy);
            for index in 0..count {
                let cumulative = 1_000_000 + 21_000 * (index as u64 + 1);
                let mut receipt: Vec<u8> = Vec::new();
                types::encode_transfer_receipt(kinds[index], cumulative, &mut receipt);
                let foreseen = (index >= busy).then(|| (cumulative, types::ordered_leaves(&[receipt.as_slice()])[0]));
                assert_eq!(roll.prepared(index).unwrap().leaf, foreseen, "{} of {}", index, count);
            }
        }
    }
}

#[test]
fn senders_that_arrive_during_the_block_leave_the_same_block() {
    for vector in BLOCKS {
        for (spoiled, helpers) in [(None, 0), (None, 1), (None, 3), (Some(vector.senders.len() - 1), 2)] {
            let mut raws = raw_transactions(vector);
            if let Some(at) = spoiled {
                let last = raws[at].len() - 1;
                raws[at][last - 20] ^= 0x40;
            }
            let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
            let mut ranges: Vec<(usize, usize)> = Vec::new();
            let mut bytes: Vec<u8> = vec![0xaa; 5];
            for raw in raws.iter() {
                ranges.push((bytes.len(), bytes.len() + raw.len()));
                bytes.extend_from_slice(raw);
            }
            let roll = std::sync::Arc::new(crate::Roll::new(types::Bundle::new(std::sync::Arc::new(bytes), ranges), vector.gas_used));
            let whole = crate::execute_block(&chainspec::BASE_MAINNET, prestate(vector), &NoNatives, &block_input(vector, &transactions));
            let arriving = std::thread::scope(|scope| {
                for _ in 0..helpers {
                    scope.spawn(|| roll.work());
                }
                assert_eq!(types::ordered_trie_root_over(transactions.as_slice(), roll.leaves().as_slice()), types::ordered_trie_root(transactions.as_slice()));
                let mut input = block_input(vector, &transactions);
                input.senders = Senders::Arriving(&roll);
                crate::execute_block(&chainspec::BASE_MAINNET, prestate(vector), &NoNatives, &input)
            });
            match (whole, arriving) {
                (Ok((whole, _)), Ok((arriving, _))) => {
                    assert!(spoiled.is_none());
                    assert_eq!((whole.receipts_root, whole.gas_used), (arriving.receipts_root, arriving.gas_used));
                    assert_eq!(whole.gas_used, vector.gas_used);
                    let written = |output: &BlockOutput| -> Vec<(Address, U256, u64, Vec<(U256, U256)>)> { output.state.accounts.iter().map(|account| (account.address, account.info.balance, account.info.nonce, account.storage.clone())).collect() };
                    assert!(written(&whole) == written(&arriving));
                }
                (Err(whole), Err(arriving)) => {
                    assert_eq!((whole.transaction_index, whole.error), (arriving.transaction_index, arriving.error));
                    assert_eq!(Some(whole.transaction_index), spoiled);
                }
                _ => panic!("one of the two refused the block"),
            }
            for (index, raw) in raws.iter().enumerate() {
                assert_eq!(roll.hash(index), keccak::keccak256(raw));
                if spoiled != Some(index) {
                    assert_eq!(roll.sender(index), Some(address(vector.senders[index])));
                }
            }
        }
    }
}

#[test]
fn lane_max_trips_fits_u128() {
    let max_per_trip = (crate::fees::LANE_PRICE_LIMIT - 1) * (crate::fees::LANE_TRANSFER_GAS as u128);
    let prior_trips = crate::fees::LANE_MAX_TRIPS - 1;
    let prior = crate::fees::Owed {
        tip: (prior_trips as u128) * max_per_trip,
        l1: (prior_trips as u128) * (crate::fees::LANE_PRICE_LIMIT - 1),
        base: (prior_trips as u128) * max_per_trip,
        operator: (prior_trips as u128) * (crate::fees::LANE_PRICE_LIMIT - 1),
    };
    let next = crate::fees::lane_accumulate(
        prior,
        max_per_trip,
        crate::fees::LANE_PRICE_LIMIT - 1,
        max_per_trip,
        crate::fees::LANE_PRICE_LIMIT - 1,
    );
    assert_eq!(next.base, (crate::fees::LANE_MAX_TRIPS as u128) * max_per_trip);
    assert_eq!(next.tip, (crate::fees::LANE_MAX_TRIPS as u128) * max_per_trip);
}

#[test]
fn credit_fees_routes_to_each_vault_and_handles_aliasing() {
    let fees = crate::FeeCredits {
        tip: U256::from_u64(11),
        l1: U256::from_u64(22),
        base: U256::from_u64(33),
        operator: U256::from_u64(44),
    };
    let coinbase = [0xab; 20];
    let mut journal = evm::Journal::new(InMemoryDb::new());
    crate::credit_fees(&mut journal, &coinbase, &fees);
    let c = journal.load_account(&coinbase);
    let l1 = journal.load_account(&chainspec::L1_FEE_VAULT);
    let base = journal.load_account(&chainspec::BASE_FEE_VAULT);
    let op = journal.load_account(&chainspec::OPERATOR_FEE_VAULT);
    assert_eq!(journal.balance(c), fees.tip);
    assert_eq!(journal.balance(l1), fees.l1);
    assert_eq!(journal.balance(base), fees.base);
    assert_eq!(journal.balance(op), fees.operator);

    let mut aliased = evm::Journal::new(InMemoryDb::new());
    crate::credit_fees(&mut aliased, &chainspec::BASE_FEE_VAULT, &fees);
    let base_a = aliased.load_account(&chainspec::BASE_FEE_VAULT);
    assert_eq!(aliased.balance(base_a), fees.tip.add(fees.base));
}

#[test]
fn compute_required_and_settle_fees_conserve_wei() {
    let none = crate::fees::compute_required(U256::MAX, U256::ONE, U256::ZERO, 21_000, U256::ZERO);
    assert!(none.is_none());
    let none2 = crate::fees::compute_required(U256::ZERO, U256::ZERO, U256::MAX, 2, U256::ZERO);
    assert!(none2.is_none());

    let info = l1fee::L1BlockInfo {
        version: l1fee::L1InfoVersion::Jovian,
        number: 1,
        time: 1,
        sequence_number: 0,
        base_fee: [0u8; 32],
        block_hash: [0u8; 32],
        batcher_hash: [0u8; 32],
        l1_fee_overhead: [0u8; 32],
        l1_fee_scalar: [0u8; 32],
        blob_base_fee: [0u8; 32],
        base_fee_scalar: 1,
        blob_base_fee_scalar: 1,
        operator_fee_scalar: 500,
        operator_fee_constant: 1000,
        da_footprint_gas_scalar: 400,
        empty_ecotone_scalars: false,
    };
    let l1_cost = U256::from_u64(12_345);
    let gas_limit = 100_000u64;
    let gas_used = 42_000u64;
    let base_fee = U256::from_u64(1_000_000_000);
    let gas_price = U256::from_u64(1_500_000_000);
    let raw = [0x02u8, 0xc0];
    let op_charge = U256::from_u128(l1fee::operator_fee_charge(&info, &raw, gas_limit, chainspec::Fork::Jovian));
    let req = crate::fees::compute_required(l1_cost, op_charge, gas_price, gas_limit, U256::from_u64(999)).unwrap();
    let upfront = crate::fees::compute_upfront_debit(req.additional_cost, gas_price, gas_limit).unwrap();
    let settled = crate::fees::settle_fees(&info, chainspec::Fork::Jovian, &raw, l1_cost, base_fee, gas_price, gas_limit, gas_used);
    let sum = settled.reimbursement
        .add(settled.fees.tip)
        .add(settled.fees.base)
        .add(settled.fees.l1)
        .add(settled.fees.operator);
    assert_eq!(sum, upfront);
}

#[test]
fn a_fee_for_an_account_that_the_transaction_destroys_is_burned_on_every_path() {
    let vector = BLOCKS.last().unwrap();
    let raws = raw_transactions(vector);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let info = crate::l1_info_from_first_transaction(&transactions);
    let (sender, factory): (Address, Address) = ([0x71; 20], [0x72; 20]);
    let child = evm::create_address(&factory, 1);
    for (coinbase, wealth, gone) in [(child, 0u64, true), (child, 7, true), ([0x73; 20], 0, false)] {
        let state = || {
            let mut db = prestate(vector);
            db.set_account(&sender, U256::from_u128(1 << 100), 0);
            db.set_account(&factory, U256::ZERO, 1);
            let _ = db.set_code(&factory, &[0x61, 0x33, 0xff, 0x5f, 0x52, 0x60, 2, 0x60, 30, 0x5f, 0xf0, 0]);
            if wealth != 0 {
                db.set_account(&coinbase, U256::from_u64(wealth), 0);
            }
            db
        };
        let mut input = block_input(vector, &transactions);
        input.coinbase = coinbase;
        let base_fee = input.base_fee.low_u128();
        let raw = body_of(&Sent { kind: 2, chain: 8453, nonce: 0, tip: 9, cap: base_fee + 9, gas: 200_000, to: factory, value: 0, data: false });
        let natives = NoNatives;
        let open = || BlockExecutor::new(&chainspec::BASE_MAINNET, state(), &natives, &input, info).ok().unwrap();
        let (mut serial, mut trailed, mut settled) = (open(), open(), open());
        assert_eq!(serial.execute(&raw, Some(&sender)), Ok(()));
        assert!(trailed.execute_trailed(&raw, Some(&sender)).is_ok());
        let mut machine = evm::Machine::new(settled.context().spec);
        let (speculation, _) = crate::speculate(&mut machine, settled.context(), &natives, state(), &raw, Some(&sender), crate::Capture::Reads);
        assert!(settled.commit(speculation, crate::Base::Moved));
        let [serial, trailed, settled] = [serial, trailed, settled].map(|executor| {
            let (output, mut db) = executor.finish();
            db.apply(&output.state);
            (output.receipts_root, db.account_info(&coinbase), db.account_info(&chainspec::L1_FEE_VAULT), db.account_info(&chainspec::BASE_FEE_VAULT))
        });
        assert_eq!(serial.1.is_none(), gone);
        assert_eq!(serial, trailed);
        assert_eq!(serial, settled);
    }
}

#[test]
fn a_run_made_for_another_chain_is_refused() {
    let vector = BLOCKS.last().unwrap();
    let raws = raw_transactions(vector);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let info = crate::l1_info_from_first_transaction(&transactions);
    let (sender, asker): (Address, Address) = ([0x71; 20], [0x72; 20]);
    let state = || {
        let mut db = prestate(vector);
        db.set_account(&sender, U256::from_u128(1 << 100), 0);
        let _ = db.set_code(&asker, &[0x46, 0x5f, 0x55]);
        db
    };
    let input = block_input(vector, &transactions);
    let raw = body_of(&Sent { kind: 0, chain: 0, nonce: 0, tip: 0, cap: input.base_fee.low_u128(), gas: 200_000, to: asker, value: 0, data: false });
    let natives = NoNatives;
    let open = |chain_id| BlockExecutor::new(&chainspec::ChainConfig { chain_id, ..chainspec::BASE_MAINNET.clone() }, state(), &natives, &input, info).ok().unwrap();
    for (made_for, kept) in [(8453, true), (84532, false)] {
        let (mut here, there) = (open(8453), open(made_for));
        let mut machine = evm::Machine::new(there.context().spec);
        let (speculation, _) = crate::speculate(&mut machine, there.context(), &natives, state(), &raw, Some(&sender), crate::Capture::Reads);
        assert!(speculation.result.as_ref().is_ok_and(|outcome| outcome.success));
        assert_eq!(speculation.stamp.admits(here.context()), kept);
        assert_eq!(here.commit(speculation, crate::Base::Moved), kept);
    }
}

#[test]
fn a_refusal_stands_only_while_what_it_read_is_the_same() {
    let vector = BLOCKS.last().unwrap();
    let raws = raw_transactions(vector);
    let transactions: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let info = crate::l1_info_from_first_transaction(&transactions);
    let (rich, poor): (Address, Address) = ([0x71; 20], [0x72; 20]);
    let state = || {
        let mut db = prestate(vector);
        db.set_account(&rich, U256::from_u128(1 << 100), 0);
        db
    };
    let input = block_input(vector, &transactions);
    let sent = |to, value| body_of(&Sent { kind: 2, chain: 8453, nonce: 0, tip: 0, cap: input.base_fee.low_u128(), gas: 21_000, to, value, data: false });
    let natives = NoNatives;
    let mut executor = BlockExecutor::new(&chainspec::BASE_MAINNET, state(), &natives, &input, info).ok().unwrap();
    let mut machine = evm::Machine::new(executor.context().spec);
    let (speculation, _) = crate::speculate(&mut machine, executor.context(), &natives, state(), &sent(rich, 1), Some(&poor), crate::Capture::Reads);
    assert!(executor.verdict(&speculation, crate::Base::Moved) == crate::Verdict::Refused(TxError::InsufficientFunds));
    assert_eq!(executor.execute(&sent(poor, 1 << 90), Some(&rich)), Ok(()));
    assert!(executor.verdict(&speculation, crate::Base::Moved) == crate::Verdict::Stale);
}

#[derive(Clone, PartialEq, Debug)]
struct Sheet {
    balance: U256,
    nonce: u64,
    code: B256,
    words: std::collections::BTreeMap<u64, U256>,
}

fn sheet_of(ledger: &std::collections::BTreeMap<Address, Sheet>, address: &Address) -> Sheet {
    ledger.get(address).cloned().unwrap_or(Sheet { balance: U256::ZERO, nonce: 0, code: KECCAK_EMPTY, words: Default::default() })
}

#[test]
fn a_settled_transaction_leaves_what_its_writes_say_in_a_plain_ledger() {
    let codes: Vec<(B256, Vec<u8>)> = (1u8..4).map(|byte| (keccak::keccak256(&[byte]), vec![byte])).collect();
    let mut births = 0;
    let mut ends = 0;
    for seed in 0..400u64 {
        let mut dice = Dice(seed * 977 + 5);
        let people: Vec<Address> = (0..5u8).map(|index| [index + 1; 20]).collect();
        let mut db = InMemoryDb::new();
        let mut ledger = std::collections::BTreeMap::new();
        for address in people.iter().take(3) {
            let nonce = dice.below(3);
            let balance = U256::from_u64(1 + dice.below(50));
            db.set_account(address, balance, nonce);
            let mut sheet = Sheet { balance, nonce, code: KECCAK_EMPTY, words: Default::default() };
            if dice.below(2) == 0 {
                sheet.code = db.set_code(address, &codes[0].1);
                for key in 0..3 {
                    let value = U256::from_u64(1 + dice.below(9));
                    db.set_storage(address, U256::from_u64(key), value);
                    sheet.words.insert(key, value);
                }
            }
            ledger.insert(*address, sheet);
        }
        let base = ledger.clone();
        let mut journal = evm::Journal::new(db);
        for _ in 0..12 {
            let same_base = dice.below(2) == 0;
            let mut reads = evm::ReadSet { accounts: Vec::new(), storage: Vec::new() };
            let mut writes: Vec<crate::AccountWrite> = Vec::new();
            let named: Vec<Address> = people.iter().filter(|_| dice.below(2) == 0).copied().collect();
            for address in named.iter() {
                let held = sheet_of(&ledger, address);
                let info = base.get(address).map(|sheet| evm::AccountInfo { balance: sheet.balance, nonce: sheet.nonce, code_hash: sheet.code });
                if dice.below(3) != 0 {
                    reads.accounts.push(evm::AccountRead { address: *address, info, fields: 0, floor: U256::ZERO, from_base: dice.below(4) != 0 });
                }
                let mut write = crate::AccountWrite { address: *address, balance: None, nonce: None, code: None, cleared: false, storage: Vec::new() };
                let alive = held.nonce != 0 || held.code != KECCAK_EMPTY;
                match dice.below(6) {
                    0 if alive => {
                        write = crate::AccountWrite { balance: Some(U256::ZERO), nonce: Some(0), code: Some(KECCAK_EMPTY), cleared: true, ..write };
                        ends += 1;
                    }
                    1 if !alive => {
                        write = crate::AccountWrite { nonce: Some(1), code: Some(codes[1 + dice.below(2) as usize].0), cleared: true, ..write };
                        births += 1;
                    }
                    2 => write.balance = Some(U256::from_u64(dice.below(40))),
                    3 => write.nonce = Some(held.nonce + 1),
                    _ => {}
                }
                let code = write.code.unwrap_or(held.code);
                if code != KECCAK_EMPTY {
                    for key in 0..4u64 {
                        if dice.below(2) == 0 {
                            let start = base.get(address).and_then(|sheet| sheet.words.get(&key).copied()).unwrap_or(U256::ZERO);
                            let from_base = !write.cleared && dice.below(3) != 0;
                            write.storage.push(crate::SlotWrite { key: U256::from_u64(key), value: U256::from_u64(dice.below(6)), start: Some(start), from_base });
                        }
                    }
                }
                writes.push(write);
            }
            let mut expected = ledger.clone();
            for write in writes.iter() {
                let mut sheet = sheet_of(&expected, &write.address);
                if write.cleared {
                    sheet.words.clear();
                }
                sheet.balance = write.balance.unwrap_or(sheet.balance);
                sheet.nonce = write.nonce.unwrap_or(sheet.nonce);
                sheet.code = write.code.unwrap_or(sheet.code);
                for slot in write.storage.iter() {
                    sheet.words.insert(slot.key.low_u64(), slot.value);
                }
                expected.insert(write.address, sheet);
            }
            let mut credits: Vec<(Address, U256)> = Vec::new();
            let ended = |address: &Address| writes.iter().any(|write| write.address == *address && write.cleared && write.nonce == Some(0));
            let paid: Vec<Address> = people.iter().filter(|address| !ended(address) && dice.below(3) == 0).copied().collect();
            for address in paid.iter() {
                let amount = U256::from_u64(dice.below(7));
                credits.push((*address, amount));
                let mut sheet = sheet_of(&expected, address);
                sheet.balance = sheet.balance.add(amount);
                expected.insert(*address, sheet);
            }
            crate::posting::apply_writes_commit(&mut journal, &writes, &reads.accounts, &codes, same_base);
            crate::posting::apply_credits_commit(&mut journal, &credits, &reads.accounts, same_base);
            journal.finish_commit();
            expected.retain(|_, sheet| !(sheet.balance.is_zero() && sheet.nonce == 0 && sheet.code == KECCAK_EMPTY));
            for address in people.iter() {
                let sheet = expected.get(address);
                let info = sheet.map(|sheet| evm::AccountInfo { balance: sheet.balance, nonce: sheet.nonce, code_hash: sheet.code });
                let found = match journal.peek_account_info(address) {
                    Some(found) => found,
                    None => journal.db_basic(address),
                };
                assert_eq!(found, info, "seed {seed}");
                for key in 0..4u64 {
                    let word = sheet.and_then(|sheet| sheet.words.get(&key).copied()).unwrap_or(U256::ZERO);
                    let account = journal.held_account(address);
                    let found = match account.and_then(|account| journal.peek_slot(account, U256::from_u64(key))) {
                        Some(found) => found,
                        None => journal.db_storage(address, &U256::from_u64(key)),
                    };
                    assert_eq!(found, word, "seed {seed}");
                }
            }
            ledger = expected;
        }
    }
    assert!(births > 100 && ends > 100);
}

#[test]
fn absent_sender_data_falls_back_to_recovery() {
    let senders = Senders::Known(&[]);
    assert!(senders.get(0).is_none());
    let roll = std::sync::Arc::new(crate::Roll::new(types::Bundle::default(), 0));
    let arriving = Senders::Arriving(&roll);
    assert!(arriving.get(usize::MAX).is_none());
    assert!(arriving.prepared(0).is_none());

    let vector = &BLOCKS[0];
    let raws = raw_transactions(vector);
    let views: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
    let too_short: Vec<Address> = vec![[0xaa; 20]; 1];
    let too_long: Vec<Address> = vec![[0xbb; 20]; views.len() + 2];
    for wrong in [Senders::Known(&[]), Senders::Known(too_short.as_slice()), Senders::Known(too_long.as_slice()), Senders::Arriving(&roll)] {
        let block = BlockInput {
            number: vector.number,
            timestamp: vector.timestamp,
            gas_limit: vector.gas_limit,
            base_fee: word(vector.base_fee),
            coinbase: address(vector.coinbase),
            prevrandao: hash(vector.prevrandao),
            parent_hash: hash(vector.parent_hash),
            parent_beacon_block_root: Some(hash(vector.parent_beacon_block_root)),
            transactions: views.as_slice(),
            senders: wrong,
        };
        let (output, mut db) = execute_block(&chainspec::BASE_MAINNET, prestate(vector), &NoNatives, &block).unwrap();
        assert!(header_matches(vector, &output));
        assert!(receipts_match(vector, &output));
        db.apply(&output.state);
        assert_eq!(post_state_mismatches(vector, &db), 0);
    }
}

#[test]
fn a_deposit_at_the_nonce_limit_keeps_the_last_nonce() {
    let sender = [0x55; 20];
    let callee = [0x66; 20];
    let halter = [0x77; 20];
    for (target, gas, expected_success) in [
        (callee, &[0x01u8, 0x86, 0xa0][..], true),
        (callee, &[1u8][..], false),
        (halter, &[0x01u8, 0x86, 0xa0][..], false),
    ] {
        let mut body = vec![0x7e];
        body.extend_from_slice(&rlp_list(&[&[3u8; 32], &sender, &target, &[1], &[], gas, &[], &[]]));
        let transactions = [body.as_slice()];
        let mut block = bare_block_at(chainspec::BASE_MAINNET.canyon_timestamp + 2, 9_101_520);
        block.transactions = &transactions;
        let mut db = InMemoryDb::new();
        db.set_account(&sender, U256::ONE, u64::MAX);
        let _ = db.set_code(&halter, &[0xfe]);
        let (output, _) = match execute_block(&chainspec::BASE_MAINNET, db, &NoNatives, &block) {
            Ok(done) => done,
            Err(error) => panic!("deposit refused {:?}", error),
        };
        assert_eq!(output.receipts[0].deposit_nonce, Some(u64::MAX));
        assert_eq!(output.receipts[0].success, expected_success);
        assert!(output.state.accounts.iter().any(|a| a.address == sender && a.info.nonce == u64::MAX && a.info.balance == U256::from_u64(2)));
    }
}

#[test]
fn receipts_root_does_not_panic_when_trie_exceeds_receipts_slice() {
    let mut trie = types::OrderedRoot::new();
    trie.push(&[0x01]);
    trie.push(&[0x02]);
    let root = crate::receipts_root(&trie, &[]);
    assert_eq!(root, trie.root_with(|_, _| {}));
}
