use crate::deps;
use crate::deps::U256;
use crate::vectors::BlockCase;
use crate::vectors::HeaderCase;
use crate::vectors::ReceiptCase;
use crate::vectors::TxCase;
use crate::vectors::BASE_TRANSACTION;
use crate::vectors::BLOCKS;
use crate::vectors::HEADERS;
use crate::vectors::KEYED_TRIE;
use crate::vectors::MALFORMED;
use crate::vectors::ORDERED_TRIE;
use crate::vectors::SYNTHETIC;
use crate::vectors::WELL_FORMED;
use crate::Error;
use crate::Header;
use crate::Log;
use crate::Receipt;
use crate::TxType;

fn hex_digit(character: u8) -> u8 {
    if character >= 0x30 && character <= 0x39 {
        return character - 0x30;
    }
    character - 0x61 + 10
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(digits.len() / 2);
    let mut i: usize = 0;
    while i + 1 < digits.len() {
        out.push((hex_digit(digits[i]) << 4) | hex_digit(digits[i + 1]));
        i += 2;
    }
    out
}

fn hash_of(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    let source = bytes.as_slice();
    let mut out = [0u8; 32];
    let mut i: usize = 0;
    while i < 32 {
        out[i] = source[i];
        i += 1;
    }
    out
}

fn address_of(text: &str) -> [u8; 20] {
    let bytes = unhex(text);
    let source = bytes.as_slice();
    let mut out = [0u8; 20];
    let mut i: usize = 0;
    while i < 20 {
        out[i] = source[i];
        i += 1;
    }
    out
}

fn bloom_of(text: &str) -> [u8; 256] {
    let bytes = unhex(text);
    let source = bytes.as_slice();
    let mut out = [0u8; 256];
    let mut i: usize = 0;
    while i < 256 {
        out[i] = source[i];
        i += 1;
    }
    out
}

fn nonce_of(text: &str) -> [u8; 8] {
    let bytes = unhex(text);
    let source = bytes.as_slice();
    let mut out = [0u8; 8];
    let mut i: usize = 0;
    while i < 8 {
        out[i] = source[i];
        i += 1;
    }
    out
}

fn word_of(text: &str) -> U256 {
    let bytes = hash_of(text);
    deps::word_from_be(&bytes)
}

fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < left.len() {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn same_word(left: U256, text: &str) -> bool {
    let bytes = deps::word_to_be(left);
    let expected = unhex(text);
    same(bytes.as_slice(), expected.as_slice())
}

fn same_mint(mint: u128, text: &str) -> bool {
    let expected = unhex(text);
    let wide = expected.as_slice();
    let narrow = mint.to_be_bytes();
    let mut i: usize = 0;
    while i < 16 {
        if wide[i] != 0 || wide[16 + i] != narrow[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn fails_with(result: Result<(), Error>, expected: Error) -> bool {
    match result {
        Ok(_) => false,
        Err(error) => error == expected,
    }
}

fn same_chain(left: Option<u64>, right: Option<u64>) -> bool {
    match left {
        None => right.is_none(),
        Some(value) => match right {
            None => false,
            Some(other) => value == other,
        },
    }
}

fn optional_hash(text: Option<&str>) -> Option<[u8; 32]> {
    match text {
        None => None,
        Some(value) => Some(hash_of(value)),
    }
}

fn optional_word(text: Option<&str>) -> Option<U256> {
    match text {
        None => None,
        Some(value) => Some(word_of(value)),
    }
}

fn build_header<'a>(case: &HeaderCase, extra_data: &'a [u8]) -> Header<'a> {
    Header {
        parent_hash: hash_of(case.parent_hash),
        ommers_hash: hash_of(case.ommers_hash),
        beneficiary: address_of(case.beneficiary),
        state_root: hash_of(case.state_root),
        transactions_root: hash_of(case.transactions_root),
        receipts_root: hash_of(case.receipts_root),
        logs_bloom: bloom_of(case.logs_bloom),
        difficulty: word_of(case.difficulty),
        number: case.number,
        gas_limit: case.gas_limit,
        gas_used: case.gas_used,
        timestamp: case.timestamp,
        extra_data: extra_data,
        mix_hash: hash_of(case.mix_hash),
        nonce: nonce_of(case.nonce),
        base_fee: optional_word(case.base_fee),
        withdrawals_root: optional_hash(case.withdrawals_root),
        blob_gas_used: case.blob_gas_used,
        excess_blob_gas: case.excess_blob_gas,
        parent_beacon_block_root: optional_hash(case.parent_beacon_block_root),
        requests_hash: optional_hash(case.requests_hash),
        block_access_list_hash: None,
        slot_number: None,
    }
}

fn header_matches(case: &HeaderCase) -> bool {
    let extra_data = unhex(case.extra_data);
    let header = build_header(case, extra_data.as_slice());
    let digest = header.hash();
    let expected = unhex(case.hash);
    header.optional_fields_form_prefix() && same(digest.as_slice(), expected.as_slice())
}

#[test]
fn header_hashes_match_block_hashes() {
    let mut i: usize = 0;
    while i < HEADERS.len() {
        assert!(header_matches(&HEADERS[i]));
        i += 1;
    }
    let mut j: usize = 0;
    while j < BLOCKS.len() {
        assert!(header_matches(&BLOCKS[j].header));
        j += 1;
    }
    assert!(HEADERS.len() >= 20);
}

#[test]
fn decoded_headers_reencode_to_the_block_hash() {
    let mut i: usize = 0;
    while i < HEADERS.len() {
        let case = &HEADERS[i];
        let extra_data = unhex(case.extra_data);
        let mut encoded: Vec<u8> = Vec::new();
        build_header(case, extra_data.as_slice()).encode(&mut encoded);
        let decoded = crate::decode_header(encoded.as_slice()).unwrap();
        assert!(same(decoded.hash().as_slice(), unhex(case.hash).as_slice()));
        assert!(decoded.number == case.number);
        assert!(same(decoded.extra_data, extra_data.as_slice()));
        assert!(decoded.requests_hash.is_some() == case.requests_hash.is_some());
        assert!(decoded.blob_gas_used == case.blob_gas_used);
        let mut trailing = encoded.clone();
        trailing.push(0x80);
        assert!(crate::decode_header(trailing.as_slice()).is_err());
        let cut = encoded.len() - 1;
        assert!(crate::decode_header(&encoded[0..cut]).is_err());
        i += 1;
    }
}

#[test]
fn headers_of_amsterdam_are_read_and_written_with_their_access_list_and_slot() {
    for (raw, hash, accesses, slot) in crate::amsterdam::AMSTERDAM_HEADERS.iter() {
        let header = crate::decode_header(raw).unwrap();
        assert!(header.block_access_list_hash == Some(*accesses) && header.slot_number == Some(*slot));
        assert!(header.optional_field_count() == 8 && header.optional_fields_form_prefix());
        assert!(header.hash() == *hash);
        let mut encoded: Vec<u8> = Vec::new();
        header.encode(&mut encoded);
        assert!(encoded == *raw);
        let mut bent = crate::decode_header(raw).unwrap();
        bent.requests_hash = None;
        assert!(!bent.optional_fields_form_prefix());
        bent = crate::decode_header(raw).unwrap();
        bent.block_access_list_hash = None;
        assert!(!bent.optional_fields_form_prefix());
    }
}

#[test]
fn header_with_gap_in_optional_fields_is_flagged() {
    let mut flagged: usize = 0;
    let mut i: usize = 0;
    while i < HEADERS.len() {
        let case = &HEADERS[i];
        if case.requests_hash.is_some() {
            let extra_data = unhex(case.extra_data);
            let mut header = build_header(case, extra_data.as_slice());
            header.blob_gas_used = None;
            assert!(!header.optional_fields_form_prefix());
            assert!(header.optional_field_count() == 2);
            flagged += 1;
        }
        i += 1;
    }
    assert!(flagged > 0);
}

#[test]
fn empty_ordered_trie_root_matches_empty_withdrawals_root() {
    let mut checked: usize = 0;
    let mut i: usize = 0;
    while i < HEADERS.len() {
        let case = &HEADERS[i];
        if case.requests_hash.is_none() {
            match case.withdrawals_root {
                None => {}
                Some(expected) => {
                    let none: Vec<&[u8]> = Vec::new();
                    let root = crate::ordered_trie_root(none.as_slice());
                    let wanted = unhex(expected);
                    assert!(same(root.as_slice(), wanted.as_slice()));
                    checked += 1;
                }
            }
        }
        i += 1;
    }
    assert!(checked > 0);
}

fn expected_type(type_byte: u8) -> TxType {
    if type_byte == 0 {
        return TxType::Legacy;
    }
    if type_byte == 1 {
        return TxType::Eip2930;
    }
    if type_byte == 2 {
        return TxType::Eip1559;
    }
    if type_byte == 3 {
        return TxType::Eip4844;
    }
    if type_byte == 4 {
        return TxType::Eip7702;
    }
    TxType::Deposit
}

fn check_transaction(case: &TxCase, base_fee: U256) {
    let raw_bytes = unhex(case.raw);
    let raw = raw_bytes.as_slice();
    assert_eq!(crate::nonce_of(raw), if raw[0] == crate::DEPOSIT_TX_TYPE { None } else { crate::decode(raw).ok().map(|tx| tx.nonce) });
    assert_eq!(crate::gas_limit_of(raw), if matches!(raw[0], 0xc0..=0xff | 1 | 2 | 4) { crate::decode(raw).ok().map(|tx| tx.gas_limit) } else { None });
    assert_eq!(crate::purpose_of(raw), if matches!(raw[0], 0xc0..=0xff | 1 | 2 | 4) { crate::decode(raw).ok().and_then(|tx| purpose(&tx)) } else { None });
    let tx = match crate::decode(raw) {
        Ok(tx) => tx,
        Err(_) => {
            assert!(false);
            return;
        }
    };
    let expected_hash = unhex(case.hash);
    let digest = crate::tx_hash(raw);
    assert!(same(digest.as_slice(), expected_hash.as_slice()));
    let own_digest = tx.hash();
    assert!(same(own_digest.as_slice(), expected_hash.as_slice()));
    assert!(tx.tx_type == expected_type(case.type_byte));
    assert!(tx.tx_type.type_byte() == case.type_byte);
    assert!(same_chain(tx.chain_id, case.chain_id));
    assert!(tx.nonce == case.nonce);
    assert!(tx.gas_limit == case.gas_limit);
    let expected_to = unhex(case.to);
    match tx.to {
        None => {
            assert!(expected_to.len() == 0);
            assert!(tx.is_create());
        }
        Some(to) => {
            assert!(same(to.as_slice(), expected_to.as_slice()));
        }
    }
    assert!(same_word(tx.value, case.value));
    let input = tx.input();
    assert!(input.len() == case.input_len);
    let input_digest = deps::keccak256(input);
    let expected_input_digest = unhex(case.input_hash);
    assert!(same(input_digest.as_slice(), expected_input_digest.as_slice()));
    assert!(same_word(tx.max_fee_per_gas, case.max_fee_per_gas));
    assert!(same_word(tx.max_priority_fee_per_gas, case.max_priority_fee_per_gas));
    match tx.effective_gas_price(base_fee) {
        None => {
            assert!(false);
        }
        Some(price) => {
            assert!(same_word(price, case.effective_gas_price));
        }
    }
    assert!(tx.access_list_addresses == case.access_list_addresses);
    assert!(tx.access_list_storage_keys == case.access_list_storage_keys);
    let mut cursor = tx.access_list();
    let mut addresses: usize = 0;
    let mut storage_keys: usize = 0;
    loop {
        match cursor.next() {
            None => {
                break;
            }
            Some(entry) => {
                addresses += 1;
                storage_keys += entry.storage_key_count();
            }
        }
    }
    assert!(addresses == case.access_list_addresses);
    assert!(storage_keys == case.access_list_storage_keys);
    assert!(tx.check_permitted_in_base_block().is_ok());
    let expected_signing_hash = unhex(case.signing_hash);
    if tx.is_deposit() {
        assert!(tx.signing_hash().is_none());
        assert!(tx.signature().is_none());
        assert!(expected_signing_hash.len() == 0);
        let expected_sender = unhex(case.sender);
        assert!(same(tx.from.as_slice(), expected_sender.as_slice()));
        let expected_source = unhex(case.source_hash);
        assert!(same(tx.source_hash.as_slice(), expected_source.as_slice()));
        assert!(same_mint(tx.mint, case.mint));
    } else {
        match tx.signing_hash() {
            None => {
                assert!(false);
            }
            Some(signing_hash) => {
                assert!(same(signing_hash.as_slice(), expected_signing_hash.as_slice()));
            }
        }
        match tx.signature() {
            None => {
                assert!(false);
            }
            Some(signature) => {
                let expected_r = unhex(case.r);
                let expected_s = unhex(case.s);
                assert!(same(signature.r.as_slice(), expected_r.as_slice()));
                assert!(same(signature.s.as_slice(), expected_s.as_slice()));
                assert!(signature.recovery_id == case.recovery_id);
            }
        }
    }
    assert!(tx.authorization_count == case.authorizations.len());
    let mut authorizations = tx.authorizations();
    let mut index: usize = 0;
    loop {
        match authorizations.next() {
            None => {
                break;
            }
            Some(authorization) => {
                let expected = &case.authorizations[index];
                assert!(same_word(authorization.chain_id, expected.chain_id));
                let expected_address = unhex(expected.address);
                assert!(same(authorization.address.as_slice(), expected_address.as_slice()));
                assert!(authorization.nonce == expected.nonce);
                assert!(authorization.y_parity == expected.y_parity);
                let expected_r = unhex(expected.r);
                let expected_s = unhex(expected.s);
                assert!(same(authorization.r.as_slice(), expected_r.as_slice()));
                assert!(same(authorization.s.as_slice(), expected_s.as_slice()));
                let digest = tx.authorization_signing_hash(&authorization);
                let expected_digest = unhex(expected.signing_hash);
                assert!(same(digest.as_slice(), expected_digest.as_slice()));
                index += 1;
            }
        }
    }
    assert!(index == case.authorizations.len());
}

fn block_base_fee(block: &BlockCase) -> U256 {
    match block.header.base_fee {
        None => deps::zero_word(),
        Some(text) => word_of(text),
    }
}

#[test]
fn mainnet_transactions_decode_to_node_fields() {
    let mut seen_set_code: usize = 0;
    let mut seen_access_list: usize = 0;
    let mut b: usize = 0;
    while b < BLOCKS.len() {
        let block = &BLOCKS[b];
        let base_fee = block_base_fee(block);
        let mut i: usize = 0;
        while i < block.transactions.len() {
            let case = &block.transactions[i];
            check_transaction(case, base_fee);
            seen_set_code += case.authorizations.len();
            seen_access_list += case.access_list_storage_keys;
            i += 1;
        }
        b += 1;
    }
    assert!(seen_set_code > 0);
    assert!(seen_access_list > 0);
}

#[test]
fn transactions_roots_match_headers() {
    let mut b: usize = 0;
    while b < BLOCKS.len() {
        let block = &BLOCKS[b];
        let mut storage: Vec<Vec<u8>> = Vec::new();
        let mut i: usize = 0;
        while i < block.transactions.len() {
            storage.push(unhex(block.transactions[i].raw));
            i += 1;
        }
        let stored = storage.as_slice();
        let mut items: Vec<&[u8]> = Vec::new();
        let mut j: usize = 0;
        while j < stored.len() {
            items.push(stored[j].as_slice());
            j += 1;
        }
        let root = crate::ordered_trie_root(items.as_slice());
        let expected = unhex(block.header.transactions_root);
        assert!(same(root.as_slice(), expected.as_slice()));
        b += 1;
    }
}

fn encode_receipt_case(case: &ReceiptCase, block_bloom: &mut [u8; 256]) -> Vec<u8> {
    let mut topic_storage: Vec<Vec<[u8; 32]>> = Vec::new();
    let mut data_storage: Vec<Vec<u8>> = Vec::new();
    let mut i: usize = 0;
    while i < case.logs.len() {
        let log = &case.logs[i];
        let mut topics: Vec<[u8; 32]> = Vec::new();
        let mut t: usize = 0;
        while t < log.topics.len() {
            topics.push(hash_of(log.topics[t]));
            t += 1;
        }
        topic_storage.push(topics);
        data_storage.push(unhex(log.data));
        i += 1;
    }
    let stored_topics = topic_storage.as_slice();
    let stored_data = data_storage.as_slice();
    let mut logs: Vec<Log> = Vec::new();
    let mut j: usize = 0;
    while j < case.logs.len() {
        logs.push(Log {
            address: address_of(case.logs[j].address),
            topics: stored_topics[j].as_slice(),
            data: stored_data[j].as_slice(),
        });
        j += 1;
    }
    let receipt = Receipt {
        type_byte: case.type_byte,
        success: case.success,
        cumulative_gas_used: case.cumulative_gas_used,
        logs: logs.as_slice(),
        deposit_nonce: case.deposit_nonce,
        deposit_receipt_version: case.deposit_receipt_version,
    };
    let bloom = receipt.bloom();
    crate::bloom_union(block_bloom, &bloom);
    let mut out: Vec<u8> = Vec::new();
    receipt.encode_for_root(&mut out);
    out
}

#[test]
fn receipts_roots_and_blooms_match_headers() {
    let mut deposits_without_version: usize = 0;
    let mut deposits_with_version: usize = 0;
    let mut failed: usize = 0;
    let mut b: usize = 0;
    while b < BLOCKS.len() {
        let block = &BLOCKS[b];
        let mut block_bloom = [0u8; 256];
        let mut storage: Vec<Vec<u8>> = Vec::new();
        let mut i: usize = 0;
        while i < block.receipts.len() {
            let case = &block.receipts[i];
            storage.push(encode_receipt_case(case, &mut block_bloom));
            if case.type_byte == 0x7e {
                if case.deposit_receipt_version.is_some() {
                    deposits_with_version += 1;
                } else if case.deposit_nonce.is_some() {
                    deposits_without_version += 1;
                }
            }
            if !case.success {
                failed += 1;
            }
            i += 1;
        }
        let stored = storage.as_slice();
        let mut items: Vec<&[u8]> = Vec::new();
        let mut j: usize = 0;
        while j < stored.len() {
            items.push(stored[j].as_slice());
            j += 1;
        }
        let root = crate::ordered_trie_root(items.as_slice());
        let expected_root = unhex(block.header.receipts_root);
        assert!(same(root.as_slice(), expected_root.as_slice()));
        let expected_bloom = unhex(block.header.logs_bloom);
        assert!(same(block_bloom.as_slice(), expected_bloom.as_slice()));
        b += 1;
    }
    assert!(deposits_without_version > 0);
    assert!(deposits_with_version > 0);
    assert!(failed > 0);
}

fn purpose(tx: &crate::Transaction) -> Option<([u8; 20], [u8; 4])> {
    let mut selector = [0u8; 4];
    for (at, byte) in tx.input().iter().take(4).enumerate() {
        selector[at] = *byte;
    }
    tx.to.map(|to| (to, selector))
}

#[test]
fn synthetic_transactions_decode_and_hash() {
    let mut i: usize = 0;
    while i < SYNTHETIC.len() {
        let case = &SYNTHETIC[i];
        let raw_bytes = unhex(case.raw);
        let raw = raw_bytes.as_slice();
        assert_eq!(crate::nonce_of(raw), if raw[0] == crate::DEPOSIT_TX_TYPE { None } else { crate::decode(raw).ok().map(|tx| tx.nonce) });
        assert_eq!(crate::gas_limit_of(raw), if matches!(raw[0], 0xc0..=0xff | 1 | 2 | 4) { crate::decode(raw).ok().map(|tx| tx.gas_limit) } else { None });
    assert_eq!(crate::purpose_of(raw), if matches!(raw[0], 0xc0..=0xff | 1 | 2 | 4) { crate::decode(raw).ok().and_then(|tx| purpose(&tx)) } else { None });
        match crate::decode(raw) {
            Err(_) => {
                assert!(false);
            }
            Ok(tx) => {
                assert!(tx.tx_type == expected_type(case.type_byte));
                assert!(same_chain(tx.chain_id, case.chain_id));
                assert!(tx.blob_versioned_hash_count == case.blob_versioned_hash_count);
                assert!(tx.is_system_tx == case.is_system_tx);
                assert!(same_mint(tx.mint, case.mint));
                let digest = tx.hash();
                let expected_digest = unhex(case.hash);
                assert!(same(digest.as_slice(), expected_digest.as_slice()));
                let expected_signing_hash = unhex(case.signing_hash);
                match tx.signing_hash() {
                    None => {
                        assert!(expected_signing_hash.len() == 0);
                    }
                    Some(signing_hash) => {
                        assert!(same(signing_hash.as_slice(), expected_signing_hash.as_slice()));
                    }
                }
                match tx.signature() {
                    None => {
                        assert!(case.type_byte == 0x7e);
                    }
                    Some(signature) => {
                        assert!(signature.recovery_id == case.recovery_id);
                    }
                }
                let permitted = tx.check_permitted_in_base_block();
                if case.type_byte == 3 {
                    assert!(fails_with(permitted, Error::BlobTransactionNotAllowed));
                    assert!(tx.blob_versioned_hash(case.blob_versioned_hash_count).is_none());
                    assert!(tx.blob_versioned_hash(0).is_some());
                } else {
                    assert!(permitted.is_ok());
                }
            }
        }
        i += 1;
    }
}

#[test]
fn malformed_transactions_are_rejected() {
    let mut i: usize = 0;
    while i < WELL_FORMED.len() {
        let raw = unhex(WELL_FORMED[i].1);
        assert!(crate::validate_canonical(raw.as_slice()).is_ok());
        i += 1;
    }
    let mut j: usize = 0;
    while j < MALFORMED.len() {
        let raw = unhex(MALFORMED[j].1);
        assert!(crate::validate_canonical(raw.as_slice()).is_err());
        j += 1;
    }
    let none: Vec<u8> = Vec::new();
    assert!(fails_with(crate::validate_canonical(none.as_slice()), Error::Empty));
    let base_transaction = unhex(BASE_TRANSACTION);
    assert!(fails_with(
        crate::validate_canonical(base_transaction.as_slice()),
        Error::BaseTransactionUnsupported
    ));
}

fn every_prefix_is_rejected(raw: &[u8]) -> bool {
    let mut len: usize = 0;
    while len < raw.len() {
        if crate::decode(&raw[0..len]).is_ok() {
            return false;
        }
        len += 1;
    }
    true
}

#[test]
fn truncated_and_extended_transactions_are_rejected() {
    let block = &BLOCKS[0];
    let mut i: usize = 0;
    while i < block.transactions.len() {
        let raw = unhex(block.transactions[i].raw);
        assert!(every_prefix_is_rejected(raw.as_slice()));
        let mut extended = unhex(block.transactions[i].raw);
        extended.push(0x80);
        assert!(crate::decode(extended.as_slice()).is_err());
        i += 1;
    }
    let mut j: usize = 0;
    while j < SYNTHETIC.len() {
        let raw = unhex(SYNTHETIC[j].raw);
        assert!(every_prefix_is_rejected(raw.as_slice()));
        j += 1;
    }
}

fn pattern_item(index: usize, length: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(length);
    let mut j: usize = 0;
    while j < length {
        out.push(((index * 31 + j * 7 + 1) & 0xff) as u8);
        j += 1;
    }
    out
}

#[test]
fn ordered_trie_roots_match_reference() {
    let mut c: usize = 0;
    while c < ORDERED_TRIE.len() {
        let count = ORDERED_TRIE[c].0;
        let length = ORDERED_TRIE[c].1;
        let mut storage: Vec<Vec<u8>> = Vec::new();
        let mut i: usize = 0;
        while i < count {
            storage.push(pattern_item(i, length));
            i += 1;
        }
        let stored = storage.as_slice();
        let mut items: Vec<&[u8]> = Vec::new();
        let mut j: usize = 0;
        while j < count {
            items.push(stored[j].as_slice());
            j += 1;
        }
        let root = crate::ordered_trie_root(items.as_slice());
        let expected = unhex(ORDERED_TRIE[c].2);
        assert!(same(root.as_slice(), expected.as_slice()));
        c += 1;
    }
}

#[test]
fn appended_ordered_roots_match_reference_vectors() {
    let mut c: usize = 0;
    while c < ORDERED_TRIE.len() {
        let count = ORDERED_TRIE[c].0;
        let length = ORDERED_TRIE[c].1;
        let mut root = crate::OrderedRoot::new();
        let mut i: usize = 0;
        while i < count {
            root.push(pattern_item(i, length).as_slice());
            if i % 7 == 3 {
                root.root_with(|_, _| unreachable!());
            }
            i += 1;
        }
        let expected = unhex(ORDERED_TRIE[c].2);
        assert!(same(root.root_with(|_, _| unreachable!()).as_slice(), expected.as_slice()));
        c += 1;
    }
}

#[test]
fn appended_ordered_roots_track_full_recomputation() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut storage: Vec<Vec<u8>> = Vec::new();
    let mut root = crate::OrderedRoot::new();
    while storage.len() < 3100 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let batch = if storage.len() < 300 { 1 } else { 1 + (state % 97) as usize };
        let mut b: usize = 0;
        while b < batch {
            let length = 1 + ((state >> 8) % 120) as usize;
            let item = pattern_item(storage.len() * 13 + b, length);
            root.push(item.as_slice());
            storage.push(item);
            b += 1;
        }
        let mut items: Vec<&[u8]> = Vec::with_capacity(storage.len());
        let mut j: usize = 0;
        while j < storage.len() {
            items.push(storage[j].as_slice());
            j += 1;
        }
        assert_eq!(root.root_with(|_, _| unreachable!()), crate::ordered_trie_root(items.as_slice()), "after {} items", storage.len());
    }
}

#[test]
fn leaves_hashed_ahead_leave_the_same_ordered_root() {
    for count in [0usize, 1, 2, 3, 4, 15, 16, 17, 127, 128, 129, 200, 256, 257, 1000, 4500] {
        for shape in 0..3usize {
            let storage: Vec<Vec<u8>> = (0..count).map(|index| pattern_item(index * 13 + shape, [1 + index % 90, 112, 1 + (index * 7) % 700][shape])).collect();
            let items: Vec<&[u8]> = storage.iter().map(|item| item.as_slice()).collect();
            let mut leaves: Vec<[u8; 32]> = Vec::new();
            for slice in items.chunks(64) {
                leaves.extend_from_slice(crate::ordered_leaves(slice).as_slice());
            }
            assert_eq!(leaves.len(), count);
            assert_eq!(crate::ordered_trie_root_over(items.as_slice(), leaves.as_slice()), crate::ordered_trie_root(items.as_slice()), "{} items of shape {}", count, shape);
        }
    }
}

#[test]
fn a_root_needs_the_values_behind_at_most_two_hashed_leaves() {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for count in (0usize..300).chain([511, 512, 513, 1025, 4097, 5000]) {
        let mut root = crate::OrderedRoot::new();
        let mut storage: Vec<Vec<u8>> = Vec::new();
        for index in 0..count {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let item = pattern_item(index * 13, 32 + (state >> 9) as usize % 300);
            if state % 3 == 0 {
                root.push(item.as_slice());
            } else {
                root.push_hashed(crate::ordered_leaves(&[item.as_slice()])[0]);
            }
            storage.push(item);
        }
        let items: Vec<&[u8]> = storage.iter().map(|item| item.as_slice()).collect();
        let asked = std::cell::Cell::new(0usize);
        let found = root.root_with(|index, out| {
            asked.set(asked.get() + 1);
            out.extend_from_slice(items[index]);
        });
        assert_eq!(found, crate::ordered_trie_root(items.as_slice()), "{} items", count);
        assert!(asked.get() <= 3 && (count < 4 || asked.get() <= 2), "{} of {}", asked.get(), count);
    }
}

#[test]
fn a_transfer_receipt_is_a_receipt_without_logs() {
    for type_byte in [0u8, 1, 2, 4] {
        for shift in 0..50 {
            let receipt = crate::Receipt { type_byte, success: true, cumulative_gas_used: 21_000u64 << shift, logs: &[], deposit_nonce: None, deposit_receipt_version: None };
            let (mut whole, mut short) = (Vec::new(), Vec::new());
            receipt.encode_for_root(&mut whole);
            crate::encode_transfer_receipt(type_byte, receipt.cumulative_gas_used, &mut short);
            assert_eq!(whole, short);
        }
    }
}

#[test]
fn keyed_trie_roots_match_reference() {
    let mut c: usize = 0;
    while c < KEYED_TRIE.len() {
        let pairs = KEYED_TRIE[c].0;
        let mut key_storage: Vec<Vec<u8>> = Vec::new();
        let mut value_storage: Vec<Vec<u8>> = Vec::new();
        let mut i: usize = 0;
        while i < pairs.len() {
            key_storage.push(unhex(pairs[i].0));
            value_storage.push(unhex(pairs[i].1));
            i += 1;
        }
        let stored_keys = key_storage.as_slice();
        let stored_values = value_storage.as_slice();
        let mut keys: Vec<&[u8]> = Vec::new();
        let mut values: Vec<&[u8]> = Vec::new();
        let mut j: usize = 0;
        while j < pairs.len() {
            keys.push(stored_keys[j].as_slice());
            values.push(stored_values[j].as_slice());
            j += 1;
        }
        let root = crate::sorted_trie_root(keys.as_slice(), values.as_slice());
        let expected = unhex(KEYED_TRIE[c].1);
        assert!(same(root.as_slice(), expected.as_slice()));
        c += 1;
    }
}

#[test]
fn batched_bloom_equals_member_by_member() {
    let mut words = [[0u8; 32]; 140];
    let mut index: usize = 0;
    while index < words.len() {
        let mut byte: usize = 0;
        while byte < 32 {
            words[index][byte] = ((index * 37 + byte * 11) ^ (index >> 2)) as u8;
            byte += 1;
        }
        index += 1;
    }
    let mut members: Vec<&[u8]> = Vec::new();
    index = 0;
    while index < words.len() {
        let len = if index % 3 == 0 { 20 } else { 32 };
        members.push(&words[index][0..len]);
        index += 1;
    }
    let mut expected = [0u8; 256];
    index = 0;
    while index < members.len() {
        crate::bloom_add(&mut expected, members[index]);
        index += 1;
    }
    let mut batched = [0u8; 256];
    crate::bloom_add_many(&mut batched, members.as_slice());
    assert!(batched == expected);
    let mut single = [0u8; 256];
    crate::bloom_add_many(&mut single, &members[0..1]);
    let mut one = [0u8; 256];
    crate::bloom_add(&mut one, members[0]);
    assert!(single == one && single != [0u8; 256]);
}

fn transfer_agrees(raw: &[u8]) -> bool {
    let Some(short) = crate::transfer_of(raw) else {
        return false;
    };
    let tx = crate::decode(raw).unwrap();
    assert_eq!((tx.tx_type.type_byte(), tx.chain_id, tx.nonce, tx.gas_limit, tx.to), (short.type_byte, short.chain_id, short.nonce, short.gas_limit, Some(short.to)));
    assert_eq!((tx.max_fee_per_gas, tx.max_priority_fee_per_gas, tx.value), (U256::from_u128(short.max_fee), U256::from_u128(short.max_tip), U256::from_u128(short.value)));
    assert_eq!((tx.input().len(), tx.access_list_addresses), (0, 0));
    true
}

#[test]
fn the_short_way_to_read_a_transfer_agrees_with_the_decoder_after_any_changed_byte() {
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    let texts = BLOCKS.iter().flat_map(|block| block.transactions.iter().map(|case| case.raw)).chain(SYNTHETIC.iter().map(|case| case.raw));
    for text in texts {
        let raw = unhex(text);
        let plain = crate::decode(&raw).is_ok_and(|tx| matches!(tx.tx_type, TxType::Legacy | TxType::Eip2930 | TxType::Eip1559) && tx.to.is_some() && tx.input().is_empty() && tx.access_list_addresses == 0);
        assert!(plain || !transfer_agrees(&raw));
        if plain && transfer_agrees(&raw) {
            bodies.push(raw);
        }
    }
    let kinds: Vec<u8> = [0xf8, 1, 2].into_iter().filter(|kind| bodies.iter().any(|raw| raw[0] == *kind)).collect();
    assert!(kinds.len() >= 2, "{:?}", kinds);
    let mut short = vec![0x02, 0xe4, 0x82, 0x21, 0x05, 0x05, 0x80, 0x82, 0x03, 0xe8, 0x82, 0x52, 0x08, 0x94];
    short.extend_from_slice(&[0x77; 20]);
    short.extend_from_slice(&[0x82, 0x03, 0xe9, 0x80, 0xc0, 0x80, 0x01, 0x01]);
    short[1] = 0xc0 + short.len() as u8 - 2;
    assert!(transfer_agrees(&short));
    bodies.insert(0, short);
    let mut still = 0usize;
    for raw in bodies.iter().take(24) {
        for at in 0..raw.len() {
            for byte in 0..=255u8 {
                let mut changed = raw.clone();
                changed[at] = byte;
                still += transfer_agrees(&changed) as usize;
            }
            assert!(!transfer_agrees(&raw[..at]));
        }
        let mut longer = raw.clone();
        longer.push(0);
        assert!(!transfer_agrees(&longer));
    }
    assert!(still > 1000);
}

#[test]
fn keys_out_of_order_give_some_root_and_never_stop_the_process() {
    let few: [&[u8]; 2] = [&[0x61, 0x62], &[0x61]];
    let few_values: [&[u8]; 2] = [&[1], &[2]];
    let sorted: [&[u8]; 2] = [&[0x61], &[0x61, 0x62]];
    let sorted_values: [&[u8]; 2] = [&[2], &[1]];
    assert!(crate::sorted_trie_root(&few, &few_values) != crate::sorted_trie_root(&sorted, &sorted_values));
    let many: [&[u8]; 5] = [&[0x61, 0x62], &[0x61], &[0x70], &[0x71], &[0x72]];
    let long = [7u8; 40];
    let many_values: [&[u8]; 5] = [&long, &long, &long, &long, &long];
    let in_order: [&[u8]; 5] = [&[0x61], &[0x61, 0x62], &[0x70], &[0x71], &[0x72]];
    assert!(crate::sorted_trie_root(&many, &many_values) != crate::sorted_trie_root(&in_order, &many_values));
    let twice: [&[u8]; 4] = [&[0x61], &[0x61], &[0x61], &[0x61]];
    let four_values: [&[u8]; 4] = [&long, &long, &long, &long];
    assert!(crate::sorted_trie_root(&twice, &four_values) != [0u8; 32]);
    let one_value: [&[u8]; 1] = [&long];
    assert!(crate::sorted_trie_root(&twice, &one_value) == crate::ordered_trie_root(&[]));
}

#[test]
fn transaction_spans_must_fit_the_raw_bytes() {
    let raw = unhex(SYNTHETIC[0].raw);
    let mut tx = crate::decode(&raw).unwrap();
    tx.tx_type = TxType::Eip1559;
    tx.signed_fields = crate::Span::empty();
    let empty = tx.signing_hash();
    assert!(empty.is_some());
    for span in [
        crate::Span { offset: 1, len: raw.len() },
        crate::Span { offset: usize::MAX, len: 2 },
        crate::Span { offset: 1, len: usize::MAX },
    ] {
        tx.input = span;
        tx.signed_fields = span;
        tx.access_list = span;
        tx.authorization_list = span;
        tx.blob_versioned_hashes = span;
        tx.blob_versioned_hash_count = usize::MAX;
        assert!(tx.input().is_empty());
        assert_eq!(tx.signing_hash(), empty);
        assert!(tx.access_list().next().is_none());
        assert!(tx.authorizations().next().is_none());
        assert!(tx.blob_versioned_hash(0).is_none());
        assert!(tx.blob_versioned_hash(usize::MAX - 1).is_none());
    }
}

#[test]
fn incomplete_storage_keys_are_not_read() {
    let packed = [7u8; 65];
    let entry = crate::AccessListEntry { address: [0; 20], packed_storage_keys: &packed };
    assert_eq!(entry.storage_key_count(), 1);
    assert_eq!(entry.storage_key(0), [7; 32]);
    assert_eq!(entry.storage_key(1), [0; 32]);
    assert_eq!(entry.storage_key(usize::MAX), [0; 32]);
}
