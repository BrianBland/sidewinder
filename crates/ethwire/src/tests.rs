use crate::forkid::{self, ForkId, Reject, Schedule};
use crate::message::{self, BlockId, BlockRangeUpdate, Error, GetBlockHeaders, Status, Status68, Status69};
use crate::vectors::*;

fn hex_digit(digit: u8) -> u8 {
    if digit >= b'0' && digit <= b'9' {
        digit - b'0'
    } else if digit >= b'a' && digit <= b'f' {
        digit - b'a' + 10
    } else {
        panic!("vector holds a character that is not a lowercase hex digit");
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    assert!(digits.len() % 2 == 0);
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    let mut index = 0;
    while index < digits.len() {
        bytes.push(hex_digit(digits[index]) * 16 + hex_digit(digits[index + 1]));
        index += 2;
    }
    bytes
}

fn unhex4(text: &str) -> [u8; 4] {
    let mut fixed = [0u8; 4];
    fixed.copy_from_slice(unhex(text).as_slice());
    fixed
}

fn unhex32(text: &str) -> [u8; 32] {
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(unhex(text).as_slice());
    fixed
}

fn unhex32_list(texts: &[&str]) -> Vec<[u8; 32]> {
    let mut list = Vec::new();
    let mut index = 0;
    while index < texts.len() {
        list.push(unhex32(texts[index]));
        index += 1;
    }
    list
}

fn error_name(error: Error) -> &'static str {
    match error {
        Error::Rlp(_) => "Rlp",
        Error::MissingField => "MissingField",
        Error::UnsupportedVersion => "UnsupportedVersion",
        Error::LengthMismatch => "LengthMismatch",
        Error::EmptyTypedEnvelope => "EmptyTypedEnvelope",
        Error::BloomLength => "BloomLength",
    }
}

#[test]
fn crc32_matches_zlib_one_shot_and_resumed() {
    let mut index = 0;
    while index < CRC32.len() {
        let (data, split, prefix, whole) = CRC32[index];
        let bytes = unhex(data);
        assert!(forkid::crc32(bytes.as_slice()) == whole);
        let partial = forkid::crc32(&bytes.as_slice()[0..split]);
        assert!(partial == prefix);
        assert!(forkid::crc32_append(partial, &bytes.as_slice()[split..]) == whole);
        index += 1;
    }
}

#[test]
fn base_mainnet_fork_ids_match_base_chainspec_and_zlib() {
    assert!(forkid::BASE_MAINNET_GENESIS_HASH == unhex32(BASE_GENESIS));
    assert!(forkid::BASE_MAINNET_TIME_FORKS.as_slice() == BASE_FORK_TIMES);
    let schedule = forkid::base_mainnet();
    let mut cited = 0;
    let mut index = 0;
    while index < BASE_FORK_IDS.len() {
        let (timestamp, hash, next, from_base_tests) = BASE_FORK_IDS[index];
        let expected = ForkId { hash: hash.to_be_bytes(), next: next };
        assert!(forkid::fork_id(&schedule, timestamp / 2, timestamp) == expected);
        assert!(forkid::validate(&schedule, timestamp / 2, timestamp, &expected).is_ok());
        if from_base_tests {
            cited += 1;
        }
        index += 1;
    }
    assert!(cited >= 8);
    let with_genesis_forks = Schedule {
        genesis_hash: forkid::BASE_MAINNET_GENESIS_HASH,
        genesis_timestamp: forkid::BASE_MAINNET_GENESIS_TIMESTAMP,
        block_forks: &[0, 0, 0],
        time_forks: &[1_686_789_347, 1_704_992_401, 1_704_992_401, 1_710_374_401],
    };
    let (_, hash, next, _) = BASE_FORK_IDS[0];
    assert!(forkid::fork_id(&with_genesis_forks, 9, 0) == ForkId { hash: hash.to_be_bytes(), next: next });
    let mut boundary = 0;
    while boundary < BASE_FORK_IDS.len() {
        let (timestamp, hash, next, _) = BASE_FORK_IDS[boundary];
        if timestamp == 1_704_992_401 {
            assert!(forkid::fork_id(&with_genesis_forks, 9, timestamp).hash == hash.to_be_bytes());
            assert!(next == 1_710_374_401);
        }
        boundary += 1;
    }
}

#[test]
fn fork_ids_match_the_eip_cases_and_the_python_oracle() {
    let mut published = 0;
    let mut index = 0;
    while index < FORK_IDS.len() {
        let (which, head, time, hash, next, from_an_eip) = FORK_IDS[index];
        let (genesis, genesis_timestamp, block_forks, time_forks) = FORK_SCHEDULES[which];
        let schedule = Schedule { genesis_hash: unhex32(genesis), genesis_timestamp: genesis_timestamp, block_forks: block_forks, time_forks: time_forks };
        let expected = ForkId { hash: hash.to_be_bytes(), next: next };
        assert!(forkid::fork_id(&schedule, head, time) == expected);
        assert!(forkid::validate(&schedule, head, time, &expected).is_ok());
        if from_an_eip {
            published += 1;
        }
        index += 1;
    }
    assert!(published >= 50);
}

#[test]
fn fork_id_validation_matches_the_eip_cases_and_the_python_oracle() {
    let mut published = 0;
    let mut rejected = 0;
    let mut index = 0;
    while index < FORK_VALIDATION.len() {
        let (which, head, time, hash, next, verdict, from_an_eip) = FORK_VALIDATION[index];
        let (genesis, genesis_timestamp, block_forks, time_forks) = FORK_SCHEDULES[which];
        let schedule = Schedule { genesis_hash: unhex32(genesis), genesis_timestamp: genesis_timestamp, block_forks: block_forks, time_forks: time_forks };
        let found: u8 = match forkid::validate(&schedule, head, time, &ForkId { hash: hash.to_be_bytes(), next: next }) {
            Ok(_) => 0,
            Err(Reject::RemoteStale) => 1,
            Err(Reject::LocalIncompatibleOrStale) => 2,
        };
        assert!(found == verdict);
        if from_an_eip {
            published += 1;
        }
        if verdict != 0 {
            rejected += 1;
        }
        index += 1;
    }
    assert!(published == 31);
    assert!(rejected >= 150);
}

#[test]
fn status_messages_match_the_python_oracle() {
    let mut index = 0;
    while index < STATUS68.len() {
        let (version, network_id, difficulty, head, genesis, fork_hash, next, expected) = STATUS68[index];
        let status = Status68 {
            version: version,
            network_id: network_id,
            total_difficulty: unhex32(difficulty),
            head_hash: unhex32(head),
            genesis_hash: unhex32(genesis),
            fork_id: ForkId { hash: unhex4(fork_hash), next: next },
        };
        let mut encoded = Vec::new();
        message::encode_status68(&status, &mut encoded);
        assert!(encoded == unhex(expected));
        assert!(message::decode_status(encoded.as_slice()) == Ok(Status::WithTotalDifficulty(status)));
        index += 1;
    }
    index = 0;
    while index < STATUS69.len() {
        let (version, network_id, genesis, fork_hash, next, earliest, latest, latest_hash, expected) = STATUS69[index];
        let status = Status69 {
            version: version,
            network_id: network_id,
            genesis_hash: unhex32(genesis),
            fork_id: ForkId { hash: unhex4(fork_hash), next: next },
            earliest_block: earliest,
            latest_block: latest,
            latest_hash: unhex32(latest_hash),
        };
        let mut encoded = Vec::new();
        message::encode_status69(&status, &mut encoded);
        assert!(encoded == unhex(expected));
        assert!(message::decode_status(encoded.as_slice()) == Ok(Status::WithBlockRange(status)));
        index += 1;
    }
}

#[test]
fn header_requests_match_the_python_oracle() {
    let mut index = 0;
    while index < GET_HEADERS.len() {
        let (request_id, start_hash, start_number, limit, skip, reverse, expected) = GET_HEADERS[index];
        let start = if start_hash.len() > 0 { BlockId::Hash(unhex32(start_hash)) } else { BlockId::Number(start_number) };
        let request = GetBlockHeaders { request_id: request_id, start: start, limit: limit, skip: skip, reverse: reverse };
        let mut encoded = Vec::new();
        message::encode_get_block_headers(&request, &mut encoded);
        assert!(encoded == unhex(expected));
        assert!(message::decode_get_block_headers(encoded.as_slice()) == Ok(request));
        index += 1;
    }
}

#[test]
fn hash_requests_and_announcements_match_the_python_oracle() {
    let mut index = 0;
    while index < HASH_REQUESTS.len() {
        let (request_id, hashes, expected) = HASH_REQUESTS[index];
        let list = unhex32_list(hashes);
        let mut encoded = Vec::new();
        message::encode_hash_request(request_id, list.as_slice(), &mut encoded);
        assert!(encoded == unhex(expected));
        let decoded = match message::decode_hash_request(encoded.as_slice()) {
            Ok(decoded) => decoded,
            Err(_) => panic!("hash request did not decode"),
        };
        assert!(decoded.request_id == request_id);
        assert!(decoded.hashes.count() == Ok(list.len()));
        let mut cursor = decoded.hashes;
        let mut at = 0;
        while at < list.len() {
            assert!(cursor.next() == Some(Ok(list[at])));
            at += 1;
        }
        assert!(cursor.next().is_none());
        index += 1;
    }
    index = 0;
    while index < NEW_BLOCK_HASHES.len() {
        let (blocks, expected) = NEW_BLOCK_HASHES[index];
        let mut list = Vec::new();
        let mut at = 0;
        while at < blocks.len() {
            list.push((unhex32(blocks[at].0), blocks[at].1));
            at += 1;
        }
        let mut encoded = Vec::new();
        message::encode_new_block_hashes(list.as_slice(), &mut encoded);
        assert!(encoded == unhex(expected));
        let mut cursor = match message::decode_new_block_hashes(encoded.as_slice()) {
            Ok(cursor) => cursor,
            Err(_) => panic!("block hashes did not decode"),
        };
        at = 0;
        while at < list.len() {
            assert!(cursor.next() == Some(Ok(list[at])));
            at += 1;
        }
        assert!(cursor.next().is_none());
        index += 1;
    }
    index = 0;
    while index < POOLED_HASHES.len() {
        let (types, sizes, hashes, expected) = POOLED_HASHES[index];
        let list = unhex32_list(hashes);
        let kinds = unhex(types);
        let mut encoded = Vec::new();
        assert!(message::encode_new_pooled_transaction_hashes(kinds.as_slice(), sizes, list.as_slice(), &mut encoded).is_ok());
        assert!(encoded == unhex(expected));
        let decoded = match message::decode_new_pooled_transaction_hashes(encoded.as_slice()) {
            Ok(decoded) => decoded,
            Err(_) => panic!("pooled hashes did not decode"),
        };
        assert!(decoded.types == kinds.as_slice());
        let mut size_cursor = decoded.sizes;
        let mut hash_cursor = decoded.hashes;
        let mut at = 0;
        while at < list.len() {
            assert!(size_cursor.next() == Some(Ok(sizes[at])));
            assert!(hash_cursor.next() == Some(Ok(list[at])));
            at += 1;
        }
        assert!(size_cursor.next().is_none());
        index += 1;
    }
    let mut out = Vec::new();
    assert!(message::encode_new_pooled_transaction_hashes(&[2], &[], &[], &mut out) == Err(Error::LengthMismatch));
    index = 0;
    while index < RANGE_UPDATES.len() {
        let (earliest, latest, hash, expected) = RANGE_UPDATES[index];
        let update = BlockRangeUpdate { earliest_block: earliest, latest_block: latest, latest_hash: unhex32(hash) };
        let mut encoded = Vec::new();
        message::encode_block_range_update(&update, &mut encoded);
        assert!(encoded == unhex(expected));
        assert!(message::decode_block_range_update(encoded.as_slice()) == Ok(update));
        index += 1;
    }
}

#[test]
fn mainnet_headers_decode_to_the_canonical_block_hashes() {
    let data = unhex(REAL_HEADERS_MESSAGE);
    let response = match message::decode_response(data.as_slice()) {
        Ok(response) => response,
        Err(_) => panic!("headers did not decode"),
    };
    assert!(response.request_id == 0x1122);
    assert!(response.items.count() == Ok(REAL_HEADERS.len()));
    let mut cursor = response.items;
    let mut raw_headers: Vec<&[u8]> = Vec::new();
    let mut index = 0;
    while index < REAL_HEADERS.len() {
        let header = match cursor.next() {
            Some(Ok(header)) => header,
            _ => panic!("missing header"),
        };
        assert!(message::block_hash(header.raw()) == unhex32(REAL_HEADERS[index].0));
        let mut fields = header.items().unwrap();
        let mut skipped = 0;
        while skipped < 8 {
            assert!(fields.next().is_some());
            skipped += 1;
        }
        assert!(fields.next().unwrap().unwrap().as_u64() == Ok(REAL_HEADERS[index].1));
        raw_headers.push(header.raw());
        index += 1;
    }
    let mut rebuilt = Vec::new();
    message::encode_response(0x1122, raw_headers.as_slice(), &mut rebuilt);
    assert!(rebuilt == data);
}

#[test]
fn mainnet_bodies_yield_envelopes_with_the_canonical_transaction_hashes() {
    let data = unhex(REAL_BODIES_MESSAGE);
    let response = match message::decode_response(data.as_slice()) {
        Ok(response) => response,
        Err(_) => panic!("bodies did not decode"),
    };
    assert!(response.request_id == 0x99);
    let mut cursor = response.items;
    let mut index = 0;
    while index < REAL_BODIES.len() {
        let (hashes, has_withdrawals) = REAL_BODIES[index];
        let item = match cursor.next() {
            Some(Ok(item)) => item,
            _ => panic!("missing body"),
        };
        let body = match message::decode_block_body(&item) {
            Ok(body) => body,
            Err(_) => panic!("body did not decode"),
        };
        assert!(body.withdrawals.is_some() == has_withdrawals);
        assert!(body.ommers.payload().len() == 0);
        assert!(body.transactions.count() == Ok(hashes.len()));
        let mut transactions = body.transactions;
        let mut at = 0;
        while at < hashes.len() {
            let envelope = match transactions.next() {
                Some(Ok(envelope)) => envelope,
                _ => panic!("missing transaction"),
            };
            assert!(keccak::keccak256(envelope) == unhex32(hashes[at]));
            at += 1;
        }
        assert!(transactions.next().is_none());
        index += 1;
    }
    assert!(cursor.next().is_none());
}

#[test]
fn transaction_broadcasts_round_trip_typed_and_legacy_envelopes() {
    let mut envelopes: Vec<Vec<u8>> = Vec::new();
    let mut index = 0;
    while index < TRANSACTION_ENVELOPES.len() {
        envelopes.push(unhex(TRANSACTION_ENVELOPES[index]));
        index += 1;
    }
    let mut views: Vec<&[u8]> = Vec::new();
    index = 0;
    while index < envelopes.len() {
        views.push(envelopes[index].as_slice());
        index += 1;
    }
    let mut encoded = Vec::new();
    message::encode_transactions(views.as_slice(), &mut encoded);
    assert!(encoded == unhex(TRANSACTIONS_MESSAGE));
    let mut cursor = match message::decode_transactions(encoded.as_slice()) {
        Ok(cursor) => cursor,
        Err(_) => panic!("transactions did not decode"),
    };
    index = 0;
    while index < views.len() {
        assert!(cursor.next() == Some(Ok(views[index])));
        index += 1;
    }
    assert!(cursor.next().is_none());
    let pooled = unhex(POOLED_TRANSACTIONS_MESSAGE);
    let (request_id, mut pooled_cursor) = match message::decode_pooled_transactions(pooled.as_slice()) {
        Ok(decoded) => decoded,
        Err(_) => panic!("pooled transactions did not decode"),
    };
    assert!(request_id == 77);
    index = 0;
    while index < views.len() {
        assert!(pooled_cursor.next() == Some(Ok(views[index])));
        index += 1;
    }
    assert!(pooled_cursor.next().is_none());
}

fn check_receipts(data: &[u8], version: u64) {
    let response = match message::decode_response(data) {
        Ok(response) => response,
        Err(_) => panic!("receipts did not decode"),
    };
    assert!(response.request_id == 5);
    assert!(response.items.count() == Ok(REAL_RECEIPTS.len()));
    let mut blocks = response.items;
    let mut index = 0;
    while index < REAL_RECEIPTS.len() {
        let block = match blocks.next() {
            Some(Ok(block)) => block,
            _ => panic!("missing block receipts"),
        };
        let mut receipts = match message::ReceiptCursor::over(&block, version) {
            Ok(receipts) => receipts,
            Err(_) => panic!("block receipts did not decode"),
        };
        let expected = REAL_RECEIPTS[index];
        let mut at = 0;
        while at < expected.len() {
            let (tx_type, success, gas, logs_hash, log_count, deposit_nonce, deposit_version) = expected[at];
            let receipt = match receipts.next() {
                Some(Ok(receipt)) => receipt,
                _ => panic!("missing receipt"),
            };
            assert!(receipt.tx_type == tx_type);
            assert!(receipt.succeeded() == success);
            assert!(receipt.cumulative_gas_used == gas);
            assert!(keccak::keccak256(receipt.logs.raw()) == unhex32(logs_hash));
            assert!(receipt.logs.item_count() == Ok(log_count));
            assert!(receipt.bloom.is_some() == (version < message::ETH69));
            match receipt.deposit_nonce() {
                Some(nonce) => assert!(nonce as i64 == deposit_nonce),
                None => assert!(deposit_nonce == -1),
            }
            match receipt.deposit_receipt_version() {
                Some(found) => assert!(found as i64 == deposit_version),
                None => assert!(deposit_version == -1),
            }
            at += 1;
        }
        assert!(receipts.next().is_none());
        index += 1;
    }
}

#[test]
fn mainnet_receipts_decode_in_both_eth68_and_eth69_shapes() {
    check_receipts(unhex(REAL_RECEIPTS68_MESSAGE).as_slice(), message::ETH68);
    check_receipts(unhex(REAL_RECEIPTS69_MESSAGE).as_slice(), message::ETH69);
    let wrong_shape = unhex(REAL_RECEIPTS68_MESSAGE);
    let response = message::decode_response(wrong_shape.as_slice()).unwrap();
    let mut blocks = response.items;
    let block = blocks.next().unwrap().unwrap();
    assert!(message::ReceiptCursor::over(&block, message::ETH69).is_err());
}

fn decode_kind(kind: &str, data: &[u8]) -> Result<(), Error> {
    if kind == "status" {
        message::decode_status(data)?;
    } else if kind == "get_headers" {
        message::decode_get_block_headers(data)?;
    } else if kind == "hash_request" {
        message::decode_hash_request(data)?;
    } else if kind == "response" {
        message::decode_response(data)?;
    } else if kind == "block_hashes" {
        message::decode_new_block_hashes(data)?;
    } else if kind == "pooled_hashes" {
        message::decode_new_pooled_transaction_hashes(data)?;
    } else if kind == "range_update" {
        message::decode_block_range_update(data)?;
    } else if kind == "transactions" {
        message::decode_transactions(data)?;
    } else if kind == "bodies" {
        let mut items = message::decode_response(data)?.items;
        loop {
            match items.next() {
                Some(Ok(item)) => {
                    message::decode_block_body(&item)?;
                }
                Some(Err(error)) => return Err(error),
                None => break,
            }
        }
    } else if kind == "receipts68" || kind == "receipts69" {
        let version = if kind == "receipts68" { message::ETH68 } else { message::ETH69 };
        let mut items = message::decode_response(data)?.items;
        loop {
            match items.next() {
                Some(Ok(item)) => {
                    message::ReceiptCursor::over(&item, version)?;
                }
                Some(Err(error)) => return Err(error),
                None => break,
            }
        }
    } else {
        panic!("unknown vector kind");
    }
    Ok(())
}

#[test]
fn malformed_messages_are_rejected_with_the_expected_reason() {
    let mut index = 0;
    while index < REJECTED.len() {
        let (kind, expected, data) = REJECTED[index];
        match decode_kind(kind, unhex(data).as_slice()) {
            Ok(_) => panic!("a malformed message was accepted"),
            Err(error) => assert!(error_name(error) == expected),
        }
        index += 1;
    }
}

#[test]
fn every_truncation_of_real_messages_is_rejected() {
    let cases = [("status", STATUS69[0].8), ("bodies", REAL_BODIES_MESSAGE), ("receipts69", REAL_RECEIPTS69_MESSAGE), ("receipts68", REAL_RECEIPTS68_MESSAGE)];
    let mut index = 0;
    while index < cases.len() {
        let data = unhex(cases[index].1);
        assert!(decode_kind(cases[index].0, data.as_slice()).is_ok());
        let mut length = 0;
        while length < data.len() {
            assert!(decode_kind(cases[index].0, &data.as_slice()[0..length]).is_err());
            length += 1 + length / 16;
        }
        index += 1;
    }
}

#[test]
fn receipts_of_eth70_say_where_they_start_and_whether_the_last_block_is_whole() {
    let hashes = [[1u8; 32], [2u8; 32]];
    let mut out: Vec<u8> = Vec::new();
    message::encode_get_receipts70(7, 3, &hashes, &mut out);
    let request = message::decode_get_receipts70(out.as_slice()).unwrap();
    assert_eq!((request.request_id, request.first_receipt), (7, 3));
    let mut cursor = request.hashes;
    assert_eq!(cursor.next().unwrap().unwrap(), hashes[0]);
    assert_eq!(cursor.next().unwrap().unwrap(), hashes[1]);
    assert!(cursor.next().is_none());
    assert!(message::decode_hash_request(out.as_slice()).is_err());

    let block = [0xc0u8];
    let mut reply: Vec<u8> = Vec::new();
    message::encode_receipts70(9, true, &[&block, &block], &mut reply);
    let decoded = message::decode_receipts(reply.as_slice(), message::ETH70).unwrap();
    assert!(decoded.last_incomplete && decoded.request_id == 9);
    assert_eq!(decoded.blocks.count().unwrap(), 2);
    assert!(message::decode_receipts(reply.as_slice(), message::ETH69).is_err());
    let mut whole: Vec<u8> = Vec::new();
    message::encode_receipts70(9, false, &[&block], &mut whole);
    assert!(!message::decode_receipts(whole.as_slice(), message::ETH71).unwrap().last_incomplete);
    let mut plain: Vec<u8> = Vec::new();
    message::encode_response(9, &[&block], &mut plain);
    let decoded = message::decode_receipts(plain.as_slice(), message::ETH69).unwrap();
    assert!(!decoded.last_incomplete && decoded.blocks.count().unwrap() == 1);
    assert!(message::decode_receipts(plain.as_slice(), message::ETH70).is_err());
    let twice = [0xc4u8, 0x09, 0x02, 0xc1, 0xc0];
    assert!(message::decode_receipts(&twice, message::ETH70).is_err());

    assert_eq!(message::message_count(message::ETH68), 17);
    assert_eq!(message::message_count(message::ETH69), 18);
    assert_eq!(message::message_count(message::ETH70), 18);
    assert_eq!(message::message_count(message::ETH71), 20);
    let wrapped = [0x83u8, 0xc2, 0x01, 0x02];
    let list = [0xc2u8, 0x01, 0x02];
    assert_eq!(message::access_list_of(&rlp::decode_exact(&wrapped).unwrap()), &list);
    assert_eq!(message::access_list_of(&rlp::decode_exact(&list).unwrap()), &list);
}
