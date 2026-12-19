use crate::bodies::{TxRange, decode_body_indices};
use crate::compact::{decode_receipt, transaction_to_raw};
use crate::config::{Compression, SegmentKind, parse};
use crate::header::decode_header;
use crate::jar::{Jar, Rows};
use crate::lz4::decompress_block;
use crate::store::{Batch, HeaderRow, StaticFiles};
use crate::{Error, dictionaries, vectors};

fn nibble(digit: u8) -> u8 {
    if digit >= b'a' { digit - b'a' + 10 } else { digit - b'0' }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    let mut out = Vec::with_capacity(digits.len() / 2);
    let mut at = 0;
    while at + 1 < digits.len() {
        out.push(nibble(digits[at]) << 4 | nibble(digits[at + 1]));
        at += 2;
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    let mut out = String::new();
    for byte in bytes {
        out.push(digits[(byte >> 4) as usize] as char);
        out.push(digits[(byte & 15) as usize] as char);
    }
    out
}

fn fixture() -> StaticFiles {
    let mut files = StaticFiles::in_memory().unwrap();
    for (config, offsets, data) in vectors::SEGMENTS {
        files.add_memory_segment(&unhex(config), unhex(offsets), unhex(data)).unwrap();
    }
    files
}

fn transaction_dictionary() -> zstd::Dictionary {
    let mut bytes = Vec::new();
    for word in dictionaries::TRANSACTION_DICTIONARY.iter() {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    zstd::Dictionary::parse(&bytes[..dictionaries::TRANSACTION_DICTIONARY_LENGTH]).unwrap()
}

fn transaction_rows() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (config, offsets, data) in vectors::SEGMENTS {
        let jar = Jar::from_memory(&unhex(config), unhex(offsets), unhex(data)).unwrap();
        if jar.config.kind != SegmentKind::Transactions {
            continue;
        }
        let mut rows = Rows::new();
        jar.read_rows(0, jar.config.rows as usize, &mut rows).unwrap();
        let mut row = 0;
        while row < rows.len() {
            out.push(rows.value(row, 0).to_vec());
            row += 1;
        }
    }
    out
}

#[test]
fn headers_hash_to_the_node_block_hash() {
    let mut files = fixture();
    let mut row = HeaderRow::new();
    assert!(vectors::HEADERS.len() >= 6);
    for (number, hash, parent, state_root, transactions_root, receipts_root, gas_used, gas_limit, timestamp, extra) in
        vectors::HEADERS
    {
        files.header(*number, &mut row).unwrap();
        assert_eq!(hex(&row.hash), *hash);
        assert_eq!(hex(&files.block_hash(*number).unwrap()), *hash);
        let header = decode_header(&row.compact).unwrap();
        assert_eq!(hex(&header.hash()), *hash);
        assert_eq!(header.number, *number);
        assert_eq!(hex(&header.parent_hash), *parent);
        assert_eq!(hex(&header.state_root), *state_root);
        assert_eq!(hex(&header.transactions_root), *transactions_root);
        assert_eq!(hex(&header.receipts_root), *receipts_root);
        assert_eq!(header.gas_used, *gas_used);
        assert_eq!(header.gas_limit, *gas_limit);
        assert_eq!(header.timestamp, *timestamp);
        assert_eq!(hex(header.extra_data), *extra);
    }
}

#[test]
fn header_batches_agree_with_single_reads() {
    let mut files = fixture();
    let mut batch = Batch::new();
    let mut hashes = Vec::new();
    files.headers(5_000_000, 2, &mut batch).unwrap();
    files.block_hashes(5_000_000, 2, &mut hashes).unwrap();
    assert_eq!(batch.len(), 2);
    let mut index = 0;
    while index < 2 {
        let header = decode_header(batch.get(index)).unwrap();
        assert_eq!(header.number, 5_000_000 + index as u64);
        assert_eq!(header.hash(), hashes[index]);
        index += 1;
    }
    assert_eq!(files.headers(5_000_000, 3, &mut batch), Err(Error::OutOfRange));
    assert_eq!(files.headers(5_000_002, 1, &mut batch), Err(Error::OutOfRange));
    assert_eq!(files.block_hash(6_000_000), Err(Error::OutOfRange));
}

#[test]
fn transactions_reencode_to_the_node_raw_bytes() {
    let mut files = fixture();
    let mut batch = Batch::new();
    let mut seen = [false; 256];
    for (block, number, raw, hash, _) in vectors::TRANSACTIONS {
        files.transactions(*block, TxRange { first: *number, count: 1 }, &mut batch).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(hex(batch.get(0)), *raw, "{}", number);
        assert_eq!(hex(&types::tx_hash(batch.get(0))), *hash);
        let decoded = types::decode(batch.get(0)).unwrap();
        seen[decoded.tx_type.type_byte() as usize] = true;
    }
    assert!(seen[0x00] && seen[0x01] && seen[0x02] && seen[0x04] && seen[0x7e]);
}

#[test]
fn block_transactions_and_senders_follow_body_indices() {
    let mut files = fixture();
    let mut batch = Batch::new();
    let mut senders = Vec::new();
    let mut row = HeaderRow::new();
    for (block, first, count, value) in vectors::BODIES {
        let range = decode_body_indices(&unhex(value)).unwrap();
        assert_eq!(range, TxRange { first: *first, count: *count });
        files.transactions(*block, range, &mut batch).unwrap();
        files.senders(*block, range, &mut senders).unwrap();
        assert_eq!(batch.len() as u64, *count);
        let mut expected = Vec::new();
        for (owner, _, raw, _, sender) in vectors::TRANSACTIONS {
            if owner == block {
                expected.push((*raw, *sender));
            }
        }
        assert_eq!(expected.len() as u64, *count);
        let mut cursor = batch.cursor();
        let mut index = 0;
        let mut items: Vec<&[u8]> = Vec::new();
        while let Some(raw) = cursor.next() {
            assert_eq!(hex(raw), expected[index].0);
            assert_eq!(hex(&senders[index]), expected[index].1);
            items.push(raw);
            index += 1;
        }
        assert_eq!(index as u64, *count);
        files.header(*block, &mut row).unwrap();
        let header = decode_header(&row.compact).unwrap();
        assert_eq!(types::ordered_trie_root(&items), header.transactions_root);
    }
}

#[test]
fn consecutive_blocks_read_as_one_span() {
    let mut files = fixture();
    let mut batch = Batch::new();
    let mut first = 0;
    let mut total = 0;
    let mut expected = Vec::new();
    for (block, start, count, _) in vectors::BODIES {
        if *block == 5_000_000 {
            first = *start;
        }
        if *block == 5_000_000 || *block == 5_000_001 {
            total += *count;
        }
    }
    for (block, _, raw, _, _) in vectors::TRANSACTIONS {
        if *block == 5_000_000 || *block == 5_000_001 {
            expected.push(*raw);
        }
    }
    files.transactions(5_000_000, TxRange { first, count: total }, &mut batch).unwrap();
    assert_eq!(batch.len(), expected.len());
    let mut index = 0;
    while index < batch.len() {
        assert_eq!(hex(batch.get(index)), expected[index]);
        index += 1;
    }
    assert_eq!(files.transactions(5_000_000, TxRange { first, count: total + 1 }, &mut batch), Err(Error::OutOfRange));
    assert_eq!(files.transactions(5_000_000, TxRange { first: first - 1, count: 1 }, &mut batch), Err(Error::OutOfRange));
    files.transactions(5_000_000, TxRange { first, count: 0 }, &mut batch).unwrap();
    assert_eq!(batch.len(), 0);
}

#[test]
fn receipts_match_the_node_receipts() {
    let mut files = fixture();
    let mut batch = Batch::new();
    let mut with_logs = 0;
    let mut with_version = 0;
    let mut nonce_only = 0;
    for (block, number, kind, success, gas, has_nonce, nonce, has_version, version, logs) in vectors::RECEIPTS {
        files.receipts(*block, TxRange { first: *number, count: 1 }, &mut batch).unwrap();
        let receipt = decode_receipt(batch.get(0)).unwrap();
        assert_eq!(receipt.type_byte, *kind);
        assert_eq!(receipt.success, *success);
        assert_eq!(receipt.cumulative_gas_used, *gas);
        assert_eq!(receipt.deposit_nonce, if *has_nonce { Some(*nonce) } else { None });
        assert_eq!(receipt.deposit_receipt_version, if *has_version { Some(*version) } else { None });
        assert_eq!(receipt.committed_phases, 0);
        let mut text = String::new();
        let mut cursor = receipt.logs();
        let mut count = 0;
        while let Some(log) = cursor.next() {
            text.push_str(&hex(&log.address));
            text.push(':');
            text.push_str(&hex(log.topics));
            text.push(':');
            text.push_str(&hex(log.data));
            text.push(';');
            count += 1;
        }
        assert_eq!(text, *logs, "{}", number);
        assert_eq!(count, receipt.log_count);
        if count > 0 {
            with_logs += 1;
        }
        if *has_version {
            with_version += 1;
        }
        if *has_nonce && !*has_version {
            nonce_only += 1;
        }
    }
    assert!(with_logs >= 20 && with_version >= 2 && nonce_only >= 2);
}

#[test]
fn receipt_roots_match_headers() {
    let mut files = fixture();
    let mut batch = Batch::new();
    let mut row = HeaderRow::new();
    for (block, first, count, _) in vectors::BODIES {
        files.receipts(*block, TxRange { first: *first, count: *count }, &mut batch).unwrap();
        let mut encoded: Vec<Vec<u8>> = Vec::new();
        let mut index = 0;
        while index < batch.len() {
            let receipt = decode_receipt(batch.get(index)).unwrap();
            let mut topics: Vec<Vec<[u8; 32]>> = Vec::new();
            let mut views = Vec::new();
            let mut cursor = receipt.logs();
            while let Some(log) = cursor.next() {
                let mut list = Vec::new();
                let mut topic = 0;
                while topic < log.topic_count() {
                    list.push(log.topic(topic));
                    topic += 1;
                }
                topics.push(list);
                views.push(log);
            }
            let mut logs = Vec::new();
            let mut at = 0;
            while at < views.len() {
                logs.push(types::Log { address: views[at].address, topics: topics[at].as_slice(), data: views[at].data });
                at += 1;
            }
            let typed = types::Receipt {
                type_byte: receipt.type_byte,
                success: receipt.success,
                cumulative_gas_used: receipt.cumulative_gas_used,
                logs: logs.as_slice(),
                deposit_nonce: receipt.deposit_nonce,
                deposit_receipt_version: receipt.deposit_receipt_version,
            };
            let mut out = Vec::new();
            typed.encode_for_root(&mut out);
            encoded.push(out);
            index += 1;
        }
        let mut items: Vec<&[u8]> = Vec::new();
        for item in encoded.iter() {
            items.push(item.as_slice());
        }
        files.header(*block, &mut row).unwrap();
        assert_eq!(types::ordered_trie_root(&items), decode_header(&row.compact).unwrap().receipts_root);
    }
}

#[test]
fn damaged_transaction_rows_never_yield_the_original() {
    let dictionary = transaction_dictionary();
    let mut decoder = zstd::Decoder::new();
    let mut scratch = Vec::new();
    let rows = transaction_rows();
    assert_eq!(rows.len(), vectors::TRANSACTIONS.len());
    let mut compressed = 0;
    let mut index = 0;
    while index < rows.len() {
        let row = &rows[index];
        let mut original = Vec::new();
        transaction_to_raw(row, &mut decoder, &dictionary, &mut scratch, &mut original).unwrap();
        if row[0] & 8 != 0 {
            compressed += 1;
        }
        let mut length = 0;
        while length < row.len() {
            let mut out = Vec::new();
            let result = transaction_to_raw(&row[..length], &mut decoder, &dictionary, &mut scratch, &mut out);
            assert!(result.is_err() || out != original, "{} {}", index, length);
            if row[0] & 8 != 0 {
                assert!(result.is_err(), "{} {}", index, length);
            }
            length += 1;
        }
        if index % 7 == 0 {
            let mut bit = 0;
            while bit < row.len() * 8 {
                let mut damaged = row.clone();
                damaged[bit / 8] ^= 1 << (bit % 8);
                let mut out = Vec::new();
                let _ = transaction_to_raw(&damaged, &mut decoder, &dictionary, &mut scratch, &mut out);
                bit += 1;
            }
        }
        index += 1;
    }
    assert!(compressed >= 20 && compressed < rows.len());
}

#[test]
fn unsupported_transaction_types_are_reported() {
    let dictionary = transaction_dictionary();
    let mut decoder = zstd::Decoder::new();
    let mut scratch = Vec::new();
    let mut out = Vec::new();
    let mut row = vec![0u8; 80];
    row[0] = 3 << 1;
    row[65] = 0x79;
    assert_eq!(
        transaction_to_raw(&row, &mut decoder, &dictionary, &mut scratch, &mut out),
        Err(Error::UnsupportedTransactionType)
    );
    row[65] = 0x03;
    out.clear();
    assert_eq!(
        transaction_to_raw(&row, &mut decoder, &dictionary, &mut scratch, &mut out),
        Err(Error::UnsupportedTransactionType)
    );
    row[0] = 0x10;
    assert_eq!(transaction_to_raw(&row, &mut decoder, &dictionary, &mut scratch, &mut out), Err(Error::Compact));
}

#[test]
fn truncated_receipts_are_rejected_or_differ() {
    let mut files = fixture();
    let mut batch = Batch::new();
    for (block, number, _, _, _, _, _, _, _, _) in vectors::RECEIPTS {
        files.receipts(*block, TxRange { first: *number, count: 1 }, &mut batch).unwrap();
        let plain = batch.get(0);
        let whole = decode_receipt(plain).unwrap();
        let mut length = 0;
        while length < plain.len() {
            match decode_receipt(&plain[..length]) {
                Ok(partial) => assert!(partial != whole),
                Err(error) => assert_eq!(error, Error::Compact),
            }
            length += 1;
        }
    }
}

#[test]
fn body_indices_reject_malformed_values() {
    assert_eq!(decode_body_indices(&[]), None);
    assert_eq!(decode_body_indices(&[0x00]), Some(TxRange { first: 0, count: 0 }));
    assert_eq!(decode_body_indices(&[0x11, 0x05]), None);
    assert_eq!(decode_body_indices(&[0x11, 0x05, 0x06, 0x07]), None);
    assert_eq!(decode_body_indices(&[0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9]), None);
}

#[test]
fn lz4_blocks_match_reference_library() {
    assert!(vectors::LZ4.len() >= 16);
    for (name, block, plain) in vectors::LZ4 {
        let packed = unhex(block);
        let expected = unhex(plain);
        let mut out = Vec::new();
        out.extend_from_slice(b"kept");
        assert_eq!(decompress_block(&packed, expected.len(), &mut out), Ok(()), "{}", name);
        assert!(out[4..] == expected[..], "{}", name);
        if expected.len() > 0 {
            let mut small = Vec::new();
            assert_eq!(decompress_block(&packed, expected.len() - 1, &mut small), Err(Error::RowTooLarge), "{}", name);
        }
        let mut length = 0;
        while length < packed.len() {
            let mut partial = Vec::new();
            let result = decompress_block(&packed[..length], expected.len(), &mut partial);
            assert!(result.is_err() || partial != expected, "{} {}", name, length);
            length += 1;
        }
    }
}

#[test]
fn lz4_rejects_offsets_before_the_block_start() {
    let mut out = Vec::new();
    out.extend_from_slice(b"history");
    assert_eq!(decompress_block(&[0x10, b'a', 0x02, 0x00], 64, &mut out), Err(Error::Lz4));
    assert_eq!(decompress_block(&[0x10, b'a', 0x00, 0x00], 64, &mut out), Err(Error::Lz4));
    assert_eq!(decompress_block(&[], 64, &mut out), Err(Error::Lz4));
}

#[test]
fn configs_parse_and_reject_damage() {
    let mut kinds = [0usize; 4];
    for (config, _, _) in vectors::SEGMENTS {
        let raw = unhex(config);
        let parsed = parse(&raw).unwrap();
        let expected = if parsed.kind == SegmentKind::Headers { Compression::Lz4 } else { Compression::Uncompressed };
        assert_eq!(parsed.compression, expected);
        assert_eq!(parsed.columns, if parsed.kind == SegmentKind::Headers { 3 } else { 1 });
        assert_eq!(parsed.expected_blocks.end - parsed.expected_blocks.start, 499_999);
        assert_eq!(parsed.transactions.is_some(), parsed.kind.is_transaction_based());
        kinds[match parsed.kind {
            SegmentKind::Headers => 0,
            SegmentKind::Transactions => 1,
            SegmentKind::Receipts => 2,
            _ => 3,
        }] += 1;
        let mut length = 0;
        while length < raw.len() {
            assert!(parse(&raw[..length]).is_err());
            length += 1;
        }
        let mut longer = raw.clone();
        longer.push(0);
        assert_eq!(parse(&longer), Err(Error::BadConfig));
        let mut versioned = raw.clone();
        versioned[0] = 2;
        assert_eq!(parse(&versioned), Err(Error::UnsupportedVersion));
        if parsed.kind == SegmentKind::Headers {
            let mut other = raw.clone();
            let variant = raw.len() - 12;
            assert_eq!(other[variant], 1);
            other[variant] = 0;
            assert_eq!(parse(&other), Err(Error::UnsupportedCompression));
        }
    }
    assert!(kinds[0] >= 4 && kinds[1] >= 6 && kinds[2] >= 6 && kinds[3] >= 6);
}

#[test]
fn jars_reject_inconsistent_offsets_and_short_data() {
    let (config, offsets, data) = vectors::SEGMENTS[0];
    let mut rows = Rows::new();
    let mut swapped = unhex(offsets);
    swapped[9] = 0xff;
    swapped[10] = 0xff;
    let jar = Jar::from_memory(&unhex(config), swapped, unhex(data)).unwrap();
    assert_eq!(jar.read_rows(0, 1, &mut rows), Err(Error::InconsistentOffsets));
    let mut short = unhex(data);
    short.truncate(10);
    let jar = Jar::from_memory(&unhex(config), unhex(offsets), short).unwrap();
    assert_eq!(jar.read_rows(0, 1, &mut rows), Err(Error::ShortRead));
    let mut wide = unhex(offsets);
    wide[0] = 9;
    assert!(Jar::from_memory(&unhex(config), wide, unhex(data)).is_err());
    let jar = Jar::from_memory(&unhex(config), unhex(offsets), unhex(data)).unwrap();
    assert_eq!(jar.read_rows(jar.config.rows, 1, &mut rows), Err(Error::OutOfRange));
}

#[test]
fn missing_directory_reports_the_open_error() {
    let mut files = StaticFiles::open(b"/nonexistent-sidewinder-static-files").unwrap();
    assert_eq!(files.block_hash(1), Err(Error::Io(sys::numbers::ENOENT)));
}
