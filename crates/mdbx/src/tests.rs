use crate::cursor::{Cursor, open_table, tables};
use crate::env::Env;
use crate::format::{Error, TABLE_DUPSORT};
use crate::reth;
use crate::vectors;

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn nibble(digit: u8) -> u8 {
    if digit >= b'a' { digit - b'a' + 10 } else { digit - b'0' }
}

fn unhex(text: &str) -> Vec<u8> {
    unhex_bytes(text.as_bytes())
}

fn unhex_bytes(digits: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(digits.len() / 2);
    let mut at = 0;
    while at + 1 < digits.len() {
        out.push(nibble(digits[at]) << 4 | nibble(digits[at + 1]));
        at += 2;
    }
    out
}

fn fixture() -> Vec<u8> {
    let mut out = Vec::new();
    for page in vectors::FIXTURE_PAGES {
        out.extend_from_slice(&unhex(page));
    }
    out
}

fn model(rows: &[(&[u8], &[u8])]) -> Rows {
    let mut out = Vec::new();
    for (key, value) in rows {
        out.push((unhex_bytes(key), unhex_bytes(value)));
    }
    out
}

fn scan(cursor: &mut Cursor) -> Result<Rows, Error> {
    let mut out = Vec::new();
    let mut more = cursor.first()?;
    while more {
        let (key, value) = cursor.entry()?;
        out.push((key.to_vec(), value.to_vec()));
        more = cursor.next()?;
    }
    Ok(out)
}

fn scan_tables(env: &Env) -> Result<usize, Error> {
    let snapshot = env.snapshot()?;
    let mut total = 0;
    for (name, _) in tables(env, &snapshot)? {
        let mut cursor = Cursor::open(env, &snapshot, &name)?;
        total += scan(&mut cursor)?.len();
    }
    Ok(total)
}

fn scan_everything(bytes: &[u8]) -> Result<usize, Error> {
    let env = Env::from_bytes(bytes)?;
    scan_tables(&env)
}

fn check_state(env: &Env, state: &(u64, &[(&str, u16, &[(&[u8], &[u8])])])) {
    let snapshot = env.snapshot().unwrap();
    assert_eq!(snapshot.meta.txnid, state.0);
    assert_eq!(env.page_size(), vectors::FIXTURE_PAGE_SIZE);
    let listed = tables(env, &snapshot).unwrap();
    assert_eq!(listed.len(), state.1.len());
    for (index, (name, flags, rows)) in state.1.iter().enumerate() {
        assert_eq!(&listed[index].0[..], name.as_bytes());
        let expected = model(rows);
        let mut cursor = Cursor::open(env, &snapshot, name.as_bytes()).unwrap();
        assert_eq!(cursor.tree().flags, *flags);
        assert_eq!(cursor.tree().items, expected.len() as u64);
        assert!(scan(&mut cursor).unwrap() == expected, "table {}", name);
    }
    assert!(env.is_current(&snapshot).unwrap());
}

fn newest_meta_page(bytes: &[u8]) -> usize {
    let env = Env::from_bytes(bytes).unwrap();
    env.snapshot().unwrap().meta_page as usize
}

#[test]
fn tables_written_by_libmdbx_match_the_model() {
    let bytes = fixture();
    let env = Env::from_bytes(&bytes).unwrap();
    check_state(&env, &vectors::STATES[1]);
}

#[test]
fn a_torn_newest_meta_falls_back_to_the_previous_commit() {
    let page_size = vectors::FIXTURE_PAGE_SIZE;
    for field in [20 + 8, 20 + 176] {
        let mut bytes = fixture();
        let newest = newest_meta_page(&bytes);
        bytes[newest * page_size + field] ^= 0x40;
        let env = Env::from_bytes(&bytes).unwrap();
        check_state(&env, &vectors::STATES[0]);
    }
    let mut bytes = fixture();
    for page in 0..3 {
        bytes[page * page_size + 20 + 176] ^= 0x40;
    }
    let env = Env::from_bytes(&bytes).unwrap();
    assert!(env.snapshot() == Err(Error::NoValidMeta));
    let mut bytes = fixture();
    bytes[20 + 3] ^= 1;
    assert!(Env::from_bytes(&bytes).err() == Some(Error::NotMdbx));
}

#[test]
fn pages_recycled_by_a_later_writer_are_rejected() {
    let page_size = vectors::FIXTURE_PAGE_SIZE;
    let clean = fixture();
    let (root, txnid) = {
        let env = Env::from_bytes(&clean).unwrap();
        let snapshot = env.snapshot().unwrap();
        (open_table(&env, &snapshot, b"plain").unwrap().root as usize, snapshot.meta.txnid)
    };
    let mut newer = clean.clone();
    newer[root * page_size..root * page_size + 8].copy_from_slice(&(txnid + 1).to_le_bytes());
    let env = Env::from_bytes(&newer).unwrap();
    let snapshot = env.snapshot().unwrap();
    let mut cursor = Cursor::open(&env, &snapshot, b"plain").unwrap();
    assert!(cursor.first() == Err(Error::PageFromNewerTransaction));
    assert!(cursor.seek(b"\x80") == Err(Error::PageFromNewerTransaction));
    let mut moved = clean.clone();
    moved[root * page_size + 16] ^= 1;
    let env = Env::from_bytes(&moved).unwrap();
    let snapshot = env.snapshot().unwrap();
    let mut cursor = Cursor::open(&env, &snapshot, b"plain").unwrap();
    assert!(cursor.first() == Err(Error::PageNumberMismatch));
}

fn probes(rows: &Rows, pick_value: bool) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![Vec::new(), vec![0], vec![0xff; 33], vec![0xff; 101]];
    for (key, value) in rows {
        let exact = if pick_value { value.clone() } else { key.clone() };
        if exact.is_empty() {
            continue;
        }
        let last = exact.len() - 1;
        let mut above = exact.clone();
        above[last] = above[last].wrapping_add(1);
        let mut below = exact.clone();
        below[last] = below[last].wrapping_sub(1);
        let mut longer = exact.clone();
        longer.push(0);
        out.push(exact[..last].to_vec());
        out.push(exact[..exact.len() / 2].to_vec());
        out.push(above);
        out.push(below);
        out.push(longer);
        out.push(exact);
    }
    out
}

#[test]
fn seek_is_a_lower_bound_and_next_key_skips_duplicates() {
    let bytes = fixture();
    let env = Env::from_bytes(&bytes).unwrap();
    let snapshot = env.snapshot().unwrap();
    for (name, _, rows) in vectors::STATES[1].1 {
        let expected = model(rows);
        let mut cursor = Cursor::open(&env, &snapshot, name.as_bytes()).unwrap();
        for probe in probes(&expected, false) {
            let mut at = 0;
            while at < expected.len() && expected[at].0 < probe {
                at += 1;
            }
            let found = cursor.seek(&probe).unwrap();
            assert_eq!(found, at < expected.len());
            assert_eq!(cursor.seek_exact(&probe).unwrap(), at < expected.len() && expected[at].0 == probe);
            if !found {
                assert!(cursor.entry() == Err(Error::NotPositioned));
                continue;
            }
            cursor.seek(&probe).unwrap();
            let mut steps = 0;
            while at < expected.len() && steps < 3 {
                let before = cursor.is_before(&probe);
                let (key, value) = cursor.entry().unwrap();
                assert!(key == &expected[at].0[..] && value == &expected[at].1[..]);
                assert!(before == (key < &probe[..]));
                let mut following = at;
                while following < expected.len() && expected[following].0 == expected[at].0 {
                    following += 1;
                }
                assert_eq!(cursor.dup_count().unwrap(), (following - at) as u64);
                assert_eq!(cursor.next_key().unwrap(), following < expected.len());
                at = following;
                steps += 1;
            }
        }
    }
}

#[test]
fn duplicate_seek_is_a_lower_bound_within_one_key() {
    let bytes = fixture();
    let env = Env::from_bytes(&bytes).unwrap();
    let snapshot = env.snapshot().unwrap();
    let mut checked = 0;
    for (name, flags, rows) in vectors::STATES[1].1 {
        let expected = model(rows);
        let mut cursor = Cursor::open(&env, &snapshot, name.as_bytes()).unwrap();
        if flags & TABLE_DUPSORT == 0 {
            assert!(cursor.seek_dup(b"a", b"b") == Err(Error::UnsupportedTableFlags));
            continue;
        }
        assert!(!cursor.seek_dup(b"absent key", b"").unwrap());
        let mut start = 0;
        while start < expected.len() {
            let mut end = start;
            while end < expected.len() && expected[end].0 == expected[start].0 {
                end += 1;
            }
            let group: Rows = expected[start..end].to_vec();
            let key = &expected[start].0;
            for probe in probes(&group, true) {
                let mut at = 0;
                while at < group.len() && group[at].1 < probe {
                    at += 1;
                }
                assert_eq!(cursor.seek_dup(key, &probe).unwrap(), at < group.len());
                if at == group.len() {
                    assert!(!cursor.is_positioned());
                    continue;
                }
                assert_eq!(cursor.dup_count().unwrap(), group.len() as u64);
                loop {
                    let (found_key, value) = cursor.entry().unwrap();
                    assert!(found_key == &key[..] && value == &group[at].1[..]);
                    at += 1;
                    checked += 1;
                    if !cursor.next_dup().unwrap() {
                        break;
                    }
                }
                assert_eq!(at, group.len());
                assert!(cursor.key().unwrap() == &key[..]);
                assert!(cursor.entry() == Err(Error::NotPositioned));
                assert!(!cursor.next_dup().unwrap());
                assert_eq!(cursor.next().unwrap(), end < expected.len());
                if end < expected.len() {
                    let (next_key, next_value) = cursor.entry().unwrap();
                    assert!(next_key == &expected[end].0[..] && next_value == &expected[end].1[..]);
                }
            }
            start = end;
        }
    }
    assert!(checked > 100_000);
}

#[test]
fn a_file_is_read_like_memory_and_only_through_a_read_only_descriptor() {
    let bytes = fixture();
    let fd = sys::file::memfd_create(b"mdbx-fixture\0", 0).unwrap();
    let mut written = 0;
    while written < bytes.len() {
        written += sys::file::write(fd, &bytes[written..]).unwrap();
    }
    let path = format!("/proc/self/fd/{}", fd);
    {
        let env = Env::open(path.as_bytes()).unwrap();
        check_state(&env, &vectors::STATES[1]);
    }
    sys::file::ftruncate(fd, (bytes.len() / 2) as u64).unwrap();
    {
        let env = Env::open(path.as_bytes()).unwrap();
        assert!(scan_tables(&env) == Err(Error::ShortRead));
    }
    sys::file::close(fd).unwrap();
    assert!(Env::open(b"/nonexistent/mdbx.dat").err() == Some(Error::Io(sys::numbers::ENOENT)));
}

#[test]
fn corrupted_and_truncated_databases_fail_without_panicking() {
    let clean = fixture();
    let expected = scan_everything(&clean).unwrap();
    let mut bytes = clean.clone();
    let mut rejected = 0;
    let mut position = 0;
    let mut round = 0;
    while position < bytes.len() {
        let mask = [0xffu8, 0x01, 0x80, 0x10][round % 4];
        bytes[position] ^= mask;
        match scan_everything(&bytes) {
            Ok(total) => assert!(total <= expected + 4096),
            Err(_) => rejected += 1,
        }
        bytes[position] ^= mask;
        position += 7;
        round += 1;
    }
    assert!(rejected > 100);
    assert_eq!(scan_everything(&bytes).unwrap(), expected);
    let mut length = 0;
    while length < clean.len() {
        let _ = scan_everything(&clean[..length]);
        length += 97;
    }
    assert!(scan_everything(&clean[..clean.len() / 2]) == Err(Error::ShortRead));
}

#[test]
fn accounts_decode_like_reth() {
    for (raw, nonce, balance, code_hash, extension) in vectors::ACCOUNTS {
        let raw = unhex(raw);
        let account = reth::decode_account(&raw).unwrap();
        assert_eq!(account.nonce, *nonce);
        assert!(account.balance[..] == unhex(balance)[..]);
        match account.code_hash {
            Some(hash) => assert!(hash[..] == unhex(code_hash)[..]),
            None => assert!(code_hash.is_empty()),
        }
        assert!(account.extension == &unhex(extension)[..]);
    }
    for raw in vectors::BAD_ACCOUNTS {
        assert!(reth::decode_account(&unhex(raw)).is_none(), "{}", raw);
    }
}

#[test]
fn storage_entries_decode_like_reth() {
    for (raw, slot, value) in vectors::STORAGE {
        let entry = reth::decode_storage_entry(&unhex(raw)).unwrap();
        assert!(entry.slot[..] == unhex(slot)[..] && entry.value[..] == unhex(value)[..]);
    }
    for raw in vectors::BAD_STORAGE {
        assert!(reth::decode_storage_entry(&unhex(raw)).is_none(), "{}", raw);
    }
}

#[test]
fn bytecodes_decode_like_reth() {
    for (raw, kind, code) in vectors::BYTECODES {
        let raw = unhex(raw);
        let bytecode = reth::decode_bytecode(&raw).unwrap();
        assert_eq!(bytecode.kind, *kind);
        assert!(bytecode.code == &unhex(code)[..]);
    }
    for raw in vectors::BAD_BYTECODES {
        assert!(reth::decode_bytecode(&unhex(raw)).is_none(), "{}", raw);
    }
}

#[test]
fn stage_checkpoints_and_numbers_decode_like_reth() {
    for (raw, block_number, has_unit, unit) in vectors::STAGES {
        let raw = unhex(raw);
        let checkpoint = reth::decode_stage_checkpoint(&raw).unwrap();
        assert_eq!(checkpoint.block_number, *block_number);
        match checkpoint.unit {
            Some(found) => assert!(*has_unit && found == &unhex(unit)[..]),
            None => assert!(!*has_unit),
        }
    }
    for raw in vectors::BAD_STAGES {
        assert!(reth::decode_stage_checkpoint(&unhex(raw)).is_none(), "{}", raw);
    }
    for (raw, number) in vectors::HEADER_NUMBERS {
        assert_eq!(reth::decode_number_value(&unhex(raw)), Some(*number));
        assert_eq!(reth::decode_block_number(&reth::block_number_key(*number)), Some(*number));
        assert!(reth::block_number_key(*number)[..] == number.to_be_bytes()[..]);
        assert!(reth::decode_number_value(&unhex(raw)[..7]).is_none());
    }
}

fn optional_word(found: Option<[u8; 32]>, expected: &str) -> bool {
    match found {
        Some(word) => word[..] == unhex(expected)[..],
        None => expected.is_empty(),
    }
}

#[test]
fn headers_decode_like_reth() {
    for case in vectors::HEADERS {
        let raw = unhex(case.raw);
        let header = reth::decode_header(&raw).unwrap();
        assert!(header.parent_hash[..] == unhex(case.words[0])[..]);
        assert!(header.ommers_hash[..] == unhex(case.words[1])[..]);
        assert!(header.state_root[..] == unhex(case.words[2])[..]);
        assert!(header.transactions_root[..] == unhex(case.words[3])[..]);
        assert!(header.receipts_root[..] == unhex(case.words[4])[..]);
        assert!(header.mix_hash[..] == unhex(case.words[5])[..]);
        assert!(optional_word(header.withdrawals_root, case.words[6]));
        assert!(optional_word(header.parent_beacon_block_root, case.words[7]));
        assert!(optional_word(header.requests_hash, case.words[8]));
        assert!(optional_word(header.block_access_list_hash, case.words[9]));
        assert!(header.beneficiary[..] == unhex(case.beneficiary)[..]);
        assert!(header.logs_bloom == &unhex(case.logs_bloom)[..]);
        assert!(header.difficulty[..] == unhex(case.difficulty)[..]);
        assert_eq!(
            [header.number, header.gas_limit, header.gas_used, header.timestamp, header.nonce],
            case.numbers
        );
        assert_eq!(
            [header.base_fee_per_gas, header.blob_gas_used, header.excess_blob_gas, header.slot_number],
            case.optional_numbers
        );
        assert!(header.extra_data == &unhex(case.extra_data)[..]);
        let mut length = 0;
        while length < raw.len() - case.extra_data.len() / 2 {
            assert!(reth::decode_header(&raw[..length]).is_none());
            length += 1;
        }
    }
}
