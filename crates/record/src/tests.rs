use crate::account::{
    ACCOUNT_MAX, AccountValue, EMPTY_CODE_HASH, EMPTY_STORAGE_ROOT, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, Locator,
    account_end, decode_account, encode_account,
};
use crate::blob::{SlotIter, blob_entry, blob_push, blob_search, merge_blob};
use crate::coded::{CODE_PLAIN, code_key, coded_entry, coded_push, coded_search, key_code, pack, unpack};
use crate::frame::{
    BODY_FIXED, KIND_APPLY, KIND_UNWIND, MAX_BODY, RECORD_HEADER, RECORD_MAGIC, begin, block, body, code_count, finish, hash, header_body_len, kind,
    lsn, padded_len, parent, push_short, section_count, set_counts, set_skipped, skipped, valid, whole,
};
use crate::invert::{FLAG_ACCOUNT, FLAG_NEW, FLAG_OLD, invert};
use crate::keytable::{KEY_COUNT, KEYS};
use crate::number::{append, get_u32, push_u32, push_u64, put_u32};
use crate::read::Reader;
use crate::vectors::{PLAIN, RULES};
use crate::word::{decode_word, encode_word};
use keccak::keccak256;
use u256::U256;

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn encoded(value: &AccountValue, locator: &Locator) -> Vec<u8> {
    let mut out = [0xaau8; ACCOUNT_MAX];
    let len = encode_account(value, locator, &mut out);
    assert!(out[len..].iter().all(|byte| *byte == 0xaa));
    out[0..len].to_vec()
}

#[test]
fn an_empty_account_is_two_zero_bytes() {
    let bytes = encoded(&AccountValue::empty(), &Locator::none());
    assert!(bytes == vec![0u8, 0]);
    assert!(decode_account(&bytes) == Some((AccountValue::empty(), Locator::none())));
}

#[test]
fn a_full_account_is_laid_out_as_documented() {
    let value = AccountValue { nonce: 0x0102, balance: U256::from_u64(0x0a0b0c), code_hash: [7u8; 32], storage_root: [9u8; 32] };
    let locator = Locator { kind: LOCATOR_EXTENT, bits: 5, base: 0x01_0203_0405, count: 0x0a0b };
    let mut expected = vec![0x2bu8, 3, 1, 2, 0x0a, 0x0b, 0x0c];
    expected.extend_from_slice(&[7u8; 32]);
    expected.extend_from_slice(&[9u8; 32]);
    expected.extend_from_slice(&[5u8, 4, 3, 2, 1, 5, 0x0b, 0x0a, 0, 0, 0]);
    let bytes = encoded(&value, &locator);
    assert!(bytes == expected);
    assert!(decode_account(&bytes) == Some((value, locator)));
}

#[test]
fn the_longest_account_fills_the_buffer() {
    let value = AccountValue { nonce: u64::MAX, balance: U256::from_be_slice(&[0xffu8; 32]), code_hash: [1u8; 32], storage_root: [2u8; 32] };
    let locator = Locator { kind: LOCATOR_EXTENT, bits: 40, base: (1 << 40) - 1, count: (1 << 40) - 1 };
    let bytes = encoded(&value, &locator);
    assert!(bytes.len() == ACCOUNT_MAX);
    assert!(decode_account(&bytes) == Some((value, locator)));
}

#[test]
fn an_account_ends_at_the_same_place_whatever_follows_it() {
    let values = [
        AccountValue::empty(),
        AccountValue { nonce: 1, balance: U256::from_u64(1), code_hash: [7u8; 32], storage_root: EMPTY_STORAGE_ROOT },
        AccountValue { nonce: 0x0102, balance: U256::from_u64(0x0a0b0c), code_hash: EMPTY_CODE_HASH, storage_root: [9u8; 32] },
        AccountValue { nonce: u64::MAX, balance: U256::from_be_slice(&[0xffu8; 32]), code_hash: [1u8; 32], storage_root: [2u8; 32] },
    ];
    let locators = [
        Locator::none(),
        Locator { kind: LOCATOR_SMALL, bits: 0, base: 0, count: 0 },
        Locator { kind: LOCATOR_EXTENT, bits: 5, base: 0x01_0203_0405, count: 0x0a0b },
        Locator { kind: LOCATOR_INLINE, bits: 0, base: 0, count: 0 },
    ];
    let mut seen = 0usize;
    for value in values.iter() {
        for locator in locators.iter() {
            let bytes = encoded(value, locator);
            for tail in [0usize, 1, 2, 34, 224] {
                let mut longer = bytes.clone();
                let mut at = 0usize;
                while at < tail {
                    longer.push((at * 37 + tail) as u8 | 0x0f);
                    at += 1;
                }
                assert!(account_end(&longer) == Some(bytes.len()));
                seen += 1;
            }
        }
    }
    assert!(seen == 80);
    assert!(account_end(&[]).is_none());
    assert!(account_end(&[0x2bu8]).is_none());
}

#[test]
fn only_whole_shortest_accounts_are_read() {
    let value = AccountValue { nonce: 1, balance: U256::from_u64(1), code_hash: [7u8; 32], storage_root: EMPTY_STORAGE_ROOT };
    let bytes = encoded(&value, &Locator { kind: LOCATOR_SMALL, bits: 0, base: 0, count: 0 });
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(decode_account(&longer).is_none());
    let mut len = 0usize;
    while len < bytes.len() {
        assert!(decode_account(&bytes[0..len]).is_none());
        len += 1;
    }
    assert!(decode_account(&[0x10u8, 0, 0]).is_none());
    assert!(decode_account(&[0u8, 1, 0]).is_none());
    assert!(decode_account(&[0x0cu8, 0]) == Some((AccountValue::empty(), Locator { kind: LOCATOR_INLINE, bits: 0, base: 0, count: 0 })));
    assert!(decode_account(&[0x0cu8, 0, 0]).is_none());
    assert!(decode_account(&[0x90u8, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]).is_none());
    let mut wide = [0u8; 13];
    wide[0] = LOCATOR_EXTENT << 2;
    wide[7] = 40;
    assert!(decode_account(&wide).is_some());
    wide[7] = 41;
    assert!(decode_account(&wide).is_none());
}

#[test]
fn an_empty_hash_may_also_be_written_out() {
    let mut long = vec![3u8, 0];
    long.extend_from_slice(&EMPTY_CODE_HASH);
    long.extend_from_slice(&EMPTY_STORAGE_ROOT);
    assert!(decode_account(&long) == Some((AccountValue::empty(), Locator::none())));
}

#[test]
fn random_accounts_and_words_come_back() {
    let mut state = 0x1234_5678_9abc_def1u64;
    let mut round = 0usize;
    while round < 3000 {
        let mut balance = [0u8; 32];
        let len = (next(&mut state) % 33) as usize;
        let mut i = 32 - len;
        while i < 32 {
            balance[i] = next(&mut state) as u8;
            i += 1;
        }
        let balance = U256::from_be_bytes(&balance);
        let shift = next(&mut state) % 64;
        let nonce = next(&mut state) >> shift;
        let code_hash = if round % 2 == 0 { EMPTY_CODE_HASH } else { [next(&mut state) as u8; 32] };
        let storage_root = if round % 3 == 0 { EMPTY_STORAGE_ROOT } else { [next(&mut state) as u8; 32] };
        let mut locator = Locator { kind: (next(&mut state) % 4) as u8, bits: 0, base: 0, count: 0 };
        if locator.kind == LOCATOR_EXTENT {
            locator.bits = (next(&mut state) % 41) as u8;
            locator.base = next(&mut state) >> 24;
            locator.count = next(&mut state) >> 24;
        }
        let value = AccountValue { nonce, balance, code_hash, storage_root };
        assert!(decode_account(&encoded(&value, &locator)) == Some((value, locator)));
        let mut word = [0xaau8; 32];
        let len = encode_word(balance, &mut word);
        assert!(word[len..].iter().all(|byte| *byte == 0xaa));
        assert!(decode_word(&word[0..len]) == Some(balance));
        round += 1;
    }
}

#[test]
fn words_have_one_form() {
    let mut out = [0u8; 32];
    assert!(encode_word(U256::ZERO, &mut out) == 0);
    assert!(encode_word(U256::from_u64(0x0100), &mut out) == 2 && out[0] == 1 && out[1] == 0);
    assert!(decode_word(&[]) == Some(U256::ZERO));
    assert!(decode_word(&[0u8]).is_none());
    assert!(decode_word(&[0u8, 1]).is_none());
    assert!(decode_word(&[1u8; 33]).is_none());
}

#[test]
fn numbers_are_little_endian() {
    let mut out: Vec<u8> = Vec::new();
    push_u32(&mut out, 0x0102_0304);
    push_u64(&mut out, 0x0506_0708_090a_0b0c);
    assert!(out == vec![4u8, 3, 2, 1, 0x0c, 0x0b, 0x0a, 9, 8, 7, 6, 5]);
    put_u32(&mut out, 1, 0xa1b2_c3d4);
    assert!(out[0..6] == [4u8, 0xd4, 0xc3, 0xb2, 0xa1, 0x0b] && get_u32(&out, 1) == 0xa1b2_c3d4);
    assert!(append(&mut out, 2, &[1u8, 1]) == 4 && out[2..5] == [1u8, 1, 0xa1]);
}

#[test]
fn a_locator_moves_when_its_extent_does() {
    let extent = Locator { kind: LOCATOR_EXTENT, bits: 3, base: 9, count: 100 };
    assert!(!Locator { count: 7, ..extent }.moved(&extent));
    assert!(Locator { bits: 4, ..extent }.moved(&extent));
    assert!(Locator { base: 8, ..extent }.moved(&extent));
    assert!(Locator::none().moved(&extent) && extent.moved(&Locator::none()));
    assert!(!Locator { kind: LOCATOR_NONE, bits: 0, base: 1, count: 0 }.moved(&Locator::none()));
}

fn slot(byte: u8) -> [u8; 32] {
    let mut key = [byte / 7; 32];
    key[31] = byte;
    key
}

fn blob_of(model: &[Vec<u8>]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut count = 0;
    let mut byte = 0;
    while byte < model.len() {
        if model[byte].len() > 0 {
            blob_push(&mut out, &slot(byte as u8), &model[byte]);
            count += 1;
        }
        byte += 1;
    }
    (out, count)
}

fn some_value(state: &mut u64) -> Vec<u8> {
    let word = next(state);
    let len = 1 + (word % 32) as usize;
    vec![(word >> 8) as u8 | 1; len]
}

fn push_change(out: &mut Vec<u8>, key: &[u8; 32], old: &[u8], new: &[u8]) {
    out.extend_from_slice(key);
    out.push(old.len() as u8);
    out.extend_from_slice(old);
    out.push(new.len() as u8);
    out.extend_from_slice(new);
}

#[test]
fn a_merge_is_the_update_of_a_map() {
    let mut state = 0x1357_9bdf_0246_8aceu64;
    let mut model: Vec<Vec<u8>> = vec![Vec::new(); 48];
    let mut merged = vec![1u8, 2, 3];
    let mut round = 0;
    while round < 600 {
        let (old, _) = blob_of(&model);
        let mut run = vec![0x55u8; 5];
        let mut left = 0u32;
        let mut byte = 0;
        while byte < model.len() {
            if next(&mut state) % 5 == 0 {
                let new = if next(&mut state) % 3 == 0 { Vec::new() } else { some_value(&mut state) };
                push_change(&mut run, &slot(byte as u8), &model[byte], &new);
                model[byte] = new;
                left += 1;
            }
            byte += 1;
        }
        let end = run.len();
        run.extend_from_slice(&[9u8; 3]);
        let (want, count) = blob_of(&model);
        let mut changes = SlotIter { reader: Reader::new(&run, 5), left, failed: false };
        assert!(merge_blob(&old, &mut changes, &mut merged) == Some(count));
        assert!(merged == want && changes.left == 0 && !changes.failed && changes.reader.at() == end);
        let mut byte = 0;
        while byte < model.len() {
            let found = blob_search(&merged, &slot(byte as u8)).unwrap();
            assert!(found.unwrap_or(&[]) == model[byte].as_slice() && found.is_some() == (model[byte].len() > 0));
            byte += 1;
        }
        round += 1;
    }
}

#[test]
fn a_cut_blob_is_refused() {
    let mut blob = Vec::new();
    blob_push(&mut blob, &slot(1), &[7u8, 8]);
    let first = blob.len();
    blob_push(&mut blob, &slot(2), &[9u8; 32]);
    assert!(blob_entry(&blob, first) == Some((slot(2).as_slice(), [9u8; 32].as_slice(), blob.len())));
    let mut len = first + 1;
    while len < blob.len() {
        assert!(blob_entry(&blob[0..len], first).is_none() && blob_search(&blob[0..len], &slot(2)).is_none());
        assert!(blob_search(&blob[0..len], &slot(1)) == Some(Some([7u8, 8].as_slice())));
        let mut none = SlotIter { reader: Reader::new(&[], 0), left: 0, failed: false };
        assert!(merge_blob(&blob[0..len], &mut none, &mut Vec::new()).is_none());
        len += 1;
    }
    assert!(blob_entry(&blob, blob.len()).is_none() && blob_entry(&blob, usize::MAX).is_none() && blob_entry(&blob, usize::MAX - 32).is_none());
    blob[32] = 0;
    assert!(blob_entry(&blob, 0).is_none());
    blob[32] = 33;
    assert!(blob_entry(&blob, 0).is_none());
}

#[test]
fn a_cut_run_fails() {
    let mut run = Vec::new();
    push_change(&mut run, &slot(1), &[], &[5u8]);
    let whole = run.len();
    push_change(&mut run, &slot(2), &[4u8, 4], &[]);
    let mut len = whole;
    while len < run.len() {
        let mut changes = SlotIter { reader: Reader::new(&run[0..len], 0), left: 2, failed: false };
        assert!(changes.next() == Some((slot(1).as_slice(), [5u8].as_slice())) && changes.left == 1 && !changes.failed);
        assert!(changes.next().is_none() && changes.failed && changes.left == 0);
        len += 1;
    }
}

#[test]
fn a_reader_stops_at_the_end() {
    let bytes = [3u8, 1, 2, 3, 4, 0, 0, 0, 2, 9];
    let mut reader = Reader::new(&bytes, 0);
    assert!(reader.short() == Some([1u8, 2, 3].as_slice()) && reader.at() == 4);
    assert!(reader.u32() == Some(4) && !reader.done());
    assert!(reader.u32().is_none() && reader.at() == 8);
    assert!(reader.take(3).is_none() && reader.at() == 8 && reader.u8() == Some(2));
    assert!(reader.take(1) == Some([9u8].as_slice()) && reader.done() && reader.u8().is_none());
    assert!(reader.take(0) == Some([].as_slice()) && reader.take(usize::MAX).is_none());
    let mut beyond = Reader::new(&bytes, 11);
    assert!(beyond.take(0).is_none() && beyond.u8().is_none() && beyond.at() == 11 && !beyond.done());
}

struct Written {
    key: u8,
    flags: u8,
    old: Vec<u8>,
    new: Vec<u8>,
    slots: Vec<(u8, Vec<u8>, Vec<u8>)>,
}

fn push_section(out: &mut Vec<u8>, it: &Written) {
    out.extend_from_slice(&slot(it.key));
    out.push(it.flags);
    if it.flags & FLAG_OLD != 0 {
        push_short(out, &it.old);
    }
    if it.flags & FLAG_NEW != 0 {
        push_short(out, &it.new);
    }
    push_u32(out, it.slots.len() as u32);
    let mut at = 0;
    while at < it.slots.len() {
        push_change(out, &slot(it.slots[at].0), &it.slots[at].1, &it.slots[at].2);
        at += 1;
    }
}

fn some_sections(state: &mut u64) -> Vec<Written> {
    let mut out = Vec::new();
    let mut key = 0u8;
    while key < 6 {
        let word = next(state);
        let mut slots = Vec::new();
        let mut at = 0u8;
        while (at as u64) < word % 5 {
            let old = if next(state) % 3 == 0 { Vec::new() } else { some_value(state) };
            let new = if next(state) % 3 == 0 { Vec::new() } else { some_value(state) };
            slots.push((at * 9, old, new));
            at += 1;
        }
        out.push(Written { key: key * 40, flags: (word >> 32) as u8 & 7, old: vec![key; 3 + key as usize * 19], new: vec![9u8; 1 + key as usize], slots });
        key += 1;
    }
    out
}

fn record_of(codes: &[Vec<u8>], sections: &[Written], back: bool) -> Vec<u8> {
    let mut out = vec![0x77u8; 3];
    begin(&mut out, 0x0102_0304_0506_0708, &[0xa1u8; 32], &[0xb2u8; 32]);
    set_skipped(&mut out, 0x1234);
    let mut at = 0;
    while at < codes.len() {
        out.extend_from_slice(&[at as u8; 32]);
        push_u32(&mut out, codes[at].len() as u32);
        out.extend_from_slice(&codes[at]);
        at += 1;
    }
    at = 0;
    while at < sections.len() {
        let it = &sections[at];
        if back {
            let flags = it.flags & FLAG_ACCOUNT | (it.flags & FLAG_OLD) << 1 | (it.flags & FLAG_NEW) >> 1;
            let mut slots = Vec::new();
            let mut one = 0;
            while one < it.slots.len() {
                slots.push((it.slots[one].0, it.slots[one].2.clone(), it.slots[one].1.clone()));
                one += 1;
            }
            push_section(&mut out, &Written { key: it.key, flags, old: it.new.clone(), new: it.old.clone(), slots });
        } else {
            push_section(&mut out, it);
        }
        at += 1;
    }
    set_counts(&mut out, codes.len() as u32, sections.len() as u32);
    out
}

#[test]
fn a_finished_record_is_read_back() {
    let mut state = 0x0fed_cba9_8765_4321u64;
    let mut round = 0;
    while round < 12 {
        let sections = some_sections(&mut state);
        let mut record = record_of(&[vec![1u8; round], Vec::new()], &sections, false);
        let body_bytes = record[RECORD_HEADER..].to_vec();
        finish(&mut record, KIND_UNWIND, 0x1122_3344_5566_7788);
        assert!(record.len() % 8 == 0 && record.len() == padded_len(body_bytes.len()));
        assert!(record[0..4] == *b"CWAL" && record[4] == 2 && record[5..7] == [0x34u8, 0x12]);
        assert!(valid(&record) && header_body_len(&record) == Some(body_bytes.len()));
        assert!(whole(&record)[RECORD_HEADER..] == body_bytes && body(&record).at() == RECORD_HEADER + BODY_FIXED);
        assert!(kind(&record) == KIND_UNWIND && lsn(&record) == 0x1122_3344_5566_7788 && skipped(&record) == 0x1234);
        assert!(block(&record) == 0x0102_0304_0506_0708 && *hash(&record) == [0xa1u8; 32] && *parent(&record) == [0xb2u8; 32]);
        assert!(code_count(&record) == 2 && section_count(&record) == 6);
        let covered = RECORD_HEADER + body_bytes.len();
        let mut at = 0;
        while at < record.len() {
            record[at] ^= 1 << (at % 8);
            assert!(valid(&record) == (at >= covered));
            record[at] ^= 1 << (at % 8);
            at += 1;
        }
        assert!(!valid(&record[0..covered - 1]) && valid(&record[0..covered]));
        round += 1;
    }
}

#[test]
fn a_header_names_a_body_of_some_size() {
    let mut header = vec![0u8; RECORD_HEADER];
    put_u32(&mut header, 0, RECORD_MAGIC);
    header[4] = KIND_APPLY;
    let mut sizes = vec![(BODY_FIXED - 1, false), (BODY_FIXED, true), (MAX_BODY, true), (MAX_BODY + 1, false)];
    while let Some((size, fine)) = sizes.pop() {
        put_u32(&mut header, 8, size as u32);
        assert!(header_body_len(&header) == if fine { Some(size) } else { None });
    }
    put_u32(&mut header, 8, 80);
    assert!(header_body_len(&header[0..31]).is_none() && !valid(&header));
    header[4] = 3;
    assert!(header_body_len(&header).is_none());
}

#[test]
fn the_inverse_swaps_old_and_new() {
    let mut state = 0x2468_ace0_1357_9bdfu64;
    let mut round = 0;
    while round < 40 {
        let sections = some_sections(&mut state);
        let mut record = record_of(&[vec![5u8; round], vec![6u8; 3]], &sections, false);
        finish(&mut record, KIND_APPLY, 7);
        let mut back = vec![1u8, 2];
        assert!(invert(&record, &mut back) == Some(()));
        assert!(back == record_of(&[], &sections, true));
        finish(&mut back, KIND_UNWIND, 8);
        let mut again = Vec::new();
        assert!(invert(&back, &mut again) == Some(()) && again == record_of(&[], &sections, false));
        round += 1;
    }
}

#[test]
fn the_inverse_of_a_broken_body_is_none() {
    let mut state = 0x0bad_cafe_1234_5678u64;
    let mut sections = some_sections(&mut state);
    sections[0].flags = 7;
    sections[5].slots.push((200, vec![1u8], vec![2u8]));
    let record = record_of(&[vec![5u8; 20]], &sections, false);
    let mut out = Vec::new();
    let mut len = RECORD_HEADER + BODY_FIXED;
    while len <= record.len() + 1 {
        let mut cut = record.clone();
        cut.resize(record.len() + 9, 0);
        put_u32(&mut cut, 8, (len - RECORD_HEADER) as u32);
        assert!(invert(&cut, &mut out).is_some() == (len == record.len()));
        len += 1;
    }
    let mut short = record.clone();
    put_u32(&mut short, 8, 40);
    assert!(invert(&short, &mut out).is_none());
}

fn slot_of(steps: &[(u8, u64, &str)]) -> U256 {
    let mut slot = U256::ZERO;
    for &(step, number, text) in steps {
        slot = match step {
            0 => U256::from_u64(number),
            1 => U256::from_be_bytes(&keccak256(text.as_bytes())),
            2 => {
                let mut word = [0u8; 32];
                let mut i = 0;
                while i < 32 {
                    word[i] = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
                    i += 1;
                }
                U256::from_be_bytes(&word)
            }
            3 => slot.sub(U256::from_u64(1)),
            4 => U256::from_be_bytes(&keccak256(&slot.to_be_bytes())),
            5 => {
                let mut word = slot.to_be_bytes();
                word[31] = 0;
                U256::from_be_bytes(&word)
            }
            6 => slot.add(U256::from_u64(number)),
            7 => {
                let mut both = [0u8; 64];
                both[0..32].copy_from_slice(&U256::from_u64(number).to_be_bytes());
                both[32..64].copy_from_slice(&slot.to_be_bytes());
                U256::from_be_bytes(&keccak256(&both))
            }
            _ => panic!(),
        };
    }
    slot
}

#[test]
fn the_keys_of_the_table_follow_from_their_rules() {
    let mut seen = [false; KEY_COUNT];
    for &(code, steps) in RULES {
        assert!(keccak256(&slot_of(steps).to_be_bytes()) == KEYS[code as usize] && !seen[code as usize]);
        seen[code as usize] = true;
    }
    for &code in PLAIN {
        assert!(!seen[code as usize]);
        seen[code as usize] = true;
    }
    assert!(seen.iter().all(|it| *it) && RULES.len() == 131 && PLAIN.len() == 123);
    assert!(slot_of(RULES.iter().find(|it| it.1.len() == 1 && it.1[0] == (0, 0, "")).unwrap().1) == U256::ZERO);
    let zero = key_code(&keccak256(&[0u8; 32]));
    assert!(zero != CODE_PLAIN && RULES.iter().any(|it| it.0 == zero && it.1.len() == 1 && it.1[0] == (0, 0, "")));
    let proxy = U256::from_be_bytes(&keccak256(b"eip1967.proxy.implementation")).sub(U256::from_u64(1));
    assert!(key_code(&keccak256(&proxy.to_be_bytes())) != CODE_PLAIN);
}

#[test]
fn every_key_of_the_table_has_its_code_and_no_other_key_has_one() {
    let mut state = 0x0bad_cafe_1234_5678u64;
    let mut code = 0usize;
    while code < KEY_COUNT {
        assert!(code + 1 == KEY_COUNT || KEYS[code] < KEYS[code + 1]);
        assert!(key_code(&KEYS[code]) == code as u8 && code_key(code as u8) == Some(&KEYS[code]));
        let mut bit = 0usize;
        while bit < 256 {
            let mut near = KEYS[code];
            near[bit / 8] ^= 1 << (bit % 8);
            assert!(key_code(&near) == CODE_PLAIN);
            bit += 1;
        }
        code += 1;
    }
    assert!(code_key(KEY_COUNT as u8).is_none() && code_key(CODE_PLAIN).is_none());
    let mut round = 0;
    while round < 200_000 {
        let mut key = [0u8; 32];
        for chunk in key.chunks_mut(8) {
            chunk.copy_from_slice(&next(&mut state).to_le_bytes());
        }
        assert!(key_code(&key) == CODE_PLAIN);
        round += 1;
    }
}

fn some_key(state: &mut u64) -> [u8; 32] {
    let word = next(state);
    let mut key = KEYS[(word >> 8) as usize % KEY_COUNT];
    if word % 16 < 5 {
        key[(word >> 24) as usize % 32] ^= 1 << ((word >> 32) % 8);
    }
    if word % 16 == 5 {
        for chunk in key.chunks_mut(8) {
            chunk.copy_from_slice(&next(state).to_le_bytes());
        }
    }
    key
}

#[test]
fn a_coded_blob_answers_as_the_plain_one() {
    let mut state = 0x2468_ace0_1357_9bdfu64;
    let mut round = 0;
    while round < 2000 {
        let mut slots: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        let count = next(&mut state) % 65;
        while (slots.len() as u64) < count {
            let key = some_key(&mut state);
            if slots.iter().all(|it| it.0 != key) {
                slots.push((key, some_value(&mut state)));
            }
        }
        slots.sort();
        let mut plain = Vec::new();
        let mut coded = vec![0x77u8; 3];
        let mut direct = Vec::new();
        let mut coded_keys = 0usize;
        for (key, value) in slots.iter() {
            blob_push(&mut plain, key, value);
            coded_push(&mut direct, key, value);
            coded_keys += (key_code(key) != CODE_PLAIN) as usize;
        }
        assert!(pack(&plain, &mut coded) == Some(slots.len()) && coded[0..3] == [0x77u8; 3] && coded[3..] == direct[..]);
        assert!(direct.len() + 31 * coded_keys == plain.len() + slots.len() - coded_keys);
        let mut back = vec![0x66u8; 2];
        assert!(unpack(&direct, &mut back) == Some(slots.len()) && back[0..2] == [0x66u8; 2] && back[2..] == plain[..]);
        let mut at = 0usize;
        for (key, value) in slots.iter() {
            let (code, found_key, found, next_at) = coded_entry(&direct, at).unwrap();
            assert!(code == key_code(key) && found_key == key.as_slice() && found == value.as_slice());
            at = next_at;
        }
        assert!(at == direct.len() && coded_entry(&direct, at).is_none());
        let mut probe = 0;
        while probe < 200 {
            let key = if probe < slots.len() { slots[probe].0 } else { some_key(&mut state) };
            let found = coded_search(&direct, &key);
            assert!(found.is_some() && found == blob_search(&plain, &key));
            assert!(probe >= slots.len() || found == Some(Some(slots[probe].1.as_slice())));
            probe += 1;
        }
        round += 1;
    }
}

#[test]
fn a_coded_slot_is_laid_out_as_documented() {
    let zero = keccak256(&[0u8; 32]);
    let other = [0x80u8; 32];
    let mut blob = Vec::new();
    coded_push(&mut blob, &zero, &[7u8, 8]);
    coded_push(&mut blob, &other, &[9u8]);
    let mut expected = vec![key_code(&zero), 2, 7, 8, 0xff];
    expected.extend_from_slice(&other);
    expected.extend_from_slice(&[1u8, 9]);
    assert!(key_code(&zero) < 254 && KEYS[key_code(&zero) as usize] == zero && blob == expected);
}

#[test]
fn a_broken_coded_blob_is_refused() {
    let mut blob = Vec::new();
    coded_push(&mut blob, &KEYS[3], &[7u8, 8]);
    let first = blob.len();
    let mut far = KEYS[200];
    far[31] ^= 1;
    coded_push(&mut blob, &far, &[9u8; 32]);
    coded_push(&mut blob, &KEYS[253], &[1u8]);
    let whole = blob.len();
    let mut len = 1;
    while len < whole {
        let cut = &blob[0..len];
        let fine = len == first || len == whole - 3;
        assert!(unpack(cut, &mut Vec::new()).is_some() == fine);
        assert!(coded_search(cut, &KEYS[253]).is_some() == fine);
        assert!(len < first || coded_search(cut, &KEYS[3]) == Some(Some([7u8, 8].as_slice())));
        len += 1;
    }
    assert!(coded_entry(&blob, usize::MAX).is_none() && coded_entry(&blob, whole).is_none());
    let mut bad = blob.clone();
    bad[0] = 0xfe;
    assert!(coded_entry(&bad, 0).is_none() && unpack(&bad, &mut Vec::new()).is_none() && coded_search(&bad, &far).is_none());
    bad[0] = 3;
    bad[1] = 0;
    assert!(coded_entry(&bad, 0).is_none());
    bad[1] = 33;
    assert!(coded_entry(&bad, 0).is_none());
    let mut long = vec![CODE_PLAIN];
    long.extend_from_slice(&KEYS[9]);
    long.extend_from_slice(&[1u8, 5]);
    assert!(coded_entry(&long, 0).is_some() && unpack(&long, &mut Vec::new()).is_none());
}

#[test]
fn oversized_inline_and_wrapping_page_are_refused() {
    use crate::codec::{AccountValue, ENTRY_MAX, Locator, encode_entry};
    use crate::segment::Segment;

    let mut bytes = [0u8; ENTRY_MAX];
    assert!(encode_entry(&AccountValue::empty(), &Locator::inline(), &[1u8; ENTRY_MAX], &mut bytes).is_none());
    let segment = Segment::new(u64::MAX, 1, page::leaf::KIND_SLOT);
    assert!(segment.home(&[255u8; 32]).is_none());
}

#[test]
fn inconsistent_change_indices_are_rejected() {
    let mut changes = crate::changes::ChangeSet::new();
    changes.delete_account(&[0; 20]);
    changes.accounts.clear();
    assert!(changes.seal().is_none());
    changes.clear();
    changes.add_code(&[3; 32], &[1, 2]);
    changes.codes[0].len = usize::MAX;
    assert!(changes.encode(&mut Vec::new()).is_none());
}

#[test]
fn short_journals_do_not_reach_the_section_reader() {
    let mut changes = crate::changes::ChangeSet::new();
    let mut bytes = Vec::new();
    crate::frame::begin(&mut bytes, 1, &[1; 32], &[2; 32]);
    crate::frame::finish(&mut bytes, crate::frame::KIND_UNWIND, 1);
    for end in 0..bytes.len() {
        assert!(crate::journal::collect(&bytes[..end], &mut changes).is_none());
        assert!(crate::journal::olds(&bytes[..end], |_, _, _| {}).is_none());
    }
    assert!(crate::journal::collect(&bytes, &mut changes).is_some());
}

#[test]
fn allocator_rejects_bad_orders_overflow_and_truncated_extents() {
    use crate::alloc::Allocator;
    let mut alloc = Allocator::new();
    assert!(alloc.alloc(41).is_none());
    alloc.next_page = u64::MAX;
    assert!(alloc.alloc(0).is_none());
    alloc.next_page = 9;
    assert!(alloc.free(2, 3).is_none());
    alloc.free(1, 3).unwrap();
    assert!(alloc.freeze());
    let mut bytes = Vec::new();
    alloc.encode(&mut bytes).unwrap();
    let mut restored = Allocator::decode(&bytes).unwrap();
    restored.release_all().unwrap();
    assert_eq!(restored.alloc(3), Some(1));
    bytes[0] = 8;
    assert!(Allocator::decode(&bytes).is_none());
    bytes[0] = 9;
    bytes.pop();
    assert!(Allocator::decode(&bytes).is_none());
}

#[test]
fn checksummed_index_cannot_wrap_its_file_size() {
    use crate::cidx::{HEADER, decode_header, encode_header};
    let head = encode_header(0, 0, 1u64 << 60, 0);
    assert!(decode_header(&head, HEADER as u64).is_none());
    let head = encode_header(0, 0, 1024, u64::MAX);
    assert!(decode_header(&head, HEADER as u64 + 16384).is_none());
}

#[test]
fn code_entry_refuses_wrapping_and_truncated_payloads() {
    let hash = [7; 32];
    let mut bytes = Vec::new();
    crate::code::encode(&hash, &[1, 2, 3], &mut bytes).unwrap();
    let end = bytes.len() as u64;
    assert_eq!(crate::code::accept(&hash, 0, end, &bytes), Some([1, 2, 3].as_slice()));
    assert!(crate::code::accept(&hash, 0, end, &bytes[..50]).is_none());
    assert!(crate::code::entry(&bytes, u64::MAX - 7, u64::MAX).is_none());
}

#[test]
fn a_short_key_or_missing_filter_data_cannot_rule_out_a_slot() {
    use crate::sieve::{Ticket, contains, decode, image_entry, image_header};
    assert!(Ticket::suffix(&[0; 23]).is_none());
    assert!(contains(&[], Ticket::of(&[0; 32])));
    let index = image_entry(&[1; 32], 1 << 40, 0, 0);
    let header = image_header(1, &[2; 32], &index);
    assert!(decode(&header, &index, 120).is_none());
}

#[test]
fn checkpoint_does_not_accept_an_extent_that_wraps() {
    use crate::alloc::Allocator;
    use crate::manifest::{BlockInfo, decode, encode};
    use crate::segment::Segment;
    let head = BlockInfo { number: 7, hash: [1; 32], parent_hash: [2; 32] };
    let accounts = Segment::new(1, 1, page::leaf::KIND_ACCOUNT);
    let small = Segment::new(3, 0, page::leaf::KIND_SMALL);
    let mut alloc = Allocator::new();
    alloc.next_page = 4;
    let mut bytes = Vec::new();
    encode(&mut bytes, 1, 2, &head, (&accounts, 0), (&small, 0), 0, 1, &alloc).unwrap();
    assert_eq!(decode(&bytes, 1, 2).unwrap().head, head);
    bytes[96..104].fill(255);
    assert!(decode(&bytes, 1, 2).is_none());
}

#[test]
fn frontier_shape_count_cannot_wrap_around_the_header() {
    let mut meta = [0u8; 16];
    meta[8..].copy_from_slice(&(1u64 << 60).to_le_bytes());
    assert!(crate::snapshot::metadata(&meta, 4096).is_none());
}

#[test]
fn short_pages_cannot_supply_a_key_or_word() {
    let mut page = [0u8; 42];
    page[2] = 1;
    page[40] = 40;
    assert!(crate::entries::whole_key(&page, 0, 0).is_none());
    assert!(crate::entries::word_at(&page, 0).is_none());
}

#[test]
fn failed_grow_and_change_codecs_do_not_leave_partial_state() {
    use crate::alloc::Allocator;
    use crate::changes::ChangeSet;
    use crate::cidx::table_bytes;
    use crate::codec::AccountValue;
    use crate::segment::{LARGEST, Segment, grow};

    let mut alloc = Allocator::new();
    alloc.next_page = u64::MAX;
    let mut segment = Segment::new(1, 0, page::leaf::KIND_SLOT);
    let before = segment;
    assert!(grow(&mut segment, &mut alloc, 4, 3).is_none());
    assert_eq!(segment, before);
    assert!(grow(&mut segment, &mut alloc, LARGEST + 1, 3).is_none());
    assert_eq!(segment, before);

    let mut alloc = Allocator::new();
    let a = alloc.alloc(0).unwrap();
    let b = alloc.alloc(0).unwrap();
    alloc.free(a, 0).unwrap();
    assert!(alloc.freeze());
    alloc.free(b, 0).unwrap();
    assert!(alloc.freeze());
    assert!(!alloc.freeze());
    assert!(alloc.unfreeze());
    assert!(alloc.leaving().is_empty());
    assert!(alloc.freeze());
    assert_eq!(alloc.leaving(), &[(a, 0)]);

    let mut changes = ChangeSet::new();
    changes.set_account(&[1u8; 20], &AccountValue::empty());
    changes.set_slot(&[1u8; 20], &[2u8; 32], U256::from_u64(9));
    let mut encoded = Vec::new();
    changes.encode(&mut encoded).unwrap();
    let mut decoded = ChangeSet::new();
    assert!(decoded.decode(&encoded[..encoded.len() - 5]).is_none());
    assert!(decoded.is_empty());

    changes.add_code(&[3u8; 32], &[1, 2]);
    changes.codes[0].len = usize::MAX;
    let mut out = vec![0xaa, 0xbb];
    assert!(changes.encode(&mut out).is_none());
    assert_eq!(out, vec![0xaa, 0xbb]);

    assert!(table_bytes(&[(0, 48)]).is_none());
}

#[test]
fn frontier_frame_rejects_a_tear_and_patches_only_the_named_words() {
    let mut baseline = [0x5a; 4096];
    let mut fresh = baseline;
    fresh[..32].fill(1);
    fresh[2016..2080].fill(2);
    fresh[4064..].fill(3);
    let mask = (1u128 << 127) | (1u128 << 64) | (1u128 << 63) | 1;
    let mut data = Vec::new();
    crate::frontier::encode(&mut data, 42, mask, &fresh);
    let mut head = [0u8; crate::frontier::FRAME_HEADER];
    crate::frontier::seal(&mut head, &data);
    for len in 0..data.len() {
        assert!(crate::frontier::patch(&data[..len]).is_none());
        assert!(!crate::frontier::sealed(&head, &data[..len]));
    }
    let (id, places, patch, rest) = crate::frontier::patch(&data).unwrap();
    assert_eq!(id, 42);
    assert!(rest.is_empty());
    crate::frontier::apply(&mut baseline, places, patch).unwrap();
    assert_eq!(baseline, fresh);
    data[33] ^= 0x80;
    assert!(!crate::frontier::sealed(&head, &data));
}

#[test]
fn sieve_saved_index_binds_the_head_and_every_note() {
    let mut body = crate::sieve::saved_entry(&[4; 32], 37, 91, 16, 1).to_vec();
    crate::number::push_u64(&mut body, 32);
    crate::number::push_u32(&mut body, 53);
    let head = crate::sieve::saved_header(46, &[5; 32], &body);
    assert_eq!(crate::sieve::saved_image(&head, &body), Some((46, [5; 32])));
    for at in 0..body.len() {
        body[at] ^= 1;
        assert!(crate::sieve::saved_image(&head, &body).is_none());
        body[at] ^= 1;
        assert!(crate::sieve::read_saved(&body[..at]).is_none());
    }
    let entry = crate::sieve::read_saved(&body).unwrap();
    assert_eq!(entry.account, [4; 32]);
    assert!(entry.rest.is_empty());
    assert_eq!(crate::sieve::saved_bit(entry.notes.first_chunk::<{crate::sieve::SAVED_BIT}>().unwrap()), (32, 53));
}

#[test]
fn frontier_layout_checks_depth_and_bounds() {
    use crate::layout::{FANOUT, FANOUT_BYTES, MAX_DEPTH, PAGE, REF_SIZE, build, bytes_for, page_of, page_range};

    assert!(build(MAX_DEPTH + 1, 0).is_none());
    assert!(bytes_for(MAX_DEPTH + 1).is_none());
    let shape = build(3, 128).unwrap();
    assert_eq!(shape.depth, 3);
    assert_eq!(shape.base, 128);
    assert!(shape.end > 128);
    assert!(shape.ref_offset(3, 4095).is_some_and(|at| at + REF_SIZE <= shape.end));
    assert!(shape.ref_offset(3, 4096).is_none());
    assert!(shape.ref_offset(4, 0).is_none());
    assert!(shape.tag_offset(3, 4095).is_some_and(|at| at < shape.end));
    assert!(shape.tag_offset(3, 4096).is_none());
    assert!(shape.children_offsets(2, 255).is_some_and(|(t, r)| t + FANOUT <= shape.end && r + FANOUT_BYTES <= shape.end));
    assert!(shape.children_offsets(3, 0).is_none());
    assert!(shape.dirty_word(3, 4095).is_some_and(|(at, bit)| at + 8 <= shape.end && bit == 1u64 << 63));
    assert!(shape.dirty_word(3, 4096).is_none());
    assert!(shape.dirty_words(3).is_some_and(|(base, words)| words == 64 && base + words * 8 <= shape.end));
    assert!(shape.dirty_words(4).is_none());
    assert_eq!(page_of(PAGE * 2 + 5, PAGE * 3), Some(2));
    assert!(page_of(PAGE * 3, PAGE * 3).is_none());
    assert_eq!(page_range(1, 2, PAGE * 2), Some((PAGE, PAGE * 2)));
    assert!(page_range(2, 2, PAGE * 2).is_none());
}
