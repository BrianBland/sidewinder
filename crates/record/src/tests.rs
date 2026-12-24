use crate::account::{
    ACCOUNT_MAX, AccountValue, EMPTY_CODE_HASH, EMPTY_STORAGE_ROOT, LOCATOR_EXTENT, LOCATOR_NONE, LOCATOR_SMALL, Locator, decode_account,
    encode_account,
};
use crate::blob::{SlotIter, blob_entry, blob_push, blob_search, merge_blob};
use crate::number::{append, get_u32, push_u32, push_u64, put_u32};
use crate::read::Reader;
use crate::word::{decode_word, encode_word};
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
    assert!(decode_account(&[0x0cu8, 0]).is_none());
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
        let mut locator = Locator { kind: (next(&mut state) % 3) as u8, bits: 0, base: 0, count: 0 };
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
