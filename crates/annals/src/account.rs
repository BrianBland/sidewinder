use record::account::{decode_account, encode_account, AccountValue, Locator, ACCOUNT_MAX, EMPTY_STORAGE_ROOT};
use seglog::bytes::{push_count, Reader};
use u256::U256;

fn encoded(account: &AccountValue) -> Vec<u8> {
    let mut out = [0u8; ACCOUNT_MAX];
    let len = encode_account(account, &Locator::none(), &mut out);
    out.get(..len).unwrap_or(&[]).to_vec()
}

pub fn bare(value: &[u8]) -> Option<Vec<u8>> {
    let (account, _) = decode_account(value)?;
    Some(encoded(&AccountValue { storage_root: EMPTY_STORAGE_ROOT, ..account }))
}

pub fn change(before: &[u8], now: &[u8]) -> Option<Vec<u8>> {
    let ((before, _), (now, _)) = (decode_account(before)?, decode_account(now)?);
    if before.code_hash != now.code_hash {
        return None;
    }
    let (more, less) = now.balance.overflowing_sub(before.balance);
    let mut out = Vec::new();
    push_count(&mut out, now.nonce.checked_sub(before.nonce)?.checked_mul(2)?.saturating_add(less as u64));
    let moved = more.negated_if(less).to_be_bytes();
    let zeros = moved.iter().take_while(|byte| **byte == 0).count();
    out.extend_from_slice(moved.get(zeros..).unwrap_or(&[]));
    Some(out)
}

pub fn changed(before: &[u8], change: &[u8]) -> Option<Vec<u8>> {
    let (before, _) = decode_account(before)?;
    let mut reader = Reader::new(change);
    let step = reader.count()?;
    let moved = U256::from_be_slice(reader.take(reader.left())?).negated_if(step % 2 == 1);
    Some(encoded(&AccountValue { nonce: before.nonce.checked_add(step / 2)?, balance: before.balance.add(moved), ..before }))
}
