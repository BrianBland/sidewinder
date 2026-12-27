use crate::codec::{AccountValue, Locator, get_u64, key32, put_u64, wide_sum};
use u256::U256;

const IMAGE_MAGIC: u64 = 0x3245_554c_4156_4c43;
pub const IMAGE_FIXED: usize = 80;
pub const ACCOUNT_RECORD: usize = 192;
pub const SLOT_RECORD: usize = 84;
const HAS_VALUE: u8 = 1;
const HAS_LOCATOR: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HotAccount {
    pub key: [u8; 32],
    pub value: Option<AccountValue>,
    pub locator: Option<Locator>,
}

pub fn encode_account_record(address: &[u8; 20], account: &HotAccount, out: &mut [u8]) -> Option<()> {
    let out = out.first_chunk_mut::<ACCOUNT_RECORD>()?;
    out[52] = 0;
    out[0..20].copy_from_slice(address.as_slice());
    out[20..52].copy_from_slice(account.key.as_slice());
    if let Some(value) = &account.value {
        out[52] |= HAS_VALUE;
        put_u64(out, 56, value.nonce);
        out[64..96].copy_from_slice(value.balance.to_be_bytes().as_slice());
        out[96..128].copy_from_slice(value.code_hash.as_slice());
        out[128..160].copy_from_slice(value.storage_root.as_slice());
    }
    if let Some(locator) = &account.locator {
        out[52] |= HAS_LOCATOR;
        out[53] = locator.kind;
        out[54] = locator.size;
        out[55] = locator.room;
        put_u64(out, 160, locator.base);
        put_u64(out, 168, locator.bytes);
        put_u64(out, 176, locator.front);
        put_u64(out, 184, locator.from_base | (locator.from_size as u64) << 48 | (locator.from_room as u64) << 56);
    }
    Some(())
}

pub fn decode_account_record(bytes: &[u8]) -> Option<([u8; 20], HotAccount)> {
    let bytes = bytes.first_chunk::<ACCOUNT_RECORD>()?;
    let value = AccountValue {
        nonce: get_u64(bytes, 56),
        balance: U256::from_be_bytes(&key32(&bytes[64..96])),
        code_hash: key32(&bytes[96..128]),
        storage_root: key32(&bytes[128..160]),
    };
    let from = get_u64(bytes, 184);
    let locator = Locator {
        kind: bytes[53],
        size: bytes[54],
        room: bytes[55],
        from_size: (from >> 48) as u8,
        from_room: (from >> 56) as u8,
        base: get_u64(bytes, 160),
        bytes: get_u64(bytes, 168),
        front: get_u64(bytes, 176),
        from_base: from & 0xffff_ffff_ffff,
    };
    let account = HotAccount {
        key: key32(&bytes[20..52]),
        value: if bytes[52] & HAS_VALUE != 0 { Some(value) } else { None },
        locator: if bytes[52] & HAS_LOCATOR != 0 { Some(locator) } else { None },
    };
    Some((*bytes.first_chunk::<20>()?, account))
}

pub fn encode_slot_record(key: &([u8; 20], [u8; 32]), value: &U256, out: &mut [u8]) -> Option<()> {
    let out = out.first_chunk_mut::<SLOT_RECORD>()?;
    out[0..20].copy_from_slice(key.0.as_slice());
    out[20..52].copy_from_slice(key.1.as_slice());
    out[52..84].copy_from_slice(value.to_be_bytes().as_slice());
    Some(())
}

pub fn decode_slot_record(bytes: &[u8]) -> Option<([u8; 20], [u8; 32], U256)> {
    let bytes = bytes.first_chunk::<SLOT_RECORD>()?;
    Some((*bytes.first_chunk::<20>()?, key32(&bytes[20..52]), U256::from_be_bytes(&key32(&bytes[52..84]))))
}

pub fn header(lsn: u64, head: &[u8; 32], accounts: u64, slots: u64) -> [u8; IMAGE_FIXED] {
    let mut fixed = [0u8; IMAGE_FIXED];
    put_u64(&mut fixed, 0, IMAGE_MAGIC);
    put_u64(&mut fixed, 8, lsn);
    fixed[16..48].copy_from_slice(head.as_slice());
    put_u64(&mut fixed, 48, accounts);
    put_u64(&mut fixed, 56, slots);
    let sum = wide_sum(&fixed[0..64]);
    put_u64(&mut fixed, 64, sum);
    fixed
}

pub fn counts(fixed: &[u8; IMAGE_FIXED], lsn: u64, head: &[u8; 32]) -> Option<(u64, u64)> {
    if get_u64(fixed, 0) != IMAGE_MAGIC || wide_sum(&fixed[0..64]) != get_u64(fixed, 64) || get_u64(fixed, 8) != lsn || fixed[16..48] != head[0..32] {
        return None;
    }
    Some((get_u64(fixed, 48), get_u64(fixed, 56)))
}

pub fn intact(chunk: &[u8], offset: u64) -> bool {
    if chunk.len() < 8 {
        return false;
    }
    let end = chunk.len() - 8;
    wide_sum(&chunk[..end]) ^ offset == get_u64(chunk, end)
}
