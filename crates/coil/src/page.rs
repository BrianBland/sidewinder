use crate::codec::{get_u16, key32};
use u256::U256;

pub use ::page::leaf::*;

pub fn whole_key(page: &[u8], index: usize, head: u64) -> [u8; 32] {
    let skipped = 8 * skip(page) as u32;
    let end = entry_start(page, index) + 32 - skip(page);
    let mut key = key32(&page[end - 32..end]);
    if let Some(first) = key.first_chunk_mut::<8>() {
        let tail = u64::MAX >> skipped;
        *first = (head & !tail | u64::from_be_bytes(*first) & tail).to_be_bytes();
    }
    key
}

const fn low_bytes() -> [[u64; 4]; 33] {
    let mut masks = [[0u64; 4]; 33];
    let mut count = 0usize;
    while count < 33 {
        let mut limb = 0usize;
        while limb < 4 {
            let bytes = if count > 8 * limb { count - 8 * limb } else { 0 };
            masks[count][limb] = if bytes >= 8 { u64::MAX } else { (1 << (8 * bytes)) - 1 };
            limb += 1;
        }
        count += 1;
    }
    masks
}

const LOW_BYTES: [[u64; 4]; 33] = low_bytes();

pub fn word_at(page: &[u8], index: usize) -> Option<U256> {
    let at = entry_start(page, index) + 32 - skip(page);
    let len = get_u16(page, at) as usize;
    let end = at + 2 + len;
    let masks = LOW_BYTES.get(len)?;
    if len > 0 && page[at + 2] == 0 {
        return None;
    }
    let U256(limbs) = U256::from_be_bytes(&key32(&page[end - 32..end]));
    Some(U256([limbs[0] & masks[0], limbs[1] & masks[1], limbs[2] & masks[2], limbs[3] & masks[3]]))
}
