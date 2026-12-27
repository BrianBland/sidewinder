use crate::codec::{checksum, get_u64, put_u64};

pub const INDEX_MAGIC: u64 = 0x3158_4449_4c49_4f43;
pub const HEADER: usize = 64;
pub const ENTRY: usize = 16;
pub const MIN_SLOTS: u64 = 1024;

#[inline]
pub fn tag_of(hash: &[u8; 32]) -> u64 {
    let tag = get_u64(hash.as_slice(), 0);
    if tag == 0 { 1 } else { tag }
}

pub fn encode_header(first: u64, covered: u64, slots: u64, count: u64) -> [u8; HEADER] {
    let mut head = [0u8; HEADER];
    put_u64(head.as_mut_slice(), 0, INDEX_MAGIC);
    put_u64(head.as_mut_slice(), 8, first);
    put_u64(head.as_mut_slice(), 16, covered);
    put_u64(head.as_mut_slice(), 24, slots);
    put_u64(head.as_mut_slice(), 32, count);
    let sum = checksum(&head[0..40]);
    put_u64(head.as_mut_slice(), 40, sum);
    head
}

pub fn decode_header(head: &[u8], size: u64) -> Option<(u64, u64, u64, u64)> {
    if head.len() != HEADER || get_u64(head, 0) != INDEX_MAGIC || get_u64(head, 40) != checksum(&head[0..40]) {
        return None;
    }
    let slots = get_u64(head, 24);
    let count = get_u64(head, 32);
    if slots < MIN_SLOTS || slots & (slots - 1) != 0 || count >= slots / 2 || position(slots)? != size {
        return None;
    }
    Some((get_u64(head, 8), get_u64(head, 16), slots, count))
}

#[inline]
pub fn position(slot: u64) -> Option<u64> {
    slot.checked_mul(ENTRY as u64)?.checked_add(HEADER as u64)
}

#[inline]
pub fn pair(bytes: &[u8], index: usize) -> Option<(u64, u64)> {
    let bytes = bytes.get(index.checked_mul(ENTRY)?..)?.first_chunk::<ENTRY>()?;
    Some((get_u64(bytes, 0), get_u64(bytes, 8)))
}

#[inline]
pub fn encode_pair(tag: u64, offset: u64) -> [u8; ENTRY] {
    let mut bytes = [0u8; ENTRY];
    put_u64(&mut bytes, 0, tag);
    put_u64(&mut bytes, 8, offset);
    bytes
}

pub fn table_bytes(table: &[(u64, u64)]) -> Option<(u64, Vec<u8>)> {
    let mut slots = MIN_SLOTS as usize;
    let needed = table.len().checked_mul(2)?.checked_add(2)?;
    while slots < needed {
        slots = slots.checked_mul(2)?;
    }
    let len = slots.checked_mul(ENTRY)?;
    if len > isize::MAX as usize {
        return None;
    }
    let mut bytes = vec![0u8; len];
    let mask = slots.checked_sub(1)?;
    for &(tag, offset) in table.iter() {
        if tag == 0 {
            return None;
        }
        let mut slot = tag as usize & mask;
        while pair(bytes.as_slice(), slot)?.0 != 0 {
            slot = slot.wrapping_add(1) & mask;
        }
        let entry = bytes.get_mut(slot.checked_mul(ENTRY)?..)?.first_chunk_mut::<ENTRY>()?;
        *entry = encode_pair(tag, offset);
    }
    Some((slots as u64, bytes))
}
