use crate::codec::{checksum, get_u32, get_u64, push_u32, put_u64};

pub const PATCH_BYTES: usize = 32;
pub const PATCH_HEADER: usize = 20;
pub const FRAME_HEADER: usize = 16;

pub fn encode(out: &mut Vec<u8>, page: u32, mut mask: u128, bytes: &[u8; 4096]) {
    push_u32(out, page);
    out.extend_from_slice(&mask.to_le_bytes());
    while mask != 0 {
        let at = (mask.trailing_zeros() as usize) * PATCH_BYTES;
        let Some(part) = bytes.get(at..).and_then(|part| part.first_chunk::<PATCH_BYTES>()) else { return };
        out.extend_from_slice(part);
        mask &= mask.wrapping_sub(1);
    }
}

pub fn patch(bytes: &[u8]) -> Option<(u32, u128, &[u8], &[u8])> {
    let head = bytes.first_chunk::<PATCH_HEADER>()?;
    let mask = u128::from_le_bytes(*head.get(4..)?.first_chunk::<16>()?);
    let size = mask.count_ones() as usize * PATCH_BYTES;
    let body = bytes.get(PATCH_HEADER..)?.get(..size)?;
    let rest = bytes.get(PATCH_HEADER + size..)?;
    Some((get_u32(head, 0), mask, body, rest))
}

pub fn apply(page: &mut [u8; 4096], mut mask: u128, mut bytes: &[u8]) -> Option<()> {
    while mask != 0 {
        let at = (mask.trailing_zeros() as usize) * PATCH_BYTES;
        let fresh = bytes.first_chunk::<PATCH_BYTES>()?;
        let slot = page.get_mut(at..)?.first_chunk_mut::<PATCH_BYTES>()?;
        *slot = *fresh;
        bytes = bytes.get(PATCH_BYTES..)?;
        mask &= mask.wrapping_sub(1);
    }
    bytes.is_empty().then_some(())
}

pub fn frame_len(head: &[u8; FRAME_HEADER]) -> u64 {
    get_u64(head, 0)
}

pub fn seal(head: &mut [u8; FRAME_HEADER], data: &[u8]) {
    put_u64(head, 0, data.len() as u64);
    put_u64(head, 8, checksum(data));
}

pub fn sealed(head: &[u8; FRAME_HEADER], data: &[u8]) -> bool {
    frame_len(head) == data.len() as u64 && get_u64(head, 8) == checksum(data)
}
