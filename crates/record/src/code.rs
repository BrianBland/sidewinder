use crate::codec::{checksum, get_u32, get_u64, key32, put_u32, put_u64};

pub const ENTRY_HEADER: usize = 48;
pub const MAX_CODE: usize = 1 << 24;

#[inline]
pub fn entry(header: &[u8], offset: u64, end: u64) -> Option<([u8; 32], u32, u64)> {
    if header.len() < ENTRY_HEADER {
        return None;
    }
    let len = get_u32(header, 32);
    if len as usize > MAX_CODE || get_u64(header, 40) != checksum(&header[0..36]) {
        return None;
    }
    let next = offset.checked_add(((ENTRY_HEADER + len as usize + 7) & !7) as u64)?;
    if next > end {
        return None;
    }
    Some((key32(header), len, next))
}

#[inline]
pub fn accept<'a>(hash: &[u8; 32], offset: u64, end: u64, landed: &'a [u8]) -> Option<&'a [u8]> {
    let (key, len, _) = entry(landed, offset, end)?;
    if key != *hash {
        return None;
    }
    landed.get(ENTRY_HEADER..)?.get(..len as usize)
}

pub fn encode(hash: &[u8; 32], code: &[u8], out: &mut Vec<u8>) -> Option<()> {
    if code.len() > MAX_CODE {
        return None;
    }
    let mut header = [0u8; ENTRY_HEADER];
    header[..32].copy_from_slice(hash);
    put_u32(&mut header, 32, code.len() as u32);
    let sum = checksum(&header[0..36]);
    put_u64(&mut header, 40, sum);
    out.clear();
    out.extend_from_slice(&header);
    out.extend_from_slice(code);
    out.resize((ENTRY_HEADER + code.len() + 7) & !7, 0);
    Some(())
}
