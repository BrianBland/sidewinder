use crate::decode::Error;
use crate::decode::OFFSET_BYTES;

pub fn put_uint64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(value.to_le_bytes().as_slice());
}

pub fn put_offset(out: &mut Vec<u8>, value: usize) -> Result<(), Error> {
    if value > 0xffff_ffff {
        return Err(Error::TooLong);
    }
    out.extend_from_slice((value as u32).to_le_bytes().as_slice());
    Ok(())
}

pub fn put_uint256_be(out: &mut Vec<u8>, big_endian: &[u8; 32]) {
    let mut index: usize = 0;
    while index < 32 {
        out.push(big_endian[31 - index]);
        index += 1;
    }
}

pub fn put_variable_list(out: &mut Vec<u8>, items: &[&[u8]]) -> Result<(), Error> {
    let mut at = items.len() * OFFSET_BYTES;
    let mut index: usize = 0;
    while index < items.len() {
        put_offset(out, at)?;
        at += items[index].len();
        index += 1;
    }
    if at > 0xffff_ffff {
        return Err(Error::TooLong);
    }
    index = 0;
    while index < items.len() {
        out.extend_from_slice(items[index]);
        index += 1;
    }
    Ok(())
}
