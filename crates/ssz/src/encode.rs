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

pub fn put_variable_list<E>(out: &mut Vec<u8>, count: usize, mut write: impl FnMut(usize, &mut Vec<u8>) -> Result<(), E>) -> Result<(), E> {
    let table = out.len();
    out.resize(table + count * OFFSET_BYTES, 0);
    let mut index: usize = 0;
    while index < count {
        let at = ((out.len() - table) as u32).to_le_bytes();
        out[table + index * OFFSET_BYTES..table + (index + 1) * OFFSET_BYTES].copy_from_slice(&at);
        write(index, out)?;
        index += 1;
    }
    Ok(())
}
