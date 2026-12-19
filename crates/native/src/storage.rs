use evm::{Address, Database};
use u256::U256;

use crate::abi::{address_word, u64_word, Word};
use crate::ctx::{Ctx, Fail, Res, PANIC_ENUM_CONVERSION, PANIC_UNDER_OVERFLOW};

pub fn root_slot(root: &[u64; 4], offset: u64) -> U256 {
    U256([root[0] + offset, root[1], root[2], root[3]])
}

pub fn map_slot_word(key: &Word, base: U256) -> U256 {
    let mut buf = [0u8; 64];
    let base_bytes = base.to_be_bytes();
    let mut index: usize = 0;
    while index < 32 {
        buf[index] = key[index];
        buf[32 + index] = base_bytes[index];
        index += 1;
    }
    U256::from_be_bytes(&keccak::keccak256_64(&buf))
}

pub fn map_slot_address(key: &Address, base: U256) -> U256 {
    map_slot_word(&address_word(key), base)
}

pub fn map_slot_u64(key: u64, base: U256) -> U256 {
    map_slot_word(&u64_word(key), base)
}

pub fn map_slot_bytes(key: &[u8], base: U256) -> U256 {
    let mut buf: Vec<u8> = Vec::with_capacity(key.len() + 32);
    buf.extend_from_slice(key);
    buf.extend_from_slice(&base.to_be_bytes());
    U256::from_be_bytes(&keccak::keccak256(buf.as_slice()))
}

pub fn data_slot(base: U256) -> U256 {
    U256::from_be_bytes(&keccak::keccak256_32(&base.to_be_bytes()))
}

fn slot_plus(base: U256, offset: usize) -> Res<U256> {
    let (sum, overflow) = base.overflowing_add(U256::from_u64(offset as u64));
    if overflow {
        return Err(Fail::Fatal);
    }
    Ok(sum)
}

pub fn word_to_bool(word: U256) -> Res<bool> {
    if word.is_zero() {
        return Ok(false);
    }
    if word == U256::ONE {
        return Ok(true);
    }
    Err(Fail::Panic(PANIC_ENUM_CONVERSION))
}

pub fn word_to_u64(word: U256) -> Res<u64> {
    if !word.fits_u64() {
        return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
    }
    Ok(word.low_u64())
}

pub fn word_to_u8(word: U256) -> Res<u8> {
    if !word.fits_u64() || word.low_u64() > 255 {
        return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
    }
    Ok(word.low_u64() as u8)
}

pub fn word_to_address(word: U256) -> Address {
    let bytes = word.to_be_bytes();
    let mut out = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        out[index] = bytes[12 + index];
        index += 1;
    }
    out
}

pub fn address_to_word(address: &Address) -> U256 {
    U256::from_be_bytes(&address_word(address))
}

pub fn extract_u64(word: U256, offset_bytes: u32) -> u64 {
    word.shr_bits(offset_bytes * 8).low_u64()
}

pub fn extract_u128(word: U256, offset_bytes: u32) -> u128 {
    word.shr_bits(offset_bytes * 8).low_u128()
}

pub fn insert_bits(word: U256, value: U256, offset_bytes: u32, size_bytes: u32) -> U256 {
    let mask = U256::ONE.shl_bits(size_bytes * 8).sub(U256::ONE);
    let cleared = word.and(mask.shl_bits(offset_bytes * 8).not());
    cleared.or(value.and(mask).shl_bits(offset_bytes * 8))
}

fn string_len(base_value: U256, is_long: bool) -> Res<usize> {
    if is_long {
        let length = base_value.sub(U256::ONE).shr_bits(1);
        if !length.fits_u64() || length.low_u64() > (u32::MAX as u64) {
            return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
        }
        Ok(length.low_u64() as usize)
    } else {
        let length = ((base_value.low_u64() & 0xff) / 2) as usize;
        if length > 31 {
            return Err(Fail::Fatal);
        }
        Ok(length)
    }
}

fn is_long(base_value: U256) -> bool {
    (base_value.low_u64() & 1) != 0
}

pub fn read_bytes<D: Database>(ctx: &mut Ctx<D>, address: &Address, base: U256) -> Res<Vec<u8>> {
    let base_value = ctx.sload(address, base)?;
    let long = is_long(base_value);
    let length = string_len(base_value, long)?;
    let mut data: Vec<u8> = Vec::new();
    if long {
        let start = data_slot(base);
        let chunks = (length + 31) / 32;
        let mut index: usize = 0;
        while index < chunks {
            let chunk = ctx.sload(address, slot_plus(start, index)?)?.to_be_bytes();
            let take = if index == chunks - 1 { length - index * 32 } else { 32 };
            data.extend_from_slice(&chunk[0..take]);
            index += 1;
        }
    } else {
        let bytes = base_value.to_be_bytes();
        data.extend_from_slice(&bytes[0..length]);
    }
    Ok(data)
}

pub fn read_string<D: Database>(ctx: &mut Ctx<D>, address: &Address, base: U256) -> Res<Vec<u8>> {
    let data = read_bytes(ctx, address, base)?;
    if !crate::abi::is_utf8(data.as_slice()) {
        return Err(Fail::Fatal);
    }
    Ok(data)
}

pub fn write_bytes<D: Database>(ctx: &mut Ctx<D>, address: &Address, base: U256, bytes: &[u8]) -> Res<()> {
    let new_length = bytes.len();
    let new_chunks = if new_length <= 31 { 0 } else { (new_length + 31) / 32 };
    if ctx.cobalt_storage {
        ctx.ensure_writable()?;
        let previous = ctx.sload(address, base)?;
        if is_long(previous) {
            let old_chunks = (string_len(previous, true)? + 31) / 32;
            let start = data_slot(base);
            let mut index = new_chunks;
            while index < old_chunks {
                ctx.sstore(address, slot_plus(start, index)?, U256::ZERO)?;
                index += 1;
            }
        }
    }
    if new_length <= 31 {
        let mut word = [0u8; 32];
        let mut index: usize = 0;
        while index < new_length {
            word[index] = bytes[index];
            index += 1;
        }
        word[31] = (new_length * 2) as u8;
        return ctx.sstore(address, base, U256::from_be_bytes(&word));
    }
    ctx.sstore(address, base, U256::from_u64((new_length * 2 + 1) as u64))?;
    let start = data_slot(base);
    let mut chunk_index: usize = 0;
    while chunk_index < new_chunks {
        let chunk_start = chunk_index * 32;
        let mut word = [0u8; 32];
        let mut index: usize = 0;
        while index < 32 && chunk_start + index < new_length {
            word[index] = bytes[chunk_start + index];
            index += 1;
        }
        ctx.sstore(address, slot_plus(start, chunk_index)?, U256::from_be_bytes(&word))?;
        chunk_index += 1;
    }
    Ok(())
}

pub fn delete_bytes<D: Database>(ctx: &mut Ctx<D>, address: &Address, base: U256) -> Res<()> {
    let base_value = ctx.sload(address, base)?;
    if is_long(base_value) {
        let chunks = (string_len(base_value, true)? + 31) / 32;
        let start = data_slot(base);
        let mut index: usize = 0;
        while index < chunks {
            ctx.sstore(address, slot_plus(start, index)?, U256::ZERO)?;
            index += 1;
        }
    }
    ctx.sstore(address, base, U256::ZERO)
}

fn checked_len<D: Database>(ctx: &mut Ctx<D>, address: &Address, len_slot: U256) -> Res<usize> {
    let raw = ctx.sload(address, len_slot)?;
    if !raw.fits_u64() || raw.low_u64() > (u32::MAX as u64) {
        return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
    }
    Ok(raw.low_u64() as usize)
}

pub fn read_u64_vec<D: Database>(ctx: &mut Ctx<D>, address: &Address, len_slot: U256) -> Res<Vec<u64>> {
    let length = checked_len(ctx, address, len_slot)?;
    let mut out: Vec<u64> = Vec::new();
    if length == 0 {
        return Ok(out);
    }
    let start = data_slot(len_slot);
    let slot_count = (length + 3) / 4;
    let mut slot_index: usize = 0;
    while slot_index < slot_count {
        let value = ctx.sload(address, slot_plus(start, slot_index)?)?;
        let in_slot = if slot_index == slot_count - 1 { length - slot_index * 4 } else { 4 };
        let mut at: usize = 0;
        while at < in_slot {
            out.push(extract_u64(value, (at * 8) as u32));
            at += 1;
        }
        slot_index += 1;
    }
    Ok(out)
}

pub fn write_u64_vec<D: Database>(ctx: &mut Ctx<D>, address: &Address, len_slot: U256, values: &[u64]) -> Res<()> {
    let start = data_slot(len_slot);
    let new_slots = (values.len() + 3) / 4;
    if ctx.cobalt_storage {
        ctx.ensure_writable()?;
        let old_len = checked_len(ctx, address, len_slot)?;
        if values.len() < old_len {
            let old_slots = (old_len + 3) / 4;
            let mut index = new_slots;
            while index < old_slots {
                ctx.sstore(address, slot_plus(start, index)?, U256::ZERO)?;
                index += 1;
            }
        }
    }
    ctx.sstore(address, len_slot, U256::from_u64(values.len() as u64))?;
    let mut slot_index: usize = 0;
    while slot_index < new_slots {
        let mut word = U256::ZERO;
        let mut at: usize = 0;
        while at < 4 && slot_index * 4 + at < values.len() {
            word = insert_bits(word, U256::from_u64(values[slot_index * 4 + at]), (at * 8) as u32, 8);
            at += 1;
        }
        ctx.sstore(address, slot_plus(start, slot_index)?, word)?;
        slot_index += 1;
    }
    Ok(())
}
