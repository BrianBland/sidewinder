use crate::constants::{SCALAR_MODULUS_BE, SEED_MAGNITUDE};

pub const MSM_BUCKET_THRESHOLD: usize = 8;

pub fn scalar_is_zero(scalar: &[u8; 32]) -> bool {
    let mut combined: u8 = 0;
    let mut index: usize = 0;
    while index < 32 {
        combined |= scalar[index];
        index += 1;
    }
    combined == 0
}

pub fn scalar_is_canonical(scalar: &[u8; 32]) -> bool {
    let mut index: usize = 0;
    while index < 32 {
        if scalar[index] < SCALAR_MODULUS_BE[index] {
            return true;
        }
        if scalar[index] > SCALAR_MODULUS_BE[index] {
            return false;
        }
        index += 1;
    }
    false
}

pub fn scalar_window(scalar: &[u8; 32], bit_offset: usize, width: usize) -> usize {
    let mut value: usize = 0;
    let mut index: usize = 0;
    while index < width {
        let bit = bit_offset + index;
        if bit < 256 {
            let byte = scalar[31 - bit / 8];
            if (byte >> ((bit % 8) as u32)) & 1 == 1 {
                value |= 1usize << (index as u32);
            }
        }
        index += 1;
    }
    value
}

pub fn msm_window_width(count: usize) -> usize {
    if count < 16 {
        3
    } else if count < 48 {
        4
    } else if count < 128 {
        5
    } else if count < 256 {
        6
    } else if count < 512 {
        7
    } else if count < 2048 {
        8
    } else {
        10
    }
}

pub fn booth(scalar: &[u8; 32], offset: usize, width: usize) -> i32 {
    let mut bits = scalar_window(scalar, offset, width) as i32;
    if bits >= 1 << (width - 1) {
        bits -= 1 << width;
    }
    if offset > 0 {
        let bit = offset - 1;
        bits += ((scalar[31 - bit / 8] >> (bit % 8)) & 1) as i32;
    }
    bits
}

pub fn seed_digits(scalar: &[u8; 32]) -> [u64; 4] {
    let mut reduced = *scalar;
    while !scalar_is_canonical(&reduced) {
        let mut borrow = false;
        let mut i = 32;
        while i > 0 {
            i -= 1;
            let (byte, next) = reduced[i].borrowing_sub(SCALAR_MODULUS_BE[i], borrow);
            reduced[i] = byte;
            borrow = next;
        }
    }
    let mut words = [0u64; 4];
    let mut i = 0;
    while i < 32 {
        words[i / 8] = (words[i / 8] << 8) | reduced[i] as u64;
        i += 1;
    }
    let mut out = [0u64; 4];
    i = 0;
    while i < 4 {
        let mut remainder = 0u128;
        let mut j = 0;
        while j < 4 {
            let wide = (remainder << 64) | words[j] as u128;
            words[j] = (wide / SEED_MAGNITUDE as u128) as u64;
            remainder = wide % SEED_MAGNITUDE as u128;
            j += 1;
        }
        out[i] = remainder as u64;
        i += 1;
    }
    out
}

pub(crate) fn signed_window(value: u128) -> [i8; 129] {
    let mut digits = [0i8; 129];
    let mut k = value;
    let mut index = 0;
    while k > 0 {
        if k & 1 != 0 {
            let digit = ((k & 31) as i8 + 16) % 32 - 16;
            digits[index] = digit;
            if digit < 0 {
                k += (-digit) as u128;
            } else {
                k -= digit as u128;
            }
        }
        k >>= 1;
        index += 1;
    }
    digits
}
