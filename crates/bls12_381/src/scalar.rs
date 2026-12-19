use crate::constants::SCALAR_MODULUS_BE;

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
    if count < 32 {
        3
    } else if count < 128 {
        5
    } else if count < 512 {
        7
    } else if count < 2048 {
        9
    } else {
        11
    }
}
