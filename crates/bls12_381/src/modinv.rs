const LIMB_MASK: i64 = 0x3fffffffffffffff;
const LIMBS: usize = 7;

fn to_signed62(value: &[u64; 6]) -> [i64; LIMBS] {
    let mut out = [0i64; LIMBS];
    let mut index: usize = 0;
    while index < LIMBS {
        let bit = 62 * index;
        let word = bit / 64;
        let shift = (bit % 64) as u32;
        let mut limb = value[word] >> shift;
        if shift > 2 && word + 1 < 6 {
            limb |= value[word + 1] << (64 - shift);
        }
        out[index] = (limb & (LIMB_MASK as u64)) as i64;
        index += 1;
    }
    out
}

fn from_signed62(value: &[i64; LIMBS]) -> [u64; 6] {
    let mut out = [0u64; 6];
    let mut index: usize = 0;
    while index < LIMBS {
        let limb = value[index] as u64;
        let bit = 62 * index;
        let word = bit / 64;
        let shift = (bit % 64) as u32;
        out[word] |= limb << shift;
        if shift > 2 && word + 1 < 6 {
            out[word + 1] |= limb >> (64 - shift);
        }
        index += 1;
    }
    out
}

pub fn invert_var(value: &[u64; 6], modulus: &[i64; LIMBS], modulus_inv62: u64) -> [u64; 6] {
    from_signed62(&modinv::invert_var(&to_signed62(value), modulus, modulus_inv62))
}

pub fn jacobi_var(value: &[u64; 6], modulus: &[i64; LIMBS]) -> i32 {
    modinv::jacobi_var(&to_signed62(value), modulus)
}
