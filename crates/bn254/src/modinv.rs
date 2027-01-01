const LIMB_MASK: i64 = 0x3fffffffffffffff;

fn to_signed62(value: &[u64; 4]) -> [i64; 5] {
    let mask = LIMB_MASK as u64;
    [
        (value[0] & mask) as i64,
        (((value[0] >> 62) | (value[1] << 2)) & mask) as i64,
        (((value[1] >> 60) | (value[2] << 4)) & mask) as i64,
        (((value[2] >> 58) | (value[3] << 6)) & mask) as i64,
        (value[3] >> 56) as i64,
    ]
}

fn from_signed62(value: &[i64; 5]) -> [u64; 4] {
    let v0 = value[0] as u64;
    let v1 = value[1] as u64;
    let v2 = value[2] as u64;
    let v3 = value[3] as u64;
    let v4 = value[4] as u64;
    [
        v0 | (v1 << 62),
        (v1 >> 2) | (v2 << 60),
        (v2 >> 4) | (v3 << 58),
        (v3 >> 6) | (v4 << 56),
    ]
}

pub fn invert_var(value: &[u64; 4], modulus: &[i64; 5], modulus_inv62: u64) -> [u64; 4] {
    from_signed62(&modinv::invert_var(&to_signed62(value), modulus, modulus_inv62))
}
