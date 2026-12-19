use crate::consts::{P, P_INV, P_RR};
use crate::limbs;

pub fn mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    limbs::montgomery_mul(a, b, &P, P_INV)
}

pub fn square(a: &[u64; 4]) -> [u64; 4] {
    limbs::montgomery_mul(a, a, &P, P_INV)
}

pub fn add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    limbs::mod_add(a, b, &P)
}

pub fn sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    limbs::mod_sub(a, b, &P)
}

pub fn double(a: &[u64; 4]) -> [u64; 4] {
    limbs::mod_add(a, a, &P)
}

pub fn negate(a: &[u64; 4]) -> [u64; 4] {
    limbs::mod_sub(&[0u64; 4], a, &P)
}

pub fn to_montgomery(a: &[u64; 4]) -> [u64; 4] {
    mul(a, &P_RR)
}

pub fn from_montgomery(a: &[u64; 4]) -> [u64; 4] {
    mul(a, &[1u64, 0u64, 0u64, 0u64])
}
