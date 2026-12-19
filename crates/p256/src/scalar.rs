use crate::consts::{N, N_INV, N_MINUS_2, N_ONE, N_RR};
use crate::limbs;

pub fn is_canonical_nonzero(a: &[u64; 4]) -> bool {
    !limbs::is_zero(a) && limbs::less_than(a, &N)
}

pub fn reduce(a: &[u64; 4]) -> [u64; 4] {
    if limbs::less_than(a, &N) {
        *a
    } else {
        let (reduced, _) = limbs::sub(a, &N);
        reduced
    }
}

pub fn montgomery_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    limbs::montgomery_mul(a, b, &N, N_INV)
}

pub fn to_montgomery(a: &[u64; 4]) -> [u64; 4] {
    montgomery_mul(a, &N_RR)
}

pub fn montgomery_inverse(a: &[u64; 4]) -> [u64; 4] {
    let base = to_montgomery(a);
    let mut powers = [N_ONE; 16];
    for index in 1..16 {
        let next = montgomery_mul(&powers[index - 1], &base);
        powers[index] = next;
    }
    let mut acc = N_ONE;
    let mut nibble = 64usize;
    while nibble > 0 {
        nibble -= 1;
        acc = montgomery_mul(&acc, &acc);
        acc = montgomery_mul(&acc, &acc);
        acc = montgomery_mul(&acc, &acc);
        acc = montgomery_mul(&acc, &acc);
        let shift = ((nibble % 16) * 4) as u64;
        let digit = ((N_MINUS_2[nibble / 16] >> shift) & 15) as usize;
        if digit != 0 {
            acc = montgomery_mul(&acc, &powers[digit]);
        }
    }
    acc
}
