mod consts;
mod field;
mod limbs;
mod point;
mod scalar;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use consts::{ADDRESS, GAS_AZUL, GAS_FJORD};

pub const INPUT_BYTES: usize = 160;

#[derive(Clone, Copy)]
pub enum Pricing {
    Fjord,
    Azul,
}

pub fn gas(pricing: Pricing) -> u64 {
    match pricing {
        Pricing::Fjord => GAS_FJORD,
        Pricing::Azul => GAS_AZUL,
    }
}

pub fn verify_limbs(
    hash: &[u64; 4],
    r: &[u64; 4],
    s: &[u64; 4],
    qx: &[u64; 4],
    qy: &[u64; 4],
) -> bool {
    if !scalar::is_canonical_nonzero(r) || !scalar::is_canonical_nonzero(s) {
        return false;
    }
    if !limbs::less_than(qx, &consts::P) || !limbs::less_than(qy, &consts::P) {
        return false;
    }
    let key = point::Affine { x: field::to_montgomery(qx), y: field::to_montgomery(qy) };
    if !point::is_on_curve(&key) {
        return false;
    }
    let reduced_hash = scalar::reduce(hash);
    let inverse = scalar::montgomery_inverse(s);
    let generator_scalar = scalar::montgomery_mul(&reduced_hash, &inverse);
    let key_scalar = scalar::montgomery_mul(r, &inverse);
    let sum = point::double_scalar_mul(&generator_scalar, &key_scalar, &key);
    if point::is_infinity(&sum) {
        return false;
    }
    let z_squared = field::square(&sum.z);
    let candidate = field::mul(&field::to_montgomery(r), &z_squared);
    if limbs::equal(&candidate, &sum.x) {
        return true;
    }
    if limbs::less_than(r, &consts::P_MINUS_N) {
        let (lifted, _) = limbs::add(r, &consts::N);
        let lifted_candidate = field::mul(&field::to_montgomery(&lifted), &z_squared);
        return limbs::equal(&lifted_candidate, &sum.x);
    }
    false
}

pub fn verify(hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], qx: &[u8; 32], qy: &[u8; 32]) -> bool {
    verify_limbs(
        &limbs::from_be_slice(hash.as_slice(), 0),
        &limbs::from_be_slice(r.as_slice(), 0),
        &limbs::from_be_slice(s.as_slice(), 0),
        &limbs::from_be_slice(qx.as_slice(), 0),
        &limbs::from_be_slice(qy.as_slice(), 0),
    )
}

pub fn verify_input(input: &[u8]) -> bool {
    if input.len() != INPUT_BYTES {
        return false;
    }
    verify_limbs(
        &limbs::from_be_slice(input, 0),
        &limbs::from_be_slice(input, 32),
        &limbs::from_be_slice(input, 64),
        &limbs::from_be_slice(input, 96),
        &limbs::from_be_slice(input, 128),
    )
}

pub fn precompile(input: &[u8]) -> Option<[u8; 32]> {
    if verify_input(input) {
        let mut output = [0u8; 32];
        output[31] = 1;
        Some(output)
    } else {
        None
    }
}

pub fn precompile_output(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    if verify_input(input) {
        for index in 0..32 {
            output.push(if index == 31 { 1u8 } else { 0u8 });
        }
    }
    output
}
