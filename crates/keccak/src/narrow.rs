pub const WAYS: usize = 1;

pub fn hash(inputs: &[&[u8]; WAYS], out: &mut [[u8; 32]; WAYS]) {
    out[0] = crate::keccak256(inputs[0]);
}

pub fn hash_padded(inputs: &[&[u8]; WAYS], out: &mut [[u8; 32]; WAYS]) {
    out[0] = crate::plain::keccak256_padded(inputs[0]);
}
