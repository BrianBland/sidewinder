mod consts;
mod field;
mod group;
mod limbs;
mod modinv;
mod nonce;
mod scalar;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use consts::FIELD_P_MINUS_N;
use consts::ORDER_N;
use field::Fe;
use group::Affine;
use group::Jacobian;
use keccak::keccak256_64;
use limbs::add4;
use limbs::less_than4;
use nonce::NonceGenerator;
use scalar::Scalar;

pub const RECOVER_BATCH_CHUNK: usize = 16;

#[derive(Clone, Copy)]
pub struct RecoverInput {
    pub msg_hash: [u8; 32],
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub recid: u8,
}

fn split_signature(sig: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        r[i] = sig[i];
        s[i] = sig[32 + i];
        i += 1;
    }
    (r, s)
}

fn address_of(pubkey: &[u8; 64]) -> [u8; 20] {
    let digest = keccak256_64(pubkey);
    let mut address = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        address[i] = digest[12 + i];
        i += 1;
    }
    address
}

fn recover_point(msg_hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], recid: u8) -> Option<Jacobian> {
    if recid > 3 {
        return None;
    }
    let r_scalar = match Scalar::from_be_bytes_nonzero(r) {
        Some(value) => value,
        None => return None,
    };
    let s_scalar = match Scalar::from_be_bytes_nonzero(s) {
        Some(value) => value,
        None => return None,
    };
    let mut x = r_scalar.0;
    if (recid & 2) != 0 {
        if !less_than4(&x, &FIELD_P_MINUS_N) {
            return None;
        }
        let (sum, _) = add4(&x, &ORDER_N);
        x = sum;
    }
    let point = match Affine::lift_x(&Fe(x), (recid & 1) == 1) {
        Some(value) => value,
        None => return None,
    };
    let z = Scalar::from_be_bytes_reduced(msg_hash);
    let r_inverse = r_scalar.inv_var();
    let u1 = z.mul(&r_inverse).neg();
    let u2 = s_scalar.mul(&r_inverse);
    let result = group::ecmult(&u2, &point, &u1);
    if result.infinity {
        None
    } else {
        Some(result)
    }
}

pub fn is_low_s(s: &[u8; 32]) -> bool {
    match Scalar::from_be_bytes_nonzero(s) {
        Some(value) => !value.is_high(),
        None => false,
    }
}

pub fn recover_pubkey(msg_hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], recid: u8) -> Option<[u8; 64]> {
    let point = match recover_point(msg_hash, r, s, recid) {
        Some(value) => value,
        None => return None,
    };
    match point.to_affine_var() {
        Some(affine) => Some(affine.to_bytes()),
        None => None,
    }
}

pub fn recover_address(msg_hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], recid: u8) -> Option<[u8; 20]> {
    match recover_pubkey(msg_hash, r, s, recid) {
        Some(pubkey) => Some(address_of(&pubkey)),
        None => None,
    }
}

pub fn ecrecover_precompile(input: &[u8]) -> Option<[u8; 32]> {
    let mut padded = [0u8; 128];
    let mut i = 0;
    while i < 128 && i < input.len() {
        padded[i] = input[i];
        i += 1;
    }
    let mut msg_hash = [0u8; 32];
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    let mut upper = 0u8;
    i = 0;
    while i < 32 {
        msg_hash[i] = padded[i];
        r[i] = padded[64 + i];
        s[i] = padded[96 + i];
        if i < 31 {
            upper |= padded[32 + i];
        }
        i += 1;
    }
    let v = padded[63];
    if upper != 0 || (v != 27 && v != 28) {
        return None;
    }
    let address = match recover_address(&msg_hash, &r, &s, v - 27) {
        Some(value) => value,
        None => return None,
    };
    let mut output = [0u8; 32];
    i = 0;
    while i < 20 {
        output[12 + i] = address[i];
        i += 1;
    }
    Some(output)
}

pub fn recover_batch(items: &[RecoverInput], out: &mut [Option<[u8; 20]>]) {
    let mut count = items.len();
    if out.len() < count {
        count = out.len();
    }
    let mut start = 0;
    while start < count {
        let mut size = count - start;
        if size > RECOVER_BATCH_CHUNK {
            size = RECOVER_BATCH_CHUNK;
        }
        let placeholder = Affine::generator();
        let mut points = [Jacobian::from_affine(&placeholder); RECOVER_BATCH_CHUNK];
        let mut found = [false; RECOVER_BATCH_CHUNK];
        let mut i = 0;
        while i < size {
            let item = &items[start + i];
            match recover_point(&item.msg_hash, &item.r, &item.s, item.recid) {
                Some(point) => {
                    points[i] = point;
                    found[i] = true;
                }
                None => {}
            }
            i += 1;
        }
        let mut prefix = [Fe::zero(); RECOVER_BATCH_CHUNK];
        let mut affine = [placeholder; RECOVER_BATCH_CHUNK];
        group::batch_normalize(&points, &mut prefix, &mut affine);
        i = 0;
        while i < size {
            if found[i] {
                out[start + i] = Some(address_of(&affine[i].to_bytes()));
            } else {
                out[start + i] = None;
            }
            i += 1;
        }
        start += size;
    }
}

pub fn verify(msg_hash: &[u8; 32], sig: &[u8; 64], pubkey: &[u8; 64]) -> bool {
    let (r_bytes, s_bytes) = split_signature(sig);
    let r = match Scalar::from_be_bytes_nonzero(&r_bytes) {
        Some(value) => value,
        None => return false,
    };
    let s = match Scalar::from_be_bytes_nonzero(&s_bytes) {
        Some(value) => value,
        None => return false,
    };
    let point = match Affine::from_bytes(pubkey) {
        Some(value) => value,
        None => return false,
    };
    let z = Scalar::from_be_bytes_reduced(msg_hash);
    let s_inverse = s.inv_var();
    let u1 = z.mul(&s_inverse);
    let u2 = r.mul(&s_inverse);
    let result = match group::ecmult(&u2, &point, &u1).to_affine_var() {
        Some(value) => value,
        None => return false,
    };
    Scalar::from_be_bytes_reduced(&result.x.to_be_bytes()).equals(&r)
}

pub fn public_key(secret: &[u8; 32]) -> Option<[u8; 64]> {
    let scalar = match Scalar::from_be_bytes_nonzero(secret) {
        Some(value) => value,
        None => return None,
    };
    match group::ecmult_const(&Affine::generator(), &scalar).to_affine() {
        Some(point) => Some(point.to_bytes()),
        None => None,
    }
}

pub fn ecdh(secret: &[u8; 32], pubkey: &[u8; 64]) -> Option<[u8; 32]> {
    let scalar = match Scalar::from_be_bytes_nonzero(secret) {
        Some(value) => value,
        None => return None,
    };
    let point = match Affine::from_bytes(pubkey) {
        Some(value) => value,
        None => return None,
    };
    match group::ecmult_const(&point, &scalar).to_affine() {
        Some(shared) => Some(shared.x.to_be_bytes()),
        None => None,
    }
}

pub fn compress_pubkey(pubkey: &[u8; 64]) -> Option<[u8; 33]> {
    let point = match Affine::from_bytes(pubkey) {
        Some(value) => value,
        None => return None,
    };
    let mut out = [0u8; 33];
    out[0] = if point.y.is_odd() { 3 } else { 2 };
    let x_bytes = point.x.to_be_bytes();
    let mut i = 0;
    while i < 32 {
        out[1 + i] = x_bytes[i];
        i += 1;
    }
    Some(out)
}

pub fn decompress_pubkey(compressed: &[u8; 33]) -> Option<[u8; 64]> {
    let prefix = compressed[0];
    if prefix != 2 && prefix != 3 {
        return None;
    }
    let mut x_bytes = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        x_bytes[i] = compressed[1 + i];
        i += 1;
    }
    let x = match Fe::from_be_bytes(&x_bytes) {
        Some(value) => value,
        None => return None,
    };
    match Affine::lift_x(&x, prefix == 3) {
        Some(point) => Some(point.to_bytes()),
        None => None,
    }
}

pub fn ecdh_compressed(secret: &[u8; 32], pubkey: &[u8; 64]) -> Option<[u8; 33]> {
    let scalar = match Scalar::from_be_bytes_nonzero(secret) {
        Some(value) => value,
        None => return None,
    };
    let point = match Affine::from_bytes(pubkey) {
        Some(value) => value,
        None => return None,
    };
    match group::ecmult_const(&point, &scalar).to_affine() {
        Some(shared) => compress_pubkey(&shared.to_bytes()),
        None => None,
    }
}

pub fn sign_recoverable(secret: &[u8; 32], msg_hash: &[u8; 32]) -> Option<([u8; 64], u8)> {
    let d = match Scalar::from_be_bytes_nonzero(secret) {
        Some(value) => value,
        None => return None,
    };
    let z = Scalar::from_be_bytes_reduced(msg_hash);
    let generator = Affine::generator();
    let mut nonces = NonceGenerator::new(secret, msg_hash);
    loop {
        let candidate = nonces.next_candidate();
        let k = match Scalar::from_be_bytes_nonzero(&candidate) {
            Some(value) => value,
            None => continue,
        };
        let point = match group::ecmult_const(&generator, &k).to_affine() {
            Some(value) => value,
            None => continue,
        };
        let x_bytes = point.x.to_be_bytes();
        let r = Scalar::from_be_bytes_reduced(&x_bytes);
        if r.is_zero() {
            continue;
        }
        let mut s = k.inv().mul(&z.add(&r.mul(&d)));
        if s.is_zero() {
            continue;
        }
        let mut recid = point.y.is_odd() as u8;
        if !less_than4(&point.x.0, &ORDER_N) {
            recid |= 2;
        }
        if s.is_high() {
            s = s.neg();
            recid ^= 1;
        }
        let r_bytes = r.to_be_bytes();
        let s_bytes = s.to_be_bytes();
        let mut signature = [0u8; 64];
        let mut i = 0;
        while i < 32 {
            signature[i] = r_bytes[i];
            signature[32 + i] = s_bytes[i];
            i += 1;
        }
        return Some((signature, recid));
    }
}
