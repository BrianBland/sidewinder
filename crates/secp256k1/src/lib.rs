mod consts;
mod fast;
mod field;
mod field4;
mod g_table;
mod group;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod ifma;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod ifma_kernels;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2"))]
#[path = "kernel_adx.rs"]
mod kernel;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2")))]
#[path = "kernel_plain.rs"]
mod kernel;
mod limbs;
mod modinv;
mod nonce;
mod scalar;

#[cfg(test)]
mod tests;
#[cfg(all(test, not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod ifma_tests;
#[cfg(test)]
mod vectors;

use consts::FIELD_P_MINUS_N;
use consts::ORDER_N;
use fast::Ge;
use fast::Gej;
use field::Fe;
use field4::Fe4;
use group::Affine;
use keccak::keccak256_64;
use limbs::add4;
use limbs::less_than4;
use nonce::NonceGenerator;
use scalar::Scalar;

pub const RECOVER_BATCH_CHUNK: usize = 64;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
pub const RECOVER_LANES: usize = ifma::LANES;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma")))]
pub const RECOVER_LANES: usize = 1;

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

#[derive(Clone, Copy)]
struct Prepared {
    point: Ge,
    r: Scalar,
    s: Scalar,
    z: Scalar,
}

#[derive(Clone, Copy)]
struct Parsed {
    x: [u64; 4],
    odd: bool,
    r: Scalar,
    s: Scalar,
    z: Scalar,
}

fn parse(msg_hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], recid: u8) -> Option<Parsed> {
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
    Some(Parsed { x, odd: (recid & 1) == 1, r: r_scalar, s: s_scalar, z: Scalar::from_be_bytes_reduced(msg_hash) })
}

fn prepare(msg_hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], recid: u8) -> Option<Prepared> {
    let parsed = match parse(msg_hash, r, s, recid) {
        Some(value) => value,
        None => return None,
    };
    let point = match Ge::lift_x(&parsed.x, parsed.odd) {
        Some(value) => value,
        None => return None,
    };
    Some(Prepared { point, r: parsed.r, s: parsed.s, z: parsed.z })
}

fn combine(prepared: &Prepared, r_inverse: &Scalar) -> Gej {
    let u1 = prepared.z.mul(r_inverse).neg();
    let u2 = prepared.s.mul(r_inverse);
    fast::ecmult(&u2, &prepared.point, &u1)
}

pub fn is_low_s(s: &[u8; 32]) -> bool {
    match Scalar::from_be_bytes_nonzero(s) {
        Some(value) => !value.is_high(),
        None => false,
    }
}

pub fn recover_pubkey(msg_hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], recid: u8) -> Option<[u8; 64]> {
    let prepared = match prepare(msg_hash, r, s, recid) {
        Some(value) => value,
        None => return None,
    };
    match combine(&prepared, &prepared.r.inv_var()).to_ge_var() {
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

fn recover_chunk(items: &[RecoverInput], out: &mut [Option<[u8; 20]>]) {
    let size = items.len();
    let one = Scalar([1, 0, 0, 0]);
    let mut prepared = [Prepared { point: Ge { x: Fe4::ONE, y: Fe4::ONE }, r: one, s: one, z: one }; RECOVER_BATCH_CHUNK];
    let mut live = [false; RECOVER_BATCH_CHUNK];
    let mut scalar_prefix = [one; RECOVER_BATCH_CHUNK];
    let mut running = one;
    let mut i = 0;
    while i < size {
        let item = &items[i];
        match prepare(&item.msg_hash, &item.r, &item.s, item.recid) {
            Some(value) => {
                prepared[i] = value;
                live[i] = true;
                scalar_prefix[i] = running;
                running = running.mul(&value.r);
            }
            None => {}
        }
        i += 1;
    }
    let mut inverse = running.inv_var();
    let mut points = [Gej::infinity(); RECOVER_BATCH_CHUNK];
    let mut field_prefix = [Fe4::ONE; RECOVER_BATCH_CHUNK];
    let mut field_running = Fe4::ONE;
    i = size;
    while i > 0 {
        i -= 1;
        if live[i] {
            let r_inverse = inverse.mul(&scalar_prefix[i]);
            inverse = inverse.mul(&prepared[i].r);
            let point = combine(&prepared[i], &r_inverse);
            if point.infinity {
                live[i] = false;
            } else {
                points[i] = point;
                field_prefix[i] = field_running;
                field_running = field_running.mul(&point.z);
            }
        }
    }
    let mut field_inverse = field_running.inv_var();
    i = 0;
    while i < size {
        if live[i] {
            let z_inverse = field_inverse.mul(&field_prefix[i]);
            field_inverse = field_inverse.mul(&points[i].z);
            out[i] = Some(address_of(&points[i].scale_to_ge(&z_inverse).to_bytes()));
        } else {
            out[i] = None;
        }
        i += 1;
    }
}

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
pub const WIDE_MIN: usize = 4;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
fn recover_wide(items: &[RecoverInput], out: &mut [Option<[u8; 20]>]) {
    let mut parsed: Vec<(usize, Parsed)> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        out[i] = None;
        if let Some(value) = parse(&item.msg_hash, &item.r, &item.s, item.recid) {
            parsed.push((i, value));
        }
    }
    if parsed.is_empty() {
        return;
    }
    let one = Scalar([1, 0, 0, 0]);
    let mut prefix = Vec::with_capacity(parsed.len());
    let mut running = one;
    for (_, value) in parsed.iter() {
        prefix.push(running);
        running = running.mul(&value.r);
    }
    let mut inverse = running.inv_var();
    let mut jobs = vec![ifma::Job { x: [0; 4], odd: false, u1: one, u2: one }; parsed.len()];
    for k in (0..parsed.len()).rev() {
        let value = &parsed[k].1;
        let r_inverse = inverse.mul(&prefix[k]);
        inverse = inverse.mul(&value.r);
        jobs[k] = ifma::Job { x: value.x, odd: value.odd, u1: value.z.mul(&r_inverse).neg(), u2: value.s.mul(&r_inverse) };
    }
    let mut start = 0;
    while start < jobs.len() {
        let end = (start + ifma::LANES).min(jobs.len());
        let mut group = [jobs[start]; ifma::LANES];
        group[..end - start].copy_from_slice(&jobs[start..end]);
        let outcomes = ifma::recover(&group);
        for k in start..end {
            let index = parsed[k].0;
            out[index] = match outcomes[k - start] {
                ifma::Outcome::Point(bytes) => Some(address_of(&bytes)),
                ifma::Outcome::Invalid => None,
                ifma::Outcome::Fallback => {
                    let item = &items[index];
                    recover_address(&item.msg_hash, &item.r, &item.s, item.recid)
                }
            };
        }
        start = end;
    }
}

pub fn recover_batch(items: &[RecoverInput], out: &mut [Option<[u8; 20]>]) {
    let mut count = items.len();
    if out.len() < count {
        count = out.len();
    }
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    {
        if count >= WIDE_MIN {
            recover_wide(&items[..count], &mut out[..count]);
            return;
        }
    }
    let mut start = 0;
    while start < count {
        let mut end = count;
        if end - start > RECOVER_BATCH_CHUNK {
            end = start + RECOVER_BATCH_CHUNK;
        }
        recover_chunk(&items[start..end], &mut out[start..end]);
        start = end;
    }
}

pub fn recover_many(items: &[RecoverInput]) -> Vec<Option<[u8; 20]>> {
    let mut out = Vec::with_capacity(items.len());
    let mut i = 0;
    while i < items.len() {
        out.push(None);
        i += 1;
    }
    recover_batch(items, &mut out);
    out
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
    let result = match fast::ecmult(&u2, &Ge::from_limbs4(&point.x.0, &point.y.0), &u1).to_ge_var() {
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
