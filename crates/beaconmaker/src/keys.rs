use beacon::signature::compressed;
use beacon::signature::hash_to_curve;
use bls12_381::g1::G1_GENERATOR;
use bls12_381::g1::g1_affine_to_compressed;
use bls12_381::g1::g1_from_affine;
use bls12_381::g1::g1_mul_scalar;
use bls12_381::g1::g1_to_affine;
use bls12_381::g2::G2Projective;
use bls12_381::g2::g2_from_affine;
use bls12_381::g2::g2_mul_scalar;
use bls12_381::g2::g2_to_affine;
use keyed::HashMap;

pub type Secret = [u64; 4];

pub const ORDER: Secret = [0xffff_ffff_0000_0001, 0x53bd_a402_fffe_5bfe, 0x3339_d808_09a1_d805, 0x73ed_a753_299d_7d48];
pub const NO_SIGNATURE: [u8; 96] = {
    let mut bytes = [0u8; 96];
    bytes[0] = 0xc0;
    bytes
};
const MOST_POINTS: usize = 256;

fn below(left: &Secret, right: &Secret) -> bool {
    let mut at: usize = 4;
    while at > 0 {
        at -= 1;
        if left[at] != right[at] {
            return left[at] < right[at];
        }
    }
    false
}

fn less(left: &Secret, right: &Secret) -> Secret {
    let mut out = [0u64; 4];
    let mut borrow = false;
    let mut at: usize = 0;
    while at < 4 {
        let (first, under) = left[at].overflowing_sub(right[at]);
        let (second, under_again) = first.overflowing_sub(borrow as u64);
        out[at] = second;
        borrow = under || under_again;
        at += 1;
    }
    out
}

pub fn reduced(mut value: Secret) -> Secret {
    while !below(&value, &ORDER) {
        value = less(&value, &ORDER);
    }
    value
}

pub fn sum(left: &Secret, right: &Secret) -> Secret {
    let mut out = [0u64; 4];
    let mut carry = false;
    let mut at: usize = 0;
    while at < 4 {
        let (first, over) = left[at].overflowing_add(right[at]);
        let (second, over_again) = first.overflowing_add(carry as u64);
        out[at] = second;
        carry = over || over_again;
        at += 1;
    }
    reduced(out)
}

pub fn big_endian(value: &Secret) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut at: usize = 0;
    while at < 4 {
        out[24 - 8 * at..32 - 8 * at].copy_from_slice(&value[at].to_be_bytes());
        at += 1;
    }
    out
}

pub fn interop_secret(index: u64) -> Secret {
    let mut plain = [0u8; 32];
    plain[..8].copy_from_slice(&index.to_le_bytes());
    let digest = sha256::sha256_32(&plain);
    let mut value = [0u64; 4];
    let mut at: usize = 0;
    while at < 4 {
        let mut word = [0u8; 8];
        word.copy_from_slice(&digest[8 * at..8 * at + 8]);
        value[at] = u64::from_le_bytes(word);
        at += 1;
    }
    reduced(value)
}

pub fn public_of(secret: &Secret) -> [u8; 48] {
    g1_affine_to_compressed(&g1_to_affine(&g1_mul_scalar(&g1_from_affine(&G1_GENERATOR), &big_endian(secret))))
}

pub struct Keys {
    secrets: Vec<Secret>,
    public: Vec<[u8; 48]>,
    points: HashMap<[u8; 32], G2Projective>,
}

impl Keys {
    pub fn interop(count: usize) -> Keys {
        let mut secrets: Vec<Secret> = Vec::with_capacity(count);
        let mut public: Vec<[u8; 48]> = Vec::with_capacity(count);
        let mut index: usize = 0;
        while index < count {
            let secret = interop_secret(index as u64);
            public.push(public_of(&secret));
            secrets.push(secret);
            index += 1;
        }
        Keys { secrets: secrets, public: public, points: HashMap::default() }
    }

    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    pub fn public(&self, index: usize) -> &[u8; 48] {
        &self.public[index]
    }

    pub fn secret(&self, index: usize) -> &Secret {
        &self.secrets[index]
    }

    fn point(&mut self, message: &[u8; 32]) -> G2Projective {
        if let Some(point) = self.points.get(message) {
            return *point;
        }
        if self.points.len() >= MOST_POINTS {
            self.points.clear();
        }
        let point = g2_from_affine(&hash_to_curve(message));
        self.points.insert(*message, point);
        point
    }

    pub fn sign_with(&mut self, secret: &Secret, message: &[u8; 32]) -> [u8; 96] {
        if *secret == [0u64; 4] {
            return NO_SIGNATURE;
        }
        let point = self.point(message);
        compressed(&g2_to_affine(&g2_mul_scalar(&point, &big_endian(secret))))
    }

    pub fn sign(&mut self, index: usize, message: &[u8; 32]) -> [u8; 96] {
        let secret = self.secrets[index];
        self.sign_with(&secret, message)
    }

    pub fn sign_all(&mut self, signers: &[u32], message: &[u8; 32]) -> [u8; 96] {
        let mut total = [0u64; 4];
        let mut at: usize = 0;
        while at < signers.len() {
            total = sum(&total, &self.secrets[signers[at] as usize]);
            at += 1;
        }
        self.sign_with(&total, message)
    }
}
