use crate::consts::BETA;
use crate::consts::GENERATOR_X;
use crate::consts::GENERATOR_Y;
use crate::consts::G_LAMBDA_TABLE;
use crate::consts::G_TABLE;
use crate::consts::G_WINDOW;
use crate::field::Fe;
use crate::scalar::Scalar;

pub const A_WINDOW: u32 = 5;
pub const A_TABLE_SIZE: usize = 8;
pub const WNAF_BITS: usize = 140;
const CURVE_B: u64 = 7;
const CURVE_B3: u64 = 21;

#[derive(Clone, Copy)]
pub struct Affine {
    pub x: Fe,
    pub y: Fe,
}

#[derive(Clone, Copy)]
pub struct Jacobian {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
    pub infinity: bool,
}

#[derive(Clone, Copy)]
pub struct Projective {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
}

impl Affine {
    pub fn generator() -> Affine {
        Affine { x: Fe(GENERATOR_X), y: Fe(GENERATOR_Y) }
    }

    pub fn is_on_curve(&self) -> bool {
        let right = self.x.sqr().mul(&self.x).add(&Fe::from_word(CURVE_B));
        self.y.sqr().equals(&right)
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> Option<Affine> {
        let mut x_bytes = [0u8; 32];
        let mut y_bytes = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            x_bytes[i] = bytes[i];
            y_bytes[i] = bytes[32 + i];
            i += 1;
        }
        let x = match Fe::from_be_bytes(&x_bytes) {
            Some(value) => value,
            None => return None,
        };
        let y = match Fe::from_be_bytes(&y_bytes) {
            Some(value) => value,
            None => return None,
        };
        let point = Affine { x, y };
        if point.is_on_curve() {
            Some(point)
        } else {
            None
        }
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        let x_bytes = self.x.to_be_bytes();
        let y_bytes = self.y.to_be_bytes();
        let mut bytes = [0u8; 64];
        let mut i = 0;
        while i < 32 {
            bytes[i] = x_bytes[i];
            bytes[32 + i] = y_bytes[i];
            i += 1;
        }
        bytes
    }

    pub fn lift_x(x: &Fe, odd: bool) -> Option<Affine> {
        let right = x.sqr().mul(x).add(&Fe::from_word(CURVE_B));
        let root = match right.sqrt() {
            Some(value) => value,
            None => return None,
        };
        let y = if root.is_odd() == odd { root } else { root.neg() };
        Some(Affine { x: *x, y })
    }

    pub fn neg(&self) -> Affine {
        Affine { x: self.x, y: self.y.neg() }
    }

    pub fn endomorphism(&self) -> Affine {
        Affine { x: self.x.mul(&Fe(BETA)), y: self.y }
    }
}

impl Jacobian {
    pub fn infinity() -> Jacobian {
        Jacobian { x: Fe::zero(), y: Fe::one(), z: Fe::zero(), infinity: true }
    }

    pub fn from_affine(point: &Affine) -> Jacobian {
        Jacobian { x: point.x, y: point.y, z: Fe::one(), infinity: false }
    }

    pub fn double(&self) -> Jacobian {
        if self.infinity {
            return *self;
        }
        let a = self.x.sqr();
        let b = self.y.sqr();
        let c = b.sqr();
        let d = self.x.add(&b).sqr().sub(&a).sub(&c).double();
        let e = a.double().add(&a);
        let f = e.sqr();
        let x = f.sub(&d.double());
        let c8 = c.double().double().double();
        let y = e.mul(&d.sub(&x)).sub(&c8);
        let z = self.y.mul(&self.z).double();
        Jacobian { x, y, z, infinity: false }
    }

    pub fn add_affine(&self, other: &Affine) -> Jacobian {
        if self.infinity {
            return Jacobian::from_affine(other);
        }
        let z2 = self.z.sqr();
        let u2 = other.x.mul(&z2);
        let s2 = other.y.mul(&z2).mul(&self.z);
        let h = u2.sub(&self.x);
        let r = s2.sub(&self.y);
        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            }
            return Jacobian::infinity();
        }
        let h2 = h.sqr();
        let h3 = h2.mul(&h);
        let v = self.x.mul(&h2);
        let x = r.sqr().sub(&h3).sub(&v.double());
        let y = r.mul(&v.sub(&x)).sub(&self.y.mul(&h3));
        let z = self.z.mul(&h);
        Jacobian { x, y, z, infinity: false }
    }

    pub fn add(&self, other: &Jacobian) -> Jacobian {
        if self.infinity {
            return *other;
        }
        if other.infinity {
            return *self;
        }
        let z1_squared = self.z.sqr();
        let z2_squared = other.z.sqr();
        let u1 = self.x.mul(&z2_squared);
        let u2 = other.x.mul(&z1_squared);
        let s1 = self.y.mul(&z2_squared).mul(&other.z);
        let s2 = other.y.mul(&z1_squared).mul(&self.z);
        let h = u2.sub(&u1);
        let r = s2.sub(&s1);
        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            }
            return Jacobian::infinity();
        }
        let h2 = h.sqr();
        let h3 = h2.mul(&h);
        let v = u1.mul(&h2);
        let x = r.sqr().sub(&h3).sub(&v.double());
        let y = r.mul(&v.sub(&x)).sub(&s1.mul(&h3));
        let z = self.z.mul(&other.z).mul(&h);
        Jacobian { x, y, z, infinity: false }
    }

    fn scale_to_affine(&self, z_inverse: &Fe) -> Affine {
        let z_inverse_squared = z_inverse.sqr();
        Affine {
            x: self.x.mul(&z_inverse_squared),
            y: self.y.mul(&z_inverse_squared).mul(z_inverse),
        }
    }

    pub fn to_affine_var(&self) -> Option<Affine> {
        if self.infinity {
            return None;
        }
        Some(self.scale_to_affine(&self.z.inv_var()))
    }
}

pub fn batch_normalize(points: &[Jacobian], prefix: &mut [Fe], out: &mut [Affine]) -> bool {
    let count = points.len();
    if prefix.len() != count || out.len() != count {
        return false;
    }
    if count == 0 {
        return true;
    }
    let mut running = Fe::one();
    let mut i = 0;
    while i < count {
        if points[i].infinity {
            return false;
        }
        running = running.mul(&points[i].z);
        prefix[i] = running;
        i += 1;
    }
    let mut inverse = running.inv_var();
    i = count;
    while i > 1 {
        i -= 1;
        let z_inverse = inverse.mul(&prefix[i - 1]);
        inverse = inverse.mul(&points[i].z);
        out[i] = points[i].scale_to_affine(&z_inverse);
    }
    out[0] = points[0].scale_to_affine(&inverse);
    true
}

fn bits_at(limbs: &[u64; 4], position: usize, count: u32) -> u32 {
    let limb = position >> 6;
    if limb >= 4 {
        return 0;
    }
    let offset = (position & 63) as u32;
    let mut value = limbs[limb] >> offset;
    if offset + count > 64 && limb + 1 < 4 {
        value |= limbs[limb + 1] << (64 - offset);
    }
    (value & ((1u64 << count) - 1)) as u32
}

fn wnaf(digits: &mut [i8; WNAF_BITS], limbs: &[u64; 4], window: u32) -> usize {
    let mut length = 0usize;
    let mut carry = 0u32;
    let mut bit = 0usize;
    while bit < WNAF_BITS {
        if bits_at(limbs, bit, 1) == carry {
            bit += 1;
            continue;
        }
        let mut now = window;
        if (now as usize) > WNAF_BITS - bit {
            now = (WNAF_BITS - bit) as u32;
        }
        let word = bits_at(limbs, bit, now) + carry;
        carry = (word >> (window - 1)) & 1;
        let digit = (word as i32) - ((carry << window) as i32);
        digits[bit] = digit as i8;
        length = bit + 1;
        bit += now as usize;
    }
    length
}

fn magnitude(value: &Scalar) -> ([u64; 4], bool) {
    if value.is_high() {
        (value.neg().0, true)
    } else {
        (value.0, false)
    }
}

fn digit_index(digit: i8) -> usize {
    let size = if digit < 0 { -(digit as i32) } else { digit as i32 };
    ((size - 1) >> 1) as usize
}

fn odd_multiples(point: &Affine) -> [Affine; A_TABLE_SIZE] {
    let base = Jacobian::from_affine(point);
    let twice = base.double();
    let mut multiples = [base; A_TABLE_SIZE];
    let mut i = 1;
    while i < A_TABLE_SIZE {
        multiples[i] = multiples[i - 1].add(&twice);
        i += 1;
    }
    let mut prefix = [Fe::zero(); A_TABLE_SIZE];
    let mut table = [*point; A_TABLE_SIZE];
    batch_normalize(&multiples, &mut prefix, &mut table);
    table
}

fn static_entry(entry: &[u64; 8]) -> Affine {
    Affine {
        x: Fe([entry[0], entry[1], entry[2], entry[3]]),
        y: Fe([entry[4], entry[5], entry[6], entry[7]]),
    }
}

fn signed_entry(entry: Affine, negative: bool) -> Affine {
    if negative {
        entry.neg()
    } else {
        entry
    }
}

pub fn ecmult(na: &Scalar, a: &Affine, ng: &Scalar) -> Jacobian {
    let mut a1_digits = [0i8; WNAF_BITS];
    let mut a2_digits = [0i8; WNAF_BITS];
    let mut g1_digits = [0i8; WNAF_BITS];
    let mut g2_digits = [0i8; WNAF_BITS];
    let mut a1_length = 0usize;
    let mut a2_length = 0usize;
    let mut a1_negative = false;
    let mut a2_negative = false;
    let mut table = [*a; A_TABLE_SIZE];
    let mut lambda_table = [*a; A_TABLE_SIZE];
    if !na.is_zero() {
        let (a1, a2) = na.split_lambda();
        let (a1_limbs, a1_sign) = magnitude(&a1);
        let (a2_limbs, a2_sign) = magnitude(&a2);
        a1_negative = a1_sign;
        a2_negative = a2_sign;
        a1_length = wnaf(&mut a1_digits, &a1_limbs, A_WINDOW);
        a2_length = wnaf(&mut a2_digits, &a2_limbs, A_WINDOW);
        table = odd_multiples(a);
        let mut i = 0;
        while i < A_TABLE_SIZE {
            lambda_table[i] = table[i].endomorphism();
            i += 1;
        }
    }
    let (g1, g2) = ng.split_lambda();
    let (g1_limbs, g1_negative) = magnitude(&g1);
    let (g2_limbs, g2_negative) = magnitude(&g2);
    let g1_length = wnaf(&mut g1_digits, &g1_limbs, G_WINDOW);
    let g2_length = wnaf(&mut g2_digits, &g2_limbs, G_WINDOW);
    let mut length = a1_length;
    if a2_length > length {
        length = a2_length;
    }
    if g1_length > length {
        length = g1_length;
    }
    if g2_length > length {
        length = g2_length;
    }
    let mut result = Jacobian::infinity();
    let mut bit = length;
    while bit > 0 {
        bit -= 1;
        result = result.double();
        let digit = a1_digits[bit];
        if digit != 0 {
            result = result.add_affine(&signed_entry(table[digit_index(digit)], (digit < 0) != a1_negative));
        }
        let digit = a2_digits[bit];
        if digit != 0 {
            result = result.add_affine(&signed_entry(lambda_table[digit_index(digit)], (digit < 0) != a2_negative));
        }
        let digit = g1_digits[bit];
        if digit != 0 {
            let entry = static_entry(&G_TABLE[digit_index(digit)]);
            result = result.add_affine(&signed_entry(entry, (digit < 0) != g1_negative));
        }
        let digit = g2_digits[bit];
        if digit != 0 {
            let entry = static_entry(&G_LAMBDA_TABLE[digit_index(digit)]);
            result = result.add_affine(&signed_entry(entry, (digit < 0) != g2_negative));
        }
    }
    result
}

impl Projective {
    pub fn identity() -> Projective {
        Projective { x: Fe::zero(), y: Fe::one(), z: Fe::zero() }
    }

    pub fn from_affine(point: &Affine) -> Projective {
        Projective { x: point.x, y: point.y, z: Fe::one() }
    }

    pub fn add(&self, other: &Projective) -> Projective {
        let t0 = self.x.mul(&other.x);
        let t1 = self.y.mul(&other.y);
        let t2 = self.z.mul(&other.z);
        let t3 = self.x.add(&self.y).mul(&other.x.add(&other.y)).sub(&t0.add(&t1));
        let t4 = self.y.add(&self.z).mul(&other.y.add(&other.z)).sub(&t1.add(&t2));
        let y3 = self.x.add(&self.z).mul(&other.x.add(&other.z)).sub(&t0.add(&t2));
        let t0 = t0.double().add(&t0);
        let t2 = t2.mul_word(CURVE_B3);
        let z3 = t1.add(&t2);
        let t1 = t1.sub(&t2);
        let y3 = y3.mul_word(CURVE_B3);
        let x3 = t3.mul(&t1).sub(&t4.mul(&y3));
        let y3 = y3.mul(&t0).add(&t1.mul(&z3));
        let z3 = z3.mul(&t4).add(&t0.mul(&t3));
        Projective { x: x3, y: y3, z: z3 }
    }

    pub fn double(&self) -> Projective {
        let t0 = self.y.sqr();
        let z3 = t0.double().double().double();
        let t1 = self.y.mul(&self.z);
        let t2 = self.z.sqr().mul_word(CURVE_B3);
        let x3 = t2.mul(&z3);
        let y3 = t0.add(&t2);
        let z3 = t1.mul(&z3);
        let t2 = t2.double().add(&t2);
        let t0 = t0.sub(&t2);
        let y3 = t0.mul(&y3).add(&x3);
        let x3 = t0.mul(&self.x.mul(&self.y)).double();
        Projective { x: x3, y: y3, z: z3 }
    }

    pub fn select(mask: u64, chosen: &Projective, otherwise: &Projective) -> Projective {
        Projective {
            x: Fe::select(mask, &chosen.x, &otherwise.x),
            y: Fe::select(mask, &chosen.y, &otherwise.y),
            z: Fe::select(mask, &chosen.z, &otherwise.z),
        }
    }

    pub fn to_affine(&self) -> Option<Affine> {
        if self.z.is_zero() {
            return None;
        }
        let z_inverse = self.z.inv();
        Some(Affine { x: self.x.mul(&z_inverse), y: self.y.mul(&z_inverse) })
    }
}

fn equality_mask(left: u64, right: u64) -> u64 {
    let difference = left ^ right;
    ((difference | 0u64.wrapping_sub(difference)) >> 63).wrapping_sub(1)
}

pub fn ecmult_const(point: &Affine, scalar: &Scalar) -> Projective {
    let base = Projective::from_affine(point);
    let mut table = [Projective::identity(); 16];
    table[1] = base;
    let mut i = 2;
    while i < 16 {
        table[i] = table[i - 1].add(&base);
        i += 1;
    }
    let mut result = Projective::identity();
    let mut window = 64usize;
    while window > 0 {
        window -= 1;
        result = result.double().double().double().double();
        let digit = (scalar.0[window >> 4] >> ((window & 15) * 4)) & 15;
        let mut entry = Projective::identity();
        let mut index = 0;
        while index < 16 {
            entry = Projective::select(equality_mask(index as u64, digit), &table[index], &entry);
            index += 1;
        }
        result = result.add(&entry);
    }
    result
}
