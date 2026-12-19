use crate::consts::BETA;
use crate::field5::Fe5;
use crate::g_table::G128_ODD;
use crate::g_table::G_FAST_TABLE_SIZE;
use crate::g_table::G_FAST_WINDOW;
use crate::g_table::G_ODD;
use crate::scalar::Scalar;

const A_WINDOW: u32 = 5;
const A_TABLE: usize = 8;
const WNAF_LEN: usize = 136;
const CURVE_B: u64 = 7;

#[derive(Clone, Copy)]
pub struct Ge {
    pub x: Fe5,
    pub y: Fe5,
}

#[derive(Clone, Copy)]
pub struct Gej {
    pub x: Fe5,
    pub y: Fe5,
    pub z: Fe5,
    pub infinity: bool,
}

impl Ge {
    pub fn lift_x(x_limbs: &[u64; 4], odd: bool) -> Option<Ge> {
        let x = Fe5::from_limbs4(x_limbs);
        let right = x.sqr().mul(&x).add(&Fe5::from_word(CURVE_B));
        let root = match right.sqrt() {
            Some(value) => value.normalize(),
            None => return None,
        };
        let y = if root.is_odd_normalized() == odd { root } else { root.negate(1).normalize_weak() };
        Some(Ge { x, y })
    }

    pub fn from_limbs4(x: &[u64; 4], y: &[u64; 4]) -> Ge {
        Ge { x: Fe5::from_limbs4(x), y: Fe5::from_limbs4(y) }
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
}

impl Gej {
    pub fn infinity() -> Gej {
        Gej { x: Fe5::zero(), y: Fe5::one(), z: Fe5::zero(), infinity: true }
    }

    pub fn from_ge(point: &Ge) -> Gej {
        Gej { x: point.x, y: point.y, z: Fe5::one(), infinity: false }
    }

    pub fn double_var(&self) -> Gej {
        if self.infinity {
            return *self;
        }
        let z = self.z.mul(&self.y);
        let s = self.y.sqr();
        let l = self.x.sqr().mul_small(3).half();
        let t = s.negate(1).mul(&self.x);
        let x = l.sqr().add(&t).add(&t);
        let s_squared = s.sqr();
        let y = t.add(&x).mul(&l).add(&s_squared).negate(2);
        Gej { x, y, z, infinity: false }
    }

    #[inline(always)]
    fn add_ge_with(&self, other: &Ge, z_for_other: &Fe5) -> (Gej, Fe5) {
        let z12 = z_for_other.sqr();
        let u2 = other.x.mul(&z12);
        let s2 = other.y.mul(&z12).mul(z_for_other);
        let h = self.x.negate(4).add(&u2);
        let i = s2.negate(1).add(&self.y);
        if h.normalizes_to_zero() {
            if i.normalizes_to_zero() {
                return (self.double_var(), Fe5::zero());
            }
            return (Gej::infinity(), Fe5::zero());
        }
        let z = self.z.mul(&h);
        let h2 = h.sqr().negate(1);
        let h3 = h2.mul(&h);
        let t = self.x.mul(&h2);
        let x = i.sqr().add(&h3).add(&t).add(&t);
        let y = t.add(&x).mul(&i).add(&h3.mul(&self.y));
        (Gej { x, y, z, infinity: false }, h)
    }

    pub fn add_ge_var(&self, other: &Ge) -> Gej {
        if self.infinity {
            return Gej::from_ge(other);
        }
        let (sum, _) = self.add_ge_with(other, &self.z);
        sum
    }

    pub fn add_ge_scaled_var(&self, other: &Ge, other_z_inverse: &Fe5) -> Gej {
        if self.infinity {
            let squared = other_z_inverse.sqr();
            let cubed = squared.mul(other_z_inverse);
            return Gej { x: other.x.mul(&squared), y: other.y.mul(&cubed), z: Fe5::one(), infinity: false };
        }
        let scaled_z = self.z.mul(other_z_inverse);
        let (sum, _) = self.add_ge_with(other, &scaled_z);
        sum
    }

    pub fn scale_to_ge(&self, z_inverse: &Fe5) -> Ge {
        let squared = z_inverse.sqr();
        let cubed = squared.mul(z_inverse);
        Ge { x: self.x.mul(&squared), y: self.y.mul(&cubed) }
    }

    pub fn to_ge_var(&self) -> Option<Ge> {
        if self.infinity {
            return None;
        }
        Some(self.scale_to_ge(&self.z.inv_var()))
    }
}

fn odd_multiples(point: &Ge) -> ([Ge; A_TABLE], Fe5) {
    let twice = Gej::from_ge(point).double_var();
    let step = Ge { x: twice.x, y: twice.y };
    let c2 = twice.z.sqr();
    let c3 = c2.mul(&twice.z);
    let first = Ge { x: point.x.mul(&c2), y: point.y.mul(&c3) };
    let mut table = [first; A_TABLE];
    let mut ratios = [twice.z; A_TABLE];
    let mut running = Gej { x: first.x, y: first.y, z: Fe5::one(), infinity: false };
    let mut i = 1;
    while i < A_TABLE {
        let (next, ratio) = running.add_ge_with(&step, &running.z);
        running = next;
        ratios[i] = ratio;
        table[i] = Ge { x: next.x, y: next.y };
        i += 1;
    }
    let global_z = running.z.mul(&twice.z);
    table[A_TABLE - 1].y = table[A_TABLE - 1].y.normalize_weak();
    let mut scale = ratios[A_TABLE - 1];
    i = A_TABLE - 1;
    while i > 0 {
        if i != A_TABLE - 1 {
            scale = scale.mul(&ratios[i]);
        }
        i -= 1;
        let squared = scale.sqr();
        let cubed = squared.mul(&scale);
        table[i] = Ge { x: table[i].x.mul(&squared), y: table[i].y.mul(&cubed) };
    }
    (table, global_z)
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

fn wnaf(digits: &mut [i32; WNAF_LEN], limbs: &[u64; 4], window: u32) -> usize {
    let mut length = 0usize;
    let mut carry = 0u32;
    let mut bit = 0usize;
    while bit < WNAF_LEN {
        if bits_at(limbs, bit, 1) == carry {
            bit += 1;
            continue;
        }
        let mut now = window;
        if (now as usize) > WNAF_LEN - bit {
            now = (WNAF_LEN - bit) as u32;
        }
        let word = bits_at(limbs, bit, now) + carry;
        carry = (word >> (window - 1)) & 1;
        digits[bit] = (word as i32) - ((carry << window) as i32);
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

#[inline(always)]
fn digit_index(digit: i32) -> usize {
    let size = if digit < 0 { -digit } else { digit };
    ((size - 1) >> 1) as usize
}

#[inline(always)]
fn signed(entry: &Ge, negative: bool) -> Ge {
    if negative {
        Ge { x: entry.x, y: entry.y.negate(1) }
    } else {
        *entry
    }
}

#[inline(always)]
fn static_entry(table: &[[u64; 8]; G_FAST_TABLE_SIZE], digit: i32) -> Ge {
    let entry = &table[digit_index(digit)];
    let point = Ge {
        x: Fe5::from_limbs4(&[entry[0], entry[1], entry[2], entry[3]]),
        y: Fe5::from_limbs4(&[entry[4], entry[5], entry[6], entry[7]]),
    };
    signed(&point, digit < 0)
}

pub fn ecmult(na: &Scalar, a: &Ge, ng: &Scalar) -> Gej {
    let mut a1_digits = [0i32; WNAF_LEN];
    let mut a2_digits = [0i32; WNAF_LEN];
    let mut g1_digits = [0i32; WNAF_LEN];
    let mut g2_digits = [0i32; WNAF_LEN];
    let mut a1_length = 0usize;
    let mut a2_length = 0usize;
    let mut a1_negative = false;
    let mut a2_negative = false;
    let mut table = [*a; A_TABLE];
    let mut lambda_x = [a.x; A_TABLE];
    let mut global_z = Fe5::one();
    if !na.is_zero() {
        let (a1, a2) = na.split_lambda();
        let (a1_limbs, a1_sign) = magnitude(&a1);
        let (a2_limbs, a2_sign) = magnitude(&a2);
        a1_negative = a1_sign;
        a2_negative = a2_sign;
        a1_length = wnaf(&mut a1_digits, &a1_limbs, A_WINDOW);
        a2_length = wnaf(&mut a2_digits, &a2_limbs, A_WINDOW);
        let (multiples, z) = odd_multiples(a);
        table = multiples;
        global_z = z;
        let beta = Fe5::from_limbs4(&BETA);
        let mut i = 0;
        while i < A_TABLE {
            lambda_x[i] = table[i].x.mul(&beta);
            i += 1;
        }
    }
    let g1_length = wnaf(&mut g1_digits, &[ng.0[0], ng.0[1], 0, 0], G_FAST_WINDOW);
    let g2_length = wnaf(&mut g2_digits, &[ng.0[2], ng.0[3], 0, 0], G_FAST_WINDOW);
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
    let mut result = Gej::infinity();
    let mut bit = length;
    while bit > 0 {
        bit -= 1;
        result = result.double_var();
        let digit = a1_digits[bit];
        if digit != 0 {
            let entry = signed(&table[digit_index(digit)], (digit < 0) != a1_negative);
            result = result.add_ge_var(&entry);
        }
        let digit = a2_digits[bit];
        if digit != 0 {
            let index = digit_index(digit);
            let entry = signed(&Ge { x: lambda_x[index], y: table[index].y }, (digit < 0) != a2_negative);
            result = result.add_ge_var(&entry);
        }
        let digit = g1_digits[bit];
        if digit != 0 {
            result = result.add_ge_scaled_var(&static_entry(&G_ODD, digit), &global_z);
        }
        let digit = g2_digits[bit];
        if digit != 0 {
            result = result.add_ge_scaled_var(&static_entry(&G128_ODD, digit), &global_z);
        }
    }
    if !result.infinity {
        result.z = result.z.mul(&global_z);
    }
    result
}
