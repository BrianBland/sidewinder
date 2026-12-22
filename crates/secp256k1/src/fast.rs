use crate::consts::BETA;
use crate::field4::Fe4;
use crate::g_table::G128_ODD;
use crate::g_table::G_FAST_TABLE_SIZE;
use crate::g_table::G_FAST_WINDOW;
use crate::g_table::G_ODD;
use crate::kernel::fetch;
use crate::scalar::Scalar;

const A_WINDOW: u32 = 5;
const A_TABLE: usize = 8;
const DIGITS: usize = 32;
const CURVE_B: Fe4 = Fe4([7, 0, 0, 0]);

#[derive(Clone, Copy)]
pub struct Ge {
    pub x: Fe4,
    pub y: Fe4,
}

#[derive(Clone, Copy)]
pub struct Gej {
    pub x: Fe4,
    pub y: Fe4,
    pub z: Fe4,
    pub infinity: bool,
}

impl Ge {
    pub fn lift_x(x_limbs: &[u64; 4], odd: bool) -> Option<Ge> {
        let x = Fe4(*x_limbs);
        let right = x.sqr().mul(&x).add(&CURVE_B);
        let root = match right.sqrt() {
            Some(value) => value.normalize(),
            None => return None,
        };
        let y = if ((root.0[0] & 1) == 1) == odd { root } else { root.neg() };
        Some(Ge { x, y })
    }

    pub fn from_limbs4(x: &[u64; 4], y: &[u64; 4]) -> Ge {
        Ge { x: Fe4(*x), y: Fe4(*y) }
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
        Gej { x: Fe4::ZERO, y: Fe4::ONE, z: Fe4::ZERO, infinity: true }
    }

    #[inline(always)]
    pub fn double_times(&mut self, count: u32) {
        if self.infinity {
            return;
        }
        let mut x = self.x;
        let mut y = self.y;
        let mut z = self.z;
        let mut index = 0;
        while index < count {
            z = z.mul(&y);
            let s = y.sqr();
            let xx = x.sqr();
            let t = x.mul(&s);
            let l = xx.add(&xx.half());
            x = l.sqr().sub(&t.twice());
            y = l.mul(&t.sub(&x)).sub(&s.sqr());
            index += 1;
        }
        self.x = x;
        self.y = y;
        self.z = z;
    }

    #[inline(always)]
    fn add_in_frame(&mut self, other: &Ge, frame: &Fe4) {
        let zz = frame.sqr();
        let h = other.x.mul(&zz).sub(&self.x);
        let r = other.y.mul(frame).mul(&zz).sub(&self.y);
        if h.is_zero() {
            if r.is_zero() {
                self.double_times(1);
            } else {
                *self = Gej::infinity();
            }
            return;
        }
        let hh = h.sqr();
        let hhh = h.mul(&hh);
        let v = self.x.mul(&hh);
        let x = r.sqr().sub(&hhh).sub(&v.twice());
        self.y = r.mul(&v.sub(&x)).sub(&self.y.mul(&hhh));
        self.z = self.z.mul(&h);
        self.x = x;
    }

    #[inline(always)]
    fn add_ge(&mut self, other: &Ge) {
        if self.infinity {
            *self = Gej { x: other.x, y: other.y, z: Fe4::ONE, infinity: false };
            return;
        }
        let frame = self.z;
        self.add_in_frame(other, &frame);
    }

    #[inline(always)]
    fn add_ge_scaled(&mut self, other: &Ge, scale: &Fe4) {
        if self.infinity {
            let squared = scale.sqr();
            let cubed = squared.mul(scale);
            *self = Gej { x: other.x.mul(&squared), y: other.y.mul(&cubed), z: Fe4::ONE, infinity: false };
            return;
        }
        let frame = self.z.mul(scale);
        self.add_in_frame(other, &frame);
    }

    pub fn scale_to_ge(&self, z_inverse: &Fe4) -> Ge {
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

fn odd_multiples(point: &Ge) -> ([Ge; A_TABLE], Fe4) {
    let xx = point.x.sqr();
    let yy = point.y.sqr();
    let slope = xx.add(&xx.half());
    let first = Ge { x: point.x.mul(&yy), y: yy.sqr() };
    let mut step_x = slope.sqr().sub(&first.x.twice());
    let mut step_y = slope.mul(&first.x.sub(&step_x)).sub(&first.y);
    let mut table = [first; A_TABLE];
    let mut ratios = [Fe4::ONE; A_TABLE];
    let mut last = first;
    let mut i = 1;
    while i < A_TABLE {
        let h = step_x.sub(&last.x);
        let r = step_y.sub(&last.y);
        let hh = h.sqr();
        let hhh = h.mul(&hh);
        let v = last.x.mul(&hh);
        let x = r.sqr().sub(&hhh).sub(&v.twice());
        let y = r.mul(&v.sub(&x)).sub(&last.y.mul(&hhh));
        step_x = v.add(&hhh);
        step_y = step_y.mul(&hhh);
        last = Ge { x, y };
        table[i] = last;
        ratios[i] = h;
        i += 1;
    }
    let mut scale = ratios[A_TABLE - 1];
    i = A_TABLE - 1;
    while i > 0 {
        i -= 1;
        let squared = scale.sqr();
        let cubed = squared.mul(&scale);
        table[i] = Ge { x: table[i].x.mul(&squared), y: table[i].y.mul(&cubed) };
        if i > 0 {
            scale = scale.mul(&ratios[i]);
        }
    }
    (table, point.y.mul(&scale))
}

#[derive(Clone, Copy)]
struct Digits {
    places: [u8; DIGITS],
    values: [i16; DIGITS],
    count: usize,
}

impl Digits {
    const NONE: Digits = Digits { places: [0; DIGITS], values: [0; DIGITS], count: 0 };

    #[inline(always)]
    fn recode(&mut self, limbs: &[u64; 2], window: u32) {
        let mut rest = (limbs[0] as u128) | ((limbs[1] as u128) << 64);
        let mut place = 0u32;
        while rest != 0 && self.count < DIGITS {
            let skip = rest.trailing_zeros();
            rest >>= skip;
            place += skip;
            let word = (rest as u32) & ((1 << window) - 1);
            let high = word >> (window - 1);
            rest = (rest >> window) + (high as u128);
            self.places[self.count] = place as u8;
            self.values[self.count] = (word as i32 - ((high << window) as i32)) as i16;
            self.count += 1;
            place += window;
        }
    }

    #[inline(always)]
    fn place(&self) -> i32 {
        if self.count == 0 || self.count > DIGITS { -1 } else { self.places[self.count - 1] as i32 }
    }

    #[inline(always)]
    fn value(&self) -> i32 {
        if self.count == 0 || self.count > DIGITS { 1 } else { self.values[self.count - 1] as i32 }
    }
}

fn magnitude(value: &Scalar) -> ([u64; 2], bool) {
    let high = value.is_high();
    let size = if high { value.neg().0 } else { value.0 };
    ([size[0], size[1]], high)
}

#[inline(always)]
fn digit_index(digit: i32) -> usize {
    let size = if digit < 0 { -digit } else { digit };
    ((size - 1) >> 1) as usize
}

#[inline(always)]
fn signed(x: Fe4, y: Fe4, negative: bool) -> Ge {
    Ge { x, y: if negative { y.neg() } else { y } }
}

#[inline(always)]
fn static_entry(table: &[[u64; 8]; G_FAST_TABLE_SIZE], digit: i32) -> Ge {
    let entry = &table[digit_index(digit)];
    signed(Fe4([entry[0], entry[1], entry[2], entry[3]]), Fe4([entry[4], entry[5], entry[6], entry[7]]), digit < 0)
}

#[inline(always)]
fn fetch_next(table: &'static [[u64; 8]; G_FAST_TABLE_SIZE], digits: &Digits) {
    if digits.count != 0 {
        fetch(&table[digit_index(digits.value())]);
    }
}

pub fn ecmult(na: &Scalar, a: &Ge, ng: &Scalar) -> Gej {
    let mut a1 = Digits::NONE;
    let mut a2 = Digits::NONE;
    let mut g1 = Digits::NONE;
    let mut g2 = Digits::NONE;
    g1.recode(&[ng.0[0], ng.0[1]], G_FAST_WINDOW);
    g2.recode(&[ng.0[2], ng.0[3]], G_FAST_WINDOW);
    fetch_next(&G_ODD, &g1);
    fetch_next(&G128_ODD, &g2);
    let mut a1_negative = false;
    let mut a2_negative = false;
    let mut table = [*a; A_TABLE];
    let mut lambda_x = [a.x; A_TABLE];
    let mut global_z = Fe4::ONE;
    if !na.is_zero() {
        let (first, second) = na.split_lambda();
        let (first, first_sign) = magnitude(&first);
        let (second, second_sign) = magnitude(&second);
        a1_negative = first_sign;
        a2_negative = second_sign;
        a1.recode(&first, A_WINDOW);
        a2.recode(&second, A_WINDOW);
        let (multiples, z) = odd_multiples(a);
        table = multiples;
        global_z = z;
        let mut i = 0;
        while i < A_TABLE {
            lambda_x[i] = table[i].x.mul(&Fe4(BETA));
            i += 1;
        }
    }
    let mut result = Gej::infinity();
    let mut place = 0i32;
    loop {
        let (p1, p2, p3, p4) = (a1.place(), a2.place(), g1.place(), g2.place());
        let mut next = if p1 > p2 { p1 } else { p2 };
        next = if p3 > next { p3 } else { next };
        next = if p4 > next { p4 } else { next };
        if next < 0 {
            break;
        }
        result.double_times((place - next) as u32);
        place = next;
        if p1 == next {
            let digit = a1.value();
            a1.count -= 1;
            let entry = &table[digit_index(digit)];
            result.add_ge(&signed(entry.x, entry.y, (digit < 0) != a1_negative));
        }
        if p2 == next {
            let digit = a2.value();
            a2.count -= 1;
            let index = digit_index(digit);
            result.add_ge(&signed(lambda_x[index], table[index].y, (digit < 0) != a2_negative));
        }
        if p3 == next {
            let digit = g1.value();
            g1.count -= 1;
            fetch_next(&G_ODD, &g1);
            result.add_ge_scaled(&static_entry(&G_ODD, digit), &global_z);
        }
        if p4 == next {
            let digit = g2.value();
            g2.count -= 1;
            fetch_next(&G128_ODD, &g2);
            result.add_ge_scaled(&static_entry(&G128_ODD, digit), &global_z);
        }
    }
    result.double_times(place as u32);
    if !result.infinity {
        result.z = result.z.mul(&global_z);
    }
    result
}
