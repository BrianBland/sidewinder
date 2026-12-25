use crate::cells_setup::MODULUS;
use crate::cells_setup::MODULUS_INVERSE;
use crate::cells_setup::ONE;
use crate::cells_setup::R_SQUARED;

pub type Element = [u64; 4];

pub const ZERO: Element = [0; 4];

fn at_least(value: &Element, other: &Element) -> bool {
    let mut index: usize = 4;
    while index > 0 {
        index -= 1;
        if value[index] != other[index] {
            return value[index] > other[index];
        }
    }
    true
}

fn minus(value: &Element, other: &Element) -> (Element, bool) {
    let mut out = ZERO;
    let mut borrow = false;
    let mut index: usize = 0;
    while index < 4 {
        let (first, under) = value[index].overflowing_sub(other[index]);
        let (second, again) = first.overflowing_sub(if borrow { 1 } else { 0 });
        out[index] = second;
        borrow = under || again;
        index += 1;
    }
    (out, borrow)
}

fn plus(value: &Element, other: &Element) -> Element {
    let mut out = ZERO;
    let mut carry = false;
    let mut index: usize = 0;
    while index < 4 {
        let (first, over) = value[index].overflowing_add(other[index]);
        let (second, again) = first.overflowing_add(if carry { 1 } else { 0 });
        out[index] = second;
        carry = over || again;
        index += 1;
    }
    out
}

pub fn add(left: &Element, right: &Element) -> Element {
    let sum = plus(left, right);
    if at_least(&sum, &MODULUS) { minus(&sum, &MODULUS).0 } else { sum }
}

pub fn sub(left: &Element, right: &Element) -> Element {
    let (difference, under) = minus(left, right);
    if under { plus(&difference, &MODULUS) } else { difference }
}

pub fn mul(left: &Element, right: &Element) -> Element {
    let mut wide = [0u64; 5];
    let mut outer: usize = 0;
    while outer < 4 {
        let mut carry: u128 = 0;
        let mut inner: usize = 0;
        while inner < 4 {
            let total = wide[inner] as u128 + left[inner] as u128 * right[outer] as u128 + carry;
            wide[inner] = total as u64;
            carry = total >> 64;
            inner += 1;
        }
        let top = wide[4] as u128 + carry;
        let factor = wide[0].wrapping_mul(MODULUS_INVERSE);
        carry = (wide[0] as u128 + factor as u128 * MODULUS[0] as u128) >> 64;
        inner = 1;
        while inner < 4 {
            let total = wide[inner] as u128 + factor as u128 * MODULUS[inner] as u128 + carry;
            wide[inner - 1] = total as u64;
            carry = total >> 64;
            inner += 1;
        }
        let last = top + carry;
        wide[3] = last as u64;
        wide[4] = (last >> 64) as u64;
        outer += 1;
    }
    let out = [wide[0], wide[1], wide[2], wide[3]];
    if at_least(&out, &MODULUS) { minus(&out, &MODULUS).0 } else { out }
}

pub fn from_bytes(bytes: &[u8]) -> Option<Element> {
    if bytes.len() != 32 {
        return None;
    }
    let mut plain = ZERO;
    let mut index: usize = 0;
    while index < 32 {
        plain[3 - index / 8] = plain[3 - index / 8] << 8 | bytes[index] as u64;
        index += 1;
    }
    if at_least(&plain, &MODULUS) { None } else { Some(mul(&plain, &R_SQUARED)) }
}

pub fn reduced(bytes: &[u8; 32]) -> Element {
    let mut plain = ZERO;
    let mut index: usize = 0;
    while index < 32 {
        plain[3 - index / 8] = plain[3 - index / 8] << 8 | bytes[index] as u64;
        index += 1;
    }
    while at_least(&plain, &MODULUS) {
        plain = minus(&plain, &MODULUS).0;
    }
    mul(&plain, &R_SQUARED)
}

pub fn to_bytes(value: &Element) -> [u8; 32] {
    let plain = mul(value, &[1, 0, 0, 0]);
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        out[index] = (plain[3 - index / 8] >> (56 - 8 * (index % 8))) as u8;
        index += 1;
    }
    out
}

pub fn power(base: &Element, exponent: &Element) -> Element {
    let mut out = ONE;
    let mut bit: usize = 256;
    while bit > 0 {
        bit -= 1;
        out = mul(&out, &out);
        if exponent[bit / 64] >> (bit % 64) & 1 == 1 {
            out = mul(&out, base);
        }
    }
    out
}

pub fn invert(value: &Element) -> Element {
    power(value, &[MODULUS[0] - 2, MODULUS[1], MODULUS[2], MODULUS[3]])
}

pub fn invert_all(values: &[Element]) -> Vec<Element> {
    let mut before: Vec<Element> = Vec::with_capacity(values.len());
    let mut total = ONE;
    let mut index: usize = 0;
    while index < values.len() {
        before.push(total);
        total = mul(&total, &values[index]);
        index += 1;
    }
    let mut rest = invert(&total);
    while index > 0 {
        index -= 1;
        before[index] = mul(&before[index], &rest);
        rest = mul(&rest, &values[index]);
    }
    before
}

pub fn reverse_bits(index: usize, bits: usize) -> usize {
    let mut out: usize = 0;
    let mut at: usize = 0;
    while at < bits {
        out = out << 1 | (index >> at & 1);
        at += 1;
    }
    out
}

pub fn transform(values: &mut [Element], roots: &[Element]) {
    let size = values.len();
    let mut half = size / 2;
    while half > 0 {
        let stride = roots.len() / (2 * half);
        let mut start: usize = 0;
        while start < size {
            let mut offset: usize = 0;
            while offset < half {
                let left = values[start + offset];
                let right = values[start + offset + half];
                values[start + offset] = add(&left, &right);
                values[start + offset + half] = mul(&sub(&left, &right), &roots[offset * stride]);
                offset += 1;
            }
            start += 2 * half;
        }
        half /= 2;
    }
}

pub fn untransform(values: &mut [Element], inverse_roots: &[Element], scale: &Element) {
    let size = values.len();
    let mut half: usize = 1;
    while half < size {
        let stride = inverse_roots.len() / (2 * half);
        let mut start: usize = 0;
        while start < size {
            let mut offset: usize = 0;
            while offset < half {
                let left = values[start + offset];
                let right = mul(&values[start + offset + half], &inverse_roots[offset * stride]);
                values[start + offset] = add(&left, &right);
                values[start + offset + half] = sub(&left, &right);
                offset += 1;
            }
            start += 2 * half;
        }
        half *= 2;
    }
    let mut index: usize = 0;
    while index < size {
        values[index] = mul(&values[index], scale);
        index += 1;
    }
}
