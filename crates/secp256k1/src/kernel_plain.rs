const FOLD: u64 = 0x1000003d1;

#[inline(always)]
fn fold(limbs: &mut [u64; 4], first: u64) {
    let mut carry = first;
    let mut index = 0;
    while index < 4 {
        let (sum, over) = limbs[index].overflowing_add(carry);
        limbs[index] = sum;
        carry = over as u64;
        index += 1;
    }
    limbs[0] = limbs[0].wrapping_add(carry.wrapping_mul(FOLD));
}

#[inline(always)]
pub fn add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    let mut index = 0;
    while index < 4 {
        let sum = (a[index] as u128) + (b[index] as u128) + (carry as u128);
        out[index] = sum as u64;
        carry = (sum >> 64) as u64;
        index += 1;
    }
    fold(&mut out, carry.wrapping_mul(FOLD));
    out
}

#[inline(always)]
pub fn sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    let mut index = 0;
    while index < 4 {
        let (first, under) = a[index].overflowing_sub(b[index]);
        let (second, again) = first.overflowing_sub(borrow);
        out[index] = second;
        borrow = (under | again) as u64;
        index += 1;
    }
    borrow = borrow.wrapping_mul(FOLD);
    index = 0;
    while index < 4 {
        let (value, under) = out[index].overflowing_sub(borrow);
        out[index] = value;
        borrow = under as u64;
        index += 1;
    }
    out[0] = out[0].wrapping_sub(borrow.wrapping_mul(FOLD));
    out
}

pub fn mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let wide = crate::limbs::mul_wide(a, b);
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    let mut index = 0;
    while index < 4 {
        let value = (wide[index] as u128) + (wide[index + 4] as u128) * (FOLD as u128) + (carry as u128);
        out[index] = value as u64;
        carry = (value >> 64) as u64;
        index += 1;
    }
    let top = (carry as u128) * (FOLD as u128);
    let (low, over) = out[0].overflowing_add(top as u64);
    out[0] = low;
    let mut more = ((top >> 64) as u64) + (over as u64);
    index = 1;
    while index < 4 {
        let (sum, over) = out[index].overflowing_add(more);
        out[index] = sum;
        more = over as u64;
        index += 1;
    }
    fold(&mut out, more.wrapping_mul(FOLD));
    out
}

pub fn sqr(a: &[u64; 4]) -> [u64; 4] {
    mul(a, a)
}

pub fn sqr_times(a: &[u64; 4], count: u32) -> [u64; 4] {
    let mut value = *a;
    let mut index = 0;
    while index < count {
        value = sqr(&value);
        index += 1;
    }
    value
}

#[inline(always)]
pub fn fetch(_entry: &[u64; 8]) {}
