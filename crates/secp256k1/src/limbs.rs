#[inline(always)]
pub fn adc(left: u64, right: u64, carry: u64) -> (u64, u64) {
    let total = (left as u128) + (right as u128) + (carry as u128);
    (total as u64, (total >> 64) as u64)
}

#[inline(always)]
pub fn sbb(left: u64, right: u64, borrow: u64) -> (u64, u64) {
    let (difference, borrowed) = left.borrowing_sub(right, borrow != 0);
    (difference, borrowed as u64)
}

#[inline(always)]
pub fn add4(left: &[u64; 4], right: &[u64; 4]) -> ([u64; 4], u64) {
    let (l0, carry) = adc(left[0], right[0], 0);
    let (l1, carry) = adc(left[1], right[1], carry);
    let (l2, carry) = adc(left[2], right[2], carry);
    let (l3, carry) = adc(left[3], right[3], carry);
    ([l0, l1, l2, l3], carry)
}

#[inline(always)]
pub fn sub4(left: &[u64; 4], right: &[u64; 4]) -> ([u64; 4], u64) {
    let (l0, borrow) = sbb(left[0], right[0], 0);
    let (l1, borrow) = sbb(left[1], right[1], borrow);
    let (l2, borrow) = sbb(left[2], right[2], borrow);
    let (l3, borrow) = sbb(left[3], right[3], borrow);
    ([l0, l1, l2, l3], borrow)
}

#[inline(always)]
pub fn select4(mask: u64, chosen: &[u64; 4], otherwise: &[u64; 4]) -> [u64; 4] {
    [
        (chosen[0] & mask) | (otherwise[0] & !mask),
        (chosen[1] & mask) | (otherwise[1] & !mask),
        (chosen[2] & mask) | (otherwise[2] & !mask),
        (chosen[3] & mask) | (otherwise[3] & !mask),
    ]
}

#[inline(always)]
pub fn mask_from_bit(bit: u64) -> u64 {
    0u64.wrapping_sub(bit & 1)
}

#[inline(always)]
pub fn is_zero4(value: &[u64; 4]) -> bool {
    (value[0] | value[1] | value[2] | value[3]) == 0
}

#[inline(always)]
pub fn equal4(left: &[u64; 4], right: &[u64; 4]) -> bool {
    ((left[0] ^ right[0]) | (left[1] ^ right[1]) | (left[2] ^ right[2]) | (left[3] ^ right[3])) == 0
}

#[inline(always)]
pub fn less_than4(left: &[u64; 4], right: &[u64; 4]) -> bool {
    let (_, borrow) = sub4(left, right);
    borrow == 1
}

#[inline(always)]
pub fn mac(accumulator: u64, left: u64, right: u64, carry: u64) -> (u64, u64) {
    let total = (left as u128) * (right as u128) + (accumulator as u128) + (carry as u128);
    (total as u64, (total >> 64) as u64)
}

#[inline(always)]
pub fn mul_wide(left: &[u64; 4], right: &[u64; 4]) -> [u64; 8] {
    let (p0, carry) = mac(0, left[0], right[0], 0);
    let (p1, carry) = mac(0, left[0], right[1], carry);
    let (p2, carry) = mac(0, left[0], right[2], carry);
    let (p3, p4) = mac(0, left[0], right[3], carry);
    let (p1, carry) = mac(p1, left[1], right[0], 0);
    let (p2, carry) = mac(p2, left[1], right[1], carry);
    let (p3, carry) = mac(p3, left[1], right[2], carry);
    let (p4, p5) = mac(p4, left[1], right[3], carry);
    let (p2, carry) = mac(p2, left[2], right[0], 0);
    let (p3, carry) = mac(p3, left[2], right[1], carry);
    let (p4, carry) = mac(p4, left[2], right[2], carry);
    let (p5, p6) = mac(p5, left[2], right[3], carry);
    let (p3, carry) = mac(p3, left[3], right[0], 0);
    let (p4, carry) = mac(p4, left[3], right[1], carry);
    let (p5, carry) = mac(p5, left[3], right[2], carry);
    let (p6, p7) = mac(p6, left[3], right[3], carry);
    [p0, p1, p2, p3, p4, p5, p6, p7]
}

pub fn from_be_bytes32(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let mut limb = 0u64;
        let mut j = 0;
        while j < 8 {
            limb = (limb << 8) | (bytes[i * 8 + j] as u64);
            j += 1;
        }
        limbs[3 - i] = limb;
        i += 1;
    }
    limbs
}

pub fn to_be_bytes32(limbs: &[u64; 4]) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let mut i = 0;
    while i < 4 {
        let limb = limbs[3 - i];
        let mut j = 0;
        while j < 8 {
            bytes[i * 8 + j] = (limb >> (56 - 8 * j)) as u8;
            j += 1;
        }
        i += 1;
    }
    bytes
}
