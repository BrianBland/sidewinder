pub fn from_be_slice(bytes: &[u8], offset: usize) -> [u64; 4] {
    let mut out = [0u64; 4];
    for limb in 0..4 {
        let start = offset + 24 - limb * 8;
        let mut word = 0u64;
        for index in 0..8 {
            word = (word << 8) | (bytes[start + index] as u64);
        }
        out[limb] = word;
    }
    out
}

pub fn is_zero(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

pub fn equal(a: &[u64; 4], b: &[u64; 4]) -> bool {
    ((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3])) == 0
}

pub fn less_than(a: &[u64; 4], b: &[u64; 4]) -> bool {
    let mut index = 4usize;
    while index > 0 {
        index -= 1;
        if a[index] < b[index] {
            return true;
        }
        if a[index] > b[index] {
            return false;
        }
    }
    false
}

pub fn add(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let (limb0, carry0) = a[0].carrying_add(b[0], false);
    let (limb1, carry1) = a[1].carrying_add(b[1], carry0);
    let (limb2, carry2) = a[2].carrying_add(b[2], carry1);
    let (limb3, carry3) = a[3].carrying_add(b[3], carry2);
    ([limb0, limb1, limb2, limb3], carry3)
}

pub fn sub(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let (limb0, borrow0) = a[0].borrowing_sub(b[0], false);
    let (limb1, borrow1) = a[1].borrowing_sub(b[1], borrow0);
    let (limb2, borrow2) = a[2].borrowing_sub(b[2], borrow1);
    let (limb3, borrow3) = a[3].borrowing_sub(b[3], borrow2);
    ([limb0, limb1, limb2, limb3], borrow3)
}

pub fn mod_add(a: &[u64; 4], b: &[u64; 4], modulus: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = add(a, b);
    if carry || !less_than(&sum, modulus) {
        let (reduced, _) = sub(&sum, modulus);
        reduced
    } else {
        sum
    }
}

pub fn mod_sub(a: &[u64; 4], b: &[u64; 4], modulus: &[u64; 4]) -> [u64; 4] {
    let (difference, borrow) = sub(a, b);
    if borrow {
        let (wrapped, _) = add(&difference, modulus);
        wrapped
    } else {
        difference
    }
}

pub fn montgomery_mul(a: &[u64; 4], b: &[u64; 4], modulus: &[u64; 4], negated_inverse: u64) -> [u64; 4] {
    let mut acc = [0u64; 4];
    let mut acc_top = 0u64;
    for outer in 0..4 {
        let multiplier = b[outer];
        let mut product_carry = 0u64;
        for inner in 0..4 {
            let (low, high) = a[inner].carrying_mul_add(multiplier, acc[inner], product_carry);
            acc[inner] = low;
            product_carry = high;
        }
        let (top, top_overflow) = acc_top.overflowing_add(product_carry);
        let factor = acc[0].wrapping_mul(negated_inverse);
        let (_, first_high) = factor.carrying_mul_add(modulus[0], acc[0], 0u64);
        let mut reduce_carry = first_high;
        for inner in 1..4 {
            let (low, high) = factor.carrying_mul_add(modulus[inner], acc[inner], reduce_carry);
            acc[inner - 1] = low;
            reduce_carry = high;
        }
        let (last, last_overflow) = top.overflowing_add(reduce_carry);
        acc[3] = last;
        acc_top = (top_overflow as u64) + (last_overflow as u64);
    }
    if acc_top != 0 || !less_than(&acc, modulus) {
        let (reduced, _) = sub(&acc, modulus);
        reduced
    } else {
        acc
    }
}
