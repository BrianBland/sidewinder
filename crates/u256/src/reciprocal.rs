const fn seeds() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut index = 0usize;
    while index < 256 {
        table[index] = (0x7fd00 / (index as u32 + 256)) as u16;
        index += 1;
    }
    table
}

const SEEDS: [u16; 256] = seeds();

#[inline(always)]
fn high(left: u64, right: u64) -> u64 {
    (((left as u128) * (right as u128)) >> 64) as u64
}

#[inline(always)]
pub(crate) fn of_limb(divisor: u64) -> u64 {
    let odd = divisor & 1;
    let forty = (divisor >> 24) + 1;
    let half = (divisor >> 1) + odd;
    let seed = SEEDS[((divisor >> 55) & 0xff) as usize] as u64;
    let first = (seed << 11).wrapping_sub(seed.wrapping_mul(seed).wrapping_mul(forty) >> 40).wrapping_sub(1);
    let second = (first << 13).wrapping_add(first.wrapping_mul((1u64 << 60).wrapping_sub(first.wrapping_mul(forty))) >> 47);
    let error = ((second >> 1) & 0u64.wrapping_sub(odd)).wrapping_sub(second.wrapping_mul(half));
    let third = (second << 31).wrapping_add(high(second, error) >> 1);
    let (_, carried) = third.carrying_mul(divisor, divisor);
    third.wrapping_sub(carried).wrapping_sub(divisor)
}

#[inline(always)]
pub(crate) fn of_pair(upper: u64, lower: u64) -> u64 {
    let mut inverse = of_limb(upper);
    let (mut rest, over) = upper.wrapping_mul(inverse).overflowing_add(lower);
    if over {
        inverse = inverse.wrapping_sub(1);
        if rest >= upper {
            inverse = inverse.wrapping_sub(1);
            rest = rest.wrapping_sub(upper);
        }
        rest = rest.wrapping_sub(upper);
    }
    let (low, top) = inverse.carrying_mul(lower, 0);
    let (rest, over) = rest.overflowing_add(top);
    if over {
        inverse = inverse.wrapping_sub(1);
        if rest > upper || (rest == upper && low >= lower) {
            inverse = inverse.wrapping_sub(1);
        }
    }
    inverse
}

#[inline(always)]
pub(crate) fn divide_two(upper: u64, lower: u64, divisor: u64, inverse: u64) -> (u64, u64) {
    let (low, top) = inverse.carrying_mul(upper, lower);
    let mut digit = top.wrapping_add(upper).wrapping_add(1);
    let mut rest = lower.wrapping_sub(digit.wrapping_mul(divisor));
    let much = rest > low;
    digit = digit.wrapping_sub(much as u64);
    rest = rest.wrapping_add(if much { divisor } else { 0 });
    if rest >= divisor {
        core::hint::cold_path();
        digit = digit.wrapping_add(1);
        rest = rest.wrapping_sub(divisor);
    }
    (digit, rest)
}

#[inline(always)]
pub(crate) fn divide_three(high: u64, middle: u64, low: u64, upper: u64, lower: u64, inverse: u64) -> (u64, u64, u64) {
    let (below, top) = inverse.carrying_mul(high, middle);
    let mut digit = top.wrapping_add(high);
    let divisor = ((upper as u128) << 64) | (lower as u128);
    let left = middle.wrapping_sub(digit.wrapping_mul(upper));
    let mut rest = (((left as u128) << 64) | (low as u128)).wrapping_sub((lower as u128) * (digit as u128)).wrapping_sub(divisor);
    digit = digit.wrapping_add(1);
    let much = (rest >> 64) as u64 >= below;
    digit = digit.wrapping_sub(much as u64);
    rest = rest.wrapping_add(if much { divisor } else { 0 });
    if rest >= divisor {
        core::hint::cold_path();
        digit = digit.wrapping_add(1);
        rest = rest.wrapping_sub(divisor);
    }
    (digit, (rest >> 64) as u64, rest as u64)
}
