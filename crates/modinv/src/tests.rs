use crate::invert_var;
use crate::jacobi_var;

const PRIME: u64 = (1 << 61) - 1;

fn signed() -> [i64; 2] {
    [PRIME as i64, 0]
}

fn inverse62() -> u64 {
    let mut inverse = PRIME;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(PRIME.wrapping_mul(inverse)));
    }
    inverse & ((1 << 62) - 1)
}

fn times(left: u64, right: u64) -> u64 {
    ((left as u128 * right as u128) % PRIME as u128) as u64
}

#[test]
fn inverses_multiply_to_one_and_symbols_agree_with_euler() {
    let mut value = 3u64;
    for _ in 0..500 {
        value = times(value, 0x1234_5678_9abc_def1).wrapping_add(7) % PRIME;
        let [low, high] = invert_var(&[value as i64, 0], &signed(), inverse62());
        let inverse = (low as u64).wrapping_add((high as u64) << 62);
        assert!(times(value, inverse) == 1);
        let mut power = 1u64;
        let mut base = value;
        let mut exponent = (PRIME - 1) / 2;
        while exponent > 0 {
            if exponent & 1 == 1 {
                power = times(power, base);
            }
            base = times(base, base);
            exponent >>= 1;
        }
        assert!(jacobi_var(&[value as i64, 0], &signed()) == if power == 1 { 1 } else { -1 });
    }
    assert!(invert_var(&[0, 0], &signed(), inverse62()) == [0, 0]);
}
