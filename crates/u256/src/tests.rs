use crate::mul_full;
use crate::slot;
use crate::vectors::*;
use crate::U256;
use crate::U512;
use crate::{Divisor, Modulus};

fn word(row: &[u64], at: usize) -> U256 {
    U256([row[at], row[at + 1], row[at + 2], row[at + 3]])
}

fn wide(row: &[u64], at: usize) -> U512 {
    U512([
        row[at],
        row[at + 1],
        row[at + 2],
        row[at + 3],
        row[at + 4],
        row[at + 5],
        row[at + 6],
        row[at + 7],
    ])
}

fn same(found: U256, expected: U256) -> bool {
    found.0[0] == expected.0[0]
        && found.0[1] == expected.0[1]
        && found.0[2] == expected.0[2]
        && found.0[3] == expected.0[3]
}

fn same_wide(found: U512, expected: U512) -> bool {
    let mut index = 0usize;
    while index < 8 {
        if found.0[index] != expected.0[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn flagged(row: &[u64], at: usize, flag: u64) -> bool {
    (row[at] & flag) != 0
}

#[test]
fn add_matches_vectors() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let a = word(row, ARITH_A);
        let b = word(row, ARITH_B);
        assert!(same(a.add(b), word(row, ARITH_ADD)));
        let (sum, carried) = a.overflowing_add(b);
        assert!(same(sum, word(row, ARITH_ADD)));
        assert!(carried == flagged(row, ARITH_FLAGS, ARITH_FLAG_ADD_CARRY));
        index += 1;
    }
}

#[test]
fn sub_matches_vectors() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let a = word(row, ARITH_A);
        let b = word(row, ARITH_B);
        assert!(same(a.sub(b), word(row, ARITH_SUB)));
        let (difference, borrowed) = a.overflowing_sub(b);
        assert!(same(difference, word(row, ARITH_SUB)));
        assert!(borrowed == flagged(row, ARITH_FLAGS, ARITH_FLAG_SUB_BORROW));
        index += 1;
    }
}

#[test]
fn mul_matches_vectors() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let a = word(row, ARITH_A);
        let b = word(row, ARITH_B);
        assert!(same(a.mul(b), word(row, ARITH_MUL)));
        index += 1;
    }
}

#[test]
fn mul_full_matches_vectors() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let a = word(row, ARITH_A);
        let b = word(row, ARITH_B);
        assert!(same_wide(mul_full(a, b), wide(row, ARITH_FULL)));
        index += 1;
    }
}

#[test]
fn div_and_rem_match_vectors() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let a = word(row, ARITH_A);
        let b = word(row, ARITH_B);
        assert!(same(a.div(b), word(row, ARITH_DIV)));
        assert!(same(a.rem(b), word(row, ARITH_REM)));
        index += 1;
    }
}

#[test]
fn div_and_rem_match_limb_edge_vectors() {
    let mut index = 0usize;
    while index < DIVISION_COUNT {
        let row = &DIVISION[index];
        let a = word(row, DIVISION_A);
        let b = word(row, DIVISION_B);
        let (quotient, remainder) = a.div_rem(b);
        assert!(same(quotient, word(row, DIVISION_DIV)));
        assert!(same(remainder, word(row, DIVISION_REM)));
        assert!(same(a.div(b), word(row, DIVISION_DIV)));
        assert!(same(a.rem(b), word(row, DIVISION_REM)));
        let known = Divisor::new(b);
        assert_eq!((a.div_by(&known), a.rem_by(&known)), (quotient, remainder));
        index += 1;
    }
}

#[test]
fn sdiv_and_smod_match_vectors() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let a = word(row, ARITH_A);
        let b = word(row, ARITH_B);
        assert!(same(a.sdiv(b), word(row, ARITH_SDIV)));
        assert!(same(a.smod(b), word(row, ARITH_SMOD)));
        index += 1;
    }
}

#[test]
fn bitwise_matches_vectors() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let a = word(row, ARITH_A);
        let b = word(row, ARITH_B);
        assert!(same(a.and(b), word(row, ARITH_AND)));
        assert!(same(a.or(b), word(row, ARITH_OR)));
        assert!(same(a.xor(b), word(row, ARITH_XOR)));
        index += 1;
    }
}

#[test]
fn comparisons_match_vectors() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let a = word(row, ARITH_A);
        let b = word(row, ARITH_B);
        assert!(a.lt(b) == flagged(row, ARITH_FLAGS, ARITH_FLAG_LT));
        assert!(a.gt(b) == flagged(row, ARITH_FLAGS, ARITH_FLAG_GT));
        assert!(a.slt(b) == flagged(row, ARITH_FLAGS, ARITH_FLAG_SLT));
        assert!(a.sgt(b) == flagged(row, ARITH_FLAGS, ARITH_FLAG_SGT));
        assert!(a.eq(b) == flagged(row, ARITH_FLAGS, ARITH_FLAG_EQ));
        index += 1;
    }
}

#[test]
fn reduce_matches_vectors() {
    let mut index = 0usize;
    while index < REDUCE_COUNT {
        let row = &REDUCE[index];
        let value = wide(row, REDUCE_VALUE);
        let modulus = word(row, REDUCE_MODULUS);
        assert!(same(value.rem_u256(modulus), word(row, REDUCE_REM)));
        index += 1;
    }
}

#[test]
fn addmod_matches_vectors() {
    let mut index = 0usize;
    while index < MODULAR_COUNT {
        let row = &MODULAR[index];
        let a = word(row, MODULAR_A);
        let b = word(row, MODULAR_B);
        let m = word(row, MODULAR_M);
        assert!(same(a.addmod(b, m), word(row, MODULAR_ADDMOD)));
        index += 1;
    }
}

#[test]
fn mulmod_matches_vectors() {
    let mut index = 0usize;
    while index < MODULAR_COUNT {
        let row = &MODULAR[index];
        let a = word(row, MODULAR_A);
        let b = word(row, MODULAR_B);
        let m = word(row, MODULAR_M);
        assert!(same(a.mulmod(b, m), word(row, MODULAR_MULMOD)));
        assert!(same(Modulus::new(m).mulmod(a, b), word(row, MODULAR_MULMOD)));
        index += 1;
    }
}

#[test]
fn exp_matches_vectors() {
    let mut index = 0usize;
    while index < EXP_COUNT {
        let row = &EXP[index];
        let base = word(row, EXP_BASE);
        let exponent = word(row, EXP_EXPONENT);
        assert!(same(base.exp(exponent), word(row, EXP_RESULT)));
        index += 1;
    }
}

#[test]
fn shifts_match_vectors() {
    let mut index = 0usize;
    while index < SHIFT_COUNT {
        let row = &SHIFT[index];
        let value = word(row, SHIFT_VALUE);
        let amount = word(row, SHIFT_AMOUNT);
        assert!(same(value.shl(amount), word(row, SHIFT_SHL)));
        assert!(same(value.shr(amount), word(row, SHIFT_SHR)));
        assert!(same(value.sar(amount), word(row, SHIFT_SAR)));
        index += 1;
    }
}

#[test]
fn byte_and_signextend_match_vectors() {
    let mut index = 0usize;
    while index < EXTEND_COUNT {
        let row = &EXTEND[index];
        let value = word(row, EXTEND_VALUE);
        let position = word(row, EXTEND_INDEX);
        assert!(same(value.byte(position), word(row, EXTEND_BYTE)));
        assert!(same(value.signextend(position), word(row, EXTEND_SIGNEXTEND)));
        index += 1;
    }
}

#[test]
fn unary_matches_vectors() {
    let mut index = 0usize;
    while index < UNARY_COUNT {
        let row = &UNARY[index];
        let a = word(row, UNARY_A);
        assert!(same(a.not(), word(row, UNARY_NOT)));
        assert!(same(a.neg(), word(row, UNARY_NEG)));
        assert!(a.leading_zeros() as u64 == row[UNARY_LEADING_ZEROS]);
        assert!(same(a.clz(), U256([row[UNARY_LEADING_ZEROS], 0, 0, 0])));
        assert!(a.bit_len() as u64 == row[UNARY_BIT_LEN]);
        assert!(a.is_zero() == flagged(row, UNARY_FLAGS, UNARY_FLAG_ZERO));
        assert!(a.iszero() == flagged(row, UNARY_FLAGS, UNARY_FLAG_ZERO));
        assert!(a.fits_u64() == flagged(row, UNARY_FLAGS, UNARY_FLAG_FITS_U64));
        assert!(a.fits_usize() == flagged(row, UNARY_FLAGS, UNARY_FLAG_FITS_U64));
        assert!(a.is_negative() == flagged(row, UNARY_FLAGS, UNARY_FLAG_NEGATIVE));
        assert!(a.as_u64_saturating() == row[UNARY_SATURATED]);
        assert!(a.as_usize_saturating() as u64 == row[UNARY_SATURATED]);
        assert!(a.low_u64() == row[UNARY_A]);
        index += 1;
    }
}

#[test]
fn big_endian_bytes_match_vectors() {
    let mut index = 0usize;
    while index < BYTES_VALUE_COUNT {
        let value = word(&BYTES_VALUE[index], 0);
        let expected = &BYTES_BE[index];
        let encoded = value.to_be_bytes();
        let mut offset = 0usize;
        while offset < 32 {
            assert!(encoded[offset] == expected[offset]);
            offset += 1;
        }
        assert!(same(U256::from_be_bytes(expected), value));
        index += 1;
    }
}

#[test]
fn big_endian_slices_match_vectors() {
    let mut index = 0usize;
    while index < SLICE_VALUE_COUNT {
        let length = SLICE_LENGTH[index];
        let padded = &SLICE_BYTES[index];
        let bytes = &padded[0..length];
        let expected = word(&SLICE_VALUE[index], 0);
        assert!(same(U256::from_be_slice(bytes), expected));
        match U256::try_from_be_slice(bytes) {
            Some(value) => assert!(length <= 32 && same(value, expected)),
            None => assert!(length > 32),
        }
        index += 1;
    }
}

#[test]
fn decimal_text_matches_vectors() {
    let mut index = 0usize;
    while index < DEC_VALUE_COUNT {
        let expected = word(&DEC_VALUE[index], 0);
        match U256::from_dec_str(DEC_TEXT[index]) {
            Some(value) => assert!(same(value, expected)),
            None => assert!(false),
        }
        index += 1;
    }
    index = 0;
    while index < REJECTED_DEC_COUNT {
        assert!(U256::from_dec_str(REJECTED_DEC[index]).is_none());
        index += 1;
    }
}

#[test]
fn hex_text_matches_vectors() {
    let mut index = 0usize;
    while index < HEX_VALUE_COUNT {
        let expected = word(&HEX_VALUE[index], 0);
        match U256::from_hex_str(HEX_TEXT[index]) {
            Some(value) => assert!(same(value, expected)),
            None => assert!(false),
        }
        index += 1;
    }
    index = 0;
    while index < REJECTED_HEX_COUNT {
        assert!(U256::from_hex_str(REJECTED_HEX[index]).is_none());
        index += 1;
    }
}

#[test]
fn slot_kernels_match_the_plain_operations() {
    let mut index = 0usize;
    while index < ARITH_COUNT {
        let row = &ARITH[index];
        let value = word(row, ARITH_A);
        let mut held = word(row, ARITH_B);
        slot::put(&mut held, value);
        assert!(same(held, value));
        assert!(slot::is_zero(&held) == value.is_zero());
        let mut bytes = [0u8; 32];
        slot::get_be(&held, &mut bytes);
        assert!(same(U256::from_be_bytes(&bytes), value));
        slot::put_be(&mut held, &bytes);
        assert!(same(held, value));
        let mut count = 0usize;
        while count <= 32 {
            slot::put_be_prefix(&mut held, &bytes, count);
            assert!(same(held, value.shr_bits(((32 - count) * 8) as u32)));
            count += 1;
        }
        let mut bits = 0u32;
        while bits < 256 {
            let mut left = value;
            slot::shl(&mut left, bits as u8);
            assert!(same(left, value.shl_bits(bits)));
            let mut right = value;
            slot::shr(&mut right, bits as u8);
            assert!(same(right, value.shr_bits(bits)));
            let mut signed = value;
            slot::sar(&mut signed, bits as u8);
            assert!(same(signed, value.sar_bits(bits)));
            bits += 1;
        }
        slot::put_low(&mut held, value.0[1]);
        assert!(same(held, U256::from_u64(value.0[1])));
        index += 1;
    }
}

fn edge_limb(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    match *state >> 61 {
        0 => 0,
        1 => u64::MAX,
        2 => 1u64 << (*state & 63),
        3 => (1u64 << (*state & 63)).wrapping_sub(1),
        4 => u64::MAX - (*state & 3),
        _ => state.wrapping_mul(0x9e37_79b9_7f4a_7c15),
    }
}

fn edge_word(state: &mut u64) -> U256 {
    U256([edge_limb(state), edge_limb(state), edge_limb(state), edge_limb(state)])
}

#[test]
fn division_undoes_multiplication_on_edge_limbs() {
    let mut state = 0x6a09_e667_f3bc_c908u64;
    let mut index = 0usize;
    while index < 200_000 {
        let (a, b) = (edge_word(&mut state), edge_word(&mut state));
        let (quotient, remainder) = a.div_rem(b);
        if !b.is_zero() {
            let [q, r, s, t, u, v, w, x] = quotient.mul_full(b).0;
            assert_eq!([u, v, w, x], [0; 4]);
            assert_eq!(U256([q, r, s, t]).overflowing_add(remainder), (a, false));
            assert!(remainder.lt(b));
        }
        let known = Divisor::new(b);
        assert_eq!((a.div_by(&known), a.rem_by(&known)), (quotient, remainder));
        index += 1;
    }
}

#[test]
fn both_ways_to_multiply_modulo_agree_on_edge_limbs() {
    let mut state = 0xbb67_ae85_84ca_a73bu64;
    let mut index = 0usize;
    while index < 200_000 {
        let (a, b, m) = (edge_word(&mut state), edge_word(&mut state), edge_word(&mut state));
        assert_eq!(Modulus::new(m).mulmod(a, b), a.mulmod(b, m));
        index += 1;
    }
}

#[test]
fn u64_imm_ops_match_full_ops() {
    let mut state = 0x3c6e_f372_fe94_f82bu64;
    let mut index = 0usize;
    while index < 50_000 {
        let a = edge_word(&mut state);
        let imm = edge_limb(&mut state);
        let w = U256::from_u64(imm);
        assert!(same(a.add_u64(imm), a.add(w)));
        assert!(same(a.sub_u64(imm), a.sub(w)));
        assert!(same(a.rsub_u64(imm), w.sub(a)));
        assert_eq!(a.eq_u64(imm), a.eq(w));
        assert_eq!(a.lt_u64(imm), a.lt(w));
        assert_eq!(a.gt_u64(imm), a.gt(w));
        index += 1;
    }
}
