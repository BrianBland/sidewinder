use crate::field;
use crate::limbs;
use crate::point;
use crate::scalar;
use crate::vectors::{
    CASES, DOUBLE_MULTIPLES, FIELD_CASES, GENERATOR_DOUBLE, SCALAR_INVERSES, SCALAR_PRODUCTS,
    SCALAR_REDUCTIONS,
};
use crate::{precompile, precompile_output, verify, verify_input};

fn nibble(character: u8) -> u8 {
    if character >= 48 && character <= 57 {
        character - 48
    } else if character >= 97 && character <= 102 {
        character - 87
    } else {
        panic!("vector is not lowercase hex")
    }
}

fn decode_hex(text: &str) -> Vec<u8> {
    let characters = text.as_bytes();
    assert!(characters.len() % 2 == 0);
    let mut bytes = Vec::with_capacity(characters.len() / 2);
    let mut index = 0usize;
    while index < characters.len() {
        bytes.push((nibble(characters[index]) << 4) | nibble(characters[index + 1]));
        index += 2;
    }
    bytes
}

fn word_at(bytes: &Vec<u8>, offset: usize) -> [u8; 32] {
    let mut word = [0u8; 32];
    for index in 0..32 {
        word[index] = bytes[offset + index];
    }
    word
}

#[test]
fn precompile_matches_oracle_and_external_vectors() {
    let mut accepted = 0usize;
    let mut index = 0usize;
    while index < CASES.len() {
        let (name, text, expected) = CASES[index];
        let input = decode_hex(text);
        let actual = verify_input(input.as_slice());
        assert!(actual == expected, "{}", name);
        let output = precompile(input.as_slice());
        match output {
            Some(word) => {
                assert!(expected, "{}", name);
                for position in 0..31 {
                    assert!(word[position] == 0, "{}", name);
                }
                assert!(word[31] == 1, "{}", name);
                accepted += 1;
            }
            None => assert!(!expected, "{}", name),
        }
        let bytes = precompile_output(input.as_slice());
        if expected {
            assert!(bytes.len() == 32, "{}", name);
            assert!(bytes[31] == 1 && bytes[0] == 0, "{}", name);
        } else {
            assert!(bytes.len() == 0, "{}", name);
        }
        index += 1;
    }
    assert!(accepted > 300);
}

#[test]
fn verify_by_words_matches_vectors() {
    let mut index = 0usize;
    while index < CASES.len() {
        let (name, text, expected) = CASES[index];
        let input = decode_hex(text);
        if input.len() == 160 {
            let actual = verify(
                &word_at(&input, 0),
                &word_at(&input, 32),
                &word_at(&input, 64),
                &word_at(&input, 96),
                &word_at(&input, 128),
            );
            assert!(actual == expected, "{}", name);
        }
        index += 1;
    }
}

#[test]
fn field_arithmetic_matches_oracle() {
    let mut index = 0usize;
    while index < FIELD_CASES.len() {
        let (a, b, product, sum, difference) = FIELD_CASES[index];
        let a_montgomery = field::to_montgomery(&a);
        let b_montgomery = field::to_montgomery(&b);
        assert!(limbs::equal(&field::from_montgomery(&a_montgomery), &a));
        let actual_product = field::from_montgomery(&field::mul(&a_montgomery, &b_montgomery));
        assert!(limbs::equal(&actual_product, &product));
        assert!(limbs::equal(&field::add(&a, &b), &sum));
        assert!(limbs::equal(&field::sub(&a, &b), &difference));
        let montgomery_sum = field::from_montgomery(&field::add(&a_montgomery, &b_montgomery));
        assert!(limbs::equal(&montgomery_sum, &sum));
        index += 1;
    }
}

#[test]
fn scalar_arithmetic_matches_oracle() {
    let one = [1u64, 0u64, 0u64, 0u64];
    let mut index = 0usize;
    while index < SCALAR_INVERSES.len() {
        let (value, inverse) = SCALAR_INVERSES[index];
        let actual = scalar::montgomery_mul(&scalar::montgomery_inverse(&value), &one);
        assert!(limbs::equal(&actual, &inverse));
        index += 1;
    }
    index = 0;
    while index < SCALAR_REDUCTIONS.len() {
        let (value, reduced) = SCALAR_REDUCTIONS[index];
        assert!(limbs::equal(&scalar::reduce(&value), &reduced));
        index += 1;
    }
    index = 0;
    while index < SCALAR_PRODUCTS.len() {
        let (a, b, product) = SCALAR_PRODUCTS[index];
        let actual = scalar::montgomery_mul(&a, &scalar::to_montgomery(&b));
        assert!(limbs::equal(&actual, &product));
        index += 1;
    }
}

fn jacobian_equals_affine(actual: &point::Jacobian, x: &[u64; 4], y: &[u64; 4]) -> bool {
    let z_squared = field::square(&actual.z);
    let z_cubed = field::mul(&z_squared, &actual.z);
    let expected_x = field::mul(&field::to_montgomery(x), &z_squared);
    let expected_y = field::mul(&field::to_montgomery(y), &z_cubed);
    limbs::equal(&expected_x, &actual.x) && limbs::equal(&expected_y, &actual.y)
}

#[test]
fn double_scalar_multiplication_matches_oracle() {
    let mut index = 0usize;
    while index < DOUBLE_MULTIPLES.len() {
        let (generator_scalar, point_scalar, qx, qy, x, y, infinite) = DOUBLE_MULTIPLES[index];
        let key = point::Affine { x: field::to_montgomery(&qx), y: field::to_montgomery(&qy) };
        assert!(point::is_on_curve(&key));
        let actual = point::double_scalar_mul(&generator_scalar, &point_scalar, &key);
        assert!(point::is_infinity(&actual) == infinite, "{}", index);
        if !infinite {
            assert!(jacobian_equals_affine(&actual, &x, &y), "{}", index);
        }
        index += 1;
    }
}

#[test]
fn point_addition_handles_doubling_and_cancellation() {
    let generator = point::generator_multiple(0);
    let lifted = point::from_affine(&generator);
    let scaled_z = field::to_montgomery(&[7u64, 0u64, 0u64, 0u64]);
    let scaled_z_squared = field::square(&scaled_z);
    let scaled = point::Jacobian {
        x: field::mul(&lifted.x, &scaled_z_squared),
        y: field::mul(&lifted.y, &field::mul(&scaled_z_squared, &scaled_z)),
        z: scaled_z,
    };
    let (two_x, two_y) = GENERATOR_DOUBLE;
    assert!(jacobian_equals_affine(&point::add(&scaled, &lifted), &two_x, &two_y));
    assert!(jacobian_equals_affine(&point::add(&lifted, &scaled), &two_x, &two_y));
    assert!(jacobian_equals_affine(&point::add_affine(&scaled, &generator), &two_x, &two_y));
    assert!(jacobian_equals_affine(&point::double(&scaled), &two_x, &two_y));
    assert!(point::is_infinity(&point::add(&scaled, &point::negate(&lifted))));
    assert!(point::is_infinity(&point::add_affine(&scaled, &point::negate_affine(&generator))));
    assert!(point::is_infinity(&point::double(&point::infinity())));
    let through_infinity = point::add(&point::infinity(), &scaled);
    assert!(limbs::equal(&through_infinity.x, &scaled.x) && limbs::equal(&through_infinity.z, &scaled.z));
}
