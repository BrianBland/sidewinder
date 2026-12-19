use crate::consts::{
    B_MONT, GENERATOR_ODD_MULTIPLES, GENERATOR_WINDOW, POINT_TABLE_ENTRIES, POINT_WINDOW, P_ONE,
};
use crate::field;
use crate::limbs;

pub const DIGITS: usize = 257;

#[derive(Clone, Copy)]
pub struct Affine {
    pub x: [u64; 4],
    pub y: [u64; 4],
}

#[derive(Clone, Copy)]
pub struct Jacobian {
    pub x: [u64; 4],
    pub y: [u64; 4],
    pub z: [u64; 4],
}

pub fn infinity() -> Jacobian {
    Jacobian { x: P_ONE, y: P_ONE, z: [0u64; 4] }
}

pub fn is_infinity(point: &Jacobian) -> bool {
    limbs::is_zero(&point.z)
}

pub fn from_affine(point: &Affine) -> Jacobian {
    Jacobian { x: point.x, y: point.y, z: P_ONE }
}

pub fn negate_affine(point: &Affine) -> Affine {
    Affine { x: point.x, y: field::negate(&point.y) }
}

pub fn negate(point: &Jacobian) -> Jacobian {
    Jacobian { x: point.x, y: field::negate(&point.y), z: point.z }
}

pub fn is_on_curve(point: &Affine) -> bool {
    let y_squared = field::square(&point.y);
    let x_squared = field::square(&point.x);
    let x_cubed = field::mul(&x_squared, &point.x);
    let three_x = field::add(&field::double(&point.x), &point.x);
    let right = field::add(&field::sub(&x_cubed, &three_x), &B_MONT);
    limbs::equal(&y_squared, &right)
}

pub fn double(point: &Jacobian) -> Jacobian {
    let delta = field::square(&point.z);
    let gamma = field::square(&point.y);
    let beta = field::mul(&point.x, &gamma);
    let difference = field::sub(&point.x, &delta);
    let sum = field::add(&point.x, &delta);
    let product = field::mul(&difference, &sum);
    let alpha = field::add(&field::double(&product), &product);
    let two_beta = field::double(&beta);
    let four_beta = field::double(&two_beta);
    let eight_beta = field::double(&four_beta);
    let x = field::sub(&field::square(&alpha), &eight_beta);
    let y_plus_z = field::add(&point.y, &point.z);
    let z = field::sub(&field::sub(&field::square(&y_plus_z), &gamma), &delta);
    let gamma_squared = field::square(&gamma);
    let two_gamma_squared = field::double(&gamma_squared);
    let four_gamma_squared = field::double(&two_gamma_squared);
    let eight_gamma_squared = field::double(&four_gamma_squared);
    let y = field::sub(&field::mul(&alpha, &field::sub(&four_beta, &x)), &eight_gamma_squared);
    Jacobian { x, y, z }
}

pub fn add_affine(left: &Jacobian, right: &Affine) -> Jacobian {
    if is_infinity(left) {
        return from_affine(right);
    }
    let z_squared = field::square(&left.z);
    let z_cubed = field::mul(&z_squared, &left.z);
    let right_x = field::mul(&right.x, &z_squared);
    let right_y = field::mul(&right.y, &z_cubed);
    let run = field::sub(&right_x, &left.x);
    let rise = field::sub(&right_y, &left.y);
    if limbs::is_zero(&run) {
        if limbs::is_zero(&rise) {
            return double(left);
        }
        return infinity();
    }
    let run_squared = field::square(&run);
    let run_cubed = field::mul(&run_squared, &run);
    let scaled_x = field::mul(&left.x, &run_squared);
    let x = field::sub(&field::sub(&field::square(&rise), &run_cubed), &field::double(&scaled_x));
    let y = field::sub(
        &field::mul(&rise, &field::sub(&scaled_x, &x)),
        &field::mul(&left.y, &run_cubed),
    );
    let z = field::mul(&left.z, &run);
    Jacobian { x, y, z }
}

pub fn add(left: &Jacobian, right: &Jacobian) -> Jacobian {
    if is_infinity(left) {
        return *right;
    }
    if is_infinity(right) {
        return *left;
    }
    let left_z_squared = field::square(&left.z);
    let right_z_squared = field::square(&right.z);
    let left_x = field::mul(&left.x, &right_z_squared);
    let right_x = field::mul(&right.x, &left_z_squared);
    let left_y = field::mul(&left.y, &field::mul(&right_z_squared, &right.z));
    let right_y = field::mul(&right.y, &field::mul(&left_z_squared, &left.z));
    let run = field::sub(&right_x, &left_x);
    let rise = field::sub(&right_y, &left_y);
    if limbs::is_zero(&run) {
        if limbs::is_zero(&rise) {
            return double(left);
        }
        return infinity();
    }
    let run_squared = field::square(&run);
    let run_cubed = field::mul(&run_squared, &run);
    let scaled_x = field::mul(&left_x, &run_squared);
    let x = field::sub(&field::sub(&field::square(&rise), &run_cubed), &field::double(&scaled_x));
    let y = field::sub(
        &field::mul(&rise, &field::sub(&scaled_x, &x)),
        &field::mul(&left_y, &run_cubed),
    );
    let z = field::mul(&field::mul(&left.z, &right.z), &run);
    Jacobian { x, y, z }
}

pub fn signed_digits(scalar: &[u64; 4], window: u64) -> [i8; DIGITS] {
    let mut digits = [0i8; DIGITS];
    let mut value = [scalar[0], scalar[1], scalar[2], scalar[3], 0u64];
    let modulus = 1u64 << window;
    let half = modulus >> 1;
    let mask = modulus - 1;
    for position in 0..DIGITS {
        if (value[0] | value[1] | value[2] | value[3] | value[4]) == 0 {
            break;
        }
        if (value[0] & 1) == 1 {
            let low = value[0] & mask;
            if low >= half {
                let magnitude = modulus - low;
                digits[position] = -(magnitude as i8);
                let (sum, overflow) = value[0].overflowing_add(magnitude);
                value[0] = sum;
                let mut carry = overflow;
                let mut index = 1usize;
                while carry && index < 5 {
                    let (next, next_overflow) = value[index].overflowing_add(1u64);
                    value[index] = next;
                    carry = next_overflow;
                    index += 1;
                }
            } else {
                digits[position] = low as i8;
                value[0] -= low;
            }
        }
        for index in 0..4 {
            value[index] = (value[index] >> 1) | (value[index + 1] << 63);
        }
        value[4] >>= 1;
    }
    digits
}

pub fn generator_multiple(index: usize) -> Affine {
    let entry = &GENERATOR_ODD_MULTIPLES[index];
    Affine { x: entry[0], y: entry[1] }
}

pub fn odd_multiples(point: &Affine) -> [Jacobian; POINT_TABLE_ENTRIES] {
    let first = from_affine(point);
    let twice = double(&first);
    let mut table = [first; POINT_TABLE_ENTRIES];
    for index in 1..POINT_TABLE_ENTRIES {
        let next = add(&table[index - 1], &twice);
        table[index] = next;
    }
    table
}

pub fn double_scalar_mul(generator_scalar: &[u64; 4], point_scalar: &[u64; 4], point: &Affine) -> Jacobian {
    let generator_digits = signed_digits(generator_scalar, GENERATOR_WINDOW);
    let point_digits = signed_digits(point_scalar, POINT_WINDOW);
    let table = odd_multiples(point);
    let mut acc = infinity();
    let mut position = DIGITS;
    while position > 0 {
        position -= 1;
        if !is_infinity(&acc) {
            acc = double(&acc);
        }
        let generator_digit = generator_digits[position] as i32;
        if generator_digit > 0 {
            let multiple = generator_multiple(((generator_digit - 1) / 2) as usize);
            acc = add_affine(&acc, &multiple);
        } else if generator_digit < 0 {
            let multiple = generator_multiple(((-generator_digit - 1) / 2) as usize);
            acc = add_affine(&acc, &negate_affine(&multiple));
        }
        let point_digit = point_digits[position] as i32;
        if point_digit > 0 {
            acc = add(&acc, &table[((point_digit - 1) / 2) as usize]);
        } else if point_digit < 0 {
            acc = add(&acc, &negate(&table[((-point_digit - 1) / 2) as usize]));
        }
    }
    acc
}
