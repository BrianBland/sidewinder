use super::{g1_double, g1_from_affine, mixed, odd_multiples, scale, G1Affine, G1Jacobian, G1_INFINITY};
use crate::constants::{FP_ONE, GLV_BETA};
use crate::fp::{fp_eq, fp_inv, fp_mul, fp_neg};
use std::cell::RefCell;

struct Base {
    point: G1Affine,
    uses: u8,
    rows: Vec<[G1Affine; 8]>,
}

thread_local! {
    static BASES: RefCell<Vec<Base>> = const { RefCell::new(Vec::new()) };
}

fn prepare(point: &G1Affine) -> Vec<[G1Affine; 8]> {
    let mut running = g1_from_affine(point);
    let mut rows = Vec::with_capacity(8);
    let mut prefix = [FP_ONE; 8];
    let mut denominators = [FP_ONE; 8];
    let mut product = FP_ONE;
    for i in 0..8 {
        if i != 0 {
            for _ in 0..16 {
                running = g1_double(&running);
            }
        }
        let scaled = G1Affine { x: running.x, y: running.y, infinity: false };
        let (row, z) = odd_multiples(&scaled);
        rows.push(row);
        prefix[i] = product;
        denominators[i] = fp_mul(&running.z, &z);
        product = fp_mul(&product, &denominators[i]);
    }
    let mut inverse = fp_inv(&product);
    for i in (0..8).rev() {
        let z = fp_mul(&inverse, &prefix[i]);
        inverse = fp_mul(&inverse, &denominators[i]);
        for entry in &mut rows[i] {
            *entry = scale(entry, &z);
        }
    }
    rows
}

fn apply(rows: &[[G1Affine; 8]], digits: &[[i8; 129]; 2], signs: [bool; 2]) -> G1Jacobian {
    let mut acc = G1_INFINITY;
    for bit in (0..=16).rev() {
        acc = g1_double(&acc);
        for (i, row) in rows.iter().enumerate() {
            if bit == 16 && i != 7 {
                continue;
            }
            for part in 0..2 {
                let digit = digits[part][16 * i + bit];
                if digit == 0 {
                    continue;
                }
                let mut term = row[digit.unsigned_abs() as usize / 2];
                if part == 1 {
                    term.x = fp_mul(&term.x, &GLV_BETA);
                }
                if (digit < 0) != signs[part] {
                    term.y = fp_neg(&term.y);
                }
                acc = mixed(&acc, &term).0;
            }
        }
    }
    acc
}

pub(super) fn multiply(point: &G1Affine, digits: &[[i8; 129]; 2], signs: [bool; 2]) -> Option<G1Jacobian> {
    BASES.try_with(|slot| {
        let mut bases = slot.try_borrow_mut().ok()?;
        let index = bases.iter().position(|b| fp_eq(&b.point.x, &point.x) && fp_eq(&b.point.y, &point.y));
        let Some(index) = index else {
            if bases.len() == 4 {
                bases.remove(0);
            }
            bases.push(Base { point: *point, uses: 1, rows: Vec::new() });
            return None;
        };
        let entry = bases.remove(index);
        bases.push(entry);
        let base = bases.last_mut()?;
        if base.rows.is_empty() {
            base.uses += 1;
            if base.uses < 8 {
                return None;
            }
            base.rows = prepare(point);
        }
        Some(apply(&base.rows, digits, signs))
    }).ok().flatten()
}
