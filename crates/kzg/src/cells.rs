use bls12_381::g1::g1_add;
use bls12_381::g1::g1_affine_from_compressed;
use bls12_381::g1::g1_affine_in_subgroup;
use bls12_381::g1::g1_affine_neg;
use bls12_381::g1::g1_subgroup_msm;
use bls12_381::g1::g1_to_affine;
use bls12_381::g1::G1Affine;
use bls12_381::g2::g2_affine_from_compressed;
use bls12_381::g2::G2Affine;
use bls12_381::g2::G2_GENERATOR;
use bls12_381::pairing::pairing_product_is_one;

use crate::cells_setup::GENERATOR;
use crate::cells_setup::MODULUS;
use crate::cells_setup::MONOMIALS;
use crate::cells_setup::ONE;
use crate::cells_setup::ROOT;
use crate::cells_setup::TAU_64;
use crate::field;
use crate::field::Element;

pub const COLUMNS: usize = 128;
pub const CELL_ELEMENTS: usize = 64;
pub const BYTES_PER_CELL: usize = 32 * CELL_ELEMENTS;
const EXTENDED: usize = COLUMNS * CELL_ELEMENTS;
const NEEDED: usize = COLUMNS / 2;

pub struct Cells {
    roots: Vec<Element>,
    inverse_roots: Vec<Element>,
    cell_roots: Vec<Element>,
    inverse_cell_roots: Vec<Element>,
    monomials: Vec<G1Affine>,
    tau: G2Affine,
}

pub struct Recovery {
    columns: Vec<usize>,
    vanishing: Vec<Element>,
    shifted: Vec<Element>,
}

fn powers(root: &Element, count: usize) -> Vec<Element> {
    let mut out: Vec<Element> = Vec::with_capacity(count);
    let mut value = ONE;
    while out.len() < count {
        out.push(value);
        value = field::mul(&value, root);
    }
    out
}

fn inverse_size(size: u64) -> Element {
    let mut plain = [0u8; 32];
    let bytes = size.to_be_bytes();
    let mut index: usize = 0;
    while index < 8 {
        plain[24 + index] = bytes[index];
        index += 1;
    }
    match field::from_bytes(plain.as_slice()) {
        Some(value) => field::invert(&value),
        None => ONE,
    }
}

fn scale_by_powers(values: &mut [Element], base: &Element) {
    let mut factor = ONE;
    let mut index: usize = 0;
    while index < values.len() {
        values[index] = field::mul(&values[index], &factor);
        factor = field::mul(&factor, base);
        index += 1;
    }
}

fn read_cell(cell: &[u8], out: &mut Vec<Element>) -> bool {
    if cell.len() != BYTES_PER_CELL {
        return false;
    }
    let mut at: usize = 0;
    while at < BYTES_PER_CELL {
        match field::from_bytes(&cell[at..at + 32]) {
            Some(value) => out.push(value),
            None => return false,
        }
        at += 32;
    }
    true
}

fn point(bytes: &[u8]) -> Option<G1Affine> {
    if bytes.len() != 48 {
        return None;
    }
    let mut plain = [0u8; 48];
    let mut index: usize = 0;
    while index < 48 {
        plain[index] = bytes[index];
        index += 1;
    }
    let point = g1_affine_from_compressed(&plain)?;
    if g1_affine_in_subgroup(&point) { Some(point) } else { None }
}

impl Cells {
    pub fn new() -> Cells {
        let inverse = field::invert(&ROOT);
        let small = powers(&ROOT, COLUMNS + 1)[COLUMNS];
        let mut monomials: Vec<G1Affine> = Vec::with_capacity(CELL_ELEMENTS);
        let mut index: usize = 0;
        while index < CELL_ELEMENTS {
            monomials.push(g1_affine_from_compressed(&MONOMIALS[index]).expect("ceremony point"));
            index += 1;
        }
        Cells {
            roots: powers(&ROOT, EXTENDED),
            inverse_roots: powers(&inverse, EXTENDED),
            cell_roots: powers(&small, CELL_ELEMENTS),
            inverse_cell_roots: powers(&field::invert(&small), CELL_ELEMENTS),
            monomials: monomials,
            tau: g2_affine_from_compressed(&TAU_64).expect("ceremony point"),
        }
    }

    pub fn recovery(&self, columns: &[usize]) -> Option<Recovery> {
        if columns.len() != NEEDED {
            return None;
        }
        let mut present = [false; COLUMNS];
        let mut kept: Vec<usize> = Vec::with_capacity(NEEDED);
        let mut index: usize = 0;
        while index < NEEDED {
            if columns[index] >= COLUMNS || present[columns[index]] {
                return None;
            }
            present[columns[index]] = true;
            kept.push(columns[index]);
            index += 1;
        }
        let mut short: Vec<Element> = Vec::with_capacity(NEEDED + 1);
        short.push(ONE);
        let mut column: usize = 0;
        while column < COLUMNS {
            if !present[column] {
                let root = self.roots[CELL_ELEMENTS * field::reverse_bits(column, 7)];
                short.push(field::ZERO);
                let mut at = short.len() - 1;
                while at > 0 {
                    short[at] = field::sub(&short[at - 1], &field::mul(&short[at], &root));
                    at -= 1;
                }
                short[0] = field::sub(&field::ZERO, &field::mul(&short[0], &root));
            }
            column += 1;
        }
        let mut vanishing: Vec<Element> = Vec::with_capacity(EXTENDED);
        while vanishing.len() < EXTENDED {
            let at = vanishing.len();
            vanishing.push(if at % CELL_ELEMENTS == 0 && at / CELL_ELEMENTS < short.len() { short[at / CELL_ELEMENTS] } else { field::ZERO });
        }
        let mut shifted = vanishing.clone();
        scale_by_powers(shifted.as_mut_slice(), &GENERATOR);
        field::transform(vanishing.as_mut_slice(), self.roots.as_slice());
        field::transform(shifted.as_mut_slice(), self.roots.as_slice());
        Some(Recovery { columns: kept, vanishing: vanishing, shifted: field::invert_all(shifted.as_slice()) })
    }

    pub fn blob(&self, recovery: &Recovery, cells: &[&[u8]]) -> Option<Vec<u8>> {
        if cells.len() != NEEDED {
            return None;
        }
        let mut values: Vec<Element> = Vec::with_capacity(EXTENDED);
        while values.len() < EXTENDED {
            values.push(field::ZERO);
        }
        let mut index: usize = 0;
        while index < NEEDED {
            let mut read: Vec<Element> = Vec::with_capacity(CELL_ELEMENTS);
            if !read_cell(cells[index], &mut read) {
                return None;
            }
            let start = recovery.columns[index] * CELL_ELEMENTS;
            let mut at: usize = 0;
            while at < CELL_ELEMENTS {
                values[start + at] = field::mul(&read[at], &recovery.vanishing[start + at]);
                at += 1;
            }
            index += 1;
        }
        let scale = inverse_size(EXTENDED as u64);
        field::untransform(values.as_mut_slice(), self.inverse_roots.as_slice(), &scale);
        scale_by_powers(values.as_mut_slice(), &GENERATOR);
        field::transform(values.as_mut_slice(), self.roots.as_slice());
        index = 0;
        while index < EXTENDED {
            values[index] = field::mul(&values[index], &recovery.shifted[index]);
            index += 1;
        }
        field::untransform(values.as_mut_slice(), self.inverse_roots.as_slice(), &scale);
        scale_by_powers(values.as_mut_slice(), &field::invert(&GENERATOR));
        index = EXTENDED / 2;
        while index < EXTENDED {
            if values[index] != field::ZERO {
                return None;
            }
            index += 1;
        }
        field::transform(values.as_mut_slice(), self.roots.as_slice());
        let mut blob: Vec<u8> = Vec::with_capacity(16 * EXTENDED);
        index = 0;
        while index < EXTENDED / 2 {
            blob.extend_from_slice(field::to_bytes(&values[index]).as_slice());
            index += 1;
        }
        Some(blob)
    }

    pub fn column_holds(&self, column: usize, cells: &[&[u8]], commitments: &[&[u8]], proofs: &[&[u8]]) -> bool {
        let count = cells.len();
        if column >= COLUMNS || count == 0 || commitments.len() != count || proofs.len() != count {
            return false;
        }
        let mut transcript: Vec<u8> = Vec::with_capacity(16 + count * (BYTES_PER_CELL + 96));
        transcript.extend_from_slice((column as u64).to_le_bytes().as_slice());
        transcript.extend_from_slice((count as u64).to_le_bytes().as_slice());
        let mut index: usize = 0;
        while index < count {
            transcript.extend_from_slice(cells[index]);
            transcript.extend_from_slice(commitments[index]);
            transcript.extend_from_slice(proofs[index]);
            index += 1;
        }
        let mut challenge = sha256::sha256(transcript.as_slice());
        challenge[0] = 0;
        let challenge = match field::from_bytes(challenge.as_slice()) {
            Some(value) => value,
            None => return false,
        };
        let shift = self.roots[field::reverse_bits(column, 7)];
        let shift_64 = self.roots[CELL_ELEMENTS * field::reverse_bits(column, 7) % EXTENDED];
        let mut sum: Vec<Element> = Vec::with_capacity(CELL_ELEMENTS);
        while sum.len() < CELL_ELEMENTS {
            sum.push(field::ZERO);
        }
        let mut points: Vec<G1Affine> = Vec::with_capacity(2 * count);
        let mut scalars: Vec<[u8; 32]> = Vec::with_capacity(2 * count);
        let mut quotients: Vec<G1Affine> = Vec::with_capacity(count);
        let mut weights: Vec<[u8; 32]> = Vec::with_capacity(count);
        let mut weight = ONE;
        index = 0;
        while index < count {
            let mut read: Vec<Element> = Vec::with_capacity(CELL_ELEMENTS);
            if !read_cell(cells[index], &mut read) {
                return false;
            }
            let mut at: usize = 0;
            while at < CELL_ELEMENTS {
                sum[at] = field::add(&sum[at], &field::mul(&read[at], &weight));
                at += 1;
            }
            let (commitment, proof) = match (point(commitments[index]), point(proofs[index])) {
                (Some(commitment), Some(proof)) => (commitment, proof),
                _ => return false,
            };
            points.push(commitment);
            scalars.push(field::to_bytes(&weight));
            points.push(proof);
            scalars.push(field::to_bytes(&field::mul(&weight, &shift_64)));
            quotients.push(proof);
            weights.push(field::to_bytes(&weight));
            weight = field::mul(&weight, &challenge);
            index += 1;
        }
        field::untransform(sum.as_mut_slice(), self.inverse_cell_roots.as_slice(), &inverse_size(CELL_ELEMENTS as u64));
        scale_by_powers(sum.as_mut_slice(), &field::invert(&shift));
        let mut coefficients: Vec<[u8; 32]> = Vec::with_capacity(CELL_ELEMENTS);
        index = 0;
        while index < CELL_ELEMENTS {
            coefficients.push(field::to_bytes(&field::sub(&field::ZERO, &sum[index])));
            index += 1;
        }
        let interpolated = g1_subgroup_msm(self.monomials.as_slice(), coefficients.as_slice());
        let left = g1_add(&g1_subgroup_msm(points.as_slice(), scalars.as_slice()), &interpolated);
        let right = g1_subgroup_msm(quotients.as_slice(), weights.as_slice());
        let first = [g1_to_affine(&left), g1_affine_neg(&g1_to_affine(&right))];
        let second = [G2_GENERATOR, self.tau];
        pairing_product_is_one(first.as_slice(), second.as_slice())
    }

    pub fn extend(&self, blob: &[u8]) -> Option<Vec<u8>> {
        if blob.len() != 16 * EXTENDED {
            return None;
        }
        let mut values: Vec<Element> = Vec::with_capacity(EXTENDED);
        let mut at: usize = 0;
        while at < blob.len() {
            values.push(field::from_bytes(&blob[at..at + 32])?);
            at += 32;
        }
        let mut half_roots: Vec<Element> = Vec::with_capacity(EXTENDED / 2);
        at = 0;
        while at < EXTENDED {
            half_roots.push(self.inverse_roots[at]);
            at += 2;
        }
        field::untransform(values.as_mut_slice(), half_roots.as_slice(), &inverse_size(EXTENDED as u64 / 2));
        while values.len() < EXTENDED {
            values.push(field::ZERO);
        }
        field::transform(values.as_mut_slice(), self.roots.as_slice());
        let mut out: Vec<u8> = Vec::with_capacity(32 * EXTENDED);
        at = 0;
        while at < EXTENDED {
            out.extend_from_slice(field::to_bytes(&values[at]).as_slice());
            at += 1;
        }
        Some(out)
    }
}
