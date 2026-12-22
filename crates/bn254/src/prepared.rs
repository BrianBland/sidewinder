use crate::constants::{ATE_LOOP_NAF, ATE_LOOP_NAF_LEN};
use crate::fp::{fp_inv, fp_mul, Fp};
use crate::fp2::{fp2_add, fp2_inv, fp2_is_zero, fp2_mul, fp2_mul_fp, Fp2};
use crate::fp6::{fp6_add, fp6_mul_by_01, fp6_mul_by_v, fp6_sub};
use crate::fp12::{fp12_is_one, fp12_square, Fp12, FP12_ONE};
use crate::g1::g1_decode;
use crate::g2::{g2_affine_neg, g2_affine_psi, g2_decode, G2Affine, FP2_ONE};
use crate::pairing::{add_line, double_line, final_exponentiation, miller_pair, MillerPair};
use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

struct Prepared {
    key: [u8; 128],
    point: G2Affine,
    lines: OnceCell<Vec<(Fp2, Fp2)>>,
}

thread_local! {
    static TABLES: RefCell<Vec<Rc<Prepared>>> = const { RefCell::new(Vec::new()) };
}

fn find(key: &[u8]) -> Option<Rc<Prepared>> {
    TABLES.try_with(|slot| {
        let mut tables = slot.try_borrow_mut().ok()?;
        let index = tables.iter().position(|t| t.key == key)?;
        let entry = tables.remove(index);
        tables.push(Rc::clone(&entry));
        Some(entry)
    }).ok().flatten()
}

fn insert(key: &[u8], point: G2Affine) -> Rc<Prepared> {
    let entry = Rc::new(Prepared { key: key.try_into().unwrap(), point, lines: OnceCell::new() });
    let _ = TABLES.try_with(|slot| {
        if let Ok(mut tables) = slot.try_borrow_mut() {
            if tables.len() == 8 {
                tables.remove(0);
            }
            tables.push(Rc::clone(&entry));
        }
    });
    entry
}

pub fn remember(input: &[u8], pairs: &[MillerPair]) {
    for (chunk, pair) in input.chunks_exact(192).zip(pairs) {
        if find(&chunk[64..]).is_none() {
            insert(&chunk[64..], pair.g2);
        }
    }
}

fn prepare(mut pair: MillerPair) -> Vec<(Fp2, Fp2)> {
    let mut lines = Vec::with_capacity(ATE_LOOP_NAF_LEN * 2);
    for bit in (0..ATE_LOOP_NAF_LEN - 1).rev() {
        lines.push(double_line(&mut pair));
        let digit = ATE_LOOP_NAF[bit];
        if digit != 0 {
            let q = if digit == 1 { pair.g2 } else { pair.g2_negated };
            lines.push(add_line(&mut pair, &q));
        }
    }
    let q1 = g2_affine_psi(&pair.g2);
    let q2 = g2_affine_neg(&g2_affine_psi(&q1));
    lines.push(add_line(&mut pair, &q1));
    lines.push(add_line(&mut pair, &q2));
    let mut prefix = Vec::with_capacity(lines.len());
    let mut acc = FP2_ONE;
    for line in &lines {
        prefix.push(acc);
        acc = fp2_mul(&acc, &line.constant);
    }
    if fp2_is_zero(&acc) {
        return Vec::new();
    }
    let mut inv = fp2_inv(&acc);
    for (line, before) in lines.iter_mut().zip(prefix).rev() {
        let factor = fp2_mul(&inv, &before);
        inv = fp2_mul(&inv, &line.constant);
        line.x = fp2_mul(&line.x, &factor);
        line.intercept = fp2_mul(&line.intercept, &factor);
    }
    lines.into_iter().map(|line| (line.x, line.intercept)).collect()
}

struct Term<'a> {
    x: Fp,
    y: Fp,
    lines: &'a [(Fp2, Fp2)],
}

fn multiply(mut f: Fp12, terms: &[Term], index: usize) -> Fp12 {
    for term in terms {
        let (a, b) = term.lines[index];
        let x = fp2_mul_fp(&a, &term.x);
        let y = fp2_mul_fp(&b, &term.y);
        let v = fp6_mul_by_01(&f.c1, &x, &y);
        let cross = fp6_mul_by_01(&fp6_add(&f.c0, &f.c1), &fp2_add(&FP2_ONE, &x), &y);
        f = Fp12 {
            c0: fp6_add(&f.c0, &fp6_mul_by_v(&v)),
            c1: fp6_sub(&fp6_sub(&cross, &f.c0), &v),
        };
    }
    f
}

pub fn check(input: &[u8]) -> Option<bool> {
    let mut pending = Vec::with_capacity(input.len() / 192);
    let mut misses = 0;
    for bytes in input.chunks_exact(192) {
        let table = find(&bytes[64..]);
        misses += table.is_none() as usize;
        if misses > 1 || (misses != 0 && input.len() != 384) {
            return None;
        }
        pending.push((bytes, table));
    }
    let mut active = Vec::with_capacity(pending.len());
    for (bytes, table) in pending {
        let p = g1_decode(&bytes[..64]).ok()?;
        let q = match table {
            Some(found) => found,
            None => insert(&bytes[64..], g2_decode(&bytes[64..]).ok()?),
        };
        if !p.infinity && !q.point.infinity {
            active.push((p, q));
        }
    }
    if active.len() <= 1 {
        return Some(active.is_empty());
    }
    let mut terms = Vec::with_capacity(active.len());
    for (p, q) in &active {
        let lines = q.lines.get_or_init(|| prepare(miller_pair(p, &q.point)));
        if lines.is_empty() {
            return None;
        }
        let y = fp_inv(&p.y);
        terms.push(Term { x: fp_mul(&p.x, &y), y, lines });
    }
    let mut f = FP12_ONE;
    let mut index = 0;
    for bit in (0..ATE_LOOP_NAF_LEN - 1).rev() {
        f = multiply(fp12_square(&f), &terms, index);
        index += 1;
        if ATE_LOOP_NAF[bit] != 0 {
            f = multiply(f, &terms, index);
            index += 1;
        }
    }
    f = multiply(f, &terms, index);
    f = multiply(f, &terms, index + 1);
    Some(fp12_is_one(&final_exponentiation(&f)))
}
