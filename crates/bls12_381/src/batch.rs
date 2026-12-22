use crate::constants::{FP_ONE, G1_ENDOMORPHISM_BETA, SEED_MAGNITUDE};
use crate::fp::{fp_is_zero, fp_mul, fp_neg};
use crate::fp2::{fp2_is_zero, FP2_ONE};
use crate::g1::{g1_affine_in_subgroup, g1_eq, G1Affine, G1Projective};
use crate::g2::{g2_affine_in_subgroup, g2_eq, g2_from_affine, g2_neg, g2_psi, G2Affine, G2Projective};
use crate::ifma::{Point, Quad, Wide};

pub fn g1_valid(points: &[G1Affine; 8]) -> bool {
    let base = Point {
        x: Wide::pack(points.map(|p| p.x)),
        y: Wide::pack(points.map(|p| p.y)),
        z: Wide::pack([FP_ONE; 8]),
    };
    let result = base.scale(SEED_MAGNITUDE).scale(SEED_MAGNITUDE);
    let x = result.x.unpack();
    let y = result.y.unpack();
    let z = result.z.unpack();
    for i in 0..8 {
        let p = points[i];
        if p.infinity {
            continue;
        }
        if fp_is_zero(&z[i]) {
            if !g1_affine_in_subgroup(&p) {
                return false;
            }
            continue;
        }
        let actual = G1Projective { x: x[i], y: y[i], z: z[i] };
        let expected = G1Projective { x: fp_mul(&p.x, &G1_ENDOMORPHISM_BETA), y: fp_neg(&p.y), z: FP_ONE };
        if !g1_eq(&actual, &expected) {
            return false;
        }
    }
    true
}

pub fn g2_valid(points: &[G2Affine; 8]) -> bool {
    let base = Point {
        x: Quad::pack(points.map(|p| p.x)),
        y: Quad::pack(points.map(|p| p.y)),
        z: Quad::pack([FP2_ONE; 8]),
    };
    let result = base.scale(SEED_MAGNITUDE);
    let x = result.x.unpack();
    let y = result.y.unpack();
    let z = result.z.unpack();
    for i in 0..8 {
        if points[i].infinity {
            continue;
        }
        if fp2_is_zero(&z[i]) {
            if !g2_affine_in_subgroup(&points[i]) {
                return false;
            }
            continue;
        }
        let actual = G2Projective { x: x[i], y: y[i], z: z[i] };
        if !g2_eq(&g2_neg(&actual), &g2_psi(&g2_from_affine(&points[i]))) {
            return false;
        }
    }
    true
}
