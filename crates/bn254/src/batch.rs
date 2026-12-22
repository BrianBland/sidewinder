use crate::constants::BN_X;
use crate::fp::FP_ZERO;
use crate::fp2::{fp2_is_zero, FP2_ZERO};
use crate::g1::{g1_decode, G1Affine};
use crate::g2::{check_subgroup, decode_curve, g2_from_affine, G2Affine, G2Jacobian, FP2_ONE};
use crate::ifma::{Point, Quad};
use crate::pairing::{miller_pair, MillerPair};

pub fn decode(input: &[u8], pairs: &mut Vec<MillerPair>) -> bool {
    let mut left = [G1Affine { x: FP_ZERO, y: FP_ZERO, infinity: true }; 8];
    let mut right = [G2Affine { x: FP2_ZERO, y: FP2_ZERO, infinity: true }; 8];
    for i in 0..input.len() / 192 {
        let pos = i * 192;
        let Ok(p) = g1_decode(&input[pos..pos + 64]) else { return false };
        let Ok(q) = decode_curve(&input[pos + 64..pos + 192]) else { return false };
        left[i] = p;
        right[i] = q;
    }
    let base = Point {
        x: Quad::pack(right.map(|p| p.x)),
        y: Quad::pack(right.map(|p| p.y)),
        z: Quad::pack([FP2_ONE; 8]),
    };
    let result = base.scale(BN_X);
    let x = result.x.unpack();
    let y = result.y.unpack();
    let z = result.z.unpack();
    for i in 0..8 {
        if !right[i].infinity {
            let multiple = G2Jacobian { x: x[i], y: y[i], z: z[i] };
            if fp2_is_zero(&z[i]) || !check_subgroup(&g2_from_affine(&right[i]), &multiple) {
                return false;
            }
        }
    }
    for i in 0..8 {
        if !left[i].infinity && !right[i].infinity {
            pairs.push(miller_pair(&left[i], &right[i]));
        }
    }
    true
}
