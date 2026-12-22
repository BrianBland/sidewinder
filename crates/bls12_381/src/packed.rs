use crate::fp::FP_ZERO;
use crate::fp2::Fp2;
use crate::g2::G2Projective;
use crate::ifma::{Field, Wide};

fn squares_and_product(v: Wide) -> Wide {
    let a = v.reorder([0, 1, 2, 3, 2, 3, 3, 2]);
    let b = v.reorder([1, 0, 3, 2, 4, 4, 5, 5]);
    let left = a.select(a.add(b), 0x05);
    let right = b.select(a.sub(b), 0x05);
    let p = left.mul(right);
    let terms = p.reorder([0, 1, 2, 3, 6, 7, 6, 7]);
    p.select(p.sub(terms), 0x10).select(p.add(terms), 0x2a)
}

fn double(v: Wide) -> Wide {
    let first = squares_and_product(v);
    let e = first.twice().add(first);
    let x = v.reorder([0, 1, 2, 3, 0, 1, 6, 7]);
    let second = squares_and_product(first.select(e, 0x03).select(x, 0x30));
    let d = second.reorder([4, 5, 4, 5, 4, 5, 4, 5]).twice().twice();
    let next_x = second.sub(d.twice());
    let left = e.reorder([0, 1, 0, 1, 1, 0, 1, 0]);
    let right = d.sub(next_x).reorder([0, 1, 0, 0, 1, 1, 0, 1]);
    let p = left.mul(right);
    let other = p.reorder([0, 1, 4, 5, 4, 5, 6, 7]);
    let product = p.sub(other).select(p.add(other), 0x08);
    let next_y = product.sub(second.twice().twice().twice());
    next_x.select(next_y, 0x0c).select(first.twice(), 0x30)
}

pub fn doubles(p: &G2Projective, count: u32) -> G2Projective {
    let mut v = Wide::pack([p.x.c0, p.x.c1, p.y.c0, p.y.c1, p.z.c0, p.z.c1, FP_ZERO, FP_ZERO]);
    for _ in 0..count {
        v = double(v);
    }
    let a = v.unpack();
    G2Projective {
        x: Fp2 { c0: a[0], c1: a[1] },
        y: Fp2 { c0: a[2], c1: a[3] },
        z: Fp2 { c0: a[4], c1: a[5] },
    }
}
