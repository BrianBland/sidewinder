use crate::constants::SEED_MAGNITUDE;
use crate::fp::fp_neg;
use crate::fp12::{fp12_conjugate, fp12_mul, Fp12, FP12_ONE};
use crate::fp2::{FP2_ONE, FP2_ZERO};
use crate::g1::G1Affine;
use crate::g2::G2Affine;
use crate::ifma::{Field, Point, Quad, Sextic, Tower, Wide};
use crate::pairing::miller_loop;

impl Tower {
    fn line(self, c: Quad, x: Quad, y: Quad) -> Tower {
        let u = self.0.sparse(c, x);
        let v = Sextic(self.1.0.mul(y), self.1.1.mul(y), self.1.2.mul(y)).shift();
        let cross = self.0.add(self.1).sparse(c, x.add(y));
        Self(u.add(v.shift()), cross.sub(u).sub(v))
    }
}

struct Batch {
    x: Wide,
    y: Wide,
    qx: Quad,
    qy: Quad,
    running: Point<Quad>,
}

impl Batch {
    fn new(left: &[G1Affine], right: &[G2Affine]) -> Self {
        let qx = Quad::pack(core::array::from_fn(|i| right[i].x));
        let qy = Quad::pack(core::array::from_fn(|i| right[i].y));
        Self {
            x: Wide::pack(core::array::from_fn(|i| fp_neg(&left[i].x))),
            y: Wide::pack(core::array::from_fn(|i| left[i].y)),
            qx,
            qy,
            running: Point { x: qx, y: qy, z: Quad::pack([FP2_ONE; 8]) },
        }
    }

    fn double(&mut self, f: Tower) -> Tower {
        let t = self.running;
        let a = t.x.square();
        let b = t.y.square();
        let zz = t.z.square();
        let d = t.x.mul(b).twice().twice();
        let e = a.twice().add(a);
        let x = e.square().sub(d.twice());
        let y = e.mul(d.sub(x)).sub(b.square().twice().twice().twice());
        let z = t.y.mul(t.z).twice();
        self.running = Point { x, y, z };
        f.line(e.mul(t.x).sub(b.twice()), e.mul(zz).scale(self.x), z.mul(zz).scale(self.y))
    }

    fn add(&mut self, f: Tower) -> Tower {
        let t = self.running;
        let zz = t.z.square();
        let h = self.qx.mul(zz).sub(t.x);
        let r = self.qy.mul(zz.mul(t.z)).sub(t.y);
        let hh = h.square();
        let hhh = hh.mul(h);
        let v = t.x.mul(hh);
        let x = r.square().sub(hhh).sub(v.twice());
        let y = r.mul(v.sub(x)).sub(t.y.mul(hhh));
        let z = t.z.mul(h);
        self.running = Point { x, y, z };
        f.line(r.mul(self.qx).sub(z.mul(self.qy)), r.scale(self.x), z.scale(self.y))
    }
}

pub fn miller(left: &[G1Affine], right: &[G2Affine]) -> Fp12 {
    if left.len() < 8 {
        let mut p = [left[0]; 8];
        let mut q = [right[0]; 8];
        p[..left.len()].copy_from_slice(left);
        q[..right.len()].copy_from_slice(right);
        return product(&p, &q, left.len());
    }
    product(left, right, 8)
}

fn product(left: &[G1Affine], right: &[G2Affine], lanes: usize) -> Fp12 {
    let count = left.len() / 8 * 8;
    let mut groups: Vec<_> = left.chunks_exact(8).zip(right.chunks_exact(8))
        .map(|(p, q)| Batch::new(p, q)).collect();
    let zero = Quad::pack([FP2_ZERO; 8]);
    let one = Quad::pack([FP2_ONE; 8]);
    let mut f = Tower(Sextic(one, zero, zero), Sextic(zero, zero, zero));
    for bit in (0..63).rev() {
        f = f.square();
        for group in &mut groups {
            f = group.double(f);
            if SEED_MAGNITUDE >> bit & 1 != 0 {
                f = group.add(f);
            }
        }
    }
    let a = f.0.unpack();
    let b = f.1.unpack();
    let mut product = FP12_ONE;
    for i in 0..lanes {
        product = fp12_mul(&product, &Fp12 { c0: a[i], c1: b[i] });
    }
    product = fp12_conjugate(&product);
    if count < left.len() {
        product = fp12_mul(&product, &miller_loop(&left[count..], &right[count..]));
    }
    product
}
