use crate::constants::{ATE_LOOP_NAF, ATE_LOOP_NAF_LEN};
use crate::fp12::{fp12_mul, Fp12, FP12_ONE};
use crate::fp2::FP2_ZERO;
use crate::g2::{g2_affine_neg, g2_affine_psi, G2Affine, FP2_ONE};
use crate::ifma::{Field, Point, Quad, Sextic, Tower, Wide};
use crate::pairing::{multi_miller_loop, MillerPair};

impl Tower {
    fn line(self, c: Quad, x: Quad, y: Quad) -> Self {
        let u = Sextic(self.0.0.mul(c), self.0.1.mul(c), self.0.2.mul(c));
        let v = self.1.sparse(x, y);
        let cross = self.0.add(self.1).sparse(c.add(x), y);
        Self(u.add(v.shift()), cross.sub(u).sub(v))
    }
}

struct Batch {
    x: Wide,
    y: Wide,
    qx: Quad,
    qy: Quad,
    neg_y: Quad,
    running: Point<Quad>,
}

impl Batch {
    fn new(pairs: &[MillerPair]) -> Self {
        let qx = Quad::pack(core::array::from_fn(|i| pairs[i].g2.x));
        let qy = Quad::pack(core::array::from_fn(|i| pairs[i].g2.y));
        Self {
            x: Wide::pack(core::array::from_fn(|i| crate::fp::fp_neg(&pairs[i].g1_x))),
            y: Wide::pack(core::array::from_fn(|i| pairs[i].g1_y)),
            qx,
            qy,
            neg_y: Quad::pack(core::array::from_fn(|i| pairs[i].g2_negated.y)),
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
        f.line(z.mul(zz).scale(self.y), e.mul(zz).scale(self.x), e.mul(t.x).sub(b.twice()))
    }

    fn add(&mut self, f: Tower, qx: Quad, qy: Quad) -> Tower {
        let t = self.running;
        let zz = t.z.square();
        let h = qx.mul(zz).sub(t.x);
        let r = qy.mul(zz.mul(t.z)).sub(t.y);
        let hh = h.square();
        let hhh = hh.mul(h);
        let v = t.x.mul(hh);
        let x = r.square().sub(hhh).sub(v.twice());
        let y = r.mul(v.sub(x)).sub(t.y.mul(hhh));
        let z = t.z.mul(h);
        self.running = Point { x, y, z };
        f.line(z.scale(self.y), r.scale(self.x), r.mul(qx).sub(z.mul(qy)))
    }

    fn finish(&mut self, f: Tower, points: [G2Affine; 8]) -> Tower {
        let x = Quad::pack(points.map(|q| q.x));
        let y = Quad::pack(points.map(|q| q.y));
        self.add(f, x, y)
    }
}

pub fn miller(pairs: &mut [MillerPair]) -> Fp12 {
    if pairs.len() < 8 {
        let mut padded = [pairs[0]; 8];
        padded[..pairs.len()].copy_from_slice(pairs);
        return product(&padded, pairs.len(), FP12_ONE);
    }
    let (full, tail) = pairs.split_at_mut(pairs.len() / 8 * 8);
    let partial = if tail.is_empty() { FP12_ONE } else { multi_miller_loop(tail) };
    product(full, 8, partial)
}

fn product(full: &[MillerPair], lanes: usize, mut product: Fp12) -> Fp12 {
    let mut groups: Vec<_> = full.chunks_exact(8).map(Batch::new).collect();
    let zero = Quad::pack([FP2_ZERO; 8]);
    let one = Quad::pack([FP2_ONE; 8]);
    let mut f = Tower(Sextic(one, zero, zero), Sextic(zero, zero, zero));
    for bit in (0..ATE_LOOP_NAF_LEN - 1).rev() {
        f = f.square();
        for group in &mut groups {
            f = group.double(f);
            match ATE_LOOP_NAF[bit] {
                1 => f = group.add(f, group.qx, group.qy),
                2 => f = group.add(f, group.qx, group.neg_y),
                _ => {}
            }
        }
    }
    for (group, chunk) in groups.iter_mut().zip(full.chunks_exact(8)) {
        let q = core::array::from_fn(|i| g2_affine_psi(&chunk[i].g2));
        f = group.finish(f, q);
        f = group.finish(f, q.map(|p| g2_affine_neg(&g2_affine_psi(&p))));
    }
    let a = f.0.unpack();
    let b = f.1.unpack();
    for i in 0..lanes {
        product = fp12_mul(&product, &Fp12 { c0: a[i], c1: b[i] });
    }
    product
}
