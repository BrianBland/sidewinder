use crate::fp6::Fp6;
use crate::constants::FP_ONE;
use crate::fp::{fp_mul, Fp, FP_ZERO};
use crate::fp2::Fp2;
use core::arch::x86_64::*;

const N: usize = 5;
const P: [i64; N] = [154029749239111, 2558044347618242, 423691504025962, 2817616741948264, 53207371014449];
const INVERSE: i64 = 571208714576777;
const FACTOR: Fp = Fp([4995064286699906228, 5298775549335407016, 9631264589208289610, 2240050767903289935]);
const MASK: i64 = (1 << 52) - 1;

#[derive(Clone, Copy)]
pub struct Wide([__m512i; N]);

#[derive(Clone, Copy)]
pub struct Quad(pub Wide, pub Wide);

pub trait Field: Copy {
    fn add(self, b: Self) -> Self;
    fn sub(self, b: Self) -> Self;
    fn mul(self, b: Self) -> Self;
    fn square(self) -> Self;
    fn pair(self, b: Self, c: Self, d: Self) -> (Self, Self);

    fn squares(self, b: Self) -> (Self, Self) {
        self.pair(self, b, b)
    }

    fn square_product(self, a: Self, b: Self) -> (Self, Self) {
        self.pair(self, a, b)
    }

    #[inline(always)]
    fn twice(self) -> Self {
        self.add(self)
    }
}

impl Wide {
    pub(crate) fn transpose(words: [Fp; 8]) -> Self {
        let mut digits = [[0u64; 8]; N];
        for i in 0..N {
            let index = i * 52 / 64;
            let shift = i * 52 % 64;
            for j in 0..8 {
                let limbs = words[j].0;
                let mut word = limbs[index] >> shift;
                if shift > 12 && index + 1 < limbs.len() {
                    word |= limbs[index + 1] << (64 - shift);
                }
                digits[i][j] = word & MASK as u64;
            }
        }
        Self(unsafe { core::mem::transmute::<[[u64; 8]; N], [__m512i; N]>(digits) })
    }

    pub fn pack(words: [Fp; 8]) -> Self {
        Self::transpose(words.map(|w| fp_mul(&w, &FACTOR)))
    }

    pub fn unpack(self) -> [Fp; 8] {
        let reduced = self.mul(Self::transpose([FP_ONE; 8]));
        let digits = unsafe { core::mem::transmute::<[__m512i; N], [[u64; 8]; N]>(reduced.0) };
        let mut out = [FP_ZERO; 8];
        for j in 0..8 {
            let mut limbs = [0u64; 4];
            for i in 0..N {
                let index = i * 52 / 64;
                let shift = i * 52 % 64;
                limbs[index] |= digits[i][j] << shift;
                if shift > 12 && index + 1 < limbs.len() {
                    limbs[index + 1] |= digits[i][j] >> (64 - shift);
                }
            }
            out[j] = crate::fp::reduce_once(limbs);
        }
        out
    }

    #[inline(always)]
    fn normalize(mut self) -> Self {
        unsafe {
            let mut carry = _mm512_setzero_si512();
            let high = _mm512_srai_epi64::<27>(self.0[N-1]);
            let scaled = _mm512_mul_epi32(high, _mm512_set1_epi64(693391));
            let q = _mm512_sub_epi64(_mm512_set1_epi64(2), _mm512_srai_epi64::<38>(scaled));
            for i in 0..N {
                #[cfg(target_feature = "avx512dq")]
                let adjust = _mm512_mullo_epi64(q, _mm512_set1_epi64(P[i]));
                #[cfg(not(target_feature = "avx512dq"))]
                let adjust = {
                    let lo = _mm512_mul_epi32(q, _mm512_set1_epi64(P[i] & 0x7fffffff));
                    let hi = _mm512_mul_epi32(q, _mm512_set1_epi64(P[i] >> 31));
                    _mm512_add_epi64(lo, _mm512_slli_epi64::<31>(hi))
                };
                let word = _mm512_add_epi64(self.0[i], adjust);
                let total = _mm512_add_epi64(word, carry);
                carry = _mm512_srai_epi64::<52>(total);
                self.0[i] = _mm512_and_si512(total, _mm512_set1_epi64(MASK));
            }
            debug_assert_eq!(_mm512_test_epi64_mask(carry, carry), 0);
        }
        self
    }

    #[inline(always)]
    fn combine(self, b: Self, subtract: bool) -> Self {
        unsafe {
            let mut out = self;
            for i in 0..N {
                out.0[i] = if subtract {
                    _mm512_sub_epi64(self.0[i], b.0[i])
                } else {
                    _mm512_add_epi64(self.0[i], b.0[i])
                };
            }
            out
        }
    }

    #[inline(always)]
    fn products<const K: usize>(a: [Self; K], b: [Self; K]) -> [Self; K] {
        unsafe {
            let zero = _mm512_setzero_si512();
            let left = a.map(Self::normalize);
            let right = b.map(Self::normalize);
            let mut sums = [[zero; N + 1]; K];
            for i in 0..N {
                for k in 0..K {
                    let t = &mut sums[k];
                    let digit = right[k].0[i];
                    for j in 0..N {
                        t[j] = _mm512_madd52lo_epu64(t[j], left[k].0[j], digit);
                        t[j+1] = _mm512_madd52hi_epu64(t[j+1], left[k].0[j], digit);
                    }
                    let q = _mm512_madd52lo_epu64(zero, t[0], _mm512_set1_epi64(INVERSE));
                    for j in 0..N {
                        let p = _mm512_set1_epi64(P[j]);
                        t[j] = _mm512_madd52lo_epu64(t[j], p, q);
                        t[j+1] = _mm512_madd52hi_epu64(t[j+1], p, q);
                    }
                    t[1] = _mm512_add_epi64(t[1], _mm512_srli_epi64::<52>(t[0]));
                    for j in 0..N {
                        t[j] = t[j+1];
                    }
                    t[N] = zero;
                }
            }
            let mut out = [Self([zero; N]); K];
            for k in 0..K {
                for i in 0..N {
                    let word = sums[k][i];
                    sums[k][i+1] = _mm512_add_epi64(sums[k][i+1], _mm512_srli_epi64::<52>(word));
                    out[k].0[i] = _mm512_and_si512(word, _mm512_set1_epi64(MASK));
                }
            }
            out
        }
    }
}

impl Field for Wide {
    #[inline(always)]
    fn add(self, b: Self) -> Self {
        self.combine(b, false)
    }

    #[inline(always)]
    fn sub(self, b: Self) -> Self {
        self.combine(b, true)
    }

    #[inline(never)]
    fn mul(self, b: Self) -> Self {
        Self::products([self], [b])[0]
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    #[inline(never)]
    fn pair(self, b: Self, c: Self, d: Self) -> (Self, Self) {
        let [x, y] = Self::products([self, c], [b, d]);
        (x, y)
    }
}

impl Quad {
    pub fn pack(words: [Fp2; 8]) -> Self {
        Self(Wide::pack(words.map(|w| w.c0)), Wide::pack(words.map(|w| w.c1)))
    }

    pub fn unpack(self) -> [Fp2; 8] {
        let a = self.0.unpack();
        let b = self.1.unpack();
        core::array::from_fn(|i| Fp2 { c0: a[i], c1: b[i] })
    }
}

impl Field for Quad {
    fn add(self, b: Self) -> Self {
        Self(self.0.add(b.0), self.1.add(b.1))
    }

    fn sub(self, b: Self) -> Self {
        Self(self.0.sub(b.0), self.1.sub(b.1))
    }

    fn mul(self, b: Self) -> Self {
        let (u, v) = self.0.pair(b.0, self.1, b.1);
        let cross = self.0.add(self.1).mul(b.0.add(b.1));
        Self(u.sub(v), cross.sub(u).sub(v))
    }

    fn square(self) -> Self {
        let (u, v) = self.0.add(self.1).pair(self.0.sub(self.1), self.0, self.1);
        Self(u, v.twice())
    }

    fn squares(self, b: Self) -> (Self, Self) {
        (self.square(), b.square())
    }

    fn square_product(self, a: Self, b: Self) -> (Self, Self) {
        (self.square(), a.mul(b))
    }

    fn pair(self, b: Self, c: Self, d: Self) -> (Self, Self) {
        (self.mul(b), c.mul(d))
    }
}

#[derive(Clone, Copy)]
pub struct Point<F> {
    pub x: F,
    pub y: F,
    pub z: F,
}

impl<F: Field> Point<F> {
    fn double(self) -> Self {
        let (a, b) = self.x.squares(self.y);
        let (c, v) = b.square_product(self.x, b);
        let d = v.twice().twice();
        let e = a.twice().add(a);
        let (f, yz) = e.square_product(self.y, self.z);
        let x = f.sub(d.twice());
        let y = e.mul(d.sub(x)).sub(c.twice().twice().twice());
        Self { x, y, z: yz.twice() }
    }

    fn add(self, q: Self) -> Self {
        let (zz, tt) = self.z.squares(q.z);
        let (u, v) = self.x.pair(tt, q.x, zz);
        let (l, r) = self.y.pair(q.z, q.y, self.z);
        let (s, t) = l.pair(tt, r, zz);
        let h = v.sub(u);
        let n = t.sub(s);
        let (hh, nn) = h.squares(n);
        let (hhh, w) = hh.pair(h, u, hh);
        let x = nn.sub(hhh).sub(w.twice());
        let (a, b) = n.pair(w.sub(x), s, hhh);
        let z = self.z.mul(q.z).mul(h);
        Self { x, y: a.sub(b), z }
    }

    pub fn scale(self, scalar: u64) -> Self {
        let mut p = self;
        for i in (0..63 - scalar.leading_zeros()).rev() {
            p = p.double();
            if scalar >> i & 1 != 0 {
                p = p.add(self);
            }
        }
        p
    }
}

#[derive(Clone, Copy)]
pub struct Sextic(pub Quad, pub Quad, pub Quad);

#[derive(Clone, Copy)]
pub struct Tower(pub Sextic, pub Sextic);

impl Quad {
    fn times_xi(self) -> Self {
        let nine = self.twice().twice().twice().add(self);
        Self(nine.0.sub(self.1), nine.1.add(self.0))
    }

    pub fn scale(self, by: Wide) -> Self {
        let (x, y) = self.0.pair(by, self.1, by);
        Self(x, y)
    }
}

impl Sextic {
    pub fn add(self, b: Self) -> Self {
        Self(self.0.add(b.0), self.1.add(b.1), self.2.add(b.2))
    }

    pub fn sub(self, b: Self) -> Self {
        Self(self.0.sub(b.0), self.1.sub(b.1), self.2.sub(b.2))
    }

    pub fn shift(self) -> Self {
        Self(self.2.times_xi(), self.0, self.1)
    }

    fn mul(self, b: Self) -> Self {
        let u = self.0.mul(b.0);
        let v = self.1.mul(b.1);
        let w = self.2.mul(b.2);
        let a = self.1.add(self.2).mul(b.1.add(b.2)).sub(v).sub(w);
        let c = self.0.add(self.1).mul(b.0.add(b.1)).sub(u).sub(v);
        let d = self.0.add(self.2).mul(b.0.add(b.2)).sub(u).sub(w);
        Self(u.add(a.times_xi()), c.add(w.times_xi()), d.add(v))
    }

    pub fn sparse(self, a: Quad, b: Quad) -> Self {
        let u = self.0.mul(a);
        let v = self.1.mul(b);
        let cross = self.0.add(self.1).mul(a.add(b)).sub(u).sub(v);
        Self(u.add(self.2.mul(b).times_xi()), cross, self.2.mul(a).add(v))
    }

    pub fn unpack(self) -> [Fp6; 8] {
        let a = self.0.unpack();
        let b = self.1.unpack();
        let c = self.2.unpack();
        core::array::from_fn(|i| Fp6 { c0: a[i], c1: b[i], c2: c[i] })
    }
}

impl Tower {
    pub fn square(self) -> Self {
        let a = self.0.mul(self.1);
        let b = self.0.add(self.1).mul(self.0.add(self.1.shift()));
        Self(b.sub(a).sub(a.shift()), a.add(a))
    }

}

impl Wide {
    pub(crate) fn select(self, other: Self, mask: u8) -> Self {
        Self(core::array::from_fn(|i| unsafe { _mm512_mask_blend_epi64(mask, self.0[i], other.0[i]) }))
    }

    pub(crate) fn reorder(self, indices: [i64; 8]) -> Self {
        unsafe {
            let order = core::mem::transmute::<[i64; 8], __m512i>(indices);
            Self(self.0.map(|v| _mm512_permutexvar_epi64(order, v)))
        }
    }
}

impl Quad {
    fn select(self, other: Self, mask: u8) -> Self {
        Self(self.0.select(other.0, mask), self.1.select(other.1, mask))
    }

    fn reorder(self, indices: [i64; 8]) -> Self {
        Self(self.0.reorder(indices), self.1.reorder(indices))
    }

    fn cyclotomic(self) -> Self {
        let a = self.reorder([0, 1, 2, 3, 0, 1, 2, 3]);
        let b = self.reorder([4, 5, 6, 7, 4, 5, 6, 7]);
        let left = a.select(a.add(b), 0xf0);
        let right = b.select(a.add(b.times_xi()), 0xf0);
        let products = left.mul(right);
        let ab = products.reorder([0, 1, 2, 3, 0, 1, 2, 3]);
        let real = products.sub(ab).sub(ab.times_xi());
        let both = real.select(ab.twice(), 0x0f);
        let shuffled = both.reorder([4, 2, 5, 3, 0, 6, 1, 7]);
        let scaled = shuffled.select(shuffled.times_xi(), 2);
        let triple = scaled.twice().add(scaled);
        let double = self.twice();
        triple.sub(double).select(triple.add(double), 0x52)
    }
}

pub fn cyclotomic_run(value: &crate::fp12::Fp12, count: u32) -> crate::fp12::Fp12 {
    let zero = crate::fp2::FP2_ZERO;
    let mut z = Quad::pack([value.c0.c0, value.c1.c0, value.c0.c1, zero,
                            value.c1.c1, value.c0.c2, value.c1.c2, zero]);
    let one = Wide::pack([FP_ONE; 8]);
    for i in 0..count {
        z = z.cyclotomic();
        if N == 5 && i + 1 < count {
            z = Quad(z.0.normalize(), z.1.normalize());
        }
        if N == 8 && i % 3 == 2 && i + 1 < count {
            let (x, y) = z.0.pair(one, z.1, one);
            z = Quad(x, y);
        }
    }
    let out = z.unpack();
    crate::fp12::Fp12 {
        c0: Fp6 { c0: out[0], c1: out[2], c2: out[5] },
        c1: Fp6 { c0: out[1], c1: out[4], c2: out[6] },
    }
}
