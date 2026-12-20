use core::arch::x86_64::__m512i;
use core::arch::x86_64::__mmask8;
use core::arch::x86_64::_mm512_add_epi64;
use core::arch::x86_64::_mm512_and_si512;
use core::arch::x86_64::_mm512_cmpeq_epi64_mask;
use core::arch::x86_64::_mm512_i64gather_epi64;
use core::arch::x86_64::_mm512_loadu_si512;
use core::arch::x86_64::_mm512_madd52lo_epu64;
use core::arch::x86_64::_mm512_mask_blend_epi64;
use core::arch::x86_64::_mm512_or_si512;
use core::arch::x86_64::_mm512_set1_epi64;
use core::arch::x86_64::_mm512_setzero_si512;
use core::arch::x86_64::_mm512_slli_epi64;
use core::arch::x86_64::_mm512_srli_epi64;
use core::arch::x86_64::_mm512_storeu_si512;
use core::arch::x86_64::_mm512_test_epi64_mask;

use crate::consts::BETA;
use crate::g_table::G128_ODD;
use crate::g_table::G_ODD;
use crate::ifma_kernels::curve_rhs_x2;
use crate::ifma_kernels::fe_add_x2;
use crate::ifma_kernels::fe_mul_x2;
use crate::ifma_kernels::fe_neg_x2;
use crate::ifma_kernels::fe_sqr_x2;
use crate::ifma_kernels::fe_sub_x2;
use crate::ifma_kernels::point_double_x2;
use crate::ifma_kernels::point_madd_x2;
use crate::ifma_kernels::Fe;
use crate::scalar::Scalar;

pub const WIDTH: usize = 8;
const WAYS: usize = 2;
pub const LANES: usize = WIDTH * WAYS;
const R_WINDOW: u32 = 5;
const R_DIGITS: usize = 27;
const R_ENTRIES: usize = 16;
const R_COORDS: usize = 4;
const G_WINDOW: u32 = 14;
const G_DIGITS: usize = 10;
const TOP: usize = R_WINDOW as usize * (R_DIGITS - 1);
const M52: u64 = (1 << 52) - 1;
const M48: u64 = (1 << 48) - 1;
const K: u64 = 0x1000003d1;
const TABLE_WORDS: usize = R_ENTRIES * R_COORDS * 5 * WIDTH;

pub type Fe2 = [Fe; WAYS];
type Mask = u16;

#[derive(Clone, Copy)]
pub struct Job {
    pub x: [u64; 4],
    pub odd: bool,
    pub u1: Scalar,
    pub u2: Scalar,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Point([u8; 64]),
    Invalid,
    Fallback,
}

#[inline(always)]
fn splat(v: u64) -> __m512i {
    unsafe { _mm512_set1_epi64(v as i64) }
}

#[inline(always)]
fn zero() -> __m512i {
    unsafe { _mm512_setzero_si512() }
}

#[inline(always)]
fn load(words: &[u64; WIDTH]) -> __m512i {
    unsafe { _mm512_loadu_si512(words.as_ptr() as *const __m512i) }
}

#[inline(always)]
fn store(v: __m512i) -> [u64; WIDTH] {
    let mut out = [0u64; WIDTH];
    unsafe { _mm512_storeu_si512(out.as_mut_ptr() as *mut __m512i, v) };
    out
}

#[inline(always)]
fn blend(mask: __mmask8, keep: &Fe, take: &Fe) -> Fe {
    unsafe {
        [
            _mm512_mask_blend_epi64(mask, keep[0], take[0]),
            _mm512_mask_blend_epi64(mask, keep[1], take[1]),
            _mm512_mask_blend_epi64(mask, keep[2], take[2]),
            _mm512_mask_blend_epi64(mask, keep[3], take[3]),
            _mm512_mask_blend_epi64(mask, keep[4], take[4]),
        ]
    }
}

fn limbs52(v: &[u64; 4]) -> [u64; 5] {
    [
        v[0] & M52,
        ((v[0] >> 52) | (v[1] << 12)) & M52,
        ((v[1] >> 40) | (v[2] << 24)) & M52,
        ((v[2] >> 28) | (v[3] << 36)) & M52,
        v[3] >> 16,
    ]
}

fn limbs64(v: &[u64; 5]) -> [u64; 4] {
    [v[0] | (v[1] << 52), (v[1] >> 12) | (v[2] << 40), (v[2] >> 24) | (v[3] << 28), (v[3] >> 36) | (v[4] << 16)]
}

fn fe_splat(v: &[u64; 4]) -> Fe {
    let l = limbs52(v);
    [splat(l[0]), splat(l[1]), splat(l[2]), splat(l[3]), splat(l[4])]
}

fn fe_lanes(values: &[[u64; 4]]) -> Fe {
    let mut out = [zero(); 5];
    let mut columns = [[0u64; WIDTH]; 5];
    for (lane, value) in values.iter().enumerate() {
        let l = limbs52(value);
        for i in 0..5 {
            columns[i][lane] = l[i];
        }
    }
    for i in 0..5 {
        out[i] = load(&columns[i]);
    }
    out
}

fn fe_unlanes(f: &Fe) -> [[u64; 4]; WIDTH] {
    let columns = [store(f[0]), store(f[1]), store(f[2]), store(f[3]), store(f[4])];
    let mut out = [[0u64; 4]; WIDTH];
    for lane in 0..WIDTH {
        out[lane] = limbs64(&[columns[0][lane], columns[1][lane], columns[2][lane], columns[3][lane], columns[4][lane]]);
    }
    out
}

#[inline(always)]
fn ripple(mut c: Fe) -> Fe {
    unsafe {
        for k in 0..4 {
            let carry = _mm512_srli_epi64::<52>(c[k]);
            c[k] = _mm512_and_si512(c[k], splat(M52));
            c[k + 1] = _mm512_add_epi64(c[k + 1], carry);
        }
    }
    c
}

#[inline(always)]
fn fold(mut c: Fe) -> Fe {
    unsafe {
        let over = _mm512_srli_epi64::<48>(c[4]);
        c[4] = _mm512_and_si512(c[4], splat(M48));
        c[0] = _mm512_madd52lo_epu64(c[0], over, splat(K));
    }
    ripple(c)
}

fn canon(f: &Fe) -> Fe {
    let c = fold(fold(*f));
    let mut t = c;
    t[0] = unsafe { _mm512_add_epi64(t[0], splat(K)) };
    let mut t = ripple(t);
    let over = unsafe { _mm512_test_epi64_mask(t[4], splat(1 << 48)) };
    t[4] = unsafe { _mm512_and_si512(t[4], splat(M48)) };
    blend(over, &c, &t)
}

fn is_zero(f: &Fe) -> __mmask8 {
    let c = canon(f);
    unsafe {
        let any = _mm512_or_si512(_mm512_or_si512(_mm512_or_si512(c[0], c[1]), _mm512_or_si512(c[2], c[3])), c[4]);
        _mm512_cmpeq_epi64_mask(any, zero())
    }
}

pub(crate) fn lanes2(values: &[[u64; 4]; LANES]) -> Fe2 {
    [fe_lanes(&values[..WIDTH]), fe_lanes(&values[WIDTH..])]
}

pub(crate) fn unlanes2(f: &Fe2) -> [[u64; 4]; LANES] {
    let mut out = [[0u64; 4]; LANES];
    out[..WIDTH].copy_from_slice(&fe_unlanes(&f[0]));
    out[WIDTH..].copy_from_slice(&fe_unlanes(&f[1]));
    out
}

pub(crate) fn canon2(f: &Fe2) -> Fe2 {
    [canon(&f[0]), canon(&f[1])]
}

#[inline(always)]
fn part(mask: Mask, way: usize) -> __mmask8 {
    (mask >> (WIDTH * way)) as u8
}

#[inline(always)]
fn blend2(mask: Mask, keep: &Fe2, take: &Fe2) -> Fe2 {
    [blend(part(mask, 0), &keep[0], &take[0]), blend(part(mask, 1), &keep[1], &take[1])]
}

#[inline(always)]
fn is_zero2(f: &Fe2) -> Mask {
    is_zero(&f[0]) as Mask | ((is_zero(&f[1]) as Mask) << WIDTH)
}

fn splat2(v: &[u64; 4]) -> Fe2 {
    let f = fe_splat(v);
    [f, f]
}

#[inline(always)]
fn mul2(a: &Fe2, b: &Fe2) -> Fe2 {
    fe_mul_x2(a, b)
}

#[inline(never)]
fn sqr_n2(mut a: Fe2, n: usize) -> Fe2 {
    for _ in 0..n {
        a = fe_sqr_x2(&a);
    }
    a
}

#[inline(never)]
fn madd2(x: &Fe2, y: &Fe2, z: &Fe2, u: &Fe2, v: &Fe2) -> (Fe2, Fe2, Fe2, Fe2) {
    point_madd_x2(x, y, z, u, v)
}

#[inline(never)]
fn double2(x: &Fe2, y: &Fe2, z: &Fe2) -> (Fe2, Fe2, Fe2) {
    point_double_x2(x, y, z)
}

fn power_core2(a: &Fe2) -> (Fe2, Fe2) {
    let x2 = mul2(&fe_sqr_x2(a), a);
    let x3 = mul2(&fe_sqr_x2(&x2), a);
    let x6 = mul2(&sqr_n2(x3, 3), &x3);
    let x9 = mul2(&sqr_n2(x6, 3), &x3);
    let x11 = mul2(&sqr_n2(x9, 2), &x2);
    let x22 = mul2(&sqr_n2(x11, 11), &x11);
    let x44 = mul2(&sqr_n2(x22, 22), &x22);
    let x88 = mul2(&sqr_n2(x44, 44), &x44);
    let x176 = mul2(&sqr_n2(x88, 88), &x88);
    let x220 = mul2(&sqr_n2(x176, 44), &x44);
    let x223 = mul2(&sqr_n2(x220, 3), &x3);
    (mul2(&sqr_n2(x223, 23), &x22), x2)
}

pub(crate) fn sqrt2(a: &Fe2) -> Fe2 {
    let (t, x2) = power_core2(a);
    sqr_n2(mul2(&sqr_n2(t, 6), &x2), 2)
}

pub(crate) fn invert2(a: &Fe2) -> Fe2 {
    let (t, x2) = power_core2(a);
    let t = mul2(&sqr_n2(t, 5), a);
    let t = mul2(&sqr_n2(t, 3), &x2);
    mul2(&sqr_n2(t, 2), a)
}

fn recode(magnitude: u128, window: u32, out: &mut [i32]) -> bool {
    let mut m = magnitude;
    let span = (1u128 << (window + 1)) - 1;
    let half = 1i32 << window;
    let last = out.len() - 1;
    for digit in out.iter_mut().take(last) {
        *digit = (m & span) as i32 - half;
        m = (m >> window) | 1;
    }
    if m >= (1u128 << window) {
        return false;
    }
    out[last] = m as i32;
    true
}

fn magnitude(value: &Scalar) -> (u128, bool, bool) {
    let (limbs, negative) = if value.is_high() { (value.neg().0, true) } else { (value.0, false) };
    let fits = limbs[2] == 0 && limbs[3] == 0;
    (limbs[0] as u128 | ((limbs[1] as u128) << 64), negative, fits)
}

fn prepared(m: u128) -> (u128, bool) {
    if m & 1 == 0 { (m + 1, true) } else { (m, false) }
}

type Offsets = [[u64; WIDTH]; WAYS];

struct Plan {
    r_x: [[Offsets; 2]; R_DIGITS],
    r_y: [[Offsets; 2]; R_DIGITS],
    g_at: [[Offsets; 2]; G_DIGITS],
    g_neg: [[Mask; 2]; G_DIGITS],
    fix: [Mask; 4],
    fix_neg: [Mask; 2],
    bad: Mask,
}

fn r_offset(entry: usize, coord: usize, lane: usize) -> u64 {
    (((entry * R_COORDS + coord) * 5) * WIDTH + lane) as u64
}

fn entry_of(digit: i32) -> usize {
    ((digit.unsigned_abs() as usize).max(1) - 1) >> 1
}

fn plan(jobs: &[Job; LANES]) -> Plan {
    let empty = [[0u64; WIDTH]; WAYS];
    let mut plan = Plan {
        r_x: [[empty; 2]; R_DIGITS],
        r_y: [[empty; 2]; R_DIGITS],
        g_at: [[empty; 2]; G_DIGITS],
        g_neg: [[0; 2]; G_DIGITS],
        fix: [0; 4],
        fix_neg: [0; 2],
        bad: 0,
    };
    for (index, job) in jobs.iter().enumerate() {
        let bit: Mask = 1 << index;
        let (way, lane) = (index / WIDTH, index % WIDTH);
        let (a1, a2) = job.u2.split_lambda();
        let parts = [magnitude(&a1), magnitude(&a2)];
        for (which, (m, negative, fits)) in parts.iter().enumerate() {
            let (odd, fixed) = prepared(*m);
            let mut digits = [0i32; R_DIGITS];
            if !*fits || !recode(odd, R_WINDOW, &mut digits) {
                plan.bad |= bit;
            }
            if fixed {
                plan.fix[which] |= bit;
            }
            if !*negative {
                plan.fix_neg[which] |= bit;
            }
            for (i, d) in digits.iter().enumerate() {
                let flip = (*d < 0) != *negative;
                plan.r_x[i][which][way][lane] = r_offset(entry_of(*d), if which == 0 { 0 } else { 3 }, lane);
                plan.r_y[i][which][way][lane] = r_offset(entry_of(*d), if flip { 2 } else { 1 }, lane);
            }
        }
        let u1 = job.u1.0;
        let halves = [u1[0] as u128 | ((u1[1] as u128) << 64), u1[2] as u128 | ((u1[3] as u128) << 64)];
        for (which, m) in halves.iter().enumerate() {
            let (odd, fixed) = prepared(*m);
            let mut digits = [0i32; G_DIGITS];
            if !recode(odd, G_WINDOW, &mut digits) {
                plan.bad |= bit;
            }
            if fixed {
                plan.fix[2 + which] |= bit;
            }
            for (i, d) in digits.iter().enumerate() {
                plan.g_at[i][which][way][lane] = (entry_of(*d) * 8) as u64;
                if *d < 0 {
                    plan.g_neg[i][which] |= bit;
                }
            }
        }
    }
    plan
}

type Table = [u64; TABLE_WORDS];

#[inline(always)]
fn gather_r(table: &Table, offsets: &[u64; WIDTH]) -> Fe {
    let base = load(offsets);
    let mut out = [zero(); 5];
    for i in 0..5 {
        out[i] = unsafe {
            _mm512_i64gather_epi64::<8>(_mm512_add_epi64(base, splat((i * WIDTH) as u64)), table.as_ptr() as *const i64)
        };
    }
    out
}

#[inline(always)]
fn gather_r2(tables: &[Table; WAYS], offsets: &Offsets) -> Fe2 {
    [gather_r(&tables[0], &offsets[0]), gather_r(&tables[1], &offsets[1])]
}

#[inline(always)]
fn spread(v: &[__m512i; 4]) -> Fe {
    unsafe {
        let m = splat(M52);
        [
            _mm512_and_si512(v[0], m),
            _mm512_and_si512(_mm512_or_si512(_mm512_srli_epi64::<52>(v[0]), _mm512_slli_epi64::<12>(v[1])), m),
            _mm512_and_si512(_mm512_or_si512(_mm512_srli_epi64::<40>(v[1]), _mm512_slli_epi64::<24>(v[2])), m),
            _mm512_and_si512(_mm512_or_si512(_mm512_srli_epi64::<28>(v[2]), _mm512_slli_epi64::<36>(v[3])), m),
            _mm512_srli_epi64::<16>(v[3]),
        ]
    }
}

#[inline(always)]
fn gather_g(table: &[[u64; 8]; 8192], offsets: &[u64; WIDTH]) -> (Fe, Fe) {
    let base = load(offsets);
    let mut w = [zero(); 8];
    for k in 0..8 {
        w[k] = unsafe { _mm512_i64gather_epi64::<8>(_mm512_add_epi64(base, splat(k as u64)), table.as_ptr() as *const i64) };
    }
    (spread(&[w[0], w[1], w[2], w[3]]), spread(&[w[4], w[5], w[6], w[7]]))
}

fn put(table: &mut Table, entry: usize, coord: usize, f: &Fe) {
    for i in 0..5 {
        let at = ((entry * R_COORDS + coord) * 5 + i) * WIDTH;
        unsafe { _mm512_storeu_si512(table.as_mut_ptr().add(at) as *mut __m512i, f[i]) };
    }
}

fn put2(tables: &mut [Table; WAYS], entry: usize, coord: usize, f: &Fe2) {
    put(&mut tables[0], entry, coord, &f[0]);
    put(&mut tables[1], entry, coord, &f[1]);
}

fn build_table(x: &Fe2, y: &Fe2, tables: &mut [Table; WAYS]) -> Fe2 {
    let one = splat2(&[1, 0, 0, 0]);
    let (dx, dy, dz) = double2(x, y, &one);
    let dz2 = fe_sqr_x2(&dz);
    let mut points = [(mul2(x, &dz2), mul2(y, &mul2(&dz2, &dz)), one); R_ENTRIES];
    let mut ratios = [one; R_ENTRIES];
    for k in 1..R_ENTRIES {
        let (px, py, pz) = points[k - 1];
        let (nx, ny, nz, h) = madd2(&px, &py, &pz, &dx, &dy);
        ratios[k - 1] = fe_add_x2(&h, &h);
        points[k] = (nx, ny, nz);
    }
    let global = mul2(&points[R_ENTRIES - 1].2, &dz);
    let beta = splat2(&BETA);
    let mut scale = one;
    for k in (0..R_ENTRIES).rev() {
        let (ax, ay) = if k == R_ENTRIES - 1 {
            (points[k].0, points[k].1)
        } else {
            scale = mul2(&scale, &ratios[k]);
            let scale2 = fe_sqr_x2(&scale);
            (mul2(&points[k].0, &scale2), mul2(&points[k].1, &mul2(&scale2, &scale)))
        };
        put2(tables, k, 0, &ax);
        put2(tables, k, 1, &ay);
        put2(tables, k, 2, &fe_neg_x2(&ay));
        put2(tables, k, 3, &mul2(&ax, &beta));
    }
    global
}

struct Acc {
    x: Fe2,
    y: Fe2,
    z: Fe2,
    bad: Mask,
}

impl Acc {
    #[inline(always)]
    fn add(&mut self, x: &Fe2, y: &Fe2) {
        let (nx, ny, nz, h) = madd2(&self.x, &self.y, &self.z, x, y);
        self.bad |= is_zero2(&h);
        self.x = nx;
        self.y = ny;
        self.z = nz;
    }

    #[inline(always)]
    fn add_masked(&mut self, mask: Mask, x: &Fe2, y: &Fe2) {
        if mask == 0 {
            return;
        }
        let (nx, ny, nz, h) = madd2(&self.x, &self.y, &self.z, x, y);
        self.bad |= is_zero2(&h) & mask;
        self.x = blend2(mask, &self.x, &nx);
        self.y = blend2(mask, &self.y, &ny);
        self.z = blend2(mask, &self.z, &nz);
    }

    #[inline(always)]
    fn double(&mut self) {
        let (nx, ny, nz) = double2(&self.x, &self.y, &self.z);
        self.x = nx;
        self.y = ny;
        self.z = nz;
    }
}

fn bytes_be(v: &[u64; 4], out: &mut [u8]) {
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&v[3 - i].to_be_bytes());
    }
}

fn signed_g(table: &[[u64; 8]; 8192], offsets: &Offsets, negative: Mask, zg2: &Fe2, zg3: &Fe2) -> (Fe2, Fe2) {
    let (x0, y0) = gather_g(table, &offsets[0]);
    let (x1, y1) = gather_g(table, &offsets[1]);
    let mut y = [y0, y1];
    if negative != 0 {
        y = blend2(negative, &y, &fe_neg_x2(&y));
    }
    (mul2(&[x0, x1], zg2), mul2(&y, zg3))
}

fn constant_g(entry: &[u64; 8], zg2: &Fe2, zg3: &Fe2) -> (Fe2, Fe2) {
    let x = splat2(&[entry[0], entry[1], entry[2], entry[3]]);
    let y = splat2(&[entry[4], entry[5], entry[6], entry[7]]);
    (mul2(&x, zg2), mul2(&fe_neg_x2(&y), zg3))
}

pub fn recover(jobs: &[Job; LANES]) -> [Outcome; LANES] {
    let mut xs = [[0u64; 4]; LANES];
    let mut want_odd: Mask = 0;
    for (index, job) in jobs.iter().enumerate() {
        xs[index] = job.x;
        if job.odd {
            want_odd |= 1 << index;
        }
    }
    let x = lanes2(&xs);
    let rhs = curve_rhs_x2(&x);
    let mut y = sqrt2(&rhs);
    let on_curve = is_zero2(&fe_sub_x2(&fe_sqr_x2(&y), &rhs));
    let even = canon2(&y);
    let parity = unsafe {
        _mm512_test_epi64_mask(even[0][0], splat(1)) as Mask | ((_mm512_test_epi64_mask(even[1][0], splat(1)) as Mask) << WIDTH)
    };
    let flip = parity ^ want_odd;
    if flip != 0 {
        y = blend2(flip, &y, &fe_neg_x2(&y));
    }
    let plan = plan(jobs);
    let mut tables = [[0u64; TABLE_WORDS]; WAYS];
    let global = build_table(&x, &y, &mut tables);
    let zg2 = fe_sqr_x2(&global);
    let zg3 = mul2(&zg2, &global);
    let one = splat2(&[1, 0, 0, 0]);
    let top = R_DIGITS - 1;
    let mut acc = Acc { x: gather_r2(&tables, &plan.r_x[top][0]), y: gather_r2(&tables, &plan.r_y[top][0]), z: one, bad: plan.bad };
    acc.add(&gather_r2(&tables, &plan.r_x[top][1]), &gather_r2(&tables, &plan.r_y[top][1]));
    let mut position = TOP;
    while position > 0 {
        position -= 1;
        acc.double();
        if position % R_WINDOW as usize == 0 {
            let i = position / R_WINDOW as usize;
            for which in 0..2 {
                acc.add(&gather_r2(&tables, &plan.r_x[i][which]), &gather_r2(&tables, &plan.r_y[i][which]));
            }
        }
        if position % G_WINDOW as usize == 0 && position / (G_WINDOW as usize) < G_DIGITS {
            let i = position / G_WINDOW as usize;
            let (gx, gy) = signed_g(&G_ODD, &plan.g_at[i][0], plan.g_neg[i][0], &zg2, &zg3);
            acc.add(&gx, &gy);
            let (gx, gy) = signed_g(&G128_ODD, &plan.g_at[i][1], plan.g_neg[i][1], &zg2, &zg3);
            acc.add(&gx, &gy);
        }
    }
    let base: Offsets = [[0, 1, 2, 3, 4, 5, 6, 7], [0, 1, 2, 3, 4, 5, 6, 7]];
    let rx = gather_r2(&tables, &base);
    let ry = gather_r2(&tables, &[[40, 41, 42, 43, 44, 45, 46, 47]; WAYS]);
    let rny = gather_r2(&tables, &[[80, 81, 82, 83, 84, 85, 86, 87]; WAYS]);
    let rlx = gather_r2(&tables, &[[120, 121, 122, 123, 124, 125, 126, 127]; WAYS]);
    acc.add_masked(plan.fix[0], &rx, &blend2(plan.fix_neg[0], &ry, &rny));
    acc.add_masked(plan.fix[1], &rlx, &blend2(plan.fix_neg[1], &ry, &rny));
    if plan.fix[2] != 0 {
        let (gx, gy) = constant_g(&G_ODD[0], &zg2, &zg3);
        acc.add_masked(plan.fix[2], &gx, &gy);
    }
    if plan.fix[3] != 0 {
        let (gx, gy) = constant_g(&G128_ODD[0], &zg2, &zg3);
        acc.add_masked(plan.fix[3], &gx, &gy);
    }
    let zi = invert2(&mul2(&acc.z, &global));
    let zi2 = fe_sqr_x2(&zi);
    let ax = unlanes2(&canon2(&mul2(&acc.x, &zi2)));
    let ay = unlanes2(&canon2(&mul2(&acc.y, &mul2(&zi2, &zi))));
    let mut out = [Outcome::Invalid; LANES];
    for index in 0..LANES {
        let bit: Mask = 1 << index;
        if on_curve & bit == 0 {
            continue;
        }
        if acc.bad & bit != 0 {
            out[index] = Outcome::Fallback;
            continue;
        }
        let mut bytes = [0u8; 64];
        bytes_be(&ax[index], &mut bytes[..32]);
        bytes_be(&ay[index], &mut bytes[32..]);
        out[index] = Outcome::Point(bytes);
    }
    out
}
