use super::*;
use core::hint::black_box;

const EDGE: [u64; 10] = [
    0, 1, 2, 31, 32, 63, 64, i64::MAX as u64, i64::MIN as u64, u64::MAX,
];

fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn words(state: &mut u64) -> [u64; 4] {
    core::array::from_fn(|_| random(state))
}

macro_rules! same {
    ($name:ident($($arg:expr),*)) => {
        assert_eq!(to_words($name($($arg),*)), to_words(reference::$name($($arg),*)), stringify!($name));
    };
}

macro_rules! same_scalar {
    ($name:ident($($arg:expr),*)) => {
        assert_eq!($name($($arg),*), reference::$name($($arg),*), stringify!($name));
    };
}

fn compare(a: W, b: W, indices: W, counts: W, src: W, mask: u32) {
    same!(add_epi64(a, b));
    same!(sub_epi64(a, b));
    same!(mask_add_epi64(src, mask as u8, a, b));
    same!(mask_sub_epi64(src, mask as u8, a, b));
    same!(and_si256(a, b));
    same!(or_si256(a, b));
    same!(xor_si256(a, b));
    same_scalar!(cmpeq_epu64_mask(a, b));
    same_scalar!(cmplt_epu64_mask(a, b));
    same_scalar!(cmpgt_epu64_mask(a, b));
    same_scalar!(test_epi64_mask(a, b));
    same_scalar!(testz_si256(a, b));
    same!(shldv_epi64(a, b, counts));
    same!(shrdv_epi64(a, b, counts));
    same!(permutexvar_epi8(indices, a));
    same!(maskz_permutexvar_epi8(mask, indices, a));
    same!(permutex2var_epi64(a, indices, b));

    let [x, y, z, w] = to_words(a).map(|lane| lane as i64);
    same!(set1_epi64x(x));
    same!(setr_epi64x(x, y, z, w));
    same!(setzero_si256());
}


macro_rules! low_nibble {
    ($hi:literal, $a:ident, $lo:ident, $op:ident, $module:ident) => {
        match $lo {
            0 => $module::$op::<{ $hi * 16 }>($a),
            1 => $module::$op::<{ $hi * 16 + 1 }>($a),
            2 => $module::$op::<{ $hi * 16 + 2 }>($a),
            3 => $module::$op::<{ $hi * 16 + 3 }>($a),
            4 => $module::$op::<{ $hi * 16 + 4 }>($a),
            5 => $module::$op::<{ $hi * 16 + 5 }>($a),
            6 => $module::$op::<{ $hi * 16 + 6 }>($a),
            7 => $module::$op::<{ $hi * 16 + 7 }>($a),
            8 => $module::$op::<{ $hi * 16 + 8 }>($a),
            9 => $module::$op::<{ $hi * 16 + 9 }>($a),
            10 => $module::$op::<{ $hi * 16 + 10 }>($a),
            11 => $module::$op::<{ $hi * 16 + 11 }>($a),
            12 => $module::$op::<{ $hi * 16 + 12 }>($a),
            13 => $module::$op::<{ $hi * 16 + 13 }>($a),
            14 => $module::$op::<{ $hi * 16 + 14 }>($a),
            _ => $module::$op::<{ $hi * 16 + 15 }>($a),
        }
    };
}

macro_rules! immediate {
    ($a:ident, $imm:ident, $op:ident, $module:ident) => {{
        let lo = $imm & 15;
        match $imm >> 4 {
            0 => low_nibble!(0, $a, lo, $op, $module),
            1 => low_nibble!(1, $a, lo, $op, $module),
            2 => low_nibble!(2, $a, lo, $op, $module),
            3 => low_nibble!(3, $a, lo, $op, $module),
            4 => low_nibble!(4, $a, lo, $op, $module),
            5 => low_nibble!(5, $a, lo, $op, $module),
            6 => low_nibble!(6, $a, lo, $op, $module),
            7 => low_nibble!(7, $a, lo, $op, $module),
            8 => low_nibble!(8, $a, lo, $op, $module),
            9 => low_nibble!(9, $a, lo, $op, $module),
            10 => low_nibble!(10, $a, lo, $op, $module),
            11 => low_nibble!(11, $a, lo, $op, $module),
            12 => low_nibble!(12, $a, lo, $op, $module),
            13 => low_nibble!(13, $a, lo, $op, $module),
            14 => low_nibble!(14, $a, lo, $op, $module),
            _ => low_nibble!(15, $a, lo, $op, $module),
        }
    }};
}

fn compare_immediate(a: W, imm: u8) {
    assert_eq!(
        to_words(immediate!(a, imm, srai_epi64, dispatch)),
        to_words(immediate!(a, imm, srai_epi64, reference)),
        "srai_epi64<{imm}>",
    );
    assert_eq!(
        to_words(immediate!(a, imm, permute4x64_epi64, dispatch)),
        to_words(immediate!(a, imm, permute4x64_epi64, reference)),
        "permute4x64_epi64<{imm}>",
    );
}

#[test]
fn differential() {
    let mut state = black_box(0x4f9c_33a0_ea83_52af);
    let src = from_words([11, 13, 17, 19]);
    let differing_bytes = from_bytes(core::array::from_fn(|i| i as u8 + 1));
    for lane in 0..4 {
        for a in EDGE {
            for b in EDGE {
                let mut x = [11, 22, 33, 44];
                let mut y = [55, 66, 77, 88];
                x[lane] = a;
                y[lane] = b;
                conversions(x);
                for k in 0..=255 {
                    let counts = from_words([k, k + 1, k + 2, k + 3]);
                    let indices = from_words([k + 3, k + 2, k + 1, k]);
                    compare(from_words(x), from_words(y), indices, counts, src, k as u32);
                    compare_immediate(from_words(x), k as u8);
                }
            }
        }
    }
    let zero = from_words([0; 4]);
    let ones = from_words([u64::MAX; 4]);
    compare(zero, ones, differing_bytes, ones, src, u32::MAX);
    compare(ones, ones, differing_bytes, zero, src, 0xaaaa_aaaa);
    compare(ones, zero, differing_bytes, zero, src, 0x5555_5555);
    for i in 0..32 {
        for index in 0..=255 {
            let mut indices = [0; 32];
            indices[i] = index;
            let indices = from_bytes(indices);
            same!(permutexvar_epi8(indices, differing_bytes));
            same!(maskz_permutexvar_epi8(1 << i, indices, differing_bytes));
            same!(maskz_permutexvar_epi8(!(1 << i), indices, differing_bytes));
        }
    }
    for _ in 0..1_000_000 {
        let x = words(&mut state);
        let mut y = words(&mut state);
        let indices = from_words(words(&mut state));
        let counts = from_words(words(&mut state));
        let src = from_words(words(&mut state));
        let mask = random(&mut state) as u32;
        let imm = random(&mut state) as u8;
        if mask & 1 != 0 {
            let lane = (mask >> 1 & 3) as usize;
            y[lane] = x[lane];
        }
        let a = from_words(x);
        compare(a, from_words(y), indices, counts, src, mask);
        compare_immediate(a, imm);
        conversions(x);
    }
}
