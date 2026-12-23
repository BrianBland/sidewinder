use core::arch::x86_64::*;

const LANES: usize = 16;

macro_rules! quarters {
    ($groups:ident, $($a:literal $b:literal $c:literal $d:literal),*) => {
        $(for v in $groups.iter_mut() {
            v[$a] = _mm512_add_epi32(v[$a], v[$b]);
            v[$d] = _mm512_rol_epi32::<16>(_mm512_xor_si512(v[$d], v[$a]));
            v[$c] = _mm512_add_epi32(v[$c], v[$d]);
            v[$b] = _mm512_rol_epi32::<12>(_mm512_xor_si512(v[$b], v[$c]));
            v[$a] = _mm512_add_epi32(v[$a], v[$b]);
            v[$d] = _mm512_rol_epi32::<8>(_mm512_xor_si512(v[$d], v[$a]));
            v[$c] = _mm512_add_epi32(v[$c], v[$d]);
            v[$b] = _mm512_rol_epi32::<7>(_mm512_xor_si512(v[$b], v[$c]));
        })*
    };
}

#[inline(always)]
fn blocks_of(v: [__m512i; LANES]) -> [__m512i; LANES] {
    unsafe {
        let mut pairs = [_mm512_setzero_si512(); LANES];
        for row in (0..LANES).step_by(2) {
            pairs[row] = _mm512_unpacklo_epi32(v[row], v[row + 1]);
            pairs[row + 1] = _mm512_unpackhi_epi32(v[row], v[row + 1]);
        }
        let mut fours = pairs;
        for row in (0..LANES).step_by(4) {
            fours[row] = _mm512_unpacklo_epi64(pairs[row], pairs[row + 2]);
            fours[row + 1] = _mm512_unpackhi_epi64(pairs[row], pairs[row + 2]);
            fours[row + 2] = _mm512_unpacklo_epi64(pairs[row + 1], pairs[row + 3]);
            fours[row + 3] = _mm512_unpackhi_epi64(pairs[row + 1], pairs[row + 3]);
        }
        let mut blocks = fours;
        for column in 0..4 {
            let low = _mm512_shuffle_i32x4::<0x88>(fours[column], fours[column + 4]);
            let high = _mm512_shuffle_i32x4::<0x88>(fours[column + 8], fours[column + 12]);
            let low_odd = _mm512_shuffle_i32x4::<0xdd>(fours[column], fours[column + 4]);
            let high_odd = _mm512_shuffle_i32x4::<0xdd>(fours[column + 8], fours[column + 12]);
            blocks[column] = _mm512_shuffle_i32x4::<0x88>(low, high);
            blocks[column + 4] = _mm512_shuffle_i32x4::<0x88>(low_odd, high_odd);
            blocks[column + 8] = _mm512_shuffle_i32x4::<0xdd>(low, high);
            blocks[column + 12] = _mm512_shuffle_i32x4::<0xdd>(low_odd, high_odd);
        }
        blocks
    }
}

#[inline(always)]
fn groups<const G: usize>(state: &[u32; 16]) -> [[__m512i; LANES]; G] {
    unsafe {
        let start: [__m512i; LANES] = std::array::from_fn(|word| _mm512_set1_epi32(state[word] as i32));
        let ladder = _mm512_set_epi32(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
        let counters: [__m512i; G] = std::array::from_fn(|group| _mm512_add_epi32(_mm512_add_epi32(start[12], ladder), _mm512_set1_epi32((group * LANES) as i32)));
        let mut all = [start; G];
        for group in 0..G {
            all[group][12] = counters[group];
        }
        for _ in 0..10 {
            quarters!(all, 0 4 8 12, 1 5 9 13, 2 6 10 14, 3 7 11 15);
            quarters!(all, 0 5 10 15, 1 6 11 12, 2 7 8 13, 3 4 9 14);
        }
        for group in 0..G {
            for word in 0..LANES {
                let first = if word == 12 { counters[group] } else { start[word] };
                all[group][word] = _mm512_add_epi32(all[group][word], first);
            }
        }
        all.map(|v| blocks_of(v))
    }
}

pub(crate) const PAD_BYTES: usize = 64 * LANES;

pub(crate) fn fill(state: &mut [u32; 16], pad: &mut [u8; PAD_BYTES]) {
    let [blocks] = groups::<1>(state);
    for (block, bytes) in blocks.iter().zip(pad.as_chunks_mut::<64>().0) {
        unsafe { _mm512_storeu_si512(bytes.as_mut_ptr() as *mut __m512i, *block) }
    }
    state[12] = state[12].wrapping_add(LANES as u32);
}

fn mix<const G: usize>(state: &mut [u32; 16], data: &mut [u8]) {
    for chunk in data.chunks_exact_mut(G * PAD_BYTES) {
        let pads = groups::<G>(state);
        for (block, bytes) in pads.iter().flatten().zip(chunk.as_chunks_mut::<64>().0) {
            unsafe {
                let text = _mm512_loadu_si512(bytes.as_ptr() as *const __m512i);
                _mm512_storeu_si512(bytes.as_mut_ptr() as *mut __m512i, _mm512_xor_si512(text, *block));
            }
        }
        state[12] = state[12].wrapping_add((G * LANES) as u32);
    }
}

pub(crate) fn mix_whole(state: &mut [u32; 16], data: &mut [u8]) -> usize {
    let whole = data.len() - data.len() % PAD_BYTES;
    let double = whole - whole % (2 * PAD_BYTES);
    mix::<2>(state, &mut data[..double]);
    mix::<1>(state, &mut data[double..whole]);
    whole
}
