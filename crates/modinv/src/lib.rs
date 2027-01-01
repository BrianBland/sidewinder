const LIMB_MASK: i64 = 0x3fffffffffffffff;

fn is_zero<const L: usize>(value: &[i64; L]) -> bool {
    let mut bits = 0i64;
    let mut index: usize = 0;
    while index < L {
        bits |= value[index];
        index += 1;
    }
    bits == 0
}

fn divsteps_62_var(eta_in: i64, f_in: u64, g_in: u64) -> (i64, [i64; 4]) {
    let mut eta = eta_in;
    let mut f = f_in;
    let mut g = g_in;
    let mut u = 1u64;
    let mut v = 0u64;
    let mut q = 0u64;
    let mut r = 1u64;
    let mut remaining = 62u32;
    loop {
        let zeros = (g | (u64::MAX << remaining)).trailing_zeros();
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= zeros as i64;
        remaining -= zeros;
        if remaining == 0 {
            break;
        }
        if eta < 0 {
            eta = -eta;
            let old_f = f;
            f = g;
            g = 0u64.wrapping_sub(old_f);
            let old_u = u;
            u = q;
            q = 0u64.wrapping_sub(old_u);
            let old_v = v;
            v = r;
            r = 0u64.wrapping_sub(old_v);
        }
        let mut limit = remaining;
        if eta + 1 < (limit as i64) {
            limit = (eta + 1) as u32;
        }
        let window_mask = (u64::MAX >> (64 - limit)) & 63;
        let f_squared_minus_two = f.wrapping_mul(f).wrapping_sub(2);
        let w = f.wrapping_mul(g).wrapping_mul(f_squared_minus_two) & window_mask;
        g = g.wrapping_add(f.wrapping_mul(w));
        q = q.wrapping_add(u.wrapping_mul(w));
        r = r.wrapping_add(v.wrapping_mul(w));
    }
    (eta, [u as i64, v as i64, q as i64, r as i64])
}

fn posdivsteps_62_var(eta_in: i64, f_in: u64, g_in: u64, jacobi: &mut u64) -> (i64, [i64; 4]) {
    let mut eta = eta_in;
    let mut f = f_in;
    let mut g = g_in;
    let mut u = 1u64;
    let mut v = 0u64;
    let mut q = 0u64;
    let mut r = 1u64;
    let mut remaining = 62u32;
    let mut sign = *jacobi;
    loop {
        let zeros = (g | (u64::MAX << remaining)).trailing_zeros();
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= zeros as i64;
        remaining -= zeros;
        sign ^= (zeros as u64) & ((f >> 1) ^ (f >> 2));
        if remaining == 0 {
            break;
        }
        if eta < 0 {
            eta = -eta;
            let old_f = f;
            f = g;
            g = old_f;
            let old_u = u;
            u = q;
            q = old_u;
            let old_v = v;
            v = r;
            r = old_v;
            sign ^= (f & g) >> 1;
        }
        let mut limit = remaining;
        if eta + 1 < (limit as i64) {
            limit = (eta + 1) as u32;
        }
        let window_mask = (u64::MAX >> (64 - limit)) & 63;
        let f_squared_minus_two = f.wrapping_mul(f).wrapping_sub(2);
        let w = f.wrapping_mul(g).wrapping_mul(f_squared_minus_two) & window_mask;
        g = g.wrapping_add(f.wrapping_mul(w));
        q = q.wrapping_add(u.wrapping_mul(w));
        r = r.wrapping_add(v.wrapping_mul(w));
    }
    *jacobi = sign;
    (eta, [u as i64, v as i64, q as i64, r as i64])
}

fn update_de<const L: usize>(d: &mut [i64; L], e: &mut [i64; L], t: &[i64; 4], modulus: &[i64; L], modulus_inv62: u64) {
    let u = t[0] as i128;
    let v = t[1] as i128;
    let q = t[2] as i128;
    let r = t[3] as i128;
    let d_sign = d[L - 1] >> 63;
    let e_sign = e[L - 1] >> 63;
    let mut md = (t[0] & d_sign) + (t[1] & e_sign);
    let mut me = (t[2] & d_sign) + (t[3] & e_sign);
    let mut cd = u * (d[0] as i128) + v * (e[0] as i128);
    let mut ce = q * (d[0] as i128) + r * (e[0] as i128);
    md -= (modulus_inv62.wrapping_mul(cd as u64).wrapping_add(md as u64) & (LIMB_MASK as u64)) as i64;
    me -= (modulus_inv62.wrapping_mul(ce as u64).wrapping_add(me as u64) & (LIMB_MASK as u64)) as i64;
    cd += (modulus[0] as i128) * (md as i128);
    ce += (modulus[0] as i128) * (me as i128);
    cd >>= 62;
    ce >>= 62;
    let mut i = 1;
    while i < L {
        cd += u * (d[i] as i128) + v * (e[i] as i128) + (modulus[i] as i128) * (md as i128);
        ce += q * (d[i] as i128) + r * (e[i] as i128) + (modulus[i] as i128) * (me as i128);
        d[i - 1] = (cd as i64) & LIMB_MASK;
        e[i - 1] = (ce as i64) & LIMB_MASK;
        cd >>= 62;
        ce >>= 62;
        i += 1;
    }
    d[L - 1] = cd as i64;
    e[L - 1] = ce as i64;
}

fn update_fg<const L: usize>(length: usize, f: &mut [i64; L], g: &mut [i64; L], t: &[i64; 4]) {
    let u = t[0] as i128;
    let v = t[1] as i128;
    let q = t[2] as i128;
    let r = t[3] as i128;
    let mut cf = u * (f[0] as i128) + v * (g[0] as i128);
    let mut cg = q * (f[0] as i128) + r * (g[0] as i128);
    cf >>= 62;
    cg >>= 62;
    let mut i = 1;
    while i < length {
        cf += u * (f[i] as i128) + v * (g[i] as i128);
        cg += q * (f[i] as i128) + r * (g[i] as i128);
        f[i - 1] = (cf as i64) & LIMB_MASK;
        g[i - 1] = (cg as i64) & LIMB_MASK;
        cf >>= 62;
        cg >>= 62;
        i += 1;
    }
    f[length - 1] = cf as i64;
    g[length - 1] = cg as i64;
}

fn add_masked<const L: usize>(value: &mut [i64; L], modulus: &[i64; L], mask: i64) {
    let mut i = 0;
    while i < L {
        value[i] += modulus[i] & mask;
        i += 1;
    }
}

fn propagate<const L: usize>(value: &mut [i64; L]) {
    let mut i = 0;
    while i < L - 1 {
        value[i + 1] += value[i] >> 62;
        value[i] &= LIMB_MASK;
        i += 1;
    }
}

fn normalize<const L: usize>(value: &mut [i64; L], sign: i64, modulus: &[i64; L]) {
    add_masked(value, modulus, value[L - 1] >> 63);
    let negate = sign >> 63;
    let mut i = 0;
    while i < L {
        value[i] = (value[i] ^ negate) - negate;
        i += 1;
    }
    propagate(value);
    add_masked(value, modulus, value[L - 1] >> 63);
    propagate(value);
}

pub fn invert_var<const L: usize>(value: &[i64; L], modulus: &[i64; L], modulus_inv62: u64) -> [i64; L] {
    if is_zero(value) {
        return [0i64; L];
    }
    let mut d = [0i64; L];
    let mut e = [0i64; L];
    e[0] = 1;
    let mut f = *modulus;
    let mut g = *value;
    let mut eta = -1i64;
    let mut length = L;
    loop {
        let (next_eta, t) = divsteps_62_var(eta, f[0] as u64, g[0] as u64);
        eta = next_eta;
        update_de(&mut d, &mut e, &t, modulus, modulus_inv62);
        update_fg(length, &mut f, &mut g, &t);
        let mut g_bits = 0i64;
        let mut i = 0;
        while i < length {
            g_bits |= g[i];
            i += 1;
        }
        if g_bits == 0 {
            break;
        }
        if length > 1 {
            let f_top = f[length - 1];
            let g_top = g[length - 1];
            if ((f_top ^ (f_top >> 63)) | (g_top ^ (g_top >> 63))) == 0 {
                f[length - 2] |= ((f_top as u64) << 62) as i64;
                g[length - 2] |= ((g_top as u64) << 62) as i64;
                length -= 1;
            }
        }
    }
    normalize(&mut d, f[length - 1], modulus);
    d
}

pub fn jacobi_var<const L: usize>(value: &[i64; L], modulus: &[i64; L]) -> i32 {
    if is_zero(value) {
        return 0;
    }
    let mut f = *modulus;
    let mut g = *value;
    let mut length = L;
    let mut eta = -1i64;
    let mut sign = 0u64;
    let mut round: usize = 0;
    while round < 40 {
        let f_low = (f[0] as u64) | ((f[1] as u64) << 62);
        let g_low = (g[0] as u64) | ((g[1] as u64) << 62);
        let (next_eta, t) = posdivsteps_62_var(eta, f_low, g_low, &mut sign);
        eta = next_eta;
        update_fg(length, &mut f, &mut g, &t);
        if f[0] == 1 {
            let mut rest = 0i64;
            let mut i = 1;
            while i < length {
                rest |= f[i];
                i += 1;
            }
            if rest == 0 {
                return 1 - 2 * ((sign & 1) as i32);
            }
        }
        if length > 2 && (f[length - 1] | g[length - 1]) == 0 {
            length -= 1;
        }
        round += 1;
    }
    2
}

#[cfg(test)]
mod tests;
