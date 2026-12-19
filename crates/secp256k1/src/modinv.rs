const LIMB_MASK: i64 = 0x3fffffffffffffff;

fn to_signed62(value: &[u64; 4]) -> [i64; 5] {
    let mask = LIMB_MASK as u64;
    [
        (value[0] & mask) as i64,
        (((value[0] >> 62) | (value[1] << 2)) & mask) as i64,
        (((value[1] >> 60) | (value[2] << 4)) & mask) as i64,
        (((value[2] >> 58) | (value[3] << 6)) & mask) as i64,
        (value[3] >> 56) as i64,
    ]
}

fn from_signed62(value: &[i64; 5]) -> [u64; 4] {
    let v0 = value[0] as u64;
    let v1 = value[1] as u64;
    let v2 = value[2] as u64;
    let v3 = value[3] as u64;
    let v4 = value[4] as u64;
    [
        v0 | (v1 << 62),
        (v1 >> 2) | (v2 << 60),
        (v2 >> 4) | (v3 << 58),
        (v3 >> 6) | (v4 << 56),
    ]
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

fn update_de(d: &mut [i64; 5], e: &mut [i64; 5], t: &[i64; 4], modulus: &[i64; 5], modulus_inv62: u64) {
    let u = t[0] as i128;
    let v = t[1] as i128;
    let q = t[2] as i128;
    let r = t[3] as i128;
    let d_sign = d[4] >> 63;
    let e_sign = e[4] >> 63;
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
    while i < 5 {
        cd += u * (d[i] as i128) + v * (e[i] as i128) + (modulus[i] as i128) * (md as i128);
        ce += q * (d[i] as i128) + r * (e[i] as i128) + (modulus[i] as i128) * (me as i128);
        d[i - 1] = (cd as i64) & LIMB_MASK;
        e[i - 1] = (ce as i64) & LIMB_MASK;
        cd >>= 62;
        ce >>= 62;
        i += 1;
    }
    d[4] = cd as i64;
    e[4] = ce as i64;
}

fn update_fg(length: usize, f: &mut [i64; 5], g: &mut [i64; 5], t: &[i64; 4]) {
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

fn add_masked(value: &mut [i64; 5], modulus: &[i64; 5], mask: i64) {
    let mut i = 0;
    while i < 5 {
        value[i] += modulus[i] & mask;
        i += 1;
    }
}

fn propagate(value: &mut [i64; 5]) {
    let mut i = 0;
    while i < 4 {
        value[i + 1] += value[i] >> 62;
        value[i] &= LIMB_MASK;
        i += 1;
    }
}

fn normalize(value: &mut [i64; 5], sign: i64, modulus: &[i64; 5]) {
    add_masked(value, modulus, value[4] >> 63);
    let negate = sign >> 63;
    let mut i = 0;
    while i < 5 {
        value[i] = (value[i] ^ negate) - negate;
        i += 1;
    }
    propagate(value);
    add_masked(value, modulus, value[4] >> 63);
    propagate(value);
}

pub fn invert_var(value: &[u64; 4], modulus: &[i64; 5], modulus_inv62: u64) -> [u64; 4] {
    if (value[0] | value[1] | value[2] | value[3]) == 0 {
        return [0u64; 4];
    }
    let mut d = [0i64; 5];
    let mut e = [1i64, 0, 0, 0, 0];
    let mut f = *modulus;
    let mut g = to_signed62(value);
    let mut eta = -1i64;
    let mut length = 5usize;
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
    from_signed62(&d)
}
