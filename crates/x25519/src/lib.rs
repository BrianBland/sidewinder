#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

const LIMB_MASK: u64 = 0x7ffffffffffff;
const LIMB_MASK_WIDE: u128 = 0x7ffffffffffff;
const TWICE_PRIME_LOW: u64 = 0xfffffffffffda;
const TWICE_PRIME_HIGH: u64 = 0xffffffffffffe;
const BASE_POINT: [u8; 32] = [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const CURVE_CONSTANT: [u64; 5] = [121665, 0, 0, 0, 0];

fn word_at(bytes: &[u8; 32], at: usize) -> u64 {
    u64::from_le_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ])
}

fn decode(bytes: &[u8; 32]) -> [u64; 5] {
    let w0 = word_at(bytes, 0);
    let w1 = word_at(bytes, 8);
    let w2 = word_at(bytes, 16);
    let w3 = word_at(bytes, 24);
    [
        w0 & LIMB_MASK,
        (w0 >> 51) | ((w1 & 0x3fffffffff) << 13),
        (w1 >> 38) | ((w2 & 0x1ffffff) << 26),
        (w2 >> 25) | ((w3 & 0xfff) << 39),
        (w3 >> 12) & LIMB_MASK,
    ]
}

fn encode(element: &[u64; 5]) -> [u8; 32] {
    let a1 = element[1] + (element[0] >> 51);
    let a2 = element[2] + (a1 >> 51);
    let a3 = element[3] + (a2 >> 51);
    let a4 = element[4] + (a3 >> 51);
    let b0 = (element[0] & LIMB_MASK) + 19 * (a4 >> 51);
    let b1 = (a1 & LIMB_MASK) + (b0 >> 51);
    let b2 = (a2 & LIMB_MASK) + (b1 >> 51);
    let b3 = (a3 & LIMB_MASK) + (b2 >> 51);
    let b4 = (a4 & LIMB_MASK) + (b3 >> 51);
    let c0 = (b0 & LIMB_MASK) + 19 * (b4 >> 51);
    let c1 = b1 & LIMB_MASK;
    let c2 = b2 & LIMB_MASK;
    let c3 = b3 & LIMB_MASK;
    let c4 = b4 & LIMB_MASK;
    let q0 = (c0 + 19) >> 51;
    let q1 = (c1 + q0) >> 51;
    let q2 = (c2 + q1) >> 51;
    let q3 = (c3 + q2) >> 51;
    let q4 = (c4 + q3) >> 51;
    let d0 = c0 + 19 * q4;
    let d1 = c1 + (d0 >> 51);
    let d2 = c2 + (d1 >> 51);
    let d3 = c3 + (d2 >> 51);
    let d4 = c4 + (d3 >> 51);
    let h0 = d0 & LIMB_MASK;
    let h1 = d1 & LIMB_MASK;
    let h2 = d2 & LIMB_MASK;
    let h3 = d3 & LIMB_MASK;
    let h4 = d4 & LIMB_MASK;
    let words = [
        h0 | ((h1 & 0x1fff) << 51),
        (h1 >> 13) | ((h2 & 0x3ffffff) << 38),
        (h2 >> 26) | ((h3 & 0x7fffffffff) << 25),
        (h3 >> 39) | (h4 << 12),
    ];
    let mut bytes = [0u8; 32];
    for word in 0..4 {
        let encoded = words[word].to_le_bytes();
        for index in 0..8 {
            bytes[8 * word + index] = encoded[index];
        }
    }
    bytes
}

fn add(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]]
}

fn subtract(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    [
        a[0] + TWICE_PRIME_LOW - b[0],
        a[1] + TWICE_PRIME_HIGH - b[1],
        a[2] + TWICE_PRIME_HIGH - b[2],
        a[3] + TWICE_PRIME_HIGH - b[3],
        a[4] + TWICE_PRIME_HIGH - b[4],
    ]
}

fn multiply(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;
    let b0 = b[0] as u128;
    let b1 = b[1] as u128;
    let b2 = b[2] as u128;
    let b3 = b[3] as u128;
    let b4 = b[4] as u128;
    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;
    let c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
    let d1 = c1 + (c0 >> 51);
    let d2 = c2 + (d1 >> 51);
    let d3 = c3 + (d2 >> 51);
    let d4 = c4 + (d3 >> 51);
    let e0 = (c0 & LIMB_MASK_WIDE) + 19 * (d4 >> 51);
    let e1 = (d1 & LIMB_MASK_WIDE) + (e0 >> 51);
    [
        (e0 & LIMB_MASK_WIDE) as u64,
        e1 as u64,
        (d2 & LIMB_MASK_WIDE) as u64,
        (d3 & LIMB_MASK_WIDE) as u64,
        (d4 & LIMB_MASK_WIDE) as u64,
    ]
}

fn square(a: &[u64; 5]) -> [u64; 5] {
    multiply(a, a)
}

fn square_times(a: &[u64; 5], count: usize) -> [u64; 5] {
    let mut result = *a;
    for _ in 0..count {
        result = square(&result);
    }
    result
}

fn invert(z: &[u64; 5]) -> [u64; 5] {
    let z2 = square(z);
    let z8 = square_times(&z2, 2);
    let z9 = multiply(z, &z8);
    let z11 = multiply(&z2, &z9);
    let z22 = square(&z11);
    let run5 = multiply(&z9, &z22);
    let run10 = multiply(&square_times(&run5, 5), &run5);
    let run20 = multiply(&square_times(&run10, 10), &run10);
    let run40 = multiply(&square_times(&run20, 20), &run20);
    let run50 = multiply(&square_times(&run40, 10), &run10);
    let run100 = multiply(&square_times(&run50, 50), &run50);
    let run200 = multiply(&square_times(&run100, 100), &run100);
    let run250 = multiply(&square_times(&run200, 50), &run50);
    multiply(&square_times(&run250, 5), &z11)
}

fn swap_if(choice: u64, a: &mut [u64; 5], b: &mut [u64; 5]) {
    let mask = 0u64.wrapping_sub(choice);
    for index in 0..5 {
        let difference = mask & (a[index] ^ b[index]);
        a[index] ^= difference;
        b[index] ^= difference;
    }
}

pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = decode(u);
    let mut x2 = [1u64, 0, 0, 0, 0];
    let mut z2 = [0u64; 5];
    let mut x3 = x1;
    let mut z3 = [1u64, 0, 0, 0, 0];
    let mut swapped = 0u64;
    let mut position = 255;
    while position > 0 {
        position -= 1;
        let bit = ((k[position / 8] >> ((position % 8) as u32)) & 1) as u64;
        swapped ^= bit;
        swap_if(swapped, &mut x2, &mut x3);
        swap_if(swapped, &mut z2, &mut z3);
        swapped = bit;
        let a = add(&x2, &z2);
        let aa = square(&a);
        let b = subtract(&x2, &z2);
        let bb = square(&b);
        let e = subtract(&aa, &bb);
        let c = add(&x3, &z3);
        let d = subtract(&x3, &z3);
        let da = multiply(&d, &a);
        let cb = multiply(&c, &b);
        x3 = square(&add(&da, &cb));
        z3 = multiply(&x1, &square(&subtract(&da, &cb)));
        x2 = multiply(&aa, &bb);
        z2 = multiply(&e, &add(&aa, &multiply(&CURVE_CONSTANT, &e)));
    }
    swap_if(swapped, &mut x2, &mut x3);
    swap_if(swapped, &mut z2, &mut z3);
    encode(&multiply(&x2, &invert(&z2)))
}

pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    x25519(secret, &BASE_POINT)
}

pub fn shared_secret(secret: &[u8; 32], peer_public_key: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = x25519(secret, peer_public_key);
    let mut accumulated = 0u8;
    for index in 0..32 {
        accumulated |= shared[index];
    }
    if accumulated == 0 {
        return None;
    }
    Some(shared)
}
