#!/usr/bin/env python3
"""Oracle and constant generator for the bn254 crate.

Run from anywhere:  python3 -I crates/bn254/vectors/gen.py
Writes crates/bn254/src/constants.rs and crates/bn254/src/vectors.rs.

Precompile rules recorded here (the Rust crate must match them exactly).

EIP-196 / EIP-197 with EIP-1108 (Istanbul) gas:
  0x06 ECADD      gas 150.   Input is truncated to, or right-padded with zeros
                             to, 128 bytes: x1 y1 x2 y2, 32-byte big-endian.
  0x07 ECMUL      gas 6000.  Input truncated/right-padded to 96 bytes: x y s.
                             The scalar s is any 256-bit integer.
  0x08 ECPAIRING  gas 45000 + 34000 * (len // 192).  Length must be a multiple
                             of 192, else error.  Empty input returns 1.
                             Each 192-byte element is
                             x y | x_im x_re y_im y_re  (G1 | G2, the imaginary
                             Fp2 coefficient comes first).
  Every coordinate must be < p, else error.  (0, 0) is the point at infinity.
  Any other point must satisfy the curve equation, else error.  G2 points must
  also lie in the subgroup of order r, else error.  All elements are validated,
  including ones paired with infinity.  A pair in which either point is
  infinity contributes 1.  Output is 32 bytes, last byte 1 iff the product of
  pairings is 1.  An error consumes all gas.

Base input caps for 0x08, from
~/eth/base/base/crates/common/precompiles/src/bn254_pair.rs and
provider.rs in the same directory:
  GRANITE_MAX_INPUT_SIZE = 112687   (feature Bn254PairingInputLimit, Granite on)
  JOVIAN_MAX_INPUT_SIZE  = 81984    (feature TightBn254PairingInputLimit, Jovian on)
  The check is `input.len() > MAX` and it runs before every other check; it
  halts the precompile (error, all gas).  112687 is not a multiple of 192, so
  the largest accepted Granite input is 586 * 192 = 112512.  81984 = 427 * 192.
  Before Granite there is no cap.

Reference semantics were read from
~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/revm-precompile-43.0.3/src/bn254.rs
and bn254/arkworks.rs.  The OFFICIAL_* cases below are transcribed from the
tests in that bn254.rs and from the tests in Base's bn254_pair.rs; the oracle
in this file must reproduce their expected outputs or the script aborts.

The oracle is deliberately unlike the Rust code: affine integer arithmetic for
G1, Fp12 as polynomials over Fp modulo w^12 - 18 w^6 + 82, G2 points untwisted
into Fp12, generic chord-and-tangent line functions, a plain binary Miller
loop, and a final exponentiation by the integer (p^12 - 1) / r.

Derivations checked by assertions below:
  * Curve parameters from the BN parameter x.
  * Final exponentiation hard part: the addition chain used in pairing.rs
    raises to lam0 + lam1 p + lam2 p^2 + lam3 p^3, which is a multiple m of
    (p^4 - p^2 + 1) / r with gcd(m, r) = 1.
  * G2 subgroup test: P is in G2 iff
        [x + 1]P + psi([x]P) + psi^2([x]P) = psi^3([2x]P)
    where psi is the untwist-Frobenius-twist endomorphism.  psi satisfies
    X^2 - tX + p on the twist.  chi(X) = (x+1) + xX + xX^2 - 2xX^3 reduces to
    a + bX modulo that polynomial, and chi(psi) P = 0 implies N P = 0 with
    N = a^2 + a b t + b^2 p.  The twist has order r * h2 with h2 = 2p - r.
    r | N (so G2 passes) and gcd(N, h2) = 1 with gcd(r, h2) = 1 (so a point
    that passes has order dividing r, hence lies in G2).
"""

import os
import random
from math import gcd

X = 4965661367192848881
P = 36 * X**4 + 36 * X**3 + 24 * X**2 + 6 * X + 1
R = 36 * X**4 + 36 * X**3 + 18 * X**2 + 6 * X + 1
T = 6 * X**2 + 1
H2 = 2 * P - R
B = 3


def is_probable_prime(n):
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for q in small:
        if n % q == 0:
            return n == q
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    rng = random.Random(1)
    for a in small + [rng.randrange(2, n - 1) for _ in range(24)]:
        y = pow(a, d, n)
        if y == 1 or y == n - 1:
            continue
        for _ in range(s - 1):
            y = y * y % n
            if y == n - 1:
                break
        else:
            return False
    return True


assert is_probable_prime(P) and is_probable_prime(R)
assert P % 4 == 3
assert P + 1 - T == R
assert P.bit_length() == 254


def g1_on_curve(pt):
    if pt is None:
        return True
    x, y = pt
    return (y * y - x * x * x - B) % P == 0


def g1_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        m = 3 * x1 * x1 * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    return (x3, (m * (x1 - x3) - y1) % P)


def g1_mul(pt, k):
    acc = None
    while k:
        if k & 1:
            acc = g1_add(acc, pt)
        pt = g1_add(pt, pt)
        k >>= 1
    return acc


def g1_neg(pt):
    if pt is None:
        return None
    return (pt[0], (-pt[1]) % P)


G1 = (1, 2)
assert g1_on_curve(G1)
assert g1_mul(G1, R) is None


def f2_add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def f2_sub(a, b):
    return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)


def f2_mul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def f2_inv(a):
    d = pow(a[0] * a[0] + a[1] * a[1], -1, P)
    return (a[0] * d % P, (-a[1]) * d % P)


def f2_pow(a, e):
    out = (1, 0)
    while e:
        if e & 1:
            out = f2_mul(out, a)
        a = f2_mul(a, a)
        e >>= 1
    return out


def f2_conj(a):
    return (a[0], (-a[1]) % P)


def f2_sqrt(a):
    if a == (0, 0):
        return (0, 0)
    n = (a[0] * a[0] + a[1] * a[1]) % P
    s = pow(n, (P + 1) // 4, P)
    if s * s % P != n:
        return None
    half = pow(2, -1, P)
    for d in ((a[0] + s) * half % P, (a[0] - s) * half % P):
        x0 = pow(d, (P + 1) // 4, P)
        if x0 * x0 % P == d and x0 != 0:
            x1 = a[1] * pow(2 * x0, -1, P) % P
            cand = (x0, x1)
            if f2_mul(cand, cand) == a:
                return cand
    return None


XI = (9, 1)
TWIST_B = f2_mul((B, 0), f2_inv(XI))


def g2_on_curve(pt):
    if pt is None:
        return True
    x, y = pt
    return f2_sub(f2_mul(y, y), f2_add(f2_mul(f2_mul(x, x), x), TWIST_B)) == (0, 0)


def g2_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2:
        if f2_add(y1, y2) == (0, 0):
            return None
        m = f2_mul(f2_mul((3, 0), f2_mul(x1, x1)), f2_inv(f2_add(y1, y1)))
    else:
        m = f2_mul(f2_sub(y2, y1), f2_inv(f2_sub(x2, x1)))
    x3 = f2_sub(f2_sub(f2_mul(m, m), x1), x2)
    return (x3, f2_sub(f2_mul(m, f2_sub(x1, x3)), y1))


def g2_mul(pt, k):
    acc = None
    while k:
        if k & 1:
            acc = g2_add(acc, pt)
        pt = g2_add(pt, pt)
        k >>= 1
    return acc


def g2_neg(pt):
    if pt is None:
        return None
    return (pt[0], f2_sub((0, 0), pt[1]))


def twist_point(rng):
    while True:
        x = (rng.randrange(P), rng.randrange(P))
        y = f2_sqrt(f2_add(f2_mul(f2_mul(x, x), x), TWIST_B))
        if y is not None and y != (0, 0):
            assert g2_on_curve((x, y))
            return (x, y)


FROB = [[f2_pow(XI, i * (P**k - 1) // 6) for i in range(6)] for k in (1, 2, 3)]
PSI_X = FROB[0][2]
PSI_Y = FROB[0][3]


def psi(pt):
    if pt is None:
        return None
    return (f2_mul(f2_conj(pt[0]), PSI_X), f2_mul(f2_conj(pt[1]), PSI_Y))


def g2_subgroup_fast(pt):
    xp = g2_mul(pt, X)
    lhs = g2_add(g2_add(g2_add(xp, pt), psi(xp)), psi(psi(xp)))
    rhs = psi(psi(psi(g2_add(xp, xp))))
    return lhs == rhs


def check_subgroup_derivation():
    assert gcd(R, H2) == 1
    a = (X + 1) - X * P + 2 * X * T * P
    b = X + X * T - 2 * X * (T * T - P)
    norm = a * a + a * b * T + b * b * P
    assert norm % R == 0
    assert gcd(norm, H2) == 1
    rng = random.Random(196)
    for _ in range(4):
        pt = twist_point(rng)
        assert g2_mul(pt, R * H2) is None
        assert g2_mul(pt, R) is not None
        tp = psi(pt)
        assert g2_on_curve(tp)
        lhs = g2_add(psi(tp), g2_mul(pt, P))
        assert lhs == g2_mul(tp, T)
        assert not g2_subgroup_fast(pt)
        cleared = g2_mul(pt, H2)
        assert cleared is not None and g2_mul(cleared, R) is None
        assert g2_subgroup_fast(cleared)
        assert psi(cleared) == g2_mul(cleared, P % R)


def check_hard_part_chain():
    phi = P**4 - P**2 + 1
    assert phi % R == 0
    hard = phi // R
    fx = X
    f2x = 2 * fx
    f4x = 2 * f2x
    f6x = f4x + f2x
    f6x2 = f6x * X
    f12x2 = 2 * f6x2
    f12x3 = f12x2 * X
    a = f12x3 + f6x2 + f4x
    lam0 = a + f6x2 + f2x + 1
    lam1 = a
    lam2 = a + f2x
    lam3 = a - 1
    total = lam0 + lam1 * P + lam2 * P**2 + lam3 * P**3
    assert total % hard == 0
    assert (total // hard) % R != 0
    assert (P**12 - 1) == (P**6 - 1) * (P**2 + 1) * phi


def naf(n):
    digits = []
    while n:
        if n & 1:
            d = 2 - (n % 4)
            n -= d
        else:
            d = 0
        digits.append(d)
        n >>= 1
    return digits


ATE_LOOP = 6 * X + 2
ATE_NAF = naf(ATE_LOOP)
assert sum(d << i for i, d in enumerate(ATE_NAF)) == ATE_LOOP
assert ATE_NAF[-1] == 1

MODC = [82, 0, 0, 0, 0, 0, -18, 0, 0, 0, 0, 0]


def f12_mul(a, b):
    t = [0] * 23
    for i in range(12):
        ai = a[i]
        if ai:
            for j in range(12):
                t[i + j] += ai * b[j]
    for i in range(22, 11, -1):
        c = t[i]
        if c:
            t[i - 6] += 18 * c
            t[i - 12] -= 82 * c
    return [c % P for c in t[:12]]


def f12_sub(a, b):
    return [(x - y) % P for x, y in zip(a, b)]


def f12_add(a, b):
    return [(x + y) % P for x, y in zip(a, b)]


F12_ONE = [1] + [0] * 11
F12_ZERO = [0] * 12


def poly_deg(a):
    d = len(a) - 1
    while d >= 0 and a[d] % P == 0:
        d -= 1
    return d


def poly_divmod(a, b):
    a = [c % P for c in a]
    db = poly_deg(b)
    inv_lead = pow(b[db], -1, P)
    q = [0] * max(1, len(a))
    da = poly_deg(a)
    while da >= db:
        c = a[da] * inv_lead % P
        q[da - db] = c
        for i in range(db + 1):
            a[da - db + i] = (a[da - db + i] - c * b[i]) % P
        da = poly_deg(a)
    return q, a


def poly_mul(a, b):
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] = (out[i + j] + x * y) % P
    return out


def poly_sub(a, b):
    n = max(len(a), len(b))
    a = a + [0] * (n - len(a))
    b = b + [0] * (n - len(b))
    return [(x - y) % P for x, y in zip(a, b)]


def f12_inv(a):
    r0 = [c % P for c in MODC] + [1]
    r1 = list(a)
    s0 = [0]
    s1 = [1]
    while poly_deg(r1) > 0:
        q, rem = poly_divmod(r0, r1)
        r0, r1 = r1, rem
        s0, s1 = s1, poly_sub(s0, poly_mul(q, s1))
    assert poly_deg(r1) == 0
    c = pow(r1[0], -1, P)
    s1 = s1 + [0] * 12
    _, red = poly_divmod(s1, [c % P for c in MODC] + [1])
    out = [x * c % P for x in red[:12]]
    assert f12_mul(out, a) == F12_ONE
    return out


def f12_pow(a, e):
    out = F12_ONE
    while e:
        if e & 1:
            out = f12_mul(out, a)
        a = f12_mul(a, a)
        e >>= 1
    return out


def f12_from_fp(a):
    return [a % P] + [0] * 11


def f12_from_fp2_times_w(a, k):
    out = [0] * 18
    out[k] = (a[0] - 9 * a[1]) % P
    out[k + 6] = a[1]
    assert all(c == 0 for c in out[12:])
    return out[:12]


def untwist(q):
    return (f12_from_fp2_times_w(q[0], 2), f12_from_fp2_times_w(q[1], 3))


def e12_on_curve(pt):
    x, y = pt
    return f12_sub(f12_mul(y, y), f12_add(f12_mul(f12_mul(x, x), x), f12_from_fp(B))) == F12_ZERO


def e12_slope(a, b):
    x1, y1 = a
    x2, y2 = b
    if x1 != x2:
        return f12_mul(f12_sub(y2, y1), f12_inv(f12_sub(x2, x1)))
    if y1 == y2:
        num = f12_mul(f12_from_fp(3), f12_mul(x1, x1))
        return f12_mul(num, f12_inv(f12_add(y1, y1)))
    return None


def e12_line(a, b, t):
    m = e12_slope(a, b)
    if m is None:
        return f12_sub(t[0], a[0])
    return f12_sub(f12_mul(m, f12_sub(t[0], a[0])), f12_sub(t[1], a[1]))


def e12_add(a, b):
    m = e12_slope(a, b)
    assert m is not None
    x3 = f12_sub(f12_sub(f12_mul(m, m), a[0]), b[0])
    return (x3, f12_sub(f12_mul(m, f12_sub(a[0], x3)), a[1]))


def e12_frobenius(pt):
    return (f12_pow(pt[0], P), f12_pow(pt[1], P))


def miller(q, p):
    q12 = untwist(q)
    assert e12_on_curve(q12)
    p12 = (f12_from_fp(p[0]), f12_from_fp(p[1]))
    acc = q12
    f = F12_ONE
    for i in range(ATE_LOOP.bit_length() - 2, -1, -1):
        f = f12_mul(f12_mul(f, f), e12_line(acc, acc, p12))
        acc = e12_add(acc, acc)
        if (ATE_LOOP >> i) & 1:
            f = f12_mul(f, e12_line(acc, q12, p12))
            acc = e12_add(acc, q12)
    q1 = e12_frobenius(q12)
    q2 = e12_frobenius(q1)
    nq2 = (q2[0], f12_sub(F12_ZERO, q2[1]))
    f = f12_mul(f, e12_line(acc, q1, p12))
    acc = e12_add(acc, q1)
    f = f12_mul(f, e12_line(acc, nq2, p12))
    return f


FINAL_EXPONENT = (P**12 - 1) // R


def pairing_product_is_one(pairs):
    f = F12_ONE
    for p, q in pairs:
        if p is None or q is None:
            continue
        f = f12_mul(f, miller(q, p))
    return f12_pow(f, FINAL_EXPONENT) == F12_ONE


OK = 0
TOO_LONG = 1
BAD_LENGTH = 2
NOT_IN_FIELD = 3
NOT_ON_CURVE = 4
NOT_IN_SUBGROUP = 5

RULES_UNCAPPED = 0
RULES_GRANITE = 1
RULES_JOVIAN = 2
CAPS = {RULES_UNCAPPED: None, RULES_GRANITE: 112687, RULES_JOVIAN: 81984}


class Bad(Exception):
    def __init__(self, status):
        self.status = status


def word(data, i):
    return int.from_bytes(data[32 * i : 32 * i + 32], "big")


def read_g1(data):
    x, y = word(data, 0), word(data, 1)
    if x >= P or y >= P:
        raise Bad(NOT_IN_FIELD)
    if x == 0 and y == 0:
        return None
    if not g1_on_curve((x, y)):
        raise Bad(NOT_ON_CURVE)
    return (x, y)


def read_g2(data):
    xi, xr, yi, yr = (word(data, i) for i in range(4))
    if max(xi, xr, yi, yr) >= P:
        raise Bad(NOT_IN_FIELD)
    if xi == 0 and xr == 0 and yi == 0 and yr == 0:
        return None
    pt = ((xr, xi), (yr, yi))
    if not g2_on_curve(pt):
        raise Bad(NOT_ON_CURVE)
    if g2_mul(pt, R) is not None:
        raise Bad(NOT_IN_SUBGROUP)
    assert g2_subgroup_fast(pt)
    return pt


def enc_g1(pt):
    if pt is None:
        return bytes(64)
    return pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def enc_g2(pt):
    if pt is None:
        return bytes(128)
    (xr, xi), (yr, yi) = pt
    return b"".join(v.to_bytes(32, "big") for v in (xi, xr, yi, yr))


def pad(data, n):
    return (data + bytes(n))[:n]


def oracle_add(data):
    data = pad(data, 128)
    try:
        a = read_g1(data[:64])
        b = read_g1(data[64:])
    except Bad as e:
        return b"", e.status
    return enc_g1(g1_add(a, b)), OK


def oracle_mul(data):
    data = pad(data, 96)
    try:
        a = read_g1(data[:64])
    except Bad as e:
        return b"", e.status
    return enc_g1(g1_mul(a, word(data, 2))), OK


def oracle_pairing(data, rules):
    cap = CAPS[rules]
    if cap is not None and len(data) > cap:
        return 0, TOO_LONG
    if len(data) % 192 != 0:
        return 0, BAD_LENGTH
    pairs = []
    try:
        for i in range(0, len(data), 192):
            p = read_g1(data[i : i + 64])
            q = read_g2(data[i + 64 : i + 192])
            pairs.append((p, q))
    except Bad as e:
        return 0, e.status
    return (1 if pairing_product_is_one(pairs) else 0), OK


def unhex(s):
    return bytes.fromhex("".join(s.split()))


REVM = "revm-precompile-43.0.3/src/bn254.rs"
BASE = "base/crates/common/precompiles/src/bn254_pair.rs"

OFFICIAL_ADD = [
    (
        "revm_add",
        """18b18acfb4c2c30276db5411368e7185b311dd124691610c5d3b74034e093dc9
           063c909c4720840cb5134cb9f59fa749755796819658d32efc0d288198f37266
           07c2b7f58a84bd6145f00c9c2bc0bb1a187f20ff2c92963a88019e7c6a014eed
           06614e20c147e940f2d70da3f74c9a17df361706a4485c742bd6788478fa17d7""",
        """2243525c5efd4b9c3d3c45ac0ca3fe4dd85e830a4ce6b65fa1eeaee202839703
           301d1d33be6da8e509df21cc35964723180eed7532537db9ae5e7d48f195c915""",
    ),
    ("revm_add_zero", "00" * 128, "00" * 64),
    ("revm_add_empty", "", "00" * 64),
    ("revm_add_not_on_curve", "11" * 128, None),
]

OFFICIAL_MUL = [
    (
        "revm_mul",
        """2bd3e6d0f3b142924f5ca7b49ce5b9d54c4703d7ae5648e61d02268b1a0a9fb7
           21611ce0a6af85915e2f1d70300909ce2e49dfad4a4619c8390cae66cefdb204
           00000000000000000000000000000000000000000000000011138ce750fa15c2""",
        """070a8d6a982153cae4be29d434e8faef8a47b274a053f5a4ee2a6c9c13c31e5c
           031b8ce914eba3a9ffb989f9cdd5b0f01943074bf4f0f315690ec3cec6981afc""",
    ),
    ("revm_mul_zero_point", "00" * 64 + "02" + "00" * 31, "00" * 64),
    ("revm_mul_empty", "", "00" * 64),
    ("revm_mul_not_on_curve", "11" * 64 + "0f" + "00" * 31, None),
]

REVM_PAIR_G1 = """1c76476f4def4bb94541d57ebba1193381ffa7aa76ada664dd31c16024c43f59
                  3034dd2920f673e204fee2811c678745fc819b55d3e9d294e45c9b03a76aef41"""
REVM_PAIR_G2 = """209dd15ebff5d46c4bd888e51a93cf99a7329636c63514396b4a452003a35bf7
                  04bf11ca01483bfa8b34b43561848d28905960114c8ac04049af4b6315a41678
                  2bb8324af6cfc93537a2ad1a445cfd0ca2a71acd7ac41fadbf933c2a51be344d
                  120a2a4cf30c1bf9845f20c6fe39e07ea2cce61f0c9bb048165fe5e4de877550"""
REVM_PAIR_SECOND = """111e129f1cf1097710d41c4ac70fcdfa5ba2023c6ff1cbeac322de49d1b6df7c
                      2032c61a830e3c17286de9462bf242fca2883585b93870a73853face6a6bf411
                      198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2
                      1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed
                      090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b
                      12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"""

OFFICIAL_PAIRING = [
    ("revm_pair_true", REVM_PAIR_G1 + REVM_PAIR_G2 + REVM_PAIR_SECOND, 1),
    ("revm_pair_empty", "", 1),
    ("revm_pair_not_on_curve", "11" * 192, None),
    ("revm_pair_bad_length", "11" * 79, None),
    ("revm_pair_g1_infinity", "00" * 64 + REVM_PAIR_G2, 1),
    ("revm_pair_g2_infinity", REVM_PAIR_G1 + "00" * 128, 1),
    (
        "base_jovian_pair_true",
        "2cf44499d5d27bb186308b7af7af02ac5bc9eeb6a3d147c186b21fb1b76e18da"
        "2c0f001f52110ccfe69108924926e45f0b0c868df0e7bde1fe16d3242dc715f6"
        "1fb19bb476f6b9e44e2a32234da8212f61cd63919354bc06aef31e3cfaff3ebc"
        "22606845ff186793914e03e21df544c34ffe2f2f3504de8a79d9159eca2d98d9"
        "2bd368e28381e8eccb5fa81fc26cf3f048eea9abfdd85d7ed3ab3698d63e4f90"
        "2fe02e47887507adf0ff1743cbac6ba291e66f59be6bd763950bb16041a0a85e"
        "0000000000000000000000000000000000000000000000000000000000000001"
        "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45"
        "1971ff0471b09fa93caaf13cbf443c1aede09cc4328f5a62aad45f40ec133eb4"
        "091058a3141822985733cbdddfed0fd8d6c104e9e9eff40bf5abfef9ab163bc7"
        "2a23af9a5ce2ba2796c1f4e453a370eb0af8c212d9dc9acd8fc02c2e907baea2"
        "23a8eb0b0996252cb548a4487da97b02422ebc0e834613f954de6c7e0afdc1fc",
        1,
    ),
]


def build_add_cases(rng):
    cases = []
    for name, inp, want in OFFICIAL_ADD:
        data = unhex(inp)
        out, status = oracle_add(data)
        if want is None:
            assert status != OK, name
        else:
            assert status == OK and out == unhex(want), name
        cases.append((name, data, out, status))

    def push(name, data):
        out, status = oracle_add(data)
        cases.append((name, data, out, status))
        return out, status

    for i in range(4):
        a = g1_mul(G1, rng.randrange(1, R))
        b = g1_mul(G1, rng.randrange(1, R))
        _, status = push("random_%d" % i, enc_g1(a) + enc_g1(b))
        assert status == OK
    a = g1_mul(G1, rng.randrange(1, R))
    b = g1_mul(G1, rng.randrange(1, R))
    push("generator_plus_generator", enc_g1(G1) + enc_g1(G1))
    push("doubling", enc_g1(a) + enc_g1(a))
    out, _ = push("inverse", enc_g1(a) + enc_g1(g1_neg(a)))
    assert out == bytes(64)
    push("left_infinity", bytes(64) + enc_g1(a))
    push("right_infinity", enc_g1(a) + bytes(64))
    out, _ = push("truncated_to_first_point", enc_g1(a))
    assert out == enc_g1(a)
    out, _ = push("truncated_inside_second_point", enc_g1(a) + enc_g1(b)[:63])
    out, status = push("truncated_generator_y", (enc_g1(G1) + enc_g1(G1))[:127])
    assert status == NOT_ON_CURVE
    out, _ = push("trailing_bytes_ignored", enc_g1(a) + enc_g1(b) + b"\xff" * 40)
    assert out == enc_g1(g1_add(a, b))
    bad = [
        ("x_equals_modulus", (P, 0)),
        ("y_equals_modulus", (0, P)),
        ("x_generator_plus_modulus", (1 + P, 2)),
        ("y_generator_plus_modulus", (1, 2 + P)),
        ("x_all_ones", (2**256 - 1, 2)),
        ("not_on_curve_small", (1, 3)),
        ("not_on_curve_zero_x", (0, 1)),
        ("not_on_curve_zero_y", (1, 0)),
    ]
    for name, (x, y) in bad:
        raw = x.to_bytes(32, "big") + y.to_bytes(32, "big")
        _, status = push("first_" + name, raw + enc_g1(a))
        assert status in (NOT_IN_FIELD, NOT_ON_CURVE)
        _, status = push("second_" + name, enc_g1(a) + raw)
        assert status in (NOT_IN_FIELD, NOT_ON_CURVE)
    top = (P - 1, 0)
    assert not g1_on_curve(top)
    return cases


def build_mul_cases(rng):
    cases = []
    for name, inp, want in OFFICIAL_MUL:
        data = unhex(inp)
        out, status = oracle_mul(data)
        if want is None:
            assert status != OK, name
        else:
            assert status == OK and out == unhex(want), name
        cases.append((name, data, out, status))

    def push(name, pt_bytes, k=None, tail=b""):
        data = pt_bytes + (b"" if k is None else k.to_bytes(32, "big")) + tail
        out, status = oracle_mul(data)
        cases.append((name, data, out, status))
        return out, status

    a = g1_mul(G1, rng.randrange(1, R))
    for i in range(4):
        pt = g1_mul(G1, rng.randrange(1, R))
        push("random_%d" % i, enc_g1(pt), rng.randrange(2**256))
    for i in range(2):
        push("random_reduced_%d" % i, enc_g1(a), rng.randrange(R))
    edge = [0, 1, 2, 3, 15, 16, 17, 255, 256, 2**64 - 1, 2**64, 2**128, 2**255,
            R - 1, R, R + 1, 2 * R, P, 2**256 - 1]
    for k in edge:
        out, status = push("scalar_%x" % k, enc_g1(a), k)
        assert status == OK
        if k % R == 0:
            assert out == bytes(64)
    push("generator_times_two", enc_g1(G1), 2)
    push("infinity_times_random", bytes(64), rng.randrange(2**256))
    out, _ = push("missing_scalar", enc_g1(a))
    assert out == bytes(64)
    scalar = rng.randrange(2**255, 2**256).to_bytes(32, "big")
    data = enc_g1(a) + scalar[:5]
    out, status = oracle_mul(data)
    assert out == enc_g1(g1_mul(a, int.from_bytes(scalar[:5] + bytes(27), "big")))
    cases.append(("truncated_scalar", data, out, status))
    out, _ = push("trailing_bytes_ignored", enc_g1(a), 7, b"\xff" * 33)
    assert out == enc_g1(g1_mul(a, 7))
    bad = [
        ("x_equals_modulus", (P, 0)),
        ("y_equals_modulus", (0, P)),
        ("x_generator_plus_modulus", (1 + P, 2)),
        ("y_generator_plus_modulus", (1, 2 + P)),
        ("not_on_curve", (1, 3)),
    ]
    for name, (x, y) in bad:
        raw = x.to_bytes(32, "big") + y.to_bytes(32, "big")
        for k in (0, 5):
            _, status = push("%s_scalar_%d" % (name, k), raw, k)
            assert status in (NOT_IN_FIELD, NOT_ON_CURVE)
    return cases


def build_pairing_cases(rng):
    cases = []
    for name, inp, want in OFFICIAL_PAIRING:
        data = unhex(inp)
        result, status = oracle_pairing(data, RULES_UNCAPPED)
        if want is None:
            assert status != OK, name
        else:
            assert status == OK and result == want, name
        cases.append((name, data, result, status))

    def push(name, data, want_result=None, want_status=OK):
        result, status = oracle_pairing(data, RULES_UNCAPPED)
        assert status == want_status, (name, status)
        if want_result is not None:
            assert result == want_result, name
        cases.append((name, data, result, status))

    g2 = g2_mul(twist_point(rng), H2)
    assert g2 is not None and g2_mul(g2, R) is None

    e1 = [(g1_mul(G1, 2), g2), (g1_neg(G1), g2), (g1_neg(G1), g2)]
    assert pairing_product_is_one(e1)
    assert not pairing_product_is_one(e1[:2])

    for i in range(2):
        a = rng.randrange(1, R)
        b = rng.randrange(1, R)
        p1 = g1_mul(G1, rng.randrange(1, R))
        q1 = g2_mul(g2, rng.randrange(1, R))
        data = enc_g1(g1_mul(p1, a)) + enc_g2(g2_mul(q1, b))
        data += enc_g1(g1_neg(g1_mul(p1, a * b % R))) + enc_g2(q1)
        push("bilinear_true_%d" % i, data, 1)
        wrong = enc_g1(g1_mul(p1, a)) + enc_g2(g2_mul(q1, b))
        wrong += enc_g1(g1_neg(g1_mul(p1, (a * b + 1) % R))) + enc_g2(q1)
        push("bilinear_off_by_one_false_%d" % i, wrong, 0)

    a = rng.randrange(1, R)
    b = rng.randrange(1, R)
    q1 = g2_mul(g2, rng.randrange(1, R))
    three = enc_g1(g1_mul(G1, a)) + enc_g2(q1) + enc_g1(g1_mul(G1, b)) + enc_g2(q1)
    three += enc_g1(g1_neg(g1_mul(G1, (a + b) % R))) + enc_g2(q1)
    push("three_pairs_true", three, 1)
    push("three_pairs_reordered_true", three[192:] + three[:192], 1)
    push("three_pairs_first_two_false", three[:384], 0)

    p1 = g1_mul(G1, rng.randrange(1, R))
    q2 = g2_mul(g2, rng.randrange(1, R))
    push("single_pair_false", enc_g1(p1) + enc_g2(q2), 0)
    push("two_random_pairs_false", enc_g1(p1) + enc_g2(q2) + enc_g1(G1) + enc_g2(q1), 0)
    push("negated_g2_true", enc_g1(p1) + enc_g2(q2) + enc_g1(p1) + enc_g2(g2_neg(q2)), 1)
    push("same_pair_twice_false", (enc_g1(p1) + enc_g2(q2)) * 2, 0)
    push("both_infinity", bytes(192), 1)
    push("two_infinity_pairs", bytes(384), 1)
    push("infinity_then_false_pair", bytes(64) + enc_g2(q2) + enc_g1(p1) + enc_g2(q2), 0)
    true_pair = enc_g1(p1) + enc_g2(q2) + enc_g1(g1_neg(p1)) + enc_g2(q2)
    push("true_pairs_with_infinity_between", true_pair[:192] + enc_g1(p1) + bytes(128) + true_pair[192:], 1)

    for n in (1, 64, 191, 193, 383):
        push("length_%d" % n, (enc_g1(p1) + enc_g2(q2) + enc_g1(p1) + enc_g2(q2))[:n], None, BAD_LENGTH)

    def g2_raw(xi, xr, yi, yr):
        return b"".join(v.to_bytes(32, "big") for v in (xi, xr, yi, yr))

    (xr, xi), (yr, yi) = q2
    push("g1_x_equals_modulus", P.to_bytes(32, "big") + bytes(32) + enc_g2(q2), None, NOT_IN_FIELD)
    push("g1_x_plus_modulus", (1 + P).to_bytes(32, "big") + (2).to_bytes(32, "big") + enc_g2(q2), None, NOT_IN_FIELD)
    push("g1_not_on_curve", (1).to_bytes(32, "big") + (3).to_bytes(32, "big") + enc_g2(q2), None, NOT_ON_CURVE)
    push("g1_not_on_curve_with_g2_infinity", (1).to_bytes(32, "big") + (3).to_bytes(32, "big") + bytes(128), None, NOT_ON_CURVE)
    if xi + P < 2**256:
        push("g2_x_im_plus_modulus", enc_g1(p1) + g2_raw(xi + P, xr, yi, yr), None, NOT_IN_FIELD)
    if xr + P < 2**256:
        push("g2_x_re_plus_modulus", enc_g1(p1) + g2_raw(xi, xr + P, yi, yr), None, NOT_IN_FIELD)
    if yi + P < 2**256:
        push("g2_y_im_plus_modulus", enc_g1(p1) + g2_raw(xi, xr, yi + P, yr), None, NOT_IN_FIELD)
    if yr + P < 2**256:
        push("g2_y_re_plus_modulus", enc_g1(p1) + g2_raw(xi, xr, yi, yr + P), None, NOT_IN_FIELD)
    push("g2_all_modulus", bytes(64) + g2_raw(P, P, P, P), None, NOT_IN_FIELD)
    push("g2_not_on_curve", enc_g1(p1) + g2_raw(xi, xr, yi, (yr + 1) % P), None, NOT_ON_CURVE)
    push("g2_swapped_coefficients", enc_g1(p1) + g2_raw(xr, xi, yr, yi), None, NOT_ON_CURVE)
    push("g2_not_on_curve_with_g1_infinity", bytes(64) + g2_raw(0, 1, 0, 1), None, NOT_ON_CURVE)

    for i in range(3):
        stray = twist_point(rng)
        assert g2_mul(stray, R) is not None
        push("g2_outside_subgroup_%d" % i, enc_g1(p1) + enc_g2(stray), None, NOT_IN_SUBGROUP)
    push("g2_outside_subgroup_with_g1_infinity", bytes(64) + enc_g2(stray), None, NOT_IN_SUBGROUP)
    push("g2_outside_subgroup_in_last_pair", true_pair + enc_g1(p1) + enc_g2(stray), None, NOT_IN_SUBGROUP)
    low = g2_mul(stray, R)
    assert g2_on_curve(low) and g2_mul(low, H2) is None
    push("g2_cofactor_torsion", enc_g1(p1) + enc_g2(low), None, NOT_IN_SUBGROUP)
    push("bad_second_pair_after_true_pairs", true_pair + (1).to_bytes(32, "big") + (3).to_bytes(32, "big") + enc_g2(q2), None, NOT_ON_CURVE)
    return cases


def build_cap_cases():
    cases = []
    for rules in (RULES_UNCAPPED, RULES_GRANITE, RULES_JOVIAN):
        for length in (0, 192, 81984 - 192, 81984, 81985, 81984 + 192, 112512, 112687, 112688, 112704):
            cap = CAPS[rules]
            if cap is not None and length > cap:
                status = TOO_LONG
            elif length % 192 != 0:
                status = BAD_LENGTH
            else:
                status = OK
            cases.append((length, rules, status))
    return cases


def gas_cases():
    return [(n, 45000 + 34000 * (n // 192)) for n in (0, 1, 191, 192, 193, 384, 81984, 112512, 112687)]


def limbs(v):
    return [(v >> (64 * i)) & (2**64 - 1) for i in range(4)]


def limb_text(v):
    return "[" + ", ".join("0x%016x" % l for l in limbs(v)) + "]"


MONT_R = 2**256 % P


def fp_text(v):
    return "Fp(%s)" % limb_text(v % P * MONT_R % P)


def fp2_text(v):
    return "Fp2 { c0: %s, c1: %s }" % (fp_text(v[0]), fp_text(v[1]))


def emit_constants(path):
    inv = (-pow(P, -1, 2**64)) % 2**64
    assert (P * inv + 1) % 2**64 == 0
    lines = []
    lines.append("use crate::fp::Fp;")
    lines.append("use crate::fp2::Fp2;")
    lines.append("")
    lines.append("pub const FP_MODULUS: [u64; 4] = %s;" % limb_text(P))
    lines.append("pub const FP_R_CUBED: Fp = %s;" % fp_text(MONT_R**2))
    lines.append("pub const FP_SIGNED62: [i64; 5] = %s;" % [(P >> (62*i)) % 2**62 for i in range(5)])
    lines.append("pub const FP_INVERSE62: u64 = %d;" % pow(P, -1, 2**62))
    u, v = 2*X+1, 6*X**2+2*X
    assert u*u + u*v + v*v == R and 2*u + v < 2**127
    eigenvalue = u * pow(v, -1, R) % R
    beta, y = g1_mul(G1, eigenvalue)
    assert y == G1[1] and beta**3 % P == 1 and beta != 1
    lines.append("pub const GLV_BETA: Fp = %s;" % fp_text(beta))
    for name, value in [("U", u), ("V", v)]:
        lines.append(f"pub const GLV_{name}: u128 = {value};")
        reciprocal = ((value << 256) + R//2)//R
        assert reciprocal < 2**192 and abs(reciprocal * R - (value << 256))*2 < R
        lines.append(f"pub const GLV_{name}_SCALED: [u64; 3] = {limbs(reciprocal)[:3]};")
    lines.append("pub const FP_MONTGOMERY_INVERSE: u64 = 0x%016x;" % inv)
    lines.append("pub const FP_ONE: Fp = %s;" % fp_text(1))
    lines.append("pub const FP_MONTGOMERY_R2: Fp = %s;" % fp_text(MONT_R))
    lines.append("pub const CURVE_B: Fp = %s;" % fp_text(B))
    lines.append("pub const TWIST_B: Fp2 = %s;" % fp2_text(TWIST_B))
    lines.append("pub const BN_X: u64 = 0x%016x;" % X)
    lines.append("pub const BN_X_BITS: usize = %d;" % X.bit_length())
    x, window = X, []
    while x:
        digit = ((x+8) % 16 - 8) if x & 1 else 0
        window.append(digit)
        x = (x - digit) // 2
    assert sum(d << i for i, d in enumerate(window)) == X and window[-1] > 0
    lines.append(f"pub const X_WINDOW: [i8; {len(window)}] = {window};")
    digits = [d % 3 for d in ATE_NAF]
    lines.append("pub const ATE_LOOP_NAF_LEN: usize = %d;" % len(digits))
    lines.append("pub const ATE_LOOP_NAF: [u8; %d] = [%s];" % (len(digits), ", ".join(str(d) for d in digits)))
    for k in range(3):
        lines.append("pub const FROBENIUS_%d: [Fp2; 6] = [" % (k + 1))
        for i in range(6):
            lines.append("    %s," % fp2_text(FROB[k][i]))
        lines.append("];")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def bytes_text(data):
    if len(data) == 0:
        return "&[]"
    return "&[" + ", ".join(str(b) for b in data) + "]"


def emit_vectors(path, add_cases, mul_cases, pairing_cases, cap_cases):
    lines = []
    lines.append("pub const STATUS_OK: u8 = %d;" % OK)
    lines.append("pub const STATUS_INPUT_TOO_LONG: u8 = %d;" % TOO_LONG)
    lines.append("pub const STATUS_INVALID_LENGTH: u8 = %d;" % BAD_LENGTH)
    lines.append("pub const STATUS_COORDINATE_NOT_IN_FIELD: u8 = %d;" % NOT_IN_FIELD)
    lines.append("pub const STATUS_POINT_NOT_ON_CURVE: u8 = %d;" % NOT_ON_CURVE)
    lines.append("pub const STATUS_POINT_NOT_IN_SUBGROUP: u8 = %d;" % NOT_IN_SUBGROUP)
    lines.append("pub const RULES_UNCAPPED: u8 = %d;" % RULES_UNCAPPED)
    lines.append("pub const RULES_GRANITE: u8 = %d;" % RULES_GRANITE)
    lines.append("pub const RULES_JOVIAN: u8 = %d;" % RULES_JOVIAN)
    lines.append("")
    for const, cases in (("ADD_CASES", add_cases), ("MUL_CASES", mul_cases)):
        lines.append("pub const %s: &[(&str, &[u8], &[u8], u8)] = &[" % const)
        for name, data, out, status in cases:
            lines.append('    ("%s", %s, %s, %d),' % (name, bytes_text(data), bytes_text(out), status))
        lines.append("];")
        lines.append("")
    lines.append("pub const PAIRING_CASES: &[(&str, &[u8], u8, u8)] = &[")
    for name, data, result, status in pairing_cases:
        lines.append('    ("%s", %s, %d, %d),' % (name, bytes_text(data), result, status))
    lines.append("];")
    lines.append("")
    lines.append("pub const PAIRING_CAP_CASES: &[(usize, u8, u8)] = &[")
    for length, rules, status in cap_cases:
        lines.append("    (%d, %d, %d)," % (length, rules, status))
    lines.append("];")
    lines.append("")
    lines.append("pub const PAIRING_GAS_CASES: &[(usize, u64)] = &[")
    for length, gas in gas_cases():
        lines.append("    (%d, %d)," % (length, gas))
    lines.append("];")
    lines.append("")
    lines.append("pub const ADD_GAS: u64 = 150;")
    lines.append("pub const MUL_GAS: u64 = 6000;")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def build_fp_cases():
    rng = random.Random(0xF254)
    edges = [0, 1, 2, P - 1, P - 2, (P - 1) // 2, (P + 1) // 2, 2**64 - 1, 2**64, 2**128 - 1, 2**192, 2**253, P - 2**64, P - 2**192]
    pairs = [(a, b) for a in edges for b in edges]
    for _ in range(300):
        pairs.append((rng.randrange(P), rng.randrange(P)))
    for _ in range(60):
        pairs.append((P - 1 - rng.randrange(2**rng.randrange(1, 200)), rng.randrange(2**rng.randrange(1, 254))))
    return [(a, b, a * b % P, (a + b) % P, (a - b) % P) for a, b in pairs]


def emit_fp_cases(path, cases):
    lines = ["", "pub const FP_CASES: &[([u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 32])] = &["]
    for case in cases:
        lines.append("    (" + ", ".join("[" + ", ".join("0x%02x" % x for x in value.to_bytes(32, "big")) + "]" for value in case) + "),")
    lines.append("];")
    with open(path, "a") as f:
        f.write("\n".join(lines) + "\n")


def main():
    check_hard_part_chain()
    check_subgroup_derivation()
    here = os.path.dirname(os.path.abspath(__file__))
    src = os.path.join(here, "..", "src")
    emit_constants(os.path.join(src, "constants.rs"))
    rng = random.Random(0x0B254)
    add_cases = build_add_cases(rng)
    mul_cases = build_mul_cases(rng)
    pairing_cases = build_pairing_cases(rng)
    emit_vectors(os.path.join(src, "vectors.rs"), add_cases, mul_cases, pairing_cases, build_cap_cases())
    fp_cases = build_fp_cases()
    emit_fp_cases(os.path.join(src, "vectors.rs"), fp_cases)
    print("add %d mul %d pairing %d fp %d" % (len(add_cases), len(mul_cases), len(pairing_cases), len(fp_cases)))


main()
