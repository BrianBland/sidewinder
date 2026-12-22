import hashlib
import hmac
import json
import os
import random
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(CRATE))
FIXTURE = os.path.join(REPO, "fixtures", "large", "b71990000.jsonl")
CAST = os.path.expanduser("~/.foundry/bin/cast")
L1_RPC = os.environ.get("SW_L1_RPC", "")

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
G_WINDOW = 8
G_FAST_WINDOW = 15

rng = random.Random(0x5EC9256B1)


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
    for a in small:
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def on_curve(pt):
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - x * x * x - 7) % P == 0


def add(a, b):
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


def neg(a):
    if a is None:
        return None
    return (a[0], (P - a[1]) % P)


def mul(k, a):
    k %= N
    r = None
    while k:
        if k & 1:
            r = add(r, a)
        a = add(a, a)
        k >>= 1
    return r


def sqrt_candidate(a):
    return pow(a, (P + 1) // 4, P)


def lift_x(x, odd):
    if x >= P:
        return None
    rhs = (x * x * x + 7) % P
    y = sqrt_candidate(rhs)
    if y * y % P != rhs:
        return None
    if (y & 1) != odd:
        y = P - y
    return (x, y)


RC = []
ROT = [[0] * 5 for _ in range(5)]


def keccak_setup():
    lfsr = 1
    for _ in range(24):
        c = 0
        for j in range(7):
            if lfsr & 1:
                c ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 0xFF
        RC.append(c)
    x, y = 1, 0
    for t in range(24):
        ROT[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5


def keccak_f(a):
    m = (1 << 64) - 1
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        for x in range(5):
            d = c[(x + 4) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & m)
            for y in range(5):
                a[x][y] ^= d
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                v = a[x][y]
                r = ROT[x][y]
                b[y][(2 * x + 3 * y) % 5] = ((v << r) | (v >> (64 - r))) & m
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ (~b[(x + 1) % 5][y] & m & b[(x + 2) % 5][y])
        a[0][0] ^= rc


def keccak256(data):
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(padded[off + 8 * i : off + 8 * i + 8], "little")
        keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


def cast(*args):
    return subprocess.run([CAST, *args], check=True, capture_output=True, text=True).stdout.strip()


def cast_keccak(data):
    return bytes.fromhex(cast("keccak", "0x" + data.hex())[2:])


def b32(v):
    return v.to_bytes(32, "big")


def pub_bytes(pt):
    return b32(pt[0]) + b32(pt[1])


def address(pt):
    return keccak256(pub_bytes(pt))[12:]


def hmac256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def rfc6979_nonces(secret, msg):
    xb = b32(secret)
    hb = msg
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac256(k, v + b"\x00" + xb + hb)
    v = hmac256(k, v)
    k = hmac256(k, v + b"\x01" + xb + hb)
    v = hmac256(k, v)
    while True:
        v = hmac256(k, v)
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            yield cand
        k = hmac256(k, v + b"\x00")
        v = hmac256(k, v)


def sign(secret, msg):
    z = int.from_bytes(msg, "big") % N
    for k in rfc6979_nonces(secret, msg):
        rp = mul(k, G)
        r = rp[0] % N
        if r == 0:
            continue
        s = pow(k, -1, N) * (z + r * secret) % N
        if s == 0:
            continue
        recid = (rp[1] & 1) | (2 if rp[0] >= N else 0)
        if s > N // 2:
            s = N - s
            recid ^= 1
        return r, s, recid


def recover(msg, r, s, recid):
    if not (1 <= r < N and 1 <= s < N) or recid > 3:
        return None
    x = r + (N if recid & 2 else 0)
    rp = lift_x(x, recid & 1)
    if rp is None:
        return None
    z = int.from_bytes(msg, "big") % N
    rinv = pow(r, -1, N)
    return add(mul((-z * rinv) % N, G), mul(s * rinv % N, rp))


def verify(msg, r, s, pub):
    if not (1 <= r < N and 1 <= s < N) or not on_curve(pub):
        return False
    z = int.from_bytes(msg, "big") % N
    sinv = pow(s, -1, N)
    rp = add(mul(z * sinv % N, G), mul(r * sinv % N, pub))
    return rp is not None and rp[0] % N == r


def precompile(inp):
    d = inp[:128].ljust(128, b"\x00")
    v = int.from_bytes(d[32:64], "big")
    if v not in (27, 28):
        return None
    q = recover(d[:32], int.from_bytes(d[64:96], "big"), int.from_bytes(d[96:128], "big"), v - 27)
    if q is None:
        return None
    return b"\x00" * 12 + address(q)


def l1_precompile(inp):
    if not L1_RPC:
        raise OSError("SW_L1_RPC is not set")
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{"to": "0x" + "00" * 19 + "01", "data": "0x" + inp.hex()}, "latest"],
        }
    ).encode()
    req = urllib.request.Request(L1_RPC, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        out = json.load(resp)
    return bytes.fromhex(out["result"][2:])


def cube_root_of_unity(modulus):
    base = 2
    while True:
        w = pow(base, (modulus - 1) // 3, modulus)
        if w != 1:
            return w
        base += 1


def glv_candidate(lam):
    beta = cube_root_of_unity(P)
    if mul(lam, G) != (beta * GX % P, GY):
        beta = beta * beta % P
    assert pow(lam, 3, N) == 1 and lam != 1
    assert pow(beta, 3, P) == 1 and beta != 1
    assert mul(lam, G) == (beta * GX % P, GY)
    rows = [(N, 0), (lam, 1)]
    while rows[-1][0] != 0:
        q = rows[-2][0] // rows[-1][0]
        rows.append((rows[-2][0] - q * rows[-1][0], rows[-2][1] - q * rows[-1][1]))
    idx = max(i for i, row in enumerate(rows) if row[0] * row[0] >= N)
    a1, b1 = rows[idx + 1][0], -rows[idx + 1][1]
    first = (rows[idx][0], -rows[idx][1])
    second = (rows[idx + 2][0], -rows[idx + 2][1])
    if first[0] ** 2 + first[1] ** 2 <= second[0] ** 2 + second[1] ** 2:
        a2, b2 = first
    else:
        a2, b2 = second
    assert (a1 + b1 * lam) % N == 0 and (a2 + b2 * lam) % N == 0
    sign_b2 = 1 if b2 > 0 else -1
    sign_minus_b1 = 1 if b1 < 0 else -1
    g1 = (2**384 * abs(b2) + N // 2) // N
    g2 = (2**384 * abs(b1) + N // 2) // N
    fits = 0 < g1 < 2**256 and 0 < g2 < 2**256
    return fits, (lam, beta, (sign_b2 * -b1) % N, (sign_minus_b1 * -b2) % N, g1, g2)


def glv_constants():
    root = cube_root_of_unity(N)
    for lam in [root, root * root % N]:
        fits, constants = glv_candidate(lam)
        if fits:
            return constants
    raise AssertionError("no lattice basis fits")


LAMBDA, BETA, GLV_M1, GLV_M2, GLV_G1, GLV_G2 = glv_constants()


def glv_split(k):
    c1 = ((k * GLV_G1) >> 384) + (((k * GLV_G1) >> 383) & 1)
    c2 = ((k * GLV_G2) >> 384) + (((k * GLV_G2) >> 383) & 1)
    r2 = (c1 * GLV_M1 + c2 * GLV_M2) % N
    r1 = (k + r2 * (N - LAMBDA)) % N
    return r1, r2


def check_glv():
    samples = [0, 1, 2, N - 1, N - 2, N // 2, N // 2 + 1, LAMBDA, N - LAMBDA, 2**128, 2**255, 2**256 % N]
    samples += [rng.randrange(N) for _ in range(20000)]
    for k in samples:
        r1, r2 = glv_split(k)
        assert (r1 + r2 * LAMBDA) % N == k
        assert min(r1, N - r1) < 2**128 and min(r2, N - r2) < 2**128


def limbs(v, count=4):
    return "[" + ", ".join("0x%016x" % ((v >> (64 * i)) & (2**64 - 1)) for i in range(count)) + "]"


def signed62(v):
    return "[" + ", ".join("0x%016x" % ((v >> (62 * i)) & (2**62 - 1)) for i in range(5)) + "]"


def emit_consts():
    out = []
    w = out.append
    w("pub const FIELD_P: [u64; 4] = %s;" % limbs(P))
    w("pub const FIELD_P_MINUS_2: [u64; 4] = %s;" % limbs(P - 2))
    w("pub const FIELD_COMPLEMENT: u64 = 0x%x;" % (2**256 - P))
    w("pub const FIELD_P_SIGNED62: [i64; 5] = %s;" % signed62(P))
    w("pub const FIELD_P_INV62: u64 = 0x%x;" % pow(P, -1, 2**62))
    w("pub const ORDER_N: [u64; 4] = %s;" % limbs(N))
    w("pub const ORDER_N_MINUS_2: [u64; 4] = %s;" % limbs(N - 2))
    w("pub const ORDER_HALF: [u64; 4] = %s;" % limbs(N // 2))
    w("pub const ORDER_COMPLEMENT: [u64; 3] = %s;" % limbs(2**256 - N, 3))
    assert 2**256 - N < 2**192
    w("pub const ORDER_N_SIGNED62: [i64; 5] = %s;" % signed62(N))
    w("pub const ORDER_N_INV62: u64 = 0x%x;" % pow(N, -1, 2**62))
    w("pub const FIELD_P_MINUS_N: [u64; 4] = %s;" % limbs(P - N))
    w("pub const LAMBDA: [u64; 4] = %s;" % limbs(LAMBDA))
    w("pub const MINUS_LAMBDA: [u64; 4] = %s;" % limbs(N - LAMBDA))
    w("pub const BETA: [u64; 4] = %s;" % limbs(BETA))
    w("pub const GLV_M1: [u64; 4] = %s;" % limbs(GLV_M1))
    w("pub const GLV_M2: [u64; 4] = %s;" % limbs(GLV_M2))
    w("pub const GLV_G1: [u64; 4] = %s;" % limbs(GLV_G1))
    w("pub const GLV_G2: [u64; 4] = %s;" % limbs(GLV_G2))
    w("pub const GENERATOR_X: [u64; 4] = %s;" % limbs(GX))
    w("pub const GENERATOR_Y: [u64; 4] = %s;" % limbs(GY))
    w("pub const G_WINDOW: u32 = %d;" % G_WINDOW)
    size = 1 << (G_WINDOW - 2)
    odd = []
    twice = add(G, G)
    cur = G
    for _ in range(size):
        odd.append(cur)
        cur = add(cur, twice)
    assert odd[5] == mul(11, G)
    w("pub static G_TABLE: [[u64; 8]; %d] = [" % size)
    for x, y in odd:
        w("    %s," % limbs(x | (y << 256), 8))
    w("];")
    w("pub static G_LAMBDA_TABLE: [[u64; 8]; %d] = [" % size)
    for x, y in odd:
        w("    %s," % limbs((x * BETA % P) | (y << 256), 8))
    w("];")
    with open(os.path.join(CRATE, "src", "consts.rs"), "w") as f:
        f.write("\n".join(out) + "\n")


def odd_multiples_of(base, size):
    odd = []
    twice = add(base, base)
    cur = base
    for _ in range(size):
        odd.append(cur)
        cur = add(cur, twice)
    return odd


def emit_g_table():
    size = 1 << (G_FAST_WINDOW - 2)
    assert size * 8 <= 65536
    high = mul(2**128, G)
    out = []
    w = out.append
    w("pub const G_FAST_WINDOW: u32 = %d;" % G_FAST_WINDOW)
    w("pub const G_FAST_TABLE_SIZE: usize = %d;" % size)
    for name, base in (("G_ODD", G), ("G128_ODD", high)):
        odd = odd_multiples_of(base, size)
        assert odd[5] == mul(11, base) and odd[size - 1] == mul(2 * size - 1, base)
        w("pub static %s: [[u64; 8]; %d] = [" % (name, size))
        for x, y in odd:
            w("    %s," % limbs(x | (y << 256), 8))
        w("];")
    with open(os.path.join(CRATE, "src", "g_table.rs"), "w") as f:
        f.write("\n".join(out) + "\n")


def h(data):
    return '"' + data.hex() + '"'


def hv(v):
    return h(b32(v))


def opt(data):
    return '""' if data is None else h(data)


def table(name, ty, rows):
    lines = ["pub const %s: &[%s] = &[" % (name, ty)]
    for row in rows:
        lines.append("    (" + ", ".join(row) + "),")
    lines.append("];")
    return "\n".join(lines)


def field_cases():
    c = 2**256 - P
    edge = [0, 1, 2, 3, P - 1, P - 2, c, c - 1, c + 1, P - c, 2**32, 2**64 - 1, 2**64, 2**128 - 1, 2**128,
            2**192 - 1, 2**192, 2**255, 2**255 - 1, (P - 1) // 2, (P + 1) // 2, 2**256 - 2**33, 7, P - 7]
    pairs = []
    for i, a in enumerate(edge):
        pairs.append((a, edge[(i * 7 + 3) % len(edge)]))
        pairs.append((a, a))
        pairs.append((a, P - 1))
    for _ in range(60):
        pairs.append((rng.randrange(P), rng.randrange(P)))
    rows = []
    for a, b in pairs:
        inv = pow(a, -1, P) if a else 0
        root = sqrt_candidate(a)
        rows.append((hv(a), hv(b), hv((a + b) % P), hv((a - b) % P), hv(a * b % P), hv(inv),
                     hv(root) if root * root % P == a else '""'))
    return table("FIELD_CASES", "(&str, &str, &str, &str, &str, &str, &str)", rows)


def field_parse_cases():
    rows = [(hv(v), "true" if v < P else "false")
            for v in [0, 1, P - 1, P, P + 1, 2**256 - 1, 2**256 - 2**32, P - 2**64, P + 976]]
    return table("FIELD_PARSE_CASES", "(&str, bool)", rows)


def scalar_cases():
    c = 2**256 - N
    edge = [0, 1, 2, N - 1, N - 2, c, c - 1, N - c, 2**64 - 1, 2**64, 2**128 - 1, 2**128, 2**129, 2**192,
            2**255, N // 2, N // 2 + 1, LAMBDA, N - LAMBDA, 2**256 % N]
    pairs = []
    for i, a in enumerate(edge):
        pairs.append((a, edge[(i * 5 + 2) % len(edge)]))
        pairs.append((a, a))
        pairs.append((a, N - 1))
    for _ in range(60):
        pairs.append((rng.randrange(N), rng.randrange(N)))
    rows = []
    for a, b in pairs:
        inv = pow(a, -1, N) if a else 0
        rows.append((hv(a), hv(b), hv((a + b) % N), hv(a * b % N), hv(inv), hv((-a) % N)))
    return table("SCALAR_CASES", "(&str, &str, &str, &str, &str, &str)", rows)


def scalar_wide_cases():
    wide = [0, N, N - 1, N + 1, 2**256 - 1, 2**256, 2**512 - 1, N * N, N * N - 1, (N - 1) ** 2, 2**384, 2**385 - 1,
            2**320, N << 256, (N << 256) - 1, (2**256 - 1) * (2**256 - 1)]
    wide += [rng.randrange(2**512) for _ in range(40)]
    rows = [(h(v.to_bytes(64, "big")), hv(v % N)) for v in wide]
    return table("SCALAR_WIDE_CASES", "(&str, &str)", rows)


def scalar_parse_cases():
    rows = [(hv(v), "true" if v < N else "false") for v in [0, 1, N - 1, N, N + 1, 2**256 - 1, P, N - 2**64]]
    return table("SCALAR_PARSE_CASES", "(&str, bool)", rows)


def ecmult_cases():
    a_rand = mul(rng.randrange(1, N), G)
    cases = [
        (0, G, 0), (1, G, 0), (0, G, 1), (1, G, 1), (2, G, 2), (1, G, N - 1), (N - 1, G, 1), (5, neg(G), 5),
        (3, G, N - 3), (N - 1, a_rand, 0), (N // 2, a_rand, N // 2 + 1), (2**128, a_rand, 2**128 - 1),
        (LAMBDA, G, N - LAMBDA), (LAMBDA, a_rand, LAMBDA), (1, mul(LAMBDA, G), N - LAMBDA), (2, mul(3, G), N - 6),
        (2, mul(3, G), 6), (N - 1, a_rand, N - 1), (1, a_rand, 0), (2, a_rand, 0), (15, a_rand, 255), (17, a_rand, 257),
    ]
    for _ in range(40):
        cases.append((rng.randrange(N), mul(rng.randrange(1, N), G), rng.randrange(N)))
    rows = []
    for na, a, ng in cases:
        res = add(mul(na, a), mul(ng, G))
        rows.append((hv(na), h(pub_bytes(a)), hv(ng), opt(None if res is None else pub_bytes(res))))
    return table("ECMULT_CASES", "(&str, &str, &str, &str)", rows)


def cast_anchor(secret, msg):
    key = "0x" + b32(secret).hex()
    sig = bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", key, "0x" + msg.hex())[2:])
    addr = bytes.fromhex(cast("wallet", "address", "--private-key", key)[2:])
    return sig, addr


def sign_cases():
    cases = [
        (1, b32(0)), (1, b32(1)), (N - 1, b32(2**256 - 1)), (2, b32(N)), (3, b32(N + 5)), (N - 2, b32(N - 1)),
        (2**128, b32(2**255)), (N // 2, b32(P)),
    ]
    for _ in range(40):
        cases.append((rng.randrange(1, N), rng.randbytes(32)))
    rows = []
    signed = []
    for i, (secret, msg) in enumerate(cases):
        r, s, recid = sign(secret, msg)
        pub = mul(secret, G)
        assert recover(msg, r, s, recid) == pub
        assert verify(msg, r, s, pub)
        if i < 14:
            sig, addr = cast_anchor(secret, msg)
            assert sig == b32(r) + b32(s) + bytes([27 + recid]), (i, sig.hex())
            assert addr == address(pub)
        rows.append((hv(secret), h(msg), h(b32(r) + b32(s)), str(recid), h(pub_bytes(pub)), h(address(pub))))
        signed.append((secret, msg, r, s, recid, pub))
    return table("SIGN_CASES", "(&str, &str, &str, u8, &str, &str)", rows), signed


def secret_parse_cases():
    rows = [(hv(v), "true" if 1 <= v < N else "false") for v in [0, 1, N - 1, N, N + 1, 2**256 - 1]]
    return table("SECRET_CASES", "(&str, bool)", rows)


def find_r(start, step, want_sqrt, offset=0):
    r = start
    while True:
        if (lift_x(r + offset, 0) is not None) == want_sqrt:
            return r
        r += step


def recover_cases(signed):
    cases = []
    for secret, msg, r, s, recid, pub in signed:
        cases.append((msg, r, s, recid))
        cases.append((msg, r, N - s, recid ^ 1))
        cases.append((msg, r, s, recid ^ 1))
    msg = rng.randbytes(32)
    r_top = find_r(N - 1, -1, True)
    r_one = find_r(1, 1, True)
    r_wrap = find_r(1, 1, True, N)
    r_no_sqrt = find_r(rng.randrange(1, N), 1, False)
    assert r_wrap < P - N
    for rec in range(4):
        cases.append((msg, N - 1, rng.randrange(1, N), rec))
        cases.append((msg, r_top, rng.randrange(1, N), rec))
        cases.append((msg, r_one, 1, rec))
        cases.append((msg, r_one, N - 1, rec))
        cases.append((msg, 1, rng.randrange(1, N), rec))
        cases.append((msg, r_wrap, rng.randrange(1, N), rec))
        cases.append((msg, P - N - 1, rng.randrange(1, N), rec))
        cases.append((msg, P - N, rng.randrange(1, N), rec))
        cases.append((msg, P - N + 1, rng.randrange(1, N), rec))
        cases.append((msg, r_no_sqrt, rng.randrange(1, N), rec))
        cases.append((b32(0), r_one, rng.randrange(1, N), rec))
        cases.append((b32(2**256 - 1), r_top, rng.randrange(1, N), rec))
    good = signed[9]
    for bad_r, bad_s in [(0, good[3]), (good[2], 0), (N, good[3]), (good[2], N), (N + 1, good[3]), (good[2], N + 1),
                         (2**256 - 1, good[3]), (good[2], 2**256 - 1), (0, 0), (P, good[3])]:
        cases.append((good[1], bad_r, bad_s, good[4]))
    for rec in [4, 5, 27, 28, 255]:
        cases.append((good[1], good[2], good[3], rec))
    for _ in range(4):
        k = rng.randrange(1, N)
        rp = mul(k, G)
        s = rng.randrange(1, N)
        if rp[0] >= N:
            continue
        cases.append((b32(s * k % N), rp[0], s, rp[1] & 1))
    rows = []
    hits = 0
    infinities = 0
    for msg, r, s, recid in cases:
        q = recover(msg, r, s, recid) if recid < 256 else None
        if q is not None:
            hits += 1
            assert on_curve(q)
        elif 1 <= r < N and 1 <= s < N and recid < 4 and lift_x(r + (N if recid & 2 else 0), 0) is not None:
            infinities += 1
        rows.append((h(msg), hv(r), hv(s), str(recid), opt(None if q is None else pub_bytes(q)),
                     opt(None if q is None else address(q))))
    assert hits > 150 and infinities >= 3
    assert recover(msg, r_wrap, 5, 2) is not None and recover(msg, r_wrap, 5, 3) is not None
    return table("RECOVER_CASES", "(&str, &str, &str, u8, &str, &str)", rows)


def verify_cases(signed):
    rows = []
    for secret, msg, r, s, recid, pub in signed[:16]:
        other = mul(secret + 1, G) if secret + 1 < N else G
        flipped = bytearray(msg)
        flipped[rng.randrange(32)] ^= 1 << rng.randrange(8)
        variants = [
            (msg, r, s, pub_bytes(pub)),
            (msg, r, N - s, pub_bytes(pub)),
            (bytes(flipped), r, s, pub_bytes(pub)),
            (msg, r, (s + 1) % N, pub_bytes(pub)),
            (msg, (r + 1) % N, s, pub_bytes(pub)),
            (msg, r, s, pub_bytes(other)),
            (msg, 0, s, pub_bytes(pub)),
            (msg, r, 0, pub_bytes(pub)),
            (msg, N, s, pub_bytes(pub)),
            (msg, r, N, pub_bytes(pub)),
            (msg, r, s, b32(pub[0]) + b32((pub[1] + 1) % P)),
            (msg, r, s, b32(P) + b32(pub[1])),
            (msg, r, s, b32(0) + b32(0)),
        ]
        for m, vr, vs, pk in variants:
            point = (int.from_bytes(pk[:32], "big"), int.from_bytes(pk[32:], "big"))
            ok = verify(m, vr, vs, point)
            rows.append((h(m), h(b32(vr) + b32(vs)), h(pk), "true" if ok else "false"))
    assert sum(1 for row in rows if row[3] == "true") == 32
    return table("VERIFY_CASES", "(&str, &str, &str, bool)", rows)


def low_s_cases():
    rows = [(hv(v), "true" if 1 <= v <= N // 2 else "false")
            for v in [0, 1, N // 2 - 1, N // 2, N // 2 + 1, N - 1, N, 2**256 - 1, 2**255, 2**128]]
    return table("LOW_S_CASES", "(&str, bool)", rows)


def ecdh_cases():
    rows = []
    for _ in range(16):
        a = rng.randrange(1, N)
        b = rng.randrange(1, N)
        pub = mul(b, G)
        shared = mul(a, pub)
        assert shared == mul(b, mul(a, G))
        rows.append((hv(a), h(pub_bytes(pub)), h(b32(shared[0]))))
    for a, pub in [(1, G), (N - 1, G), (2, G), (N - 1, mul(N - 1, G)), (LAMBDA, G), (2**255, mul(7, G))]:
        rows.append((hv(a), h(pub_bytes(pub)), h(b32(mul(a, pub)[0]))))
    pub = mul(rng.randrange(1, N), G)
    rows.append((hv(0), h(pub_bytes(pub)), '""'))
    rows.append((hv(N), h(pub_bytes(pub)), '""'))
    rows.append((hv(2**256 - 1), h(pub_bytes(pub)), '""'))
    rows.append((hv(5), h(b32(pub[0]) + b32((pub[1] + 1) % P)), '""'))
    rows.append((hv(5), h(b32(P) + b32(pub[1])), '""'))
    rows.append((hv(5), h(b32(pub[0]) + b32(P)), '""'))
    rows.append((hv(5), h(b32(0) + b32(0)), '""'))
    return table("ECDH_CASES", "(&str, &str, &str)", rows)


def compress_cases():
    rows = []
    points = [G, mul(N - 1, G), mul(2, G), mul(LAMBDA, G)]
    for _ in range(24):
        points.append(mul(rng.randrange(1, N), G))
    for pt in points:
        comp = bytes([2 + (pt[1] & 1)]) + b32(pt[0])
        assert lift_x(pt[0], pt[1] & 1) == pt
        rows.append((h(comp), h(pub_bytes(pt))))
    x = 0
    while lift_x(x, 0) is not None:
        x += 1
    rows.append((h(bytes([2]) + b32(x)), '""'))
    rows.append((h(bytes([3]) + b32(P)), '""'))
    rows.append((h(bytes([2]) + b32(2**256 - 1)), '""'))
    for prefix in (0, 1, 4, 5, 6, 7, 0xFF):
        rows.append((h(bytes([prefix]) + b32(G[0])), '""'))
    shared_rows = []
    for _ in range(8):
        a = rng.randrange(1, N)
        pub = mul(rng.randrange(1, N), G)
        shared = mul(a, pub)
        shared_rows.append((hv(a), h(pub_bytes(pub)), h(bytes([2 + (shared[1] & 1)]) + b32(shared[0]))))
    return table("COMPRESS_CASES", "(&str, &str)", rows) + "\n\n" + table("ECDH_POINT_CASES", "(&str, &str, &str)", shared_rows)


def precompile_cases(signed):
    inputs = []
    for secret, msg, r, s, recid, pub in signed[:12]:
        base = msg + b32(27 + recid) + b32(r) + b32(s)
        inputs.append(base)
        inputs.append(msg + b32(27 + (recid ^ 1)) + b32(r) + b32(N - s))
        inputs.append(msg + b32(27 + (recid ^ 1)) + b32(r) + b32(s))
    secret, msg, r, s, recid, pub = signed[12]
    base = msg + b32(27 + recid) + b32(r) + b32(s)
    assert precompile(base) == b"\x00" * 12 + address(pub)
    for v in [0, 1, 26, 29, 30, 255, 256 + 27, 2**64 + 27, 2**248 + 27, 2**255 + 28, 2**256 - 1]:
        inputs.append(msg + b32(v) + b32(r) + b32(s))
    for bad_r, bad_s in [(0, s), (r, 0), (N, s), (r, N), (2**256 - 1, s), (r, 2**256 - 1)]:
        inputs.append(msg + b32(27 + recid) + b32(bad_r) + b32(bad_s))
    inputs.append(base + b"\x00")
    inputs.append(base + rng.randbytes(40))
    inputs.append(base[:127])
    inputs.append(base[:120])
    inputs.append(base[:97])
    inputs.append(base[:96])
    inputs.append(base[:64])
    inputs.append(base[:63])
    inputs.append(base[:32])
    inputs.append(b"")
    inputs.append(b"\x00" * 128)
    trailing = 0
    probe = 2
    while trailing < 2:
        cr, cs, crec = sign(probe, msg)
        if cs % 256 == 0 or cs % 2**16 == 0:
            pass
        low = b32(cs)
        if low[31] == 0:
            trailing += 1
            inputs.append(msg + b32(27 + crec) + b32(cr) + low[:31])
        probe += 1
        if probe > 3000:
            break
    no_sqrt = find_r(rng.randrange(1, N), 1, False)
    inputs.append(msg + b32(27) + b32(no_sqrt) + b32(s))
    inputs.append(msg + b32(28) + b32(no_sqrt) + b32(s))
    wrap = find_r(1, 1, True, N)
    inputs.append(msg + b32(27) + b32(wrap) + b32(s))
    inputs.append(msg + b32(28) + b32(wrap) + b32(s))
    rows = []
    anchored = 0
    for inp in inputs:
        out = precompile(inp)
        try:
            live = l1_precompile(inp)
            assert live == (out or b""), inp.hex()
            anchored += 1
        except OSError:
            pass
        rows.append((h(inp), opt(out)))
    print("precompile cases anchored against L1 eth_call: %d of %d" % (anchored, len(inputs)), file=sys.stderr)
    return table("PRECOMPILE_CASES", "(&str, &str)", rows)


def rlp_items(payload):
    items = []
    pos = 0
    while pos < len(payload):
        b = payload[pos]
        if b < 0x80:
            start, size = pos, 1
            body = (pos, pos + 1)
        elif b < 0xB8:
            start, size = pos, 1 + b - 0x80
            body = (pos + 1, pos + size)
        elif b < 0xC0:
            ll = b - 0xB7
            n = int.from_bytes(payload[pos + 1 : pos + 1 + ll], "big")
            start, size = pos, 1 + ll + n
            body = (pos + 1 + ll, pos + size)
        elif b < 0xF8:
            start, size = pos, 1 + b - 0xC0
            body = (pos + 1, pos + size)
        else:
            ll = b - 0xF7
            n = int.from_bytes(payload[pos + 1 : pos + 1 + ll], "big")
            start, size = pos, 1 + ll + n
            body = (pos + 1 + ll, pos + size)
        items.append((payload[start : start + size], payload[body[0] : body[1]]))
        pos += size
    assert pos == len(payload)
    return items


def rlp_list(encoded_items):
    body = b"".join(encoded_items)
    if len(body) < 56:
        return bytes([0xC0 + len(body)]) + body
    ll = (len(body).bit_length() + 7) // 8
    return bytes([0xF7 + ll]) + len(body).to_bytes(ll, "big") + body


def rlp_uint(v):
    if v == 0:
        return b"\x80"
    raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if len(raw) == 1 and raw[0] < 0x80:
        return raw
    return bytes([0x80 + len(raw)]) + raw


def mainnet_cases():
    typed = []
    legacy = []
    with open(FIXTURE) as f:
        for line in f:
            rec = json.loads(line)
            for tx, raw_hex in zip(rec["block"]["transactions"], rec["raw_transactions"]):
                raw = bytes.fromhex(raw_hex[2:])
                if len(raw) > 2048:
                    continue
                if tx["type"] == "0x2":
                    typed.append((tx, raw))
                elif tx["type"] == "0x0":
                    legacy.append((tx, raw))
    picked = typed[:: max(1, len(typed) // 50)][:50] + legacy[:: max(1, len(legacy) // 10)][:10]
    assert len(picked) == 60
    rows = []
    for tx, raw in picked:
        assert keccak256(raw) == bytes.fromhex(tx["hash"][2:])
        r = int(tx["r"], 16)
        s = int(tx["s"], 16)
        if tx["type"] == "0x2":
            assert raw[0] == 2
            outer = rlp_items(raw[1:])
            assert len(outer) == 1
            items = rlp_items(outer[0][1])
            assert len(items) == 12
            preimage = b"\x02" + rlp_list([enc for enc, _ in items[:9]])
            recid = int(tx["yParity"], 16)
            assert int.from_bytes(items[9][1], "big") == recid
        else:
            outer = rlp_items(raw)
            assert len(outer) == 1
            items = rlp_items(outer[0][1])
            assert len(items) == 9
            v = int(tx["v"], 16)
            assert v >= 35
            chain_id = (v - 35) // 2
            recid = (v - 35) % 2
            assert chain_id == int(tx["chainId"], 16)
            preimage = rlp_list([enc for enc, _ in items[:6]] + [rlp_uint(chain_id), b"\x80", b"\x80"])
        assert int.from_bytes(items[-2][1], "big") == r and int.from_bytes(items[-1][1], "big") == s
        sighash = keccak256(preimage)
        assert sighash == cast_keccak(preimage)
        sender = bytes.fromhex(tx["from"][2:])
        q = recover(sighash, r, s, recid)
        assert q is not None and address(q) == sender, tx["hash"]
        rows.append((h(sighash), hv(r), hv(s), str(recid), h(sender)))
    return table("MAINNET_CASES", "(&str, &str, &str, u8, &str)", rows)


def anchors():
    assert is_probable_prime(P) and is_probable_prime(N)
    assert P % 4 == 3
    assert on_curve(G) and mul(N - 1, G) == neg(G) and add(mul(N - 1, G), G) is None
    for sample in [b"", b"abc", bytes(range(200)), b"\x00" * 135, b"\x01" * 136, b"\x02" * 137]:
        assert keccak256(sample) == cast_keccak(sample)
    assert address(G) == bytes.fromhex(cast("wallet", "address", "--private-key", "0x" + b32(1).hex())[2:])


def main():
    keccak_setup()
    anchors()
    check_glv()
    emit_consts()
    emit_g_table()
    sign_table, signed = sign_cases()
    parts = [
        field_cases(),
        field_parse_cases(),
        scalar_cases(),
        scalar_wide_cases(),
        scalar_parse_cases(),
        ecmult_cases(),
        sign_table,
        secret_parse_cases(),
        recover_cases(signed),
        verify_cases(signed),
        low_s_cases(),
        ecdh_cases(),
        precompile_cases(signed),
        mainnet_cases(),
        compress_cases(),
    ]
    with open(os.path.join(CRATE, "src", "vectors.rs"), "w") as f:
        f.write("\n\n".join(parts) + "\n")


main()
