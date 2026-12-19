import hashlib
import hmac
import os
import sys

SOURCES = {
    "curve": "NIST P-256 domain parameters, cross-checked against "
    "~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/p256-0.13.2/src/{lib.rs:74,arithmetic.rs:45-57,arithmetic/field.rs:24}",
    "gas": "~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/revm-precompile-43.0.3/src/secp256r1.rs "
    "P256VERIFY_ADDRESS=256 P256VERIFY_BASE_GAS_FEE=3450 P256VERIFY_BASE_GAS_FEE_OSAKA=6900, selected by "
    "/home/brian/eth/base/base/crates/common/precompiles/src/provider.rs:47-51",
    "daimo": "~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/revm-precompile-43.0.3/src/secp256r1.rs "
    "test_sig_verify and test_verify_impl rstest cases (daimo-eth/p256-verifier test vectors)",
    "wycheproof": "vectors/wycheproof_p256.txt is the decoded content of "
    "~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/p256-0.13.2/src/test_vectors/data/wycheproof.blb "
    "(sha256 2086114032e72c195e2c49c61f2377c27b141aac455dff8bac3128eaff048253), blobby 0.3 records "
    "wx wy msg der_signature pass, as consumed by ecdsa-0.16.9/src/dev.rs new_wycheproof_test",
}

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)
R = 1 << 256
MASK64 = (1 << 64) - 1

GAS_FJORD = 3450
GAS_AZUL = 6900
ADDRESS = 256
GENERATOR_WINDOW = 8
POINT_WINDOW = 5

DAIMO = [
    ("daimo_ok_1", "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4da73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d604aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff37618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e", True),
    ("daimo_ok_2", "3fec5769b5cf4e310a7d150508e82fb8e3eda1c2c94c61492d3bd8aea99e06c9e22466e928fdccef0de49e3503d2657d00494a00e764fd437bdafa05f5922b1fbbb77c6817ccf50748419477e843d5bac67e6a70e97dde5a57e0c983b777e1ad31a80482dadf89de6302b1988c82c29544c9c07bb910596158f6062517eb089a2f54c9a0f348752950094d3228d3b940258c75fe2a413cb70baa21dc2e352fc5", True),
    ("daimo_ok_3", "e775723953ead4a90411a02908fd1a629db584bc600664c609061f221ef6bf7c440066c8626b49daaa7bf2bcc0b74be4f7a1e3dcf0e869f1542fe821498cbf2de73ad398194129f635de4424a07ca715838aefe8fe69d1a391cfa70470795a80dd056866e6e1125aff94413921880c437c9e2570a28ced7267c8beef7e9b2d8d1547d76dfcf4bee592f5fefe10ddfb6aeb0991c5b9dbbee6ec80d11b17c0eb1a", True),
    ("daimo_ok_4", "b5a77e7a90aa14e0bf5f337f06f597148676424fae26e175c6e5621c34351955289f319789da424845c9eac935245fcddd805950e2f02506d09be7e411199556d262144475b1fa46ad85250728c600c53dfd10f8b3f4adf140e27241aec3c2da3a81046703fccf468b48b145f939efdbb96c3786db712b3113bb2488ef286cdcef8afe82d200a5bb36b5462166e8ce77f2d831a52ef2135b2af188110beaefb1", True),
    ("daimo_ok_5", "858b991cfd78f16537fe6d1f4afd10273384db08bdfc843562a22b0626766686f6aec8247599f40bfe01bec0e0ecf17b4319559022d4d9bf007fe929943004eb4866760dedf31b7c691f5ce665f8aae0bda895c23595c834fecc2390a5bcc203b04afcacbb4280713287a2d0c37e23f7513fab898f2c1fefa00ec09a924c335d9b629f1d4fb71901c3e59611afbfea354d101324e894c788d1c01f00b3c251b2", True),
    ("daimo_fail_wrong_msg_1", "3cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4da73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d604aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff37618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e", False),
    ("daimo_fail_wrong_msg_2", "afec5769b5cf4e310a7d150508e82fb8e3eda1c2c94c61492d3bd8aea99e06c9e22466e928fdccef0de49e3503d2657d00494a00e764fd437bdafa05f5922b1fbbb77c6817ccf50748419477e843d5bac67e6a70e97dde5a57e0c983b777e1ad31a80482dadf89de6302b1988c82c29544c9c07bb910596158f6062517eb089a2f54c9a0f348752950094d3228d3b940258c75fe2a413cb70baa21dc2e352fc5", False),
    ("daimo_fail_wrong_msg_3", "f775723953ead4a90411a02908fd1a629db584bc600664c609061f221ef6bf7c440066c8626b49daaa7bf2bcc0b74be4f7a1e3dcf0e869f1542fe821498cbf2de73ad398194129f635de4424a07ca715838aefe8fe69d1a391cfa70470795a80dd056866e6e1125aff94413921880c437c9e2570a28ced7267c8beef7e9b2d8d1547d76dfcf4bee592f5fefe10ddfb6aeb0991c5b9dbbee6ec80d11b17c0eb1a", False),
    ("daimo_fail_wrong_msg_4", "c5a77e7a90aa14e0bf5f337f06f597148676424fae26e175c6e5621c34351955289f319789da424845c9eac935245fcddd805950e2f02506d09be7e411199556d262144475b1fa46ad85250728c600c53dfd10f8b3f4adf140e27241aec3c2da3a81046703fccf468b48b145f939efdbb96c3786db712b3113bb2488ef286cdcef8afe82d200a5bb36b5462166e8ce77f2d831a52ef2135b2af188110beaefb1", False),
    ("daimo_fail_wrong_msg_5", "958b991cfd78f16537fe6d1f4afd10273384db08bdfc843562a22b0626766686f6aec8247599f40bfe01bec0e0ecf17b4319559022d4d9bf007fe929943004eb4866760dedf31b7c691f5ce665f8aae0bda895c23595c834fecc2390a5bcc203b04afcacbb4280713287a2d0c37e23f7513fab898f2c1fefa00ec09a924c335d9b629f1d4fb71901c3e59611afbfea354d101324e894c788d1c01f00b3c251b2", False),
    ("daimo_fail_short_input_1", "4cee90eb86eaa050036147a12d49004b6a", False),
    ("daimo_fail_short_input_2", "4cee90eb86eaa050036147a12d49004b6a958b991cfd78f16537fe6d1f4afd10273384db08bdfc843562a22b0626766686f6aec8247599f40bfe01bec0e0ecf17b4319559022d4d9bf007fe929943004eb4866760dedf319", False),
    ("daimo_fail_long_input", "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4da73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d604aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff37618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e00", False),
    ("daimo_fail_invalid_sig", "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff4aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff37618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e", False),
    ("daimo_fail_invalid_pubkey", "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4da73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d6000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    ("daimo_verify_impl_fail_1", "b5a77e7a90aa14e0bf5f337f06f597148676424fae26e175c6e5621c34351955289f319789da424845c9eac935245fcddd805950e2f02506d09be7e411199556d262144475b1fa46ad85250728c600c53dfd10f8b3f4adf140e27241aec3c2daaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaef8afe82d200a5bb36b5462166e8ce77f2d831a52ef2135b2af188110beaefb1", False),
]


def is_probable_prime(value):
    if value < 2:
        return False
    odd = value - 1
    twos = 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1
    for witness in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53):
        x = pow(witness, odd, value)
        if x in (1, value - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % value
            if x == value - 1:
                break
        else:
            return False
    return True


def on_curve(point):
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return (x3, (slope * (x1 - x3) - y1) % P)


def point_neg(point):
    if point is None:
        return None
    return (point[0], (P - point[1]) % P)


def point_mul(scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def double_mul(generator_scalar, point_scalar, point):
    return point_add(point_mul(generator_scalar, G), point_mul(point_scalar, point))


def oracle_verify(e, r, s, qx, qy):
    if not (1 <= r < N and 1 <= s < N):
        return False
    if not (qx < P and qy < P):
        return False
    if not on_curve((qx, qy)):
        return False
    w = pow(s, -1, N)
    total = double_mul(e * w % N, r * w % N, (qx, qy))
    if total is None:
        return False
    return total[0] % N == r


def oracle_precompile(data):
    if len(data) != 160:
        return False
    words = [int.from_bytes(data[i:i + 32], "big") for i in range(0, 160, 32)]
    return oracle_verify(*words)


def rfc6979_nonce(secret, digest):
    reduced = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    key_bytes = secret.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + key_bytes + reduced, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + key_bytes + reduced, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign(secret, digest, nonce=None):
    e = int.from_bytes(digest, "big")
    k = nonce if nonce is not None else rfc6979_nonce(secret, digest)
    r = point_mul(k, G)[0] % N
    s = pow(k, -1, N) * (e + r * secret) % N
    assert r != 0 and s != 0
    return r, s


def stream(label, index):
    return int.from_bytes(hashlib.sha256(("sidewinder-p256-%s-%d" % (label, index)).encode()).digest(), "big")


def word(value):
    return value.to_bytes(32, "big")


def encode(e, r, s, qx, qy):
    return word(e) + word(r) + word(s) + word(qx) + word(qy)


def forge(generator_scalar, point_scalar, point):
    total = double_mul(generator_scalar, point_scalar, point)
    r = total[0] % N
    s = r * pow(point_scalar, -1, N) % N
    e = generator_scalar * s % N
    return e, r, s


def square_root(value):
    root = pow(value, (P + 1) // 4, P)
    return root if root * root % P == value % P else None


def lift_x(x):
    y = square_root((x * x * x + A * x + B) % P)
    return None if y is None else (x, y)


def parse_der_integer(data, position):
    if position + 2 > len(data) or data[position] != 0x02:
        return None
    length = data[position + 1]
    if length == 0 or length >= 0x80:
        return None
    body = data[position + 2:position + 2 + length]
    if len(body) != length:
        return None
    if body[0] & 0x80:
        return None
    if length > 1 and body[0] == 0 and not body[1] & 0x80:
        return None
    return int.from_bytes(body, "big"), position + 2 + length


def parse_der_signature(data):
    if len(data) < 2 or data[0] != 0x30:
        return None
    if data[1] >= 0x80 or data[1] != len(data) - 2:
        return None
    first = parse_der_integer(data, 2)
    if first is None:
        return None
    second = parse_der_integer(data, first[1])
    if second is None or second[1] != len(data):
        return None
    return first[0], second[0]


def wycheproof_cases(directory):
    cases = []
    counts = {"used": 0, "skipped_encoding": 0, "skipped_width": 0, "passing": 0}
    with open(os.path.join(directory, "wycheproof_p256.txt")) as handle:
        lines = handle.read().split("\n")
    for index, line in enumerate(lines):
        if not line:
            continue
        fields = ["" if field == "-" else field for field in line.split(" ")]
        wx, wy, message, signature = [bytes.fromhex(field) for field in fields[:4]]
        expected = fields[4] == "01"
        qx = int.from_bytes(wx, "big")
        qy = int.from_bytes(wy, "big")
        assert qx < P and qy < P and on_curve((qx, qy))
        parsed = parse_der_signature(signature)
        if parsed is None:
            assert not expected
            counts["skipped_encoding"] += 1
            continue
        r, s = parsed
        if r >= R or s >= R:
            assert not expected
            counts["skipped_width"] += 1
            continue
        e = int.from_bytes(hashlib.sha256(message).digest(), "big")
        assert oracle_verify(e, r, s, qx, qy) == expected, index
        counts["used"] += 1
        counts["passing"] += int(expected)
        cases.append(("wycheproof_%03d" % index, encode(e, r, s, qx, qy), expected))
    return cases, counts


def generated_cases():
    cases = []

    def add(name, data, expected):
        assert oracle_precompile(data) == expected, name
        cases.append((name, data, expected))

    special_hashes = [0, 1, N - 1, N, N + 1, R - 1, 1 << 255, MASK64, MASK64 << 64, MASK64 << 128, MASK64 << 192]
    for index in range(24):
        secret = stream("secret", index) % (N - 1) + 1
        e = special_hashes[index] if index < len(special_hashes) else stream("hash", index)
        q = point_mul(secret, G)
        r, s = sign(secret, word(e))
        add("valid_%02d" % index, encode(e, r, s, q[0], q[1]), True)
        add("valid_other_s_%02d" % index, encode(e, r, N - s, q[0], q[1]), True)
        if index < 8:
            bit = stream("bit", index) % 256
            flip = 1 << bit
            add("tampered_hash_%02d" % index, encode(e ^ flip, r, s, q[0], q[1]), False)
            add("tampered_r_%02d" % index, encode(e, r ^ flip, s, q[0], q[1]), False)
            add("tampered_s_%02d" % index, encode(e, r, s ^ flip, q[0], q[1]), False)
            add("tampered_qx_%02d" % index, encode(e, r, s, q[0] ^ flip, q[1]), False)
            add("tampered_qy_%02d" % index, encode(e, r, s, q[0], q[1] ^ flip), False)
            add("negated_key_%02d" % index, encode(e, r, s, q[0], P - q[1]), e % N == 0)
            add("zero_r_%02d" % index, encode(e, 0, s, q[0], q[1]), False)
            add("zero_s_%02d" % index, encode(e, r, 0, q[0], q[1]), False)
            add("order_r_%02d" % index, encode(e, N, s, q[0], q[1]), False)
            add("order_s_%02d" % index, encode(e, r, N, q[0], q[1]), False)
            add("max_r_%02d" % index, encode(e, R - 1, s, q[0], q[1]), False)
            add("max_s_%02d" % index, encode(e, r, R - 1, q[0], q[1]), False)
            add("infinity_zero_zero_%02d" % index, encode(e, r, s, 0, 0), False)
            add("infinity_zero_y_%02d" % index, encode(e, r, s, 0, q[1]), False)
            add("infinity_x_zero_%02d" % index, encode(e, r, s, q[0], 0), False)
            add("field_modulus_x_%02d" % index, encode(e, r, s, P, q[1]), False)
            add("field_modulus_y_%02d" % index, encode(e, r, s, q[0], P), False)
            add("off_curve_y_plus_one_%02d" % index, encode(e, r, s, q[0], (q[1] + 1) % P), False)
            add("swapped_coordinates_%02d" % index, encode(e, r, s, q[1], q[0]), False)
            add("swapped_signature_%02d" % index, encode(e, s, r, q[0], q[1]), False)
            full = encode(e, r, s, q[0], q[1])
            add("truncated_159_%02d" % index, full[:159], False)
            add("extended_161_%02d" % index, full + b"\x00", False)
            add("leading_zero_161_%02d" % index, b"\x00" + full, False)
            add("extended_192_%02d" % index, full + b"\x00" * 32, False)
            add("truncated_128_%02d" % index, full[:128], False)

    add("empty_input", b"", False)
    add("all_zero_160", b"\x00" * 160, False)
    add("all_ones_160", b"\xff" * 160, False)

    for index in range(6):
        secret = stream("small-s-secret", index) % (N - 1) + 1
        nonce = stream("small-s-nonce", index) % (N - 1) + 1
        s = [1, 2, 3, MASK64, 1 << 64, (R - 1 - N)][index]
        r = point_mul(nonce, G)[0] % N
        e = (s * nonce - r * secret) % N
        q = point_mul(secret, G)
        add("small_s_%d" % index, encode(e, r, s, q[0], q[1]), True)
        add("small_s_plus_order_%d" % index, encode(e, r, s + N, q[0], q[1]), False)
        e = [0, 1, MASK64, 1 << 128, R - 1 - N, stream("small-hash", index) % (R - N)][index]
        secret = (s * nonce - e) * pow(r, -1, N) % N
        assert secret != 0
        q = point_mul(secret, G)
        add("small_hash_%d" % index, encode(e, r, s, q[0], q[1]), True)
        add("small_hash_plus_order_%d" % index, encode(e + N, r, s, q[0], q[1]), True)

    small_x_points = []
    candidate = 0
    while len(small_x_points) < 4:
        lifted = lift_x(candidate)
        if lifted is not None:
            small_x_points.append(lifted)
        candidate += 1
    limb_points = []
    for base in (1 << 64, 1 << 128, 1 << 192, MASK64 << 64, (1 << 224) - 1, P - 1, P - 2, P - 3):
        candidate = base
        step = 1 if base < P - 8 else -1
        while lift_x(candidate) is None:
            candidate += step
        limb_points.append(lift_x(candidate))
    for index, point in enumerate(small_x_points + limb_points):
        for sign_index, q in enumerate((point, point_neg(point))):
            u1 = stream("forge-u1", index * 2 + sign_index) % N
            u2 = stream("forge-u2", index * 2 + sign_index) % (N - 1) + 1
            e, r, s = forge(u1, u2, q)
            name = "forged_boundary_key_%02d_%d" % (index, sign_index)
            add(name, encode(e, r, s, q[0], q[1]), True)
            if q[0] + P < R:
                add(name + "_x_plus_modulus", encode(e, r, s, q[0] + P, q[1]), False)
            if q[1] + P < R:
                add(name + "_y_plus_modulus", encode(e, r, s, q[0], q[1] + P), False)

    def add_scalars(name, u1, u2, q):
        total = double_mul(u1, u2, q)
        if total is None:
            r = 1
            s = pow(u2, -1, N) % N
            e = u1 * s % N
            add(name, encode(e, r, s, q[0], q[1]), False)
            return
        e, r, s = forge(u1, u2, q)
        add(name, encode(e, r, s, q[0], q[1]), True)

    minus_g = point_neg(G)
    two_g = point_mul(2, G)
    add_scalars("degenerate_equal_points_double", 1, 1, G)
    add_scalars("degenerate_cancel_to_infinity", 1, 1, minus_g)
    add_scalars("degenerate_cancel_order_minus_one", 1, N - 1, G)
    add_scalars("degenerate_generator_scalar_zero", 0, 1, G)
    add_scalars("degenerate_generator_scalar_zero_random", 0, stream("zero-u1", 0) % (N - 1) + 1, point_mul(77, G))
    add_scalars("degenerate_infinity_then_continue", (1 << 200) + 1, 1 << 200, minus_g)
    add_scalars("degenerate_mid_double", (1 << 100) + 5, (1 << 100) + 7, G)
    add_scalars("degenerate_mid_double_then_cancel", (1 << 100) + 5, N - (1 << 100) - 5, G)
    add_scalars("degenerate_two_g_key", 2, 1, two_g)
    add_scalars("degenerate_two_g_key_cancel", 2, N - 1, two_g)
    add_scalars("degenerate_table_entries", 127, 15, G)
    add_scalars("degenerate_table_entries_negative", N - 127, N - 15, G)
    add_scalars("degenerate_table_cancel", 15 << 60, N - (15 << 60), G)
    add_scalars("degenerate_table_collision", 45 << 60, 15 << 60, point_mul(3, G))
    add_scalars("degenerate_top_bit_scalars", N - 1, N - 2, point_mul(5, G))
    add_scalars("degenerate_all_ones_low", (1 << 250) - 1, (1 << 251) - 1, point_mul(9, G))
    for index in range(16):
        key_scalar = stream("mix-key", index) % (N - 1) + 1
        q = point_mul(key_scalar, G)
        u2 = stream("mix-u2", index) % (N - 1) + 1
        shift = [0, 1, 7, 8, 63, 64, 65, 127, 128, 191, 192, 200, 248, 250, 252, 254][index]
        u1 = (u2 * key_scalar + (1 << shift)) % N
        add_scalars("near_collision_plus_%02d" % index, u1, u2, q)
        u1 = ((N - u2) * key_scalar + (1 << shift)) % N
        add_scalars("near_cancel_plus_%02d" % index, u1, (N - u2) % N, point_neg(q))
        add_scalars("exact_collision_%02d" % index, u2 * key_scalar % N, u2, q)
        add_scalars("exact_cancel_%02d" % index, (N - u2 * key_scalar) % N, u2, q)

    for index in range(8):
        secret = stream("collide-secret", index) % (N - 1) + 1
        nonce = stream("collide-nonce", index) % (N - 1) + 1
        q = point_mul(secret, G)
        r = point_mul(nonce, G)[0] % N
        e = r * secret % N
        r2, s = sign(secret, word(e), nonce)
        assert r2 == r
        add("hash_equals_r_times_secret_%d" % index, encode(e, r, s, q[0], q[1]), True)

    return cases


def limbs(value):
    return [(value >> (64 * index)) & MASK64 for index in range(4)]


def rust_limbs(value):
    return "[" + ", ".join("0x%016x" % limb for limb in limbs(value)) + "]"


def to_montgomery(value, modulus):
    return value * R % modulus


def write_consts(path):
    assert is_probable_prime(P) and is_probable_prime(N)
    assert on_curve(G) and point_mul(N, G) is None
    p_inv = (-pow(P, -1, 1 << 64)) % (1 << 64)
    n_inv = (-pow(N, -1, 1 << 64)) % (1 << 64)
    lines = []
    lines.append("pub const ADDRESS: u64 = %d;" % ADDRESS)
    lines.append("pub const GAS_FJORD: u64 = %d;" % GAS_FJORD)
    lines.append("pub const GAS_AZUL: u64 = %d;" % GAS_AZUL)
    lines.append("pub const GENERATOR_WINDOW: u64 = %d;" % GENERATOR_WINDOW)
    lines.append("pub const POINT_WINDOW: u64 = %d;" % POINT_WINDOW)
    lines.append("pub const GENERATOR_TABLE_ENTRIES: usize = %d;" % (1 << (GENERATOR_WINDOW - 2)))
    lines.append("pub const POINT_TABLE_ENTRIES: usize = %d;" % (1 << (POINT_WINDOW - 2)))
    lines.append("pub const P: [u64; 4] = %s;" % rust_limbs(P))
    lines.append("pub const P_INV: u64 = 0x%016x;" % p_inv)
    lines.append("pub const P_ONE: [u64; 4] = %s;" % rust_limbs(R % P))
    lines.append("pub const P_RR: [u64; 4] = %s;" % rust_limbs(R * R % P))
    lines.append("pub const B_MONT: [u64; 4] = %s;" % rust_limbs(to_montgomery(B, P)))
    lines.append("pub const N: [u64; 4] = %s;" % rust_limbs(N))
    lines.append("pub const N_INV: u64 = 0x%016x;" % n_inv)
    lines.append("pub const N_ONE: [u64; 4] = %s;" % rust_limbs(R % N))
    lines.append("pub const N_RR: [u64; 4] = %s;" % rust_limbs(R * R % N))
    lines.append("pub const N_MINUS_2: [u64; 4] = %s;" % rust_limbs(N - 2))
    lines.append("pub const P_MINUS_N: [u64; 4] = %s;" % rust_limbs(P - N))
    entries = 1 << (GENERATOR_WINDOW - 2)
    lines.append("pub static GENERATOR_ODD_MULTIPLES: [[[u64; 4]; 2]; %d] = [" % entries)
    for index in range(entries):
        x, y = point_mul(2 * index + 1, G)
        lines.append("    [")
        lines.append("        %s," % rust_limbs(to_montgomery(x, P)))
        lines.append("        %s," % rust_limbs(to_montgomery(y, P)))
        lines.append("    ],")
    lines.append("];")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


def write_vectors(path, cases):
    lines = []
    lines.append("pub const CASES: &[(&str, &str, bool)] = &[")
    for name, data, expected in cases:
        lines.append('    ("%s", "%s", %s),' % (name, data.hex(), "true" if expected else "false"))
    lines.append("];")

    boundary = [0, 1, 2, 3, P - 1, P - 2, (P - 1) // 2, (P + 1) // 2, MASK64, 1 << 64, (1 << 64) + 1, 1 << 128,
                1 << 192, (1 << 224) - 1, 1 << 255, R - P, R - P - 1, R - P + 1, B, GX, GY, 1 << 96, (1 << 96) - 1]
    values = [value % P for value in boundary] + [stream("field", index) % P for index in range(24)]
    lines.append("pub const FIELD_CASES: &[([u64; 4], [u64; 4], [u64; 4], [u64; 4], [u64; 4])] = &[")
    for index, a in enumerate(values):
        for b in (values[(index * 7 + 3) % len(values)], values[(index * 11 + 5) % len(values)], a, P - 1):
            lines.append("    (%s, %s, %s, %s, %s)," % (
                rust_limbs(a), rust_limbs(b), rust_limbs(a * b % P), rust_limbs((a + b) % P), rust_limbs((a - b) % P)))
    lines.append("];")

    scalar_boundary = [1, 2, 3, N - 1, N - 2, (N - 1) // 2, (N + 1) // 2, MASK64, 1 << 64, 1 << 128, 1 << 192,
                       1 << 255, R - N, R - N - 1, (R - 1) % N]
    scalars = [value % N for value in scalar_boundary] + [stream("scalar", index) % (N - 1) + 1 for index in range(24)]
    lines.append("pub const SCALAR_INVERSES: &[([u64; 4], [u64; 4])] = &[")
    for a in scalars:
        inverse = pow(a, -1, N)
        assert a * inverse % N == 1
        lines.append("    (%s, %s)," % (rust_limbs(a), rust_limbs(inverse)))
    lines.append("];")

    lines.append("pub const SCALAR_REDUCTIONS: &[([u64; 4], [u64; 4])] = &[")
    for a in [0, 1, N - 1, N, N + 1, R - 1, 1 << 255, MASK64 << 192, stream("reduce", 0), stream("reduce", 1) | (0xFFFFFFFF << 224)]:
        lines.append("    (%s, %s)," % (rust_limbs(a), rust_limbs(a % N)))
    lines.append("];")

    lines.append("pub const SCALAR_PRODUCTS: &[([u64; 4], [u64; 4], [u64; 4])] = &[")
    for index, a in enumerate(scalars):
        b = scalars[(index * 5 + 2) % len(scalars)]
        lines.append("    (%s, %s, %s)," % (rust_limbs(a), rust_limbs(b), rust_limbs(a * b % N)))
    lines.append("];")

    two_g = point_mul(2, G)
    lines.append("pub const GENERATOR_DOUBLE: ([u64; 4], [u64; 4]) = (%s, %s);" % (rust_limbs(two_g[0]), rust_limbs(two_g[1])))

    double_cases = []
    key = point_mul(stream("double-key", 0) % (N - 1) + 1, G)
    minus_g = point_neg(G)
    fixed = [
        (0, 0, G), (1, 0, G), (0, 1, G), (1, 1, G), (1, 1, minus_g), (1, N - 1, G), (2, 0, key), (N - 1, 0, key),
        (0, N - 1, key), (0, 2, key), (3, 0, key), (127, 0, key), (129, 0, key), (255, 0, key), (256, 0, key),
        (0, 15, key), (0, 17, key), (0, 31, key), (0, 32, key), (0, 33, key), ((1 << 200) + 1, 1 << 200, minus_g),
        (R - 1, R - 1, key), (R - 1, 0, key), (0, R - 1, key), (N, N, key), (N + 1, N + 2, key),
        (1 << 255, 1 << 255, key), (MASK64, MASK64 << 64, key), (MASK64 << 128, MASK64 << 192, key),
        (0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, 0x5555555555555555555555555555555555555555555555555555555555555555, key),
        (0x8080808080808080808080808080808080808080808080808080808080808080, 0x7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F7F, key),
    ]
    for odd in range(1, 128, 2):
        fixed.append((odd, 0, key))
        fixed.append((N - odd, 0, key))
    for odd in range(1, 16, 2):
        fixed.append((0, odd, key))
        fixed.append((0, N - odd, key))
    for index in range(32):
        q = point_mul(stream("double-point", index) % (N - 1) + 1, G)
        fixed.append((stream("double-u1", index), stream("double-u2", index), q))
    for u1, u2, q in fixed:
        double_cases.append((u1, u2, q, double_mul(u1, u2, q)))
    lines.append("pub const DOUBLE_MULTIPLES: &[([u64; 4], [u64; 4], [u64; 4], [u64; 4], [u64; 4], [u64; 4], bool)] = &[")
    for u1, u2, q, total in double_cases:
        x, y = (0, 0) if total is None else total
        lines.append("    (%s, %s, %s, %s, %s, %s, %s)," % (
            rust_limbs(u1), rust_limbs(u2), rust_limbs(q[0]), rust_limbs(q[1]), rust_limbs(x), rust_limbs(y),
            "true" if total is None else "false"))
    lines.append("];")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


def main():
    directory = os.path.dirname(os.path.abspath(__file__))
    source = os.path.join(directory, "..", "src")
    cases = []
    for name, text, expected in DAIMO:
        data = bytes.fromhex(text)
        assert oracle_precompile(data) == expected, name
        cases.append((name, data, expected))
    wycheproof, counts = wycheproof_cases(directory)
    cases.extend(wycheproof)
    cases.extend(generated_cases())
    names = [name for name, _, _ in cases]
    assert len(set(names)) == len(names)
    write_consts(os.path.join(source, "consts.rs"))
    write_vectors(os.path.join(source, "vectors.rs"), cases)
    sys.stderr.write("cases %d passing %d wycheproof %r\n" % (
        len(cases), sum(1 for _, _, expected in cases if expected), counts))


main()
