import base64
import hashlib
import hmac
import subprocess

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

KECCAK_ROUND_CONSTANTS = []
KECCAK_ROTATIONS = [[0] * 5 for _ in range(5)]
MASK64 = (1 << 64) - 1


def _keccak_setup():
    lfsr = 1
    for _ in range(24):
        constant = 0
        for j in range(7):
            if lfsr & 1:
                constant ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 0xFF
        KECCAK_ROUND_CONSTANTS.append(constant)
    x, y = 1, 0
    for t in range(24):
        KECCAK_ROTATIONS[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5


_keccak_setup()


def _rol(value, shift):
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & MASK64 if shift else value


def keccak_f(lanes):
    for constant in KECCAK_ROUND_CONSTANTS:
        c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(lanes[x][y], KECCAK_ROTATIONS[x][y])
        lanes = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        lanes[0][0] ^= constant
    return lanes


def keccak256(data):
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        for i in range(rate // 8):
            lanes[i % 5][i // 5] ^= int.from_bytes(padded[offset + 8 * i : offset + 8 * i + 8], "little")
        lanes = keccak_f(lanes)
    out = b""
    for i in range(4):
        out += lanes[i % 5][i // 5].to_bytes(8, "little")
    return out


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert hashlib.sha3_256(b"abc").digest() != keccak256(b"abc")


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def point_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def pubkey(secret):
    x, y = point_mul(int.from_bytes(secret, "big"), G)
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


def point_of(pub):
    return (int.from_bytes(pub[:32], "big"), int.from_bytes(pub[32:], "big"))


def compress(pub):
    return bytes([2 + (pub[63] & 1)]) + pub[:32]


def decompress(compressed):
    x = int.from_bytes(compressed[1:], "big")
    y = pow((x * x * x + 7) % P, (P + 1) // 4, P)
    if y & 1 != compressed[0] & 1:
        y = P - y
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


def ecdh(secret, pub):
    return point_mul(int.from_bytes(secret, "big"), point_of(pub))[0].to_bytes(32, "big")


def rfc6979_nonce(secret, digest):
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + secret + digest, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + secret + digest, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign(secret, digest):
    d = int.from_bytes(secret, "big")
    z = int.from_bytes(digest, "big") % N
    k = rfc6979_nonce(secret, digest)
    rx, ry = point_mul(k, G)
    r = rx % N
    s = pow(k, -1, N) * (z + r * d) % N
    recid = (ry & 1) | (2 if rx >= N else 0)
    if s > N // 2:
        s = N - s
        recid ^= 1
    return r.to_bytes(32, "big") + s.to_bytes(32, "big"), recid


def recover(digest, signature, recid):
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    x = r + (N if recid & 2 else 0)
    y = pow((x * x * x + 7) % P, (P + 1) // 4, P)
    if (y * y - x * x * x - 7) % P != 0:
        return None
    if y & 1 != recid & 1:
        y = P - y
    z = int.from_bytes(digest, "big") % N
    r_inverse = pow(r, -1, N)
    q = point_add(point_mul(s * r_inverse % N, (x, y)), point_mul((-z * r_inverse) % N, G))
    return q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")


def int_bytes(value):
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def rlp_length_prefix(base, length):
    if length < 56:
        return bytes([base + length])
    encoded = int_bytes(length)
    return bytes([base + 55 + len(encoded)]) + encoded


class Raw:
    def __init__(self, encoded):
        self.encoded = bytes(encoded)


def rlp(item):
    if isinstance(item, Raw):
        return item.encoded
    if isinstance(item, int):
        item = int_bytes(item)
    if isinstance(item, (bytes, bytearray)):
        item = bytes(item)
        if len(item) == 1 and item[0] < 0x80:
            return item
        return rlp_length_prefix(0x80, len(item)) + item
    payload = b"".join(rlp(child) for child in item)
    return rlp_length_prefix(0xC0, len(payload)) + payload


def rlp_decode_at(data, at):
    first = data[at]
    if first < 0x80:
        return data[at : at + 1], at + 1
    if first < 0xB8:
        length = first - 0x80
        return data[at + 1 : at + 1 + length], at + 1 + length
    if first < 0xC0:
        width = first - 0xB7
        length = int.from_bytes(data[at + 1 : at + 1 + width], "big")
        start = at + 1 + width
        return data[start : start + length], start + length
    if first < 0xF8:
        length = first - 0xC0
        start = at + 1
    else:
        width = first - 0xF7
        length = int.from_bytes(data[at + 1 : at + 1 + width], "big")
        start = at + 1 + width
    end = start + length
    assert end <= len(data)
    items = []
    while start < end:
        child, start = rlp_decode_at(data, start)
        items.append(child)
    assert start == end
    return items, end


def rlp_decode(data):
    item, end = rlp_decode_at(bytes(data), 0)
    assert end == len(data)
    return item


def openssl_cipher(name, key, iv, data):
    command = ["openssl", "enc", "-" + name, "-K", key.hex(), "-nopad"]
    if iv is not None:
        command += ["-iv", iv.hex()]
    return subprocess.run(command, input=bytes(data), capture_output=True, check=True).stdout


def aes_ctr(key, iv, data):
    return openssl_cipher("aes-%d-ctr" % (len(key) * 8), key, iv, data)


def aes_ecb_block(key, block):
    return openssl_cipher("aes-%d-ecb" % (len(key) * 8), key, None, block)


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def base64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def rust_str(name, text):
    return 'pub const %s: &str = "%s";\n' % (name, text)


def rust_hex(name, data):
    return rust_str(name, bytes(data).hex())


def rust_hex_list(name, items):
    body = "".join('    "%s",\n' % bytes(item).hex() for item in items)
    return "pub const %s: &[&str] = &[\n%s];\n" % (name, body)
