import base64
import hashlib
import hmac
import json
import time

MASK = (1 << 64) - 1
PRIME = 2 ** 256 - 2 ** 32 - 977
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
BASE = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def round_constants():
    constants, register = [], 1
    for _ in range(24):
        constant = 0
        for bit in range(7):
            if register & 1:
                constant ^= 1 << ((1 << bit) - 1)
            register = (register << 1) ^ (0x171 if register & 0x80 else 0)
        constants.append(constant)
    return constants


def lane_moves():
    moves, x, y = [], 1, 0
    for step in range(24):
        source = x + 5 * y
        x, y = y, (2 * x + 3 * y) % 5
        moves.append((source, x + 5 * y, (step + 1) * (step + 2) // 2 % 64))
    return moves


ROUNDS = round_constants()
MOVES = lane_moves()


def permute(lanes):
    moved = [0] * 25
    for constant in ROUNDS:
        c0, c1, c2, c3, c4 = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
        mix = (
            c4 ^ (c1 << 1 & MASK | c1 >> 63),
            c0 ^ (c2 << 1 & MASK | c2 >> 63),
            c1 ^ (c3 << 1 & MASK | c3 >> 63),
            c2 ^ (c4 << 1 & MASK | c4 >> 63),
            c3 ^ (c0 << 1 & MASK | c0 >> 63),
        )
        moved[0] = lanes[0] ^ mix[0]
        for source, target, turn in MOVES:
            lane = lanes[source] ^ mix[source % 5]
            moved[target] = lane << turn & MASK | lane >> (64 - turn)
        for y in range(0, 25, 5):
            a, b, c, d, e = moved[y : y + 5]
            lanes[y : y + 5] = a ^ (~b & c), b ^ (~c & d), c ^ (~d & e), d ^ (~e & a), e ^ (~a & b)
        lanes[0] ^= constant


def keccak(data):
    padded = bytearray(data)
    padded += bytes(136 - len(data) % 136)
    padded[len(data)] ^= 1
    padded[-1] ^= 0x80
    lanes = [0] * 25
    for start in range(0, len(padded), 136):
        for index in range(17):
            lanes[index] ^= int.from_bytes(padded[start + 8 * index : start + 8 * index + 8], "little")
        permute(lanes)
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])

def rlp_bytes(data):
    if len(data) == 1 and data[0] < 0x80:
        return data
    if len(data) < 56:
        return bytes([0x80 + len(data)]) + data
    length = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(length)]) + length + data


def rlp_uint(value):
    if value == 0:
        return b"\x80"
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return rlp_bytes(raw)


def rlp_list(items):
    body = b"".join(items)
    if len(body) < 56:
        return bytes([0xC0 + len(body)]) + body
    length = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([0xF7 + len(length)]) + length + body




def added(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % PRIME == 0:
        return None
    slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, PRIME) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, PRIME)
    x = (slope * slope - a[0] - b[0]) % PRIME
    return x, (slope * (a[0] - x) - a[1]) % PRIME


def multiple(scalar):
    total, power = None, BASE
    while scalar:
        if scalar & 1:
            total = added(total, power)
        power, scalar = added(power, power), scalar >> 1
    return total


class Key:
    def __init__(self, secret):
        self.secret = secret
        x, y = multiple(secret)
        self.public = x.to_bytes(32, "big") + y.to_bytes(32, "big")
        self.address = keccak(self.public)[12:]

    def seal(self, body):
        digest = keccak(body)
        nonce = int.from_bytes(hmac.new(self.secret.to_bytes(32, "big"), digest, hashlib.sha256).digest(), "big") % ORDER
        x, y = multiple(nonce)
        r, odd = x % ORDER, y & 1
        s = pow(nonce, -1, ORDER) * (int.from_bytes(digest, "big") + r * self.secret) % ORDER
        if s > ORDER // 2:
            s, odd = ORDER - s, odd ^ 1
        return [rlp_uint(odd), rlp_uint(r), rlp_uint(s)]

    def signed(self, kind, fields):
        return kind + rlp_list(fields + self.seal(kind + rlp_list(fields)))

    def transfer(self, chain, nonce, tip, most, gas, to, value=0, data=b""):
        return self.signed(b"\x02", [rlp_uint(field) for field in (chain, nonce, tip, most, gas)] + [rlp_bytes(to), rlp_uint(value), rlp_bytes(data), rlp_list([])])


def token(secret):
    text = lambda data: base64.urlsafe_b64encode(data).rstrip(b"=")
    signed = text(b'{"typ":"JWT","alg":"HS256"}') + b"." + text(json.dumps({"iat": int(time.time())}).encode())
    return (signed + b"." + text(hmac.new(secret, signed, hashlib.sha256).digest())).decode()
