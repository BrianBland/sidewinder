import hashlib
import hmac

from ws_test import rlp_bytes, rlp_list, rlp_uint

MASK = 2 ** 64 - 1
PRIME = 2 ** 256 - 2 ** 32 - 977
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
BASE = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
ROUNDS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]


def turned(word, by):
    return ((word << by) | (word >> (64 - by))) & MASK if by else word


def keccak(data):
    lanes = [[0] * 5 for _ in range(5)]
    padded = bytearray(data) + b"\x01" + bytes(-(len(data) + 1) % 136)
    padded[-1] |= 0x80
    for start in range(0, len(padded), 136):
        for at in range(17):
            lanes[at % 5][at // 5] ^= int.from_bytes(padded[start + 8 * at:start + 8 * at + 8], "little")
        for constant in ROUNDS:
            sums = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
            for x in range(5):
                mixed = sums[(x + 4) % 5] ^ turned(sums[(x + 1) % 5], 1)
                lanes[x] = [lane ^ mixed for lane in lanes[x]]
            x, y, held = 1, 0, lanes[1][0]
            for step in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                held, lanes[x][y] = lanes[x][y], turned(held, (step + 1) * (step + 2) // 2 % 64)
            for y in range(5):
                row = [lanes[x][y] for x in range(5)]
                for x in range(5):
                    lanes[x][y] = row[x] ^ (~row[(x + 1) % 5] & MASK & row[(x + 2) % 5])
            lanes[0][0] ^= constant
    return b"".join(lanes[at % 5][at // 5].to_bytes(8, "little") for at in range(4))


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


def public_key(secret):
    return "%064x%064x" % multiple(secret)


def address_of(secret):
    return keccak(bytes.fromhex(public_key(secret)))[12:].hex()


def sign(secret, digest):
    nonce = int.from_bytes(hmac.new(secret.to_bytes(32, "big"), digest, hashlib.sha256).digest(), "big") % ORDER
    x, y = multiple(nonce)
    s = pow(nonce, -1, ORDER) * (int.from_bytes(digest, "big") + x * secret) % ORDER
    odd = y & 1
    return (odd ^ 1, x, ORDER - s) if s > ORDER // 2 else (odd, x, s)


def signed(secret, chain_id, nonce, tip, most, gas, to, value=0, data=b""):
    fields = [rlp_uint(field) for field in (chain_id, nonce, tip, most, gas)] + [rlp_bytes(bytes.fromhex(to)), rlp_uint(value), rlp_bytes(data), rlp_list([])]
    seal = sign(secret, keccak(b"\x02" + rlp_list(fields)))
    raw = b"\x02" + rlp_list(fields + [rlp_uint(part) for part in seal])
    return "0x" + raw.hex(), "0x" + keccak(raw).hex()
