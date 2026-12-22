import hashlib
import json
import os
import re
import sys
import urllib.request

RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
HERE = os.path.dirname(os.path.abspath(__file__))
CHAINSPEC = os.path.join(HERE, "..", "..", "chainspec", "src", "config.rs")
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
HARNESS = "aa" * 19 + "01"
CALLER = "cc" * 20
OUTER_GAS = 49_000_000
ERA_OFFSET_SECONDS = 86400
FORK_RANKS = {"fjord": 5, "granite": 6, "isthmus": 9, "jovian": 10, "azul": 11, "denim": 14}
CONTROL_INDEX = 0x0fff
BASELINE = "identity_empty"


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, data=body, headers={"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=600) as response:
        return json.loads(response.read())


def harness(index, inner_gas):
    code = "365f5f37" + "5a" + "5f5f365f5f" + "61%04x" % index + "63%08x" % inner_gas + "f1"
    code += "5a" + "82" + "03" + "602052" + "5f52" + "3d5f60403e" + "3d604001" + "5ff3"
    return code


def fork_timestamps():
    text = open(CHAINSPEC).read()
    mainnet = text[text.index("pub static BASE_MAINNET"):text.index("pub static BASE_SEPOLIA")]
    found = {}
    for name in FORK_RANKS:
        match = re.search(r"%s_timestamp: (?:Some\()?(\d+)" % name, mainnet)
        found[name] = int(match.group(1))
    return found


def block_at(timestamp, latest):
    low, high = 0, latest
    while low < high:
        middle = (low + high) // 2
        header = rpc("eth_getBlockByNumber", [hex(middle), False])["result"]
        if int(header["timestamp"], 16) < timestamp:
            low = middle + 1
        else:
            high = middle
    return low


def word(value):
    return value.to_bytes(32, "big")


class Curve:
    def __init__(self, p, a, n, gx, gy):
        self.p, self.a, self.n, self.g = p, a, n, (gx, gy)

    def add(self, left, right):
        if left is None:
            return right
        if right is None:
            return left
        if left[0] == right[0] and (left[1] + right[1]) % self.p == 0:
            return None
        if left == right:
            slope = (3 * left[0] * left[0] + self.a) * pow(2 * left[1], -1, self.p) % self.p
        else:
            slope = (right[1] - left[1]) * pow(right[0] - left[0], -1, self.p) % self.p
        x = (slope * slope - left[0] - right[0]) % self.p
        return x, (slope * (left[0] - x) - left[1]) % self.p

    def mul(self, scalar, point):
        result = None
        while scalar:
            if scalar & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            scalar >>= 1
        return result

    def sign(self, secret, digest, nonce):
        point = self.mul(nonce, self.g)
        r = point[0] % self.n
        s = pow(nonce, -1, self.n) * (digest + r * secret) % self.n
        parity = point[1] & 1
        if s > self.n // 2:
            s = self.n - s
            parity ^= 1
        return r, s, parity


SECP256K1 = Curve(2**256 - 2**32 - 977, 0, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
                  0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
                  0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
P256 = Curve(2**256 - 2**224 + 2**192 + 2**96 - 1, 2**256 - 2**224 + 2**192 + 2**96 - 4,
             0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
             0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
             0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def digest_of(label):
    return int.from_bytes(hashlib.sha256(label.encode()).digest(), "big")


def ecrecover_input(label, tamper=False, recovery=None):
    digest = digest_of(label)
    r, s, parity = SECP256K1.sign(digest_of(label + "/secret") % SECP256K1.n, digest,
                                  digest_of(label + "/nonce") % SECP256K1.n)
    v = 27 + parity if recovery is None else recovery
    if tamper:
        s = SECP256K1.n - s
    return word(digest) + word(v) + word(r) + word(s)


def p256_input(label, tamper=False):
    digest = digest_of(label)
    secret = digest_of(label + "/secret") % P256.n
    r, s, _ = P256.sign(secret, digest, digest_of(label + "/nonce") % P256.n)
    public = P256.mul(secret, P256.g)
    if tamper:
        digest ^= 1
    return word(digest) + word(r) + word(s) + word(public[0]) + word(public[1])


def modexp_input(base, exponent, modulus, base_len=None, exponent_len=None, modulus_len=None):
    base_len = len(base) if base_len is None else base_len
    exponent_len = len(exponent) if exponent_len is None else exponent_len
    modulus_len = len(modulus) if modulus_len is None else modulus_len
    return word(base_len) + word(exponent_len) + word(modulus_len) + base + exponent + modulus


def blake2f_input(rounds, final):
    return rounds.to_bytes(4, "big") + bytes(range(64)) + bytes(range(128)) + (7).to_bytes(8, "little") + bytes(8) \
        + bytes([final])


def kzg_zero_polynomial_input(z):
    commitment = bytes([0xc0]) + bytes(47)
    versioned = bytes([1]) + hashlib.sha256(commitment).digest()[1:]
    return versioned + word(z) + word(0) + commitment + commitment


def pattern(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(("%s/%d" % (seed, counter)).encode()).digest()
        counter += 1
    return out[:length]


CASES = []


def case(name, index, data=b"", zeros=0, gas=1_000_000, eras=None):
    CASES.append({"name": name, "index": index, "data": data, "zeros": zeros, "gas": gas, "eras": eras})


def define():
    case(BASELINE, 4)
    case("control_empty_account", CONTROL_INDEX)
    case("ecrecover_valid", 1, ecrecover_input("first"))
    case("ecrecover_valid_second", 1, ecrecover_input("second"))
    case("ecrecover_high_s", 1, ecrecover_input("first", tamper=True))
    case("ecrecover_bad_v", 1, ecrecover_input("first", recovery=29))
    case("ecrecover_short", 1, ecrecover_input("first")[:100])
    case("ecrecover_long", 1, ecrecover_input("first") + b"\x01" * 40)
    case("ecrecover_empty", 1)
    case("ecrecover_low_gas", 1, ecrecover_input("first"), gas=2999)
    for length in (0, 1, 32, 33, 64, 119, 120, 1000):
        case("sha256_%d" % length, 2, pattern("sha256", length))
        case("ripemd160_%d" % length, 3, pattern("ripemd160", length))
        case("identity_%d" % length, 4, pattern("identity", length))
    case("sha256_low_gas", 2, pattern("sha256", 64), gas=83)
    case("ripemd160_low_gas", 3, pattern("ripemd160", 64), gas=839)
    case("identity_low_gas", 4, pattern("identity", 64), gas=20)
    case("modexp_small", 5, modexp_input(b"\x03", b"\x05", b"\x07"))
    case("modexp_empty", 5)
    case("modexp_zero_modulus_length", 5, modexp_input(b"\x03", b"\x05", b""))
    case("modexp_zero_modulus", 5, modexp_input(b"\x03", b"\x05", b"\x00\x00"))
    case("modexp_even_modulus", 5, modexp_input(pattern("mb", 64), pattern("me", 40), pattern("mm", 63) + b"\x40"))
    case("modexp_odd_modulus", 5, modexp_input(pattern("ob", 96), pattern("oe", 33), pattern("om", 95) + b"\x01"))
    case("modexp_power_of_two", 5, modexp_input(pattern("pb", 32), pattern("pe", 32), b"\x01" + bytes(31)))
    case("modexp_truncated_body", 5, modexp_input(b"\x03", b"\x05", b"\x07", base_len=8, exponent_len=8,
                                                  modulus_len=8))
    case("modexp_rsa_2048", 5, modexp_input(pattern("rb", 256), b"\x01\x00\x01", pattern("rm", 255) + b"\x01"))
    case("modexp_base_1024", 5, modexp_input(pattern("lb", 1024), b"\x03", pattern("lm", 31) + b"\x01"))
    case("modexp_base_1025", 5, modexp_input(pattern("lb", 1025), b"\x03", pattern("lm", 31) + b"\x01"))
    case("modexp_modulus_1025", 5, modexp_input(b"\x02", b"\x03", pattern("xm", 1024) + b"\x01"))
    case("modexp_exponent_1025", 5, modexp_input(b"\x02", pattern("xe", 1025), pattern("xn", 31) + b"\x01"),
         gas=30_000_000)
    case("modexp_huge_length", 5, word(2**64) + word(1) + word(1) + b"\x02\x03\x05")
    case("modexp_low_gas", 5, modexp_input(b"\x03", b"\x05", b"\x07"), gas=150)
    generator = word(1) + word(2)
    case("bn254_add_generators", 6, generator + generator)
    case("bn254_add_infinity", 6, generator + bytes(64))
    case("bn254_add_empty", 6)
    case("bn254_add_short", 6, generator)
    case("bn254_add_off_curve", 6, word(1) + word(3) + generator)
    case("bn254_add_low_gas", 6, generator + generator, gas=149)
    case("bn254_mul_generator", 7, generator + word(digest_of("scalar")))
    case("bn254_mul_zero", 7, generator + word(0))
    case("bn254_mul_short", 7, generator + b"\x09")
    case("bn254_mul_off_curve", 7, word(1) + word(3) + word(2))
    case("bn254_mul_low_gas", 7, generator + word(5), gas=5999)
    case("bn254_pairing_empty", 8)
    case("bn254_pairing_one_infinity", 8, zeros=192)
    case("bn254_pairing_bad_length", 8, zeros=191)
    case("bn254_pairing_off_curve", 8, word(1) + word(3) + bytes(128))
    case("bn254_pairing_low_gas", 8, zeros=192, gas=78_999)
    for pairs in (427, 428, 586, 587):
        case("bn254_pairing_%d_pairs" % pairs, 8, zeros=192 * pairs, gas=30_000_000)
    case("bn254_pairing_jovian_cap_plus_one_byte", 8, zeros=81985, gas=30_000_000)
    case("blake2f_twelve_rounds", 9, blake2f_input(12, 1))
    case("blake2f_not_final", 9, blake2f_input(5, 0))
    case("blake2f_zero_rounds", 9, blake2f_input(0, 1))
    case("blake2f_bad_final", 9, blake2f_input(12, 2))
    case("blake2f_short", 9, blake2f_input(12, 1)[:212])
    case("blake2f_low_gas", 9, blake2f_input(100, 1), gas=99)
    case("kzg_zero_polynomial", 10, kzg_zero_polynomial_input(digest_of("z") % 2**250))
    case("kzg_bad_versioned_hash", 10, bytes(32) + kzg_zero_polynomial_input(5)[32:])
    case("kzg_short", 10, kzg_zero_polynomial_input(5)[:191])
    case("kzg_low_gas", 10, kzg_zero_polynomial_input(5), gas=49_999)
    case("bls_g1_add_infinity", 11, zeros=256)
    case("bls_g1_add_short", 11, zeros=255)
    case("bls_g1_add_bad_field", 11, b"\xff" * 64 + bytes(192))
    case("bls_g1_msm_one", 12, zeros=160)
    case("bls_g1_msm_empty", 12)
    case("bls_g1_msm_three", 12, zeros=480)
    case("bls_g2_add_infinity", 13, zeros=512)
    case("bls_g2_msm_one", 14, zeros=288)
    case("bls_g2_msm_two", 14, zeros=576)
    case("bls_pairing_one", 15, zeros=384)
    case("bls_pairing_empty", 15)
    case("bls_pairing_two", 15, zeros=768)
    case("bls_map_fp_zero", 16, zeros=64)
    case("bls_map_fp_pattern", 16, bytes(16) + pattern("fp", 48)[:1].replace(pattern("fp", 1), b"\x01") + pattern("fp", 47))
    case("bls_map_fp_bad_length", 16, zeros=63)
    case("bls_map_fp2_zero", 17, zeros=128)
    case("bls_map_fp2_pattern", 17, bytes(16) + b"\x02" + pattern("fa", 47) + bytes(16) + b"\x03" + pattern("fb", 47))
    case("bls_g1_add_low_gas", 11, zeros=256, gas=374)
    limits = ["isthmus", "jovian", "denim"]
    for items in (1806, 1807, 3211, 3212):
        case("bls_g1_msm_%d_items" % items, 12, zeros=160 * items, gas=30_000_000, eras=limits)
    for items in (968, 969, 1696, 1697):
        case("bls_g2_msm_%d_items" % items, 14, zeros=288 * items, gas=30_000_000, eras=limits)
    for pairs in (408, 409, 612, 613):
        case("bls_pairing_%d_pairs" % pairs, 15, zeros=384 * pairs, gas=30_000_000, eras=limits)
    case("p256_valid", 0x100, p256_input("first"))
    case("p256_valid_second", 0x100, p256_input("second"))
    case("p256_wrong_digest", 0x100, p256_input("first", tamper=True))
    case("p256_zero", 0x100, zeros=160)
    case("p256_short", 0x100, p256_input("first")[:159])
    case("p256_long", 0x100, p256_input("first") + b"\x00")
    case("p256_low_gas", 0x100, p256_input("first"), gas=3449)
    case("p256_fjord_gas_exact", 0x100, p256_input("first"), gas=3450)
    case("p256_azul_gas_minus_one", 0x100, p256_input("first"), gas=6899)


def run(item, block):
    data = item["data"] + bytes(item["zeros"])
    request = {"from": "0x" + CALLER, "to": "0x" + HARNESS, "gas": hex(OUTER_GAS), "gasPrice": "0x0",
               "data": "0x" + data.hex()}
    overrides = {"0x" + HARNESS: {"code": "0x" + harness(item["index"], item["gas"])}}
    response = rpc("eth_call", [request, hex(block), overrides])
    if "result" not in response:
        raise SystemExit("oracle call failed for %s at %d: %r" % (item["name"], block, response.get("error")))
    raw = bytes.fromhex(response["result"][2:])
    return int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big"), raw[64:]


def main():
    define()
    latest = int(rpc("eth_blockNumber", [])["result"], 16)
    timestamps = fork_timestamps()
    blocks = {}
    for name in FORK_RANKS:
        blocks[name] = latest if name == "denim" else block_at(timestamps[name] + ERA_OFFSET_SECONDS, latest)
    lines = ["pub type Case = (&'static str, u8, u16, u64, &'static str, usize, bool, u64, &'static str);", "",
             "pub const BASELINE: &str = \"%s\";" % BASELINE, "pub const CONTROL: &str = \"control_empty_account\";",
             "", "pub const CASES: &[Case] = &["]
    count = 0
    for name, rank in FORK_RANKS.items():
        for item in CASES:
            if item["eras"] is not None and name not in item["eras"]:
                continue
            success, delta, output = run(item, blocks[name])
            if item["name"] in ("ecrecover_valid", "p256_valid", "kzg_zero_polynomial") and name == "denim":
                assert success == 1 and len(output) != 0, item["name"]
            lines.append("    (\"%s\", %d, 0x%x, %d, \"%s\", %d, %s, %d, \"%s\")," % (
                item["name"], rank, item["index"], item["gas"], item["data"].hex(), item["zeros"],
                "true" if success else "false", delta, output.hex()))
            count += 1
        sys.stderr.write("%s block %d done\n" % (name, blocks[name]))
    lines.append("];")
    open(OUT, "w").write("\n".join(lines) + "\n")
    sys.stderr.write("%d cases\n" % count)


if __name__ == "__main__":
    main()
