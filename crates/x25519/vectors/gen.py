import hashlib
import os
import subprocess
import tempfile

PRIME = (1 << 255) - 19
PRIVATE_PREFIX = bytes.fromhex("302e020100300506032b656e04220420")
PUBLIC_PREFIX = bytes.fromhex("302a300506032b656e032100")
BASE_POINT = (9).to_bytes(32, "little")

RFC7748_SECTION_5_2 = [
    (
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    ),
    (
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
    ),
]
RFC7748_AFTER_ONE_ITERATION = "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
RFC7748_AFTER_THOUSAND_ITERATIONS = "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"

EDGE_COORDINATES = [
    0,
    1,
    2,
    9,
    (1 << 51) - 1,
    1 << 51,
    (1 << 102) - 1,
    1 << 102,
    (1 << 153) + (1 << 51),
    (1 << 204) - 1,
    (1 << 204),
    (1 << 255) - 20,
    (1 << 255) - 19,
    (1 << 255) - 18,
    (1 << 255) - 1,
    (1 << 255) + 9,
    (1 << 256) - 1,
    (1 << 256) - 20,
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    39382357235489614581723060781553021112529911719440698176882885853963445705823,
]


def stream(label, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(label.encode() + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def reference(scalar, coordinate):
    k = int.from_bytes(scalar, "little")
    k &= ~7
    k &= (1 << 255) - 1
    k |= 1 << 254
    x1 = (int.from_bytes(coordinate, "little") & ((1 << 255) - 1)) % PRIME
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for position in range(254, -1, -1):
        bit = (k >> position) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % PRIME
        aa = a * a % PRIME
        b = (x2 - z2) % PRIME
        bb = b * b % PRIME
        e = (aa - bb) % PRIME
        c = (x3 + z3) % PRIME
        d = (x3 - z3) % PRIME
        da = d * a % PRIME
        cb = c * b % PRIME
        x3 = pow(da + cb, 2, PRIME)
        z3 = x1 * pow(da - cb, 2, PRIME) % PRIME
        x2 = aa * bb % PRIME
        z2 = e * (aa + 121665 * e) % PRIME
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, PRIME - 2, PRIME) % PRIME).to_bytes(32, "little")


def oracle(scalar, coordinate):
    with tempfile.TemporaryDirectory() as folder:
        private_path = os.path.join(folder, "private.der")
        public_path = os.path.join(folder, "public.der")
        with open(private_path, "wb") as output:
            output.write(PRIVATE_PREFIX + scalar)
        with open(public_path, "wb") as output:
            output.write(PUBLIC_PREFIX + coordinate)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-derive", "-keyform", "DER", "-inkey", private_path, "-peerform", "DER",
             "-peerkey", public_path],
            capture_output=True,
        )
        if result.returncode != 0:
            return None
        if len(result.stdout) != 32:
            raise SystemExit("unexpected oracle output length")
        return result.stdout


def oracle_public_key(scalar):
    with tempfile.TemporaryDirectory() as folder:
        private_path = os.path.join(folder, "private.der")
        with open(private_path, "wb") as output:
            output.write(PRIVATE_PREFIX + scalar)
        result = subprocess.run(
            ["openssl", "pkey", "-inform", "DER", "-in", private_path, "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
        )
        if not result.stdout.startswith(PUBLIC_PREFIX) or len(result.stdout) != len(PUBLIC_PREFIX) + 32:
            raise SystemExit("unexpected oracle public key")
        return result.stdout[len(PUBLIC_PREFIX):]


def check_rfc_anchors():
    cases = []
    for scalar, coordinate, expected in RFC7748_SECTION_5_2:
        arguments = (bytes.fromhex(scalar), bytes.fromhex(coordinate))
        if reference(*arguments) != bytes.fromhex(expected):
            raise SystemExit("reference disagrees with RFC 7748 section 5.2")
        if oracle(*arguments) != bytes.fromhex(expected):
            raise SystemExit("openssl disagrees with RFC 7748 section 5.2")
        cases.append(arguments + (bytes.fromhex(expected),))
    k = BASE_POINT
    u = BASE_POINT
    for iteration in range(1000):
        k, u = reference(k, u), k
        if iteration == 0 and k != bytes.fromhex(RFC7748_AFTER_ONE_ITERATION):
            raise SystemExit("reference disagrees with RFC 7748 after one iteration")
    if k != bytes.fromhex(RFC7748_AFTER_THOUSAND_ITERATIONS):
        raise SystemExit("reference disagrees with RFC 7748 after a thousand iterations")
    return cases, k


def literal(data):
    return "[" + ", ".join("0x%02x" % value for value in data) + "]"


def main():
    cases, iterated = check_rfc_anchors()
    pairs = []
    for index in range(40):
        pairs.append((stream("scalar-%d" % index, 32), stream("coordinate-%d" % index, 32)))
    for index, value in enumerate(EDGE_COORDINATES):
        pairs.append((stream("edge-scalar-%d" % index, 32), value.to_bytes(32, "little")))
    for index, scalar in enumerate([bytes(32), bytes([0xFF] * 32), bytes([0x07]) + bytes(30) + bytes([0x80])]):
        pairs.append((scalar, stream("edge-coordinate-%d" % index, 32)))
    rejected = 0
    for scalar, coordinate in pairs:
        expected = reference(scalar, coordinate)
        derived = oracle(scalar, coordinate)
        if derived is None:
            if expected != bytes(32):
                raise SystemExit("openssl refused a case whose reference result is not zero")
            rejected += 1
        elif derived != expected:
            raise SystemExit("reference disagrees with openssl")
        cases.append((scalar, coordinate, expected))
    if rejected == 0:
        raise SystemExit("no low order case was produced")
    public_keys = []
    for index in range(16):
        secret = stream("secret-%d" % index, 32)
        expected = oracle_public_key(secret)
        if reference(secret, BASE_POINT) != expected:
            raise SystemExit("reference public key disagrees with openssl")
        public_keys.append((secret, expected))
    lines = ["pub const CASES: &[([u8; 32], [u8; 32], [u8; 32])] = &["]
    for scalar, coordinate, expected in cases:
        lines.append("    (%s, %s, %s)," % (literal(scalar), literal(coordinate), literal(expected)))
    lines.append("];")
    lines.append("")
    lines.append("pub const PUBLIC_KEYS: &[([u8; 32], [u8; 32])] = &[")
    for secret, expected in public_keys:
        lines.append("    (%s, %s)," % (literal(secret), literal(expected)))
    lines.append("];")
    lines.append("")
    lines.append("pub const AFTER_THOUSAND_ITERATIONS: [u8; 32] = %s;" % literal(iterated))
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(path, "w") as output:
        output.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
