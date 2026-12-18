#!/usr/bin/env python3
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
CAST = os.environ.get("CAST", os.path.expanduser("~/.foundry/bin/cast"))
USIZE_BITS = 64


def be(n):
    out = b""
    while n > 0:
        out = bytes([n & 0xFF]) + out
        n >>= 8
    return out


def prefix(base, n):
    if n < 56:
        return bytes([base + n])
    size = be(n)
    return bytes([base + 55 + len(size)]) + size


def encode(node):
    if isinstance(node, bytes):
        if len(node) == 1 and node[0] < 0x80:
            return node
        return prefix(0x80, len(node)) + node
    payload = b"".join(encode(child) for child in node)
    return prefix(0xC0, len(payload)) + payload


class Invalid(Exception):
    def __init__(self, kind):
        Exception.__init__(self, kind)
        self.kind = kind


def header(data, at):
    if at >= len(data):
        raise Invalid("InputTooShort")
    first = data[at]
    if first <= 0x7F:
        return False, at, 1
    rest = data[at + 1:]
    is_list = first >= 0xC0
    rel = first - (0xC0 if is_list else 0x80)
    if rel <= 55:
        if rel > len(rest):
            raise Invalid("InputTooShort")
        if not is_list and rel == 1 and rest[0] <= 0x7F:
            raise Invalid("NonCanonicalSingleByte")
        return is_list, at + 1, rel
    width = rel - 55
    if width > len(rest):
        raise Invalid("InputTooShort")
    if rest[0] == 0:
        raise Invalid("LeadingZeroLength")
    size = int.from_bytes(rest[:width], "big")
    if size < 56:
        raise Invalid("NonCanonicalLength")
    if size >= 1 << USIZE_BITS:
        raise Invalid("LengthOverflow")
    if size > len(rest) - width:
        raise Invalid("InputTooShort")
    return is_list, at + 1 + width, size


def decode_items(data):
    items = []
    at = 0
    while at < len(data):
        is_list, start, size = header(data, at)
        body = data[start:start + size]
        items.append(decode_items(body) if is_list else body)
        at = start + size
    return items


def decode(data):
    is_list, start, size = header(data, 0)
    if start + size != len(data):
        raise Invalid("TrailingBytes")
    body = data[start:start + size]
    return decode_items(body) if is_list else body


def describe(node):
    if isinstance(node, bytes):
        return "x" + node.hex()
    return "[" + ",".join(describe(child) for child in node) + "]"


def to_json(node):
    if isinstance(node, bytes):
        return "0x" + node.hex()
    return [to_json(child) for child in node]


def from_json(value):
    if isinstance(value, str):
        return bytes.fromhex(value[2:])
    return [from_json(child) for child in value]


def cast(*args):
    done = subprocess.run([CAST] + list(args), capture_output=True, text=True)
    return done.returncode, done.stdout.strip()


def cast_check_valid(node, encoded):
    literal = json.dumps(to_json(node))
    code, out = cast("to-rlp", literal)
    if code != 0 or out != "0x" + encoded.hex():
        sys.exit("cast to-rlp disagrees on " + describe(node)[:80])
    code, out = cast("from-rlp", "0x" + encoded.hex())
    if code != 0 or from_json(json.loads(out)) != node:
        sys.exit("cast from-rlp disagrees on " + describe(node)[:80])


def cast_rejects(encoded):
    code, _ = cast("from-rlp", "0x" + encoded.hex())
    return code != 0


class Lcg:
    def __init__(self, seed):
        self.state = seed

    def next(self, bound):
        self.state = (self.state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        return (self.state >> 33) % bound

    def blob(self, size):
        return bytes(self.next(256) for _ in range(size))


def random_node(rng, depth):
    if depth == 0 or rng.next(3) == 0:
        return rng.blob([0, 1, 1, 2, 3, 8, 20, 32, 33, 54, 55, 56, 57, 70][rng.next(14)])
    return [random_node(rng, depth - 1) for _ in range(rng.next(5))]


def pattern(size, salt):
    return bytes((i * 7 + salt) % 256 for i in range(size))


def valid_nodes():
    nodes = [
        b"",
        b"\x00",
        b"\x01",
        b"\x7f",
        b"\x80",
        b"\xff",
        b"dog",
        b"\x04\x00",
        pattern(54, 1),
        pattern(55, 2),
        pattern(56, 3),
        pattern(57, 4),
        pattern(255, 5),
        pattern(256, 6),
        pattern(1024, 7),
        [],
        [b""],
        [b"\x00"],
        [b"\x7f"],
        [b"\x80"],
        [[]],
        [b"cat", b"dog"],
        [[], [[]], [[], [[]]]],
        [b"\x01", [b"\x02", [b"\x03", [b"\x04", [b"\x05", [b"\x06", [b"\x07", [b"\x08", [b"\x09", [b""]]]]]]]]]],
        [b"\x01"] * 55,
        [b"\x01"] * 56,
        [b"\x01"] * 54 + [b"\x80"],
        [pattern(52, 8)],
        [pattern(53, 9)],
        [pattern(54, 10)],
        [pattern(55, 11)],
        [pattern(56, 12)],
        [pattern(253, 13)],
        [pattern(300, 14), [pattern(60, 15), []], b""],
        [[b"\x01"] * 56, [b"\x02"] * 3],
        [
            be(9),
            be(20_000_000_000),
            be(21000),
            pattern(20, 16),
            be(10**18),
            b"",
            be(8453 * 2 + 35),
            pattern(32, 17),
            pattern(32, 18),
        ],
        [
            be(8453),
            be(1_000_000),
            be(1_000_000),
            be(2_000_000_000),
            be(500_000),
            pattern(20, 19),
            b"",
            pattern(68, 20),
            [[pattern(20, 21), [pattern(32, 22), pattern(32, 23)]], [pattern(20, 24), []]],
            b"\x01",
            pattern(32, 25),
            pattern(32, 26),
        ],
    ]
    rng = Lcg(0x51DE)
    for _ in range(40):
        nodes.append(random_node(rng, 4))
    seen = set()
    unique = []
    for node in nodes:
        key = encode(node)
        if key not in seen:
            seen.add(key)
            unique.append(node)
    return unique


def is_long(encoded):
    first = encoded[0]
    return 0xB8 <= first <= 0xBF or first >= 0xF8


def is_short_compound(encoded):
    first = encoded[0]
    return 0x80 <= first <= 0xB7 or 0xC0 <= first <= 0xF7


def wrap(encoded):
    return prefix(0xC0, len(encoded)) + encoded


HEADER_RULES = {
    "non_canonical_single_byte": "NonCanonicalSingleByte",
    "leading_zero_length": "LeadingZeroLength",
    "short_length_in_long_form": "NonCanonicalLength",
    "length_overflow": "InputTooShort",
    "inner_item_overruns_list": "InputTooShort",
}
TOP_RULES = {
    "truncated": "InputTooShort",
    "trailing_bytes": "TrailingBytes",
}


def invalid_cases(nodes):
    cases = []

    def add(rule, data):
        cases.append((rule, bytes(data)))

    for value in [0x00, 0x01, 0x05, 0x7E, 0x7F]:
        add("non_canonical_single_byte", bytes([0x81, value]))
    add("non_canonical_single_byte", bytes([0xC3, 0x01, 0x81, 0x7F]))

    for node in nodes:
        encoded = encode(node)
        small = len(encoded) <= 80
        if is_long(encoded) and len(encoded) <= 320:
            first = encoded[0]
            width = first - (0xF7 if first >= 0xF8 else 0xB7)
            if width < 8:
                add("leading_zero_length", bytes([first + 1, 0x00]) + encoded[1:])
        if is_short_compound(encoded):
            first = encoded[0]
            base = 0xC0 if first >= 0xC0 else 0x80
            size = first - base
            body = encoded[1:]
            if not (base == 0x80 and size == 1):
                rule = "short_length_in_long_form" if size > 0 else "leading_zero_length"
                add(rule, bytes([base + 56, size]) + body)
                if size > 0:
                    add("leading_zero_length", bytes([base + 57, 0x00, size]) + body)
            if base == 0xC0 and size >= 2:
                items = decode_items(body)
                if len(encode(items[-1])) >= 2:
                    add("inner_item_overruns_list", bytes([first - 1]) + body[:-1])
        if small or (is_long(encoded) and len(encoded) <= 320):
            add("truncated", encoded[:-1])
        if small and len(encoded) >= 4:
            add("truncated", encoded[: len(encoded) // 2])
            add("truncated", encoded[:1])
        if small:
            add("trailing_bytes", encoded + b"\x00")
            add("trailing_bytes", encoded + encoded)
    add("truncated", b"")
    add("leading_zero_length", bytes([0xB8, 0x00]))
    add("leading_zero_length", bytes([0xF8, 0x00]))
    add("leading_zero_length", bytes([0xBF]) + bytes(8))
    add("leading_zero_length", bytes([0xFF]) + bytes(7) + b"\x38" + bytes(56))
    add("short_length_in_long_form", bytes([0xB8, 0x37]) + pattern(55, 30))
    add("short_length_in_long_form", bytes([0xB8, 0x01, 0x80]))
    add("short_length_in_long_form", bytes([0xF8, 0x37]) + b"\x01" * 55)

    for base in [0xB7, 0xF7]:
        for size in [
            0xFFFFFFFF,
            0x7FFFFFFF,
            0x80000000,
            (1 << 32) - 5,
            (1 << 32) - 4,
            (1 << 32) - 3,
            0x100000000,
            (1 << 63) - 1,
            1 << 63,
            (1 << 64) - 1,
            (1 << 64) - 9,
            (1 << 64) - 8,
            (1 << 64) - 7,
        ]:
            size_bytes = be(size)
            head = bytes([base + len(size_bytes)]) + size_bytes
            add("length_overflow", head)
            add("length_overflow", head + b"\x01")
            add("length_overflow", head + b"\x01" * 60)

    for rule, data in list(cases):
        if rule in HEADER_RULES and len(data) <= 80:
            cases.append((rule, wrap(data)))
            cases.append((rule, wrap(b"\x01" + wrap(data) + b"\x80")))

    seen = set()
    unique = []
    for rule, data in cases:
        if data in seen:
            continue
        seen.add(data)
        unique.append((rule, data))
    return unique


def walk(data):
    try:
        decode(data)
    except Invalid as error:
        return error.kind
    return None


def rust_bytes(data):
    if len(data) == 0:
        return "&[]"
    if len(data) <= 16:
        return "&[" + ", ".join("0x%02x" % b for b in data) + "]"
    lines = []
    for at in range(0, len(data), 16):
        lines.append("        " + ", ".join("0x%02x" % b for b in data[at:at + 16]) + ",")
    return "&[\n" + "\n".join(lines) + "\n    ]"


U64_VALUES = [
    0, 1, 2, 0x37, 0x38, 0x7F, 0x80, 0x81, 0xFF, 0x100, 0x400, 0xFFFF, 0x10000, 0xFFFFFF, 0x1000000,
    0xFFFFFFFF, 0x100000000, 0xFFFFFFFFFF, 0x10000000000, 0xFFFFFFFFFFFF, 0x1000000000000,
    0xFFFFFFFFFFFFFF, 0x100000000000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF,
    8453, 21000, 1_000_000_007,
]

U256_VALUES = [
    0, 1, 0x7F, 0x80, 0xFFFF, (1 << 64) - 1, 1 << 64, (1 << 128) - 1, 1 << 128, 10**18, (1 << 248) - 1,
    1 << 248, (1 << 255), (1 << 256) - 1, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
]


def u64_decode(data):
    try:
        node = decode(data)
    except Invalid as error:
        return error.kind
    if isinstance(node, list):
        return "ExpectedString"
    if len(node) == 0:
        return 0
    if node[0] == 0:
        return "LeadingZeroInteger"
    if len(node) > 8:
        return "IntegerTooLarge"
    return int.from_bytes(node, "big")


def u256_decode(data):
    node = decode(data)
    if isinstance(node, list):
        return "ExpectedString"
    if len(node) == 0:
        return 0
    if node[0] == 0:
        return "LeadingZeroInteger"
    if len(node) > 32:
        return "IntegerTooLarge"
    return int.from_bytes(node, "big")


def main():
    if not os.path.exists(CAST):
        sys.exit("cast not found at " + CAST)
    nodes = valid_nodes()
    out = []
    out.append("use crate::Error;")
    out.append("")
    out.append("pub const VALID: &[(&str, i64, &[u8])] = &[")
    for node in nodes:
        encoded = encode(node)
        if decode(encoded) != node:
            sys.exit("python round trip failed")
        cast_check_valid(node, encoded)
        count = len(node) if isinstance(node, list) else -1
        out.append('    ("%s", %d, %s),' % (describe(node), count, rust_bytes(encoded)))
    out.append("];")
    out.append("")

    lenient = {}
    out.append("pub const INVALID: &[(&str, &[u8], Error)] = &[")
    invalid = invalid_cases(nodes)
    for rule, data in invalid:
        kind = walk(data)
        expected = HEADER_RULES.get(rule) or TOP_RULES[rule]
        if kind != expected:
            sys.exit("rule %s gave %s for %s" % (rule, kind, data.hex()[:80]))
        if not cast_rejects(data):
            lenient[rule] = lenient.get(rule, 0) + 1
        out.append('    ("%s", %s, Error::%s),' % (rule, rust_bytes(data), kind))
    out.append("];")
    out.append("")
    for rule in lenient:
        if rule != "trailing_bytes":
            sys.exit("cast accepts %d cases of %s" % (lenient[rule], rule))

    out.append("pub const U64: &[(u64, &[u8])] = &[")
    for value in U64_VALUES:
        encoded = encode(be(value))
        code, text = cast("to-rlp", "0x" + be(value).hex())
        if code != 0 or text != "0x" + encoded.hex():
            sys.exit("cast disagrees on integer %d" % value)
        if u64_decode(encoded) != value:
            sys.exit("python integer round trip failed")
        out.append("    (0x%x, %s)," % (value, rust_bytes(encoded)))
    out.append("];")
    out.append("")

    bad_u64 = [
        bytes([0x00]),
        bytes([0x82, 0x00, 0x01]),
        bytes([0x82, 0x00, 0x80]),
        bytes([0x88]) + bytes(8),
        bytes([0x89, 0x01]) + bytes(8),
        bytes([0x89, 0x00]) + b"\xff" * 8,
        bytes([0xA0]) + b"\xff" * 32,
        bytes([0xC0]),
        bytes([0xC1, 0x01]),
    ]
    out.append("pub const INVALID_U64: &[(&[u8], Error)] = &[")
    for data in bad_u64:
        kind = u64_decode(data)
        if not isinstance(kind, str):
            sys.exit("expected an invalid u64")
        out.append("    (%s, Error::%s)," % (rust_bytes(data), kind))
    out.append("];")
    out.append("")

    out.append("pub const U256: &[([u8; 32], &[u8])] = &[")
    for value in U256_VALUES:
        encoded = encode(be(value))
        code, text = cast("to-rlp", "0x" + be(value).hex())
        if code != 0 or text != "0x" + encoded.hex():
            sys.exit("cast disagrees on integer %d" % value)
        if u256_decode(encoded) != value:
            sys.exit("python u256 round trip failed")
        word = value.to_bytes(32, "big")
        out.append("    (%s, %s)," % (rust_bytes(word)[1:], rust_bytes(encoded)))
    out.append("];")
    out.append("")

    bad_u256 = [
        bytes([0x00]),
        bytes([0x82, 0x00, 0x01]),
        bytes([0xA0, 0x00]) + b"\xff" * 31,
        bytes([0xA1, 0x01]) + bytes(32),
        bytes([0xA1, 0x00]) + b"\xff" * 32,
        bytes([0xC0]),
    ]
    out.append("pub const INVALID_U256: &[(&[u8], Error)] = &[")
    for data in bad_u256:
        kind = u256_decode(data)
        if not isinstance(kind, str):
            sys.exit("expected an invalid u256")
        out.append("    (%s, Error::%s)," % (rust_bytes(data), kind))
    out.append("];")
    out.append("")

    out.append("pub const FIXED_WIDTH: &[(&[u8], bool, bool, bool)] = &[")
    fixed = [encode(pattern(size, 40 + size)) for size in [0, 1, 19, 20, 21, 31, 32, 33, 56]]
    fixed.append(encode([pattern(20, 70)]))
    fixed.append(encode([pattern(32, 71)]))
    for data in fixed:
        node = decode(data)
        is_string = isinstance(node, bytes)
        out.append(
            "    (%s, %s, %s, %s),"
            % (
                rust_bytes(data),
                "true" if is_string else "false",
                "true" if is_string and len(node) == 20 else "false",
                "true" if is_string and len(node) == 32 else "false",
            )
        )
    out.append("];")
    out.append("")

    out.append("pub const BOOL: &[(&[u8], u8)] = &[")
    for data in [bytes([0x80]), bytes([0x01]), bytes([0x00]), bytes([0x02]), bytes([0x7F]), bytes([0x82, 0x01, 0x00]), bytes([0x81, 0x80])]:
        node = decode(data)
        code = 0 if node == b"" else 1 if node == b"\x01" else 2
        out.append("    (%s, %d)," % (rust_bytes(data), code))
    out.append("];")

    with open(OUT, "w") as handle:
        handle.write("\n".join(out) + "\n")
    print("valid %d invalid %d cast-lenient %s" % (len(nodes), len(invalid), lenient))


main()
