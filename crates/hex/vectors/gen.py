import os
import random
import re

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")

DATA_PATTERN = re.compile(rb"\A(0[xX])?((?:[0-9a-fA-F]{2})*)\Z")
QUANTITY_PATTERN = re.compile(rb"\A0[xX](0|[1-9a-fA-F][0-9a-fA-F]*)\Z")


def literal(data):
    out = []
    for byte in data:
        if 0x20 <= byte < 0x7F and byte not in (0x22, 0x5C):
            out.append(chr(byte))
        else:
            out.append("\\x%02x" % byte)
    return 'b"' + "".join(out) + '"'


def oracle_decode(text):
    match = DATA_PATTERN.match(text)
    if match is None:
        return None
    return bytes.fromhex(match.group(2).decode("ascii"))


def oracle_quantity(text):
    match = QUANTITY_PATTERN.match(text)
    if match is None:
        return None
    value = int(match.group(1).decode("ascii"), 16)
    if value > 0xFFFFFFFFFFFFFFFF:
        return None
    return value


def main():
    rng = random.Random(0x51DE)
    lines = []

    payloads = [bytes(range(256))]
    for length in list(range(0, 34)) + [63, 64, 65, 127, 128, 255, 1024]:
        payloads.append(bytes(rng.randrange(256) for _ in range(length)))
    for length in (20, 32):
        payloads.append(bytes(length))
        payloads.append(b"\xff" * length)
    lines.append("pub const ROUND_TRIPS: &[(&[u8], &[u8])] = &[")
    for payload in payloads:
        text = payload.hex().encode("ascii")
        assert oracle_decode(text) == payload
        lines.append("    (%s, %s)," % (literal(payload), literal(text)))
    lines.append("];")
    lines.append("")

    accepted = []
    for payload in payloads[1:40:3]:
        lower = payload.hex()
        mixed = "".join(c.upper() if rng.randrange(2) else c for c in lower)
        accepted.append(lower.upper().encode("ascii"))
        accepted.append(mixed.encode("ascii"))
        accepted.append(b"0x" + mixed.encode("ascii"))
        accepted.append(b"0X" + lower.encode("ascii"))
    accepted += [b"", b"0x", b"0X", b"0x00", b"00", b"0xAbCdEf", b"ABCDEFabcdef0123456789"]
    lines.append("pub const DECODE_ACCEPTED: &[(&[u8], &[u8])] = &[")
    for text in accepted:
        payload = oracle_decode(text)
        assert payload is not None, text
        lines.append("    (%s, %s)," % (literal(text), literal(payload)))
    lines.append("];")
    lines.append("")

    rejected = [
        b"0", b"0x0", b"abc", b"0xabc", b"x", b"0x0x", b"0x0x12", b"x012", b"00x12",
        b"gg", b"0xgg", b"0g", b"g0", b" 00", b"00 ", b"0 0", b"00\n", b"0x 0", b"-1", b"+1",
        b"0x-1", b"1_", b"\xff\xff", b"0\xff", b"\x000", b"0\x00", b"@A", b"G0", b"`a", b"g1",
        b"/0", b":0", b"0/", b"0:", b"0xzz", b"12345", b"0x1234567", b"\xc3\xa9", b"0x00,0",
        b"1x00", b"0y00",
    ]
    for byte in range(256):
        if chr(byte) not in "0123456789abcdefABCDEF":
            rejected.append(b"0" + bytes([byte]))
            rejected.append(bytes([byte]) + b"0")
    lines.append("pub const DECODE_REJECTED: &[&[u8]] = &[")
    for text in rejected:
        if text in (b"0x", b"0X"):
            continue
        if oracle_decode(text) is not None:
            continue
        lines.append("    %s," % literal(text))
    lines.append("];")
    lines.append("")

    values = [0, 1, 9, 10, 15, 16, 17, 255, 256, 0x1234, 0xDEADBEEF, 0xFFFFFFFFFFFFFFFF]
    for bit in range(1, 64):
        values += [(1 << bit) - 1, 1 << bit, (1 << bit) + 1]
    for _ in range(64):
        values.append(rng.randrange(1 << rng.randrange(1, 65)))
    lines.append("pub const QUANTITIES: &[(u64, &[u8])] = &[")
    for value in values:
        text = hex(value).encode("ascii")
        assert oracle_quantity(text) == value
        lines.append("    (0x%x, %s)," % (value, literal(text)))
    lines.append("];")
    lines.append("")

    quantity_accepted = [b"0X0", b"0xA", b"0XfF", b"0xDEADBEEF", b"0xFFFFFFFFFFFFFFFF", b"0XaBcDeF0123456789", b"0x1000000000000000"]
    lines.append("pub const QUANTITY_ACCEPTED: &[(&[u8], u64)] = &[")
    for text in quantity_accepted:
        value = oracle_quantity(text)
        assert value is not None, text
        lines.append("    (%s, 0x%x)," % (literal(text), value))
    lines.append("];")
    lines.append("")

    quantity_rejected = [
        b"", b"0", b"1", b"0x", b"0X", b"x", b"x1", b"0x00", b"0x01", b"0x0f", b"0x000", b"0x0000000000000001",
        b"0x10000000000000000", b"0x1ffffffffffffffff", b"0xffffffffffffffffff", b"0xfffffffffffffffff",
        b"0x100000000000000000000000000000000", b"0xg", b"0x1g", b"0xg1", b"0x 1", b"0x1 ", b" 0x1",
        b"0x-1", b"0x+1", b"0x1_0", b"00x1", b"1x1", b"0x0x1", b"ff", b"10", b"0x\xff", b"0x1\x00",
        b"\x000x1", b"0x1\n", b"0x.1", b"0x1.0", b"0y1", b"0x/", b"0x:", b"0x@", b"0xG", b"0x`",
        b"0x0000000000000000g", b"0x11111111111111111g",
    ]
    lines.append("pub const QUANTITY_REJECTED: &[&[u8]] = &[")
    for text in quantity_rejected:
        assert oracle_quantity(text) is None, text
        lines.append("    %s," % literal(text))
    lines.append("];")

    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
