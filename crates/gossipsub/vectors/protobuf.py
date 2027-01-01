import os
import random


def varint(value):
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def field(number, wire_type, value, payload):
    head = varint((number << 3) | wire_type)
    if wire_type == 0:
        return head + varint(value)
    if wire_type == 1:
        return head + value.to_bytes(8, "little")
    if wire_type == 5:
        return head + value.to_bytes(4, "little")
    return head + varint(len(payload)) + payload


def rust_bytes(data):
    return "&[" + ", ".join(str(b) for b in data) + "]"


def main():
    rng = random.Random(8453)
    varints = [0, 1, 127, 128, 255, 300, 16383, 16384, 2**21 - 1, 2**21, 2**28 - 1, 2**28, 2**32 - 1, 2**32,
               2**35 - 1, 2**35, 2**42, 2**49 - 1, 2**49, 2**56 - 1, 2**56, 2**63 - 1, 2**63, 2**64 - 1]
    for _ in range(40):
        varints.append(rng.getrandbits(rng.randrange(1, 65)))
    messages = []
    for _ in range(40):
        fields = []
        for _ in range(rng.randrange(0, 9)):
            number = rng.choice([1, 2, 3, 15, 16, 2047, 2048, 2**29 - 1, rng.randrange(1, 2**29)])
            wire_type = rng.choice([0, 1, 2, 2, 5])
            if wire_type == 0:
                fields.append((number, 0, rng.getrandbits(rng.randrange(1, 65)), b""))
            elif wire_type == 1:
                fields.append((number, 1, rng.getrandbits(64), b""))
            elif wire_type == 5:
                fields.append((number, 5, rng.getrandbits(32), b""))
            else:
                size = rng.choice([0, 1, 127, 128, 300, rng.randrange(0, 40)])
                fields.append((number, 2, 0, rng.randbytes(size)))
        encoded = b"".join(field(*f) for f in fields)
        messages.append((encoded, fields))
    malformed = [
        ("Truncated", bytes([0x08])),
        ("Truncated", bytes([0x08, 0x80])),
        ("Truncated", bytes([0x80])),
        ("VarintOverflow", bytes([0x08]) + b"\xff" * 9 + b"\x02"),
        ("VarintOverflow", bytes([0x08]) + b"\xff" * 10 + b"\x01"),
        ("InvalidFieldNumber", bytes([0x00, 0x00])),
        ("InvalidFieldNumber", varint((2**29) << 3) + b"\x00"),
        ("UnsupportedWireType", bytes([0x0B])),
        ("UnsupportedWireType", bytes([0x0C])),
        ("UnsupportedWireType", bytes([0x0E])),
        ("UnsupportedWireType", bytes([0x0F])),
        ("LengthBeyondInput", bytes([0x0A, 0x05, 1, 2, 3, 4])),
        ("LengthBeyondInput", bytes([0x0A]) + varint(2**64 - 1)),
        ("LengthBeyondInput", bytes([0x0A]) + varint(2**63)),
        ("Truncated", bytes([0x09, 1, 2, 3, 4, 5, 6, 7])),
        ("Truncated", bytes([0x0D, 1, 2, 3])),
    ]
    frames = [
        ("Complete", varint(0), 100, 1, 1),
        ("Complete", varint(3) + b"abc", 100, 1, 4),
        ("Complete", varint(3) + b"abcdef", 100, 1, 4),
        ("Complete", varint(300) + bytes(300), 300, 2, 302),
        ("Incomplete", b"", 100, 0, 0),
        ("Incomplete", varint(3) + b"ab", 100, 0, 0),
        ("Incomplete", bytes([0x80]), 100, 0, 0),
        ("Incomplete", varint(300) + bytes(299), 300, 0, 0),
        ("FrameTooLarge", varint(300), 299, 0, 0),
        ("FrameTooLarge", varint(2**63 - 1), 2**32, 0, 0),
        ("NonMinimalLength", bytes([0x83, 0x00]) + b"abc", 100, 0, 0),
        ("NonMinimalLength", bytes([0x80, 0x80, 0x00]), 100, 0, 0),
        ("VarintOverflow", b"\xff" * 9 + b"\x01", 100, 0, 0),
    ]
    lines = ["pub const VARINTS: &[(u64, &[u8])] = &["]
    for value in varints:
        lines.append(f"    ({value}, {rust_bytes(varint(value))}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const MESSAGES: &[(&[u8], &[(u32, u8, u64, &[u8])])] = &[")
    for encoded, fields in messages:
        inner = ", ".join(f"({n}, {w}, {v}, {rust_bytes(p)})" for n, w, v, p in fields)
        lines.append(f"    ({rust_bytes(encoded)}, &[{inner}]),")
    lines.append("];")
    lines.append("")
    lines.append("pub const MALFORMED: &[(&str, &[u8])] = &[")
    for name, data in malformed:
        lines.append(f"    (\"{name}\", {rust_bytes(data)}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const FRAMES: &[(&str, &[u8], u64, usize, usize)] = &[")
    for name, data, limit, start, end in frames:
        lines.append(f"    (\"{name}\", {rust_bytes(data)}, {limit}, {start}, {end}),")
    lines.append("];")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "protobuf_vectors.rs")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
