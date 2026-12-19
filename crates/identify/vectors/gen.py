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


def bytes_field(number, data):
    return varint((number << 3) | 2) + varint(len(data)) + data


def rust_bytes(data):
    return "&[" + ", ".join(str(b) for b in data) + "]"


def rust_list(items):
    return "&[" + ", ".join(rust_bytes(i) for i in items) + "]"


def encode(key, addresses, protocols, observed, protocol_version, agent_version, record, shuffled, rng):
    parts = []
    if key:
        parts.append(bytes_field(1, key))
    parts += [bytes_field(2, a) for a in addresses]
    parts += [bytes_field(3, p) for p in protocols]
    if observed:
        parts.append(bytes_field(4, observed))
    if protocol_version:
        parts.append(bytes_field(5, protocol_version))
    if agent_version:
        parts.append(bytes_field(6, agent_version))
    if record:
        parts.append(bytes_field(8, record))
    if shuffled:
        singles = [p for p in parts if p[0] not in (0x12, 0x1A)]
        repeated = [p for p in parts if p[0] in (0x12, 0x1A)]
        rng.shuffle(singles)
        parts = singles[: len(singles) // 2] + repeated + singles[len(singles) // 2:]
        parts.insert(0, varint((9 << 3) | 0) + varint(77))
        parts.append(varint((1000 << 3) | 5) + b"\x01\x02\x03\x04")
    return b"".join(parts)


def main():
    rng = random.Random(8453)
    key = b"\x08\x02\x12\x21\x02" + rng.randbytes(32)
    address_a = bytes([4, 10, 0, 0, 1, 6, 0x24, 0x06])
    address_b = bytes([41]) + rng.randbytes(16) + bytes([6, 0x24, 0x06])
    protocols = [b"/ipfs/id/1.0.0", b"/ipfs/ping/1.0.0", b"/meshsub/1.1.0", b"/meshsub/1.0.0"]
    cases = [
        (key, [address_a, address_b], protocols, address_a, b"", b"base", b"", False),
        (key, [address_a], protocols, address_a, b"ipfs/0.1.0", b"go-libp2p/0.36", rng.randbytes(200), True),
        (b"", [], [], b"", b"", b"", b"", False),
        (key, [], [b"/x"], b"", b"", b"sidewinder", b"", False),
        (b"", [address_b] * 3, [b"/a", b"/b", b"/c"], address_b, b"v", b"", rng.randbytes(5), True),
    ]
    lines = ["pub const MESSAGES: &[(&[u8], &[u8], &[&[u8]], &[&[u8]], &[u8], &[u8], &[u8], &[u8], bool)] = &["]
    for k, addresses, protos, observed, pv, av, record, shuffled in cases:
        encoded = encode(k, addresses, protos, observed, pv, av, record, shuffled, rng)
        lines.append(f"    ({rust_bytes(encoded)}, {rust_bytes(k)}, {rust_list(addresses)}, {rust_list(protos)}, {rust_bytes(observed)}, "
                     f"{rust_bytes(pv)}, {rust_bytes(av)}, {rust_bytes(record)}, {'true' if shuffled else 'false'}),")
    lines.append("];")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
