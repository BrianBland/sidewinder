import hashlib
import ipaddress
import os
import random

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(data):
    number = int.from_bytes(data, "big")
    text = ""
    while number:
        number, digit = divmod(number, 58)
        text = ALPHABET[digit] + text
    zeros = len(data) - len(data.lstrip(b"\x00"))
    return "1" * zeros + text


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


def public_key_protobuf(key_type, data):
    return b"\x08" + varint(key_type) + b"\x12" + varint(len(data)) + data


def peer_id(encoded_key):
    if len(encoded_key) <= 42:
        return b"\x00" + bytes([len(encoded_key)]) + encoded_key
    return b"\x12\x20" + hashlib.sha256(encoded_key).digest()


def rust_bytes(data):
    return "&[" + ", ".join(str(b) for b in data) + "]"


def rust_text(text):
    return 'b"' + text + '"'


def main():
    rng = random.Random(8453)
    base58_cases = [b"", b"\x00", b"\x00\x00\x00", b"\x00\x01", b"\xff", b"\x39", b"\x3a", b"hello world"]
    for _ in range(30):
        base58_cases.append(b"\x00" * rng.randrange(0, 3) + rng.randbytes(rng.randrange(1, 45)))
    peers = []
    for _ in range(12):
        key = bytes([rng.choice([2, 3])]) + rng.randbytes(32)
        encoded = public_key_protobuf(2, key)
        peers.append((2, key, encoded, peer_id(encoded)))
    for _ in range(4):
        key = rng.randbytes(32)
        encoded = public_key_protobuf(1, key)
        peers.append((1, key, encoded, peer_id(encoded)))
    for size in [38, 39, 294]:
        key = rng.randbytes(size)
        encoded = public_key_protobuf(0, key)
        peers.append((0, key, encoded, peer_id(encoded)))
    ip6_inputs = ["::", "::1", "1::", "2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8:0:0:1:0:0:1",
                  "2001:db8:0:1:1:1:1:1", "0:0:1:0:0:0:1:0", "1:0:0:2:0:0:0:3", "1:0:0:0:2:0:0:3", "FE80::ABCD:1", "::ffff:1.2.3.4",
                  "64:ff9b::192.0.2.33", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4",
                  "a:b:c:d:e:f:0:0", "0:0:a:b:c:d:e:f", "1:0:1:0:1:0:1:0"]
    for _ in range(20):
        groups = [rng.choice([0, 0, rng.getrandbits(16), rng.getrandbits(4)]) for _ in range(8)]
        ip6_inputs.append(":".join("%x" % g for g in groups))
    ip6_cases = []
    for text in ip6_inputs:
        address = ipaddress.IPv6Address(text)
        ip6_cases.append((text, address.packed, address.compressed))
    ip6_invalid = ["", ":", ":::", "1::2::3", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "12345::", "g::", "1:2:3:4:5:6:7:1.2.3.4",
                   "::1.2.3", "1.2.3.4::", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:", "1::2:3:4:5:6:7:8", "::1.2.3.4:5"]
    for text in ip6_invalid:
        try:
            ipaddress.IPv6Address(text)
        except ValueError:
            continue
        raise SystemExit("oracle accepts " + text)
    ip4_invalid = ["", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "1..2.3", "1.2.3.4.", "a.b.c.d", "1.2.3.-4", " 1.2.3.4"]
    for text in ip4_invalid:
        try:
            ipaddress.IPv4Address(text)
        except ValueError:
            continue
        raise SystemExit("oracle accepts " + text)
    multiaddrs = []
    secp_peer = peers[0][3]
    hashed_peer = peers[-1][3]
    shapes = [
        [("ip4", "127.0.0.1"), ("tcp", "9222")],
        [("ip4", "0.0.0.0"), ("udp", "0")],
        [("ip4", "255.255.255.255"), ("tcp", "65535"), ("p2p", secp_peer)],
        [("ip6", "::1"), ("tcp", "9222"), ("p2p", secp_peer)],
        [("ip6", "2001:db8::8a2e:370:7334"), ("udp", "9223")],
        [("p2p", hashed_peer)],
        [("ip4", "10.1.2.3"), ("tcp", "128"), ("p2p", hashed_peer)],
        [("tcp", "255"), ("udp", "256")],
    ]
    codes = {"ip4": 4, "tcp": 6, "ip6": 41, "udp": 273, "p2p": 421}
    for shape in shapes:
        text = ""
        binary = b""
        for name, value in shape:
            binary += varint(codes[name])
            if name == "ip4":
                text += "/ip4/" + value
                binary += ipaddress.IPv4Address(value).packed
            elif name == "ip6":
                text += "/ip6/" + value
                binary += ipaddress.IPv6Address(value).packed
            elif name == "p2p":
                text += "/p2p/" + base58(value)
                binary += varint(len(value)) + value
            else:
                text += "/" + name + "/" + value
                binary += int(value).to_bytes(2, "big")
        multiaddrs.append((text, binary))
    lines = ["pub const BASE58: &[(&[u8], &[u8])] = &["]
    for data in base58_cases:
        lines.append(f"    ({rust_bytes(data)}, {rust_text(base58(data))}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const PEERS: &[(u64, &[u8], &[u8], &[u8], &[u8])] = &[")
    for key_type, key, encoded, multihash in peers:
        lines.append(f"    ({key_type}, {rust_bytes(key)}, {rust_bytes(encoded)}, {rust_bytes(multihash)}, {rust_text(base58(multihash))}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const IP6: &[(&[u8], [u8; 16], &[u8])] = &[")
    for text, packed, canonical in ip6_cases:
        lines.append(f"    ({rust_text(text)}, [{', '.join(str(b) for b in packed)}], {rust_text(canonical)}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const IP6_INVALID: &[&[u8]] = &[" + ", ".join(rust_text(t) for t in ip6_invalid) + "];")
    lines.append("")
    lines.append("pub const IP4_INVALID: &[&[u8]] = &[" + ", ".join(rust_text(t) for t in ip4_invalid) + "];")
    lines.append("")
    lines.append("pub const MULTIADDRS: &[(&[u8], &[u8])] = &[")
    for text, binary in multiaddrs:
        lines.append(f"    ({rust_text(text)}, {rust_bytes(binary)}),")
    lines.append("];")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
