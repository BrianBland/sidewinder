import base64
import hashlib
import os

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def rust_bytes(data: bytes) -> str:
    return 'b"' + "".join(f"\\x{b:02x}" for b in data) + '"'


def mask_frame(fin: bool, opcode: int, payload: bytes, mask_key: bytes | None) -> bytes:
    b0 = (0x80 if fin else 0) | (opcode & 0x0F)
    m = 0x80 if mask_key is not None else 0
    n = len(payload)
    if n < 126:
        head = bytes([b0, m | n])
    elif n <= 65535:
        head = bytes([b0, m | 126]) + n.to_bytes(2, "big")
    else:
        head = bytes([b0, m | 127]) + n.to_bytes(8, "big")
    if mask_key is None:
        return head + payload
    masked = bytes(payload[i] ^ mask_key[i & 3] for i in range(n))
    return head + mask_key + masked


def main():
    sha1_inputs = [
        b"",
        b"abc",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        b"a" * 55,
        b"a" * 56,
        b"a" * 64,
        b"a" * 120,
        b"dGhlIHNhbXBsZSBub25jZQ==" + GUID,
    ]
    sha1_cases = [(msg, hashlib.sha1(msg).digest()) for msg in sha1_inputs]

    raw_keys = [
        base64.b64decode(b"dGhlIHNhbXBsZSBub25jZQ=="),
        bytes(range(16)),
        bytes([0xFF] * 16),
        bytes([0x00] * 16),
        bytes([(i * 37 + 11) & 0xFF for i in range(16)]),
    ]
    accept_cases = []
    for raw in raw_keys:
        key = base64.b64encode(raw)
        accept = base64.b64encode(hashlib.sha1(key + GUID).digest())
        accept_cases.append((key, accept))

    rfc_frames = [
        (bytes([0x81, 0x05, 0x48, 0x65, 0x6C, 0x6C, 0x6F]), True, 1, False, b"Hello"),
        (bytes([0x81, 0x85, 0x37, 0xFA, 0x21, 0x3D, 0x7F, 0x9F, 0x4D, 0x51, 0x58]), True, 1, True, b"Hello"),
        (bytes([0x01, 0x03, 0x48, 0x65, 0x6C]), False, 1, False, b"Hel"),
        (bytes([0x80, 0x02, 0x6C, 0x6F]), True, 0, False, b"lo"),
        (bytes([0x89, 0x05, 0x48, 0x65, 0x6C, 0x6C, 0x6F]), True, 9, False, b"Hello"),
        (bytes([0x8A, 0x85, 0x37, 0xFA, 0x21, 0x3D, 0x7F, 0x9F, 0x4D, 0x51, 0x58]), True, 10, True, b"Hello"),
        (mask_frame(True, 2, bytes(range(256)), None), True, 2, False, bytes(range(256))),
        (mask_frame(True, 2, bytes(range(256)), b"\x12\x34\x56\x78"), True, 2, True, bytes(range(256))),
    ]

    lines = []
    lines.append("pub const SHA1_CASES: &[(&[u8], [u8; 20])] = &[")
    for msg, digest in sha1_cases:
        arr = ", ".join(f"0x{b:02x}" for b in digest)
        lines.append(f"    ({rust_bytes(msg)}, [{arr}]),")
    lines.append("];")
    lines.append("")
    lines.append("pub const ACCEPT_CASES: &[(&[u8], &[u8])] = &[")
    for key, accept in accept_cases:
        lines.append(f"    ({rust_bytes(key)}, {rust_bytes(accept)}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const RFC_FRAMES: &[(&[u8], bool, u8, bool, &[u8])] = &[")
    for wire, fin, opcode, masked, payload in rfc_frames:
        lines.append(f"    ({rust_bytes(wire)}, {'true' if fin else 'false'}, {opcode}, {'true' if masked else 'false'}, {rust_bytes(payload)}),")
    lines.append("];")
    lines.append("")

    here = os.path.dirname(os.path.abspath(__file__))
    target = os.path.join(os.path.dirname(here), "src", "ws_vectors.rs")
    with open(target, "w") as out:
        out.write("\n".join(lines))


if __name__ == "__main__":
    main()
