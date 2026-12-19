import hashlib
import os
import subprocess

MASK32 = 0xFFFFFFFF
PRIME = (1 << 130) - 5

RFC8439_SECTION_2_8_2 = {
    "key": bytes(range(0x80, 0xA0)).hex(),
    "nonce": "070000004041424344454647",
    "aad": "50515253c0c1c2c3c4c5c6c7",
    "plaintext": (
        b"Ladies and Gentlemen of the class of '99: "
        b"If I could offer you only one tip for the future, sunscreen would be it."
    ).hex(),
    "ciphertext": (
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    ),
    "tag": "1ae10b594f09e26a7e902ecbd0600691",
}

STREAM_LENGTHS = [0, 1, 3, 4, 5, 63, 64, 65, 127, 128, 129, 191, 192, 193, 500]
MAC_LENGTHS = list(range(0, 50)) + [63, 64, 65, 127, 128, 129, 255, 256, 257, 1000]
AEAD_SHAPES = [
    (0, 0), (0, 1), (1, 0), (1, 1), (0, 16), (16, 0), (16, 16), (15, 17), (17, 15), (12, 63), (13, 64),
    (5, 65), (32, 127), (33, 128), (48, 129), (7, 256), (100, 300), (0, 1000), (64, 2048),
]


def stream(label, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(label.encode() + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def rotate(value, amount):
    return ((value << amount) | (value >> (32 - amount))) & MASK32


def reference_block(key, counter, nonce):
    initial = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    initial += [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    initial += [counter]
    initial += [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 12, 4)]
    state = list(initial)

    def quarter(a, b, c, d):
        state[a] = (state[a] + state[b]) & MASK32
        state[d] = rotate(state[d] ^ state[a], 16)
        state[c] = (state[c] + state[d]) & MASK32
        state[b] = rotate(state[b] ^ state[c], 12)
        state[a] = (state[a] + state[b]) & MASK32
        state[d] = rotate(state[d] ^ state[a], 8)
        state[c] = (state[c] + state[d]) & MASK32
        state[b] = rotate(state[b] ^ state[c], 7)

    for _ in range(10):
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)
    return b"".join(((a + b) & MASK32).to_bytes(4, "little") for a, b in zip(state, initial))


def reference_xor(key, counter, nonce, data):
    out = bytearray()
    for offset in range(0, len(data), 64):
        pad = reference_block(key, (counter + offset // 64) & MASK32, nonce)
        out += bytes(a ^ b for a, b in zip(data[offset:offset + 64], pad))
    return bytes(out)


def reference_mac(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    accumulator = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset:offset + 16]
        accumulator = (accumulator + int.from_bytes(chunk + b"\x01", "little")) * r % PRIME
    return ((accumulator + s) % (1 << 128)).to_bytes(16, "little")


def padding(data):
    return bytes((16 - len(data) % 16) % 16)


def mac_input(aad, ciphertext):
    lengths = len(aad).to_bytes(8, "little") + len(ciphertext).to_bytes(8, "little")
    return aad + padding(aad) + ciphertext + padding(ciphertext) + lengths


def reference_seal(key, nonce, aad, plaintext):
    mac_key = reference_block(key, 0, nonce)[:32]
    ciphertext = reference_xor(key, 1, nonce, plaintext)
    return ciphertext + reference_mac(mac_key, mac_input(aad, ciphertext))


def openssl(arguments, data):
    result = subprocess.run(["openssl"] + arguments, input=data, check=True, capture_output=True)
    return result.stdout


def oracle_xor(key, counter, nonce, data):
    iv = counter.to_bytes(4, "little") + nonce
    out = openssl(["enc", "-chacha20", "-K", key.hex(), "-iv", iv.hex()], data)
    if len(out) != len(data):
        raise SystemExit("unexpected oracle output length")
    return out


def oracle_mac(key, message):
    text = openssl(["mac", "-macopt", "hexkey:" + key.hex(), "POLY1305"], message).decode().strip()
    out = bytes.fromhex(text)
    if len(out) != 16:
        raise SystemExit("unexpected oracle output: " + text)
    return out


def oracle_seal(key, nonce, aad, plaintext):
    mac_key = oracle_xor(key, 0, nonce, bytes(32))
    ciphertext = oracle_xor(key, 1, nonce, plaintext)
    return ciphertext + oracle_mac(mac_key, mac_input(aad, ciphertext))


def literal(data):
    return "[" + ", ".join("0x%02x" % value for value in data) + "]"


def check_rfc_anchor():
    vector = {name: bytes.fromhex(text) for name, text in RFC8439_SECTION_2_8_2.items()}
    expected = vector["ciphertext"] + vector["tag"]
    arguments = (vector["key"], vector["nonce"], vector["aad"], vector["plaintext"])
    if reference_seal(*arguments) != expected:
        raise SystemExit("reference disagrees with RFC 8439 section 2.8.2")
    if oracle_seal(*arguments) != expected:
        raise SystemExit("openssl composition disagrees with RFC 8439 section 2.8.2")
    return arguments + (expected,)


def stream_cases():
    out = []
    for index, length in enumerate(STREAM_LENGTHS):
        label = "stream-%d" % index
        key = stream(label + "-key", 32)
        nonce = stream(label + "-nonce", 12)
        counter = [0, 1, 2, 7, 0x100, 0xFFFF, 0x7FFFFFFF, 0xFFFFFF00][index % 8]
        data = stream(label + "-data", length)
        expected = oracle_xor(key, counter, nonce, data)
        if reference_xor(key, counter, nonce, data) != expected:
            raise SystemExit("reference stream disagrees with openssl")
        out.append((key, counter, nonce, data, expected))
    return out


def mac_cases():
    cases = []
    for index, length in enumerate(MAC_LENGTHS):
        label = "mac-%d" % index
        cases.append((stream(label + "-key", 32), stream(label + "-data", length)))
    one = (1).to_bytes(16, "little")
    two = (2).to_bytes(16, "little")
    ones = bytes([0xFF] * 16)
    for r in (one, two, ones, bytes(16)):
        for s in (bytes(16), ones, stream("pad", 16)):
            for message in (
                bytes([0xFF] * 16),
                bytes([0xFF] * 32),
                bytes([0xFF] * 48),
                bytes([0xFF] * 47),
                bytes([0xFB]) + bytes([0xFF] * 15),
                bytes([0xFA]) + bytes([0xFF] * 31),
                bytes([0xFF] * 16) + bytes([0xFB]) + bytes([0xFF] * 15) + bytes([0x05]) + bytes(15),
                bytes(64),
            ):
                cases.append((r + s, message))
    out = []
    for key, message in cases:
        expected = oracle_mac(key, message)
        if reference_mac(key, message) != expected:
            raise SystemExit("reference mac disagrees with openssl")
        out.append((key, message, expected))
    return out


def aead_cases():
    out = [check_rfc_anchor()]
    for index, (aad_length, length) in enumerate(AEAD_SHAPES):
        label = "aead-%d" % index
        key = stream(label + "-key", 32)
        nonce = stream(label + "-nonce", 12)
        aad = stream(label + "-aad", aad_length)
        plaintext = stream(label + "-data", length)
        expected = oracle_seal(key, nonce, aad, plaintext)
        if reference_seal(key, nonce, aad, plaintext) != expected:
            raise SystemExit("reference seal disagrees with openssl")
        out.append((key, nonce, aad, plaintext, expected))
    return out


def main():
    lines = ["pub const STREAM: &[([u8; 32], u32, [u8; 12], &[u8], &[u8])] = &["]
    for key, counter, nonce, data, expected in stream_cases():
        lines.append(
            "    (%s, 0x%08x, %s, &%s, &%s)," % (literal(key), counter, literal(nonce), literal(data), literal(expected))
        )
    lines.append("];")
    lines.append("")
    lines.append("pub const MAC: &[([u8; 32], &[u8], [u8; 16])] = &[")
    for key, message, expected in mac_cases():
        lines.append("    (%s, &%s, %s)," % (literal(key), literal(message), literal(expected)))
    lines.append("];")
    lines.append("")
    lines.append("pub const SEALED: &[([u8; 32], [u8; 12], &[u8], &[u8], &[u8])] = &[")
    for key, nonce, aad, plaintext, expected in aead_cases():
        lines.append(
            "    (%s, %s, &%s, &%s, &%s),"
            % (literal(key), literal(nonce), literal(aad), literal(plaintext), literal(expected))
        )
    lines.append("];")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(path, "w") as output:
        output.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
