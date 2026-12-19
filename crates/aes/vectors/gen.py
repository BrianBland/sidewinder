import hashlib
import os
import subprocess

CTR_LENGTHS = [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 200, 1000]
CARRY_IVS = [
    bytes(16),
    bytes([0xFF] * 16),
    bytes(15) + bytes([0xFF]),
    bytes(12) + bytes([0xFF] * 4),
    bytes(8) + bytes([0xFF] * 8),
    bytes([0xFF] * 15) + bytes([0xFE]),
    bytes(7) + bytes([0x01]) + bytes([0xFF] * 7) + bytes([0xFD]),
]


def stream(label, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(label.encode() + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def field_multiply(a, b):
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return product


def build_sbox():
    table = []
    for value in range(256):
        inverse = 0
        for candidate in range(1, 256):
            if field_multiply(value, candidate) == 1:
                inverse = candidate
                break
        result = 0
        for bit in range(8):
            parity = (0x63 >> bit) & 1
            for offset in (0, 4, 5, 6, 7):
                parity ^= (inverse >> ((bit + offset) % 8)) & 1
            result |= parity << bit
        table.append(result)
    return table


SBOX = build_sbox()


def expand_key(key):
    key_words = len(key) // 4
    rounds = key_words + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(key_words)]
    constant = 1
    for index in range(key_words, 4 * (rounds + 1)):
        word = list(words[index - 1])
        if index % key_words == 0:
            word = [SBOX[word[1]] ^ constant, SBOX[word[2]], SBOX[word[3]], SBOX[word[0]]]
            constant = field_multiply(constant, 2)
        elif key_words > 6 and index % key_words == 4:
            word = [SBOX[value] for value in word]
        words.append([a ^ b for a, b in zip(words[index - key_words], word)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def reference_encrypt_block(key, block):
    round_keys = expand_key(key)
    rounds = len(round_keys) - 1
    state = [a ^ b for a, b in zip(block, round_keys[0])]
    for round_index in range(1, rounds + 1):
        state = [SBOX[value] for value in state]
        state = [state[(row + 4 * ((column + row) % 4))] for column in range(4) for row in range(4)]
        if round_index != rounds:
            mixed = []
            for column in range(4):
                a = state[4 * column:4 * column + 4]
                for row in range(4):
                    mixed.append(
                        field_multiply(a[row], 2)
                        ^ field_multiply(a[(row + 1) % 4], 3)
                        ^ a[(row + 2) % 4]
                        ^ a[(row + 3) % 4]
                    )
            state = mixed
        state = [a ^ b for a, b in zip(state, round_keys[round_index])]
    return bytes(state)


def reference_ctr(key, iv, data):
    counter = int.from_bytes(iv, "big")
    out = bytearray()
    for offset in range(0, len(data), 16):
        pad = reference_encrypt_block(key, counter.to_bytes(16, "big"))
        counter = (counter + 1) % (1 << 128)
        out += bytes(a ^ b for a, b in zip(data[offset:offset + 16], pad))
    return bytes(out)


def openssl(arguments, data):
    result = subprocess.run(["openssl"] + arguments, input=data, check=True, capture_output=True)
    return result.stdout


def oracle_block(key, block):
    cipher = "-aes-%d-ecb" % (8 * len(key))
    out = openssl(["enc", cipher, "-nopad", "-K", key.hex()], block)
    if len(out) != 16:
        raise SystemExit("unexpected oracle output length")
    return out


def oracle_ctr(key, iv, data):
    cipher = "-aes-%d-ctr" % (8 * len(key))
    out = openssl(["enc", cipher, "-K", key.hex(), "-iv", iv.hex()], data)
    if len(out) != len(data):
        raise SystemExit("unexpected oracle output length")
    return out


def literal(data):
    return "[" + ", ".join("0x%02x" % value for value in data) + "]"


def block_cases(key_length):
    cases = [
        (bytes(range(key_length)), bytes(17 * i for i in range(16))),
        (bytes(key_length), bytes(16)),
        (bytes([0xFF] * key_length), bytes([0xFF] * 16)),
    ]
    for index in range(24):
        label = "block-%d-%d" % (key_length, index)
        cases.append((stream(label + "-key", key_length), stream(label + "-data", 16)))
    out = []
    for key, block in cases:
        expected = oracle_block(key, block)
        if reference_encrypt_block(key, block) != expected:
            raise SystemExit("reference block cipher disagrees with openssl")
        out.append((key, block, expected))
    return out


def ctr_cases(key_length):
    cases = []
    for index, length in enumerate(CTR_LENGTHS):
        label = "ctr-%d-%d" % (key_length, index)
        cases.append((stream(label + "-key", key_length), stream(label + "-iv", 16), stream(label + "-data", length)))
    for index, iv in enumerate(CARRY_IVS):
        label = "carry-%d-%d" % (key_length, index)
        cases.append((stream(label + "-key", key_length), iv, stream(label + "-data", 150)))
    out = []
    for key, iv, data in cases:
        expected = oracle_ctr(key, iv, data)
        if reference_ctr(key, iv, data) != expected:
            raise SystemExit("reference counter mode disagrees with openssl")
        out.append((key, iv, data, expected))
    return out


def main():
    lines = []
    for key_length in (16, 32):
        bits = 8 * key_length
        lines.append("pub const BLOCK_%d: &[([u8; %d], [u8; 16], [u8; 16])] = &[" % (bits, key_length))
        for key, block, expected in block_cases(key_length):
            lines.append("    (%s, %s, %s)," % (literal(key), literal(block), literal(expected)))
        lines.append("];")
        lines.append("")
        lines.append("pub const CTR_%d: &[([u8; %d], [u8; 16], &[u8], &[u8])] = &[" % (bits, key_length))
        for key, iv, data, expected in ctr_cases(key_length):
            lines.append("    (%s, %s, &%s, &%s)," % (literal(key), literal(iv), literal(data), literal(expected)))
        lines.append("];")
        lines.append("")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(path, "w") as output:
        output.write("\n".join(lines).rstrip("\n") + "\n")


if __name__ == "__main__":
    main()
