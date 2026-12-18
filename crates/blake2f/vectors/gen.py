import hashlib
import os
import struct

MASK = (1 << 64) - 1

IV = [
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
]

SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]


def rotr(value, amount):
    return ((value >> amount) | (value << (64 - amount))) & MASK


def compress(rounds, h, m, t, final):
    v = list(h) + list(IV)
    v[12] ^= t[0]
    v[13] ^= t[1]
    if final:
        v[14] ^= MASK

    def g(a, b, c, d, x, y):
        v[a] = (v[a] + v[b] + x) & MASK
        v[d] = rotr(v[d] ^ v[a], 32)
        v[c] = (v[c] + v[d]) & MASK
        v[b] = rotr(v[b] ^ v[c], 24)
        v[a] = (v[a] + v[b] + y) & MASK
        v[d] = rotr(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & MASK
        v[b] = rotr(v[b] ^ v[c], 63)

    for index in range(rounds):
        s = SIGMA[index % 10]
        g(0, 4, 8, 12, m[s[0]], m[s[1]])
        g(1, 5, 9, 13, m[s[2]], m[s[3]])
        g(2, 6, 10, 14, m[s[4]], m[s[5]])
        g(3, 7, 11, 15, m[s[6]], m[s[7]])
        g(0, 5, 10, 15, m[s[8]], m[s[9]])
        g(1, 6, 11, 12, m[s[10]], m[s[11]])
        g(2, 7, 8, 13, m[s[12]], m[s[13]])
        g(3, 4, 9, 14, m[s[14]], m[s[15]])
    return [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]


def blake2b(data, digest_size=64, key=b""):
    h = list(IV)
    h[0] ^= 0x01010000 ^ (len(key) << 8) ^ digest_size
    if key:
        data = key + b"\x00" * (128 - len(key)) + data
    blocks = [data[i:i + 128] for i in range(0, len(data), 128)] or [b""]
    absorbed = 0
    for position, block in enumerate(blocks):
        absorbed += len(block)
        last = position == len(blocks) - 1
        padded = block + b"\x00" * (128 - len(block))
        m = struct.unpack("<16Q", padded)
        h = compress(12, h, m, [absorbed & MASK, absorbed >> 64], last)
    return struct.pack("<8Q", *h)[:digest_size]


def stream(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"sidewinder/blake2f/vectors/" + label + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def cross_check():
    data = stream(b"cross", 700)
    for length in list(range(0, 300)) + [383, 384, 385, 511, 512, 513, 700]:
        assert blake2b(data[:length]) == hashlib.blake2b(data[:length]).digest(), length
    for digest_size in [1, 20, 32, 48, 63]:
        assert blake2b(data[:200], digest_size) == hashlib.blake2b(data[:200], digest_size=digest_size).digest()
    for key_length in [1, 32, 64]:
        key = data[:key_length]
        assert blake2b(data[100:400], 64, key) == hashlib.blake2b(data[100:400], key=key).digest()
    for row in SIGMA:
        assert sorted(row) == list(range(16))


def encode_input(rounds, h, m, t, flag_byte):
    return struct.pack(">I", rounds) + struct.pack("<8Q", *h) + struct.pack("<16Q", *m) + struct.pack("<2Q", *t) + bytes([flag_byte])


def reference_precompile(data):
    if len(data) != 213:
        return None
    if data[212] > 1:
        return None
    rounds = struct.unpack(">I", data[0:4])[0]
    h = struct.unpack("<8Q", data[4:68])
    m = struct.unpack("<16Q", data[68:196])
    t = struct.unpack("<2Q", data[196:212])
    return struct.pack("<8Q", *compress(rounds, h, m, t, data[212] == 1))


def byte_array(data):
    return "[" + ", ".join("0x%02x" % b for b in data) + "]"


def word_array(words):
    return "[" + ", ".join("0x%016x" % w for w in words) + "]"


def main():
    cross_check()

    f_cases = []
    abc_h = list(IV)
    abc_h[0] ^= 0x01010040
    abc_m = list(struct.unpack("<16Q", b"abc" + b"\x00" * 125))
    abc_out = compress(12, abc_h, abc_m, [3, 0], True)
    assert struct.pack("<8Q", *abc_out) == hashlib.blake2b(b"abc").digest()
    for rounds in [0, 1, 12]:
        for final in [True, False]:
            f_cases.append((rounds, abc_h, abc_m, [3, 0], final))
    round_counts = [0, 1, 2, 3, 9, 10, 11, 12, 13, 19, 20, 21, 22, 100, 1000, 65536]
    for position, rounds in enumerate(round_counts):
        raw = stream(b"f" + position.to_bytes(2, "big"), 208)
        h = list(struct.unpack("<8Q", raw[0:64]))
        m = list(struct.unpack("<16Q", raw[64:192]))
        t = list(struct.unpack("<2Q", raw[192:208]))
        f_cases.append((rounds, h, m, t, position % 2 == 0))
        f_cases.append((rounds, h, m, t, position % 2 == 1))
    f_cases.append((12, [0] * 8, [0] * 16, [0, 0], False))
    f_cases.append((12, [MASK] * 8, [MASK] * 16, [MASK, MASK], True))

    out = []
    out.append("pub const F_CASES: &[(u32, [u64; 8], [u64; 16], [u64; 2], bool, [u64; 8])] = &[")
    for rounds, h, m, t, final in f_cases:
        expected = compress(rounds, h, m, t, final)
        out.append("    (%d, %s, %s, %s, %s, %s)," % (
            rounds, word_array(h), word_array(m), word_array(t), "true" if final else "false", word_array(expected)))
    out.append("];")
    out.append("")

    precompile_inputs = []
    precompile_inputs.append(encode_input(12, abc_h, abc_m, [3, 0], 1))
    precompile_inputs.append(encode_input(12, abc_h, abc_m, [3, 0], 0))
    precompile_inputs.append(encode_input(0, abc_h, abc_m, [3, 0], 1))
    precompile_inputs.append(encode_input(1, abc_h, abc_m, [3, 0], 1))
    precompile_inputs.append(encode_input(13, abc_h, abc_m, [3, 0], 1))
    precompile_inputs.append(encode_input(12, abc_h, abc_m, [3, 0], 2))
    precompile_inputs.append(encode_input(12, abc_h, abc_m, [3, 0], 0x80))
    precompile_inputs.append(encode_input(12, abc_h, abc_m, [3, 0], 0xFF))
    precompile_inputs.append(encode_input(0, abc_h, abc_m, [3, 0], 2))
    for position, rounds in enumerate([0, 1, 12, 13, 255, 256, 257, 65536]):
        raw = stream(b"p" + position.to_bytes(2, "big"), 208)
        for flag in [0, 1, 2 + position]:
            precompile_inputs.append(struct.pack(">I", rounds) + raw + bytes([flag]))
    huge_rounds_bad_flag = struct.pack(">I", 0xFFFFFFFF) + stream(b"huge", 208) + bytes([2])

    out.append("pub const PRECOMPILE_CASES: &[([u8; 213], bool, [u8; 64], u64)] = &[")
    for data in precompile_inputs + [huge_rounds_bad_flag]:
        assert len(data) == 213
        result = reference_precompile(data)
        gas = struct.unpack(">I", data[0:4])[0]
        out.append("    (%s, %s, %s, %d)," % (
            byte_array(data), "true" if result is not None else "false",
            byte_array(result if result is not None else b"\x00" * 64), gas))
    out.append("];")
    out.append("")

    long_input = precompile_inputs[0] + stream(b"tail", 87)
    assert reference_precompile(long_input[:213]) == hashlib.blake2b(b"abc").digest()
    bad_lengths = [0, 1, 4, 64, 68, 196, 211, 212, 214, 215, 256, 300]
    for length in bad_lengths:
        assert reference_precompile(long_input[:length]) is None
    out.append("pub const LONG_INPUT: [u8; 300] = %s;" % byte_array(long_input))
    out.append("pub const VALID_LENGTH: usize = 213;")
    out.append("pub const VALID_LENGTH_GAS: u64 = 12;")
    out.append("pub const VALID_LENGTH_OUTPUT: [u8; 64] = %s;" % byte_array(reference_precompile(long_input[:213])))
    out.append("pub const BAD_LENGTHS: &[usize] = &[%s];" % ", ".join(str(n) for n in bad_lengths))
    out.append("")
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(target, "w") as handle:
        handle.write("\n".join(out))


main()
