import os
import zlib

MASK = (1 << 64) - 1
HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")

LENGTH_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
LENGTH_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
DISTANCE_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]
DISTANCE_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
PRECODE_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]


class Random:
    def __init__(self, seed):
        self.state = ((seed + 1) * 0x9E3779B97F4A7C15) & MASK

    def next(self):
        state = self.state
        state ^= (state << 13) & MASK
        state ^= state >> 7
        state ^= (state << 17) & MASK
        self.state = state
        return state >> 32

    def below(self, bound):
        return self.next() % bound

    def bytes(self, length, alphabet=256):
        return bytes(self.below(alphabet) for _ in range(length))


def text_like(seed, length):
    random = Random(seed)
    words = [random.bytes(1 + random.below(9), 26) for _ in range(40)]
    words = [bytes(97 + b for b in word) for word in words]
    out = bytearray()
    while len(out) < length:
        out += words[random.below(len(words))]
        out.append(32 if random.below(8) else 10)
    return bytes(out[:length])


def repeats(seed, length):
    random = Random(seed)
    out = bytearray(random.bytes(64))
    while len(out) < length:
        if random.below(4) == 0:
            out += random.bytes(1 + random.below(12))
        else:
            distance = 1 + random.below(min(len(out), 3000))
            count = 3 + random.below(300)
            start = len(out) - distance
            for i in range(count):
                out.append(out[start + i])
    return bytes(out[:length])


def plain_inputs():
    inputs = [b"", b"a", b"abc", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", bytes(range(256))]
    for length in [1, 2, 3, 8, 64, 257, 258, 259, 1000]:
        inputs.append(Random(length).bytes(length))
    for seed, length in [(1, 300), (2, 2500)]:
        inputs.append(text_like(seed, length))
    for seed, length in [(4, 500), (5, 5000)]:
        inputs.append(repeats(seed, length))
    inputs.append(Random(7).bytes(1500, 4))
    inputs.append(Random(8).bytes(700, 2) + Random(9).bytes(300))
    return inputs


def longest_run(data):
    best_start = 0
    best_length = 0
    start = 0
    while start < len(data):
        end = start
        while end < len(data) and data[end] == data[start]:
            end += 1
        if end - start > best_length:
            best_start = start
            best_length = end - start
        start = end
    return best_start, best_length


def compress(data, level, strategy, wbits, memory=8):
    worker = zlib.compressobj(level, zlib.DEFLATED, wbits, memory, strategy)
    return worker.compress(data) + worker.flush()


def flushed(data, wbits, mode):
    worker = zlib.compressobj(6, zlib.DEFLATED, wbits)
    out = bytearray()
    step = max(1, len(data) // 5)
    for start in range(0, len(data), step):
        out += worker.compress(data[start:start + step])
        out += worker.flush(mode)
    out += worker.flush()
    return bytes(out)


class BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.buffer = 0
        self.count = 0

    def bits(self, value, width):
        self.buffer |= value << self.count
        self.count += width
        while self.count >= 8:
            self.out.append(self.buffer & 0xFF)
            self.buffer >>= 8
            self.count -= 8

    def code(self, value, width):
        reversed_value = 0
        for i in range(width):
            reversed_value = (reversed_value << 1) | ((value >> i) & 1)
        self.bits(reversed_value, width)

    def finish(self):
        if self.count:
            self.out.append(self.buffer & 0xFF)
            self.buffer = 0
            self.count = 0
        return bytes(self.out)


def canonical(lengths):
    codes = {}
    code = 0
    for length in range(1, 16):
        for symbol, symbol_length in enumerate(lengths):
            if symbol_length == length:
                codes[symbol] = (code, length)
                code += 1
        code <<= 1
    return codes


def fixed_literal_lengths():
    return [8] * 144 + [9] * 112 + [7] * 24 + [8] * 8


def length_symbol(length):
    for index in range(28, -1, -1):
        if LENGTH_BASE[index] <= length:
            return index
    raise SystemExit("bad length")


def distance_symbol(distance):
    for index in range(29, -1, -1):
        if DISTANCE_BASE[index] <= distance:
            return index
    raise SystemExit("bad distance")


def write_tokens(writer, tokens, literal_codes, distance_codes):
    for token in tokens:
        kind = token[0]
        if kind == "lit":
            writer.code(*literal_codes[token[1]])
        elif kind == "match":
            index = length_symbol(token[1])
            if token[1] == 258:
                index = 28
            writer.code(*literal_codes[257 + index])
            writer.bits(token[1] - LENGTH_BASE[index], LENGTH_EXTRA[index])
            index = distance_symbol(token[2])
            writer.code(*distance_codes[index])
            writer.bits(token[2] - DISTANCE_BASE[index], DISTANCE_EXTRA[index])
        elif kind == "rawlit":
            writer.code(*literal_codes[token[1]])
        elif kind == "rawdist":
            writer.code(*literal_codes[257])
            writer.code(*distance_codes[token[1]])
        else:
            raise SystemExit("bad token")
    writer.code(*literal_codes[256])


def fixed_block(writer, tokens, final):
    writer.bits(1 if final else 0, 1)
    writer.bits(1, 2)
    write_tokens(writer, tokens, canonical(fixed_literal_lengths()), canonical([5] * 32))


def stored_block(writer, data, final, complement=None):
    writer.bits(1 if final else 0, 1)
    writer.bits(0, 2)
    if writer.count:
        writer.bits(0, 8 - writer.count)
    writer.bits(len(data), 16)
    writer.bits((len(data) ^ 0xFFFF) if complement is None else complement, 16)
    for byte in data:
        writer.bits(byte, 8)


PLAIN_PRECODE_LENGTHS = [4] * 13 + [5] * 6


def dynamic_block(writer, literal_lengths, distance_lengths, tokens, final, precode_symbols=None, precode_lengths=None):
    writer.bits(1 if final else 0, 1)
    writer.bits(2, 2)
    writer.bits(len(literal_lengths) - 257, 5)
    writer.bits(len(distance_lengths) - 1, 5)
    writer.bits(19 - 4, 4)
    lengths = PLAIN_PRECODE_LENGTHS if precode_lengths is None else precode_lengths
    for symbol in PRECODE_ORDER:
        writer.bits(lengths[symbol], 3)
    codes = canonical(lengths)
    if precode_symbols is None:
        precode_symbols = [(length, 0, 0) for length in literal_lengths + distance_lengths]
    for symbol, extra, width in precode_symbols:
        writer.code(*codes[symbol])
        writer.bits(extra, width)
    if tokens is not None:
        write_tokens(writer, tokens, canonical(literal_lengths), canonical(distance_lengths))


def literals(data):
    return [("lit", byte) for byte in data]


def crafted_streams():
    streams = []

    writer = BitWriter()
    tokens = literals(b"abcdefgh")
    for length in range(3, 259):
        tokens.append(("match", length, 1 + (length * 7) % 8))
    fixed_block(writer, tokens, True)
    streams.append(("all_lengths", writer.finish()))

    writer = BitWriter()
    head = Random(100).bytes(300)
    stored_block(writer, head, False)
    stored_block(writer, bytes(32768 - 300), False)
    tokens = [("match", 258, 32768), ("match", 42, 32768)]
    for index in range(30):
        for distance in [DISTANCE_BASE[index], DISTANCE_BASE[index] + (1 << DISTANCE_EXTRA[index]) - 1]:
            tokens.append(("match", 3 + index, distance))
    fixed_block(writer, tokens, True)
    streams.append(("all_distances", writer.finish()))

    writer = BitWriter()
    stored_block(writer, b"", False)
    stored_block(writer, b"stored", False)
    fixed_block(writer, [], False)
    fixed_block(writer, literals(b"-fixed-"), False)
    stored_block(writer, b"", True)
    streams.append(("mixed_blocks", writer.finish()))

    literal_lengths = [0] * 257
    literal_lengths[65] = 1
    literal_lengths[256] = 2
    literal_lengths += [2]
    writer = BitWriter()
    dynamic_block(writer, literal_lengths, [1], literals(b"A") + [("match", 3, 1), ("match", 3, 1)], True)
    streams.append(("single_distance_code", writer.finish()))

    literal_lengths = [0] * 257
    literal_lengths[66] = 1
    literal_lengths[256] = 1
    writer = BitWriter()
    dynamic_block(writer, literal_lengths, [0], literals(b"BBBB"), True)
    streams.append(("no_distance_codes", writer.finish()))

    literal_lengths = [9] * 256 + [0] * 30
    for symbol in range(16):
        literal_lengths[symbol] = 15
    literal_lengths[256] = 12
    used = sum(2 ** (15 - length) for length in literal_lengths if length)
    fill = 257
    for length in range(1, 16):
        while used + 2 ** (15 - length) <= 2 ** 15 and fill < 286:
            literal_lengths[fill] = length
            used += 2 ** (15 - length)
            fill += 1
    if used != 2 ** 15:
        raise SystemExit("long code set is not complete")
    distance_lengths = [15, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]
    writer = BitWriter()
    tokens = literals(bytes(range(256)))
    for index in range(16):
        for length in range(3, 259):
            if literal_lengths[257 + (28 if length == 258 else length_symbol(length))]:
                tokens.append(("match", length, DISTANCE_BASE[index]))
                break
    for length in range(3, 259, 5):
        if literal_lengths[257 + (28 if length == 258 else length_symbol(length))]:
            tokens.append(("match", length, 200))
    dynamic_block(writer, literal_lengths, distance_lengths, tokens, True)
    streams.append(("long_codes", writer.finish()))

    plain_lengths = [8] * 144 + [9] * 112 + [7] * 24 + [8] * 4 + [7] * 2
    writer = BitWriter()
    symbols = [(8, 0, 0)] * 144 + [(9, 0, 0)] + [(16, 3, 2)] * 18 + [(16, 0, 2)] + [(7, 0, 0), (16, 3, 2), (16, 3, 2), (16, 3, 2), (16, 2, 2)] + [(8, 0, 0)] * 4 + [(7, 0, 0)] * 2
    symbols += [(4, 0, 0)] * 2 + [(5, 0, 0)] * 28
    dynamic_block(writer, plain_lengths, [4] * 2 + [5] * 28, literals(b"repeat codes") + [("match", 20, 6)], True, precode_symbols=symbols)
    streams.append(("length_repeats", writer.finish()))

    return streams


def crafted_invalid_streams():
    streams = []

    writer = BitWriter()
    fixed_block(writer, literals(b"abc") + [("match", 3, 4)], True)
    streams.append(("distance_beyond_start", writer.finish()))

    for symbol in [286, 287]:
        writer = BitWriter()
        fixed_block(writer, literals(b"abc") + [("rawlit", symbol)], True)
        streams.append(("length_symbol_%d" % symbol, writer.finish()))

    for symbol in [30, 31]:
        writer = BitWriter()
        fixed_block(writer, literals(b"abc") + [("rawdist", symbol)], True)
        streams.append(("distance_symbol_%d" % symbol, writer.finish()))

    literal_lengths = [0] * 257
    literal_lengths[66] = 1
    literal_lengths[256] = 2
    literal_lengths += [2]
    writer = BitWriter()
    dynamic_block(writer, literal_lengths, [0], literals(b"B") + [("rawlit", 257)], True)
    streams.append(("match_without_distance_codes", writer.finish()))

    writer = BitWriter()
    writer.bits(1, 1)
    writer.bits(3, 2)
    writer.bits(0, 13)
    streams.append(("reserved_block_type", writer.finish()))

    writer = BitWriter()
    stored_block(writer, b"stored", True, complement=0x1234)
    streams.append(("stored_complement", writer.finish()))

    literal_lengths = [0] * 257
    literal_lengths[65] = 1
    literal_lengths[66] = 1
    literal_lengths[256] = 1
    writer = BitWriter()
    dynamic_block(writer, literal_lengths, [1], None, True)
    writer.bits(0, 32)
    streams.append(("oversubscribed_literals", writer.finish()))

    literal_lengths = [0] * 257
    literal_lengths[65] = 2
    literal_lengths[256] = 2
    writer = BitWriter()
    dynamic_block(writer, literal_lengths, [1], None, True)
    writer.bits(0, 32)
    streams.append(("incomplete_literals", writer.finish()))

    literal_lengths = [0] * 257
    literal_lengths[65] = 1
    literal_lengths[256] = 1
    writer = BitWriter()
    dynamic_block(writer, literal_lengths, [2, 2], None, True)
    writer.bits(0, 32)
    streams.append(("incomplete_distances", writer.finish()))

    writer = BitWriter()
    dynamic_block(writer, literal_lengths, [1], None, True, precode_symbols=[(16, 0, 2)] + [(0, 0, 0)] * 257)
    writer.bits(0, 32)
    streams.append(("repeat_without_previous", writer.finish()))

    writer = BitWriter()
    symbols = [(1, 0, 0)] + [(18, 127, 7), (18, 127, 7)]
    dynamic_block(writer, literal_lengths, [1], None, True, precode_symbols=symbols)
    writer.bits(0, 32)
    streams.append(("repeat_past_end", writer.finish()))

    writer = BitWriter()
    writer.bits(1, 1)
    writer.bits(2, 2)
    writer.bits(30, 5)
    writer.bits(0, 5)
    writer.bits(15, 4)
    writer.bits(0, 64)
    streams.append(("too_many_literal_codes", writer.finish()))

    writer = BitWriter()
    writer.bits(1, 1)
    writer.bits(2, 2)
    writer.bits(0, 5)
    writer.bits(30, 5)
    writer.bits(15, 4)
    writer.bits(0, 64)
    streams.append(("too_many_distance_codes", writer.finish()))

    return streams


def raw_oracle(stream):
    worker = zlib.decompressobj(-15)
    try:
        out = worker.decompress(stream)
    except zlib.error:
        return None
    if not worker.eof:
        return None
    return out


def zlib_oracle(stream):
    worker = zlib.decompressobj(15)
    try:
        out = worker.decompress(stream)
    except zlib.error:
        return None
    if not worker.eof:
        return None
    return out


def rust_bytes(data):
    return "&[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def main():
    lines = []
    strategies = [zlib.Z_DEFAULT_STRATEGY, zlib.Z_FILTERED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE, zlib.Z_FIXED]
    seen = set()
    plains = plain_inputs()
    zlib_cases = []
    raw_cases = []
    run_cases = []
    for index, data in enumerate(plains):
        streams = []
        for level in (0, 1, 2, 4, 6, 9):
            streams.append(compress(data, level, zlib.Z_DEFAULT_STRATEGY, 15))
        for strategy in strategies[1:]:
            streams.append(compress(data, 6, strategy, 15))
        streams.append(compress(data, 9, zlib.Z_DEFAULT_STRATEGY, 9, 1))
        streams.append(flushed(data, 15, zlib.Z_SYNC_FLUSH))
        streams.append(flushed(data, 15, zlib.Z_FULL_FLUSH))
        for stream in streams:
            if stream not in seen:
                seen.add(stream)
                if zlib_oracle(stream) != data:
                    raise SystemExit("zlib oracle disagrees with itself")
                zlib_cases.append((stream, index))
        for level, strategy in [(1, zlib.Z_DEFAULT_STRATEGY), (9, zlib.Z_DEFAULT_STRATEGY), (6, zlib.Z_FIXED)]:
            stream = compress(data, level, strategy, -15)
            if stream not in seen:
                seen.add(stream)
                if raw_oracle(stream) != data:
                    raise SystemExit("zlib oracle disagrees with itself")
                raw_cases.append((stream, index))
    for name, stream in crafted_streams():
        out = raw_oracle(stream)
        if out is None:
            raise SystemExit("oracle rejects crafted stream " + name)
        if len(out) > 8000:
            run_cases.append((False, stream, out))
        else:
            plains.append(out)
            raw_cases.append((stream, len(plains) - 1))
    for fill, count in [(0, 1000000), (0x55, 70000)]:
        head = Random(count).bytes(100)
        data = head + bytes([fill]) * count + Random(count + 1).bytes(50) + head
        for level in (1, 9):
            stream = compress(data, level, zlib.Z_DEFAULT_STRATEGY, 15)
            if zlib_oracle(stream) != data:
                raise SystemExit("zlib oracle disagrees with itself")
            run_cases.append((True, stream, data))

    lines.append("pub const PLAINS: &[&[u8]] = &[")
    for data in plains:
        lines.append("    %s," % rust_bytes(data))
    lines.append("];")
    lines.append("")
    lines.append("pub const ZLIB_CASES: &[(&[u8], usize)] = &[")
    for stream, index in zlib_cases:
        lines.append("    (%s, %d)," % (rust_bytes(stream), index))
    lines.append("];")
    lines.append("")
    lines.append("pub const RAW_CASES: &[(&[u8], usize)] = &[")
    for stream, index in raw_cases:
        lines.append("    (%s, %d)," % (rust_bytes(stream), index))
    lines.append("];")
    lines.append("")
    lines.append("pub const RUN_CASES: &[(bool, &[u8], &[u8], u8, usize, &[u8])] = &[")
    for wrapped, stream, data in run_cases:
        start, count = longest_run(data)
        lines.append("    (%s, %s, %s, 0x%02x, %d, %s)," % ("true" if wrapped else "false", rust_bytes(stream), rust_bytes(data[:start]), data[start], count, rust_bytes(data[start + count:])))
    lines.append("];")
    lines.append("")

    invalid_raw = []
    for name, stream in crafted_invalid_streams():
        if raw_oracle(stream) is not None:
            raise SystemExit("oracle accepts crafted invalid stream " + name)
        invalid_raw.append(stream)
    lines.append("pub const INVALID_RAW_CASES: &[&[u8]] = &[")
    for stream in invalid_raw:
        lines.append("    %s," % rust_bytes(stream))
    lines.append("];")
    lines.append("")

    random = Random(4242)
    mutated = []
    seeds = [case for case in zlib_cases if 20 <= len(case[0]) <= 150]
    accepted = 0
    for index in range(500):
        stream, _ = seeds[random.below(len(seeds))]
        changed = bytearray(stream)
        flips = 1 + random.below(2)
        for _ in range(flips):
            position = random.below(len(changed))
            changed[position] ^= 1 << random.below(8)
        changed = bytes(changed)
        if changed in seen:
            continue
        seen.add(changed)
        out = zlib_oracle(changed)
        if out is not None:
            accepted += 1
        mutated.append((changed, out))
    header_cases = []
    base = compress(b"header cases", 6, zlib.Z_DEFAULT_STRATEGY, 15)
    for first in range(256):
        check = 31 - ((first << 8) % 31)
        for second in [base[1], check % 31, 0x20 | ((31 - (((first << 8) | 0x20) % 31)) % 31)]:
            changed = bytes([first, second]) + base[2:]
            if changed in seen:
                continue
            seen.add(changed)
            header_cases.append((changed, zlib_oracle(changed)))
    preset = zlib.compressobj(6, zlib.DEFLATED, 15, 8, zlib.Z_DEFAULT_STRATEGY, b"preset dictionary")
    preset_stream = preset.compress(b"preset dictionary user") + preset.flush()
    header_cases.append((preset_stream, zlib_oracle(preset_stream)))
    lines.append("pub const MUTATED_CASES: &[(&[u8], bool, &[u8])] = &[")
    for stream, out in mutated + header_cases:
        if out is None:
            lines.append("    (%s, false, &[])," % rust_bytes(stream))
        else:
            lines.append("    (%s, true, %s)," % (rust_bytes(stream), rust_bytes(out)))
    lines.append("];")
    lines.append("")

    adler_cases = []
    for length in [0, 1, 2, 5551, 5552, 5553, 11104, 70000]:
        adler_cases.append((length, 0xFF, zlib.adler32(bytes([0xFF]) * length)))
    lines.append("pub const ADLER_RUN_CASES: &[(usize, u8, u32)] = &[")
    for length, fill, value in adler_cases:
        lines.append("    (%d, 0x%02x, 0x%08x)," % (length, fill, value))
    lines.append("];")

    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    header_accepted = sum(1 for _, out in header_cases if out is not None)
    print("zlib", len(zlib_cases), "raw", len(raw_cases), "runs", len(run_cases), "mutated", len(mutated), "accepted", accepted, "headers", len(header_cases), "accepted", header_accepted)


main()
