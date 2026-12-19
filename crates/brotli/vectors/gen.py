import ctypes
import ctypes.util
import hashlib
import os
import re
import tempfile
import urllib.request
import zlib

MASK = (1 << 64) - 1
HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE_DIRECTORY = os.path.join(HERE, "..", "src")
SOURCE_URL = "https://raw.githubusercontent.com/google/brotli/v1.1.0/c/common/"
SOURCE_HASHES = {
    "dictionary.bin": "20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70",
    "dictionary.c": "03e47c2060c511144045e1cedc0174a8ae076941aaa8060ac3a65bcb33ab392b",
    "transform.c": "9f91d725dd2e6cbfd886ece385bed079edd2288a610031384f985dba38839486",
    "transform.h": "3a28f38539e661f22b8f7cd6478b76f1916903caa5b6ae708577c62ef3559122",
    "context.c": "ecad01b8542ea42f0f58408cd73ceb2aa24feb814ba2f8c2ace6bb173a8179be",
    "constants.c": "d3bc1f0582e0f9f4f506518b3d1696510669cd6695b036eb72f4c53d6fb3f7fd",
}
DICTIONARY_CRC32_FROM_RFC_7932 = 0x5136CB04
DICTIONARY_LENGTH = 122784
DICTIONARY_LONG_WORD_LENGTH = 11
ORACLE_LIBRARY_VERSION = 0x1002001
ORACLE_OUTPUT_CAPACITY = 1 << 23

DECODER_ERROR = 0
DECODER_SUCCESS = 1
DECODER_NEEDS_MORE_INPUT = 2
DECODER_NEEDS_MORE_OUTPUT = 3
ENCODER_PROCESS = 0
ENCODER_FLUSH = 1
ENCODER_FINISH = 2
ENCODER_EMIT_METADATA = 3
ENCODER_PARAM_MODE = 0
ENCODER_PARAM_QUALITY = 1
ENCODER_PARAM_LGWIN = 2
MODE_GENERIC = 0
MODE_TEXT = 1
MODE_FONT = 2

CODE_LENGTH_ORDER = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15]
CODE_LENGTH_VALUE_BITS = {0: (0, 2), 4: (1, 2), 3: (2, 2), 2: (3, 3), 1: (7, 4), 5: (15, 4)}
INSERT_EXTRA = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24]
COPY_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24]
INSERT_CELL_BASE = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16]
COPY_CELL_BASE = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16]


def fetch(name):
    cache = os.environ.get("BROTLI_SOURCE_CACHE", os.path.join(tempfile.gettempdir(), "sidewinder-brotli-v1.1.0"))
    os.makedirs(cache, exist_ok=True)
    path = os.path.join(cache, name)
    if not os.path.exists(path):
        with urllib.request.urlopen(SOURCE_URL + name, timeout=60) as response:
            data = response.read()
        with open(path, "wb") as handle:
            handle.write(data)
    with open(path, "rb") as handle:
        data = handle.read()
    if hashlib.sha256(data).hexdigest() != SOURCE_HASHES[name]:
        raise SystemExit("sha256 mismatch for " + name + " at " + path)
    return data


def strip_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def braces_after(text, marker):
    start = text.index(marker)
    opening = text.index("{", start)
    closing = text.index("}", opening)
    return text[opening + 1:closing]


def numbers(text):
    return [int(token, 0) for token in re.findall(r"0[xX][0-9a-fA-F]+|\d+", text)]


def parse_c_string(text):
    out = bytearray()
    for literal in re.findall(r'"((?:[^"\\]|\\.)*)"', text):
        index = 0
        while index < len(literal):
            char = literal[index]
            if char != "\\":
                out.append(ord(char))
                index += 1
                continue
            index += 1
            escape = literal[index]
            if escape == "x":
                end = index + 1
                while end < len(literal) and literal[end] in "0123456789abcdefABCDEF":
                    end += 1
                out.append(int(literal[index + 1:end], 16))
                index = end
            elif escape in "01234567":
                end = index
                while end < len(literal) and end < index + 3 and literal[end] in "01234567":
                    end += 1
                out.append(int(literal[index:end], 8))
                index = end
            else:
                out.append({"n": 10, "t": 9, '"': 34, "'": 39, "\\": 92}[escape])
                index += 1
    return bytes(out)


def parse_transforms():
    header = strip_comments(fetch("transform.h").decode())
    kinds = {name: int(value) for name, value in re.findall(r"(BROTLI_TRANSFORM_[A-Z0-9_]+) = (\d+)", header)}
    source = fetch("transform.c").decode()
    start = source.index("kPrefixSuffix[217] =")
    end = source.index(";", start)
    prefix_suffix = parse_c_string(strip_comments(source[start:end])) + b"\0"
    if len(prefix_suffix) != 217:
        raise SystemExit("unexpected prefix and suffix data length")
    stripped = strip_comments(source)
    offsets = numbers(braces_after(stripped, "kPrefixSuffixMap[50]"))
    if len(offsets) != 50:
        raise SystemExit("unexpected prefix and suffix map length")
    body = braces_after(stripped, "kTransformsData[]")
    tokens = [token.strip() for token in body.split(",") if token.strip()]
    if len(tokens) != 363:
        raise SystemExit("unexpected transform count")
    triples = []
    for token in tokens:
        triples.append(kinds[token] if token in kinds else int(token))
    for index in range(121):
        if triples[index * 3 + 1] >= kinds["BROTLI_TRANSFORM_SHIFT_FIRST"]:
            raise SystemExit("shift transforms are not part of RFC 7932")
    longest = max(prefix_suffix[offset] for offset in offsets)
    if 24 + 2 * longest > 64:
        raise SystemExit("transformed words do not fit the decoder scratch buffer")
    return kinds, prefix_suffix, offsets, triples


def parse_context_lookup():
    table = numbers(braces_after(strip_comments(fetch("context.c").decode()), "_kBrotliContextLookupTable[2048]"))
    if len(table) != 2048:
        raise SystemExit("unexpected context lookup length")
    return table


def parse_block_length_ranges():
    source = strip_comments(fetch("constants.c").decode())
    start = source.index("_kBrotliPrefixCodeRanges")
    values = numbers(source[source.index("=", start):source.index(";", start)])
    if len(values) != 52:
        raise SystemExit("unexpected block length range count")
    return values[0::2], values[1::2]


def parse_dictionary_layout():
    source = fetch("dictionary.c").decode()
    start = source.index("/* size_bits_by_length */")
    size_bits = numbers(braces_after(source[start:], "/* size_bits_by_length */"))
    start = source.index("/* offsets_by_length */")
    offsets = numbers(braces_after(source[start:], "/* offsets_by_length */"))
    if len(size_bits) != 32 or len(offsets) != 32:
        raise SystemExit("unexpected dictionary layout")
    total = 0
    for length in range(32):
        if offsets[length] != total:
            raise SystemExit("dictionary offsets are inconsistent")
        if size_bits[length]:
            total += length << size_bits[length]
    if total != DICTIONARY_LENGTH:
        raise SystemExit("dictionary layout does not cover the dictionary")
    return size_bits[:25], offsets[:25]


class DictionaryStruct(ctypes.Structure):
    _fields_ = [
        ("size_bits_by_length", ctypes.c_uint8 * 32),
        ("offsets_by_length", ctypes.c_uint32 * 32),
        ("data_size", ctypes.c_size_t),
        ("data", ctypes.POINTER(ctypes.c_uint8)),
    ]


class Oracle:
    def __init__(self):
        names = {}
        for name in ("brotlicommon", "brotlidec", "brotlienc"):
            path = ctypes.util.find_library(name)
            if path is None:
                raise SystemExit("lib" + name + " is required as the oracle")
            names[name] = ctypes.CDLL(path)
        self.common = names["brotlicommon"]
        self.decoder = names["brotlidec"]
        self.encoder = names["brotlienc"]
        size = ctypes.c_size_t
        pointer = ctypes.c_void_p
        self.decoder.BrotliDecoderVersion.restype = ctypes.c_uint32
        if self.decoder.BrotliDecoderVersion() != ORACLE_LIBRARY_VERSION:
            raise SystemExit("vectors were generated with libbrotli 1.2.1")
        self.decoder.BrotliDecoderCreateInstance.restype = pointer
        self.decoder.BrotliDecoderCreateInstance.argtypes = [pointer, pointer, pointer]
        self.decoder.BrotliDecoderDestroyInstance.argtypes = [pointer]
        self.decoder.BrotliDecoderDecompressStream.restype = ctypes.c_int
        self.decoder.BrotliDecoderDecompressStream.argtypes = [
            pointer, ctypes.POINTER(size), ctypes.POINTER(pointer), ctypes.POINTER(size), ctypes.POINTER(pointer), pointer,
        ]
        self.encoder.BrotliEncoderCreateInstance.restype = pointer
        self.encoder.BrotliEncoderCreateInstance.argtypes = [pointer, pointer, pointer]
        self.encoder.BrotliEncoderDestroyInstance.argtypes = [pointer]
        self.encoder.BrotliEncoderSetParameter.argtypes = [pointer, ctypes.c_int, ctypes.c_uint32]
        self.encoder.BrotliEncoderCompressStream.restype = ctypes.c_int
        self.encoder.BrotliEncoderCompressStream.argtypes = [
            pointer, ctypes.c_int, ctypes.POINTER(size), ctypes.POINTER(pointer), ctypes.POINTER(size), ctypes.POINTER(pointer), pointer,
        ]
        self.common.BrotliGetDictionary.restype = ctypes.POINTER(DictionaryStruct)
        self.output = ctypes.create_string_buffer(ORACLE_OUTPUT_CAPACITY)

    def dictionary(self):
        record = self.common.BrotliGetDictionary().contents
        return bytes(record.data[0:record.data_size]), list(record.size_bits_by_length), list(record.offsets_by_length)

    def decode(self, stream):
        state = self.decoder.BrotliDecoderCreateInstance(None, None, None)
        source = ctypes.create_string_buffer(stream, max(1, len(stream)))
        available_in = ctypes.c_size_t(len(stream))
        next_in = ctypes.c_void_p(ctypes.addressof(source))
        available_out = ctypes.c_size_t(ORACLE_OUTPUT_CAPACITY)
        next_out = ctypes.c_void_p(ctypes.addressof(self.output))
        result = self.decoder.BrotliDecoderDecompressStream(
            state, ctypes.byref(available_in), ctypes.byref(next_in), ctypes.byref(available_out), ctypes.byref(next_out), None,
        )
        self.decoder.BrotliDecoderDestroyInstance(state)
        if result == DECODER_NEEDS_MORE_OUTPUT:
            return "large"
        if result != DECODER_SUCCESS:
            return None
        produced = ORACLE_OUTPUT_CAPACITY - available_out.value
        return self.output.raw[:produced], len(stream) - available_in.value

    def encode(self, chunks, quality, window_bits, mode, operation=ENCODER_FLUSH, metadata=None):
        state = self.encoder.BrotliEncoderCreateInstance(None, None, None)
        self.encoder.BrotliEncoderSetParameter(state, ENCODER_PARAM_MODE, mode)
        self.encoder.BrotliEncoderSetParameter(state, ENCODER_PARAM_QUALITY, quality)
        self.encoder.BrotliEncoderSetParameter(state, ENCODER_PARAM_LGWIN, window_bits)
        out = bytearray()
        steps = []
        for index, chunk in enumerate(chunks):
            steps.append((chunk, operation))
            if metadata is not None and index == 0:
                steps.append((metadata, ENCODER_EMIT_METADATA))
        steps.append((b"", ENCODER_FINISH))
        for chunk, step_operation in steps:
            source = ctypes.create_string_buffer(chunk, max(1, len(chunk)))
            available_in = ctypes.c_size_t(len(chunk))
            next_in = ctypes.c_void_p(ctypes.addressof(source))
            while True:
                available_out = ctypes.c_size_t(ORACLE_OUTPUT_CAPACITY)
                next_out = ctypes.c_void_p(ctypes.addressof(self.output))
                if not self.encoder.BrotliEncoderCompressStream(
                    state, step_operation, ctypes.byref(available_in), ctypes.byref(next_in), ctypes.byref(available_out), ctypes.byref(next_out), None,
                ):
                    raise SystemExit("encoder failed")
                produced = ORACLE_OUTPUT_CAPACITY - available_out.value
                out += self.output.raw[:produced]
                if available_in.value == 0 and produced < ORACLE_OUTPUT_CAPACITY:
                    break
        self.encoder.BrotliEncoderDestroyInstance(state)
        return bytes(out)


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

    def pick(self, items):
        return items[self.below(len(items))]

    def bytes(self, length, alphabet=256):
        return bytes(self.below(alphabet) for _ in range(length))

    def shuffled(self, items):
        items = list(items)
        for index in range(len(items) - 1, 0, -1):
            other = self.below(index + 1)
            items[index], items[other] = items[other], items[index]
        return items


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

    def align(self):
        if self.count:
            self.bits(0, 8 - self.count)

    def finish(self):
        self.align()
        return bytes(self.out)


def write_window_bits(writer, window_bits):
    if window_bits == 16:
        writer.bits(0, 1)
    elif window_bits == 17:
        writer.bits(1, 7)
    elif window_bits >= 18:
        writer.bits(1, 1)
        writer.bits(window_bits - 17, 3)
    else:
        writer.bits(1, 4)
        writer.bits(window_bits - 8, 3)


def write_small_count(writer, count):
    value = count - 1
    if value == 0:
        writer.bits(0, 1)
        return
    writer.bits(1, 1)
    width = value.bit_length() - 1
    writer.bits(width, 3)
    writer.bits(value - (1 << width), width)


def write_simple_code(writer, symbols, alphabet_size, tree_select):
    writer.bits(1, 2)
    writer.bits(len(symbols) - 1, 2)
    width = (alphabet_size - 1).bit_length()
    for symbol in symbols:
        writer.bits(symbol, width)
    if len(symbols) == 4:
        writer.bits(tree_select, 1)


def write_complex_code(writer, lengths):
    writer.bits(0, 2)
    for symbol in CODE_LENGTH_ORDER:
        writer.bits(*CODE_LENGTH_VALUE_BITS[4 if symbol < 16 else 0])
    space = 1 << 15
    for length in lengths:
        if space == 0:
            if length:
                raise SystemExit("code lengths are oversubscribed")
            continue
        writer.code(length, 4)
        if length:
            space -= 1 << (15 - length)
    if space != 0:
        raise SystemExit("code lengths are incomplete")


def write_uniform_code(writer, length, skipped):
    writer.bits(skipped, 2)
    for symbol in CODE_LENGTH_ORDER[skipped:]:
        writer.bits(*CODE_LENGTH_VALUE_BITS[length if symbol == length else 0])


def random_complete_lengths(random, count, longest):
    depths = [0]
    while len(depths) < count:
        candidates = [index for index, depth in enumerate(depths) if depth < longest]
        index = random.pick(candidates)
        depth = depths.pop(index)
        depths += [depth + 1, depth + 1]
    return random.shuffled(depths)


def write_random_code(writer, random, alphabet_size, candidates, longest=9):
    style = random.below(8)
    if style < 2 or len(candidates) < 5:
        count = min(len(candidates), 1 + random.below(4))
        write_simple_code(writer, random.shuffled(candidates)[:count], alphabet_size, random.below(2))
        return
    if style == 2:
        for length in (5, 4, 3, 2):
            if (1 << length) <= alphabet_size and all(symbol in candidates for symbol in range(1 << length)):
                write_uniform_code(writer, length, random.pick([0, 2, 3]) if length >= 4 else random.pick([0, 2]) if length == 3 else 0)
                return
    count = min(len(candidates), 5 + random.below(28))
    chosen = sorted(random.shuffled(candidates)[:count])
    depths = random_complete_lengths(random, count, longest)
    lengths = [0] * (chosen[-1] + 1)
    for symbol, depth in zip(chosen, depths):
        lengths[symbol] = depth
    write_complex_code(writer, lengths)


def write_block_switch(writer, random, type_count):
    write_small_count(writer, type_count)
    if type_count < 2:
        return
    write_random_code(writer, random, type_count + 2, list(range(type_count + 2)), 7)
    write_random_code(writer, random, 26, list(range(8)), 5)
    writer.bits(random.below(4), 2)


def write_context_map(writer, random, size, tree_count):
    write_small_count(writer, tree_count)
    if tree_count < 2:
        return
    run_length_codes = random.pick([0, 0, 1, 3, 5])
    writer.bits(1 if run_length_codes else 0, 1)
    if run_length_codes:
        writer.bits(run_length_codes - 1, 4)
    alphabet_size = tree_count + run_length_codes
    depths = random_complete_lengths(random, alphabet_size, 8)
    write_complex_code(writer, depths)
    codes = canonical(depths)
    filled = 0
    while filled < size:
        choice = random.below(alphabet_size)
        if 1 <= choice <= run_length_codes:
            run = (1 << choice) + random.below(1 << choice)
            if run > size - filled:
                continue
            writer.code(*codes[choice])
            writer.bits(run - (1 << choice), choice)
            filled += run
        else:
            writer.code(*codes[choice])
            filled += 1
    writer.bits(random.below(2), 1)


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


def write_meta_block_length(writer, length):
    value = length - 1
    nibbles = max(4, (value.bit_length() + 3) // 4)
    writer.bits(nibbles - 4, 2)
    writer.bits(value, nibbles * 4)


def crafted_stream(seed):
    random = Random(seed)
    writer = BitWriter()
    write_window_bits(writer, random.pick([10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 22, 24]))
    if random.below(4) == 0:
        writer.bits(0, 1)
        writer.bits(3, 2)
        writer.bits(0, 1)
        skip = random.pick([0, 1, 5, 300])
        size_bytes = 0 if skip == 0 else ((skip - 1).bit_length() + 7) // 8 or 1
        writer.bits(size_bytes, 2)
        if skip:
            writer.bits(skip - 1, 8 * size_bytes)
        writer.align()
        writer.out += random.bytes(skip)
    if random.below(2) == 0:
        raw = random.bytes(1 + random.below(60), random.pick([4, 256]))
        writer.bits(0, 1)
        write_meta_block_length(writer, len(raw))
        writer.bits(1, 1)
        writer.align()
        writer.out += raw
    length = 1 + random.below(random.pick([4, 40, 400]))
    literal_only = random.below(3) == 0
    writer.bits(1, 1)
    writer.bits(0, 1)
    write_meta_block_length(writer, length)
    literal_types = random.pick([1, 1, 2, 3, 6])
    command_types = random.pick([1, 1, 1, 2, 3])
    distance_types = random.pick([1, 1, 2, 5])
    write_block_switch(writer, random, literal_types)
    write_block_switch(writer, random, command_types)
    write_block_switch(writer, random, distance_types)
    postfix_bits = random.pick([0, 0, 1, 2, 3])
    direct = random.pick([0, 0, 1, 4, 15])
    writer.bits(postfix_bits, 2)
    writer.bits(direct, 4)
    for _ in range(literal_types):
        writer.bits(random.below(4), 2)
    literal_trees = random.pick([1, 2, 3, 5, 9])
    distance_trees = random.pick([1, 1, 2, 4])
    write_context_map(writer, random, 64 * literal_types, literal_trees)
    write_context_map(writer, random, 4 * distance_types, distance_trees)
    for _ in range(literal_trees):
        write_random_code(writer, random, 256, list(range(256)))
    insert_code = 0
    for code in range(24):
        base = sum(1 << extra for extra in INSERT_EXTRA[:code])
        if base <= length:
            insert_code = code
    for _ in range(command_types):
        if literal_only:
            cell = 2 if insert_code < 8 else 4 if insert_code < 16 else 7
            symbol = (cell << 6) | ((insert_code & 7) << 3) | random.below(8)
            write_simple_code(writer, [symbol], 704, 0)
        else:
            candidates = []
            for cell in range(6):
                for insert in range(random.pick([3, 6, 8])):
                    for copy in range(8):
                        candidates.append((cell << 6) | (insert << 3) | copy)
            write_random_code(writer, random, 704, candidates)
    distance_alphabet = 16 + (direct << postfix_bits) + (48 << postfix_bits)
    near = list(range(16 + (direct << postfix_bits) + (random.pick([2, 6, 12]) << postfix_bits)))
    for _ in range(distance_trees):
        write_random_code(writer, random, distance_alphabet, near)
    if literal_only and command_types == 1:
        base = sum(1 << extra for extra in INSERT_EXTRA[:insert_code])
        writer.bits(length - base, INSERT_EXTRA[insert_code])
    for _ in range(random.below(1 + length // 3)):
        writer.bits(random.below(256), 8)
    writer.align()
    return bytes(writer.out) + bytes(4 * length + 64)


def dictionary_stream(word_length, word_index, transform, size_bits, output_length):
    writer = BitWriter()
    write_window_bits(writer, 16)
    writer.bits(1, 1)
    writer.bits(0, 1)
    write_meta_block_length(writer, output_length)
    writer.bits(0, 3)
    writer.bits(0, 6)
    writer.bits(0, 2)
    writer.bits(0, 2)
    write_simple_code(writer, [0], 256, 0)
    copy_extra = 0
    copy_width = 0
    if word_length < 10:
        copy_code = word_length - 2
    elif word_length < 14:
        copy_code = 8 + (word_length - 10) // 2
        copy_extra = (word_length - 10) % 2
        copy_width = 1
    elif word_length < 22:
        copy_code = 10 + (word_length - 14) // 4
        copy_extra = (word_length - 14) % 4
        copy_width = 2
    else:
        copy_code = 12
        copy_extra = word_length - 22
        copy_width = 3
    cell = 2 if copy_code < 8 else 3
    write_simple_code(writer, [(cell << 6) | (copy_code & 7)], 704, 0)
    distance = 1 + word_index + (transform << size_bits)
    chosen = None
    for high in range(48):
        width = 1 + (high >> 1)
        offset = ((2 + (high & 1)) << width) - 4
        if offset + 1 <= distance <= offset + (1 << width):
            chosen = (high, width, distance - offset - 1)
    if chosen is None:
        raise SystemExit("distance has no code")
    write_simple_code(writer, [16 + chosen[0]], 64, 0)
    writer.bits(copy_extra, copy_width)
    writer.bits(chosen[2], chosen[1])
    return writer.finish()


def code_with_extra(extras, first, value):
    base = first
    for code, extra in enumerate(extras):
        if value < base + (1 << extra):
            return code, value - base, extra
        base += 1 << extra
    raise SystemExit("value has no code")


def run_stream(byte, insert_length, copy_length, output_length):
    writer = BitWriter()
    write_window_bits(writer, 22)
    writer.bits(1, 1)
    writer.bits(0, 1)
    write_meta_block_length(writer, output_length)
    writer.bits(0, 3)
    writer.bits(0, 6)
    writer.bits(0, 2)
    writer.bits(0, 2)
    write_simple_code(writer, [byte], 256, 0)
    insert_code, insert_extra, insert_width = code_with_extra(INSERT_EXTRA, 0, insert_length)
    copy_code, copy_extra, copy_width = code_with_extra(COPY_EXTRA, 2, copy_length)
    cell = None
    for candidate in range(2, 11):
        if INSERT_CELL_BASE[candidate] == (insert_code & 24) and COPY_CELL_BASE[candidate] == (copy_code & 24):
            cell = candidate
    write_simple_code(writer, [(cell << 6) | ((insert_code & 7) << 3) | (copy_code & 7)], 704, 0)
    write_simple_code(writer, [16], 64, 0)
    writer.bits(insert_extra, insert_width)
    writer.bits(copy_extra, copy_width)
    if output_length > insert_length:
        writer.bits(0, 1)
    return writer.finish()


def text_from_dictionary(random, dictionary, size_bits, offsets, length):
    out = bytearray()
    while len(out) < length:
        word_length = 4 + random.below(12)
        index = random.below(1 << size_bits[word_length])
        start = offsets[word_length] + index * word_length
        word = dictionary[start:start + word_length]
        style = random.below(6)
        if style == 0 and 97 <= word[0] <= 122:
            word = bytes([word[0] ^ 32]) + word[1:]
        elif style == 1:
            word = word.upper()
        elif style == 2:
            word = word[:-1 - random.below(2)]
        out += word
        out += random.pick([b" ", b" ", b" ", b", ", b". ", b" the ", b" of ", b"\n", b"=\"", b"ing ", b"ed ", b"s "])
    return bytes(out[:length])


def repeats(random, length):
    out = bytearray(random.bytes(64))
    while len(out) < length:
        if random.below(4) == 0:
            out += random.bytes(1 + random.below(12))
        else:
            distance = 1 + random.below(min(len(out), 3000))
            count = 2 + random.below(200)
            start = len(out) - distance
            for i in range(count):
                out.append(out[start + i])
    return bytes(out[:length])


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


def rust_bytes(data):
    return "&[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def rust_array(name, kind, values, per_line=16):
    lines = ["pub static %s: [%s; %d] = [" % (name, kind, len(values))]
    for start in range(0, len(values), per_line):
        lines.append("    " + ", ".join(str(value) for value in values[start:start + per_line]) + ",")
    lines.append("];")
    return lines


def emit_tables(oracle):
    dictionary = fetch("dictionary.bin")
    if len(dictionary) != DICTIONARY_LENGTH or zlib.crc32(dictionary) != DICTIONARY_CRC32_FROM_RFC_7932:
        raise SystemExit("dictionary does not match RFC 7932 appendix A")
    size_bits, offsets = parse_dictionary_layout()
    library_dictionary, library_size_bits, library_offsets = oracle.dictionary()
    if library_dictionary != dictionary or library_size_bits[:25] != size_bits or library_offsets[:25] != offsets:
        raise SystemExit("installed libbrotlicommon disagrees with the pinned dictionary")
    kinds, prefix_suffix, prefix_suffix_offsets, transforms = parse_transforms()
    context_lookup = parse_context_lookup()
    block_length_base, block_length_extra = parse_block_length_ranges()

    split = offsets[DICTIONARY_LONG_WORD_LENGTH]
    lines = rust_array("DICTIONARY_SHORT_WORDS", "u8", list(dictionary[:split]), 32)
    lines.append("")
    lines += rust_array("DICTIONARY_LONG_WORDS", "u8", list(dictionary[split:]), 32)
    with open(os.path.join(SOURCE_DIRECTORY, "dictionary.rs"), "w") as handle:
        handle.write("\n".join(lines) + "\n")

    lines = []
    lines += rust_array("CONTEXT_LOOKUP", "u8", context_lookup, 32)
    lines.append("")
    lines += rust_array("TRANSFORMS", "u8", transforms, 30)
    lines.append("")
    lines += rust_array("PREFIX_SUFFIX", "u8", list(prefix_suffix), 32)
    lines.append("")
    lines += rust_array("PREFIX_SUFFIX_OFFSETS", "u16", prefix_suffix_offsets)
    lines.append("")
    lines += rust_array("BLOCK_LENGTH_BASE", "u32", block_length_base)
    lines.append("")
    lines += rust_array("BLOCK_LENGTH_EXTRA", "u8", block_length_extra, 26)
    lines.append("")
    lines += rust_array("DICTIONARY_SIZE_BITS", "u8", size_bits, 25)
    lines.append("")
    lines += rust_array("DICTIONARY_OFFSETS", "u32", offsets, 8)
    lines.append("")
    lines.append("pub const DICTIONARY_LONG_WORD_LENGTH: usize = %d;" % DICTIONARY_LONG_WORD_LENGTH)
    lines.append("pub const DICTIONARY_LONG_WORDS_START: usize = %d;" % offsets[DICTIONARY_LONG_WORD_LENGTH])
    lines.append("pub const TRANSFORM_COUNT: usize = %d;" % (len(transforms) // 3))
    for name in ("OMIT_LAST_9", "UPPERCASE_FIRST", "UPPERCASE_ALL", "OMIT_FIRST_1", "OMIT_FIRST_9"):
        lines.append("pub const TRANSFORM_%s: u8 = %d;" % (name, kinds["BROTLI_TRANSFORM_" + name]))
    with open(os.path.join(SOURCE_DIRECTORY, "tables.rs"), "w") as handle:
        handle.write("\n".join(lines) + "\n")
    return dictionary, size_bits, offsets, len(transforms) // 3


def emit_vectors(oracle, dictionary, size_bits, offsets, transform_count):
    random = Random(7932)
    plains = [b"", b"a", b"ab", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", bytes(range(256))]
    plains.append(text_from_dictionary(random, dictionary, size_bits, offsets, 400))
    plains.append(text_from_dictionary(random, dictionary, size_bits, offsets, 2000))
    plains.append(repeats(random, 700))
    plains.append(repeats(random, 3000))
    plains.append(random.bytes(800, 4))
    plains.append(random.bytes(300))
    plains.append(bytes((random.below(40) + 190) & 0xFF for _ in range(800)) + text_from_dictionary(random, dictionary, size_bits, offsets, 400))
    seen = set()
    cases = []

    def add(stream, index):
        if stream in seen:
            return
        seen.add(stream)
        decoded = oracle.decode(stream)
        if decoded is None or decoded == "large" or decoded[0] != plains[index] or decoded[1] != len(stream):
            raise SystemExit("oracle does not round trip")
        cases.append((stream, index))

    for index, data in enumerate(plains):
        for quality in range(12):
            add(oracle.encode([data], quality, 22, MODE_GENERIC, ENCODER_PROCESS), index)
        for quality in (1, 5, 9, 11):
            add(oracle.encode([data], quality, 10, MODE_GENERIC, ENCODER_PROCESS), index)
            add(oracle.encode([data], quality, 24, MODE_TEXT, ENCODER_PROCESS), index)
            add(oracle.encode([data], quality, 16, MODE_FONT, ENCODER_PROCESS), index)
        if len(data) >= 400:
            step = len(data) // 5 + 1
            chunks = [data[start:start + step] for start in range(0, len(data), step)]
            for quality in (0, 2, 6, 11):
                add(oracle.encode(chunks, quality, 18, MODE_GENERIC, ENCODER_FLUSH), index)
            add(oracle.encode(chunks, 5, 17, MODE_GENERIC, ENCODER_FLUSH, metadata=random.bytes(11)), index)

    run_cases = []
    for fill, count, window_bits in [(0, 3000000, 24), (0x41, 300000, 16), (0x7F, 70000, 10)]:
        head = random.bytes(200)
        data = head + bytes([fill]) * count + random.bytes(40) + head + head[:100]
        for quality in (1, 6, 11):
            stream = oracle.encode([data], quality, window_bits, MODE_GENERIC, ENCODER_PROCESS)
            decoded = oracle.decode(stream)
            if decoded is None or decoded == "large" or decoded[0] != data or decoded[1] != len(stream):
                raise SystemExit("oracle does not round trip")
            run_cases.append((stream, data))

    for byte, insert_length, copy_length in [(0x61, 2114, 2), (0x62, 6209, 2), (0x63, 6333, 2), (0x64, 122594, 2), (0x65, 1100000, 2), (0x66, 1, 1500), (0x67, 5, 2117), (0x68, 3, 70000)]:
        total = insert_length + copy_length
        stream = run_stream(byte, insert_length, copy_length, total)
        decoded = oracle.decode(stream)
        if decoded is None or decoded == "large" or decoded[1] != len(stream) or decoded[0] != bytes([byte]) * total:
            raise SystemExit("oracle rejects a crafted run")
        run_cases.append((stream, decoded[0]))
        stream = run_stream(byte, insert_length, copy_length, insert_length)
        decoded = oracle.decode(stream)
        if decoded is None or decoded == "large" or decoded[1] != len(stream) or decoded[0] != bytes([byte]) * insert_length:
            raise SystemExit("oracle rejects a crafted run that ends after its literals")
        run_cases.append((stream, decoded[0]))

    dictionary_cases = []
    empty_words = 0
    for transform in range(transform_count):
        for round_index in (0, 1, 5, 6):
            word_length = 4 + (transform * 5 + round_index * 3) % 21
            word_index = random.below(1 << size_bits[word_length])
            if round_index >= 5:
                for attempt in range(4000):
                    candidate = random.below(1 << size_bits[word_length])
                    start = offsets[word_length] + candidate * word_length
                    word = dictionary[start:start + word_length]
                    wanted = word[-1] >= 0xC0 or word[-2] >= 0xE0 if round_index == 5 else any(byte >= 0xC0 for byte in word)
                    if wanted:
                        word_index = candidate
                        break
            found = None
            for output_length in range(1, 60):
                stream = dictionary_stream(word_length, word_index, transform, size_bits[word_length], output_length)
                decoded = oracle.decode(stream)
                if decoded is not None and decoded != "large":
                    if decoded[1] != len(stream) or len(decoded[0]) != output_length:
                        raise SystemExit("unexpected dictionary stream result")
                    found = (stream, decoded[0])
                    break
            if found is None:
                empty_words += 1
                continue
            dictionary_cases.append(found)
    if empty_words > 60:
        raise SystemExit("oracle rejects too many dictionary words")
    invalid = []
    word_length = 8
    stream = dictionary_stream(word_length, 0, transform_count, size_bits[word_length], 8)
    if oracle.decode(stream) is not None:
        raise SystemExit("oracle accepts an unknown transform")
    invalid.append(stream)

    crafted = []
    crafted_rejected = []
    seed = 0
    while len(crafted) < 150:
        seed += 1
        stream = crafted_stream(seed)
        decoded = oracle.decode(stream)
        if decoded == "large":
            continue
        if decoded is None:
            trimmed = stream.rstrip(b"\0") + bytes(16)
            if len(crafted_rejected) < 80 and len(trimmed) < 300 and trimmed not in seen and oracle.decode(trimmed) is None:
                seen.add(trimmed)
                crafted_rejected.append(trimmed)
            continue
        out, consumed = decoded
        stream = stream[:consumed]
        again = oracle.decode(stream)
        if again is None or again == "large" or again[0] != out or again[1] != consumed:
            raise SystemExit("crafted stream changed when cut at its end")
        if stream in seen:
            continue
        seen.add(stream)
        crafted.append((stream, out))
    crafted_seeds = seed

    mutated = []
    accepted = 0
    sources = [stream for stream, _ in cases if 12 <= len(stream) <= 120] + [stream for stream, _ in crafted if len(stream) <= 120]
    attempts = 0
    while len(mutated) < 450:
        attempts += 1
        changed = bytearray(random.pick(sources))
        for _ in range(1 + random.below(2)):
            position = random.below(len(changed))
            if random.below(3) == 0:
                changed[position] = random.below(256)
            else:
                changed[position] ^= 1 << random.below(8)
        if random.below(10) == 0:
            changed = changed[:random.below(len(changed))]
        changed = bytes(changed)
        if changed in seen:
            continue
        seen.add(changed)
        decoded = oracle.decode(changed)
        if decoded == "large":
            continue
        if decoded is None:
            if len(mutated) - accepted >= 330:
                continue
            mutated.append((changed, None))
        else:
            if accepted >= 120:
                continue
            accepted += 1
            mutated.append((changed, decoded))

    lines = []
    lines.append("pub const PLAINS: &[&[u8]] = &[")
    for data in plains:
        lines.append("    %s," % rust_bytes(data))
    lines.append("];")
    lines.append("")
    lines.append("pub const CASES: &[(&[u8], usize)] = &[")
    for stream, index in cases:
        lines.append("    (%s, %d)," % (rust_bytes(stream), index))
    lines.append("];")
    lines.append("")
    lines.append("pub const RUN_CASES: &[(&[u8], &[u8], u8, usize, &[u8])] = &[")
    for stream, data in run_cases:
        start, count = longest_run(data)
        lines.append("    (%s, %s, 0x%02x, %d, %s)," % (rust_bytes(stream), rust_bytes(data[:start]), data[start], count, rust_bytes(data[start + count:])))
    lines.append("];")
    lines.append("")
    lines.append("pub const CRAFTED_CASES: &[(&[u8], &[u8])] = &[")
    for stream, out in dictionary_cases + crafted:
        lines.append("    (%s, %s)," % (rust_bytes(stream), rust_bytes(out)))
    lines.append("];")
    lines.append("")
    lines.append("pub const INVALID_CASES: &[&[u8]] = &[")
    for stream in invalid + crafted_rejected:
        lines.append("    %s," % rust_bytes(stream))
    lines.append("];")
    lines.append("")
    lines.append("pub const MUTATED_CASES: &[(&[u8], bool, usize, &[u8])] = &[")
    for stream, decoded in mutated:
        if decoded is None:
            lines.append("    (%s, false, 0, &[])," % rust_bytes(stream))
        else:
            lines.append("    (%s, true, %d, %s)," % (rust_bytes(stream), decoded[1], rust_bytes(decoded[0])))
    lines.append("];")
    with open(os.path.join(SOURCE_DIRECTORY, "vectors.rs"), "w") as handle:
        handle.write("\n".join(lines) + "\n")
    print(
        "cases", len(cases), "runs", len(run_cases), "dictionary", len(dictionary_cases), "crafted", len(crafted),
        "of", crafted_seeds, "rejected", len(crafted_rejected), "mutated", len(mutated), "accepted", accepted, "of", attempts,
    )


def main():
    oracle = Oracle()
    dictionary, size_bits, offsets, transform_count = emit_tables(oracle)
    emit_vectors(oracle, dictionary, size_bits, offsets, transform_count)


main()
