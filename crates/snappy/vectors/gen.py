#!/usr/bin/env python3
# Oracle script for crates/snappy. Run from anywhere: python3 -I crates/snappy/vectors/gen.py
# Emits crates/snappy/src/vectors.rs.
#
# No snappy library is used. This file holds, independently of the crate:
#   decode()         a straightforward decoder of the raw (block) format, following
#                    https://github.com/google/snappy/blob/main/format_description.txt
#                    with the error rules of golang/snappy (decode.go, decode_other.go): the
#                    length header is read as binary.Uvarint (at most 10 bytes, padding
#                    accepted) and must be at most 2^32 - 1.
#   encode_simple()  an unblocked dictionary matcher that picks 1, 2 and 4 byte offsets and
#                    all four extended literal headers.
#   encode_blocks()  the algorithm that the crate's compressor is specified to follow
#                    (64 KiB blocks, hash table of at most 2^14 entries, greedy), so the
#                    crate's output can be compared byte for byte.
#   Builder          streams written tag by tag, whose expected output is tracked by rule
#                    as each tag is added, not by decode().
# Every emitted stream is checked here with decode() against its known plaintext.
# Large plaintexts are not emitted. They are either produced by generate(), which
# src/tests.rs repeats, or pinned by their length and FNV-1a 64 hash.

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
MASK64 = 0xFFFFFFFFFFFFFFFF
GOSSIP_MAX = 10 * 1024 * 1024


class SnappyError(Exception):
    pass


def read_header(stream):
    value = 0
    shift = 0
    for index, byte in enumerate(stream):
        if index == 10:
            raise SnappyError("LengthOverflow")
        if byte < 0x80:
            if index == 9 and byte > 1:
                raise SnappyError("LengthOverflow")
            value |= byte << shift
            value &= MASK64
            if value > 0xFFFFFFFF:
                raise SnappyError("LengthOverflow")
            return value, index + 1
        value |= (byte & 0x7F) << shift
        value &= MASK64
        shift += 7
    raise SnappyError("TruncatedLength")


def decode(stream, max_len):
    expected, cursor = read_header(stream)
    if expected > max_len:
        raise SnappyError("TooLarge")
    out = bytearray()
    while cursor < len(stream):
        tag = stream[cursor]
        cursor += 1
        kind = tag & 3
        if kind == 0:
            length = tag >> 2
            if length >= 60:
                extra = length - 59
                if cursor + extra > len(stream):
                    raise SnappyError("TruncatedTag")
                length = int.from_bytes(stream[cursor:cursor + extra], "little")
                cursor += extra
            length += 1
            if len(out) + length > expected:
                raise SnappyError("OutputOverrun")
            if cursor + length > len(stream):
                raise SnappyError("TruncatedLiteral")
            out += stream[cursor:cursor + length]
            cursor += length
            continue
        width = {1: 1, 2: 2, 3: 4}[kind]
        if cursor + width > len(stream):
            raise SnappyError("TruncatedTag")
        trailer = int.from_bytes(stream[cursor:cursor + width], "little")
        cursor += width
        if kind == 1:
            length = 4 + ((tag >> 2) & 7)
            offset = ((tag >> 5) << 8) | trailer
        else:
            length = (tag >> 2) + 1
            offset = trailer
        if offset == 0:
            raise SnappyError("ZeroOffset")
        if offset > len(out):
            raise SnappyError("OffsetBeyondOutput")
        if len(out) + length > expected:
            raise SnappyError("OutputOverrun")
        for _ in range(length):
            out.append(out[-offset])
    if len(out) != expected:
        raise SnappyError("LengthMismatch")
    return bytes(out)


def varint(value):
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def literal_tag(length, form=None):
    n = length - 1
    if form is None:
        form = 0 if n < 60 else 1 if n < 1 << 8 else 2 if n < 1 << 16 else 3 if n < 1 << 24 else 4
    if form == 0:
        assert n < 60
        return bytes([n << 2])
    assert n < 1 << (8 * form)
    return bytes([(59 + form) << 2]) + n.to_bytes(form, "little")


def copy_tag(width, offset, length):
    if width == 1:
        assert 4 <= length <= 11 and offset < 2048
        return bytes([((offset >> 8) << 5) | ((length - 4) << 2) | 1, offset & 0xFF])
    assert 1 <= length <= 64
    if width == 2:
        assert offset < 1 << 16
        return bytes([((length - 1) << 2) | 2]) + offset.to_bytes(2, "little")
    assert width == 4 and offset < 1 << 32
    return bytes([((length - 1) << 2) | 3]) + offset.to_bytes(4, "little")


def encode_simple(data):
    out = bytearray(varint(len(data)))
    seen = {}
    pending = 0
    position = 0
    total = len(data)

    def flush(end):
        if end > pending:
            out.extend(literal_tag(end - pending))
            out.extend(data[pending:end])

    while position + 4 <= total:
        key = data[position:position + 4]
        candidate = seen.get(key)
        seen[key] = position
        if candidate is None:
            position += 1
            continue
        length = 4
        while position + length < total and data[candidate + length] == data[position + length]:
            length += 1
        flush(position)
        offset = position - candidate
        rest = length
        while rest > 0:
            piece = min(rest, 64)
            if 4 <= piece <= 11 and offset < 2048:
                out.extend(copy_tag(1, offset, piece))
            elif offset < 1 << 16:
                out.extend(copy_tag(2, offset, piece))
            else:
                out.extend(copy_tag(4, offset, piece))
            rest -= piece
        position += length
        pending = position
    flush(total)
    return bytes(out)


def load32(block, position):
    return int.from_bytes(block[position:position + 4], "little")


def encode_blocks(data):
    out = bytearray(varint(len(data)))
    for start in range(0, len(data), 65536):
        encode_block(data[start:start + 65536], out)
    return bytes(out)


def emit_copy(out, offset, length):
    while length >= 68:
        out.extend(copy_tag(2, offset, 64))
        length -= 64
    if length > 64:
        out.extend(copy_tag(2, offset, 60))
        length -= 60
    if length >= 12 or offset >= 2048:
        out.extend(copy_tag(2, offset, length))
    else:
        out.extend(copy_tag(1, offset, length))


def encode_block(block, out):
    total = len(block)
    bits = 8
    while bits < 14 and (1 << bits) < total:
        bits += 1
    shift = 32 - bits
    table = [0] * (1 << bits)
    literal_start = 0
    position = 0
    skip = 32
    while position + 4 <= total:
        word = load32(block, position)
        slot = ((word * 0x1E35A7BD) & 0xFFFFFFFF) >> shift
        candidate = table[slot]
        table[slot] = position
        if candidate < position and load32(block, candidate) == word:
            if literal_start < position:
                out.extend(literal_tag(position - literal_start))
                out.extend(block[literal_start:position])
            matched = 4
            while position + matched < total and block[candidate + matched] == block[position + matched]:
                matched += 1
            emit_copy(out, position - candidate, matched)
            position += matched
            literal_start = position
            skip = 32
        else:
            position += skip >> 5
            skip += 1
    if literal_start < total:
        out.extend(literal_tag(total - literal_start))
        out.extend(block[literal_start:total])


class Xorshift:
    def __init__(self, seed):
        self.state = seed & MASK64
        assert self.state != 0

    def next(self):
        state = self.state
        state ^= (state << 13) & MASK64
        state ^= state >> 7
        state ^= (state << 17) & MASK64
        self.state = state
        return state

    def byte(self):
        return self.next() >> 56

    def take(self, count):
        return bytes(self.byte() for _ in range(count))


KIND_RANDOM = 0
KIND_REPETITIVE = 1
KIND_MIXED = 2


def generate(kind, seed, length):
    rng = Xorshift(seed)
    out = bytearray()
    if kind == KIND_RANDOM:
        while len(out) < length:
            out.append(rng.byte())
    elif kind == KIND_REPETITIVE:
        period = rng.next() % 97 + 1
        unit = rng.take(period)
        while len(out) < length:
            out.append(unit[len(out) % period])
    else:
        while len(out) < length:
            draw = rng.next()
            mode = draw % 4
            if mode == 0:
                for _ in range((draw >> 8) % 8 + 1):
                    out.append(rng.byte())
            elif mode == 1:
                value = (draw >> 40) & 0xFF
                for _ in range((draw >> 8) % 300 + 1):
                    out.append(value)
            elif mode == 2:
                if len(out) > 0:
                    reach = min(len(out), 100000)
                    distance = (draw >> 8) % reach + 1
                    for _ in range((draw >> 40) % 200 + 4):
                        out.append(out[len(out) - distance])
            else:
                for _ in range((draw >> 8) % 30 + 1):
                    out.append(97 + rng.byte() % 4)
        del out[length:]
    return bytes(out)


def fnv1a64(data):
    value = 0xCBF29CE484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & MASK64
    return value


class Builder:
    def __init__(self):
        self.body = bytearray()
        self.expected = bytearray()

    def literal(self, data, form=None):
        self.body += literal_tag(len(data), form) + data
        self.expected += data
        return self

    def copy(self, width, offset, length):
        assert 1 <= offset <= len(self.expected)
        self.body += copy_tag(width, offset, length)
        start = len(self.expected) - offset
        for index in range(length):
            self.expected.append(self.expected[start + index])
        return self

    def grow(self, target, rng):
        counter = 0
        while len(self.expected) < target:
            room = target - len(self.expected)
            if counter % 8 == 0 or room < 64:
                self.literal(rng.take(min(room, 3)))
            else:
                offset = rng.next() % min(len(self.expected), 60000) + 1
                self.copy(2, offset, 64 - rng.next() % 2)
            counter += 1
        assert len(self.expected) == target
        return self

    def stream(self):
        return varint(len(self.expected)) + bytes(self.body)


def hand_cases():
    cases = []
    rng = Xorshift(0x51A99E5D00D1E5)

    def add(name, builder, header=None):
        stream = builder.stream() if header is None else header + bytes(builder.body)
        cases.append((name, stream, bytes(builder.expected)))

    add("empty", Builder())
    for length in range(1, 61):
        add("literal_%d" % length, Builder().literal(rng.take(length)))
    for length in range(61, 65):
        add("literal_extended_%d" % length, Builder().literal(rng.take(length)))
    for length in (255, 256, 257, 1000):
        add("literal_extended_%d" % length, Builder().literal(rng.take(length)))
    for form in (1, 2, 3, 4):
        add("literal_5_in_form_%d" % form, Builder().literal(rng.take(5), form))
        add("literal_64_in_form_%d" % form, Builder().literal(rng.take(64), form))
    add("literal_4000_two_byte_length", Builder().literal(rng.take(4000)))
    add("literal_4000_three_byte_length", Builder().literal(rng.take(4000), 3))
    add("literal_4000_four_byte_length", Builder().literal(rng.take(4000), 4))
    add("literals_1_to_64_in_one_stream", literals_in_a_row(rng))

    for offset in (1, 2, 3, 4, 5, 7, 8, 11, 255, 256, 257, 1023, 1024, 2046, 2047):
        for length in (4, 5, 8, 11):
            add("copy1_offset_%d_length_%d" % (offset, length),
                Builder().literal(rng.take(max(offset, 3))).copy(1, offset, length).literal(rng.take(2)))
    all_lengths_one = Builder().literal(rng.take(2047))
    for length in range(4, 12):
        all_lengths_one.copy(1, 2047 - length, length)
    add("copy1_every_length", all_lengths_one)

    for offset in (1, 2, 63, 64, 65, 2047, 2048, 4096):
        for length in (1, 2, 3, 4, 12, 63, 64):
            add("copy2_offset_%d_length_%d" % (offset, length),
                Builder().literal(rng.take(min(offset, 40))).grow(offset, rng).copy(2, offset, length).literal(rng.take(1)))
    for offset, length in ((65535, 1), (65535, 64), (65534, 33), (40000, 64)):
        if True:
            add("copy2_offset_%d_length_%d" % (offset, length),
                Builder().literal(rng.take(50)).grow(65535, rng).copy(2, offset, length).literal(rng.take(1)))
    all_lengths_two = Builder().literal(rng.take(700))
    for length in range(1, 65):
        all_lengths_two.copy(2, 300 + length * 5, length)
    add("copy2_every_length", all_lengths_two)

    for offset in (1, 2, 5, 2047, 2048):
        for length in (1, 4, 64):
            add("copy4_offset_%d_length_%d" % (offset, length),
                Builder().literal(rng.take(min(offset, 40))).grow(offset, rng).copy(4, offset, length).literal(rng.take(1)))
    for offset, length in ((65535, 33), (65536, 1), (65536, 64), (65537, 33), (70000, 33), (100000, 1), (100000, 64),
                           (131072, 33)):
        if True:
            add("copy4_offset_%d_length_%d" % (offset, length),
                Builder().literal(rng.take(50)).grow(max(offset, 70001), rng).copy(4, offset, length).literal(rng.take(1)))
    all_lengths_four = Builder().literal(rng.take(700))
    for length in range(1, 65):
        all_lengths_four.copy(4, 300 + length * 5, length)
    add("copy4_every_length", all_lengths_four)

    for offset, width, length in ((1, 1, 4), (1, 1, 11), (2, 1, 11), (3, 1, 10), (10, 1, 11), (1, 2, 64), (2, 2, 64),
                                  (3, 2, 64), (5, 2, 64), (63, 2, 64), (1, 2, 2), (1, 4, 64), (7, 4, 50), (63, 4, 64)):
        add("overlap_offset_%d_width_%d_length_%d" % (offset, width, length),
            Builder().literal(rng.take(offset)).copy(width, offset, length).literal(rng.take(3)))
    run = Builder().literal(b"\xa5")
    for _ in range(40):
        run.copy(2, 1, 64)
    add("overlap_run_of_one_byte", run)
    doubling = Builder().literal(rng.take(3))
    for _ in range(30):
        doubling.copy(2, 3, 64).copy(1, 5, 7).copy(4, 2, 9)
    add("overlap_chain", doubling)

    add("header_padded_two_bytes", Builder().literal(rng.take(5)), header=b"\x85\x00")
    add("header_padded_five_bytes", Builder().literal(rng.take(5)), header=b"\x85\x80\x80\x80\x00")
    add("header_padded_ten_bytes", Builder().literal(rng.take(5)), header=b"\x85" + b"\x80" * 8 + b"\x00")
    add("header_padded_empty", Builder(), header=b"\x80\x00")
    add("header_two_bytes", Builder().literal(rng.take(128)))
    add("header_three_bytes", Builder().literal(rng.take(40)).grow(16384, rng))
    return cases


def literals_in_a_row(rng):
    builder = Builder()
    for length in range(1, 65):
        builder.literal(rng.take(length))
    return builder


def malformed_cases():
    rng = Xorshift(0xBADC0FFEE0DDF00D)
    cases = []

    def add(name, stream, error, max_len=GOSSIP_MAX):
        cases.append((name, bytes(stream), max_len, error))

    add("empty_input", b"", "TruncatedLength")
    add("header_unterminated_1", b"\x80", "TruncatedLength")
    add("header_unterminated_2", b"\xff\xff", "TruncatedLength")
    add("header_unterminated_4", b"\x80\x80\x80\x80", "TruncatedLength")
    add("header_unterminated_9", b"\x80" * 9, "TruncatedLength")
    add("header_unterminated_10", b"\x80" * 10, "TruncatedLength")
    add("header_2_pow_32", b"\x80\x80\x80\x80\x10", "LengthOverflow")
    add("header_2_pow_32_with_body", b"\x80\x80\x80\x80\x10\x00\x41", "LengthOverflow")
    add("header_2_pow_35_minus_1", b"\xff\xff\xff\xff\x7f", "LengthOverflow")
    add("header_2_pow_63", b"\x80" * 9 + b"\x01", "LengthOverflow")
    add("header_tenth_byte_2", b"\x80" * 9 + b"\x02", "LengthOverflow")
    add("header_eleven_bytes", b"\x80" * 10 + b"\x00", "LengthOverflow")
    add("header_eleven_bytes_small_value", b"\x81" + b"\x80" * 9 + b"\x00\x00\x41", "LengthOverflow")
    add("header_max_u32", b"\xff\xff\xff\xff\x0f", "TooLarge")
    add("header_one_above_max", varint(GOSSIP_MAX + 1), "TooLarge")
    add("header_one_above_small_max", varint(6) + literal_tag(6) + b"abcdef", "TooLarge", 5)
    add("header_one_above_zero_max", b"\x01\x00\x41", "TooLarge", 0)

    prefix = rng.take(10)
    start = literal_tag(10) + prefix
    add("copy1_offset_0", varint(14) + start + bytes([0x01, 0x00]), "ZeroOffset")
    add("copy2_offset_0", varint(14) + start + bytes([(3 << 2) | 2, 0, 0]), "ZeroOffset")
    add("copy4_offset_0", varint(14) + start + bytes([(3 << 2) | 3, 0, 0, 0, 0]), "ZeroOffset")
    add("copy1_offset_0_first", varint(4) + bytes([0x01, 0x00]), "ZeroOffset")
    add("copy1_first", varint(4) + copy_tag(1, 1, 4), "OffsetBeyondOutput")
    add("copy2_first", varint(4) + copy_tag(2, 1, 4), "OffsetBeyondOutput")
    add("copy4_first", varint(4) + copy_tag(4, 1, 4), "OffsetBeyondOutput")
    add("copy1_offset_one_too_far", varint(14) + start + copy_tag(1, 11, 4), "OffsetBeyondOutput")
    add("copy2_offset_one_too_far", varint(14) + start + copy_tag(2, 11, 4), "OffsetBeyondOutput")
    add("copy4_offset_one_too_far", varint(14) + start + copy_tag(4, 11, 4), "OffsetBeyondOutput")
    add("copy1_offset_2047", varint(14) + start + copy_tag(1, 2047, 4), "OffsetBeyondOutput")
    add("copy2_offset_65535", varint(14) + start + copy_tag(2, 65535, 4), "OffsetBeyondOutput")
    add("copy4_offset_max", varint(14) + start + copy_tag(4, 0xFFFFFFFF, 4), "OffsetBeyondOutput")
    add("copy4_offset_2_pow_31", varint(14) + start + copy_tag(4, 0x80000000, 4), "OffsetBeyondOutput")

    add("copy1_no_trailer", varint(14) + start + copy_tag(1, 5, 4)[:1], "TruncatedTag")
    for cut in (1, 2):
        add("copy2_cut_to_%d" % cut, varint(14) + start + copy_tag(2, 5, 4)[:cut], "TruncatedTag")
    for cut in (1, 2, 3, 4):
        add("copy4_cut_to_%d" % cut, varint(14) + start + copy_tag(4, 5, 4)[:cut], "TruncatedTag")
    for form in (1, 2, 3, 4):
        for cut in range(1, form + 1):
            add("literal_form_%d_cut_to_%d" % (form, cut), varint(70) + literal_tag(70, form)[:cut], "TruncatedTag")

    add("literal_without_bytes", varint(10) + literal_tag(10), "TruncatedLiteral")
    add("literal_one_byte_short", varint(10) + literal_tag(10) + prefix[:9], "TruncatedLiteral")
    add("literal_extended_one_byte_short", varint(100) + literal_tag(100) + rng.take(99), "TruncatedLiteral")
    add("second_literal_short", varint(20) + start + literal_tag(10) + prefix[:3], "TruncatedLiteral")

    add("header_only", varint(5), "LengthMismatch")
    add("literal_shorter_than_header", varint(11) + start, "LengthMismatch")
    add("copy_shorter_than_header", varint(15) + start + copy_tag(1, 10, 4), "LengthMismatch")
    add("header_padded_then_short", b"\x8b\x00" + start, "LengthMismatch")

    add("literal_longer_than_header", varint(9) + start, "OutputOverrun")
    add("literal_into_empty_output", varint(0) + literal_tag(1) + b"a", "OutputOverrun")
    add("copy1_longer_than_header", varint(13) + start + copy_tag(1, 10, 4), "OutputOverrun")
    add("copy2_longer_than_header", varint(13) + start + copy_tag(2, 10, 4), "OutputOverrun")
    add("copy4_longer_than_header", varint(13) + start + copy_tag(4, 10, 4), "OutputOverrun")
    add("copy_overlapping_longer_than_header", varint(73) + start + copy_tag(2, 1, 64), "OutputOverrun")
    add("trailing_literal", varint(10) + start + literal_tag(1) + b"a", "OutputOverrun")
    add("trailing_literal_tag_only", varint(10) + start + literal_tag(1), "OutputOverrun")
    add("trailing_copy", varint(10) + start + copy_tag(1, 1, 4), "OutputOverrun")
    add("literal_length_2_pow_32", varint(10) + bytes([63 << 2]) + b"\xff\xff\xff\xff" + prefix, "OutputOverrun")
    add("literal_length_2_pow_24", varint(10) + bytes([62 << 2]) + b"\xff\xff\xff" + prefix, "OutputOverrun")
    return cases


SMALL_INPUT_SIZES = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 59, 60, 61, 62, 63, 64, 65, 100, 255, 256, 257, 300, 1000)


def encoded_inputs():
    cases = []
    for size in SMALL_INPUT_SIZES:
        cases.append(("random_%d" % size, generate(KIND_RANDOM, 0x1000 + size, size)))
    for size in SMALL_INPUT_SIZES:
        cases.append(("repetitive_%d" % size, generate(KIND_REPETITIVE, 0x2000 + size, size)))
    for size in (10, 100, 500, 1000, 2500):
        cases.append(("mixed_%d" % size, generate(KIND_MIXED, 0x3000 + size, size)))
    for size in (4, 5, 67, 68, 69, 70, 71, 72, 127, 128, 129, 131, 132, 133, 2000):
        cases.append(("zeros_%d" % size, bytes(size)))
    cases.append(("text", b"It was the best of times, it was the worst of times, it was the age of wisdom, "
                          b"it was the age of foolishness, it was the epoch of belief, it was the epoch of "
                          b"incredulity, it was the season of Light, it was the season of Darkness"))
    return cases


GENERATED = (
    (KIND_REPETITIVE, 0x4001, 4096),
    (KIND_REPETITIVE, 0x4003, 65536),
    (KIND_REPETITIVE, 0x4004, 65537),
    (KIND_REPETITIVE, 0x4006, 200000),
    (KIND_MIXED, 0x5001, 5000),
    (KIND_MIXED, 0x5003, 65536),
    (KIND_MIXED, 0x5004, 70000),
    (KIND_MIXED, 0x5005, 110000),
    (KIND_RANDOM, 0x6001, 3000),
)


def tag_census(stream):
    _, cursor = read_header(stream)
    census = {}
    while cursor < len(stream):
        tag = stream[cursor]
        kind = tag & 3
        if kind == 0:
            form = max(0, (tag >> 2) - 59)
            length = (tag >> 2) + 1 if form == 0 else int.from_bytes(stream[cursor + 1:cursor + 1 + form], "little") + 1
            census["literal%d" % form] = census.get("literal%d" % form, 0) + 1
            cursor += 1 + form + length
        else:
            census["copy%d" % kind] = census.get("copy%d" % kind, 0) + 1
            cursor += 1 + {1: 1, 2: 2, 3: 4}[kind]
    return census


def rust_str(data):
    return 'b"' + data.hex() + '"'


def expect_error(stream, max_len, error):
    try:
        decode(stream, max_len)
    except SnappyError as raised:
        assert raised.args[0] == error, (stream.hex()[:80], raised.args[0], error)
        return
    raise AssertionError("decoded: " + stream.hex()[:80])


def main():
    lines = []
    totals = {}

    def count(stream):
        for key, value in tag_census(stream).items():
            totals[key] = totals.get(key, 0) + value

    lines.append("pub const ENCODED_CASES: &[(&str, &[u8], &[u8], &[u8])] = &[")
    for name, data in encoded_inputs():
        simple = encode_simple(data)
        blocks = encode_blocks(data)
        assert decode(simple, len(data)) == data and decode(blocks, len(data)) == data, name
        count(simple)
        lines.append('    ("%s", %s, %s, %s),' % (name, rust_str(data), rust_str(simple), rust_str(blocks)))
    lines.append("];")
    lines.append("")

    lines.append("pub const GENERATED_CASES: &[(u8, u64, usize, u64, &[u8], &[u8])] = &[")
    for kind, seed, length in GENERATED:
        data = generate(kind, seed, length)
        assert len(data) == length
        simple = encode_simple(data)
        blocks = encode_blocks(data)
        assert decode(simple, len(data)) == data and decode(blocks, len(data)) == data
        assert len(blocks) <= 32 + length + length // 6
        count(simple)
        sys.stderr.write("generated kind %d length %d: simple %d blocks %d\n" % (kind, length, len(simple), len(blocks)))
        lines.append("    (%d, 0x%x, %d, 0x%016x, %s, %s)," % (kind, seed, length, fnv1a64(data), rust_str(simple), rust_str(blocks)))
    lines.append("];")
    lines.append("")

    small = []
    large = []
    for name, stream, expected in hand_cases():
        assert decode(stream, len(expected)) == expected, name
        count(stream)
        if len(expected) <= 300:
            small.append((name, stream, expected))
        else:
            large.append((name, stream, expected))
    lines.append("pub const HAND_CASES: &[(&str, &[u8], &[u8])] = &[")
    for name, stream, expected in small:
        lines.append('    ("%s", %s, %s),' % (name, rust_str(stream), rust_str(expected)))
    lines.append("];")
    lines.append("")
    lines.append("pub const HAND_LARGE_CASES: &[(&str, &[u8], usize, u64)] = &[")
    for name, stream, expected in large:
        lines.append('    ("%s", %s, %d, 0x%016x),' % (name, rust_str(stream), len(expected), fnv1a64(expected)))
    lines.append("];")
    lines.append("")

    lines.append("pub const MALFORMED_CASES: &[(&str, &[u8], usize, &str)] = &[")
    for name, stream, max_len, error in malformed_cases():
        expect_error(stream, max_len, error)
        lines.append('    ("%s", %s, %d, "%s"),' % (name, rust_str(stream), max_len, error))
    lines.append("];")
    lines.append("")

    for key in ("literal0", "literal1", "literal2", "literal3", "literal4", "copy1", "copy2", "copy3"):
        assert totals.get(key, 0) > 0, key
    with open(OUT, "w") as handle:
        handle.write("\n".join(lines))
    sys.stderr.write("tags in valid streams: %s\n" % sorted(totals.items()))
    sys.stderr.write("hand small %d, hand large %d, malformed %d\n" % (len(small), len(large), len(malformed_cases())))


if __name__ == "__main__":
    main()
