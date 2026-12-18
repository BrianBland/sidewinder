import os
import random
import sys

SEED = 0x51DE_817D_E2_0256
BITS = 256
MODULUS = 1 << BITS
MASK = MODULUS - 1
LIMB = 1 << 64
LIMB_MASK = LIMB - 1
SIGN = 1 << 255

RANDOM_PAIRS = 220
DIVISION_RANDOM = 260
DIVISION_ADD_BACK = 48
REDUCE_RANDOM = 220
REDUCE_ADD_BACK = 48
MODULAR_RANDOM = 320
EXP_RANDOM = 120
SHIFT_RANDOM = 120
EXTEND_RANDOM = 80
UNARY_RANDOM = 120
BYTES_RANDOM = 40
TEXT_RANDOM = 40
SEARCH_LIMIT = 4_000_000

EDGES = [
    0,
    1,
    2,
    3,
    (1 << 63),
    (1 << 64) - 1,
    (1 << 64),
    (1 << 64) + 1,
    (1 << 127),
    (1 << 128) - 1,
    (1 << 128),
    (1 << 128) + 1,
    (1 << 192) - 1,
    (1 << 192),
    (1 << 255) - 1,
    (1 << 255),
    (1 << 255) + 1,
    MASK - 1,
    MASK,
    MASK - LIMB_MASK,
    MASK ^ (1 << 128),
]

LIMB_EDGES = [
    0,
    0,
    1,
    2,
    3,
    (1 << 61),
    (1 << 63) - 1,
    (1 << 63),
    (1 << 63) + 1,
    LIMB_MASK - 1,
    LIMB_MASK,
    (1 << 32),
    (1 << 32) - 1,
]


def signed(value):
    return value - MODULUS if value & SIGN else value


def unsigned(value):
    return value & MASK


def random_word(rng):
    kind = rng.randrange(8)
    if kind == 0:
        return rng.getrandbits(256)
    if kind == 1:
        return rng.getrandbits(rng.randrange(1, 257))
    if kind == 2:
        value = 0
        for _ in range(rng.randrange(1, 6)):
            value |= 1 << rng.randrange(256)
        return value
    if kind == 3:
        value = MASK
        for _ in range(rng.randrange(1, 6)):
            value &= ~(1 << rng.randrange(256))
        return value
    if kind == 4:
        return unsigned(-rng.getrandbits(rng.randrange(1, 200)))
    if kind == 5:
        return structured_word(rng, 4)
    if kind == 6:
        return rng.getrandbits(rng.randrange(1, 65))
    return rng.getrandbits(64 * rng.randrange(1, 5))


def structured_limb(rng):
    if rng.randrange(4) == 0:
        return rng.getrandbits(64)
    return rng.choice(LIMB_EDGES)


def structured_word(rng, limbs):
    value = 0
    for index in range(rng.randrange(1, limbs + 1)):
        value |= structured_limb(rng) << (64 * index)
    return value


def evm_div(a, b):
    return 0 if b == 0 else a // b


def evm_rem(a, b):
    return 0 if b == 0 else a % b


def evm_sdiv(a, b):
    if b == 0:
        return 0
    x = signed(a)
    y = signed(b)
    quotient = abs(x) // abs(y)
    if (x < 0) != (y < 0):
        quotient = -quotient
    return unsigned(quotient)


def evm_smod(a, b):
    if b == 0:
        return 0
    x = signed(a)
    y = signed(b)
    remainder = abs(x) % abs(y)
    if x < 0:
        remainder = -remainder
    return unsigned(remainder)


def evm_addmod(a, b, m):
    return 0 if m == 0 else (a + b) % m


def evm_mulmod(a, b, m):
    return 0 if m == 0 else (a * b) % m


def evm_exp(a, b):
    return pow(a, b, MODULUS)


def evm_signextend(index, value):
    if index >= 31:
        return value
    bit = index * 8 + 7
    low_mask = (1 << (bit + 1)) - 1
    if (value >> bit) & 1:
        return value | (MASK ^ low_mask)
    return value & low_mask


def evm_byte(index, value):
    if index >= 32:
        return 0
    return (value >> (8 * (31 - index))) & 0xFF


def evm_shl(amount, value):
    if amount >= 256:
        return 0
    return (value << amount) & MASK


def evm_shr(amount, value):
    if amount >= 256:
        return 0
    return value >> amount


def evm_sar(amount, value):
    x = signed(value)
    if amount >= 256:
        return MASK if x < 0 else 0
    return unsigned(x >> amount)


def leading_zeros(value):
    return 256 - value.bit_length()


def limbs_of(value, count):
    return [(value >> (64 * index)) & LIMB_MASK for index in range(count)]


def knuth_events(numerator, divisor):
    v = limbs_of(divisor, 4)
    while v and v[-1] == 0:
        v.pop()
    u = limbs_of(numerator, 8)
    while u and u[-1] == 0:
        u.pop()
    n = len(v)
    m = len(u)
    if n < 2 or m < n:
        return (False, False)
    shift = 64 - v[-1].bit_length()
    scaled_v = limbs_of(divisor << shift, n)
    scaled_u = limbs_of(numerator << shift, m + 1)
    corrected = False
    added_back = False
    for j in range(m - n, -1, -1):
        window = (scaled_u[j + n] << 64) | scaled_u[j + n - 1]
        estimate = window // scaled_v[n - 1]
        rest = window % scaled_v[n - 1]
        while estimate >= LIMB or estimate * scaled_v[n - 2] > ((rest << 64) | scaled_u[j + n - 2]):
            estimate -= 1
            rest += scaled_v[n - 1]
            corrected = True
            if rest >= LIMB:
                break
        chunk = 0
        for index in range(n + 1):
            chunk |= scaled_u[j + index] << (64 * index)
        chunk -= estimate * (divisor << shift)
        if chunk < 0:
            chunk += divisor << shift
            added_back = True
        for index in range(n + 1):
            scaled_u[j + index] = (chunk >> (64 * index)) & LIMB_MASK
    return (corrected, added_back)


def find_add_back(rng, numerator_limbs, wanted):
    found = []
    seen = set()
    seeds = [
        (3 | (1 << 191), 1 | (1 << 189)),
        ((LIMB_MASK - 1) << 64 | (1 << 191), LIMB_MASK | (1 << 127)),
    ]
    for numerator, divisor in seeds:
        if knuth_events(numerator, divisor)[1]:
            found.append((numerator, divisor))
            seen.add((numerator, divisor))
    attempts = 0
    while len(found) < wanted and attempts < SEARCH_LIMIT:
        attempts += 1
        divisor = structured_word(rng, 4)
        if divisor < LIMB:
            continue
        numerator = structured_word(rng, numerator_limbs)
        if numerator_limbs > 4 and numerator < MODULUS:
            continue
        if (numerator, divisor) in seen:
            continue
        if knuth_events(numerator, divisor)[1]:
            seen.add((numerator, divisor))
            found.append((numerator, divisor))
    return found


def hex_limb(value):
    return hex(value)


def row_text(values):
    return "    [" + ", ".join(values) + "],\n"


def limb_cells(value, count=4):
    return [hex_limb(limb) for limb in limbs_of(value, count)]


class Emitter:
    def __init__(self):
        self.parts = []

    def offsets(self, table, columns):
        position = 0
        for name, width in columns:
            self.parts.append("pub const %s_%s: usize = %d;\n" % (table, name, position))
            position += width
        return position

    def table(self, name, width, rows):
        self.parts.append("pub const %s_COUNT: usize = %d;\n" % (name, len(rows)))
        self.parts.append("pub const %s: &[[u64; %d]; %d] = &[\n" % (name, width, len(rows)))
        for row in rows:
            assert len(row) == width, (name, len(row), width)
            self.parts.append(row_text(row))
        self.parts.append("];\n\n")

    def byte_table(self, name, width, rows):
        self.parts.append("pub const %s: &[[u8; %d]; %d] = &[\n" % (name, width, len(rows)))
        for row in rows:
            assert len(row) == width
            self.parts.append(row_text([str(byte) for byte in row]))
        self.parts.append("];\n\n")

    def scalar_table(self, name, kind, values):
        self.parts.append("pub const %s: &[%s; %d] = &[\n" % (name, kind, len(values)))
        for value in values:
            self.parts.append("    %s,\n" % value)
        self.parts.append("];\n\n")

    def count(self, name, value):
        self.parts.append("pub const %s_COUNT: usize = %d;\n" % (name, value))


def arith_rows(rng, emitter):
    columns = [
        ("A", 4),
        ("B", 4),
        ("ADD", 4),
        ("SUB", 4),
        ("MUL", 4),
        ("DIV", 4),
        ("REM", 4),
        ("SDIV", 4),
        ("SMOD", 4),
        ("AND", 4),
        ("OR", 4),
        ("XOR", 4),
        ("FULL", 8),
        ("FLAGS", 1),
    ]
    width = emitter.offsets("ARITH", columns)
    flags = [
        ("LT", 1),
        ("GT", 2),
        ("SLT", 4),
        ("SGT", 8),
        ("EQ", 16),
        ("ADD_CARRY", 32),
        ("SUB_BORROW", 64),
    ]
    for name, bit in flags:
        emitter.parts.append("pub const ARITH_FLAG_%s: u64 = %d;\n" % (name, bit))
    pairs = [(a, b) for a in EDGES for b in EDGES]
    for _ in range(RANDOM_PAIRS):
        a = random_word(rng)
        b = random_word(rng)
        choice = rng.randrange(10)
        if choice == 0:
            b = a
        elif choice == 1:
            b = rng.choice(EDGES)
        elif choice == 2:
            a = rng.choice(EDGES)
        pairs.append((a, b))
    rows = []
    for a, b in pairs:
        flag = 0
        if a < b:
            flag |= 1
        if a > b:
            flag |= 2
        if signed(a) < signed(b):
            flag |= 4
        if signed(a) > signed(b):
            flag |= 8
        if a == b:
            flag |= 16
        if a + b > MASK:
            flag |= 32
        if a < b:
            flag |= 64
        cells = []
        for value in [
            a,
            b,
            (a + b) & MASK,
            (a - b) & MASK,
            (a * b) & MASK,
            evm_div(a, b),
            evm_rem(a, b),
            evm_sdiv(a, b),
            evm_smod(a, b),
            a & b,
            a | b,
            a ^ b,
        ]:
            cells += limb_cells(value)
        cells += limb_cells(a * b, 8)
        cells.append(hex_limb(flag))
        rows.append(cells)
    emitter.table("ARITH", width, rows)


def division_rows(rng, emitter):
    width = emitter.offsets("DIVISION", [("A", 4), ("B", 4), ("DIV", 4), ("REM", 4)])
    add_back = find_add_back(rng, 4, DIVISION_ADD_BACK)
    pairs = list(add_back)
    corrected = 0
    for _ in range(DIVISION_RANDOM):
        a = structured_word(rng, 4)
        b = structured_word(rng, rng.randrange(1, 5))
        if rng.randrange(3) == 0:
            a = random_word(rng)
        if rng.randrange(5) == 0:
            quotient = rng.getrandbits(rng.randrange(1, 130))
            b = rng.getrandbits(rng.randrange(1, 127)) | 1
            a = (quotient * b + rng.choice([0, 0, b - 1, 1 % b])) & MASK
        pairs.append((a, b))
    rows = []
    for a, b in pairs:
        if knuth_events(a, b)[0]:
            corrected += 1
        rows.append(limb_cells(a) + limb_cells(b) + limb_cells(evm_div(a, b)) + limb_cells(evm_rem(a, b)))
    emitter.table("DIVISION", width, rows)
    return (len(add_back), corrected)


def reduce_rows(rng, emitter):
    width = emitter.offsets("REDUCE", [("VALUE", 8), ("MODULUS", 4), ("REM", 4)])
    add_back = find_add_back(rng, 8, REDUCE_ADD_BACK)
    pairs = list(add_back)
    for _ in range(REDUCE_RANDOM):
        kind = rng.randrange(4)
        if kind == 0:
            value = rng.getrandbits(512)
            modulus = random_word(rng)
        elif kind == 1:
            value = structured_word(rng, 8)
            modulus = structured_word(rng, 4)
        elif kind == 2:
            value = rng.getrandbits(rng.randrange(1, 513))
            modulus = rng.getrandbits(rng.randrange(1, 257))
        else:
            value = structured_word(rng, 8)
            modulus = rng.choice(EDGES)
        pairs.append((value, modulus))
    pairs.append(((1 << 512) - 1, MASK))
    pairs.append(((1 << 512) - 1, 0))
    pairs.append((0, MASK))
    pairs.append(((1 << 512) - 1, 1 << 255))
    pairs.append(((1 << 512) - 1, LIMB_MASK))
    pairs.append(((1 << 511), LIMB))
    rows = []
    for value, modulus in pairs:
        rows.append(limb_cells(value, 8) + limb_cells(modulus) + limb_cells(evm_rem(value, modulus)))
    emitter.table("REDUCE", width, rows)
    return len(add_back)


def modular_rows(rng, emitter):
    width = emitter.offsets("MODULAR", [("A", 4), ("B", 4), ("M", 4), ("ADDMOD", 4), ("MULMOD", 4)])
    small_edges = [0, 1, 2, LIMB_MASK, LIMB, (1 << 128) + 1, SIGN, MASK - 1, MASK]
    triples = [(a, b, m) for a in small_edges for b in small_edges for m in small_edges]
    for _ in range(MODULAR_RANDOM):
        kind = rng.randrange(6)
        a = random_word(rng)
        b = random_word(rng)
        m = random_word(rng)
        if kind == 0:
            m = rng.getrandbits(rng.randrange(1, 65))
        elif kind == 1 and m > 1:
            a %= m
            b %= m
        elif kind == 2:
            a = structured_word(rng, 4)
            b = structured_word(rng, 4)
            m = structured_word(rng, 4)
        elif kind == 3:
            a = rng.getrandbits(256) | SIGN
            b = rng.getrandbits(256) | SIGN
            m = rng.getrandbits(256) | SIGN
        elif kind == 4 and m > 2:
            a = m - 1
            b = m - rng.choice([1, 2])
        triples.append((a, b, m))
    rows = []
    for a, b, m in triples:
        rows.append(
            limb_cells(a)
            + limb_cells(b)
            + limb_cells(m)
            + limb_cells(evm_addmod(a, b, m))
            + limb_cells(evm_mulmod(a, b, m))
        )
    emitter.table("MODULAR", width, rows)


def exp_rows(rng, emitter):
    width = emitter.offsets("EXP", [("BASE", 4), ("EXPONENT", 4), ("RESULT", 4)])
    bases = [0, 1, 2, 3, 10, 256, LIMB_MASK, LIMB, (1 << 128) + 1, SIGN, MASK - 1, MASK]
    exponents = [0, 1, 2, 3, 63, 64, 65, 255, 256, 257, LIMB_MASK, LIMB, SIGN, MASK]
    pairs = [(a, b) for a in bases for b in exponents]
    for _ in range(EXP_RANDOM):
        base = random_word(rng)
        kind = rng.randrange(3)
        if kind == 0:
            exponent = rng.randrange(0, 300)
        elif kind == 1:
            exponent = random_word(rng)
        else:
            exponent = rng.getrandbits(rng.randrange(1, 65))
        if rng.randrange(2) == 0:
            base |= 1
        pairs.append((base, exponent))
    rows = [limb_cells(a) + limb_cells(b) + limb_cells(evm_exp(a, b)) for a, b in pairs]
    emitter.table("EXP", width, rows)


def shift_rows(rng, emitter):
    width = emitter.offsets("SHIFT", [("VALUE", 4), ("AMOUNT", 4), ("SHL", 4), ("SHR", 4), ("SAR", 4)])
    amounts = [0, 1, 7, 8, 63, 64, 65, 127, 128, 129, 191, 192, 193, 254, 255, 256, 257, LIMB_MASK, LIMB, LIMB + 1, 1 << 128, SIGN, MASK]
    values = [0, 1, LIMB_MASK, LIMB, SIGN, SIGN - 1, SIGN | 1, MASK, MASK - 1, 0x0123456789ABCDEF_FEDCBA9876543210_0F1E2D3C4B5A6978_8796A5B4C3D2E1F0, 0xF123456789ABCDEF_FEDCBA9876543210_0F1E2D3C4B5A6978_8796A5B4C3D2E1F1]
    pairs = [(value, amount) for value in values for amount in amounts]
    for _ in range(SHIFT_RANDOM):
        value = random_word(rng)
        if rng.randrange(6) == 0:
            amount = random_word(rng)
        else:
            amount = rng.randrange(0, 260)
        pairs.append((value, amount))
    rows = []
    for value, amount in pairs:
        rows.append(
            limb_cells(value)
            + limb_cells(amount)
            + limb_cells(evm_shl(amount, value))
            + limb_cells(evm_shr(amount, value))
            + limb_cells(evm_sar(amount, value))
        )
    emitter.table("SHIFT", width, rows)


def extend_rows(rng, emitter):
    width = emitter.offsets("EXTEND", [("VALUE", 4), ("INDEX", 4), ("BYTE", 4), ("SIGNEXTEND", 4)])
    indices = list(range(0, 35)) + [LIMB_MASK, LIMB, LIMB + 3, (1 << 128) + 1, (1 << 192) + 31, SIGN, MASK]
    values = [
        0,
        MASK,
        0x0102030405060708_090A0B0C0D0E0F10_1112131415161718_191A1B1C1D1E1F20,
        0x8182838485868788_898A8B8C8D8E8F90_9192939495969798_999A9B9C9D9E9FA0,
        0x7F807F807F807F80_7F807F807F807F80_7F807F807F807F80_7F807F807F807F80,
        0x807F807F807F807F_807F807F807F807F_807F807F807F807F_807F807F807F807F,
    ]
    pairs = [(value, index) for value in values for index in indices]
    for _ in range(EXTEND_RANDOM):
        value = random_word(rng)
        if rng.randrange(8) == 0:
            index = random_word(rng)
        else:
            index = rng.randrange(0, 34)
        pairs.append((value, index))
    rows = []
    for value, index in pairs:
        rows.append(
            limb_cells(value)
            + limb_cells(index)
            + limb_cells(evm_byte(index, value))
            + limb_cells(evm_signextend(index, value))
        )
    emitter.table("EXTEND", width, rows)


def unary_rows(rng, emitter):
    columns = [
        ("A", 4),
        ("NOT", 4),
        ("NEG", 4),
        ("LEADING_ZEROS", 1),
        ("BIT_LEN", 1),
        ("FLAGS", 1),
        ("SATURATED", 1),
    ]
    width = emitter.offsets("UNARY", columns)
    for name, bit in [("ZERO", 1), ("FITS_U64", 2), ("NEGATIVE", 4)]:
        emitter.parts.append("pub const UNARY_FLAG_%s: u64 = %d;\n" % (name, bit))
    values = list(EDGES)
    for bit in range(256):
        values.append(1 << bit)
    for bit in [1, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255]:
        values.append((1 << bit) - 1)
        values.append((1 << bit) | rng.getrandbits(bit))
    for _ in range(UNARY_RANDOM):
        values.append(random_word(rng))
    rows = []
    for value in values:
        flag = 0
        if value == 0:
            flag |= 1
        if value <= LIMB_MASK:
            flag |= 2
        if value & SIGN:
            flag |= 4
        rows.append(
            limb_cells(value)
            + limb_cells(MASK ^ value)
            + limb_cells(unsigned(-value))
            + [
                hex_limb(leading_zeros(value)),
                hex_limb(value.bit_length()),
                hex_limb(flag),
                hex_limb(min(value, LIMB_MASK)),
            ]
        )
    emitter.table("UNARY", width, rows)


def bytes_tables(rng, emitter):
    values = list(EDGES) + [
        0x0102030405060708_090A0B0C0D0E0F10_1112131415161718_191A1B1C1D1E1F20,
    ]
    for _ in range(BYTES_RANDOM):
        values.append(random_word(rng))
    emitter.table("BYTES_VALUE", 4, [limb_cells(value) for value in values])
    emitter.byte_table("BYTES_BE", 32, [list(value.to_bytes(32, "big")) for value in values])

    slices = []
    for length in range(0, 41):
        slices.append(bytes(rng.randrange(1, 256) for _ in range(length)))
        slices.append(bytes(rng.choice([0, 0, 0xFF, 0x80, 1]) for _ in range(length)))
    padded = []
    lengths = []
    expected = []
    for data in slices:
        padded.append(list(data) + [0xA5] * (40 - len(data)))
        lengths.append(str(len(data)))
        expected.append(limb_cells(int.from_bytes(data[-32:], "big") if data else 0))
    emitter.byte_table("SLICE_BYTES", 40, padded)
    emitter.scalar_table("SLICE_LENGTH", "usize", lengths)
    emitter.table("SLICE_VALUE", 4, expected)


def text_tables(rng, emitter):
    values = list(EDGES)
    for _ in range(TEXT_RANDOM):
        values.append(random_word(rng))

    decimal_texts = []
    decimal_values = []
    for value in values:
        decimal_texts.append(str(value))
        decimal_values.append(value)
    for value in [0, 7, LIMB, MASK // 10]:
        decimal_texts.append("000" + str(value))
        decimal_values.append(value)
    emitter.scalar_table("DEC_TEXT", "&str", ['"%s"' % text for text in decimal_texts])
    emitter.table("DEC_VALUE", 4, [limb_cells(value) for value in decimal_values])

    hex_texts = []
    hex_values = []
    for index, value in enumerate(values):
        kind = index % 4
        if kind == 0:
            text = "%x" % value
        elif kind == 1:
            text = "0x%x" % value
        elif kind == 2:
            text = "0X%X" % value
        else:
            text = "%064x" % value
        hex_texts.append(text)
        hex_values.append(value)
    mixed = 0xABCDEF0123456789_ABCDEF0123456789_ABCDEF0123456789_ABCDEF0123456789
    hex_texts.append("0xaBcDeF0123456789AbCdEf0123456789abcdef0123456789ABCDEF0123456789")
    hex_values.append(mixed)
    emitter.scalar_table("HEX_TEXT", "&str", ['"%s"' % text for text in hex_texts])
    emitter.table("HEX_VALUE", 4, [limb_cells(value) for value in hex_values])

    rejected_decimal = [
        "",
        " ",
        "-1",
        "+1",
        "1 ",
        " 1",
        "1_000",
        "0x10",
        "12a",
        "1.0",
        str(MODULUS),
        str(MODULUS + 1),
        str(MODULUS * 10),
        str(MASK) + "0",
        str(MASK // 10 + 1) + "0",
        str((MASK // 10) * 10 + 6),
        "9" * 78,
        "1" + "0" * 100,
    ]
    for text in rejected_decimal:
        if text.isdigit() and text.isascii():
            assert int(text) > MASK, text
    rejected_hex = [
        "",
        "0x",
        "0X",
        "x1",
        "0x0x1",
        "-1",
        "0x-1",
        "g",
        "0xg",
        "0x 1",
        "1 ",
        "0x1_0",
        "1" + "0" * 64,
        "0x1" + "0" * 64,
        "0x0" + "f" * 64,
        "f" * 65,
        "0" * 65,
    ]
    emitter.scalar_table("REJECTED_DEC", "&str", ['"%s"' % text for text in rejected_decimal])
    emitter.count("REJECTED_DEC", len(rejected_decimal))
    emitter.scalar_table("REJECTED_HEX", "&str", ['"%s"' % text for text in rejected_hex])
    emitter.count("REJECTED_HEX", len(rejected_hex))


def main():
    rng = random.Random(SEED)
    emitter = Emitter()
    arith_rows(rng, emitter)
    division_add_back, division_corrected = division_rows(rng, emitter)
    reduce_add_back = reduce_rows(rng, emitter)
    modular_rows(rng, emitter)
    exp_rows(rng, emitter)
    shift_rows(rng, emitter)
    extend_rows(rng, emitter)
    unary_rows(rng, emitter)
    bytes_tables(rng, emitter)
    text_tables(rng, emitter)
    text = "".join(emitter.parts).rstrip("\n") + "\n"
    here = os.path.dirname(os.path.abspath(__file__))
    target = os.path.join(here, "..", "src", "vectors.rs")
    with open(target, "w", encoding="ascii", newline="\n") as handle:
        handle.write(text)
    sys.stderr.write(
        "vectors.rs: %d bytes, division add-back rows %d, estimate-corrected rows %d, reduce add-back rows %d\n"
        % (len(text), division_add_back, division_corrected, reduce_add_back)
    )
    if division_add_back < 8 or reduce_add_back < 8:
        sys.stderr.write("too few add-back rows\n")
        sys.exit(1)


main()
