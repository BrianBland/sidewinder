"""Oracle for the modexp crate (EVM precompile 0x05). Run: python3 -I vectors/gen.py

Writes src/vectors.rs. Results come from Python's pow(b, e, m); gas comes from
the formulas below, which restate revm-precompile 43.0.3 src/modexp.rs (the
version pinned by base/base Cargo.lock). base/base selects modexp::BERLIN up to
Jovian and modexp::OSAKA from Azul on
(crates/common/precompiles/src/provider.rs, "Base Azul adopts Osaka pricing and
bounds for MODEXP and P256VERIFY").

Input (EIP-198): three 32-byte big-endian lengths base_len, exp_len, mod_len,
then base, exponent, modulus. Bytes past the end of the input read as zero.
Output: base**exp % mod as exactly mod_len big-endian bytes; all zeros when
mod is 0. mod_len == 0 gives empty output.

Length handling (run_inner):
  base_len or mod_len >= 2**64       -> error under both rule sets
  exp_len >= 2**64                   -> treated as 2**64 - 1
  Osaka (EIP-7823): any length > 1024 -> error
  The length checks come before the gas calculation.

Gas (gas_calc, calculate_iteration_count):
  max_len = max(base_len, mod_len); words = ceil(max_len / 8)
  head = the first min(exp_len, 32) bytes of the exponent as an integer
         (revm reads the leading bytes; zero padded when the input is short)
  Berlin (EIP-2565): complexity = words**2; multiplier = 8; divisor = 3; min = 200
  Osaka (EIP-7883):  complexity = 16 if max_len <= 32 else 2 * words**2;
                     multiplier = 16; divisor = 1; min = 500
  iterations:
    exp_len <= 32 and head == 0: 0
    exp_len <= 32:               head.bit_length() - 1
    exp_len > 32:                sat64(multiplier * (exp_len - 32))
                                 +sat64 (max(1, head.bit_length()) - 1)
    then max(iterations, 1)
  gas = max(min, min(2**64 - 1, complexity * iterations // divisor))

Crate-specific: run() refuses with Error::GasCeiling when gas exceeds
RUN_GAS_CEILING = 2**40, so that operand allocation stays bounded. No chain can
pay that much, so it never changes a result that a block could contain.

Case tuple: (input, berlin_status, berlin_gas, osaka_status, osaka_gas, output)
status 0 = ok, 1 = Error::LengthLimit (gas fails too), 2 = gas ok but run gives
Error::GasCeiling. output is meaningful when either status is 0.
"""

import os
import random

U64 = (1 << 64) - 1
CEILING = 1 << 40
OK, LENGTH_LIMIT, GAS_CEILING = 0, 1, 2
BERLIN, OSAKA = "berlin", "osaka"


def sat(value):
    return min(value, U64)


def word(data, start):
    chunk = data[start:start + 32]
    return int.from_bytes(chunk + bytes(32 - len(chunk)), "big")


def padded(data, start, length):
    chunk = data[start:start + length]
    return chunk + bytes(length - len(chunk))


def gas(data, rules):
    base_len, exp_len, mod_len = word(data, 0), word(data, 32), word(data, 64)
    if base_len > U64 or mod_len > U64:
        return None
    exp_len = sat(exp_len)
    if rules == OSAKA and max(base_len, exp_len, mod_len) > 1024:
        return None
    head = int.from_bytes(padded(data, 96 + base_len, min(exp_len, 32)), "big")
    max_len = max(base_len, mod_len)
    words = (max_len + 7) // 8
    if rules == BERLIN:
        complexity, multiplier, divisor, floor = words * words, 8, 3, 200
    else:
        complexity = 16 if max_len <= 32 else 2 * words * words
        multiplier, divisor, floor = 16, 1, 500
    if exp_len <= 32:
        iterations = head.bit_length() - 1 if head else 0
    else:
        iterations = sat(sat(multiplier * (exp_len - 32)) + max(1, head.bit_length()) - 1)
    iterations = max(iterations, 1)
    return max(floor, sat(complexity * iterations // divisor))


def output(data):
    base_len, exp_len, mod_len = word(data, 0), word(data, 32), word(data, 64)
    if mod_len == 0:
        return b""
    base = int.from_bytes(padded(data, 96, base_len), "big")
    exponent = int.from_bytes(padded(data, 96 + base_len, exp_len), "big")
    modulus = int.from_bytes(padded(data, 96 + base_len + exp_len, mod_len), "big")
    if modulus == 0:
        return bytes(mod_len)
    return pow(base, exponent, modulus).to_bytes(mod_len, "big")


def evaluate(data):
    row = [data]
    runnable = False
    for rules in (BERLIN, OSAKA):
        cost = gas(data, rules)
        if cost is None:
            row += [LENGTH_LIMIT, 0]
        elif cost > CEILING:
            row += [GAS_CEILING, cost]
        else:
            row += [OK, cost]
            runnable = True
    row.append(output(data) if runnable else b"")
    return tuple(row)


def encode(base, exponent, modulus):
    return (
        len(base).to_bytes(32, "big")
        + len(exponent).to_bytes(32, "big")
        + len(modulus).to_bytes(32, "big")
        + base
        + exponent
        + modulus
    )


def header(base_len, exp_len, mod_len):
    return base_len.to_bytes(32, "big") + exp_len.to_bytes(32, "big") + mod_len.to_bytes(32, "big")


def number(value, length):
    return value.to_bytes(length, "big")


def edge_cases(rng):
    cases = [b"", b"\x00", bytes(95), bytes(96), bytes(97)]
    cases.append(encode(b"", b"", b""))
    cases.append(encode(b"\x02", b"", b""))
    cases.append(encode(b"\x02", b"\x03", b""))
    cases.append(encode(b"", b"", b"\x07"))
    cases.append(encode(b"", b"\x05", b"\x07"))
    cases.append(encode(b"\x00", b"\x00", b"\x07"))
    cases.append(encode(b"\x03", b"", b"\x07"))
    cases.append(encode(b"\x03", b"\x00\x00", b"\x07"))
    cases.append(encode(b"\x03", b"\x00\x00", b"\x01"))
    cases.append(encode(b"\x03", b"\x05", b"\x00"))
    cases.append(encode(b"\x03", b"\x05", bytes(40)))
    cases.append(encode(b"\x03", b"\x05", b"\x01"))
    cases.append(encode(b"\x03", b"\x05", number(1, 33)))
    cases.append(encode(b"\x03", b"\x05", b"\x02"))
    cases.append(encode(b"\x03", b"\xff\xff", b"\x00\x00\x00\x08"))
    cases.append(encode(b"\x02", b"\xff\xff", number(1 << 64, 9)))
    cases.append(encode(b"\x03", b"\xff\xff", number(1 << 64, 9)))
    cases.append(encode(b"\x03", b"\xff\xff", number(1 << 128, 17)))
    cases.append(encode(b"\x03", b"\xff\xff", number(1 << 127, 16)))
    cases.append(encode(b"\x03", b"\xff\xff", number(1 << 200, 26)))
    cases.append(encode(number(3, 1), number((1 << 256) - 1, 32), number((1 << 256) - 189, 32)))
    for size in (1, 8, 9, 16, 31, 32, 33, 64, 65, 100):
        ones = b"\xff" * size
        cases.append(encode(ones, ones, ones))
        cases.append(encode(ones, ones, ones[:-1] + b"\xfe"))
        cases.append(encode(ones, b"\x02", number((1 << (8 * size)) - 3 if size > 1 else 253, size)))
    add_back_base = 3 + (1 << 191)
    add_back_modulus = 1 + (1 << 189)
    cases.append(encode(number(add_back_base, 24), b"\x01", number(add_back_modulus, 24)))
    cases.append(encode(number(add_back_base, 24), b"\x03", number(add_back_modulus, 24)))
    cases.append(encode(number((1 << 192) - 1, 24), b"\x05", number((1 << 127) + 1, 16)))
    cases.append(encode(number((1 << 256) - 1, 32), b"\x05", number((1 << 191) + (1 << 64) - 1, 24)))
    for exp_len in (0, 1, 31, 32, 33, 34, 64, 65):
        for top in (0x00, 0x01, 0x80, 0xff):
            exponent = bytes([top]) + rng.randbytes(exp_len - 1) if exp_len else b""
            base = rng.randbytes(rng.choice((1, 32, 33, 40)))
            modulus = rng.randbytes(rng.choice((1, 31, 32, 33, 41)))
            cases.append(encode(base, exponent, modulus))
    cases.append(encode(rng.randbytes(8), bytes(32) + rng.randbytes(4), rng.randbytes(8)))
    cases.append(encode(rng.randbytes(8), bytes(33), rng.randbytes(8)))
    cases.append(encode(rng.randbytes(8), bytes(31) + b"\x01" + bytes(8), rng.randbytes(8)))
    for max_len in (31, 32, 33, 39, 40, 41):
        cases.append(encode(rng.randbytes(max_len), rng.randbytes(3), rng.randbytes(5)))
        cases.append(encode(rng.randbytes(5), rng.randbytes(3), rng.randbytes(max_len)))
    return cases


def truncated_cases(rng):
    cases = []
    full = encode(rng.randbytes(20), rng.randbytes(40), rng.randbytes(24))
    for keep in (0, 1, 31, 32, 63, 64, 95, 96, 97, 115, 116, 117, 130, 148, 155, 156, 157, 179):
        cases.append(full[:keep])
    cases.append(full + b"\xaa\xbb\xcc")
    cases.append(header(20, 40, 24) + rng.randbytes(20) + b"\x01")
    cases.append(header(3, 70, 9) + b"\x05\x06\x07" + b"\x00\x00\x03")
    cases.append(header(3, 70, 9) + b"\x05\x06\x07" + bytes(69) + b"\x03" + b"\x01\x02")
    cases.append(header(1, 300, 2) + b"\x07" + b"\x01")
    cases.append(header(1, 40, 16) + b"\x06" + b"\x00\x00\x09")
    cases.append(header(0, 3, 4) + b"\x01\x00\x01" + b"\x80")
    return cases


def long_cases(rng):
    cases = []
    for lengths in ((1024, 1, 1), (1, 1024, 1), (1, 1, 1024), (1025, 1, 1), (1, 1025, 1), (1, 1, 1025)):
        cases.append(header(*lengths) + b"\x05\x03\x07")
        cases.append(header(*lengths))
    cases.append(encode(b"\xff" * 1024, b"\x03", b"\xff" * 1024))
    cases.append(encode(rng.randbytes(1025), b"\x03", rng.randbytes(1025)))
    cases.append(encode(rng.randbytes(300), rng.randbytes(2), rng.randbytes(256)[:-1] + b"\x00"))
    cases.append(header(1024, 1024, 1024))
    cases.append(header(1 << 24, 1, 1))
    cases.append(header(0, 1, 1 << 24) + b"\x02")
    cases.append(header(1 << 32, 0, 0))
    cases.append(header(0, 1 << 32, 0))
    cases.append(header(0, 1 << 32, 1))
    cases.append(header(0, 1 << 62, 0))
    cases.append(header(0, U64, 0))
    cases.append(header(0, U64, 1))
    cases.append(header(U64, U64, U64))
    cases.append(header(U64, 0, 0))
    cases.append(header(0, 0, U64))
    cases.append(header(64, U64, 64))
    cases.append(header(1 << 64, 0, 0))
    cases.append(header(0, 1 << 64, 0))
    cases.append(header(0, 1 << 64, 64))
    cases.append(header(0, 0, 1 << 64))
    cases.append(header(1 << 255, 1, 1))
    cases.append(header(1, 1 << 255, 1))
    cases.append(header(1, (1 << 256) - 1, 1) + b"\x02\x03\x05")
    cases.append(header((1 << 256) - 1, (1 << 256) - 1, (1 << 256) - 1))
    cases.append(header(1, 1, 1 << 200))
    cases.append(b"\x01" + bytes(31) + header(0, 1, 1)[32:])
    cases.append(header(1, 1, 1)[:64] + b"\x00\x00\x01")
    return cases


def structured(rng, limbs):
    choices = (0, 1, U64, 1 << 63, (1 << 63) - 1, 1 << 32, rng.getrandbits(64))
    value = 0
    for _ in range(limbs):
        value = (value << 64) | rng.choice(choices)
    return value


def structured_cases(rng):
    cases = []
    for _ in range(60):
        modulus_limbs = rng.randint(1, 5)
        modulus = structured(rng, modulus_limbs) | (rng.getrandbits(1) << (64 * modulus_limbs - 1))
        if rng.getrandbits(2):
            modulus |= 1
        base = structured(rng, rng.randint(1, 7))
        exponent = structured(rng, rng.randint(1, 2)) >> rng.randint(0, 100)
        cases.append(
            encode(
                number(base, (base.bit_length() + 7) // 8),
                number(exponent, (exponent.bit_length() + 7) // 8),
                number(modulus, modulus_limbs * 8),
            )
        )
    return cases


def even_cases(rng):
    cases = []
    for shift in (1, 2, 7, 8, 63, 64, 65, 127, 128, 129, 192, 300):
        for odd_bytes in (0, 1, 8, 9, 30):
            odd = int.from_bytes(rng.randbytes(odd_bytes), "big") | 1
            modulus = odd << shift
            length = (modulus.bit_length() + 7) // 8 + rng.randint(0, 2)
            for base_parity in (0, 1):
                base = int.from_bytes(rng.randbytes(rng.randint(1, 60)), "big") | 1
                base -= 1 - base_parity
                exponent = rng.randbytes(rng.choice((1, 2, 5, 33)))
                cases.append(encode(number(base, 60), exponent, number(modulus, length)))
    return cases


def random_cases(rng):
    cases = []
    for exp_len in (1, 2, 3, 4, 10, 11, 30, 31, 84, 85, 150, 200):
        modulus = rng.randbytes(rng.randint(1, 80))
        modulus = modulus[:-1] + bytes([modulus[-1] | 1])
        cases.append(encode(rng.randbytes(rng.randint(0, 100)), b"\xff" + rng.randbytes(exp_len - 1), modulus))
    for _ in range(70):
        base = rng.randbytes(rng.randint(0, 200))
        exponent = rng.randbytes(rng.randint(0, 200))
        modulus = rng.randbytes(rng.randint(0, 200))
        cases.append(encode(base, exponent, modulus))
    return cases


def literal(data):
    return "&[" + ",".join("0x%02x" % byte for byte in data) + "]"


def main():
    rng = random.Random(0x6D6F64657870)
    inputs = edge_cases(rng) + truncated_cases(rng) + long_cases(rng)
    inputs += structured_cases(rng) + even_cases(rng) + random_cases(rng)
    lines = ["pub const CASES: &[(&[u8], u8, u64, u8, u64, &[u8])] = &["]
    for data in inputs:
        _, berlin_status, berlin_gas, osaka_status, osaka_gas, result = evaluate(data)
        lines.append(
            "    (%s, %d, %d, %d, %d, %s),"
            % (literal(data), berlin_status, berlin_gas, osaka_status, osaka_gas, literal(result))
        )
    lines.append("];")
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(target, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    print("cases:", len(inputs))


main()
