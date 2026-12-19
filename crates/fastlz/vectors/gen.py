#!/usr/bin/env python3
# Oracle script for crates/fastlz. Run from anywhere: python3 -I crates/fastlz/vectors/gen.py
# Emits crates/fastlz/src/vectors.rs.
#
# Sources of expected values:
# 1. REFERENCE_CASES are transcribed verbatim from the unit tests of the reference crate
#    /home/brian/eth/base/base/crates/common/flz/src/flz.rs (test_flz_compress_len, rstest cases).
# 2. MAINNET_CASES come from fixtures/large/b71990000.jsonl (Base mainnet blocks captured by
#    tools/capture.py): raw EIP-2718 transactions plus their receipts. Under Fjord and later
#    (unchanged through Isthmus and Jovian) the receipt fields are
#        estimated = max(100_000_000, 836_500 * flz_len - 42_585_600)       (saturating at 0)
#        l1GasUsed = estimated * 16 // 1_000_000
#        l1Fee     = estimated * (16 * l1BaseFeeScalar * l1GasPrice
#                                 + l1BlobBaseFeeScalar * l1BlobBaseFee) // 10**12   (0 for deposits)
#        blobGasUsed (Jovian DA footprint) = estimated // 1_000_000 * daFootprintGasScalar
#    (base/base crates/common/flz/src/flz.rs, crates/common/l1-fees/src/params.rs,
#    crates/execution/rpc/src/eth/receipt.rs). l1GasUsed grows by 13.384 per unit of flz_len,
#    so above the floor of 1600 the inversion to flz_len is exact; at 1600 only flz_len <= 170
#    is known. Each case carries the inclusive range of flz_len that the receipt allows.
# 3. The Python port flz_compress_len below is checked here against every receipt of the
#    fixture (all three receipt fields), and is used only for the PROPERTY_CASES whose
#    inputs are produced by rule.

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
FIXTURE = os.path.join(ROOT, "fixtures", "large", "b71990000.jsonl")
OUT = os.path.join(HERE, "..", "src", "vectors.rs")

MASK32 = 0xFFFFFFFF


def u24(data, i):
    return data[i] | (data[i + 1] << 8) | (data[i + 2] << 16)


def flz_hash(v):
    return ((v * 2654435769) >> 19) & 0x1FFF


def literals(r, size):
    size += 0x21 * (r // 0x20)
    r %= 0x20
    if r != 0:
        size += r + 1
    return size


def match_cost(l, size):
    l -= 1
    size += 3 * (l // 262)
    if l % 262 >= 6:
        return size + 3
    return size + 2


def compare(data, p, q, r):
    l = 0
    r = r - q
    while l < r:
        if data[p + l] != data[q + l]:
            r = 0
        l += 1
    return l


def flz_compress_len(data):
    n = len(data)
    idx = 2
    idx_limit = 0 if n < 13 else n - 13
    anchor = 0
    size = 0
    htab = [0] * 8192
    while idx < idx_limit:
        while True:
            seq = u24(data, idx)
            h = flz_hash(seq)
            r = htab[h]
            htab[h] = idx
            distance = idx - r
            if idx >= idx_limit:
                break
            idx += 1
            if distance < 8192 and seq == u24(data, r):
                break
        if idx >= idx_limit:
            break
        idx -= 1
        if idx > anchor:
            size = literals(idx - anchor, size)
        length = compare(data, r + 3, idx + 3, idx_limit + 9)
        size = match_cost(length, size)
        for _ in range(2):
            idx += length
            length = 1
            htab[flz_hash(u24(data, idx))] = idx
        idx += 1
        anchor = idx
    return literals(n - anchor, size)


def estimated_size(flz_len):
    return max(100_000_000, max(0, 836_500 * flz_len - 42_585_600))


def l1_gas_used(flz_len):
    return estimated_size(flz_len) * 16 // 1_000_000


REFERENCE_CASES = [
    ("empty", b"", 0),
    ("thousand_zeros", bytes(1000), 21),
    ("thousand_forty_twos", bytes([42]) * 1000, 21),
    ("short_hex", bytes.fromhex("FACADE"), 4),
    (
        "sample_contract_call",
        bytes.fromhex(
            "02f901550a758302df1483be21b88304743f94f80e51afb613d764fa61751affd3313c190a86bb870151bd62fd12adb8e41ef24f3f000000000000000000000000000000000000000000000000000000000000006e000000000000000000000000af88d065e77c8cc2239327c5edb3a432268e5831000000000000000000000000000000000000000000000000000000000003c1e5000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000148c89ed219d02f1a5be012c689b4f5b731827bebe000000000000000000000000c001a033fd89cb37c31b2cba46b6466e040c61fc9b2a3675a7f5f493ebd5ad77c497f8a07cdf65680e238392693019b4092f610222e71b7cec06449cb922b93b6a12744e"
        ),
        202,
    ),
    (
        "base_0x5dadeb",
        bytes.fromhex(
            "b9047c02f904788221050883036ee48409c6c87383037f6f941195cf65f83b3a5768f3c496d3a05ad6412c64b78644364c5bb000b90404d123b4d80000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000038000000000000000000000000000000000f6476f90447748c19248ccaa31e6b8bfda4eb9d830f5f47df7f0998f7c2123d9e6137761b75d3184efb0f788e3b14516000000000000000000000000000000000000000000000000000044364c5bb000000000000000000000000000f38e53bd45c8225a7c94b513beadaa7afe5d222d0000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000024000000000000000000000000000000000000000000000000000000000000002a000000000000000000000000000000000000000000000000000000000000002c000000000000000000000000000000000000000000000000000000000000002e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000084d6574614d61736b0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000035697066733a2f2f516d656852577a743347745961776343347564745657557233454c587261436746434259416b66507331696f48610000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000cd0d83d9e840f8e27d5c2e365fd365ff1c05b2480000000000000000000000000000000000000000000000000000000000000ce40000000000000000000000000000000000000000000000000000000000000041e4480d358dbae20880960a0a464d63b06565a0c9f9b1b37aa94b522247b23ce149c81359bf4239d1a879eeb41047ec710c15f5c0f67453da59a383e6abd742971c00000000000000000000000000000000000000000000000000000000000000c001a0b57f0ff8516ea29cb26a44ac5055a5420847d1e16a8e7b03b70f0c02291ff2d5a00ad3771e5f39ccacfff0faa8c5d25ef7a1c179f79e66e828ffddcb994c8b512e"
        ),
        471,
    ),
]

MAINNET_BUDGET_BYTES = 70_000
MAINNET_LARGEST = 3


def load_mainnet():
    records = []
    with open(FIXTURE) as handle:
        for line in handle:
            block = json.loads(line)
            assert len(block["raw_transactions"]) == len(block["receipts"])
            for index, (raw, receipt) in enumerate(zip(block["raw_transactions"], block["receipts"])):
                records.append((block["number"], index, bytes.fromhex(raw[2:]), receipt))
    return records


def receipt_range(receipt):
    used = int(receipt["l1GasUsed"], 16)
    if used == 1600:
        return 0, 170
    candidates = [n for n in range((used * 1_000_000 // 16 + 42_585_600) // 836_500 - 2,
                                   (used * 1_000_000 // 16 + 42_585_600) // 836_500 + 4)
                  if n >= 0 and l1_gas_used(n) == used]
    assert len(candidates) == 1, (used, candidates)
    return candidates[0], candidates[0]


def check_receipt(raw, receipt):
    flz_len = flz_compress_len(raw)
    low, high = receipt_range(receipt)
    assert low <= flz_len <= high, (receipt["transactionHash"], flz_len, low, high)
    estimated = estimated_size(flz_len)
    assert estimated * 16 // 1_000_000 == int(receipt["l1GasUsed"], 16)
    scaled = (16 * int(receipt["l1BaseFeeScalar"], 16) * int(receipt["l1GasPrice"], 16)
              + int(receipt["l1BlobBaseFeeScalar"], 16) * int(receipt["l1BlobBaseFee"], 16))
    fee = 0 if receipt["type"] == "0x7e" else estimated * scaled // 10**12
    assert fee == int(receipt["l1Fee"], 16), receipt["transactionHash"]
    footprint = estimated // 1_000_000 * int(receipt["daFootprintGasScalar"], 16)
    assert footprint == int(receipt["blobGasUsed"], 16), receipt["transactionHash"]
    return low, high


def select_mainnet(records):
    chosen = {}
    largest = sorted(records, key=lambda r: (-len(r[2]), r[0], r[1]))[:MAINNET_LARGEST]
    for record in largest:
        chosen[(record[0], record[1])] = record
    total = sum(len(r[2]) for r in chosen.values())
    seen = set(r[2] for r in chosen.values())
    for stride_offset in range(3):
        for record in records:
            if record[1] % 3 != stride_offset or record[2] in seen:
                continue
            if total + len(record[2]) > MAINNET_BUDGET_BYTES:
                continue
            if len(record[2]) > 4096:
                continue
            chosen[(record[0], record[1])] = record
            seen.add(record[2])
            total += len(record[2])
    return [chosen[key] for key in sorted(chosen)]


def xorshift_bytes(seed, count):
    state = seed & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    for _ in range(count):
        state ^= (state << 13) & 0xFFFFFFFFFFFFFFFF
        state ^= state >> 7
        state ^= (state << 17) & 0xFFFFFFFFFFFFFFFF
        out.append(state >> 56)
    return bytes(out)


def property_inputs():
    cases = []
    for n in range(0, 40):
        cases.append(("ramp_%d" % n, bytes(range(n))))
    for n in (16, 100, 1000, 5000):
        cases.append(("random_%d" % n, xorshift_bytes(0x9E3779B97F4A7C15 + n, n)))
    for period in (1, 2, 3, 4, 5, 7, 13, 31, 32, 33, 100, 261, 262, 263, 1000):
        unit = xorshift_bytes(0xC0FFEE + period, period)
        cases.append(("period_%d" % period, (unit * (1500 // period + 2))[:1500]))
    for gap in (8189, 8190, 8191, 8192, 8193):
        unit = xorshift_bytes(0xABCDEF + gap, 40)
        filler = xorshift_bytes(0x123456 + gap, gap)
        cases.append(("distance_%d" % gap, unit + filler[: gap - 40] + unit + bytes(range(20))))
    for tail in range(0, 20):
        unit = xorshift_bytes(0x5EED + tail, 24)
        cases.append(("tail_%d" % tail, unit + b"\x01\x02\x03" + unit + xorshift_bytes(0x7A11 + tail, tail)))
    mixed = bytearray()
    for round_index in range(60):
        chunk = xorshift_bytes(0xFEED0000 + round_index, 5 + round_index * 3)
        mixed += chunk
        mixed += bytes([round_index]) * (round_index * 11 % 300)
        if round_index % 4 == 3:
            mixed += mixed[len(mixed) // 3: len(mixed) // 3 + 200 + round_index]
    cases.append(("mixed", bytes(mixed)))
    return cases


ZERO_RUN_LENGTHS = (12, 13, 14, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257, 262, 263, 264, 265, 270, 271, 272,
                    524, 525, 526, 527, 528, 529, 530, 540, 8191, 8192, 8193, 8205, 8206, 8207, 8300, 20000, 70000)


def rust_str(data):
    return '"' + data.hex() + '"'


def main():
    for name, data, expected in REFERENCE_CASES:
        assert flz_compress_len(data) == expected, name

    records = load_mainnet()
    exact = 0
    for _, _, raw, receipt in records:
        low, high = check_receipt(raw, receipt)
        if low == high:
            exact += 1
    selected = select_mainnet(records)

    lines = []
    lines.append("pub const REFERENCE_CASES: &[(&str, &str, u32)] = &[")
    for name, data, expected in REFERENCE_CASES:
        lines.append('    ("%s", %s, %d),' % (name, rust_str(data), expected))
    lines.append("];")
    lines.append("")
    lines.append("pub const MAINNET_CASES: &[(u64, u32, &str, u32, u32, u32)] = &[")
    selected_exact = 0
    for number, index, raw, receipt in selected:
        low, high = receipt_range(receipt)
        if low == high:
            selected_exact += 1
        lines.append("    (%d, %d, %s, %d, %d, %d)," % (number, index, rust_str(raw), int(receipt["l1GasUsed"], 16), low, high))
    lines.append("];")
    lines.append("")
    lines.append("pub const ZERO_RUN_CASES: &[(usize, u32)] = &[")
    for n in ZERO_RUN_LENGTHS:
        lines.append("    (%d, %d)," % (n, flz_compress_len(bytes(n))))
    lines.append("];")
    lines.append("")
    lines.append("pub const PROPERTY_CASES: &[(&str, &str, u32)] = &[")
    for name, data in property_inputs():
        lines.append('    ("%s", %s, %d),' % (name, rust_str(data), flz_compress_len(data)))
    lines.append("];")
    lines.append("")
    with open(OUT, "w") as handle:
        handle.write("\n".join(lines))
    sys.stderr.write(
        "fixture receipts checked: %d (exact inversions %d); emitted mainnet %d (exact %d), property %d\n"
        % (len(records), exact, len(selected), selected_exact, len(property_inputs()))
    )


if __name__ == "__main__":
    main()
