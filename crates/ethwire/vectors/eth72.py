import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATES = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(CRATES, "enr", "vectors"))

import oracle

SOURCE = "devp2p eth.md sections NewPooledTransactionHashes (0x08), GetCells (0x14), Cells (0x15), Receipts (0x10); EIP-8070 for the cell bitmap as a 16 byte big endian integer"
CELL = 2048


def mask_bytes(mask):
    return mask.to_bytes(16, "big")


def main():
    rng = random.Random(8070)
    out = ["pub const SOURCE: &str = \"%s\";\n" % SOURCE]
    rows = []
    for count in (0, 1, 3, 40):
        types = bytes(rng.choice((0, 1, 2, 3, 4)) for _ in range(count))
        sizes = [rng.choice((0, 1, 127, 128, 70000, 2 ** 40)) for _ in range(count)]
        hashes = [rng.randbytes(32) for _ in range(count)]
        mask = rng.choice((0, 1, 2 ** 127, 2 ** 128 - 1, rng.getrandbits(128)))
        wire = oracle.rlp([types, sizes, hashes, mask_bytes(mask)])
        rows.append('    ("%s", &[%s], "%s", %d, "%s"),\n' % (types.hex(), ", ".join(str(size) for size in sizes), b"".join(hashes).hex(), mask, wire.hex()))
    out.append("pub const POOLED_HASHES72: &[(&str, &[u64], &str, u128, &str)] = &[\n%s];\n" % "".join(rows))
    rows = []
    for count in (0, 1, 5):
        request = rng.choice((0, 7, 2 ** 63))
        hashes = [rng.randbytes(32) for _ in range(count)]
        mask = rng.choice((0, 5, 2 ** 128 - 1, rng.getrandbits(128)))
        wire = oracle.rlp([request, hashes, mask_bytes(mask)])
        rows.append('    (%d, "%s", %d, "%s"),\n' % (request, b"".join(hashes).hex(), mask, wire.hex()))
    out.append("pub const GET_CELLS: &[(u64, &str, u128, &str)] = &[\n%s];\n" % "".join(rows))
    rows = []
    for count, per in ((0, 0), (1, 1), (2, 3)):
        request = rng.choice((1, 300))
        hashes = [rng.randbytes(32) for _ in range(count)]
        seeds = [rng.randrange(1, 255) for _ in range(count)]
        groups = [[bytes([(seed + cell) % 256]) * CELL for cell in range(per)] for seed in seeds]
        mask = rng.getrandbits(128)
        wire = oracle.rlp([request, hashes, groups, mask_bytes(mask)])
        rows.append('    (%d, "%s", &[%s], %d, %d, "%s"),\n' % (request, b"".join(hashes).hex(), ", ".join(str(seed) for seed in seeds), per, mask, oracle.keccak256(wire).hex()))
    out.append("pub const CELLS: &[(u64, &str, &[u8], usize, u128, &str)] = &[\n%s];\n" % "".join(rows))
    rows = []
    for kind, ok, gas, logs, extra in ((0, True, 21000, 0, []), (2, False, 2 ** 33, 2, []), (3, True, 90000, 1, []), (0x7E, True, 46000, 1, [9]), (0x7E, True, 46000, 0, [9, 1])):
        made = [[rng.randbytes(20), [rng.randbytes(32) for _ in range(rng.randrange(0, 5))], rng.randbytes(rng.choice((0, 1, 70)))] for _ in range(logs)]
        wire = oracle.rlp([kind, b"\x01" if ok else b"", gas, made] + extra)
        flat = ";".join("%s,%s,%s" % (log[0].hex(), b"".join(log[1]).hex(), log[2].hex()) for log in made)
        rows.append('    (%d, %s, %d, "%s", %d, %d, "%s"),\n' % (kind, "true" if ok else "false", gas, flat, extra[0] if len(extra) > 0 else -1, extra[1] if len(extra) > 1 else -1, wire.hex()))
    out.append("pub const RECEIPTS69: &[(u8, bool, u64, &str, i64, i64, &str)] = &[\n%s];\n" % "".join(rows))
    bad = [
        ("hashes72", "MissingField", oracle.rlp([b"\x02", [5], [bytes(32)]])),
        ("hashes72", "CellMask", oracle.rlp([b"\x02", [5], [bytes(32)], bytes(15)])),
        ("hashes72", "CellMask", oracle.rlp([b"\x02", [5], [bytes(32)], bytes(17)])),
        ("hashes72", "LengthMismatch", oracle.rlp([b"\x02\x03", [5], [bytes(32)], bytes(16)])),
        ("get_cells", "CellMask", oracle.rlp([1, [bytes(32)], b""])),
        ("get_cells", "MissingField", oracle.rlp([1, [bytes(32)]])),
        ("get_cells", "Rlp", oracle.rlp([1, [bytes(31)], bytes(16)])),
        ("get_cells", "Rlp", oracle.rlp([1, bytes(32), bytes(16)])),
        ("cells", "LengthMismatch", oracle.rlp([1, [bytes(32)], [], bytes(16)])),
        ("cells", "LengthMismatch", oracle.rlp([1, [], [[]], bytes(16)])),
        ("cells", "Rlp", oracle.rlp([1, [bytes(32)], [bytes(CELL)], bytes(16)])),
        ("cells", "CellMask", oracle.rlp([1, [bytes(32)], [[bytes(CELL)]], bytes(8)])),
        ("cells", "MissingField", oracle.rlp([1, [bytes(32)], [[bytes(CELL)]]])),
    ]
    out.append("pub const REJECTED72: &[(&str, &str, &str)] = &[\n%s];\n" % "".join('    ("%s", "%s", "%s"),\n' % (kind, name, data.hex()) for kind, name, data in bad))
    body = [1, 7, rng.randbytes(20), rng.randbytes(40), []]
    blob = [body, 1, [rng.randbytes(300)], [rng.randbytes(48)], [rng.randbytes(48)]]
    old_blob = [body, [rng.randbytes(300)], [rng.randbytes(48)], [rng.randbytes(48)]]
    slim = [body, 1, [], [rng.randbytes(48)], [rng.randbytes(48)]]
    plain = b"\x03" + oracle.rlp(body)
    hashed = [
        (oracle.rlp(body), 0, oracle.keccak256(oracle.rlp(body))),
        (b"\x01" + oracle.rlp(body), 1, oracle.keccak256(b"\x01" + oracle.rlp(body))),
        (b"\x02" + oracle.rlp(body), 2, oracle.keccak256(b"\x02" + oracle.rlp(body))),
        (b"\x04" + oracle.rlp(body), 4, oracle.keccak256(b"\x04" + oracle.rlp(body))),
        (plain, 3, oracle.keccak256(plain)),
        (b"\x03" + oracle.rlp(blob), 3, oracle.keccak256(plain)),
        (b"\x03" + oracle.rlp(old_blob), 3, oracle.keccak256(plain)),
        (b"\x03" + oracle.rlp(slim), 3, oracle.keccak256(plain)),
    ]
    out.append("pub const HASHED: &[(&str, u8, &str)] = &[\n%s];\n" % "".join('    ("%s", %d, "%s"),\n' % (wire.hex(), kind, digest.hex()) for wire, kind, digest in hashed))
    unhashed = [b"", b"\x00" + oracle.rlp(body), b"\x80", b"\x02", b"\x02" + oracle.rlp(body)[:-1], oracle.rlp(body) + b"\x00", b"\x03" + oracle.rlp([]), b"\x02" + oracle.rlp(b"abc"), oracle.rlp(b"abc")]
    out.append("pub const UNHASHED: &[&str] = &[%s];\n" % ", ".join('"%s"' % wire.hex() for wire in unhashed))
    typed = b"\x02" + oracle.rlp(body)
    wrapped = (oracle.rlp([body, typed]), oracle.rlp([oracle.rlp(body), typed]), oracle.rlp([body, b"\x80" + oracle.rlp(body)]))
    out.append("pub const WRAPPED: (&str, &str, &str) = (%s);\n" % ", ".join('"%s"' % wire.hex() for wire in wrapped))
    out.append("pub const SHORT_CELL: &str = \"%s\";\n" % oracle.rlp([bytes(CELL), bytes(CELL - 1)])[3:].hex())
    with open(os.path.join(os.path.dirname(HERE), "src", "vectors72.rs"), "w") as handle:
        handle.write("".join(out))


main()
