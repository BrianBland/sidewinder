import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATES = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(CRATES, "enr", "vectors"))

import oracle



def main():
    rng = random.Random(8070)
    out = []
    rows = []
    for kind, ok, gas, logs, extra in ((0, True, 21000, 0, []), (2, False, 2 ** 33, 2, []), (3, True, 90000, 1, []), (0x7E, True, 46000, 1, [9]), (0x7E, True, 46000, 0, [9, 1])):
        made = [[rng.randbytes(20), [rng.randbytes(32) for _ in range(rng.randrange(0, 5))], rng.randbytes(rng.choice((0, 1, 70)))] for _ in range(logs)]
        wire = oracle.rlp([kind, b"\x01" if ok else b"", gas, made] + extra)
        flat = ";".join("%s,%s,%s" % (log[0].hex(), b"".join(log[1]).hex(), log[2].hex()) for log in made)
        rows.append('    (%d, %s, %d, "%s", %d, %d, "%s"),\n' % (kind, "true" if ok else "false", gas, flat, extra[0] if len(extra) > 0 else -1, extra[1] if len(extra) > 1 else -1, wire.hex()))
    out.append("pub const RECEIPTS69: &[(u8, bool, u64, &str, i64, i64, &str)] = &[\n%s];\n" % "".join(rows))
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
    with open(os.path.join(os.path.dirname(HERE), "src", "tests", "receipt_vectors.rs"), "w") as handle:
        handle.write("".join(out))


main()
