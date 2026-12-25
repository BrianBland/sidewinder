"""Writes src/vectors.rs for crates/beacon and crates/lightclient (the first two steps of the same chain).

Run: python3 -I crates/beacon/vectors/gen.py DIR
DIR is the unpacked `tests` folder of the consensus spec test release (minimal preset).
CHAIN is light_client/sync/light_client_sync of gloas with its expected roots, CUSTODY is
networking/get_custody_groups of fulu, and DIGESTS are computed here with hashlib from the
fork versions, genesis validators roots and blob schedules of the published network configurations.
"""

import hashlib
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def snappy(data):
    at = length = shift = 0
    while True:
        byte = data[at]
        at += 1
        length |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            break
    out = bytearray()
    while at < len(data):
        tag = data[at]
        at += 1
        if tag & 3 == 0:
            size = tag >> 2
            if size >= 60:
                extra = size - 59
                size = int.from_bytes(data[at:at + extra], "little")
                at += extra
            out += data[at:at + size + 1]
            at += size + 1
            continue
        if tag & 3 == 1:
            size, back = (tag >> 2 & 7) + 4, (tag >> 5) << 8 | data[at]
            at += 1
        else:
            wide = 2 if tag & 3 == 2 else 4
            size, back = (tag >> 2) + 1, int.from_bytes(data[at:at + wide], "little")
            at += wide
        for _ in range(size):
            out.append(out[-back])
    assert len(out) == length
    return bytes(out)


def array(data):
    return "[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def digest(root, version, limit=None):
    base = hashlib.sha256(version + bytes(28) + root).digest()
    if limit is None:
        return base[:4]
    return bytes(a ^ b for a, b in zip(base[:4], hashlib.sha256(struct.pack("<QQ", *limit)).digest()))


def chain(folder, most=None):
    def load(name):
        return snappy(open(os.path.join(folder, name + ".ssz_snappy"), "rb").read())

    meta = open(os.path.join(folder, "meta.yaml")).read()
    steps = open(os.path.join(folder, "steps.yaml")).read()

    def field(name, text):
        return re.search(name + r":\s*'?0x([0-9a-f]+)", text).group(1)

    out = ["pub const CHAIN_GENESIS: [u8; 32] = %s;" % array(bytes.fromhex(field("genesis_validators_root", meta))),
           "pub const CHAIN_ROOT: [u8; 32] = %s;" % array(bytes.fromhex(field("trusted_block_root", meta))),
           "pub static CHAIN_BOOTSTRAP: &[u8] = &%s;" % array(load("bootstrap")),
           "pub static CHAIN_STEPS: &[(u64, &[u8], [u8; 32], [u8; 32])] = &["]
    for step in re.split(r"^- ", steps, flags=re.M)[1:][:most]:
        slot = re.search(r"current_slot: (\d+)", step).group(1)
        update = re.search(r"\n\s+update:\s+(update_\w+)", step)
        roots = [bytes.fromhex(text) for text in re.findall(r"beacon_root: '0x([0-9a-f]+)'", step)]
        out.append("    (%s, &%s, %s, %s)," % (slot, array(load(update.group(1)) if update else b""), array(roots[0]), array(roots[1])))
    return out + ["];"]


def custody(folder):
    out = ["pub static CUSTODY: &[([u8; 32], u64, &[u64])] = &["]
    for name in sorted(os.listdir(folder)):
        text = open(os.path.join(folder, name, "meta.yaml")).read()
        node = int(re.search(r"node_id:\s+(\d+)", text).group(1))
        count = re.search(r"custody_group_count: (\d+)", text).group(1)
        groups = re.search(r"result: \[(.*?)\]", text, re.S).group(1).split()
        out.append("    (%s, %s, &[%s])," % (array(node.to_bytes(32, "big")), count, " ".join(groups)))
    return out + ["];"]


def main():
    tests = sys.argv[1]
    mainnet = bytes.fromhex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95")
    sepolia = bytes.fromhex("d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078")
    hoodi = bytes.fromhex("212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f")
    rows = [(498291, digest(mainnet, bytes([6, 0, 0, 0]), (419072, 21)), digest(mainnet, bytes([7, 0, 0, 0]), (419072, 21))),
            (200000, digest(sepolia, bytes([0x90, 0, 0, 0x73])), digest(sepolia, bytes([0x90, 0, 0, 0x74]))),
            (145715, digest(hoodi, bytes([0x80, 0, 9, 0x10]), (54016, 21)), bytes(4))]
    out = ["pub const DIGESTS: [(u64, [u8; 4], [u8; 4]); 3] = ["]
    out += ["    (%d, %s, %s)," % (epoch, array(now), array(later)) for epoch, now, later in rows] + ["];"]
    out += chain(os.path.join(tests, "minimal/gloas/light_client/sync/pyspec_tests/light_client_sync"))
    out += custody(os.path.join(tests, "minimal/fulu/networking/get_custody_groups/pyspec_tests"))
    open(os.path.join(HERE, "..", "src", "vectors.rs"), "w").write("\n".join(out) + "\n")
    short = chain(os.path.join(tests, "minimal/gloas/light_client/sync/pyspec_tests/light_client_sync"), 2)
    open(os.path.join(HERE, "..", "..", "lightclient", "src", "vectors.rs"), "w").write("\n".join(short) + "\n")


main()
