import json
import os
import random
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
CRATES = os.path.dirname(os.path.dirname(HERE))
REPO = os.path.dirname(CRATES)
FIXTURE = os.path.join(REPO, "fixtures", "large", "b71990000.jsonl")
sys.path.insert(0, os.path.join(CRATES, "enr", "vectors"))
sys.path.insert(0, HERE)

import eip_forkid
import oracle

SOURCES = {
    "base_fork_ids": "base/base crates/execution/chainspec/src/spec.rs test base_mainnet_forkids at 9b2ddd64",
    "base_fork_times": "base/base crates/common/chains/src/config.rs const MAINNET at 9b2ddd64, Delta excluded per spec.rs",
    "fork_id_rule": "EIP-2124 and EIP-6122 (eip_forkid.SOURCES); fork_id and verdict below are written from their text. "
    "Which forks count on Base was first read in base/reth crates/chainspec/src/spec.rs ChainSpec::fork_id at 2b20e42",
    "fork_next_clock": "EIP-6122 leaves open whether FORK_NEXT is a block number or a time; like deployed nodes, a value above "
    "the timestamp of Ethereum's genesis block (1438269973) is also read as a time",
    "eth69": "https://eips.ethereum.org/EIPS/eip-7642",
    "base_receipt69": "base/base crates/common/consensus/src/receipts/receipt.rs rlp_encode_fields_without_bloom",
}

BASE_GENESIS = "f712aa9241cc24369b143cf6dce85f0902a9731e70d66818a3a5845b296c73dd"
BASE_GENESIS_TIME = 1686789347
BASE_TIMES = [
    1704992401,
    1710374401,
    1720627201,
    1726070401,
    1736445601,
    1746806401,
    1764691201,
    1779991200,
    1782410400,
    1790791200,
    1793901600,
]
BASE_EXPECTED = [
    (0, 0x67DA0260, 1704992401),
    (1704992400, 0x67DA0260, 1704992401),
    (1704992401, 0x3C283CB3, 1710374401),
    (1710374400, 0x3C283CB3, 1710374401),
    (1710374401, 0x51CC98B3, 1720627201),
    (1720627200, 0x51CC98B3, 1720627201),
    (1720627201, 0xE4010EB9, 1726070401),
    (1726070401, 0xBC38F9CA, 1736445601),
    (1736445601, 0x3A2AF183, 1746806401),
    (1746806401, 0x86728B4E, 1764691201),
]

MAINNET_GENESIS = "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
PETERSBURG_BLOCKS = [1150000, 1920000, 2463000, 2675000, 4370000, 7280000, 7280000]
MAINNET_BLOCKS = PETERSBURG_BLOCKS + [9069000, 9200000, 12244000, 12965000, 13773000, 15050000]
MAINNET_TIMES = [1681338455, 1710338135, 1746612311, 1764798551, 1765290071, 1767747671]
NEXT_IS_A_TIME_ABOVE = 1438269973
SCHEDULES = [
    ("petersburg", MAINNET_GENESIS, 0, PETERSBURG_BLOCKS, []),
    ("withdrawals", MAINNET_GENESIS, 0, MAINNET_BLOCKS + [18000000], [1668000000]),
    ("homestead_then_time", MAINNET_GENESIS, 0, [1150000], [1668000000]),
    ("mainnet", MAINNET_GENESIS, 0, MAINNET_BLOCKS, MAINNET_TIMES),
    ("base", BASE_GENESIS, BASE_GENESIS_TIME, [], BASE_TIMES),
]
PETERSBURG, WITHDRAWALS, HOMESTEAD_THEN_TIME, MAINNET, BASE = range(5)
VALIDATION_SAMPLES_PER_RULE = 12
BLOCK_ERA_TIME = 1500000000
VERDICTS = ["Compatible", "RemoteStale", "LocalIncompatibleOrStale"]
RULES = ["1a by number", "1a by time", "1a time on a block schedule", "1b", "2", "2 stale", "3", "4"]

rng = random.Random(0xE7468)


def fork_id(genesis, genesis_time, blocks, times, head_number, head_time):
    checksum = zlib.crc32(bytes.fromhex(genesis))
    last = 0
    for fork in blocks:
        if fork == last:
            continue
        if head_number < fork:
            return checksum, fork
        checksum = zlib.crc32(fork.to_bytes(8, "big"), checksum)
        last = fork
    for fork in times:
        if fork <= genesis_time or fork == last:
            continue
        if head_time < fork:
            return checksum, fork
        checksum = zlib.crc32(fork.to_bytes(8, "big"), checksum)
        last = fork
    return checksum, 0


def forks_of(genesis_time, blocks, times):
    found = []
    for fork in blocks:
        if fork != 0 and (fork, False) not in found:
            found.append((fork, False))
    for fork in times:
        if fork > genesis_time and (fork, True) not in found and (fork, False) not in found:
            found.append((fork, True))
    return found


def verdict(genesis, genesis_time, blocks, times, head_number, head_time, remote_hash, remote_next):
    forks = forks_of(genesis_time, blocks, times)
    states = [zlib.crc32(bytes.fromhex(genesis))]
    for fork, by_time in forks:
        states.append(zlib.crc32(fork.to_bytes(8, "big"), states[-1]))
    passed = 0
    while passed < len(forks) and (head_time if forks[passed][1] else head_number) >= forks[passed][0]:
        passed += 1
    if remote_hash not in states:
        return "LocalIncompatibleOrStale", "4"
    remote_passed = states.index(remote_hash)
    if remote_passed > passed:
        return "Compatible", "3"
    if remote_passed < passed:
        if forks[remote_passed][0] == remote_next:
            return "Compatible", "2"
        return "RemoteStale", "2 stale"
    if remote_next == 0:
        return "Compatible", "1b"
    on_times = forks[passed][1] if passed < len(forks) else any(by_time for _, by_time in forks)
    if on_times:
        if head_time >= remote_next:
            return "LocalIncompatibleOrStale", "1a by time"
    elif head_number >= remote_next:
        return "LocalIncompatibleOrStale", "1a by number"
    elif remote_next > NEXT_IS_A_TIME_ABOVE and head_time >= remote_next:
        return "LocalIncompatibleOrStale", "1a time on a block schedule"
    return "Compatible", "1b"


def heads_of(genesis_time, blocks, times):
    forks = forks_of(genesis_time, blocks, times)
    last_block = max([fork for fork, by_time in forks if not by_time] + [0])
    heads = [(0, genesis_time)]
    for fork, by_time in forks:
        for value in (fork - 1, fork, fork + 1):
            if by_time:
                heads.append((last_block + 5000000, value))
            else:
                heads.append((value, genesis_time))
                heads.append((value, BLOCK_ERA_TIME))
    heads.append((last_block + 60000000, 2**40))
    return heads


def validation_grid(which):
    name, genesis, genesis_time, blocks, times = SCHEDULES[which]
    forks = forks_of(genesis_time, blocks, times)
    states = [zlib.crc32(bytes.fromhex(genesis))]
    for fork, by_time in forks:
        states.append(zlib.crc32(fork.to_bytes(8, "big"), states[-1]))
    foreign = [0x12345678, zlib.crc32(bytes(32)), zlib.crc32(bytes.fromhex(genesis)[::-1])]
    rows = []
    for head_number, head_time in heads_of(genesis_time, blocks, times):
        for position, state in enumerate(states + foreign):
            following = forks[position][0] if position < len(forks) else 0
            for remote_next in sorted(set([0, following, following + 1, head_number, head_number + 1, head_time, head_time + 1, 88888888, 2**64 - 1])):
                found, rule = verdict(genesis, genesis_time, blocks, times, head_number, head_time, state, remote_next)
                rows.append((which, head_number, head_time, state, remote_next, found, rule))
    return rows


def h(value):
    return bytes.fromhex(value[2:] if value.startswith("0x") else value)


def n(value):
    return int(value, 16)


def header_rlp(block):
    fields = [
        h(block["parentHash"]),
        h(block["sha3Uncles"]),
        h(block["miner"]),
        h(block["stateRoot"]),
        h(block["transactionsRoot"]),
        h(block["receiptsRoot"]),
        h(block["logsBloom"]),
        n(block["difficulty"]),
        n(block["number"]),
        n(block["gasLimit"]),
        n(block["gasUsed"]),
        n(block["timestamp"]),
        h(block["extraData"]),
        h(block["mixHash"]),
        h(block["nonce"]),
    ]
    optional = ["baseFeePerGas", "withdrawalsRoot", "blobGasUsed", "excessBlobGas", "parentBeaconBlockRoot", "requestsHash"]
    for name in optional:
        if block.get(name) is None:
            break
        value = block[name]
        fields.append(h(value) if len(value) == 66 else n(value))
    encoded = oracle.rlp(fields)
    assert oracle.keccak256(encoded) == h(block["hash"])
    return encoded


def wire_transaction(raw):
    return oracle.Raw(raw) if raw[0] >= 0xC0 else raw


def receipt_parts(receipt):
    logs = [[h(log["address"]), [h(topic) for topic in log["topics"]], h(log["data"])] for log in receipt["logs"]]
    extra = []
    if receipt.get("depositNonce") is not None:
        extra.append(n(receipt["depositNonce"]))
        if receipt.get("depositReceiptVersion") is not None:
            extra.append(n(receipt["depositReceiptVersion"]))
    status = b"\x01" if n(receipt["status"]) == 1 else b""
    return n(receipt["type"]), status, n(receipt["cumulativeGasUsed"]), h(receipt["logsBloom"]), logs, extra


def receipt68(receipt):
    kind, status, gas, bloom, logs, extra = receipt_parts(receipt)
    body = oracle.rlp([status, gas, bloom, logs] + extra)
    return oracle.Raw(body) if kind == 0 else bytes([kind]) + body


def receipt69(receipt):
    kind, status, gas, bloom, logs, extra = receipt_parts(receipt)
    return [kind, status, gas, logs] + extra


def receipt_row(receipt):
    kind, status, gas, bloom, logs, extra = receipt_parts(receipt)
    return '(%d, %s, %d, "%s", %d, %d, %d), ' % (
        kind,
        "true" if status else "false",
        gas,
        oracle.keccak256(oracle.rlp(logs)).hex(),
        len(logs),
        extra[0] if len(extra) > 0 else -1,
        extra[1] if len(extra) > 1 else -1,
    )


def hexes(items):
    return ", ".join('"%s"' % bytes(item).hex() for item in items)


def main():
    out = []

    rows = []
    for length in [0, 1, 2, 7, 8, 9, 32, 255, 1000]:
        data = rng.randbytes(length)
        split = rng.randrange(length + 1)
        rows.append('    ("%s", %d, %d, %d),\n' % (data.hex(), split, zlib.crc32(data[:split]), zlib.crc32(data)))
    out.append("pub const CRC32: &[(&str, usize, u32, u32)] = &[\n%s];\n" % "".join(rows))

    for timestamp, checksum, upcoming in BASE_EXPECTED:
        assert fork_id(BASE_GENESIS, BASE_GENESIS_TIME, [], BASE_TIMES, 0, timestamp) == (checksum, upcoming)
    assert fork_id(BASE_GENESIS, BASE_GENESIS_TIME, [0, 0], [BASE_GENESIS_TIME] + BASE_TIMES, 5, 0)[0] == 0x67DA0260
    rows = []
    for timestamp in sorted(set([0, BASE_GENESIS_TIME] + [t + d for t in BASE_TIMES for d in (-1, 0, 1)] + [2**40])):
        checksum, upcoming = fork_id(BASE_GENESIS, BASE_GENESIS_TIME, [], BASE_TIMES, timestamp // 2, timestamp)
        cited = "true" if any(timestamp == row[0] for row in BASE_EXPECTED) else "false"
        rows.append("    (%d, 0x%08x, %d, %s),\n" % (timestamp, checksum, upcoming, cited))
    out.append("pub const BASE_FORK_IDS: &[(u64, u32, u64, bool)] = &[\n%s];\n" % "".join(rows))
    out.append("pub const BASE_FORK_TIMES: &[u64] = &[%s];\n" % ", ".join(str(t) for t in BASE_TIMES))
    out.append(oracle.rust_str("BASE_GENESIS", BASE_GENESIS))

    def identity(which, head_number, head_time):
        name, genesis, genesis_time, blocks, times = SCHEDULES[which]
        return fork_id(genesis, genesis_time, blocks, times, head_number, head_time)

    def judged(which, head_number, head_time, remote_hash, remote_next):
        name, genesis, genesis_time, blocks, times = SCHEDULES[which]
        return verdict(genesis, genesis_time, blocks, times, head_number, head_time, remote_hash, remote_next)

    published = []
    for which, table in ((PETERSBURG, eip_forkid.EIP2124_CREATION), (WITHDRAWALS, eip_forkid.EIP6122_CREATION)):
        for head, time, checksum, upcoming in table:
            assert identity(which, head, time) == (checksum, upcoming), (which, head, time)
            published.append((which, head, time))
    homestead, fictional, checksum = eip_forkid.EIP6122_EXAMPLE
    assert SCHEDULES[HOMESTEAD_THEN_TIME][3:] == ([homestead], [fictional])
    assert identity(HOMESTEAD_THEN_TIME, homestead, fictional) == (checksum, 0)
    published.append((HOMESTEAD_THEN_TIME, homestead, fictional))
    assert [time for time, checksum in eip_forkid.EIP7607_MAINNET] == MAINNET_TIMES[3:]
    for time, checksum in eip_forkid.EIP7607_MAINNET:
        assert identity(MAINNET, 30000000, time)[0] == checksum, time
        published.append((MAINNET, 30000000, time))
    for timestamp, checksum, upcoming in BASE_EXPECTED:
        published.append((BASE, timestamp // 2, timestamp))
    rows = []
    for which in range(len(SCHEDULES)):
        name, genesis, genesis_time, blocks, times = SCHEDULES[which]
        heads = heads_of(genesis_time, blocks, times) + [(head, time) for cited, head, time in published if cited == which]
        if which == MAINNET:
            heads += [(30000000, time) for time in MAINNET_TIMES]
        for head, time in sorted(set(heads)):
            checksum, upcoming = identity(which, head, time)
            cited = "true" if (which, head, time) in published else "false"
            rows.append("    (%d, %d, %d, 0x%08x, %d, %s),\n" % (which, head, time, checksum, upcoming, cited))
    assert sum(row.endswith("true),\n") for row in rows) == len(set(published))
    out.append(
        "pub const FORK_SCHEDULES: &[(&str, u64, &[u64], &[u64])] = &[\n%s];\n"
        % "".join(
            '    ("%s", %d, &[%s], &[%s]),\n' % (genesis, genesis_time, ", ".join(str(b) for b in blocks), ", ".join(str(t) for t in times))
            for name, genesis, genesis_time, blocks, times in SCHEDULES
        )
    )
    out.append("pub const FORK_IDS: &[(usize, u64, u64, u32, u64, bool)] = &[\n%s];\n" % "".join(rows))

    cases = []
    for which, table in ((PETERSBURG, eip_forkid.EIP2124_VALIDATION), (WITHDRAWALS, eip_forkid.EIP6122_VALIDATION)):
        for head, time, checksum, upcoming, expected in table:
            assert judged(which, head, time, checksum, upcoming)[0] == expected, (which, head, time, checksum, upcoming)
            cases.append((which, head, time, checksum, upcoming, expected, True))
    sampler = random.Random(0x2124)
    rules = {}
    for which in range(len(SCHEDULES)):
        grid = validation_grid(which)
        for rule in RULES:
            matching = [row for row in grid if row[6] == rule]
            chosen = sampler.sample(matching, min(len(matching), VALIDATION_SAMPLES_PER_RULE))
            cases.extend(row[:6] + (False,) for row in chosen)
            rules[rule] = rules.get(rule, 0) + len(chosen)
    assert sorted(rules) == sorted(RULES) and min(rules.values()) >= 2 * VALIDATION_SAMPLES_PER_RULE, rules
    rows = "".join(
        "    (%d, %d, %d, 0x%08x, %d, %d, %s),\n" % (which, head, time, checksum, upcoming, VERDICTS.index(found), "true" if cited else "false")
        for which, head, time, checksum, upcoming, found, cited in cases
    )
    out.append("pub const FORK_VALIDATION: &[(usize, u64, u64, u32, u64, u8, bool)] = &[\n%s];\n" % rows)

    numbers = [0, 1, 127, 128, 255, 256, 8453, 2**32, 2**64 - 1]
    rows = []
    for case in range(8):
        version, network = rng.choice([66, 67, 68]), rng.choice(numbers)
        difficulty = rng.choice([0, 1, 0x80, 2**64, 2**255, 2**256 - 1, 17179869184])
        head, genesis, fork_hash, upcoming = rng.randbytes(32), rng.randbytes(32), rng.randbytes(4), rng.choice(numbers)
        encoded = oracle.rlp([version, network, difficulty, head, genesis, [fork_hash, upcoming]])
        rows.append(
            '    (%d, %d, "%064x", "%s", "%s", "%s", %d, "%s"),\n'
            % (version, network, difficulty, head.hex(), genesis.hex(), fork_hash.hex(), upcoming, encoded.hex())
        )
    out.append("pub const STATUS68: &[(u64, u64, &str, &str, &str, &str, u64, &str)] = &[\n%s];\n" % "".join(rows))
    rows = []
    for case in range(8):
        version, network = rng.choice([69, 70, 71]), rng.choice(numbers)
        genesis, fork_hash, upcoming = rng.randbytes(32), rng.randbytes(4), rng.choice(numbers)
        earliest, latest, latest_hash = rng.choice(numbers), rng.choice(numbers), rng.randbytes(32)
        encoded = oracle.rlp([version, network, genesis, [fork_hash, upcoming], earliest, latest, latest_hash])
        rows.append(
            '    (%d, %d, "%s", "%s", %d, %d, %d, "%s", "%s"),\n'
            % (version, network, genesis.hex(), fork_hash.hex(), upcoming, earliest, latest, latest_hash.hex(), encoded.hex())
        )
    out.append("pub const STATUS69: &[(u64, u64, &str, &str, u64, u64, u64, &str, &str)] = &[\n%s];\n" % "".join(rows))

    rows = []
    for case in range(10):
        request_id, limit, skip, reverse = rng.choice(numbers), rng.choice(numbers), rng.choice(numbers), case % 2 == 1
        start_hash = rng.randbytes(32) if case % 3 == 0 else b""
        start_number = 0 if start_hash else rng.choice(numbers)
        encoded = oracle.rlp([request_id, [start_hash if start_hash else start_number, limit, skip, 1 if reverse else 0]])
        rows.append(
            '    (%d, "%s", %d, %d, %d, %s, "%s"),\n'
            % (request_id, start_hash.hex(), start_number, limit, skip, "true" if reverse else "false", encoded.hex())
        )
    out.append("pub const GET_HEADERS: &[(u64, &str, u64, u64, u64, bool, &str)] = &[\n%s];\n" % "".join(rows))

    rows = []
    for count in [0, 1, 2, 3, 40]:
        request_id = rng.choice(numbers)
        hashes = [rng.randbytes(32) for _ in range(count)]
        rows.append('    (%d, &[%s], "%s"),\n' % (request_id, hexes(hashes), oracle.rlp([request_id, hashes]).hex()))
    out.append("pub const HASH_REQUESTS: &[(u64, &[&str], &str)] = &[\n%s];\n" % "".join(rows))

    rows = []
    for count in [0, 1, 3]:
        blocks = [(rng.randbytes(32), rng.choice(numbers)) for _ in range(count)]
        encoded = oracle.rlp([[block_hash, number] for block_hash, number in blocks])
        rows.append(
            '    (&[%s], "%s"),\n' % ("".join('("%s", %d), ' % (b.hex(), number) for b, number in blocks), encoded.hex())
        )
    out.append("pub const NEW_BLOCK_HASHES: &[(&[(&str, u64)], &str)] = &[\n%s];\n" % "".join(rows))

    rows = []
    for count in [0, 1, 2, 60]:
        types = bytes(rng.choice([0, 1, 2, 3, 4, 0x7E, 0x7F]) for _ in range(count))
        sizes = [rng.choice([0, 1, 127, 128, 131072, 2**32 - 1]) for _ in range(count)]
        hashes = [rng.randbytes(32) for _ in range(count)]
        rows.append(
            '    ("%s", &[%s], &[%s], "%s"),\n'
            % (types.hex(), ", ".join(str(s) for s in sizes), hexes(hashes), oracle.rlp([types, sizes, hashes]).hex())
        )
    out.append("pub const POOLED_HASHES: &[(&str, &[u64], &[&str], &str)] = &[\n%s];\n" % "".join(rows))

    rows = []
    for case in range(5):
        earliest, latest, latest_hash = rng.choice(numbers), rng.choice(numbers), rng.randbytes(32)
        rows.append(
            '    (%d, %d, "%s", "%s"),\n'
            % (earliest, latest, latest_hash.hex(), oracle.rlp([earliest, latest, latest_hash]).hex())
        )
    out.append("pub const RANGE_UPDATES: &[(u64, u64, &str, &str)] = &[\n%s];\n" % "".join(rows))

    with open(FIXTURE) as handle:
        fixture = [json.loads(line) for line in handle]
    headers = [header_rlp(entry["block"]) for entry in fixture[:3]]
    message = oracle.rlp([0x1122, [oracle.Raw(header) for header in headers]])
    out.append(oracle.rust_hex("REAL_HEADERS_MESSAGE", message))
    rows = "".join('("%s", %d), ' % (entry["block"]["hash"][2:], entry["number"]) for entry in fixture[:3])
    out.append("pub const REAL_HEADERS: &[(&str, u64)] = &[%s];\n" % rows)

    chosen = [fixture[2], fixture[1]]
    legacy = oracle.rlp([7, 10**9, 21000, rng.randbytes(20), 10**18, b"", 16941, rng.randbytes(32), rng.randbytes(32)])
    bodies = []
    hash_rows = []
    for position, entry in enumerate(chosen):
        raws = [h(raw) for raw in entry["raw_transactions"]]
        if position == 1:
            raws = raws[:4] + [legacy]
        hashes = [oracle.keccak256(raw) for raw in raws]
        if position == 0:
            listed = entry["block"]["transactions"]
            listed = [item["hash"] if isinstance(item, dict) else item for item in listed]
            assert [h(item) for item in listed] == hashes
        body = [[wire_transaction(raw) for raw in raws], []]
        if position == 0:
            body.append([])
        bodies.append(body)
        hash_rows.append("    (&[%s], %s),\n" % (hexes(hashes), "true" if position == 0 else "false"))
    out.append(oracle.rust_hex("REAL_BODIES_MESSAGE", oracle.rlp([0x99, bodies])))
    out.append("pub const REAL_BODIES: &[(&[&str], bool)] = &[\n%s];\n" % "".join(hash_rows))
    raws = [h(raw) for raw in fixture[2]["raw_transactions"][:5]] + [legacy]
    out.append(oracle.rust_hex("TRANSACTIONS_MESSAGE", oracle.rlp([wire_transaction(raw) for raw in raws])))
    out.append(oracle.rust_hex("POOLED_TRANSACTIONS_MESSAGE", oracle.rlp([77, [wire_transaction(raw) for raw in raws]])))
    out.append("pub const TRANSACTION_ENVELOPES: &[&str] = &[%s];\n" % hexes(raws))

    legacy_receipt = {
        "type": "0x0",
        "status": "0x0",
        "cumulativeGasUsed": "0x5208",
        "logsBloom": "0x" + "00" * 256,
        "logs": [],
    }
    receipt_blocks = [fixture[2]["receipts"], [legacy_receipt] + fixture[1]["receipts"][:3], []]
    kinds = set(n(receipt["type"]) for block in receipt_blocks for receipt in block)
    assert 0x7E in kinds and 0 in kinds and 2 in kinds
    out.append(oracle.rust_hex("REAL_RECEIPTS68_MESSAGE", oracle.rlp([5, [[receipt68(r) for r in block] for block in receipt_blocks]])))
    out.append(oracle.rust_hex("REAL_RECEIPTS69_MESSAGE", oracle.rlp([5, [[receipt69(r) for r in block] for block in receipt_blocks]])))
    rows = "".join("    &[%s],\n" % "".join(receipt_row(r) for r in block) for block in receipt_blocks)
    out.append("pub const REAL_RECEIPTS: &[&[(u8, bool, u64, &str, usize, i64, i64)]] = &[\n%s];\n" % rows)

    hash32 = bytes(32)
    status69 = [69, 8453, hash32, [bytes(4), 0], 0, 1, hash32]
    bloom = bytes(256)
    rejected = [
        ("status", "UnsupportedVersion", oracle.rlp([63, 1, 1, hash32, hash32, [bytes(4), 0]])),
        ("status", "MissingField", oracle.rlp(status69[:6])),
        ("status", "MissingField", oracle.rlp([68, 1, 1, hash32, hash32])),
        ("status", "MissingField", oracle.rlp([69, 1, hash32, [bytes(4)], 0, 1, hash32])),
        ("status", "Rlp", oracle.rlp(status69[:2] + [hash32[:31]] + status69[3:])),
        ("status", "Rlp", oracle.rlp(status69[:3] + [[bytes(5), 0]] + status69[4:])),
        ("status", "Rlp", oracle.rlp(status69[:4] + [b"\x00\x01"] + status69[5:])),
        ("status", "Rlp", oracle.rlp(status69) + b"\x00"),
        ("status", "Rlp", oracle.rlp(status69)[:-1]),
        ("status", "Rlp", oracle.rlp([68, 1, bytes(33), hash32, hash32, [bytes(4), 0]])),
        ("status", "Rlp", oracle.rlp(b"status")),
        ("get_headers", "MissingField", oracle.rlp([1, [5, 1, 0]])),
        ("get_headers", "MissingField", oracle.rlp([1])),
        ("get_headers", "Rlp", oracle.rlp([1, [5, 1, 0, 2]])),
        ("get_headers", "Rlp", oracle.rlp([1, [[5], 1, 0, 0]])),
        ("hash_request", "Rlp", oracle.rlp([1, [hash32[:31]]])),
        ("hash_request", "Rlp", oracle.rlp([1, hash32])),
        ("hash_request", "MissingField", oracle.rlp([1])),
        ("response", "Rlp", oracle.rlp([1, [hash32]])[:-1]),
        ("response", "Rlp", bytes.fromhex("c401c28100")),
        ("block_hashes", "MissingField", oracle.rlp([[hash32]])),
        ("block_hashes", "Rlp", oracle.rlp([hash32])),
        ("pooled_hashes", "LengthMismatch", oracle.rlp([b"\x02", [1], []])),
        ("pooled_hashes", "LengthMismatch", oracle.rlp([b"\x02\x02", [1], [hash32]])),
        ("pooled_hashes", "LengthMismatch", oracle.rlp([b"", [1], []])),
        ("pooled_hashes", "Rlp", oracle.rlp([b"\x02", [1], [hash32[:31]]])),
        ("pooled_hashes", "Rlp", oracle.rlp([[2], [1], [hash32]])),
        ("pooled_hashes", "MissingField", oracle.rlp([b"\x02", [1]])),
        ("range_update", "MissingField", oracle.rlp([1, 2])),
        ("range_update", "Rlp", oracle.rlp([1, 2, hash32 + b"\x00"])),
        ("transactions", "EmptyTypedEnvelope", oracle.rlp([b""])),
        ("transactions", "Rlp", oracle.rlp(b"\x02")),
        ("bodies", "MissingField", oracle.rlp([1, [[[]]]])),
        ("bodies", "Rlp", oracle.rlp([1, [[b"x", []]]])),
        ("bodies", "Rlp", oracle.rlp([1, [[[], b"x"]]])),
        ("bodies", "Rlp", oracle.rlp([1, [[[], [], b"x"]]])),
        ("bodies", "Rlp", oracle.rlp([1, [b"body"]])),
        ("bodies", "EmptyTypedEnvelope", oracle.rlp([1, [[[b""], []]]])),
        ("receipts68", "BloomLength", oracle.rlp([1, [[[b"\x01", 5, bloom[:255], []]]]])),
        ("receipts68", "EmptyTypedEnvelope", oracle.rlp([1, [[b""]]])),
        ("receipts68", "Rlp", oracle.rlp([1, [[b"\x02" + oracle.rlp([b"\x01", 5, bloom, []]) + b"\x00"]]])),
        ("receipts68", "Rlp", oracle.rlp([1, [[b"\x02"]]])),
        ("receipts68", "MissingField", oracle.rlp([1, [[[b"\x01", 5, bloom]]]])),
        ("receipts68", "Rlp", oracle.rlp([1, [[[b"\x01", 5, bloom, b"logs"]]]])),
        ("receipts69", "MissingField", oracle.rlp([1, [[[2, b"\x01", 5]]]])),
        ("receipts69", "Rlp", oracle.rlp([1, [[[256, b"\x01", 5, []]]]])),
        ("receipts69", "Rlp", oracle.rlp([1, [[[2, b"\x01", b"\x00\x05", []]]]])),
        ("receipts69", "Rlp", oracle.rlp([1, [[b"flat"]]])),
        ("receipts69", "Rlp", oracle.rlp([1, [b"flat"]])),
    ]
    rows = "".join('    ("%s", "%s", "%s"),\n' % (kind, name, data.hex()) for kind, name, data in rejected)
    out.append("pub const REJECTED: &[(&str, &str, &str)] = &[\n%s];\n" % rows)

    with open(os.path.join(os.path.dirname(HERE), "src", "vectors.rs"), "w") as handle:
        handle.write("".join(out))


main()
