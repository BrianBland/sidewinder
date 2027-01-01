"""Oracle for crates/derive. Run: python3 -I crates/derive/vectors/gen.py

Writes crates/derive/src/vectors.rs.

Sources (nothing here is typed from memory):

  BASE_REPO (a checkout of base/base, generated at 9b2ddd64ae9b)
  crates/chainspec/src/config.rt                      Base mainnet addresses and activation times
  SW_L1_RPC                                           Ethereum mainnet headers, receipts, batcher txs
  SW_L1_BEACON                                        blob sidecars, and execution payload headers of
                                                      L1 blocks the execution node has pruned
  SW_BASE_RPC                                         Base mainnet blocks and raw deposit transactions

Every expectation is data served by the Base node (header fields, transactionsRoot, transaction
hashes, raw deposit transactions) except:
  BATCH_CHECK_CASES, CONFIG_LOG_CASES, FRAME_CASES, BATCH_DECODE_CASES, DEPOSIT_LOG_CASES
                  verdicts of the reference implementation itself: vectors/refcheck/main.rs is built
                  against BASE_REPO (cargo, offline, in SW_DERIVE_REFCHECK_DIR, default
                  /tmp/sw-derive-refcheck) and asked for SingleBatch::check_batch,
                  SystemConfigLog::build, Frame::parse_frames, Batch::decode and Deposits::decode on
                  inputs that start from real mainnet data (frames: from a fixed pattern) and are
                  then mutated here. Hashes in batch check cases are small integers standing for
                  32-byte values.
  ATTRIBUTES_CASES
                  user deposits of the first block of an epoch are an input there (a range of
                  deposit_txs), because the L1 receipts are pruned; DEPOSIT_CASES and the channel
                  case derive them from receipts.

Receipts are reduced to (status, log count) pairs up to the last receipt that holds a portal or
system config log; the tests fill the other logs with blanks. Blobs lose their trailing zeros.
Binary payloads are base85 (base64.b85encode).

The L1 node prunes history, so the pinned L1 blocks stop being served eventually. The generator
then fails rather than writing partial vectors.
"""

import base64
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

BASE_REPO = os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base"))
BASE_RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
L1_RPC = os.environ.get("SW_L1_RPC") or sys.exit("set SW_L1_RPC to the JSON-RPC URL of an Ethereum mainnet node")
BEACON = os.environ.get("SW_L1_BEACON") or sys.exit("set SW_L1_BEACON to the URL of an Ethereum beacon node")
REFCHECK_DIR = os.path.expanduser(os.environ.get("SW_DERIVE_REFCHECK_DIR", "/tmp/sw-derive-refcheck"))
HERE = os.path.dirname(os.path.abspath(__file__))
LONG_PART_CHARACTERS = 60000
SRC = os.path.join(HERE, "..", "src")
CHAINSPEC = os.path.join(HERE, "..", "..", "chainspec", "src", "config.rt")

BEACON_GENESIS = 1606824023
CHANNEL_SAFE_HEAD = 71989566
CHANNEL_BLOCKS = 170
CHANNEL_INBOX_BLOCK = 26656523
DEPOSIT_SCAN_FIRST = 26650000
DEPOSIT_BLOCK_LIMIT = 4
BATCH_CHECK_RANDOM_CASES = 120


def call(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError("%s %s: %s" % (method, params, out["error"]))
    return out["result"]


def beacon(path):
    try:
        with urllib.request.urlopen(BEACON + path, timeout=120) as r:
            return json.load(r)
    except urllib.error.HTTPError:
        return None


def unhex(text):
    return bytes.fromhex(text[2:] if text.startswith("0x") else text)


def num(text):
    return int(text, 16)


def chainspec_mainnet():
    text = open(CHAINSPEC).read()
    start = text.index("pub static BASE_MAINNET")
    body = text[start:text.index("\n};", start)]
    out = {}
    for name, value in re.findall(r"\n    ([a-z0-9_]+): ([^\n]+),", body):
        value = value.strip()
        m = re.fullmatch(r"Some\((\d+)\)", value)
        if m:
            out[name] = int(m.group(1))
        elif re.fullmatch(r"\d+", value):
            out[name] = int(value)
        elif value.startswith("[0x"):
            out[name] = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", value))
    return out


SPEC = chainspec_mainnet()
PORTAL = SPEC["deposit_contract_address"]
SYSTEM_CONFIG = SPEC["system_config_address"]
INBOX = SPEC["batch_inbox_address"]


def rlp_encode(item):
    if isinstance(item, (bytes, bytearray)):
        item = bytes(item)
        if len(item) == 1 and item[0] < 0x80:
            return item
        return rlp_len(len(item), 0x80) + item
    body = b"".join(rlp_encode(x) for x in item)
    return rlp_len(len(body), 0xc0) + body


def rlp_len(n, offset):
    if n < 56:
        return bytes([offset + n])
    be = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(be)]) + be


def be(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def parse_l1_info(calldata):
    assert calldata[:4].hex() == "3db6be2b"
    return {
        "sequence": int.from_bytes(calldata[12:20], "big"),
        "timestamp": int.from_bytes(calldata[20:28], "big"),
        "number": int.from_bytes(calldata[28:36], "big"),
        "hash": calldata[100:132],
    }


L2_CACHE = {}


def l2_block(n):
    if n not in L2_CACHE:
        L2_CACHE[n] = call(BASE_RPC, "eth_getBlockByNumber", [hex(n), True])
    return L2_CACHE[n]


def l2_info(n):
    return parse_l1_info(unhex(l2_block(n)["transactions"][0]["input"]))


def l2_raw(tx):
    return unhex(call(BASE_RPC, "eth_getRawTransactionByHash", [tx["hash"]]))


def l2_deposits(n):
    return [l2_raw(t) for t in l2_block(n)["transactions"] if t["type"] == "0x7e"]


def l2_first_at_time(timestamp):
    lo = 0
    hi = num(call(BASE_RPC, "eth_blockNumber", []))
    while lo < hi:
        mid = (lo + hi) // 2
        if num(call(BASE_RPC, "eth_getBlockByNumber", [hex(mid), False])["timestamp"]) >= timestamp:
            hi = mid
        else:
            lo = mid + 1
    return lo


def l2_first_with_origin(l1_number, lo, hi):
    while lo < hi:
        mid = (lo + hi) // 2
        if l2_info(mid)["number"] >= l1_number:
            hi = mid
        else:
            lo = mid + 1
    return lo


def parent_vector(n):
    b = l2_block(n)
    return {
        "number": n,
        "hash": unhex(b["hash"]),
        "parent_hash": unhex(b["parentHash"]),
        "timestamp": num(b["timestamp"]),
        "gas_limit": num(b["gasLimit"]),
        "extra_data": unhex(b["extraData"]),
        "l1_info": unhex(b["transactions"][0]["input"]),
    }


def expect_vector(n):
    b = l2_block(n)
    return {
        "number": n,
        "hash": unhex(b["hash"]),
        "timestamp": num(b["timestamp"]),
        "transactions_root": unhex(b["transactionsRoot"]),
        "tx_count": len(b["transactions"]),
        "gas_limit": num(b["gasLimit"]),
        "extra_data": unhex(b["extraData"]),
        "mix_hash": unhex(b["mixHash"]),
        "parent_beacon_block_root": unhex(b["parentBeaconBlockRoot"]),
    }


def l1_header_rpc(n):
    b = call(L1_RPC, "eth_getBlockByNumber", [hex(n), False])
    return {
        "number": n,
        "hash": unhex(b["hash"]),
        "parent_hash": unhex(b["parentHash"]),
        "timestamp": num(b["timestamp"]),
        "base_fee": num(b["baseFeePerGas"]),
        "excess_blob_gas": num(b["excessBlobGas"]),
        "mix_hash": unhex(b["mixHash"]),
        "parent_beacon_block_root": unhex(b["parentBeaconBlockRoot"]),
        "receipts": [],
        "logs": [],
    }


def l1_header_beacon(timestamp):
    slot = (timestamp - BEACON_GENESIS) // 12
    out = beacon("/eth/v1/beacon/blinded_blocks/%d" % slot)
    if out is None:
        return None
    message = out["data"]["message"]
    header = message["body"]["execution_payload_header"]
    return {
        "number": int(header["block_number"]),
        "hash": unhex(header["block_hash"]),
        "parent_hash": unhex(header["parent_hash"]),
        "timestamp": int(header["timestamp"]),
        "base_fee": int(header["base_fee_per_gas"]),
        "excess_blob_gas": int(header["excess_blob_gas"]),
        "mix_hash": unhex(header["prev_randao"]),
        "parent_beacon_block_root": unhex(message["parent_root"]),
        "receipts": [],
        "logs": [],
    }


def l1_with_receipts(n):
    header = l1_header_rpc(n)
    receipts = call(L1_RPC, "eth_getBlockReceipts", [hex(n)])
    for index, receipt in enumerate(receipts):
        header["receipts"].append((receipt["status"] == "0x1", len(receipt["logs"])))
        for position, log in enumerate(receipt["logs"]):
            address = unhex(log["address"])
            if address in (PORTAL, SYSTEM_CONFIG):
                header["logs"].append((index, position, address, [unhex(t) for t in log["topics"]], unhex(log["data"])))
    kept = 1 + max([entry[0] for entry in header["logs"]], default=-1)
    header["receipts"] = header["receipts"][:kept]
    return header


def attributes_case(label, n):
    info = l2_info(n)
    header = l1_header_beacon(info["timestamp"])
    assert header["hash"] == info["hash"] and header["number"] == info["number"], label
    deposits = l2_deposits(n)
    return {
        "label": label,
        "parent": parent_vector(n - 1),
        "l1": header,
        "deposits": (2, len(deposits)) if info["sequence"] == 0 else (0, 0),
        "expect": expect_vector(n),
        "deposit_txs": deposits,
    }


def attributes_cases():
    first = l2_first_at_time(SPEC["denim_timestamp"])
    cases = [attributes_case("denim +%d" % offset, first + offset) for offset in range(1, 7)]
    epoch = l2_first_with_origin(l2_info(first + 7)["number"] + 1, first + 7, first + 90)
    cases.append(attributes_case("denim epoch", epoch))
    head = num(call(BASE_RPC, "eth_blockNumber", []))
    cases.append(attributes_case("head", head - 3))
    return cases


def channel_case():
    safe = parent_vector(CHANNEL_SAFE_HEAD)
    first_epoch = parse_l1_info(safe["l1_info"])["number"]
    l1_blocks = [l1_with_receipts(n) for n in range(first_epoch, CHANNEL_INBOX_BLOCK + 1)]
    block = call(L1_RPC, "eth_getBlockByNumber", [hex(CHANNEL_INBOX_BLOCK), True])
    txs = []
    wanted = set()
    for tx in block["transactions"]:
        if tx["to"] is not None and unhex(tx["to"]) == INBOX:
            txs.append(unhex(call(L1_RPC, "eth_getRawTransactionByBlockNumberAndIndex", [hex(CHANNEL_INBOX_BLOCK), tx["transactionIndex"]])))
            for h in tx.get("blobVersionedHashes", []):
                wanted.add(h)
    slot = (num(block["timestamp"]) - BEACON_GENESIS) // 12
    sidecars = []
    for sidecar in beacon("/eth/v1/beacon/blob_sidecars/%d" % slot)["data"]:
        commitment = unhex(sidecar["kzg_commitment"])
        versioned = "0x01" + hashlib.sha256(commitment).hexdigest()[2:]
        if versioned in wanted:
            sidecars.append((commitment, unhex(sidecar["blob"]).rstrip(b"\x00")))
    assert len(sidecars) == len(wanted)
    expects = [expect_vector(CHANNEL_SAFE_HEAD + 1 + i) for i in range(CHANNEL_BLOCKS)]
    return safe, l1_blocks, txs, sidecars, expects


def deposit_cases():
    head_origin = l2_info(num(call(BASE_RPC, "eth_blockNumber", [])) - 1)["number"]
    topic = None
    logs = call(L1_RPC, "eth_getLogs", [{"fromBlock": hex(DEPOSIT_SCAN_FIRST), "toBlock": hex(head_origin), "address": "0x" + PORTAL.hex()}])
    counts = {}
    for log in logs:
        counts.setdefault(num(log["blockNumber"]), []).append(log)
    chosen = sorted(counts, key=lambda n: (-len(counts[n]), n))[:DEPOSIT_BLOCK_LIMIT // 2]
    for n in sorted(counts):
        if len(chosen) >= DEPOSIT_BLOCK_LIMIT:
            break
        if n not in chosen:
            chosen.append(n)
    head = num(call(BASE_RPC, "eth_blockNumber", []))
    cases = []
    for n in sorted(chosen):
        l2 = l2_first_with_origin(n, head - 500000, head)
        info = l2_info(l2)
        assert info["number"] == n and info["sequence"] == 0
        cases.append((l1_with_receipts(n), l2_deposits(l2)[2:]))
    return cases


def refcheck(lines):
    os.makedirs(os.path.join(REFCHECK_DIR, "src"), exist_ok=True)
    shutil.copyfile(os.path.join(HERE, "refcheck", "main.rs"), os.path.join(REFCHECK_DIR, "src", "main.rs"))
    shutil.copyfile(os.path.join(BASE_REPO, "Cargo.lock"), os.path.join(REFCHECK_DIR, "Cargo.lock"))
    crates = os.path.join(BASE_REPO, "crates")
    manifest = [
        "[package]", 'name = "refcheck"', 'version = "0.0.0"', 'edition = "2024"', "", "[dependencies]",
        'base-protocol = { path = "%s" }' % os.path.join(crates, "consensus", "protocol"),
        'base-common-chains = { path = "%s" }' % os.path.join(crates, "common", "chains"),
        'base-common-genesis = { path = "%s" }' % os.path.join(crates, "common", "genesis"),
        'alloy-primitives = "1"', 'alloy-eips = "2"', "", "[workspace]", "",
    ]
    open(os.path.join(REFCHECK_DIR, "Cargo.toml"), "w").write("\n".join(manifest))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    run = subprocess.run(["cargo", "run", "--offline", "-q"], cwd=REFCHECK_DIR, env=env, input="\n".join(lines) + "\n",
                         capture_output=True, text=True)
    if run.returncode != 0:
        raise RuntimeError(run.stderr)
    out = run.stdout.split("\n")[:-1]
    assert len(out) == len(lines)
    return out


def abi_word(n):
    return n.to_bytes(32, "big")


def config_log_cases():
    topic = unhex(refcheck(["topic"])[0])
    word = abi_word
    payloads = [
        (0, bytes(12) + bytes(range(1, 21))),
        (0, bytes(11) + b"\x01" + bytes(range(1, 21))),
        (1, word(0xbc) + word(0xa6fe0)),
        (1, word(0xbc) + word((1 << 248) | (810949 << 32) | 1368)),
        (1, word(0xbc) + word((1 << 248) | (1 << 100) | 1368)),
        (1, word(0xbc) + word((2 << 248) | 1368)),
        (1, word(0xbc) + word((1 << 200) | 5)),
        (1, word(0xbc)),
        (2, word(375_000_000)),
        (2, word(1 << 64)),
        (2, word((1 << 64) - 1)),
        (3, word(7)),
        (3, word(1 << 255)),
        (4, word((250 << 32) | 6)),
        (4, word((1 << 64) | (250 << 32) | 6)),
        (4, word(0)),
        (5, word((0xabcd << 64) | 0x1234567890)),
        (5, word((1 << 96) | (0xabcd << 64) | 0x1234567890)),
        (5, word((1 << 255) | 5)),
        (6, word(200000)),
        (6, word(1 << 64)),
        (7, word(312)),
        (7, word(0)),
        (7, word(65535)),
        (7, word(65536)),
        (8, word(1)),
        (255, word(1)),
    ]
    inputs = []
    varied = set()
    for kind, payload in payloads:
        good = word(32) + word(len(payload)) + payload
        inputs.append(([topic, word(0), word(kind)], good))
        if kind in varied:
            continue
        varied.add(kind)
        inputs.append(([topic, word(1), word(kind)], good))
        inputs.append(([topic, word(0), word(kind | (1 << 64))], good))
        inputs.append(([topic, word(0)], good))
        inputs.append(([topic, word(0), word(kind), word(9)], good))
        inputs.append(([topic, word(0), word(kind)], word(64) + word(len(payload)) + payload))
        inputs.append(([topic, word(0), word(kind)], word(32) + word(len(payload) + 32) + payload))
        inputs.append(([topic, word(0), word(kind)], word(32) + word(len(payload)) + payload + word(0)))
        inputs.append(([topic, word(0), word(kind)], good[:-1]))
        inputs.append(([topic, word(0), word(kind)], b""))
    lines = []
    for topics, data in inputs:
        lines.append("config %d %s %s" % (len(topics), " ".join("0x" + t.hex() for t in topics), "0x" + data.hex() if data else "-"))
    cases = []
    for (topics, data), verdict in zip(inputs, refcheck(lines)):
        parts = verdict.split()
        if parts[0] == "err":
            cases.append((topics[1:], data, False, b"", b"", [0] + [None] * 6))
        else:
            numbers = [int(parts[3])] + [None if x == "none" else int(x) for x in parts[4:10]]
            cases.append((topics[1:], data, True, unhex(parts[1]), unhex(parts[2]), numbers))
    return topic, cases


def edited(base, edits, length, suffix):
    data = bytearray(base)
    for position, value in edits:
        data[position] = value
    return bytes(data[:length]) + suffix


def token(data):
    return "0x" + data.hex() if data else "-"


def frame_base():
    data = bytes(at * 31 % 251 for at in range(8279))
    out = b"\x00"
    for number, part in enumerate((data[:6000], data[6000:])):
        out += bytes(range(16)) + number.to_bytes(2, "big") + len(part).to_bytes(4, "big") + part + bytes([number])
    return out


def frame_cases(base):
    rng = random.Random(len(base))
    first_len = int.from_bytes(base[19:23], "big")
    second = 1 + 23 + first_len
    variants = [([], len(base), b"")]
    for position in list(range(0, 24)) + [second - 1, second, second + 16, second + 17, second + 18, second + 21, len(base) - 1]:
        for value in (0, 1, 2, 0xff):
            variants.append(([(position, value)], len(base), b""))
    variants.append(([(19, 0), (20, 0x0f), (21, 0x42), (22, 0x41)], len(base), bytes(1_000_000)))
    variants.append(([(19, 0), (20, 0x0f), (21, 0x42), (22, 0x40)], 1 + 22, bytes(1_000_000) + b"\x01"))
    variants.append(([(19, 0), (20, 0x0f), (21, 0x42), (22, 0x41)], 1 + 22, bytes(1_000_001) + b"\x01"))
    variants.append(([(19, 0), (20, 0), (21, 0), (22, 0)], 1 + 22, b"\x01"))
    variants.append(([(19, 0), (20, 0), (21, 0), (22, 0)], 1 + 22, b"\x00"))
    for length in (0, 1, 2, 17, 23, 24, second - 1, second, second + 1, second + 22, second + 23, len(base) - 1):
        variants.append(([], length, b""))
    for suffix in (b"\x00", b"\x01", base[1:24]):
        variants.append(([], len(base), suffix))
    for _ in range(40):
        variants.append(([(rng.randrange(len(base)), rng.randrange(256))], len(base), b""))
    verdicts = refcheck(["frames " + token(edited(base, *variant)) for variant in variants])
    out = []
    for (edits, length, suffix), verdict in zip(variants, verdicts):
        parts = verdict.split()
        zero_run = len(suffix) if len(suffix) > 100 and suffix[:-1] == bytes(len(suffix) - 1) else 0
        tail = suffix[-1:] if zero_run else suffix
        out.append((edits, length, zero_run - 1 if zero_run else 0, tail, parts[0] == "ok", int(parts[1]) if parts[0] == "ok" else 0,
                    int(parts[2]) if parts[0] == "ok" else 0))
    return out


def decode_summary(verdict):
    parts = verdict.split()
    if parts[0] == "err":
        return (0, [0, 0, 0, 0])
    return (1, [int(x) for x in parts[1:5]])


def single_batch_cases(number):
    block = l2_block(number)
    info = l2_info(number)
    txs = sorted([l2_raw(t) for t in block["transactions"] if t["type"] != "0x7e"], key=len)[:3]
    parent = unhex(block["parentHash"])
    fields = [parent, be(info["number"]), info["hash"], be(num(block["timestamp"])), txs]
    good = rlp_encode(fields)

    def with_field(index, value):
        changed = list(fields)
        changed[index] = value
        return rlp_encode(changed)

    def long_form(payload):
        return b"\xb8" + bytes([len(payload)]) + payload

    bodies = [
        good,
        rlp_encode(fields + [b""]),
        rlp_encode(fields[:4]),
        rlp_encode(fields[:3]),
        rlp_encode([]),
        with_field(0, parent[:31]),
        with_field(0, parent + b"\x00"),
        with_field(0, b""),
        with_field(2, info["hash"][1:]),
        with_field(1, b"\x00" + be(info["number"])),
        with_field(1, b""),
        with_field(1, bytes(9)),
        with_field(1, b"\x01" + bytes(8)),
        with_field(1, b"\xff" * 8),
        with_field(3, b"\x00" + be(num(block["timestamp"]))),
        with_field(3, b"\xff" * 9),
        with_field(1, [be(info["number"])]),
        with_field(4, []),
        with_field(4, [b""]),
        with_field(4, [txs[0], b"", txs[1]]),
        with_field(4, [[txs[0]]]),
        with_field(4, txs[0]),
        with_field(4, [b"\x7e" + txs[0]]),
        good + b"\x00",
        good[:-1],
        good[:40],
        rlp_len(len(good) - 3, 0xc0)[:1] + good[1:],
        rlp_encode(parent) + rlp_encode(be(info["number"])),
        b"\xf9\x00\x05" + rlp_encode([b"", b"", b"", b"", []])[1:],
        rlp_encode([parent, be(5), info["hash"], be(7), [b"\x02"]]),
        rlp_encode([parent, be(5), info["hash"], be(7), []]).replace(rlp_encode(be(5)), long_form(be(5)), 1),
        rlp_encode([parent, b"\x05", info["hash"], be(7), []]).replace(b"\x05\xa0", b"\x81\x05\xa0", 1),
    ]
    inputs = [b"\x00" + body for body in bodies] + [b"", b"\x00", b"\x01", b"\x02" + good, b"\xff" + good, good]
    verdicts = refcheck(["decode " + token(data) for data in inputs])
    return [(data,) + decode_summary(verdict) for data, verdict in zip(inputs, verdicts)]


def is_deposit_log(log):
    return log[2] == PORTAL and len(log[3]) == 4 and log[4][:32] == abi_word(32)


def deposit_log_cases(header):
    index, position, address, topics, data = min((log for log in header["logs"] if is_deposit_log(log)), key=lambda log: len(log[4]))
    word = abi_word
    opaque_len = int.from_bytes(data[32:64], "big")
    opaque = data[64:64 + opaque_len]
    padded = (opaque_len + 31) // 32 * 32

    def build(content, offset=32, length=None, padding=None):
        size = len(content) if length is None else length
        fill = bytes((32 - len(content) % 32) % 32) if padding is None else padding
        return word(offset) + word(size) + content + fill

    assert build(opaque) == data
    variants = [
        (topics, data),
        (topics[:3], data),
        (topics + [word(1)], data),
        ([word(5)] + topics[1:], data),
        ([topics[0], word(1 << 160) , topics[2], topics[3]], data),
        ([topics[0], topics[1], b"\x01" + topics[2][1:], topics[3]], data),
        ([topics[0], topics[1], topics[2], word(1)], data),
        ([topics[0], topics[1], topics[2], word(1 << 255)], data),
        (topics, build(opaque, offset=64)),
        (topics, build(opaque, offset=0)),
        (topics, build(opaque, length=opaque_len + 1)),
        (topics, build(opaque, length=opaque_len - 1)),
        (topics, build(opaque, length=1 << 64)),
        (topics, build(opaque, length=(1 << 256) - 1)),
        (topics, build(opaque, padding=bytes(padded - opaque_len + 32))),
        (topics, data[:-1]),
        (topics, data[:63]),
        (topics, data[:64]),
        (topics, data + b"\x00"),
        (topics, b""),
        (topics, build(opaque[:72])),
        (topics, build(opaque[:73])),
        (topics, build(opaque[:73] + b"\xaa" * 5)),
        (topics, build(opaque[:73] + b"\xaa" * 64)),
        (topics, build(opaque[:72] + b"\x01" + opaque[73:])),
        (topics, build(opaque[:72] + b"\x02" + opaque[73:])),
        (topics, build(b"\xff" * 32 + opaque[32:])),
        (topics, build(opaque[:64] + b"\xff" * 8 + opaque[72:])),
        (topics, build(bytes(73))),
        (topics, build(opaque[:10])),
    ]
    if (opaque_len % 32) != 0:
        dirty = bytearray(bytes(padded - opaque_len))
        dirty[-1] = 1
        variants.append((topics, build(opaque, padding=bytes(dirty))))
    lines = []
    for case_topics, case_data in variants:
        lines.append("deposit 0x%s %d %d %s %s" % (header["hash"].hex(), 7, len(case_topics), " ".join("0x" + t.hex() for t in case_topics), token(case_data)))
    out = []
    for (case_topics, case_data), verdict in zip(variants, refcheck(lines)):
        parts = verdict.split()
        out.append((case_topics, case_data, unhex(parts[1]) if parts[0] == "ok" else None))
    return header["hash"], 7, out


class HashIds:
    def __init__(self):
        self.ids = {}

    def of(self, value):
        if value not in self.ids:
            self.ids[value] = len(self.ids) + 1
        return self.ids[value]

    def fresh(self):
        return self.of(("fresh", len(self.ids)))


def batch_base(ids, safe_number, l1_headers, inclusion):
    safe = l2_block(safe_number)
    safe_info = l2_info(safe_number)
    child = l2_block(safe_number + 1)
    child_info = l2_info(safe_number + 1)
    l1 = [[h["number"], ids.of(h["hash"]), ids.of(h["parent_hash"]), h["timestamp"]] for h in l1_headers if h["number"] >= safe_info["number"]]
    assert l1[0][0] == safe_info["number"] and len(l1) >= 4
    return {
        "window": SPEC["seq_window_size"],
        "count": 4,
        "l1": l1[:4],
        "safe": [safe_number, ids.of(unhex(safe["hash"])), ids.of(unhex(safe["parentHash"])), num(safe["timestamp"]), safe_info["number"],
                 ids.of(safe_info["hash"]), safe_info["sequence"]],
        "inclusion": [inclusion["number"], ids.of(inclusion["hash"]), ids.of(inclusion["parent_hash"]), inclusion["timestamp"]],
        "batch": [ids.of(unhex(child["parentHash"])), child_info["number"], ids.of(child_info["hash"]), num(child["timestamp"])],
        "txs": ["02aa"],
    }


def beacon_headers(first_timestamp, count):
    out = []
    timestamp = first_timestamp
    while len(out) < count:
        header = l1_header_beacon(timestamp)
        timestamp += 12
        if header is not None:
            out.append(header)
    return out


def batch_mutations(ids):
    def shift(key, index, delta):
        def apply(c):
            c[key][index] += delta
        return apply

    def replace(key, index, value):
        def apply(c):
            c[key][index] = value() if callable(value) else value
        return apply

    def txs(value):
        def apply(c):
            c["txs"] = list(value)
        return apply

    def next_epoch(c):
        c["batch"][1] += 1
        if c["l1"][1][0] == c["batch"][1]:
            c["batch"][2] = c["l1"][1][1]

    def window(size, extra):
        def apply(c):
            c["window"] = size
            c["inclusion"][0] = c["batch"][1] + size + extra
        return apply

    def cut(length):
        def apply(c):
            c["count"] = length
        return apply

    def drift(delta):
        def apply(c):
            for block in c["l1"]:
                if block[0] == c["batch"][1]:
                    block[3] = c["batch"][3] - delta
        return apply

    def next_origin_time(delta):
        def apply(c):
            for block in c["l1"]:
                if block[0] == c["batch"][1] + 1:
                    block[3] = c["batch"][3] + delta
        return apply

    out = []
    for delta in (-13, -2, -1, 1, 2, 12):
        out.append(shift("batch", 3, delta))
    out += [next_epoch, shift("batch", 1, 1), shift("batch", 1, -1), shift("batch", 1, 2), replace("batch", 2, ids.fresh), replace("batch", 0, ids.fresh)]
    for value in ([], ["-"], ["7e00"], ["04aa"], ["79aa"], ["02aa", "-"], ["02aa", "7e"], ["f8aa", "01bb"]):
        out.append(txs(value))
    for size, extra in ((1, -1), (1, 0), (1, 1), (2, 0), (2, 1), (5, 0)):
        out.append(window(size, extra))
    out += [cut(0), cut(1), cut(2)]
    for delta in (-1, 0, 600, 601, 1800, 1801, 21600, 21601):
        out.append(drift(delta))
    out += [shift("safe", 4, -1), shift("safe", 4, 1), replace("safe", 5, ids.fresh), shift("safe", 3, -1), shift("safe", 3, 1),
            shift("safe", 0, -1), shift("safe", 0, 1), shift("safe", 0, 5), shift("inclusion", 3, -100000), shift("inclusion", 3, 100000)]
    combos = []
    for delta in (600, 601, 1800, 1801, 21600, 21601, 40000):
        for value in ([], ["02aa"]):
            for origin in (None, -1, 0, 1):
                for length in (4, 1):
                    combo = [drift(delta), txs(value), cut(length)]
                    if origin is not None:
                        combo.append(next_origin_time(origin))
                    combos.append(combo)
    return out, combos


def batch_line(c):
    tokens = ["batch", str(c["window"]), str(c["count"])]

    def h(value):
        return "0x%064x" % value

    for block in c["l1"][:c["count"]]:
        tokens += [str(block[0]), h(block[1]), h(block[2]), str(block[3])]
    safe = c["safe"]
    tokens += [str(safe[0]), h(safe[1]), h(safe[2]), str(safe[3]), str(safe[4]), h(safe[5]), str(safe[6])]
    inclusion = c["inclusion"]
    tokens += [str(inclusion[0]), h(inclusion[1]), h(inclusion[2]), str(inclusion[3])]
    batch = c["batch"]
    tokens += [h(batch[0]), str(batch[1]), h(batch[2]), str(batch[3]), str(len(c["txs"]))]
    tokens += ["-" if tx == "-" else "0x" + tx for tx in c["txs"]]
    return " ".join(tokens)


def batch_numbers(c):
    out = [c["window"], c["count"]]
    for block in c["l1"]:
        out += block
    return out + c["safe"] + c["inclusion"] + c["batch"]


def batch_check_cases(channel_l1):
    ids = HashIds()
    bases = []
    inclusion = channel_l1[-1]
    for offset in (0, 1, 4):
        bases.append(batch_base(ids, CHANNEL_SAFE_HEAD + offset, channel_l1, inclusion))
    denim = l2_first_at_time(SPEC["denim_timestamp"])
    for offset in (-1, 0, 1, 4):
        headers = beacon_headers(l2_info(denim + offset)["timestamp"], 5)
        bases.append(batch_base(ids, denim + offset, headers, headers[-1]))
    mutations, combos = batch_mutations(ids)
    rng = random.Random(SPEC["chain_id"])
    cases = []
    seen = set()

    def add(index, chosen):
        c = json.loads(json.dumps(bases[index]))
        for mutation in chosen:
            mutation(c)
        if any(number == c["batch"][1] and time < SPEC["denim_timestamp"] and c["batch"][3] - time > 1800 for number, _, _, time in c["l1"]):
            return
        line = batch_line(c)
        if line not in seen:
            seen.add(line)
            cases.append((index, c, line))

    for index in range(len(bases)):
        add(index, [])
        for mutation in mutations:
            add(index, [mutation])
    for index in (0, 2, 5):
        for combo in combos:
            add(index, combo)
    for _ in range(BATCH_CHECK_RANDOM_CASES):
        add(rng.randrange(len(bases)), rng.sample(mutations, rng.choice((2, 2, 3))))
    verdicts = refcheck([line for _, _, line in cases])
    layouts = [batch_numbers(base) for base in bases]
    out = []
    for (index, c, _), verdict in zip(cases, verdicts):
        numbers = batch_numbers(c)
        edits = [(position, value) for position, value in enumerate(numbers) if value != layouts[index][position]]
        out.append((index, edits, c["txs"], verdict.replace("FutureTimestampHolocene", "FutureTimestamp")))
    return layouts, out


def q(b):
    return '"%s"' % bytes(b).hex()


def long_q(b):
    return 'b"%s"' % bytes(b).hex()


def long_base85_parts(b):
    text = base64.b85encode(b).decode()
    return "&[%s]" % ", ".join('b"%s"' % text[start:start + LONG_PART_CHARACTERS] for start in range(0, len(text), LONG_PART_CHARACTERS))


def rust_l1(h):
    receipts = ", ".join("(%s, %d)" % ("true" if ok else "false", count) for ok, count in h["receipts"])
    logs = ", ".join("(%d, %d, %s, &[%s], %s)" % (r, p, q(a), ", ".join(q(t) for t in topics), q(data)) for r, p, a, topics, data in h["logs"])
    return ("L1BlockVector { number: %d, hash: %s, parent_hash: %s, timestamp: %d, base_fee: %d, excess_blob_gas: %d, mix_hash: %s, "
            "parent_beacon_block_root: %s, receipts: &[%s], logs: &[%s] }") % (
        h["number"], q(h["hash"]), q(h["parent_hash"]), h["timestamp"], h["base_fee"], h["excess_blob_gas"], q(h["mix_hash"]),
        q(h["parent_beacon_block_root"]), receipts, logs)


def rust_parent(p):
    return "L2ParentVector { number: %d, hash: %s, parent_hash: %s, timestamp: %d, gas_limit: %d, extra_data: %s, l1_info: %s }" % (
        p["number"], q(p["hash"]), q(p["parent_hash"]), p["timestamp"], p["gas_limit"], q(p["extra_data"]), q(p["l1_info"]))


def rust_expect(e):
    return ("L2ExpectVector { number: %d, hash: %s, timestamp: %d, transactions_root: %s, tx_count: %d, gas_limit: %d, extra_data: %s, "
            "mix_hash: %s, parent_beacon_block_root: %s }") % (
        e["number"], q(e["hash"]), e["timestamp"], q(e["transactions_root"]), e["tx_count"], e["gas_limit"], q(e["extra_data"]),
        q(e["mix_hash"]), q(e["parent_beacon_block_root"]))


def rust_list(items):
    return "&[" + ", ".join(items) + "]"


def main():
    out = []
    out.append("pub struct L1BlockVector {\n    pub number: u64,\n    pub hash: &'static str,\n    pub parent_hash: &'static str,\n    pub timestamp: u64,\n"
               "    pub base_fee: u64,\n    pub excess_blob_gas: u64,\n    pub mix_hash: &'static str,\n    pub parent_beacon_block_root: &'static str,\n"
               "    pub receipts: &'static [(bool, u32)],\n    pub logs: &'static [(u32, u32, &'static str, &'static [&'static str], &'static str)],\n}\n")
    out.append("pub struct L2ParentVector {\n    pub number: u64,\n    pub hash: &'static str,\n    pub parent_hash: &'static str,\n    pub timestamp: u64,\n"
               "    pub gas_limit: u64,\n    pub extra_data: &'static str,\n    pub l1_info: &'static str,\n}\n")
    out.append("pub struct L2ExpectVector {\n    pub number: u64,\n    pub hash: &'static str,\n    pub timestamp: u64,\n    pub transactions_root: &'static str,\n"
               "    pub tx_count: u32,\n    pub gas_limit: u64,\n    pub extra_data: &'static str,\n    pub mix_hash: &'static str,\n"
               "    pub parent_beacon_block_root: &'static str,\n}\n")
    out.append("pub struct AttributesCase {\n    pub label: &'static str,\n    pub parent: L2ParentVector,\n    pub l1: L1BlockVector,\n"
               "    pub deposits: (usize, usize),\n    pub expect: L2ExpectVector,\n    pub deposit_txs: &'static [&'static [u8]],\n}\n")

    safe, l1_blocks, txs, sidecars, expects = channel_case()
    out.append("pub const CHANNEL_SAFE_HEAD: L2ParentVector = %s;\n" % rust_parent(safe))
    out.append("pub const CHANNEL_L1_BLOCKS: &[L1BlockVector] = &[\n%s\n];\n" % "\n".join("    %s," % rust_l1(h) for h in l1_blocks))
    out.append("pub const CHANNEL_INBOX_TXS: &[&str] = &[\n%s\n];\n" % "\n".join("    %s," % q(t) for t in txs))
    out.append("pub const CHANNEL_SIDECARS: &[(&str, &[&[u8]])] = &[\n%s\n];\n" % "\n".join(
        '    (%s, %s),' % (q(c), long_base85_parts(b)) for c, b in sidecars))
    out.append("pub const CHANNEL_L2_BLOCKS: &[L2ExpectVector] = &[\n%s\n];\n" % "\n".join("    %s," % rust_expect(e) for e in expects))

    cases = deposit_cases()
    out.append("pub const DEPOSIT_CASES: &[(L1BlockVector, &[&str])] = &[\n%s\n];\n" % "\n".join(
        "    (%s, %s)," % (rust_l1(h), rust_list([q(d) for d in deposits])) for h, deposits in cases))

    attributes = attributes_cases()
    out.append("pub const ATTRIBUTES_CASES: &[AttributesCase] = &[\n%s\n];\n" % "\n".join(
        '    AttributesCase { label: "%s", parent: %s, l1: %s, deposits: %s, expect: %s, deposit_txs: %s },' % (
            c["label"], rust_parent(c["parent"]), rust_l1(c["l1"]), "(%d, %d)" % c["deposits"], rust_expect(c["expect"]),
            rust_list([long_q(d) for d in c["deposit_txs"]])) for c in attributes))

    config_topic, logs = config_log_cases()
    out.append("pub const CONFIG_UPDATE_TOPIC: &str = %s;\n" % q(config_topic))

    def optional(value):
        return "NONE" if value is None else str(value)

    out.append("pub const NONE: u64 = 0xffff_ffff_ffff_ffff;\n")
    def topic_numbers(topics):
        version = int.from_bytes(topics[0], "big") if len(topics) > 0 else 0
        kind = int.from_bytes(topics[1], "big") if len(topics) > 1 else 0
        assert version < 1 << 64 and kind >> 64 in (0, 1) and (len(topics) < 3 or topics[2] == abi_word(9))
        return "%d, %d, %d, %s" % (1 + len(topics), version, kind & ((1 << 64) - 1), "true" if kind >> 64 else "false")

    out.append("pub const CONFIG_LOG_CASES: &[(u8, u64, u64, bool, &str, bool, &str, &str, [u64; 7])] = &[\n%s\n];\n" % "\n".join(
        "    (%s, %s, %s, %s, %s, [%s])," % (
            topic_numbers(topics), q(data), "true" if ok else "false", q(batcher), q(scalar), ", ".join(optional(n) for n in numbers))
        for topics, data, ok, batcher, scalar, numbers in logs))

    layouts, checks = batch_check_cases(l1_blocks)
    out.append("pub const BATCH_CHECK_BASES: &[[u64; %d]] = &[\n%s\n];\n" % (len(layouts[0]), "\n".join(
        "    [%s]," % ", ".join(str(n) for n in layout) for layout in layouts)))
    out.append("pub const BATCH_CHECK_CASES: &[(u8, &[(u8, u64)], &[&str], &str)] = &[\n%s\n];\n" % "\n".join(
        '    (%d, &[%s], %s, "%s"),' % (index, ", ".join("(%d, %d)" % edit for edit in edits),
                                         rust_list(['"%s"' % ("" if tx == "-" else tx) for tx in txs]), verdict)
        for index, edits, txs, verdict in checks))
    def rust_edits(edits):
        return "&[%s]" % ", ".join("(%d, %d)" % edit for edit in edits)

    frame_checks = frame_cases(frame_base())
    out.append("pub const FRAME_CASES: &[(&[(u32, u8)], u32, u32, &str, bool, u32, u32)] = &[\n%s\n];\n" % "\n".join(
        "    (%s, %d, %d, %s, %s, %d, %d)," % (rust_edits(edits), length, zeros, q(tail), "true" if ok else "false", count, total)
        for edits, length, zeros, tail, ok, count, total in frame_checks))
    single_checks = single_batch_cases(CHANNEL_SAFE_HEAD + 1)
    out.append("pub const BATCH_DECODE_CASES: &[(&str, u8, [u64; 4])] = &[\n%s\n];\n" % "\n".join(
        "    (%s, %d, [%s])," % (q(data), kind, ", ".join(str(n) for n in numbers)) for data, kind, numbers in single_checks))
    deposit_hash, deposit_index, deposit_checks = deposit_log_cases(min((case[0] for case in cases), key=lambda h: min([len(log[4]) for log in h["logs"] if is_deposit_log(log)], default=1 << 30)))
    out.append("pub const DEPOSIT_LOG_BLOCK_HASH: &str = %s;\n" % q(deposit_hash))
    out.append("pub const DEPOSIT_LOG_INDEX: u64 = %d;\n" % deposit_index)
    base_topics = deposit_checks[0][0]
    out.append("pub const DEPOSIT_LOG_TOPICS: &[&str] = %s;\n" % rust_list([q(t) for t in base_topics]))
    out.append("pub const DEPOSIT_LOG_CASES: &[(&[&str], &str, bool, &str)] = &[\n%s\n];\n" % "\n".join(
        "    (%s, %s, %s, %s)," % (rust_list([] if topics == base_topics else [q(t) for t in topics]), q(data),
                                   "true" if tx is not None else "false", q(tx or b""))
        for topics, data, tx in deposit_checks))
    sys.stderr.write("frames ok %d/%d; batch decode ok %d/%d; deposit logs ok %d/%d\n" % (
        sum(1 for c in frame_checks if c[4]), len(frame_checks), sum(1 for c in single_checks if c[1]), len(single_checks), sum(1 for c in deposit_checks if c[2] is not None), len(deposit_checks)))
    tally = {}
    for _, _, _, verdict in checks:
        tally[verdict] = tally.get(verdict, 0) + 1
    sys.stderr.write("config cases %d ok %d; batch verdicts %s\n" % (len(logs), sum(1 for c in logs if c[3]), sorted(tally.items())))

    text = "\n".join(out)
    open(os.path.join(SRC, "vectors.rs"), "w").write(text)
    sys.stderr.write("vectors.rs %d bytes; attributes of %s\n" % (len(text), [(c["label"], c["expect"]["number"]) for c in attributes]))


if __name__ == "__main__":
    main()
