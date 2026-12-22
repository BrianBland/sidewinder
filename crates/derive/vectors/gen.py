"""Oracle for crates/derive. Run: python3 -I crates/derive/vectors/gen.py

Writes crates/derive/src/upgrade_code.rs and crates/derive/src/vectors.rs.

Sources (nothing here is typed from memory):

  BASE_REPO (a checkout of base/base, generated at 9b2ddd64ae9b)
    crates/consensus/upgrades/src/bytecode/*.hex      deployment bytecode of the upgrade deposits
    crates/consensus/protocol/src/batch/testdata/raw_batch.hex   a raw span batch of the reference tests
  crates/chainspec/src/config.rs                      Base mainnet addresses and activation times
  alloy-eips 2.8.0 src/eip4844.rs, src/eip7840.rs, alloy-hardforks 0.4.11 (cargo registry)
                                                      L1_BLOB_ERAS: update fractions and mainnet times,
                                                      used only to solve excess blob gas (see below)
  BASE_REPO crates/consensus/upgrades/src/{ecotone,fjord,isthmus,jovian}.rs
                                                      UPGRADE_TX_COUNT, used only to tell user deposits
                                                      from upgrade deposits in an activation block
  SW_L1_RPC                                           Ethereum mainnet headers, receipts, batcher txs
  SW_L1_BEACON                                        blob sidecars, and execution payload headers of
                                                      L1 blocks the execution node has pruned
  SW_BASE_RPC                                         Base mainnet blocks and raw deposit transactions

Every expectation is data served by the Base node (header fields, transactionsRoot, transaction
hashes, raw deposit transactions) except:
  BATCH_CHECK_CASES, CONFIG_LOG_CASES, FRAME_CASES, SPAN_MUTATION_CASES, BATCH_DECODE_CASES,
  DEPOSIT_LOG_CASES
                  verdicts of the reference implementation itself: vectors/refcheck/main.rs is built
                  against BASE_REPO (cargo, offline, in SW_DERIVE_REFCHECK_DIR, default
                  /tmp/sw-derive-refcheck) and asked for SingleBatch::check_batch,
                  SystemConfigLog::build, Frame::parse_frames, Batch::decode and Deposits::decode on
                  inputs that start from real mainnet data (or the reference span fixture) and are
                  then mutated here. Hashes in batch check cases are small integers standing for
                  32-byte values.
  SPAN_FIXTURE_*  the reference raw_batch.hex decoded by the Python span model below; the model must
                  first re-encode the fixture byte for byte. The fixture's chain is not recorded, so
                  SPAN_FIXTURE_CHAIN_ID only has to be the same on both sides.
  ERA_CASES with real_header == false: the L1 node no longer serves those headers, so the header is
                  rebuilt from the L1 attributes the L2 block itself carries (excess blob gas is
                  solved from the blob base fee with the Python fake_exponential). These cases pin the
                  calldata layout, activation rules and upgrade deposits only. Cases with
                  real_header == true take the L1 header from the beacon node. User deposits of the
                  first block of an epoch are an input there (a range of deposit_txs), because the L1
                  receipts are pruned; DEPOSIT_CASES and the channel case derive them from receipts.

The span case packs real Base blocks (a subset of their transactions, served by the node) into a
span batch, a zlib channel and frames with the encoders below; the containers are synthetic, the
contents and the expected transaction hashes are real.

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
import zlib

BASE_REPO = os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base"))
BASE_RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
L1_RPC = os.environ.get("SW_L1_RPC") or sys.exit("set SW_L1_RPC to the JSON-RPC URL of an Ethereum mainnet node")
BEACON = os.environ.get("SW_L1_BEACON") or sys.exit("set SW_L1_BEACON to the URL of an Ethereum beacon node")
REFCHECK_DIR = os.path.expanduser(os.environ.get("SW_DERIVE_REFCHECK_DIR", "/tmp/sw-derive-refcheck"))
HERE = os.path.dirname(os.path.abspath(__file__))
LONG_PART_CHARACTERS = 60000
SRC = os.path.join(HERE, "..", "src")
CHAINSPEC = os.path.join(HERE, "..", "..", "chainspec", "src", "config.rs")
BYTECODE = os.path.join(BASE_REPO, "crates", "consensus", "upgrades", "src", "bytecode")
SPAN_FIXTURE = os.path.join(BASE_REPO, "crates", "consensus", "protocol", "src", "batch", "testdata", "raw_batch.hex")

BEACON_GENESIS = 1606824023
CHANNEL_SAFE_HEAD = 71989566
CHANNEL_BLOCKS = 170
CHANNEL_INBOX_BLOCK = 26656523
DEPOSIT_SCAN_FIRST = 26650000
DEPOSIT_BLOCK_LIMIT = 4
SPAN_SEARCH_OFFSET = 400000
SPAN_BLOCKS = 4
SPAN_FRAME_SIZE = 6000
SPAN_TXS_PER_BLOCK = 10
SPAN_TX_MAX_LEN = 2000
SPAN_FIXTURE_CHAIN_ID = 10
BATCH_CHECK_RANDOM_CASES = 120
SPAN_MUTATIONS = 240

CODE = [
    ("L1_BLOCK_ECOTONE", "l1_block_ecotone.hex"),
    ("GPO_ECOTONE", "gpo_ecotone.hex"),
    ("EIP4788_ECOTONE", "eip4788_ecotone.hex"),
    ("GPO_FJORD", "gpo_fjord.hex"),
    ("L1_BLOCK_ISTHMUS", "l1_block_isthmus.hex"),
    ("GPO_ISTHMUS", "gpo_isthmus.hex"),
    ("OFV_ISTHMUS", "ofv_isthmus.hex"),
    ("EIP2935_ISTHMUS", "eip2935_isthmus.hex"),
    ("L1_BLOCK_JOVIAN", "jovian-l1-block-deployment.hex"),
    ("GPO_JOVIAN", "jovian-gas-price-oracle-deployment.hex"),
]

UPGRADE_TX_COUNT = {"ecotone": 6, "fjord": 3, "isthmus": 8, "jovian": 5}
L1_BLOB_ERAS = [(1767747671, 11684671), (1765290071, 8346193), (1764798551, 5007716), (1746612311, 5007716), (0, 3338477)]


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
L2_GENESIS_TIME = SPEC["genesis_l2_time"]


def rlp_decode_at(data, at):
    b = data[at]
    if b < 0x80:
        return data[at:at + 1], at + 1
    if b < 0xb8:
        n = b - 0x80
        return data[at + 1:at + 1 + n], at + 1 + n
    if b < 0xc0:
        k = b - 0xb7
        n = int.from_bytes(data[at + 1:at + 1 + k], "big")
        return data[at + 1 + k:at + 1 + k + n], at + 1 + k + n
    if b < 0xf8:
        n = b - 0xc0
        start = at + 1
    else:
        k = b - 0xf7
        n = int.from_bytes(data[at + 1:at + 1 + k], "big")
        start = at + 1 + k
    items = []
    p = start
    while p < start + n:
        item, p = rlp_decode_at(data, p)
        items.append(item)
    assert p == start + n
    return items, p


def rlp_decode(data):
    item, end = rlp_decode_at(data, 0)
    assert end == len(data)
    return item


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


def uvarint(n):
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7f) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def read_uvarint(data, at):
    value = 0
    shift = 0
    while True:
        b = data[at]
        at += 1
        value |= (b & 0x7f) << shift
        shift += 7
        if b < 0x80:
            return value, at


def parse_l1_info(calldata):
    selector = calldata[:4].hex()
    if selector == "015d8eb9":
        return {
            "format": "bedrock",
            "number": int.from_bytes(calldata[4:36], "big"),
            "timestamp": int.from_bytes(calldata[36:68], "big"),
            "base_fee": int.from_bytes(calldata[68:100], "big"),
            "hash": calldata[100:132],
            "sequence": int.from_bytes(calldata[132:164], "big"),
            "blob_base_fee": None,
        }
    assert selector in ("440a5e20", "098999be", "3db6be2b"), selector
    return {
        "format": selector,
        "sequence": int.from_bytes(calldata[12:20], "big"),
        "timestamp": int.from_bytes(calldata[20:28], "big"),
        "number": int.from_bytes(calldata[28:36], "big"),
        "base_fee": int.from_bytes(calldata[36:68], "big"),
        "blob_base_fee": int.from_bytes(calldata[68:100], "big"),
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
    root = b.get("parentBeaconBlockRoot")
    return {
        "number": n,
        "hash": unhex(b["hash"]),
        "timestamp": num(b["timestamp"]),
        "transactions_root": unhex(b["transactionsRoot"]),
        "tx_count": len(b["transactions"]),
        "gas_limit": num(b["gasLimit"]),
        "extra_data": unhex(b["extraData"]),
        "mix_hash": unhex(b["mixHash"]),
        "parent_beacon_block_root": unhex(root) if root else b"",
    }


def l1_header_rpc(n):
    b = call(L1_RPC, "eth_getBlockByNumber", [hex(n), False])
    return {
        "number": n,
        "hash": unhex(b["hash"]),
        "parent_hash": unhex(b["parentHash"]),
        "timestamp": num(b["timestamp"]),
        "base_fee": num(b["baseFeePerGas"]),
        "excess_blob_gas": num(b["excessBlobGas"]) if "excessBlobGas" in b else None,
        "mix_hash": unhex(b["mixHash"]),
        "parent_beacon_block_root": unhex(b["parentBeaconBlockRoot"]) if b.get("parentBeaconBlockRoot") else b"",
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


def fake_exponential(factor, numerator, denominator):
    i = 1
    output = 0
    acc = factor * denominator
    while acc > 0:
        output += acc
        acc = acc * numerator // (denominator * i)
        i += 1
    return output // denominator


def blob_fraction(l1_timestamp):
    for start, fraction in L1_BLOB_ERAS:
        if l1_timestamp >= start:
            return fraction


def solve_excess(blob_base_fee, l1_timestamp):
    fraction = blob_fraction(l1_timestamp)
    lo = 0
    hi = 1 << 29
    while lo < hi:
        mid = (lo + hi) // 2
        if fake_exponential(1, mid, fraction) >= blob_base_fee:
            hi = mid
        else:
            lo = mid + 1
    assert fake_exponential(1, lo, fraction) == blob_base_fee
    return lo


def is_activation(name, n):
    start = SPEC[name + "_timestamp"]
    return num(l2_block(n)["timestamp"]) >= start > num(l2_block(n - 1)["timestamp"])


def user_deposits(n):
    deposits = l2_deposits(n)[1:]
    timestamp = num(l2_block(n)["timestamp"])
    if timestamp >= SPEC["denim_timestamp"]:
        deposits = deposits[1:]
    for name, count in UPGRADE_TX_COUNT.items():
        if is_activation(name, n):
            deposits = deposits[:len(deposits) - count]
    return deposits


def user_deposit_range(n):
    count = len(user_deposits(n))
    start = 2 if num(l2_block(n)["timestamp"]) >= SPEC["denim_timestamp"] else 1
    assert l2_deposits(n)[start:start + count] == user_deposits(n)
    return (start, start + count)


def era_case(label, n):
    info = l2_info(n)
    parent_info = l2_info(n - 1)
    header = l1_header_beacon(info["timestamp"])
    real = header is not None
    if real:
        assert header["hash"] == info["hash"] and header["number"] == info["number"], label
    else:
        excess = None
        if info["blob_base_fee"] is not None:
            excess = solve_excess(info["blob_base_fee"], info["timestamp"])
        block = l2_block(n)
        root = block.get("parentBeaconBlockRoot")
        header = {
            "number": info["number"],
            "hash": info["hash"],
            "parent_hash": parent_info["hash"] if info["sequence"] == 0 else bytes(32),
            "timestamp": info["timestamp"],
            "base_fee": info["base_fee"],
            "excess_blob_gas": excess,
            "mix_hash": unhex(block["mixHash"]),
            "parent_beacon_block_root": unhex(root) if root else b"",
            "receipts": [],
            "logs": [],
        }
    return {
        "label": label,
        "real_header": real,
        "parent": parent_vector(n - 1),
        "l1": header,
        "deposits": user_deposit_range(n) if info["sequence"] == 0 else (0, 0),
        "expect": expect_vector(n),
        "deposit_txs": l2_deposits(n),
    }


def era_cases():
    cases = [era_case("bedrock", 100001), era_case("bedrock epoch", l2_first_with_origin(l2_info(100001)["number"] + 1, 100001, 100020))]
    for name in ("ecotone", "fjord", "granite", "holocene", "isthmus", "jovian", "azul", "beryl", "cobalt", "denim"):
        first = l2_first_at_time(SPEC[name + "_timestamp"])
        assert is_activation(name, first)
        span = 7 if name == "denim" else 1 if name in ("granite", "azul", "beryl", "cobalt") else 2
        if name in ("ecotone", "denim"):
            cases.append(era_case(name + " -1", first - 1))
        for offset in range(span):
            cases.append(era_case("%s +%d" % (name, offset), first + offset))
        if span > 1:
            epoch = l2_first_with_origin(l2_info(first + span)["number"] + 1, first + span, first + span + 80)
            cases.append(era_case(name + " epoch", epoch))
    head = num(call(BASE_RPC, "eth_blockNumber", []))
    for label, start in (("osaka", 1764798551), ("bpo1", 1765290071), ("bpo2", 1767747671), ("bpo2 late", 1780000000)):
        chosen = None
        for attempt in range(12):
            n = l2_first_at_time(start + 7200 + attempt * 21600) + 1
            if chosen is None:
                chosen = n
            if l2_info(n)["blob_base_fee"] > 1:
                chosen = n
                break
        cases.append(era_case("%s blob fee %d" % (label, l2_info(chosen)["blob_base_fee"]), chosen))
    cases.append(era_case("head", head - 3))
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
        cases.append((l1_with_receipts(n), user_deposits(l2)))
    return cases


TX_LEGACY = 0xff


def split_tx(raw):
    if raw[0] >= 0xc0:
        f = rlp_decode(raw)
        nonce, gas_price, gas, to, value, data, v, r, s = f
        v = int.from_bytes(v, "big")
        if v in (27, 28):
            protected = False
            parity = v - 27
        else:
            protected = True
            parity = (v - 35) & 1
        return {"type": TX_LEGACY, "nonce": nonce, "gas": gas, "to": to, "parity": parity, "r": r, "s": s, "protected": protected,
                "data": rlp_encode([value, gas_price, data])}
    kind = raw[0]
    f = rlp_decode(raw[1:])
    if kind == 1:
        chain, nonce, gas_price, gas, to, value, data, access, parity, r, s = f
        body = [value, gas_price, data, access]
    elif kind == 2:
        chain, nonce, tip, cap, gas, to, value, data, access, parity, r, s = f
        body = [value, tip, cap, data, access]
    elif kind == 4:
        chain, nonce, tip, cap, gas, to, value, data, access, auth, parity, r, s = f
        body = [value, tip, cap, data, access, auth]
    else:
        raise RuntimeError("tx type %d" % kind)
    return {"type": kind, "nonce": nonce, "gas": gas, "to": to, "parity": int.from_bytes(parity, "big"), "r": r, "s": s, "protected": False,
            "data": bytes([kind]) + rlp_encode(body)}


def join_tx(tx, chain_id):
    if tx["type"] == TX_LEGACY:
        value, gas_price, data = rlp_decode(tx["data"])
        v = chain_id * 2 + 35 + tx["parity"] if tx["protected"] else 27 + tx["parity"]
        return rlp_encode([tx["nonce"], gas_price, tx["gas"], tx["to"], value, data, be(v), tx["r"], tx["s"]])
    body = rlp_decode(tx["data"][1:])
    sig = [be(tx["parity"]), tx["r"], tx["s"]]
    head = [be(chain_id), tx["nonce"]]
    if tx["type"] == 1:
        value, gas_price, data, access = body
        fields = head + [gas_price, tx["gas"], tx["to"], value, data, access] + sig
    elif tx["type"] == 2:
        value, tip, cap, data, access = body
        fields = head + [tip, cap, tx["gas"], tx["to"], value, data, access] + sig
    else:
        value, tip, cap, data, access, auth = body
        fields = head + [tip, cap, tx["gas"], tx["to"], value, data, access, auth] + sig
    return bytes([tx["type"]]) + rlp_encode(fields)


def bits_encode(bits):
    value = 0
    for i, bit in enumerate(bits):
        if bit:
            value |= 1 << i
    return value.to_bytes((len(bits) + 7) // 8, "big")


def bits_decode(data, at, count):
    size = (count + 7) // 8
    value = int.from_bytes(data[at:at + size], "big")
    return [(value >> i) & 1 == 1 for i in range(count)], at + size


def pad32(b):
    return bytes(32 - len(b)) + b


def span_encode(rel_timestamp, l1_origin_num, parent_check, l1_origin_check, origin_bits, blocks):
    txs = [tx for block in blocks for tx in block]
    out = bytearray()
    out += uvarint(rel_timestamp) + uvarint(l1_origin_num) + parent_check + l1_origin_check
    out += uvarint(len(blocks)) + bits_encode(origin_bits)
    for block in blocks:
        out += uvarint(len(block))
    out += bits_encode([len(tx["to"]) == 0 for tx in txs])
    out += bits_encode([tx["parity"] == 1 for tx in txs])
    for tx in txs:
        out += pad32(tx["r"]) + pad32(tx["s"])
    for tx in txs:
        out += tx["to"]
    for tx in txs:
        out += tx["data"]
    for tx in txs:
        out += uvarint(int.from_bytes(tx["nonce"], "big"))
    for tx in txs:
        out += uvarint(int.from_bytes(tx["gas"], "big"))
    out += bits_encode([tx["protected"] for tx in txs if tx["type"] == TX_LEGACY])
    return bytes(out)


def span_decode(data):
    rel_timestamp, at = read_uvarint(data, 0)
    l1_origin_num, at = read_uvarint(data, at)
    parent_check = data[at:at + 20]
    l1_origin_check = data[at + 20:at + 40]
    at += 40
    block_count, at = read_uvarint(data, at)
    origin_bits, at = bits_decode(data, at, block_count)
    counts = []
    for _ in range(block_count):
        count, at = read_uvarint(data, at)
        counts.append(count)
    total = sum(counts)
    creation, at = bits_decode(data, at, total)
    parity, at = bits_decode(data, at, total)
    sigs = []
    for _ in range(total):
        sigs.append((data[at:at + 32], data[at + 32:at + 64]))
        at += 64
    tos = []
    for i in range(total):
        if creation[i]:
            tos.append(b"")
        else:
            tos.append(data[at:at + 20])
            at += 20
    datas = []
    kinds = []
    for _ in range(total):
        if data[at] >= 0xc0:
            _, end = rlp_decode_at(data, at)
            kinds.append(TX_LEGACY)
        else:
            _, end = rlp_decode_at(data, at + 1)
            kinds.append(data[at])
        datas.append(data[at:end])
        at = end
    nonces = []
    for _ in range(total):
        value, at = read_uvarint(data, at)
        nonces.append(be(value))
    gases = []
    for _ in range(total):
        value, at = read_uvarint(data, at)
        gases.append(be(value))
    legacy = sum(1 for kind in kinds if kind == TX_LEGACY)
    protected, at = bits_decode(data, at, legacy)
    assert at == len(data)
    txs = []
    seen = 0
    for i in range(total):
        is_protected = False
        if kinds[i] == TX_LEGACY:
            is_protected = protected[seen]
            seen += 1
        txs.append({"type": kinds[i], "nonce": nonces[i], "gas": gases[i], "to": tos[i], "parity": 1 if parity[i] else 0,
                    "r": sigs[i][0].lstrip(b"\x00"), "s": sigs[i][1].lstrip(b"\x00"), "protected": is_protected, "data": datas[i]})
    blocks = []
    p = 0
    for count in counts:
        blocks.append(txs[p:p + count])
        p += count
    return rel_timestamp, l1_origin_num, parent_check, l1_origin_check, origin_bits, blocks


def span_fixture():
    raw = open(SPAN_FIXTURE, "rb").read()
    fields = span_decode(raw)
    assert span_encode(*fields) == raw
    rel_timestamp, l1_origin_num, parent_check, l1_origin_check, origin_bits, blocks = fields
    txs = [[join_tx(tx, SPAN_FIXTURE_CHAIN_ID) for tx in block] for block in blocks]
    for block in txs:
        for raw_tx in block:
            assert span_encode(0, 0, bytes(20), bytes(20), [False], [[split_tx(raw_tx)]])
    flat = [tx for block in txs for tx in block]
    return {
        "raw": raw,
        "rel_timestamp": rel_timestamp,
        "l1_origin_num": l1_origin_num,
        "parent_check": parent_check,
        "l1_origin_check": l1_origin_check,
        "origin_bits": origin_bits,
        "counts": [len(block) for block in txs],
        "total_len": sum(len(tx) for tx in flat),
        "first": flat[0],
        "last": flat[-1],
        "kinds": sorted(set(tx[0] if tx[0] < 0xc0 else TX_LEGACY for tx in flat)),
    }


def frames(channel_id, data, size):
    out = []
    parts = [data[i:i + size] for i in range(0, len(data), size)]
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        out.append(channel_id + index.to_bytes(2, "big") + len(part).to_bytes(4, "big") + part + bytes([1 if last else 0]))
    return out


def span_case():
    jovian = l2_first_at_time(SPEC["jovian_timestamp"])
    first = jovian + SPAN_SEARCH_OFFSET
    while True:
        infos = [l2_info(first + i) for i in range(SPAN_BLOCKS)]
        crossing = infos[0]["sequence"] != 0 and any(info["sequence"] == 0 for info in infos)
        if crossing and all(info["sequence"] != 0 or len(l2_deposits(first + i)) == 1 for i, info in enumerate(infos)):
            break
        first += 1
    parent = parent_vector(first - 1)
    blocks = []
    hashes = []
    kinds = set()
    for i in range(SPAN_BLOCKS):
        txs = []
        block_hashes = []
        for t in l2_block(first + i)["transactions"]:
            if t["type"] == "0x7e":
                block_hashes.append(unhex(t["hash"]))
                continue
            kind = TX_LEGACY if t["type"] == "0x0" else num(t["type"])
            if len(txs) >= SPAN_TXS_PER_BLOCK and kind in kinds:
                continue
            raw = l2_raw(t)
            if len(raw) > SPAN_TX_MAX_LEN:
                continue
            tx = split_tx(raw)
            assert join_tx(tx, SPEC["chain_id"]) == raw and tx["type"] == kind
            kinds.add(kind)
            txs.append(tx)
            block_hashes.append(unhex(t["hash"]))
        blocks.append(txs)
        hashes.append(block_hashes)
    origin_bits = [info["sequence"] == 0 for info in infos]
    rel = num(l2_block(first)["timestamp"]) - L2_GENESIS_TIME
    raw = span_encode(rel, infos[-1]["number"], parent["hash"][:20], infos[-1]["hash"][:20], origin_bits, blocks)
    assert span_encode(*span_decode(raw)) == raw
    channel = zlib.compress(rlp_encode(b"\x01" + raw), 9)
    pieces = frames(bytes(range(16)), channel, SPAN_FRAME_SIZE)
    first_epoch = parse_l1_info(parent["l1_info"])
    l1_blocks = []
    timestamp = first_epoch["timestamp"]
    while len(l1_blocks) == 0 or l1_blocks[-1]["number"] < infos[-1]["number"] + 2:
        header = l1_header_beacon(timestamp)
        timestamp += 12
        if header is not None:
            l1_blocks.append(header)
    assert l1_blocks[0]["hash"] == first_epoch["hash"]
    for a, b in zip(l1_blocks, l1_blocks[1:]):
        assert b["parent_hash"] == a["hash"] and b["number"] == a["number"] + 1
    half = (len(pieces) + 1) // 2
    inbox = [b"\x00" + b"".join(pieces[:half]), b"\x00" + b"".join(pieces[half:])]
    expects = [expect_vector(first + i) for i in range(SPAN_BLOCKS)]
    return {"parent": parent, "l1_blocks": l1_blocks, "inbox": inbox, "expects": expects, "hashes": hashes, "kinds": sorted(kinds),
            "raw_len": len(raw), "frames": len(pieces)}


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
        for ecotone in (False, True):
            inputs.append((ecotone, [topic, word(0), word(kind)], good))
        if kind in varied:
            continue
        varied.add(kind)
        inputs.append((True, [topic, word(1), word(kind)], good))
        inputs.append((True, [topic, word(0), word(kind | (1 << 64))], good))
        inputs.append((True, [topic, word(0)], good))
        inputs.append((True, [topic, word(0), word(kind), word(9)], good))
        inputs.append((True, [topic, word(0), word(kind)], word(64) + word(len(payload)) + payload))
        inputs.append((True, [topic, word(0), word(kind)], word(32) + word(len(payload) + 32) + payload))
        inputs.append((True, [topic, word(0), word(kind)], word(32) + word(len(payload)) + payload + word(0)))
        inputs.append((True, [topic, word(0), word(kind)], good[:-1]))
        inputs.append((True, [topic, word(0), word(kind)], b""))
    lines = []
    for ecotone, topics, data in inputs:
        lines.append("config %d %d %s %s" % (1 if ecotone else 0, len(topics), " ".join("0x" + t.hex() for t in topics), "0x" + data.hex() if data else "-"))
    cases = []
    for (ecotone, topics, data), verdict in zip(inputs, refcheck(lines)):
        parts = verdict.split()
        if parts[0] == "err":
            cases.append((ecotone, topics[1:], data, False, b"", b"", b"", [0] + [None] * 6))
        else:
            numbers = [int(parts[4])] + [None if x == "none" else int(x) for x in parts[5:11]]
            cases.append((ecotone, topics[1:], data, True, unhex(parts[1]), unhex(parts[2]), unhex(parts[3]), numbers))
    return topic, cases


def edited(base, edits, length, suffix):
    data = bytearray(base)
    for position, value in edits:
        data[position] = value
    return bytes(data[:length]) + suffix


def token(data):
    return "0x" + data.hex() if data else "-"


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
    return (1 if parts[0] == "single" else 2, [int(x) for x in parts[1:5]])


def span_mutation_cases(raw):
    base = b"\x01" + raw
    rng = random.Random(len(raw))
    variants = [([], len(base))]
    for _ in range(SPAN_MUTATIONS):
        limit = len(base) if rng.random() < 0.5 else 80
        variants.append(([(rng.randrange(limit), rng.randrange(256))], len(base)))
    for _ in range(SPAN_MUTATIONS // 4):
        variants.append(([(rng.randrange(len(base)), rng.randrange(256)), (rng.randrange(len(base)), rng.randrange(256))], len(base)))
    for _ in range(SPAN_MUTATIONS // 4):
        variants.append(([], rng.randrange(len(base))))
    verdicts = refcheck(["decode " + token(edited(base, edits, length, b"")) for edits, length in variants])
    return [(edits, length) + decode_summary(verdict) for (edits, length), verdict in zip(variants, verdicts)]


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


def batch_check_cases(channel_l1, span_l1, span_first):
    ids = HashIds()
    bases = []
    inclusion = channel_l1[-1]
    for offset in (0, 1, 4):
        bases.append(batch_base(ids, CHANNEL_SAFE_HEAD + offset, channel_l1, inclusion))
    for offset in (-1, 0):
        bases.append(batch_base(ids, span_first + offset, span_l1, span_l1[-1]))
    denim = l2_first_at_time(SPEC["denim_timestamp"])
    for offset in (-2, -1, 0, 1, 4):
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
        line = batch_line(c)
        if line not in seen:
            seen.add(line)
            cases.append((index, c, line))

    for index in range(len(bases)):
        add(index, [])
        for mutation in mutations:
            add(index, [mutation])
    for index in (0, 2, 4, 7):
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
        out.append((index, edits, c["txs"], verdict))
    return layouts, out


def q(b):
    return '"%s"' % bytes(b).hex()


def long_q(b):
    return 'b"%s"' % bytes(b).hex()


def long_base85_parts(b):
    text = base64.b85encode(b).decode()
    return "&[%s]" % ", ".join('b"%s"' % text[start:start + LONG_PART_CHARACTERS] for start in range(0, len(text), LONG_PART_CHARACTERS))


def rust_bytes(data):
    lines = []
    for i in range(0, len(data), 32):
        lines.append("    " + ", ".join("0x%02x" % b for b in data[i:i + 32]) + ",")
    return "\n".join(lines)


def emit_code():
    out = []
    for name, file in CODE:
        data = unhex(open(os.path.join(BYTECODE, file)).read().strip())
        out.append("pub static %s: [u8; %d] = [\n%s\n];\n" % (name, len(data), rust_bytes(data)))
    open(os.path.join(SRC, "upgrade_code.rs"), "w").write("\n".join(out))


def rust_l1(h):
    receipts = ", ".join("(%s, %d)" % ("true" if ok else "false", count) for ok, count in h["receipts"])
    logs = ", ".join("(%d, %d, %s, &[%s], %s)" % (r, p, q(a), ", ".join(q(t) for t in topics), q(data)) for r, p, a, topics, data in h["logs"])
    excess = "NO_EXCESS" if h["excess_blob_gas"] is None else str(h["excess_blob_gas"])
    return ("L1BlockVector { number: %d, hash: %s, parent_hash: %s, timestamp: %d, base_fee: %d, excess_blob_gas: %s, mix_hash: %s, "
            "parent_beacon_block_root: %s, receipts: &[%s], logs: &[%s] }") % (
        h["number"], q(h["hash"]), q(h["parent_hash"]), h["timestamp"], h["base_fee"], excess, q(h["mix_hash"]),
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
    emit_code()
    out = []
    out.append("pub const NO_EXCESS: u64 = 0xffff_ffff_ffff_ffff;\n")
    out.append("pub struct L1BlockVector {\n    pub number: u64,\n    pub hash: &'static str,\n    pub parent_hash: &'static str,\n    pub timestamp: u64,\n"
               "    pub base_fee: u64,\n    pub excess_blob_gas: u64,\n    pub mix_hash: &'static str,\n    pub parent_beacon_block_root: &'static str,\n"
               "    pub receipts: &'static [(bool, u32)],\n    pub logs: &'static [(u32, u32, &'static str, &'static [&'static str], &'static str)],\n}\n")
    out.append("pub struct L2ParentVector {\n    pub number: u64,\n    pub hash: &'static str,\n    pub parent_hash: &'static str,\n    pub timestamp: u64,\n"
               "    pub gas_limit: u64,\n    pub extra_data: &'static str,\n    pub l1_info: &'static str,\n}\n")
    out.append("pub struct L2ExpectVector {\n    pub number: u64,\n    pub hash: &'static str,\n    pub timestamp: u64,\n    pub transactions_root: &'static str,\n"
               "    pub tx_count: u32,\n    pub gas_limit: u64,\n    pub extra_data: &'static str,\n    pub mix_hash: &'static str,\n"
               "    pub parent_beacon_block_root: &'static str,\n}\n")
    out.append("pub struct EraCase {\n    pub label: &'static str,\n    pub real_header: bool,\n    pub parent: L2ParentVector,\n    pub l1: L1BlockVector,\n"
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

    eras = era_cases()
    out.append("pub const ERA_CASES: &[EraCase] = &[\n%s\n];\n" % "\n".join(
        '    EraCase { label: "%s", real_header: %s, parent: %s, l1: %s, deposits: %s, expect: %s, deposit_txs: %s },' % (
            c["label"], "true" if c["real_header"] else "false", rust_parent(c["parent"]), rust_l1(c["l1"]),
            "(%d, %d)" % c["deposits"], rust_expect(c["expect"]), rust_list([long_q(d) for d in c["deposit_txs"]])) for c in eras))

    span = span_case()
    out.append("pub const SPAN_PARENT: L2ParentVector = %s;\n" % rust_parent(span["parent"]))
    out.append("pub const SPAN_L1_BLOCKS: &[L1BlockVector] = &[\n%s\n];\n" % "\n".join("    %s," % rust_l1(h) for h in span["l1_blocks"]))
    out.append("pub const SPAN_INBOX: &[&str] = &[\n%s\n];\n" % "\n".join('    "%s",' % base64.b85encode(d).decode() for d in span["inbox"]))
    out.append("pub const SPAN_L2_BLOCKS: &[L2ExpectVector] = &[\n%s\n];\n" % "\n".join("    %s," % rust_expect(e) for e in span["expects"]))
    out.append("pub const SPAN_TX_HASHES: &[&[&str]] = &[\n%s\n];\n" % "\n".join("    %s," % rust_list([q(h) for h in block]) for block in span["hashes"]))
    out.append("pub const SPAN_TX_KINDS: &[u8] = &[%s];\n" % ", ".join(str(k) for k in span["kinds"]))

    fixture = span_fixture()
    out.append('pub const SPAN_FIXTURE_RAW: &str = "%s";\n' % base64.b85encode(fixture["raw"]).decode())
    out.append("pub const SPAN_FIXTURE_CHAIN_ID: u64 = %d;\n" % SPAN_FIXTURE_CHAIN_ID)
    out.append("pub const SPAN_FIXTURE_REL_TIMESTAMP: u64 = %d;\n" % fixture["rel_timestamp"])
    out.append("pub const SPAN_FIXTURE_L1_ORIGIN_NUM: u64 = %d;\n" % fixture["l1_origin_num"])
    out.append("pub const SPAN_FIXTURE_PARENT_CHECK: &str = %s;\n" % q(fixture["parent_check"]))
    out.append("pub const SPAN_FIXTURE_L1_ORIGIN_CHECK: &str = %s;\n" % q(fixture["l1_origin_check"]))
    out.append("pub const SPAN_FIXTURE_ORIGIN_BITS: &[bool] = &[%s];\n" % ", ".join("true" if b else "false" for b in fixture["origin_bits"]))
    out.append("pub const SPAN_FIXTURE_TX_COUNTS: &[u32] = &[%s];\n" % ", ".join(str(c) for c in fixture["counts"]))
    out.append("pub const SPAN_FIXTURE_TOTAL_TX_BYTES: usize = %d;\n" % fixture["total_len"])
    out.append("pub const SPAN_FIXTURE_FIRST_TX: &str = %s;\n" % q(fixture["first"]))
    out.append("pub const SPAN_FIXTURE_LAST_TX: &str = %s;\n" % q(fixture["last"]))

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

    out.append("pub const CONFIG_LOG_CASES: &[(bool, u8, u64, u64, bool, &str, bool, &str, &str, &str, [u64; 7])] = &[\n%s\n];\n" % "\n".join(
        "    (%s, %s, %s, %s, %s, %s, %s, [%s])," % (
            "true" if ecotone else "false", topic_numbers(topics), q(data), "true" if ok else "false", q(batcher), q(overhead),
            q(scalar), ", ".join(optional(n) for n in numbers))
        for ecotone, topics, data, ok, batcher, overhead, scalar, numbers in logs))

    layouts, checks = batch_check_cases(l1_blocks, span["l1_blocks"], span["expects"][0]["number"] - 1)
    out.append("pub const BATCH_CHECK_BASES: &[[u64; %d]] = &[\n%s\n];\n" % (len(layouts[0]), "\n".join(
        "    [%s]," % ", ".join(str(n) for n in layout) for layout in layouts)))
    out.append("pub const BATCH_CHECK_CASES: &[(u8, &[(u8, u64)], &[&str], &str)] = &[\n%s\n];\n" % "\n".join(
        '    (%d, &[%s], %s, "%s"),' % (index, ", ".join("(%d, %d)" % edit for edit in edits),
                                         rust_list(['"%s"' % ("" if tx == "-" else tx) for tx in txs]), verdict)
        for index, edits, txs, verdict in checks))
    def rust_edits(edits):
        return "&[%s]" % ", ".join("(%d, %d)" % edit for edit in edits)

    frame_checks = frame_cases(span["inbox"][0] + span["inbox"][1][1:])
    out.append("pub const FRAME_CASES: &[(&[(u32, u8)], u32, u32, &str, bool, u32, u32)] = &[\n%s\n];\n" % "\n".join(
        "    (%s, %d, %d, %s, %s, %d, %d)," % (rust_edits(edits), length, zeros, q(tail), "true" if ok else "false", count, total)
        for edits, length, zeros, tail, ok, count, total in frame_checks))
    span_checks = span_mutation_cases(fixture["raw"])
    out.append("pub const SPAN_MUTATION_CASES: &[(&[(u32, u8)], u32, u8, [u64; 4])] = &[\n%s\n];\n" % "\n".join(
        "    (%s, %d, %d, [%s])," % (rust_edits(edits), length, kind, ", ".join(str(n) for n in numbers))
        for edits, length, kind, numbers in span_checks))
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
    sys.stderr.write("frames ok %d/%d; span mutations ok %d/%d; batch decode ok %d/%d; deposit logs ok %d/%d\n" % (
        sum(1 for c in frame_checks if c[4]), len(frame_checks), sum(1 for c in span_checks if c[2]), len(span_checks),
        sum(1 for c in single_checks if c[1]), len(single_checks), sum(1 for c in deposit_checks if c[2] is not None), len(deposit_checks)))
    tally = {}
    for _, _, _, verdict in checks:
        tally[verdict] = tally.get(verdict, 0) + 1
    sys.stderr.write("config cases %d ok %d; batch verdicts %s\n" % (len(logs), sum(1 for c in logs if c[3]), sorted(tally.items())))

    text = "\n".join(out)
    open(os.path.join(SRC, "vectors.rs"), "w").write(text)
    sys.stderr.write("vectors.rs %d bytes; span kinds %s raw %d; fixture kinds %s; eras %s\n" % (
        len(text), span["kinds"], span["raw_len"], fixture["kinds"], [(c["label"], c["real_header"], c["expect"]["number"]) for c in eras]))


if __name__ == "__main__":
    main()
