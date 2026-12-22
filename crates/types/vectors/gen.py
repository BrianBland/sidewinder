import json
import os
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
FIXTURE = os.path.join(REPO, "fixtures", "large", "b71990000.jsonl")
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")
RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
CAST = os.path.expanduser("~/.foundry/bin/cast")
FULL_FIXTURE_BLOCKS = [71990002, 71990009, 71990012]
FULL_RPC_BLOCKS = [5000137, 10000170, 12000251, 71987513]
HEADER_RPC_BLOCKS = [1, 9101526, 9101527, 11792526, 11792527, 25000288, 30008526, 30008527]
MASK = (1 << 64) - 1
FIELD_PRIME = 2**256 - 2**32 - 977
GROUP_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GENERATOR = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def call(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as response:
        out = json.load(response)
    if "error" in out:
        raise SystemExit(method + " failed: " + json.dumps(out["error"]))
    return out["result"]


def capture(number, full):
    block = call("eth_getBlockByNumber", [hex(number), True])
    record = {"number": number, "block": block}
    if full:
        record["raw_transactions"] = [
            call("eth_getRawTransactionByHash", [t["hash"]]) for t in block["transactions"]
        ]
        record["receipts"] = call("eth_getBlockReceipts", [hex(number)])
    return record


def rotate(value, amount):
    amount %= 64
    return ((value << amount) | (value >> (64 - amount))) & MASK


def round_constants():
    constants = []
    register = 1
    for _ in range(24):
        constant = 0
        for j in range(7):
            if register & 1:
                constant ^= 1 << ((1 << j) - 1)
            register = (register << 1) ^ (0x171 if register & 0x80 else 0)
        constants.append(constant)
    return constants


ROUND_CONSTANTS = round_constants()


def permute(lanes):
    grid = [[lanes[x + 5 * y] for y in range(5)] for x in range(5)]
    for constant in ROUND_CONSTANTS:
        parity = [grid[x][0] ^ grid[x][1] ^ grid[x][2] ^ grid[x][3] ^ grid[x][4] for x in range(5)]
        for x in range(5):
            mix = parity[(x - 1) % 5] ^ rotate(parity[(x + 1) % 5], 1)
            for y in range(5):
                grid[x][y] ^= mix
        x, y = 1, 0
        carried = grid[x][y]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            carried, grid[x][y] = grid[x][y], rotate(carried, (t + 1) * (t + 2) // 2)
        for y in range(5):
            row = [grid[x][y] for x in range(5)]
            for x in range(5):
                grid[x][y] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5] & MASK)
        grid[0][0] ^= constant
    return [grid[i % 5][i // 5] for i in range(25)]


def keccak256(data):
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % 136 != 0:
        padded.append(0)
    padded[-1] |= 0x80
    lanes = [0] * 25
    for start in range(0, len(padded), 136):
        for i in range(17):
            lanes[i] ^= int.from_bytes(padded[start + 8 * i : start + 8 * i + 8], "little")
        lanes = permute(lanes)
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])


def check_keccak_against_cast():
    for sample in [b"", b"\x80", bytes(range(200)), bytes(135), bytes(136), bytes(137)]:
        result = subprocess.run(
            [CAST, "keccak", "0x" + sample.hex()], check=True, capture_output=True, text=True
        )
        if bytes.fromhex(result.stdout.strip()[2:]) != keccak256(sample):
            raise SystemExit("python keccak disagrees with cast keccak")


def rlp_length(base, length):
    if length < 56:
        return bytes([base + length])
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size


def rlp(item):
    if isinstance(item, list):
        payload = b"".join(rlp(x) for x in item)
        return rlp_length(0xC0, len(payload)) + payload
    if isinstance(item, int):
        item = item.to_bytes((item.bit_length() + 7) // 8, "big")
    if len(item) == 1 and item[0] < 0x80:
        return bytes(item)
    return rlp_length(0x80, len(item)) + bytes(item)


def unhex(text):
    body = text[2:]
    if len(body) % 2:
        body = "0" + body
    return bytes.fromhex(body)


def quantity(text):
    return int(text, 16)


def nibbles_of(key):
    out = []
    for byte in key:
        out.append(byte >> 4)
        out.append(byte & 15)
    return out


def hex_prefix(path, leaf):
    flag = 2 if leaf else 0
    if len(path) % 2:
        out = [((flag | 1) << 4) | path[0]]
        rest = path[1:]
    else:
        out = [flag << 4]
        rest = path
    for i in range(0, len(rest), 2):
        out.append((rest[i] << 4) | rest[i + 1])
    return bytes(out)


def node_reference(encoded):
    if len(encoded) < 32:
        return encoded
    return rlp(keccak256(encoded))


def trie_node(entries, depth):
    if len(entries) == 1:
        path, value = entries[0]
        return rlp([hex_prefix(path[depth:], True), value])
    first = entries[0][0]
    last = entries[-1][0]
    shared = 0
    while depth + shared < len(first) and depth + shared < len(last) and first[depth + shared] == last[depth + shared]:
        shared += 1
    if shared > 0:
        child = trie_node(entries, depth + shared)
        payload = rlp(hex_prefix(first[depth : depth + shared], False)) + node_reference(child)
        return rlp_length(0xC0, len(payload)) + payload
    payload = b""
    branch_value = b""
    rest = entries
    if len(first) == depth:
        branch_value = entries[0][1]
        rest = entries[1:]
    for nibble in range(16):
        group = [e for e in rest if e[0][depth] == nibble]
        if group:
            payload += node_reference(trie_node(group, depth + 1))
        else:
            payload += b"\x80"
    payload += rlp(branch_value)
    return rlp_length(0xC0, len(payload)) + payload


def trie_root(pairs):
    if not pairs:
        return keccak256(b"\x80")
    entries = sorted((nibbles_of(key), value) for key, value in pairs)
    return keccak256(trie_node(entries, 0))


def ordered_trie_root(items):
    return trie_root([(rlp(index), item) for index, item in enumerate(items)])


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % FIELD_PRIME == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, FIELD_PRIME) % FIELD_PRIME
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, FIELD_PRIME) % FIELD_PRIME
    x = (slope * slope - a[0] - b[0]) % FIELD_PRIME
    return (x, (slope * (a[0] - x) - a[1]) % FIELD_PRIME)


def point_mul(point, scalar):
    result = None
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def recover_address(digest, r, s, recovery_id):
    y = pow((pow(r, 3, FIELD_PRIME) + 7) % FIELD_PRIME, (FIELD_PRIME + 1) // 4, FIELD_PRIME)
    if y & 1 != recovery_id:
        y = FIELD_PRIME - y
    inverse = pow(r, -1, GROUP_ORDER)
    z = int.from_bytes(digest, "big")
    key = point_add(
        point_mul((r, y), s * inverse % GROUP_ORDER),
        point_mul(GENERATOR, (-z * inverse) % GROUP_ORDER),
    )
    return keccak256(key[0].to_bytes(32, "big") + key[1].to_bytes(32, "big"))[12:]


def access_list_rlp(tx):
    return [[unhex(e["address"]), [unhex(k) for k in e["storageKeys"]]] for e in tx.get("accessList") or []]


def destination(tx):
    return unhex(tx["to"]) if tx.get("to") else b""


def signing_material(tx):
    kind = quantity(tx["type"])
    nonce = quantity(tx["nonce"])
    gas = quantity(tx["gas"])
    value = quantity(tx["value"])
    data = unhex(tx["input"])
    if kind == 0:
        v = quantity(tx["v"])
        fields = [nonce, quantity(tx["gasPrice"]), gas, destination(tx), value, data]
        if v in (27, 28):
            return rlp(fields), v - 27, None
        chain_id = (v - 35) // 2
        return rlp(fields + [chain_id, 0, 0]), (v - 35) % 2, chain_id
    chain_id = quantity(tx["chainId"])
    parity = quantity(tx["yParity"])
    if kind == 1:
        fields = [chain_id, nonce, quantity(tx["gasPrice"]), gas, destination(tx), value, data, access_list_rlp(tx)]
    elif kind == 2:
        fields = [
            chain_id, nonce, quantity(tx["maxPriorityFeePerGas"]), quantity(tx["maxFeePerGas"]), gas,
            destination(tx), value, data, access_list_rlp(tx),
        ]
    elif kind == 4:
        authorizations = [
            [quantity(a["chainId"]), unhex(a["address"]), quantity(a["nonce"]), quantity(a["yParity"]),
             quantity(a["r"]), quantity(a["s"])]
            for a in tx["authorizationList"]
        ]
        fields = [
            chain_id, nonce, quantity(tx["maxPriorityFeePerGas"]), quantity(tx["maxFeePerGas"]), gas,
            destination(tx), value, data, access_list_rlp(tx), authorizations,
        ]
    else:
        raise SystemExit("unsupported signed transaction type " + tx["type"])
    return bytes([kind]) + rlp(fields), parity, chain_id


def receipt_encoding(receipt):
    kind = quantity(receipt["type"])
    bloom = bytearray(256)
    logs = []
    for log in receipt["logs"]:
        address = unhex(log["address"])
        topics = [unhex(t) for t in log["topics"]]
        logs.append([address, topics, unhex(log["data"])])
        for member in [address] + topics:
            digest = keccak256(member)
            for i in (0, 2, 4):
                bit = ((digest[i] << 8) | digest[i + 1]) & 2047
                bloom[255 - bit // 8] |= 1 << (bit % 8)
    if bytes(bloom) != unhex(receipt["logsBloom"]):
        raise SystemExit("receipt bloom mismatch")
    fields = [quantity(receipt["status"]), quantity(receipt["cumulativeGasUsed"]), bytes(bloom), logs]
    if kind == 0x7E and receipt.get("depositReceiptVersion") is not None:
        fields.append(quantity(receipt["depositNonce"]))
        fields.append(quantity(receipt["depositReceiptVersion"]))
    body = rlp(fields)
    return body if kind == 0 else bytes([kind]) + body


OPTIONAL_HEADER_FIELDS = [
    ("baseFeePerGas", True),
    ("withdrawalsRoot", False),
    ("blobGasUsed", True),
    ("excessBlobGas", True),
    ("parentBeaconBlockRoot", False),
    ("requestsHash", False),
]


def header_hash(block):
    fields = [
        unhex(block["parentHash"]), unhex(block["sha3Uncles"]), unhex(block["miner"]),
        unhex(block["stateRoot"]), unhex(block["transactionsRoot"]), unhex(block["receiptsRoot"]),
        unhex(block["logsBloom"]), quantity(block["difficulty"]), quantity(block["number"]),
        quantity(block["gasLimit"]), quantity(block["gasUsed"]), quantity(block["timestamp"]),
        unhex(block["extraData"]), unhex(block["mixHash"]), unhex(block["nonce"]),
    ]
    for name, numeric in OPTIONAL_HEADER_FIELDS:
        if block.get(name) is None:
            break
        fields.append(quantity(block[name]) if numeric else unhex(block[name]))
    return keccak256(rlp(fields))


def text(data):
    return '"' + bytes(data).hex() + '"'


def word(value):
    return '"' + value.to_bytes(32, "big").hex() + '"'


def option(value):
    return "None" if value is None else "Some(" + value + ")"


def optional_quantity(source, name):
    return None if source.get(name) is None else str(quantity(source[name]))


def header_source(block, indent):
    if header_hash(block) != unhex(block["hash"]):
        raise SystemExit("header hash mismatch at " + block["number"])
    pad = " " * indent
    lines = [
        "HeaderCase {",
        "    hash: " + text(unhex(block["hash"])) + ",",
        "    parent_hash: " + text(unhex(block["parentHash"])) + ",",
        "    ommers_hash: " + text(unhex(block["sha3Uncles"])) + ",",
        "    beneficiary: " + text(unhex(block["miner"])) + ",",
        "    state_root: " + text(unhex(block["stateRoot"])) + ",",
        "    transactions_root: " + text(unhex(block["transactionsRoot"])) + ",",
        "    receipts_root: " + text(unhex(block["receiptsRoot"])) + ",",
        "    logs_bloom: " + text(unhex(block["logsBloom"])) + ",",
        "    difficulty: " + word(quantity(block["difficulty"])) + ",",
        "    number: " + str(quantity(block["number"])) + ",",
        "    gas_limit: " + str(quantity(block["gasLimit"])) + ",",
        "    gas_used: " + str(quantity(block["gasUsed"])) + ",",
        "    timestamp: " + str(quantity(block["timestamp"])) + ",",
        "    extra_data: " + text(unhex(block["extraData"])) + ",",
        "    mix_hash: " + text(unhex(block["mixHash"])) + ",",
        "    nonce: " + text(unhex(block["nonce"])) + ",",
        "    base_fee: " + option(None if block.get("baseFeePerGas") is None else word(quantity(block["baseFeePerGas"]))) + ",",
        "    withdrawals_root: " + option(None if block.get("withdrawalsRoot") is None else text(unhex(block["withdrawalsRoot"]))) + ",",
        "    blob_gas_used: " + option(optional_quantity(block, "blobGasUsed")) + ",",
        "    excess_blob_gas: " + option(optional_quantity(block, "excessBlobGas")) + ",",
        "    parent_beacon_block_root: " + option(None if block.get("parentBeaconBlockRoot") is None else text(unhex(block["parentBeaconBlockRoot"]))) + ",",
        "    requests_hash: " + option(None if block.get("requestsHash") is None else text(unhex(block["requestsHash"]))) + ",",
        "}",
    ]
    return ("\n" + pad).join(lines)


def transaction_source(tx, raw, receipt):
    kind = quantity(tx["type"])
    if keccak256(raw) != unhex(tx["hash"]):
        raise SystemExit("transaction hash mismatch " + tx["hash"])
    data = unhex(tx["input"])
    authorizations = []
    if kind == 0x7E:
        signing_hash = b""
        recovery_id = 0
        chain_id = None
        nonce = 0
        max_fee = 0
        priority_fee = 0
        r = 0
        s = 0
        mint = quantity(tx.get("mint") or "0x0")
        source_hash = unhex(tx["sourceHash"])
    else:
        preimage, recovery_id, chain_id = signing_material(tx)
        signing_hash = keccak256(preimage)
        r = quantity(tx["r"])
        s = quantity(tx["s"])
        if recover_address(signing_hash, r, s, recovery_id) != unhex(tx["from"]):
            raise SystemExit("signing hash does not recover sender for " + tx["hash"])
        nonce = quantity(tx["nonce"])
        if kind in (0, 1):
            max_fee = quantity(tx["gasPrice"])
            priority_fee = max_fee
        else:
            max_fee = quantity(tx["maxFeePerGas"])
            priority_fee = quantity(tx["maxPriorityFeePerGas"])
        mint = 0
        source_hash = b""
        for a in tx.get("authorizationList") or []:
            a_chain = quantity(a["chainId"])
            a_address = unhex(a["address"])
            a_nonce = quantity(a["nonce"])
            digest = keccak256(b"\x05" + rlp([a_chain, a_address, a_nonce]))
            authorizations.append(
                "AuthorizationCase { chain_id: %s, address: %s, nonce: %d, y_parity: %d, r: %s, s: %s, signing_hash: %s }"
                % (word(a_chain), text(a_address), a_nonce, quantity(a["yParity"]), word(quantity(a["r"])),
                   word(quantity(a["s"])), text(digest))
            )
    access = tx.get("accessList") or []
    fields = [
        "raw: " + text(raw),
        "hash: " + text(unhex(tx["hash"])),
        "sender: " + text(unhex(tx["from"])),
        "type_byte: " + str(kind),
        "signing_hash: " + text(signing_hash),
        "recovery_id: " + str(recovery_id),
        "r: " + word(r),
        "s: " + word(s),
        "chain_id: " + option(None if chain_id is None else str(chain_id)),
        "nonce: " + str(nonce),
        "gas_limit: " + str(quantity(tx["gas"])),
        "to: " + text(destination(tx)),
        "value: " + word(quantity(tx["value"])),
        "input_len: " + str(len(data)),
        "input_hash: " + text(keccak256(data)),
        "max_fee_per_gas: " + word(max_fee),
        "max_priority_fee_per_gas: " + word(priority_fee),
        "effective_gas_price: " + word(quantity(receipt["effectiveGasPrice"])),
        "access_list_addresses: " + str(len(access)),
        "access_list_storage_keys: " + str(sum(len(e["storageKeys"]) for e in access)),
        "mint: " + word(mint),
        "source_hash: " + text(source_hash),
        "authorizations: &[" + ", ".join(authorizations) + "]",
    ]
    return "TxCase { " + ", ".join(fields) + " }"


def receipt_source(receipt):
    logs = []
    for log in receipt["logs"]:
        topics = ", ".join(text(unhex(t)) for t in log["topics"])
        logs.append(
            "LogCase { address: %s, topics: &[%s], data: %s }"
            % (text(unhex(log["address"])), topics, text(unhex(log["data"])))
        )
    fields = [
        "type_byte: " + str(quantity(receipt["type"])),
        "success: " + ("true" if quantity(receipt["status"]) == 1 else "false"),
        "cumulative_gas_used: " + str(quantity(receipt["cumulativeGasUsed"])),
        "deposit_nonce: " + option(optional_quantity(receipt, "depositNonce")),
        "deposit_receipt_version: " + option(optional_quantity(receipt, "depositReceiptVersion")),
        "logs: &[" + ", ".join(logs) + "]",
    ]
    return "ReceiptCase { " + ", ".join(fields) + " }"


def block_source(record):
    block = record["block"]
    raws = [unhex(r) for r in record["raw_transactions"]]
    receipts = record["receipts"]
    if len(raws) != len(block["transactions"]) or len(raws) != len(receipts):
        raise SystemExit("length mismatch in block " + block["number"])
    if ordered_trie_root(raws) != unhex(block["transactionsRoot"]):
        raise SystemExit("transactions root mismatch in block " + block["number"])
    if ordered_trie_root([receipt_encoding(r) for r in receipts]) != unhex(block["receiptsRoot"]):
        raise SystemExit("receipts root mismatch in block " + block["number"])
    lines = ["    BlockCase {", "        header: " + header_source(block, 8) + ",", "        transactions: &["]
    for tx, raw, receipt in zip(block["transactions"], raws, receipts):
        lines.append("            " + transaction_source(tx, raw, receipt) + ",")
    lines.append("        ],")
    lines.append("        receipts: &[")
    for receipt in receipts:
        lines.append("            " + receipt_source(receipt) + ",")
    lines.append("        ],")
    lines.append("    },")
    return "\n".join(lines)


STRUCTS = """pub struct HeaderCase {
    pub hash: &'static str,
    pub parent_hash: &'static str,
    pub ommers_hash: &'static str,
    pub beneficiary: &'static str,
    pub state_root: &'static str,
    pub transactions_root: &'static str,
    pub receipts_root: &'static str,
    pub logs_bloom: &'static str,
    pub difficulty: &'static str,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: &'static str,
    pub mix_hash: &'static str,
    pub nonce: &'static str,
    pub base_fee: Option<&'static str>,
    pub withdrawals_root: Option<&'static str>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_block_root: Option<&'static str>,
    pub requests_hash: Option<&'static str>,
}

pub struct AuthorizationCase {
    pub chain_id: &'static str,
    pub address: &'static str,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: &'static str,
    pub s: &'static str,
    pub signing_hash: &'static str,
}

pub struct TxCase {
    pub raw: &'static str,
    pub hash: &'static str,
    pub sender: &'static str,
    pub type_byte: u8,
    pub signing_hash: &'static str,
    pub recovery_id: u8,
    pub r: &'static str,
    pub s: &'static str,
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_limit: u64,
    pub to: &'static str,
    pub value: &'static str,
    pub input_len: usize,
    pub input_hash: &'static str,
    pub max_fee_per_gas: &'static str,
    pub max_priority_fee_per_gas: &'static str,
    pub effective_gas_price: &'static str,
    pub access_list_addresses: usize,
    pub access_list_storage_keys: usize,
    pub mint: &'static str,
    pub source_hash: &'static str,
    pub authorizations: &'static [AuthorizationCase],
}

pub struct LogCase {
    pub address: &'static str,
    pub topics: &'static [&'static str],
    pub data: &'static str,
}

pub struct ReceiptCase {
    pub type_byte: u8,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
    pub logs: &'static [LogCase],
}

pub struct SyntheticCase {
    pub name: &'static str,
    pub raw: &'static str,
    pub type_byte: u8,
    pub signing_hash: &'static str,
    pub chain_id: Option<u64>,
    pub recovery_id: u8,
    pub mint: &'static str,
    pub blob_versioned_hash_count: usize,
    pub is_system_tx: bool,
    pub hash: &'static str,
}

pub struct BlockCase {
    pub header: HeaderCase,
    pub transactions: &'static [TxCase],
    pub receipts: &'static [ReceiptCase],
}
"""


def raw_list(encoded_items):
    payload = b"".join(encoded_items)
    return rlp_length(0xC0, len(payload)) + payload


ADDRESS_A = bytes(range(1, 21))
ADDRESS_B = bytes(range(101, 121))
HASH_A = bytes(range(32, 64))
HASH_B = bytes(range(64, 96))
SMALL_ACCESS = [[ADDRESS_A, [HASH_A, HASH_B]], [ADDRESS_B, []]]


def synthetic_cases():
    cases = []

    def add(name, kind, raw, preimage, chain_id, recovery_id, mint, blob_hashes, system):
        digest = b"" if preimage is None else keccak256(preimage)
        cases.append(
            "SyntheticCase { name: \"%s\", raw: %s, type_byte: %d, signing_hash: %s, chain_id: %s, recovery_id: %d, mint: %s, blob_versioned_hash_count: %d, is_system_tx: %s, hash: %s }"
            % (name, text(raw), kind, text(digest), option(None if chain_id is None else str(chain_id)),
               recovery_id, word(mint), blob_hashes, "true" if system else "false", text(keccak256(raw)))
        )

    unsigned = [9, 1000000007, 21000, b"", 5, b"\x60\x00"]
    add("legacy_unprotected_create", 0, rlp(unsigned + [27, 77, 99]), rlp(unsigned), None, 0, 0, 0, False)
    unsigned = [0, 1, 21000, ADDRESS_A, 0, b""]
    add("legacy_unprotected_odd", 0, rlp(unsigned + [28, 1 << 255, 3]), rlp(unsigned), None, 1, 0, 0, False)
    add("legacy_protected_even", 0, rlp(unsigned + [8453 * 2 + 35, 5, 6]), rlp(unsigned + [8453, 0, 0]), 8453, 0, 0, 0, False)
    add("legacy_protected_odd", 0, rlp(unsigned + [8453 * 2 + 36, 5, 6]), rlp(unsigned + [8453, 0, 0]), 8453, 1, 0, 0, False)
    big_chain = (1 << 62) + 12345
    add("legacy_protected_wide_chain", 0, rlp(unsigned + [big_chain * 2 + 36, 5, 6]), rlp(unsigned + [big_chain, 0, 0]), big_chain, 1, 0, 0, False)
    fields = [8453, 7, 2, 300, 100000, ADDRESS_B, 1 << 200, bytes(70), SMALL_ACCESS, 1000, [HASH_A, HASH_B, HASH_A]]
    add("blob", 3, b"\x03" + rlp(fields + [1, 11, 12]), b"\x03" + rlp(fields), 8453, 1, 0, 3, False)
    fields = [8453, 7, 300, 100000, b"", 0, b"\x01", SMALL_ACCESS]
    add("access_list_create", 1, b"\x01" + rlp(fields + [0, 11, 12]), b"\x01" + rlp(fields), 8453, 0, 0, 0, False)
    fields = [8453, 7, 2, 300, 100000, ADDRESS_B, 0, b"", [], [[1 << 255, ADDRESS_A, 3, 200, 4, 5], [0, ADDRESS_B, 0, 0, 0, 0]]]
    add("set_code", 4, b"\x04" + rlp(fields + [0, 11, 12]), b"\x04" + rlp(fields), 8453, 0, 0, 0, False)
    mint = (1 << 127) + 5
    add("deposit_create_mint_system", 0x7E, b"\x7e" + rlp([HASH_A, ADDRESS_A, b"", mint, 9, 50000, 1, b"\xaa"]), None, None, 0, mint, 0, True)
    return cases


def malformed_cases():
    cases = []

    def add(name, raw):
        cases.append('("%s", %s)' % (name, text(raw)))

    base = [8453, 7, 2, 30, 21000, ADDRESS_A, 1, b"\x05", [], 1, 258, 259]

    def mutated(index, replacement):
        fields = list(base)
        fields[index] = replacement
        return b"\x02" + rlp(fields)

    def spliced(index, encoded):
        items = [rlp(f) for f in base]
        items[index] = encoded
        return b"\x02" + raw_list(items)

    valid = b"\x02" + rlp(base)
    add("nonce_leading_zero", mutated(1, b"\x00\x07"))
    add("nonce_zero_byte", mutated(1, b"\x00"))
    add("nonce_nine_bytes", mutated(1, 1 << 64))
    add("chain_id_nine_bytes", mutated(0, 1 << 64))
    add("gas_limit_nine_bytes", mutated(4, 1 << 64))
    add("value_thirty_three_bytes", mutated(6, 1 << 256))
    add("fee_leading_zero", mutated(3, b"\x00\x30"))
    add("to_nineteen_bytes", mutated(5, ADDRESS_A[:19]))
    add("to_twenty_one_bytes", mutated(5, ADDRESS_A + b"\x01"))
    add("to_is_list", mutated(5, [ADDRESS_A]))
    add("input_is_list", mutated(7, [b"\x05"]))
    add("parity_two", mutated(9, 2))
    add("parity_zero_byte", mutated(9, b"\x00"))
    add("r_leading_zero", mutated(10, b"\x00\x01\x02"))
    add("s_thirty_three_bytes", mutated(11, 1 << 256))
    add("extra_field", b"\x02" + rlp(base + [1]))
    add("missing_s", b"\x02" + rlp(base[:-1]))
    add("access_list_is_string", mutated(8, b""))
    add("access_list_short_key", mutated(8, [[ADDRESS_A, [HASH_A[:31]]]]))
    add("access_list_long_key", mutated(8, [[ADDRESS_A, [HASH_A + b"\x00"]]]))
    add("access_list_entry_extra", mutated(8, [[ADDRESS_A, [HASH_A], b""]]))
    add("access_list_entry_missing_keys", mutated(8, [[ADDRESS_A]]))
    add("access_list_short_address", mutated(8, [[ADDRESS_A[:19], []]]))
    add("access_list_keys_is_string", mutated(8, [[ADDRESS_A, b""]]))
    add("trailing_byte", valid + b"\x00")
    add("missing_last_byte", valid[:-1])
    add("nonce_single_byte_with_prefix", spliced(1, b"\x81\x07"))
    add("input_long_form_short_length", spliced(7, b"\xb8\x01\x85"))
    add("s_overruns_input", spliced(11, b"\x83\x01\x03"))
    body = b"".join(rlp(f) for f in base)
    add("list_long_form_short_length", b"\x02\xf8" + bytes([len(body)]) + body)
    add("list_length_leading_zero", b"\x02\xf9\x00" + bytes([len(body)]) + body)
    add("last_item_overruns_list", b"\x02" + rlp_length(0xC0, len(body) - 1) + body)
    add("list_length_exceeds_input", b"\x02" + rlp_length(0xC0, len(body) + 1) + body)
    add("body_is_string", b"\x02" + rlp(bytes(40)))
    add("type_only", b"\x02")
    legacy = [0, 1, 21000, ADDRESS_A, 0, b""]
    add("legacy_v_zero", rlp(legacy + [0, 5, 6]))
    add("legacy_v_one", rlp(legacy + [1, 5, 6]))
    add("legacy_v_twenty_nine", rlp(legacy + [29, 5, 6]))
    add("legacy_v_thirty_four", rlp(legacy + [34, 5, 6]))
    add("legacy_v_nine_bytes", rlp(legacy + [1 << 64, 5, 6]))
    add("legacy_missing_signature", rlp(legacy))
    add("legacy_extra_field", rlp(legacy + [27, 5, 6, 7]))
    add("legacy_trailing_byte", rlp(legacy + [27, 5, 6]) + b"\x01")
    add("empty_list", b"\xc0")
    set_code = [8453, 7, 2, 300, 100000, ADDRESS_B, 0, b"", [], [[1, ADDRESS_A, 3, 1, 4, 5]], 0, 11, 12]
    fields = list(set_code)
    fields[5] = b""
    add("set_code_without_destination", b"\x04" + rlp(fields))
    fields = list(set_code)
    fields[9] = [[1, ADDRESS_A, 3, 256, 4, 5]]
    add("set_code_parity_two_bytes", b"\x04" + rlp(fields))
    fields = list(set_code)
    fields[9] = [[1, ADDRESS_A, 3, 1, 4]]
    add("set_code_authorization_missing_s", b"\x04" + rlp(fields))
    fields = list(set_code)
    fields[9] = [[1, ADDRESS_A[:19], 3, 1, 4, 5]]
    add("set_code_authorization_short_address", b"\x04" + rlp(fields))
    fields = list(set_code)
    fields[9] = [[1, ADDRESS_A, 1 << 64, 1, 4, 5]]
    add("set_code_authorization_wide_nonce", b"\x04" + rlp(fields))
    fields = list(set_code)
    del fields[9]
    add("set_code_missing_authorization_list", b"\x04" + rlp(fields))
    blob = [8453, 7, 2, 300, 100000, ADDRESS_B, 0, b"", [], 1000, [HASH_A], 1, 11, 12]
    fields = list(blob)
    fields[5] = b""
    add("blob_without_destination", b"\x03" + rlp(fields))
    fields = list(blob)
    fields[10] = [HASH_A[:31]]
    add("blob_short_hash", b"\x03" + rlp(fields))
    deposit = [HASH_A, ADDRESS_A, ADDRESS_B, 0, 0, 50000, 0, b""]
    fields = list(deposit)
    fields[3] = 1 << 128
    add("deposit_mint_seventeen_bytes", b"\x7e" + rlp(fields))
    fields = list(deposit)
    fields[0] = HASH_A[:31]
    add("deposit_short_source_hash", b"\x7e" + rlp(fields))
    fields = list(deposit)
    fields[6] = 2
    add("deposit_system_flag_two", b"\x7e" + rlp(fields))
    fields = list(deposit)
    fields[1] = b""
    add("deposit_without_sender", b"\x7e" + rlp(fields))
    add("deposit_missing_input", b"\x7e" + rlp(deposit[:-1]))
    add("deposit_extra_field", b"\x7e" + rlp(deposit + [0]))
    for kind in (0x00, 0x05, 0x7D, 0x7F, 0x80, 0xB8):
        add("unknown_type_%02x" % kind, bytes([kind]) + rlp(base))
    accepted = [
        '("eip1559_base", %s)' % text(valid),
        '("set_code_base", %s)' % text(b"\x04" + rlp(set_code)),
        '("blob_base", %s)' % text(b"\x03" + rlp(blob)),
        '("deposit_base", %s)' % text(b"\x7e" + rlp(deposit)),
        '("legacy_base", %s)' % text(rlp(legacy + [27, 5, 6])),
    ]
    return cases, accepted, text(b"\x79" + rlp(base))


def pattern_item(index, length):
    return bytes(((index * 31 + j * 7 + 1) & 0xFF) for j in range(length))


def ordered_trie_cases():
    cases = []
    for length in (1, 5, 40):
        for count in (0, 1, 2, 3, 16, 17, 127, 128, 129, 130, 300):
            items = [pattern_item(i, length) for i in range(count)]
            cases.append("(%d, %d, %s)" % (count, length, text(ordered_trie_root(items))))
    return cases


def keyed_trie_cases():
    groups = []
    for count in (1, 2, 3, 50):
        pairs = [(keccak256(i.to_bytes(32, "big")), rlp(i + 1)) for i in range(count)]
        groups.append(sorted(pairs))
    for count in (2, 20):
        pairs = [(keccak256(i.to_bytes(32, "big")), pattern_item(i, 45)) for i in range(count)]
        groups.append(sorted(pairs))
    groups.append([(b"\x12", b"\x01"), (b"\x12\x34", b"\x02"), (b"\x12\x35", bytes(40))])
    groups.append([(b"\x12\x34", b"\x02"), (b"\x12\x35", b"\x03")])
    groups.append([(b"", b"\x07"), (b"\x00", b"\x08"), (b"\xff", b"\x09")])
    cases = []
    for pairs in groups:
        body = ", ".join("(%s, %s)" % (text(k), text(v)) for k, v in pairs)
        cases.append("(&[%s], %s)" % (body, text(trie_root(pairs))))
    return cases


def main():
    check_keccak_against_cast()
    fixture = {}
    with open(FIXTURE) as source:
        for line in source:
            record = json.loads(line)
            fixture[record["number"]] = record
    header_blocks = [capture(n, False)["block"] for n in HEADER_RPC_BLOCKS]
    header_blocks += [fixture[n]["block"] for n in sorted(fixture)]
    full = [capture(n, True) for n in FULL_RPC_BLOCKS] + [fixture[n] for n in FULL_FIXTURE_BLOCKS]
    out = [STRUCTS, "pub const HEADERS: &[HeaderCase] = &["]
    for block in header_blocks:
        out.append("    " + header_source(block, 4) + ",")
    out.append("];")
    out.append("")
    out.append("pub const BLOCKS: &[BlockCase] = &[")
    for record in full:
        out.append(block_source(record))
    out.append("];")
    out.append("")
    out.append("pub const SYNTHETIC: &[SyntheticCase] = &[")
    for case in synthetic_cases():
        out.append("    " + case + ",")
    out.append("];")
    malformed, accepted, base_transaction = malformed_cases()
    out.append("")
    out.append("pub const WELL_FORMED: &[(&str, &str)] = &[")
    for case in accepted:
        out.append("    " + case + ",")
    out.append("];")
    out.append("")
    out.append("pub const MALFORMED: &[(&str, &str)] = &[")
    for case in malformed:
        out.append("    " + case + ",")
    out.append("];")
    out.append("")
    out.append("pub const BASE_TRANSACTION: &str = " + base_transaction + ";")
    out.append("")
    out.append("pub const ORDERED_TRIE: &[(usize, usize, &str)] = &[")
    for case in ordered_trie_cases():
        out.append("    " + case + ",")
    out.append("];")
    out.append("")
    out.append("pub const KEYED_TRIE: &[(&[(&str, &str)], &str)] = &[")
    for case in keyed_trie_cases():
        out.append("    " + case + ",")
    out.append("];")
    with open(OUTPUT, "w") as target:
        target.write("\n".join(out) + "\n")
    print("wrote %d headers and %d blocks" % (len(header_blocks), len(full)), file=sys.stderr)


if __name__ == "__main__":
    main()
