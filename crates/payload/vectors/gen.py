import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
FIXTURE = os.path.join(REPO, "fixtures", "large", "b71990000.jsonl")
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")
BASE_RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
L1_RPC = os.environ.get("SW_L1_RPC") or sys.exit("set SW_L1_RPC to the JSON-RPC URL of an Ethereum mainnet node")
BEACON = os.environ.get("SW_L1_BEACON") or sys.exit("set SW_L1_BEACON to the URL of an Ethereum beacon node")
CAST = os.path.expanduser("~/.foundry/bin/cast")
REFERENCE_ENVELOPE_SOURCE = os.path.join(os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base")), "crates/common/rpc-types-engine/src/envelope.rs")
CHAIN_ID = 8453
TEST_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
BASE_BLOCKS = [("V1", 1000), ("V2", 9101527), ("V3", 11792527), ("V4", 30008527), ("V4", 71990000)]
GOSSIP_BLOCKS = [1000, 9101527, 11792527, 30008527]
L1_CHECKPOINT_SLOT = 15897664
CANDIDATE_CHAIN_IDS = [10, 8453, 901]
FIELD_PRIME = 2**256 - 2**32 - 977
GROUP_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GENERATOR = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
ZERO = bytes(32)


def call(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as response:
        out = json.load(response)
    if "error" in out:
        raise SystemExit(method + " failed: " + json.dumps(out["error"]))
    return out["result"]


def beacon(path):
    with urllib.request.urlopen(BEACON + path, timeout=120) as response:
        return json.load(response)


def cast(*arguments):
    result = subprocess.run([CAST] + list(arguments), check=True, capture_output=True, text=True)
    return result.stdout.strip()


def keccak256(data):
    return bytes.fromhex(cast("keccak", "0x" + data.hex())[2:])


def sha(data):
    return hashlib.sha256(data).digest()


def unhex(text):
    body = text[2:] if text.startswith("0x") else text
    if len(body) % 2:
        body = "0" + body
    return bytes.fromhex(body)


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


def varint(value):
    out = b""
    while value >= 0x80:
        out += bytes([(value & 0x7F) | 0x80])
        value >>= 7
    return out + bytes([value])


def snappy_literals(data):
    out = varint(len(data))
    at = 0
    while at < len(data):
        piece = data[at : at + 65536]
        length = len(piece) - 1
        if length < 60:
            out += bytes([length << 2])
        elif length < 256:
            out += bytes([60 << 2, length])
        else:
            out += bytes([61 << 2]) + struct.pack("<H", length)
        out += piece
        at += len(piece)
    return out


def snappy_decode(data):
    expected = 0
    shift = 0
    at = 0
    while True:
        byte = data[at]
        at += 1
        expected |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            break
    out = bytearray()
    while at < len(data):
        tag = data[at]
        at += 1
        kind = tag & 3
        if kind == 0:
            length = tag >> 2
            if length >= 60:
                width = length - 59
                length = int.from_bytes(data[at : at + width], "little")
                at += width
            length += 1
            out += data[at : at + length]
            at += length
            continue
        if kind == 1:
            length = 4 + ((tag >> 2) & 7)
            distance = ((tag >> 5) << 8) | data[at]
            at += 1
        elif kind == 2:
            length = 1 + (tag >> 2)
            distance = int.from_bytes(data[at : at + 2], "little")
            at += 2
        else:
            length = 1 + (tag >> 2)
            distance = int.from_bytes(data[at : at + 4], "little")
            at += 4
        for _ in range(length):
            out.append(out[-distance])
    if len(out) != expected:
        raise SystemExit("snappy length mismatch")
    return bytes(out)


def encode_list(items):
    at = 4 * len(items)
    head = b""
    for item in items:
        head += struct.pack("<I", at)
        at += len(item)
    return head + b"".join(items)


FIXED_LEN = {"V1": 508, "V2": 512, "V3": 528, "V4": 560}


def payload_of_block(version, block, raw_transactions):
    payload = {
        "parent_hash": unhex(block["parentHash"]),
        "fee_recipient": unhex(block["miner"]),
        "state_root": unhex(block["stateRoot"]),
        "receipts_root": unhex(block["receiptsRoot"]),
        "logs_bloom": unhex(block["logsBloom"]),
        "prev_randao": unhex(block["mixHash"]),
        "block_number": int(block["number"], 16),
        "gas_limit": int(block["gasLimit"], 16),
        "gas_used": int(block["gasUsed"], 16),
        "timestamp": int(block["timestamp"], 16),
        "extra_data": unhex(block["extraData"]),
        "base_fee_per_gas": int(block["baseFeePerGas"], 16),
        "block_hash": unhex(block["hash"]),
        "transactions": [unhex(raw) for raw in raw_transactions],
        "withdrawals": [],
    }
    if version in ("V3", "V4"):
        payload["blob_gas_used"] = int(block["blobGasUsed"], 16)
        payload["excess_blob_gas"] = int(block["excessBlobGas"], 16)
    if version == "V4":
        payload["withdrawals_root"] = unhex(block["withdrawalsRoot"])
    return payload


def encode_withdrawal(withdrawal):
    return (
        struct.pack("<QQ", withdrawal["index"], withdrawal["validator_index"])
        + withdrawal["address"]
        + struct.pack("<Q", withdrawal["amount"])
    )


def encode_payload(version, payload):
    extra = payload["extra_data"]
    transactions = encode_list(payload["transactions"])
    withdrawals = b"".join(encode_withdrawal(w) for w in payload["withdrawals"])
    fixed_len = FIXED_LEN[version]
    out = payload["parent_hash"] + payload["fee_recipient"] + payload["state_root"]
    out += payload["receipts_root"] + payload["logs_bloom"] + payload["prev_randao"]
    out += struct.pack("<QQQQ", payload["block_number"], payload["gas_limit"], payload["gas_used"], payload["timestamp"])
    out += struct.pack("<I", fixed_len)
    out += payload["base_fee_per_gas"].to_bytes(32, "little")
    out += payload["block_hash"]
    out += struct.pack("<I", fixed_len + len(extra))
    if version != "V1":
        out += struct.pack("<I", fixed_len + len(extra) + len(transactions))
    if version in ("V3", "V4"):
        out += struct.pack("<QQ", payload["blob_gas_used"], payload["excess_blob_gas"])
    if version == "V4":
        out += payload["withdrawals_root"]
    if len(out) != fixed_len:
        raise SystemExit("fixed part length mismatch")
    out += extra + transactions
    if version != "V1":
        out += withdrawals
    return out


def zero_subtree(depth):
    node = ZERO
    for _ in range(depth):
        node = sha(node + node)
    return node


def subtree(chunks, depth):
    if not chunks:
        return zero_subtree(depth)
    if depth == 0:
        return chunks[0]
    half = 1 << (depth - 1)
    return sha(subtree(chunks[:half], depth - 1) + subtree(chunks[half:], depth - 1))


def merkleize(chunks, limit):
    depth = 0
    while (1 << depth) < limit:
        depth += 1
    return subtree(chunks, depth)


def mix(root, length):
    return sha(root + struct.pack("<Q", length) + bytes(24))


def pack(data):
    padded = data + bytes(-len(data) % 32)
    return [padded[i : i + 32] for i in range(0, len(padded), 32)]


def uint_chunk(value):
    return value.to_bytes(32, "little")


def transactions_tree_root(transactions):
    roots = [mix(merkleize(pack(tx), 1 << 25), len(tx)) for tx in transactions]
    return mix(merkleize(roots, 1 << 20), len(roots))


def withdrawals_tree_root(withdrawals):
    roots = [
        merkleize(
            [
                uint_chunk(w["index"]),
                uint_chunk(w["validator_index"]),
                w["address"] + bytes(12),
                uint_chunk(w["amount"]),
            ],
            4,
        )
        for w in withdrawals
    ]
    return mix(merkleize(roots, 16), len(roots))


def payload_tree_root(version, payload, transactions_root=None, withdrawals_root=None):
    if transactions_root is None:
        transactions_root = transactions_tree_root(payload["transactions"])
    if withdrawals_root is None:
        withdrawals_root = withdrawals_tree_root(payload["withdrawals"])
    fields = [
        payload["parent_hash"],
        payload["fee_recipient"] + bytes(12),
        payload["state_root"],
        payload["receipts_root"],
        merkleize(pack(payload["logs_bloom"]), 8),
        payload["prev_randao"],
        uint_chunk(payload["block_number"]),
        uint_chunk(payload["gas_limit"]),
        uint_chunk(payload["gas_used"]),
        uint_chunk(payload["timestamp"]),
        mix(merkleize(pack(payload["extra_data"]), 1), len(payload["extra_data"])),
        uint_chunk(payload["base_fee_per_gas"]),
        payload["block_hash"],
        transactions_root,
    ]
    if version != "V1":
        fields.append(withdrawals_root)
    if version in ("V3", "V4"):
        fields.append(uint_chunk(payload["blob_gas_used"]))
        fields.append(uint_chunk(payload["excess_blob_gas"]))
    if version == "V4":
        fields.append(payload["withdrawals_root"])
    return merkleize(fields, len(fields))


def load_base_block(number):
    block = call(BASE_RPC, "eth_getBlockByNumber", [hex(number), True])
    raw = None
    if os.path.exists(FIXTURE):
        with open(FIXTURE) as lines:
            for line in lines:
                if line.startswith('{"number":%d,' % number):
                    record = json.loads(line)
                    if record["block"]["hash"] != block["hash"]:
                        raise SystemExit("fixture and node disagree on block hash")
                    raw = record["raw_transactions"]
                    break
    if raw is None:
        raw = [call(BASE_RPC, "eth_getRawTransactionByHash", [t["hash"]]) for t in block["transactions"]]
    return block, raw


def sign(digest):
    signature = unhex(cast("wallet", "sign", "--no-hash", "--private-key", TEST_KEY, "0x" + digest.hex()))
    if len(signature) != 65 or signature[64] not in (27, 28):
        raise SystemExit("unexpected cast signature shape")
    return signature


def signing_hash(chain_id, signed_bytes):
    return keccak256(bytes(32) + chain_id.to_bytes(32, "big") + keccak256(signed_bytes))


def text(data):
    return '"' + data.hex() + '"'


def long_text(data):
    return 'b"' + data.hex() + '"'


def option(data):
    return "None" if data is None else "Some(" + text(data) + ")"


def l1_case():
    slot = L1_CHECKPOINT_SLOT
    root = beacon(f"/eth/v1/beacon/blocks/{slot}/root")["data"]["root"]
    header = beacon(f"/eth/v1/beacon/light_client/bootstrap/{root}")["data"]["header"]
    source = beacon(f"/eth/v2/beacon/blocks/{slot}")["data"]["message"]["body"]["execution_payload"]
    payload = {
        "parent_hash": unhex(source["parent_hash"]),
        "fee_recipient": unhex(source["fee_recipient"]),
        "state_root": unhex(source["state_root"]),
        "receipts_root": unhex(source["receipts_root"]),
        "logs_bloom": unhex(source["logs_bloom"]),
        "prev_randao": unhex(source["prev_randao"]),
        "block_number": int(source["block_number"]),
        "gas_limit": int(source["gas_limit"]),
        "gas_used": int(source["gas_used"]),
        "timestamp": int(source["timestamp"]),
        "extra_data": unhex(source["extra_data"]),
        "base_fee_per_gas": int(source["base_fee_per_gas"]),
        "block_hash": unhex(source["block_hash"]),
        "transactions": [unhex(tx) for tx in source["transactions"]],
        "withdrawals": [
            {
                "index": int(w["index"]),
                "validator_index": int(w["validator_index"]),
                "address": unhex(w["address"]),
                "amount": int(w["amount"]),
            }
            for w in source["withdrawals"]
        ],
        "blob_gas_used": int(source["blob_gas_used"]),
        "excess_blob_gas": int(source["excess_blob_gas"]),
    }
    execution = header["execution"]
    if unhex(execution["block_hash"]) != payload["block_hash"]:
        raise SystemExit("light client header is for a different block")
    header_root = payload_tree_root(
        "V3", payload, unhex(execution["transactions_root"]), unhex(execution["withdrawals_root"])
    )
    node = header_root
    index = 25
    for sibling in header["execution_branch"]:
        sibling = unhex(sibling)
        node = sha(sibling + node) if index & 1 else sha(node + sibling)
        index >>= 1
    if index != 1 or node != unhex(header["beacon"]["body_root"]):
        raise SystemExit("execution header does not prove into the beacon body root")
    full_root = payload_tree_root("V3", payload)
    if full_root != header_root:
        raise SystemExit("full payload root disagrees with the proven header root")
    block = call(L1_RPC, "eth_getBlockByHash", [source["block_hash"], False])
    return {
        "ssz": encode_payload("V3", payload),
        "root": full_root,
        "transactions_trie_root": unhex(block["transactionsRoot"]),
        "withdrawals_trie_root": unhex(block["withdrawalsRoot"]),
        "withdrawal_count": len(payload["withdrawals"]),
        "first_withdrawal": payload["withdrawals"][0],
    }


def reference_envelopes():
    source = open(REFERENCE_ENVELOPE_SOURCE).read()
    out = []
    for version in ["v1", "v2", "v3", "v4"]:
        body = source[source.index(f"fn test_roundtrip_encode_envelope_{version}()") :]
        data = unhex(re.search(r'hex::decode\("(0x[0-9a-f]+)"\)', body).group(1))
        timestamp = int(re.search(r"assert_eq!\((\d+), payload_envelop.payload.timestamp\(\)\)", body).group(1))
        plain = snappy_decode(data)
        signature = plain[:65]
        signers = []
        for chain_id in CANDIDATE_CHAIN_IDS:
            digest = signing_hash(chain_id, plain[65:])
            signer = recover_address(
                digest, int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big"), signature[64]
            )
            signers.append((chain_id, signer))
        out.append((version.upper(), data, timestamp, signers))
    body = source[source.index("fn test_signature_message()") :]
    found = re.search(
        r'let inner = b256!\("([0-9a-f]{64})"\);.*?let chain_id = (\d+);\s*let expected = b256!\("([0-9a-f]{64})"\);',
        body,
        re.S,
    )
    message = (unhex(found.group(1)), int(found.group(2)), unhex(found.group(3)))
    return out, message


def main():
    signer = unhex(cast("wallet", "address", "--private-key", TEST_KEY))
    lines = []
    lines.append("pub struct BlockCase {")
    lines.append("    pub version: u8,")
    lines.append("    pub number: u64,")
    lines.append("    pub ssz: &'static [u8],")
    lines.append("    pub block_hash: &'static str,")
    lines.append("    pub parent_beacon_block_root: Option<&'static str>,")
    lines.append("    pub transactions_root: &'static str,")
    lines.append("    pub withdrawals_root: Option<&'static str>,")
    lines.append("    pub requests_hash: Option<&'static str>,")
    lines.append("    pub transaction_count: usize,")
    lines.append("    pub last_transaction_hash: &'static str,")
    lines.append("    pub hash_tree_root: &'static str,")
    lines.append("}")
    lines.append("")
    lines.append("pub struct GossipCase {")
    lines.append("    pub version: u8,")
    lines.append("    pub compressed: &'static [u8],")
    lines.append("    pub block_hash: &'static str,")
    lines.append("    pub signing_hash: &'static str,")
    lines.append("    pub recovery_byte: u8,")
    lines.append("}")
    lines.append("")
    lines.append("pub struct ReferenceEnvelope {")
    lines.append("    pub version: u8,")
    lines.append("    pub compressed: &'static [u8],")
    lines.append("    pub timestamp: u64,")
    lines.append("    pub signers: &'static [(u64, &'static str)],")
    lines.append("}")
    lines.append("")
    lines.append("pub struct MutantCase {")
    lines.append("    pub version: u8,")
    lines.append("    pub ssz: &'static [u8],")
    lines.append("    pub verdict: &'static str,")
    lines.append("}")
    lines.append("")
    lines.append(f"pub const CHAIN_ID: u64 = {CHAIN_ID};")
    lines.append(f"pub const TEST_SIGNER: &str = {text(signer)};")
    lines.append(f"pub const EMPTY_OMMERS_HASH: &str = {text(keccak256(bytes([0xc0])))};")
    lines.append(f"pub const EMPTY_TRIE_ROOT: &str = {text(keccak256(bytes([0x80])))};")
    lines.append(f"pub const EMPTY_REQUESTS_HASH: &str = {text(sha(b''))};")
    lines.append("")
    payloads = {}
    lines.append("pub const BLOCKS: &[BlockCase] = &[")
    for version, number in BASE_BLOCKS:
        block, raw = load_base_block(number)
        payload = payload_of_block(version, block, raw)
        payloads[number] = (version, block, payload)
        beacon_root = block.get("parentBeaconBlockRoot")
        withdrawals_root = block.get("withdrawalsRoot")
        requests_hash = block.get("requestsHash")
        lines.append("    BlockCase {")
        lines.append(f"        version: {version[1]},")
        lines.append(f"        number: {number},")
        lines.append(f"        ssz: {long_text(encode_payload(version, payload))},")
        lines.append(f"        block_hash: {text(unhex(block['hash']))},")
        lines.append(f"        parent_beacon_block_root: {option(unhex(beacon_root) if beacon_root else None)},")
        lines.append(f"        transactions_root: {text(unhex(block['transactionsRoot']))},")
        lines.append(f"        withdrawals_root: {option(unhex(withdrawals_root) if withdrawals_root else None)},")
        lines.append(f"        requests_hash: {option(unhex(requests_hash) if requests_hash else None)},")
        lines.append(f"        transaction_count: {len(raw)},")
        lines.append(f"        last_transaction_hash: {text(unhex(block['transactions'][-1]['hash']))},")
        lines.append(f"        hash_tree_root: {text(payload_tree_root(version, payload))},")
        lines.append("    },")
    lines.append("];")
    lines.append("")
    lines.append("pub const GOSSIP: &[GossipCase] = &[")
    for position, number in enumerate(GOSSIP_BLOCKS):
        version, block, payload = payloads[number]
        signed = encode_payload(version, payload)
        if version in ("V3", "V4"):
            signed = unhex(block["parentBeaconBlockRoot"]) + signed
        digest = signing_hash(CHAIN_ID, signed)
        signature = bytearray(sign(digest))
        if position % 2 == 0:
            signature[64] -= 27
        lines.append("    GossipCase {")
        lines.append(f"        version: {version[1]},")
        lines.append(f"        compressed: {long_text(snappy_literals(bytes(signature) + signed))},")
        lines.append(f"        block_hash: {text(unhex(block['hash']))},")
        lines.append(f"        signing_hash: {text(digest)},")
        lines.append(f"        recovery_byte: {signature[64]},")
        lines.append("    },")
    lines.append("];")
    lines.append("")
    envelopes, message = reference_envelopes()
    lines.append("pub const REFERENCE_ENVELOPES: &[ReferenceEnvelope] = &[")
    for version, data, timestamp, signers in envelopes:
        pairs = ", ".join(f"({chain_id}, {text(address)})" for chain_id, address in signers)
        lines.append("    ReferenceEnvelope {")
        lines.append(f"        version: {version[1]},")
        lines.append(f"        compressed: {long_text(data)},")
        lines.append(f"        timestamp: {timestamp},")
        lines.append(f"        signers: &[{pairs}],")
        lines.append("    },")
    lines.append("];")
    lines.append("")
    lines.append(
        f"pub const REFERENCE_SIGNING_HASH: (&str, u64, &str) = ({text(message[0])}, {message[1]}, {text(message[2])});"
    )
    lines.append("")
    lines.append(f"pub const OVERSIZED_SNAPPY: &str = {text(varint(10 * (1 << 20) + 1) + bytes([0]))};")
    lines.append(f"pub const LARGEST_DECLARED_SNAPPY: &str = {text(varint(10 * (1 << 20)) + bytes([0]))};")
    lines.append("")

    def mutant(version, number, verdict, change):
        source_version, _, payload = payloads[number]
        changed = dict(payload)
        change(changed)
        lines.append("    MutantCase {")
        lines.append(f"        version: {version[1]},")
        lines.append(f"        ssz: {long_text(encode_payload(source_version, changed))},")
        lines.append(f'        verdict: "{verdict}",')
        lines.append("    },")

    withdrawal = {"index": 1, "validator_index": 2, "address": bytes(range(20)), "amount": 3}
    lines.append("pub const MUTANTS: &[MutantCase] = &[")
    mutant("V2", 9101527, "BlockHashMismatch", lambda p: p.update(gas_used=p["gas_used"] + 1))
    mutant("V2", 9101527, "BlockHashMismatch", lambda p: p.update(transactions=p["transactions"][::-1]))
    mutant("V2", 9101527, "BlockHashMismatch", lambda p: p.update(extra_data=p["extra_data"] + b"\x00"))
    mutant("V2", 9101527, "ExtraDataTooLong", lambda p: p.update(extra_data=bytes(33)))
    mutant("V2", 9101527, "BlockHashMismatch", lambda p: p.update(extra_data=bytes(32)))
    mutant("V2", 9101527, "BaseFeeOverflow", lambda p: p.update(base_fee_per_gas=1 << 64))
    mutant("V2", 9101527, "BlockHashMismatch", lambda p: p.update(base_fee_per_gas=(1 << 64) - 1))
    mutant("V2", 9101527, "Ssz(TooManyItems)", lambda p: p.update(withdrawals=[withdrawal]))
    mutant("V1", 9101527, "Ssz(OffsetSkipsBytes)", lambda p: None)
    mutant("V3", 9101527, "Ssz(OffsetIntoFixedPart)", lambda p: None)
    mutant("V2", 1000, "Ssz(OffsetIntoFixedPart)", lambda p: None)
    mutant("V3", 11792527, "NonZeroExcessBlobGas", lambda p: p.update(excess_blob_gas=1))
    mutant("V3", 11792527, "NonZeroBlobGasUsed", lambda p: p.update(blob_gas_used=1))
    mutant(
        "V3",
        11792527,
        "BlobTransaction",
        lambda p: p.update(transactions=p["transactions"] + [b"\x03" + p["transactions"][-1][1:]]),
    )
    mutant("V3", 11792527, "BlockHashMismatch", lambda p: p.update(transactions=p["transactions"] + [b""]))
    mutant("V4", 11792527, "Ssz(OffsetIntoFixedPart)", lambda p: None)
    mutant("V3", 30008527, "Ssz(OffsetSkipsBytes)", lambda p: None)
    mutant("V4", 30008527, "BlockHashMismatch", lambda p: p.update(withdrawals_root=bytes(32)))
    mutant("V4", 30008527, "BlockHashMismatch", lambda p: p.update(prev_randao=bytes(32)))
    lines.append("];")
    lines.append("")
    l1 = l1_case()
    first = l1["first_withdrawal"]
    lines.append(f"pub const L1_PAYLOAD_SSZ: &str = {text(l1['ssz'])};")
    lines.append(f"pub const L1_PAYLOAD_HASH_TREE_ROOT: &str = {text(l1['root'])};")
    lines.append(f"pub const L1_TRANSACTIONS_TRIE_ROOT: &str = {text(l1['transactions_trie_root'])};")
    lines.append(f"pub const L1_WITHDRAWALS_TRIE_ROOT: &str = {text(l1['withdrawals_trie_root'])};")
    lines.append(f"pub const L1_WITHDRAWAL_COUNT: usize = {l1['withdrawal_count']};")
    lines.append(
        "pub const L1_FIRST_WITHDRAWAL: (u64, u64, &str, u64) = "
        f"({first['index']}, {first['validator_index']}, {text(first['address'])}, {first['amount']});"
    )
    with open(OUTPUT, "w") as out:
        out.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
