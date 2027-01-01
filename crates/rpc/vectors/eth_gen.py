import json
import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
CAPTURE = os.path.join(REPO, "fixtures", "large", "basebench")
OUTPUT = os.path.join(HERE, "..", "src", "tests", "eth_vectors.rs")
CAST = os.path.expanduser("~/.foundry/bin/cast")
MASK = (1 << 64) - 1
SOURCE = (
    "base-reth-node JSON-RPC responses captured through a logging proxy during a base/base-bench transfer-only run "
    "(fixtures/large/basebench/{http,auth}.jsonl): eth_getBlockByNumber, eth_getTransactionReceipt, engine_getPayloadV4"
)
FULL_BLOCKS = ["0x3"]
HASH_BLOCKS = ["latest"]
TRANSACTION_BLOCK = "0x5"
TRANSACTION_INDICES = [0, 1, 2, 1000]
CREATES = [("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0", 0), ("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0", 1), ("0x705dcacf3a9f00556c6d432ff501cedec1a779c0", 300), ("0x705dcacf3a9f00556c6d432ff501cedec1a779c0", 70000)]
RECEIPT_FIELDS_FROM_L1_INFO = [
    "l1GasPrice", "l1GasUsed", "l1Fee", "l1FeeScalar", "l1BaseFeeScalar", "l1BlobBaseFee", "l1BlobBaseFeeScalar",
    "operatorFeeScalar", "operatorFeeConstant", "daFootprintGasScalar",
]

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




def exchanges(name):
    with open(os.path.join(CAPTURE, name)) as handle:
        for line in handle:
            record = json.loads(line)
            calls = json.loads(record["req"])
            replies = json.loads(record["resp"])
            if not isinstance(calls, list):
                calls, replies = [calls], [replies]
            for call, reply in zip(calls, replies):
                yield call, reply


def quantity(text):
    value = int(text, 16)
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def unhex(text):
    return bytes.fromhex(text[2:])


HEADER_FIELDS = [
    ("parentHash", unhex), ("sha3Uncles", unhex), ("miner", unhex), ("stateRoot", unhex),
    ("transactionsRoot", unhex), ("receiptsRoot", unhex), ("logsBloom", unhex), ("difficulty", quantity),
    ("number", quantity), ("gasLimit", quantity), ("gasUsed", quantity), ("timestamp", quantity),
    ("extraData", unhex), ("mixHash", unhex), ("nonce", unhex), ("baseFeePerGas", quantity),
    ("withdrawalsRoot", unhex), ("blobGasUsed", quantity), ("excessBlobGas", quantity),
    ("parentBeaconBlockRoot", unhex), ("requestsHash", unhex),
]


def header_rlp(block):
    items = []
    for name, convert in HEADER_FIELDS:
        if name in block:
            items.append(convert(block[name]))
    encoded = rlp(items)
    if keccak256(encoded) != unhex(block["hash"]):
        raise SystemExit("header rlp does not hash to " + block["hash"])
    return encoded


def compact(value):
    return json.dumps(value, separators=(",", ":"))


def literal(text):
    return "r#\"" + text + "\"#"


def main():
    if os.path.exists(CAST):
        check_keccak_against_cast()
    raw_by_hash = {}
    for call, reply in exchanges("auth.jsonl"):
        if call["method"] == "engine_getPayloadV4" and reply.get("result"):
            for raw in reply["result"]["executionPayload"]["transactions"]:
                raw_by_hash["0x" + keccak256(unhex(raw)).hex()] = raw
    blocks = {}
    receipts = {}
    for call, reply in exchanges("http.jsonl"):
        if call["method"] == "eth_getBlockByNumber" and reply.get("result"):
            blocks[(call["params"][0], call["params"][1])] = reply["result"]
        if call["method"] == "eth_getTransactionReceipt" and reply.get("result"):
            receipts.setdefault(reply["result"]["type"], reply["result"])
    lines = ["pub const SOURCE: &str = " + json.dumps(SOURCE) + ";", ""]
    lines.append("pub const OP_RECEIPT_FIELDS: &[&str] = &[" + ", ".join(json.dumps(name) for name in RECEIPT_FIELDS_FROM_L1_INFO) + "];")
    lines.append("")
    lines.append("pub const BLOCKS: &[(&str, bool, &str, &[&str], &[&str], &[(u64, u64)])] = &[")
    for tag, full in [(tag, True) for tag in FULL_BLOCKS] + [(tag, False) for tag in HASH_BLOCKS]:
        block = blocks[(tag, full)]
        txs = block["transactions"] if full else []
        raws = [raw_by_hash[tx["hash"]] for tx in txs]
        senders = [tx["from"] for tx in txs]
        deposits = [(int(tx.get("nonce", "0x0"), 16), int(tx.get("depositReceiptVersion", "0x0"), 16)) for tx in txs]
        lines.append("    (")
        lines.append("        " + json.dumps(header_rlp(block).hex()) + ",")
        lines.append("        " + ("true" if full else "false") + ",")
        lines.append("        " + literal(compact(block)) + ",")
        lines.append("        &[" + ", ".join(json.dumps(raw) for raw in raws) + "],")
        lines.append("        &[" + ", ".join(json.dumps(sender) for sender in senders) + "],")
        lines.append("        &[" + ", ".join("(%d, %d)" % pair for pair in deposits) + "],")
        lines.append("    ),")
    lines.append("];")
    lines.append("")
    block = blocks[(TRANSACTION_BLOCK, True)]
    lines.append("pub const TRANSACTION_BLOCK: (&str, &str, u64, u64) = (" + ", ".join([
        json.dumps(block["hash"]), json.dumps(block["number"]), str(int(block["timestamp"], 16)), str(int(block["baseFeePerGas"], 16))]) + ");")
    lines.append("")
    lines.append("pub const TRANSACTIONS: &[(u64, &str, &str, (u64, u64), &str)] = &[")
    for index in TRANSACTION_INDICES:
        tx = block["transactions"][index]
        facts = (int(tx["nonce"], 16), int(tx.get("depositReceiptVersion", "0x0"), 16)) if tx["type"] == "0x7e" else (0, 0)
        lines.append("    (%d, %s, %s, (%d, %d), %s)," % (index, json.dumps(raw_by_hash[tx["hash"]]), json.dumps(tx["from"]), facts[0], facts[1], literal(compact(tx))))
    lines.append("];")
    lines.append("")
    lines.append("pub const RECEIPTS: &[(&str, u64, &str)] = &[")
    for kind in sorted(receipts):
        receipt = receipts[kind]
        base_fee = None
        for (tag, full), candidate in blocks.items():
            if candidate["hash"] == receipt["blockHash"]:
                base_fee = int(candidate["baseFeePerGas"], 16)
        if base_fee is None:
            for call, reply in exchanges("auth.jsonl"):
                if call["method"] == "engine_getPayloadV4" and reply.get("result"):
                    payload = reply["result"]["executionPayload"]
                    if payload["blockHash"] == receipt["blockHash"]:
                        base_fee = int(payload["baseFeePerGas"], 16)
        lines.append("    (%s, %d, %s)," % (json.dumps(raw_by_hash[receipt["transactionHash"]]), base_fee, literal(compact(receipt))))
    lines.append("];")
    lines.append("")
    lines.append("pub const CREATES: &[(&str, u64, &str)] = &[")
    for sender, nonce in CREATES:
        result = subprocess.run([CAST, "compute-address", "--nonce", str(nonce), sender], check=True, capture_output=True, text=True)
        address = result.stdout.strip().split()[-1].lower()
        lines.append("    (%s, %d, %s)," % (json.dumps(sender), nonce, json.dumps(address)))
    lines.append("];")
    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
