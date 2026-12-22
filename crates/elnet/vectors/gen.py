import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
FIXTURE = os.environ.get("SW_FIXTURE", os.path.join(REPO, "fixtures", "large", "b71990000.jsonl"))
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")
RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
FIRST = 71990001
LAST = 71990012


def call(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as response:
        out = json.load(response)
    if "error" in out:
        raise SystemExit(method + " failed: " + json.dumps(out["error"]))
    return out["result"]


def capture(number):
    block = call("eth_getBlockByNumber", [hex(number), True])
    return {
        "number": number,
        "block": block,
        "raw_transactions": [call("eth_getRawTransactionByHash", [t["hash"]]) for t in block["transactions"]],
        "receipts": call("eth_getBlockReceipts", [hex(number)]),
    }


def load():
    records = {}
    if os.path.exists(FIXTURE):
        for line in open(FIXTURE):
            record = json.loads(line)
            records[record["number"]] = record
    out = []
    for number in range(FIRST, LAST + 1):
        out.append(records[number] if number in records else capture(number))
    return out


def unhex(text):
    return bytes.fromhex(text[2:])


def quantity(text):
    value = int(text, 16)
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def length_prefix(length, short, long):
    if length < 56:
        return bytes([short + length])
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([long + len(size)]) + size


def rlp_bytes(data):
    if len(data) == 1 and data[0] < 0x80:
        return data
    return length_prefix(len(data), 0x80, 0xB7) + data


def rlp_list(items):
    payload = b"".join(items)
    return length_prefix(len(payload), 0xC0, 0xF7) + payload


def header_rlp(block):
    fields = [
        rlp_bytes(unhex(block["parentHash"])),
        rlp_bytes(unhex(block["sha3Uncles"])),
        rlp_bytes(unhex(block["miner"])),
        rlp_bytes(unhex(block["stateRoot"])),
        rlp_bytes(unhex(block["transactionsRoot"])),
        rlp_bytes(unhex(block["receiptsRoot"])),
        rlp_bytes(unhex(block["logsBloom"])),
        rlp_bytes(quantity(block["difficulty"])),
        rlp_bytes(quantity(block["number"])),
        rlp_bytes(quantity(block["gasLimit"])),
        rlp_bytes(quantity(block["gasUsed"])),
        rlp_bytes(quantity(block["timestamp"])),
        rlp_bytes(unhex(block["extraData"])),
        rlp_bytes(unhex(block["mixHash"])),
        rlp_bytes(unhex(block["nonce"])),
    ]
    optional = [
        ("baseFeePerGas", quantity),
        ("withdrawalsRoot", unhex),
        ("blobGasUsed", quantity),
        ("excessBlobGas", quantity),
        ("parentBeaconBlockRoot", unhex),
        ("requestsHash", unhex),
    ]
    for name, convert in optional:
        if block.get(name) is None:
            break
        fields.append(rlp_bytes(convert(block[name])))
    return rlp_list(fields)


def body_rlp(record):
    transactions = []
    for raw in record["raw_transactions"]:
        data = unhex(raw)
        transactions.append(data if data[0] >= 0xC0 else rlp_bytes(data))
    parts = [rlp_list(transactions), rlp_list([])]
    if record["block"].get("withdrawals") is not None:
        if len(record["block"]["withdrawals"]) != 0:
            raise SystemExit("unexpected withdrawals")
        parts.append(rlp_list([]))
    return rlp_list(parts)


def receipt69(receipt):
    logs = []
    for log in receipt["logs"]:
        topics = rlp_list([rlp_bytes(unhex(topic)) for topic in log["topics"]])
        logs.append(rlp_list([rlp_bytes(unhex(log["address"])), topics, rlp_bytes(unhex(log["data"]))]))
    fields = [
        rlp_bytes(quantity(receipt["type"])),
        rlp_bytes(quantity(receipt["status"])),
        rlp_bytes(quantity(receipt["cumulativeGasUsed"])),
        rlp_list(logs),
    ]
    if receipt["type"] == "0x7e":
        if receipt.get("depositNonce") is not None:
            fields.append(rlp_bytes(quantity(receipt["depositNonce"])))
        if receipt.get("depositReceiptVersion") is not None:
            fields.append(rlp_bytes(quantity(receipt["depositReceiptVersion"])))
    return rlp_list(fields)


def main():
    lines = [
        "pub struct BlockVector {",
        "    pub number: u64,",
        "    pub hash: &'static str,",
        "    pub header: &'static [u8],",
        "    pub body: &'static [u8],",
        "    pub receipts: &'static [u8],",
        "}",
        "",
        "pub const BLOCKS: &[BlockVector] = &[",
    ]
    for record in load():
        block = record["block"]
        if len(record["raw_transactions"]) != len(record["receipts"]):
            raise SystemExit("receipt count mismatch")
        receipts = rlp_list([receipt69(receipt) for receipt in record["receipts"]])
        lines.append("    BlockVector {")
        lines.append("        number: %d," % int(block["number"], 16))
        lines.append('        hash: "%s",' % block["hash"][2:])
        lines.append('        header: b"%s",' % header_rlp(block).hex())
        lines.append('        body: b"%s",' % body_rlp(record).hex())
        lines.append('        receipts: b"%s",' % receipts.hex())
        lines.append("    },")
    lines.append("];")
    open(OUTPUT, "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
