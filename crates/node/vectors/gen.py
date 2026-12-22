import json
import os
import sys
import urllib.request

RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
NUMBER = 72131931
here = os.path.dirname(os.path.abspath(__file__))


def call(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(request, timeout=30))["result"]


def rlp_bytes(data):
    if len(data) == 1 and data[0] < 0x80:
        return data
    if len(data) < 56:
        return bytes([0x80 + len(data)]) + data
    size = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(size)]) + size + data


def rlp_list(items):
    payload = b"".join(items)
    if len(payload) < 56:
        return bytes([0xC0 + len(payload)]) + payload
    size = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([0xF7 + len(size)]) + size + payload


def raw(text):
    return bytes.fromhex(text[2:])


def number(text):
    value = int(text, 16)
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def lit(data):
    return 'b"' + "".join("\\x%02x" % byte for byte in data) + '"'


def main():
    block = call("eth_getBlockByNumber", [hex(NUMBER), False])
    fields = [
        rlp_bytes(raw(block["parentHash"])),
        rlp_bytes(raw(block["sha3Uncles"])),
        rlp_bytes(raw(block["miner"])),
        rlp_bytes(raw(block["stateRoot"])),
        rlp_bytes(raw(block["transactionsRoot"])),
        rlp_bytes(raw(block["receiptsRoot"])),
        rlp_bytes(raw(block["logsBloom"])),
        rlp_bytes(number(block["difficulty"])),
        rlp_bytes(number(block["number"])),
        rlp_bytes(number(block["gasLimit"])),
        rlp_bytes(number(block["gasUsed"])),
        rlp_bytes(number(block["timestamp"])),
        rlp_bytes(raw(block["extraData"])),
        rlp_bytes(raw(block["mixHash"])),
        rlp_bytes(raw(block["nonce"])),
        rlp_bytes(number(block["baseFeePerGas"])),
    ]
    for name, convert in (("withdrawalsRoot", raw), ("blobGasUsed", number), ("excessBlobGas", number), ("parentBeaconBlockRoot", raw), ("requestsHash", raw)):
        if block.get(name) is None:
            break
        fields.append(rlp_bytes(convert(block[name])))
    header = rlp_list(fields)
    out = [
        "pub const HEADER_RAW: &[u8] = %s;" % lit(header),
        "pub const HEADER_HASH: &[u8] = %s;" % lit(raw(block["hash"])),
        "pub const HEADER_PARENT: &[u8] = %s;" % lit(raw(block["parentHash"])),
        "pub const HEADER_COINBASE: &[u8] = %s;" % lit(raw(block["miner"])),
        "pub const HEADER_STATE_ROOT: &[u8] = %s;" % lit(raw(block["stateRoot"])),
        "pub const HEADER_RECEIPTS_ROOT: &[u8] = %s;" % lit(raw(block["receiptsRoot"])),
        "pub const HEADER_BLOOM: &[u8] = %s;" % lit(raw(block["logsBloom"])),
        "pub const HEADER_PREVRANDAO: &[u8] = %s;" % lit(raw(block["mixHash"])),
        "pub const HEADER_BEACON_ROOT: &[u8] = %s;" % lit(raw(block["parentBeaconBlockRoot"])),
        "pub const HEADER_BASE_FEE: &[u8] = %s;" % lit(int(block["baseFeePerGas"], 16).to_bytes(32, "big")),
        "pub const HEADER_NUMBER: u64 = %d;" % int(block["number"], 16),
        "pub const HEADER_GAS_LIMIT: u64 = %d;" % int(block["gasLimit"], 16),
        "pub const HEADER_GAS_USED: u64 = %d;" % int(block["gasUsed"], 16),
        "pub const HEADER_TIMESTAMP: u64 = %d;" % int(block["timestamp"], 16),
        "pub const HEADER_BLOB_GAS_USED: u64 = %d;" % int(block["blobGasUsed"], 16),
    ]
    open(os.path.join(here, "..", "src", "vectors.rs"), "w").write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
