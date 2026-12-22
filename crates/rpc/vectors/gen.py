import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")
BASE_RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
BASE_REPO = os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base"))
BASE_SERVER_SOURCE = os.path.join(BASE_REPO, "crates/execution/rpc/src/engine.rs")
BLOCK = 11792527
NOW = 1797638400
CHAIN_ID = 8453
BLOCK_NUMBER = 71990000
CLIENT_NAME = "sidewinder/test"
IMPLEMENTED = {
    "engine_forkchoiceUpdatedV3", "engine_getClientVersionV1", "engine_getPayloadV3", "engine_getPayloadV4",
    "engine_getPayloadV5", "engine_newPayloadV3", "engine_newPayloadV4",
}
PUBLIC = 0
ENGINE = 1


def stream(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"sidewinder/rpc/vectors/" + label + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


SECRET = stream(b"secret", 32)


def call(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(BASE_RPC, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as response:
        out = json.load(response)
    if "error" in out:
        raise SystemExit(method + " failed: " + json.dumps(out["error"]))
    return out["result"]


def keccak256(data):
    return bytes.fromhex(call("web3_sha3", ["0x" + data.hex()])[2:])


def unhex(text):
    return bytes.fromhex(text[2:])


def compact(value):
    return json.dumps(value, separators=(",", ":"))


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def token(secret, iat):
    signing_input = b64(b'{"typ":"JWT","alg":"HS256"}') + b"." + b64(compact({"iat": iat}).encode())
    return (signing_input + b"." + b64(hmac.new(secret, signing_input, hashlib.sha256).digest())).decode()


class CaptureSocket:
    def __init__(self):
        self.sent = b""

    def sendall(self, data):
        self.sent += bytes(data)


def wire(method, body, headers):
    connection = http.client.HTTPConnection("unused.invalid")
    connection.sock = CaptureSocket()
    connection.putrequest(method, "/", skip_host=True, skip_accept_encoding=True)
    connection.putheader("Host", "127.0.0.1:8551")
    for name, value in headers:
        connection.putheader(name, value)
    if method == "POST":
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", str(len(body)))
    connection.endheaders(body if body else None)
    return connection.sock.sent


def reference_payload_id(parent, attributes, version):
    hasher = hashlib.sha256()
    hasher.update(parent)
    hasher.update(int(attributes["timestamp"], 16).to_bytes(8, "big"))
    hasher.update(unhex(attributes["prevRandao"]))
    hasher.update(unhex(attributes["suggestedFeeRecipient"]))
    assert attributes["withdrawals"] == []
    hasher.update(b"\xc0")
    hasher.update(unhex(attributes["parentBeaconBlockRoot"]))
    no_tx_pool = bool(attributes.get("noTxPool"))
    transactions = attributes.get("transactions")
    if no_tx_pool or transactions:
        hasher.update(bytes([1 if no_tx_pool else 0]))
        hasher.update(len(transactions or []).to_bytes(8, "big"))
        for transaction in transactions or []:
            hasher.update(keccak256(unhex(transaction)))
    hasher.update(int(attributes["gasLimit"], 16).to_bytes(8, "big"))
    hasher.update(unhex(attributes["eip1559Params"]))
    hasher.update(attributes["minBaseFee"].to_bytes(8, "big"))
    return bytes([version]) + hasher.digest()[1:8]


def rust_bytes(data):
    out = ['b"']
    for byte in data:
        if byte == 0x22 or byte == 0x5C:
            out.append("\\" + chr(byte))
        elif 0x20 <= byte < 0x7F:
            out.append(chr(byte))
        else:
            out.append("\\x%02x" % byte)
    out.append('"')
    return "".join(out)


def rust_array(data):
    return "[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def result(identifier, value):
    return compact({"jsonrpc": "2.0", "id": identifier, "result": value})


def error(identifier, code, message):
    return compact({"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}})


def request(identifier, method, params):
    return {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params}


def main():
    block = call("eth_getBlockByNumber", [hex(BLOCK), False])
    raw = [call("eth_getRawTransactionByHash", [h]) for h in block["transactions"]]
    payload = {
        "parentHash": block["parentHash"], "feeRecipient": block["miner"], "stateRoot": block["stateRoot"],
        "receiptsRoot": block["receiptsRoot"], "logsBloom": block["logsBloom"], "prevRandao": block["mixHash"],
        "blockNumber": block["number"], "gasLimit": block["gasLimit"], "gasUsed": block["gasUsed"],
        "timestamp": block["timestamp"], "extraData": block["extraData"], "baseFeePerGas": block["baseFeePerGas"],
        "blockHash": block["hash"], "transactions": raw, "withdrawals": [], "blobGasUsed": block["blobGasUsed"],
        "excessBlobGas": block["excessBlobGas"],
    }
    root = block["parentBeaconBlockRoot"]
    payload_id = "0x" + unhex(block["hash"])[:8].hex()
    tampered = dict(payload)
    tampered["stateRoot"] = "0x" + stream(b"tampered", 32).hex()
    envelope = {
        "executionPayload": payload, "blockValue": "0x0", "blobsBundle": {"commitments": [], "proofs": [], "blobs": []},
        "shouldOverrideBuilder": False, "parentBeaconBlockRoot": root,
    }
    head = block["hash"]
    state = {"headBlockHash": head, "safeBlockHash": block["parentHash"], "finalizedBlockHash": block["parentHash"]}
    attributes = {
        "timestamp": hex(int(block["timestamp"], 16) + 2), "prevRandao": "0x" + stream(b"randao", 32).hex(),
        "suggestedFeeRecipient": "0x4200000000000000000000000000000000000011", "withdrawals": [],
        "parentBeaconBlockRoot": "0x" + stream(b"beacon", 32).hex(), "transactions": [raw[0]], "noTxPool": True,
        "gasLimit": block["gasLimit"], "eip1559Params": "0x000000fa00000006", "minBaseFee": 5000000,
    }
    valid = {"status": "VALID", "latestValidHash": head, "validationError": None}
    capabilities_block = re.search(r"ENGINE_CAPABILITIES: &\[&str\] = &\[(.*?)\];", open(BASE_SERVER_SOURCE).read(), re.S).group(1)
    capabilities = [name for name in re.findall(r'"(engine_[A-Za-z0-9]+)"', capabilities_block) if name in IMPLEMENTED]
    assert len(capabilities) == len(IMPLEMENTED)
    good = [("Authorization", "Bearer " + token(SECRET, NOW - 5))]
    client = {"code": "BS", "name": "base-consensus", "version": "v1.0.0", "commit": "0x01020304"}
    ours = {"code": "SW", "name": "sidewinder", "version": "0.0.0", "commit": "0xdeadbeef"}
    rows = []

    def post(scope, body, status, expected, headers=None, closes=False):
        text = body if isinstance(body, bytes) else compact(body).encode()
        rows.append((scope, wire("POST", text, good if headers is None else headers), status, expected.encode(), closes))

    post(ENGINE, request(1, "eth_chainId", []), 200, result(1, hex(CHAIN_ID)))
    post(ENGINE, {"jsonrpc": "2.0", "id": "a", "method": "eth_blockNumber"}, 200, result("a", hex(BLOCK_NUMBER)))
    post(ENGINE, request(None, "web3_clientVersion", []), 200, result(None, CLIENT_NAME))
    post(ENGINE, request(2, "engine_exchangeCapabilities", [["engine_newPayloadV4", "engine_getPayloadV5"]]), 200, result(2, capabilities))
    post(ENGINE, request(3, "engine_getClientVersionV1", [client]), 200, result(3, [ours]))
    post(ENGINE, request(4, "engine_getPayloadV3", [payload_id]), 200, error(4, -38001, "Unknown payload"))
    post(ENGINE, request(5, "engine_newPayloadV3", [tampered, [], root]), 200, result(5, {"status": "INVALID", "latestValidHash": None, "validationError": "block hash mismatch"}))
    post(ENGINE, request(6, "engine_getPayloadV3", [payload_id]), 200, error(6, -38001, "Unknown payload"))
    post(ENGINE, request(7, "engine_newPayloadV3", [payload, [], root]), 200, result(7, valid))
    post(ENGINE, request(8, "engine_getPayloadV3", [payload_id]), 200, result(8, envelope))
    post(ENGINE, request(9, "engine_getPayloadV4", [payload_id]), 200, error(9, -38005, "Unsupported fork"))
    post(ENGINE, request(10, "engine_getPayloadV5", ["0x0000000000000000"]), 200, error(10, -38001, "Unknown payload"))
    post(ENGINE, request(11, "engine_forkchoiceUpdatedV3", [state, None]), 200, result(11, {"payloadStatus": valid, "payloadId": None}))
    post(ENGINE, request(12, "engine_forkchoiceUpdatedV3", [state, attributes]), 200, result(12, {"payloadStatus": valid, "payloadId": "0x" + reference_payload_id(unhex(head), attributes, 3).hex()}))
    post(ENGINE, request(13, "engine_newPayloadV3", [payload, [root], root]), 200, error(13, -32602, "Invalid params"))
    post(ENGINE, request(14, "engine_newPayloadV4", [payload, [], root, []]), 200, error(14, -32602, "Invalid params"))
    post(ENGINE, request(15, "engine_getPayloadV3", []), 200, error(15, -32602, "Invalid params"))
    post(ENGINE, {"jsonrpc": "2.0", "id": 16, "method": "engine_forkchoiceUpdatedV3"}, 200, error(16, -32602, "Invalid params"))
    post(ENGINE, request(17, "eth_chainId", [1]), 200, error(17, -32602, "Invalid params"))
    post(ENGINE, request(18, "engine_forkchoiceUpdatedV2", [state, None]), 200, error(18, -32601, "Method not found"))
    post(ENGINE, request(19, "eth_feeHistory", []), 200, error(19, -32601, "Method not found"))
    post(ENGINE, {"jsonrpc": "2.0", "method": "eth_chainId"}, 200, "")
    post(ENGINE, {"jsonrpc": "2.0", "method": "eth_unknown"}, 200, "")
    post(ENGINE, {"jsonrpc": "1.0", "id": 20, "method": "eth_chainId"}, 200, error(20, -32600, "Invalid Request"))
    post(ENGINE, {"id": [1], "jsonrpc": "2.0", "method": "eth_chainId"}, 200, error(None, -32600, "Invalid Request"))
    post(ENGINE, b'{"jsonrpc":"2.0","id":21,"method":"eth_chainId"', 200, error(None, -32700, "Parse error"))
    post(ENGINE, b"", 200, error(None, -32700, "Parse error"))
    post(ENGINE, [], 200, error(None, -32600, "Invalid Request"))
    batch = [
        request(30, "eth_chainId", []),
        {"jsonrpc": "2.0", "method": "eth_blockNumber"},
        request("x", "eth_blockNumber", []),
        request(31, "nope", []),
        7,
        request(32, "engine_getPayloadV3", [payload_id]),
    ]
    expected = "[" + ",".join([
        result(30, hex(CHAIN_ID)), result("x", hex(BLOCK_NUMBER)), error(31, -32601, "Method not found"),
        error(None, -32600, "Invalid Request"), result(32, envelope),
    ]) + "]"
    post(ENGINE, batch, 200, expected)
    post(ENGINE, [{"jsonrpc": "2.0", "method": "eth_chainId"}, {"jsonrpc": "2.0", "method": "eth_blockNumber"}], 200, "")
    post(ENGINE, request(40, "eth_chainId", []), 200, result(40, hex(CHAIN_ID)), good + [("Connection", "close")], True)
    post(PUBLIC, request(1, "eth_chainId", []), 200, result(1, hex(CHAIN_ID)), [])
    post(PUBLIC, request(2, "web3_clientVersion", []), 200, result(2, CLIENT_NAME), [])
    post(PUBLIC, request(3, "engine_getPayloadV3", [payload_id]), 200, error(3, -32601, "Method not found"), [])
    post(PUBLIC, request(4, "engine_exchangeCapabilities", [[]]), 200, error(4, -32601, "Method not found"), good)
    post(PUBLIC, [request(5, "eth_blockNumber", []), request(6, "engine_newPayloadV3", [payload, [], root])], 200, "[" + result(5, hex(BLOCK_NUMBER)) + "," + error(6, -32601, "Method not found") + "]", [])
    chain = compact(request(1, "eth_chainId", [])).encode()
    denied = [
        [],
        [("Authorization", "Bearer " + token(SECRET, NOW - 61))],
        [("Authorization", "Bearer " + token(SECRET, NOW + 61))],
        [("Authorization", "Bearer " + token(stream(b"other", 32), NOW))],
        [("Authorization", "Basic " + token(SECRET, NOW))],
        [("Authorization", token(SECRET, NOW))],
        [("Authorization", "Bearer")],
        [("X-Authorization", "Bearer " + token(SECRET, NOW))],
    ]
    for headers in denied:
        rows.append((ENGINE, wire("POST", chain, headers), 401, b"Unauthorized", False))
    for edge in [NOW - 60, NOW + 60]:
        rows.append((ENGINE, wire("POST", chain, [("authorization", "Bearer " + token(SECRET, edge))]), 200, result(1, hex(CHAIN_ID)).encode(), False))
    rows.append((ENGINE, wire("GET", b"", good), 405, b"Method Not Allowed", False))
    rows.append((PUBLIC, wire("GET", b"", []), 405, b"Method Not Allowed", False))
    rows.append((PUBLIC, wire("OPTIONS", b"", []), 405, b"Method Not Allowed", False))
    rows.append((PUBLIC, b"POST / HTTP/1.1\r\nBroken Header\r\n\r\n", 400, b"Bad Request", True))
    rows.append((PUBLIC, b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501, b"Not Implemented", True))
    rows.append((ENGINE, b"POST / HTTP/9.9\r\n\r\n", 505, b"HTTP Version Not Supported", True))
    lines = []
    lines.append("pub const NOW: u64 = %d;" % NOW)
    lines.append("pub const SECRET: [u8; 32] = %s;" % rust_array(SECRET))
    lines.append("pub const CHAIN_ID: u64 = %d;" % CHAIN_ID)
    lines.append("pub const BLOCK_NUMBER: u64 = %d;" % BLOCK_NUMBER)
    lines.append("pub const CLIENT_NAME: &[u8] = %s;" % rust_bytes(CLIENT_NAME.encode()))
    lines.append("")
    lines.append("pub const EXCHANGES: &[(u8, &[u8], u16, &[u8], bool)] = &[")
    for scope, text, status, expected, closes in rows:
        lines.append("    (%d, %s, %d, %s, %s)," % (scope, rust_bytes(text), status, rust_bytes(expected), str(closes).lower()))
    lines.append("];")
    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
