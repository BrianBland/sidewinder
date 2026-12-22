import glob
import hashlib
import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
FIXTURE = os.path.join(REPO, "fixtures", "large", "b71990000.jsonl")
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")
BASE_RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
BASE_REPO = os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base"))
CARGO_REGISTRY = os.path.expanduser(os.environ.get("CARGO_REGISTRY_SRC", "~/.cargo/registry/src"))
ALLOY_ENGINE = "alloy-rpc-types-engine-2.5.0"
BASE_TYPES = os.path.join(BASE_REPO, "crates/common/rpc-types-engine/src")
BASE_PAYLOAD_ID_TESTS = os.path.join(BASE_REPO, "crates/execution/payload/src/payload.rs")
BLOCKS = [(3, 11792527), (4, 30008527), (4, 71990000)]
PAYLOAD_KEYS = [
    "parentHash", "feeRecipient", "stateRoot", "receiptsRoot", "logsBloom", "prevRandao", "blockNumber", "gasLimit",
    "gasUsed", "timestamp", "extraData", "baseFeePerGas", "blockHash", "transactions", "withdrawals", "blobGasUsed",
    "excessBlobGas", "withdrawalsRoot",
]
ATTRIBUTE_KEYS = [
    "timestamp", "prevRandao", "suggestedFeeRecipient", "withdrawals", "parentBeaconBlockRoot", "transactions",
    "noTxPool", "gasLimit", "eip1559Params", "minBaseFee",
]
STATUS_KEYS = ["status", "latestValidHash", "validationError"]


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


def stream(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"sidewinder/engine/vectors/" + label + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def compact(value):
    return json.dumps(value, separators=(",", ":"))


def ordered(value, keys):
    assert set(value) <= set(keys), sorted(set(value) - set(keys))
    return {key: value[key] for key in keys if key in value}


def raw_literals(path):
    return re.findall(r'r#"(.*?)"#', open(path).read(), re.S)


def alloy_source(name):
    matches = sorted(glob.glob(os.path.join(CARGO_REGISTRY, "*", ALLOY_ENGINE, "src", name)))
    assert matches, "missing " + ALLOY_ENGINE
    return matches[0]


def load_block(number):
    block = None
    raw = None
    if os.path.exists(FIXTURE):
        with open(FIXTURE) as handle:
            for line in handle:
                record = json.loads(line)
                if record["number"] == number:
                    block = record["block"]
                    raw = record["raw_transactions"]
    if block is None:
        block = call("eth_getBlockByNumber", [hex(number), False])
        raw = [call("eth_getRawTransactionByHash", [h]) for h in block["transactions"]]
    return block, raw


def payload_of_block(version, block, raw):
    payload = {
        "parentHash": block["parentHash"],
        "feeRecipient": block["miner"],
        "stateRoot": block["stateRoot"],
        "receiptsRoot": block["receiptsRoot"],
        "logsBloom": block["logsBloom"],
        "prevRandao": block["mixHash"],
        "blockNumber": block["number"],
        "gasLimit": block["gasLimit"],
        "gasUsed": block["gasUsed"],
        "timestamp": block["timestamp"],
        "extraData": block["extraData"],
        "baseFeePerGas": block["baseFeePerGas"],
        "blockHash": block["hash"],
        "transactions": list(raw),
        "withdrawals": [],
        "blobGasUsed": block["blobGasUsed"],
        "excessBlobGas": block["excessBlobGas"],
    }
    if version == 4:
        payload["withdrawalsRoot"] = block["withdrawalsRoot"]
    return payload


def new_payload_params(version, payload, root):
    params = [payload, [], root]
    if version == 4:
        params.append([])
    return params


def rlp_bytes(data):
    if len(data) == 1 and data[0] < 0x80:
        return data
    return rlp_header(0x80, len(data)) + data


def rlp_header(base, length):
    if length < 56:
        return bytes([base + length])
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size


def rlp_int(value):
    return rlp_bytes(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def rlp_list(items):
    body = b"".join(items)
    return rlp_header(0xC0, len(body)) + body


def reference_payload_id(parent, attributes, version):
    hasher = hashlib.sha256()
    hasher.update(parent)
    hasher.update(int(attributes["timestamp"], 16).to_bytes(8, "big"))
    hasher.update(unhex(attributes["prevRandao"]))
    hasher.update(unhex(attributes["suggestedFeeRecipient"]))
    if attributes.get("withdrawals") is not None:
        items = []
        for w in attributes["withdrawals"]:
            items.append(rlp_list([rlp_int(int(w["index"], 16)), rlp_int(int(w["validatorIndex"], 16)), rlp_bytes(unhex(w["address"])), rlp_int(int(w["amount"], 16))]))
        hasher.update(rlp_list(items))
    if attributes.get("parentBeaconBlockRoot") is not None:
        hasher.update(unhex(attributes["parentBeaconBlockRoot"]))
    no_tx_pool = bool(attributes.get("noTxPool"))
    transactions = attributes.get("transactions")
    if no_tx_pool or transactions:
        hasher.update(bytes([1 if no_tx_pool else 0]))
        hasher.update(len(transactions or []).to_bytes(8, "big"))
        for transaction in transactions or []:
            hasher.update(keccak256(unhex(transaction)))
    if attributes.get("gasLimit") is not None:
        hasher.update(int(attributes["gasLimit"], 16).to_bytes(8, "big"))
    if attributes.get("eip1559Params") is not None:
        hasher.update(unhex(attributes["eip1559Params"]))
    if attributes.get("minBaseFee") is not None:
        hasher.update(attributes["minBaseFee"].to_bytes(8, "big"))
    return bytes([version]) + hasher.digest()[1:8]


def base_payload_id_cases():
    source = open(BASE_PAYLOAD_ID_TESTS).read()
    cases = []
    for name in ["test_payload_id_parity_op_geth", "test_payload_id_parity_op_geth_jovian"]:
        body = source[source.index("fn " + name + "()"):]
        body = body[: body.index("#[test]")]
        hashes = re.findall(r'b256!\("(0x[0-9a-f]{64})"\)', body)
        assert len(hashes) == 3
        minimum = re.search(r"min_base_fee: (None|Some\((\d+)\))", body)
        attributes = {
            "timestamp": hex(int(re.search(r"timestamp: (\d+)", body).group(1))),
            "prevRandao": hashes[0],
            "suggestedFeeRecipient": re.search(r'address!\("(0x[0-9a-f]{40})"\)', body).group(1),
            "withdrawals": [],
            "parentBeaconBlockRoot": hashes[1],
            "transactions": ["0x" + re.search(r'bytes!\("([0-9a-f]+)"\)', body).group(1)],
            "gasLimit": hex(int(re.search(r"gas_limit: Some\((\d+)\)", body).group(1))),
        }
        assert "no_tx_pool: None" in body and "eip_1559_params: None" in body and "Some([].into())" in body
        if minimum.group(2) is not None:
            attributes["minBaseFee"] = int(minimum.group(2))
        version = int(re.search(r"EngineApiMessageVersion::V(\d) as u8", body).group(1))
        expected = unhex(re.search(r'from_str\("(0x[0-9a-f]{16})"\)', body).group(1))
        cases.append((unhex(hashes[2]), attributes, version, expected))
    return cases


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


def rust_option(data):
    return "None" if data is None else "Some(" + rust_array(data) + ")"


def hx(label, length):
    return "0x" + stream(label, length).hex()


def attribute_shapes(deposit):
    base = {"timestamp": "0x6b250597", "prevRandao": hx(b"randao", 32), "suggestedFeeRecipient": "0x4200000000000000000000000000000000000011"}
    root = hx(b"beacon", 32)
    withdrawals = [
        {"index": "0x0", "validatorIndex": "0x7f", "address": hx(b"w0", 20), "amount": "0x80"},
        {"index": "0xffffffffffffffff", "validatorIndex": "0x100", "address": hx(b"w1", 20), "amount": "0x37"},
    ]
    many = [{"index": hex(i), "validatorIndex": hex(i * 1000), "address": hx(b"m%d" % i, 20), "amount": hex(10**9 + i)} for i in range(6)]
    extras = [
        {},
        {"withdrawals": []},
        {"withdrawals": [], "parentBeaconBlockRoot": root},
        {"withdrawals": withdrawals, "parentBeaconBlockRoot": root},
        {"withdrawals": many},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "transactions": []},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "transactions": [], "noTxPool": False},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "transactions": [], "noTxPool": True},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "noTxPool": True},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "transactions": [deposit], "noTxPool": True, "gasLimit": "0x2625a00"},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "transactions": [deposit, "0x02c0", hx(b"tx", 300)], "noTxPool": False, "gasLimit": "0x2625a00", "eip1559Params": "0x000000fa00000006"},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "transactions": [deposit, "0x"], "noTxPool": True, "gasLimit": "0xffffffffffffffff", "eip1559Params": "0x0000000000000000", "minBaseFee": 0},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "transactions": [deposit], "noTxPool": True, "gasLimit": "0x2625a00", "eip1559Params": "0x000000fa00000006", "minBaseFee": 5000000},
        {"withdrawals": [], "parentBeaconBlockRoot": root, "transactions": [deposit], "gasLimit": "0x0", "minBaseFee": 18446744073709551615},
        {"gasLimit": "0x1"},
        {"eip1559Params": "0x0102030405060708"},
        {"minBaseFee": 1},
    ]
    return [ordered({**base, **extra}, ATTRIBUTE_KEYS) for extra in extras]


def main():
    lines = []

    envelopes = []
    for name, version in [("payload/v3.rs", 3), ("payload/v4.rs", 4), ("payload/v5.rs", 5)]:
        for literal in raw_literals(os.path.join(BASE_TYPES, name)):
            if literal.startswith('{"executionPayload"'):
                value = json.loads(literal)
                assert compact(value) == literal
                envelopes.append((version, literal, len(value["executionPayload"]["withdrawals"]) == 0))
    assert sorted(set(v for v, _, _ in envelopes)) == [3, 4, 5]
    lines.append("pub const BASE_ENVELOPES: &[(u8, &[u8])] = &[")
    for version, literal, empty in envelopes:
        assert empty
        lines.append("    (%d, %s)," % (version, rust_bytes(literal.encode())))
    lines.append("];")
    lines.append("")

    alloy_literals = raw_literals(alloy_source("payload.rs"))
    payloads = []
    for literal in alloy_literals:
        if not literal.startswith('{"parentHash"'):
            continue
        value = json.loads(literal)
        if "blobGasUsed" not in value or "withdrawalsRoot" in value or set(value) - set(PAYLOAD_KEYS):
            continue
        if compact(ordered(value, PAYLOAD_KEYS)) != literal:
            continue
        verdict = 0
        if len(value["withdrawals"]) > 0:
            verdict = 1
        elif len(unhex(value["extraData"])) > 32:
            verdict = 2
        payloads.append((literal, verdict))
    assert any(v == 0 for _, v in payloads), [v for _, v in payloads]
    lines.append("pub const ALLOY_V3_PAYLOADS: &[(&[u8], u8)] = &[")
    for literal, verdict in payloads:
        lines.append("    (%s, %d)," % (rust_bytes(literal.encode()), verdict))
    lines.append("];")
    lines.append("")

    statuses = []
    for literal in alloy_literals:
        if not literal.startswith('{"status"'):
            continue
        value = json.loads(literal)
        if set(value) - set(STATUS_KEYS):
            continue
        canonical = {"status": value["status"], "latestValidHash": value.get("latestValidHash"), "validationError": value.get("validationError")}
        statuses.append((literal, compact(canonical)))
    hash_text = hx(b"latest-valid", 32)
    for status, error in [("VALID", None), ("ACCEPTED", None), ("SYNCING", None), ("INVALID", 'block "x" \\ failed\n')]:
        canonical = {"status": status, "latestValidHash": hash_text, "validationError": error}
        statuses.append((json.dumps(canonical, ensure_ascii=False), json.dumps(canonical, separators=(",", ":"), ensure_ascii=False)))
    assert len(statuses) >= 8
    lines.append("pub const PAYLOAD_STATUSES: &[(&[u8], &[u8])] = &[")
    for literal, canonical in statuses:
        lines.append("    (%s, %s)," % (rust_bytes(literal.encode()), rust_bytes(canonical.encode())))
    lines.append("];")
    lines.append("")

    forkchoice = []
    for payload_id in [None, "0x03d2dae446d2a86a"]:
        for literal, canonical in statuses[:3] + statuses[-4:]:
            forkchoice.append(compact({"payloadStatus": json.loads(canonical), "payloadId": payload_id}))
    lines.append("pub const FORKCHOICE_RESULTS: &[&[u8]] = &[")
    for text in forkchoice:
        lines.append("    %s," % rust_bytes(text.encode()))
    lines.append("];")
    lines.append("")

    attribute_literals = [l for l in raw_literals(os.path.join(BASE_TYPES, "attributes.rs")) if l.startswith('{"timestamp"')]
    assert attribute_literals
    base_attributes = json.loads(attribute_literals[0])
    assert compact(ordered(base_attributes, ATTRIBUTE_KEYS)) == attribute_literals[0]
    deposit = base_attributes["transactions"][0]
    shapes = [base_attributes] + attribute_shapes(deposit)
    parents = [unhex(hx(b"parent", 32)), bytes(32)]
    lines.append("pub const ATTRIBUTES: &[(&[u8], [u8; 32], u8, [u8; 8])] = &[")
    anchors = base_payload_id_cases()
    for parent, attributes, version, expected in anchors:
        assert reference_payload_id(parent, attributes, version) == expected, "payload id reference diverges from op-geth parity vector"
        lines.append("    (%s, %s, %d, %s)," % (rust_bytes(compact(ordered(attributes, ATTRIBUTE_KEYS)).encode()), rust_array(parent), version, rust_array(expected)))
    for index, attributes in enumerate(shapes):
        parent = parents[index % 2]
        version = 3 + index % 2
        expected = reference_payload_id(parent, attributes, version)
        lines.append("    (%s, %s, %d, %s)," % (rust_bytes(compact(attributes).encode()), rust_array(parent), version, rust_array(expected)))
    lines.append("];")
    lines.append("pub const OP_GETH_PARITY_CASES: usize = %d;" % len(anchors))
    lines.append("")

    state = {"headBlockHash": hx(b"head", 32), "safeBlockHash": hx(b"safe", 32), "finalizedBlockHash": hx(b"finalized", 32)}
    lines.append("pub const FORKCHOICE_STATE: ([u8; 32], [u8; 32], [u8; 32]) = (%s, %s, %s);" % tuple(rust_array(unhex(state[k])) for k in state))
    lines.append("pub const FORKCHOICE_PARAMS: &[(&[u8], bool)] = &[")
    lines.append("    (%s, false)," % rust_bytes(compact([state, None]).encode()))
    lines.append("    (%s, true)," % rust_bytes(compact([state, shapes[0]]).encode()))
    lines.append("    (%s, true)," % rust_bytes(compact([state, shapes[-5]]).encode()))
    lines.append("];")
    lines.append("")

    lines.append("pub const BLOCKS: &[(u8, &[u8], [u8; 32], [u8; 32], [u8; 32], usize)] = &[")
    mutants = []
    for version, number in BLOCKS:
        block, raw = load_block(number)
        assert int(block["number"], 16) == number and len(raw) == len(block["transactions"])
        payload = payload_of_block(version, block, raw)
        root = block["parentBeaconBlockRoot"]
        params = new_payload_params(version, payload, root)
        lines.append("    (")
        lines.append("        %d," % version)
        lines.append("        %s," % rust_bytes(compact(params).encode()))
        lines.append("        %s," % rust_array(unhex(block["hash"])))
        lines.append("        %s," % rust_array(unhex(root)))
        lines.append("        %s," % rust_array(unhex(block["transactionsRoot"])))
        lines.append("        %d," % len(raw))
        lines.append("    ),")
    lines.append("];")
    lines.append("")
    small = json.loads([literal for version, literal, _ in envelopes if version == 4][0])
    small_params = new_payload_params(4, small["executionPayload"], small["parentBeaconBlockRoot"])
    lines.append("pub const SMALL_NEW_PAYLOAD_PARAMS: &[u8] = %s;" % rust_bytes(compact(small_params).encode()))

    def mutant(verdict, change):
        copy = json.loads(compact(small_params))
        change(copy)
        mutants.append((compact(copy), verdict))

    other = hx(b"other", 32)
    withdrawal = {"index": "0x1", "validatorIndex": "0x2", "address": hx(b"w", 20), "amount": "0x3"}
    mutant("VersionedHashesNotEmpty", lambda p: p.__setitem__(1, [other]))
    mutant("ExecutionRequestsNotEmpty", lambda p: p.__setitem__(3, ["0x00"]))
    mutant("WithdrawalsNotEmpty", lambda p: p[0].update(withdrawals=[withdrawal]))
    mutant("WrongParamCount", lambda p: p.pop())
    mutant("WrongParamCount", lambda p: p.append([]))
    mutant("MissingField", lambda p: p[0].pop("withdrawalsRoot"))
    mutant("MissingField", lambda p: p[0].pop("blobGasUsed"))
    mutant("MissingField", lambda p: p[0].pop("blockHash"))
    mutant("MissingField", lambda p: p[0].pop("withdrawals"))
    mutant("BadDataLength", lambda p: p[0].update(parentHash=p[0]["parentHash"][:-2]))
    mutant("BadDataLength", lambda p: p[0].update(feeRecipient=p[0]["feeRecipient"] + "00"))
    mutant("BadDataLength", lambda p: p[0].update(logsBloom=p[0]["logsBloom"][:-2]))
    mutant("BadDataLength", lambda p: p[0].update(stateRoot=p[0]["stateRoot"][:-1]))
    mutant("BadDataLength", lambda p: p.__setitem__(2, other[:-2]))
    mutant("BadData", lambda p: p[0].update(stateRoot=p[0]["stateRoot"][2:]))
    mutant("BadData", lambda p: p[0].update(stateRoot=p[0]["stateRoot"][:-1] + "g"))
    mutant("BadData", lambda p: p[0].update(transactions=["0x02c"]))
    mutant("BadData", lambda p: p[0].update(transactions=["0x02c0", "zz"]))
    mutant("BadData", lambda p: p[0].update(extraData="01"))
    mutant("BadQuantity", lambda p: p[0].update(gasLimit="0x0" + p[0]["gasLimit"][2:]))
    mutant("BadQuantity", lambda p: p[0].update(timestamp="0x"))
    mutant("BadQuantity", lambda p: p[0].update(blockNumber="0x1ffffffffffffffff"))
    mutant("BadQuantity", lambda p: p[0].update(baseFeePerGas="0x1" + "0" * 64))
    mutant("BadQuantity", lambda p: p[0].update(baseFeePerGas="0x00"))
    mutant("BadQuantity", lambda p: p[0].update(baseFeePerGas="1"))
    mutant("ExpectedString", lambda p: p[0].update(gasUsed=int(p[0]["gasUsed"], 16)))
    mutant("ExpectedString", lambda p: p[0].update(transactions=[1]))
    mutant("ExpectedString", lambda p: p.__setitem__(2, None))
    mutant("ExpectedArray", lambda p: p[0].update(transactions="0x"))
    mutant("ExpectedArray", lambda p: p.__setitem__(1, None))
    mutant("ExpectedObject", lambda p: p.__setitem__(0, [p[0]]))
    mutant("Payload(payload::Error::ExtraDataTooLong)", lambda p: p[0].update(extraData="0x" + "00" * 33))
    lines.append("pub const NEW_PAYLOAD_MUTANTS: &[(&[u8], Error)] = &[")
    for text, verdict in mutants:
        lines.append("    (%s, Error::%s)," % (rust_bytes(text.encode()), verdict))
    lines.append("];")
    with open(OUTPUT, "w") as handle:
        handle.write("use crate::Error;\n\n" + "\n".join(lines) + "\n")


main()
