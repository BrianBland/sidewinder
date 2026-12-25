"""Compares the RPC answers of an Ethereum node field by field with those of a public node.

  python3 -I tools/node/rpc_compare.py fetch DIR --network ethereum --url URL [--blocks 6]
  python3 -I tools/node/rpc_compare.py compare DIR --driver FILE [--spec DIR]

"fetch" asks the public node for a few neighbouring blocks and for the answers to compare with, some
fifty read requests, and keeps everything in DIR/NETWORK.json. "compare" needs no network: it puts the
blocks into a node built with "--cfg engine_fixtures" (engine_fixtures.py --build-only), asks it the same
questions and prints every field that differs, is missing or is too much.
--spec names the src directory of ethereum/execution-apis (needs PyYAML): every answer of ours must then fit its schema.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from ethereum_test import keccak
from ws_test import rlp_bytes, rlp_list, rlp_uint

HEADER = [
    ("parentHash", 0), ("sha3Uncles", 0), ("miner", 0), ("stateRoot", 0), ("transactionsRoot", 0), ("receiptsRoot", 0), ("logsBloom", 0), ("difficulty", 1),
    ("number", 1), ("gasLimit", 1), ("gasUsed", 1), ("timestamp", 1), ("extraData", 0), ("mixHash", 0), ("nonce", 0), ("baseFeePerGas", 1), ("withdrawalsRoot", 0),
    ("blobGasUsed", 1), ("excessBlobGas", 1), ("parentBeaconBlockRoot", 0), ("requestsHash", 0), ("blockAccessListHash", 0), ("slotNumber", 1),
]


def blob(value):
    return rlp_bytes(bytes.fromhex(value[2:]))


def whole(value):
    return rlp_uint(int(value, 16))


def header_of(block):
    raw = rlp_list([(whole if number else blob)(block[name]) for name, number in HEADER if block.get(name) is not None])
    assert "0x" + keccak(raw).hex() == block["hash"], "the header of %s does not give its hash" % block["number"]
    return raw


def access(tx):
    return rlp_list([rlp_list([blob(entry["address"]), rlp_list([blob(key) for key in entry["storageKeys"]])]) for entry in tx["accessList"]])


def transaction_of(tx):
    kind = int(tx["type"], 16)
    to = blob(tx["to"]) if tx["to"] else rlp_bytes(b"")
    if kind == 0:
        fields = [whole(tx["nonce"]), whole(tx["gasPrice"]), whole(tx["gas"]), to, whole(tx["value"]), blob(tx["input"]), whole(tx["v"])]
    else:
        price = [whole(tx["gasPrice"])] if kind == 1 else [whole(tx["maxPriorityFeePerGas"]), whole(tx["maxFeePerGas"])]
        fields = [whole(tx["chainId"]), whole(tx["nonce"])] + price + [whole(tx["gas"]), to, whole(tx["value"]), blob(tx["input"]), access(tx)]
        if kind == 3:
            fields += [whole(tx["maxFeePerBlobGas"]), rlp_list([blob(name) for name in tx["blobVersionedHashes"]])]
        if kind == 4:
            fields.append(rlp_list([rlp_list([whole(one["chainId"]), blob(one["address"]), whole(one["nonce"]), whole(one["yParity"]), whole(one["r"]), whole(one["s"])]) for one in tx["authorizationList"]]))
        fields.append(whole(tx.get("yParity", tx["v"])))
    raw = (bytes([kind]) if kind else b"") + rlp_list(fields + [whole(tx["r"]), whole(tx["s"])])
    assert "0x" + keccak(raw).hex() == tx["hash"], "%s is not what we encoded" % tx["hash"]
    return raw


def line_of(block, receipts):
    sent = [transaction_of(tx) for tx in block["transactions"]]
    withdrawals = [rlp_list([whole(one["index"]), whole(one["validatorIndex"]), blob(one["address"]), whole(one["amount"])]) for one in block["withdrawals"]]
    body = rlp_list([rlp_list([raw if raw[0] >= 0xC0 else rlp_bytes(raw) for raw in sent]), rlp_list([]), rlp_list(withdrawals)])
    written = [
        {"type": even(one["type"]), "status": even(one["status"]), "gas": even(one["cumulativeGasUsed"]), "logs": [{"address": log["address"], "topics": "0x" + "".join(topic[2:] for topic in log["topics"]), "data": log["data"]} for log in one["logs"]]}
        for one in receipts
    ]
    return json.dumps({"header": "0x" + header_of(block).hex(), "body": "0x" + body.hex(), "receipts": written}, separators=(",", ":"))


def even(value):
    return "0x" + value[2:].rjust(len(value) - 2 + len(value) % 2, "0")


def ask(url, method, params, pause=0.0):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "rpc-client"})
    for turn in range(4):
        try:
            with urllib.request.urlopen(request, timeout=30) as reply:
                answer = json.loads(reply.read())
            time.sleep(pause)
            return answer
        except OSError as error:
            if turn == 3:
                raise
            time.sleep(2 + 2 * turn)
            print("again", method, error, file=sys.stderr)


def questions(blocks):
    first, last = blocks[1], blocks[-1]
    out = []
    for block in blocks[1:]:
        number = block["number"]
        out += [("eth_getBlockByNumber", [number, True]), ("eth_getBlockReceipts", [number])]
    out += [("eth_getBlockByNumber", [last["number"], False]), ("eth_getBlockByHash", [first["hash"], True]), ("eth_getBlockByHash", [first["hash"], False]), ("eth_getBlockReceipts", [first["hash"]])]
    out += [("eth_getBlockTransactionCountByNumber", [first["number"]]), ("eth_getBlockTransactionCountByHash", [last["hash"]])]
    out += [("eth_getUncleCountByBlockNumber", [first["number"]]), ("eth_getUncleCountByBlockHash", [first["hash"]])]
    seen = set()
    for block in blocks[1:]:
        for at, tx in enumerate(block["transactions"]):
            kind = (tx["type"], tx["to"] is None)
            if kind not in seen:
                seen.add(kind)
                out += [("eth_getTransactionByHash", [tx["hash"]]), ("eth_getTransactionReceipt", [tx["hash"]]), ("eth_getTransactionByBlockNumberAndIndex", [block["number"], hex(at)]), ("eth_getTransactionByBlockHashAndIndex", [block["hash"], hex(at)])]
                out += [("debug_getRawTransaction", [tx["hash"]]), ("eth_getRawTransactionByHash", [tx["hash"]])]
    out += [("eth_feeHistory", [hex(count), last["number"], marks]) for count, marks in ((len(blocks) - 1, [10, 50, 90.5]), (2, []), (3, [0, 100]))]
    out += [(method, [last["number"]]) for method in ("debug_getRawHeader", "debug_getRawBlock", "debug_getRawReceipts")]
    return out


def log_questions(blocks, receipts):
    logs = [log for block in receipts[1:] for one in block for log in one["logs"]]
    counts = {}
    for log in logs:
        counts[log["address"]] = counts.get(log["address"], 0) + 1
    span = {"fromBlock": blocks[1]["number"], "toBlock": blocks[-1]["number"]}
    chosen = sorted(counts, key=lambda address: abs(counts[address] - 40))[:2]
    out = [("eth_getLogs", [span | {"address": address}]) for address in chosen]
    if logs:
        topics = next((log["topics"] for log in logs if len(log["topics"]) > 2), logs[0]["topics"])
        out += [("eth_getLogs", [span | {"topics": [topics[0], None, [topics[-1], "0x" + "11" * 32]] if len(topics) > 2 else [topics[0]]}]), ("eth_getLogs", [{"blockHash": blocks[-1]["hash"]}])]
    return out


def fetch(args):
    newest = int(ask(args.url, "eth_blockNumber", [])["result"], 16) - 80
    numbers = range(newest - args.blocks, newest + 1)
    blocks = [ask(args.url, "eth_getBlockByNumber", [hex(number), True], 0.1)["result"] for number in numbers]
    receipts = [ask(args.url, "eth_getBlockReceipts", [hex(number)], 0.1)["result"] for number in numbers]
    known = {("eth_getBlockByNumber", number, True): block for number, block in zip(map(hex, numbers), blocks)} | {("eth_getBlockReceipts", number): given for number, given in zip(map(hex, numbers), receipts)}
    asked = []
    for method, params in questions(blocks) + log_questions(blocks, receipts):
        held = known.get((method, *params)) if not any(isinstance(one, (dict, list)) for one in params) else None
        reply = {"result": held} if held is not None else ask(args.url, method, params, 0.1)
        asked.append({"method": method, "params": params, "result": reply.get("result"), "error": reply.get("error")})
    os.makedirs(args.directory, exist_ok=True)
    with open(os.path.join(args.directory, args.network + ".json"), "w") as out:
        json.dump({"network": args.network, "blocks": blocks, "receipts": receipts, "asked": asked}, out)
    print(args.network, len(blocks), "blocks", sum(len(block["transactions"]) for block in blocks), "transactions", len(asked), "answers", sum(1 for one in asked if one["error"]), "refused")


def rewards_of(held, count, newest, marks):
    """The rewards as the specification of eth_feeHistory computes them, out of the receipts."""
    out = []
    for block, receipts in zip(held["blocks"], held["receipts"]):
        if not int(newest, 16) - int(count, 16) < int(block["number"], 16) <= int(newest, 16):
            continue
        tips = sorted((int(one["effectiveGasPrice"], 16) - int(block["baseFeePerGas"], 16), int(one["gasUsed"], 16)) for one in receipts)
        total, row = sum(gas for _, gas in tips), []
        for mark in marks:
            threshold, used, chosen = int(total * mark / 100), 0, 0
            for chosen, gas in tips:
                used += gas
                if used >= threshold:
                    break
            row.append(hex(chosen))
        out.append(row)
    return out


def differences(ours, theirs, path=""):
    if isinstance(ours, dict) and isinstance(theirs, dict):
        for name in sorted(ours.keys() | theirs.keys()):
            if name not in ours:
                yield path + "." + name, "missing", theirs[name]
            elif name not in theirs:
                yield path + "." + name, "extra", ours[name]
            else:
                yield from differences(ours[name], theirs[name], path + "." + name)
    elif isinstance(ours, list) and isinstance(theirs, list):
        if len(ours) != len(theirs):
            yield path, "length", (len(ours), len(theirs))
        for one, other in zip(ours, theirs):
            yield from differences(one, other, path + "[]")
    elif ours != theirs:
        yield path, "differs", (ours, theirs)


class Schemas:
    def __init__(self, path):
        import yaml
        self.parts, self.methods = {}, {}
        for directory in ("schemas", "eth", "debug"):
            for name in sorted(os.listdir(os.path.join(path, directory))):
                with open(os.path.join(path, directory, name)) as handle:
                    held = yaml.safe_load(handle)
                if directory == "schemas":
                    self.parts.update(held)
                else:
                    self.methods.update({method["name"]: method["result"] for method in held if "result" in method})

    def whole(self, schema):
        while "$ref" in schema:
            place = schema["$ref"].split("/")
            schema = self.parts[place[-1]]
        return schema

    def fault(self, value, schema, path=""):
        schema = self.whole(schema)
        for kind, enough in (("oneOf", 1), ("anyOf", 1)):
            if kind in schema:
                faults = [self.fault(value, one, path) for one in schema[kind]]
                if not any(fault is None for fault in faults):
                    return max(faults, key=len) if len(faults) < 3 else "%s fits none of %d kinds: %s" % (path, len(faults), faults[0])
        for one in schema.get("allOf", []):
            fault = self.fault(value, one, path)
            if fault:
                return fault
        kind = schema.get("type")
        kinds = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None), "number": (int, float), "integer": int}
        if kind and not isinstance(value, tuple(kinds[one] for one in ([kind] if isinstance(kind, str) else kind) if not isinstance(kinds[one], tuple)) or (int, float)):
            return "%s is no %s" % (path, kind)
        if isinstance(value, str) and "pattern" in schema and not re.search(schema["pattern"], value):
            return "%s: %s does not match %s" % (path, value[:80], schema["pattern"])
        if "enum" in schema and value not in schema["enum"]:
            return "%s: %s is not in the list" % (path, value)
        if isinstance(value, dict):
            for name in schema.get("required", []):
                if name not in value:
                    return "%s.%s is required" % (path, name)
            known = schema.get("properties", {})
            for name, one in value.items():
                if name in known:
                    fault = self.fault(one, known[name], path + "." + name)
                    if fault:
                        return fault
                elif schema.get("additionalProperties", True) is False:
                    return "%s.%s is not in the schema" % (path, name)
        if isinstance(value, list) and "items" in schema:
            for one in value:
                fault = self.fault(one, schema["items"], path + "[]")
                if fault:
                    return fault
        return None


def compare(args):
    bad = 0
    schemas = Schemas(args.spec) if args.spec else None
    for name in sorted(os.listdir(args.directory)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(args.directory, name)) as handle:
            held = json.load(handle)
        with tempfile.TemporaryDirectory() as room:
            lines = os.path.join(room, "blocks")
            with open(lines, "w") as out:
                out.write("\n".join(line_of(block, receipts) for block, receipts in zip(held["blocks"], held["receipts"])) + "\n")
            node = subprocess.Popen([args.driver, "rpc_compare", held["network"], os.path.join(room, "node"), "127.0.0.1:0", lines], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            try:
                port = next((line.split("\t")[1].strip() for line in node.stdout if line.startswith("listening\t")), None)
                if port is None:
                    sys.exit("the node of %s did not start" % held["network"])
                url = "http://127.0.0.1:%s/" % port
                deadline = time.time() + 20
                while ask(url, "eth_blockNumber", []).get("result") != held["blocks"][-1]["number"] and time.time() < deadline:
                    time.sleep(0.02)
                found, same, unfit, skipped, corrected = {}, 0, {}, {}, 0
                for one in held["asked"]:
                    reply = ask(url, one["method"], one["params"])
                    if schemas and "result" in reply and one["method"] in schemas.methods:
                        fault = schemas.fault(reply["result"], schemas.methods[one["method"]]["schema"])
                        if fault:
                            unfit.setdefault(one["method"], fault)
                    if one["error"]:
                        skipped[one["method"]] = skipped.get(one["method"], 0) + 1
                        continue
                    if "error" in reply:
                        found.setdefault((one["method"], "", "refused"), [0, reply["error"]])[0] += 1
                        continue
                    if one["method"] == "eth_feeHistory":
                        rewards = rewards_of(held, *one["params"])
                        corrected += one["result"].get("reward") != rewards
                        one["result"]["reward"] = rewards
                    unlike = list(differences(reply["result"], one["result"]))
                    for path, kind, value in unlike:
                        found.setdefault((one["method"], path, kind), [0, value])[0] += 1
                    same += not unlike
            finally:
                node.stdin.close()
                node.wait(timeout=30)
                node.stdout.close()
        print("%s\tasked=%d\tsame=%d\tkinds of difference=%d\tunfit=%d\ttheir rewards not as specified=%d\trefused there=%s" % (held["network"], len(held["asked"]), same, len(found), len(unfit), corrected, skipped))
        for (method, path, kind), (count, value) in sorted(found.items()):
            print("  %s %s %s times=%d %s" % (method, path, kind, count, json.dumps(value)[:200]))
        for method, fault in unfit.items():
            print("  %s against the schema: %s" % (method, fault))
        bad += len(found) + len(unfit)
    sys.exit(1 if bad else 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=["fetch", "compare"])
    parser.add_argument("directory")
    parser.add_argument("--network", default="ethereum")
    parser.add_argument("--url", default="")
    parser.add_argument("--blocks", type=int, default=6)
    parser.add_argument("--driver", default="")
    parser.add_argument("--spec", default="")
    args = parser.parse_args()
    fetch(args) if args.what == "fetch" else compare(args)


if __name__ == "__main__":
    main()
