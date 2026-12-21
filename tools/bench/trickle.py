import argparse
import json
import os
import statistics
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from replay import post


def call(url, method, params, secret):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    reply = json.loads(post(url, body, secret))
    if "error" in reply:
        raise SystemExit("%s failed: %s" % (method, reply["error"]))
    return reply["result"]


def slots(capture):
    calls = []
    for name in ("auth.jsonl", "http.jsonl"):
        for line in open(os.path.join(capture, name)):
            record = json.loads(line)
            calls.append((record["t"], json.loads(record["req"]), record["req"]))
    calls.sort(key=lambda item: item[0])
    found = []
    sends = []
    for _, request, raw in calls:
        if isinstance(request, list):
            if all(item["method"] == "eth_sendRawTransaction" for item in request):
                sends.append(raw)
            continue
        if request["method"] == "engine_forkchoiceUpdatedV3" and len(request["params"]) > 1 and request["params"][1]:
            found.append((request["params"][1], sends))
            sends = []
    return found


def wait_ready(url):
    deadline = time.time() + 60
    while True:
        try:
            post(url, '{"jsonrpc":"2.0","id":0,"method":"eth_chainId","params":[]}', None)
            return
        except urllib.error.URLError:
            if time.time() > deadline:
                raise
            time.sleep(0.1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", required=True)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--http", required=True)
    parser.add_argument("--validator-engine", required=True)
    parser.add_argument("--validator-http", required=True)
    parser.add_argument("--jwt", required=True)
    parser.add_argument("--gap-ms", type=float, default=20.0)
    parser.add_argument("--settle-ms", type=float, default=50.0)
    arguments = parser.parse_args()
    secret = bytes.fromhex(open(arguments.jwt).read().strip().removeprefix("0x"))
    wait_ready(arguments.http)
    wait_ready(arguments.validator_http)
    head = call(arguments.http, "eth_getBlockByNumber", ["latest", False], None)["hash"]
    latencies = []
    total = 0
    for number, (attributes, sends) in enumerate(slots(arguments.capture), start=1):
        state = {"headBlockHash": head, "safeBlockHash": head, "finalizedBlockHash": head}
        update = call(arguments.engine, "engine_forkchoiceUpdatedV3", [state, attributes], secret)
        if update["payloadStatus"]["status"] != "VALID" or not update["payloadId"]:
            raise SystemExit("block %d: forkchoice %s" % (number, json.dumps(update)))
        for body in sends:
            post(arguments.http, body, None)
            time.sleep(arguments.gap_ms / 1000)
        time.sleep(arguments.settle_ms / 1000)
        started = time.perf_counter()
        envelope = call(arguments.engine, "engine_getPayloadV4", [update["payloadId"]], secret)
        latencies.append((time.perf_counter() - started) * 1000)
        payload = envelope["executionPayload"]
        params = [payload, [], envelope["parentBeaconBlockRoot"], envelope.get("executionRequests", [])]
        for url in (arguments.validator_engine, arguments.engine):
            status = call(url, "engine_newPayloadV4", params, secret)
            if status["status"] != "VALID":
                raise SystemExit("block %d rejected by %s: %s" % (number, url, json.dumps(status)))
        head = payload["blockHash"]
        call(arguments.validator_engine, "engine_forkchoiceUpdatedV3", [{"headBlockHash": head, "safeBlockHash": head, "finalizedBlockHash": head}, None], secret)
        count = len(payload["transactions"])
        total += count
        print("block %d txs %d batches %d get %.2fms valid" % (number, count, len(sends), latencies[-1]))
    print("trickle: %d blocks %d txs get median %.2fms max %.2fms" % (len(latencies), total, statistics.median(latencies), max(latencies)))


main()
