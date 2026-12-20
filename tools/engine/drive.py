import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import json
import os
import secrets
import signal
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
AGENT = "rpc-client"


def rpc(url, calls):
    request = urllib.request.Request(url, data=json.dumps(calls).encode(), headers={"Content-Type": "application/json", "User-Agent": AGENT})
    for attempt in range(12):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)
        except OSError as error:
            failure = error
            time.sleep(min(2 ** attempt, 30))
    sys.exit("rpc unreachable: %s (%s)" % (url, failure))


def cached_block(url, directory, number):
    path = os.path.join(directory, "%d.json" % number)
    if os.path.exists(path):
        return json.load(open(path))
    block = fetch_block(url, number)
    temporary = path + ".tmp"
    with open(temporary, "w") as out:
        json.dump(block, out)
    os.replace(temporary, path)
    return block


def fetch_block(url, number):
    block = rpc(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [hex(number), False]})["result"]
    raw = []
    hashes = block["transactions"]
    for start in range(0, len(hashes), 100):
        calls = [{"jsonrpc": "2.0", "id": i, "method": "eth_getRawTransactionByHash", "params": [h]} for i, h in enumerate(hashes[start:start + 100])]
        replies = sorted(rpc(url, calls), key=lambda reply: reply["id"])
        for reply in replies:
            if "result" not in reply or reply["result"] is None:
                sys.exit("raw transaction missing in block %d" % number)
            raw.append(reply["result"])
    block["raw"] = raw
    return block


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def token(secret):
    head = b64(b'{"typ":"JWT","alg":"HS256"}')
    body = b64(json.dumps({"iat": int(time.time())}).encode())
    signing = head + b"." + body
    return (signing + b"." + b64(hmac.new(secret, signing, hashlib.sha256).digest())).decode()


class Engine:
    def __init__(self, port, secret):
        self.port = port
        self.secret = secret
        self.next_id = 0

    def batch(self, method, items):
        calls = []
        for params in items:
            self.next_id += 1
            calls.append({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        replies, spent = self.post(json.dumps(calls).encode())
        for reply in replies:
            if "error" in reply:
                raise RuntimeError("%s: %s" % (method, reply["error"]))
        return replies, spent

    def post(self, body):
        request = urllib.request.Request("http://127.0.0.1:%d/" % self.port, data=body, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + token(self.secret)})
        began = time.perf_counter()
        with urllib.request.urlopen(request, timeout=600) as response:
            reply = json.load(response)
        return reply, (time.perf_counter() - began) * 1000

    def call(self, method, params):
        self.next_id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}).encode()
        request = urllib.request.Request("http://127.0.0.1:%d/" % self.port, data=body, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + token(self.secret)})
        began = time.perf_counter()
        with urllib.request.urlopen(request, timeout=600) as response:
            reply = json.load(response)
        spent = (time.perf_counter() - began) * 1000
        if "error" in reply:
            raise RuntimeError("%s: %s" % (method, reply["error"]))
        return reply["result"], spent


def is_deposit(raw):
    return raw[:4].lower() == "0x7e"


def attributes(block, pool):
    extra = bytes.fromhex(block["extraData"][2:])
    out = {
        "timestamp": block["timestamp"],
        "prevRandao": block["mixHash"],
        "suggestedFeeRecipient": block["miner"],
        "withdrawals": [],
        "parentBeaconBlockRoot": block["parentBeaconBlockRoot"],
        "transactions": [raw for raw in block["raw"] if is_deposit(raw)] if pool else block["raw"],
        "noTxPool": not pool,
        "gasLimit": block["gasLimit"],
        "eip1559Params": "0x" + extra[1:9].hex(),
    }
    if len(extra) >= 17:
        out["minBaseFee"] = hex(int.from_bytes(extra[9:17], "big"))
    return out


def wait_ready(path, port, process, seconds):
    deadline = time.time() + seconds
    marker = "engine\tlistening=%d" % port
    while time.time() < deadline:
        if process.poll() is not None:
            return False
        if marker in open(path).read():
            return True
        time.sleep(0.5)
    return False


def stop(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.time() + 120
    while time.time() < deadline:
        process.poll()
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.2)
    os.killpg(process.pid, signal.SIGKILL)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", default="https://base-rpc.publicnode.com")
    parser.add_argument("--anchor", type=int, required=True)
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--port", type=int, default=18551)
    parser.add_argument("--work", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--startup", type=int, default=900)
    parser.add_argument("--pool", action="store_true")
    parser.add_argument("--gap-ms", type=int, default=100)
    parser.add_argument("--trickle", type=int, default=1)
    parser.add_argument("node", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    os.makedirs(args.work, exist_ok=True)
    directory = os.path.join(args.work, "engine-blocks")
    os.makedirs(directory, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        blocks = list(pool.map(lambda number: cached_block(args.rpc, directory, number), range(args.anchor + 1, args.anchor + 1 + args.count)))
    secret = secrets.token_bytes(32)
    jwt_path = os.path.join(args.work, "engine.jwt")
    descriptor = os.open(jwt_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(descriptor, secret.hex().encode())
    os.close(descriptor)
    passthrough = [item for item in args.node if item != "--"]
    command = [sys.executable, "-I", os.path.join(ROOT, "tools", "node", "run.py"), "--work", args.work, "--rpc", args.rpc,
               "--anchor", str(args.anchor), "--count", "1", "--engine-port", str(args.port), "--engine-jwt", jwt_path] + passthrough
    log = open(args.log, "w")
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        if not wait_ready(args.log, args.port, process, args.startup):
            sys.exit("engine did not come up; see %s" % args.log)
        engine = Engine(args.port, secret)
        same = 0

        later = []

        def send(block):
            user = [[raw] for raw in block["raw"] if not is_deposit(raw)]
            parts = max(1, min(args.trickle, len(user)))
            chunks = [user[len(user) * k // parts:len(user) * (k + 1) // parts] for k in range(parts)]
            later[:] = chunks[1:]
            if not user:
                return 0.0
            return engine.batch("eth_sendRawTransaction", chunks[0])[1]

        send_ms = send(blocks[0]) if args.pool else 0.0
        for position, block in enumerate(blocks):
            parent = block["parentHash"]
            state = {"headBlockHash": parent, "safeBlockHash": parent, "finalizedBlockHash": parent}
            if args.pool:
                step = args.gap_ms / 1000.0 / (len(later) + 1)
                for chunk in later:
                    time.sleep(step)
                    engine.batch("eth_sendRawTransaction", chunk)
                time.sleep(step)
            result, fcu_ms = engine.call("engine_forkchoiceUpdatedV3", [state, attributes(block, args.pool)])
            if result["payloadStatus"]["status"] != "VALID" or not result.get("payloadId"):
                sys.exit("block %d: forkchoiceUpdated %r" % (int(block["number"], 16), result))
            envelope, get_ms = engine.call("engine_getPayloadV4", [result["payloadId"]])
            payload = envelope["executionPayload"]
            match = payload["blockHash"] == block["hash"]
            same += match
            status, new_ms = engine.call("engine_newPayloadV4", [payload, [], block["parentBeaconBlockRoot"], []])
            head = {"headBlockHash": payload["blockHash"], "safeBlockHash": payload["blockHash"], "finalizedBlockHash": parent}
            settled, head_ms = engine.call("engine_forkchoiceUpdatedV3", [head, None])
            print("%d\t%s\ttxs\t%d\tsend_ms\t%.3f\tbuild_ms\t%.3f\tget_ms\t%.3f\tnew_ms\t%.3f\thead_ms\t%.3f\tnew\t%s\thead\t%s" % (
                int(block["number"], 16), "same" if match else "differ", len(block["raw"]), send_ms, fcu_ms, get_ms, new_ms, head_ms,
                status["status"], settled["payloadStatus"]["status"]), flush=True)
            send_ms = send(blocks[position + 1]) if args.pool and position + 1 < len(blocks) else 0.0
            if not match or status["status"] != "VALID":
                sys.exit("block %d: built %s, mainnet %s, newPayload %s" % (int(block["number"], 16), payload["blockHash"], block["hash"], status))
        print("engine\tsame\t%d/%d" % (same, len(blocks)))
    finally:
        stop(process)


if __name__ == "__main__":
    main()
