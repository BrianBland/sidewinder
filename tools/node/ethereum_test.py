"""The Ethereum node over its real sockets: forks, forkchoice, restarts and kills.

The blocks come from the reorg tests of execution-spec-tests (CC0): a few of them are kept in
fixtures/ethereum/forks.json.gz, SW_ETHEREUM_FORKS names a directory with all of them.
"python3 -I tools/node/ethereum_test.py pick DIRECTORY" writes the kept ones again.
"""
import gzip
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from concurrent.futures import ThreadPoolExecutor

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import l1_launch
import launch
from engine_test import SECRET, ZERO, Node, free_port
from ws_test import node_binary

KEPT = os.path.join(os.path.dirname(os.path.dirname(here)), "fixtures", "ethereum", "forks.json.gz")
PICKED = [
    ("for_bpo2toamsterdamattime15k", "sibling_first_fork_blocks"),
    ("for_amsterdam", "storage_across_multi_block_reorgs"),
    ("for_amsterdam", "tx_reorg_shared_dropped_postponed_added"),
    ("for_osaka", "reexecute_payloads"),
    ("for_osaka", "safe_finalized_labels_follow_fcu"),
]
NETWORKS = ("Prague", "Osaka", "Amsterdam", "BPO")
TRANSITION = 15_000
BLOCK_FORKS = ["homestead", "eip150", "eip155", "eip158", "byzantium", "constantinople", "petersburg", "istanbul", "berlin", "london"]
MASK = (1 << 64) - 1
ROUNDS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]


def turned(word, by):
    return ((word << by) | (word >> (64 - by))) & MASK if by else word


def keccak(data):
    lanes = [[0] * 5 for _ in range(5)]
    padded = bytearray(data) + b"\x01" + bytes(-(len(data) + 1) % 136)
    padded[-1] |= 0x80
    for start in range(0, len(padded), 136):
        for at in range(17):
            lanes[at % 5][at // 5] ^= int.from_bytes(padded[start + 8 * at:start + 8 * at + 8], "little")
        for constant in ROUNDS:
            sums = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
            for x in range(5):
                mixed = sums[(x + 4) % 5] ^ turned(sums[(x + 1) % 5], 1)
                lanes[x] = [lane ^ mixed for lane in lanes[x]]
            x, y, held = 1, 0, lanes[1][0]
            for step in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                held, lanes[x][y] = lanes[x][y], turned(held, (step + 1) * (step + 2) // 2 % 64)
            for y in range(5):
                row = [lanes[x][y] for x in range(5)]
                for x in range(5):
                    lanes[x][y] = row[x] ^ (~row[(x + 1) % 5] & MASK & row[(x + 2) % 5])
            lanes[0][0] ^= constant
    return b"".join(lanes[at % 5][at // 5].to_bytes(8, "little") for at in range(4))


def genesis_of(test):
    header, settings = test["genesisBlockHeader"], test["config"]
    network = test["network"]
    first, second = network.removesuffix("AtTime15k").split("To") if network.endswith("AtTime15k") else (network, None)
    order = ["Shanghai", "Cancun", "Prague", "Osaka", "BPO1", "BPO2", "Amsterdam"]
    config = {"chainId": int(settings["chainid"], 16), "terminalTotalDifficulty": 0, "depositContractAddress": "0x00000000219ab540356cbb839cbe05303d7705fa"}
    config.update({fork + "Block": 0 for fork in BLOCK_FORKS})
    reached = order[:order.index(first) + 1]
    config.update({fork.lower() + "Time": 0 for fork in reached})
    if second:
        config[second.lower() + "Time"] = TRANSITION
    schedule = {name: {key: int(value, 16) for key, value in entry.items()} for name, entry in settings["blobSchedule"].items()}
    config["blobSchedule"] = {first.lower(): schedule[first]} | ({second.lower(): schedule[second]} if second else {})
    kept = {"nonce": "nonce", "timestamp": "timestamp", "extraData": "extraData", "gasLimit": "gasLimit", "difficulty": "difficulty", "mixHash": "mixHash",
            "coinbase": "coinbase", "number": "number", "gasUsed": "gasUsed", "parentHash": "parentHash", "baseFeePerGas": "baseFeePerGas",
            "excessBlobGas": "excessBlobGas", "blobGasUsed": "blobGasUsed", "slotNumber": "slotNumber"}
    return {"config": config, "alloc": test["pre"]} | {name: header[field] for name, field in kept.items() if field in header}


class EthereumNode(Node):
    def command(self, engine_port, http_port, genesis=None, extra=None):
        return [
            self.binary, "ethereum", "--genesis", os.path.join(self.directory, self.genesis), "--datadir", os.path.join(self.directory, self.name),
            "--engine-listen", "127.0.0.1:%d" % engine_port, "--rpc-listen", "127.0.0.1:%d" % http_port, "--engine-jwt", os.path.join(self.directory, "jwt"),
            "--pool-mb", "64", "--arena-mb", "512", "--value-mb", "1", "--root-memo-mb", "1", "--root-lanes", "1", "--parallel", "2", "--rpc-workers", "2",
            "--rpc-history-gb", "1", "--state-history-gb", "1", "--txpool-mb", "16", "--txpool-blob-mb", "32", "--min-tip", "1",
            "--jit", "16", "--jit-mb", "64", "--metrics-listen", "127.0.0.1:0",
        ] + (self.extra if extra is None else list(extra))

    def start(self):
        for _ in range(4):
            try:
                return super().start()
            except RuntimeError as error:
                if "another program uses that port" not in str(error):
                    raise
        return super().start()

    def since_start(self):
        return super().since_start().replace("engine\tlistening\t127.0.0.1:", "engine\tlistening=")

    def metrics(self):
        place = re.search(r"metrics\tlistening\t(\S+)", self.since_start()).group(1)
        with urllib.request.urlopen("http://%s/metrics" % place, timeout=10) as page:
            return dict(line.rsplit(" ", 1) for line in page.read().decode().splitlines() if not line.startswith("#"))


class Unsupported(Exception):
    pass


class Walk:
    def __init__(self, node, test):
        self.node, self.test, self.done, self.payload_id, self.beacon_root = node, test, 0, None, None
        self.built = {}
        self.hashes = {"zero": ZERO, "genesis": test["genesisBlockHeader"]["hash"], "null": None}
        for name, block in test["blocks"].items():
            self.hashes[name] = block["payload"]["params"][0]["blockHash"]

    def fail(self, step, heard):
        raise AssertionError("%s: heard %s" % (json.dumps({key: value for key, value in step.items() if key != "branches"})[:600], json.dumps(heard)[:400]))

    def block(self, name):
        payload = self.built.get(name) or self.test["blocks"][name]["payload"]
        return self.node.raw_call("engine_newPayloadV" + payload["newPayloadVersion"], *payload["params"])

    def choose(self, head, safe="zero", finalized="zero", version=None, attributes=None):
        state = {"headBlockHash": self.hashes[head], "safeBlockHash": self.hashes[safe], "finalizedBlockHash": self.hashes[finalized]}
        return self.node.raw_call("engine_forkchoiceUpdatedV" + (version or "3"), state, attributes)

    def answered(self, step, reply):
        for wanted in step["expect"]:
            if "errorCode" in wanted:
                if reply.get("error", {}).get("code") == int(wanted["errorCode"]):
                    return wanted
                continue
            result = reply.get("result")
            if result is None:
                continue
            status = result.get("payloadStatus", result)
            if status["status"] != wanted["status"] or status["latestValidHash"] != self.hashes[wanted["latestValidHash"]]:
                continue
            if (wanted.get("payloadId") == "nonNull") != (result.get("payloadId") is not None):
                continue
            self.payload_id = result.get("payloadId")
            return wanted
        self.fail(step, reply)

    def fetch(self, step):
        reply = self.node.raw_call("engine_getPayloadV" + step["version"], self.payload_id)
        if "result" not in reply:
            self.fail(step, reply)
        answer = reply["result"]
        payload = answer["executionPayload"]
        hashes = {"0x" + keccak(bytes.fromhex(raw[2:])).hex() for raw in payload["transactions"]}
        wanted = {self.transaction(place) for place in step["transactionsInclude"]}
        unwanted = {self.transaction(place) for place in step["transactionsExclude"]}
        if payload["parentHash"] != self.hashes[step["parent"]] or not wanted <= hashes or unwanted & hashes:
            self.fail(step, [payload["parentHash"], sorted(hashes)])
        self.hashes[step["bind"]] = payload["blockHash"]
        version = {"3": "3", "4": "4", "5": "4", "6": "5"}[step["version"]]
        self.built[step["bind"]] = {"newPayloadVersion": version, "params": [payload, [], self.beacon_root, answer["executionRequests"]]}

    def tag(self, tag):
        block = self.node.raw_call("eth_getBlockByNumber", tag, False, public=True).get("result")
        return block and block["hash"]

    def transaction(self, place):
        raw = self.test["blocks"][place["block"]]["payload"]["params"][0]["transactions"][int(place["index"], 16)]
        return "0x" + keccak(bytes.fromhex(raw[2:])).hex()

    def step(self, step):
        kind = step["type"]
        call = lambda method, *params: self.node.call(method, *params, public=True)
        if kind in ("newPayload", "forkchoiceUpdated"):
            if kind == "newPayload":
                reply = self.block(step["block"])
            else:
                self.beacon_root = (step.get("payloadAttributes") or {}).get("parentBeaconBlockRoot")
                reply = self.choose(step["head"], step["safe"], step["finalized"], step["version"], step.get("payloadAttributes"))
            wanted = self.answered(step, reply)
            self.walk((step.get("branches") or {}).get(wanted["id"], []))
        elif kind == "getPayload":
            self.fetch(step)
        elif kind == "sendRawTransaction":
            place = step["tx"]
            raw = self.test["blocks"][place["block"]]["payload"]["params"][0]["transactions"][int(place["index"], 16)]
            reply = self.node.raw_call("eth_sendRawTransaction", raw, public=True)
            if step["expect"] != ["accepted"] or reply.get("result") != self.transaction(place):
                self.fail(step, reply)
        elif kind == "assertHead":
            heard = {tag: self.tag(tag) for tag in ("latest", "safe", "finalized") if tag in step}
            if any(heard[tag] != (None if step[tag] == "zero" else self.hashes[step[tag]]) for tag in heard):
                self.fail(step, heard)
        elif kind == "assertCanonical":
            for number, name in step["blocks"].items():
                heard = self.tag(hex(int(number, 16)))
                if heard != (name and self.hashes[name]):
                    self.fail(step, [number, heard])
        elif kind == "assertState":
            at = {"blockHash": self.hashes[step["at"]]} if step["at"] in self.hashes else step["at"]
            for address, account in step["accounts"].items():
                heard = {}
                if "balance" in account:
                    heard["balance"] = call("eth_getBalance", address, at)
                if "nonce" in account:
                    heard["nonce"] = call("eth_getTransactionCount", address, at)
                if any(int(heard[name], 16) != int(account[name], 16) for name in heard):
                    self.fail(step, [address, heard])
                if "code" in account and call("eth_getCode", address, at) != account["code"]:
                    self.fail(step, [address, "code"])
                for slot, value in account.get("storage", {}).items():
                    heard = call("eth_getStorageAt", address, hex(int(slot, 16)), at)
                    if int(heard, 16) != int(value, 16):
                        self.fail(step, [address, slot, heard])
        elif kind == "assertReceipt":
            heard = call("eth_getTransactionReceipt", self.transaction(step["tx"]))
            if (heard and heard["blockHash"]) != self.hashes.get(step.get("block")):
                self.fail(step, heard)
        elif kind == "assertTxStatus":
            heard = call("eth_getTransactionByHash", self.transaction(step["tx"]))
            if heard is None and "dropped" not in step["expect"]:
                self.fail(step, heard)
            if (heard and heard["blockHash"]) != self.hashes.get(step.get("includedIn")):
                self.fail(step, heard)
        elif kind == "assertLogs":
            heard = call("eth_getLogs", {"address": step["address"], "fromBlock": step["fromBlock"], "toBlock": step["toBlock"]})
            if [log["blockHash"] for log in heard] != [self.hashes[name] for name in step["blocks"]]:
                self.fail(step, [log["blockHash"] for log in heard])
        else:
            raise Unsupported(kind)
        self.done += 1

    def walk(self, steps):
        for step in steps:
            self.step(step)


def tests_of(directory):
    out = []
    for place, _, names in os.walk(directory):
        for name in sorted(names):
            if name.endswith(".json"):
                with open(os.path.join(place, name)) as handle:
                    out += [(title, test) for title, test in json.load(handle).items() if test["network"].startswith(NETWORKS)]
    return out


def public_key(secret):
    prime, order_bits = 2 ** 256 - 2 ** 32 - 977, 256

    def add(a, b):
        if a is None or b is None:
            return a or b
        if a[0] == b[0] and (a[1] + b[1]) % prime == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, prime) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, prime)
        x = (slope * slope - a[0] - b[0]) % prime
        return x, (slope * (a[0] - x) - a[1]) % prime

    power = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
    total = None
    for bit in range(order_bits):
        if secret >> bit & 1:
            total = add(total, power)
        power = add(power, power)
    return "%064x%064x" % total


def kept():
    with gzip.open(KEPT) as handle:
        return list(json.load(handle).items())


def pick(directory):
    out = {}
    for network, name in PICKED:
        for place, _, names in os.walk(os.path.join(directory, network)):
            if name + ".json" in names:
                with open(os.path.join(place, name + ".json")) as handle:
                    title, test = next(iter(json.load(handle).items()))
                test.pop("_info", None)
                out[title] = test
    os.makedirs(os.path.dirname(KEPT), exist_ok=True)
    with open(KEPT, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as handle:
        handle.write(json.dumps(out, sort_keys=True, separators=(",", ":")).encode())
    print(len(out), "tests", os.path.getsize(KEPT), "bytes")


class Room:
    def __init__(self, binary, test, *extra):
        self.directory = tempfile.mkdtemp(prefix="sw-ethereum-test-")
        with open(os.path.join(self.directory, "genesis.json"), "w") as out:
            json.dump(genesis_of(test), out)
        with open(os.path.join(self.directory, "jwt"), "w") as out:
            out.write(SECRET.hex())
        self.node = EthereumNode(binary, self.directory, "node", extra)

    def __enter__(self):
        return self.node

    def __exit__(self, *_):
        self.node.stop()
        shutil.rmtree(self.directory, ignore_errors=True)


def refused_in(steps):
    out = set()
    for step in steps:
        if step["type"] == "newPayload" and all(wanted.get("status") != "VALID" for wanted in step["expect"]):
            out.add(step["block"])
        for branch in (step.get("branches") or {}).values():
            out |= refused_in(branch)
    return out


def wait_until(holds, seconds=20):
    deadline = time.time() + seconds
    while not holds():
        if time.time() > deadline:
            raise AssertionError("it did not come to be in %d seconds" % seconds)
        time.sleep(0.01)


def line_of(test):
    blocks, refused = test["blocks"], refused_in(test["steps"])
    longest = []
    for name in blocks:
        if name in refused:
            continue
        way = []
        while name != "genesis":
            way.append(name)
            name = blocks[name]["parent"]
        if len(way) > len(longest):
            longest = way
    return longest[::-1]


class EthereumEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = node_binary()
        cls.tests = kept()

    def play(self, title, test):
        with Room(self.binary, test) as node:
            walk = Walk(node, test)
            try:
                walk.walk(test["steps"])
                return walk.done, None, None
            except Unsupported as reason:
                return walk.done, str(reason), None
            except Exception as error:
                return walk.done, None, "%s: %s %s" % (title, type(error).__name__, error)

    def test_too_little_memory_is_said_before_anything_is_fetched(self):
        def said(network, gigabytes, *extra):
            with tempfile.TemporaryDirectory() as home:
                asked = l1_launch.parser().parse_args(["--rpc-listen", "1", "--peers", "0"])
                machine = {"memory": gigabytes << 30, "cores": 16, "sizes": launch.sizing(16, gigabytes << 30, True, l1_launch.trie_mb(network, home), True)}
                words = l1_launch.command(self.binary, network, home, "", asked, list(extra), machine)
                ended = subprocess.run(words, capture_output=True, text=True, timeout=60)
                self.assertNotEqual(ended.returncode, 0)
                return machine["sizes"]["fits"], ended.stdout + ended.stderr

        for network, least in (("hoodi", 8), ("sepolia", 10), ("ethereum", 14)):
            for gigabytes in (6, 8, 10, 12, 14, 16, 24, 32, 48, 125):
                fits, told = said(network, gigabytes)
                self.assertEqual(fits, gigabytes >= least, (network, gigabytes))
                if fits:
                    self.assertIn("holds no state of " + network, told)
            self.assertIn("the node may need", said(network, 64, "--memory-mb", "6000")[1])

    def test_forks_and_forkchoice(self):
        given = os.environ.get("SW_ETHEREUM_FORKS", "")
        tests = tests_of(given) if given else self.tests
        only = os.environ.get("SW_ETHEREUM_ONLY", "")
        tests = [(title, test) for title, test in tests if only in title]
        with ThreadPoolExecutor(int(os.environ.get("SW_ETHEREUM_JOBS", "2"))) as pool:
            results = list(pool.map(lambda pair: self.play(*pair), tests))
        faults = [fault for _, _, fault in results if fault]
        cut = [reason for _, reason, _ in results if reason]
        if given:
            print("tests=%d steps=%d cut=%s faults=%d" % (len(results), sum(done for done, _, _ in results), {reason: cut.count(reason) for reason in sorted(set(cut))}, len(faults)))
        else:
            self.assertEqual(cut, [])
        self.assertEqual(faults, [], "\n".join(faults))
        self.assertTrue(results)

    def test_a_killed_node_goes_on_from_a_block_it_had(self):
        for title, test in self.tests:
            way = line_of(test)
            for how in (signal.SIGTERM, signal.SIGKILL):
                with Room(self.binary, test, "--persist-every", "2") as node:
                    walk = Walk(node, test)
                    for name in way:
                        self.assertEqual(walk.block(name)["result"]["status"], "VALID", title)
                        self.assertEqual(walk.choose(name)["result"]["payloadStatus"]["status"], "VALID", title)
                    last = self.head(node)
                    if how == signal.SIGTERM:
                        node.process.send_signal(how)
                        time.sleep(0.005)
                    node.stop(how)
                    self.assertEqual(node.process.returncode, 0 if how == signal.SIGTERM else -signal.SIGKILL)
                    node.start()
                    again = self.head(node)
                    known = [walk.hashes[name] for name in ["genesis"] + way]
                    self.assertIn(again["hash"], known)
                    if how == signal.SIGTERM:
                        self.assertEqual(again["hash"], last["hash"])
                    for name in way[known.index(again["hash"]):]:
                        self.assertEqual(walk.block(name)["result"]["status"], "VALID", title)
                    self.assertEqual(walk.choose(way[-1])["result"]["payloadStatus"]["status"], "VALID", title)
                    self.assertEqual(self.head(node)["hash"], last["hash"])

    def head(self, node):
        return node.call("eth_getBlockByNumber", "latest", False, public=True)

    def test_blocks_in_the_wrong_order_are_joined(self):
        title, test = self.tests[0]
        way = line_of(test)
        with Room(self.binary, test) as node:
            walk = Walk(node, test)
            for name in way[:0:-1]:
                self.assertEqual(walk.block(name)["result"]["status"], "SYNCING")
            self.assertEqual(walk.choose(way[-1])["result"]["payloadStatus"]["status"], "SYNCING")
            self.assertEqual(walk.block(way[0])["result"]["status"], "VALID")
            deadline = time.time() + 20
            while walk.choose(way[-1])["result"]["payloadStatus"]["status"] != "VALID":
                self.assertLess(time.time(), deadline)
                time.sleep(0.02)
            self.assertEqual(self.head(node)["hash"], walk.hashes[way[-1]])

    def test_the_engine_answers_what_it_cannot_do(self):
        title, test = self.tests[1]
        way = line_of(test)
        with Room(self.binary, test) as node:
            walk = Walk(node, test)
            offered = node.call("engine_exchangeCapabilities", [])
            for name in ("engine_newPayloadV4", "engine_newPayloadV5", "engine_forkchoiceUpdatedV3", "engine_forkchoiceUpdatedV4", "engine_getPayloadBodiesByHashV1"):
                self.assertIn(name, offered)
            for name in way:
                walk.block(name)
            walk.choose(way[-1], version="4")
            hashes = [walk.hashes[name] for name in way]
            bodies = node.call("engine_getPayloadBodiesByHashV1", hashes + ["0x" + "11" * 32])
            sent = [test["blocks"][name]["payload"]["params"][0]["transactions"] for name in way]
            self.assertEqual([body["transactions"] for body in bodies[:-1]], sent)
            self.assertIsNone(bodies[-1])
            bodies = node.call("engine_getPayloadBodiesByRangeV1", "0x1", hex(len(way) + 5))
            self.assertEqual([body["transactions"] for body in bodies], sent)
            self.assertEqual(node.call("engine_getBlobsV2", ["0x01" + "22" * 31]), None)
            self.assertEqual(node.raw_call("engine_getPayloadV5", "0x0000000000000001")["error"]["code"], -38001)
            wrong = "3" if test["network"].startswith("Amsterdam") else "5"
            self.assertIn("error", node.raw_call("engine_newPayloadV" + wrong, *test["blocks"][way[0]]["payload"]["params"]))

    def test_a_reorg_deeper_than_what_can_be_undone_is_refused(self):
        test = next(test for title, test in self.tests if "test_storage_across_multi_block_reorgs" in title)
        with Room(self.binary, test, "--undo-blocks", "2") as node:
            walk = Walk(node, test)
            for name in ("a1", "a2"):
                self.assertEqual(walk.block(name)["result"]["status"], "VALID")
            self.assertEqual(walk.choose("a2")["result"]["payloadStatus"]["status"], "VALID")
            self.assertEqual(walk.block("b1")["result"]["status"], "VALID")
            for name in ("b2", "b3"):
                self.assertEqual(walk.block(name)["result"]["status"], "VALID")
                self.assertEqual(walk.choose(name)["result"]["payloadStatus"]["status"], "VALID")
            self.assertEqual(walk.choose("a2")["error"]["code"], -38006)
            self.assertEqual(self.head(node)["hash"], walk.hashes["b3"])
            self.assertEqual(walk.choose("b3")["result"]["payloadStatus"]["status"], "VALID")

    def test_the_engine_refuses_what_does_not_fit(self):
        test = next(test for _, test in self.tests if test["network"] == "Osaka")
        way = line_of(test)
        with Room(self.binary, test) as node:
            walk = Walk(node, test)
            payload, hashes, root, requests = test["blocks"][way[0]]["payload"]["params"]
            wrong = node.call("engine_newPayloadV4", payload, hashes + ["0x01" + "22" * 31], root, requests)
            self.assertEqual((wrong["status"], wrong["latestValidHash"]), ("INVALID", None))
            later = dict(payload, blockAccessList="0xc0", slotNumber="0x1")
            self.assertEqual(node.raw_call("engine_newPayloadV5", later, hashes, root, requests)["error"]["code"], -38005)
            self.assertEqual(walk.block(way[0])["result"]["status"], "VALID")
            wish = {"timestamp": payload["timestamp"], "prevRandao": ZERO, "suggestedFeeRecipient": "0x" + "00" * 20, "withdrawals": [], "parentBeaconBlockRoot": ZERO}
            self.assertEqual(walk.choose(way[0], attributes=wish)["error"]["code"], -38003)
            self.assertEqual(self.head(node)["hash"], walk.hashes[way[0]])
            wish["timestamp"] = hex(int(payload["timestamp"], 16) + 1)
            told = walk.choose(way[0], attributes=wish)["result"]
            self.assertEqual(told["payloadStatus"]["status"], "VALID")
            self.assertEqual(node.raw_call("engine_getPayloadV6", told["payloadId"])["error"]["code"], -38005)
            self.assertEqual(node.raw_call("engine_getPayloadV5", "0x0000000000000001")["error"]["code"], -38001)
            answer = node.call("engine_getPayloadV5", told["payloadId"])
            self.assertEqual((answer["executionPayload"]["parentHash"], answer["executionPayload"]["transactions"]), (walk.hashes[way[0]], []))
            self.assertEqual((answer["blockValue"], answer["shouldOverrideBuilder"]), ("0x0", False))
            self.assertEqual(answer["blobsBundle"], {"commitments": [], "proofs": [], "blobs": []})
            again = node.call("engine_newPayloadV4", answer["executionPayload"], [], ZERO, answer["executionRequests"])
            self.assertEqual(again["status"], "VALID")
            self.assertEqual(node.raw_call("engine_getBlobsV1", [])["error"]["code"], -38005)
            self.assertEqual(node.call("engine_getBlobsV3", ["0x01" + "22" * 31]), [None])
            self.assertEqual(node.call("txpool_status", public=True), {"pending": "0x0", "queued": "0x0"})
            wish["timestamp"] = hex(int(payload["timestamp"], 16) + 2)
            self.assertEqual(node.call("engine_newPayloadV4", answer["executionPayload"], [], ZERO, answer["executionRequests"])["status"], "VALID")
            other = walk.choose(way[0], attributes=wish)["result"]["payloadId"]
            self.assertNotEqual(other, told["payloadId"])
            answer_late = node.call("engine_getPayloadV5", other)
            late = answer_late["executionPayload"]
            self.assertEqual(node.call("engine_newPayloadV4", late, [], ZERO, answer_late["executionRequests"])["status"], "VALID")
            self.assertEqual((late["parentHash"], late["timestamp"]), (walk.hashes[way[0]], wish["timestamp"]))
            walk.hashes["built"] = answer["executionPayload"]["blockHash"]
            self.assertEqual(walk.choose("built", "built", "built")["result"]["payloadStatus"]["status"], "VALID")
            wish["timestamp"] = hex(int(payload["timestamp"], 16) + 9)
            behind = walk.choose(way[0], "built", "built", attributes=wish)["result"]
            self.assertEqual((behind["payloadStatus"]["status"], behind["payloadId"]), ("VALID", None))
            self.assertEqual(self.head(node)["hash"], walk.hashes["built"])

    def test_a_reorg_brings_a_transaction_back_into_the_pool_and_the_next_block(self):
        test = next(test for _, test in self.tests if test["network"] == "Osaka")
        way = line_of(test)
        name = way[-1]
        payload = test["blocks"][name]["payload"]["params"][0]
        parent = test["blocks"][name]["parent"]
        with Room(self.binary, test) as node:
            walk = Walk(node, test)
            for each in way:
                self.assertEqual(walk.block(each)["result"]["status"], "VALID")
                self.assertEqual(walk.choose(each)["result"]["payloadStatus"]["status"], "VALID")
            pending = lambda: int(node.call("txpool_status", public=True)["pending"], 16)
            self.assertEqual((pending(), len(payload["transactions"])), (0, 1))
            wish = {"timestamp": payload["timestamp"], "prevRandao": ZERO, "suggestedFeeRecipient": "0x" + "00" * 20, "withdrawals": [], "parentBeaconBlockRoot": ZERO}
            told = walk.choose(parent, attributes=wish)["result"]
            self.assertEqual(told["payloadStatus"]["status"], "VALID")
            wait_until(lambda: pending() == len(payload["transactions"]))
            built = node.call("engine_getPayloadV5", told["payloadId"])["executionPayload"]
            self.assertEqual(sorted(built["transactions"]), sorted(payload["transactions"]))
            self.assertEqual(walk.choose(name)["result"]["payloadStatus"]["status"], "VALID")
            wait_until(lambda: pending() == 0)

    def test_the_metrics_time_each_block_that_arrives_once(self):
        test = next(test for _, test in self.tests if test["network"] == "Osaka")
        with Room(self.binary, test) as node:
            walk = Walk(node, test)
            for name in line_of(test) + line_of(test)[-1:]:
                self.assertEqual(walk.block(name)["result"]["status"], "VALID")
            page = node.metrics()
            for name in ("sidewinder_block_receive_to_commit_seconds_count", "sidewinder_block_execution_seconds_count"):
                self.assertEqual(int(page[name]), len(line_of(test)), name)
            self.assertIn("sidewinder_jit_code_bytes", page)

    def test_a_transaction_reaches_the_pool_and_the_block_of_another_node(self):
        test = next(test for _, test in self.tests if test["network"] == "Osaka")
        name = line_of(test)[-1]
        payload, parent = test["blocks"][name]["payload"]["params"][0], test["blocks"][name]["parent"]
        port = free_port()
        with Room(self.binary, test, "--peers", "2", "--p2p-port", str(port)) as first:
            with open(os.path.join(first.directory, "node", "p2p-secret")) as kept_secret:
                key = public_key(int(kept_secret.read(), 16))
            os.mkdir(os.path.join(first.directory, "other"))
            with open(os.path.join(first.directory, "other", "peers"), "w") as out:
                out.write("enode://%s@127.0.0.1:%d\n" % (key, port))
            second = EthereumNode(self.binary, first.directory, "other", ["--peers", "2", "--p2p-port", str(free_port())])
            try:
                walks = [Walk(node, test) for node in (first, second)]
                for walk in walks:
                    for each in line_of(test)[:-1]:
                        self.assertEqual(walk.block(each)["result"]["status"], "VALID")
                    self.assertEqual(walk.choose(parent)["result"]["payloadStatus"]["status"], "VALID")
                pending = lambda: int(second.call("txpool_status", public=True)["pending"], 16)
                self.assertEqual((pending(), len(payload["transactions"])), (0, 1))
                first.call("eth_sendRawTransaction", payload["transactions"][0], public=True)
                wait_until(lambda: pending() == 1)
                wish = {"timestamp": payload["timestamp"], "prevRandao": ZERO, "suggestedFeeRecipient": "0x" + "00" * 20, "withdrawals": [], "parentBeaconBlockRoot": ZERO}
                told = walks[1].choose(parent, attributes=wish)["result"]
                built = second.call("engine_getPayloadV5", told["payloadId"])["executionPayload"]
                self.assertEqual(built["transactions"], payload["transactions"])
            finally:
                second.stop()


if __name__ == "__main__":
    if sys.argv[1:2] == ["pick"]:
        pick(sys.argv[2])
    else:
        unittest.main()
