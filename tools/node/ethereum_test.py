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
sys.path[:0] = [here, os.path.dirname(here)]
from ethereum import Key, keccak, rlp_bytes, rlp_list, rlp_uint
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
NOT_BUILT = {"code": -38003, "message": "this node does not build Ethereum blocks"}
BLOCK_FORKS = ["homestead", "eip150", "eip155", "eip158", "byzantium", "constantinople", "petersburg", "istanbul", "berlin", "london"]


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
            self.binary, "run", "--network", "ethereum", "--genesis", os.path.join(self.directory, self.genesis), "--datadir", os.path.join(self.directory, self.name),
            "--engine-listen", "127.0.0.1:%d" % engine_port, "--rpc-listen", "127.0.0.1:%d" % http_port, "--engine-jwt", os.path.join(self.directory, "jwt"),
            "--pool-mb", "64", "--arena-mb", "512", "--value-mb", "1", "--root-memo-mb", "1", "--root-lanes", "1", "--jobs", "2", "--rpc-workers", "2",
            "--rpc-history-gb", "1", "--state-history-gb", "1", "--txpool-mb", "16", "--txpool-blob-mb", "32", "--min-tip", "1",
            "--jit", "16", "--jit-mb", "64", "--peers", "0", "--metrics", "127.0.0.1:0",
        ] + (self.extra if extra is None else list(extra))

    def start(self):
        for _ in range(4):
            try:
                return super().start()
            except RuntimeError as error:
                if "another program uses that port" not in str(error):
                    raise
        return super().start()

    def metrics(self):
        place = re.search(r"metrics\tlistening\t(\S+)", self.since_start()).group(1)
        with urllib.request.urlopen("http://%s/metrics" % place, timeout=10) as page:
            return dict(line.rsplit(" ", 1) for line in page.read().decode().splitlines() if not line.startswith("#"))


class Unsupported(Exception):
    pass


class Walk:
    def __init__(self, node, test):
        self.node, self.test, self.done = node, test, 0
        self.hashes = {"zero": ZERO, "genesis": test["genesisBlockHeader"]["hash"], "null": None}
        for name, block in test["blocks"].items():
            self.hashes[name] = block["payload"]["params"][0]["blockHash"]

    def fail(self, step, heard):
        raise AssertionError("%s: heard %s" % (json.dumps({key: value for key, value in step.items() if key != "branches"})[:600], json.dumps(heard)[:400]))

    def block(self, name):
        payload = self.test["blocks"][name]["payload"]
        return self.node.raw_call("engine_newPayloadV" + payload["newPayloadVersion"], *payload["params"])

    def choose(self, head, safe="zero", finalized="zero", version=None, attributes=None):
        state = {"headBlockHash": self.hashes[head], "safeBlockHash": self.hashes[safe], "finalizedBlockHash": self.hashes[finalized]}
        return self.node.raw_call("engine_forkchoiceUpdatedV" + (version or "3"), state, attributes)

    def answered(self, step, reply):
        for wanted in step["expect"]:
            if step.get("payloadAttributes") and wanted.get("status") == "VALID":
                if reply.get("error") == NOT_BUILT:
                    return wanted
                continue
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
            if result.get("payloadId") is not None:
                continue
            return wanted
        self.fail(step, reply)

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
                reply = self.choose(step["head"], step["safe"], step["finalized"], step["version"], step.get("payloadAttributes"))
            wanted = self.answered(step, reply)
            self.walk((step.get("branches") or {}).get(wanted["id"], []))
        elif kind == "getPayload":
            heard = self.node.raw_call("engine_getPayloadV" + step["version"], "0x0000000000000001")
            if heard.get("error", {}).get("code") != -38001:
                self.fail(step, heard)
            raise Unsupported("a block to build")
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


EMPTY_ROOT = "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
NO_UNCLES = "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"
NO_REQUESTS = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
WITHOUT_SYSTEM = ("0x0000f90827f1c53a10cb7a02335b175320002935", "0x000f3df6d732807ef1319fb7b8bb8522d0beac02")


def empty_blocks(genesis, first, parent, count, extra):
    words = lambda *hashes: [rlp_bytes(bytes.fromhex(text.removeprefix("0x"))) for text in hashes]
    gas, out = int(genesis["gasLimit"], 16), []
    for number in range(first, first + count):
        fields = words(parent, NO_UNCLES, "00" * 20, genesis["stateRoot"], EMPTY_ROOT, EMPTY_ROOT, "00" * 256) + [rlp_uint(value) for value in (0, number, gas, 0, 12 * number)]
        fields += [rlp_bytes(extra)] + words(ZERO, "00" * 8) + [rlp_uint(7)] + words(EMPTY_ROOT) + [rlp_uint(0), rlp_uint(0)] + words(ZERO, NO_REQUESTS)
        found = "0x" + keccak(rlp_list(fields)).hex()
        out.append({"parentHash": parent, "feeRecipient": "0x" + "00" * 20, "stateRoot": genesis["stateRoot"], "receiptsRoot": "0x" + EMPTY_ROOT, "logsBloom": "0x" + "00" * 256,
                    "prevRandao": ZERO, "blockNumber": hex(number), "gasLimit": hex(gas), "gasUsed": "0x0", "timestamp": hex(12 * number), "extraData": "0x" + extra.hex(), "baseFeePerGas": "0x7",
                    "blockHash": found, "transactions": [], "withdrawals": [], "blobGasUsed": "0x0", "excessBlobGas": "0x0"})
        parent = found
    return out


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
        def look(network, gigabytes):
            with tempfile.TemporaryDirectory() as home:
                command = [self.binary, "check", "--network", network, "--datadir", home, "--memory-gb", str(gigabytes), "--rpc-listen", "1"]
                said = subprocess.run(command, capture_output=True, text=True, timeout=60).stdout
                return re.search(r"^(ok|FAIL) +memory +(.*)$", said, re.M).groups()

        for network, least in (("hoodi", 8), ("sepolia", 10), ("ethereum", 14)):
            for gigabytes in (6, 8, 10, 12, 14, 16, 24, 32, 48, 125):
                mark, told = look(network, gigabytes)
                self.assertEqual(mark, "ok" if gigabytes >= least else "FAIL", (network, gigabytes, told))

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
                with Room(self.binary, test, "--persist-every", "2", "--persist-seconds", "0") as node:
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

    def test_a_node_changes_to_another_branch_right_after_a_restart(self):
        test = next(test for title, test in self.tests if "test_storage_across_multi_block_reorgs" in title)
        with Room(self.binary, test) as node:
            walk = Walk(node, test)
            for name in ("a1", "a2"):
                self.assertEqual(walk.block(name)["result"]["status"], "VALID")
                self.assertEqual(walk.choose(name)["result"]["payloadStatus"]["status"], "VALID")
            node.stop(signal.SIGTERM)
            node.start()
            for name in ("b1", "b2", "b3"):
                self.assertEqual(walk.block(name)["result"]["status"], "VALID")
            self.assertEqual(walk.choose("b3").get("result", {}).get("payloadStatus", {}).get("status"), "VALID", "the branch was not taken")
            self.assertEqual(self.head(node)["hash"], walk.hashes["b3"])
            self.assertEqual(walk.block("a1")["result"]["status"], "VALID")
            self.assertEqual(walk.block("a2")["result"]["status"], "VALID")
            self.assertEqual(walk.choose("a2")["result"]["payloadStatus"]["status"], "VALID")
            self.assertEqual(self.head(node)["hash"], walk.hashes["a2"])

    def test_a_node_killed_on_a_long_way_back_ends_it_at_the_next_start(self):
        test = next(test for _, test in self.tests if test["network"] == "Osaka")
        test = dict(test, network="Prague", pre={address: account for address, account in test["pre"].items() if address not in WITHOUT_SYSTEM})
        with Room(self.binary, test) as node:
            genesis = node.raw_call("eth_getBlockByNumber", "0x0", False, public=True)["result"]
            extend = lambda block: self.assertIn('"VALID"', json.dumps(node.raw_call("engine_newPayloadV4", block, [], ZERO, [])))
            choose = lambda block: self.assertIn('"VALID"', json.dumps(node.raw_call("engine_forkchoiceUpdatedV3", {"headBlockHash": block["blockHash"], "safeBlockHash": ZERO, "finalizedBlockHash": ZERO}, None)))
            ours = empty_blocks(genesis, 1, genesis["hash"], 700, b"ours")
            theirs = empty_blocks(genesis, 11, ours[9]["blockHash"], 3, b"theirs")
            for block in ours:
                extend(block)
                choose(block)
            node.stop(signal.SIGTERM)
            data, kept = (os.path.join(node.directory, name) for name in (node.name, "kept"))
            shutil.copytree(data, kept)
            images = [os.path.join(data, "head.tops" + end) for end in ("0", "1")]
            for saves, file in enumerate(sorted(images, key=lambda file: os.path.exists(file) and os.path.getmtime(file))):
                shutil.rmtree(data)
                shutil.copytree(kept, data)
                node.start()
                had = os.path.exists(file)
                if had:
                    os.rename(file, file + ".kept")
                os.mkdir(file)
                with ThreadPoolExecutor(1) as pool:
                    pool.submit(node.raw_call, "engine_newPayloadV4", theirs[0], [], ZERO, [])
                    node.process.wait(timeout=60)
                self.assertEqual(node.since_start().count("\tpersist_done\t"), saves)
                node.stop()
                os.rmdir(file)
                if had:
                    os.rename(file + ".kept", file)
                node.start()
                opened = int(re.search(r"coil\thead\t(\d+)", node.since_start()).group(1))
                self.assertEqual(opened, [700, 444][saves])
                self.assertEqual(self.head(node)["hash"], ours[[699, 9][saves]]["blockHash"])
                for block in theirs:
                    extend(block)
                choose(theirs[-1])
                self.assertEqual(self.head(node)["hash"], theirs[-1]["blockHash"])
                node.stop(signal.SIGKILL)

    def test_proofs_of_the_newest_blocks_are_those_their_heads_had(self):
        for title, test in self.tests:
            way, people = line_of(test), sorted(test["pre"])[:12]
            with Room(self.binary, test) as node:
                walk, known = Walk(node, test), []
                prove = lambda tag: [node.raw_call("eth_getProof", name, ["0x0", "0x1"], tag, public=True) for name in people]
                for name in way:
                    known.append(prove("latest"))
                    self.assertEqual(walk.block(name)["result"]["status"], "VALID", title)
                    self.assertEqual(walk.choose(name)["result"]["payloadStatus"]["status"], "VALID", title)
                known.append(prove("latest"))
                results = lambda answers: [answer.get("result") for answer in answers]
                for number, before in enumerate(known):
                    self.assertTrue(all(results(before)), title)
                    self.assertEqual(results(prove(hex(number))), results(before), (title, number))
                node.stop()
                node.start()
                for number in range(len(way)):
                    self.assertEqual({answer.get("error", {}).get("code") for answer in prove(hex(number))}, {4444}, (title, number))
                self.assertEqual(results(prove("latest")), results(known[-1]), title)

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
            wish = {"timestamp": hex(int(payload["timestamp"], 16) + 1), "prevRandao": ZERO, "suggestedFeeRecipient": "0x" + "00" * 20, "withdrawals": [], "parentBeaconBlockRoot": ZERO}
            walk.hashes["unknown"] = "0x" + "11" * 32
            syncing = walk.choose("unknown", attributes=wish)["result"]
            self.assertEqual((syncing["payloadStatus"]["status"], syncing["payloadId"]), ("SYNCING", None))
            self.assertEqual(walk.choose(way[0], way[0], way[0], attributes=wish)["error"], NOT_BUILT)
            self.assertEqual([walk.tag(tag) for tag in ("latest", "safe", "finalized")], [walk.hashes[way[0]]] * 3)
            self.assertEqual(walk.choose(way[0], attributes={})["error"], NOT_BUILT)
            for version in "3456":
                self.assertEqual(node.raw_call("engine_getPayloadV" + version, "0x0000000000000001")["error"]["code"], -38001)
            self.assertEqual(node.raw_call("engine_getBlobsV1", [])["error"]["code"], -38005)
            self.assertEqual(node.call("engine_getBlobsV3", ["0x01" + "22" * 31]), [None])
            self.assertEqual(node.call("txpool_status", public=True), {"pending": "0x0", "queued": "0x0"})

    def test_a_reorg_brings_a_transaction_back_into_the_pool(self):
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
            self.assertEqual(walk.choose(parent)["result"]["payloadStatus"]["status"], "VALID")
            wait_until(lambda: pending() == len(payload["transactions"]))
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

    def test_a_transaction_reaches_the_pool_of_another_node(self):
        test = next(test for _, test in self.tests if test["network"] == "Osaka")
        name = line_of(test)[-1]
        payload, parent = test["blocks"][name]["payload"]["params"][0], test["blocks"][name]["parent"]
        port = free_port()
        with Room(self.binary, test, "--peers", "2", "--p2p-port", str(port)) as first:
            place = os.path.join(first.directory, "node", "p2p-secret")
            wait_until(lambda: os.path.exists(place))
            with open(place) as kept_secret:
                key = Key(int(kept_secret.read(), 16)).public.hex()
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
                waiting = second.call("txpool_content", public=True)["pending"]
                self.assertEqual([tx["hash"] for txs in waiting.values() for tx in txs.values()], ["0x" + keccak(bytes.fromhex(payload["transactions"][0][2:])).hex()])
            finally:
                second.stop()


if __name__ == "__main__":
    if sys.argv[1:2] == ["pick"]:
        pick(sys.argv[2])
    else:
        unittest.main()
