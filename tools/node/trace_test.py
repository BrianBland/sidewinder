import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ethereum_test
import state_test
import ws_test
from history_test import PRUNED, Node

CHAIN = os.environ.get("SW_HISTORY_CHAIN", "")
BLOCKS = int(os.environ.get("SW_HISTORY_BLOCKS", "0")) or (60 if CHAIN else 240)
KNOWN = os.environ.get("SW_TRACES_KNOWN", "")
WRITTEN_OTHERWISE = re.compile(r"^calls.*logs\[\d+\]\.index: |codeHash is only in ours$|^flat\[\d+\]\.result\[0\]\.result\.gasUsed: |^flat.*\.error: (execution reverted is not Reverted|out of gas is not Out of gas)$|^diff.*\.post\.0x[0-9a-f]{40} is only in ours$")
NOTHING = "0x" + "00" * 32
REFUSED = -32000
TOO_LARGE = -32005
CALLS = {"tracer": "callTracer", "tracerConfig": {"withLog": True}}
DIFFERENCE = {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}}


def folded(call, found):
    found.append(call)
    for inner in call.get("calls", []):
        folded(inner, found)
    return found


def differences(ours, theirs, path=""):
    if isinstance(ours, dict) and isinstance(theirs, dict):
        for name in sorted(ours.keys() | theirs.keys()):
            if name not in ours or name not in theirs:
                yield f"{path}.{name} is only in {'theirs' if name in theirs else 'ours'}"
            else:
                yield from differences(ours[name], theirs[name], f"{path}.{name}")
    elif isinstance(ours, list) and isinstance(theirs, list) and len(ours) == len(theirs):
        for at, (one, two) in enumerate(zip(ours, theirs)):
            yield from differences(one, two, f"{path}[{at}]")
    elif ours != theirs:
        yield f"{path}: {str(ours)[:200]} is not {str(theirs)[:200]}"


class Traces(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.mkdtemp(prefix="sw-trace-test-")
        cls.addClassCleanup(shutil.rmtree, cls.home, ignore_errors=True)
        cls.binary = ws_test.node_binary()
        cls.chain = CHAIN or os.path.join(cls.home, "chain.txt")
        if not CHAIN:
            state_test.made_chain(cls.chain, BLOCKS + 1)
        cls.node = cls.started("node", "--rpc-max-response-mb", "512", "--memory-mb", "16384")
        cls.addClassCleanup(cls.node.close)
        cls.node.finished()
        link = http.client.HTTPConnection("127.0.0.1", cls.node.port, timeout=120)
        cls.last = int(json.loads(cls.node.ask(link, "eth_blockNumber"))["result"], 16)
        cls.first = cls.last - BLOCKS + 2
        link.close()

    @classmethod
    def started(cls, name, *extra, **options):
        return Node(cls.binary, cls.chain, os.path.join(cls.home, name), "--rpc-workers", "3", *extra, count=BLOCKS, **options)

    def setUp(self):
        self.link = http.client.HTTPConnection("127.0.0.1", self.node.port, timeout=120)
        self.addCleanup(self.link.close)

    def answer(self, method, *params, node=None, link=None):
        return json.loads((node or self.node).ask(link or self.link, method, *params))

    def result(self, method, *params, **options):
        answer = self.answer(method, *params, **options)
        self.assertIn("result", answer, (method, str(params)[:200], str(answer)[:300]))
        return answer["result"]

    def error(self, method, *params, **options):
        answer = self.answer(method, *params, **options)
        self.assertIn("error", answer, (method, str(params)[:200], str(answer)[:300]))
        return answer["error"]["code"], answer["error"]["message"]

    def blocks(self, step=1):
        for number in range(self.first, self.last + 1, step):
            yield number, self.result("eth_getBlockByNumber", hex(number), False)

    def test_calls_agree_with_receipts(self):
        inner = 0
        for number, block in self.blocks():
            traced = self.result("debug_traceBlockByNumber", hex(number), CALLS)
            self.assertEqual([one["txHash"] for one in traced], block["transactions"])
            self.assertEqual(self.result("debug_traceBlockByHash", block["hash"], CALLS), traced)
            for one, receipt in zip(traced, self.result("eth_getBlockReceipts", hex(number)), strict=True):
                call = one["result"]
                self.assertEqual((call["gasUsed"], "error" not in call, call["from"]), (receipt["gasUsed"], receipt["status"] == "0x1", receipt["from"]))
                logs = sorted((log for frame in folded(call, []) for log in frame.get("logs", [])), key=lambda log: int(log["index"], 16))
                self.assertEqual([(log["index"], log["address"], log["topics"], log["data"]) for log in logs], [(log["logIndex"], log["address"], log["topics"], log["data"]) for log in receipt["logs"]])
                inner += len(folded(call, [])) - 1
        self.assertGreater(inner, BLOCKS)

    def test_a_transaction_alone_and_its_block_say_the_same(self):
        for number, block in self.blocks(step=5):
            for options in (CALLS, DIFFERENCE, {"tracer": "flatCallTracer"}, {"enableMemory": True, "limit": 100_000}):
                whole = self.result("debug_traceBlockByNumber", hex(number), options)
                alone = [self.result("debug_traceTransaction", name, options) for name in reversed(block["transactions"])]
                self.assertEqual([one["result"] for one in whole], alone[::-1])

    def test_differences_lead_from_block_to_block(self):
        fields = {"balance": "eth_getBalance", "nonce": "eth_getTransactionCount", "code": "eth_getCode"}
        checked = 0
        for number, block in self.blocks(step=3):
            state, ends = {}, set()
            for one in self.result("debug_traceBlockByNumber", hex(number), DIFFERENCE):
                before, after = one["result"]["pre"], one["result"]["post"]
                for address, held in before.items():
                    known = state.setdefault(address, {})
                    for name in fields:
                        if name in held:
                            self.assertEqual(known.setdefault(name, held[name]), held[name], (number, address, name))
                    if address not in after:
                        ends.add(address)
                    for slot, value in held.get("storage", {}).items():
                        self.assertEqual(known.setdefault(slot, value), value, (number, address, slot))
                        if slot not in after.get(address, {}).get("storage", {}):
                            known[slot] = "0x" + "00" * 32
                for address, held in after.items():
                    if held.get("codeHash") == NOTHING:
                        ends.add(address)
                        continue
                    ends.discard(address)
                    known = state.setdefault(address, {})
                    known.update({name: held[name] for name in fields if name in held})
                    known.update(held.get("storage", {}))
            for address, known in list(state.items())[:40]:
                if address in ends:
                    continue
                for name, value in known.items():
                    if name in ("balance", "nonce", "code"):
                        said = self.result(fields[name], address, hex(number))
                        self.assertEqual(int(said, 16) if name == "nonce" else said, value, (number, address, name))
                    else:
                        self.assertEqual(self.result("eth_getStorageAt", address, name, hex(number)), value, (number, address, name))
                    checked += 1
        self.assertGreater(checked, 5 * BLOCKS // 3)

    def test_calls_traced_and_untraced_give_the_same(self):
        for asked in state_test.probes():
            for number in (self.first, self.last):
                plain = self.answer("eth_call", asked, hex(number))
                if plain.get("error", {}).get("code") == PRUNED:
                    self.assertEqual(self.error("debug_traceCall", asked, hex(number), {"tracer": "callTracer"})[0], PRUNED)
                    continue
                traced = self.result("debug_traceCall", asked, hex(number), {"tracer": "callTracer"})
                self.assertEqual(int(self.result("eth_createAccessList", asked, hex(number))["gasUsed"], 16) > 0, True)
                if "result" in plain:
                    self.assertEqual(traced.get("output", "0x"), plain["result"])
                else:
                    self.assertIn("error", traced)

    def test_refusals(self):
        block = self.result("eth_getBlockByNumber", hex(self.last), False)
        name, nowhere = block["transactions"][0], "0x" + "12" * 32
        self.assertEqual(self.error("debug_traceTransaction", name, {"tracer": "{result: function() { return 1 }, fault: function() {}}"}), (REFUSED, "JavaScript tracers are not supported"))
        self.assertEqual(self.error("debug_traceTransaction", name, {"tracer": "sizeTracer"}), (REFUSED, "tracer not found: sizeTracer"))
        self.assertEqual(self.error("debug_traceTransaction", name, {"timeout": "1ns"}), (REFUSED, "execution timeout"))
        self.assertEqual(self.error("debug_traceTransaction", nowhere)[0], REFUSED)
        self.assertEqual(self.error("debug_traceCall", {}, hex(self.last), {"stateOverrides": {"0x" + "11" * 20: {"balance": "0x1"}}}), (REFUSED, "state and block overrides are not supported"))
        self.assertIn(self.error("debug_traceBlockByNumber", hex(self.first - 1000 if CHAIN else 0))[0], (PRUNED, REFUSED))

    def test_a_small_bound_holds(self):
        node = self.started("small", "--rpc-max-response-mb", "1")
        self.addCleanup(node.close)
        node.finished()
        link = http.client.HTTPConnection("127.0.0.1", node.port, timeout=120)
        self.addCleanup(link.close)
        loop = {"data": "0x5b5f5f52600056", "gas": hex(20_000_000)}
        self.assertEqual(self.error("debug_traceCall", loop, "latest", {"enableMemory": True}, node=node, link=link)[0], TOO_LARGE)
        self.assertEqual(self.answer("eth_blockNumber", node=node, link=link)["result"], hex(self.last))

    def test_right_while_the_head_moves(self):
        known = {number: self.result("debug_traceBlockByNumber", hex(number), CALLS) for number, _ in self.blocks()}
        node = self.started("moving", "--replay-pace-ms", "60")
        self.addCleanup(node.close)
        wrong, asked = [], []

        def asks(salt):
            link = http.client.HTTPConnection("127.0.0.1", node.port, timeout=120)
            head = 0
            while head < self.last and not wrong:
                head = int(self.answer("eth_blockNumber", node=node, link=link)["result"] or "0x0", 16)
                if head < self.first + 5:
                    continue
                number = max(self.first + 1, head - salt)
                answer = self.answer("debug_traceBlockByNumber", hex(number), CALLS, node=node, link=link)
                if answer.get("result") != known[number]:
                    wrong.append((number, str(answer)[:300]))
                asked.append(number)
            link.close()

        threads = [threading.Thread(target=asks, args=(salt,)) for salt in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(wrong, [])
        self.assertGreater(len(asked), 40)

    @unittest.skipUnless(KNOWN, "SW_TRACES_KNOWN names a directory of answers of another node")
    def test_answers_of_another_node(self):
        questions = {
            "calls": ("debug_traceBlockByNumber", CALLS), "diff": ("debug_traceBlockByNumber", DIFFERENCE),
            "before": ("debug_traceBlockByNumber", {"tracer": "prestateTracer"}), "flat": ("debug_traceBlockByNumber", {"tracer": "flatCallTracer"}),
            "selectors": ("debug_traceBlockByNumber", {"tracer": "4byteTracer"}),
        }
        compared, told, bodies = 0, [], 0
        for number in sorted(int(name) for name in os.listdir(KNOWN) if name.isdigit()):
            if not self.first <= number <= self.last:
                continue
            for name, (method, *options) in questions.items():
                path = os.path.join(KNOWN, str(number), name + ".json")
                if os.path.exists(path):
                    with open(path) as file:
                        theirs = json.load(file)
                    told += [f"{number} {name}{line}" for line in differences(self.result(method, hex(number), *options), theirs) if not WRITTEN_OTHERWISE.search(name + line)]
                    bodies += len(theirs)
                    compared += 1
        self.assertGreater(compared, 0)
        self.assertGreater(bodies, compared)
        self.assertEqual(told, [], f"{len(told)} differences")


class TracesOfEthereum(unittest.TestCase):
    def test_blocks_of_every_fork(self):
        binary, amsterdam, transactions = ws_test.node_binary(), 0, 0
        for title, test in ethereum_test.kept():
            with ethereum_test.Room(binary, test) as node:
                walk = ethereum_test.Walk(node, test)
                way = ethereum_test.line_of(test)
                for name in way:
                    self.assertEqual(walk.block(name)["result"]["status"], "VALID", title)
                self.assertEqual(walk.choose(way[-1])["result"]["payloadStatus"]["status"], "VALID", title)
                result = lambda method, *params: node.call(method, *params, public=True)
                for name in way:
                    block = result("eth_getBlockByHash", walk.hashes[name], False)
                    number = block["number"]
                    amsterdam += "blockAccessListHash" in block
                    traced = {}
                    for options in (CALLS, DIFFERENCE, {}):
                        asked = json.dumps(options)
                        traced[asked] = result("debug_traceBlockByNumber", number, options)
                        self.assertEqual([one["txHash"] for one in traced[asked]], block["transactions"])
                        self.assertEqual(result("debug_traceBlock", result("debug_getRawBlock", number), options), traced[asked], (title, name))
                        alone = [result("debug_traceTransaction", one, options) for one in block["transactions"][::-1]]
                        self.assertEqual([one["result"] for one in traced[asked]], alone[::-1], (title, name))
                    transactions += len(block["transactions"])
                    for one, receipt in zip(traced[json.dumps(CALLS)], result("eth_getBlockReceipts", number), strict=True):
                        call = one["result"]
                        self.assertEqual((call["gasUsed"], "error" not in call, call["from"]), (receipt["gasUsed"], receipt["status"] == "0x1", receipt["from"]), (title, name))
                        self.assertEqual(sum(len(frame.get("logs", [])) for frame in folded(call, [])), len(receipt["logs"]))
                    last = {}
                    for one in traced[json.dumps(DIFFERENCE)]:
                        for address, held in one["result"]["post"].items():
                            last.setdefault(address, {}).update({key: value for key, value in held.items() if key in ("balance", "nonce")})
                    for address, held in last.items():
                        if "nonce" in held:
                            self.assertEqual(int(result("eth_getTransactionCount", address, number), 16), held["nonce"], (title, name, address))
                        if "balance" in held and address not in [one["address"] for one in block["withdrawals"]]:
                            self.assertEqual(result("eth_getBalance", address, number), held["balance"], (title, name, address))
        self.assertGreater(amsterdam, 3)
        self.assertGreater(transactions, 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
