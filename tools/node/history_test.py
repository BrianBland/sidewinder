import http.client
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ws_test

CHAIN = os.environ.get("SW_HISTORY_CHAIN", "")
BLOCKS = int(os.environ.get("SW_HISTORY_BLOCKS", "0")) or (400 if CHAIN else 240)
PRUNED = 4444
FEW_IN_MEMORY = ["--rpc-history", "8"]
ALL_IN_MEMORY = ["--rpc-history", "65536", "--rpc-history-gb", "0"]


def with_milliseconds(path):
    lines, sources = [], 0
    for line in open(path).read().splitlines():
        if line.startswith("tx ") and lines[-1].startswith("tx ") and lines[-2].startswith("block "):
            data = bytes.fromhex("86bdf394") + (200 * (sources % 5)).to_bytes(32, "big")
            fields = [(1 << 200 | sources).to_bytes(32, "big"), bytes.fromhex(ws_test.SENDER), bytes.fromhex("42" + "00" * 18 + "30")]
            body = [ws_test.rlp_bytes(field) for field in fields] + [ws_test.rlp_uint(number) for number in (0, 0, 1_000_000, 0)] + [ws_test.rlp_bytes(data)]
            lines.append("tx 7e" + ws_test.rlp_list(body).hex())
            sources += 1
        lines.append(line)
    with open(path, "w") as out:
        out.write("\n".join(lines) + "\n")


def fork_of(path, out, kept):
    blocks = 0
    with open(path) as lines, open(out, "w") as fork:
        for line in lines:
            if line.startswith("block "):
                blocks += 1
                if blocks > kept + 1:
                    fields = line.split(" ")
                    fields[7] = "ff" + fields[7][2:] if fields[7][:2] != "ff" else "00" + fields[7][2:]
                    line = " ".join(fields)
            fork.write(line)


class Node:
    def __init__(self, binary, chain, home, *extra, count=BLOCKS, linger=600_000):
        os.makedirs(home, exist_ok=True)
        self.log = os.path.join(home, "node.log")
        command = [binary, "run", "--jobs", "1", "--jit", "0", "--replay-chain", chain, "--datadir", home, "--count", str(count), "--replay-linger-ms", str(linger), "--rpc-listen", "127.0.0.1:0", *extra]
        with open(self.log, "w") as log:
            self.process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        self.port = int(self.wait_for(r"^I\trpc\tlistening\t.*:(\d+)$"))

    def text(self):
        with open(self.log, errors="replace") as log:
            return log.read()

    def wait_for(self, pattern, seconds=90):
        until = time.time() + seconds
        while time.time() < until:
            found = re.search(pattern, self.text(), re.M)
            if found:
                return found[1] if found.groups() else found[0]
            if self.process.poll() is not None:
                break
            time.sleep(0.02)
        self.process.kill()
        raise AssertionError("no %r in the log:\n%s" % (pattern, self.text()[-2000:]))

    def finished(self):
        self.wait_for(r"^F\treplay\t")
        return self

    def ask(self, link, method, *params):
        link.request("POST", "/", json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}), {"Content-Type": "application/json"})
        return link.getresponse().read()

    def answers(self, questions):
        link = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        given = [self.ask(link, *question) for question in questions]
        link.close()
        return given

    def kill(self):
        self.process.send_signal(signal.SIGKILL)
        self.process.wait()

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()


def result(answer):
    return json.loads(answer).get("result")


def refused(answer):
    return json.loads(answer).get("error", {}).get("code") == PRUNED


class HistoryOnDisk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.mkdtemp(prefix="sw-history-test-")
        cls.addClassCleanup(shutil.rmtree, cls.home, ignore_errors=True)
        cls.binary = ws_test.node_binary()
        cls.chain = CHAIN or os.path.join(cls.home, "chain.txt")
        if not CHAIN:
            ws_test.write_replay_chain(cls.chain, BLOCKS + 1, log_size=96, logs_per_block=5)
            with_milliseconds(cls.chain)
        node = Node(cls.binary, cls.chain, os.path.join(cls.home, "reference"), *ALL_IN_MEMORY).finished()
        try:
            cls.last = int(result(node.answers([("eth_blockNumber",)])[0]), 16)
            cls.first = cls.last - BLOCKS + 1
            cls.blocks = [result(answer) for answer in node.answers([("eth_getBlockByNumber", hex(number), False) for number in cls.numbers()])]
            cls.questions = {}
            dice = random.Random(1)
            topic = next(log["topics"][0] for block in cls.blocks for receipt in result(node.answers([("eth_getBlockReceipts", block["number"])])[0]) for log in receipt["logs"] if log["topics"])
            for number, block in zip(cls.numbers(), cls.blocks):
                asked = [("eth_getBlockByNumber", block["number"], True), ("eth_getBlockByHash", block["hash"], False), ("eth_getBlockByHash", block["hash"], True), ("eth_getBlockReceipts", block["number"]),
                         ("eth_getLogs", {"blockHash": block["hash"]}), ("eth_getLogs", {"fromBlock": block["number"], "toBlock": block["number"], "topics": [topic]})]
                for tx in dice.sample(block["transactions"], min(12, len(block["transactions"]))):
                    asked += [("eth_getTransactionByHash", tx), ("eth_getTransactionReceipt", tx)]
                cls.questions[number] = asked
            cls.wide = [("eth_getLogs", {"fromBlock": hex(at), "toBlock": hex(at + 19), "topics": [topic]}) for at in range(cls.first, cls.last - 20, 20)]
            seen = [log for block in cls.blocks[::17] for receipt in result(node.answers([("eth_getBlockReceipts", block["number"])])[0])
                    for log in receipt["logs"]]
            for _ in range(60):
                start, end = sorted(dice.choices(list(cls.numbers()), k=2))
                options = {"fromBlock": hex(start), "toBlock": hex(end)}
                log = dice.choice(seen)
                if dice.randrange(3):
                    options["address"] = [log["address"], "0x" + dice.randbytes(20).hex()]
                if "address" not in options or dice.randrange(3):
                    topics = list(log["topics"])
                    if not topics:
                        topics = ["0x" + dice.randbytes(32).hex()]
                    at = dice.randrange(len(topics))
                    options["topics"] = [None] * at + [[topics[at], "0x" + dice.randbytes(32).hex()]]
                cls.wide.append(("eth_getLogs", options))
            cls.wide += [("eth_feeHistory", hex(17), hex(at), [10, 50, 90]) for at in range(cls.first + 17, cls.last, 17)]
            cls.known = {number: node.answers(asked) for number, asked in cls.questions.items()}
            cls.known_wide = node.answers(cls.wide)
        finally:
            node.close()
        assert any(b"blockTimestampMs" in answer for answers in cls.known.values() for answer in answers)
        assert all(result(answer) is not None for answers in [*cls.known.values(), cls.known_wide] for answer in answers)

    @classmethod
    def numbers(cls):
        return range(cls.first, cls.last + 1)

    def node(self, *extra, chain=None, **options):
        node = Node(self.binary, chain or self.chain, os.path.join(self.home, self._testMethodName), *FEW_IN_MEMORY, *extra, **options)
        self.addCleanup(node.close)
        return node

    def filled(self, *extra, **options):
        node = self.node(*extra, linger=0, **options)
        self.assertEqual(node.process.wait(60), 0, node.text()[-2000:])
        return node

    def whole(self, node):
        for number, asked in self.questions.items():
            for question, answer, known in zip(asked, node.answers(asked), self.known[number]):
                self.assertEqual(answer, known, question)
        for question, answer, known in zip(self.wide, node.answers(self.wide), self.known_wide):
            self.assertEqual(answer, known, question)

    def held(self, node):
        held = []
        for number, asked in self.questions.items():
            answers = node.answers(asked)
            if refused(answers[0]):
                for question, answer in zip(asked, answers):
                    self.assertTrue(refused(answer) or result(answer) is None, (question, answer[:200]))
            else:
                self.assertEqual(answers, self.known[number], number)
                held.append(number)
        for question, answer, known in zip(self.wide, node.answers(self.wide), self.known_wide):
            self.assertTrue(answer == known or refused(answer), (question, answer[:200]))
        return held

    def reaches(self, node, number):
        while True:
            head = int(result(node.answers([("eth_blockNumber",)])[0]), 16)
            if head >= number:
                return head
            self.assertIsNone(node.process.poll(), node.text()[-2000:])
            time.sleep(0.02)

    def files(self):
        directory = os.path.join(self.home, self._testMethodName, "rpc-history")
        return [os.path.join(directory, name) for name in sorted(os.listdir(directory))]

    def test_no_byte_differs_before_and_after_a_restart(self):
        node = self.node().finished()
        self.whole(node)
        node.close()
        self.filled()
        self.whole(self.node("--replay-skip", str(BLOCKS)))

    def test_a_store_behind_the_history_is_believed(self):
        self.filled()
        half = self.first + BLOCKS // 2 - 1
        node = self.node("--replay-skip", str(BLOCKS // 2), "--replay-wait-ms", "4000")
        for number in range(half + 1, half + 20):
            answers = node.answers(self.questions[number][:4] + self.questions[number][6:])
            self.assertTrue(all(result(answer) is None for answer in answers), (number, answers))
        self.assertEqual(node.answers(self.questions[half]), self.known[half])
        self.assertEqual(node.text().count("F\treplay\t"), 0, "the wait was too short")
        self.whole(node.finished())

    def test_a_history_behind_the_store_has_a_hole(self):
        node = self.node("--replay-pace-ms", "20")
        self.reaches(node, self.first + BLOCKS // 4)
        node.kill()
        begin = self.first + BLOCKS * 3 // 4
        node = self.node("--replay-skip", str(BLOCKS * 3 // 4)).finished()
        held = self.held(node)
        old = [number for number in held if number < begin]
        self.assertEqual(old, list(range(self.first, self.first + len(old))))
        self.assertTrue(20 < len(old) < BLOCKS // 2, len(old))
        self.assertEqual(held[len(old):], list(range(begin, self.last + 1)))

    def test_a_history_of_another_fork_is_dropped(self):
        kept = BLOCKS // 2
        fork = os.path.join(self.home, "fork.txt")
        fork_of(self.chain, fork, kept)
        node = self.node("--rpc-history", "65536", chain=fork).finished()
        strange = [result(answer)["hash"] for answer in node.answers([("eth_getBlockByNumber", hex(number), False) for number in self.numbers()])]
        self.assertEqual([hash == block["hash"] for hash, block in zip(strange, self.blocks)], [at < kept for at in range(BLOCKS)])
        node.close()
        self.filled(chain=fork)
        node = self.node("--replay-skip", str(BLOCKS))
        self.assertEqual(self.held(node), list(range(self.first, self.first + kept)))
        self.assertTrue(all(result(answer) is None for answer in node.answers([("eth_getBlockByHash", hash, False) for hash in strange[kept:]])))

    def test_no_block_is_missing_on_its_way_to_the_disk(self):
        node = self.node("--replay-pace-ms", "10")
        asked = set()
        while node.process.poll() is None and "F\treplay\t" not in node.text():
            head = int(result(node.answers([("eth_blockNumber",)])[0]), 16)
            recent = range(max(self.first, head - 40), head + 1)
            for number, answer in zip(recent, node.answers([self.questions[number][0] for number in recent])):
                self.assertEqual(answer, self.known[number][0], (number, head))
            asked.update(recent)
        self.assertGreater(len(asked), BLOCKS // 2)

    def test_rewound_blocks_are_written_again(self):
        node = self.node("--replay-rewind-every", "9", "--replay-rewind-depth", "4").finished()
        self.whole(node)
        node.close()
        self.filled("--replay-rewind-every", "9", "--replay-rewind-depth", "4")
        self.whole(self.node("--replay-skip", str(BLOCKS)))

    def test_killed_at_any_moment(self):
        dice = random.Random(3)
        for _ in range(4):
            node = self.node("--replay-pace-ms", "10")
            seen = self.reaches(node, self.first + dice.randrange(BLOCKS // 8, BLOCKS // 2))
            time.sleep(1)
            node.kill()
            node = self.node("--replay-skip", str(BLOCKS))
            held = self.held(node)
            node.close()
            self.assertEqual(held, list(range(self.first, self.first + len(held))))
            self.assertGreaterEqual(held[-1], seen)

    def test_damaged_and_foreign_files(self):
        dice = random.Random(5)
        self.filled()
        path = self.files()[0]
        with open(path, "r+b") as file:
            file.seek(os.path.getsize(path) * 2 // 3)
            file.write(dice.randbytes(64))
        with open(os.path.join(os.path.dirname(path), "0000000007.blocks"), "wb") as file:
            file.write(b"not a history file" * 1000)
        node = self.node("--replay-skip", str(BLOCKS))
        held = self.held(node)
        self.assertTrue(20 < len(held) < BLOCKS, len(held))
        self.assertIn("set aside", node.text())
        self.assertIn("0000000007.blocks.set-aside", [os.path.basename(path) for path in self.files()])


if __name__ == "__main__":
    unittest.main()
