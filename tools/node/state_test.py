import http.client
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import history_test
import ws_test
from history_test import PRUNED, Node
from proof_check import keccak

CHAIN = os.environ.get("SW_HISTORY_CHAIN", "")
BLOCKS = int(os.environ.get("SW_HISTORY_BLOCKS", "0")) or (400 if CHAIN else 240)
KNOWN = os.environ.get("SW_STATE_KNOWN", "")
PACE_MS = 150 if CHAIN else 25
ASKING_PACE_MS = 250 if CHAIN else 80
FAILED = -32000
NOT_FOUND = -32001
TAG = '"@"'
ECOTONE = 1710374401
FACTORY = "fa" * 20
CHILD = "36600c57434360071655000" "05b602036146017573" "3ff005b5f35545f5260205ff3"
NEW_CHILD = "4360105560aa601155602160135f3960215ff3" + CHILD
MAKES_CHILD = "6034600f5f395f3560345f34f55000" + NEW_CHILD
SURROUNDINGS = "43600052426020524860405244606052416080524360019003" "4060a052436002900340" "60c0524360fa900340" "60e05261010060" "00f3"
NODE = ["--proof-history-gb", "1", "--rpc-max-batch", "500", "--rpc-max-body-mb", "64", "--rpc-max-response-mb", "128", "--rpc-workers", "2"]
STRANGERS_BESIDE_PEOPLE = ["%040x" % (0xabc << 80 | at) for at in (2770, 5007, 6462, 10064, 20384, 23802, 28023, 28929)]
SMALL_FILES = ["--state-flush-blocks", "16"]


def item(data, at):
    first = data[at]
    if first < 0x80:
        return data[at:at + 1], at + 1
    base, more = (0x80, first <= 0xb7) if first < 0xc0 else (0xc0, first <= 0xf7)
    if more:
        start, size = at + 1, first - base
    else:
        width = first - base - 55
        start, size = at + 1 + width, int.from_bytes(data[at + 1:at + 1 + width], "big")
    body = data[start:start + size]
    if base == 0x80:
        return body, start + size
    items, inner = [], 0
    while inner < len(body):
        found, inner = item(body, inner)
        items.append(found)
    return items, start + size


def call_of(raw):
    kind = raw[0] if raw[0] < 0x80 else 0
    fields = item(raw, 1 if kind else 0)[0]
    to, value, data = {0: (3, 4, 5), 1: (4, 5, 6), 2: (5, 6, 7), 4: (5, 6, 7), 0x7e: (2, 4, 7)}[kind]
    call = {"to": "0x" + fields[to].hex(), "data": "0x" + fields[data].hex()}
    if not fields[to]:
        del call["to"]
    sender = fields[1] if kind == 0x7e else b"\x11" * 20
    return dict(call, **{"from": "0x" + sender.hex()})


def child(salt):
    return keccak(bytes.fromhex("ff" + FACTORY) + salt.to_bytes(32, "big") + keccak(bytes.fromhex(NEW_CHILD)))[12:].hex()


def deposit(source, sender, to, value, data):
    fields = [ws_test.rlp_bytes(source.to_bytes(32, "big")), ws_test.rlp_bytes(bytes.fromhex(sender)), ws_test.rlp_bytes(bytes.fromhex(to))]
    fields += [ws_test.rlp_uint(value), ws_test.rlp_uint(value), ws_test.rlp_uint(1_000_000), ws_test.rlp_uint(0), ws_test.rlp_bytes(data)]
    return "7e" + ws_test.rlp_list(fields).hex()


def made_chain(path, count):
    dice = random.Random(12)
    children = [child(salt) for salt in range(6)]
    people = ["%040x" % (0xe0a << 80 | at) for at in range(12)]
    slots = {(name, "%064x" % slot) for name in children for slot in (*range(8), 16, 17)}
    lines = [f"code {MAKES_CHILD}", f"account {FACTORY} {'00' * 32} 1 @0"]
    blocks, source = [], 0
    for number in range(1, count + 1):
        lines.append(f"block {number} {ECOTONE + 2 * (number - count * 2 // 3)} 30000000 {number:064x} {'42' + '00' * 18 + '11'} {number:064x} {number - 1:064x} {number + 1000:064x}")
        sent = []
        for _ in range(dice.randrange(1, 5)):
            source += 1
            salt, kind, value = dice.randrange(6), dice.randrange(8), dice.randrange(3)
            if kind < 3:
                sent.append(deposit(source, dice.choice(people), FACTORY, value, salt.to_bytes(32, "big")))
            elif kind < 5:
                sent.append(deposit(source, dice.choice(people), children[salt], 0, b""))
            elif kind < 7:
                sent.append(deposit(source, dice.choice(people), children[salt], 0, b"x"))
            else:
                sent.append(deposit(source, dice.choice(people), dice.choice(people), value, b""))
        lines += ["tx " + raw for raw in sent]
        blocks.append((number, {*children, *people, FACTORY}, slots, sent))
    with open(path, "w") as out:
        out.write("\n".join(lines) + "\n")
    return blocks


def touched(path, count):
    blocks = []
    with open(path) as lines:
        for line in lines:
            word, _, rest = line.rstrip("\n").partition(" ")
            if word == "block":
                if len(blocks) == count:
                    break
                blocks.append((int(rest.split(" ")[0]), set(), set(), []))
            elif blocks and word in ("account", "absent"):
                blocks[-1][1].add(rest.split(" ")[0])
            elif blocks and word == "storage":
                blocks[-1][2].add(tuple(rest.split(" ")[:2]))
            elif blocks and word == "tx":
                blocks[-1][3].append(rest)
            elif not blocks and word == "account":
                ALWAYS.append(rest.split(" ")[0])
    return blocks


ALWAYS = []


def probes():
    looks = ["73%s3f5f5273%s3160205273%s3b60405260605ff3" % ((child(salt),) * 3) for salt in range(6)]
    return [{"data": "0x" + SURROUNDINGS}, {"data": "0x5f5f5f5e60015f5260205ff3"}, *({"data": "0x" + look} for look in looks)]


def question(method, *params):
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": [*params, "@"]})


def questions(blocks):
    dice = random.Random(9)
    everything = sorted({key for block in blocks for key in block[2]})
    accounts = sorted({key for block in blocks for key in block[1]} | set(ALWAYS))
    asked = {}
    for at, (number, *_) in enumerate(blocks):
        near = blocks[at:at + 2]
        names = sorted({key for block in near for key in block[1]} | set(dice.sample(accounts, min(20, len(accounts)))))
        slots = sorted({key for block in near for key in block[2]} | set(dice.sample(everything, min(100, len(everything)))))
        given = [question(method, "0x" + name) for name in names for method in ("eth_getBalance", "eth_getTransactionCount")]
        given += [question("eth_getCode", "0x" + name) for name in dice.sample(names, min(6, len(names)))]
        given += [question("eth_getStorageAt", "0x" + name, "0x" + slot) for name, slot in slots]
        holders = sorted({name for name, _ in slots})
        for name in [*dice.sample(names, min(2, len(names))), *dice.sample(holders, min(2, len(holders))), "%040x" % dice.randrange(1 << 160)]:
            keys = ["0x" + slot for other, slot in slots if other == name][:12]
            given.append(question("eth_getProof", "0x" + name, [*keys, hex(dice.randrange(100)), "0x%064x" % dice.randrange(1 << 256)]))
        calls = [call_of(bytes.fromhex(raw)) for block in near for raw in dice.sample(block[3], min(6, len(block[3])))]
        calls += probes()
        given += [question("eth_call", call) for call in calls] + [question("eth_estimateGas", call) for call in calls[::3]]
        asked[number] = given
    return asked


def post(link, body):
    link.request("POST", "/", body, {"Content-Type": "application/json"})
    return json.loads(link.getresponse().read())


def ask(link, given, tag):
    answers = []
    for at in range(0, len(given), 500):
        some = given[at:at + 500]
        found = post(link, "[" + ",".join(some).replace(TAG, json.dumps(tag)) + "]")
        assert isinstance(found, list) and len(found) == len(some), str(found)[:300]
        answers += [{key: value for key, value in answer.items() if key in ("result", "error")} for answer in found]
    return answers


def head_of(link):
    return int(post(link, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []}))["result"], 16)


def said_at_the_head(binary, chain, home, asked, known, pace):
    last = max(asked)
    height = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []})]
    node = Node(binary, chain, home, *NODE, "--state-history-gb", "0", "--replay-pace-ms", str(pace), "--replay-wait-ms", "500")
    link = http.client.HTTPConnection("127.0.0.1", node.port, timeout=30)
    try:
        while True:
            head = head_of(link)
            have = known.setdefault(head, []) if head in asked else []
            if head in asked and len(have) < len(asked[head]):
                before, *answers, after = ask(link, height + asked[head][len(have):len(have) + 50] + height, "latest")
                if before == after and int(before["result"], 16) == head:
                    have += answers
            elif head == last:
                return
            else:
                time.sleep(0.002)
    finally:
        link.close()
        node.close()


class StateAtOlderBlocks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.mkdtemp(prefix="sw-state-test-")
        cls.addClassCleanup(shutil.rmtree, cls.home, ignore_errors=True)
        cls.binary = ws_test.node_binary()
        cls.chain = CHAIN or os.path.join(cls.home, "chain.txt")
        if not CHAIN:
            blocks = made_chain(cls.chain, BLOCKS + 1)
        cls.asked = questions((touched(CHAIN, BLOCKS) if CHAIN else blocks)[:BLOCKS])
        cls.first, cls.last = min(cls.asked), max(cls.asked)
        said = {}
        if KNOWN and os.path.exists(KNOWN):
            with open(KNOWN) as file:
                said = {int(number): answers for number, answers in json.load(file).items()}
        for _ in range(8):
            if sum(len(said.get(number, [])) == len(given) for number, given in cls.asked.items()) > BLOCKS * 24 // 25:
                break
            said_at_the_head(cls.binary, cls.chain, os.path.join(cls.home, "reference"), cls.asked, said, ASKING_PACE_MS)
            if KNOWN:
                with open("%s.%d" % (KNOWN, os.getpid()), "w") as file:
                    json.dump(said, file)
                os.replace(file.name, KNOWN)
        cls.known = {number: answers for number, answers in said.items() if len(answers) == len(cls.asked[number])}
        assert len(cls.known) > BLOCKS * 9 // 10, len(cls.known)
        cls.numbers = sorted(cls.known)

    def node(self, *extra, chain=None, small=True, **options):
        node = Node(self.binary, chain or self.chain, os.path.join(self.home, self._testMethodName), *NODE, *(SMALL_FILES if small else []), *extra, **options)
        self.addCleanup(node.close)
        return node

    def filled(self, *extra, **options):
        node = self.node(*extra, linger=0, **options)
        self.assertEqual(node.process.wait(60), 0, node.text()[-2000:])
        return node

    def link(self, node):
        link = http.client.HTTPConnection("127.0.0.1", node.port, timeout=60)
        self.addCleanup(link.close)
        return link

    def missing_blocks(self, link):
        numbers = range(max(0, self.first - 256), self.last + 1)
        return {number for number, answer in zip(numbers, ask(link, [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [hex(number), False]}) for number in numbers], None)) if not answer.get("result")}

    def same(self, link, number, tag=None, missing=(), proofs=0):
        answers = ask(link, self.asked[number], tag or hex(number))
        head = head_of(link)
        near = any(known in missing for known in range(number - 256, number))
        for given, answer, known in zip(self.asked[number], answers, self.known[number], strict=True):
            runs = '"eth_call"' in given or '"eth_estimateGas"' in given
            if '"eth_getProof"' in given and number < proofs and number != head:
                self.assertEqual(answer.get("error", {}).get("code"), PRUNED, (number, given[:300], str(answer)[:300]))
            elif (runs or '"eth_getProof"' in given) and number in missing:
                self.assertEqual(answer["error"]["code"], FAILED if number == head else PRUNED, (number, given[:300]))
            elif not (runs and near and (CHAIN or SURROUNDINGS in given) and answer.get("error", {}).get("code") == PRUNED):
                self.assertEqual(answer, known, (number, given[:300]))

    def refused(self, link, number, *codes):
        answers = ask(link, self.asked[number], hex(number))
        self.assertTrue(all(answer.get("error", {}).get("code") in codes for answer in answers), (number, answers[:3]))

    def oldest_proof(self, node):
        return int(re.findall(r"^I\tproof_history\tfirst\t(\d+)", node.text(), re.M)[-1])

    def window(self, node, first, last=None, proofs=True):
        link = self.link(node)
        oldest = self.oldest_proof(node)
        if proofs is not None:
            self.assertEqual(oldest < self.first, proofs)
        missing = self.missing_blocks(link)
        for number in self.numbers:
            if first <= number <= (last or self.last):
                self.same(link, number, missing=missing, proofs=oldest)
            else:
                self.refused(link, number, PRUNED if number < first else NOT_FOUND)

    def files(self, name="state-history"):
        directory = os.path.join(self.home, self._testMethodName, name)
        return [os.path.join(directory, name) for name in sorted(os.listdir(directory))]

    def reaches(self, node, number):
        link = self.link(node)
        while True:
            head = head_of(link)
            if head >= number:
                return head
            self.assertIsNone(node.process.poll(), node.text()[-2000:])
            time.sleep(0.005)

    def test_every_block_reads_as_it_did_at_the_head(self):
        different = sum(self.known[number] != self.known[number + 1] for number in self.numbers if number + 1 in self.known)
        self.assertGreater(different, len(self.numbers) // 2)
        node = self.node().finished()
        self.window(node, self.first)
        node.close()
        self.filled()
        self.assertTrue(self.files())
        node = self.node("--replay-skip", str(BLOCKS), "--undo-blocks", "1")
        self.window(node, self.first)
        self.assertIn("\tfrom_log\t0\t", node.text())

    def test_every_way_to_name_a_block(self):
        node = self.node("--replay-safe-lag", "30").finished()
        link = self.link(node)
        missing = self.missing_blocks(link)
        hashes = {number: post(link, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [hex(number), False]}))["result"]["hash"] for number in self.numbers}
        for number in self.numbers[::7]:
            for tag in ({"blockHash": hashes[number]}, {"blockHash": hashes[number], "requireCanonical": True}, {"blockHash": hashes[number], "requireCanonical": False}, {"blockNumber": hex(number)}):
                self.same(link, number, tag, missing)
        for tag, number in (("safe", self.last - 30), ("finalized", self.last - 60), ("latest", self.last), ("pending", self.last)):
            if number in self.known:
                self.same(link, number, tag, missing)
        some = self.asked[self.last][:3]
        for tag, code in (({"blockHash": "0x" + "ab" * 32}, NOT_FOUND), (hex(self.last + 1), NOT_FOUND)):
            self.assertEqual({answer["error"]["code"] for answer in ask(link, some, tag)}, {code})
        self.assertEqual(ask(link, some, "earliest"), ask(link, some, hex(self.first - 1)))
        self.assertTrue(all("result" in answer for answer in ask(link, some, "earliest")))

    def test_right_while_the_head_moves(self):
        node = self.node("--replay-pace-ms", str(ASKING_PACE_MS))
        link, dice, asked, before = self.link(node), random.Random(4), 0, range(self.first)
        while "F\treplay\t" not in node.text():
            head = head_of(link)
            numbers = [number for number in self.numbers if number <= head]
            for number in dice.sample(numbers[-6:], min(2, len(numbers))) + dice.sample(numbers, min(2, len(numbers))):
                self.same(link, number, missing=before)
                asked += 1
        self.assertGreater(asked, 40)

    def test_rewound_blocks_leave_nothing_behind(self):
        node = self.node("--replay-rewind-every", "9", "--replay-rewind-depth", "4", "--state-flush-blocks", "3").finished()
        self.window(node, self.first)
        node.close()
        self.filled("--replay-rewind-every", "9", "--replay-rewind-depth", "4", "--state-flush-blocks", "3")
        self.window(self.node("--replay-skip", str(BLOCKS), "--undo-blocks", "1"), self.first)

    def test_killed_at_any_moment(self):
        dice = random.Random(6)
        for _ in range(4):
            node = self.node("--replay-pace-ms", "10")
            head = self.reaches(node, self.first + dice.randrange(BLOCKS // 6, BLOCKS * 2 // 3))
            node.kill()
            node = self.node("--replay-skip", str(head - self.first + 1 + dice.randrange(3)), "--undo-blocks", "64", "--replay-wait-ms", "100000")
            self.window(node, self.first, self.reaches(node, head), proofs=None)
            self.assertNotIn("F\treplay\t", node.text(), "the wait was too short")
            node.close()
            for name in ("state-history", "proof-history"):
                shutil.rmtree(os.path.join(self.home, self._testMethodName, name))

    def test_a_store_behind_the_files_is_believed(self):
        self.filled()
        half = self.first + BLOCKS // 2 - 1
        node = self.node("--replay-skip", str(BLOCKS // 2), "--undo-blocks", "1", "--replay-wait-ms", "100000")
        self.window(node, self.first, half)
        self.assertNotIn("F\treplay\t", node.text(), "the wait was too short")
        node.close()
        self.window(self.node("--replay-skip", str(BLOCKS // 2), "--undo-blocks", "1").finished(), self.first)

    def test_files_behind_the_store_are_of_no_use(self):
        self.filled("--replay-skip", str(BLOCKS // 2), count=BLOCKS * 3 // 4)
        node = self.node("--replay-skip", str(BLOCKS), "--undo-blocks", "20")
        self.window(node, self.last - 20, proofs=False)
        self.assertEqual([path for path in self.files() if os.path.getsize(path) == 0], [])

    def test_files_of_another_fork_are_not_used(self):
        kept = BLOCKS // 2
        fork = os.path.join(self.home, "fork.txt")
        history_test.fork_of(self.chain, fork, kept)
        self.filled(chain=fork)
        node = self.node("--replay-skip", str(BLOCKS), "--undo-blocks", "20")
        self.window(node, self.last - 20, proofs=False)
        node.close()
        self.filled(chain=fork)
        self.window(self.node("--replay-skip", str(BLOCKS), "--undo-blocks", str(BLOCKS - kept + 2)), self.first, proofs=False)

    def test_damaged_and_foreign_files(self):
        dice = random.Random(5)
        self.filled("--state-flush-blocks", "100000")
        path = self.files()[0]
        size = os.path.getsize(path)
        with open(path, "r+b") as file:
            file.seek(size // 3)
            file.write(dice.randbytes(64))
        with open(os.path.join(os.path.dirname(path), "0000000977.state"), "wb") as file:
            file.write(b"not a state file" * 1000)
        node = self.node("--replay-skip", str(BLOCKS), "--undo-blocks", "1")
        link, failed = self.link(node), 0
        for number in self.numbers[:-1]:
            for given, answer, known in zip(self.asked[number], ask(link, self.asked[number], hex(number)), self.known[number]):
                code = answer.get("error", {}).get("code")
                if answer != known:
                    self.assertIn(code, (PRUNED, FAILED), (number, given[:200], answer))
                    failed += 1
        self.assertGreater(failed, 0)
        until = time.time() + 20
        while "cannot be read back: set aside" not in node.text() and time.time() < until:
            time.sleep(0.05)
        self.assertIn("cannot be read back: set aside", node.text())
        self.same(link, self.last)
        names = [os.path.basename(path) for path in self.files()]
        self.assertIn("0000000977.state.set-aside", names)
        self.assertIn(os.path.basename(path) + ".set-aside", names)
        node.close()
        node = self.node("--replay-skip", str(BLOCKS), "--undo-blocks", "20")
        self.window(node, self.last - 20, proofs=True)

    def test_damaged_proof_files(self):
        dice = random.Random(15)
        self.filled("--state-flush-blocks", "100000")
        path = self.files("proof-history")[0]
        with open(path, "r+b") as file:
            file.seek(os.path.getsize(path) // 3)
            file.write(dice.randbytes(64))
        node = self.node("--replay-skip", str(BLOCKS), "--undo-blocks", "1")
        link, failed = self.link(node), 0
        for number in self.numbers[:-1]:
            for given, answer, known in zip(self.asked[number], ask(link, self.asked[number], hex(number)), self.known[number]):
                if '"eth_getProof"' in given and answer != known:
                    self.assertIn(answer.get("error", {}).get("code"), (PRUNED, FAILED), (number, given[:200], answer))
                    failed += 1
                elif '"eth_getStorageAt"' in given:
                    self.assertEqual(answer, known, (number, given[:200]))
        self.assertGreater(failed, 0)
        until = time.time() + 20
        while "cannot be read back: set aside" not in node.text() and time.time() < until:
            time.sleep(0.05)
        self.assertIn("E\tproof_history\t", node.text())
        self.assertIn("cannot be read back: set aside", node.text())

    def test_calls_see_the_hashes_before_their_block(self):
        count, far = 360, (1, 2, 100, 250, 256, 257)
        chain = os.path.join(self.home, "long.txt")
        made_chain(chain, count)
        link = self.link(self.node(chain=chain, count=count).finished())
        blocks = ask(link, [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [hex(number), False]}) for number in range(1, count + 1)], None)
        hashes = {number: block["result"]["hash"][2:] for number, block in enumerate(blocks, 1)}
        code = "0x" + "".join("61%04x43034060%02x52" % (back, at * 32) for at, back in enumerate(far)) + "60%02x5ff3" % (32 * len(far))
        for number in range(max(far) + 1, count + 1):
            answer = ask(link, [question("eth_call", {"data": code})], hex(number))[0]
            self.assertEqual(answer, {"result": "0x" + "".join(hashes[number - back] if back <= 256 else "00" * 32 for back in far)}, number)

    def test_a_call_outlives_the_view_it_began_with(self):
        count, chain = 60_000, os.path.join(self.home, "steady.txt")
        people = sorted({name for block in made_chain(chain, count) for name in block[1]} | set(STRANGERS_BESIDE_PEOPLE))
        code = "0x620055f0" + "5b610d485f205f526001900380600457" + "".join("73%s3161%04x52" % (name, at * 32) for at, name in enumerate(people)) + "61%04x5ff3" % (32 * len(people))
        node, dice, outlived, compared = self.node(chain=chain, count=count), random.Random(8), 0, 0
        link = self.link(node)
        while "F\treplay\t" not in node.text():
            head = head_of(link)
            if head < 10:
                continue
            number = hex(dice.randrange(1, head))
            answer = ask(link, [question("eth_call", {"data": code, "gas": hex(16_700_000)})], number)[0]
            if answer.get("error", {}).get("code") == PRUNED or "catching up" in answer.get("error", {}).get("message", ""):
                continue
            self.assertIn("result", answer, number)
            outlived += head_of(link) - head >= 1000
            balances = ask(link, [question("eth_getBalance", "0x" + name) for name in people], number)
            if all("result" in balance for balance in balances):
                self.assertEqual(answer["result"], "0x" + "".join("%064x" % int(balance["result"], 16) for balance in balances), number)
                compared += 1
        self.assertGreater(outlived, 1)
        self.assertGreater(compared, 0)

    def test_proofs_switched_off(self):
        node = self.node("--proof-history-gb", "0").finished()
        link = self.link(node)
        for number in self.numbers[::20]:
            for given, answer, known in zip(self.asked[number], ask(link, self.asked[number], hex(number)), self.known[number], strict=True):
                if '"eth_getProof"' in given and number != self.last:
                    self.assertEqual(answer, {"error": {"code": FAILED, "message": "proofs exist for the head block only"}})
                elif '"eth_getStorageAt"' in given:
                    self.assertEqual(answer, known, (number, given[:300]))
        self.same(link, self.last)
        self.assertFalse(os.path.exists(os.path.join(self.home, self._testMethodName, "proof-history")))

    def test_switched_off(self):
        node = self.node("--state-history-gb", "0").finished()
        link = self.link(node)
        self.refused(link, self.first, FAILED)
        self.same(link, self.last)
        for name in ("state-history", "proof-history"):
            self.assertFalse(os.path.exists(os.path.join(self.home, self._testMethodName, name)))


if __name__ == "__main__":
    unittest.main()
