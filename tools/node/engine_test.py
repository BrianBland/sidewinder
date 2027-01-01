import hashlib
import http.client
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [here, os.path.dirname(here)]
from ethereum import Key, keccak, rlp_bytes, rlp_list, rlp_uint, token
from ws_test import node_binary

SECRET = bytes(range(32))
ZERO = "0x" + "00" * 32
KEEPER = "cc" * 20
LOGGER = "dd" * 20
SENDER = "10" * 20
INFO_SENDER = "deaddeaddeaddeaddeaddeaddeaddeaddead0001"
INFO_TARGET = "4200000000000000000000000000000000000015"
KEEPS_WORD_AT_WORD = "602035" + "5f35" + "55" + "43" + "6080" + "55"
LOGS_AND_READS = "36604014601c575f35545f5243602052600143034060405260605ff35b5f35602035805f5281554360205fa200"


def deposit(source, sender, to, mint, data):
    fields = [source, bytes.fromhex(sender), bytes.fromhex(to)]
    encoded = [rlp_bytes(field) for field in fields] + [rlp_uint(mint), rlp_uint(0), rlp_uint(1_000_000), rlp_uint(0), rlp_bytes(data)]
    return "0x7e" + rlp_list(encoded).hex()


def l1_info(number):
    words = [(0, 4), (0, 4), (number, 8), (1_750_000_000, 8), (1, 8), (1, 32), (1, 32), (7, 32), (9, 32), (0, 4), (0, 8), (0, 2)]
    data = bytes.fromhex("3db6be2b") + b"".join(value.to_bytes(size, "big") for value, size in words)
    return deposit(hashlib.sha256(b"info%d" % number).digest(), INFO_SENDER, INFO_TARGET, 0, data)


def keep(slot, value):
    data = slot.to_bytes(32, "big") + value.to_bytes(32, "big")
    return deposit(hashlib.sha256(data).digest(), SENDER, KEEPER, 1000, data)


def record(slot, value, tag=0):
    data = slot.to_bytes(32, "big") + value.to_bytes(32, "big")
    return deposit(hashlib.sha256(b"log" + tag.to_bytes(8, "big") + data).digest(), SENDER, LOGGER, 500, data)


def write_genesis(path, chain_id=13371337, timestamp=1_750_000_000, funded=()):
    forks = ["homestead", "eip150", "eip155", "eip158", "byzantium", "constantinople", "petersburg", "istanbul", "muirGlacier", "berlin", "london", "arrowGlacier", "grayGlacier", "mergeNetsplit", "bedrock"]
    times = ["shanghai", "cancun", "prague", "regolith", "canyon", "ecotone", "fjord", "granite", "holocene", "isthmus", "jovian"]
    config = {"chainId": chain_id, "terminalTotalDifficulty": 1, "depositContractAddress": "0x" + "00" * 20}
    config.update({fork + "Block": 0 for fork in forks})
    config.update({fork + "Time": 0 for fork in times})
    config["optimism"] = {"eip1559Elasticity": 1, "eip1559Denominator": 50, "eip1559DenominatorCanyon": 50}
    genesis = {
        "config": config, "nonce": "0x0", "timestamp": hex(timestamp), "extraData": "0x0100000032000000010000000000000000",
        "gasLimit": hex(60_000_000), "difficulty": "0x0", "mixHash": ZERO, "coinbase": "0x4200000000000000000000000000000000000011",
        "alloc": {
            KEEPER: {"balance": "0x0", "code": "0x" + KEEPS_WORD_AT_WORD},
            LOGGER: {"balance": "0x0", "code": "0x" + LOGS_AND_READS},
            **{address: {"balance": hex(10 ** 18)} for address in funded},
        },
        "number": "0x0", "gasUsed": "0x0", "parentHash": ZERO, "baseFeePerGas": "0x1", "excessBlobGas": "0x0", "blobGasUsed": "0x0",
    }
    with open(path, "w") as out:
        json.dump(genesis, out)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Node:
    def __init__(self, binary, directory, name, extra=(), genesis="genesis.json"):
        self.binary, self.directory, self.name, self.extra, self.genesis = binary, directory, name, list(extra), genesis
        self.mark = 0
        self.links = {}
        self.start()

    def command(self, engine_port, http_port, genesis=None, extra=None):
        return [
            self.binary, "run", "--genesis", os.path.join(self.directory, genesis or self.genesis), "--datadir", os.path.join(self.directory, self.name),
            "--block-time", "2", "--engine-listen", str(engine_port), "--rpc-listen", str(http_port), "--engine-jwt", os.path.join(self.directory, "jwt"),
            "--pool-mb", "64", "--arena-mb", "1024", "--duration-ms", "600000", "--jobs", "1", "--jit", "0", 
        ] + (self.extra if extra is None else list(extra))

    def start(self):
        self.close_links()
        self.engine, self.http = free_port(), free_port()
        self.log_path = os.path.join(self.directory, self.name + ".log")
        self.log = open(self.log_path, "a")
        self.mark = os.path.getsize(self.log_path)
        self.process = subprocess.Popen(self.command(self.engine, self.http), stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 60
        text = ""
        while time.time() < deadline:
            text = self.since_start()
            if "engine\tlistening\t127.0.0.1:%d\n" % self.engine in text:
                return
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        self.stop()
        raise RuntimeError("%s did not start:\n%s" % (self.name, text))

    def close_links(self):
        for link in self.links.values():
            link.close()
        self.links.clear()

    def since_start(self):
        with open(self.log_path, errors="replace") as log:
            log.seek(self.mark)
            return log.read()

    def stop(self, how=signal.SIGTERM):
        self.close_links()
        if self.process.poll() is None:
            self.process.send_signal(how)
            self.process.wait(timeout=60)
        self.log.close()

    def wait_log(self, pattern, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            found = re.search(pattern, self.since_start(), re.M)
            if found:
                return found
            if self.process.poll() is not None:
                break
            time.sleep(0.02)
        raise AssertionError("no %r in %s log:\n%s" % (pattern, self.name, self.since_start()[-2000:]))

    def post(self, port, body):
        payload = json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token(SECRET)}
        for attempt in range(2):
            link = self.links.get(port)
            if link is None:
                link = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                self.links[port] = link
            try:
                link.request("POST", "/", payload, headers)
                return json.loads(link.getresponse().read())
            except (http.client.HTTPException, OSError):
                link.close()
                self.links.pop(port, None)
                if attempt == 1:
                    raise

    def raw_call(self, method, *params, public=False):
        return self.post(self.http if public else self.engine, {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)})

    def call(self, method, *params, public=False):
        reply = self.raw_call(method, *params, public=public)
        if "error" in reply:
            raise RuntimeError("%s: %s" % (method, reply["error"]))
        return reply["result"]

    def new_payload(self, envelope):
        return self.call("engine_newPayloadV4", envelope["executionPayload"], [], ZERO, [])["status"]

    def forkchoice(self, head, attributes=None, settled=ZERO):
        return self.call("engine_forkchoiceUpdatedV3", {"headBlockHash": head, "safeBlockHash": settled, "finalizedBlockHash": settled}, attributes)

    def slot(self, slot, contract=KEEPER, tag="latest"):
        return int(self.call("eth_getStorageAt", "0x" + contract, hex(slot), tag), 16)

    def head(self):
        return self.call("eth_getBlockByNumber", "latest", False)


class Wallets:
    def __init__(self, keys, seed):
        self.keys, self.random = keys, random.Random(seed)
        self.nonces = [0] * len(keys)
        self.sent, self.tips = {}, {}

    def next(self, who, kind=None):
        to, value, data, gas = [
            (bytes.fromhex("%040x" % (0xEE << 100 | self.random.randrange(4))), 1 + self.random.randrange(1000), b"", 21_000),
            (bytes.fromhex(KEEPER), 0, self.random.randrange(6).to_bytes(32, "big") + self.random.randrange(1, 1 << 64).to_bytes(32, "big"), 200_000),
            (self.keys[self.random.randrange(len(self.keys))].address, 5, b"", 21_000),
        ][self.random.randrange(3) if kind is None else kind]
        tip = 1 + self.random.randrange(10 ** 6)
        body = self.keys[who].transfer(13371337, self.nonces[who], tip, 10 ** 9, gas, to, value, data)
        raw = "0x" + body.hex()
        self.sent[raw], self.tips[raw] = "0x" + keccak(body).hex(), tip
        self.nonces[who] += 1
        return raw


class EngineEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = node_binary()
        cls.keys = [Key(secret) for secret in range(1, 21)]
        cls.addresses = [key.address.hex() for key in cls.keys]

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="sw-engine-test-")
        write_genesis(os.path.join(self.directory, "genesis.json"), funded=self.addresses)
        with open(os.path.join(self.directory, "jwt"), "w") as out:
            out.write(SECRET.hex())
        self.nodes = []
        self.builder = self.node("builder")
        self.genesis = self.builder.head()

    def tearDown(self):
        for node in self.nodes:
            node.stop()
        shutil.rmtree(self.directory, ignore_errors=True)

    def node(self, name, *extra):
        node = Node(self.binary, self.directory, name, extra)
        self.nodes.append(node)
        return node

    def attributes(self, timestamp, number, words, logged=()):
        txs = [l1_info(number)] + [keep(*word) for word in words] + [record(slot, value, number * 100 + at) for at, (slot, value) in enumerate(logged)]
        return {
            "timestamp": hex(timestamp), "prevRandao": ZERO, "suggestedFeeRecipient": "0x4200000000000000000000000000000000000011",
            "withdrawals": [], "parentBeaconBlockRoot": ZERO, "transactions": txs,
            "noTxPool": True, "gasLimit": hex(60_000_000), "eip1559Params": "0x0000003200000001", "minBaseFee": "0x0",
        }

    def build_on(self, node, parent, timestamp, number, words, logged=(), commit=True):
        attributes = self.attributes(timestamp, number, words, logged)
        answer = node.forkchoice(parent, attributes)
        self.assertEqual(answer["payloadStatus"]["status"], "VALID")
        envelope = node.call("engine_getPayloadV4", answer["payloadId"])
        self.assertEqual(len(envelope["executionPayload"]["transactions"]), 1 + len(words) + len(logged))
        if commit:
            self.assertEqual(node.new_payload(envelope), "VALID")
        return envelope

    def build(self, parent, timestamp, number, words, logged=()):
        return self.build_on(self.builder, parent, timestamp, number, words, logged)

    def chain(self, count, start=1, with_logs=False):
        out, parent, timestamp = [], self.genesis["hash"], int(self.genesis["timestamp"], 16)
        for number in range(1, count + 1):
            logged = [(number % 4, number * 17 + start)] if with_logs else ()
            envelope = self.build(parent, timestamp + 2 * number, number, [(number % 5, start + number), (100 + number, 7)], logged)
            out.append(envelope)
            parent = envelope["executionPayload"]["blockHash"]
        return out

    def hash(self, envelope):
        return envelope["executionPayload"]["blockHash"]

    def compare_rpc(self, node, oracle, upto, check_past_state=True):
        self.assertEqual(node.call("eth_blockNumber"), hex(upto))
        self.assertEqual(node.call("eth_blockNumber", public=True), hex(upto))
        self.assertEqual(node.head(), oracle.head())
        for number in range(0, upto + 1):
            tag = hex(number)
            for full in (False, True):
                got = node.raw_call("eth_getBlockByNumber", tag, full, public=(number % 2 == 0))
                want = oracle.raw_call("eth_getBlockByNumber", tag, full)
                self.assertEqual(got, want, ("block", number, full))
            receipts = node.raw_call("eth_getBlockReceipts", tag)
            want_receipts = oracle.raw_call("eth_getBlockReceipts", tag)
            self.assertEqual(receipts, want_receipts, ("receipts", number))
            block = want_receipts["result"]
            if block:
                tx_hash = block[-1]["transactionHash"]
                self.assertEqual(node.call("eth_getTransactionReceipt", tx_hash), oracle.call("eth_getTransactionReceipt", tx_hash))
                self.assertEqual(node.call("eth_getTransactionByHash", tx_hash), oracle.call("eth_getTransactionByHash", tx_hash))
                block_hash = block[-1]["blockHash"]
                self.assertEqual(node.call("eth_getBlockByHash", block_hash, False), oracle.call("eth_getBlockByHash", block_hash, False))
        if upto >= 2:
            self.assertEqual(node.call("eth_getLogs", {"fromBlock": "0x1", "toBlock": hex(upto)}), oracle.call("eth_getLogs", {"fromBlock": "0x1", "toBlock": hex(upto)}))
            self.assertEqual(node.call("eth_feeHistory", hex(min(8, upto)), hex(upto), [10, 50, 90]), oracle.call("eth_feeHistory", hex(min(8, upto)), hex(upto), [10, 50, 90]))
        proof = ["0x4200000000000000000000000000000000000016", ["0x0"], "latest"]
        self.assertEqual(node.call("eth_getProof", *proof), oracle.call("eth_getProof", *proof))
        tags = ["latest"] + ([hex(n) for n in range(upto + 1)] if check_past_state else [])
        for tag in tags:
            for contract in (KEEPER, LOGGER):
                self.assertEqual(node.call("eth_getBalance", "0x" + contract, tag), oracle.call("eth_getBalance", "0x" + contract, tag), (contract, tag))
                self.assertEqual(node.call("eth_getTransactionCount", "0x" + contract, tag), oracle.call("eth_getTransactionCount", "0x" + contract, tag), (contract, tag))
                self.assertEqual(node.call("eth_getCode", "0x" + contract, tag), oracle.call("eth_getCode", "0x" + contract, tag), (contract, tag))
            for slot in (0, 1, 2, 3, 4, 0x80):
                self.assertEqual(node.call("eth_getStorageAt", "0x" + KEEPER, hex(slot), tag), oracle.call("eth_getStorageAt", "0x" + KEEPER, hex(slot), tag), ("keeper", slot, tag))
            for slot in (0, 1, 2, 3):
                self.assertEqual(node.call("eth_getStorageAt", "0x" + LOGGER, hex(slot), tag), oracle.call("eth_getStorageAt", "0x" + LOGGER, hex(slot), tag), ("logger", slot, tag))
                call = {"to": "0x" + LOGGER, "data": "0x" + slot.to_bytes(32, "big").hex()}
                self.assertEqual(node.call("eth_call", call, tag), oracle.call("eth_call", call, tag), ("call", slot, tag))
                self.assertEqual(node.call("eth_estimateGas", call, tag), oracle.call("eth_estimateGas", call, tag), ("estimate", slot, tag))

    def open_slot(self, node, parent, number):
        attributes = self.attributes(int(self.genesis["timestamp"], 16) + 2 * number, number, [(number % 5, number)])
        answer = node.forkchoice(parent, dict(attributes, noTxPool=False), settled=ZERO)
        self.assertEqual(answer["payloadStatus"]["status"], "VALID")
        return answer["payloadId"]

    def send(self, node, raws):
        for at in range(0, len(raws), 7):
            batch = [{"jsonrpc": "2.0", "id": raw, "method": "eth_sendRawTransaction", "params": [raw]} for raw in raws[at:at + 7]]
            for reply in node.post(node.http if at % 2 else node.engine, batch):
                self.assertIn("result", reply, reply)

    def trickle(self, node, raws):
        for raw in raws:
            self.assertIn("result", node.post(node.http, {"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [raw]}))

    def from_pool(self, envelope):
        return envelope["executionPayload"]["transactions"][2:]

    def close_slot(self, builder, followers, name):
        envelope = builder.call("engine_getPayloadV4", name)
        self.assertEqual(builder.new_payload(envelope), "VALID")
        for follower in followers:
            self.assertIn(follower.new_payload(envelope), ("VALID", "ACCEPTED"))
            self.assertEqual(follower.forkchoice(self.hash(envelope))["payloadStatus"]["status"], "VALID")
        return envelope

    def drain(self, builder, followers, parent, number, wallets, included):
        for _ in range(40):
            if len(included) == len(wallets.sent):
                return parent, number
            name = self.open_slot(builder, parent, number)
            time.sleep(0.05)
            envelope = self.close_slot(builder, followers, name)
            included += self.from_pool(envelope)
            parent, number = self.hash(envelope), number + 1
        self.fail("%d of %d transactions are still out" % (len(wallets.sent) - len(included), len(wallets.sent)))

    def settled(self, nodes, wallets, included):
        self.assertEqual(sorted(included), sorted(wallets.sent))
        for node in nodes:
            replies = node.post(node.http, [{"jsonrpc": "2.0", "id": at, "method": "eth_getTransactionCount", "params": ["0x" + address, "latest"]} for at, address in enumerate(self.addresses)])
            self.assertEqual([int(reply["result"], 16) for reply in sorted(replies, key=lambda reply: reply["id"])], wallets.nonces)
            self.assertEqual(node.head()["hash"], nodes[0].head()["hash"])

    def test_the_builder_fills_blocks_from_what_users_send(self):
        followers = [self.node("lone"), self.node("parallel", "--jobs", "4", "--jit", "1", "--jit-mb", "64")]
        for turn, words in enumerate(([], ["--engine-workers", "1"], ["--engine-order", "insertion"])):
            with self.subTest(" ".join(words) or "defaults"):
                builder, wallets, included = self.node("sequencer%d" % turn, *words), Wallets(self.keys, turn), []
                envelope = self.close_slot(builder, followers, self.open_slot(builder, self.genesis["hash"], 1))
                in_order = []
                for number in range(2, 7):
                    sent = [wallets.next(who, 0) for who in range(len(self.addresses))]
                    self.send(builder, sent)
                    envelope = self.close_slot(builder, followers, self.open_slot(builder, self.hash(envelope), number))
                    wanted = sent if "insertion" in words else sorted(sent, key=lambda raw: -wallets.tips[raw])
                    in_order.append(self.from_pool(envelope) == wanted)
                    included += self.from_pool(envelope)
                self.assertIn(True, in_order)
                for number in range(7, 16):
                    name = self.open_slot(builder, self.hash(envelope), number)
                    self.send(builder, [wallets.next(wallets.random.randrange(len(self.addresses))) for _ in range(wallets.random.randrange(30))])
                    time.sleep(wallets.random.random() * 0.02)
                    envelope = self.close_slot(builder, followers, name)
                    included += self.from_pool(envelope)
                self.drain(builder, followers, self.hash(envelope), 16, wallets, included)
                self.settled([builder] + followers, wallets, included)
                for follower in followers:
                    self.assertEqual(follower.forkchoice(self.genesis["hash"])["payloadStatus"]["status"], "VALID")

    def test_a_block_asked_for_while_the_next_seal_is_made(self):
        builder, follower, wallets, included = self.node("sequencer"), self.node("follower"), Wallets(self.keys, 9), []
        envelope, number = self.close_slot(builder, [follower], self.open_slot(builder, self.genesis["hash"], 1)), 2
        while builder.since_start().count("E\tretreat\t") < 5:
            self.assertLess(number, 600, "no claim met a seal being made")
            name = self.open_slot(builder, self.hash(envelope), number)
            sender = threading.Thread(target=self.trickle, args=(builder, [wallets.next(wallets.random.randrange(len(self.addresses))) for _ in range(14)]))
            sender.start()
            time.sleep(wallets.random.random() * 0.004)
            envelope = self.close_slot(builder, [follower], name)
            sender.join()
            included += self.from_pool(envelope)
            number += 1
        self.drain(builder, [follower], self.hash(envelope), number, wallets, included)
        self.settled([builder, follower], wallets, included)

    def test_a_block_that_is_replaced_gives_its_transactions_back(self):
        follower, wallets, included = self.node("validator"), Wallets(self.keys, 9), []
        parents = [self.genesis["hash"]]
        number = 1
        for turn in range(12):
            self.send(self.builder, [wallets.next(wallets.random.randrange(len(self.addresses))) for _ in range(20)])
            name = self.open_slot(self.builder, parents[-1], number)
            time.sleep(0.02)
            envelope = self.close_slot(self.builder, [follower], name)
            if turn % 3 == 2:
                self.assertEqual(self.builder.forkchoice(parents[-1])["payloadStatus"]["status"], "VALID")
                self.assertEqual(self.builder.head()["hash"], parents[-1])
                late = self.attributes(int(self.genesis["timestamp"], 16) + 2 * number + 1, number, [(4, 1000 + number)])
                answer = self.builder.forkchoice(parents[-1], dict(late, noTxPool=False))
                time.sleep(0.05)
                other = self.close_slot(self.builder, [follower], answer["payloadId"])
                self.assertNotEqual(self.hash(other), self.hash(envelope))
                self.assertTrue(self.from_pool(other))
                envelope = other
            included += self.from_pool(envelope)
            parents.append(self.hash(envelope))
            number += 1
        self.drain(self.builder, [follower], parents[-1], number, wallets, included)
        self.settled([self.builder, follower], wallets, included)

    def test_a_killed_builder_goes_on_with_the_next_block(self):
        follower, wallets, included = self.node("validator"), Wallets(self.keys, 5), []
        blocks = []
        parent = self.genesis["hash"]
        for number in range(1, 13):
            self.send(self.builder, [wallets.next(wallets.random.randrange(len(self.addresses))) for _ in range(12)])
            name = self.open_slot(self.builder, parent, number)
            time.sleep(wallets.random.random() * 0.01)
            if number % 3 == 0:
                self.builder.stop(signal.SIGKILL)
                self.builder.start()
                for envelope in blocks[int(self.builder.head()["number"], 16):]:
                    self.assertEqual(self.builder.new_payload(envelope), "VALID")
                self.assertEqual(self.builder.head()["hash"], parent)
                self.send(self.builder, [raw for raw in wallets.sent if raw not in included])
                name = self.open_slot(self.builder, parent, number)
                time.sleep(0.02)
            blocks.append(self.close_slot(self.builder, [follower], name))
            included += self.from_pool(blocks[-1])
            parent = self.hash(blocks[-1])
        self.drain(self.builder, [follower], parent, 13, wallets, included)
        self.settled([self.builder, follower], wallets, included)

    def test_every_call_after_the_answer_sees_the_block(self):
        validators = [self.node("lone"), self.node("parallel", "--jobs", "4", "--jit", "1", "--jit-mb", "64")]
        for number, envelope in enumerate(self.chain(24), 1):
            for validator in validators:
                self.assertEqual(validator.new_payload(envelope), "VALID")
                if number % 4 == 1:
                    self.assertEqual(validator.slot(number % 5), 1 + number)
                if number % 4 == 2:
                    self.assertEqual(validator.forkchoice(self.hash(envelope), settled=self.hash(envelope))["payloadStatus"]["status"], "VALID")
                    self.assertEqual(validator.slot(0x80), number)
                if number % 4 == 3:
                    self.assertEqual(validator.head()["hash"], self.hash(envelope))

    def test_the_same_block_again_and_a_reorg_right_after_the_answer(self):
        validator = self.node("validator")
        blocks = self.chain(6)
        for envelope in blocks[:5]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
            self.assertEqual(validator.new_payload(envelope), "VALID")
        parent = blocks[3]["executionPayload"]
        self.assertEqual(self.builder.forkchoice(parent["blockHash"])["payloadStatus"]["status"], "VALID")
        sibling = self.build(parent["blockHash"], int(parent["timestamp"], 16) + 4, 77, [(3, 999)])
        self.assertEqual(validator.new_payload(sibling), "ACCEPTED")
        self.assertEqual(validator.forkchoice(self.hash(sibling))["payloadStatus"]["status"], "VALID")
        self.assertEqual((validator.slot(3), validator.slot(105)), (999, 0))
        self.assertEqual(validator.forkchoice(self.hash(blocks[4]))["payloadStatus"]["status"], "VALID")
        self.assertEqual((validator.slot(3), validator.slot(105)), (4, 7))
        self.assertEqual(validator.new_payload(blocks[5]), "VALID")
        self.assertEqual(validator.head()["hash"], self.hash(blocks[5]))

    def test_killed_or_stopped_right_after_the_answer(self):
        blocks = self.chain(8)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator")
        for upto in range(1, 9):
            for envelope in blocks[int(validator.head()["number"], 16):upto]:
                self.assertEqual(validator.new_payload(envelope), "VALID")
            clean = upto % 2 == 0
            validator.stop(signal.SIGTERM if clean else signal.SIGKILL)
            validator.start()
            head = validator.head()
            number = int(head["number"], 16)
            self.assertEqual(head["hash"], hashes[number])
            if clean:
                self.assertEqual(number, upto)

    def test_clean_stop_resumes_head_history_and_older_state(self):
        blocks = self.chain(16, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator")
        for envelope in blocks[:10]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        self.assertEqual(validator.forkchoice(hashes[10], settled=hashes[8])["payloadStatus"]["status"], "VALID")
        validator.stop(signal.SIGTERM)
        self.assertIn("F\tengine\tdone", validator.since_start())
        validator.start()
        self.assertIn("resumed\ttrue\tunwound\t0", validator.since_start())
        self.assertEqual(int(validator.head()["number"], 16), 10)
        self.assertEqual(validator.head()["hash"], hashes[10])
        self.assertEqual(validator.forkchoice(hashes[10], settled=hashes[8])["payloadStatus"]["status"], "VALID")
        self.assertEqual(validator.new_payload(blocks[9]), "VALID")
        self.assertEqual(validator.new_payload(blocks[4]), "VALID")
        timestamp = int(self.genesis["timestamp"], 16)
        built = self.build_on(validator, hashes[10], timestamp + 22, 11, [(11 % 5, 12), (111, 7)], [(11 % 4, 11 * 17 + 1)], commit=False)
        self.assertEqual(built["executionPayload"]["blockHash"], hashes[11])
        self.assertEqual(built["executionPayload"]["stateRoot"], blocks[10]["executionPayload"]["stateRoot"])
        self.assertEqual(built["executionPayload"]["receiptsRoot"], blocks[10]["executionPayload"]["receiptsRoot"])
        for envelope in blocks[10:]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        self.compare_rpc(validator, self.builder, 16)

    def test_clean_stop_resumes_without_disk_history(self):
        blocks = self.chain(12, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator", "--rpc-history-gb", "0", "--state-history-gb", "0")
        for envelope in blocks[:8]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        validator.stop(signal.SIGTERM)
        validator.start()
        self.assertEqual(validator.call("eth_blockNumber"), "0x8")
        for call, name in (("eth_getBlockByNumber", "latest"), ("eth_getBlockByHash", hashes[8])):
            for full in (False, True):
                self.assertEqual(validator.raw_call(call, name, full)["result"], self.builder.raw_call("eth_getBlockByHash", hashes[8], full)["result"])
        for transaction in validator.raw_call("eth_getBlockByNumber", "latest", True)["result"]["transactions"]:
            self.assertEqual(validator.raw_call("eth_getTransactionByHash", transaction["hash"])["result"], transaction)
            self.assertEqual(validator.raw_call("eth_getTransactionReceipt", transaction["hash"])["error"]["code"], 4444)
        for call, asked in (("eth_getBlockReceipts", "latest"), ("eth_getLogs", {"fromBlock": "0x8", "toBlock": "0x8"})):
            self.assertEqual(validator.raw_call(call, asked)["error"]["code"], 4444)
        for envelope in blocks[8:]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        self.assertEqual(validator.head()["hash"], hashes[12])
        self.assertEqual(validator.slot(12 % 5), 13)
        self.assertEqual(validator.slot(0x80), 12)
        self.assertEqual(validator.slot(12 % 4, LOGGER), 12 * 17 + 1)

    def save_all(self, node, blocks, every):
        for number, envelope in enumerate(blocks, 1):
            self.assertEqual(node.new_payload(envelope), "VALID")
            if number % every == 0:
                node.wait_log(r"I\tpersist_done\tblock=%d\b" % number)

    def test_goes_back_to_the_last_block_the_history_has(self):
        blocks = self.chain(16, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator", "--persist-every", "4", "--persist-seconds", "0")
        for envelope in blocks[:12]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        directory = os.path.join(self.directory, "validator", "rpc-history")
        last = 12
        for lost in (1, 3000, 5000):
            validator.stop(signal.SIGTERM)
            path = max(os.path.join(directory, name) for name in os.listdir(directory))
            with open(path, "r+b") as file:
                file.truncate(len(file.read().rstrip(b"\0")) - lost)
            validator.start()
            head = validator.head()
            number = int(head["number"], 16)
            self.assertLess(number, last)
            self.assertEqual(head["hash"], hashes[number])
            self.assertIn("rpc_history\tback to block %d:" % number, validator.since_start())
            for at in range(number + 1):
                self.assertEqual(validator.raw_call("eth_getBlockByNumber", hex(at), True), self.builder.raw_call("eth_getBlockByNumber", hex(at), True), at)
            last = number
        for envelope in blocks[last:]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        self.compare_rpc(validator, self.builder, 16)

    def test_killed_at_any_moment(self):
        blocks = self.chain(32, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator", "--persist-every", "4", "--persist-seconds", "0")
        dice = random.Random(6)
        persisted = 0
        resumed_nonzero = False
        unwound_seen = False
        for target in (7, 13, 21, 27):
            current = int(validator.head()["number"], 16)
            for number, envelope in enumerate(blocks[current:target], current + 1):
                if number == 13:
                    for begun in re.findall(r"I\tpersist_begin\tblock=(\d+)", validator.since_start()):
                        validator.wait_log(r"I\tpersist_done\tblock=%s\b" % begun)
                self.assertEqual(validator.new_payload(envelope), "VALID")
                if dice.random() < 0.35:
                    time.sleep(0.03)
            if target == 13:
                validator.wait_log(r"I\tpersist_done\tblock=\d+")
            done = [int(block) for block in re.findall(r"I\tpersist_done\tblock=(\d+)", validator.since_start())]
            if done:
                persisted = max(persisted, max(done))
            validator.stop(signal.SIGKILL)
            validator.start()
            head = validator.head()
            number = int(head["number"], 16)
            self.assertEqual(head["hash"], hashes[number])
            self.assertGreaterEqual(number, persisted)
            resumed_nonzero = resumed_nonzero or number > 0
            opened = re.search(r"I\tcoil\thead\t(\d+)\troots_block\t(\d+)\tresumed\t(\w+)\tunwound\t(\d+)", validator.since_start())
            self.assertIsNotNone(opened)
            self.assertEqual(int(opened.group(1)), number)
            self.assertEqual(int(opened.group(2)), number)
            unwound_seen = unwound_seen or int(opened.group(4)) > 0
            self.assertEqual(validator.forkchoice(hashes[number])["payloadStatus"]["status"], "VALID")
        self.assertTrue(resumed_nonzero)
        self.assertTrue(unwound_seen)
        current = int(validator.head()["number"], 16)
        for envelope in blocks[current:]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        self.compare_rpc(validator, self.builder, 32)

    def test_killed_during_build(self):
        blocks = self.chain(16, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator", "--persist-every", "4", "--persist-seconds", "0")
        self.save_all(validator, blocks[:8], 4)
        timestamp = int(self.genesis["timestamp"], 16)
        for wait_for_seal in (False, True):
            current = int(validator.head()["number"], 16)
            for envelope in blocks[current:10]:
                self.assertEqual(validator.new_payload(envelope), "VALID")
            attributes = self.attributes(timestamp + 22, 11, [(11 % 5, 12), (111, 7)], [(11 % 4, 11 * 17 + 1)])
            answer = validator.forkchoice(hashes[10], attributes)
            self.assertEqual(answer["payloadStatus"]["status"], "VALID")
            if wait_for_seal:
                validator.wait_log(r"E\tbuild\t11\t")
            validator.stop(signal.SIGKILL)
            validator.start()
            head = validator.head()
            number = int(head["number"], 16)
            self.assertEqual(number, 8)
            self.assertEqual(head["hash"], hashes[8])
        for envelope in blocks[8:]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        self.compare_rpc(validator, self.builder, 16)

    def test_killed_between_new_payload_and_commit(self):
        blocks = self.chain(16, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator", "--persist-every", "4", "--persist-seconds", "0")
        self.save_all(validator, blocks[:8], 4)
        kept = 0
        for upto in (9, 10, 11, 12):
            for envelope in blocks[int(validator.head()["number"], 16):upto]:
                self.assertEqual(validator.new_payload(envelope), "VALID")
            validator.stop(signal.SIGKILL)
            validator.start()
            head = validator.head()
            number = int(head["number"], 16)
            self.assertEqual(head["hash"], hashes[number])
            self.assertGreaterEqual(number, kept)
            self.assertLessEqual(number, upto)
            for at in range(number + 1):
                self.assertEqual(validator.raw_call("eth_getBlockByNumber", hex(at), True), self.builder.raw_call("eth_getBlockByNumber", hex(at), True), at)
            kept = number
        current = int(validator.head()["number"], 16)
        for envelope in blocks[current:]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        self.compare_rpc(validator, self.builder, 16)

    def test_killed_during_checkpoint(self):
        blocks = self.chain(24, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator", "--checkpoint-pages", "1", "--persist-every", "4", "--persist-seconds", "0")
        persisted = 0
        for target in (4, 8, 12, 16, 20):
            current = int(validator.head()["number"], 16)
            for number, envelope in enumerate(blocks[current:target], current + 1):
                self.assertEqual(validator.new_payload(envelope), "VALID")
                if number % 4 == 0:
                    validator.wait_log(r"I\tpersist_%s\tblock=%d\b" % ("done" if number < target else "begin", number))
            done = [int(block) for block in re.findall(r"I\tpersist_done\tblock=(\d+)", validator.since_start())]
            if done:
                persisted = max(persisted, max(done))
            validator.stop(signal.SIGKILL)
            validator.start()
            head = validator.head()
            number = int(head["number"], 16)
            self.assertEqual(head["hash"], hashes[number])
            self.assertGreaterEqual(number, persisted)
        self.assertGreater(persisted, 0)
        current = int(validator.head()["number"], 16)
        for envelope in blocks[current:]:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        self.compare_rpc(validator, self.builder, 24)

    def test_reorg_past_persisted_block_then_kill_and_restart(self):
        blocks = self.chain(8, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator", "--persist-every", "2", "--persist-seconds", "0")
        self.save_all(validator, blocks, 2)
        parent = blocks[5]["executionPayload"]
        self.assertEqual(self.builder.forkchoice(parent["blockHash"])["payloadStatus"]["status"], "VALID")
        sibling7 = self.build(parent["blockHash"], int(parent["timestamp"], 16) + 4, 77, [(3, 999)], [(1, 888)])
        sibling8 = self.build(self.hash(sibling7), int(parent["timestamp"], 16) + 6, 78, [(2, 777)], [(2, 666)])
        self.assertEqual(validator.new_payload(sibling7), "ACCEPTED")
        self.assertEqual(validator.forkchoice(self.hash(sibling7))["payloadStatus"]["status"], "VALID")
        validator.stop(signal.SIGKILL)
        validator.start()
        head = validator.head()
        number = int(head["number"], 16)
        self.assertIn(number, (6, 7))
        self.assertEqual(head["hash"], hashes[6] if number == 6 else self.hash(sibling7))
        if number == 6:
            self.assertEqual(validator.new_payload(sibling7), "VALID")
        self.assertEqual(validator.new_payload(sibling8), "VALID")
        self.assertEqual(validator.head()["hash"], self.hash(sibling8))
        self.compare_rpc(validator, self.builder, 8)

    def test_wrong_chain_or_genesis_is_refused(self):
        blocks = self.chain(4, with_logs=True)
        hashes = [self.genesis["hash"]] + [self.hash(envelope) for envelope in blocks]
        validator = self.node("validator")
        for envelope in blocks:
            self.assertEqual(validator.new_payload(envelope), "VALID")
        validator.stop(signal.SIGTERM)
        write_genesis(os.path.join(self.directory, "other_genesis.json"), chain_id=13371337, timestamp=1_750_000_123)
        write_genesis(os.path.join(self.directory, "other_chain.json"), chain_id=13371338, funded=self.addresses)
        for bad, phrase in (("other_genesis.json", "belongs to genesis"), ("other_chain.json", "belongs to chain")):
            run = subprocess.run(validator.command(free_port(), free_port(), genesis=bad), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
            self.assertNotEqual(run.returncode, 0, run.stdout)
            self.assertIn("E\tstopped\t", run.stdout)
            self.assertIn(phrase, run.stdout)
            self.assertNotIn("panicked", run.stdout)
        validator.start()
        self.assertEqual(int(validator.head()["number"], 16), 4)
        self.assertEqual(validator.head()["hash"], hashes[4])
        self.compare_rpc(validator, self.builder, 4)


if __name__ == "__main__":
    unittest.main()
