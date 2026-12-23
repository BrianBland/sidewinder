import base64
import hashlib
import hmac
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ws_test import node_binary, rlp_bytes, rlp_list, rlp_uint

SECRET = bytes(range(32))
ZERO = "0x" + "00" * 32
KEEPER = "cc" * 20
SENDER = "10" * 20
INFO_SENDER = "deaddeaddeaddeaddeaddeaddeaddeaddead0001"
INFO_TARGET = "4200000000000000000000000000000000000015"
KEEPS_WORD_AT_WORD = "602035" + "5f35" + "55" + "43" + "6080" + "55"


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


def write_genesis(path):
    forks = ["homestead", "eip150", "eip155", "eip158", "byzantium", "constantinople", "petersburg", "istanbul", "muirGlacier", "berlin", "london", "arrowGlacier", "grayGlacier", "mergeNetsplit", "bedrock"]
    times = ["shanghai", "cancun", "prague", "regolith", "canyon", "ecotone", "fjord", "granite", "holocene", "isthmus", "jovian"]
    config = {"chainId": 13371337, "terminalTotalDifficulty": 1, "depositContractAddress": "0x" + "00" * 20}
    config.update({fork + "Block": 0 for fork in forks})
    config.update({fork + "Time": 0 for fork in times})
    config["optimism"] = {"eip1559Elasticity": 1, "eip1559Denominator": 50, "eip1559DenominatorCanyon": 50}
    genesis = {
        "config": config, "nonce": "0x0", "timestamp": hex(1_750_000_000), "extraData": "0x0100000032000000010000000000000000",
        "gasLimit": hex(60_000_000), "difficulty": "0x0", "mixHash": ZERO, "coinbase": "0x4200000000000000000000000000000000000011",
        "alloc": {KEEPER: {"balance": "0x0", "code": "0x" + KEEPS_WORD_AT_WORD}},
        "number": "0x0", "gasUsed": "0x0", "parentHash": ZERO, "baseFeePerGas": "0x1", "excessBlobGas": "0x0", "blobGasUsed": "0x0",
    }
    with open(path, "w") as out:
        json.dump(genesis, out)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Node:
    def __init__(self, binary, directory, name, extra=()):
        self.binary, self.directory, self.name, self.extra = binary, directory, name, list(extra)
        self.start()

    def start(self):
        self.engine, self.http = free_port(), free_port()
        self.log_path = os.path.join(self.directory, self.name + ".log")
        self.log = open(self.log_path, "a")
        mark = os.path.getsize(self.log_path)
        self.process = subprocess.Popen([
            self.binary, "--genesis", os.path.join(self.directory, "genesis.json"), "--datadir", os.path.join(self.directory, self.name),
            "--block-time", "2", "--engine-port", str(self.engine), "--http-port", str(self.http), "--engine-jwt", os.path.join(self.directory, "jwt"),
            "--pool-mb", "64", "--arena-gb", "1", "--duration-ms", "600000",
        ] + self.extra, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 60
        while time.time() < deadline:
            with open(self.log_path) as log:
                log.seek(mark)
                text = log.read()
            if "engine\tlistening=%d" % self.engine in text:
                return
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        self.stop()
        raise RuntimeError("%s did not start:\n%s" % (self.name, text))

    def stop(self, how=signal.SIGTERM):
        if self.process.poll() is None:
            self.process.send_signal(how)
            self.process.wait(timeout=60)
        self.log.close()

    def token(self):
        text = lambda data: base64.urlsafe_b64encode(data).rstrip(b"=")
        signed = text(b'{"typ":"JWT","alg":"HS256"}') + b"." + text(json.dumps({"iat": int(time.time())}).encode())
        return (signed + b"." + text(hmac.new(SECRET, signed, hashlib.sha256).digest())).decode()

    def post(self, port, body):
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + self.token()}
        with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:%d/" % port, data=json.dumps(body).encode(), headers=headers), timeout=30) as reply:
            return json.loads(reply.read())

    def call(self, method, *params):
        reply = self.post(self.engine, {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)})
        if "error" in reply:
            raise RuntimeError("%s: %s" % (method, reply["error"]))
        return reply["result"]

    def new_payload(self, envelope):
        return self.call("engine_newPayloadV4", envelope["executionPayload"], [], ZERO, [])["status"]

    def forkchoice(self, head, attributes=None, settled=ZERO):
        return self.call("engine_forkchoiceUpdatedV3", {"headBlockHash": head, "safeBlockHash": settled, "finalizedBlockHash": settled}, attributes)

    def slot(self, slot):
        return int(self.call("eth_getStorageAt", "0x" + KEEPER, hex(slot), "latest"), 16)

    def head(self):
        return self.call("eth_getBlockByNumber", "latest", False)


class EngineEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = node_binary()

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="sw-engine-test-")
        write_genesis(os.path.join(self.directory, "genesis.json"))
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

    def build(self, parent, timestamp, number, words):
        attributes = {
            "timestamp": hex(timestamp), "prevRandao": ZERO, "suggestedFeeRecipient": "0x4200000000000000000000000000000000000011",
            "withdrawals": [], "parentBeaconBlockRoot": ZERO, "transactions": [l1_info(number)] + [keep(*word) for word in words],
            "noTxPool": True, "gasLimit": hex(60_000_000), "eip1559Params": "0x0000003200000001", "minBaseFee": "0x0",
        }
        answer = self.builder.forkchoice(parent, attributes)
        self.assertEqual(answer["payloadStatus"]["status"], "VALID")
        envelope = self.builder.call("engine_getPayloadV4", answer["payloadId"])
        self.assertEqual(len(envelope["executionPayload"]["transactions"]), 1 + len(words))
        self.assertEqual(self.builder.new_payload(envelope), "VALID")
        return envelope

    def chain(self, count, start=1):
        out, parent, timestamp = [], self.genesis["hash"], int(self.genesis["timestamp"], 16)
        for number in range(1, count + 1):
            envelope = self.build(parent, timestamp + 2 * number, number, [(number % 5, start + number), (100 + number, 7)])
            out.append(envelope)
            parent = envelope["executionPayload"]["blockHash"]
        return out

    def hash(self, envelope):
        return envelope["executionPayload"]["blockHash"]

    def test_every_call_after_the_answer_sees_the_block(self):
        validators = [self.node("serial"), self.node("parallel", "--parallel", "4", "--jit", "1", "--jit-mb", "64")]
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
            validator.stop(signal.SIGKILL if upto % 2 == 1 else signal.SIGTERM)
            validator.start()
            head = validator.head()
            self.assertEqual(head["hash"], hashes[int(head["number"], 16)])


if __name__ == "__main__":
    unittest.main()
