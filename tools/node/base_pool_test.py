"""The transaction pool of a Base node in Engine API mode, from the outside: answers, lists, limits, blocks, a reorg, a restart."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from engine_test import INFO_SENDER, INFO_TARGET, SECRET, ZERO, Node, deposit, l1_info, write_genesis
from ethereum_test import keccak
from l1_follow_test import Key
from ws_test import node_binary, rlp_bytes, rlp_list, rlp_uint

CHAIN = 13371337
GWEI = 10**9
ETHER = 10**18
TARGET = bytes.fromhex("ee" * 20)
RECIPIENT = "0x4200000000000000000000000000000000000011"
KEYS = [Key(0x1000 + at) for at in range(8)]
POOR = Key(0x2000)
CODED = Key(0x3000)


def transfer(key, nonce, tip=GWEI, fee=2 * GWEI, gas=21_000, value=1, chain=CHAIN, data=b""):
    fields = [rlp_uint(item) for item in (chain, nonce, tip, fee, gas)] + [rlp_bytes(TARGET), rlp_uint(value), rlp_bytes(data), rlp_list([])]
    return "0x" + (b"\x02" + rlp_list(fields + key.sign(keccak(b"\x02" + rlp_list(fields))))).hex()


def charged_info(number, scalar):
    words = [(scalar, 4), (0, 4), (number, 8), (1_750_000_000, 8), (1, 8), (1, 32), (1, 32), (7, 32), (9, 32), (0, 4), (0, 8), (0, 2)]
    data = bytes.fromhex("3db6be2b") + b"".join(value.to_bytes(size, "big") for value, size in words)
    return deposit(hashlib.sha256(b"info%d" % number).digest(), INFO_SENDER, INFO_TARGET, 0, data)


def name(raw):
    return "0x" + keccak(bytes.fromhex(raw[2:])).hex()


def address(key):
    return "0x" + key.address.hex()


class BasePool(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = node_binary()

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="sw-base-pool-test-")
        path = os.path.join(self.directory, "genesis.json")
        write_genesis(path)
        with open(path) as source:
            genesis = json.load(source)
        for key in KEYS:
            genesis["alloc"][key.address.hex()] = {"balance": hex(100 * ETHER)}
        genesis["alloc"][CODED.address.hex()] = {"balance": hex(100 * ETHER), "code": "0x00"}
        with open(path, "w") as out:
            json.dump(genesis, out)
        with open(os.path.join(self.directory, "jwt"), "w") as out:
            out.write(SECRET.hex())
        self.nodes = []
        self.number = 0

    def tearDown(self):
        for node in self.nodes:
            node.stop()
        shutil.rmtree(self.directory, ignore_errors=True)

    def node(self, name="builder", *extra):
        node = Node(self.binary, self.directory, name, extra)
        self.nodes.append(node)
        return node

    def refusal(self, node, raw):
        reply = node.raw_call("eth_sendRawTransaction", raw, public=True)
        self.assertIn("error", reply, reply)
        return reply["error"]["message"]

    def lists(self, node, method, *params):
        answer = node.call(method, *params, public=True)
        return {side: {sender.lower(): txs for sender, txs in senders.items()} if method != "txpool_contentFrom" else senders for side, senders in answer.items()}

    def status(self, node):
        status = node.call("txpool_status", public=True)
        return int(status["pending"], 16), int(status["queued"], 16)

    def attributes(self, timestamp, number, pool=True, scalar=0):
        return {
            "timestamp": hex(timestamp), "prevRandao": ZERO, "suggestedFeeRecipient": RECIPIENT, "withdrawals": [], "parentBeaconBlockRoot": ZERO,
            "transactions": [charged_info(number, scalar) if scalar else l1_info(number)], "noTxPool": not pool, "gasLimit": hex(60_000_000), "eip1559Params": "0x0000003200000001", "minBaseFee": "0x0",
        }

    def build(self, node, parent, pool=True, wait=None, later=0, scalar=0):
        number, timestamp = int(parent["number"], 16) + 1, int(parent["timestamp"], 16) + 2 + later
        answer = node.forkchoice(parent["hash"], self.attributes(timestamp, number, pool, scalar))
        self.assertEqual(answer["payloadStatus"]["status"], "VALID")
        time.sleep((0.3 if pool else 0.0) if wait is None else wait)
        return node.call("engine_getPayloadV4", answer["payloadId"])

    def land(self, node, envelope, answer="VALID"):
        self.assertEqual(node.new_payload(envelope), answer)
        hash = envelope["executionPayload"]["blockHash"]
        self.assertEqual(node.forkchoice(hash)["payloadStatus"]["status"], "VALID")
        return node.head()

    def block(self, node, parent, pool=True):
        envelope = self.build(node, parent, pool)
        return self.land(node, envelope), envelope["executionPayload"]["transactions"][1:]

    def test_a_transaction_is_answered_listed_built_and_gone(self):
        node = self.node()
        key = KEYS[0]
        raw = transfer(key, 0)
        self.assertEqual(node.call("eth_sendRawTransaction", raw, public=True), name(raw))
        self.assertEqual(self.status(node), (1, 0))
        waiting = node.call("eth_getTransactionByHash", name(raw), public=True)
        self.assertEqual((waiting["hash"], waiting["blockNumber"], waiting["from"].lower()), (name(raw), None, address(key)))
        self.assertEqual(node.call("eth_getTransactionCount", address(key), "pending", public=True), "0x1")
        self.assertEqual(node.call("eth_getTransactionCount", address(key), "latest", public=True), "0x0")
        second = transfer(key, 1)
        self.assertEqual(node.call("eth_sendRawTransaction", second), name(second))
        self.assertEqual(node.call("eth_getTransactionCount", address(key), "pending", public=True), "0x2")
        head, included = self.block(node, node.head())
        self.assertEqual(included, [raw, second])
        self.assertEqual(self.status(node), (0, 0))
        self.assertEqual(node.call("eth_getTransactionByHash", name(raw), public=True)["blockNumber"], "0x1")
        self.assertEqual(node.call("eth_getTransactionCount", address(key), "pending", public=True), "0x2")
        self.assertEqual(self.refusal(node, raw), "nonce too low")
        head, included = self.block(node, head)
        self.assertEqual(included, [])

    def test_refusals_have_the_texts_clients_know(self):
        node = self.node()
        key = KEYS[1]
        raw = transfer(key, 0)
        node.call("eth_sendRawTransaction", raw, public=True)
        self.assertEqual(self.refusal(node, raw), "already known")
        self.assertEqual(self.refusal(node, transfer(key, 0, value=2)), "replacement transaction underpriced")
        self.assertEqual(self.refusal(node, transfer(key, 0, tip=GWEI * 109 // 100, fee=2 * GWEI * 109 // 100, value=2)), "replacement transaction underpriced")
        better = transfer(key, 0, tip=GWEI * 110 // 100, fee=2 * GWEI * 110 // 100, value=2)
        self.assertEqual(node.call("eth_sendRawTransaction", better, public=True), name(better))
        self.assertIsNone(node.call("eth_getTransactionByHash", name(raw), public=True))
        self.assertEqual(self.status(node), (1, 0))
        self.assertEqual(self.refusal(node, transfer(POOR, 0)), "insufficient funds for gas * price + value")
        self.assertEqual(self.refusal(node, transfer(key, 1, value=101 * ETHER)), "insufficient funds for gas * price + value")
        self.assertEqual(self.refusal(node, transfer(key, 1, chain=1)), "invalid chain id for signer")
        self.assertEqual(self.refusal(node, transfer(key, 1, gas=20_000)), "intrinsic gas too low")
        self.assertEqual(self.refusal(node, transfer(key, 1, gas=60_000_001)), "exceeds block gas limit")
        self.assertEqual(self.refusal(node, transfer(key, 1, tip=3 * GWEI)), "max priority fee per gas higher than max fee per gas")
        self.assertEqual(self.refusal(node, transfer(key, 64)), "nonce too high")
        self.assertEqual(self.refusal(node, "0x02c0"), "transaction cannot be decoded")
        self.assertEqual(self.status(node), (1, 0))
        head, included = self.block(node, node.head())
        self.assertEqual(included, [better])

    def test_a_gap_waits_and_the_lists_show_both_sides(self):
        node = self.node()
        key, other = KEYS[2], KEYS[3]
        late = transfer(key, 1)
        node.call("eth_sendRawTransaction", late, public=True)
        self.assertEqual(self.status(node), (0, 1))
        self.assertEqual(node.call("eth_getTransactionCount", address(key), "pending", public=True), "0x0")
        head, included = self.block(node, node.head())
        self.assertEqual(included, [])
        alone = transfer(other, 0)
        node.call("eth_sendRawTransaction", alone, public=True)
        content = self.lists(node, "txpool_content")
        self.assertEqual(list(content["queued"]), [address(key)])
        self.assertEqual(content["queued"][address(key)]["1"]["hash"], name(late))
        self.assertEqual(content["pending"][address(other)]["0"]["hash"], name(alone))
        first = transfer(key, 0)
        node.call("eth_sendRawTransaction", first, public=True)
        self.assertEqual(self.status(node), (3, 0))
        own = self.lists(node, "txpool_contentFrom", address(key))
        self.assertEqual(sorted(own["pending"]), ["0", "1"])
        self.assertEqual(own["queued"], {})
        inspect = self.lists(node, "txpool_inspect")
        self.assertIn("21000 gas", inspect["pending"][address(key)]["0"])
        head, included = self.block(node, head)
        self.assertEqual(sorted(included), sorted([alone, first, late]))
        self.assertLess(included.index(first), included.index(late))

    def test_a_full_pool_keeps_what_pays_more(self):
        node = self.node("builder", "--txpool-count", "4", "--engine-order", "tip")
        raws = [transfer(key, 0, tip=(at + 2) * GWEI, fee=20 * GWEI) for at, key in enumerate(KEYS[:4])]
        for raw in raws:
            node.call("eth_sendRawTransaction", raw, public=True)
        self.assertEqual(self.refusal(node, transfer(KEYS[4], 0, tip=GWEI, fee=20 * GWEI)), "txpool is full")
        rich = transfer(KEYS[5], 0, tip=9 * GWEI, fee=20 * GWEI)
        node.call("eth_sendRawTransaction", rich, public=True)
        self.assertEqual(self.status(node), (4, 0))
        self.assertIsNone(node.call("eth_getTransactionByHash", name(raws[0]), public=True))
        head, included = self.block(node, node.head())
        self.assertEqual(included, [rich, raws[3], raws[2], raws[1]])

    def test_an_unwound_block_gives_its_transactions_back(self):
        node, other = self.node(), self.node("other")
        genesis = node.head()
        raw = transfer(KEYS[0], 0)
        node.call("eth_sendRawTransaction", raw, public=True)
        ours, included = self.block(node, genesis)
        self.assertEqual(included, [raw])
        self.assertEqual(self.status(node), (0, 0))
        number, timestamp = 1, int(genesis["timestamp"], 16) + 4
        answer = other.forkchoice(genesis["hash"], self.attributes(timestamp, number, pool=False))
        rival = other.call("engine_getPayloadV4", answer["payloadId"])
        self.assertNotEqual(rival["executionPayload"]["blockHash"], ours["hash"])
        theirs = self.land(node, rival, "ACCEPTED")
        self.assertEqual(theirs["hash"], rival["executionPayload"]["blockHash"])
        self.assertEqual(self.status(node), (1, 0))
        self.assertEqual(node.call("eth_getTransactionCount", address(KEYS[0]), "pending", public=True), "0x1")
        self.assertEqual(self.refusal(node, raw), "already known")
        head, included = self.block(node, theirs)
        self.assertEqual(included, [raw])
        self.assertEqual(self.status(node), (0, 0))

    def test_a_payload_nobody_takes_costs_the_next_one_nothing(self):
        node = self.node()
        genesis = node.head()
        raw = transfer(KEYS[0], 0)
        node.call("eth_sendRawTransaction", raw, public=True)
        first = self.build(node, genesis)["executionPayload"]
        self.assertEqual(first["transactions"][1:], [raw])
        second = self.build(node, genesis, later=2)["executionPayload"]
        self.assertNotEqual(second["blockHash"], first["blockHash"])
        self.assertEqual(second["transactions"][1:], [raw])
        self.assertEqual(self.status(node), (1, 0))

    def test_the_balance_has_to_cover_the_l1_fee_too(self):
        node = self.node()
        head = self.land(node, self.build(node, node.head(), scalar=1_000_000))
        gas = 21_000 * 2 * GWEI
        all_of_it = transfer(KEYS[5], 0, value=100 * ETHER - gas)
        self.assertEqual(self.refusal(node, all_of_it), "insufficient funds for gas * price + value")
        with_room = transfer(KEYS[5], 0, value=100 * ETHER - gas - 10_000)
        self.assertEqual(node.call("eth_sendRawTransaction", with_room, public=True), name(with_room))
        head, included = self.block(node, head)
        self.assertEqual(included, [with_room])

    def test_the_data_limits_of_the_batcher_are_obeyed(self):
        node = self.node()
        raws = [transfer(key, 0) for key in KEYS[:3]]
        for raw in raws:
            node.call("eth_sendRawTransaction", raw, public=True)
        self.assertIs(node.call("miner_setMaxDASize", "0x1", "0x0"), True)
        head, included = self.block(node, node.head())
        self.assertEqual(included, [])
        self.assertEqual(self.status(node), (3, 0))
        self.assertIs(node.call("miner_setMaxDASize", "0x0", hex(250), public=True), True)
        head, included = self.block(node, head)
        self.assertEqual(len(included), 2)
        head, included = self.block(node, head)
        self.assertEqual(len(included), 1)
        self.assertIs(node.call("miner_setMaxDASize", "0x0", "0x0"), True)
        self.assertIn("error", node.raw_call("miner_setMaxDASize", "0x0"))

    def test_a_block_with_little_data_room_takes_what_still_fits(self):
        node = self.node("builder", "--engine-order", "tip")
        noise = b"".join(hashlib.sha256(b"noise%d" % at).digest() for at in range(63))[:2000]
        big = transfer(KEYS[0], 0, tip=5 * GWEI, fee=6 * GWEI, gas=200_000, data=noise)
        small = [transfer(key, 0) for key in KEYS[1:3]]
        for raw in [big] + small:
            self.assertEqual(node.call("eth_sendRawTransaction", raw, public=True), name(raw))
        self.assertIs(node.call("miner_setMaxDASize", "0x0", hex(250)), True)
        head, included = self.block(node, node.head())
        self.assertEqual(sorted(included), sorted(small))
        self.assertEqual(self.status(node), (1, 0))
        self.assertIs(node.call("miner_setMaxDASize", "0x0", "0x0"), True)
        head, included = self.block(node, head)
        self.assertEqual(included, [big])

    def test_a_sender_goes_on_with_its_next_nonce_after_each_block(self):
        node = self.node()
        raws = [transfer(KEYS[0], nonce) for nonce in range(3)]
        for raw in raws:
            node.call("eth_sendRawTransaction", raw, public=True)
        self.assertIs(node.call("miner_setMaxDASize", "0x0", hex(100)), True)
        head = node.head()
        for at, raw in enumerate(raws):
            head, included = self.block(node, head)
            self.assertEqual(included, [raw])
            self.assertEqual(self.status(node), (2 - at, 0))

    def cannot_run(self, *extra):
        node = self.node("builder", *extra)
        bad = transfer(CODED, 0)
        good = transfer(KEYS[0], 0)
        self.assertEqual(node.call("eth_sendRawTransaction", bad, public=True), name(bad))
        node.call("eth_sendRawTransaction", good, public=True)
        self.assertEqual(self.refusal(node, transfer(CODED, 1)), "in-flight transaction limit reached for delegated accounts")
        head = node.head()
        included = []
        for _ in range(4):
            envelope = self.build(node, head, wait=0.3)
            head = self.land(node, envelope)
            included += envelope["executionPayload"]["transactions"][1:]
        self.assertEqual(included, [good])
        self.assertEqual(self.status(node), (0, 0))
        self.assertIsNone(node.call("eth_getTransactionByHash", name(bad), public=True))

    def test_what_cannot_run_leaves(self):
        self.cannot_run("--engine-inclusion", "exact")

    def test_what_cannot_run_leaves_when_only_covered_work_is_included(self):
        self.cannot_run("--engine-workers", "2", "--engine-inclusion", "covered")

    def test_transactions_that_arrive_while_a_payload_is_open_are_added(self):
        node = self.node("builder", "--engine-workers", "2", "--engine-inclusion", "covered", "--engine-warm", "1")
        head = node.head()
        first = transfer(KEYS[0], 0)
        node.call("eth_sendRawTransaction", first, public=True)
        number, timestamp = 1, int(head["timestamp"], 16) + 2
        answer = node.forkchoice(head["hash"], self.attributes(timestamp, number))
        later = [transfer(KEYS[0], 1), transfer(KEYS[1], 0, tip=3 * GWEI, fee=4 * GWEI)]
        for raw in later:
            node.call("eth_sendRawTransaction", raw, public=True)
        time.sleep(1.0)
        envelope = node.call("engine_getPayloadV4", answer["payloadId"])
        self.assertEqual(sorted(envelope["executionPayload"]["transactions"][1:]), sorted([first] + later))
        self.land(node, envelope)
        self.assertEqual(self.status(node), (0, 0))

    def test_after_a_restart_the_pool_is_empty(self):
        node = self.node()
        raw = transfer(KEYS[0], 0)
        node.call("eth_sendRawTransaction", raw, public=True)
        self.assertEqual(self.status(node), (1, 0))
        node.stop()
        node.start()
        self.assertEqual(self.status(node), (0, 0))
        self.assertEqual(node.call("eth_sendRawTransaction", raw, public=True), name(raw))


if __name__ == "__main__":
    unittest.main()
