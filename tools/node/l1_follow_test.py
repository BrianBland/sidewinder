"""A Base follower that reads L1 only from the Ethereum node: batches in calldata and blobs, a deposit, a reorg, finality.

It reads once over RPC and the beacon routes, and once as a peer over devp2p, where the test says which blocks are confirmed.

The L1 chain is made here, block by block, with its own roots, so the node checks all of it.
The L2 blocks are stand-ins without execution (tools/node/l1_feed.rs); reading and deriving is the code of the Base node.
Needs a node built with "--cfg engine_fixtures" in SW_FIXTURES_BIN; engine_fixtures.py --build-only builds one.
"""
import hashlib
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from engine_test import SECRET, ZERO, free_port
from ethereum_test import EthereumNode
from keys import keccak, public_key
from ws_test import rlp_bytes, rlp_list, rlp_uint

CHAIN = 1337
SLOT = 12
GWEI = 10**9
LIMIT = 30_000_000
PRIME = 2**256 - 2**32 - 977
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
POINT = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
INBOX = bytes.fromhex("ff" + "00" * 17 + "1337")
PORTAL = bytes.fromhex("a0" * 20)
MINER = bytes.fromhex("c0" * 20)
USER = bytes.fromhex("0b" * 20)
TARGET = bytes.fromhex("0c" * 20)
QUEUES = ["00000961ef480eb55e80d19ad83579a64c007002", "0000bbddc7ce488642fb579f8b00f3a590007251"]
DEPOSITED = keccak(b"TransactionDeposited(address,address,uint256,bytes)")
PORTAL_CODE = bytes.fromhex("365f5f37" + "5f" + "73") + TARGET + b"\x73" + USER + b"\x7f" + DEPOSITED + bytes.fromhex("365fa400")
EMPTY_ROOT = keccak(b"\x80")
NO_CODE = keccak(b"")


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % PRIME == 0:
        return None
    slope = (3 * a[0] * a[0] * pow(2 * a[1], -1, PRIME) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, PRIME)) % PRIME
    x = (slope * slope - a[0] - b[0]) % PRIME
    return x, (slope * (a[0] - x) - a[1]) % PRIME


def times(point, by):
    out = None
    while by:
        if by & 1:
            out = add(out, point)
        point, by = add(point, point), by >> 1
    return out


class Key:
    def __init__(self, secret):
        self.secret = secret
        x, y = times(POINT, secret)
        self.address = keccak(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:]

    def sign(self, digest):
        once = int.from_bytes(hashlib.sha256(self.secret.to_bytes(32, "big") + digest).digest(), "big") % ORDER
        x, y = times(POINT, once)
        r = x % ORDER
        s = pow(once, -1, ORDER) * (int.from_bytes(digest, "big") + r * self.secret) % ORDER
        odd = y & 1
        if s > ORDER // 2:
            s, odd = ORDER - s, odd ^ 1
        return [rlp_uint(odd), rlp_uint(r), rlp_uint(s)]


def compact(path, leaf):
    flag = 2 * leaf + len(path) % 2
    nibbles = ([flag] if len(path) % 2 else [flag, 0]) + path
    return bytes(nibbles[at] << 4 | nibbles[at + 1] for at in range(0, len(nibbles), 2))


def trie_node(items):
    if len(items) == 1:
        return rlp_list([rlp_bytes(compact(items[0][0], True)), rlp_bytes(items[0][1])])
    shared = len(os.path.commonprefix([path for path, _ in items]))
    if shared:
        return rlp_list([rlp_bytes(compact(items[0][0][:shared], False)), linked([(path[shared:], value) for path, value in items])])
    branches = [[(path[1:], value) for path, value in items if path[0] == nibble] for nibble in range(16)]
    return rlp_list([linked(branch) if branch else b"\x80" for branch in branches] + [b"\x80"])


def linked(items):
    raw = trie_node(items)
    return raw if len(raw) < 32 else rlp_bytes(keccak(raw))


def trie_root(pairs):
    items = [([nibble for byte in key for nibble in (byte >> 4, byte & 15)], value) for key, value in pairs]
    return keccak(trie_node(items)) if items else EMPTY_ROOT


def list_root(raws):
    return trie_root([(rlp_uint(at), raw) for at, raw in enumerate(raws)])


def bloom_of(parts):
    bloom = 0
    for part in parts:
        digest = keccak(part)
        for at in (0, 2, 4):
            bloom |= 1 << (int.from_bytes(digest[at:at + 2], "big") & 2047)
    return bloom.to_bytes(256, "big")


class Block:
    def __init__(self, number, time, digest, accounts, base_fee, gas_used, payload=None, hashes=(), beacon_root=None, raws=()):
        self.number, self.time, self.hash, self.accounts, self.base_fee, self.gas_used = number, time, digest, accounts, base_fee, gas_used
        self.payload, self.hashes, self.beacon_root, self.raws = payload, list(hashes), beacon_root, list(raws)


class Send:
    def __init__(self, to, data, blobs=()):
        self.to, self.data, self.blobs = to, data, list(blobs)


def text(value):
    return "0x" + (value.hex() if isinstance(value, bytes) else "%x" % value)


class Maker:
    def __init__(self, started):
        self.key = Key(int.from_bytes(hashlib.sha256(b"a batcher of a private chain").digest(), "big"))
        self.started = started
        self.first = {self.key.address: (0, 10**21, b""), PORTAL: (1, 0, PORTAL_CODE)} | {bytes.fromhex(name): (1, 0, b"\x00") for name in QUEUES}

    def genesis(self):
        forks = ["homestead", "eip150", "eip155", "eip158", "byzantium", "constantinople", "petersburg", "istanbul", "berlin", "london"]
        config = {"chainId": CHAIN, "terminalTotalDifficulty": 0, "depositContractAddress": "0x00000000219ab540356cbb839cbe05303d7705fa"}
        config |= {fork + "Block": 0 for fork in forks} | {fork + "Time": 0 for fork in ("shanghai", "cancun", "prague", "osaka", "bpo1", "bpo2")}
        config["blobSchedule"] = {name: {"target": target, "max": most, "baseFeeUpdateFraction": fraction} for name, target, most, fraction in (
            ("cancun", 3, 6, 3338477), ("prague", 6, 9, 5007716), ("osaka", 6, 9, 5007716), ("bpo1", 10, 15, 8346193), ("bpo2", 14, 21, 11684671))}
        return {
            "config": config, "nonce": "0x0", "timestamp": hex(self.started), "extraData": "0x", "gasLimit": hex(LIMIT), "difficulty": "0x0", "mixHash": ZERO,
            "coinbase": "0x" + "00" * 20, "number": "0x0", "gasUsed": "0x0", "parentHash": ZERO, "baseFeePerGas": hex(GWEI), "excessBlobGas": "0x0", "blobGasUsed": "0x0",
            "alloc": {text(address): {"nonce": hex(nonce), "balance": hex(balance), "code": text(code)} for address, (nonce, balance, code) in self.first.items()},
        }

    def state_root(self, accounts):
        held = [(keccak(address), rlp_list([rlp_uint(nonce), rlp_uint(balance), rlp_bytes(EMPTY_ROOT), rlp_bytes(keccak(code) if code else NO_CODE)])) for address, (nonce, balance, code) in accounts.items()]
        return trie_root(held)

    def header(self, parent, number, time, miner, state, sent, received, bloom, used, mix, base_fee, blob_gas, beacon_root):
        fields = [rlp_bytes(part) for part in (parent, keccak(b"\xc0"), miner, state, sent, received, bloom)]
        fields += [rlp_uint(value) for value in (0, number, LIMIT, used, time)] + [rlp_bytes(b""), rlp_bytes(mix), rlp_bytes(bytes(8)), rlp_uint(base_fee), rlp_bytes(EMPTY_ROOT)]
        fields += [rlp_uint(blob_gas), rlp_uint(0), rlp_bytes(beacon_root), rlp_bytes(hashlib.sha256().digest())]
        return keccak(rlp_list(fields))

    def start(self):
        digest = self.header(bytes(32), 0, self.started, bytes(20), self.state_root(self.first), EMPTY_ROOT, EMPTY_ROOT, bytes(256), 0, bytes(32), GWEI, 0, bytes(32))
        return Block(0, self.started, digest, self.first, GWEI, 0)

    def signed(self, send, nonce, base_fee):
        fields = [rlp_uint(value) for value in (CHAIN, nonce, GWEI, 2 * base_fee + GWEI, 2_000_000)] + [rlp_bytes(send.to), rlp_uint(0), rlp_bytes(send.data), rlp_list([])]
        if send.blobs:
            fields += [rlp_uint(GWEI), rlp_list([rlp_bytes(name) for name in send.blobs])]
        kind = b"\x03" if send.blobs else b"\x02"
        return kind + rlp_list(fields + self.key.sign(keccak(kind + rlp_list(fields))))

    def cost(self, send):
        zeros = send.data.count(0)
        rest = len(send.data) - zeros
        work, logs = 0, []
        if send.to == PORTAL:
            words = (len(send.data) + 31) // 32
            work = 2 * 6 + 3 * 4 + 3 * words + words * words // 512 + 3 * words + 375 * 5 + 8 * len(send.data)
            logs = [(PORTAL, [DEPOSITED, bytes(12) + USER, bytes(12) + TARGET, bytes(32)], send.data)]
        return max(21_000 + 4 * zeros + 16 * rest + work, 21_000 + 10 * zeros + 40 * rest), logs

    def next(self, parent, tag, sends):
        target = LIMIT // 2
        base_fee = parent.base_fee - parent.base_fee * (target - parent.gas_used) // target // 8
        accounts, used, blobs, raws, receipts, bloom = dict(parent.accounts), 0, [], [], [], bytes(256)
        for send in sends:
            nonce, balance, _ = accounts[self.key.address]
            raws.append(self.signed(send, nonce, base_fee))
            gas, logs = self.cost(send)
            used += gas
            blobs += send.blobs
            accounts[self.key.address] = (nonce + 1, balance - gas * (base_fee + GWEI) - len(send.blobs) * 131_072, b"")
            accounts[MINER] = (0, accounts.get(MINER, (0, 0))[1] + gas * GWEI, b"")
            own = bloom_of([part for address, topics, _ in logs for part in [address] + topics])
            bloom = bytes(a | b for a, b in zip(bloom, own))
            written = [rlp_list([rlp_bytes(address), rlp_list([rlp_bytes(topic) for topic in topics]), rlp_bytes(data)]) for address, topics, data in logs]
            receipts.append(raws[-1][:1] + rlp_list([rlp_uint(1), rlp_uint(used), rlp_bytes(own), rlp_list(written)]))
        number, time = parent.number + 1, parent.time + SLOT
        mix, beacon_root = keccak(b"mix" + tag + bytes([number])), keccak(b"beacon" + tag + bytes([number]))
        state, received = self.state_root(accounts), list_root(receipts)
        digest = self.header(parent.hash, number, time, MINER, state, list_root(raws), received, bloom, used, mix, base_fee, 131_072 * len(blobs), beacon_root)
        payload = {
            "parentHash": text(parent.hash), "feeRecipient": text(MINER), "stateRoot": text(state), "receiptsRoot": text(received), "logsBloom": text(bloom), "prevRandao": text(mix),
            "blockNumber": text(number), "gasLimit": text(LIMIT), "gasUsed": text(used), "timestamp": text(time), "extraData": "0x", "baseFeePerGas": text(base_fee),
            "blockHash": text(digest), "transactions": [text(raw) for raw in raws], "withdrawals": [], "blobGasUsed": text(131_072 * len(blobs)), "excessBlobGas": "0x0",
        }
        return Block(number, time, digest, accounts, base_fee, used, payload, blobs, beacon_root, raws)


def frame_of(batches):
    packed = zlib.compress(b"".join(rlp_bytes(batch) for batch in batches))
    return b"\x00" + hashlib.sha256(packed).digest()[:16] + bytes(2) + len(packed).to_bytes(4, "big") + packed + b"\x01"


def blob_of(data):
    stream = b"\x00" + len(data).to_bytes(3, "big") + data
    stream += bytes(-len(stream) % 127)
    out = b""
    for at in range(0, len(stream), 127):
        part = stream[at:at + 127]
        x, y, z = part[31], part[63], part[95]
        out += bytes([x & 0x3F]) + part[:31] + bytes([(y & 0x0F) | (x & 0xC0) >> 2]) + part[32:63]
        out += bytes([z & 0x3F]) + part[64:95] + bytes([(z & 0xC0) >> 2 | (y & 0xF0) >> 4]) + part[96:127]
    return out + bytes(131_072 - len(out))


def opaque(mint, value, gas, data):
    inner = mint.to_bytes(32, "big") + value.to_bytes(32, "big") + gas.to_bytes(8, "big") + b"\x00" + data
    return (32).to_bytes(32, "big") + len(inner).to_bytes(32, "big") + inner + bytes(-len(inner) % 32)


def store_blobs(directory, slot, root, blobs):
    table = b"SWBLOB01" + slot.to_bytes(8, "little") + root + len(blobs).to_bytes(4, "little")
    for place, (name, blob) in enumerate(blobs):
        table += name + keccak_of_blob(blob) + place.to_bytes(4, "little")
    path = os.path.join(directory, "blobs", str(slot // 7200))
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "%d.blobs" % slot), "wb") as out:
        out.write(table + keccak(table) + b"".join(blob for _, blob in blobs))


def keccak_of_blob(blob, held={}):
    if blob not in held:
        held[blob] = keccak(blob)
    return held[blob]


class Layer2:
    def __init__(self, l1, first):
        self.l1, self.first = l1, first
        self.names = {0: keccak(bytes(40) + first.hash)}
        self.sent = {}
        self.name(1, first)

    def name(self, number, origin):
        self.names[number] = keccak(self.names[number - 1] + number.to_bytes(8, "big") + origin.hash)

    def batches(self, tag, numbers):
        out = []
        for number in numbers:
            origin = self.l1[number * 2 // SLOT]
            sent = [b"\x02" + tag + bytes([number]) * 40, b"\x01" + tag + bytes([number])]
            fields = [rlp_bytes(self.names[number - 1]), rlp_uint(origin.number), rlp_bytes(origin.hash), rlp_uint(self.first.time + 2 * number), rlp_list([rlp_bytes(raw) for raw in sent])]
            out.append(b"\x00" + rlp_list(fields))
            self.name(number, origin)
            self.sent[number] = sent
        return out


class Feed:
    def __init__(self, binary, *args):
        self.process = subprocess.Popen([binary, "l1_feed", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.lines, self.heard, self.built = queue.Queue(), [], {}
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.process.stdout:
            self.lines.put(line.rstrip("\n").split("\t"))
        self.lines.put(["ended"])

    def until(self, *wanted, patience=60):
        deadline = time.time() + patience
        while True:
            try:
                line = self.lines.get(timeout=max(0.01, deadline - time.time()))
            except queue.Empty:
                raise AssertionError("waited for %s, heard %s" % (wanted, self.heard[-12:]))
            self.heard.append([field[:90] for field in line])
            if line[0] == "built":
                self.built[int(line[1])] = (line[2], int(line[4]), [bytes.fromhex(raw[2:]) for raw in line[5].split(",")])
            if tuple(line[:len(wanted)]) == wanted:
                return line
            if line[0] in ("halted", "ended"):
                raise AssertionError("waited for %s, heard %s" % (wanted, self.heard[-12:]))

    def tell(self, word, block):
        self.process.stdin.write("%s %s\n" % (word, text(block.hash)))
        self.process.stdin.flush()

    def stop(self):
        self.process.kill()
        self.process.wait()
        self.reader.join()
        self.process.stdin.close()
        self.process.stdout.close()


class BaseReadsTheEthereumNode(unittest.TestCase):
    def setUp(self):
        self.binary = os.environ.get("SW_FIXTURES_BIN", "")
        if not self.binary:
            self.skipTest("SW_FIXTURES_BIN names no node built with --cfg engine_fixtures")
        self.directory = tempfile.mkdtemp(prefix="sw-l1-follow-test-")
        self.addCleanup(shutil.rmtree, self.directory, True)

    def blob_name(self, blob):
        path = os.path.join(self.directory, "blob")
        with open(path, "wb") as out:
            out.write(blob)
        return bytes.fromhex(subprocess.run([self.binary, "l1_feed", "blob-name", path], check=True, capture_output=True, text=True).stdout.strip()[2:])

    def give(self, block):
        reply = self.node.raw_call("engine_newPayloadV4", block.payload, [text(name) for name in block.hashes], text(block.beacon_root), [])
        self.assertEqual(reply.get("result", reply).get("status"), "VALID", (block.number, reply))

    def choose(self, head, final):
        state = {"headBlockHash": text(head.hash), "safeBlockHash": text(final.hash), "finalizedBlockHash": text(final.hash)}
        self.assertEqual(self.node.call("engine_forkchoiceUpdatedV3", state, None)["payloadStatus"]["status"], "VALID")

    def compare(self, layer, numbers, l1):
        for number in numbers:
            name, origin, sent = self.feed.built[number]
            block = l1[number * 2 // SLOT]
            self.assertEqual((name, origin), (text(layer.names[number]), block.number))
            info = block.time.to_bytes(8, "big") + block.number.to_bytes(8, "big") + block.base_fee.to_bytes(32, "big") + (1).to_bytes(32, "big") + block.hash
            self.assertIn(info, sent[0], number)
            deposits = 1 + (number == 12)
            self.assertEqual(sent[deposits:], layer.sent.get(number, []), number)
            if deposits == 2:
                self.assertIn(b"a deposit on the private chain", sent[1])
                self.assertIn(USER, sent[1])

    def over_rpc(self):
        beacon = free_port()
        self.node = EthereumNode(self.binary, self.directory, "node", ["--beacon-listen", "127.0.0.1:%d" % beacon])
        return lambda: ["--l1", "http://127.0.0.1:%d" % self.node.http, "--l1-beacon", "http://127.0.0.1:%d" % beacon]

    def over_the_network(self):
        port, own = free_port(), os.path.join(self.directory, "follower")
        self.node = EthereumNode(self.binary, self.directory, "node", ["--peers", "2", "--p2p-port", str(port)])
        os.mkdir(own)
        with open(os.path.join(self.directory, "node", "p2p-secret")) as kept, open(os.path.join(own, "peers"), "w") as out:
            out.write("enode://%s@127.0.0.1:%d\n" % (public_key(int(kept.read(), 16)), port))
        return lambda: ["--l1", "network", "--l1-genesis", os.path.join(self.directory, "genesis.json"), "--directory", own]

    def follow(self, age, connect, tell, keep):
        now = int(time.time())
        maker = Maker(now - now % SLOT - age)
        first = maker.start()
        l1 = [first]
        l1.append(maker.next(l1[-1], b"a", []))
        l1.append(maker.next(l1[-1], b"a", [Send(PORTAL, opaque(5, 3, 100_000, b"a deposit on the private chain"))]))
        l1.append(maker.next(l1[-1], b"a", []))
        layer = Layer2(l1, first)
        l1.append(maker.next(l1[-1], b"a", [Send(INBOX, frame_of(layer.batches(b"a", range(2, 18))))]))
        l1.append(maker.next(l1[-1], b"a", []))
        shared, names = l1[:6], dict(layer.names)
        blob = blob_of(frame_of(layer.batches(b"a", range(18, 30))))
        name = self.blob_name(blob)
        l1.append(maker.next(l1[-1], b"a", [Send(INBOX, b"", [name])]))
        l1.append(maker.next(l1[-1], b"a", []))
        l1.append(maker.next(l1[-1], b"a", []))
        store_blobs(os.path.join(self.directory, "node"), 6, l1[7].beacon_root, [(name, blob)])
        with open(os.path.join(self.directory, "genesis.json"), "w") as out:
            json.dump(maker.genesis(), out)
        with open(os.path.join(self.directory, "jwt"), "w") as out:
            out.write(SECRET.hex())
        told = connect()
        self.addCleanup(self.node.stop)
        keep(6, l1[7].beacon_root, name, blob)
        self.assertEqual(self.node.call("eth_getBlockByNumber", "0x0", False, public=True)["hash"], text(first.hash))
        for block in l1[1:]:
            self.give(block)
        self.choose(l1[8], l1[5])
        self.feed = Feed(self.binary, *told(), "--inbox", text(INBOX), "--batcher", text(maker.key.address), "--portal", text(PORTAL))
        self.addCleanup(self.feed.stop)
        tell("final", l1[5])
        tell("head", l1[8])
        self.feed.until("safe", "29", text(layer.names[29]), "6")
        self.feed.until("seen", "8")
        self.compare(layer, range(1, 30), l1)
        other = Layer2(shared, first)
        other.names = {number: digest for number, digest in names.items() if number < 18}
        other.sent = {number: sent for number, sent in layer.sent.items() if number < 18}
        shared.append(maker.next(shared[-1], b"b", []))
        shared.append(maker.next(shared[-1], b"b", [Send(INBOX, frame_of(other.batches(b"b", range(18, 25))))]))
        shared.append(maker.next(shared[-1], b"b", [Send(INBOX, frame_of(other.batches(b"b", range(25, 39))))]))
        shared.append(maker.next(shared[-1], b"b", []))
        for block in shared[6:]:
            self.give(block)
        self.choose(shared[9], shared[5])
        tell("head", shared[9])
        self.feed.until("rewound", "17")
        self.feed.until("safe", "38", text(other.names[38]), "8")
        self.feed.until("seen", "9")
        self.compare(other, range(1, 39), shared)
        self.choose(shared[9], shared[9])
        tell("final", shared[9])
        self.feed.until("finalized", "38", text(other.names[38]), patience=90)
        self.assertFalse([line for line in self.feed.heard if line[0] == "note"], self.feed.heard)

    def test_safe_and_final_blocks_come_from_our_l1_alone(self):
        self.follow(5000, self.over_rpc, lambda word, block: None, lambda slot, root, name, blob: None)

    def test_safe_and_final_blocks_come_from_a_peer_and_what_is_confirmed(self):
        def keep(slot, root, name, blob):
            kept = os.path.join(self.directory, "follower", "blobs")
            os.mkdir(kept)
            with open(os.path.join(kept, "%d-%s-%s" % (slot, root.hex(), name.hex())), "wb") as out:
                out.write(blob)
        self.follow(9 * SLOT, self.over_the_network, lambda word, block: self.feed.tell(word, block), keep)


if __name__ == "__main__":
    unittest.main()
