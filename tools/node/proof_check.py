import argparse
import http.client
import json
import random
import sys
import threading
import time

MASK = (1 << 64) - 1
EMPTY_ROOT = bytes.fromhex("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")
EMPTY_CODE = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
STATE_GONE = -32000
NOT_FOUND = -32001
PRUNED = 4444
INVALID_PARAMS = -32602
MOST_KEYS = 1024


def round_constants():
    constants, register = [], 1
    for _ in range(24):
        constant = 0
        for bit in range(7):
            if register & 1:
                constant ^= 1 << ((1 << bit) - 1)
            register = (register << 1) ^ (0x171 if register & 0x80 else 0)
        constants.append(constant)
    return constants


def lane_moves():
    moves, x, y = [], 1, 0
    for step in range(24):
        source = x + 5 * y
        x, y = y, (2 * x + 3 * y) % 5
        moves.append((source, x + 5 * y, (step + 1) * (step + 2) // 2 % 64))
    return moves


ROUNDS = round_constants()
MOVES = lane_moves()


def permute(lanes):
    moved = [0] * 25
    for constant in ROUNDS:
        c0, c1, c2, c3, c4 = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
        mix = (
            c4 ^ (c1 << 1 & MASK | c1 >> 63),
            c0 ^ (c2 << 1 & MASK | c2 >> 63),
            c1 ^ (c3 << 1 & MASK | c3 >> 63),
            c2 ^ (c4 << 1 & MASK | c4 >> 63),
            c3 ^ (c0 << 1 & MASK | c0 >> 63),
        )
        moved[0] = lanes[0] ^ mix[0]
        for source, target, turn in MOVES:
            lane = lanes[source] ^ mix[source % 5]
            moved[target] = lane << turn & MASK | lane >> (64 - turn)
        for y in range(0, 25, 5):
            a, b, c, d, e = moved[y : y + 5]
            lanes[y : y + 5] = a ^ (~b & c), b ^ (~c & d), c ^ (~d & e), d ^ (~e & a), e ^ (~a & b)
        lanes[0] ^= constant


def keccak(data):
    padded = bytearray(data)
    padded += bytes(136 - len(data) % 136)
    padded[len(data)] ^= 1
    padded[-1] ^= 0x80
    lanes = [0] * 25
    for start in range(0, len(padded), 136):
        for index in range(17):
            lanes[index] ^= int.from_bytes(padded[start + 8 * index : start + 8 * index + 8], "little")
        permute(lanes)
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])


class Wrong(Exception):
    pass


def need(condition, what):
    if not condition:
        raise Wrong(what)


def read_item(data, at):
    need(at < len(data), "rlp ends early")
    first = data[at]
    if first < 0x80:
        return data[at : at + 1], at + 1
    is_list = first >= 0xC0
    size = first - (0xC0 if is_list else 0x80)
    start = at + 1
    if size > 55:
        width = size - 55
        size = int.from_bytes(data[start : start + width], "big")
        need(size > 55 and data[start] != 0, "rlp length is not canonical")
        start += width
    end = start + size
    need(end <= len(data), "rlp runs over")
    if not is_list:
        need(size != 1 or data[start] >= 0x80, "rlp byte is not canonical")
        return data[start:end], end
    items = []
    while start < end:
        item, start = read_item(data, start)
        items.append(item)
    need(start == end, "rlp list runs over")
    return items, end


def decode(data):
    item, end = read_item(data, 0)
    need(end == len(data), "bytes after rlp")
    return item


def encoded_size(item):
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return 1
        size = len(item)
    else:
        size = sum(encoded_size(part) for part in item)
    return 1 + size + (0 if size < 56 else (size.bit_length() + 7) // 8)


class Tries:
    def __init__(self):
        self.hashes = {}
        self.counts = {"inlined": 0, "extensions": 0, "nodes": 0}
        self.guard = threading.Lock()

    def hash_of(self, node):
        found = self.hashes.get(node)
        if found is None:
            found = keccak(node)
            if len(self.hashes) > 200000:
                self.hashes.clear()
            self.hashes[node] = found
        return found

    def count(self, name):
        with self.guard:
            self.counts[name] += 1

    def lookup(self, root, key, nodes):
        if root == EMPTY_ROOT:
            need(not nodes, "nodes for an empty trie")
            return None
        path = self.hash_of(key).hex()
        want, used, at = root, 0, 0
        while True:
            if isinstance(want, bytes):
                need(len(want) == 32, "a child is neither a hash nor a node")
                need(used < len(nodes), "a node is missing")
                need(self.hash_of(nodes[used]) == want, "a node does not hash to its parent's reference")
                node = decode(nodes[used])
                need(used == 0 or len(nodes[used]) >= 32, "a short node is listed")
                used += 1
                self.count("nodes")
            else:
                need(encoded_size(want) < 32, "a long node is inlined")
                node = want
                self.count("inlined")
            if len(node) == 17:
                if at == 64:
                    raise Wrong("a branch below the last nibble")
                want = node[int(path[at], 16)]
                at += 1
                if want == b"":
                    need(used == len(nodes), "nodes left over")
                    return None
                continue
            need(len(node) == 2, "a node has a strange number of parts")
            packed = node[0].hex()
            flag = int(packed[0], 16)
            need(flag < 4 and (flag & 1 or packed[1] == "0"), "a path has a bad prefix")
            part = packed[1:] if flag & 1 else packed[2:]
            matches = path.startswith(part, at)
            at += len(part)
            if flag & 2:
                need(used == len(nodes), "nodes left over")
                if not matches:
                    return None
                need(at == 64, "a leaf ends early")
                return node[1]
            self.count("extensions")
            if not matches:
                need(used == len(nodes), "nodes left over")
                return None
            want = node[1]


def unhex(text):
    need(text.startswith("0x"), "hex without 0x")
    return bytes.fromhex(text[2:])


def number(text):
    need(text.startswith("0x") and (text == "0x0" or text[2] != "0"), "a quantity is not minimal: " + text)
    return int(text, 16)


def check(tries, state_root, address, keys, answer):
    need(answer["address"] == address, "another address")
    found = tries.lookup(state_root, unhex(address), [unhex(node) for node in answer["accountProof"]])
    told = (number(answer["nonce"]), number(answer["balance"]), unhex(answer["storageHash"]), unhex(answer["codeHash"]))
    if found is None:
        need(told == (0, 0, bytes(32), bytes(32)), "an absent account has fields")
        storage_root = EMPTY_ROOT
    else:
        nonce, balance, storage_root, code_hash = decode(found)
        need((int.from_bytes(nonce, "big"), int.from_bytes(balance, "big"), storage_root, code_hash) == told, "the fields are not those in the trie")
    need(len(answer["storageProof"]) == len(keys), "another number of slots")
    present = 0
    for key, entry in zip(keys, answer["storageProof"]):
        digits = key[2:]
        want = "0x" + digits.rjust(64, "0") if len(digits) > 62 else hex(int(digits or "0", 16))
        need(entry["key"] == want, "another key")
        slot = int(digits or "0", 16).to_bytes(32, "big")
        value = tries.lookup(storage_root, slot, [unhex(node) for node in entry["proof"]])
        raw = b"" if value is None else decode(value)
        need(value is None or (raw and raw[0]), "a stored value is not canonical")
        need(int.from_bytes(raw, "big") == number(entry["value"]), "the value is not the one in the trie")
        present += value is not None
    return found is not None, present


class Client:
    def __init__(self, where):
        self.where = where
        self.wire = http.client.HTTPConnection(where, timeout=30)

    def call(self, method, params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        self.wire.request("POST", "/", body, {"Content-Type": "application/json"})
        return json.loads(self.wire.getresponse().read())

    def result(self, method, params):
        answer = self.call(method, params)
        if "error" in answer:
            raise Wrong("%s: %s" % (method, answer["error"]))
        return answer["result"]


class Tally:
    def __init__(self, older=0):
        self.older = older
        self.guard = threading.Lock()
        self.numbers = {}
        self.times = {}
        self.wrong = []
        self.roots = set()

    def add(self, name, amount=1):
        with self.guard:
            self.numbers[name] = self.numbers.get(name, 0) + amount

    def took(self, keys, seconds, back):
        with self.guard:
            self.times.setdefault((back > 0, keys), []).append(seconds * 1000)


def spell(dice, slot):
    if dice.random() < 0.3:
        return hex(int(slot, 16))
    return slot


def ask(client, tries, tally, dice, accounts, sizes):
    address, slots = dice.choice(accounts)
    if dice.random() < 0.1:
        address, slots = "0x" + dice.randbytes(20).hex(), []
    size = dice.choice(sizes)
    keys = [spell(dice, slot) for slot in dice.sample(slots, min(size, len(slots)))]
    while len(keys) < size:
        keys.append("0x" + dice.randbytes(32).hex() if dice.random() < 0.5 else hex(dice.randrange(1000)))
    if size and dice.random() < 0.3:
        keys[dice.randrange(size)] = "0x" + dice.randbytes(32).hex()
    kind = dice.choice(["latest", "number", "hash"])
    back = 1 + dice.randrange(tally.older) if tally.older and dice.random() < 0.8 else 0
    kind = "hash" if back and kind == "latest" else kind
    for _ in range(100):
        block = client.result("eth_getBlockByNumber", ["latest", False])
        if back:
            block = client.result("eth_getBlockByNumber", [hex(max(0, int(block["number"], 16) - back)), False])
        tag = {"latest": "latest", "number": block["number"], "hash": {"blockHash": block["hash"]}}[kind]
        began = time.perf_counter()
        answer = client.call("eth_getProof", [address, keys, tag])
        took = time.perf_counter() - began
        if "result" in answer:
            break
        need(answer["error"]["code"] in (STATE_GONE, NOT_FOUND) and kind != "latest", "refused: %s" % answer["error"])
        tally.add("head moved, refused")
    need("result" in answer, "always refused: %s" % answer.get("error"))
    root = unhex(block["stateRoot"])
    first = tries.hash_of(unhex(answer["result"]["accountProof"][0]))
    if tag == "latest" and first != root:
        tally.add("head moved, answered for the next")
        root = first
        later = [client.result("eth_getBlockByNumber", ["latest", False])]
        for _ in range(64):
            if unhex(later[-1]["stateRoot"]) == first or later[-1]["hash"] == block["hash"]:
                break
            parent = client.result("eth_getBlockByHash", [later[-1]["parentHash"], False])
            if parent is None:
                break
            later.append(parent)
        if unhex(later[-1]["stateRoot"]) != first:
            tally.add("block of the answer was undone")
            return
    there, present = check(tries, root, address, keys, answer["result"])
    tally.took(size, took, back)
    tally.add("proofs")
    tally.add("proofs at older blocks", back > 0)
    tally.add("accounts present" if there else "accounts absent")
    tally.add("slots present", present)
    tally.add("slots absent", size - present)
    with tally.guard:
        tally.roots.add(root)


def edges(client, older):
    head = int(client.result("eth_blockNumber", []), 16)
    someone = "0x" + "42" * 20
    for tag in [hex(head - 40)] if head > 40 and not older else []:
        answer = client.call("eth_getProof", [someone, [], tag])
        need(answer.get("error", {}).get("code") in (STATE_GONE, PRUNED, NOT_FOUND), "an older block was not refused: %s" % str(answer)[:200])
    need(client.call("eth_getProof", [someone, ["0x1"] * (MOST_KEYS + 1), "latest"]).get("error", {}).get("code") == INVALID_PARAMS, "too many keys were not refused")
    need(client.call("eth_getProof", [someone, ["0xzz"], "latest"]).get("error", {}).get("code") == INVALID_PARAMS, "a bad key was not refused")


def load(path):
    accounts = []
    with open(path) as file:
        for line in file:
            parts = line.split()
            if parts:
                accounts.append((parts[0], parts[1:]))
    return accounts


def work(options, tries, tally, accounts, seed, until):
    dice = random.Random(seed)
    client = Client(options.where)
    while time.time() < until and not tally.wrong:
        try:
            ask(client, tries, tally, dice, accounts, options.sizes)
        except Wrong as error:
            tally.wrong.append(str(error))
        except (OSError, http.client.HTTPException):
            tally.add("connection lost")
            return


def main():
    parser = argparse.ArgumentParser(description="ask a node for eth_getProof and check every answer against the state root of its block")
    parser.add_argument("where", help="HOST:PORT")
    parser.add_argument("--keys", required=True, help="lines of an address and its slots")
    parser.add_argument("--seconds", type=float, default=10)
    parser.add_argument("--clients", type=int, default=3)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--least", type=int, default=1, help="fail with fewer proofs than this")
    parser.add_argument("--older", type=int, default=0, help="ask most proofs for one of this many blocks below the head")
    parser.add_argument("--sizes", type=lambda text: [int(part) for part in text.split(",")], default=[0, 1, 3, 40, MOST_KEYS])
    options = parser.parse_args()
    need(keccak(b"") == EMPTY_CODE and keccak(b"\x80") == EMPTY_ROOT, "keccak is broken")
    tries, tally = Tries(), Tally(options.older)
    accounts = load(options.keys)
    try:
        edges(Client(options.where), options.older)
    except Wrong as error:
        tally.wrong.append(str(error))
    until = time.time() + options.seconds
    threads = [threading.Thread(target=work, args=(options, tries, tally, accounts, options.seed * 1000 + index, until)) for index in range(options.clients)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for name, amount in sorted(tally.numbers.items()):
        print("%s: %d" % (name, amount))
    print("state roots: %d" % len(tally.roots))
    print("nodes hashed: %(nodes)d, inlined: %(inlined)d, extensions: %(extensions)d" % tries.counts)
    for (older, size), times in sorted(tally.times.items()):
        times.sort()
        print(("older, " if older else "head, ") + "%4d slots: %d answers, median %.2f ms, p95 %.2f ms, worst %.2f ms" % (size, len(times), times[len(times) // 2], times[len(times) * 95 // 100], times[-1]))
    for wrong in tally.wrong:
        print("WRONG: " + wrong)
    sys.exit(1 if tally.wrong or tally.numbers.get("proofs at older blocks" if options.older else "proofs", 0) < options.least else 0)


if __name__ == "__main__":
    main()
