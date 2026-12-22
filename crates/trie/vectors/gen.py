#!/usr/bin/env python3
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FIXTURE = os.path.join(REPO, "fixtures", "large", "b71990000.jsonl")
ETH_PROOF_CACHE = os.path.join(HERE, "eth_proof.json")
BASE_RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
L1_RPC = os.environ.get("SW_L1_RPC") or sys.exit("set SW_L1_RPC to the JSON-RPC URL of an Ethereum mainnet node")
KNOWN_EMPTY_ROOT = "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
EMITTED_BLOCKS = [71990002, 71990015]
FIXTURE_BLOCKS = range(71990000, 71990020)
ETH_ACCOUNTS = [
    ("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", [0, 2, 3, 255]),
    ("0x0000000000000000000000000000000000000000", [0]),
    ("0x00000000000000000000000000000000feedf00d", [1]),
]

MASK = (1 << 64) - 1
ROUND_CONSTANTS = []
ROTATIONS = [[0] * 5 for _ in range(5)]


def init_keccak():
    lfsr = 1
    for _ in range(24):
        constant = 0
        for j in range(7):
            if lfsr & 1:
                constant ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 0xFF
        ROUND_CONSTANTS.append(constant)
    x, y = 1, 0
    for t in range(24):
        ROTATIONS[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5


init_keccak()


def rol(v, n):
    n %= 64
    return ((v << n) | (v >> (64 - n))) & MASK if n else v


def permute(a):
    for rc in ROUND_CONSTANTS:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], ROTATIONS[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


KECCAK_CACHE = {}


def keccak(data):
    data = bytes(data)
    hit = KECCAK_CACHE.get(data)
    if hit is not None:
        return hit
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(padded[off + 8 * i:off + 8 * i + 8], "little")
        a = permute(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    KECCAK_CACHE[data] = out
    return out


def be(n):
    out = b""
    while n > 0:
        out = bytes([n & 0xFF]) + out
        n >>= 8
    return out


def rlp_prefix(base, n):
    if n < 56:
        return bytes([base + n])
    size = be(n)
    return bytes([base + 55 + len(size)]) + size


class Raw:
    def __init__(self, data):
        self.data = data


def rlp(item):
    if isinstance(item, Raw):
        return item.data
    if isinstance(item, (bytes, bytearray)):
        if len(item) == 1 and item[0] < 0x80:
            return bytes(item)
        return rlp_prefix(0x80, len(item)) + bytes(item)
    payload = b"".join(rlp(child) for child in item)
    return rlp_prefix(0xC0, len(payload)) + payload


class Invalid(Exception):
    pass


def rlp_item(data, at):
    if at >= len(data):
        raise Invalid("short")
    lead = data[at]
    if lead < 0x80:
        return False, at, at + 1, at + 1
    is_list = lead >= 0xC0
    base = 0xC0 if is_list else 0x80
    n = lead - base
    if n < 56:
        start = at + 1
        size = n
        if not is_list and size == 1:
            if start >= len(data) or data[start] < 0x80:
                raise Invalid("single")
    else:
        width = n - 55
        if at + 1 + width > len(data) or data[at + 1] == 0:
            raise Invalid("length")
        size = int.from_bytes(data[at + 1:at + 1 + width], "big")
        if size < 56:
            raise Invalid("canon")
        start = at + 1 + width
    if start + size > len(data):
        raise Invalid("short")
    return is_list, start, start + size, start + size


def rlp_list_items(data):
    is_list, start, end, total = rlp_item(data, 0)
    if not is_list or total != len(data):
        raise Invalid("list")
    out = []
    at = start
    while at < end:
        child_list, s, e, nxt = rlp_item(data[:end], at)
        out.append((child_list, data[s:e], data[at:nxt]))
        at = nxt
    return out


def nibbles(key):
    out = []
    for b in key:
        out.append(b >> 4)
        out.append(b & 15)
    return tuple(out)


def hex_prefix(path, leaf):
    flag = 2 if leaf else 0
    if len(path) % 2:
        head = [flag + 1, path[0]]
        rest = path[1:]
    else:
        head = [flag, 0]
        rest = path
    full = list(head) + list(rest)
    return bytes(full[i] * 16 + full[i + 1] for i in range(0, len(full), 2))


def hex_prefix_decode(data):
    if len(data) == 0:
        raise Invalid("hp")
    flag = data[0] >> 4
    if flag > 3:
        raise Invalid("hp")
    all_nibbles = nibbles(data)
    if flag & 1:
        path = all_nibbles[1:]
    else:
        if data[0] & 15:
            raise Invalid("hp")
        path = all_nibbles[2:]
    if len(path) > 64:
        raise Invalid("hp")
    return path, bool(flag & 2)


def build(pairs, depth):
    if not pairs:
        return None
    if len(pairs) == 1:
        return ("leaf", pairs[0][0][depth:], pairs[0][1])
    first = pairs[0][0]
    last = pairs[-1][0]
    common = 0
    while depth + common < len(first) and depth + common < len(last) and first[depth + common] == last[depth + common]:
        common += 1
    if common:
        return ("ext", first[depth:depth + common], build(pairs, depth + common))
    value = b""
    rest = pairs
    if len(first) == depth:
        value = pairs[0][1]
        rest = pairs[1:]
    children = []
    for nibble in range(16):
        children.append(build([p for p in rest if p[0][depth] == nibble], depth + 1))
    return ("branch", children, value)


def encode_node(node):
    if node[0] == "leaf":
        return rlp([hex_prefix(node[1], True), node[2]])
    if node[0] == "ext":
        return rlp([hex_prefix(node[1], False), reference(node[2])])
    return rlp([reference(child) for child in node[1]] + [node[2]])


def reference(node):
    if node is None:
        return b""
    encoded = encode_node(node)
    if len(encoded) < 32:
        return Raw(encoded)
    return keccak(encoded)


def tree_of(mapping):
    pairs = sorted((nibbles(k), v) for k, v in mapping.items())
    return build(pairs, 0)


def root_of_tree(tree):
    if tree is None:
        return keccak(rlp(b""))
    return keccak(encode_node(tree))


def trie_root(mapping):
    return root_of_tree(tree_of(mapping))


def prove(tree, key):
    path = nibbles(key)
    out = []
    node = tree
    pos = 0
    first = True
    value = None
    while node is not None:
        encoded = encode_node(node)
        if first or len(encoded) >= 32:
            out.append(encoded)
        first = False
        if node[0] == "leaf":
            if node[1] == path[pos:]:
                value = node[2]
            break
        if node[0] == "ext":
            if path[pos:pos + len(node[1])] != node[1]:
                break
            pos += len(node[1])
            node = node[2]
            continue
        if pos == len(path):
            value = node[2] if node[2] else None
            break
        node = node[1][path[pos]]
        pos += 1
    return out, value


def decode_child(is_list, payload, raw):
    if is_list:
        if len(raw) >= 32:
            raise Invalid("child")
        return ("inline", raw)
    if len(payload) == 0:
        return None
    if len(payload) != 32:
        raise Invalid("child")
    return ("hash", payload)


def decode_node(data):
    items = rlp_list_items(data)
    if len(items) == 2:
        if items[0][0]:
            raise Invalid("path")
        path, leaf = hex_prefix_decode(items[0][1])
        if leaf:
            if items[1][0] or len(items[1][1]) == 0:
                raise Invalid("value")
            return ("leaf", path, items[1][1])
        child = decode_child(*items[1])
        if child is None or len(path) == 0:
            raise Invalid("ext")
        return ("ext", path, child)
    if len(items) != 17:
        raise Invalid("count")
    if items[16][0]:
        raise Invalid("value")
    return ("branch", [decode_child(*item) for item in items[:16]], items[16][1])


def verify(root, key, proof):
    path = nibbles(key)
    if not proof:
        if root != keccak(rlp(b"")):
            raise Invalid("incomplete")
        return None
    pos = 0
    expected = root
    index = 0
    while True:
        if index == len(proof) or keccak(proof[index]) != expected:
            raise Invalid("mismatch")
        raw = proof[index]
        index += 1
        while True:
            node = decode_node(raw)
            if node[0] == "leaf":
                child = None
                result = node[2] if node[1] == path[pos:] else None
            elif node[0] == "ext":
                if path[pos:pos + len(node[1])] != node[1]:
                    child = None
                    result = None
                else:
                    pos += len(node[1])
                    child = node[2]
            elif pos == len(path):
                child = None
                result = node[2] if node[2] else None
            else:
                child = node[1][path[pos]]
                pos += 1
                result = None
            if child is None:
                if index != len(proof):
                    raise Invalid("trailing")
                return result
            if child[0] == "hash":
                expected = child[1]
                break
            raw = child[1]


class Rng:
    def __init__(self, seed):
        self.state = seed & MASK

    def next(self, bound):
        self.state = (self.state * 6364136223846793005 + 1442695040888963407) & MASK
        return (self.state >> 33) % bound

    def blob(self, size):
        return bytes(self.next(256) for _ in range(size))


def random_value(rng, mode):
    if mode == "tiny":
        return bytes([1 + rng.next(120)])
    if mode == "small":
        return rng.blob(1 + rng.next(6))
    if mode == "large":
        return rng.blob(33 + rng.next(80))
    return rng.blob(1 + rng.next(70)) if rng.next(3) else bytes([1 + rng.next(255)])


def random_key(rng, shape):
    kind, size = shape
    if kind == "bytes":
        return rng.blob(size)
    if kind == "narrow":
        return bytes(rng.next(3) * 17 for _ in range(size))
    if kind == "tail":
        return bytes(size - 2) + rng.blob(2)
    if kind == "secure":
        return keccak(rng.blob(size))
    if kind == "ragged":
        return bytes(rng.next(3) for _ in range(rng.next(size + 1)))
    raise ValueError(kind)


def call(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(f"{method} {params}: {out['error']}")
    return out["result"]


def unhex(text):
    text = text[2:] if text.startswith("0x") else text
    if len(text) % 2:
        text = "0" + text
    return bytes.fromhex(text)


def quantity(text):
    return be(int(text, 16))


def load_blocks():
    records = {}
    if os.path.exists(FIXTURE):
        for line in open(FIXTURE):
            record = json.loads(line)
            records[record["number"]] = record
    for number in EMITTED_BLOCKS:
        if number not in records:
            block = call(BASE_RPC, "eth_getBlockByNumber", [hex(number), True])
            raw = [call(BASE_RPC, "eth_getRawTransactionByHash", [t["hash"]]) for t in block["transactions"]]
            receipts = call(BASE_RPC, "eth_getBlockReceipts", [hex(number)])
            records[number] = {"number": number, "block": block, "raw_transactions": raw, "receipts": receipts}
    return records


def encode_receipt(receipt):
    logs = [[unhex(log["address"]), [unhex(t) for t in log["topics"]], unhex(log["data"])] for log in receipt["logs"]]
    fields = [quantity(receipt["status"]), quantity(receipt["cumulativeGasUsed"]), unhex(receipt["logsBloom"]), logs]
    kind = int(receipt["type"], 16)
    if kind == 0x7E:
        if receipt.get("depositNonce") is not None:
            fields.append(quantity(receipt["depositNonce"]))
        if receipt.get("depositReceiptVersion") is not None:
            fields.append(quantity(receipt["depositReceiptVersion"]))
    body = rlp(fields)
    if kind == 0:
        return body
    return bytes([kind]) + body


def ordered_root(items):
    return trie_root({rlp(be(i)): item for i, item in enumerate(items)})


def block_vectors():
    records = load_blocks()
    out = []
    for number in sorted(records):
        if number not in EMITTED_BLOCKS and number not in FIXTURE_BLOCKS:
            continue
        record = records[number]
        txs = [unhex(t) for t in record["raw_transactions"]]
        receipts = [encode_receipt(r) for r in record["receipts"]]
        tx_root = ordered_root(txs)
        receipt_root = ordered_root(receipts)
        if tx_root != unhex(record["block"]["transactionsRoot"]):
            raise SystemExit(f"reference trie disagrees with transactionsRoot of block {number}")
        if receipt_root != unhex(record["block"]["receiptsRoot"]):
            raise SystemExit(f"reference trie disagrees with receiptsRoot of block {number}")
        if number in EMITTED_BLOCKS:
            out.append((number, tx_root, txs, receipt_root, receipts))
    print(f"reference trie matches {len(records)} mainnet blocks", file=sys.stderr)
    return out


def load_eth_proofs():
    if os.path.exists(ETH_PROOF_CACHE):
        return json.load(open(ETH_PROOF_CACHE))
    head = call(L1_RPC, "eth_getBlockByNumber", ["latest", False])
    accounts = []
    for address, slots in ETH_ACCOUNTS:
        keys = ["0x" + slot.to_bytes(32, "big").hex() for slot in slots]
        accounts.append(call(L1_RPC, "eth_getProof", [address, keys, head["number"]]))
    cache = {"number": head["number"], "stateRoot": head["stateRoot"], "accounts": accounts}
    with open(ETH_PROOF_CACHE, "w") as f:
        json.dump(cache, f, indent=1, sort_keys=True)
        f.write("\n")
    return cache


def eth_vectors():
    cache = load_eth_proofs()
    state_root = unhex(cache["stateRoot"])
    empty_code = keccak(b"")
    empty_root = keccak(rlp(b""))
    out = []
    for account in cache["accounts"]:
        address = unhex(account["address"])
        proof = [unhex(n) for n in account["accountProof"]]
        leaf = verify(state_root, keccak(address), proof)
        nonce = int(account["nonce"], 16)
        balance = int(account["balance"], 16)
        storage_root = unhex(account["storageHash"])
        code_hash = unhex(account["codeHash"])
        if leaf is None:
            if nonce or balance:
                raise SystemExit("absent account with non-default fields")
            out.append((address, proof, False, 0, bytes(32), empty_root, empty_code, []))
            continue
        expected = rlp([be(nonce), be(balance), storage_root, code_hash])
        if leaf != expected:
            raise SystemExit("account leaf disagrees with eth_getProof fields")
        slots = []
        for entry in account["storageProof"]:
            slot = int(entry["key"], 16).to_bytes(32, "big")
            slot_proof = [unhex(n) for n in entry["proof"]]
            value = int(entry["value"], 16)
            found = verify(storage_root, keccak(slot), slot_proof)
            if (found is None and value) or (found is not None and found != rlp(be(value))):
                raise SystemExit("storage leaf disagrees with eth_getProof value")
            slots.append((slot, slot_proof, value.to_bytes(32, "big")))
        out.append((address, proof, True, nonce, balance.to_bytes(32, "big"), storage_root, code_hash, slots))
    return state_root, out


def named_tries():
    out = []
    out.append({})
    out.append({b"A": b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    out.append({b"\x01\x23": b"\x01"})
    out.append({b"do": b"verb", b"dog": b"puppy", b"doge": b"coin", b"horse": b"stallion"})
    out.append({b"doe": b"reindeer", b"dog": b"puppy", b"dogglesworth": b"cat"})
    out.append({b"do": b"verb", b"ether": b"wookiedoo", b"horse": b"stallion", b"shaman": b"horse", b"doge": b"coin", b"dog": b"puppy"})
    out.append({b"foo": b"bar", b"food": b"bass"})
    out.append({b"be": b"e", b"dog": b"puppy", b"bed": b"d"})
    out.append({b"test": b"test", b"te": b"testy"})
    out.append({b"": b"rootvalue", b"\x00": b"a", b"\x10": b"b"})
    out.append({b"\x12\x34\x56": b"x" * 40, b"\x12\x34\x57": b"y" * 40})
    out.append({b"\x12\x34\x56": b"x", b"\x12\x34\x57": b"y"})
    out.append({bytes([i * 16]): bytes([i + 1]) for i in range(16)})
    out.append({bytes([i * 16]): bytes([i + 1]) * 33 for i in range(16)})
    out.append({bytes(31) + bytes([1]): b"\x01", bytes(31) + bytes([2]): b"\x02", bytes([0x80]) + bytes(31): b"z" * 50})
    return out


RANDOM_SHAPES = [
    (("bytes", 1), 2, "tiny"),
    (("bytes", 1), 40, "small"),
    (("bytes", 1), 200, "mixed"),
    (("bytes", 2), 3, "large"),
    (("bytes", 2), 60, "tiny"),
    (("bytes", 2), 300, "mixed"),
    (("narrow", 4), 30, "tiny"),
    (("narrow", 6), 120, "mixed"),
    (("narrow", 32), 50, "small"),
    (("tail", 32), 5, "large"),
    (("tail", 32), 90, "mixed"),
    (("tail", 8), 400, "tiny"),
    (("secure", 20), 1, "large"),
    (("secure", 20), 2, "large"),
    (("secure", 20), 17, "large"),
    (("secure", 20), 130, "mixed"),
    (("secure", 32), 200, "large"),
    (("ragged", 5), 80, "mixed"),
    (("ragged", 9), 150, "tiny"),
    (("ragged", 3), 25, "large"),
]


def is_prefix_free(keys):
    ordered = sorted(keys)
    for a, b in zip(ordered, ordered[1:]):
        if b[:len(a)] == a:
            return False
    return True


def trie_vectors():
    rng = Rng(0x51DE)
    tries = named_tries()
    for shape, count, mode in RANDOM_SHAPES:
        mapping = {}
        for _ in range(count):
            mapping[random_key(rng, shape)] = random_value(rng, mode)
        tries.append(mapping)
    out = []
    proofs = []
    for index, mapping in enumerate(tries):
        tree = tree_of(mapping)
        root = root_of_tree(tree)
        keys = sorted(mapping)
        out.append((is_prefix_free(keys), [(k, mapping[k]) for k in keys], root))
        targets = []
        picks = min(len(keys), 2 if len(keys) > 100 else 3)
        for _ in range(picks):
            key = keys[rng.next(len(keys))]
            targets.append(key)
            if len(key) > 0:
                flipped = bytearray(key)
                flipped[-1] ^= 1 << rng.next(8)
                targets.append(bytes(flipped))
                flipped = bytearray(key)
                flipped[0] ^= 1 << rng.next(8)
                targets.append(bytes(flipped))
                targets.append(key[:-1])
            if len(key) < 32:
                targets.append(key + b"\x07")
        targets.append(rng.blob(1 + rng.next(32)))
        seen = set()
        for key in targets:
            if key in seen:
                continue
            seen.add(key)
            nodes, value = prove(tree, key)
            if value != mapping.get(key):
                raise SystemExit("reference prove disagrees with mapping")
            if verify(root, key, nodes) != value:
                raise SystemExit("reference verify disagrees with prove")
            proofs.append((index, key, nodes, value))
    return out, proofs


SEQUENCE_SHAPES = [
    (("bytes", 1), "tiny", 200, 0xA1),
    (("bytes", 2), "mixed", 160, 0xA2),
    (("narrow", 4), "small", 220, 0xA3),
    (("narrow", 32), "mixed", 140, 0xA4),
    (("tail", 32), "large", 120, 0xA5),
    (("secure", 4), "mixed", 160, 0xA6),
    (("secure", 4), "tiny", 140, 0xA7),
]


def sequence_vectors():
    out = []
    for shape, mode, steps, seed in SEQUENCE_SHAPES:
        rng = Rng(seed)
        mapping = {}
        pool = []
        ops = []
        for step in range(steps):
            growing = step < steps * 2 // 3
            roll = rng.next(100)
            if pool and (roll < 25 if growing else roll < 70):
                key = pool[rng.next(len(pool))]
                existed = key in mapping
                mapping.pop(key, None)
                ops.append((0, key, b"\x01" if existed else b"", None))
            elif pool and roll < (40 if growing else 80):
                key = pool[rng.next(len(pool))]
                value = mapping[key] if key in mapping and rng.next(4) == 0 else random_value(rng, mode)
                mapping[key] = value
                ops.append((1, key, value, None))
            else:
                key = random_key(rng, shape)
                value = random_value(rng, mode)
                mapping[key] = value
                pool.append(key)
                ops.append((1, key, value, None))
            ops[-1] = ops[-1][:3] + (trie_root(mapping),)
        for key in sorted(mapping):
            del mapping[key]
            ops.append((0, key, b"\x01", trie_root(mapping)))
        out.append(ops)
    return out


def neighbors(keys, key):
    ordered = sorted(keys)
    out = []
    below = [k for k in ordered if k < key]
    above = [k for k in ordered if k > key]
    if below:
        out.append(below[-1])
    if above:
        out.append(above[0])
    return out


REVEAL_SHAPES = [
    (("secure", 8), "large", 200, 40, 0xB1),
    (("secure", 8), "mixed", 120, 60, 0xB2),
    (("tail", 32), "mixed", 150, 50, 0xB3),
    (("narrow", 32), "tiny", 80, 60, 0xB4),
]


def reveal_vectors():
    out = []
    for shape, mode, count, steps, seed in REVEAL_SHAPES:
        rng = Rng(seed)
        mapping = {}
        while len(mapping) < count:
            mapping[random_key(rng, shape)] = random_value(rng, mode)
        base_tree = tree_of(mapping)
        base_root = root_of_tree(base_tree)
        base_keys = sorted(mapping)
        reveal = []
        ops = []
        touched = []
        for _ in range(steps):
            roll = rng.next(100)
            if roll < 35:
                key = base_keys[rng.next(len(base_keys))]
                for near in neighbors(base_keys, key):
                    reveal.append(near)
                reveal.append(key)
                existed = key in mapping
                mapping.pop(key, None)
                ops.append((0, key, b"\x01" if existed else b"", trie_root(mapping)))
            elif roll < 60:
                key = base_keys[rng.next(len(base_keys))]
                reveal.append(key)
                mapping[key] = random_value(rng, mode)
                ops.append((1, key, mapping[key], trie_root(mapping)))
            elif roll < 75 and touched:
                key = touched[rng.next(len(touched))]
                existed = key in mapping
                mapping.pop(key, None)
                ops.append((0, key, b"\x01" if existed else b"", trie_root(mapping)))
            else:
                key = random_key(rng, shape)
                reveal.append(key)
                for near in neighbors(base_keys, key):
                    reveal.append(near)
                touched.append(key)
                mapping[key] = random_value(rng, mode)
                ops.append((1, key, mapping[key], trie_root(mapping)))
        keys = []
        nodes = []
        for key in reveal:
            if key in keys:
                continue
            keys.append(key)
            for node in prove(base_tree, key)[0]:
                if node not in nodes:
                    nodes.append(node)
        out.append((base_root, nodes, keys, ops))
    return out


def blinded_vector():
    rng = Rng(0xC1)
    mapping = {}
    while len(mapping) < 64:
        mapping[keccak(rng.blob(8))] = rng.blob(40)
    tree = tree_of(mapping)
    for key in sorted(mapping):
        path = nibbles(key)
        node = tree
        pos = 0
        parent = None
        while node[0] != "leaf":
            if node[0] == "ext":
                pos += len(node[1])
                node = node[2]
                continue
            parent = (node, path[pos])
            node = node[1][path[pos]]
            pos += 1
        branch, nibble = parent
        others = [c for i, c in enumerate(branch[1]) if c is not None and i != nibble]
        if len(others) == 1 and len(encode_node(others[0])) >= 32:
            return root_of_tree(tree), key, prove(tree, key)[0]
    raise SystemExit("no blinded collapse candidate")


def hex_prefix_vectors():
    rng = Rng(0xD1)
    out = []
    for size in [0, 1, 2, 3, 4, 5, 15, 16, 31, 32, 63, 64]:
        for leaf in (False, True):
            path = tuple(rng.next(16) for _ in range(size))
            encoded = hex_prefix(path, leaf)
            if hex_prefix_decode(encoded) != (path, leaf):
                raise SystemExit("hex prefix reference round trip")
            out.append(("".join("%x" % n for n in path), leaf, encoded))
    out.append(("0" * 7, True, hex_prefix((0,) * 7, True)))
    out.append(("f" * 8, False, hex_prefix((15,) * 8, False)))
    return out


def invalid_hex_prefix():
    cases = [b"", b"\x40", b"\x80\x12", b"\xf1", b"\x05", b"\x2f\x11", b"\x00" + bytes(33), b"\x11" + bytes(33), b"\x20" + b"\x11" * 33]
    for case in cases:
        try:
            hex_prefix_decode(case)
        except Invalid:
            continue
        raise SystemExit("reference accepts invalid hex prefix " + case.hex())
    return cases


def invalid_nodes():
    h = bytes(range(32))
    leaf_path = hex_prefix((1, 2, 3), True)
    ext_path = hex_prefix((1, 2, 3), False)
    empty16 = [b""] * 16
    big_inline = Raw(rlp([hex_prefix((1,), True), b"v" * 29]))
    small_inline = Raw(rlp([hex_prefix((1,), True), b"v"]))
    cases = [
        b"",
        rlp(b""),
        rlp(b"abc"),
        rlp([]),
        rlp([leaf_path]),
        rlp([leaf_path, b"v", b"w"]),
        rlp(empty16),
        rlp(empty16 + [b"", b""]),
        rlp([b"\x40\x12", b"value"]),
        rlp([b"\x05\x12", b"value"]),
        rlp([b"", b"value"]),
        rlp([[b"\x20"], b"value"]),
        rlp([b"\x20" + bytes(33), b"value"]),
        rlp([leaf_path, b""]),
        rlp([leaf_path, [b"v"]]),
        rlp([hex_prefix((), False), h]),
        rlp([ext_path, b""]),
        rlp([ext_path, h[:31]]),
        rlp([ext_path, h + b"\x00"]),
        rlp([ext_path, big_inline]),
        rlp([h[:20]] + [b""] * 16),
        rlp([big_inline] + [b""] * 16),
        rlp(empty16 + [[b"v"]]),
        rlp([b"\x01"] + [b""] * 16),
        rlp([leaf_path, b"value"]) + b"\x00",
        rlp([ext_path, h]) + b"\x80",
        b"\xf8\x05" + rlp([leaf_path, b"v"])[1:] + b"\x00",
        b"\xc4" + leaf_path[:1] + b"\x81\x05",
    ]
    for case in cases:
        try:
            decode_node(case)
        except Invalid:
            continue
        raise SystemExit("reference accepts invalid node " + case.hex())
    valid = [
        rlp([leaf_path, b"value"]),
        rlp([ext_path, h]),
        rlp([ext_path, small_inline]),
        rlp([small_inline, h] + [b""] * 14 + [b"branchvalue"]),
    ]
    for case in valid:
        decode_node(case)
    return cases, valid


def q(data):
    return '"' + bytes(data).hex() + '"'


def str_list(items):
    return "&[" + ", ".join(q(i) for i in items) + "]"


def emit_ops(w, ops):
    for op, key, value, root in ops:
        w(f"        ({op}, {q(key)}, {q(value)}, {q(root)}),\n")


def main():
    empty_root = trie_root({})
    if empty_root.hex() != KNOWN_EMPTY_ROOT:
        raise SystemExit("reference trie disagrees with the known empty root")
    if keccak(b"").hex() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        raise SystemExit("reference keccak is wrong")
    blocks = block_vectors()
    state_root, accounts = eth_vectors()
    tries, proofs = trie_vectors()
    sequences = sequence_vectors()
    reveals = reveal_vectors()
    blinded = blinded_vector()
    hp = hex_prefix_vectors()
    bad_hp = invalid_hex_prefix()
    bad_nodes, good_nodes = invalid_nodes()
    parts = []
    w = parts.append
    w(f"pub const EMPTY_ROOT: &str = {q(empty_root)};\n\n")
    w("pub const HEX_PREFIX: &[(&str, bool, &str)] = &[\n")
    for path, leaf, encoded in hp:
        w(f"    (\"{path}\", {'true' if leaf else 'false'}, {q(encoded)}),\n")
    w("];\n\n")
    w(f"pub const INVALID_HEX_PREFIX: &[&str] = {str_list(bad_hp)};\n\n")
    w("pub const INVALID_NODES: &[&str] = &[\n")
    for case in bad_nodes:
        w(f"    {q(case)},\n")
    w("];\n\n")
    w("pub const VALID_NODES: &[&str] = &[\n")
    for case in good_nodes:
        w(f"    {q(case)},\n")
    w("];\n\n")
    w("pub const TRIES: &[(bool, &[(&str, &str)], &str)] = &[\n")
    for prefix_free, pairs, root in tries:
        w(f"    ({'true' if prefix_free else 'false'}, &[\n")
        for key, value in pairs:
            w(f"        ({q(key)}, {q(value)}),\n")
        w(f"    ], {q(root)}),\n")
    w("];\n\n")
    pool = {}
    w("pub const PROOFS: &[(usize, &str, &[usize], bool, &str)] = &[\n")
    for index, key, nodes, value in proofs:
        present = "true" if value is not None else "false"
        refs = ", ".join(str(pool.setdefault(node, len(pool))) for node in nodes)
        w(f"    ({index}, {q(key)}, &[{refs}], {present}, {q(value or b'')}),\n")
    w("];\n\n")
    w("pub const PROOF_NODES: &[&str] = &[\n")
    for node in pool:
        w(f"    {q(node)},\n")
    w("];\n\n")
    w("pub const BLOCKS: &[(u64, &str, &[&[u8]], &str, &[&[u8]])] = &[\n")
    for number, tx_root, txs, receipt_root, receipts in blocks:
        w(f"    ({number}, {q(tx_root)}, &[\n")
        for tx in txs:
            w(f"        b{q(tx)},\n")
        w(f"    ], {q(receipt_root)}, &[\n")
        for receipt in receipts:
            w(f"        b{q(receipt)},\n")
        w("    ]),\n")
    w("];\n\n")
    w("pub const SEQUENCES: &[&[(u8, &str, &str, &str)]] = &[\n")
    for ops in sequences:
        w("    &[\n")
        emit_ops(w, ops)
        w("    ],\n")
    w("];\n\n")
    w("pub const REVEALS: &[(&str, &[&str], &[&str], &[(u8, &str, &str, &str)])] = &[\n")
    for base_root, nodes, keys, ops in reveals:
        w(f"    ({q(base_root)}, &[\n")
        for node in nodes:
            w(f"        {q(node)},\n")
        w(f"    ], {str_list(keys)}, &[\n")
        emit_ops(w, ops)
        w("    ]),\n")
    w("];\n\n")
    w(f"pub const BLINDED_COLLAPSE: (&str, &str, &[&str]) = ({q(blinded[0])}, {q(blinded[1])}, {str_list(blinded[2])});\n\n")
    w(f"pub const ETH_STATE_ROOT: &str = {q(state_root)};\n\n")
    w("pub const ETH_ACCOUNTS: &[(&str, &[&str], bool, u64, &str, &str, &str, &[(&str, &[&str], &str)])] = &[\n")
    for address, proof, exists, nonce, balance, storage_root, code_hash, slots in accounts:
        w(f"    ({q(address)}, {str_list(proof)}, {'true' if exists else 'false'}, {nonce}, {q(balance)}, {q(storage_root)}, {q(code_hash)}, &[\n")
        for slot, slot_proof, value in slots:
            w(f"        ({q(slot)}, {str_list(slot_proof)}, {q(value)}),\n")
        w("    ]),\n")
    w("];\n")
    text = "".join(parts)
    with open(OUT, "w") as f:
        f.write(text)
    print(f"wrote {len(text)} bytes: {len(tries)} tries, {len(proofs)} proofs, {len(sequences)} sequences, {len(reveals)} reveal cases", file=sys.stderr)


if __name__ == "__main__":
    main()
