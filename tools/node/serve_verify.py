#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates", "enr", "vectors"))
from oracle import keccak256, rlp, rlp_decode

EMPTY_ROOT = keccak256(b"\x80")
EMPTY_CODE = keccak256(b"")
LAST = b"\xff" * 32


class Wrong(Exception):
    pass


def need(condition, text):
    if not condition:
        raise Wrong(text)


def nibbles(key):
    out = []
    for byte in key:
        out += [byte >> 4, byte & 15]
    return out


def compact(path, leaf):
    flag = 2 if leaf else 0
    full = [flag + 1, *path] if len(path) % 2 else [flag, 0, *path]
    return bytes(full[at] * 16 + full[at + 1] for at in range(0, len(full), 2))


def expand(encoded):
    all_of = nibbles(encoded)
    need(all_of and all_of[0] < 4, "a path with an unknown flag")
    return all_of[1:] if all_of[0] & 1 else all_of[2:], all_of[0] >= 2


def node_of(leaves, depth):
    if not leaves:
        return b""
    if len(leaves) == 1:
        return [compact(leaves[0][0][depth:], True), leaves[0][1]]
    first, last = leaves[0][0], leaves[-1][0]
    shared = depth
    while first[shared] == last[shared]:
        shared += 1
    if shared > depth:
        return [compact(first[depth:shared], False), reference(node_of(leaves, shared))]
    children = [[] for _ in range(16)]
    for leaf in leaves:
        children[leaf[0][depth]].append(leaf)
    return [reference(node_of(some, depth + 1)) for some in children] + [b""]


def reference(node):
    if node == b"":
        return b""
    encoded = rlp(node)
    return node if len(encoded) < 32 else keccak256(encoded)


def root_of(leaves):
    node = node_of(leaves, 0)
    return EMPTY_ROOT if node == b"" else keccak256(rlp(node))


def side(prefix, low, high):
    size = len(prefix)
    if prefix < low[:size] or prefix > high[:size]:
        return "outside"
    if low[:size] < prefix < high[:size]:
        return "inside"
    return "edge"


class Range:
    def __init__(self, root, origin, leaves, proof):
        self.root = root
        self.low = nibbles(origin)
        self.leaves = [(nibbles(key), value) for key, value in leaves]
        self.high = self.leaves[-1][0] if leaves else nibbles(LAST)
        self.nodes = {keccak256(node): rlp_decode(node) for node in proof}
        self.covered = 0
        self.more = False
        for at in range(1, len(self.leaves)):
            need(self.leaves[at - 1][0] < self.leaves[at][0], "leaves out of order")
        need(not leaves or self.low <= self.leaves[0][0], "a leaf before the origin")

    def under(self, prefix):
        return [leaf for leaf in self.leaves if leaf[0][: len(prefix)] == prefix]

    def resolve(self, child):
        if isinstance(child, list):
            return child
        need(len(child) == 32 and child in self.nodes, "an edge node is missing from the proof")
        return self.nodes[child]

    def child(self, prefix, child):
        where = side(prefix, self.low, self.high)
        below = self.under(prefix)
        if where == "outside":
            need(not below, "a leaf outside the range")
            if child != b"" and prefix > self.high[: len(prefix)]:
                self.more = True
        elif where == "inside":
            need(reference(node_of(below, len(prefix))) == child, "the leaves do not make the subtree at %s" % bytes(prefix).hex())
            self.covered += len(below)
        elif child == b"":
            need(not below, "leaves where the trie has none")
        else:
            self.node(prefix, self.resolve(child))

    def node(self, prefix, node):
        if len(node) == 17:
            need(node[16] == b"", "a value in a branch")
            for at in range(16):
                self.child(prefix + [at], node[at])
            return
        need(len(node) == 2, "a node that is neither branch nor short")
        path, leaf = expand(node[0])
        whole = prefix + path
        if not leaf:
            below = self.under(prefix)
            need(len(below) == len(self.under(whole)), "a leaf beside an extension")
            self.child(whole, node[1])
            return
        need(len(whole) == 64, "a leaf of the wrong depth")
        held = self.under(prefix)
        if self.low <= whole <= self.high:
            need(len(held) == 1 and held[0] == (whole, node[1]), "a leaf of the trie is missing or differs")
            self.covered += 1
        else:
            need(not held, "a leaf the trie does not hold")
            if whole > self.high:
                self.more = True

    def check(self):
        if not self.nodes:
            need(self.low == [0] * 64, "no proof for a range that does not start at zero")
            need(root_of(self.leaves) == self.root, "the leaves do not make the root")
            return False
        need(self.root in self.nodes, "the proof does not start at the root")
        self.node([], self.nodes[self.root])
        need(self.covered == len(self.leaves), "%d of %d leaves are in the trie" % (self.covered, len(self.leaves)))
        return self.more


def full_account(slim):
    fields = slim
    need(isinstance(fields, list) and len(fields) == 4, "an account that is not a list of four fields")
    return rlp([fields[0], fields[1], fields[2] or EMPTY_ROOT, fields[3] or EMPTY_CODE])


def accounts(fields):
    root, origin, limit, answer = (bytes.fromhex(field) for field in (fields[0], fields[1], fields[2], fields[4]))
    more = fields[3] == "1"
    _, entries, proof = rlp_decode(answer)
    leaves = [(key, full_account(slim)) for key, slim in entries]
    told = Range(root, origin, leaves, proof).check()
    need(told == more, "more accounts follow: %s here, %s there" % (told, more))
    need(len(leaves) < 2 or leaves[-2][0] < limit, "accounts beyond the limit")
    return len(leaves)


def storages(fields):
    roots = [bytes.fromhex(root) for root in fields[0].split(",")]
    origin, more, answer = bytes.fromhex(fields[1]), fields[2] == "1", bytes.fromhex(fields[3])
    _, lists, proof = rlp_decode(answer)
    count = 0
    for at, entries in enumerate(lists):
        last = at == len(lists) - 1
        leaves = [(key, value) for key, value in entries]
        told = Range(roots[at], origin if at == 0 else bytes(32), leaves, proof if last else []).check()
        need(not told or last, "a storage in the middle is not whole")
        need(not last or told == more, "more slots follow: %s here, %s there" % (told, more))
        count += len(leaves)
    return count


def headers(fields):
    skip, reverse, answer = int(fields[0]), fields[1] == "1", bytes.fromhex(fields[3])
    names = [bytes.fromhex(name) for name in fields[2].split(",") if name]
    found = rlp_decode(answer)[1]
    need(len(found) == len(names), "%d headers where %d were due" % (len(found), len(names)))
    for name, header in zip(names, found):
        need(keccak256(rlp(header)) == name, "a header that is not the block asked for")
    for at in range(1, len(found)):
        older, newer = (found[at], found[at - 1]) if reverse else (found[at - 1], found[at])
        need(int.from_bytes(newer[8], "big") - int.from_bytes(older[8], "big") == skip + 1, "headers are not %d apart" % (skip + 1))
        need(skip or newer[0] == keccak256(rlp(older)), "a header does not follow its parent")
    return len(found)


def list_root(items):
    return root_of(sorted((nibbles(rlp(at)), item) for at, item in enumerate(items)))


def bodies(fields):
    known = [rlp_decode(bytes.fromhex(header)) for header in fields[0].split(",") if header]
    found = rlp_decode(bytes.fromhex(fields[1]))[1]
    need(len(found) == len(known), "%d bodies for %d headers" % (len(found), len(known)))
    for header, body in zip(known, found):
        raws = [rlp(one) if isinstance(one, list) else one for one in body[0]]
        need(list_root(raws) == header[4], "the transactions do not make the header's root")
        need(keccak256(rlp(body[1])) == header[1], "the ommers do not make the header's hash")
        if len(header) > 16:
            need(len(body) > 2 and list_root([rlp(one) for one in body[2]]) == header[16], "the withdrawals do not make the header's root")
    return len(found)


def bloom_of(logs):
    bits = 0
    for log in logs:
        for part in [log[0], *log[1]]:
            digest = keccak256(part)
            for at in (0, 2, 4):
                bits |= 1 << (int.from_bytes(digest[at : at + 2], "big") & 2047)
    return bits.to_bytes(256, "big")


def receipts(fields):
    header, found = rlp_decode(bytes.fromhex(fields[0])), rlp_decode(bytes.fromhex(fields[1]))
    whole, total = [], 0
    for kind, status, gas, logs in found:
        bloom = bloom_of(logs)
        total |= int.from_bytes(bloom, "big")
        whole.append((kind if kind not in (b"", b"\x00") else b"") + rlp([status, gas, bloom, logs]))
    need(list_root(whole) == header[5], "the receipts do not make the header's root")
    need(total.to_bytes(256, "big") == header[6], "the logs do not make the header's bloom")
    return len(found)


def codes(fields):
    asked = [bytes.fromhex(one) for one in fields[0].split(",")]
    found = rlp_decode(bytes.fromhex(fields[1]))[1]
    at = 0
    for code in found:
        digest = keccak256(code)
        need(digest in asked[at:], "a code that was not asked for, or not in the order asked")
        at = asked.index(digest, at) + 1
    need(keccak256(b"") not in asked or b"" in found, "the code of no bytes was asked for and is not in the answer")
    return len(found)


KINDS = {"A": accounts, "S": storages, "H": headers, "B": bodies, "R": receipts, "C": codes}


def main():
    path, most = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1 << 30
    counts, items, taken = {}, {}, {}
    with open(path) as lines:
        for number, line in enumerate(lines, 1):
            fields = line.rstrip("\n").split("\t")
            kind = fields[0]
            if taken.get(kind, 0) >= most:
                continue
            taken[kind] = taken.get(kind, 0) + 1
            try:
                found = KINDS[kind](fields[1:])
            except Wrong as wrong:
                print("WRONG\tline %d\tkind %s\t%s" % (number, kind, wrong))
                sys.exit(1)
            counts[kind] = counts.get(kind, 0) + 1
            items[kind] = items.get(kind, 0) + found
    for kind in sorted(counts):
        print("VERIFIED\t%s\tanswers=%d\titems=%d" % (kind, counts[kind], items[kind]))


if __name__ == "__main__":
    main()
