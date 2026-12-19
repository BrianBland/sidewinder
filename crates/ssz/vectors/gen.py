import hashlib
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
ZERO = bytes(32)


def sha(data):
    return hashlib.sha256(data).digest()


def pattern(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += sha(struct.pack("<QQ", seed, counter))
        counter += 1
    return out[:length]


def subtree(chunks, depth):
    if depth == 0:
        return chunks[0] if chunks else ZERO
    half = 1 << (depth - 1)
    return sha(subtree(chunks[:half], depth - 1) + subtree(chunks[half:], depth - 1))


def zero_subtree(depth):
    node = ZERO
    for _ in range(depth):
        node = sha(node + node)
    return node


def subtree_sparse(chunks, depth):
    if not chunks:
        return zero_subtree(depth)
    if depth == 0:
        return chunks[0]
    half = 1 << (depth - 1)
    return sha(subtree_sparse(chunks[:half], depth - 1) + subtree_sparse(chunks[half:], depth - 1))


def depth_of(limit):
    depth = 0
    while (1 << depth) < limit:
        depth += 1
    return depth


def merkleize(chunks, limit):
    return subtree_sparse(chunks, depth_of(limit))


def mix(root, length):
    return sha(root + struct.pack("<Q", length) + bytes(24))


def pack(data):
    padded = data + bytes(-len(data) % 32)
    return [padded[i : i + 32] for i in range(0, len(padded), 32)]


def byte_list_root(data, max_bytes):
    return mix(merkleize(pack(data), (max_bytes + 31) // 32), len(data))


def encode_list(items):
    at = 4 * len(items)
    head = b""
    for item in items:
        head += struct.pack("<I", at)
        at += len(item)
    return head + b"".join(items)


def list_verdict(data, max_items):
    if not data:
        return "Ok"
    if len(data) < 4:
        return "Truncated"
    first = struct.unpack_from("<I", data, 0)[0]
    if first > len(data):
        return "OffsetOutOfBounds"
    if first % 4 or first < 4:
        return "ListOffsetsMisaligned"
    if first // 4 > max_items:
        return "TooManyItems"
    previous = first
    for index in range(1, first // 4):
        value = struct.unpack_from("<I", data, 4 * index)[0]
        if value < first:
            return "OffsetIntoFixedPart"
        if value > len(data):
            return "OffsetOutOfBounds"
        if value < previous:
            return "OffsetsDecreasing"
        previous = value
    return "Ok"


def parts_verdict(input_len, fixed_len, offsets):
    if input_len < fixed_len:
        return "Truncated"
    previous = None
    for value in offsets:
        if value < fixed_len:
            return "OffsetIntoFixedPart"
        if previous is None and value != fixed_len:
            return "OffsetSkipsBytes"
        if value > input_len:
            return "OffsetOutOfBounds"
        if previous is not None and value < previous:
            return "OffsetsDecreasing"
        previous = value
    return "Ok"


def text(data):
    return '"' + data.hex() + '"'


def main():
    lines = []
    lines.append("pub const MERKLE: &[(usize, u64, &str)] = &[")
    for count, limit in [
        (0, 0), (0, 1), (1, 1), (0, 2), (1, 2), (2, 2), (3, 4), (4, 4), (5, 8), (7, 8), (8, 8),
        (9, 16), (17, 32), (31, 32), (33, 64), (1, 1 << 20), (0, 1 << 20), (5, 1 << 20),
        (100, 1 << 25), (3, 1 << 40), (0, 17), (6, 17),
    ]:
        chunks = [pattern(1000 + count, 32 * count)[32 * i : 32 * i + 32] for i in range(count)]
        root = merkleize(chunks, limit)
        if limit and count and depth_of(limit) <= 6:
            full = subtree(chunks + [ZERO] * ((1 << depth_of(limit)) - count), depth_of(limit))
            if full != root:
                raise SystemExit("sparse and dense merkleization disagree")
        lines.append(f"    ({count}, {limit}, {text(root)}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const MIX: &[(&str, u64, &str)] = &[")
    for seed, length in [(1, 0), (2, 1), (3, 255), (4, 1 << 32), (5, (1 << 64) - 1)]:
        root = pattern(seed, 32)
        lines.append(f"    ({text(root)}, {length}, {text(mix(root, length))}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const BYTE_LISTS: &[(usize, u64, &str)] = &[")
    for length, max_bytes in [
        (0, 32), (1, 32), (31, 32), (32, 32), (0, 1 << 30), (1, 1 << 30), (32, 1 << 30),
        (33, 1 << 30), (64, 1 << 30), (1000, 1 << 30), (5000, 1 << 30), (17, 33), (33, 33),
    ]:
        data = pattern(2000 + length, length)
        lines.append(f"    ({length}, {max_bytes}, {text(byte_list_root(data, max_bytes))}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const BYTE_VECTORS: &[(usize, &str)] = &[")
    for length in [20, 32, 48, 64, 256, 257]:
        data = pattern(3000 + length, length)
        chunks = pack(data)
        lines.append(f"    ({length}, {text(merkleize(chunks, len(chunks)))}),")
    lines.append("];")
    lines.append("")
    lines.append("pub const PATTERNS: &[(u64, usize, &str)] = &[")
    for seed, length in [(7, 0), (8, 5), (9, 32), (10, 100)]:
        lines.append(f"    ({seed}, {length}, {text(pattern(seed, length))}),")
    lines.append("];")
    lines.append("")
    lists = []
    for index, lengths in enumerate([[], [0], [1], [0, 0, 0], [5, 0, 7], [100, 1, 0, 33], [3] * 40]):
        items = [pattern(4000 + 50 * index + j, n) for j, n in enumerate(lengths)]
        lists.append((encode_list(items), items))
    lines.append("pub const LISTS: &[(&str, &[&str])] = &[")
    for encoded, items in lists:
        lines.append(f"    ({text(encoded)}, &[{', '.join(text(i) for i in items)}]),")
    lines.append("];")
    lines.append("")
    base = lists[5][0]
    count = 4
    malformed = [
        (base[:1], 16), (base[:3], 16), (base[:4], 16), (base[:15], 16), (base[:16], 16),
        (base[:17], 16), (base, 3), (base, 4),
        (struct.pack("<I", 0) + base[4:], 16), (struct.pack("<I", 2) + base[4:], 16),
        (struct.pack("<I", 3) + base[4:], 16), (struct.pack("<I", 5) + base[4:], 16),
        (struct.pack("<I", 18) + base[4:], 16),
        (struct.pack("<I", len(base) + 1) + base[4:], 16),
        (struct.pack("<I", len(base) + 4) + base[4:], 16),
        (struct.pack("<I", 0xFFFFFFFC) + base[4:], 16),
        (base[:4] + struct.pack("<I", 15) + base[8:], 16),
        (base[:4] + struct.pack("<I", 12) + base[8:], 16),
        (base[:4] + struct.pack("<I", len(base) + 1) + base[8:], 16),
        (base[:8] + struct.pack("<I", 20) + base[12:], 16),
        (base[:12] + struct.pack("<I", 0xFFFFFFFF) + base[16:], 16),
        (base[:12] + struct.pack("<I", 116) + base[16:], 16),
        (base[:12] + struct.pack("<I", len(base)) + base[16:], 16),
        (struct.pack("<I", 8) + base[4:], 16),
        (struct.pack("<I", 8) + base[4:], 1),
    ]
    lines.append("pub const LIST_VERDICTS: &[(&str, usize, &str)] = &[")
    for data, max_items in malformed:
        lines.append(f'    ({text(data)}, {max_items}, "{list_verdict(data, max_items)}"),')
    lines.append("];")
    lines.append("")
    lines.append("pub const PART_VERDICTS: &[(usize, usize, [usize; 3], &str)] = &[")
    for input_len, fixed_len, offsets in [
        (100, 40, [40, 40, 40]), (100, 40, [40, 60, 100]), (100, 40, [40, 100, 100]),
        (100, 40, [39, 60, 100]), (100, 40, [41, 60, 100]), (100, 40, [40, 39, 100]),
        (100, 40, [40, 101, 101]), (100, 40, [40, 70, 60]), (100, 40, [40, 60, 101]),
        (39, 40, [40, 40, 40]), (40, 40, [40, 40, 40]), (40, 40, [40, 40, 41]),
        (100, 40, [0, 0, 0]), (100, 40, [101, 101, 101]),
    ]:
        verdict = parts_verdict(input_len, fixed_len, offsets)
        lines.append(f'    ({input_len}, {fixed_len}, [{offsets[0]}, {offsets[1]}, {offsets[2]}], "{verdict}"),')
    lines.append("];")
    with open(os.path.join(HERE, "..", "src", "vectors.rs"), "w") as out:
        out.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
