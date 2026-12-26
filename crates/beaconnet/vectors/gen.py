import hashlib
import os
import struct

ROUNDS = 90
SUBNETS = 64
PREFIX_BITS = 6
PERIOD = 256


def drawn(label, count):
    out = b""
    counter = 0
    while len(out) < count:
        out += hashlib.sha256(label.encode() + struct.pack("<I", counter)).digest()
        counter += 1
    return out[:count]


def permutation(count, seed):
    indices = list(range(count))
    for current in range(ROUNDS):
        marker = bytes([current])
        pivot = int.from_bytes(hashlib.sha256(seed + marker).digest()[0:8], "little") % count
        sources = {}
        for place in range(count):
            flip = (pivot + count - indices[place]) % count
            position = max(indices[place], flip)
            bucket = position // 256
            if bucket not in sources:
                sources[bucket] = hashlib.sha256(seed + marker + struct.pack("<I", bucket)).digest()
            if sources[bucket][(position % 256) // 8] >> (position % 8) & 1:
                indices[place] = flip
    return indices


def subscribed(node, epoch):
    whole = int.from_bytes(node, "big")
    prefix = whole >> (256 - PREFIX_BITS)
    offset = whole % PERIOD
    seed = hashlib.sha256(struct.pack("<Q", (epoch + offset) // PERIOD)).digest()
    first = permutation(1 << PREFIX_BITS, seed)[prefix]
    return [(first + index) % SUBNETS for index in range(2)]


def rust_array(data):
    return "[" + ", ".join(str(byte) for byte in data) + "]"


def main():
    lines = ["pub const SHUFFLES: &[(u64, [u8; 32], &[u64])] = &["]
    for index, count in enumerate([1, 2, 64, 100, 257, 1000]):
        seed = drawn("shuffle%d" % index, 32)
        lines.append("    (%d, %s, &%s)," % (count, rust_array(seed), permutation(count, seed)))
    lines.append("];")
    lines.append("pub const SUBSCRIBED: &[([u8; 32], u64, [u64; 2])] = &[")
    for index in range(24):
        node = drawn("node%d" % index, 32)
        epoch = [0, 1, 255, 256, 12345, 400_000, 2**40][index % 7] + index
        lines.append("    (%s, %d, %s)," % (rust_array(node), epoch, subscribed(node, epoch)))
    lines.append("];")
    here = os.path.dirname(os.path.abspath(__file__))
    open(os.path.join(here, "..", "src", "vectors.rs"), "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
