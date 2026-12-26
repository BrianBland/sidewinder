import hashlib
import os
import struct


def drawn(label, count):
    out = b""
    counter = 0
    while len(out) < count:
        out += hashlib.sha256(label.encode() + struct.pack("<I", counter)).digest()
        counter += 1
    return out[:count]


def number(label, most):
    return int.from_bytes(drawn(label, 8), "little") % most


def uint64(value):
    return struct.pack("<Q", value)


def container(parts):
    fixed = sum(4 if variable else len(data) for variable, data in parts)
    head, tail = b"", b""
    for variable, data in parts:
        if variable:
            head += struct.pack("<I", fixed + len(tail))
            tail += data
        else:
            head += data
    return head + tail


def variable_list(items):
    head, tail = b"", b""
    for item in items:
        head += struct.pack("<I", 4 * len(items) + len(tail))
        tail += item
    return head + tail


def rust_bytes(data):
    return 'b"' + "".join("\\x%02x" % byte for byte in data) + '"'


def rust_array(data):
    return "[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def main():
    lines = []
    lines.append("pub const RANGES: &[(u64, u64, &[u8], &[u8])] = &[")
    for index in range(6):
        start = number("start%d" % index, 1 << (8 * (index + 1)))
        count = number("count%d" % index, 1 << (4 * index + 1))
        blocks = container([(False, uint64(start)), (False, uint64(count)), (False, uint64(1))])
        envelopes = container([(False, uint64(start)), (False, uint64(count))])
        lines.append("    (%d, %d, %s, %s)," % (start, count, rust_bytes(blocks), rust_bytes(envelopes)))
    lines.append("];")
    lines.append("pub const COLUMN_RANGES: &[(u64, u64, &[u64], &[u8])] = &[")
    for index, size in enumerate([0, 1, 8, 64, 128]):
        start = number("cstart%d" % index, 1 << 40)
        count = number("ccount%d" % index, 1 << 12)
        columns = sorted(range(128), key=lambda column: drawn("order%d-%d" % (index, column), 8))[:size]
        encoded = container([(False, uint64(start)), (False, uint64(count)), (True, b"".join(uint64(column) for column in columns))])
        lines.append("    (%d, %d, &%s, %s)," % (start, count, columns, rust_bytes(encoded)))
    lines.append("];")
    lines.append("pub const ROOT_LISTS: &[(&[[u8; 32]], &[u8])] = &[")
    for index, size in enumerate([0, 1, 3, 128]):
        roots = [drawn("root%d-%d" % (index, item), 32) for item in range(size)]
        lines.append("    (&[%s], %s)," % (", ".join(rust_array(root) for root in roots), rust_bytes(b"".join(roots))))
    lines.append("];")
    lines.append("pub const COLUMN_ROOTS: &[(&[([u8; 32], &[u64])], &[u8])] = &[")
    for index, sizes in enumerate([[], [0], [3], [1, 0, 128], [8, 8, 8, 8, 8]]):
        wanted = []
        for item, size in enumerate(sizes):
            root = drawn("croot%d-%d" % (index, item), 32)
            columns = sorted(range(128), key=lambda column: drawn("corder%d-%d-%d" % (index, item, column), 8))[:size]
            wanted.append((root, columns))
        encoded = variable_list([container([(False, root), (True, b"".join(uint64(column) for column in columns))]) for root, columns in wanted])
        shown = ", ".join("(%s, &%s)" % (rust_array(root), columns) for root, columns in wanted)
        lines.append("    (&[%s], %s)," % (shown, rust_bytes(encoded)))
    lines.append("];")
    lines.append("pub const METADATA: &[(u64, u64, u8, u64, &[u8], &[u8], &[u8])] = &[")
    for index in range(4):
        seq = number("seq%d" % index, 1 << 30)
        nets = [number("net%d-%d" % (index, bit), 64) for bit in range(2)]
        attnets = bytearray(8)
        for net in nets:
            attnets[net // 8] |= 1 << (net % 8)
        syncnets = number("sync%d" % index, 16)
        custody = [4, 8, 64, 128][index]
        first = container([(False, uint64(seq)), (False, bytes(attnets))])
        second = first + bytes([syncnets])
        third = second + uint64(custody)
        lines.append("    (%d, %d, %d, %d, %s, %s, %s)," % (seq, int.from_bytes(attnets, "little"), syncnets, custody, rust_bytes(first), rust_bytes(second), rust_bytes(third)))
    lines.append("];")
    here = os.path.dirname(os.path.abspath(__file__))
    open(os.path.join(here, "..", "src", "vectors.rs"), "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
