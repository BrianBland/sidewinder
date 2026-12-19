import hashlib
import os
import random

TOPIC = b"/optimism/8453/3/blocks"
OTHER_TOPIC = b"/optimism/8453/2/blocks"
BASE_REPOSITORY_GOLDEN = "adbe547b27f41294a08a09210a5e8531e83cdc16"


def varint(value):
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def bytes_field(number, data):
    return varint((number << 3) | 2) + varint(len(data)) + data


def uint_field(number, value):
    return varint(number << 3) + varint(value)


def subscription(subscribe, topic):
    return bytes_field(1, uint_field(1, 1 if subscribe else 0) + bytes_field(2, topic))


def message(topic, data):
    return bytes_field(2, bytes_field(2, data) + bytes_field(4, topic))


def control(*parts):
    return bytes_field(3, b"".join(parts))


def ihave(topic, ids):
    return bytes_field(1, bytes_field(1, topic) + b"".join(bytes_field(2, i) for i in ids))


def iwant(ids):
    return bytes_field(2, b"".join(bytes_field(1, i) for i in ids))


def graft(topic):
    return bytes_field(3, bytes_field(1, topic))


def prune(topic, backoff):
    return bytes_field(4, bytes_field(1, topic) + uint_field(3, backoff))


def frame(body):
    return varint(len(body)) + body


def snappy_literals(data):
    out = bytearray(varint(len(data)))
    for offset in range(0, len(data), 60000):
        chunk = data[offset:offset + 60000]
        size = len(chunk) - 1
        if size < 60:
            out.append(size << 2)
        elif size < 256:
            out += bytes([60 << 2, size])
        else:
            out += bytes([61 << 2, size & 0xFF, size >> 8])
        out += chunk
    return bytes(out)


def op_id(topic, data, decompressed):
    if decompressed is None:
        domain, body = b"\x00\x00\x00\x00", data
    else:
        domain, body = b"\x01\x00\x00\x00", decompressed
    return hashlib.sha256(domain + len(topic).to_bytes(8, "little") + topic + body).digest()[:20]


def rust_bytes(data):
    return "&[" + ", ".join(str(b) for b in data) + "]"


def rust_list(items):
    return "&[" + ", ".join(rust_bytes(i) for i in items) + "]"


def main():
    rng = random.Random(8453)
    golden = op_id(b"test", snappy_literals(bytes([1, 2, 3, 4, 5])), bytes([1, 2, 3, 4, 5]))
    if golden.hex() != BASE_REPOSITORY_GOLDEN:
        raise SystemExit("message id formula disagrees with the Base repository golden value")
    ids = [rng.randbytes(20) for _ in range(6)]
    payload_a = rng.randbytes(300)
    payload_b = rng.randbytes(20000)
    consts = [
        ("TOPIC", TOPIC),
        ("OTHER_TOPIC", OTHER_TOPIC),
        ("PAYLOAD_A", payload_a),
        ("PAYLOAD_B", payload_b),
        ("SUBSCRIBE_FRAME", frame(subscription(True, TOPIC))),
        ("SUBSCRIBE_BOTH_FRAME", frame(subscription(True, TOPIC) + subscription(True, OTHER_TOPIC))),
        ("UNSUBSCRIBE_FRAME", frame(subscription(False, TOPIC))),
        ("UNSUBSCRIBE_AND_PRUNE_FRAME", frame(subscription(False, TOPIC) + control(prune(TOPIC, 10)))),
        ("GRAFT_FRAME", frame(control(graft(TOPIC)))),
        ("PRUNE_FRAME", frame(control(prune(TOPIC, 60)))),
        ("SUBSCRIBE_AND_GRAFT_FRAME", frame(subscription(True, TOPIC) + control(graft(TOPIC)))),
        ("MESSAGE_A_FRAME", frame(message(TOPIC, payload_a))),
        ("MESSAGE_B_FRAME", frame(message(TOPIC, payload_b))),
        ("MESSAGE_A_AND_B_FRAME", frame(message(TOPIC, payload_a) + message(TOPIC, payload_b))),
        ("IHAVE_FRAME", frame(control(ihave(TOPIC, ids[:3])))),
        ("IWANT_FRAME", frame(control(iwant(ids[:3])))),
        ("EVERYTHING_FRAME", frame(subscription(True, TOPIC) + message(TOPIC, payload_a)
                                   + control(ihave(TOPIC, ids[:2]), iwant(ids[2:4]), graft(TOPIC), prune(OTHER_TOPIC, 60)))),
    ]
    lines = []
    for name, data in consts:
        lines.append(f"pub const {name}: &[u8] = {rust_bytes(data)};")
    lines.append(f"pub const IDS: &[&[u8]] = {rust_list(ids)};")
    lines.append("")
    signed = bytes_field(2, bytes_field(1, rng.randbytes(38)) + bytes_field(2, payload_a) + bytes_field(3, rng.randbytes(8))
                         + bytes_field(4, TOPIC) + bytes_field(5, rng.randbytes(64)) + bytes_field(6, rng.randbytes(36)))
    topicless = bytes_field(2, bytes_field(2, payload_a))
    peer_info = bytes_field(2, bytes_field(1, rng.randbytes(38)) + bytes_field(2, rng.randbytes(50)))
    foreign_control = bytes_field(3, b"".join([
        bytes_field(4, uint_field(3, 77) + peer_info + peer_info + bytes_field(1, OTHER_TOPIC)),
        bytes_field(5, bytes_field(1, ids[0]) + bytes_field(1, ids[1])),
        bytes_field(3, bytes_field(1, TOPIC)),
        bytes_field(4, bytes_field(1, TOPIC)),
        bytes_field(1, bytes_field(2, ids[4]) + bytes_field(1, OTHER_TOPIC) + bytes_field(2, ids[5])),
        bytes_field(1, bytes_field(2, ids[0])),
        bytes_field(2, bytes_field(1, ids[3])),
        bytes_field(2, bytes_field(1, ids[1]) + uint_field(9, 5)),
        uint_field(40, 1),
    ]))
    foreign = b"".join([
        uint_field(99, 12345),
        bytes_field(1, bytes_field(2, OTHER_TOPIC) + uint_field(1, 0)),
        signed,
        bytes_field(1, bytes_field(2, TOPIC) + uint_field(1, 1) + uint_field(7, 3)),
        bytes_field(1, uint_field(1, 1)),
        foreign_control,
        topicless,
        bytes_field(2, bytes_field(4, TOPIC) + bytes_field(2, payload_b[:10])),
    ])
    lines.append(f"pub const FOREIGN_RPC: &[u8] = {rust_bytes(foreign)};")
    lines.append(f"pub const FOREIGN_PAYLOAD_TAIL: &[u8] = {rust_bytes(payload_b[:10])};")
    lines.append("")
    op_cases = []
    for topic in [b"test", TOPIC, OTHER_TOPIC, b""]:
        sizes = [0, 1, 5, 59, 60, 61, 255, 256, 257]
        if topic == TOPIC:
            sizes.append(61000)
        for size in sizes:
            body = rng.randbytes(size) if size != 5 else bytes([1, 2, 3, 4, 5])
            compressed = snappy_literals(body)
            op_cases.append((topic, compressed, op_id(topic, compressed, body), True))
    invalid = [b"", b"\xff", bytes([5, 0x00]), bytes([3, 0x08, 1, 2]), bytes([1, 0x05, 0x00, 0x00]),
               snappy_literals(b"abcdef") + b"\x00x", varint(10 * (1 << 20) + 1) + b"\x00a", bytes([0x80])]
    for data in invalid:
        op_cases.append((TOPIC, data, op_id(TOPIC, data, None), False))
    lines.append("pub const OP_MESSAGE_IDS: &[(&[u8], &[u8], [u8; 20], bool)] = &[")
    for topic, data, identifier, valid in op_cases:
        lines.append(f"    ({rust_bytes(topic)}, {rust_bytes(data)}, [{', '.join(str(b) for b in identifier)}], {'true' if valid else 'false'}),")
    lines.append("];")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
