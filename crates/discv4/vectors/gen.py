import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATES = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(CRATES, "enr", "vectors"))
sys.path.insert(0, HERE)

import eip8_packets
import oracle

rng = random.Random(0xD15C4)

PING, PONG, FIND_NODE, NEIGHBORS, ENR_REQUEST, ENR_RESPONSE = 1, 2, 3, 4, 5, 6


def number(data):
    return int.from_bytes(data, "big")


def endpoint_text(fields):
    return "%s/%d/%d" % (fields[0].hex(), number(fields[1]), number(fields[2]))


def optional_sequence(fields, index):
    if len(fields) > index and isinstance(fields[index], bytes):
        return str(number(fields[index]))
    return "-"


def describe(kind, fields):
    if kind == PING:
        return "ping %d %s %s %d %s" % (
            number(fields[0]),
            endpoint_text(fields[1]),
            endpoint_text(fields[2]),
            number(fields[3]),
            optional_sequence(fields, 4),
        )
    if kind == PONG:
        return "pong %s %s %d %s" % (
            endpoint_text(fields[0]),
            fields[1].hex(),
            number(fields[2]),
            optional_sequence(fields, 3),
        )
    if kind == FIND_NODE:
        return "findnode %s %d" % (fields[0].hex(), number(fields[1]))
    if kind == NEIGHBORS:
        nodes = "".join(" %s/%s" % (endpoint_text(node), node[3].hex()) for node in fields[0])
        return "neighbors %d %d%s" % (number(fields[1]), len(fields[0]), nodes)
    if kind == ENR_REQUEST:
        return "enrrequest %d" % number(fields[0])
    if kind == ENR_RESPONSE:
        return "enrresponse %s %s" % (fields[0].hex(), oracle.rlp(retype(fields[1])).hex())
    raise ValueError(kind)


def retype(item):
    if isinstance(item, list):
        return [retype(child) for child in item]
    return item


def open_packet(packet):
    assert oracle.keccak256(packet[32:]) == packet[:32]
    signature, recid = packet[32:96], packet[96]
    sender = oracle.recover(oracle.keccak256(packet[97:]), signature, recid)
    fields, _ = oracle.rlp_decode_at(packet, 98)
    return sender, packet[97], fields


def seal(secret, kind, data, junk=b""):
    typed = bytes([kind]) + data + junk
    signature, recid = oracle.sign(secret, oracle.keccak256(typed))
    signed = signature + bytes([recid]) + typed
    return oracle.keccak256(signed) + signed


def random_endpoint():
    ip = rng.randbytes(rng.choice([4, 16]))
    return [ip, rng.choice([1, 127, 128, 255, 256, 30303, 65535]), rng.choice([0, 1, 30303, 65535])]


def random_node():
    return random_endpoint() + [oracle.pubkey(rng.randbytes(32))]


def random_record():
    secret = rng.randbytes(32)
    content = [rng.getrandbits(20), b"id", b"v4", b"secp256k1", oracle.compress(oracle.pubkey(secret))]
    signature, _ = oracle.sign(secret, oracle.keccak256(oracle.rlp(content)))
    return [signature] + content


def generated():
    rows = []
    expiration_choices = [0, 1, 127, 128, 1136239445, 2**32, 2**64 - 1]
    for case in range(36):
        secret = rng.randbytes(32)
        expiration = rng.choice(expiration_choices)
        kind = case % 6 + 1
        if kind == PING:
            fields = [4, random_endpoint(), random_endpoint(), expiration]
            if case % 12 < 6:
                fields.append(rng.choice([0, 1, 2**40]))
        elif kind == PONG:
            fields = [random_endpoint(), rng.randbytes(32), expiration]
            if case % 12 < 6:
                fields.append(rng.choice([0, 1, 2**40]))
        elif kind == FIND_NODE:
            fields = [oracle.pubkey(rng.randbytes(32)), expiration]
        elif kind == NEIGHBORS:
            count = [0, 1, 12, 3, 7, 2][case // 6]
            fields = [[[ip, udp, tcp, key] for ip, udp, tcp, key in (random_node() for _ in range(count))], expiration]
            if count == 12:
                fields[0] = [[rng.randbytes(4), 30303, 30303, node[3]] for node in fields[0]]
        elif kind == ENR_REQUEST:
            fields = [expiration]
        else:
            fields = [rng.randbytes(32), random_record()]
        packet = seal(secret, kind, oracle.rlp(fields))
        assert len(packet) <= 1280
        decoded = oracle.rlp_decode(oracle.rlp(fields))
        rows.append((secret, oracle.pubkey(secret), describe(kind, decoded), packet))
    return rows


def rejected():
    secret = rng.randbytes(32)
    endpoint = [bytes([10, 0, 0, 1]), 30303, 30303]
    good = seal(secret, PING, oracle.rlp([4, endpoint, endpoint, 1136239445]))
    cases = [("Accepted", good)]
    cases.append(("TooShort", good[:98]))
    cases.append(("TooShort", b""))
    small = seal(secret, PING, oracle.rlp([4, endpoint, endpoint, 1]))
    cases.append(("TooLarge", seal(secret, PING, oracle.rlp([4, endpoint, endpoint, 1]), junk=bytes(1281 - len(small)))))
    assert len(cases[-1][1]) == 1281
    cases.append(("Accepted", seal(secret, PING, oracle.rlp([4, endpoint, endpoint, 1]), junk=bytes(1280 - len(small)))))
    assert len(cases[-1][1]) == 1280
    flipped = bytearray(good)
    flipped[0] ^= 0x80
    cases.append(("HashMismatch", bytes(flipped)))
    flipped = bytearray(good)
    flipped[-1] ^= 1
    cases.append(("HashMismatch", bytes(flipped)))

    def with_signature(signature_bytes):
        signed = signature_bytes + good[97:]
        return oracle.keccak256(signed) + signed

    cases.append(("InvalidSignature", with_signature(bytes(32) + good[64:97])))
    cases.append(("InvalidSignature", with_signature(good[32:64] + bytes(32) + good[96:97])))
    cases.append(("InvalidSignature", with_signature(good[32:96] + b"\x04")))
    cases.append(("InvalidSignature", with_signature(good[32:96] + b"\x1b")))
    cases.append(("InvalidSignature", with_signature(oracle.N.to_bytes(32, "big") + good[64:97])))
    cases.append(("UnknownType", seal(secret, 0, oracle.rlp([1]))))
    cases.append(("UnknownType", seal(secret, 7, oracle.rlp([1]))))
    cases.append(("MissingField", seal(secret, PING, oracle.rlp([4, endpoint, endpoint]))))
    cases.append(("MissingField", seal(secret, PING, oracle.rlp([4, endpoint[:2], endpoint, 1]))))
    cases.append(("MissingField", seal(secret, PONG, oracle.rlp([endpoint, bytes(32)]))))
    cases.append(("MissingField", seal(secret, FIND_NODE, oracle.rlp([bytes(64)]))))
    cases.append(("MissingField", seal(secret, NEIGHBORS, oracle.rlp([[]]))))
    cases.append(("MissingField", seal(secret, NEIGHBORS, oracle.rlp([[endpoint], 1]))))
    cases.append(("MissingField", seal(secret, ENR_REQUEST, oracle.rlp([]))))
    cases.append(("MissingField", seal(secret, ENR_RESPONSE, oracle.rlp([bytes(32)]))))
    cases.append(("InvalidAddress", seal(secret, PING, oracle.rlp([4, [bytes(5), 1, 1], endpoint, 1]))))
    cases.append(("InvalidAddress", seal(secret, PONG, oracle.rlp([[b"", 1, 1], bytes(32), 1]))))
    cases.append(("InvalidPort", seal(secret, PING, oracle.rlp([4, [bytes(4), 65536, 1], endpoint, 1]))))
    cases.append(("InvalidPort", seal(secret, PING, oracle.rlp([4, endpoint, [bytes(4), 1, 65536], 1]))))
    cases.append(("InvalidKey", seal(secret, FIND_NODE, oracle.rlp([bytes(63), 1]))))
    cases.append(("InvalidKey", seal(secret, FIND_NODE, oracle.rlp([bytes(65), 1]))))
    cases.append(("InvalidKey", seal(secret, NEIGHBORS, oracle.rlp([[endpoint + [bytes(32)]], 1]))))
    cases.append(("Rlp", seal(secret, PING, oracle.rlp(b"not a list"))))
    cases.append(("Rlp", seal(secret, PING, oracle.rlp([4, endpoint, endpoint, b"\x00\x01"]))))
    cases.append(("Rlp", seal(secret, PING, oracle.rlp([4, endpoint, endpoint, bytes(9)]))))
    cases.append(("Rlp", seal(secret, PING, oracle.rlp([4, b"flat", endpoint, 1]))))
    cases.append(("Rlp", seal(secret, PONG, oracle.rlp([endpoint, bytes(31), 1]))))
    cases.append(("Rlp", seal(secret, PING, oracle.rlp([4, endpoint, endpoint, 1])[:-1])))
    cases.append(("Rlp", seal(secret, NEIGHBORS, oracle.rlp([b"flat", 1]))))
    cases.append(("Rlp", seal(secret, ENR_RESPONSE, oracle.rlp([bytes(32), b"flat"]))))
    return oracle.pubkey(secret), cases


def distance(left, right):
    return (int.from_bytes(left, "big") ^ int.from_bytes(right, "big")).bit_length()


def table_model():
    local_key = oracle.pubkey(rng.randbytes(32))
    local_id = oracle.keccak256(local_key)
    keys = [oracle.pubkey(rng.randbytes(32)) for _ in range(90)]
    buckets = {}
    placement = []
    for key in keys:
        bucket = distance(local_id, oracle.keccak256(key)) - 1
        members = buckets.setdefault(bucket, [])
        accepted = len(members) < 16
        if accepted:
            members.append(key)
        placement.append((bucket, accepted))
    assert any(not accepted for _, accepted in placement)
    stored = [key for members in buckets.values() for key in members]
    queries = []
    targets = [oracle.keccak256(rng.randbytes(32)) for _ in range(6)] + [local_id, oracle.keccak256(stored[3])]
    for target in targets:
        for limit in (1, 16, 200):
            ordered = sorted(
                stored, key=lambda key: int.from_bytes(oracle.keccak256(key), "big") ^ int.from_bytes(target, "big")
            )
            queries.append((target, limit, [keys.index(key) for key in ordered[:limit]]))
    return local_key, keys, placement, queries


def main():
    out = []
    node_key = bytes.fromhex(eip8_packets.NODE_KEY)
    out.append(oracle.rust_hex("EIP8_SENDER", oracle.pubkey(node_key)))
    rows = []
    for name in eip8_packets.PACKETS:
        packet = bytes.fromhex(eip8_packets.PACKETS[name])
        sender, kind, fields = open_packet(packet)
        assert sender == oracle.pubkey(node_key)
        rows.append('    ("%s", "%s", "%s"),\n' % (name, describe(kind, fields), packet.hex()))
    out.append("pub const EIP8_PACKETS: &[(&str, &str, &str)] = &[\n%s];\n" % "".join(rows))

    rows = "".join(
        '    ("%s", "%s", "%s", "%s"),\n' % (secret.hex(), sender.hex(), text, packet.hex())
        for secret, sender, text, packet in generated()
    )
    out.append("pub const GENERATED: &[(&str, &str, &str, &str)] = &[\n%s];\n" % rows)

    sender, cases = rejected()
    out.append(oracle.rust_hex("REJECTED_SENDER", sender))
    rows = "".join('    ("%s", "%s"),\n' % (name, packet.hex()) for name, packet in cases)
    out.append("pub const REJECTED: &[(&str, &str)] = &[\n%s];\n" % rows)

    rows = []
    for _ in range(24):
        left = rng.randbytes(32)
        prefix = rng.choice([0, 1, 7, 8, 9, 63, 64, 65, 128, 254, 255, 256])
        mask = (1 << (256 - prefix)) - 1
        right_value = (int.from_bytes(left, "big") & ~mask) | (rng.getrandbits(256) & mask)
        right = (right_value % (1 << 256)).to_bytes(32, "big")
        rows.append('    ("%s", "%s", %d),\n' % (left.hex(), right.hex(), distance(left, right)))
    out.append("pub const DISTANCES: &[(&str, &str, usize)] = &[\n%s];\n" % "".join(rows))

    local_key, keys, placement, queries = table_model()
    out.append(oracle.rust_hex("TABLE_LOCAL_KEY", local_key))
    out.append(oracle.rust_hex_list("TABLE_KEYS", keys))
    rows = "".join("    (%d, %s),\n" % (bucket, "true" if accepted else "false") for bucket, accepted in placement)
    out.append("pub const TABLE_PLACEMENT: &[(usize, bool)] = &[\n%s];\n" % rows)
    rows = "".join(
        '    ("%s", %d, &[%s]),\n' % (target.hex(), limit, ", ".join(str(i) for i in order))
        for target, limit, order in queries
    )
    out.append("pub const TABLE_CLOSEST: &[(&str, usize, &[usize])] = &[\n%s];\n" % rows)

    with open(os.path.join(os.path.dirname(HERE), "src", "vectors.rs"), "w") as handle:
        handle.write("".join(out))


main()
