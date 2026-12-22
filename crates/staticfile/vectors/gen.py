import ctypes
import ctypes.util
import json
import os
import random
import struct
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
STATIC = os.path.expanduser(os.environ.get("SW_RETH_DATA") or sys.exit("set SW_RETH_DATA to the data directory of a synced Base reth node")) + "/static_files"
RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
BLOCKS_PER_FILE = 500000

KINDS = ["headers", "transactions", "receipts", "transaction-senders"]

FULL = [
    (1, 2, 0),
    (5000000, 2, 53473122),
    (65000000, 1, 8216201347),
    (71990001, 1, 8427116368),
]
PARTIAL = [
    (40000000, 5068435184, 1),
    (50000000, 7197078377, 8),
]


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, body, {"Content-Type": "application/json"})
    reply = json.load(urllib.request.urlopen(request))
    if "error" in reply:
        raise Exception(reply["error"])
    return reply["result"]


def segment_path(kind, block):
    start = block // BLOCKS_PER_FILE * BLOCKS_PER_FILE
    return os.path.join(STATIC, "static_file_%s_%d_%d" % (kind, start, start + BLOCKS_PER_FILE - 1))


def read_config(path):
    raw = open(path + ".conf", "rb").read()
    at = 0
    version, expected_start, expected_end = struct.unpack_from("<QQQ", raw, at)
    at += 24
    spans = []
    for _ in range(2):
        if raw[at]:
            spans.append(struct.unpack_from("<QQ", raw, at + 1))
            at += 17
        else:
            spans.append(None)
            at += 1
    (kind,) = struct.unpack_from("<I", raw, at)
    at += 4
    columns, rows = struct.unpack_from("<QQ", raw, at)
    at += 16
    compression = None
    if raw[at]:
        (compression,) = struct.unpack_from("<I", raw, at + 1)
        at += 5
    else:
        at += 1
    (max_row_size,) = struct.unpack_from("<Q", raw, at)
    assert at + 8 == len(raw) and version == 1
    return {
        "expected": (expected_start, expected_end), "blocks": spans[0], "transactions": spans[1], "kind": kind,
        "columns": columns, "rows": rows, "compression": compression, "max_row_size": max_row_size,
    }


def write_config(config):
    out = struct.pack("<QQQ", 1, *config["expected"])
    for span in (config["blocks"], config["transactions"]):
        out += b"\x00" if span is None else b"\x01" + struct.pack("<QQ", *span)
    out += struct.pack("<IQQ", config["kind"], config["columns"], config["rows"])
    out += b"\x00" if config["compression"] is None else b"\x01" + struct.pack("<I", config["compression"])
    return out + struct.pack("<Q", config["max_row_size"])


def read_values(path, first_value, count):
    with open(path + ".off", "rb") as handle:
        width = handle.read(1)[0]
        assert width == 8
        handle.seek(1 + first_value * 8)
        offsets = struct.unpack("<%dQ" % (count + 1), handle.read(8 * (count + 1)))
    with open(path, "rb") as handle:
        handle.seek(offsets[0])
        data = handle.read(offsets[-1] - offsets[0])
    return [data[offsets[i] - offsets[0]:offsets[i + 1] - offsets[0]] for i in range(count)]


def cut(kind, block, first_row_key, row_count, blocks, transactions):
    path = segment_path(kind, block)
    config = read_config(path)
    assert config["kind"] == KINDS.index(kind)
    base = config["blocks"][0] if kind == "headers" else config["transactions"][0]
    columns = config["columns"]
    values = read_values(path, (first_row_key - base) * columns, row_count * columns)
    offsets = [0]
    for value in values:
        offsets.append(offsets[-1] + len(value))
    small = dict(config)
    small["blocks"] = blocks
    small["transactions"] = transactions
    small["rows"] = row_count
    packed_offsets = b"\x08" + struct.pack("<%dQ" % len(offsets), *offsets)
    return write_config(small), packed_offsets, b"".join(values), values


def body_indices_value(first, count):
    first_bytes = first.to_bytes(8, "big").lstrip(b"\x00")
    count_bytes = count.to_bytes(8, "big").lstrip(b"\x00")
    return bytes([len(first_bytes) | len(count_bytes) << 4]) + first_bytes + count_bytes


def strip(value):
    return value[2:]


def lz4_cases():
    library = ctypes.CDLL(ctypes.util.find_library("lz4"))
    library.LZ4_compress_default.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
    library.LZ4_compress_HC.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
    library.LZ4_decompress_safe.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
    rng = random.Random(4)
    words = [b"header", b"bloom", b"\x00" * 9, b"\xff" * 5, b"state", b"root", b"deposit", b"\x42\x00\x00\x15"]
    inputs = [
        ("empty", b""),
        ("one", b"\x7e"),
        ("short", b"sidewinder"),
        ("zeros", bytes(700)),
        ("words", b"".join(rng.choice(words) for _ in range(300))),
        ("noise", rng.randbytes(400)),
        ("long_literals_then_run", rng.randbytes(300) + b"ab" * 400),
        ("long_match", rng.randbytes(40) + bytes(600) + rng.randbytes(40) + bytes(600)),
        ("far_match", rng.randbytes(600) * 2),
    ]
    out = []
    for name, plain in inputs:
        for label in ("fast", "high"):
            buffer = ctypes.create_string_buffer(len(plain) * 2 + 64)
            if label == "fast":
                size = library.LZ4_compress_default(plain, buffer, len(plain), len(buffer))
            else:
                size = library.LZ4_compress_HC(plain, buffer, len(plain), len(buffer), 12)
            assert size > 0
            block = buffer.raw[:size]
            back = ctypes.create_string_buffer(len(plain) + 1)
            assert library.LZ4_decompress_safe(block, back, len(block), len(plain) + 1) == len(plain)
            assert back.raw[:len(plain)] == plain
            out.append((name + "_" + label, block, plain))
    return out


def main():
    segments = []
    headers = []
    bodies = []
    transactions = []
    receipts = []
    plans = [(first, count, first_tx, None) for first, count, first_tx in FULL]
    plans += [(block, 1, first_tx, count) for block, first_tx, count in PARTIAL]
    for first_block, block_count, first_tx, partial in plans:
        fetched = [rpc("eth_getBlockByNumber", [hex(first_block + i), True]) for i in range(block_count)]
        fetched_receipts = [rpc("eth_getBlockReceipts", [hex(first_block + i)]) for i in range(block_count)]
        expected = (first_block // BLOCKS_PER_FILE * BLOCKS_PER_FILE, first_block // BLOCKS_PER_FILE * BLOCKS_PER_FILE + BLOCKS_PER_FILE - 1)
        assert segment_path("headers", first_block) == segment_path("headers", first_block + block_count - 1)
        block_span = (first_block, first_block + block_count - 1)
        if partial is None:
            config, offsets, data, _ = cut("headers", first_block, first_block, block_count, block_span, None)
            assert read_config(segment_path("headers", first_block))["expected"] == expected
            segments.append((config, offsets, data))
        tx_number = first_tx
        selected = []
        for index, block in enumerate(fetched):
            number = first_block + index
            if partial is None:
                count = len(block["transactions"])
                headers.append(block)
                bodies.append((number, tx_number, count, body_indices_value(tx_number, count)))
                chosen = list(range(count))
            else:
                senders = read_values(segment_path("transaction-senders", number), tx_number - read_config(
                    segment_path("transaction-senders", number))["transactions"][0], partial)
                froms = [bytes.fromhex(strip(tx["from"])) for tx in block["transactions"]]
                offset = next(i for i in range(len(froms)) if froms[i:i + partial] == senders
                              and int(fetched_receipts[index][i]["transactionIndex"], 16) == i)
                assert sum(1 for i in range(len(froms)) if froms[i:i + partial] == senders) == 1
                chosen = list(range(offset, offset + partial))
            for position in chosen:
                selected.append((number, tx_number, block["transactions"][position], fetched_receipts[index][position]))
                tx_number += 1
        row_count = tx_number - first_tx
        if row_count == 0:
            continue
        span = (first_tx, tx_number - 1)
        cuts = {}
        for kind in KINDS[1:]:
            config, offsets, data, values = cut(kind, first_block, first_tx, row_count, block_span, span)
            segments.append((config, offsets, data))
            cuts[kind] = values
        for row, (number, tx_index, tx, receipt) in enumerate(selected):
            assert cuts["transaction-senders"][row] == bytes.fromhex(strip(tx["from"])), (number, tx_index)
            assert receipt["transactionHash"] == tx["hash"]
            raw = rpc("eth_getRawTransactionByHash", [tx["hash"]])
            assert raw is not None
            transactions.append((number, tx_index, strip(raw), strip(tx["hash"]), strip(tx["from"])))
            logs = "".join(
                "%s:%s:%s;" % (strip(log["address"]), "".join(strip(topic) for topic in log["topics"]), strip(log["data"]))
                for log in receipt["logs"])
            nonce = receipt.get("depositNonce")
            version = receipt.get("depositReceiptVersion")
            receipts.append((
                number, tx_index, int(receipt["type"], 16), int(receipt["status"], 16), int(receipt["cumulativeGasUsed"], 16),
                nonce is not None, int(nonce, 16) if nonce is not None else 0,
                version is not None, int(version, 16) if version is not None else 0, logs))

    lines = []
    lines.append("pub const SEGMENTS: &[(&str, &str, &str)] = &[")
    for config, offsets, data in segments:
        lines.append('    ("%s", "%s", "%s"),' % (config.hex(), offsets.hex(), data.hex()))
    lines.append("];")
    lines.append("")
    lines.append("pub const HEADERS: &[(u64, &str, &str, &str, &str, &str, u64, u64, u64, &str)] = &[")
    for block in headers:
        lines.append('    (%d, "%s", "%s", "%s", "%s", "%s", %d, %d, %d, "%s"),' % (
            int(block["number"], 16), strip(block["hash"]), strip(block["parentHash"]), strip(block["stateRoot"]),
            strip(block["transactionsRoot"]), strip(block["receiptsRoot"]), int(block["gasUsed"], 16),
            int(block["gasLimit"], 16), int(block["timestamp"], 16), strip(block["extraData"])))
    lines.append("];")
    lines.append("")
    lines.append("pub const BODIES: &[(u64, u64, u64, &str)] = &[")
    for number, first, count, value in bodies:
        lines.append('    (%d, %d, %d, "%s"),' % (number, first, count, value.hex()))
    lines.append("];")
    lines.append("")
    lines.append("pub const TRANSACTIONS: &[(u64, u64, &str, &str, &str)] = &[")
    for number, tx_index, raw, tx_hash, sender in transactions:
        lines.append('    (%d, %d, "%s", "%s", "%s"),' % (number, tx_index, raw, tx_hash, sender))
    lines.append("];")
    lines.append("")
    lines.append("pub const RECEIPTS: &[(u64, u64, u8, bool, u64, bool, u64, bool, u64, &str)] = &[")
    for number, tx_index, kind, status, gas, has_nonce, nonce, has_version, version, logs in receipts:
        lines.append('    (%d, %d, %d, %s, %d, %s, %d, %s, %d, "%s"),' % (
            number, tx_index, kind, "true" if status else "false", gas, "true" if has_nonce else "false", nonce,
            "true" if has_version else "false", version, logs))
    lines.append("];")
    lines.append("")
    lines.append("pub const LZ4: &[(&str, &str, &str)] = &[")
    for name, block, plain in lz4_cases():
        lines.append('    ("%s", "%s", "%s"),' % (name, block.hex(), plain.hex()))
    lines.append("];")
    open(OUT, "w").write("\n".join(lines) + "\n")
    kinds = {}
    for entry in receipts:
        kinds[entry[2]] = kinds.get(entry[2], 0) + 1
    print("segments", len(segments), "headers", len(headers), "transactions", len(transactions), "types", kinds,
          "bytes", os.path.getsize(OUT))


if __name__ == "__main__":
    main()
