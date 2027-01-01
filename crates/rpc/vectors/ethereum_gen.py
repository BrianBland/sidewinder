import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "tests", "ethereum_vectors.rs")
SOURCE = "ethereum/execution-apis tests/ (chain.rlp and the .io files), ethereum/execution-specs blockchain_tests release tests-v21.0.3"
LIST_FILES = [
    "for_amsterdam/amsterdam/eip7928_block_level_access_lists/block_access_lists_eip4895/bal_withdrawal_largest_amount.json",
    "for_amsterdam/amsterdam/eip7928_block_level_access_lists/block_access_lists/bal_code_changes.json",
    "for_amsterdam/amsterdam/eip7928_block_level_access_lists/block_access_lists/bal_nonce_changes.json",
]


def wanted(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f"set {name}")
    return value


def read_item(data, at):
    first = data[at]
    if first < 0x80:
        return at, at + 1, at + 1
    if first < 0xB8:
        return at + 1, at + 1 + first - 0x80, at + 1 + first - 0x80
    if first < 0xC0:
        wide = first - 0xB7
        size = int.from_bytes(data[at + 1:at + 1 + wide], "big")
        return at + 1 + wide, at + 1 + wide + size, at + 1 + wide + size
    if first < 0xF8:
        return at + 1, at + 1 + first - 0xC0, at + 1 + first - 0xC0
    wide = first - 0xF7
    size = int.from_bytes(data[at + 1:at + 1 + wide], "big")
    return at + 1 + wide, at + 1 + wide + size, at + 1 + wide + size


def children(data, at):
    start, end, _ = read_item(data, at)
    found = []
    while start < end:
        body, stop, following = read_item(data, start)
        found.append((start, body, stop))
        start = following
    return found


def blocks_of(data):
    at, found = 0, []
    while at < len(data):
        end = read_item(data, at)[2]
        found.append(data[at:end])
        at = end
    return found


def number_of(block):
    header = children(block, 0)[0][0]
    _, body, stop = children(block, header)[8]
    return int.from_bytes(block[body:stop], "big")


def transactions_of(block):
    listed = children(block, 0)[1][0]
    return [block[start:stop] if block[start] >= 0xC0 else block[body:stop] for start, body, stop in children(block, listed)]


def exchanges(folder, name):
    for path in sorted(glob.glob(os.path.join(folder, name, "*.io"))):
        request = None
        for line in open(path):
            if line.startswith(">> "):
                request = json.loads(line[3:])
            elif line.startswith("<< "):
                yield request["params"], json.loads(line[3:]).get("result")


def after_byzantium(receipt):
    if "root" not in receipt:
        return receipt
    assert receipt["transactionHash"] and "status" not in receipt
    return {name: value for name, value in receipt.items() if name != "root"} | {"status": "0x1"}


def compact(value):
    return json.dumps(value, separators=(",", ":"))


def literal(text):
    assert '"#' not in text
    return f'b"{text}"' if '"' not in text else f'br#"{text}"#'


def word(text, size=32):
    return "0x" + text[2:].rjust(size * 2, "0")


def number(text):
    return hex(int(text, 16))


def as_rpc(entries):
    found = []
    for entry in entries:
        found.append({
            "address": entry["address"],
            "storageChanges": [
                {"key": word(slot["slot"]), "changes": [{"index": number(change["blockAccessIndex"]), "value": word(change["postValue"])} for change in slot["slotChanges"]]}
                for slot in entry["storageChanges"]
            ],
            "storageReads": [word(slot) for slot in entry["storageReads"]],
            "balanceChanges": [{"index": number(change["blockAccessIndex"]), "value": number(change["postBalance"])} for change in entry["balanceChanges"]],
            "nonceChanges": [{"index": number(change["blockAccessIndex"]), "value": number(change["postNonce"])} for change in entry["nonceChanges"]],
            "codeChanges": [{"index": number(change["blockAccessIndex"]), "code": change["newCode"]} for change in entry["codeChanges"]],
        })
    return found


def put(value, size):
    if len(value) == 1 and value[0] < 0x80 and size == 0x80:
        return value
    if len(value) < 56:
        return bytes([size + len(value)]) + value
    length = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
    return bytes([size + 55 + len(length)]) + length + value


def text(value):
    return put(value, 0x80)


def listed(items):
    return put(b"".join(items), 0xC0)


def scalar(value):
    number = int(value, 16)
    return text(number.to_bytes((number.bit_length() + 7) // 8, "big"))


def raw(value):
    return text(bytes.fromhex(value[2:]))


def as_rlp(entries):
    return listed([
        listed([
            raw(entry["address"]),
            listed([listed([scalar(slot["slot"]), listed([listed([scalar(change["blockAccessIndex"]), scalar(change["postValue"])]) for change in slot["slotChanges"]])]) for slot in entry["storageChanges"]]),
            listed([scalar(slot) for slot in entry["storageReads"]]),
            listed([listed([scalar(change["blockAccessIndex"]), scalar(change["postBalance"])]) for change in entry["balanceChanges"]]),
            listed([listed([scalar(change["blockAccessIndex"]), scalar(change["postNonce"])]) for change in entry["nonceChanges"]]),
            listed([listed([scalar(change["blockAccessIndex"]), raw(change["newCode"])]) for change in entry["codeChanges"]]),
        ])
        for entry in entries
    ])


def access_lists(folder):
    for name in LIST_FILES:
        cases = json.load(open(os.path.join(folder, name)))
        case = cases[sorted(cases)[0]]
        block = next(block for block in case["blocks"] if block.get("blockAccessList"))
        yield as_rlp(block["blockAccessList"]).hex(), compact(as_rpc(block["blockAccessList"]))


def main():
    folder = wanted("SW_EXECUTION_APIS")
    chain = {number_of(block): block for block in blocks_of(open(os.path.join(folder, "chain.rlp"), "rb").read())}
    out = ["pub const SOURCE: &[u8] = " + literal(SOURCE) + ";\n\n"]
    blocks, seen = [], set()
    for method in ["eth_getBlockByNumber", "eth_getBlockByHash"]:
        for params, result in exchanges(folder, method):
            if result is None or result["number"] == "0x0" or (result["number"], params[1]) in seen:
                continue
            seen.add((result["number"], params[1]))
            blocks.append((chain[int(result["number"], 16)].hex(), params[1], compact(result)))
    headers, seen = [], set()
    for params, result in exchanges(folder, "eth_getHeaderByNumber"):
        if result is not None and result["number"] != "0x0" and result["number"] not in seen:
            seen.add(result["number"])
            headers.append((chain[int(result["number"], 16)].hex(), compact(result)))
    transactions, seen = [], set()
    for _, result in exchanges(folder, "eth_getTransactionByHash"):
        if result is not None and result["hash"] not in seen:
            seen.add(result["hash"])
            transactions.append((chain[int(result["blockNumber"], 16)].hex(), compact(result)))
    receipts, seen = [], set()
    for _, result in exchanges(folder, "eth_getTransactionReceipt"):
        if result is not None and result["transactionHash"] not in seen:
            seen.add(result["transactionHash"])
            receipts.append((chain[int(result["blockNumber"], 16)].hex(), compact(after_byzantium(result))))
    assert len(blocks) >= 7 and len(headers) >= 6 and len(transactions) >= 6 and len(receipts) >= 6
    out.append("pub const BLOCKS: &[(&[u8], bool, &[u8])] = &[\n")
    for block, full, expected in blocks:
        out.append(f"    ({literal(block)}, {str(full).lower()}, {literal(expected)}),\n")
    out.append("];\n")
    for name, rows in [("HEADERS", headers), ("TRANSACTIONS", transactions), ("RECEIPTS", receipts), ("ACCESS_LISTS", list(access_lists(wanted("EEST_BLOCKS"))))]:
        out.append(f"\npub const {name}: &[(&[u8], &[u8])] = &[\n")
        for block, expected in rows:
            assert len(block) < 65536 and len(expected) < 65536
            out.append(f"    ({literal(block)}, {literal(expected)}),\n")
        out.append("];\n")
    open(OUTPUT, "w").write("".join(out))
    print(len(blocks), len(headers), len(transactions), len(receipts))


main()
