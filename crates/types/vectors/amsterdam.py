import json
import os
import sys

NAMES = [
    "for_amsterdam/amsterdam/eip7928_block_level_access_lists/block_access_lists/bal_multiple_storage_writes_same_slot.json",
    "for_amsterdam/amsterdam/eip7843_slotnum/slotnum/slotnum_value.json",
]


def unhex(text):
    return bytes.fromhex(text[2:])


def item_end(raw, at):
    first = raw[at]
    if first < 0x80:
        return at + 1
    if first < 0xB8:
        return at + 1 + first - 0x80
    if first < 0xC0:
        width = first - 0xB7
        return at + 1 + width + int.from_bytes(raw[at + 1:at + 1 + width], "big")
    if first < 0xF8:
        return at + 1 + first - 0xC0
    width = first - 0xF7
    return at + 1 + width + int.from_bytes(raw[at + 1:at + 1 + width], "big")


def header_of(raw):
    first = raw[0]
    at = 1 if first < 0xF8 else 1 + first - 0xF7
    return raw[at:item_end(raw, at)]


def literal(raw):
    return 'b"' + "".join("\\x%02x" % byte for byte in raw) + '"'


def main():
    root = os.environ.get("EEST_BLOCKS")
    if root is None:
        sys.exit("set EEST_BLOCKS to the blockchain_tests directory of an execution-specs release that has Amsterdam")
    print("pub const AMSTERDAM_HEADERS: &[(&[u8], [u8; 32], [u8; 32], u64)] = &[")
    for path in NAMES:
        tests = json.load(open(os.path.join(root, path)))
        block = tests[sorted(tests)[-1]]["blocks"][0]
        header = block["blockHeader"]
        hashes = ["[" + ", ".join("0x%02x" % byte for byte in unhex(header[name])) + "]" for name in ("hash", "blockAccessListHash")]
        print("    (%s, %s, %s, %d)," % (literal(header_of(unhex(block["rlp"]))), hashes[0], hashes[1], int(header["slotNumber"], 16)))
    print("];")


main()
