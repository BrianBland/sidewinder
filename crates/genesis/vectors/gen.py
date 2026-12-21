import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")
RETH = os.environ.get("BASE_RETH_NODE", "base-reth-node")
CAST = os.path.expanduser("~/.foundry/bin/cast")
MASK = (1 << 64) - 1
SOURCE = (
    "genesis hashes from `base-reth-node init --chain <case>.json` (base/base main, the image the Base oracle node runs), "
    "state roots from the trie below; case base_bench is the chain.json base/base-bench writes for its devnet runs"
)

def rotate(value, amount):
    amount %= 64
    return ((value << amount) | (value >> (64 - amount))) & MASK


def round_constants():
    constants = []
    register = 1
    for _ in range(24):
        constant = 0
        for j in range(7):
            if register & 1:
                constant ^= 1 << ((1 << j) - 1)
            register = (register << 1) ^ (0x171 if register & 0x80 else 0)
        constants.append(constant)
    return constants


ROUND_CONSTANTS = round_constants()


def permute(lanes):
    grid = [[lanes[x + 5 * y] for y in range(5)] for x in range(5)]
    for constant in ROUND_CONSTANTS:
        parity = [grid[x][0] ^ grid[x][1] ^ grid[x][2] ^ grid[x][3] ^ grid[x][4] for x in range(5)]
        for x in range(5):
            mix = parity[(x - 1) % 5] ^ rotate(parity[(x + 1) % 5], 1)
            for y in range(5):
                grid[x][y] ^= mix
        x, y = 1, 0
        carried = grid[x][y]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            carried, grid[x][y] = grid[x][y], rotate(carried, (t + 1) * (t + 2) // 2)
        for y in range(5):
            row = [grid[x][y] for x in range(5)]
            for x in range(5):
                grid[x][y] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5] & MASK)
        grid[0][0] ^= constant
    return [grid[i % 5][i // 5] for i in range(25)]


def keccak256(data):
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % 136 != 0:
        padded.append(0)
    padded[-1] |= 0x80
    lanes = [0] * 25
    for start in range(0, len(padded), 136):
        for i in range(17):
            lanes[i] ^= int.from_bytes(padded[start + 8 * i : start + 8 * i + 8], "little")
        lanes = permute(lanes)
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])


def check_keccak_against_cast():
    for sample in [b"", b"\x80", bytes(range(200)), bytes(135), bytes(136), bytes(137)]:
        result = subprocess.run(
            [CAST, "keccak", "0x" + sample.hex()], check=True, capture_output=True, text=True
        )
        if bytes.fromhex(result.stdout.strip()[2:]) != keccak256(sample):
            raise SystemExit("python keccak disagrees with cast keccak")


def rlp_length(base, length):
    if length < 56:
        return bytes([base + length])
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size


def rlp(item):
    if isinstance(item, list):
        payload = b"".join(rlp(x) for x in item)
        return rlp_length(0xC0, len(payload)) + payload
    if isinstance(item, int):
        item = item.to_bytes((item.bit_length() + 7) // 8, "big")
    if len(item) == 1 and item[0] < 0x80:
        return bytes(item)
    return rlp_length(0x80, len(item)) + bytes(item)


def unhex(text):
    body = text[2:]
    if len(body) % 2:
        body = "0" + body
    return bytes.fromhex(body)


def quantity(text):
    return int(text, 16)


def nibbles_of(key):
    out = []
    for byte in key:
        out.append(byte >> 4)
        out.append(byte & 15)
    return out


def hex_prefix(path, leaf):
    flag = 2 if leaf else 0
    if len(path) % 2:
        out = [((flag | 1) << 4) | path[0]]
        rest = path[1:]
    else:
        out = [flag << 4]
        rest = path
    for i in range(0, len(rest), 2):
        out.append((rest[i] << 4) | rest[i + 1])
    return bytes(out)


def node_reference(encoded):
    if len(encoded) < 32:
        return encoded
    return rlp(keccak256(encoded))


def trie_node(entries, depth):
    if len(entries) == 1:
        path, value = entries[0]
        return rlp([hex_prefix(path[depth:], True), value])
    first = entries[0][0]
    last = entries[-1][0]
    shared = 0
    while depth + shared < len(first) and depth + shared < len(last) and first[depth + shared] == last[depth + shared]:
        shared += 1
    if shared > 0:
        child = trie_node(entries, depth + shared)
        payload = rlp(hex_prefix(first[depth : depth + shared], False)) + node_reference(child)
        return rlp_length(0xC0, len(payload)) + payload
    payload = b""
    branch_value = b""
    rest = entries
    if len(first) == depth:
        branch_value = entries[0][1]
        rest = entries[1:]
    for nibble in range(16):
        group = [e for e in rest if e[0][depth] == nibble]
        if group:
            payload += node_reference(trie_node(group, depth + 1))
        else:
            payload += b"\x80"
    payload += rlp(branch_value)
    return rlp_length(0xC0, len(payload)) + payload


def trie_root(pairs):
    if not pairs:
        return keccak256(b"\x80")
    entries = sorted((nibbles_of(key), value) for key, value in pairs)
    return keccak256(trie_node(entries, 0))


def ordered_trie_root(items):
    return trie_root([(rlp(index), item) for index, item in enumerate(items)])



L1_FORKS = {
    "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0, "eip158Block": 0, "byzantiumBlock": 0,
    "constantinopleBlock": 0, "petersburgBlock": 0, "istanbulBlock": 0, "muirGlacierBlock": 0, "berlinBlock": 0,
    "londonBlock": 0, "arrowGlacierBlock": 0, "grayGlacierBlock": 0, "mergeNetsplitBlock": 0,
    "terminalTotalDifficulty": 1, "bedrockBlock": 0,
}

BASE_BENCH = (
    '{"config":{"chainId":13371337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,"eip158Block":0,'
    '"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,"istanbulBlock":0,"muirGlacierBlock":0,'
    '"berlinBlock":0,"londonBlock":0,"arrowGlacierBlock":0,"grayGlacierBlock":0,"mergeNetsplitBlock":0,'
    '"shanghaiTime":0,"cancunTime":0,"pragueTime":0,"bedrockBlock":0,"regolithTime":0,"canyonTime":0,'
    '"ecotoneTime":0,"fjordTime":0,"graniteTime":0,"holoceneTime":0,"isthmusTime":0,"jovianTime":0,'
    '"terminalTotalDifficulty":1,"depositContractAddress":"0x0000000000000000000000000000000000000000",'
    '"optimism":{"eip1559Elasticity":1,"eip1559Denominator":50,"eip1559DenominatorCanyon":50}},"nonce":"0x0",'
    '"timestamp":"0x682255c5","extraData":"0x0100000032000000010000000000000000","gasLimit":"0xfff",'
    '"difficulty":"0x1","mixHash":"0x0000000000000000000000000000000000000000000000000000000000000000",'
    '"coinbase":"0x4200000000000000000000000000000000000011","alloc":{"0000f90827f1c53a10cb7a02335b175320002935":'
    '{"code":"0x3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311'
    '604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500","balance":"0x0"}},"number":"0x0",'
    '"gasUsed":"0x1","parentHash":"0x0000000000000000000000000000000000000000000000000000000000000000",'
    '"baseFeePerGas":"0x1","excessBlobGas":null,"blobGasUsed":null}'
)


def config(chain_id, forks, extra):
    out = {"chainId": chain_id}
    out.update(L1_FORKS)
    out.update(forks)
    out.update(extra)
    return out


def rich():
    forks = {key: 0 for key in [
        "shanghaiTime", "cancunTime", "pragueTime", "regolithTime", "canyonTime", "deltaTime", "ecotoneTime",
        "fjordTime", "graniteTime", "holoceneTime", "isthmusTime", "jovianTime"]}
    return {
        "config": config(4242, forks, {"optimism": {"eip1559Elasticity": 6, "eip1559Denominator": 50, "eip1559DenominatorCanyon": 250}}),
        "nonce": "0x2a",
        "timestamp": "0x6900aa01",
        "extraData": "0x01000000fa00000006000000000000000a",
        "gasLimit": "0x1c9c380",
        "difficulty": "0x0",
        "mixHash": "0x" + "11" * 32,
        "coinbase": "0x4200000000000000000000000000000000000011",
        "number": "0x0",
        "gasUsed": "0x0",
        "parentHash": "0x" + "00" * 32,
        "baseFeePerGas": "0x3b9aca00",
        "alloc": {
            "0x00000000000000000000000000000000000000ff": {"balance": "1000000000000000000000"},
            "0x1111111111111111111111111111111111111111": {"balance": "0xde0b6b3a7640000", "nonce": "0x7"},
            "2222222222222222222222222222222222222222": {
                "balance": "0x0",
                "code": "0x6001600055",
                "storage": {
                    "0x00": "0x01",
                    "0x0000000000000000000000000000000000000000000000000000000000000001": "0x00000000000000000000000000000000000000000000000000000000000000ff",
                    "0x05": "0x00",
                    "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff": "0xdeadbeef",
                },
            },
            "0x4200000000000000000000000000000000000016": {
                "balance": "0x0",
                "code": "0x60006000f3",
                "storage": {"0x0000000000000000000000000000000000000000000000000000000000000003": "0x0100000000000000000000000000000000000000000000000000000000000000"},
            },
        },
    }


def ecotone_only():
    forks = {"shanghaiTime": 0, "cancunTime": 0, "regolithTime": 0, "canyonTime": 0, "ecotoneTime": 0}
    return {
        "config": config(5151, forks, {"optimism": {"eip1559Elasticity": 10, "eip1559Denominator": 50, "eip1559DenominatorCanyon": 250}}),
        "timestamp": "0x65000000",
        "extraData": "0x73696465",
        "gasLimit": "0x2faf080",
        "difficulty": "0x0",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "alloc": {
            "0x3333333333333333333333333333333333333333": {"balance": "0x56bc75e2d63100000"},
            "0x4200000000000000000000000000000000000016": {"balance": "0x0", "storage": {"0x01": "0x02"}},
        },
    }


def bedrock_only():
    return {
        "config": config(6161, {"regolithTime": 0}, {}),
        "timestamp": "0x64000000",
        "extraData": "0x",
        "gasLimit": "0x1312d00",
        "difficulty": "0x1",
        "alloc": {"0x4444444444444444444444444444444444444444": {"balance": "0x1", "nonce": "0x1"}},
    }


def word(text):
    digits = text[2:] if text.startswith("0x") else text
    return int(digits, 16) if text.startswith("0x") else int(digits)


def address_of(key):
    return bytes.fromhex(key[2:] if key.startswith("0x") else key)


def expected_root(genesis):
    accounts = []
    for key, account in genesis.get("alloc", {}).items():
        slots = []
        for slot, value in account.get("storage", {}).items():
            number = int(value, 16)
            if number:
                slots.append((keccak256(int(slot, 16).to_bytes(32, "big")), rlp(number.to_bytes(32, "big").lstrip(b"\x00"))))
        storage_root = trie_root(slots)
        code = bytes.fromhex(account.get("code", "0x")[2:])
        balance = word(account.get("balance", "0x0"))
        nonce = word(account.get("nonce", "0x0"))
        leaf = rlp([
            nonce.to_bytes((nonce.bit_length() + 7) // 8, "big"),
            balance.to_bytes((balance.bit_length() + 7) // 8, "big"),
            storage_root,
            keccak256(code),
        ])
        accounts.append((keccak256(address_of(key)), leaf))
    return trie_root(accounts)


def reth_hash(text):
    with tempfile.TemporaryDirectory() as scratch:
        path = os.path.join(scratch, "chain.json")
        with open(path, "w") as handle:
            handle.write(text)
        result = subprocess.run(
            [RETH, "init", "--chain", path, "--datadir", os.path.join(scratch, "data"), "--color", "never"],
            check=True, capture_output=True, text=True,
        )
    found = re.findall(r"Genesis block written hash=0x([0-9a-f]{64})", result.stdout + result.stderr)
    if len(found) != 1:
        raise SystemExit("no genesis hash in base-reth-node init output")
    return bytes.fromhex(found[0])


def array(data):
    return "[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def main():
    if os.path.exists(CAST):
        check_keccak_against_cast()
    cases = [
        ("base_bench", BASE_BENCH),
        ("rich_jovian", json.dumps(rich(), separators=(",", ":"))),
        ("ecotone_only", json.dumps(ecotone_only(), separators=(",", ":"))),
        ("bedrock_only", json.dumps(bedrock_only(), separators=(",", ":"))),
    ]
    lines = ["pub const SOURCE: &str = " + json.dumps(SOURCE) + ";", "", "pub const CASES: &[(&str, &str, [u8; 32], [u8; 32])] = &["]
    for name, text in cases:
        root = expected_root(json.loads(text))
        lines.append("    (")
        lines.append("        " + json.dumps(name) + ",")
        lines.append("        r#\"" + text + "\"#,")
        lines.append("        " + array(root) + ",")
        lines.append("        " + array(reth_hash(text)) + ",")
        lines.append("    ),")
    lines.append("];")
    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
