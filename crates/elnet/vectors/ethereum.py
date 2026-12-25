import json
import os
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "networks.rs")
NETWORKS = os.environ.get("SW_ETH_NETWORKS") or sys.exit(
    "set SW_ETH_NETWORKS to a directory holding net-mainnet, net-sepolia and net-hoodi (eth-clients network repositories)"
)
MASK = (1 << 64) - 1
SOURCE = "eth-clients/{mainnet,sepolia,hoodi} metadata/genesis.json and metadata/enodes.yaml; genesis hashes from the trie below"
EMPTY_ROOT_OF = b"\x80"
INITIAL_BASE_FEE = 1_000_000_000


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




def number(value):
    if isinstance(value, int):
        return value
    return int(value, 16) if value.startswith("0x") else int(value)


def blob(text):
    body = text[2:] if text.startswith("0x") else text
    if len(body) % 2:
        body = "0" + body
    return bytes.fromhex(body)


def state_root(alloc):
    pairs = []
    for address, entry in alloc.items():
        slots = []
        for slot, value in entry.get("storage", {}).items():
            word = int(value, 16)
            if word:
                slots.append((keccak256(blob(slot).rjust(32, b"\0")), rlp(word)))
        code = blob(entry.get("code", "0x"))
        account = [number(entry.get("nonce", 0)), number(entry.get("balance", 0)), trie_root(slots), keccak256(code)]
        pairs.append((keccak256(blob(address).rjust(20, b"\0")), rlp(account)))
    return trie_root(pairs)


def genesis_hash(genesis):
    config = genesis["config"]
    timestamp = number(genesis.get("timestamp", 0))
    header = [
        blob(genesis.get("parentHash", "0x" + "00" * 32)),
        keccak256(rlp([])),
        blob(genesis.get("coinbase", "0x" + "00" * 20)),
        state_root(genesis["alloc"]),
        keccak256(EMPTY_ROOT_OF),
        keccak256(EMPTY_ROOT_OF),
        bytes(256),
        number(genesis.get("difficulty", 0)),
        number(genesis.get("number", 0)),
        number(genesis["gasLimit"]),
        number(genesis.get("gasUsed", 0)),
        timestamp,
        blob(genesis.get("extraData", "0x")),
        blob(genesis.get("mixHash", genesis.get("mixhash", "0x" + "00" * 32))),
        blob(genesis.get("nonce", "0x0")).rjust(8, b"\0"),
    ]
    if config.get("londonBlock") == 0:
        header.append(number(genesis["baseFeePerGas"]) if genesis.get("baseFeePerGas") is not None else INITIAL_BASE_FEE)
    at_genesis = lambda name: config.get(name) is not None and config[name] <= timestamp
    if at_genesis("shanghaiTime"):
        header.append(keccak256(EMPTY_ROOT_OF))
    if at_genesis("cancunTime"):
        header.append(number(genesis.get("blobGasUsed", 0)))
        header.append(number(genesis.get("excessBlobGas", 0)))
        header.append(bytes(32))
    if at_genesis("pragueTime"):
        sys.exit("a genesis with Prague needs the requests hash")
    return keccak256(rlp(header)), timestamp


def forks(config):
    blocks = sorted({v for k, v in config.items() if k.endswith("Block") and isinstance(v, int) and not isinstance(v, bool) and v > 0})
    times = sorted({v for k, v in config.items() if k.endswith("Time") and isinstance(v, int) and not isinstance(v, bool) and v > 0})
    return blocks, times


def fork_id(hash32, timestamp, blocks, times, head_number, head_time):
    checksum = zlib.crc32(hash32)
    for fork in blocks:
        if head_number < fork:
            return checksum, fork
        checksum = zlib.crc32(fork.to_bytes(8, "big"), checksum)
    for fork in times:
        if fork <= timestamp:
            continue
        if head_time < fork:
            return checksum, fork
        checksum = zlib.crc32(fork.to_bytes(8, "big"), checksum)
    return checksum, 0


def enodes(path):
    out = []
    for line in open(path):
        line = line.strip()
        if line.startswith("- enode://"):
            out.append(line[2:].split()[0])
    return out


def array(data):
    return "[" + ", ".join("0x%02x" % b for b in data) + "]"


def main():
    assert keccak256(b"") == bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    lines = []
    for name in ["mainnet", "sepolia", "hoodi"]:
        base = os.path.join(NETWORKS, "net-" + name, "metadata")
        genesis = json.load(open(os.path.join(base, "genesis.json")))
        hash32, timestamp = genesis_hash(genesis)
        blocks, times = forks(genesis["config"])
        if name == "mainnet":
            assert fork_id(hash32, timestamp, blocks, times, 0, 0) == (0xFC64EC04, 1150000), "EIP-2124 vector"
            assert fork_id(hash32, timestamp, blocks, times, 12964999, 0) == (0x0EB440F6, 12965000), "EIP-2124 vector"
            assert fork_id(hash32, timestamp, blocks, times, 20000000, 1681338455) == (0xDCE96C2D, 1710338135), "EIP-6122 vector"
        nodes = enodes(os.path.join(base, "enodes.yaml"))
        upper = name.upper()
        lines.append("pub const %s_CHAIN_ID: u64 = %d;" % (upper, genesis["config"]["chainId"]))
        lines.append("pub const %s_GENESIS_HASH: [u8; 32] = %s;" % (upper, array(hash32)))
        lines.append("pub const %s_GENESIS_TIMESTAMP: u64 = %d;" % (upper, timestamp))
        lines.append("pub const %s_BLOCK_FORKS: [u64; %d] = [%s];" % (upper, len(blocks), ", ".join(str(v) for v in blocks)))
        lines.append("pub const %s_TIME_FORKS: [u64; %d] = [%s];" % (upper, len(times), ", ".join(str(v) for v in times)))
        lines.append("pub const %s_AMSTERDAM_TIME: u64 = %d;" % (upper, genesis["config"]["amsterdamTime"]))
        lines.append("pub const %s_BOOTNODES: [&[u8]; %d] = [" % (upper, len(nodes)))
        for node in nodes:
            lines.append('    b"%s",' % node)
        lines.append("];")
        lines.append("")
    open(OUTPUT, "w").write("\n".join(lines))


main()
