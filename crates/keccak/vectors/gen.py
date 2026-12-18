import os
import subprocess
import sys

MASK = (1 << 64) - 1
RATE = 136
CAST = os.path.expanduser("~/.foundry/bin/cast")
LENGTHS = list(range(0, 301)) + [1000, 4096]
BOUNDARY_LENGTHS = [135, 136, 137, 271, 272, 273]


def contents(length):
    state = ((length + 1) * 0x9E3779B97F4A7C15) & MASK
    out = bytearray()
    for _ in range(length):
        state ^= (state << 13) & MASK
        state ^= state >> 7
        state ^= (state << 17) & MASK
        out.append((state >> 32) & 0xFF)
    return bytes(out)


def oracle_digest(data):
    result = subprocess.run([CAST, "keccak", "0x" + data.hex()], check=True, capture_output=True, text=True)
    text = result.stdout.strip()
    if not text.startswith("0x") or len(text) != 66:
        raise SystemExit("unexpected oracle output: " + text)
    return bytes.fromhex(text[2:])


def rotate(value, amount):
    amount %= 64
    return ((value << amount) | (value >> (64 - amount))) & MASK


def reference_round_constants():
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


def reference_permutation(lanes):
    grid = [[lanes[x + 5 * y] for y in range(5)] for x in range(5)]
    for constant in reference_round_constants():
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
                grid[x][y] = row[x] ^ ((row[(x + 1) % 5] ^ MASK) & row[(x + 2) % 5])
        grid[0][0] ^= constant
    return [grid[i % 5][i // 5] for i in range(25)]


def reference_digest(data):
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % RATE != 0:
        padded.append(0x00)
    padded[-1] |= 0x80
    lanes = [0] * 25
    for start in range(0, len(padded), RATE):
        for i in range(RATE // 8):
            lanes[i] ^= int.from_bytes(padded[start + 8 * i:start + 8 * i + 8], "little")
        lanes = reference_permutation(lanes)
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])


def byte_array(data):
    return "[" + ", ".join("0x%02x" % b for b in data) + "]"


def lane_array(lanes):
    return "[\n" + "".join("    0x%016x,\n" % lane for lane in lanes) + "]"


def main():
    for length in BOUNDARY_LENGTHS:
        if length not in LENGTHS:
            raise SystemExit("boundary length missing: %d" % length)
    lines = ["pub const CASES: &[(usize, [u8; 32])] = &["]
    for length in LENGTHS:
        data = contents(length)
        digest = oracle_digest(data)
        if reference_digest(data) != digest:
            raise SystemExit("reference permutation disagrees with the oracle at length %d" % length)
        lines.append("    (%d, %s)," % (length, byte_array(digest)))
    lines.append("];")
    once = reference_permutation([0] * 25)
    twice = reference_permutation(once)
    lines.append("")
    lines.append("pub const PERMUTED_ZERO_STATE: [u64; 25] = %s;" % lane_array(once))
    lines.append("")
    lines.append("pub const PERMUTED_TWICE_ZERO_STATE: [u64; 25] = %s;" % lane_array(twice))
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(target, "w") as output:
        output.write("\n".join(lines) + "\n")
    sys.stdout.write("wrote %d cases\n" % len(LENGTHS))


main()
