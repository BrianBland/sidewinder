from pathlib import Path


def encode_single(depth):
    return (depth + 111) % 256


def encode_pair(first, second):
    if second <= 16:
        high, low = first - 1, second - 1
    else:
        high, low = 29 - second, first - 1
    return (high << 4 | low) ^ 0x8F


single = {encode_single(depth): (0, depth) for depth in range(17, 236)}
pair = {encode_pair(first, second): (first, second) for first in range(1, 15) for second in range(first + 1, 31 - first)}
assert len(single) == 219 and len(pair) == 210
lines = ["pub const MOVES: &[(u8, u8, Option<(usize, usize)>)] = &["]
for op, table in ((0xE6, single), (0xE7, single), (0xE8, pair)):
    for operand in range(256):
        moved = f"Some({table[operand]})" if operand in table else "None"
        lines.append(f"    (0x{op:x}, {operand}, {moved}),")
lines += ["];", ""]
(Path(__file__).resolve().parents[1] / "src/tests/amsterdam_vectors.rs").write_text("\n".join(lines))
