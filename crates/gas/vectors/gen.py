from pathlib import Path

maximum = 2**64 - 1
memory = [0, 1, 22, 23, 32, 2**28, 2**32 - 1, 2**32, maximum]
lengths = [0, 1, 31, 32, 33, maximum - 31, maximum - 30, maximum]

lines = ["pub const MEMORY: &[(u64, u128)] = &["]
for words in memory:
    lines.append(f"    ({words}, {3 * words + words**2 // 512}),")
lines += ["];", "", "pub const LENGTHS: &[(u64, u64)] = &["]
for size in lengths:
    lines.append(f"    ({size}, {-(-size // 32)}),")
lines += ["];", ""]
lines.append("pub const INTRINSIC: &[(u64, u64, u64, u64)] = &[")
for index, price in enumerate([2400, 1900, 25000]):
    last = (maximum - 21000) // price
    for count in [last, last + 1, maximum]:
        sizes = [0, 0, 0]
        sizes[index] = count
        gas = min(maximum, 21000 + price * count)
        lines.append(f"    ({sizes[0]}, {sizes[1]}, {sizes[2]}, {gas}),")
lines += ["];", ""]
(Path(__file__).resolve().parents[1] / "src/vectors.rs").write_text("\n".join(lines))
