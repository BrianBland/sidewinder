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
(Path(__file__).resolve().parents[1] / "src/vectors.rs").write_text("\n".join(lines))
