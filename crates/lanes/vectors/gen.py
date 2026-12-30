from pathlib import Path

limit = (1 << 64) - 1
a = [limit, 0, 7, 40]
b = [1, 2, 3, 4]
mask = 0b1010

arrays = {
    "A": a,
    "B": b,
    "ADDED": [(left + right) & limit for left, right in zip(a, b)],
    "MASKED_SUBTRACTED": [
        ((left - right) & limit) if (mask >> lane) & 1 else left
        for lane, (left, right) in enumerate(zip(a, b))
    ],
    "REVERSED": list(reversed(a)),
}
less = sum((left < right) << lane for lane, (left, right) in enumerate(zip(a, b)))
lines = [f"pub const {name}: [u64; 4] = {values};" for name, values in arrays.items()]
lines += [f"pub const MASK: u8 = {mask};", f"pub const LESS: u8 = {less};"]
Path(__file__).resolve().parents[1].joinpath("src/vectors.rs").write_text("\n".join(lines) + "\n")
