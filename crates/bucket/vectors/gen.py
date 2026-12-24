import os, random

random.seed(20261224)


def parts(size):
    if size < 15:
        return size + 1, 0
    return 8 + (size - 15) % 8, (size - 15) // 8 + 1


def bucket(size, head):
    many, depth = parts(size)
    return (head >> (57 - depth)) * many // 128


sizes = []
heads = []
for size in list(range(0, 40)) + [47, 63, 100, 127, 128, 190, 238, 239]:
    many, depth = parts(size)
    sizes.append((size, many << depth, depth // 8))
    for _ in range(6):
        head = random.getrandbits(64)
        heads.append((size, head, bucket(size, head)))
    for head in (0, (1 << 64) - 1, 1 << 63, (1 << 57) - 1, 1 << 57):
        heads.append((size, head, bucket(size, head)))
fitting = []
for wanted in list(range(0, 70)) + [255, 256, 257, 1000, 4096, 4097, 123456789, 1 << 32, (1 << 32) + 1, 1 << 40]:
    size = next((s for s in range(240) if (parts(s)[0] << parts(s)[1]) >= wanted), 239)
    fitting.append((wanted, size))
out = ["pub const SIZES: &[(u8, u64, usize)] = &["]
out += [f"    ({s}, {p}, {k})," for s, p, k in sizes]
out += ["];", "", "pub const BUCKETS: &[(u8, u64, u64)] = &["]
out += [f"    ({s}, {h}, {b})," for s, h, b in heads]
out += ["];", "", "pub const FITTING: &[(u64, u8)] = &["]
out += [f"    ({w}, {s})," for w, s in fitting]
out += ["];", ""]
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs"), "w").write("\n".join(out))
