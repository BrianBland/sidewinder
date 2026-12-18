import hashlib
import os

MESSAGE_BYTES = 1200
BOUNDARY_LENGTHS = [447, 448, 449, 511, 512, 513, 575, 576, 577, 959, 960, 1023, 1024, 1025, 1199, 1200]
FIXED_OFFSETS = [0, 1, 17, 64, 100, 333, 512, 1000, 1136]


def message():
    out = b""
    counter = 0
    while len(out) < MESSAGE_BYTES:
        out += hashlib.sha256(b"sidewinder/sha256/vectors" + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:MESSAGE_BYTES]


def byte_array(data):
    return "[" + ", ".join("0x%02x" % b for b in data) + "]"


def wrapped_byte_array(data, indent):
    lines = []
    for start in range(0, len(data), 16):
        lines.append(indent + ", ".join("0x%02x" % b for b in data[start:start + 16]) + ",")
    return "\n".join(lines)


def main():
    data = message()
    lengths = list(range(0, 301)) + BOUNDARY_LENGTHS
    out = []
    out.append("pub const MESSAGE: [u8; %d] = [" % MESSAGE_BYTES)
    out.append(wrapped_byte_array(data, "    "))
    out.append("];")
    out.append("")
    out.append("pub const CASES: &[(usize, [u8; 32])] = &[")
    for length in lengths:
        out.append("    (%d, %s)," % (length, byte_array(hashlib.sha256(data[:length]).digest())))
    out.append("];")
    out.append("")
    out.append("pub const FIXED_32_CASES: &[(usize, [u8; 32])] = &[")
    for offset in FIXED_OFFSETS:
        out.append("    (%d, %s)," % (offset, byte_array(hashlib.sha256(data[offset:offset + 32]).digest())))
    out.append("];")
    out.append("")
    out.append("pub const FIXED_64_CASES: &[(usize, [u8; 32])] = &[")
    for offset in FIXED_OFFSETS:
        out.append("    (%d, %s)," % (offset, byte_array(hashlib.sha256(data[offset:offset + 64]).digest())))
    out.append("];")
    out.append("")
    out.append("pub const EMPTY_DIGEST: [u8; 32] = %s;" % byte_array(hashlib.sha256(b"").digest()))
    out.append("pub const ABC_DIGEST: [u8; 32] = %s;" % byte_array(hashlib.sha256(b"abc").digest()))
    out.append("pub const MILLION_A_DIGEST: [u8; 32] = %s;" % byte_array(hashlib.sha256(b"a" * 1000000).digest()))
    out.append("")
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(target, "w") as handle:
        handle.write("\n".join(out))


main()
