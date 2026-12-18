import hashlib
import os

MESSAGE_BYTES = 1200
BOUNDARY_LENGTHS = [447, 448, 449, 511, 512, 513, 575, 576, 577, 959, 960, 1023, 1024, 1025, 1199, 1200]


def message():
    out = b""
    counter = 0
    while len(out) < MESSAGE_BYTES:
        out += hashlib.sha256(b"sidewinder/ripemd160/vectors" + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:MESSAGE_BYTES]


def ripemd160(data):
    return hashlib.new("ripemd160", data).digest()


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
    out.append("pub const CASES: &[(usize, [u8; 20])] = &[")
    for length in lengths:
        out.append("    (%d, %s)," % (length, byte_array(ripemd160(data[:length]))))
    out.append("];")
    out.append("")
    out.append("pub const PRECOMPILE_CASES: &[(usize, [u8; 32])] = &[")
    for length in [0, 1, 32, 55, 56, 64, 128, 300, 1200]:
        out.append("    (%d, %s)," % (length, byte_array(b"\x00" * 12 + ripemd160(data[:length]))))
    out.append("];")
    out.append("")
    out.append("pub const ABC_DIGEST: [u8; 20] = %s;" % byte_array(ripemd160(b"abc")))
    out.append("pub const TEN_THOUSAND_A_DIGEST: [u8; 20] = %s;" % byte_array(ripemd160(b"a" * 10000)))
    out.append("")
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(target, "w") as handle:
        handle.write("\n".join(out))


main()
