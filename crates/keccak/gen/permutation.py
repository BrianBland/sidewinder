import os

MASK = (1 << 64) - 1


def round_constants():
    constants = []
    register = 1
    for _ in range(24):
        constant = 0
        for j in range(7):
            if register & 1:
                constant |= 1 << ((1 << j) - 1)
            register <<= 1
            if register & 0x100:
                register ^= 0x171
        constants.append(constant & MASK)
    return constants


def rotation_offsets():
    offsets = [0] * 25
    x, y = 1, 0
    for t in range(24):
        offsets[x + 5 * y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return offsets


def emit_round(lines, constant, offsets):
    for x in range(5):
        terms = " ^ ".join("a%d" % (x + 5 * y) for y in range(5))
        lines.append("    let c%d = %s;" % (x, terms))
    for x in range(5):
        lines.append("    let d%d = c%d ^ c%d.rotate_left(1);" % (x, (x + 4) % 5, (x + 1) % 5))
    for x in range(5):
        for y in range(5):
            source = x + 5 * y
            target = y + 5 * ((2 * x + 3 * y) % 5)
            offset = offsets[source]
            if offset == 0:
                lines.append("    let b%d = a%d ^ d%d;" % (target, source, x))
            else:
                lines.append("    let b%d = (a%d ^ d%d).rotate_left(%d);" % (target, source, x, offset))
    for y in range(5):
        for x in range(5):
            here = x + 5 * y
            next_one = (x + 1) % 5 + 5 * y
            next_two = (x + 2) % 5 + 5 * y
            tail = " ^ 0x%016x" % constant if here == 0 else ""
            lines.append("    let a%d = b%d ^ (!b%d & b%d)%s;" % (here, here, next_one, next_two, tail))


def main():
    offsets = rotation_offsets()
    lines = ["pub fn keccak_f1600(state: &mut [u64; 25]) {"]
    for lane in range(25):
        lines.append("    let a%d = state[%d];" % (lane, lane))
    for constant in round_constants():
        emit_round(lines, constant, offsets)
    for lane in range(25):
        lines.append("    state[%d] = a%d;" % (lane, lane))
    lines.append("}")
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "permutation.rs")
    with open(target, "w") as output:
        output.write("\n".join(lines) + "\n")


main()
