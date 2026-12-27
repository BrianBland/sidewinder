#!/usr/bin/env python3
"""Generates crates/keccak/src/machine/wide_rounds.rs: Keccak-f[1600] on eight states at once, all in the 32 zmm registers.

Four rounds are one loop body. A row's chi is computed in the row's own registers, in one of two ways that need two
spare registers; the choice per row and round is searched so that few registers have to move back at the end of the
body. The emitted instructions are executed here on Python integers and compared with a plain Keccak-f.

  python3 -I tools/keccak/wide.py          write the file
  python3 -I tools/keccak/wide.py --check  fail if the file differs from what would be written"""
import os, random, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates/keccak/src/machine/wide_rounds.rs")
BODY = 4
MASK = (1 << 64) - 1
RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
CHI = {
    0: [("m", 5, 0), ("t", 0, 0, 1, 2), ("m", 6, 1), ("t", 1, 1, 2, 3), ("t", 2, 2, 3, 4), ("t", 3, 3, 4, 5), ("t", 4, 4, 5, 6)],
    2: [("m", 5, 0), ("t", 0, 3, 4, 0), ("m", 6, 1), ("t", 1, 4, 5, 1), ("t", 4, 2, 3, 4), ("t", 3, 6, 2, 3), ("t", 2, 5, 6, 2)],
}


def constants():
    out, lfsr = [], 1
    for _ in range(24):
        value = 0
        for j in range(7):
            if lfsr & 1:
                value |= 1 << ((1 << j) - 1)
            lfsr = (lfsr << 1) ^ (0x171 if lfsr & 0x80 else 0)
        out.append(value)
    return out


def chi_table(dst, first, second, third):
    table = 0
    for index in range(8):
        bits = [index >> 2 & 1, index >> 1 & 1, index & 1]
        others = [name for name in (first, second, third) if name != dst]
        value = dict(zip([dst] + others, bits))
        table |= (value[first] ^ (value[second] ^ 1) & value[third]) << index
    return others, table


def lane_maps(shifts):
    place = list(range(25))
    for turn in range(BODY):
        fresh = [0] * 25
        for x in range(5):
            for y in range(5):
                fresh[y + 5 * ((2 * x + 3 * y) % 5)] = place[x + 5 * y]
        place = [fresh[(x + shifts[turn][y]) % 5 + 5 * y] for y in range(5) for x in range(5)]
    return place


def cost(place):
    return sum(1 for lane, at in enumerate(place) if lane != at)


def search():
    rng = random.Random(1600)
    best = None
    for _ in range(40000):
        shifts = [[rng.choice((0, 2)) for _ in range(5)] for _ in range(BODY)]
        found = cost(lane_maps(shifts))
        if best is None or found < best[0]:
            best = (found, shifts)
    return best[1]


def body(shifts):
    ops, place = [], list(range(25))
    columns, spare = [25, 26, 27, 28, 29], [30, 31]
    for turn in range(BODY):
        for x in range(5):
            ops.append(("mov", columns[x], place[x]))
            ops.append(("tern", columns[x], place[x + 5], place[x + 10], 0x96))
            ops.append(("tern", columns[x], place[x + 15], place[x + 20], 0x96))
        c0, c1, c2, c3, c4 = columns
        t, u = spare
        ops += [("rol", u, c1, 1), ("xor", t, c4, u)]
        ops += [("rol", u, c3, 1), ("xor", c1, c1, u)]
        ops += [("rol", u, c0, 1), ("xor", c3, c3, u)]
        ops += [("rol", u, c2, 1), ("xor", c0, c0, u)]
        ops += [("rol", u, c4, 1), ("xor", c2, c2, u)]
        theta = [t, c0, c1, c2, c3]
        spare = [c4, u]
        for lane in range(25):
            ops.append(("xor", place[lane], place[lane], theta[lane % 5]))
            if RHO[lane]:
                ops.append(("rol", place[lane], place[lane], RHO[lane]))
        moved = [0] * 25
        for x in range(5):
            for y in range(5):
                moved[y + 5 * ((2 * x + 3 * y) % 5)] = place[x + 5 * y]
        place = list(moved)
        for y in range(5):
            shift = shifts[turn][y]
            row = [moved[x + 5 * y] for x in range(5)] + spare
            for op in CHI[shift]:
                if op[0] == "m":
                    ops.append(("mov", row[op[1]], row[op[2]]))
                    continue
                dst, first, second, third = op[1:]
                others, table = chi_table(dst, first, second, third)
                ops.append(("tern", row[dst], row[others[0]], row[others[1]], table))
            for x in range(5):
                place[x + 5 * y] = row[(x + shift) % 5]
        ops.append(("iota", place[0], turn))
        columns, spare = theta[:4] + [spare[0]], [theta[4], spare[1]]
    return ops + settle(place, spare[0])


def settle(place, spare):
    ops, todo = [], {lane: at for lane, at in enumerate(place) if lane != at}
    while todo:
        first = min(todo)
        ops.append(("mov", spare, first))
        lane = first
        while todo[lane] != first:
            source = todo.pop(lane)
            ops.append(("mov", lane, source))
            lane = source
        ops.append(("mov", lane, spare))
        del todo[lane]
    return ops


def rotated(value, count):
    return (value << count | value >> (64 - count)) & MASK


def run(ops, state):
    registers, table = list(state) + [0] * 7, constants()
    for start in range(0, 24, BODY):
        for op in ops:
            if op[0] == "mov":
                registers[op[1]] = registers[op[2]]
            elif op[0] == "xor":
                registers[op[1]] = registers[op[2]] ^ registers[op[3]]
            elif op[0] == "rol":
                registers[op[1]] = rotated(registers[op[2]], op[3])
            elif op[0] == "iota":
                registers[op[1]] ^= table[start + op[2]]
            else:
                a, b, c = registers[op[1]], registers[op[2]], registers[op[3]]
                out = 0
                for index in range(8):
                    if op[4] >> index & 1:
                        out |= (a if index & 4 else ~a) & (b if index & 2 else ~b) & (c if index & 1 else ~c)
                registers[op[1]] = out & MASK
    return registers[:25]


def plain(state):
    a = list(state)
    for constant in constants():
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rotated(c[(x + 1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotated(a[x + 5 * y] ^ d[x], RHO[x + 5 * y])
        a = [b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y] & MASK) for y in range(5) for x in range(5)]
        a[0] ^= constant
    return a


def text(op):
    if op[0] == "mov":
        return f"vmovdqa64 zmm{op[1]}, zmm{op[2]}"
    if op[0] == "xor":
        return f"vpxorq zmm{op[1]}, zmm{op[2]}, zmm{op[3]}"
    if op[0] == "rol":
        return f"vprolq zmm{op[1]}, zmm{op[2]}, {op[3]}"
    if op[0] == "iota":
        return f"vpxorq zmm{op[1]}, zmm{op[1]}, qword ptr [{{constants}} + {8 * op[2]}]{{{{1to8}}}}"
    return f"vpternlogq zmm{op[1]}, zmm{op[2]}, zmm{op[3]}, {op[4]:#04x}"


def source(ops):
    lines = ["use core::arch::asm;", "use core::arch::x86_64::__m512i;", "", "use crate::permutation::ROUND_CONSTANTS;", "", "#[inline(always)]",
             "pub unsafe fn permute(state: &mut [__m512i; 25]) {", "    unsafe {", "        asm!("]
    lines.append('            "2:",')
    lines += [f'            "{text(op)}",' for op in ops]
    lines += [f'            "add {{constants}}, {8 * BODY}",', '            "dec {turns:e}",', '            "jnz 2b",',
              "            constants = inout(reg) ROUND_CONSTANTS.as_ptr() => _,", f"            turns = inout(reg) {24 // BODY} => _,"]
    lines += [f'            inout("zmm{lane}") state[{lane}],' for lane in range(25)]
    lines += [f'            out("zmm{lane}") _,' for lane in range(25, 32)]
    lines += ["            options(nostack, readonly),", "        );", "    }", "}", ""]
    return "\n".join(lines)


def main():
    ops = body(search())
    rng = random.Random(25)
    for state in [[0] * 25, [MASK] * 25] + [[rng.getrandbits(64) for _ in range(25)] for _ in range(50)]:
        assert run(ops, state) == plain(state)
    made = source(ops)
    if "--check" in sys.argv:
        with open(OUT) as handle:
            if handle.read() != made:
                sys.exit("crates/keccak/src/machine/wide_rounds.rs is not what tools/keccak/wide.py writes")
        print("keccak: wide_rounds.rs matches its generator")
        return
    with open(OUT, "w") as handle:
        handle.write(made)
    print(f"{len(ops)} instructions for {BODY} rounds, {sum(op[0] == 'mov' for op in ops)} of them moves")


main()
