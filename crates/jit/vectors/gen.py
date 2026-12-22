#!/usr/bin/env python3
import os
import subprocess
import sys
import tempfile

Q = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + ["r%d" % n for n in range(8, 16)]
D = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"] + ["r%dd" % n for n in range(8, 16)]
B = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"] + ["r%db" % n for n in range(8, 16)]
CONDITIONS = {"b": 2, "ae": 3, "e": 4, "ne": 5, "be": 6, "a": 7, "l": 12}
ALU = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
SOME = [0, 3, 4, 5, 7, 8, 12, 13, 15]
DISPS = [0, 8, -128, 127, 128, -129, 0x3FFFFFF8]


def places():
    out = [((base,), "[%s%+d]" % (Q[base], disp)) for base in SOME for disp in DISPS]
    for base in [0, 5, 12, 13]:
        for index in [1, 5, 8, 13]:
            for scale in range(4):
                disp = DISPS[(base + index + scale) % 7]
                out.append(((base, index), "[%s+%s*%d%+d]" % (Q[base], Q[index], 1 << scale, disp)))
    out.append(((), "[rip+0]"))
    return out


def plain(used):
    return "rex " if all(reg < 8 for reg in used) else ""


def groups():
    pairs = [(a, b) for a in SOME for b in SOME]
    spots = [(reg, used, text) for used, text in places() for reg in [0, 7, 9, 13]]
    lone = range(16)
    yield "mov", ["{load} mov %s, %s" % (Q[a], Q[b]) for a, b in pairs if a != b]
    yield "mov32", ["%s{load} mov %s, %s" % (plain([a, b]), D[a], D[b]) for a, b in pairs]
    yield "set", ["mov %s, %d" % (D[a], v) for a in lone for v in [0, 1, 0xFFFFFFFF]] + ["mov %s, %d" % (Q[a], v) for a in lone for v in [-1, -0x80000000]] + ["movabs %s, %d" % (Q[a], v) for a in lone for v in [1 << 32, 1 << 63]]
    yield "load", ["mov %s, qword ptr %s" % (Q[r], at) for r, _, at in spots]
    yield "load32", ["%smov %s, dword ptr %s" % (plain([r, *u]), D[r], at) for r, u, at in spots]
    yield "load8", ["%smovzx %s, byte ptr %s" % (plain([r, *u]), D[r], at) for r, u, at in spots]
    yield "store", ["mov qword ptr %s, %s" % (at, Q[r]) for r, _, at in spots]
    yield "store32", ["%smov dword ptr %s, %s" % (plain([r, *u]), at, D[r]) for r, u, at in spots]
    yield "store8", ["%smov byte ptr %s, %s" % (plain([r, *u]) if r < 4 else "", at, B[r]) for r, u, at in spots]
    yield "store_set", ["mov qword ptr %s, %d" % (at, v) for u, at in places() if u for v in [-1, 77]]
    yield "load_swapped", ["movbe %s, qword ptr %s" % (Q[r], at) for r, _, at in spots]
    yield "load32_swapped", ["%smovbe %s, dword ptr %s" % (plain([r, *u]), D[r], at) for r, u, at in spots]
    yield "store_swapped", ["movbe qword ptr %s, %s" % (at, Q[r]) for r, _, at in spots]
    yield "lea", ["lea %s, %s" % (Q[r], at) for r, _, at in spots]
    for op in ALU:
        yield op, ["{load} %s %s, %s" % (op, Q[a], Q[b]) for a, b in pairs]
    yield "alu_at", ["%s %s, qword ptr %s" % (ALU[i % 8], Q[r], at) for i, (r, _, at) in enumerate(spots)]
    yield "alu_set", ["%s %s, %d" % (op, Q[a], v) for op in ALU for a in SOME if a != 0 for v in [-128, 127, 128, -0x80000000]]
    yield "alu_at_set", ["%s qword ptr %s, %d" % (ALU[i % 8], at, v) for i, (u, at) in enumerate(places()) if u for v in [5, 1000]]
    yield "test", ["test %s, %s" % (Q[a], Q[b]) for a, b in pairs]
    yield "one", ["%s %s" % (op, Q[a]) for a in lone for op in ["not", "div"]] + ["bswap %s" % Q[a] for a in lone]
    yield "shift", ["%s %s, %d" % (op, Q[a], n) for op in ["shl", "shr", "sar"] for a in lone for n in [2, 63]]
    yield "imul", ["imul %s, %s" % (Q[a], Q[b]) for a, b in pairs]
    yield "imul_at", ["imul %s, qword ptr %s" % (Q[r], at) for r, _, at in spots]
    yield "mulx", ["mulx %s, %s, %s" % (Q[a], Q[(a + b) % 16], Q[b]) for a, b in pairs]
    yield "wide", [line for x in range(8) for line in ["vpxor xmm%d, xmm%d, xmm%d" % (x, x, x)] + ["vmovq xmm%d, %s" % (x, Q[r]) for r in SOME]]
    yield "wide_at", ["%s" % (form % ((x, at) if load else (at, x))) for i, (_, at) in enumerate(places()) for x in [i % 8] for load, form in [(True, "vmovq xmm%d, qword ptr %s"), (False, "vmovdqu xmmword ptr %s, xmm%d"), (False, "vmovdqu ymmword ptr %s, ymm%d")]]
    yield "bits", [line for a, b in pairs for line in ["shlx %s, %s, %s" % (Q[a], Q[b], Q[(a + b) % 16]), "popcnt %s, %s" % (Q[a], Q[b]), "bt %s, %s" % (Q[a], Q[b])]]
    yield "mulx_at", ["mulx %s, %s, qword ptr %s" % (Q[r], Q[(r + 3) % 16], at) for r, _, at in spots]
    yield "flag", [line for a in lone for c in CONDITIONS for line in ["%sset%s %s" % ("" if a >= 4 else "rex ", c, B[a]), "%smovzx %s, %s" % ("" if a >= 4 else "rex ", D[a], B[a])]]
    yield "low_byte", ["%smovzx %s, %s" % (plain([a, b]) if b < 4 else "", D[a], B[b]) for a, b in pairs]
    yield "leave", ["%s%s qword ptr %s" % (plain(u), op, at) for u, at in places() for op in ["jmp", "call"]] + ["%sjmp %s" % (plain([a]), Q[a]) for a in lone]
    yield "stack", ["%s %s" % (op, Q[a]) for a in lone for op in ["push", "pop"]] + ["ret"]


def assemble(lines, directory):
    source, thing, flat = (os.path.join(directory, name) for name in ("a.s", "a.o", "a.bin"))
    with open(source, "w") as out:
        out.write(".intel_syntax noprefix\n" + "\n".join(lines) + "\n")
    subprocess.run(["as", "-o", thing, source], check=True)
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text", thing, flat], check=True)
    return open(flat, "rb").read()


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with tempfile.TemporaryDirectory() as directory:
        rows = [(name, assemble(lines, directory).hex()) for name, lines in groups()]
    with open(os.path.join(here, "..", "src", "vectors.rs"), "w") as out:
        out.write("pub const ENCODINGS: [(&str, &str); %d] = [\n" % len(rows))
        for name, digits in rows:
            out.write('    ("%s", "%s"),\n' % (name, digits))
        out.write("];\n")


sys.exit(main())
