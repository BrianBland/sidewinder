import argparse
import random
import sys

P = 2**256 - 2**32 - 977
K = 0x1000003D1
R = K << 4
M52 = 2**52 - 1
M48 = 2**48 - 1
W = 2**64 - 1
LIMB = 2**52
TOP = 2**49


class Program:
    def __init__(self, name, inputs, bounds):
        self.name = name
        self.inputs = list(inputs)
        self.ops = []
        self.bound = dict(zip(inputs, bounds))
        self.count = 0

    def fresh(self):
        self.count += 1
        return "t%d" % self.count

    def emit(self, op, dst, srcs, imm=None):
        self.ops.append((op, dst, tuple(srcs), imm))
        self.bound[dst] = self.limit(op, dst, srcs, imm)
        return dst

    def limit(self, op, dst, srcs, imm):
        b = [self.bound[s] if isinstance(s, str) else s + 1 for s in srcs]
        if op == "zero":
            return 1
        if op in ("madlo", "madhi"):
            if b[1] > LIMB or b[2] > LIMB:
                raise ValueError("%s operand not below 2^52 at %s" % (op, dst))
            p = (b[1] - 1) * (b[2] - 1)
            part = min(p, M52) if op == "madlo" else p >> 52
            return check(b[0] + part, dst)
        if op == "add":
            return check(b[0] + b[1] - 1, dst)
        if op == "shr":
            return ((b[0] - 1) >> imm) + 1
        if op == "shl":
            return check(((b[0] - 1) << imm) + 1, dst)
        if op == "and":
            return min(b[0], imm + 1)
        raise ValueError(op)

    def zero(self):
        return self.emit("zero", self.fresh(), [])

    def madlo(self, acc, a, b):
        return self.emit("madlo", self.fresh(), [acc, a, b])

    def madhi(self, acc, a, b):
        return self.emit("madhi", self.fresh(), [acc, a, b])

    def add(self, a, b):
        return self.emit("add", self.fresh(), [a, b])

    def shr(self, a, n):
        return self.emit("shr", self.fresh(), [a], n)

    def shl(self, a, n):
        return self.emit("shl", self.fresh(), [a], n)

    def mask(self, a, m):
        return self.emit("and", self.fresh(), [a], m)


def check(bound, where):
    if bound - 1 > W:
        raise ValueError("64-bit wrap possible at %s" % where)
    return bound


CONSTS = {"cR": R, "cK": K}


def carry(g, lo, hi, bits=52):
    m = M52 if bits == 52 else M48
    return g.mask(lo, m), g.add(hi, g.shr(lo, bits))


def reduce_columns(g, c):
    for k in range(5, 9):
        c[k], c[k + 1] = carry(g, c[k], c[k + 1])
    h10 = g.shr(c[9], 52)
    c[9] = g.mask(c[9], M52)
    for k in range(5, 10):
        c[k - 5] = g.madlo(c[k - 5], c[k], "cR")
        c[k - 4] = g.madhi(c[k - 4], c[k], "cR") if k < 9 else None
    top = g.madhi(g.zero(), c[9], "cR")
    top = g.madlo(top, h10, "cR")
    for k in range(0, 4):
        c[k], c[k + 1] = carry(g, c[k], c[k + 1])
    over = g.add(g.shr(c[4], 48), g.shl(top, 4))
    c[4] = g.mask(c[4], M48)
    c[0] = g.madlo(c[0], over, "cK")
    c[1] = g.madhi(c[1], over, "cK")
    for k in range(0, 4):
        c[k], c[k + 1] = carry(g, c[k], c[k + 1])
    return c[:5]


def build_mul():
    names = ["a%d" % i for i in range(5)] + ["b%d" % i for i in range(5)]
    bounds = [LIMB] * 4 + [TOP] + [LIMB] * 4 + [TOP]
    g = Program("fe_mul", names, bounds)
    g.bound.update({k: v + 1 for k, v in CONSTS.items()})
    c = [g.zero() for _ in range(10)]
    for i in range(5):
        for j in range(5):
            c[i + j] = g.madlo(c[i + j], "a%d" % i, "b%d" % j)
            c[i + j + 1] = g.madhi(c[i + j + 1], "a%d" % i, "b%d" % j)
    g.outputs = reduce_columns(g, c)
    return g


def build_sqr():
    names = ["a%d" % i for i in range(5)]
    g = Program("fe_sqr", names, [LIMB] * 4 + [TOP])
    g.bound.update({k: v + 1 for k, v in CONSTS.items()})
    e = [g.zero() for _ in range(10)]
    for i in range(5):
        for j in range(i + 1, 5):
            e[i + j] = g.madlo(e[i + j], "a%d" % i, "a%d" % j)
            e[i + j + 1] = g.madhi(e[i + j + 1], "a%d" % i, "a%d" % j)
    c = [g.add(x, x) for x in e]
    for i in range(5):
        c[2 * i] = g.madlo(c[2 * i], "a%d" % i, "a%d" % i)
        c[2 * i + 1] = g.madhi(c[2 * i + 1], "a%d" % i, "a%d" % i)
    g.outputs = reduce_columns(g, c)
    return g


def run(g, values):
    v = dict(values)
    v.update(CONSTS)
    for op, dst, srcs, imm in g.ops:
        s = [v[x] for x in srcs]
        if op == "zero":
            r = 0
        elif op == "madlo":
            r = (s[0] + (((s[1] & M52) * (s[2] & M52)) & M52)) & W
        elif op == "madhi":
            r = (s[0] + (((s[1] & M52) * (s[2] & M52)) >> 52)) & W
        elif op == "add":
            r = (s[0] + s[1]) & W
        elif op == "shr":
            r = s[0] >> imm
        elif op == "shl":
            r = (s[0] << imm) & W
        elif op == "and":
            r = s[0] & imm
        v[dst] = r
    return [v[o] for o in g.outputs]


def value(limbs):
    return sum(x << (52 * i) for i, x in enumerate(limbs))


def tight(limbs):
    return all(x < LIMB for x in limbs[:4]) and limbs[4] < TOP


def random_fe(rng, mode):
    if mode == 0:
        return [rng.randrange(LIMB) for _ in range(4)] + [rng.randrange(TOP)]
    if mode == 1:
        return [LIMB - 1] * 4 + [TOP - 1]
    x = rng.randrange(P)
    return [(x >> (52 * i)) & M52 for i in range(5)]


def selftest(g, cases):
    rng = random.Random(1)
    arity = len(g.inputs) // 5
    for n in range(cases):
        fes = [random_fe(rng, n % 3 if n > 2 else n) for _ in range(arity)]
        values = {}
        for k, fe in enumerate(fes):
            for i in range(5):
                values["ab"[k] + str(i)] = fe[i]
        out = run(g, values)
        want = value(fes[0]) * value(fes[-1]) % P
        if not tight(out) or value(out) % P != want:
            raise SystemExit("%s mismatch case %d" % (g.name, n))


def gas(g):
    live_out = set(g.outputs)
    last = {}
    for idx, (op, dst, srcs, imm) in enumerate(g.ops):
        for s in srcs:
            if isinstance(s, str):
                last[s] = idx
    reg = {}
    pool = list(range(28))
    lines = []
    arity = len(g.inputs) // 5
    for k in range(arity):
        for i in range(5):
            r = pool.pop(0)
            reg["ab"[k] + str(i)] = r
            lines.append("vmovdqu64 %d(%%%s), %%zmm%d" % (64 * i, ["rsi", "rdx"][k], r))
    lines.append("vpbroadcastq .Lr(%rip), %zmm28")
    lines.append("vpbroadcastq .Lk(%rip), %zmm29")
    lines.append("vpbroadcastq .Lm52(%rip), %zmm30")
    lines.append("vpbroadcastq .Lm48(%rip), %zmm31")
    reg["cR"] = 28
    reg["cK"] = 29
    for idx, (op, dst, srcs, imm) in enumerate(g.ops):
        if op in ("madlo", "madhi") and last.get(srcs[0]) == idx and srcs[0] not in live_out:
            r = reg[srcs[0]]
        else:
            r = pool.pop(0)
            if op in ("madlo", "madhi"):
                lines.append("vmovdqa64 %%zmm%d, %%zmm%d" % (reg[srcs[0]], r))
        if op == "zero":
            lines.append("vpxorq %%zmm%d, %%zmm%d, %%zmm%d" % (r, r, r))
        elif op in ("madlo", "madhi"):
            lines.append("vpmadd52%suq %%zmm%d, %%zmm%d, %%zmm%d" % ("l" if op == "madlo" else "h", reg[srcs[2]], reg[srcs[1]], r))
        elif op == "add":
            lines.append("vpaddq %%zmm%d, %%zmm%d, %%zmm%d" % (reg[srcs[1]], reg[srcs[0]], r))
        elif op == "shr":
            lines.append("vpsrlq $%d, %%zmm%d, %%zmm%d" % (imm, reg[srcs[0]], r))
        elif op == "shl":
            lines.append("vpsllq $%d, %%zmm%d, %%zmm%d" % (imm, reg[srcs[0]], r))
        elif op == "and":
            lines.append("vpandq %%zmm%d, %%zmm%d, %%zmm%d" % (30 if imm == M52 else 31, reg[srcs[0]], r))
        reg[dst] = r
        for s in dict.fromkeys(srcs):
            if isinstance(s, str) and s not in ("cR", "cK") and last.get(s) == idx and s not in live_out and reg.get(s) != r:
                pool.insert(0, reg[s])
        if not pool:
            raise SystemExit("out of registers")
    for i, o in enumerate(g.outputs):
        lines.append("vmovdqu64 %%zmm%d, %d(%%rdi)" % (reg[o], 64 * i))
    lines.append("vzeroupper")
    lines.append("ret")
    return lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", type=int, default=20000)
    parser.add_argument("--gas", default="")
    a = parser.parse_args()
    programs = [build_mul(), build_sqr()]
    for g in programs:
        selftest(g, a.check)
        madds = sum(1 for op in g.ops if op[0] in ("madlo", "madhi"))
        print("%s ops %d madd %d ok %d cases" % (g.name, len(g.ops), madds, a.check))
    if a.gas:
        out = [".text"]
        for g in programs:
            out += [".globl %s" % g.name, ".type %s,@function" % g.name, "%s:" % g.name]
            out += ["    " + line for line in gas(g)]
        out += [".section .rodata", ".align 8", ".Lr: .quad %d" % R, ".Lk: .quad %d" % K,
                ".Lm52: .quad %d" % M52, ".Lm48: .quad %d" % M48, '.section .note.GNU-stack,"",@progbits']
        open(a.gas, "w").write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
