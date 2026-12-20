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


P_LIMBS = [(P >> (52 * i)) & M52 for i in range(5)]


class Program:
    def __init__(self, name, inputs, bounds):
        self.name = name
        self.inputs = list(inputs)
        self.ops = []
        self.bound = dict(zip(inputs, bounds))
        self.low = {k: 0 for k in inputs}
        self.consts = {}
        self.count = 0
        self.outputs = []
        self.constant("cR", R)
        self.constant("cK", K)

    def constant(self, name, v):
        self.consts[name] = v
        self.bound[name] = v + 1
        self.low[name] = v
        return name

    def const(self, v):
        name = "k%x" % v
        if name not in self.consts:
            self.constant(name, v)
        return name

    def fresh(self):
        self.count += 1
        return "t%d" % self.count

    def emit(self, op, dst, srcs, imm=None):
        self.ops.append((op, dst, tuple(srcs), imm))
        self.bound[dst], self.low[dst] = self.limit(op, dst, srcs, imm)
        return dst

    def limit(self, op, dst, srcs, imm):
        b = [self.bound[s] for s in srcs]
        lo = [self.low[s] for s in srcs]
        if op == "zero":
            return 1, 0
        if op in ("madlo", "madhi"):
            if b[1] > LIMB or b[2] > LIMB:
                raise ValueError("%s operand not below 2^52 at %s" % (op, dst))
            p = (b[1] - 1) * (b[2] - 1)
            part = min(p, M52) if op == "madlo" else p >> 52
            return check(b[0] + part, dst), lo[0]
        if op == "add":
            return check(b[0] + b[1] - 1, dst), lo[0] + lo[1]
        if op == "sub":
            if lo[0] < b[1] - 1:
                raise ValueError("sub may go negative at %s" % dst)
            return b[0] - lo[1], lo[0] - (b[1] - 1)
        if op == "shr":
            return ((b[0] - 1) >> imm) + 1, lo[0] >> imm
        if op == "shl":
            return check(((b[0] - 1) << imm) + 1, dst), lo[0] << imm
        if op == "and":
            return min(b[0], imm + 1), 0
        raise ValueError(op)

    def zero(self):
        return self.emit("zero", self.fresh(), [])

    def madlo(self, acc, a, b):
        return self.emit("madlo", self.fresh(), [acc, a, b])

    def madhi(self, acc, a, b):
        return self.emit("madhi", self.fresh(), [acc, a, b])

    def add(self, a, b):
        return self.emit("add", self.fresh(), [a, b])

    def sub(self, a, b):
        return self.emit("sub", self.fresh(), [a, b])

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


def carry(g, lo, hi, bits=52):
    if g.bound[lo] <= (1 << bits):
        return lo, hi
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


def mul_limbs(g, a, b):
    c = [g.zero() for _ in range(10)]
    for i in range(5):
        for j in range(5):
            c[i + j] = g.madlo(c[i + j], a[i], b[j])
            c[i + j + 1] = g.madhi(c[i + j + 1], a[i], b[j])
    return reduce_columns(g, c)


def sqr_limbs(g, a):
    e = [g.zero() for _ in range(10)]
    for i in range(5):
        for j in range(i + 1, 5):
            e[i + j] = g.madlo(e[i + j], a[i], a[j])
            e[i + j + 1] = g.madhi(e[i + j + 1], a[i], a[j])
    c = [g.add(x, x) for x in e]
    for i in range(5):
        c[2 * i] = g.madlo(c[2 * i], a[i], a[i])
        c[2 * i + 1] = g.madhi(c[2 * i + 1], a[i], a[i])
    return reduce_columns(g, c)


def fe_inputs(prefixes):
    names = ["%s%d" % (p, i) for p in prefixes for i in range(5)]
    return names, [LIMB] * 4 + [TOP]


class Field:
    def __init__(self, name, prefixes):
        names, one = fe_inputs(prefixes)
        self.g = Program(name, names, one * len(prefixes))
        self.cache = {}

    def input(self, prefix):
        return ["%s%d" % (prefix, i) for i in range(5)]

    def is_tight(self, f):
        return all(self.g.bound[x] <= LIMB for x in f[:4]) and self.g.bound[f[4]] <= TOP

    def norm(self, f):
        if self.is_tight(f):
            return f
        key = tuple(f)
        if key in self.cache:
            return self.cache[key]
        g = self.g
        c = list(f)
        for k in range(4):
            c[k], c[k + 1] = carry(g, c[k], c[k + 1])
        if g.bound[c[4]] > TOP:
            over = g.shr(c[4], 48)
            c[4] = g.mask(c[4], M48)
            wide = (g.bound[over] - 1) * K > M52
            c[0] = g.madlo(c[0], over, "cK")
            if wide:
                c[1] = g.madhi(c[1], over, "cK")
            for k in range(4):
                c[k], c[k + 1] = carry(g, c[k], c[k + 1])
        if not self.is_tight(c):
            raise ValueError("norm failed to tighten in %s" % g.name)
        self.cache[key] = c
        return c

    def mul(self, a, b):
        return mul_limbs(self.g, self.norm(a), self.norm(b))

    def sqr(self, a):
        return sqr_limbs(self.g, self.norm(a))

    def big(self, f):
        return any(self.g.bound[x] > 2 ** 60 for x in f)

    def add(self, a, b):
        if self.big(a):
            a = self.norm(a)
        if self.big(b):
            b = self.norm(b)
        return [self.g.add(x, y) for x, y in zip(a, b)]

    def neg(self, b):
        if self.big(b):
            b = self.norm(b)
        c = 1
        while any(c * P_LIMBS[i] < self.g.bound[b[i]] - 1 for i in range(5)):
            c *= 2
        return [self.g.sub(self.g.const(c * P_LIMBS[i]), b[i]) for i in range(5)]

    def sub(self, a, b):
        return self.add(a, self.neg(b))

    def times(self, a, k):
        if k & (k - 1) == 0:
            if self.big(a):
                a = self.norm(a)
            n = k.bit_length() - 1
            return [self.g.shl(x, n) for x in a]
        if k == 3:
            return self.add(a, self.times(a, 2))
        raise ValueError(k)

    def finish(self, groups):
        out = []
        for f in groups:
            out += self.norm(f)
        self.g.outputs = out
        self.g.groups = len(groups)
        return self.g


def build_mul():
    f = Field("fe_mul", "ab")
    g = f.g
    return f.finish([mul_limbs(g, f.input("a"), f.input("b"))])


def build_sqr():
    f = Field("fe_sqr", "a")
    return f.finish([sqr_limbs(f.g, f.input("a"))])


def build_add_fe():
    f = Field("fe_add", "ab")
    return f.finish([f.add(f.input("a"), f.input("b"))])


def build_sub_fe():
    f = Field("fe_sub", "ab")
    return f.finish([f.sub(f.input("a"), f.input("b"))])


def build_neg_fe():
    f = Field("fe_neg", "a")
    return f.finish([f.neg(f.input("a"))])


def build_rhs():
    f = Field("curve_rhs", "a")
    a = f.input("a")
    seven = [f.g.const(7)] + [f.g.zero() for _ in range(4)]
    return f.finish([f.add(f.mul(f.sqr(a), a), seven)])


def build_double():
    f = Field("point_double", "xyz")
    x, y, z = f.input("x"), f.input("y"), f.input("z")
    a = f.sqr(x)
    b = f.sqr(y)
    c = f.sqr(b)
    d = f.times(f.sub(f.sub(f.sqr(f.add(x, b)), a), c), 2)
    e = f.times(a, 3)
    x3 = f.sub(f.sqr(e), f.times(d, 2))
    y3 = f.sub(f.mul(e, f.sub(d, x3)), f.times(c, 8))
    z3 = f.times(f.mul(y, z), 2)
    return f.finish([x3, y3, z3])


def build_madd():
    f = Field("point_madd", "xyzuv")
    x1, y1, z1, x2, y2 = (f.input(p) for p in "xyzuv")
    zz = f.sqr(z1)
    u2 = f.mul(x2, zz)
    s2 = f.mul(y2, f.mul(z1, zz))
    h = f.sub(u2, x1)
    hh = f.sqr(h)
    i = f.times(hh, 4)
    j = f.mul(h, i)
    r = f.times(f.sub(s2, y1), 2)
    v = f.mul(x1, i)
    x3 = f.sub(f.sub(f.sqr(r), j), f.times(v, 2))
    y3 = f.sub(f.mul(r, f.sub(v, x3)), f.times(f.mul(y1, j), 2))
    z3 = f.times(f.mul(z1, h), 2)
    return f.finish([x3, y3, z3, h])


def run(g, values):
    v = dict(values)
    v.update(g.consts)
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
        elif op == "sub":
            if s[0] < s[1]:
                raise SystemExit("%s negative at %s" % (g.name, dst))
            r = s[0] - s[1]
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


N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        m = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (m * m - a[0] - b[0]) % P
    return (x, (m * (a[0] - x) - a[1]) % P)


def ec_mul(k, a):
    out = None
    while k:
        if k & 1:
            out = ec_add(out, a)
        a = ec_add(a, a)
        k >>= 1
    return out


def limbs_of(v):
    return [(v >> (52 * i)) & M52 for i in range(4)] + [v >> 208]


def spread(rng, v):
    if v + P < 2 ** 257 and rng.random() < 0.5:
        v += P
    return limbs_of(v)


def jacobian(rng, point):
    z = rng.randrange(1, P)
    return point[0] * z * z % P, point[1] * z * z * z % P, z


def affine(x, y, z):
    zi = pow(z, P - 2, P)
    return x * zi * zi % P, y * zi * zi * zi % P


def selftest_small(g, cases):
    rng = random.Random(3)
    want = {"fe_add": lambda a, b: a + b, "fe_sub": lambda a, b: a - b, "fe_neg": lambda a: -a,
            "curve_rhs": lambda a: a * a * a + 7}[g.name]
    arity = len(g.inputs) // 5
    for n in range(cases):
        fes = [random_fe(rng, n % 3 if n > 2 else n) for _ in range(arity)]
        values = {}
        for k, fe in enumerate(fes):
            for i in range(5):
                values[g.inputs[5 * k + i]] = fe[i]
        out = run(g, values)
        if not tight(out) or value(out) % P != want(*(value(fe) for fe in fes)) % P:
            raise SystemExit("%s mismatch case %d" % (g.name, n))


def selftest_point(g, cases):
    rng = random.Random(2)
    for n in range(cases):
        p1 = ec_mul(rng.randrange(1, N), G)
        p2 = ec_mul(rng.randrange(1, N), G)
        j1 = jacobian(rng, p1)
        if g.name == "point_double":
            fes, want = [j1[0], j1[1], j1[2]], ec_add(p1, p1)
        elif g.name == "point_madd":
            fes, want = [j1[0], j1[1], j1[2], p2[0], p2[1]], ec_add(p1, p2)
        else:
            raise SystemExit("no test for %s" % g.name)
        values = {}
        for k, v in enumerate(fes):
            for i, limb in enumerate(spread(rng, v)):
                values[g.inputs[5 * k + i]] = limb
        out = run(g, values)
        parts = [out[5 * k:5 * k + 5] for k in range(g.groups)]
        if not all(tight(q) for q in parts):
            raise SystemExit("%s loose output case %d" % (g.name, n))
        got = affine(*(value(q) % P for q in parts[:3]))
        if got != want:
            raise SystemExit("%s mismatch case %d" % (g.name, n))
        if g.groups == 4:
            h = (p2[0] * j1[2] * j1[2] - j1[0]) % P
            if value(parts[3]) % P != h:
                raise SystemExit("%s h mismatch case %d" % (g.name, n))


RUST_OPS = {"madlo": "_mm512_madd52lo_epu64", "madhi": "_mm512_madd52hi_epu64", "add": "_mm512_add_epi64",
            "sub": "_mm512_sub_epi64"}


def slots(g):
    last = {}
    for idx, (op, dst, srcs, imm) in enumerate(g.ops):
        for x in srcs:
            last[x] = idx
    keep = set(g.outputs)
    slot = {}
    free = []
    count = 0
    for idx, (op, dst, srcs, imm) in enumerate(g.ops):
        for x in dict.fromkeys(srcs):
            if x in slot and last.get(x) == idx and x not in keep:
                free.append(slot[x])
        if free:
            slot[dst] = free.pop()
        else:
            slot[dst] = "s%d" % count
            count += 1
    return slot, count


def rust(g, ways):
    prefixes = list(dict.fromkeys(name[0] for name in g.inputs))
    suffix = [""] if ways == 1 else ["_%d" % w for w in range(ways)]
    fe = "Fe" if ways == 1 else "[Fe; %d]" % ways
    name = g.name if ways == 1 else "%s_x%d" % (g.name, ways)
    outs = ", ".join([fe] * g.groups)
    if g.groups > 1:
        outs = "(%s)" % outs
    lines = ["#[inline(always)]", "pub fn %s(%s) -> %s {" % (name, ", ".join("%s: &%s" % (q, fe) for q in prefixes), outs),
             "    unsafe {"]
    used = {}
    for op, dst, srcs, imm in g.ops:
        for x in srcs:
            if x in g.consts:
                used[x] = g.consts[x]
        if op == "and":
            used["k%x" % imm] = imm
    for k, v in sorted(used.items()):
        lines.append("        let %s = _mm512_set1_epi64(0x%x_u64 as i64);" % (k, v))
    for q in prefixes:
        for i in range(5):
            for w, sfx in enumerate(suffix):
                src = "%s[%d]" % (q, i) if ways == 1 else "%s[%d][%d]" % (q, w, i)
                lines.append("        let %s%d%s = %s;" % (q, i, sfx, src))
    slot, count = slots(g)
    for sfx in suffix:
        lines.append("        let (%s): (%s);" % (", ".join("mut s%d%s" % (k, sfx) for k in range(count)), ", ".join(["__m512i"] * count)))

    def ref(x, sfx):
        if x in used:
            return x
        return slot.get(x, x) + sfx

    for op, dst, srcs, imm in g.ops:
        for sfx in suffix:
            if op == "zero":
                expr = "_mm512_setzero_si512()"
            elif op in RUST_OPS:
                expr = "%s(%s)" % (RUST_OPS[op], ", ".join(ref(x, sfx) for x in srcs))
            elif op == "shr":
                expr = "_mm512_srli_epi64::<%d>(%s)" % (imm, ref(srcs[0], sfx))
            elif op == "shl":
                expr = "_mm512_slli_epi64::<%d>(%s)" % (imm, ref(srcs[0], sfx))
            else:
                expr = "_mm512_and_si512(%s, k%x)" % (ref(srcs[0], sfx), imm)
            lines.append("        %s = %s;" % (ref(dst, sfx), expr))
    groups = []
    for k in range(g.groups):
        per = ["[%s]" % ", ".join(ref(o, sfx) for o in g.outputs[5 * k:5 * k + 5]) for sfx in suffix]
        groups.append(per[0] if ways == 1 else "[%s]" % ", ".join(per))
    lines.append("        %s" % (groups[0] if g.groups == 1 else "(%s)" % ", ".join(groups)))
    lines += ["    }", "}"]
    return lines


RUST_HEADER = """use core::arch::x86_64::__m512i;
use core::arch::x86_64::_mm512_add_epi64;
use core::arch::x86_64::_mm512_and_si512;
use core::arch::x86_64::_mm512_madd52hi_epu64;
use core::arch::x86_64::_mm512_madd52lo_epu64;
use core::arch::x86_64::_mm512_set1_epi64;
use core::arch::x86_64::_mm512_setzero_si512;
use core::arch::x86_64::_mm512_slli_epi64;
use core::arch::x86_64::_mm512_srli_epi64;
use core::arch::x86_64::_mm512_sub_epi64;

pub type Fe = [__m512i; 5];
"""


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
    parser.add_argument("--rust", default="")
    a = parser.parse_args()
    programs = [build_mul(), build_sqr()]
    small = [build_add_fe(), build_sub_fe(), build_neg_fe(), build_rhs()]
    points = [build_double(), build_madd()]
    for g in programs:
        selftest(g, a.check)
    for g in small:
        selftest_small(g, a.check)
    for g in points:
        selftest_point(g, max(1, a.check // 20))
    for g in programs + small + points:
        madds = sum(1 for op in g.ops if op[0] in ("madlo", "madhi"))
        print("%s ops %d madd %d ok" % (g.name, len(g.ops), madds))
    if a.gas:
        out = [".text"]
        for g in programs:
            out += [".globl %s" % g.name, ".type %s,@function" % g.name, "%s:" % g.name]
            out += ["    " + line for line in gas(g)]
        out += [".section .rodata", ".align 8", ".Lr: .quad %d" % R, ".Lk: .quad %d" % K,
                ".Lm52: .quad %d" % M52, ".Lm48: .quad %d" % M48, '.section .note.GNU-stack,"",@progbits']
        open(a.gas, "w").write("\n".join(out) + "\n")
    if a.rust:
        out = [RUST_HEADER]
        for g in programs + small + points:
            out += rust(g, 2) + [""]
        open(a.rust, "w").write("\n".join(out).rstrip("\n") + "\n")


if __name__ == "__main__":
    main()
