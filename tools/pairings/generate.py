from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BN = 4965661367192848881
BLS = -0xd201000000010000
CURVES = {
    "bn254": 36 * BN**4 + 36 * BN**3 + 24 * BN**2 + 6 * BN + 1,
    "bls12_381": (BLS - 1)**2 * (BLS**4 - BLS**2 + 1) // 3 + BLS,
}


def scalar(p):
    n = (p.bit_length() + 63) // 64
    assert 4 * p < 1 << (64*n)
    inverse = -pow(p, -1, 1 << 64) % (1 << 64)
    regs = [f"r{i+8}" for i in range(n+1)]
    ops = []
    for i in range(n):
        ops.append(f"mov rdx, [rsi + {8*i}]")
        if i == 0:
            ops.append(f"mulx {regs[1]}, {regs[0]}, [rdi]")
            for j in range(1, n):
                ops.append(f"mulx {regs[j+1]}, rax, [rdi + {8*j}]")
                ops.append(("add " if j == 1 else "adc ") + f"{regs[j]}, rax")
            ops.append(f"adc {regs[n]}, 0")
        else:
            ops.append(f"xor {regs[n]}, {regs[n]}")
            for j in range(n):
                ops += [f"mulx rcx, rax, [rdi + {8*j}]", f"adcx {regs[j]}, rax", f"adox {regs[j+1]}, rcx"]
            ops += ["mov eax, 0", f"adcx {regs[n]}, rax"]
        ops += [f"movabs rdx, {inverse:#x}", f"imul rdx, {regs[0]}", "xor eax, eax"]
        for j in range(n):
            ops += [f"mulx rcx, rax, [r15 + {8*j}]", f"adcx {regs[j]}, rax", f"adox {regs[j+1]}, rcx"]
        ops += ["mov eax, 0", f"adcx {regs[n]}, rax"]
        regs = regs[1:] + regs[:1]
    result = ", ".join(f"w{i}" for i in range(n))
    lines = ["use crate::constants::FP_MODULUS;", "use core::arch::asm;", "",
             "#[inline(always)]", f"pub fn product(a: &[u64; {n}], b: &[u64; {n}]) -> [u64; {n}] {{",
             f"    let ({result}): ({', '.join(['u64'] * n)});", "    unsafe {", "        asm!("]
    lines += [f'            "{op}",' for op in ops]
    lines += ['            in("rdi") a.as_ptr(),', '            in("rsi") b.as_ptr(),',
              '            in("r15") FP_MODULUS.as_ptr(),']
    lines += [f'            out("{reg}") _,' for reg in ["rax", "rcx", "rdx", regs[n]]]
    lines += [f'            out("{regs[i]}") w{i},' for i in range(n)]
    lines += ["            options(pure, readonly, nostack),", "        );", "    }", f"    [{result}]", "}"]
    return "\n".join(lines) + "\n"


for name, p in CURVES.items():
    directory = ROOT / "crates" / name / "src"
    (directory / "adx.rs").write_text(scalar(p))


def digits(value, n, width):
    assert 0 <= value < 1 << (n * width)
    return [value >> (i * width) & ((1 << width) - 1) for i in range(n)]


def check_bounds(p, n, bias):
    radix = 1 << (52 * n)
    assert (4*n + 2) * 2**52 < 2**64
    if not bias:
        assert 4*p < radix
        assert 8 * 2**52 < 2**63
        return
    quad = 3
    point = 9 * quad
    sextic = quad + 2 * (3 * quad)
    shifted = 2 * 4 * quad
    square = 2 * sextic + shifted
    line = 3 * (3 * quad)
    tower = max(square, line)
    loose = max(2 * point, 2 * 2 * 3 * tower)
    z = 1
    for _ in range(3):
        loose = max(loose, 6 * z)
        z = 3 * (4 * quad) + 2 * z
        loose = max(loose, 2 * z)
    assert loose < bias
    assert (loose + 2) * 2**52 < 2**63
    high = 2 * bias * p
    assert high < radix and loose * (p + high**2 // radix + 1) < bias * p


def vector(name, p):
    n = (p.bit_length() + 51) // 52
    words = (p.bit_length() + 63) // 64
    radix = 1 << (n * 52)
    bn = name == "bn254"
    factor = digits(radix % p, words, 64)
    bias = 0 if bn else 1024
    check_bounds(p, n, bias)
    combine = """            let mut carry = _mm512_setzero_si512();
            for i in 0..N {
                let difference = if subtract {
                    _mm512_sub_epi64(self.0[i], b.0[i])
                } else {
                    let sum = _mm512_add_epi64(self.0[i], b.0[i]);
                    _mm512_sub_epi64(sum, _mm512_set1_epi64(2 * P[i]))
                };
                let word = _mm512_add_epi64(difference, carry);
                out.0[i] = _mm512_and_si512(word, _mm512_set1_epi64(MASK));
                carry = _mm512_srai_epi64::<52>(word);
            }
            out.0[N-1] = _mm512_add_epi64(out.0[N-1], _mm512_slli_epi64::<52>(carry));
            for i in 0..N {
                let correction = _mm512_and_si512(carry, _mm512_set1_epi64(2 * P[i]));
                out.0[i] = _mm512_add_epi64(out.0[i], correction);
            }""" if bn else """            for i in 0..N {
                out.0[i] = if subtract {
                    _mm512_sub_epi64(self.0[i], b.0[i])
                } else {
                    _mm512_add_epi64(self.0[i], b.0[i])
                };
            }"""
    xi = """        let nine = self.twice().twice().twice().add(self);
        Self(nine.0.sub(self.1), nine.1.add(self.0))""" if bn else """        Self(self.0.sub(self.1), self.0.add(self.1))"""
    values = dict(MODULE="fp6" if bn else "fp12", XI=xi, N=n, P=digits(p, n, 52), BIAS=digits(bias*p, n, 52), WORDS=words,
                  INV=(-pow(p, -1, 1 << 52)) % (1 << 52), FIELD="0" if bn else "limbs",
                  FACTOR=f"Fp({factor})" if bn else f"Fp {{ limbs: {factor} }}", COMBINE=combine)
    template = Path(__file__).with_name("ifma.rs.in").read_text()
    for key, value in values.items():
        template = template.replace(f"@{key}@", str(value))
    template += Path(__file__).with_name("cyclotomic.rs.in").read_text()
    return template


for name, p in CURVES.items():
    directory = ROOT / "crates" / name / "src"
    (directory / "ifma.rs").write_text(vector(name, p))
