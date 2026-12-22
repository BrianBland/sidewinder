FOLD = (1 << 32) + 977
INPUT = ["r8", "r9", "r10", "r11"]
LOW = ["r8", "r12", "r13", "r14"]
HIGH = ["r15", "r9", "r10", "r11"]
A = ["[rdi]", "[rdi + 8]", "[rdi + 16]", "[rdi + 24]"]


def accumulate(sources, dest, lo, hi):
    zero = {"rax": "eax", "rdi": "edi"}[lo]
    yield f"xor {zero}, {zero}"
    for i, source in enumerate(sources):
        upper = hi if i < 3 else dest[4]
        yield f"mulx {upper}, {lo}, {source}"
        yield f"adcx {dest[i]}, {lo}"
        if i < 3:
            yield f"adox {dest[i + 1]}, {hi}"
    yield f"mov {zero}, 0"
    yield f"adox {dest[4]}, {lo}"
    yield f"adcx {dest[4]}, {lo}"


def reduce(high, top, lo, hi):
    yield f"movabs rdx, {FOLD:#x}"
    yield from accumulate(high, LOW + [top], lo, hi)
    yield f"mulx {hi}, {lo}, {top}"
    yield f"add r8, {lo}"
    yield f"adc r12, {hi}"
    yield "jnc 3f"
    yield "adc r13, 0"
    yield "adc r14, 0"
    yield "jnc 3f"
    yield "add r8, rdx"
    for limb in LOW[1:]:
        yield f"adc {limb}, 0"
    yield "3:"


def product():
    wide = LOW + HIGH
    yield "mov rdx, r8"
    yield "mulx r12, r8, [rdi]"
    for i in range(1, 4):
        yield f"mulx {wide[i + 1]}, rax, {A[i]}"
        yield f"{'add' if i == 1 else 'adc'} {wide[i]}, rax"
    yield "adc r15, 0"
    for i in range(1, 4):
        yield f"mov rdx, {INPUT[i]}"
        yield from accumulate(A, wide[i:i + 5], "rax", "rcx")
    yield from reduce(HIGH, "r15", "rax", "rcx")


def square(repeat):
    if repeat:
        yield "2:"
    cross = ["r12", "r13", "r14", "r15", "rax", "rcx"]
    yield "xor edi, edi"
    yield "mov rdx, r8"
    yield "mulx r13, r12, r9"
    yield "mulx r15, r14, r11"
    yield "mov rdx, r10"
    yield "mulx rcx, rax, r11"
    for i, j in [(2, 0), (2, 1), (3, 1)]:
        if j:
            yield f"mov rdx, {INPUT[i]}"
        yield f"mulx rdx, rdi, {INPUT[j]}"
        yield f"adcx {cross[i + j - 1]}, rdi"
        yield f"adox {cross[i + j]}, rdx"
    yield "mov edi, 0"
    yield "adcx rax, rdi"
    yield "adox rcx, rdi"
    yield "adc rcx, 0"
    yield "xor edi, edi"
    for i, limb in enumerate(INPUT):
        yield f"mov rdx, {limb}"
        yield f"mulx rdx, {'rdi' if i else 'r8'}, rdx"
        if i:
            x = cross[2 * i - 1]
            yield f"adcx {x}, {x}"
            yield f"adox {x}, rdi"
        if i < 3:
            x = cross[2 * i]
            yield f"adcx {x}, {x}"
            yield f"adox {x}, rdx"
    yield "mov r9d, 0"
    yield "adcx r9, rdx"
    yield "mov edi, 0"
    yield "adox r9, rdi"
    yield from reduce(cross[3:] + ["r9"], "r10", "rdi", "r10")
    for target, limb in zip(INPUT[1:], LOW[1:]):
        yield f"mov {target}, {limb}"
    if repeat:
        yield "dec esi"
        yield "jnz 2b"


def linear(op):
    carry = "adc" if op == "add" else "sbb"
    for i in range(4):
        yield f"{op if i == 0 else carry} {{r{i}}}, {{b{i}}}"
    yield "mov {t:e}, 0"
    yield "cmovc {t}, {k}"
    yield f"{op} {{r0}}, {{t}}"
    yield "jnc 2f"
    for i in range(1, 4):
        yield f"{carry} {{r{i}}}, 0"
    yield "jnc 2f"
    yield f"{op} {{r0}}, {{k}}"
    yield "2:"


def kernel(name, instructions, bindings):
    args = "a: &[u64; 4]"
    if name in ("add", "sub", "mul"):
        args += ", b: &[u64; 4]"
    if name == "sqr_times":
        args += ", count: u32"
    print("#[inline(always)]")
    print(f"pub fn {name}({args}) -> [u64; 4] {{")
    if name == "sqr_times":
        print("    if count == 0 {\n        return *a;\n    }")
    source = "b" if name == "mul" else "a"
    print(f"    let [mut r0, mut r1, mut r2, mut r3] = *{source};")
    print("    unsafe {\n        asm!(")
    for inst in instructions:
        print(f'            "{inst}",')
    for binding in bindings:
        print(f"            {binding},")
    memory = "readonly" if name == "mul" else "nomem"
    print(f"            options(pure, {memory}, nostack),")
    print("        );\n    }\n    [r0, r1, r2, r3]\n}\n")


def generate():
    print("use core::arch::asm;")
    print("use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};\n")
    print(f"const FOLD: u64 = {FOLD:#x};\n")
    for op in ["add", "sub"]:
        bindings = [f"r{i} = inout(reg) r{i}" for i in range(4)]
        bindings += [f"b{i} = in(reg) b[{i}]" for i in range(4)]
        kernel(op, linear(op), bindings + ["k = in(reg) FOLD", "t = out(reg) _"])
    scratch = [f'out("{reg}") _' for reg in ["rax", "rcx", "rdx", "r15"]]
    bindings = ['in("rdi") a.as_ptr()', 'inout("r8") r0']
    for i in range(1, 4):
        bindings += [f'inout("{INPUT[i]}") r{i} => _', f'out("{LOW[i]}") r{i}']
    kernel("mul", product(), bindings + scratch)
    for repeat in [False, True]:
        bindings = [f'inout("{reg}") r{i}' for i, reg in enumerate(INPUT)]
        if repeat:
            bindings.append('inout("esi") count => _')
        bindings += [f'out("{reg}") _' for reg in ["rdi"] + LOW[1:]]
        kernel("sqr_times" if repeat else "sqr", square(repeat), bindings + scratch)
    print("""#[inline(always)]
pub fn fetch(entry: &[u64; 8]) {
    unsafe { _mm_prefetch::<_MM_HINT_T0>(entry.as_ptr() as *const i8) }
}""")


if __name__ == "__main__":
    generate()
