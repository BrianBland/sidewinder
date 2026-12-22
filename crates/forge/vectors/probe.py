import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "probe.rs")
SOURCE = """.intel_syntax noprefix
.text
    push rbx
    mov r8, rdi
    xor eax, eax
    cpuid
    mov [r8+12], eax
    mov eax, 1
    xor ecx, ecx
    cpuid
    mov [r8], ecx
    mov r9d, ecx
    xor ebx, ebx
    cmp dword ptr [r8+12], 7
    jb 1f
    mov eax, 7
    xor ecx, ecx
    cpuid
1:
    mov [r8+4], ebx
    xor eax, eax
    bt r9d, 27
    jnc 2f
    xor ecx, ecx
    xgetbv
2:
    mov [r8+8], eax
    pop rbx
    ret
"""


def main():
    with tempfile.TemporaryDirectory() as directory:
        source = os.path.join(directory, "probe.s")
        with open(source, "w") as out:
            out.write(SOURCE)
        subprocess.run(["as", source, "-o", os.path.join(directory, "probe.o")], check=True)
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", os.path.join(directory, "probe.o"), os.path.join(directory, "probe.bin")], check=True)
        with open(os.path.join(directory, "probe.bin"), "rb") as found:
            code = found.read()
    lines = ["pub const PROBE: [u8; %d] = [" % len(code)]
    for at in range(0, len(code), 16):
        lines.append("    " + ", ".join("0x%02x" % byte for byte in code[at:at + 16]) + ",")
    lines += ["];", ""]
    with open(OUTPUT, "w") as out:
        out.write("\n".join(lines))
    sys.stdout.write("wrote %d bytes of code\n" % len(code))


if __name__ == "__main__":
    main()
