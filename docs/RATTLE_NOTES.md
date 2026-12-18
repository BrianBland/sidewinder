# Rattle notes

Facts about Rattle (commit in `toolchain/RATTLE_COMMIT`) that shape sidewinder's design. Append as we learn.

## System interface

- System calls are per-call compiler intrinsics in `library/std/src/intrinsics.rt`: read/write/readv/writev, pread64/pwrite64, preadv/pwritev(2), openat, close, fstat, fsync, fdatasync, ftruncate, lseek, renameat2, unlinkat, mkdirat, getdents64, newfstatat, sendmsg, recvmsg, plus futex wait/wake and thread spawn. `std::net` has TCP/UDP.
- There is no `mmap`, `madvise`, `mprotect`, `io_uring_*`, or generic `syscall`. There is no `asm!` and no `core::arch`.
- `asm fn` is verified machine code that can only compute on its arguments: no syscalls, no calls, no push/pop, no ADX/SHA/AES. AVX-512 is 512-bit only, and runs only if both the crate and the program name `x86-64-v4+vbmi2+vnni+vpopcntdq`.
- **An unproved build runs an `asm fn`'s reference body, not its machine code.** So SIMD assembly only pays off in proved builds; benchmark from proved builds.
- C FFI (`unsafe extern "C"`) goes through a register-shuffling adapter on the caller's stack. The image is linked by the system toolchain with libc and Rust std, and libc starts the process. A whole-program verdict with foreign code takes foreign contracts as axioms, but refuses `asm fn` and pointers to `extern "C" fn`. Crate-level proofs still hold.
- Consequence: sidewinder gets crate-level proofs everywhere and treats the whole-binary verdict as out of reach while it uses asm fn + FFI + JIT. The raw-syscall shim (mmap, io_uring, madvise, mprotect) lives behind one small FFI crate with stated contracts.

## Language

- Linear types by default; derive `Drop` for affine. Panics abort with SIGILL. Stack overflow is SIGTRAP.
- Operators `+ - * / << [i] as` are proof obligations, unchecked at run time (unless the Rust dialect). Use `wrapping_*` where wrapping is intended.
- `Simd<T, N>` with N a power of two up to 64; lanes wrap, no proofs needed. Casts to/from floats, integer division and non-literal swizzles go lane by lane at O3.
- No `static mut`, `union`, `repr(packed)`, `include_bytes!`, proc macros, build scripts.
- Generics may be compiled once with runtime type info (Swift-style); monomorphization is an optimization.
- Debug info has function names only; inlined functions show up under their caller in profiles.

## Workflow

- Plain version first, then fast version under the same contract (see upstream `skills/rattle/references/large.md`).
- Split crates at about a thousand lines; each declaration has a fixed AnTT step limit.
- `rattle_binary(..., proved = False, o3 = True, whole_program = True)` for timing during design.

## Verified asm instruction coverage (logic/assembly Mnemonics)

- Present: vpaddq/vpsubq, vpmuludq (32×32→64), vpmullq, vpternlogq, vpsllq/vpsrlq/vpsllvq/vpsrlvq, vpermi2q/vpermt2q, vpshufb, vpcompress, vpopcntq, vplzcntq, vpblendm, vpcmp*, masks, vpdpbusd.
- **Missing: `vprolq`/`vprorq`** (keccak rotates must be shift+shift+ternlog, 3 ops for 1) and **`vpmadd52luq`/`vpmadd52huq` (IFMA)**. So warpseal's 52-bit IFMA field arithmetic can't be expressed today.
- Options: (a) 32-bit-limb Montgomery on vpmuludq: 8 lanes, roughly 2× the instructions of IFMA. (b) Extend the x86 model and the assembly logic with IFMA and rotates in a toolchain patch set. The semantics are small, but they grow the trusted model. Decide once (a) has numbers.
- Portable `Simd<u64, N>` has `mul` (low 64 bits) and no mul-high. Inspect what O3 emits for masked-32-bit products before relying on it.
