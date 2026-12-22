# What is proved

Two different claims, with two different toolchains. Do not merge them when quoting.

## Memory safety: proved, for 71 of 78 crates
- `bazel build` runs the Rattle verifier on every crate in `tools/rattle_green.txt`, and the gate fails if one stops proving. A proved crate has no undefined behaviour, whatever input it is given.
- That does not rule out a panic. The crates are written in Rattle's Rust dialect, where an index out of bounds or an arithmetic overflow stops the process instead of corrupting it. Code that reads untrusted bytes must return an error rather than panic; fuzzing (`tools/fuzz`) is what checks this.
- Seven crates are not proved, because they use raw pointers, kernel-shared rings or direct system calls, or depend on a crate that does: `sysraw`, `uring`, `coil`, `import`, `rootd`, `follow`, `forge`. docs/UNPROVED.md gives the reason and the way out for each. They hold the state store, the state-root engine and the part of the JIT that runs compiled code, so the proofs do not cover how state is stored, nor anything the JIT's machine code does.
- `sys` proves its wrappers over `std::os::linux` with one `.antt` file.
- The driver (`tools/node/driver.rs`) is not a crate and is not proved.

## Functional correctness: nothing is proved
No theorem says that a crate computes the right answer: not that the interpreter follows the EVM specification, not that keccak is keccak. That rests on tests against outside references (docs/ARCHITECTURE.md, Correctness).

## The binary that runs is not the binary that is proved
- The node is built by rustc from the same sources, with `target-cpu=native`. The verifier reads the source, not the machine code, and rustc is trusted. Release builds do not check arithmetic overflow, so what would stop the proved build wraps in the running one; the unit tests, the EEST run and the fuzzers are built with the checks on.
- `keccak`, `secp256k1`, `sha256` and `modexp` have a second implementation behind `cfg(target_feature)`: AVX-512 intrinsics in `keccak`, `secp256k1` and `modexp` (moduli above 384 bits), inline `mulx`/`adcx`/`adox` assembly for the `secp256k1` field, SHA-NI intrinsics in `sha256`. Rattle has no `core::arch` and no `asm!`, so the verifier sees only the portable version. The fast version is checked against the portable one by differential tests and by `tools/fuzz/run.py --compare`, which replays the whole fuzzing corpus through both builds.
