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
- Rattle checks the portable Montgomery arithmetic, group operations, subgroup checks, Miller loops and final exponentiation in `bn254` and `bls12_381`. It also checks the KZG verifier and its fixed line tables for memory safety. The mathematical identities and the trusted setup values rely on differential tests and the independent Python vector generators.
- On x86-64 the ADX/BMI2 Montgomery kernels and AVX-512 IFMA paths are rustc-only. The latter process eight subgroup checks or Miller inputs together and pack the coefficients of cyclotomic squares into lanes. The native tests compare arithmetic with portable products, compare packed Miller loops with scalar loops, and exercise invalid and exceptional points. The build selects these paths by target features.

## Pairing arithmetic bounds

`tools/pairings/generate.py` emits the native arithmetic in both curve crates. Run it from the checkout with `python3 -I tools/pairings/generate.py`. The individual curve and KZG vector generators supply scalar constants and fixed Miller lines.

- For the word Montgomery kernels let R be 2^256 or 2^384. Each operand is below 2p, including the unreduced sums used in quadratic extension products. Both primes satisfy 4p < R. A reduction gives less than p + 4p²/R < 2p. The partial accumulator after each word is below a + p < 3p, so the two high words can be added without overflow. One conditional subtraction suffices at the end.
- For IFMA let B = 2^52 and R = B^n, with n = 5 or 8. Each product column sums at most 4n low or high halves and the carry. The bound (4n + 2)B fits in a word. Inputs and outputs cross the two Montgomery domains by multiplying by the destination radix modulo p.
- BN254 addition subtracts 2p and subtraction takes the ordinary difference. Each result lies in (-2p, 2p) before correction. The sign carry selects the addition of 2p, so digits can remain uncarried until the next multiply.
- BLS uses signed sums of reduced products. Before each multiply, adding 1024p and propagating signed carries gives an operand below 2048p. A product is below p + (2048p)²/R. The generator counts contributions through the point, tower and packed cyclotomic formulas. A quadratic product contributes at most three terms per coefficient. Packed squaring grows the bound from t to 36 + 2t and multiplies by one after every third square to reset it. The tests exercise both signs at 512 times (2p − 1).
- For BN254 scalar splitting, u = 2x + 1 and v = 6x² + 2x. The generator checks r = u² + uv + v², the generator image for the eigenvalue u/v, and the reciprocal rounding error. Each of the two rounded coefficients differs from its exact value by less than one. Each signed residual therefore has magnitude below v + 2u < 2^127. The odd multiples are computed on a scaled curve where the double has unit denominator. Accumulating the ratios of consecutive Z coordinates backwards gives one common denominator, restored after the signed additions.
- The BLS small MSM path assumes subgroup membership. It first reduces the 256-bit scalar modulo r, then divides into four digits in base |x|. On G1, negative beta endomorphism acts as x². On G2, negative psi acts as |x|. General scalar multiplication remains available for arbitrary curve points.
- KZG checks the product for (C − yG1 + zπ, −G2) and (π, [τ]G2). Both G2 values are fixed, nonzero subgroup elements. The generator normalizes each line to have unit y coefficient. The omitted extension-field factors disappear in final exponentiation. If either G1 input is infinity, the equation holds exactly when both are infinity.
