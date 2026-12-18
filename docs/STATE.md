# STATE

Machine-oriented snapshot. Overwrite the "now" sections each session.

## Exists
- Repo rules (AGENTS.md), toolchain pin plus `toolchain/setup.sh`, Bazel module skeleton (untested).
- `tools/capture.py`: pulls blocks, raw txs, receipts and optional prestate from local RPC into JSONL. Fixture `fixtures/large/b71990000.jsonl` holds 20 mainnet blocks (gitignored).
- Private notes repo `$SIDEWINDER_NOTES` (default `../sidewinder-notes`): `DEVLOG.md`, `prior-art/{guillotine,needlefish,base-builder,base-protocol}.md`.
- `docs/ARCHITECTURE.md`: decisions, crate map, correctness ladder, perf plan.
- `docs/RATTLE_NOTES.md`: language and toolchain facts and gaps.

## In flight
- Rattle bootstrap: `~/work/prior/rattle/rattle/bootstrap.sh`, log `~/work/prior/rattle-bootstrap.log`, output `build/rattle`. Started 2026-12-18 ~15:05 PT.
- The local Base node is finishing its MerkleExecute stage (about 2 h from 15:20 PT). State RPCs (prestate, executionWitness) fail until it finishes.

## Next
1. When `build/rattle` exists: hello-world crate in this module (prove plus run), time the build, check bazelrc needs.
2. Probe: FFI raw-syscall shim (`mmap`, `clock_gettime`), adapter ns/call; `Simd<u64,8>` codegen at O3; `asm fn` AVX-512 toy.
3. Crates `u256`, `keccak`, `rlp`, `hex`, `json` (plain and proved), then rung 1 of the correctness ladder on the fixtures.
4. `secp256k1` plain, then rung 2.
