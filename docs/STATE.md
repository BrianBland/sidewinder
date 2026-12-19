# STATE

Machine-oriented snapshot. Overwrite the "now" sections each session.

## Exists
- Repo rules (AGENTS.md), toolchain pin plus `toolchain/setup.sh`, Bazel module skeleton (untested under Rattle).
- `tools/gate.sh [crates...]`: Rattle build+test when `build/rattle` exists, always the rustc stand-in (`tools/rustc_check.py`), then `tools/fixtures/*.sh`. Stand-in mode is the only working mode until bootstrap finishes.
- `tools/capture.py`: blocks, raw txs, receipts, optional prestate from local RPC into JSONL. Fixture `fixtures/large/b71990000.jsonl` (20 mainnet blocks, gitignored). Several `gen.py` generators read it.
- docs: ARCHITECTURE, CONVENTIONS (crate template, stand-in rule, vector rule), EVM, STORE (coil), RATTLE_NOTES, UNPROVED.
- Wave A crates (Rust dialect, rustc stand-in green, never Rattle-compiled):
  - hashing: keccak, sha256, ripemd160, blake2f, hmac (+hkdf)
  - numbers/codecs: u256, rlp, hex, json, snappy, fastlz
  - crypto: secp256k1 (GLV, safegcd, batch recover), p256, bn254, modexp, aes (bitsliced, CTR), chacha20poly1305, x25519
  - chain: types (tx/header/receipt decode+encode, roots: rung 1 and rung 2 pass on mainnet fixtures in tests), chainspec (forks, 80 features, base fee, Denim schedule, BaseTime), l1fee
  - system: sys (FFI over libc `syscall`, mmap/HugeArena, time, thread, file, net), uring (raw io_uring ring)
- Private notes repo `$SIDEWINDER_NOTES` (default `../sidewinder-notes`).

## In flight
- Rattle bootstrap: `~/work/prior/rattle/rattle/bootstrap.sh`, log `~/work/prior/rattle-bootstrap.log`, output `build/rattle`. Started 2026-12-18 ~15:05 PT.
- Local Base node (reth, `localhost:18545`) still in MerkleExecute; prestate and executionWitness RPCs fail until done.
- Agent-authored, not yet landed: evm, bls12_381+kzg, brotli+inflate, trie, mdbx, libp2p (protobuf, multistream, yamux, noise, gossipsub, multiaddr), devp2p (enr, discv4, rlpx, ethwire), discv5+aesgcm, ssz+payload.

## Known gaps
- chainspec fork timestamps are static; base/base has a `RuntimeUpgradeRegistry` driven by an L1 upgrade signal.
- types: no 0x79 Base tx decode, no header RLP decode.
- First-Ecotone-block L1 fee pricing differs across references (see l1fee `empty_ecotone_scalars`).
- secp256k1 recover ~65 us (rustc release): wave B target (5x52 lazy reduction, sqr, 8-lane vpmuludq batch).
- p256 ~93 us verify; bn254 unmeasured; aes single-block pays a 4-block batch.

## Next
1. When `build/rattle` exists: hello-world crate (prove plus run), then `bazel build //crates/...`; fix dialect issues crate by crate (each agent report lists its unverified constructs; common: inherent methods named like trait methods, const tuple slices, `u128` div, static nested arrays, `pub use`).
2. Probes: FFI adapter ns/call; `Simd<u64,8>` O3 codegen; AVX-512 `asm fn` toy.
3. Land in-flight crates; then precompiles, native (Base stateful precompiles), executor, EEST runner, coil store, poolsim, engine, builder.
