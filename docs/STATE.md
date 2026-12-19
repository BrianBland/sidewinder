# STATE

Machine-oriented snapshot. Overwrite the "now" sections each session.

## Exists
- Repo rules (AGENTS.md), toolchain pin plus `toolchain/setup.sh`, Bazel module skeleton (untested under Rattle).
- `tools/gate.sh [crates...]`: Rattle build+test when `build/rattle` exists, always the rustc stand-in (`tools/rustc_check.py`), then `tools/fixtures/*.sh`. Stand-in mode is the only working mode until bootstrap finishes.
- `tools/capture.py`: blocks, raw txs, receipts, optional prestate from local RPC into JSONL. Fixture `fixtures/large/b71990000.jsonl` (20 mainnet blocks, gitignored). Several `gen.py` generators read it.
- docs: ARCHITECTURE, CONVENTIONS (crate template, stand-in rule, vector rule), EVM, STORE (coil), RATTLE_NOTES, UNPROVED.
- Wave A crates (Rust dialect, rustc stand-in green, never Rattle-compiled):
  - hashing: keccak, sha256, ripemd160, blake2f, hmac (+hkdf)
  - numbers/codecs: u256, rlp, hex, json, snappy, fastlz, inflate, brotli, zstd (dictionaries), ssz, protobuf
  - crypto: secp256k1 (GLV, safegcd, batch recover, compress/decompress), p256, bn254, bls12_381, kzg, modexp, aes (bitsliced), aesgcm, chacha20poly1305, x25519
  - chain: types, chainspec, l1fee, payload (V1-V4, gossip envelope), trie (HashBuilder, sparse, proofs), evm (Osaka interpreter, journal + read set, 7702)
  - storage: coil v0 (see STORE.md "Implemented"), mdbx (read-only reth DB), staticfile (reth NippyJar: headers/txs/receipts/senders; 216k mainnet blocks verified: header hash, tx root, receipts root)
  - net: enr, discv4, rlpx, ethwire (eth/68+69, Base fork id), discv5 (basev0 for EL), multiaddr, multistream, noise (+libp2p identity), yamux, gossipsub, identify
  - rpc: http, jsonrpc, jwt, engine (Base engine API V3-V5), rpc (dispatcher), rpcserver (poll loop)
  - system: sys (FFI over libc `syscall`, mmap/HugeArena, time, thread, file, net incl. poll/sendto/recvfrom), uring
- Local data sources: node RPC serves plain historical state for blocks ~71988785..71990672 only (window may move); `fixtures/large/window-71988786.jsonl` holds block data for that window; static files hold all history to ~72.13M.
- Private notes repo `$SIDEWINDER_NOTES` (default `../sidewinder-notes`).

## In flight
- Rattle bootstrap: `~/work/prior/rattle/rattle/bootstrap.sh`, log `~/work/prior/rattle-bootstrap.log`, output `build/rattle`. Started 2026-12-18 ~15:05 PT.
- Local Base node (reth, `localhost:18545`) still in MerkleExecute; prestate and executionWitness RPCs fail until done.
- Agent-authored, not yet landed: native (Base stateful precompiles), precompiles + executor + tools/replay (RPC-state iterative prestate capture), eest runner, derive (L1 derivation), clnet (live CL gossip), elnet (live EL backfill).

## Known gaps
- chainspec fork timestamps are static; base/base has a `RuntimeUpgradeRegistry` driven by an L1 upgrade signal.
- types: no 0x79 Base tx decode, no header RLP decode.
- First-Ecotone-block L1 fee pricing differs across references (see l1fee `empty_ecotone_scalars`).
- secp256k1 recover ~65 us (rustc release): wave B target (5x52 lazy reduction, sqr, 8-lane vpmuludq batch).
- p256 ~93 us verify; bn254 unmeasured; aes single-block pays a 4-block batch.

## Next
1. When `build/rattle` exists: hello-world crate (prove plus run), then `bazel build //crates/...`; fix dialect issues crate by crate (each agent report lists its unverified constructs; common: inherent methods named like trait methods, const tuple slices, `u128` div, static nested arrays, `pub use`).
2. Probes: FFI adapter ns/call; `Simd<u64,8>` O3 codegen; AVX-512 `asm fn` toy.
3. Land in-flight crates; then state-root over coil+trie, importer (mdbx hashed state -> coil), node binary wiring (elnet backfill + clnet tip + executor + coil), poolsim + builder (docs/BUILDER.md), sched, jit.
