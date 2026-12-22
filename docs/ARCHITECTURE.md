# Architecture

Terse, machine-oriented. Research and baselines live in the private notes repo (`$SIDEWINDER_NOTES/prior-art`); this file holds decisions.

## Target

- Chain: Base mainnet (8453), with Base Sepolia (84532) as the staging net. Current EVM fork is Osaka (Azul+). Denim is live: 200 ms native blocks, whole-second header timestamps, BaseTime deposit at tx[1], seal offset 150 ms, one-shot builds. **Flashblocks no longer exist.** Everest (0x79 Base tx, EIP-8430) is unscheduled; design for it, implement it later.
- Builder metric: wall time and CPU from payload attributes to sealed block (roots included) for a given pool, and gas/s at fixed quality. Quality: fee revenue and gas included per slot. Baselines: base/base and needlefish replays of the same blocks.
- Baseline numbers for base/base, needlefish and guillotine are in the notes repo.

## Process

One binary, `sidewinder`. Thread roles, each pinned:
- `net`: one io_uring ring per net thread. Runs devp2p (RLPx, eth/68+) and libp2p (noise, yamux, gossipsub v1.1) over the same reactor.
- `exec`: block execution and building, on N worker cores with speculative parallelism.
- `hash`: trie commit and keccak batch service.
- `store`: storage reactor over io_uring. Reads are synchronous to callers via prefetch plus a completion wait. Writes are async: WAL first, then background merges.
- `ingest`: tx decode and sender recovery with batched SIMD ecrecover, run ahead of building.
- `rpc`: HTTP/JSON-RPC and Engine API.

## Crate map (planned; `crates/NAME`)

| Layer | Crates |
|---|---|
| sys | `sys` (FFI raw syscalls: mmap, madvise, mprotect, io_uring_setup/enter/register, socket ops, clock_gettime, sched_setaffinity), `ring` (io_uring SQ/CQ over `sys`), `hugemem` (MAP_HUGETLB / THP arenas) |
| primitives | `bytes`, `hex`, `u256` (4×u64 limbs, proved), `keyed` (seeded folded-multiply hash for all in-memory maps), `keccak` (scalar spec plus batch SIMD `asm fn`), `sha256`, `rlp`, `json` |
| crypto | `secp256k1` (field, scalar, GLV, wNAF; batch SIMD with 32-bit limbs on vpmuludq pending the IFMA decision), `bn254`, `bls12_381`, `kzg`, `p256`, `blake2f`, `ripemd160`, `modexp`, `x25519`, `chacha20poly1305`, `aes` (software, constant time; no AES-NI in asm fn), `hmac` |
| codecs | `snappy`, `brotli` (decode), `zlib` (decode), `fastlz`, `ssz` (payload envelopes) |
| chain | `types` (tx envelopes 0/1/2/3/4/0x7e/0x79, header, receipt, bloom), `chainspec` (fork ladder, constants), `l1fee`, `roots` (ordered trie roots) |
| evm | `evm` (analysis, dispatch schedule, interpreter), `precompiles`, `native` (ActivationRegistry, PolicyRegistry, B-20 factory and tokens, NonceManager, TxContext), `jit` (x86-64 emitter, unproved, behind `sys`) |
| state | `trie` (MPT nodes, sparse trie, batch hasher), `store` (hugepage top-trie arena, flat leaf store, WAL, LSM levels), `import` (reth MDBX read-only reader for HashedAccounts/HashedStorages/Bytecodes) |
| exec | `executor` (block transition, OP rules, system calls), `sched` (speculative parallel executor: MV memory, value validation, conflict prediction) |
| node | `p2p_el` (discv4, RLPx, ECIES, eth), `p2p_cl` (discv5, multistream, noise, yamux, gossipsub, op-stack blocks topic), `engine` (Engine API types), `builder` (pool, ordering, slot loop), `rpc`, `node` (binary) |
| tools | `replay` (fixture replay and diff), `poolsim` (future-block pool), `bench` |

## Correctness ladder (each rung is a gate in `tools/gate.sh` once it exists)

1. Header hash, tx hashes, tx root, receipt root and bloom recomputed from captured blocks.
2. Sender recovery matches the RPC `from` field for every non-deposit tx in the fixtures.
3. EEST state tests (Osaka), plus OP deposit and L1-fee vectors from captured receipts.
4. Stateless replay: execute captured mainnet blocks against prestate or witness fixtures; receipts, gas and logs must match exactly.
5. State root: witness-based post-state root equals the header.
6. Full state import from the local reth DB, with the recomputed root equal to the header root.
7. Follow the tip: gossip v4 blocks plus devp2p fallback, every block executed and checked.
8. Build: replay with the future-block pool, and every built block re-executed by the follower path.

## Performance plan (ordered by expected payoff)

1. State access. Prefetch the sender, recipient, access list and predicted slots for the whole pool ahead of building. Keep a hugepage hot-state cache. Reads must never block the exec core on a cold disk read inside the slot.
2. State root. Run incremental parallel commit while execution proceeds, with an 8-way SIMD keccak per trie level, and hold the top trie levels in a hugepage arena.
3. Pool selection. Build from a precomputed, incrementally maintained order; avoid snapshot construction per build.
4. Speculative parallel execution. Base mainnet conflicts are high, so predict conflicts per (to, selector) and schedule non-conflicting lanes.
5. EVM. Analyzed dispatch with per-block gas and stack batching, fused ops, and a 4-limb TOS in registers where the backend allows. Template JIT for the hot code set, admitted deterministically by code hash.
6. Crypto. Batched ecrecover for ingest, the keccak cache, and SIMD keccak.

## Open decisions

- IFMA and rotate instructions for the verified asm: patch the Rattle x86 model, or use 32-bit limbs. Decide with numbers.
- How to read the local reth MDBX while that node is live: a consistent read, or a frozen copy. Disk budget is about 1.9 TB.
- io_uring through FFI on the hot path versus batching through the shim. Measure the adapter cost.
