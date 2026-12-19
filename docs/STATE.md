# STATE

Progress snapshot for agents. Architecture and results only; machine, path and session details live in the private notes repo (`$SIDEWINDER_NOTES`, OPS.md). Overwrite sections as they change.

## Exists
- Repo rules: AGENTS.md. Toolchain pin `toolchain/RATTLE_COMMIT` + `toolchain/setup.sh`; `toolchain/rattle` symlink is gitignored.
- `tools/gate.sh [crates...]`: hygiene checks, Rattle build+test over `tools/rattle_green.txt` (`SW_RATTLE_CRATES` overrides), rustc stand-in `tools/rustc_check.py` (`SW_RUSTC_DIR`), `tools/fixtures/*.sh`.
- docs: ARCHITECTURE, CONVENTIONS (incl. Performance bar), EVM, JIT, NET, NODE, PROOFS, STORE, BUILDER, SCHED, RATTLE_NOTES, RATTLE_PERF, UNPROVED.
- Crates (all Rattle green):
  - hashing: keccak, sha256, ripemd160, blake2f, hmac(+hkdf)
  - numbers/codecs: u256, rlp, hex, json, snappy, fastlz, inflate, brotli, zstd, ssz, protobuf
  - crypto: secp256k1, p256, bn254, bls12_381, kzg, modexp, aes, aesgcm, chacha20poly1305, x25519
  - chain: types, chainspec, l1fee, payload, trie, evm, precompiles, native, executor, eest, derive, stateroot
  - storage: coil (unproved scope), import (mdbx -> coil bulk import), rootd (incremental state root), mdbx (read-only reth DB), staticfile
  - net: enr, discv4, rlpx, ethwire, discv5, multiaddr, multistream, noise, yamux, gossipsub, identify, elnet, clnet
  - rpc: http, jsonrpc, jwt, engine, rpc, rpcserver
  - system: sys (proved over `std::os::linux`), sysraw (unproved), uring (unproved)
  - build/exec: builder, poolsim, sched, node, evmbench

## Verified
- coil holds Base mainnet state at 72131931 from a one-pass import: 733,423,175 accounts, 8,658,146,539 slots, 77,765,375 storage tries; coil root 0x76c660a9...9262 == header root; spot checks clean.
- coil overlay: `Store::open_overlay` over the read-only mainnet snapshot opens and serves reads and code (keccak-checked) with base files mode 0444.
- node: 10,000 consecutive mainnet blocks 72131932..72141931 (317,810 txs, 47,166 Mgas) match peer headers on gasUsed/receiptsRoot/logsBloom/blobGasUsed + parent chain. State came from RPC, not coil; no state root yet.
- sched: speculative parallel execution equals serial on 1887/1887 blocks, 61477/61477 txs at 1..31 workers; ~1.95x at 8 workers on a loaded host. Conflicts 99.9% contract state.
- EEST 55233/55233 (Cancun/Prague/Osaka) and 40161/40161; replay 71988786..71990672 1887/1887 incl. natives.
- evm block-analysed interpreter: instr/gas 8.26 -> 5.55 (Rattle O3).
- secp256k1 recover 1.8-1.95x faster (5x52, GLV, wNAF, Strauss, batch); x25519 ~OpenSSL; codecs 1.1-1.8x scalar.
- net: clnet 31 min mainnet soak 9305/9305 blocks, 0 gaps; elnet 100k-block backfill in 83 s; Base Sepolia elnet 6000/6000, clnet 6355 consecutive.
- rootd: matches full recompute in randomized tests; synthetic 4M accounts 10-25 ms/block, keccak-bound. Not mainnet-benchmarked.
- builder/poolsim: 887 blocks rebuild to exact hash.

## Known gaps
- End-to-end node: coil overlay + rootd, resumable. Synced 72131932..~72.42M (all roots verified), then follows the tip (--follow): CL gossip payloads -> header/body RLP (keccak block hash, clnet signer check) -> execute -> root -> commit; elnet fills gossip gaps optimistically (gossip proves existence). 20 min live: 6853 blocks, receive->commit p50 16 ms, p90 61 ms. Missing: destroy+recreate in one block (follow::WipedAndRecreated), per-tx sender recovery at tip (recovery not ahead of a just-received block), reorg handling beyond parent-hash candidate choice.
- coil: density 2-3x over design target; synchronous segment doubling; no-steal checkpoints bounded by pool; single writer. Checkpoints run in the background by default (`Config.checkpoint_background`; driver `--sync-checkpoints` restores the old path): the main thread syncs the WAL, copies dirty frames into aligned staging and snapshots meta (free list + pending at snapshot); a thread seals and writes images -> journal -> in-place -> meta over its own io_uring while commits continue. Frames re-dirtied in the window stay dirty (per-frame epoch); only pending frees older than the snapshot are released. Backpressure joins at min(2x dirty threshold, pool/2). A 65K-page checkpoint went from 1.75 s of commit stall to ~0 (2000 cold blocks: wall 22.6 -> 20.5 s).
- rootd: 8-way AVX-512 keccak landed (rustc build); bucket refresh rehashes ~5k storage leaves/block (storage_leaves=32).
- secp256k1 recover still behind libsecp256k1; zstd behind reference.
- Toolchain = rattle 3237c149 + toolchain/rattle-isa.patch: 19 zmm mnemonics in the asm model (vprol*/vpror*, vpshld*/vpshrd*, vpmadd52l/huq, vpmultishiftqb), validated byte-exact vs GNU as and 11,400 differential cases vs the CPU. Gaps: refinement proof not extended for them (agreement rests on differential tests); processor string has no IFMA feature, so IFMA kernels need runtime cpuid dispatch; still missing ADX/SHA-NI/VAES/CLMUL/GFNI/masked forms; backend emits no zmm for Simd.
- sched: builder speculation slower than serial (nonce-chain aborts).

## Measured bottleneck (2000 cold mainnet blocks, 4 GB pool)
exec 41 s: main thread blocked on synchronous page reads 27.8 s (EVM 21.9, rootd 5.8), ~110 us/read at QD1; user CPU ~15 s. Execution misses: slots 85% (35% of all are absent-slot reads), accounts 15%, code 0. Warm tip (16 GB pool): ~47 misses/block. Probe-then-execute with zero guesses: break-even (diverges).

Parallel (`--parallel N`, sched::Parked + follow::CoilSource, 1000 cold blocks): exec phase 9.1 ms/block vs 13.6 sequential; 0 fallbacks, roots match. Mean reads in flight 1.93. Oracle (`--miss-profile`, per-tx misses on the sequential path): ideal cross-tx QD = sum(misses)/sum(worst tx) = 2.38; worst tx holds 37% of a block's misses. Cross-tx parallelism is near its IO ceiling; remaining stall is intra-tx dependent read chains. Probe rounds (zero-guess pre-execution) diverge and lose. Catch-up lookahead (`--lookahead K`: K persistent warm threads run sched::execute_block over sched::Warm for blocks head+1..head+K, sharing Parked cells; waiting cells survive clear(); a warmer goes inert once head reaches its block): parallel phase 9.1 -> 7.3 (K=4) -> 6.3 (K=8) -> 6.0 ms/block (K=16), mean in flight ~3; exec total 12.4 ms/block vs ~20 sequential; rootd+commit now equal to exec (6.4 ms/block, 3.8 of it read stalls). Worker CPU: per-execution bytecode analysis ~38% (no shared analyzed-code cache yet). Handoff cost (replay 1887 blocks, 8 workers, in-memory always-ready source via `SW_REPLAY_SERVED=1`): direct execute_block 5.66 s; served through Parked 8.49 s with condvar handoff, 7.27 s with spin-then-park (workers spin on a per-shard fill generation, fills notify only counted sleepers, server spins on a post counter before sleeping). Remaining ~0.85 ms/block is the single serving thread; next step is a Sync resident-page read path in coil so workers read hits directly and only misses queue.

## Next
1. Break intra-tx read chains: (a) done: lookahead; next: per-key wake instead of shard notify_all, warm during rootd window; (b) tip/builder: prewarm all txs on arrival; (c) learned access prediction per (to, selector)/code hash with mapping-slot templates from KECCAK preimage logging. Prereqs: Sync analyzed-code cache (per-worker clones), persistent worker pool, cache absent slots.
2. rootd: done: apply prefetches every dirty storage/account prefix range (coil prefetch_range) before scanning: apply 6.4 -> 2.8 ms/block, its read stalls 3.75 -> 0.27 (1000 cold blocks). Next: issue the same prefetch from speculative write sets during execution; persist_begin stall (~140 ms per persist: reseal 45, sidecar 25-30, image copy 50-65) -> lazy CoW of touched pages + 8-lane checksum.
3. Restart state (done): clean shutdown runs a final checkpoint, then writes `<overlay>.cover` (coverage bitmap tagged with checkpoint seq; open skips the FIEMAP/SEEK scan) and `<overlay>.sieve` (all sieve filters, 8 lanes, per-filter wide_sum, header last). Both are consumed on load; the sieve image is restored only when the post-replay store lsn and head hash equal the saved ones, so a crash or rewind can never reuse filters that miss later inserts. Warm manifest `<persist>.warm` (<= 256K resident pages) prefetches the hot set while rootd loads.
4. Read patience (sched, `--patience N`, A/B `--patience-toggle-s`, G tag pt): an execution that exhausts N slow waits (spin budget expired) stops parking; further misses post their key and read a placeholder, the execution is tainted and its speculation discarded, and the serial fallback re-executes with the posted keys in flight. Targets single txs with long calldata-derived cold chains (batch transfers: ~1000 misses, ~1 s exec at QD1). Correct by construction (tainted speculations never commit; dependents fail commit-time revalidation).
5. KECCAK256 cache (evm kcache): global direct-mapped seqlocked table (64K sets, atomics) for 32- and 64-byte inputs (mapping and array slot keys); window bench +10% single-thread with one rep.
6. Tip A/B harness: `--parallel-toggle-s` (G tag pw) alternates parallel and sequential execution; H tag ck marks blocks overlapping a background checkpoint.
7. coil sieve (crates/coil/src/sieve.rs): per-contract split-block Bloom filters (12 bits/key, 8 salted lanes in a 256-bit block, indexed straight from keccak slot-key bytes) answer absent-slot reads with no IO. Built incrementally from idle-time scans (Store::sieve_step; Pool::read_run copies resident frames and preads the rest without inserting into the pool), candidates = contracts with the most slot reads needing IO, every EXTENT slot insert feeds live and in-progress filters, any locator leaving EXTENT drops the filter, extent resize restarts the scan. Cold miss mix (2000 blocks): zero slots 36% of keys needing IO; top contracts' extents are multi-GB, so filters complete at the tip, not in catch-up benches. Driver: --sieve-mb, --sieve-step, --sieve-toggle-s (A/B of answering, G-line tag sv). Live A/B: once filters are built, misses 48 -> 15 per block, zero-slot misses 18 -> 3, exec 7-8.5 -> 5.3-5.5 ms; always on now.
8. Envelope prefetch at block arrival (senders, to, access lists); absent-slot filter for hot contracts.
9. JIT block-boundary handoff (next-jit patch) on the same host ABI; IFMA ecrecover; Rattle asm keccak x8.
10. Interpreter tier 2 (docs/JIT.md): window dynamic op mix 130.7M ops for 2.34 Ggas (~4 ns/op); top pairs PUSH2 JUMPI 4.9%, PUSH1 PUSH1 2.9%, PUSH2 JUMP 2.4%, POP POP 2.1%, ISZERO PUSH2 1.8%, PUSH1 SHL 1.7%; top triples ISZERO PUSH2 JUMPI 1.8%, PUSH1 PUSH1 SHL 1.3%, EQ PUSH2 JUMPI 1.1%, PUSH1 SHL SUB 1.0%.
