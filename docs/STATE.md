# STATE

Machine-oriented snapshot. Overwrite the "now" sections each session.

## Exists
- Repo rules (AGENTS.md: trunk-only, every commit gate-green, zero deps, no comments, prove all, no tautological tests, private devlog, read-only oracles, subagents never push). Toolchain pin `toolchain/RATTLE_COMMIT` (anthropics/rattle 3237c149) + `toolchain/setup.sh`; `toolchain/rattle` symlink (gitignored) -> `~/work/prior/rattle`.
- `tools/gate.sh [crates...]`: rejects tracked pycache/.pyc/Cargo files and `/home/<user>` paths; Rattle `bazel build`+`bazel test --test_tag_filters=-slow` over `tools/rattle_green.txt` (override `SW_RATTLE_CRATES`); rustc stand-in `tools/rustc_check.py` (workspace `$SW_RUSTC_DIR`, default `/tmp/sw-rustc-gate`); `tools/fixtures/*.sh`.
- docs: ARCHITECTURE, CONVENTIONS (crate template, stand-in rule, byte-string vector rule, green list, per-test 60 s cap, sys/sysraw split, const_eval, **Performance bar**), EVM, STORE (coil v0 format), BUILDER, SCHED, RATTLE_NOTES, RATTLE_PERF, UNPROVED.
- Crates (66 tracked, all Rattle green; `tools/rattle_green.txt`):
  - hashing: keccak, sha256, ripemd160, blake2f, hmac(+hkdf)
  - numbers/codecs: u256, rlp, hex, json, snappy, fastlz, inflate, brotli (dictionary split LOW/HIGH), zstd, ssz, protobuf
  - crypto: secp256k1 (GLV, safegcd, batch recover, compress/decompress, ecdh), p256, bn254, bls12_381, kzg, modexp, aes (bitsliced), aesgcm, chacha20poly1305, x25519
  - chain: types, chainspec (`const_eval`), l1fee, payload (V1-V4, gossip envelope), trie, evm (Osaka interp, journal + read set incl. written fields, 7702), precompiles, native (Base native fast paths), executor (+`speculative.rs`: speculate/commit), eest, derive (Holocene+), stateroot
  - storage: coil v0 (unproved), mdbx (read-only reth DB), staticfile
  - net: enr, discv4, rlpx, ethwire (eth/68+69), discv5 (basev0 EL), multiaddr, multistream, noise, yamux, gossipsub, identify, elnet, clnet
  - rpc: http, jsonrpc, jwt, engine (V3-V5), rpc, rpcserver (proved)
  - system: sys (PROVED, over `std::os::linux`; rustc stand-in `src/standin.rs` behind `cfg(not(feature="rattle"))`), sysraw (unproved: Mapping, HugeArena, ioring, O_DIRECT openat, affinity, futex, names), uring (unproved)
  - build: builder (+`parallel.rs`, `build_with`), poolsim, sched (Block-STM, MV memory, fee credits as commutative deltas; proved whole)
- Untracked in main tree (other-session work, not yet committed): `crates/import`, `tools/import` (mdbx -> coil importer), `crates/rootd`, `tools/rootd` (incremental root; stand-in green; Rattle test pending).
- Local data: `fixtures/large/` (gitignored): `b71990000.jsonl`, `window-71988786.jsonl` (1887 blocks), `prestate/<N>.json` + `prestate/code/`, `overlay.sqlite` (historical state overlay from changesets; reth RPC historical state is wrong mid-pipeline). Static files hold history to ~72.13M.
- Oracles (read-only, never send txs, never write datadirs, never touch mdbx.lck): reth RPC `localhost:18545` (datadir `~/eth/base/reth-data`; Execution stage was 72133979 at 18:33 PT and moving), L1 `localhost:8545` + beacon API.
- Private notes repo `$SIDEWINDER_NOTES` (default `../sidewinder-notes`): DEVLOG.md, prior-art/.

## Verified
- coil mainnet snapshot: full import of Base mainnet state at 72131931 into coil (~/work/coil/mainnet-72131931): 733,423,175 accounts, 8,658,146,539 slots, 77,765,375 storage tries, 0 missing codes, 0 storage-root mismatches; coil-computed root 0x76c660a9...9262 == header root; spot check 10k accounts/absent/slots/absent-slots + 15,779 codes all ok; reth hashed tables unchanged during run. READY marker written. Next: coil read-only open (next-roopen.patch is half of it), then rootd mainnet bench and node sync on coil with per-block state root.
- node: 10,000 consecutive mainnet blocks 72131932..72141931 (317,810 txs, 47,166 Mgas) executed and verified per block on gasUsed/receiptsRoot/logsBloom/blobGasUsed + parent-hash chain vs peer headers, 0 mismatches. State backing: reth RPC at frozen plain state (not coil); no state root yet. Fix found en route: BaseNatives `prewarmed`/`run_native` (B-20 token addresses were warm on first access, 2500 gas off; replay's NativeProbe masked it). docs/NODE.md.
- sched: speculative parallel block execution, 1887/1887 blocks and 61477/61477 txs at 1/4/8/16/31 workers, 0 fallbacks; ~1.95x at 8 workers on a loaded box; fully proved (no unproved scope). Builder speculation currently slower than serial (nonce-chain abort chains). docs/SCHED.md.
- secp256k1: recover 1.8-1.95x faster (5x52, GLV, wNAF-5/15, Strauss, `recover_many` batch inversion); Rattle O3 now ~1.35x faster than old rustc build.
- rootd: incremental state root over coil + frontier; stand-in + Rattle tests vs full HashBuilder recompute; synthetic 4M-account store 10-25 ms/block, keccak-bound; not mainnet-verified (import incomplete).
- EEST v5.4.0 develop 55233/55233 (Cancun/Prague/Osaka); tests@v21.0.3 40161/40161 (`tools/eest/run.py`).
- Replay 71988786..71990672: 1887/1887 blocks, 61477/61477 txs incl. natives (`tools/replay/replay.py --from 71988786 --to 71990672 --offline`).
- sched: same window 1887/1887 equal to serial at 1/4/8/16/31 workers, 0 commit fallbacks, 0 tainted; aggregate 1.54x@4, 1.95x@8, 1.46x@16, 1.77x@31 on host load 115-450 (aborts/tx 0.118@4 .. 0.354@31). Conflicts @8: 99.9% contract state, 0.1% B-20, 0% fee vaults. Builder w/ speculation: identical blocks (22/22) but slower (serial exec p50 28.3 ms; 8 workers 106.5 ms) — nonce-chain abort chains.
- Full state root at 72131931 from mdbx: MATCH 0x76c660a9...6e9262 (733,423,175 accounts, 8,658,146,539 slots, 17.6 min/32 thr).
- staticfile 216k blocks; derive blob channel L1 26656523 -> 170 blocks; elnet 20k live blocks/15.5 s and 2000/2000 post-sys-rewrite smoke (stand-in sys); clnet 757 gossip blocks (24/24 vs public RPC).
- builder/poolsim: 887 native-free blocks rebuild to exact hash; serial build p50 4.3 ms, exec 89%.
- Rattle: all 66 crates build+prove+pass. Unproved: sysraw, uring, coil only (UNPROVED.md).
- rootd (synthetic 4M acct / 6M slots, scalar keccak, 1 thread): 40 acct/500 slot blocks apply p50 10.3 ms p99 12.9; 150/1000 p50 24.2 ms; full-rebuild equals incremental; randomized model tests vs HashBuilder. NOT mainnet-verified.

- evm: block-analysed interpreter (per-block static gas + stack bounds, cached jumpdest/block table, fast PUSH/byte conversions): instr/gas 9.44->6.99 rustc, 8.26->5.55 Rattle O3; window Mgas/s rustc 1231->1613, Rattle O3 1265->1445 (loaded box). EEST 55233/55233 + 40161/40161, replay 1887/1887 on final tree. crates/evmbench + tools/bench. docs/JIT.md.
- net: clnet full-peer 45 s redial -> median 8 peers (max 19); 31 min mainnet soak 9305/9305 blocks, 0 gaps, 0 bad sigs, all match public RPC; elnet backfill 100k blocks in 83 s; Base Sepolia (chain 84532, signer 0xb830b99c..., fork id c6757f44/0) elnet 6000/6000 + clnet 6355 consecutive. Open: dial rate ~3/s needs jitter/backoff above 8 peers. docs/NET.md.
- codecs: scalar fast paths (bulk refill, interleaved Huffman, doubling match copy, word-at-a-time checksums): rustc zstd 1.1-1.5x, inflate 1.4-1.7x, brotli 1.5x, json 1.8x; zstd offset-0 OOB fixed. No AVX-512 kernels yet (reference zstd still 2.7x faster).
- x25519 1.87x (5x51 dedicated squaring; ~= OpenSSL on this box), Poly1305 1.5x (3x44 limbs), ChaCha20 locals; bn254 field oracle vectors.

## Parked patches (not merged; rebase before landing)
- /tmp/claude-1000/patch-jit.patch: tier-1 x86-64 JIT (crates/jit, sysraw ExecArena, evm Tier hooks). Exact vs interpreter on EEST both suites, replay 1887/1887, 8000-program fuzzer, encoder vs GNU as (53 forms); 8.1x on inline-only loops, ~1x on memory-heavy code. Conflicts with the new block-analysed interpreter loop: rebase hooks onto it; never Rattle-built.
- /tmp/claude-1000/patch-j.patch: crates/txpool (+ elnet tx gossip, poolsim feed). insert 557k tx/s, best-iter 263 ns/tx, prepare ~10k tx/s/core (ecrecover-bound). Live Base public gossip: 0 announcements from 16-41 peers (sequencer mempool private). Conflicts with sched in poolsim driver argv + elnet tests.
- /tmp/claude-1000/patch-k-hex-unverified.patch: first functional-correctness contract (hex::encode_into vs spec), trial-checked only. Needs a clause-stripping step in rustc_check.py (design decision) before the pattern spreads. docs/PROOFS.md has statuses.
- ~/work/rattle-fork.patch: 19 AVX-512 mnemonics in the asm model (vprol/vpror[v]{d,q}, vpshl/rd[v]{d,q}, vpmadd52{l,h}uq, vpmultishiftqb), encoding vs gas 1140 cases, semantics vs CPU 11,400 cases 0 mismatches; compiler BUILT at ~/work/rattle-fork/rattle/build/rattle (given-compiler bootstrap, stage4==stage5, sha256 2cf4cef7...; no theorem covers the binary). Next: run fork tests/ + avx512_instructions `turns` proof, then first sidewinder asm fn using vprolq/vpmadd52 is the end-to-end check (rerun if needed: `nice ./bootstrap.sh ~/work/prior/rattle/rattle/build/rattle` in ~/work/rattle-fork/rattle with nightly-2026-08-15 first in PATH). Refinement proof cases, ADX/SHA-NI/VAES/CLMUL/GFNI and zmm codegen not done. Do not adopt until bootstrap + tests pass. ~/work/rattle-fork/SIDEWINDER_ISA.md.
- Import: DONE and verified (see Verified). Do not open the snapshot with the current Store::open read-write path; it is the only copy (1.8 TB, no reflink).

## RATTLE_PERF (docs/RATTLE_PERF.md)
- ns/op Rattle O3 vs rustc native: keccak_f1600 164.9 vs 172.0; keccak256 1088 B 1530 vs 2400; u256 mul_full 4.90 vs 4.34; div 256/247 16.9 vs 25.5; mulmod 63.8 vs 56.6; secp Fe mul 14.5 vs 11.5; recover 47,993 vs 35,549.
- FFI adapter ~1.2 ns/call. Checks in hot kernels ~free. r14/r15 reserved (13 GPRs). Emits mulx/rorx/andn/shlx/lzcnt/bswap; never adcx/adox; u128 wrapping_sub borrow = 40 insns vs 26 for borrowing_sub; mul_wide/reduce_wide not inlined (`#[inline(always)]` -> recover 41.7 us).
- `Simd<u64,8>` = two ymm halves always, no vprolq/vpternlogq (1.13x keccak x8). Proved `asm fn` with `processor = "x86-64-v4+vbmi2+vnni+vpopcntdq"` runs verbatim zmm code (xor8, chi8 proved; vpternlogq 0xd2 lemma). Granularity must be whole permutation+.
- Per-test cap 60 s (`run_tests.sh` arg 4) -> `args = ["300"]` for long tests.
- Prover: `&str` leaf in aggregate fails >=10,000 B; `b"..."` OK to 65,536/leaf; statics <=65,536 scalars; Option-field statics need `const_eval`; shifted consts as literals.

## Performance bar
- Hot paths must beat best human-written implementations, measured. Full Zen 5 ISA (AVX-512 F/DQ/BW/VL/IFMA/VBMI/VBMI2/VPOPCNTDQ/BITALG, GFNI, VAES, VPCLMULQDQ, SHA-NI, ADX, BMI2) via proved `asm fn` + cpuid dispatch + proved fallback; kernels from deterministic generators, autotuned.
- Rattle asm model at 3237c149 lacks vprolq/vprorq, vpshld*/vpshrd*, vpmadd52luq/huq, vpmultishiftqb, adcx/adox, sha256*, vaes*, vpclmulqdq, gf2p8*. Backend never emits zmm. Fork: `~/work/rattle-fork` (git worktree of rattle @3237c149) -> patch `~/work/rattle-fork.patch`, compiler `~/work/rattle-fork/rattle/build/rattle`, doc `~/work/rattle-fork/SIDEWINDER_ISA.md`. Adopt only if whole tree is green under it (toolchain/setup.sh applies patch; RATTLE_COMMIT notes it).

## Machine resource rules (after 18:51 PT global OOM)
- 13 concurrent agents (Bazel JVMs + prover `--threads 12` + cargo -j32 + 6 GB drivers) exhausted 125 GB + 62 GB swap; kernel killed agent runtime, import verification, rootd driver.
- `~/.local/bin/bazel` = wrapper: build/test/run/coverage take one of 4 machine-wide flock slots (`/tmp/claude-1000/bazel-slots`, `SW_BAZEL_SLOTS`), add `--jobs=${SW_BAZEL_JOBS:-10}`, all commands get `--max_idle_secs=300`. Real binary `~/.local/bin/bazelisk-real` (revert: move it back).
- `~/.cargo/config.toml`: `[build] jobs = 8` (new file; delete to revert).
- Per agent: RSS < ~8 GB per process, one heavy job at a time, `nice -n 10`, `bazel shutdown` when done. <=4 concurrent Rattle builds.

## In flight (campaign worktrees; base commit; patch)
Worktrees under `$S=/tmp/claude-1000/-home-brian--t3-scratch-2026-12-18-we-need-to-build-a-3b7d71d7/22bd98ef-d313-485e-be18-f149c671c031/scratchpad` (tmpfs: lost on reboot). Patches `/tmp/claude-1000/patch-<name>.patch`. All: status: pending merge, see agent report.
- wt-e evm (base 5d5ab15 — diff against 5d5ab15, NOT main): interpreter perf (fast hash, jumpdest bitmap, u256 fast paths, pre-decoded blocks), docs/JIT.md design. Must keep EEST 100% + replay 1887/1887.
- wt-f crypto (151df30): secp256k1 field5/fast/g_table (5x52, GLV/wNAF, G table), keccak x8 AVX-512 asm fn + `keccak256_many`, sha256 SHA-NI.
- wt-g node (151df30): crates/node + tools/node; vendored import/rootd snapshots in `reference/` (exclude from patch); sync past 72131931.
- wt-h jit (151df30): crates/jit, `crates/sysraw/src/exec.rs` (PROT_EXEC arena), docs/JIT.md; differential vs interpreter.
- wt-i net (151df30): clnet peering/req-resp, `tools/clnet/soak.py`, Base Sepolia chainspec, docs/NET.md.
- wt-j txpool (151df30): crates/txpool, `crates/elnet/src/gossip.rs`, `crates/poolsim/src/feed.rs`, tools/txpool, docs/TXPOOL.md.
- wt-k proofs (151df30): hex functional proofs (`crates/hex/{proofs,specs}`, `src/codec.rt`, `src/standin.rs`), docs/PROOFS.md; then rlp/ssz/trie.
- wt-l crypto2 (151df30): `tools/gen_mont.py`, `crates/{bn254,bls12_381,p256}/src/mont.rs`, aesgcm/chacha/x25519; `benchl/` (exclude).
- wt-m codec (151df30): zstd/brotli/inflate decode, json structural indexing.
- import: `~/work/coil/mainnet-72131931`, log `~/work/coil/run-72131931.out` (148/256 shards at 18:42; died in large-storage verification at 3366 s). No `~/work/coil/mainnet-72131931.READY` = not verified.

## Known gaps
- Node binary not landed; mainnet sync past 72131931 not demonstrated.
- rootd: 10-25 ms at realistic touched-key counts (p50 124 acct / 904 slots per 2 s block; ~1/10 per 200 ms block) vs few-ms target; keccak-bound (271 ns/perm, HashBuilder ~480 ns/leaf); needs 8-way keccak + sub-frontier batched builder across dirty prefixes. Memory at mainnet (computed): accounts L=1-2 D=7 ~9.5 GB, L=4-32 D=6 ~0.6 GB; storage ~3 GB (L=32) to ~20 GB (L=4). Rattle-unverified constructs (FnMut multi-&mut captures, enum with &mut slice, Vec<Vec<u32>>, sort_by closure).
- rootd coil API asks: per-account slot count/locator; read-only/shared-read open (Store::open currently writes WAL/truncates); bless Frontier TAG_BRANCH=33 + free/reuse + bulk level copy; public inverse ChangeSet for unwind; warm ranged account scan ~1 us/call.
- sched: mutex shards, per-block spawn, condvar wakes; no pinning/hugepage/futex/SIMD validation; builder speculation needs nonce-chain-aware planning; idle-host timings, 100% fill missing.
- secp256k1 recover 48 us Rattle O3 vs 35.5 us rustc vs ~20-25 us libsecp256k1.
- chainspec fork timestamps static (base/base RuntimeUpgradeRegistry); types lacks 0x79 decode / header RLP decode; first-Ecotone-block L1 fee ambiguity.
- clnet held 1-4 peers (peers full).
- mdbx gen.py needs libmdbx source (path gone); vectors converted mechanically.

## Next (priority)
1. Merge pending campaign patches (verify base commit per worktree; apply `git apply --3way`; full gate). wt-e diffs against 5d5ab15.
2. Commit rootd + import once Rattle-green (or stand-in only, not in green list) with UNPROVED rows.
3. Finish import verification -> READY marker -> rootd mainnet bench -> node sync past 72131931 with state root per block.
4. Adopt Rattle ISA fork if green; then IFMA/ADX/SHA-NI/VAES kernels (8-way ecrecover, keccak x8 in rootd/stateroot, VAES-GCM, ADX u256).
5. sched: nonce-chain lanes, pinned workers, hugepage MV memory, futex; builder pre-execution.
6. JIT tier for top ~200 contracts by gas; txpool live; Sepolia; RPC.

## Resume recipe
1. Worktrees: `git -C ~/code/brianbland/sidewinder worktree list`; for each: `git -C <wt> rev-parse --short HEAD` (base) and `git -C <wt> status --short`. If tmpfs was wiped, use `/tmp/claude-1000/patch-*.patch` if present, else the agent reports in the session transcript.
2. Build a patch: `cd <wt> && git add -N <new paths> && git diff <base> -- . ':!fixtures' ':!reference' ':!benchl' > p.patch && git reset -q`. Check `grep '^diff --git' p.patch` touches only expected paths (a wrong base silently reverts newer main commits). Apply in main: `git apply --3way p.patch`; resolve conflicts (docs/UNPROVED.md, docs/STATE.md, tools/rattle_green.txt common).
3. Gate: `C=($(cat tools/rattle_green.txt)); SW_RUSTC_DIR=/tmp/sw-rustc-merge bash tools/gate.sh "${C[@]}"` (full); targeted: `SW_RATTLE_CRATES="evm executor ..." bash tools/gate.sh <crates>`. EEST + replay after evm/executor changes: `tools/eest/run.py`, `python3 -I tools/replay/replay.py --from 71988786 --to 71990672 --offline [--parallel 8]`.
4. Import: inspect `tail ~/work/coil/run-72131931.out`, `ls ~/work/coil/mainnet-72131931`; resume via `tools/import/` (see crates/import); memory-bounded (<12 GB RSS, nice). Write `~/work/coil/mainnet-72131931.READY` with verified root (expect 0x76c660a97c385e0005082b2fc7a84cb41332f676aa286e60f88b62ce24de9262).
5. rootd mainnet bench (after READY): `python3 -I tools/rootd/run.py bench --store ~/work/coil/mainnet-72131931/coil --header 72131931 --account-leaves 1 --storage-leaves 8 --account-hint 733000000 --split 10 --blocks 100 --verify 2` (keep `--threads` low; each worker opens own pool+arena).
6. Rattle fork: `ls ~/work/rattle-fork.patch ~/work/rattle-fork/rattle/build/rattle ~/work/rattle-fork/SIDEWINDER_ISA.md`; trial by pointing a worktree's `toolchain/rattle` at `~/work/rattle-fork` and running the full gate.

## Ready patches (rustc stand-in green, Rattle not yet run; apply onto main then gate)
- /tmp/claude-1000/next-txpool.patch: txpool rebased onto sched (poolsim driver argv: 12 gas_cap, 13 parallel, 14 budget_percent, 15 txpool|direct). Supersedes patch-j.
- /tmp/claude-1000/next-recov.patch: executor `recover_senders` batches all block senders through secp256k1::recover_many; same error semantics/index; node sync inherits it. sched still per-tx.
- /tmp/claude-1000/next-dial.patch: clnet per-peer exponential backoff (45 s -> 15 min, deterministic FNV jitter), global token-bucket dial budget (1/s, burst 8, all outbound dials), pause full-peer redial at >=12 peers until <8. Includes net patch (already on main) context.
- /tmp/claude-1000/next-strip.patch: tools/rustc_check.py strips Rattle clause syntax from `.rt` Rust-dialect modules, so one source is proved and rustc-tested; hex `encode_into` contract with no duplicate standin.
- /tmp/claude-1000/next-jit.patch: JIT rebased onto the block-analysed interpreter; evm/sysraw/executor rustc green, jit 3/5 tests (fuzzer + directed fail on gas). Cause: interpreter charges static gas per block at block entry, JIT charges per op and exits mid-block. Fix: tier handoff only at block boundaries (JIT entry at blocks.lookup(pc) != 0, JIT charges per block with the same OOG/underflow/overflow order as `enter!`, exits only at block ends, TierExit::Step = interpret one block, budget checked per block not per op).
- /tmp/claude-1000/next-roopen.patch: coil `Store::open` fails without `.meta` (no more silent format/truncate) + `Store::create`; callers/tests updated; rustc green. `open_read_only` not written: write paths to gate are open_file O_RDWR|O_CREAT, journal redo + write_meta, CodeStore truncate, WAL O_TRUNC, Frontier save O_CREAT.
- /tmp/claude-1000/next-kmany.patch: keccak256_many, 4 states interleaved as [u64;4] lanes, fully unrolled rounds, ragged lengths; == scalar on 0..1099. rustc native 2.2-2.9x scalar (32 B 9.5 Mh/s), generic x86-64 0.66-0.78x: needs AVX2 enabled in the Rattle build (verify ymm in asm). rootd: make keccak256_batch call it (same signature).
