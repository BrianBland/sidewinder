# sidewinder

An experimental Base node and block builder with no third-party dependencies. It is written in the Rust dialect of [Rattle](https://github.com/anthropics/rattle). The aim is a fast block builder. This page makes no speed claim.

## Status

- **Experimental and days old.** The first commit is from 18 December 2026. Do not put funds or a service behind it.
- **Built by AI agents directed by one engineer.** AI agents wrote the code, most of them Claude: more than 300 commits in the first five days. One person sets the goals and decides what is kept. Do not assume that a person has read every line. [How it is built and reviewed](#how-it-is-built-and-reviewed) says what is relied on instead.
- **Checked against every mainnet block it executes.** For each block the node computes the state root, the receipts root, the logs bloom and the gas used, and compares them with the header. It stops at the first difference.
- It has followed Base mainnet since 19 December 2026, more than 2.1 million blocks. It has never accepted a block whose roots did not match. On 20 December it stopped twice at a block it could not reproduce: a bug in its store had kept a stale copy of a page (fixed in `9572774`). The state was then synced again from the snapshot.
- It has had one kind of user: its authors, on one machine.

## What it does

- Follows Base mainnet at the tip from its own state store (`coil`) and its own incremental state-root engine (`rootd`).
- Syncs from public peers, from a state snapshot or from the genesis block. The genesis path has not reached the tip yet: more than 12.6 million blocks of Base mainnet and 17.6 million of Base Sepolia so far.
- Reads L1 itself (`--l1`): it derives the chain from the batches posted there, and so knows which blocks are safe and finalized without a consensus client. It needs an L1 execution RPC and a beacon node that still has the blobs.
- Serves the Engine API as a sequencer (builds and seals payloads) and as a validator (`newPayload`).
- Executes a block's transactions speculatively on several cores and commits them in order.
- Compiles hot contract code to x86-64. `./sidewinder run` turns the JIT on; the launcher underneath it leaves it off unless given `--jit N`.
- Metrics for Prometheus (`--metrics`): [docs/METRICS.md](docs/METRICS.md).
- JSON-RPC while following or syncing (`--rpc-listen`) and in Engine API mode: the usual `eth_*` reads, `eth_call`, logs, receipts and fee history over the blocks of a disk budget, and state at older blocks over another, both also after a restart. [docs/RPC.md](docs/RPC.md)

## Evidence

Each row is a check that can fail, with the command that runs it. Sizes are as of 23 December 2026.

| Check | Size | Command |
|---|---|---|
| Every followed block reproduces its header: state root, receipts root, bloom, gas | Base mainnet since 19 December 2026, more than 2.1 million blocks | a node started from a snapshot and left running ([docs/NODE.md](docs/NODE.md)); it stops at a difference |
| Sync from genesis with every receipts root checked, and the state root of every block or, far behind the tip, of every 32nd | more than 12.6 million blocks of Base mainnet and 17.6 million of Base Sepolia, both still running | `./sidewinder run --datadir DIR`, with `--network base-sepolia` for Sepolia |
| Ethereum execution spec tests v5.4.0, state tests for Paris to Osaka: on the plain interpreter, on both engines for warm code, and with every block of code compiled by the JIT at its first visit | 58,542 of 58,542 in each of six runs | `EEST_FIXTURES=DIR tools/fixtures/eest.sh` |
| Speculative execution equals serial execution on captured mainnet blocks, also with random read delays | 1,887 blocks, 61,477 transactions | `SW_BASE_RPC=URL python3 tools/replay/replay.py --from 71988786 --to 71990672 --parallel 4`; it needs an archive node once, then `--offline`; `SW_REPLAY_AHEAD=1` adds the delays |
| Fuzzing of every parser of bytes from a peer or a client, of the EVM, and of serial against parallel execution | 36 targets | `python3 -I tools/fuzz/run.py --seconds 20`; `--compare` runs the corpus through the native and the portable build |
| Hostile peers, wrong blocks, invented chains, kills and power cuts at random moments, failing system calls, full disks, too little memory, against a whole node | 38 cases | `python3 -I tools/siege/run.py` |
| Unit tests: official vectors and vectors made by generators kept beside each crate | 81 crates | `python3 -I tools/rustc_check.py` |
| Memory-safety proofs | 74 of 81 crates | `RATTLE_DIR=DIR toolchain/setup.sh`, then `tools/gate.sh` |

- `EEST_FIXTURES` is the `state_tests` directory of `fixtures_develop.tar.gz` from the [v5.4.0 release](https://github.com/ethereum/execution-spec-tests/releases/tag/v5.4.0).
- Not reproducible from this repository: blocks built by the sequencer side were accepted by a base-reth-node validator in a simulated mainnet workload. The harness adapter is not here.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#correctness) lists every check, strongest first.

<!-- performance -->

## What "proved" means

- Rattle's verifier proves memory safety for the portable build of 74 of the 81 crates: no undefined behaviour, whatever the input. The other seven hold the state store, the state-root engine and the code that runs what the JIT compiled.
- Nothing is proved about results. No theorem says the EVM here is the EVM. That rests on the checks above.
- The node that runs is built from the same sources by rustc, not by Rattle, and uses processor-specific code the verifier never reads, the fast interpreter among it. Rattle compiles the whole node too, without proofs for the program as a whole, and every change must replay mainnet blocks correctly under both compilers. [docs/PROOFS.md](docs/PROOFS.md) has the details.

## Quickstart

```
./sidewinder check --datadir DIR
./sidewinder run --network base-sepolia --datadir DIR
```

[docs/QUICKSTART.md](docs/QUICKSTART.md) says what you need, what you will see and where the tested ground ends. Leave `--network` out for Base mainnet. The tests need only stable Rust and Python 3: `python3 -I tools/rustc_check.py`.

## Limits

- Linux on x86-64 only. It was developed on one machine with AVX-512 and NVMe. The portable code paths are tested but not tuned.
- Packed binaries (Linux with glibc; x86-64-v3, x86-64-v4, and v4 with IFMA and VBMI) are built by a workflow when a version tag is pushed, and published as pre-releases with checksums, not signatures.
- JSON-RPC answers state for a window of older blocks up to a budget (`--state-history-gb`), but `eth_getProof` for the head block only. Blocks, logs and receipts are kept on disk from the block the node was first started at with RPC on, up to a budget (`--rpc-history-gb`), after which the oldest go.
- L1 derivation covers Holocene and later rules. The L1 execution node is trusted about which chain is canonical: there is no L1 light client.
- Without `--l1`, the node trusts the sequencer's signature and notices no reorg of L1. It goes back only if a signed block contradicts one of its own.
- A sync from genesis checks every block, but trusts a table of block hashes in this repository for which chain it is on ([docs/FAULTS.md](docs/FAULTS.md)).
- The JIT keeps nothing between runs.
- Nobody has run a sync from genesis to the tip of either network.
- Starting from a snapshot needs an import from another node's database. Only the genesis path starts from nothing.

[docs/STATE.md](docs/STATE.md) is the status page: what works, what does not, what is next.

## How it is built and reviewed

- AI agents write the code, the tests and most of these documents. [AGENTS.md](AGENTS.md) holds the rules they work under.
- A change lands only if `tools/gate.sh` passes: the proofs, the unit tests under both toolchains, the state tests and a short run of every fuzz target. The gate runs on the authors' machine. Where the Rattle toolchain or the fixtures are missing it says so and skips those steps. The hosted CI job runs only the rustc build and the unit tests.
- A test must be able to fail: official vectors, round trips through independent code, differences against a reference node or mainnet data ([docs/CONVENTIONS.md](docs/CONVENTIONS.md)). The fuzzers had to find bugs planted on purpose ([docs/FUZZING.md](docs/FUZZING.md)).
- The last line of defence is the chain itself: a wrong result changes a root, and the node stops.
- The source has no comments. Reasons are in [docs/](docs/).

## Security

Report a vulnerability privately through GitHub: [SECURITY.md](SECURITY.md). Please do not open a public issue for one.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. [THIRD_PARTY.md](THIRD_PARTY.md) lists what comes from other projects and their notices. `toolchain/rattle-isa.patch` is a patch to Rattle and is Apache-2.0 only.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
