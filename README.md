# sidewinder

An experimental Base node and block builder with no third-party dependencies. It is written in the Rust dialect of [Rattle](https://github.com/anthropics/rattle). The aim is a fast block builder.

## Status

- **Experimental, unaudited software.** Nobody has audited it, and the first commit is from 18 December 2026. Do not put funds or a service behind it.
- **Checked against every mainnet block it executes.** For each block the node computes the state root, the receipts root, the logs bloom and the gas used, and compares them with the header. It stops at the first difference.
- It has followed Base mainnet since 19 December 2026, more than 5.8 million blocks. It has never accepted a block whose roots did not match.
- It has had one kind of user: its authors, on one machine.

## What it does

- Follows Base mainnet at the tip from its own state store (`coil`) and its own incremental state-root engine (`rootd`).
- Syncs from public peers, from a state snapshot or from the genesis block.
- Reads L1 itself: it derives the chain from the batches posted there, and so knows which blocks are safe and finalized without a consensus client. With `--checkpoint ROOT` it reads L1 straight from Ethereum's own network, checked by a light client, with no Ethereum node at all. An L1 node of yours can be one of the peers it reads from (`--l1-peer`).
- Runs an Ethereum node as well (`--network ethereum`, `sepolia`, `hoodi`; blocks from Prague on) with its own consensus client, or with yours over the Engine API. Run beside a Base node it is where that reads L1 from, with nothing else installed. The first sync needs the Amsterdam fork: Sepolia and Hoodi have it, Ethereum mainnet gets it on 2027-01-26, and until then Base mainnet reads L1 from its network. This part is new: experimental and unaudited like the rest, and it has followed no network for long yet. [docs/ETHEREUM.md](docs/ETHEREUM.md)
- Serves the Engine API as a sequencer (builds and seals payloads) and as a validator (`newPayload`).
- Executes a block's transactions speculatively on several cores and commits them in order.
- Compiles hot contract code to x86-64.
- Metrics for Prometheus (`--metrics`): [docs/METRICS.md](docs/METRICS.md).
- JSON-RPC while following or syncing (`--rpc-listen`) and in Engine API mode: the usual `eth_*` reads, `eth_call`, logs, receipts and fee history over the blocks of a disk budget, and state at older blocks over another, both also after a restart. [docs/RPC.md](docs/RPC.md)

## Evidence

Each row is a check that can fail, with the command that runs it. Sizes are as of 1 January 2027.

| Check | Size | Command |
|---|---|---|
| Every followed block reproduces its header: state root, receipts root, bloom, gas | Base mainnet since 19 December 2026, more than 5.8 million blocks | a node started from a snapshot and left running ([docs/NODE.md](docs/NODE.md)); it stops at a difference |
| Sync from genesis with every receipts root checked, and a state root for every block or, far behind the tip, for every group of up to 512 blocks | more than 24.2 million blocks of Base mainnet and 26.4 million of Base Sepolia | `./sidewinder run --datadir DIR`, with `--network base-sepolia` for Sepolia |
| Ethereum execution spec tests v5.4.0, state tests for Paris to Osaka: on both loops of the interpreter, and on each with every block of code compiled by the JIT at its first visit | 58,542 of 58,542 in each of four runs | `EEST_FIXTURES=DIR tools/fixtures/eest.sh` |
| The same for Amsterdam, from the test release v21.0.3 | 16,907 of 16,907 in each of six runs | `EEST_FIXTURES=DIR tools/fixtures/eest.sh` |
| Ethereum: every engine test of the test release v21.0.3 for Prague, Osaka and Amsterdam, each through the Engine API into a store of its own, every block undone again and every 16th store closed and opened | 61,621 tests, 75,311 blocks | `python3 -I tools/node/engine_fixtures.py --fixtures DIR` |
| Ethereum: every reorg test of that release over the real sockets | 255 tests, all to the end | `SW_ETHEREUM_FORKS=DIR python3 tools/node/ethereum_test.py` |
| Speculative execution equals serial execution on captured mainnet blocks, also with random read delays | 1,887 blocks, 61,477 transactions | `SW_BASE_RPC=URL python3 tools/replay/replay.py --from 71988786 --to 71990672 --parallel 4`; it needs an archive node once, then `--offline`; `SW_REPLAY_LATE=1` adds the delays |
| Fuzzing of every parser of bytes from a peer or a client, of the EVM, and of serial against parallel execution | 58 targets | `python3 -I tools/fuzz/run.py --seconds 20`; `--compare` runs the corpus through the native and the portable build |
| Ethereum: what the node answers to peers, every state answer proved by the node's verifier and a sample of them again by one in Python that shares no code; transactions between four nodes; a second node that snap syncs from the first while it is killed and started again | 11,022 state answers, 10,304 of blocks | `python3 -I tools/node/peers_test.py` |
| Hostile peers, wrong blocks, invented chains, kills and power cuts at random moments, failing system calls, full disks, too little memory, against a whole node | 46 cases | `python3 -I tools/siege/run.py` |
| Unit tests: official vectors and vectors made by generators kept beside each crate | 97 crates | `python3 -I tools/rustc_check.py` |
| Memory-safety proofs | 90 of 98 crates | `RATTLE_DIR=DIR toolchain/setup.sh`, then `tools/gate.sh` |
| Proofs that nothing makes the code panic | 76 of 98 crates, including the EVM, executors, transaction pool, tracers and parsers ([docs/PROOFS.md](docs/PROOFS.md)) | the same gate |

- `EEST_FIXTURES` is the `state_tests` directory of `fixtures_develop.tar.gz` from the [v5.4.0 release](https://github.com/ethereum/execution-spec-tests/releases/tag/v5.4.0), or `state_tests/for_amsterdam` of the test release v21.0.3.
- Not reproducible from this repository: blocks built by the sequencer side were accepted by a base-reth-node validator in a simulated mainnet workload. The harness adapter is not here.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#correctness) lists every check, strongest first.

## Performance

Against `base-reth-node`, Base's reference node, in Base's own [benchmark](https://github.com/base/benchmark). One instance of a node builds blocks, a second one of the same node validates them, both through the engine API. Each figure is the median of the runs' medians. The runs took turns on 23 December 2026:

| Block | Time to | sidewinder | base-reth-node | |
|---|---|---:|---:|---:|
| 100 contract calls, 51 million gas | validate (`engine_newPayload`) | 4.0 ms | 17.6 ms | 4.4 times faster |
| 19,043 plain transfers, 400 million gas | validate (`engine_newPayload`) | 20.9 ms | 97.7 ms | 4.7 times faster |
| | build (`engine_getPayload`) | 18.6 ms | 26.7 ms | 1.4 times faster |
| | take in the transactions over JSON-RPC | 45 ms | 279 ms | 6.2 times faster |

- One run's median lies between 3.9 and 4.4 ms (five runs) and 20.1 and 22.3 ms (three runs) for sidewinder, 15.6 and 19.0 ms (eleven runs) and 93.3 and 101.9 ms (nine runs) for `base-reth-node`.
- `base-reth-node` is [`9b2ddd64`](https://github.com/base/base/commit/9b2ddd64ae9bf68507e2f52aad1eb98b38e0bb50) of 18 December 2026, built twice: into the image that Base's Dockerfile makes, and with the `maxperf` profile for the processor at hand. The table takes both together, since we could measure no difference. It ran with the settings the benchmark gives it. sidewinder ran with 8 execution threads and its JIT.
- **These loads are synthetic.** They start from a small state that fits in memory, so they say nothing about reading a large state from disk, as a node on mainnet has to. The 100 calls all count up the same counters: a worst case for parallel execution, which sidewinder gets around by predicting the values. Real contracts are less regular.
- The times include the benchmark's own work and the socket: about half of sidewinder's 20.9 ms.
- One machine, 16 cores with AVX-512. The client that teaches the benchmark to start sidewinder is not published yet, so nobody else has repeated this.

## What "proved" means

- Rattle's verifier proves memory safety for the portable build of 90 of the 98 crates: no undefined behaviour, whatever the input. The other eight hold the state store, the state-root engine, the heap and the code that runs what the JIT compiled.
- Proofs about results have begun: Keccak-256, 256-bit arithmetic with its divisions, RLP, the root of a Merkle Patricia trie, the encodings of transactions, headers and receipts, which headers and which transactions are valid, which batches from L1 count, the pages of the state store, gas prices, base fee, L1 fee, what a transaction is charged and who gets it, where a jump may lead, the undoing of a reverted call, the change of state that a transaction leaves, the fork schedule, the header and the access list of an Ethereum block, the messages of snap sync and the check of the state they bring do what their specifications say. [docs/PROOFS.md](docs/PROOFS.md) lists exactly what. No theorem says yet that the EVM here is the EVM; that rests on the checks above.
- The node that runs is built from the same sources by rustc, not by Rattle, and uses processor-specific code the verifier never reads, among it the part of the fast interpreter that leads from one opcode to the next. Rattle compiles the whole node too, without proofs for the program as a whole, and every change must replay mainnet blocks correctly under both compilers. [docs/PROOFS.md](docs/PROOFS.md) has the details.

## Quickstart

```
./sidewinder check --datadir DIR
./sidewinder run --network base-sepolia --datadir DIR
```

[docs/QUICKSTART.md](docs/QUICKSTART.md) says what you need, what you will see and where the tested ground ends. Leave `--network` out for Base mainnet. The tests need only stable Rust and Python 3: `python3 -I tools/rustc_check.py`.

## Limits

- Linux on x86-64 only. It was developed on one machine with AVX-512 and NVMe. The portable code paths are tested but not tuned.
- There are no releases and no packaged binaries yet. Build it from source.
- JSON-RPC answers state for a window of older blocks up to a budget (`--state-history-gb`), and `eth_getProof` for the head block, on Ethereum also for up to 192 blocks before it. Blocks, logs and receipts are kept on disk from the block the node was first started at with RPC on, up to a budget (`--rpc-history-gb`), after which the oldest go.
- L1 derivation covers Holocene and later rules. A light client decides which L1 chain is canonical ([docs/ETHEREUM.md](docs/ETHEREUM.md)).
- Without `--checkpoint`, the node trusts the sequencer's signature and notices no reorg of L1. It goes back only if a signed block contradicts one of its own.
- A sync from genesis checks every block, but trusts a table of block hashes in this repository for which chain it is on ([docs/FAULTS.md](docs/FAULTS.md)).
- The JIT keeps nothing between runs.
- Starting from a snapshot needs an import from another node's database. Only the genesis path starts from nothing.

[docs/STATE.md](docs/STATE.md) is the status page: what works, what does not, what is next.

## How it is built and reviewed

- [AGENTS.md](AGENTS.md) and [docs/CONVENTIONS.md](docs/CONVENTIONS.md) hold the rules for changes.
- A change lands only if `tools/gate.sh` passes: the proofs, the unit tests under both toolchains, the state tests and a short run of every fuzz target. The gate runs on the authors' machine. Where the Rattle toolchain or the fixtures are missing it says so and skips those steps. The hosted CI job runs only the rustc build and the unit tests.
- A test must be able to fail: official vectors, round trips through independent code, differences against a reference node or mainnet data ([docs/CONVENTIONS.md](docs/CONVENTIONS.md)). The fuzzers had to find bugs planted on purpose ([docs/FUZZING.md](docs/FUZZING.md)).
- The last line of defence is the chain itself: a wrong result changes a root, and the node stops.
- The source has no comments. Reasons are in [docs/](docs/).

## Security

Report a vulnerability privately through GitHub: [SECURITY.md](SECURITY.md). Please do not open a public issue for one.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. [THIRD_PARTY.md](THIRD_PARTY.md) lists what comes from other projects and their notices. `toolchain/rattle-isa.patch` is a patch to Rattle and is Apache-2.0 only.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
