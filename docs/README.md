# Documents

A map. Most of these were written by and for the agents that build sidewinder, so they are dense. The first five are meant for a person arriving from outside.

## Start here
| Document | What it answers |
|---|---|
| [../README.md](../README.md) | What sidewinder is, how far to trust it, and the commands that check it |
| [QUICKSTART.md](QUICKSTART.md) | Running a node with one command: what you need, what you will see, where the tested ground ends |
| [STATE.md](STATE.md) | What works, what does not, what is next |
| [ARCHITECTURE.md](ARCHITECTURE.md) | How the parts fit: the path of a block, the threads, the crates by layer, the checks behind correctness |
| [PROOFS.md](PROOFS.md) | What is proved, what is only tested, and why the binary that runs is not the proved one |

## Running it
| Document | What it answers |
|---|---|
| [NODE.md](NODE.md) | The node's modes and flags, its output lines, following with and without L1 |
| [RPC.md](RPC.md) | JSON-RPC while following or syncing: methods, limits, errors, and why the block path does not wait for it |
| [METRICS.md](METRICS.md) | The metrics endpoint for Prometheus: every metric, how to scrape, what it costs |
| [FAULTS.md](FAULTS.md) | What hostile peers, crashes, full disks and wrong clocks can do to the node, and what stays open |
| [BUILDER.md](BUILDER.md) | Block building and the Engine API modes, with the harnesses that drive them |

## Design, by part
| Document | Part |
|---|---|
| [STORE.md](STORE.md) | `coil`, the state store, and how `rootd` holds and saves the tops of the state tries |
| [SCHED.md](SCHED.md) | `sched`, speculative parallel execution |
| [ETHEREUM.md](ETHEREUM.md) | Blocks of Ethereum itself: the block rules, execution along an access list, and its runner |
| [EVM.md](EVM.md) | The interpreter and the execution design around it |
| [JIT.md](JIT.md) | The block-analysed interpreter and the compiler to x86-64 |
| [NET.md](NET.md) | The consensus-layer and execution-layer network stacks |
| [BEACON.md](BEACON.md) | The beacon chain as a light client: what one has to trust, heads, blobs, the network |
| [CONSENSUS.md](CONSENSUS.md) | The beacon state of Fulu and Gloas and its transition: columns with undo, what is checked, the case runner |
| [SNAPSYNC.md](SNAPSYNC.md) | Snap sync of Ethereum's state into `coil`: what is proved on arrival, the files, the tool, what a kill costs |
| [IFMA.md](IFMA.md) | Design of eight-lane signature recovery with AVX-512 IFMA |

## Testing and proofs
| Document | What it answers |
|---|---|
| [FUZZING.md](FUZZING.md) | The fuzzer, its targets, and the planted bugs it had to find |
| [UNPROVED.md](UNPROVED.md) | The eight crates that are not proved, each with its reason and the way out |
| [MEASURED.md](MEASURED.md) | Older measurements of our own code, moved out of the status page |

## Working on it
| Document | What it answers |
|---|---|
| [../AGENTS.md](../AGENTS.md) | The rules every change follows, and the gate it must pass |
| [CONVENTIONS.md](CONVENTIONS.md) | Crate layout, the limits of Rattle's Rust dialect, tests and vectors, the environment variables the tools read |
| [RATTLE_NOTES.md](RATTLE_NOTES.md) | Facts about Rattle that shaped the design |
| [RATTLE_PERF.md](RATTLE_PERF.md) | What the Rattle compiler generates, with probes |
| [../toolchain/README.md](../toolchain/README.md) | The pinned Rattle commit, our patch to it and its licence |
| [../THIRD_PARTY.md](../THIRD_PARTY.md) | What comes from other projects, with licences and notices |
