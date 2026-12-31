# Architecture

What exists today, for someone reading the code for the first time. Each part has its own document; this one says how they fit. Plans are marked as plans.

## In one paragraph
sidewinder is a Base node: it follows the chain, checks every block completely, builds blocks, and answers the Engine API and JSON-RPC. It has no third-party dependencies: networking, codecs, cryptography, the EVM, the state store and the state root are all in this repository, in 96 crates of Rattle's Rust dialect. State lives in our own store (`coil`), laid out so that a cold read costs one disk read. The state root is kept incrementally (`rootd`). Blocks execute speculatively on several cores and commit in order.

## The program
- One process. The entry point is `tools/node/driver.rs`, started by `tools/node/run.py`, which generates a cargo workspace over `crates/` and builds it with rustc. There is no packaged binary, and the Rattle build of the node is not what runs (docs/PROOFS.md).
- It runs in one of four ways:
  - sync: fetch blocks from execution-layer peers and execute them, from a state snapshot or from genesis (`--genesis`);
  - follow (`--follow`): take new blocks from consensus-layer gossip, fill gaps from execution-layer peers, stay at the tip; with `--checkpoint` or `--l1` it also reads L1, derives the chain from the batches there, and knows by itself which blocks are safe and finalized (docs/NODE.md);
  - Engine API (`--engine-listen`): a sequencer (`forkchoiceUpdated` with attributes, `getPayload`) or a validator (`newPayload`) driven by a consensus client, with JSON-RPC on the same process;
  - oracle modes for testing, which read state from another node's RPC.

## Life of a block, following the chain
```mermaid
flowchart TD
    gossip["Block from sequencer gossip (clnet)"] --> checked["Sequencer signature and block hash checked (payload)"]
    checked --> recovered["Senders recovered, eight signatures at a time (node)"]
    recovered --> picked["Block whose parent is our head is picked (follow)"]
    peers["Execution-layer peers (elnet)"] -->|fill gaps| picked
    picked --> executed["Transactions executed speculatively on N workers (sched, evm)"]
    coil[("coil: state store")] -->|reads| executed
    executed --> committed["Speculations committed in order, redone where a read changed (executor)"]
    committed --> rooted["Changes folded into the state root (rootd)"]
    rooted --> verdict{"Gas, receipts root, bloom, blob gas and state root equal the header?"}
    verdict -->|yes| logged["Change set written to the store's log; pages follow at a checkpoint"]
    verdict -->|no| stopped["The node stops"]
    logged --> coil
```

1. `clnet` receives it on the gossip topic (discv5, noise, yamux, gossipsub), checks the sequencer's signature and the block hash (`payload`).
2. `node::Recovery` threads recover the senders, eight signatures at a time.
3. `follow` picks the candidate whose parent is our head. A gap is filled over devp2p (`elnet`: discv4, RLPx, eth/68 and 69), checked against the hash chain.
4. `sched` executes the transactions speculatively on N workers over multi-version memory. The main thread takes part whenever it has nothing to commit, and executes a plain transfer itself, on a short path, once everything before it is committed. A run that meets a cold read continues past it on a copy of the machine to find the next reads (runahead). `coil` serves reads: any worker may look up pages in memory; one thread owns the disk ring.
5. The main thread commits speculations in order, checking each value they read, and re-executes any that no longer hold (`executor`).
6. `rootd` folds the changed slots and accounts into the trie frontier and returns the state root.
7. Gas used, receipts root, logs bloom, blob gas and state root must equal the header, or the node stops. Then the change set goes to `coil`'s log, and pages are written later by a background checkpoint.

## Life of a block, building
`front` parses the request and keeps the socket off the block thread. `builder` runs the system calls and deposits, then picks transactions from its pool by effective tip within the gas, data and size limits, committing speculations made ahead of time where they still hold. While it waits for `getPayload` it reseals incrementally, so the answer is ready when asked for. A sealed block is answered before it is stored, and accepting our own block again costs no execution. docs/BUILDER.md.

## Threads
| thread | work |
|---|---|
| main | networking poll loop, block commit, builder, store writes, disk ring |
| `crew*` | speculative execution workers (`sched`) |
| `rootd*` | trie folding lanes |
| `recover*` | sender recovery; behind the Engine API also transaction hashes, sizes and trie leaves (`executor::Roll`) |
| `front` | Engine API and JSON-RPC intake |
| `jit` | with `--jit N`: compiles hot contract code off the block thread |
| `rake` | once a second gives the pages of large blocks nobody needed back to the kernel |
| `tiller` | touches the page pool's memory after start, then ends |
| checkpoint | seals and writes pages while commits continue |
| JSON-RPC | with `--rpc-listen`: connections, a state view fed by the main thread through a channel, workers, all at low priority (docs/RPC.md) |
| `l1` | with `--checkpoint` or `--l1`: takes L1 blocks and blobs, checks them, derives payload attributes |
| `l1-net`, `light-client` | with `--checkpoint`: fetch L1 blocks from execution peers; confirm L1 heads and fetch blobs from beacon peers |
| `scrub` | re-reads stored pages and checks them against the trie |

## Crates by layer
| layer | crates |
|---|---|
| system | `sys` (proved wrappers over the kernel), `sysraw`, `uring` (raw memory and io_uring; not proved), `spread` (work on several threads that ends well even if a thread cannot be started) |
| numbers, hashing | `u256`, `keyed` (hash for in-memory maps), `granary` (the heap), `keccak`, `sha256`, `ripemd160`, `blake2f`, `hmac` |
| curves, ciphers | `secp256k1`, `p256`, `bn254`, `bls12_381`, `kzg`, `modexp`, `x25519`, `keyops` (the secp256k1 and x25519 calls of the network code behind one trait, so that the code above is proved under the single assumption that they do not panic), `aes`, `aesgcm`, `chacha20poly1305` |
| codecs | `rlp`, `hex`, `json`, `ssz`, `protobuf`, `snappy`, `brotli`, `inflate`, `zstd`, `fastlz` |
| chain rules | `types`, `chainspec`, `l1fee`, `payload`, `genesis`, `l1rpc` (reads and checks L1 blocks, receipts and blobs), `derive` (L1 data to L2 blocks), `safehead` (safe and finalized heads from derived blocks) |
| execution | `evm`, `step` (the instructions that touch only stack, memory and code), `gas` (prices), `jit` (writes machine code for hot contracts), `forge` (runs it; not proved), `precompiles`, `native` (Base's built-in contracts), `executor`, `sched`, `bal` (block access lists), `ethereum` (blocks of Ethereum itself), `tracer` (what RPC's `debug_trace*` and `trace_*` tell of a run), `builder`, `poolsim`, `poolmodel` (a reference pool for tests), `txpool` (Ethereum transactions and blobs that wait), `poolservice` (access to the pool from several threads), `ethbuilder` (plans blocks and computes state roots), `ethmaker` (runs the Ethereum block builder) |
| state | `page` (a page of the store as a sorted map), `record` (the bytes of accounts, small storages and the log's records), `pagemap` (which slot of the pages file a page gets, and the records of a checkpoint), `coil` (store), `roots` (the state root's structures that hold no thread and no file), `rootd` (state root), `trie`, `stateroot`, `follow` (glue: store, root and execution) |
| importing | `import`, `mdbx`, `staticfile` (read another node's files) |
| execution-layer network | `enr`, `discv4`, `rlpx`, `ethwire`, `elnet` |
| consensus-layer network | `discv5`, `multiaddr`, `multistream`, `noise`, `yamux`, `identify`, `gossipsub`, `clnet`, `tls` (a TLS 1.3 client that does not check who answers, for data that is checked against a hash anyway); `beacon` (light client rules, blobs from columns) and `lightclient` (its service) |
| consensus client of Ethereum | `beaconstate` (the state, with undo), `statetransition`, `hashtree` (its roots), `forkchoice`, `gossiprules` (what may be passed on), `beaconwire` and `beaconnet` (its network), `beaconservice` (runs that network in a thread of its own, behind bounded queues), `beaconstore` (blocks, columns and states on disk), `beaconchain` (puts them together), `beaconrun` (the thread that all of it runs on: what waits, how much of it, what is done next), `beaconjson` (the Beacon API's JSON), `beaconapi` (reads what a client of the Beacon API asks), `beaconmaker` (invents chains for tests) |
| RPC | `http` (servers, clients, streaming downloads), `rpcconnection` (a connection of the JSON-RPC port and its WebSocket frames), `jsonrpc`, `jwt`, `engine`, `rpc`, `rpcserver`, `front`, `ledger` (blocks, receipts and logs on disk), `annals` (old state values on disk), `meter` (metrics) |
| testing | `eest`, `evmbench`, `ethsim` (a small Ethereum chain with hostile users) |

`node` holds the pieces the driver shares: header parsing, sender recovery, code cache, block checks.

## Correctness
What stands behind the claim that blocks are executed correctly, strongest first:
1. Every block followed or synced must reproduce its header: state root, receipts root, bloom and gas. A difference stops the node.
2. The Ethereum execution spec tests (state tests for Paris, Shanghai, Cancun, Prague, Osaka and Amsterdam) pass in full on both loops of the interpreter and compiled, and run in the gate when the fixtures are present (`tools/fixtures/eest.sh`).
3. The speculative and runahead paths are compared with plain serial execution on captured mainnet blocks (`tools/replay`), with random read delays.
4. The engine paths are compared with a second node's answers over captured payloads, including reorgs (`tools/engine`).
5. Following with `--l1`, every block the sequencer signed is compared with what L1 says it must be, and drills force the node to unwind and rebuild blocks from L1 and to find its way back from blocks of its own making (docs/NODE.md).
6. Compiled code is compared with the interpreter over invented programs, the state tests and captured mainnet blocks, with every block of code compiled at its first visit (docs/JIT.md).
7. Coverage-guided fuzzing of everything that parses bytes from a peer or a client, of the EVM and native contracts, and of serial against parallel execution of invented blocks (`tools/fuzz`, docs/FUZZING.md). The store has its own model-based fuzzer (`tools/coilfuzz`).
8. Unit tests with vectors generated from reference implementations.
9. Memory-safety proofs for 112 of the 120 crates (docs/PROOFS.md).
`tools/gate.sh` runs proofs, unit tests in both toolchains, and the scripts in `tools/fixtures/`. Each commit passed the gate as it stood then. The proofs run only where the Rattle toolchain is installed and the state tests only where the fixtures are; without them the gate says so and runs the rest.

## Not there yet
- L1 derivation covers Holocene and later rules, and the blobs must still be there (about 18 days). With `--checkpoint` or `--with-l1` a light client decides which L1 chain is canonical. An L1 execution node given with `--l1 URL` is trusted about that.
- Without `--checkpoint` or `--l1`, the node trusts the sequencer's signature and notices no reorg of L1. It goes back only if a signed block contradicts one of its own.
- JSON-RPC answers state for a window of older blocks up to a budget (`--state-history-gb`), and `eth_getProof` for the head block, or with `--proof-history-gb` (off by default) for a window as well. Blocks, logs and receipts are kept on disk from the block the node was first started at with RPC on, up to a budget (`--rpc-history-gb`), after which the oldest go. In Engine API mode it is answered on the Engine port behind its JWT, and without authentication on `--rpc-listen` if one is given.
- The JIT keeps nothing between runs.
- No packaged binary.
- One machine profile: x86-64 with AVX-512, NVMe and enough memory for the caches. The portable code paths are tested but not tuned.
