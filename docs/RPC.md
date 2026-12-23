# RPC

JSON-RPC over HTTP and WebSocket (RFC 6455) on the same port while the node follows the chain or syncs from genesis. Code: `tools/node/rpc_service.rs` (threads, subscriptions and filters), `tools/node/berth.rs` (which processors they use), `tools/node/history.rs` (recent blocks), `crates/follow/src/tail.rs` (state view), `crates/coil/src/snapshot.rs` (reads next to the store), `crates/rootd/src/lookout.rs` (reads of the tries' tops for proofs), `crates/rpc` (decoding, rendering and WebSocket framing), `crates/rpcserver` (connections).

## Turning it on
```
./sidewinder run --datadir D --rpc-listen 8545
python3 -I tools/node/run.py --genesis base.json --datadir D --count 100000000 --rpc-listen 8545
python3 -I tools/node/run.py --coil ... --follow --rpc-listen 8545 --rpc-sequencer http://127.0.0.1:9000
```
Off unless `--rpc-listen` is given. A port alone, `:PORT` and `localhost:PORT` bind 127.0.0.1. Any other IPv4 address has to be written out. There is no authentication and no TLS: put a proxy in front before exposing it.

| flag | default | meaning |
|---|---|---|
| `--rpc-listen [ADDR:]PORT` | off | address to serve on |
| `--rpc-workers N` | 4 | threads that answer requests |
| `--rpc-history N` | 65536 | most blocks kept |
| `--rpc-history-mb N` | 1024 | most memory for them, whichever limit comes first |
| `--rpc-sequencer URL` | none | where `eth_sendRawTransaction` goes, `http://` only |
| `--rpc-cors ORIGIN` | none | one allowed browser origin, or `*` (also checked on WebSocket upgrades; without it a foreign `Origin` is refused) |
| `--rpc-max-body-mb N` | 5 | largest request |
| `--rpc-max-response-mb N` | 16 | largest response, a batch counted as one |
| `--rpc-max-batch N` | 100 | most calls in a batch |
| `--rpc-idle-timeout S` | 30 | patience with silent and slow clients, 0 turns it off |

## Methods
| method | answered from |
|---|---|
| `web3_clientVersion` `net_version` `eth_chainId` | constants |
| `eth_blockNumber` `eth_syncing` `eth_gasPrice` `eth_maxPriorityFeePerGas` | head. Syncing is an object when peers are more than 50 blocks ahead. The suggested tip is a constant 1,000,000 wei |
| `eth_getBalance` `eth_getTransactionCount` `eth_getCode` `eth_getStorageAt` | state of the head block |
| `eth_getProof` | tries of the head block, at most 1,024 slots |
| `eth_call` `eth_estimateGas` | state of the head block, no state overrides, at most 50M gas and never more than one transaction may use |
| `eth_getBlockByNumber` `eth_getBlockByHash` `eth_getBlockTransactionCountByNumber` `eth_getBlockTransactionCountByHash` | history |
| `eth_getTransactionByHash` `eth_getTransactionByBlockNumberAndIndex` `eth_getTransactionByBlockHashAndIndex` | history |
| `eth_getTransactionReceipt` `eth_getBlockReceipts` | history |
| `eth_getLogs` | history, at most 10,000 blocks and 10,000 logs a query. Header blooms skip blocks |
| `eth_feeHistory` | history, at most 1,024 blocks |
| `eth_sendRawTransaction` | forwarded to the sequencer, whose answer or error is returned. There is no local pool |
| `eth_subscribe` `eth_unsubscribe` | live pushes over WebSocket (`newHeads`, `logs` with address and topic filters; at most 32 per connection and 1,024 in total). Reorgs push the new branch headers and removed logs with `"removed": true` |
| `eth_newFilter` `eth_newBlockFilter` `eth_getFilterChanges` `eth_getFilterLogs` `eth_uninstallFilter` | bounded in-memory filters (1,024 at most), forgotten after 5 minutes without a poll. Events are kept in a 4,096-event / 128 MiB ring only while at least one filter exists; a filter overtaken by the ring is removed and `eth_getFilterChanges` returns `-32000` `filter not found`. A size refusal does not advance the filter cursor |

Not served: `debug_*`, `trace_*`.

The Engine API mode (driver flag `--http-port`) answers the same methods except `eth_getProof` (-32601) on the engine thread, from its own state and pool, with at most 1,000 blocks a log query.

## Which blocks
- State exists for the head block only. A state read naming another known block gives -32000 `state is only kept for the head block`. Blocks arrive every 200 ms, so ask for `latest`, not for a number read a moment ago.
- Proofs, too, exist for the head block only. Withdrawals from L2 need one at an older block, which this node cannot give. To know which block a proof for `latest` belongs to, hash its first account node: that is the block's `stateRoot`.
- History starts at the block the node started from, is kept in memory and is empty after a restart. A block outside it gives 4444 `pruned history unavailable`; a hash or transaction that is not in it gives `null`, because the node cannot tell a pruned one from an unknown one.
- `pending` is `latest`. `earliest` is the oldest block in history.
- `safe` and `finalized` need `--l1`. Until L1 has confirmed one, and always without `--l1`, blocks give `null` and state reads -32001.
- After a start from a snapshot the first block has to arrive before `eth_call` and `eth_gasPrice` work, because the header of the start block is not stored.
- A reorg takes effect in one step for the head and the state. For a moment history may still hold blocks above the new head.

## Errors
| code | when |
|---|---|
| 3 | reverted, with the revert data if there is any |
| 4444 | block outside the history |
| -32000 | state not available, transaction refused, sequencer unreachable, or `state is moving, try again` when 2 s were not enough for a proof between two blocks |
| -32001 | block not found |
| -32005 | a limit: log range, log count, response size, server busy |
| -32600 -32601 -32602 -32700 | JSON-RPC standard. A log or fee range beyond the head is -32602, as are more than 1,024 slots in a proof |

When a batch exceeds the response limit, the call that crossed it and all later ones get -32005 with their own ids.

## Fields
Receipts carry `l1Fee` `l1GasUsed` `l1GasPrice` `l1FeeScalar` before Ecotone, `l1BaseFeeScalar` `l1BlobBaseFee` `l1BlobBaseFeeScalar` since, `operatorFeeScalar` `operatorFeeConstant` when set, `daFootprintGasScalar` and `blobGasUsed` since Jovian, `depositNonce` and `depositReceiptVersion` for deposits. Blocks with the time deposit have `timestampMs`; their transactions and logs `blockTimestampMs`.

`eth_getProof` answers as Geth does. Every node from the root to the key is listed, nodes shorter than 32 bytes only inside their parent, and for an absent key also the leaf or extension that differs. An account that does not exist has zero for `codeHash` and `storageHash` and no nodes for its slots. `key` comes back as 32 bytes if 63 or 64 digits were sent, otherwise as the shortest quantity.

## Proofs
- The nodes near the root come from the arena in which `rootd` keeps the tops of the tries. The block thread writes it as before, in words that other threads may read, plus one word for each trie it moves. It does nothing else for proofs, whether one is asked for or not.
- What hangs below the arena is rebuilt from its leaves, up to a few dozen of them for a large trie and all of them for a small one: those of the last checkpoint with the layers of later changes on top.
- A reader takes no lock, so a block may change the arena under it. Every node is therefore compared with the hash its parent names, starting at the `stateRoot` of the header. A proof that mixes two blocks does not pass, and the request starts again on a new view.
- All reads of the arena come before the first read from disk, to fit between two blocks. After them a proof rests while a block runs, for about 40 ms in all at most.

## Why the block path does not wait
- The block thread sends each committed block into a channel and never takes a lock a reader holds. It moves the receipts, the body and the state changes instead of copying them.
- One updater thread turns them into layers of changes on top of the last store checkpoint. Layers merge by weight, so a lookup passes a logarithmic number of them. Readers take an `Arc` of the current view and keep it for the whole request.
- Below the layers, workers read the checkpoint's pages with `pread`. The store overwrites pages in place during a checkpoint, so every page is checked for its checksum, id and LSN. A page that is too new sends the reader to the next checkpoint; if that is newer than the request's view, the request starts again on a new view.
- Everything is ordered by LSN, which grows with rewinds as well as with blocks.
- Calls run in the interpreter with their own code cache. They do not use the compiled code or the table of precompile results that block execution uses, because callers could fill both and the table has locks.
- If the updater falls 2,048 blocks or 256 MB behind, the block thread drops blocks for the RPC instead of queueing them. State reads then answer `state is catching up` until the next checkpoint, and the dropped blocks are missing from history.
- Serving threads run at nice 10, the updater at nice 5.
- Large proofs move megabytes and would push the state a block needs out of the L3 cache. When a proof is asked for, the serving threads therefore look where the block thread last ran and move to processors with another L3 cache. With a single L3 cache they stay, and a steady stream of proofs of 1,000 slots makes each block about 0.5 ms slower.
- While a block executes and commits, a worker holds back its next call, because busy neighbours slow the block's cores and caches even when nothing is locked. The block thread only stores a flag; it never wakes anyone. A call waits 5 ms at most and then its worker has a turn of 0.5 ms, so requests are still answered, at a lower rate, while the node syncs without a pause.

## WebSocket
- Upgrades are accepted on any path of the `--rpc-listen` port while HTTP POST keeps working on the same port.
- Supports text and binary frames, fragmentation, interleaved ping/pong, close handshake, client masking and UTF-8 validation; protocol violations close with RFC 6455 codes (`1002`, `1007`, `1009`). Existing body, batch, response, idle and connection limits apply to messages and batches.
- `--rpc-cors` controls browser `Origin` headers on upgrade: requests without an `Origin` header are accepted, `*` allows any origin, a configured origin requires an exact match, and with no `--rpc-cors` a foreign `Origin` is refused with 403.
- The private SHA-1 routine in `crates/rpc/src/ws.rs` exists solely to compute the RFC 6455 `Sec-WebSocket-Accept` header and must not be used for security.
- The block thread does no per-subscriber work: it sends one block update to the updater, which shares one `Arc` entry with filters and the I/O thread. Without `--rpc-listen` there is no cost. Subscriptions are delivered lazily (at most 32 per connection, 1,024 total), rendering each header and matching log at most once per event as shared `Arc` bytes and bounding push work per poll turn so other connections stay responsive.
- Each WebSocket connection has a bounded outbound push queue (4 MiB), and the subscription event queue is bounded to 4,096 events / 128 MiB. When a slow reader overflows its queue, or when the subscription feed overflows, affected connections are closed without silent gaps and counted in `sidewinder_rpc_ws_slow_drops_total`. Active subscriptions are exposed in `sidewinder_rpc_ws_subscriptions`.
- Idle timeout: a WebSocket with at least one subscription receives a server Ping after half of `--rpc-idle-timeout`; a Pong or any client frame resets the timer, and without an answer the connection closes at the full timeout. A WebSocket without subscriptions times out without a Ping.

## Clients
- 256 connections. At the limit a new one replaces the client that has been silent longest, or is closed if none has been silent for 200 ms. A client that does not read its answer counts as silent after 30 s.
- A request has to arrive, and a response has to be taken, at 64 KiB/s or faster once the idle timeout has passed.
- Buffers of all connections together may hold 256 MB; beyond that the largest holder is closed. Unfinished requests together may hold one of the largest size and 16 MB.
- A request that panics costs its thread, not the node (FAULTS.md).
- `eth_sendRawTransaction` has two threads of its own, 5 s to connect and 12 s in all, so a dead sequencer does not hold up reads.

## Tests
- `crates/follow/src/tail_tests.rs`: 600 random blocks with rewinds and paced background checkpoints, four readers compared with a model at every view while three more verify proofs. Without threads, every proof has to hold after each block and rewind, for tries kept in the arena and for tries that are not.
- `crates/coil`: snapshots stay exact while checkpoints overwrite the pages under them.
- `crates/rootd`: proofs of every trie, node for node like those of the plain trie in `crates/trie`, after each random block.
- `crates/rpc`: responses captured from another Base node, receipts across the forks, `eth_getProof` answers recorded from Geth, RFC 6455 vectors and adversarial frames. `crates/rpcserver`: slow clients, slow WebSocket readers, many connections, memory limit.
- Fuzzing: `rpc-body`, `http` and `ws-frame` (FUZZING.md).
- `tools/node/ws_test.py`: end-to-end Python (stdlib) WebSocket, subscription, reorg, filter, slow-reader and flood tests against the node driver.
- `run.py`'s driver takes `--replay-chain FILE` to replay recorded blocks with the RPC on, into a store made anew in `replay-chain` under `--datadir`. `--replay-rewind-every N --replay-rewind-depth D` adds reorgs, `--replay-state FILE` writes the final state for comparison, `--replay-headers FILE` supplies the real headers.
- `python3 -I tools/node/proof_check.py HOST:PORT --keys FILE` asks a running node for proofs and checks each against the state root of its block, with its own Keccak, RLP and trie walk. `--keys` holds lines of an address and its slots.
