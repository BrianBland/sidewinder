# RPC

JSON-RPC over HTTP and WebSocket (RFC 6455) on the same port while the node follows the chain or syncs from genesis. Code: `tools/node/rpc_service.rs` (threads, subscriptions and filters), `tools/node/berth.rs` (which processors they use), `tools/node/history.rs` (blocks in memory, and answers from both places), `tools/node/archive.rs` and `crates/ledger` (blocks on disk), `tools/node/past.rs` and `crates/annals` (state at older blocks), `tools/node/tracing.rs` and `crates/tracer` (traces), `crates/follow/src/tail.rs` (state view), `crates/coil/src/snapshot.rs` (reads next to the store), `crates/rootd/src/lookout.rs` (reads of the tries' tops for proofs), `crates/rpc` (decoding and rendering), `crates/rpcconnection` (what a client sends on a connection: HTTP requests, the token of the engine port and WebSocket frames, read by code that is proved never to panic), `crates/rpcserver` (sockets and connections, proved never to panic as well).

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
| `--rpc-history-gb N` | 64 | most disk for blocks, receipts and logs, 0 keeps them in memory only |
| `--state-history-gb N` | 32 | most disk for the state at older blocks, 0 keeps the head block's only |
| `--proof-history-gb N` | 0 | most disk for `eth_getProof` at older blocks, about 6 to 7 GB a day on Base mainnet. 0 gives proofs for the head block only. Needs the state history |
| `--rpc-history N` | 65536 | most blocks kept in memory |
| `--rpc-history-mb N` | 1024 | most memory for them, whichever limit comes first |
| `--rpc-sequencer URL` | none | where `eth_sendRawTransaction` goes, `http://` only |
| `--rpc-cors ORIGIN` | none | one allowed browser origin, or `*` (also checked on WebSocket upgrades; without it a foreign `Origin` is refused) |
| `--rpc-max-body-mb N` | 5 | largest request |
| `--rpc-max-response-mb N` | 16 | largest response, a batch counted as one |
| `--rpc-max-batch N` | 100 | most calls in a batch |
| `--rpc-idle-timeout S` | 30 | patience with silent and slow clients, 0 turns it off |

`./sidewinder run` picks smaller values for the workers, the disk budgets and the memory of the history on a machine with less than 64 GB, so that the node and its RPC fit in memory together. What you pass yourself wins.

## Methods
| method | answered from |
|---|---|
| `web3_clientVersion` `net_version` `eth_chainId` | constants |
| `eth_blockNumber` `eth_syncing` `eth_gasPrice` `eth_maxPriorityFeePerGas` | head. Syncing is an object when peers are more than 50 blocks ahead. The suggested tip is a constant 1,000,000 wei |
| `eth_getBalance` `eth_getTransactionCount` `eth_getCode` `eth_getStorageAt` | state at any block of the window (below) |
| `eth_getProof` | tries of the head block, at most 1,024 slots |
| `eth_call` `eth_estimateGas` | state at any block of the window, with that block's header, fork rules and `BLOCKHASH`. No state overrides, at most 50M gas and never more than one transaction may use |
| `eth_getBlockByNumber` `eth_getBlockByHash` `eth_getBlockTransactionCountByNumber` `eth_getBlockTransactionCountByHash` | history |
| `eth_getTransactionByHash` `eth_getTransactionByBlockNumberAndIndex` `eth_getTransactionByBlockHashAndIndex` | history |
| `eth_getTransactionReceipt` `eth_getBlockReceipts` | history |
| `eth_getLogs` | history, at most 10,000 logs a query. A filter with an address or topic can search any range within the history, subject to the work and response limits. Other filters may span up to 10,000 blocks |
| `eth_feeHistory` | history, at most 1,024 blocks |
| `eth_sendRawTransaction` | forwarded to the sequencer, whose answer or error is returned. There is no local pool |
| `eth_subscribe` `eth_unsubscribe` | live pushes over WebSocket (`newHeads`, `logs` with address and topic filters; at most 32 per connection and 1,024 in total). Reorgs push the new branch headers and removed logs with `"removed": true` |
| `eth_newFilter` `eth_newBlockFilter` `eth_getFilterChanges` `eth_getFilterLogs` `eth_uninstallFilter` | bounded in-memory filters (1,024 at most), forgotten after 5 minutes without a poll. Events are kept in a 4,096-event / 128 MiB ring only while at least one filter exists; a filter overtaken by the ring is removed and `eth_getFilterChanges` returns `-32000` `filter not found`. A size refusal does not advance the filter cursor |

| `eth_createAccessList` | a call at any block of the window, run until the list no longer changes. Leaves out the sender, the called contract without slots, and precompiles |
| `debug_traceTransaction` `debug_traceBlockByNumber` `debug_traceBlockByHash` `debug_traceBlock` `debug_traceCall` | the block run again, on the state before it ([Traces](#traces)) |
| `trace_block` `trace_transaction` `trace_get` `trace_filter` `trace_call` `trace_callMany` `trace_replayTransaction` `trace_replayBlockTransactions` | the same |

Not served for Base: `debug_getRaw*`, `eth_simulateV1`.

### On an Ethereum node
`./sidewinder run --network ethereum|sepolia|hoodi --rpc-listen 8545` ([ETHEREUM.md](ETHEREUM.md)) serves the methods above, and these:

| method | answered from |
|---|---|
| `eth_baseFee` `eth_blobBaseFee` | the prices of the next block, from the head's header |
| `eth_getHeaderByNumber` `eth_getHeaderByHash` | history |
| `eth_sendRawTransaction` | the node's own pool ([ETHEREUM.md](ETHEREUM.md#validating)). A refusal is -32000 with the reason. Blob transactions carry their sidecar |
| `txpool_status` `txpool_content` `txpool_contentFrom` `txpool_inspect` | the pool: `pending` could run now, `queued` waits for an earlier nonce or for funds |
| `eth_getUncleCountByBlockNumber` `eth_getUncleCountByBlockHash` | always 0: the node knows no block from before proof of stake |
| `eth_getBlockAccessList` `debug_getRawBlockAccessList` | history, from Amsterdam on. -32001 for a block before it |
| `debug_getRawHeader` `debug_getRawBlock` `debug_getRawReceipts` `debug_getRawTransaction` `eth_getRawTransactionByHash` | history, the bytes as they are hashed |

- Blocks have `withdrawals`, `withdrawalsRoot`, `blobGasUsed`, `excessBlobGas`, `parentBeaconBlockRoot`, `requestsHash` and from Amsterdam `blockAccessListHash` and `slotNumber`. Transactions of types 0 to 4 have the fields of execution-apis, receipts of blob transactions `blobGasUsed` and `blobGasPrice`.
- `eth_feeHistory` has `baseFeePerBlobGas` and `blobGasUsedRatio`. Its rewards follow the specification: percentiles of the gas in the receipts, which from Amsterdam on is not the header's `gasUsed`.
- `eth_getTransactionCount` with `pending` counts what the pool holds of the sender, and `eth_getTransactionByHash` finds a waiting transaction, with null for its block. Everything else reads `pending` as the head.
- `safe` and `finalized` are what the light client or the consensus client named last. Before that they give an error, as the specification asks.
- From Amsterdam on `eth_estimateGas` counts the gas for new state.
- `eth_getBlockByNumber` with whole transactions and `eth_getBlockReceipts` are what a Base node reads from its L1.
- Not served: `eth_simulateV1`, `eth_config`, `eth_capabilities`.

The Engine API mode (`--engine-listen`, with `--rpc-listen` for the port without a secret) answers the same methods except `eth_getProof` (-32601, and `--proof-history-gb` does nothing) on the engine thread, from its own state and pool, with at most 1,000 blocks a log query. As a Base sequencer it has a pool of its own ([BUILDER.md](BUILDER.md#the-pool)):

| method | answered from |
|---|---|
| `eth_sendRawTransaction` | the pool's verdict: the hash, or -32000 with the reason in geth's words (`nonce too low`, `insufficient funds for gas * price + value`, `replacement transaction underpriced`, `already known`, `txpool is full`, ...). If the sender's account is on disk the answer comes after that read, at most 2 s later |
| `txpool_status` `txpool_content` `txpool_contentFrom` `txpool_inspect` | the pool: `pending` could run now, `queued` waits for an earlier nonce or for funds |
| `eth_getTransactionCount` with `pending`, `eth_getTransactionByHash` | the pool first: the next nonce after what waits without a gap, and a waiting transaction with null for its block |
| `miner_setMaxDASize(maxTxSize, maxBlockSize)` | `true`. Sets the largest estimated compressed size, in bytes, of one transaction and of all pool transactions of a block; 0 is no limit. Also on the engine port |

## Traces
A trace needs the block in the history and the state of its parent, so the window of `--state-history-gb` says how far back it goes. The answers are those of go-ethereum (`debug_*`, `eth_createAccessList`) and of Parity's `trace_*` as today's nodes give them.

| `tracer` | `tracerConfig` |
|---|---|
| none: struct logs | `enableMemory` `enableReturnData` `disableStack` `disableStorage` `limit` (bytes, 0 for none), next to `tracer`, not in `tracerConfig` |
| `callTracer` | `onlyTopCall` `withLog` |
| `prestateTracer` | `diffMode` `disableCode` `disableStorage` `includeEmpty` |
| `flatCallTracer` | `convertParityErrors` `includePrecompiles` |
| `4byteTracer` `noopTracer` | |
| `muxTracer` | an object of tracers and their options, at most 16 |

- Tracers written in JavaScript are refused.
- `debug_traceCall` runs on the state after the block it names. `txIndex` in its options puts it before that transaction of the block instead. State and block overrides are refused, as `eth_call` has none.
- `timeout` in the options is a duration such as `10s`. Without it a transaction or a call has 5 s and a block 60 s, which is also the most. Afterwards: -32000 `execution timeout`.
- An answer stops at `--rpc-max-response-mb` with -32005 `response too large`. Struct logs of a full block are larger than the default allows (135 MB for a mainnet block on average, against 0.3 MB from `callTracer`): trace single transactions, use `limit`, or raise it.
- `trace_filter` takes at most 100 blocks a query, the latest one if none are named. With both `fromAddress` and `toAddress` a frame matches if either does, unless `mode` is `intersection`.
- `trace_call`, `trace_callMany` and the `trace_replay*` methods take `trace`, `stateDiff` and `vmTrace`. `trace_callMany` takes at most 256 calls, each on what the ones before it wrote. In `vmTrace` an operation that fails has cost 0.
- An unknown block or transaction is an error for `debug_*` and `trace_replayTransaction`, and null for the other `trace_*` methods, as an unknown path is for `trace_get`.
- The deposits of Base are traced like other transactions, without a fee. The block's system calls, before its first transaction and after its last, are not in the answer but in the state the transactions see. Withdrawals are neither.
- A call to one of Base's native contracts is one frame without inner ones, though the account there has code. As with precompiles, `trace_*` and `flatCallTracer` leave out an inner call without value to one at a fixed address (the token factory, the registries), and show it if it is the transaction's own call. A call to a token is always shown. `prestateTracer` includes the accounts and slots a native contract used, and the vaults that take a transaction's fees.
- A failed call to a precompile has the error `precompiled failed`, where go-ethereum has a text of its own for each. go-ethereum's `gasUsed` of the first frame, used here for `debug_*`, includes the intrinsic gas, that of `trace_*` does not. A log's `index` counts through the block, as in its receipt.
- From Amsterdam on a struct log has `stateGasCost` where an operation pays or gives back state gas, and `gas` counts execution gas only.

How it is made: the first trace of a block runs it once with the usual engines and keeps what each transaction wrote. After that every transaction can be traced alone, on the state it saw, so a block is traced on several threads at once (as many as `--rpc-workers`, for all requests together). Tracers that need frames only are written during that first run. The writes of the last 8 blocks are kept, at most 64 MB. From Amsterdam on the block's access list has them already and there is no first run. A trace gives way to the block thread like any long call and runs on the processors left to RPC.

## Which blocks
- State exists for a window of blocks that ends at the head. It begins where the node first followed the chain block by block with `--rpc-listen`, survives restarts and crashes, and loses its oldest blocks when `--state-history-gb` is used up. A state read at a block before it gives 4444 `pruned history unavailable`. With `--state-history-gb 0` only the head block has state, and any other known block gives -32000 `state is only kept for the head block`.
- The window has no holes. If blocks are missing, because the writer fell too far behind or a file is damaged, everything before them goes.
- A sync that groups blocks (`--stride`) starts no window. If one exists it goes on, and the heights inside a group give 4444.
- `eth_call` and `eth_estimateGas` at an older block also need its header, so its block has to be in the history. `BLOCKHASH` of a block that neither the window nor the history knows gives 4444 for the whole call.
- Every way to name a block works for state: numbers, hashes, `{"blockHash": H}` with and without `requireCanonical`, `safe`, `finalized` and `earliest`. Only blocks of the current chain have state, so `requireCanonical` changes nothing.
- Proofs exist for the head block, and with `--proof-history-gb` for a window of older blocks. It begins where the node was first started with the option and is never longer than the window of the state. Withdrawals from L2 need such a proof. A block before it gives 4444. Without the option any block but the head gives -32000 `proofs exist for the head block only`. To know which block a proof for `latest` belongs to, hash its first account node: that is the block's `stateRoot`.
- History starts at the first block the node ran with `--rpc-listen` and survives restarts and crashes. When the disk budget is used up the oldest blocks go. A save of the state waits up to a second for the history to have its block, and a node that finds blocks missing at the end of the history starts again at the last one it has: after a kill the head is a block the node can show whole. With `--rpc-history-gb 0` it is kept in memory only and is empty after a restart: until the next block only the header of the head is known, and a consensus client that asks for the block gets an error. A block outside the history, or in a hole, gives 4444 `pruned history unavailable`; a hash or transaction that is not in it gives `null`, because the node cannot tell a pruned one from an unknown one. A builder started on a directory that followed without RPC has the transactions of the last block, not its receipts.
- `pending` is `latest`. `earliest` is the oldest block in history.
- `safe` and `finalized` need `--l1`. Until L1 has confirmed one, and always without `--l1`, blocks give `null` and state reads -32001.
- After a start whose head block is not in the history, as the first one from a snapshot, the first block has to arrive before `eth_call` and `eth_gasPrice` work.
- A reorg takes effect in one step for the head and the state. For a moment history may still hold blocks above the new head.

## History on disk
`DATADIR/rpc-history/0000000001.blocks` and so on: append-only files of a 64th of the budget each, 8 MB to 1 GB. One file goes at a time, the oldest, as a whole; nothing is ever rewritten.
- Each record starts with its header and transaction hashes. The receipts encode integers and repeated addresses, topics and 32-byte words compactly. The senders and transactions use byte matches. Up to 16 records share references to earlier literals in a piece of up to 256 KiB. The writer can flush a record before its piece fills. A header or transaction hash is read at its original offset within the record. Reading logs or a whole block checks the piece prefix and the requested sections before returning the block.
- A finished file ends with a row per block, the hash index, and a sorted index that maps log addresses and topics to groups of 16 block numbers. A topic has a separate key for each of its four positions. Queries union choices within a position and intersect candidate groups across positions, then check actual logs for exact matches. Per-row counts detect gaps without scanning the intervening rows. The unfinished file uses the same keys in memory.
- A finished file keeps the hash filter and one hash per page of the hash index in memory. The log index is read by page. Hash lookups use the same reads as before.
- The same search rules apply to `eth_getFilterLogs`. A filtered query that uses up the search budget returns -32005, as do queries that exceed the log count or response size limits. A range that crosses pruned history returns 4444.
- A thread of its own at nice 10 hands blocks to the kernel within 200 ms and to the disk 1 MB at a time, and stands still while a block executes (`Store::lull`). The block thread does nothing for it. If the disk is too slow, blocks over 128 MB of waiting are left out and the log names the hole.
- Blocks stay in memory until they are on the disk. A killed node loses the last 200 ms of them, and a power cut what the disk had not taken. The state falls back too, usually further. Blocks it still has and the history has not are a hole, reported as pruned.
- At a start the unfinished file is read once and cut at its first bad record. Then the history is held against the block hashes the state knows, and everything above the last block they agree on goes. So a reorg or a state that fell back never leaves a wrong block behind.
- A file that is damaged, of another chain or of another format is renamed to `.set-aside` and not used. The log says so. It no longer counts for the budget; delete it when you like. A bad record inside a finished file fails its checksum when it is read and gives -32000 `stored block cannot be read`.
- The history leaves 8 GB of the disk free and gives up its oldest files for that. Below 4 GB it writes nothing, because the state needs the space more.
- `sidewinder_rpc_history_oldest_block`, `_disk_bytes` and `_dropped_blocks_total` say how it does. Deleting `rpc-history` while the node is stopped is safe.
- On 3,200 recorded Base mainnet blocks with 108,464 transactions, finished files averaged 50.05 KB per block before compression and 17.64 KB after, including indexes. The positional log index used 883 bytes per block. Each finished file used about 1.5 bytes of memory per block and transaction for hash lookup. The open file also held its log keys in memory.
- In the same replay, the writer took 16 us per block before compression and 89 us after on average between file rotations. The compressed writer took 81 us at the median and 169 us at the 95th percentile. Including flushes, indexing and rotations every 400 blocks, the replay took 222 us per block before and 210 us after.
- From the warm page cache, median header reads went from 1.24 to 0.92 us, hash lookups from 3.48 to 3.39 us, log reads from 12.31 to 42.30 us and whole-block reads from 17.50 to 60.81 us. The 95th-percentile whole-block read went from 36.12 to 104.46 us.
- A warm-cache search across one million generated blocks in 25 files took 1.17 ms at the median and 1.28 ms at the 95th percentile for an address and holder with five matching logs. Scanning just the block index for that range took 72.58 ms at the median.

## State at older blocks
`DATADIR/state-history/0000000001.state` and so on. A block's record in the store's log holds the old value of everything the block changed. The state history keeps those old values, sorted by trie, key and block. A read at block N looks for the first change after N: its old value is the value at N. Without one the value at the head is right.
- An account that did not exist has an empty old value. A block that wipes an account's storage has the old value of every slot in its record. So creation, destruction and re-creation need nothing special.
- The block thread copies its record (18 KB on average in 400 recorded mainnet blocks, 0.6 us) into the channel to the updater, nothing else. The updater sorts it into a run of one block in memory. A thread of its own at nice 10 merges runs, writes a file after 512 blocks or 4 MB, and merges files eight at a time up to a 32nd of the budget (16 MB to 2 GB). It stands still while a block executes (`Store::lull`).
- Files are never changed. The first page is written last, after the rest is on the disk, so a file cut short by a crash is recognized and deleted. Each chunk of 16 KB and the index have a checksum.
- At a start the files are held against the store's head by block hash. Blocks the files lack are read back from the store's log, at most 4,096. If that does not close the gap, the window starts at the head. A reorg cuts the newest run and does not rewrite it.
- A request keeps the runs it started with, so blocks, merges and deleted files do not disturb it. A long call at an older block that loses its head view, because a checkpoint replaced pages it needs, goes on with a newer one.
- Memory: an index of 1/85 of the files' size, about 400 MB at 32 GB, and the runs not yet written, which go to disk at 4 MB. When over 128 MB wait, writing has fallen behind: the files and the oldest waiting runs are given up, the window begins after them and the log says so.
- Size: 400 recorded mainnet blocks of 32 transactions on average take 12.6 KB each. At a block every 200 ms that is 5.4 GB a day, so the default of 32 GB holds about 2.7 million blocks, six days: longer than the default of `--rpc-history-gb` keeps the headers that `eth_call` needs, for half its space. 120,000 invented blocks of 222 changes each, merged into larger files, took 8.1 KB each.
- Time in those 120,000 blocks: 100 us for a value that has to be read from an NVMe disk, 8 us from the page cache, 0.2 us for a key that never changed. Over HTTP `eth_getStorageAt` takes 34 us at the head and at the blocks just below it. `eth_call` at `latest` costs the same with and without the state history.
- A damaged file is set aside as in the history above, and the window begins after it. It leaves the same 8 GB of the disk free.
- `sidewinder_state_history_oldest_block`, `_disk_bytes` and `_gaps_total` say how it does. Deleting `state-history` while the node is stopped is safe.

## Proofs at older blocks
`DATADIR/proof-history`, off by default. The files are those of the state history with other contents: the references (hashes) of trie nodes as they were before a block replaced them.
- A node's reference depends only on the leaves under it. Kept are the nodes 1, 3 and 5 nibbles below a root, as far as `rootd` holds the top of that trie. A proof at block N takes for each of them the first reference replaced after N, or the one in the arena if there is none. It computes the levels between from up to 256 references that lie next to each other. The lowest levels come from the leaves: those of the store, with the old values of the state history over them.
- Every node is compared with the hash its parent names, starting at the `stateRoot` of header N. A wrong or missing reference can cost time or give an error, never a wrong proof.
- If the kept references of a level do not fit, as after a trie's top grew deeper since N, everything below that level is computed from the leaves. More than 65,536 leaves give -32005 `the proof needs too many leaves of a trie whose nodes are not kept`.
- With the option on, the block thread copies the references it is about to replace, 342 a block. That adds about 0.05 ms (0.02 ms for the copies, measured with 289 references a block, the rest to hand them over) to a block. With the option off it does nothing.
- The references are not in the store's log. After a start the node executes the blocks since the last save of the roots again and gets them back that way, so a save of the roots does not count before the proof files reach its block (`persist_done` in the log says `proofs_kept=1`). The thread that writes the save waits for them, at most 30 s, the block thread does not. If they are not there by then the save counts without them, and the window may begin anew after a crash.
- Size: 15.5 KB a block for the references 700 recorded mainnet blocks replace, 342 on average with the trie depths of a full node. At a block every 200 ms that is 6 to 7 GB a day, more than the state itself, because hashes do not compress. 28,000 blocks, the recorded ones repeated with invented prefixes, came to 13.0 KB a block after merging.
- Time: reading the kept references of one proof from a window of 28,000 blocks takes 0.05 to 0.9 ms (median, by the age of the block), 0.7 to 5.3 ms if the files are not in memory. A whole `eth_getProof` over HTTP, on a chain of 400 recorded blocks: 0.6 to 1.0 ms at the head, 3.5 to 4.3 ms at an older block, 4.2 to 4.9 ms with the files not in memory. That store holds only what the 400 blocks touch, so a range with 256 references crosses many pages with few leaves. A store with all of mainnet was not measured.
- Memory: as for the state history, for its own budget.
- `sidewinder_proof_history_oldest_block`, `_disk_bytes` and `_gaps_total` say how it does. Deleting `proof-history` while the node is stopped is safe.

## Errors
| code | when |
|---|---|
| 3 | reverted, with the revert data if there is any |
| 4444 | block outside the history, or state or a proof outside its window |
| -32000 | state not available, a trace that ran out of time or whose options cannot be read, a stored block that fails its checksum, transaction refused, sequencer unreachable, or `state is moving, try again` when 2 s were not enough for a proof between two blocks |
| -32001 | block not found |
| -32005 | a limit: log range, log count, response size, leaves of a proof, server busy |
| -32600 -32601 -32602 -32700 | JSON-RPC standard. A log or fee range beyond the head is -32602, as are more than 1,024 slots in a proof |

When a batch exceeds the response limit, the call that crossed it and all later ones get -32005 with their own ids.

## Fields
Receipts carry `l1Fee` `l1GasUsed` `l1GasPrice` `l1FeeScalar` before Ecotone, `l1BaseFeeScalar` `l1BlobBaseFee` `l1BlobBaseFeeScalar` since, `operatorFeeScalar` `operatorFeeConstant` when set, `daFootprintGasScalar` and `blobGasUsed` since Jovian, `depositNonce` and `depositReceiptVersion` for deposits. Blocks with the time deposit have `timestampMs`; their transactions and logs `blockTimestampMs`.

`eth_getProof` answers as Geth does. Every node from the root to the key is listed, nodes shorter than 32 bytes only inside their parent, and for an absent key also the leaf or extension that differs. An account that does not exist has zero for `codeHash` and `storageHash` and no nodes for its slots. `key` comes back as 32 bytes if 63 or 64 digits were sent, otherwise as the shortest quantity.

## Proofs
- The nodes near the root come from the arena in which `rootd` keeps the tops of the tries. The block thread writes it as before, in words that other threads may read, plus one word for each trie it moves. For proofs at the head it does nothing else, whether one is asked for or not.
- What hangs below the arena is rebuilt from its leaves, up to a few dozen of them for a large trie and all of them for a small one: those of the last checkpoint with the layers of later changes on top.
- A reader takes no lock, so a block may change the arena under it. Every node is therefore compared with the hash its parent names, starting at the `stateRoot` of the header. A proof that mixes two blocks does not pass, and the request starts again on a new view.
- All reads of the arena come before the first read from disk, to fit between two blocks. After them a proof rests while a block runs, for about 40 ms in all at most.

## Why the block path does not wait
- The block thread sends each committed block into a channel and never takes a lock a reader holds. It moves the receipts, the body and the state changes instead of copying them.
- One updater thread turns them into layers of changes on top of the last store checkpoint. Layers merge by weight, so a lookup passes a logarithmic number of them. Readers take an `Arc` of the current view and keep it for the whole request.
- Below the layers, workers read the checkpoint's pages with `pread`. The store overwrites pages in place during a checkpoint, so every page is checked for its checksum, id and LSN. A page that is too new sends the reader to the next checkpoint; if that is newer than the request's view, the request starts again on a new view.
- Everything is ordered by LSN, which grows with rewinds as well as with blocks.
- Calls run in the interpreter with their own code cache. They do not use the compiled code or the table of precompile results that block execution uses, because callers could fill both and the table has locks.
- If the updater falls 2,048 blocks or 256 MB behind, the block thread drops blocks for the RPC instead of queueing them. State reads then answer `state is catching up` until the next checkpoint, and the dropped blocks are missing from history, in memory and on disk.
- Serving threads run at nice 10, the updater at nice 5.
- Large proofs move megabytes and would push the state a block needs out of the L3 cache. When a proof is asked for, the serving threads therefore look where the block thread last ran and move to processors with another L3 cache. With a single L3 cache they stay, and a steady stream of proofs of 1,000 slots makes each block about 0.5 ms slower.
- While a block executes and commits, a worker holds back its next call, because busy neighbours slow the block's cores and caches even when nothing is locked. The block thread only stores a flag; it never wakes anyone. A call waits 5 ms at most and then its worker has a turn of 0.5 ms, so requests are still answered, at a lower rate, while the node syncs without a pause.

## WebSocket
- Upgrades are accepted on any path of the `--rpc-listen` port while HTTP POST keeps working on the same port.
- Supports text and binary frames, fragmentation, interleaved ping/pong, close handshake, client masking and UTF-8 validation; protocol violations close with RFC 6455 codes (`1002`, `1007`, `1009`). Existing body, batch, response, idle and connection limits apply to messages and batches.
- `--rpc-cors` controls browser `Origin` headers on upgrade: requests without an `Origin` header are accepted, `*` allows any origin, a configured origin requires an exact match, and with no `--rpc-cors` a foreign `Origin` is refused with 403.
- The private SHA-1 routine in `crates/rpcconnection/src/ws.rt` exists solely to compute the RFC 6455 `Sec-WebSocket-Accept` header and must not be used for security.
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
- `crates/rootd`: proofs of every trie, node for node like those of the plain trie in `crates/trie`, after each random block, and at older blocks through growth, refusals, saves, crashes and rewinds.
- `tools/node/proof_check.py HOST:PORT --keys FILE`: checks proofs of a running node against its headers with code of its own, `--older N` also at the last N blocks.
- `crates/rpc`: responses captured from another Base node, receipts across the forks, `eth_getProof` answers recorded from Geth, WebSocket sessions with fragments, pings and wrong frames, access lists of transactions against what was put into them, the fee scalar against a second way of writing it. `crates/rpcconnection`: RFC 6455 vectors and adversarial frames, an origin that does not fit, a reader that reports more than it took. `crates/rpcserver`: slow clients, slow WebSocket readers, many connections, memory limit.
- Fuzzing: `rpc-body`, `http`, `ws-frame`, `history-record` and `state-history` (FUZZING.md).
- `crates/ledger`: random blocks and positional filters against a full scan through reorgs, gaps, restarts and budget cuts. Tests cover torn writes, corrupt piece prefixes, checksum updates and random bit flips.
- `tools/node/history_test.py`: asks a node, restarts it with the state at, below and above the history, kills it, rewinds it and damages its files, and compares answers byte for byte. `SW_HISTORY_CHAIN=FILE` does so with recorded blocks. `tools/siege` cases `history_through_kills` and `history_forgets_a_fork` do it to a syncing node.
- `crates/annals`: random blocks with creations, wipes and destructions, reorgs, groups, gaps, budget cuts, restarts, writes stopped at any step and flipped bits, every read of a key and of a range compared with a map of every block in memory. `tools/node/past.rs` does the same with a real store and its records, and opens a copy of the files each time a block is reported to be on the disk.
- `tools/node/state_test.py`: one node answers state reads and calls while its head is N, block after block. Another is asked the same at N afterwards, while its head moves, after a restart, a kill, rewinds, a fork and damaged files, and has to give the same answers. Proofs are part of the questions. The made chain destroys and re-creates contracts and crosses Ecotone. `SW_HISTORY_CHAIN=FILE` uses recorded blocks. The two `tools/siege` cases above compare older state, too.
- `tools/node/trace_test.py`: every trace method over HTTP on a made chain and on Ethereum's reorg tests: traces against receipts and against each other, first and repeated, limits and refusals. `SW_HISTORY_CHAIN=FILE` does so with recorded blocks, `SW_TRACES_KNOWN=DIRECTORY` also compares with the answers of another node.
- `tools/traces/geth.py`: our tracers against those of a go-ethereum binary over the state tests. `tools/traces/run.py` runs go-ethereum's own tracer tests, `tools/eest/steps.py` compares each step with the Python execution specifications.
- `tools/node/ws_test.py`: end-to-end Python (stdlib) WebSocket, subscription, reorg, filter, slow-reader and flood tests against the node driver.
- `run.py`'s driver takes `--replay-chain FILE` to replay recorded blocks with the RPC on, into a store made anew in `replay-chain` under `--datadir`. `--replay-rewind-every N --replay-rewind-depth D` adds reorgs, `--replay-skip N` turns the RPC on after N blocks, as if the node had been restarted there, `--replay-state FILE` writes the final state for comparison, `--replay-headers FILE` supplies the real headers, `--replay-safe-lag N` puts `safe` N and `finalized` 2N blocks behind the head.
- `python3 -I tools/node/proof_check.py HOST:PORT --keys FILE` asks a running node for proofs and checks each against the state root of its block, with its own Keccak, RLP and trie walk. `--keys` holds lines of an address and its slots.
