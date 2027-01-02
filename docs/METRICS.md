# METRICS

Numbers about a running node in the text format Prometheus reads (version 0.0.4). Code: `crates/meter` (counters, gauges, histograms, the text, the HTTP service), `tools/node/metrics.rs` (the table below).

## Turning it on
```
./sidewinder run --datadir D --metrics 9100
```
Off unless asked for. `--metrics [IP:]PORT`: a port alone and `localhost:PORT` bind 127.0.0.1. Any other IPv4 address has to be written out. There is no authentication and no TLS. If the address cannot be bound the node does not start.

`GET /metrics` answers. Every other path and method is a 404.

```
scrape_configs:
  - job_name: sidewinder
    static_configs:
      - targets: ["127.0.0.1:9100"]
```

## The metrics
| name | type | unit | meaning |
|---|---|---|---|
| `sidewinder_build_info{commit}` | gauge | | always 1. The commit the binary was built from, `-dirty` if the tree had changes, `unknown` without git |
| `sidewinder_head_block` | gauge | block number | newest committed block |
| `sidewinder_head_timestamp_seconds` | gauge | Unix time | timestamp in its header |
| `sidewinder_safe_block` | gauge | block number | newest block confirmed by L1 data: needs `--checkpoint`, or a forkchoice update in Engine API mode |
| `sidewinder_finalized_block` | gauge | block number | the same for finalized L1 data |
| `sidewinder_peer_head_block` | gauge | block number | highest block an execution-layer peer has announced |
| `sidewinder_blocks_executed_total` | counter | blocks | blocks committed. A block committed again after a reorg counts again |
| `sidewinder_gas_executed_total` | counter | gas | gas used by those blocks |
| `sidewinder_block_receive_to_commit_seconds` | histogram | seconds | from the arrival of a gossiped block to its commit, in whole milliseconds. In Engine API mode and on the Ethereum node: the work on one block that arrives, commit included. Backfilled blocks are not in it |
| `sidewinder_block_execution_seconds` | histogram | seconds | executing a block |
| `sidewinder_block_state_root_seconds` | histogram | seconds | computing the state root, with the reads it needs |
| `sidewinder_block_commit_seconds` | histogram | seconds | writing the block to the log and the store |
| `sidewinder_wrong_blocks_total` | counter | blocks | blocks that could not be executed or whose results differ from their header |
| `sidewinder_peers{protocol}` | gauge | peers | connected peers: `eth` is the execution layer, `gossip` the consensus layer |
| `sidewinder_blocks_received_total{protocol}` | counter | blocks | blocks fetched from `eth` peers, and blocks that arrived by `gossip` |
| `sidewinder_eth_received_bytes_total` | counter | bytes | bytes received from execution-layer peers. Gossip bytes are not counted |
| `sidewinder_peer_requests_total{kind}` | counter | requests | what execution-layer peers asked of this node: `headers`, `bodies`, `receipts`, `access_lists`, `pooled` (transactions by hash), `account_range`, `storage_ranges`, `byte_codes`, `trie_nodes`, `snap_access_lists`, `announcement` and `broadcast` (transactions announced or sent whole). Only an Ethereum node that answers peers has these and the next eight |
| `sidewinder_peer_answers_total{kind}` | counter | requests | those answered from the store |
| `sidewinder_peer_empty_answers_total{kind}` | counter | requests | those answered empty because the block or the state that was named is not kept, the request could not be read, or blocks were committed faster than the answer could be built in six tries |
| `sidewinder_peer_refused_total` | counter | requests | answered empty because 16 requests of the peer already waited for a budget (`--serve-mbit`), or the request was larger than 256 KiB |
| `sidewinder_peer_floods_total` | counter | peers | dropped for more than 512 refused requests in ten seconds |
| `sidewinder_peer_stalled_total` | counter | peers | dropped because they asked and did not read the answers for 30 seconds |
| `sidewinder_peer_served_bytes_total` | counter | bytes | answers sent, as compressed |
| `sidewinder_peer_requests_waiting` | gauge | requests | requests being answered at this moment |
| `sidewinder_peer_requests_held` | gauge | requests | requests that wait for a budget of bytes, disk reads or processor time |
| `sidewinder_peer_sessions_ended_total{reason}` | counter | sessions | sessions that ended after the handshake: `peer_left` (the peer closed, most often because it is full), `timeout`, `useless` (nothing we could ask of it), `other_chain`, `flood`, `stalled`, `fault` (it broke the protocol), `shutdown` |
| `sidewinder_peer_transactions_received_total{how}` | counter | transactions | heard from peers: `announced` by hash, sent `whole`, or `fetched` after an announcement. Only with a transaction pool, as the next five |
| `sidewinder_peer_transactions_sent_total{how}` | counter | transactions | told to peers: `announced` by hash or sent `whole` |
| `sidewinder_peer_transactions_taken_total` | counter | transactions | of those received, the ones the pool took |
| `sidewinder_peer_transaction_requests_late_total` | counter | requests | requests for announced transactions not answered within five seconds; the hashes are then asked of another peer that announced them |
| `sidewinder_peer_transaction_liars_total` | counter | peers | dropped for a transaction that does not match its announcement, a blob transaction sent whole, or one the pool called a fault |
| `sidewinder_peer_transactions_wanted` | gauge | transactions | announced and not yet fetched |
| `sidewinder_store_page_hits_total` | counter | lookups | page lookups the store's pool answered from memory |
| `sidewinder_store_page_misses_total` | counter | lookups | page lookups that had to read the disk |
| `sidewinder_store_values_restored_total` | counter | values | hot values taken over from the last clean stop, 0 after a kill |
| `sidewinder_store_values_refused_total` | counter | files | files of hot values that were damaged or of another state |
| `sidewinder_store_filters_in_memory` | gauge | pages | filter pages in memory |
| `sidewinder_store_filter_asks_total` | counter | slots | reads of slots whose data page was not in memory and whose group has a filter |
| `sidewinder_store_filter_misses_total` | counter | slots | those of them whose filter was not in memory either: both pages are read |
| `sidewinder_store_filter_denials_total` | counter | slots | reads of absent slots answered by a filter page, without their data page |
| `sidewinder_store_filter_wasted_total` | counter | pages | data pages read for a slot that a filter page let through and that was absent |
| `sidewinder_store_filter_reads_total` | counter | pages | filter pages read from disk |
| `sidewinder_store_filter_builds_total` | counter | pages | filter pages built anew from the data pages of their group |
| `sidewinder_store_wal_bytes_total` | counter | bytes | bytes appended to the write-ahead log |
| `sidewinder_store_checkpoints_total` | counter | checkpoints | background checkpoints finished |
| `sidewinder_store_checkpoint_seconds_total` | counter | seconds | time the checkpoint thread spent writing them, pacing included |
| `sidewinder_jit_traces_total` | counter | traces | traces compiled to machine code |
| `sidewinder_jit_code_bytes` | gauge | bytes | part of the code arena in use |
| `sidewinder_jit_engine_swaps_total` | counter | swaps | times a full arena was replaced by a new one |
| `sidewinder_pool_queued_transactions` | gauge | transactions | those of the pool that wait for an earlier nonce or for funds. On an Ethereum node and on a Base node in Engine API mode |
| `sidewinder_pool_blobs` | gauge | blobs | what `engine_getBlobs` can be answered with. On an Ethereum node only |
| `sidewinder_pool_bytes` | gauge | bytes | transactions and blobs in the pool. Both kinds of node |
| `sidewinder_pool_accepted_total` `_refused_total` `_replaced_total` `_evicted_total` | counter | transactions | taken, refused, replaced by one that pays more, dropped because the pool was full. Both kinds of node |
| `sidewinder_pool_dropped_total{cause}` | counter | transactions | Base, Engine API mode: transactions that have left the pool, by cause: `included` in a block, `replaced`, `evicted` (pool full), `stale` (nonce used up by another transaction), `unlawful` (a fork changed the rules), `gapped` (blob senders of an Ethereum node only), `old` (waited longer than three hours), `invalid` (could never run when the builder tried it) |
| `sidewinder_pool_unread_transactions` | gauge | transactions | Base, Engine API mode: transactions that wait for their sender's account to be read from disk before the pool decides |
| `sidewinder_pool_unread_refused_total` | counter | transactions | Base, Engine API mode: refused because that read did not land within 2 s |
| `sidewinder_rpc_history_oldest_block` | gauge | block number | oldest block the RPC history has on disk |
| `sidewinder_rpc_history_disk_bytes` | gauge | bytes | size of the RPC history on disk, against `--rpc-history-gb` |
| `sidewinder_rpc_history_dropped_blocks_total` | counter | blocks | blocks left out of it because writing fell behind or failed |
| `sidewinder_rpc_ws_subscriptions` | gauge | subscriptions | open `eth_subscribe` subscriptions |
| `sidewinder_rpc_ws_slow_drops_total` | counter | connections | WebSocket connections closed because the client did not read fast enough |
| `sidewinder_state_history_oldest_block` | gauge | block number | oldest block whose state can be read |
| `sidewinder_state_history_disk_bytes` | gauge | bytes | size of the state history on disk, against `--state-history-gb` |
| `sidewinder_state_history_gaps_total` | counter | gaps | times the window was cut short by missing blocks or a damaged file, not by the budget |
| `sidewinder_pool_transactions` | gauge | transactions | transactions waiting in the pool |
| `sidewinder_payloads_built_total` | counter | payloads | payloads built, Engine API mode only. Improving a payload already built does not count |
| `sidewinder_beacon_slot{of}` | gauge | slot | the beacon chain of an Ethereum node with `--checkpoint`, as all `sidewinder_beacon_*`: the slot of the `clock`, of the `head`, the first slot of the `justified` and of the `finalized` epoch |
| `sidewinder_beacon_head_optimistic` | gauge | 0 or 1 | 1 while the head's payload has not been executed yet |
| `sidewinder_beacon_peers` | gauge | peers | connected peers of the consensus client |
| `sidewinder_beacon_block_import_seconds` | histogram | seconds | state transition, signatures and fork choice of one beacon block |
| `sidewinder_beacon_block_delay_seconds` | histogram | seconds | from the start of the slot to the import, for blocks imported within their slot |
| `sidewinder_beacon_blocks_refused_total` | counter | blocks | blocks that break the rules |
| `sidewinder_beacon_reorgs_total` | counter | reorgs | times the head moved to another branch |
| `sidewinder_beacon_messages_received_total{topic}` | counter | messages | gossip, each message once |
| `sidewinder_beacon_requests_sent_total`, `sidewinder_beacon_requests_failed_total` | counter | requests | what this node asked beacon peers, and what brought no usable answer |
| `sidewinder_beacon_requests_answered_total`, `sidewinder_beacon_served_bytes_total` | counter | requests, bytes | what beacon peers asked of this node, and what was sent to them |
| `sidewinder_process_resident_memory_bytes` | gauge | bytes | resident memory, read from `/proc` when scraped |
| `sidewinder_process_swapped_memory_bytes` | gauge | bytes | memory the system has moved to swap; anything but a few megabytes makes blocks slower ([NODE.md](NODE.md), "Swap") |
| `sidewinder_heap_small_bytes` | gauge | bytes | what the heap has set aside for blocks up to 32 KiB; it stays with the process |
| `sidewinder_heap_large_bytes` | gauge | bytes | larger blocks, in use or kept for the next request |
| `sidewinder_heap_idle_bytes` | gauge | bytes | the part of `sidewinder_heap_large_bytes` that is kept for the next request |
| `sidewinder_heap_returned_bytes_total` | counter | bytes | memory of larger blocks given back to the system because nobody needed them for a second |
| `sidewinder_process_open_fds` | gauge | descriptors | open descriptors, read from `/proc` when scraped |

A payload this node built itself is only committed when it comes back, so it counts in the commit histogram and not in those for execution and state root.

A gauge that has no value yet is left out, not reported as 0. Counters start at 0 with the process.

## Useful queries
```
time() - sidewinder_head_timestamp_seconds
rate(sidewinder_gas_executed_total[1m])
histogram_quantile(0.99, rate(sidewinder_block_receive_to_commit_seconds_bucket[5m]))
rate(sidewinder_store_checkpoint_seconds_total[10m]) / rate(sidewinder_store_checkpoints_total[10m])
```
A block that is wrong stops a node that follows the chain, so the last scrape may miss `sidewinder_wrong_blocks_total`. Alert on `up == 0` and on the age of the head as well.

## How fresh the values are
- Head, blocks, gas, the histograms and the store: at each commit.
- Peers, downloads and the JIT: about every five seconds, with the `P` line. In Engine API mode the JIT values follow each imported block, and peers and downloads do not exist.

## What it costs the block path
- Recording is a relaxed atomic add or store into a static: no lock, no allocation, no text. Every duration was already measured for the log lines. The one clock added is read on the checkpoint thread.
- Recording happens with or without the flag. The flag only starts the thread that answers.
- The page is written on that thread, at nice 10. A scrape during a commit may see the new block count and the old gas; the buckets, `_sum` and `_count` of one histogram may be one block apart, but `_count` always equals the `+Inf` bucket.

## Tests
`crates/meter/src/tests.rs`: the text is read back by a parser written for the test, every bucket edge is hit from both sides, a running service is asked for the page and for things that are not the page, and four threads record while a client scrapes. `tools/node/program_test.py` asks a running node for its page.
