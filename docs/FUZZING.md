# FUZZING

Machine-oriented. `tools/fuzz`: coverage-guided fuzzing with no dependencies. The store has its own model-based fuzzer (`tools/coilfuzz`, STORE.md).

## Running it
```
python3 -I tools/fuzz/run.py --seconds 20                 every target, coverage build
python3 -I tools/fuzz/run.py --only discv5 --seconds 600  targets whose name contains discv5
python3 -I tools/fuzz/run.py --asan --seconds 20          the same inputs under AddressSanitizer
python3 -I tools/fuzz/run.py --compare                    whole corpus: native build against a portable build
```
- State lives under `SW_FUZZ_DIR` (corpus, findings) and `SW_FUZZ_BUILD`. A corpus is kept between runs and shared by all three modes. Exit status 1 means a new finding.
- A finding is the input plus a `.txt` with the panic, the crash output or the exceeded limit.

`tools/fixtures/fuzz.sh` runs every target for one second with a fixed seed in the gate, which keeps the targets compiling and the seeds valid. Finding new bugs takes longer runs.

## How it works
- `engine.rs`: the loop. rustc's `sancov-module` pass with 8-bit counters marks edges; the wrapper leaves the engine itself out. Mutations: bits, bytes, arithmetic, interesting numbers, splices, target words, RLP-aware edits that keep lengths right (`Shape::Rlp`), and `resize_field`, which changes a piece and the length byte before it together.
- Every target returns a digest of what it computed. `--compare` runs the corpus in a `target-cpu=native` build and in a plain x86-64 build and compares digests, so the AVX-512 paths are checked against the portable ones.
- Limits per input: peak heap and CPU time (`Target`). A small message that costs 64 MB or 200 ms is a finding, because peers can send it. A slow input is timed three times and the shortest counts.

## Targets
| group | targets | what must hold |
|---|---|---|
| execution-layer peers | `rlp` `ethwire` `rlpx-peer` `rlpx-auth` `backfill` `discv4` `enr` | decode, encode back to the same bytes, no panic, bounded memory; `backfill` drives the real scheduler with invented replies |
| what peers ask of an Ethereum node | `peer-requests` `peer-transactions` `tx-fetcher` `peer-desk` `packed-frames` | `peer-requests`: every request of eth/69 to eth/72 and snap that parses is written again and read as the same request, never names more hashes than its bytes can hold, and has an empty answer of its own kind with its id in at most 48 bytes. `peer-transactions`: announcements, transactions and cells encode back, a hash covers the transaction and not its blobs, and what was announced and then delivered is never called a lie. `tx-fetcher`: under invented peers, announcements, answers, delays and departures no hash is asked of two peers at once, no request is over its limits, and nothing is remembered when the last announcer has left. `peer-desk`: no ticket twice, never more in flight than the limits, requests that wait are taken in their order and forgotten with their peer, floods counted once. `packed-frames`: a literal frame decompresses to its input, and no accepted frame grows beyond 22 times its size |
| consensus-layer peers | `discv5` `discv5-header` `discv5-message` `addresses` `libp2p-open` `yamux` `gossip-rpc` `gossip-block` `snappy` | as above; `discv5-header` masks a clear header so mutations reach the parser behind the cipher; `gossip-rpc` runs half of its inputs under small limits, and what the router remembers and holds stays within them |
| clients | `http` `ws-frame` `rpc-body` `json` `jwt` | as above |
| clients of the Beacon API | `beacon-api-request` `beacon-api-json` | `beacon-api-request`: a request within the server's limits parses the same whole, cut at its own length and cut short; its path is taken to a route, and each part of it read as an id, without a crash; its query splits into pairs that split the same again when escaped byte by byte; lists of numbers stay below their bound; SSZ is chosen only when the Accept header names it. `beacon-api-json`: a block, column sidecar or payload envelope read from JSON is sound SSZ, is written as JSON and read back as the same bytes |
| servers this node asks | `download` `tls` | the same outcome and the same bytes in one piece or cut into parts; `download`: never more than the limit, and equal to `http::parse_response` where both apply; `tls`: starts from recordings of real servers |
| your L1 node | `l1-reply` | as above; blocks, receipts, blobs and transactions of every type, starting from real replies |
| chain data | `transaction` `header` `compression` `derive-frames` `derive-batch` | as above |
| consensus layer of Ethereum | `beacon-ssz` `light-client` `beacon-wire` `columns` `beacon-requests` `range-sync` `gossip-rules` | `beacon-ssz`: every container of every fork, for both presets, encodes back to the same bytes and each branch proves its field against the root. `light-client`: invented updates with real signatures; no head or finalized block without two thirds of the committee, none after a contradiction. `beacon-wire`: requests and replies cut anywhere give what the whole message gives. `columns`: only cells that belong to the commitments are taken, and a blob put together from them commits to its commitment. `beacon-requests`: a request for blocks, columns or envelopes that is accepted has one form, stays within the limits and is written again as it came; metadata likewise; an answer read under a budget gives what the unbudgeted reader gives, cut short, whole or in pieces, and never more bytes than the budget; a node id names two neighbouring attestation subnets for a whole period and custody columns that only grow with the group count. `range-sync`: invented peers on two branches answer honestly, in part, out of order, with changed bytes, with data of other blocks or not at all, leave and join, and the chain refuses segments: no more bytes wait than the bound, a peer has one request of a kind at a time and none beyond the limits, each segment starts where the chain is and links within, and columns and envelopes come with their block. `gossip-rules`: a message of any gossip topic of Fulu or Gloas, begun from accepted ones and changed anywhere, at any time of the slot and after an earlier message: two looks at it agree, cells and proofs that a claim names lie inside the message, nothing is accepted without a claim or against the checkers, a failed signature gives its own reason, a refused message leaves no trace, and no message is accepted twice (a partial column may come again, and its header stays once its signature held) |
| blocks and access lists of Ethereum | `access-list` `ethereum-block` | `access-list`: an accepted list encodes back to itself, a builder fed with its contents writes the same bytes, and every lookup equals a plain scan. `ethereum-block`: a header, block or payload read from bytes gives the same hash by a second way |
| files of the RPC history | `history-record` | as above, with checksums made right first so mutations reach the parser |
| files of the state history | `state-history` | chunks and indexes behind the checksum: what is accepted is written again byte for byte, and each entry is found by a search |
| execution | `evm` `precompiles` `natives` | no panic, bounded cost, native build equals portable build |
| traces | `traces` `trace-options` | `traces`: invented contracts under every tracer end as in a normal run, the answer is JSON within its bound, and the first trace of a block equals the second. `trace-options`: no panic |
| interpreter against JIT | `compiled` | an invented set of contracts gives the same result, gas, logs, storage and read set interpreted and compiled, at five gas limits (`crates/forge/src/weave.rs`) |
| serial against parallel | `blocks` `blocks-vault` `transfers` | an invented block gives the same result executed in order and executed speculatively by 2 to 5 workers with random read delays |
| the pool | `pool-transaction` `pool-sidecar` `pool-model` | `pool-transaction`: what is admitted comes out byte for byte, can pay, and has the sender that a block sees. `pool-sidecar`: a blob transaction changed in any byte, cut short or in the form of the other fork is refused, and the untouched one is not. `pool-model`: the input is a tape of moves (arrivals, replacements, picks of a block in the making, imports, reorgs, base fee up and down, credits, a full pool, time); after every move the pool holds what a plain, slow pool written beside it holds, refuses what that one refuses, and would pick the same next 50 transactions (`crates/poolmodel/src/lib.rs`). A shorter tape is a shorter game, so a finding shrinks |
| building blocks | `block-building` | an invented order of transactions, heads, requests with odd attributes and `getPayload` in the middle of a build: each block handed out is executed again and comes out with its hash and its value, and never pays less than one before it |
| ways to run a block of Ethereum | `ethereum-blocks` | an invented block with all five kinds of transaction, withdrawals and system contracts gives the same receipts, requests and state in order, along its access list, with values that arrive late, and through the scheduler; a list changed in one place is refused |

## The store
```
python3 -I tools/coilfuzz/run.py --seeds 48 --blocks 4000             random blocks against a model, 8 seeds at a time
python3 -I tools/coilfuzz/run.py --seeds 16 --crowded                 many accounts in few buckets
```
Each seed commits invented blocks and strides to an overlay of a small store and keeps the same state in ordered maps. Contracts grow to 20,000 slots, some lose most of theirs again, checkpoints are cut at four stages, blocks are unwound and committed anew, and the store is closed and opened with and without its saved filters and values. Before every commit the old values of all touched accounts and slots, and some that do not exist, are read the way the node reads them (`poke_account`, `poke_storage`, or a `Lens` while the store is lent), so filters come into use; the budget, the heat they need and the pace at which they are built depend on the seed. The last line of a seed counts filters built, filters restored and reads they answered. A seed that builds filters and never gets an answer from one fails.

## Does it find bugs
A fuzzer that reports nothing may be blind, so bugs were planted on purpose and each had to be found within about a minute:
| planted bug | target | caught by |
|---|---|---|
| snappy: a copy may start one byte before the output | `snappy` | overflow panic |
| http: header count limit off by one | `http` | index panic |
| discv5: a WHOAREYOU packet may carry extra authdata | `discv5-header` | packet does not encode back to itself |
| yamux: receive window checked only on the last frame of a stream | `yamux` | overflow panic |
| keccak: one wrong rotation in the AVX-512 version | `--compare` | digests differ |
| sched and executor: a stale balance guard is accepted unless the balance is zero | `transfers` | parallel block differs from serial |
| beacon: the first field with a variable length may start one byte late | `beacon-ssz` | container does not encode back to itself |
| beacon: a byte list has no longest length | `beacon-ssz` | as above |
| beacon: half of the committee is enough | `light-client` | head signed by fewer than two thirds |
| beacon: updates are taken after a contradiction | `light-client` | update accepted by a halted follower |
| lightclient: a request may be longer than its limit | `beacon-wire` | limit exceeded |
| snappy: the count of skipped chunks starts anew with each piece | `beacon-wire` | pieces and whole message differ |
| beaconwire: a column request by root may hide bytes before its list | `beacon-requests` | request does not encode back to itself |
| beaconwire: a chunk is not taken off the budget | `beacon-requests` | more bytes than the budget |
| beaconnet: range sync asks without looking at what already waits | `range-sync` | more waiting than the bound |
| beaconnet: a batch is handed out without linking to the chain | `range-sync` | segment starts elsewhere |
| beaconnet: data whose block is not in the batch is taken | `range-sync` | data without its block |
| beaconnet: a peer with an open request is asked again | `range-sync` | two requests of a kind at one peer |
| gossipsub: seen ids are never forgotten | `gossip-rpc` | more remembered than the limit |
| beacon: columns that need no recovery are not compared with their commitment | `columns` | blob does not commit to its commitment |
| beacon: a column index one past the last | `columns` | column with index 128 accepted |
| gossiprules: an accepted exit is not remembered | `gossip-rules` | one message accepted twice |
| gossiprules: the header of a partial column is kept though its signature failed | `gossip-rules` | a refused message left a trace |
| gossiprules: a message with a bad signature is remembered | `gossip-rules` | a refused message left a trace |
| gossiprules: the proofs of a column may start after the end of the message | `gossip-rules` | overflow panic |
| bal: a search in the changes takes the wrong side of an equal index | `access-list` | the writes of the list itself are refused |
| bal: no limit on the number of items | `access-list` | list accepted beyond its gas |
| ethereum: bytes after the end of a block are ignored | `ethereum-block` | block does not encode back to itself |
| beacon: the block hash of a payload is not compared | `ethereum-block` | second hash differs |
| bal: a list may hold more writes than the block made | `ethereum-blocks` | false list accepted |
| sched and executor: a stale read of a zero slot is accepted | `ethereum-blocks` | parallel block differs from serial |
| txpool: the last blob of a transaction is not proved | `pool-sidecar` | wrong sidecar accepted |
| txpool: the commitments are not compared with the hashes in the transaction | `pool-sidecar` | as above |
| ethbuilder: a slot stays written after its transaction left the draft | `block-building` | another state root |
| ethbuilder: a transaction that ran twice counts one wei too much | `block-building` | the value is not what the fee recipient got |
| ethereum: what the fee recipient gets is missing in the access list | `block-building` | another hash of the access list |
| elnet: a request for transactions is forgotten while a peer still has it | `tx-fetcher` | a hash is asked of two peers at once |
| elnet: a hash stays wanted after its last announcer left | `tx-fetcher` | hashes remembered when nobody is left to give them |
| snap: the empty answer to a range lacks its list of proofs | `peer-requests` | an empty answer that its reader refuses |
| elnet: the empty answer to a request for cells has the shape of another message | `peer-requests` | an empty answer that its reader refuses |
| elnet: of the requests that wait for a budget the newest is taken first | `peer-desk` | requests that wait leave in another order than they came |
| elnet: the waiting requests of a peer that left are still counted | `peer-desk` | the count of waiting requests differs from the model's |

The stale balance guard was missed at first, for two reasons worth remembering: no invented transaction ever recorded a guard, and the first version of `transfers` wrote its balances to the wrong storage slots, so every transfer failed. Coverage did not show either. Check that a target reaches the state it is meant to test.

Three of the fourteen bugs planted for Ethereum were missed at first too. All transactions of an invented block had one sender, so the scheduler ran them in order. The gas limit of an access list was drawn at random and never lay just below what the list needs. And one slow kind of input took nearly all the time of `columns`.

Two of the six planted for the pool and the builder were missed as well. No input ever put the right sidecar of one transaction around another; now some do. The other, a worse block that replaces a better one, `block-building` still does not find: the plan is compared first, and a run has few drafts. A unit test finds it.

The store's fuzzer was blind in the same way: filters were switched on, but it read by hash only, and no filter is built for such reads. A filter that missed slots written while its extent widened got past it. Now that bug is found within 20 seconds, and so are a filter that leaves out one page in seven of a widening extent, slots written during a background scan that are not passed on, and slots that are passed on but forgotten when the scan ends.
