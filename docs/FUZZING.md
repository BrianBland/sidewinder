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
| consensus-layer peers | `discv5` `discv5-header` `discv5-message` `addresses` `libp2p-open` `yamux` `gossip-rpc` `gossip-block` `snappy` | as above; `discv5-header` masks a clear header so mutations reach the parser behind the cipher |
| clients | `http` `ws-frame` `rpc-body` `json` `jwt` | as above |
| your L1 node | `l1-reply` | as above; blocks, receipts, blobs and transactions of every type, starting from real replies |
| chain data | `transaction` `header` `compression` `derive-frames` `derive-batch` | as above |
| files of the RPC history | `history-record` | as above, with checksums made right first so mutations reach the parser |
| files of the state history | `state-history` | chunks and indexes behind the checksum: what is accepted is written again byte for byte, and each entry is found by a search |
| execution | `evm` `precompiles` `natives` | no panic, bounded cost, native build equals portable build |
| interpreter against JIT | `compiled` | an invented set of contracts gives the same result, gas, logs, storage and read set interpreted and compiled, at five gas limits (`crates/forge/src/weave.rs`) |
| serial against parallel | `blocks` `blocks-vault` `transfers` | an invented block gives the same result executed in order and executed speculatively by 2 to 5 workers with random read delays |

## The store
```
python3 -I tools/coilfuzz/run.py --seeds 48 --blocks 4000             random blocks against a model, 8 seeds at a time
python3 -I tools/coilfuzz/run.py --seeds 16 --crowded                 many accounts in few buckets
```
Each seed commits invented blocks and strides to an overlay of a small store and keeps the same state in ordered maps. Contracts grow to 20,000 slots, some lose most of theirs again, checkpoints are cut at four stages, blocks are unwound and committed anew, and the store is closed and opened with and without its saved filters and values. Before every commit the old values of all touched accounts and slots, and some that do not exist, are read the way the node reads them (`poke_account`, `poke_storage`, or a `Lens` while the store is lent), so filters come into use; the budget, the heat they need and the pace at which they are built depend on the seed. The last line of a seed counts filters built, filters restored and reads they answered. A seed that builds filters and never gets an answer from one fails.

## Does it find bugs
A fuzzer that reports nothing may be blind, so bugs were planted on purpose and each had to be found within 40 to 60 seconds:
| planted bug | target | caught by |
|---|---|---|
| snappy: a copy may start one byte before the output | `snappy` | overflow panic |
| http: header count limit off by one | `http` | index panic |
| discv5: a WHOAREYOU packet may carry extra authdata | `discv5-header` | packet does not encode back to itself |
| yamux: receive window checked only on the last frame of a stream | `yamux` | overflow panic |
| keccak: one wrong rotation in the AVX-512 version | `--compare` | digests differ |
| sched and executor: a stale balance guard is accepted unless the balance is zero | `transfers` | parallel block differs from serial |

The last one was missed at first, for two reasons worth remembering: no invented transaction ever recorded a guard, and the first version of `transfers` wrote its balances to the wrong storage slots, so every transfer failed. Coverage did not show either. Check that a target reaches the state it is meant to test.

The store's fuzzer was blind in the same way: filters were switched on, but it read by hash only, and no filter is built for such reads. A filter that missed slots written while its extent widened got past it. Now that bug is found within 20 seconds, and so are a filter that leaves out one page in seven of a widening extent, slots written during a background scan that are not passed on, and slots that are passed on but forgotten when the scan ends.
