# NODE

Machine-oriented. Status of the sync pipeline (`crates/node`, `tools/node`).

## Status
- Works end to end on Base mainnet: anchor = coil snapshot block (72131931), EL backfill (elnet), speculative execution on several workers, per-block gasUsed/receiptsRoot/logsBloom/blobGasUsed check, coil overlay commit, rootd state root == header stateRoot every block, crash-safe persistence and resume, clnet gossip tip following with EL gap fill.
- The node that runs is a rustc build of `tools/node` (target-cpu=native). `bazel build //tools/node:node_driver` makes the same node with Rattle (o3, unproved, JIT included, no AVX-512, SHA or AES code). The gate builds it on every change.
- Execution: speculative, on `--jobs N` workers (`sched`). Engine API (sequencer and validator) and public JSON-RPC including `eth_call`/`eth_estimateGas` (`executor::Simulator`, reth-compatible estimation).
- Contract code is compiled to x86-64 once a block of it has been visited 16 times (JIT.md). `J` lines, printed about every five seconds and at exit, report contracts, how many of them have tables in code memory (`furnished`), traces, trace bytes, blocks turned away because the memory was full (`crowded`), memory used and compile time.
- Sync from genesis: blocks 0 onward over public peers, with the state root checked every 512 blocks at most and at every block near the tip; docs/STATE.md says how far it has been run.
- Follows L1 as well (`--checkpoint`): safe and finalized heads, sequencer and L1 reorgs, building from L1 when gossip stops.

## Crate `node` (proved, Rust dialect)
- `header::parse_header(raw) -> Option<ExecHeader>`: header RLP fields needed for execution and checks (parent, coinbase, stateRoot, receiptsRoot, bloom, number, gasLimit, gasUsed, timestamp, mixHash, baseFee, blobGasUsed, parentBeaconBlockRoot).
- `state::Backing`: read-only anchor state source (`account`, `storage`, `code` by hash, `block_hash`).
- `state::Overlay<B: Backing>`: implements `evm::Database`. Read-through cache plus all writes since the anchor (accounts, slots keyed by limbs, code, block hashes, wiped-storage set). The backing is never written. `apply(&StateDiff)`: code, then destroyed, then accounts (wipe before slots).
- `sync::transactions_of(body)` splits a body into its envelopes, `block_input` puts header, envelopes and senders together, and `execute` runs them over an overlay. `proves(header, output)` says whether gas used, receipts root, logs bloom and blob gas are those of the header; only then does the driver take the changes. `report_of` names what differs, with (type, success, cumulative gas, log count) for each transaction.
- Tests: header vector from mainnet 72131931 (`vectors/gen.py`, self-certified by keccak == block hash), overlay shadowing, destroy/recreate, body split.

## The program (`tools/node/driver.rs`)
- The store is `Store::open_overlay` over a base that is only read (`base` from the genesis allocation, or a snapshot), `follow::CoilBacking`, and rootd over the saved tops of the state trie. Each block: execute, `changes_from_diff`, `commit_block` (coil commit + rootd apply, root compared with header). Blocks come from peers that keep the whole history (about 28 of the 120 we asked advertise it).
- Saving: log of the store synced, the block in the files of the RPC history (waited for, a second at most), `PREFIX.hashes` (`number hash timestamp` of the last 16,640 blocks, so that a restarted node can still tell where an invented chain left the real one, and of every block since 255 before the last whole save, because the file is replaced before a save is whole), `PREFIX.head`, then the upper levels of the large tops in `PREFIX.tops0` or `PREFIX.tops1` ([STORE.md](STORE.md), Saved tops). A restart takes the newer whole image and unwinds the store to its block; without one it makes the tops from the store's pages. The levels that are not saved come back while the node follows the chain: what a block needs first, the rest between blocks, and `I tops whole` says when nothing is missing any more. A background save writes at most 8 MiB after each commit. Shutdown or the next save lifts the limit. While the node is more than a minute behind the chain, or commits blocks in strides, a save waits until a minute has passed or half the undo ring is used, and its writer does not wait for commits. A save stops the blocks only while the levels are copied.
- Following: clnet reactor in the loop. Gossip V4 envelopes -> `follow::block_from_envelope` (header keccak == block hash) -> pending map keyed by number, candidate whose parent matches the head wins. Gaps go to elnet, anchored on the next milestone of the chain, above the last one on the parent of the lowest signed block, else on a vote of the peers at the height they claim or at the time estimate head + (wall - head_ts - 2 s) * observed block rate (`tools/node/guide.rs`, FAULTS.md).
- RPC and metrics have their own threads. `rpc_service.rs` gets each committed block, rewind and checkpoint through a channel. `archive.rs` writes blocks, receipts and logs to `rpc-history` in the data directory on a thread of its own, `past.rs` the state at older blocks to `state-history`.
- Two `node::Recovery` workers recover senders when a block arrives; execution takes them in order.
- The plan of the memory adds up the pool, the caches, the blocks that wait (three queues, each a sixty-fourth of the memory, 128 to 512 MB), a margin of a sixteenth (at most 4 GB) for what the heap keeps between uses, and the rest, and gives the arena what is left, up to 48 GiB; that whole amount counts, because the tops grow into it during a long sync. With an arena smaller than all tops would take, the largest tries keep coarser tops (STORE.md, "Frontier arena"). A trie that has outgrown its top gets the deeper one without stopping the node: during a sync it is filled at once on all root lanes, at the tip 2 ms after each block (`coil_grow`).
- A build with `--cfg engine_fixtures` has further options for tests: exact sizes, peers and signers of an invented chain, recorded blocks, the pace of saving (the functions marked so in `options.rs`).
- Analyzed bytecode is cached across blocks by code hash (`node::CodeCache`, two generations, 512 MB budget).
- Output lines (tab separated): `I` info, `E number txs gas exec_ms status`, `G number txs exec_ms receive_to_commit_ms slot_to_commit_ms` (gossip blocks), `P` progress every 5 s, `C` clnet counters every 5 s, and `F` final counters. `E stopped REASON` is the last line of a node that gave up (exit status 1), `F halted REASON` that of one that met a block it cannot reproduce (3). A refused block (`REFUSED`) does not stop it unless the sequencer signed that block (FAULTS.md).

## Strides: catching up

When at least 32 blocks wait that fit on the head, the driver takes up to 512 of them as one stride, with one state root and one commit. It does so on every store and in every mode: from genesis, from a snapshot, while following, and with RPC. It never waits for a stride to fill. With fewer waiting, as at the tip, each block is run and committed alone, so its state can be asked for later.

A stride runs in groups of at most 2,048 transactions, cut at block boundaries. Each group has one scheduler and reads the writes of the groups before it from memory. The main thread commits transactions in order, block after block, while the workers run the later ones; threads of their own encode the receipts of finished blocks, prepare the next group and collect its writes ([SCHED.md](SCHED.md)). A stride takes no further group once its writes pass 262,144 accounts and slots, counted again for every block that writes them, or once its changes, receipts and logs pass 64 MB; the blocks behind it start the next stride. It is offered no further block once the bodies pass 64 MB. A block with more transactions than a group holds runs alone. The time in the `E` line of a block is a share of its group's time.

The driver checks header continuity, gas used, receipts root, logs bloom and blob gas used separately for each block. It checks the Isthmus withdrawals commitment against the message passer until a block of the stride changes that account, and again for the last block. It computes the state root once from the combined writes and compares it with the last header before committing to coil. A wrong intermediate state root or withdrawals commitment alone can go undetected. The last state, every receipt and every block hash remain checked.

While a stride runs, a thread of its own keeps the peers served and the next blocks coming (`Node::attend`), as many as their queue holds. Only the main loop selects or changes the chain. A height with two candidates, a different parent or a header that breaks a rule ends the stride before it. If a check fails, the driver commits nothing, restores and verifies the old frontier if it had applied the writes, and runs the blocks of that stride one at a time, so that the wrong block is named and refused as any other. A store or frontier I/O failure stops the node. `I stride_retry` names the range and reason. `F strides` reports successful strides and blocks.

One WAL record covers a stride, with the head before it as parent. The hashes file retains intermediate block hashes and timestamps. A restart unwinds whole records to the block of the saved tops. A reorg goes back to the end of a stride too: if the last shared block lies inside one, the node goes back to the block before the stride and takes the shared blocks of the other chain again. Metrics, RPC and progress count every accepted block, with root and commit time charged to the last block of a stride. RPC shows the last block of a stride as the head and has every block of it with its receipts and logs; the state in between is not kept ([RPC.md](RPC.md)).

Stride commits start the checkpoint writer as soon as the dirty pages freeze. Background writers pause while transactions execute and go at full speed during the state root and the commit ([STORE.md](STORE.md)); Checkpoints started by single blocks are paced at 32 MB/s with a depth of four.

Check:

```
python3 -I tools/siege/run.py wrong_credit stride_stop killed_often killed_with_torn_writes power_cut_at_first_start power_cut_while_running
```

Siege plants a wrong deposit credit and requires the single-block retry to stop at the offending block.

## The heap (`granary`)

The driver built by rustc brings its own allocator. With libc's, 14% of the workers' time during a sync went into `malloc` and `free`: threads waited for each other's arenas, and what one thread frees was allocated by another most of the time.

- 40 size classes up to 32 KiB, four to each doubling, so at most a fifth of a block is unused. Every thread keeps a list of free blocks for each class; taking and giving a block are a few instructions without an atomic one.
- Blocks change hands in batches of up to 32 KiB. A thread with a full list and a full spare batch puts the spare one into the depot of that class; a thread that runs dry takes a whole batch from there. A lock is held for the exchange of one pointer.
- New blocks are cut from chunks of 16 MiB on 2 MiB boundaries, which the kernel can back with huge pages. Memory of the classes stays with the process and is used again.
- Blocks above 32 KiB come from a second store (`yard.rs`), up to 64 MiB in the same steps of a quarter doubling, each kind behind its own lock. A freed block keeps its pages for the next request as long as not too many wait like that (`idle_heap` in the memory budget, at most 512 MB). Once a second the thread `rake` takes the blocks nobody needed during that second and gives their pages back to the kernel; the address stays and is the next to be used when the warm ones run out. A block above 64 MiB is mapped and unmapped on its own, on huge pages.
- The lists of a thread that ends are passed on whole to the next one that starts.

Measured on 20,480 mainnet blocks from April 2024, workers executing in strides: 11.9 Ggas/s with the allocator of glibc, 14.6 with this one, and 2 GB less memory at the peak.

## Running it (`./sidewinder`, `tools/node/options.rs`)
[QUICKSTART.md](QUICKSTART.md) is the page for someone running it for the first time. `./sidewinder` is a few lines of shell: it builds the program (`tools/node/build.py`, under `target/node`) and hands its words to it. The program can as well be started by itself; `./sidewinder build` prints its path.

- `run --datadir DIR` starts the node, `check` with the same words says what would stop it.
- `--network` is `base-mainnet` (without the option), `base-sepolia`, `ethereum`, `sepolia` or `hoodi`. Genesis files and bootnodes of the Base networks are in the program. `--genesis FILE` starts a chain of your own instead, and `--network` then only says of which kind it is; such a chain has no bootnodes, so name a `--peer`.
- Base follows the chain. `--until N` syncs to N and stops, without gossip and L1. `--engine-listen [IP:]PORT` takes orders from a consensus client instead of looking for peers; the secret is `DIR/jwt.hex`, written on the first start, or the file of `--engine-jwt`.
- `--coil S --overlay O --roots R` starts from a snapshot ([below](#snapshots-starting-from-a-reth-database-instead-of-from-genesis)). `--persist P` says where the tops of the state trie are saved, otherwise `rootd` beside the overlay, and without `--datadir` everything else lies beside the overlay as well.
- `--checkpoint ROOT` and `--l1-peer` make Base read L1 ([below](#following-without-trusting-the-sequencer---checkpoint-root)). Ethereum's own options are in [ETHEREUM.md](ETHEREUM.md), those of RPC in [RPC.md](RPC.md), `--metrics` in [METRICS.md](METRICS.md).

**Sizes** (`tools/node/memory.rs`). One function computes them from the processors and the memory of the machine or its control group, whichever is less. `--memory-gb N` and `--jobs N` (threads that execute) override these two. The list of the store's pages comes first, 22 bytes for each page on disk. Every cache gets a share up to a limit (the value cache and the pool of pages a sixteenth of the memory each), and the tops of the state trie get what is left, up to 48 GB. What they do not need (a quarter more than the tops take, which the newest image says and which is at least 100 bytes for each page on disk, and a third of the memory at least) goes on to the filters and then to the pool. The order of importance is: what must be there (tops, lists), all filters of the store (STORE.md, Filters), the value cache, data pages. So the caches are halved, twice at most, if that makes room for all filters. If it does not, the filters get what is spare, and only if the tops do not fit are the caches halved up to five times before the node refuses to start and says what it needs. The size of the filters is estimated from the number of pages; the store counts them when it opens and gives data pages what is too much. The line `memory_mb` lists the parts, `filters` among them.

**The machine** (`tools/node/machine.rs`). `run` refuses to start on a kernel before 5.15, without io_uring, with fewer than 1,024 open files (it raises its limit to 65,536 where it may), on a file system without direct writes, and for a first sync without the space for it. A clock that is not synchronised is only said.

**One node, one directory.** A lock on the directory keeps a second node out, and a directory belongs to one chain.

**What it prints** (`tools/node/say.rs`): a line every five seconds and one for each event, for a person. With `SW_LOG_LINES=1` the node prints tab-separated lines instead, for tests and tools: `E`, `G`, `P`, `F` and the others above.

**Stopping.** SIGINT and SIGTERM are blocked and polled once per turn of the loop; the node leaves the loop, saves its state and ends with 0. A second signal kills it. It ends with 1 when it could not start or go on, for instance for lack of disk, and with 3 when it stopped at a block it cannot reproduce: starting it again would end at the same block.

The gossip network has a thread of its own (`tools/node/gossip.rs`). It hands a block to the main thread as soon as the message is unpacked, and checks the signature while the main thread decodes the block and computes its transaction root and hash. Execution starts once the signature holds. Meanwhile the workers recover the senders of the transactions in batches and hash the leaves of the transaction tree, and the kernel thread that sends the page requests is woken. The message goes on to other peers only after the signature, the block hash and the version rules have been checked, and that runs beside the execution.

While the head is 4,096 blocks or more behind (`FAR_GOSSIP`), gossip blocks are not kept; the highest number seen stands in as the proven tip. L1 derivation starts only within that distance of the tip.

### As a service
```
[Unit]
Description=sidewinder
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/sidewinder/node_driver run --network base-mainnet --datadir /var/lib/sidewinder --rpc-listen 8545
Restart=on-failure
RestartSec=5
RestartPreventExitStatus=3
TimeoutStopSec=300
LimitNOFILE=65536
MemorySwapMax=0
User=sidewinder

[Install]
WantedBy=multi-user.target
```
`cp "$(./sidewinder build)" /opt/sidewinder/node_driver` puts the program there. systemd keeps what it prints (`journalctl -u`). For Base and Ethereum on one machine write two units with two directories, and either `MemoryMax=` in both, which the nodes read, or `--memory-gb`.

### Swap
The caches of the node are ordinary memory. When other programs need room, Linux moves the parts that were not read for a while to swap, and the next block that needs them waits for the disk once per page. A node that shares its machine can lose nearly all of its caches that way without any error. `sidewinder_process_swapped_memory_bytes` ([METRICS.md](METRICS.md)) names the amount.
- Forbid it for the node alone: `MemorySwapMax=0` in its unit, or `systemd-run --user --scope -p MemorySwapMax=0 ./sidewinder run ...`. Memory that is in swap already comes back as it is read.
- The system then has to find room elsewhere, so give the node a size the machine can spare: `MemoryMax=` in the same place, or `--memory-gb`.

### The parts of an Ethereum node
`tools/node/ethereum.rs` shares with Base what lies in `run.rs`: the store, the state tries, saving and restarting. Its own parts:
- `chain.rs`: which blocks are known, valid, wrong or waiting for a parent; execution, undoing and redoing; what RPC may see.
- `consensus.rs`: the light client on a thread of its own. `peers.rs`: blocks between our head and a confirmed one, asked by hash from many peers. Every body and access list is compared with its header before the node sees it, so a lying peer costs itself its place and never condemns a block.
- `blob_fetch.rs`: the blobs a block names, and what is asked of the light client for them.

## Profile-guided build
- Real blocks run through a lot of code once, so the CPU waits for instructions more than for data. `build.py` therefore builds the node as one unit (`lto = "fat"`) and, if `tools/node/profile/rustc-<release>.profdata.gz` exists for the rustc in use, with that profile: the compiler then knows which paths are hot, inlines and orders the code accordingly.
- A profile names functions by a hash that contains the rustc release, so it fits that release only. With another rustc the node is built without it, and the build says so. Code that changed since the training is compiled as usual. `SW_NODE_PROFILE=off` ignores the profile, or names another file.
- `python3 -I tools/node/train.py --work DIR --drive "WORDS"` makes a new one: it builds a node for tests (`engine_fixtures`, which has the options for recorded blocks) with counters, runs it on each workload and merges the counts. `--drive` starts the node with those words, for instance `run --until N` or `run --replay-chain BLOCKS` (recorded blocks with their state, RPC.md), and `--command` runs anything else, with `{driver}` standing for the node, for instance a benchmark that makes it build blocks. Code that no run reaches is taken for cold and built small, so the runs have to cover everything that must be fast. It needs `llvm-profdata` (`rustup component add llvm-tools`). Train again when hot paths have changed a lot, or for a new rustc.
- The profile only steers the optimizer. It contains counts per function and no code.
- A symbol's name also contains a hash that Cargo makes from a crate's dependencies, so a new dependency anywhere below would leave a crate without its counts. `build.py` compiles through `tools/node/named.sh`, which gives every crate the same hash input. A trained function keeps its counts until its own code changes.
- The binary's code starts on a 2 MiB boundary and fills whole 2 MiB pages of the file. At the start the node asks the kernel to put that code into large pages (`MADV_COLLAPSE`, then `MADV_HUGEPAGE` for what found no free one); the `memory_mb` line ends with how many it got (`code_pages`). The JIT does the same with each 2 MiB of its arena once it is full. An instruction address translation then covers 512 times as much code.
- The large arenas (page pool, frontier, top of the state trie) ask for large pages only where the kernel can make them. Its own counters say so (`/proc/buddyinfo`: enough free blocks of 2 MiB; `/proc/vmstat`: at least one in four attempts to compact memory succeeds). On a machine whose memory is scattered every first touch of 2 MiB would otherwise try a compaction that fails, and the start waits for all of them (MEASURED.md).

## Snapshots: starting from a reth database instead of from genesis
For someone who holds a reth database of Base, for instance the snapshot Base publishes, unpacked. Four steps; each says what it wrote and what to run next. `./sidewinder import --help` and `./sidewinder frontier --help` print the same in more detail.

1. **Bring reth to rest on the database.** Start it on the unpacked snapshot without its consensus client (op-node or base-consensus). Alone it has nothing to import, stays at its last block N and answers JSON-RPC. The importer needs reth's `AccountHashing` and `StorageHashing` stage checkpoints at N, which is where a cleanly stopped node stands.
2. **Import the state**: `./sidewinder import --db RETH/db/mdbx.dat --rpc http://localhost:8545 --out SNAP`. It reads the MDBX tables `HashedAccounts`, `HashedStorages`, `Bytecodes` and `StageCheckpoints` read-only (`crates/mdbx`, `crates/import`), writes `SNAP/mainnet-N/coil.*`, computes the state root on the way and compares it with the header of block N, each code with its hash, and the number of accounts and codes with the tables. `RESULT ok` and a file `SNAP/mainnet-N.READY`, which holds that root, mean the snapshot is whole; without them the node should not be started on it. If reth moved during the pass the importer notices and writes no snapshot.
3. **Build the frontier**: `./sidewinder frontier --store SNAP/mainnet-N/coil --out SNAP/rootd-N/state`. One pass reads back all accounts and slots and computes the state root from them; it writes the upper levels of the state trie to `state.tops0` and refuses to keep them unless their root is the one in `.READY`.
4. **Start the node**: `./sidewinder run --coil SNAP/mainnet-N/coil --overlay NODE/coil --roots SNAP/rootd-N/state`. The import has left the header of N and the hashes of the 256 blocks before it in `coil.hashes`, so reth can be stopped. Later starts resume from `NODE/rootd.*`. The snapshot is opened read-only; everything the node writes goes under `NODE`. From N it fetches blocks from peers, executes them and follows the chain like a genesis start.

What it costs, in round terms, for Base mainnet's state of January 2027 (738 million accounts, 8.8 billion storage slots):
- Disk: about 0.45 TB for the snapshot (0.42 TB of pages, 0.014 TB of contract code, 0.011 TB for the state trie's top) beside reth's own database, which must stay until the import has been checked. NVMe; the store uses direct I/O. The overlay under `NODE` grows with the chain after N.
- Time: the import is hours, not days, on a machine with many cores and fast disks, and is limited by reading reth's database; the frontier pass is under an hour. Catching up from N to the tip depends on how old the snapshot is.
- Memory to run on it: the tops of the snapshot's state trie (11 GB) are held in RAM beside the caches of the store, with a quarter more as room to grow, so 32 GB are enough. That is computed, not measured. `./sidewinder check` says what this machine has.

What was run: the import and the frontier build once each on Base mainnet at block 72,131,931, where the node has followed since. The `frontier` command and a snapshot start through `./sidewinder run --coil` were tried end to end on a small snapshot (the genesis state, then 90,000 blocks with a stop and a resume in between), not again at mainnet size. Only one database was ever read, written by reth with its state tables in MDBX; other layouts and pruning settings were not tried.

- `tools/import/run.py`: `--db`, `--rpc`, `--out`, `--name`, `--block`, `--threads`, `--build-only`; the work is done by `tools/import/driver.rs`. Defaults from the environment: `SW_RETH_MDBX`, `SW_BASE_RPC`, `SW_COIL_DIR`, `SW_IMPORT_DIR`; `SW_TARGET_CPU` for the build. A node that reports no sync is taken at `eth_blockNumber`; the importer still checks the checkpoints itself.
- `tools/import/import_test.py`: runs the command, the importer and the frontier on `fixtures/reth`, a database of 600 accounts written by libmdbx whose root was computed in Python, with and without splitting its storage of 15,000 slots, and with a wrong root and a wrong block. It needs no node and takes seconds once built. `tools/import/fixture.py` writes the fixture.
- `tools/rootd/run.py frontier`: builds the state trie of a snapshot, compares its root with the block's and saves its upper levels, with account leaves 1 and storage leaves 8 as the node loads them.

## Following without trusting the sequencer (`--checkpoint ROOT`)
- `./sidewinder run --checkpoint ROOT` reads L1 from Ethereum's own network (`tools/node/l1_net.rs`): the light client says which block is the head and which is final, headers, transactions and receipts come from execution peers, blobs as columns from beacon peers. There is no other way to read L1. A Base node needs public beacon peers besides an L1 node of its own: that node serves no light client data and holds only a few of the 64 columns that make a blob.
  - Nothing a peer sends is believed. Headers are asked for by hash, from the confirmed head downwards, and must hash to what the one above them names as its parent; bodies and receipts must give the roots in the header; each blob is checked against its commitment. A peer that sends anything else is banned. What is trusted is `ROOT` and two thirds of the sync committee ([ETHEREUM.md](ETHEREUM.md)).
  - The followed head, `D/l1/checkpoint`, is kept: later starts go on from it without the flag, up to four days after the last one. The light client runs from the first second, so a checkpoint does not grow old during a long first sync.
  - Up to 64 blocks are fetched ahead of the derivation, none while those held take 160 MB, and the links (hash, parent, time) of the last 4,096 are kept. What a peer has not sent after 0.75 s is asked of another one too. The node counts 384 MB for all of it. It dials from any free port and serves nothing.
  - `--l1-peer`, any number of times, keeps a node of yours among those peers: an execution client as `enode://KEY@IP:PORT`, a consensus client as `IP:PORT`. They are dialled at once and again whenever they are gone. The connections are encrypted, and what comes over them is checked like everything else, so the node may stand on another host without a tunnel. `./sidewinder enode DIR IP:PORT` prints the address of the Ethereum node that keeps its data in `DIR`; its consensus port is `--beacon-port` + 10.
  - The blobs of a block are found through the header after it, which names the beacon block, so the newest L1 block is read one block late. The sequencer posts minutes later than that anyway. Behind the head the node asks for the blobs of up to 16 blocks at the same time, the oldest first. Threads of their own (`blobs-N`, at most eight) put the blobs together and check them, so the light client goes on following the head.
- What was read is rebuilt before it is used: headers must hash to the hashes that lead to the confirmed head, transactions and receipts must give the header's roots. The KZG commitment of every blob is computed (`kzg::Committer`, a multiplication over the 4,096 ceremony points) and must hash to a versioned hash in the transactions.
- `derive` turns the batches into payload attributes. It reads blocks after the activation of Denim only: the blobs of older ones are no longer kept by anyone. `derive::Follower` compares each with our block at that height: equal advances the safe head; different, or missing, asks for a block built from those attributes. It keeps a mark per L1 block, so an L1 reorg takes back exactly the blocks the lost L1 blocks proved, and finality follows the L1 block that carried the batch.
- `tools/node/l1.rs` runs all of this on its own thread (`l1`). `tools/node/keeper.rs` is the main loop's side: the trail of recent blocks, which older ones it needs, and the block the L1 asks for.
- Start: once caught up, the node fetches the last 10,800 headers below its head by hash and assumes the block 9,000 below the head is safe (30 minutes at 200 ms). The first batch that extends that chain confirms the assumption, because a batch names its parent's hash. Nothing is persisted: a restart repeats this, about two minutes.
- A block L1 contradicts: go back to its parent (`rewind_to`, root checked), build the block from the attributes with the normal builder, execute and check it like any other. If a batch's transactions cannot run, the block is built from its deposits alone (Holocene rule).
- No gossip for 10 s while L1 has more blocks: the node builds them from L1.
- Sequencer reorgs: when signed blocks stop extending our head, the node fetches their ancestors by hash, finds the last shared block and switches, never below the safe head or a block L1 made us build. `coil` keeps 16,384 blocks of undo in follow mode.
- Lines: `S number hash l1 finalized behind` whenever L1 has nothing new, `R` for every change of course, `I l1_start`.
- Going back survives a crash at any point (`rewind_to`): `coil::Store::undo_changes` reads what the undone blocks changed without touching the store, `rootd` applies that, and if the saved tops were of a newer block they are saved again at the older one, all before the store unwinds. So the store is never behind them, and a start unwinds the store to it as after any crash. 256 blocks at a time.

## Next
1. rootd off the critical path: root pipelined during execution, trie-input prefetch at SSTORE, incremental updates inside bottom cells, level-batched wide keccak; target is under 1 ms added after the last tx even when it is a gas-cap tx of cold writes.
2. Inbound clnet reachability (CL mesh starves behind NAT; most op-nodes refuse at their connection limit).
3. The Rattle build of the node as fast as the rustc build: it lacks the processor-specific kernels and the threaded loop of the interpreter.
