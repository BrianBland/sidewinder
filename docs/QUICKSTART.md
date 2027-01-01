# Quickstart

One command builds the node from the sources and runs it. There are no packaged binaries yet. This page says what you need, what you will see, and where the tested ground ends.

## What you need
- An x86-64 machine running Linux. Not ARM, not macOS. Kernel 5.15 or newer; it was developed on a current kernel and older ones are untried.
- Python 3 (3.9 or newer), Rust 1.85 or newer with cargo (https://rustup.rs) and git. Nothing else is downloaded or installed: the node has no dependencies.
- A local disk with ext4 or xfs for the data, 20 GB free to begin. An SSD, better NVMe.
- Weekly trims on that SSD (`sudo systemctl enable --now fstrim.timer`; many distributions leave it off). A sync writes terabytes. A drive that is never told which blocks are free keeps moving old data around, and reads get slower.
- 8 GB of memory to begin.
- An internet connection that allows outgoing TCP and UDP. No port has to be opened.

The CPU decides the speed, not whether it runs: the build uses what the CPU has. With AVX-512 (IFMA and VBMI) every fast path is used; with AVX2 only, slower portable code stands in; a CPU without BMI2 runs without the JIT (that case is covered by tests, not by such a machine).

## The command
```
git clone https://github.com/BrianBland/sidewinder.git
cd sidewinder
./sidewinder check --network base-sepolia --datadir ~/sidewinder-data
./sidewinder run --network base-sepolia --datadir ~/sidewinder-data
```
Both build the node with cargo first: a few minutes the first time, seconds after that. `check` then looks at the machine and prints one line per thing the node needs: `ok`, `warn` or `FAIL`, with what to do about it. `run` does the same and does not start while a `FAIL` stands.

`run` writes the genesis block of the chain into the data directory, finds peers on the public network and starts at block 1. Every block is executed, and its receipts, logs bloom and gas are compared with the block's header. So is its state root; far behind the tip, where blocks are executed in groups, that is the state root of the last block of each group. Two things in this repository are trusted: the genesis file, whose hash the node checks, and a table of block hashes that says which chain this is ([FAULTS.md](FAULTS.md)).

Base Sepolia is the network to start with. For Base mainnet leave `--network` out or say `--network base-mainnet`, and use a different data directory: a directory belongs to one network.

## What you will see
Every five seconds a line like this, in UTC:
```
14:08:43  block 31,744 of 73,934,701, 3947.0 blocks/s, 198 Mgas/s, 16 peers and 0 for new blocks, 57203114 s behind the clock, 2662 MB
```
Height, the highest block any peer has named, speed since the last line, peers (those that serve blocks, and those that send new ones), the age of the block, and the memory the node holds. Between them come lines about what changes: addresses it listens on, a reorg, an error.

- First minutes: peers answer within seconds. The early blocks of both chains are nearly empty and go by at thousands per second.
- First hours: the blocks fill up and the rate falls with them. On the machine this was written on (16 cores, NVMe, both syncs at once), Base Sepolia ran at about a thousand blocks per second around block 5 million and 300 around block 14 million; Base mainnet at about 440 around block 9.7 million.
- The whole chain: expect days for Base Sepolia (75 million blocks) and weeks for Base mainnet (74 million). That is worked out from the rates over the first 19.1 million blocks of Sepolia and 12.9 million of mainnet. For mainnet the quick way is a snapshot (below).
- At the tip: blocks arrive by gossip, and the block is a few seconds old. That is how the authors' node runs, which was started from a snapshot. On Base Sepolia gossip is scarce: most gossip peers closed our connections right after accepting them, as a peer does that has no room for another. The line stayed at `0 for new blocks` in most trials and showed one in some, while on mainnet gossip connects within a minute. With little or no gossip the node still asks its block-serving peers for new blocks every few seconds.

Memory and disk grow with the chain's state. With 8 GB, the first 400,000 blocks of mainnet took 2.6 GB of memory and under 1 GB of disk. Mainnet's state today is another matter: 0.75 TB of disk, and growing, and 64 GB of memory.

## Stopping and starting again
- Ctrl-C once: the node finishes the block it is on, writes its state and says `head N` with the hash. A second Ctrl-C kills it at once.
- The same `run` command continues where it stopped.
- If the node is killed or the machine loses power, the same command still continues: it goes back to the last state it wrote (about a hundred blocks when this was tried) and says which block that is.
- Only one node can use a data directory; a second one is told so and stops.

## Updating
```
git pull
./sidewinder run --network base-sepolia --datadir ~/sidewinder-data
```
`run` rebuilds what changed. The format of the data directory is not frozen yet: after an update an old directory may have to be deleted and synced again.

## Asking it questions
`--rpc-listen 8545` answers JSON-RPC on 127.0.0.1 while the node syncs or follows. State is served for the newest blocks, as many as fit a budget on the disk. Methods, limits and other flags: [RPC.md](RPC.md).

`--metrics 9100` serves metrics for Prometheus on 127.0.0.1:9100/metrics. The list is in [METRICS.md](METRICS.md).

## An Ethereum node
```
./sidewinder state sepolia ~/sepolia.ssz
./sidewinder run --network sepolia --datadir ~/sidewinder-sepolia --checkpoint ROOT --checkpoint-state ~/sepolia.ssz --rpc-listen 8545
```
The networks are `sepolia`, `hoodi` and, once the Amsterdam fork is active there (2027-01-26), `ethereum`. Hoodi is the smallest: 8 GB of memory, 100 GB of disk, and about 20 minutes to the first block when it was tried. Sepolia wants 16 GB and 300 GB, and took 51 minutes.

`ROOT` is the root of a finalized beacon block at most four days old. It decides which chain the node follows, so take it from a source you trust, better from two that agree. Any beacon node tells it:
```
curl -s https://YOUR-BEACON-NODE/eth/v1/beacon/states/head/finality_checkpoints        data.finalized.root
```
The first command fetches the beacon state to start from with `curl`, from a public server that need not be trusted: the node refuses a state that `ROOT` does not vouch for. It is needed for the first start and after more than a day without running.

Nothing else is needed: no consensus client and no second execution client. The state of the accounts comes from public peers and is checked against the block that the node has chosen by the votes of the validators; from then on every block is executed here.

A Base node and an Ethereum node on one machine are two commands with two data directories; `--memory-gb` divides the memory between them. [ETHEREUM.md](ETHEREUM.md) shows it, and says what the Ethereum node can and cannot do yet.

## Building blocks
```
./sidewinder run --network base-sepolia --datadir DIR --engine-listen 8551 --rpc-listen 8545
```
With `--engine-listen` the node takes its orders from a consensus client such as op-node, as a sequencer or as a validator, and does not look for peers. A directory that has followed the chain before goes on from its last block. The client finds the Engine API at `http://127.0.0.1:8551` and signs its calls with the secret in `DIR/jwt.hex`, which the node writes on its first start (`--engine-jwt FILE` names another one). For a client on another machine give an address of this one, `--engine-listen ADDR:8551`, on a network that only the two of them share: the secret keeps others from giving orders, but nothing is encrypted.

Transactions sent to port 8545 are executed as they arrive, on several cores, so that a finished block is always ready: `engine_getPayload` hands out the newest one within a millisecond, best tips first ([BUILDER.md](BUILDER.md)).

This part has built blocks in tests and benchmarks, never yet for a public chain. The number, bytes and age of waiting transactions have limits, and one is kept only if its sender's nonce and balance allow it ([BUILDER.md](BUILDER.md#the-pool)). There is no limit for one client address: put the port behind something that has one before strangers use it.

## Following from L1, starting from a snapshot
- `--checkpoint ROOT` makes a Base node read Ethereum itself, straight from Ethereum's own network, so that it knows which blocks are safe and finalized and does not have to trust the sequencer. No Ethereum node is needed. `ROOT` is the root of a finalized block of Ethereum's beacon chain (Sepolia's for Base Sepolia), found as above. Later starts go on without the flag.
- `--l1-peer` keeps an Ethereum node of yours among the peers it reads from. [NODE.md](NODE.md) says how.
- If you have a reth database of Base, for example the snapshot Base publishes, the state can be imported from it instead of executing the whole chain: `./sidewinder import`, `./sidewinder frontier`, then `./sidewinder run --coil ... --overlay ... --roots ...`. The steps, and what they cost in disk and time, are in [NODE.md](NODE.md) under Snapshots.
- `./sidewinder run --help` lists every option. The node takes its sizes from the machine; `--memory-gb` and `--jobs` change them.

## When it does not work
- `FAIL io_uring`: the kernel or the container forbids it. On the host: `sysctl kernel.io_uring_disabled=0`. In Docker: `--security-opt seccomp=unconfined`. The store cannot work without io_uring.
- `FAIL disk ... takes no direct writes`: the file system of the data directory refuses direct I/O. Put it on ext4 or xfs on a local disk.
- The build fails with an error of the compiler: `rustup update stable`.
- The build fails with a sentence about x86-64 Linux: that is the platform limit above.
- No peers after a minute: most likely outgoing UDP or TCP is blocked.
- The node is gone without a word: something killed it, most often the kernel for lack of memory (`dmesg` says so). Start again; it continues from the last state on disk. [NODE.md](NODE.md#as-a-service) has a systemd unit that does so by itself.
- `halted`, with the reason after it: the node executed a block and got a different result than the block's header; it does not go on past such a block. That is a bug in sidewinder: please report it with the last lines the node printed.
- `error: stopped`, with the reason after it: what the machine did not give, such as room on the disk. Put it right and start again.

This is experimental software, days old, and it has run on one machine in its authors' hands. It has followed Base mainnet since 19 December 2026. [STATE.md](STATE.md) says what works and what does not.
