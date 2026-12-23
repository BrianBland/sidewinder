# Quickstart

One command runs the node: from a packed release, which needs no Rust, or from the sources, which it builds first. This page says what you need, what you will see, and where the tested ground ends.

## What you need
- An x86-64 machine running Linux. Not ARM, not macOS. Kernel 5.15 or newer; it was developed on a current kernel and older ones are untried.
- Python 3 (3.9 or newer). To build from source also Rust 1.85 or newer with cargo (https://rustup.rs) and git; a packed release needs neither. Nothing else is downloaded or installed: the node has no dependencies.
- A local disk with ext4 or xfs for the data, 20 GB free to begin. An SSD, better NVMe.
- Weekly trims on that SSD (`sudo systemctl enable --now fstrim.timer`; many distributions leave it off). A sync writes terabytes. A drive that is never told which blocks are free keeps moving old data around, and reads get slower. `check` warns when a terabyte or more was written since boot without a single trim.
- 8 GB of memory to begin.
- An internet connection that allows outgoing TCP and UDP. No port has to be opened.

The CPU decides the speed, not whether it runs: the build uses what the CPU has. With AVX-512 (IFMA and VBMI) every fast path is used; with AVX2 only, slower portable code stands in; a CPU without BMI2 runs without the JIT (that case is covered by tests, not by such a machine).

## The command, from source
```
git clone https://github.com/BrianBland/sidewinder.git
cd sidewinder
./sidewinder check --network base-sepolia --datadir ~/sidewinder-data
./sidewinder run --network base-sepolia --datadir ~/sidewinder-data
```
`check` looks at the machine and prints one line per thing it needs: `ok`, `warn` or `FAIL`, with what to do about it. `run` does the same check first and does not start while a `FAIL` stands.

`run` then builds the node with cargo (a few minutes the first time, seconds after that), writes the genesis block of the chain into the data directory, finds peers on the public network and starts at block 1. Every block is executed and its state root, receipts and gas are compared with the block's header before the next one. Nothing is trusted but the genesis file in this repository, whose hash the node checks.

Base Sepolia is the network to start with. For Base mainnet leave `--network` out or say `--network base-mainnet`, and use a different data directory: a directory belongs to one network.

## Without Rust: a packed release
Releases are on https://github.com/BrianBland/sidewinder/releases, each marked as a pre-release. If that page is empty, none has been made yet and building from source is the only way. A release is two files, `sidewinder-<commit>-linux-x86-64.tar.gz` and `SHA256SUMS`. Put both in one directory, then:
```
sha256sum -c SHA256SUMS
tar xzf sidewinder-*-linux-x86-64.tar.gz
cd sidewinder-*-linux-x86-64
./sidewinder check --network base-sepolia --datadir ~/sidewinder-data
./sidewinder run --network base-sepolia --datadir ~/sidewinder-data
```
The first line must answer `OK`. It tells a damaged download from a whole one. It cannot tell a replaced one, because both files come from the same page.

The archive holds the node built three times: for x86-64-v3 (AVX2; CPUs since about 2015), for x86-64-v4 (AVX-512), and for v4 with IFMA, VBMI, VBMI2, ADX and SHA, which Intel has had since Ice Lake and AMD since Zen 4. The launcher runs the widest build whose every feature the CPU has, and says which; below v3 it says so and stops.

How fast each is: on the CPU we measured, the third build ran the EVM benchmark within a few percent of a build made on the machine itself. The other two were much slower there, far more than a few percent: the fast interpreter is compiled only where VBMI is certain and the wide field arithmetic only where IFMA is, which is why the third build exists. A CPU without those features gets the v3 or v4 build and could not use those paths anyway. What it does lose is ADX and SHA, which neither build assumes and many such CPUs have; how much that costs was not measured. If `check` names the v3 or v4 build and speed matters, build from source on that machine as in the section above: that build uses everything the CPU has.

The binaries also need a glibc at least as new as the one they were built against, which `check` and `run` compare for you. Everything else on this page holds for both ways. To update, unpack the next release and give it the same data directory. `--build`, `import` and `frontier` need the sources.

## What you will see
First the check, then one line about the build, then every five seconds a line like this:
```
14:08:43  block 31,744  73,902,957 behind  3,947 blocks/s  198 Mgas/s  peers 16+0  memory 2.6 GB
```
Height, how far the highest block any peer has named is ahead, speed since the last line, peers (those that serve blocks, plus those that gossip new ones), and the memory the node holds. Everything the node itself prints goes to `sidewinder.log` in the data directory; `--raw` shows those lines on the terminal instead.

- First minutes: peers answer within seconds. The early blocks of both chains are nearly empty and go by at thousands per second.
- First hours: the blocks fill up and the rate falls with them. On the machine this was written on (16 cores, NVMe, both syncs at once), Base Sepolia ran at about a thousand blocks per second around block 5 million and 300 around block 11 million; Base mainnet, whose blocks are heavier, at about 350 around block 5.5 million.
- After that: not known. **Nobody has yet run a sync from genesis to the tip of either chain.** What has been seen is the first 11.5 million blocks of Base Sepolia (of 75 million) and the first 5.6 million of Base mainnet (of 74 million). At those rates Sepolia is a matter of days at best and mainnet of weeks; for mainnet the quick way is a snapshot (below).
- At the tip the node is meant to go on by itself: blocks arrive by gossip, and the line reads `at the tip` instead of `behind`. That is how the authors' node runs, which was started from a snapshot and caught up to the tip from there. It has not been watched at the end of a sync from genesis, because none has got there. On Base Sepolia there is a second unknown: most gossip peers closed our connections right after accepting them, as a peer does that has no room for another. The status line stayed at `peers N+0` in most trials and showed one gossip peer (`peers N+1`) in some, while on mainnet gossip connects within a minute. With little or no gossip the node still asks its block-serving peers for new blocks every few seconds; how well that follows the tip of Sepolia has not been seen either.

Memory and disk grow with the chain's state. With 8 GB, the first 400,000 blocks of mainnet took 2.6 GB of memory and under 1 GB of disk. Mainnet's state today is another matter: 1.5 TB of disk and 64 GB of memory; `check` warns when the machine is short of that.

## Stopping and starting again
- Ctrl-C once: the node finishes the block it is on, writes its state and says `stopped cleanly at block N`. A second Ctrl-C kills it at once.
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
`--rpc-listen 8545` answers JSON-RPC on 127.0.0.1 while the node syncs or follows. State is served for the newest block only. Methods, limits and other flags: [RPC.md](RPC.md).

`--metrics 9100` serves metrics for Prometheus on 127.0.0.1:9100/metrics. The list is in [METRICS.md](METRICS.md).

## Following from L1, starting from a snapshot
- `--l1 URL --l1-beacon URL` (Base mainnet only) makes the node read Ethereum L1 itself, so that it knows which blocks are safe and finalized. It needs an L1 execution RPC and a beacon API. [NODE.md](NODE.md) describes it; it was not tried through this command, only through the flags underneath it.
- If you have a reth database of Base, for example the snapshot Base publishes, the state can be imported from it instead of executing the whole chain: `./sidewinder import`, `./sidewinder frontier`, then `./sidewinder run --coil ... --overlay ... --roots ...`. The steps, and what they cost in disk and time, are in [NODE.md](NODE.md) under Snapshots.
- Every flag of the node passes through `run` and wins over the defaults it chose from your machine; `./sidewinder run --help` lists the ones that matter and NODE.md the rest.

## When it does not work
- `FAIL io_uring`: the kernel or the container forbids it. On the host: `sysctl kernel.io_uring_disabled=0`. In Docker: `--security-opt seccomp=unconfined`. The store cannot work without io_uring.
- `FAIL disk ... direct I/O`: the file system of the data directory refuses direct I/O. Put it on ext4 or xfs on a local disk.
- `FAIL rust`: `rustup update stable`.
- `FAIL binary` in a packed release: the sentence names what is missing, a CPU feature below x86-64-v3 or a newer glibc. On that machine, build from source.
- The build fails with a sentence about x86-64 Linux: that is the platform limit above.
- No peers after a minute (`peers 0+0`): most likely outgoing UDP or TCP is blocked.
- `killed before the state was written`: something killed the node, most often the kernel for lack of memory (`dmesg` says so). Start again; it continues from the last state on disk.
- `STOPPED by the node itself`, with the reason after it. If the reason is a mismatch, the node executed a block and got a different result than the block's header; it does not go on past such a block. That is a bug in sidewinder: please report it with the last lines of `sidewinder.log`.
- Anything else: `sidewinder.log` in the data directory has every line the node printed, and the terminal shows the last ones when it stops.

This is experimental software, days old, and it has run on one machine in its authors' hands. It has followed Base mainnet since 19 December 2026. On 20 December it stopped twice at a block it could not reproduce, because of a bug in its store that is now fixed. [STATE.md](STATE.md) says what works and what does not.
