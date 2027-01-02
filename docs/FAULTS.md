# FAULTS

Machine-oriented. What a peer, a client, a power cut or a broken machine can do to the node, how the node answers, and what tests it. `tools/siege` is the test harness.

## Which chain
- A header chain that links and hashes correctly proves nothing. Trust comes from, in this order: a milestone of this repository, a block the sequencer signed (gossip), L1 (`--checkpoint`), and a vote of peers in which every /16 address range has one voice (`crates/elnet/src/ballot.rt`).
- A milestone is the hash of a settled block, one every 131,072 blocks of Base mainnet and Base Sepolia (`crates/chainspec/src/milestones/`, written by `crates/chainspec/vectors/milestones.py`). Below the last one a gap is filled from the bottom, milestone by milestone: the headers up to the next milestone are walked down from its hash, then fetched and executed, and the walk of the stretch after it begins when 32,768 blocks are left. No signed block and no vote is needed there, so a start from genesis runs its first block after one walk.
- **Trusting the table means trusting this repository**, as with the genesis hash and the signer's address. A wrong entry cannot put a wrong state into the node, since every block is still executed against its header, but it could name another chain, or none, and then the node bans honest peers and gets no further. How the entries were made: Base mainnet from a public JSON-RPC, and those from block 60.5 million on compared with a node of our own; Base Sepolia from the votes of peers in at least four address ranges, all of one mind, and those from block 61.5 million on compared with a public JSON-RPC. Every sync checks them again: the headers below a milestone must reach the milestone before.
- A chain that is not in the table has no milestones.
- `tools/node/guide.rs` runs the catch-up. Above the last milestone it waits 20 seconds for a signed block and fetches backwards from its parent hash. Without one it asks the peers for the hash at a height they have and follows the largest group of ranges. A split vote is asked again after 5 s.
- A gap is walked from the top down by headers first (`crates/elnet/src/blocks.rt`), so nothing is executed before the chain is known to reach our head.
- Blocks that rest on fewer than three agreeing ranges are "unproven". The node goes at most half the undo ring past the last proven block, so it can always get back.
- A signed block that contradicts an unsigned one of ours makes `guide.rs` fetch the rival chain down to the common ancestor; then the node unwinds and switches. If the ancestor lies deeper than the undo ring the node says so three times and stops: it needs an older snapshot.
- A block that breaks a rule is refused, its sender (key and address) banned for an hour, blocks from the same fetch dropped, and the catch-up starts again. A refused signed block stops the node: then the node itself is wrong.
- A chain that ends in the anchor but does not reach our head is a rival if the anchor is signed or agreed on by two ranges; otherwise the peers are asked again after 5 s.

## What is checked in a header
`node::header_fault` holds the header against its parent; its rules are listed in `crates/node/specs` (docs/PROOFS.md). What a header says of other things is checked where they are known:
- parent hash: by the follower before the header is checked (`tools/node/driver.rs`), in `stride.rs` and in `engine_newPayload`
- transactions root, no ommers, no withdrawals: with the body (`elnet`, `chain::read_body`); the Engine API computes the root itself and compares the block hash
- the millisecond part of Denim's times: in the BaseTime deposit (`derive::base_time_holds`)
- gas used, blob gas (DA footprint), receipts root, bloom: after execution (`node::proves`)
- state root, and from Isthmus on the withdrawals root against the message passer's storage root: before the commit. In distant backfill, where blocks are committed in groups, only the last state root of a group is compared (docs/STATE.md)

Nobody checks the size limit of EIP-7934, which the reference node does not apply either. A follower that starts without the header above checks only that time does not go back.
- Without a parent header (first block after a start) only the timestamp is compared.
- Parallel execution cannot let a wrong block through. A speculation is committed only if every value it read, every balance floor, the gas and the data limit left in the block hold against the serial journal; anything else is executed serially. `crates/sched/src/refusal_tests.rs` compares 1,500 blocks with invalid transactions. The builder's covered mode commits through the same check and leaves out what fails it.

## Gossip and the clock
- Signature against the unsafe signer, hash against contents, five signed blocks per height at most, no second delivery of the same block, 256 heights remembered.
- A signed block outside the clock window is not relayed. If it is newer than every block seen it is still used, and `E clock` says once a minute how far it is from the machine's clock. Durations use the monotonic clock.
- The signer can sign two blocks of one height; the one that later signed blocks build on wins.

## Crashes and errors
- Order of a save: log synced, the block written to the RPC history, table of saved blocks (`PREFIX.hashes`) renamed into place, the headers a start can go back to (`PREFIX.head`) too, then the upper levels of the state tries in the older of two files, with a number and a sum. A start takes the newer file whose sum is right, unwinds the store to its block and goes on there. If neither is right, or the store cannot go back to its block, it makes the tops from the store's pages, at the newest block of `PREFIX.head`.
- An interrupted `--genesis` start is recognized by the missing `hashes` file and begun again.
- Our own faults (`Stop::Node`) are kept apart from faults of a block (`Stop::Block`): a failed read never bans a peer. They stop the node with exit status 1 and one line `E stopped REASON`, which names a full disk, failed IO or too few descriptors.
- Failing to accept or open a connection is not fatal. SIGTERM and SIGINT save and stop, exit status 0.
- One node per directory: the driver takes `flock` on the directories of `--datadir`, `--overlay` and `--persist` before it opens a file there and holds it until the process ends, however it ends. A second one says `another node is using DIR` and stops.
- The RPC service (`--rpc-listen`) cannot stop the node. A request that panics gets `-32603`, its thread is given up and replaced; after eight of them, or a panic in the thread that serves connections or the one that updates the state, `E rpc_stopped` says so, the port closes and the node goes on without it. It only reads the store's files; a read that fails is an error for that request (`state read failed`). What it cannot open or bind at the start stops the start, with the reason.
- The word on why it stopped is written past the lock of standard output, which another thread may hold for ever.

## Memory
`I memory_mb` at the start lists the budget; the node refuses to start when the sum exceeds the machine's memory or its control group's limit (`--memory-gb` overrides). `rest` is everything without a flag of its own: 512 MB. `idle_heap` is what the heap may keep of freed large blocks (NODE.md): a thirty-second of the memory, at most 512 MB. `trie` is what the state-root engine holds today; during a sync from genesis it grows, so a later start can ask for more than the first one.

| what grows | who feeds it | bound |
|---|---|---|
| pages, trie arena, values, code, compiled code | chain | options, in the budget |
| the copy a checkpoint is written from | chain | 1.25 times the dirty pages the store allows (STORE.md), at most 1.3 GB, in the budget |
| blocks waiting to run | peers, signer | a sixty-fourth of the memory fetched and as much heard, each at least 128 and at most 512 MB, 4 per height |
| headers of a gap | peers | 200 million blocks at most, under 100 bytes per batch of headers while walking, a window of slots while fetching |
| execution-layer peers | discovery | 4,096 candidates, 64 per /16; 4 connections per /16 (static peers excepted); 16,384 crawled, 4,096 queued |
| per peer | peer | 16 MB message, 32 MB unsent output |
| bans, suppliers | peers | 4,096 and 1,024 |
| consensus-layer peers | discovery | 4,096 candidates, 64 per /16, 4 connections per /16; 48 MB unsent |
| gossip ids, promises | peers | 8,192 and 5,000 |
| signed blocks remembered | signer | 5 per height, 256 heights |
| discv5 | anyone | 1,024 sessions, 256 challenges, 16 per bucket |
| RPC | clients | 256 connections; unfinished requests 21 MB, all buffers 256 MB; 1,024 requests waiting; per thread 64 MB of code, 128 MB for a call, one response |
| blocks the RPC has not taken in | chain | 2,048 blocks or 256 MB, then they are left out of its history |
| RPC history | chain | the in-memory history and the two lines above are `rpc` in the budget |
| RPC history on its way to the disk | chain, a slow disk | 128 MB, then blocks are left out and counted; the indexes of `--rpc-history-gb` are in the budget too |
| state history on its way to the disk | chain, a slow disk | 128 MB, then the window starts again at the head; the indexes of `--state-history-gb` are in the budget too |
| the references replaced by the newest blocks | chain | 192 blocks and 256 MB, then the oldest leaves |
| RPC of the engine mode | clients | 8 connections per port; unfinished requests 21 MB on the public port, 272 MB on the engine port; 4 MB of unread answers per connection |
| L1 replies | your L1 node | 256 MB each |

## tools/siege
```
python3 -I tools/siege/run.py                         every case
python3 -I tools/siege/run.py --jobs 2 wrong_root     some cases
python3 -I tools/siege/run.py --seed 7 killed_often   other moments
python3 -I tools/siege/run.py --rpc                   every node serves RPC and is asked all the time
```
Builds the node, makes a chain of its own from an invented genesis, serves it from honest and hostile peers on 127.x addresses and starts the node as a process. It needs no network and no data. `full_disk` needs user namespaces.
- `chain.rs` makes chains: forks, wrong state root, withdrawals root, gas, limit, time. `peers.rs` serves them: late, silent, claiming heights they do not have, and signs gossip. `faults.rs` starts the node under ptrace with a seccomp filter and makes chosen system calls fail after a count, or kills the node there and takes back what was not synced (a power cut): every byte of it, or some 4 KB pages and some 512-byte sectors of every file, also of files overwritten in place, and new, renamed and removed names; the count can begin at a cue.
- Cases: honest catch-up and following; a clock two hours off; replayed orphans; six kinds of wrong blocks; invented chains, short, long, undone by a signed block, also after a restart, by a vote, and too deep to undo; claims of impossible heights; 1 to 30 kills per run, with the end of the log cut, flipped, zeroed or extended, and one or both files of the saved tops cut or flipped; 58 power cuts, 54 of them at chosen system calls: 18 in the first start, 8 while the node goes back from an invented chain and 12 with the RPC history on, which must be whole afterwards; a second node on the same directory; milestones against a majority with an invented chain; failing writes, syncs, reads, opens, threads, maps; disks of several sizes; few descriptors; SIGTERM; too little memory; RPC clients during a sync; a taken RPC port.
- The RPC clients are three: one reads blocks, receipts, logs and balances, one makes calls that never end or create themselves until the gas is gone, one leaves connections, half requests and garbage behind.

## Open
- Whoever may use the RPC port can keep all its threads busy with expensive calls, and then others wait. Block execution goes first (the threads run at nice 10).
- Without signed gossip and without `--checkpoint` the node follows the majority of address ranges. Whoever holds most ranges that the node reaches can keep it on an invented chain, until a signed block arrives. `E unproven` warns when fewer than three ranges agree.
- A hostile signer key can stop the node: a signed block that fails is taken as our own fault.
- The first block after a start is checked against its parent's hash and time, not its base fee.
- A power cut is played on the files as the node sees them: a name lasts from the next sync of any file, as ext4 keeps it. A disk that loses what it said it had synced is covered only by the store's own fuzzer (`tools/coilfuzz`): one page of the newest save, its table, or the whole save.
- Bodies of an unproven range are still downloaded and executed before the vote can be proved wrong.
- A page of the store that rots on disk is found by the scrubber or by its checksum, and then the node stops; it does not repair itself.
- `EIO` on a log sync stops the node; what the disk really holds is known only at the next start.
