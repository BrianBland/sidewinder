# SNAPSYNC

Machine-oriented. Snap sync of Ethereum: from an empty directory to the state of a recent block, proved against that block's state root, without executing a block. Crates: `snap` (messages, range proofs, the engine), `elnet` (connections, the last blocks), `import` (pages of `coil`), `rootd` (cells). Tool: `tools/snapsync`.

## What it does

1. Ranges. The account trie is cut into 256 shards by the first byte of the hashed address. Each shard is asked from one peer at a time as `GetAccountRange` at the newest pivot the peer serves; storage follows as `GetStorageRanges` at the pivot of its accounts, codes as `GetByteCodes` by hash, once each. A contract of more than 600,000 slots is fetched in parts by several peers at once, each part a range of its storage trie. Servers keep the last 128 states, so accounts whose storage is not complete when their pivot is 96 blocks behind the newest are thrown away and asked for again. To get further the next time, the engine then fetches smaller contracts in parts too, from half the size on that it had got of the one that held it up (a part keeps what it has when the pivot changes), or asks for fewer accounts at once.
2. Lists. The block access lists of every block after the first pivot are fetched (`snap/2` or `eth/71`) and each is compared with the hash in its header.
3. Replay. The store holds, for every key, its value at some pivot between the first and the last. All lists from the first pivot on are applied in order through the store's normal commit path; the last writer of a field wins, so the result is the state of the last pivot. The root that `rootd` computes from the changed cells is compared with the header of the last pivot, also when no list was left to apply. Only then is the sync done. The manifest keeps the newest pivot any kept range was asked at; a sync that is started again is not finished before it has the lists up to a block at or after that one, even when every range is already there.
4. Last blocks. The 8,192 headers, bodies and receipts before the first pivot, and those up to the last, are fetched beside the ranges (`elnet::tail`). A body waits in memory for its receipts, and receipts for their body, up to 64 MiB together; past that only what completes a waiting block is asked for. After a restart the blocks already in `PREFIX.blocks` are kept when they are a whole range, and only the newer ones are fetched.

A pivot is a block hash the caller trusts. The engine fetches the headers back to the pivot before it, checks every parent hash, and takes state roots and list hashes from those headers only. It never follows what a peer calls the head. A pivot that does not descend from the first one is `Fault::Fork`: a reorganisation across a pivot already used is not healed, the sync starts again. Once every range, large contract and code is stored, newer pivots are ignored: the sync ends at the last one it took, as soon as the headers and lists up to it are there, and the node executes the blocks after it. Otherwise a chain whose blocks come faster than peers answer would be followed for ever.

## What acceptance implies

`snap::range::Verifier::verify(root, origin, leaves, proof)` returning `Ok(outcome)` means, for the trie with that root: `leaves` are exactly its leaves with keys from `origin` up to the last key given, in order, with these values; `outcome.more` is true exactly when the trie has a leaf after the last key. With an empty `proof` the leaves are the whole trie; no leaves and no proof are accepted for the empty root only. The proof is checked by rebuilding the root from the leaves and from the nodes that hang off the two boundary paths, so nothing of a peer's answer is believed that the root does not bind. Nodes in a proof that the check does not need are ignored, as other clients send them. All of this is proved, for every reply and every trie, as long as no two nodes have one Keccak-256 hash, and so is that no reply can make the check panic (`docs/PROOFS.md`). That honest replies with a proof are accepted is tested. `tools/snapsync/planted.py` plants 51 bugs, 36 in the verifier and the engine (crate `snap`) and 15 in the store's side (crate `import`: manifest, page runs, code records, the checks before a sync counts as done), and each is caught by a test of its crate.

Cells come out of the same pass, and each is proved to be the node over all leaves below its prefix: the hash of every subtrie at the depth `rootd` keeps (`rootd::depth_for`), so the root state is planted from them and no scan of the store follows (`RootState::plant`, `plant_cell`, `plant_accounts`, `plant_storage`). A storage trie is checked against the storage root of its account as stored.

## Peers

- `elnet::Config::hoodi`, `sepolia`, `mainnet`: fork ids over block numbers and times (`elnet::networks`, written by `crates/elnet/vectors/ethereum.py`), eth/69 to eth/71 with snap/1 and snap/2 on one connection, discv5 and discv4 on one UDP port. A node found by either is dialed only when the `eth` entry of its record names our fork. Agent string `sidewinder`.
- The engine keeps, per peer, a reply size learned from its answers (16 KiB to 2 MiB asked) and a speed. A peer that answers a lie (a range that does not prove, a code or a list or a header with another hash) is dropped and banned, and its range is asked again elsewhere; nothing it sent was stored. A peer that is late three times, empty twelve times or eight times slower than the median is dropped unless three or fewer are left.
- Limits asked of a peer: 2 MiB a reply, 256 codes, 64 lists, 1,024 headers, 128 bodies or receipts.

## Serving

The other side: `tools/node/serve.rs` answers `GetAccountRange`, `GetStorageRanges`, `GetByteCodes` and the access lists of snap/2 (`follow::ranges`, `follow::TailReader`). The budgets are in [NET.md](NET.md).

- Which states. A request names a state root. The node knows the roots of its last 192 blocks from their headers. The head's state is always served. An older one is served when the proof history (`--proof-history-gb`, 1 GB from `./sidewinder run` unless told otherwise) still holds that block under the same hash; it keeps, for every block, the trie nodes' hashes that the block replaced, and the state history keeps the values. Any other root gets the empty answer: one that is too old, one of a block that a reorganisation left, one that never was. The window begins where the node was started with the option.
- Leaves. The store is read through the reader that JSON-RPC uses: the pages of the last checkpoint plus the changes of the blocks since, so a reader sees one moment and never waits for a commit or makes one wait. Accounts come in spans of the key space whose width follows how many were found; for an older state the values that later blocks replaced are laid over them.
- Proofs. The two edges of a range, from the origin and to the last key, are climbed through the cells that `rootd` keeps and finished by hashing the leaves under the lowest cell. That hashed subtree is kept, four a thread (`follow::ranges::Twigs`), and used again for as long as the cell still names its hash: a peer that walks a large storage asks under the same cell many times, and without it half of an answering thread's time went into hashing the same leaves twice an answer. An account range always carries both, also when it is the whole trie from key zero, as other clients send it and their tests expect it. A storage that is whole from key zero has no proof. An empty range still proves that nothing lies at or after the origin.
- One moment. The leaves are read under the view the request found, which a commit does not change. The store's version is read before and after. If no block was committed meanwhile the answer goes out as built. If one was, the proof is built under a new view of the same root, and the whole answer goes through `snap::range::Verifier` before it leaves the node, as the peer will do; one that does not prove is built again, six times at most with waits that double from 1 ms to 32 ms, then the request gets the empty answer. The wait is worth it: after one empty answer geth sets the peer aside until its next pivot, and our own engine gives up the storage it was fetching. So a long answer is not lost to a chain that commits faster than it can be built. Without a proof history every answer is checked that way.
- Size. Up to the bytes the request allows and 2 MiB; a storage that does not fit ends the answer with its proof, and the storages before it are whole. Ranges are sent as stored bytes in snappy's literal form: hashes do not compress (7% smaller at a twentieth of the speed), bodies and receipts do.
- `GetByteCodes`: a code is read by its hash and hashed again before it is sent; the hash of no code at all is answered with an empty item without a read.
- `GetTrieNodes` is answered empty.

## Files while a sync runs

| File | Holds |
|---|---|
| `PREFIX.pages`, `.code` | the store: final pages written once, appended in the order they arrive |
| `PREFIX.sync` | the manifest: one checksummed record per plan, sealed shard, large contract and finished part, each after the runs of pages (page number, place in the file, count) written since the last one |
| `PREFIX.cells` | the cells of sealed shards and finished parts |
| `PREFIX.chain` | headers and lists from the first pivot on |
| `PREFIX.blocks` | the last blocks: number, hash, three lengths, header, body, receipts |

A kill costs the shards and parts not yet sealed; the next start reads the manifest, lays the recorded runs back into the page table and goes on (`import::Shared::open`). The table itself (`.tab0`, `.gen0`, `.meta`) and the index of the code file (`.cidx`) are written once, by `finish`; the codes are appended to `.code` as coil's records without coil's table in memory. A kill during replay, or after the root was proved and before the last checkpoint, costs a scan of the accounts. The store layout is the one `coil` has: a contract fetched in parts gets an extent sized from an estimate and `finish` writes its true byte count into the locator, on a new copy of the account's page.

## Tool

```
tool_snapsync --network hoodi|sepolia|mainnet --store PREFIX [--hash TRUSTED_BLOCK_HASH] [--blocks 8192] [--keep]
tool_snapsync --store PREFIX --check STATE_ROOT
```

Without `--hash` the first pivot is the head most peers announce, which is good for a measurement and not for a node: a node feeds confirmed heads. Lines: `P` progress, `T` every 5 s, `D` a dropped peer and why, `S` the summary with a table of where the time went, `X` why connections ended, by client. `T` lines end with the resident memory, the leaves held back for storage still on its way, and the codes known and not yet fetched. `--check` scans the whole store, hashes every trie and compares the root. `P memory` lines give the resident memory after each step of the last phase. `--pool-gb` and `--arena-gb` bound the memory of the store and of the root state in the last phase; a storage trie that finds no room in the arena is hashed from the store when a block touches it.

## Measured

Public networks, 2026-12-25, 8 proving threads and 4 store threads, run as a background job under a memory limit of 8 GB, so the times are upper bounds. Hoodi is one run without a stop. Sepolia was stopped five times (the memory limit, before the two fixes below, and other jobs of the machine) and went on from its manifest each time; its last phase is from the last start.

| | Hoodi | Sepolia |
|---|---|---|
| accounts, slots, codes | 57.9 M, 283.6 M, 5.08 M | about 167 M, about 1.1 G, 21.3 M |
| bytes in | 15.2 GB | about 81 GB |
| peers that served | 3 to 5 | 8 to 11 |
| leaves a second, average | 482,000 | 507,000 |
| ranges, codes and lists | 708 s | about 2,860 s |
| of that: waiting for answers | 693 s | |
| proving, summed over threads | 235 s | |
| storing, summed over threads | 352 s | |
| locators, page table, code index | 17.1 s | 57.0 s |
| opening the store | 6.0 s | 7.6 s |
| cells into the root state | 18.9 s for 25.5 M | 127.8 s for 55.7 M |
| lists through the store | 0.2 s for 55 | 52.6 s for 748 |
| checkpoint, root state saved | 1.4 s | 8.2 s |
| to a proved root | 755 s | |
| last blocks | 8,247, 117 MB | 8,940, 2.4 GB |
| store: pages, codes | 26 GB, 4.9 GB | 104 GB, 49 GB |
| most memory | 3.4 GB, in the last phase | 4.6 GB in the last phase; a whole fetch was not measured with the present code |

An earlier Hoodi run took 570 s to a proved root with the same counts; the time is what the peers give. In both networks the state root of the last pivot was equal to the header's and to what a public RPC answers for that block.

Two things the Sepolia run found. The table of coil's code store, which the first version wrote codes through, needs 3.2 GB for 21 M codes; codes are now appended as records and indexed once at the end. And a sync started again with every range already stored ended at its first pivot, with ranges of later pivots in the store and no lists applied; the root was not compared then. Now the manifest's newest pivot must be reached and `replay` always compares.

Serving, measured (the rows of [NET.md](NET.md)): every answer of the checks proves, 11,022 of them through `snap::range::Verifier` and 416 again in Python; a second node of ours syncs from the first alone in 37 to 74 s while the first is killed and started again; one thread builds account ranges at 61 MB/s from warm pages, which is 0.5 Gbit/s and not the 10 Gbit/s that framing alone would allow: the time goes into reading leaves out of the pages and hashing the two edges. The block times of the node do not move with four peers that take all they are given.

## Open

- Serving: an answer is copied once into its frame; pages do not go to the socket as they are. The state of a block older than 192, or older than the node's start, is not served.
- That the cells of several replies are joined right (`Stream::absorb`), and that an honest reply with a proof is always accepted, are tested, not proved.
- A reorganisation across a used pivot is a fault, not healed.
- A list that changes storage of an account the store lacks, without changing the account, is refused by `rootd` (`OrphanStorage`); it cannot happen while accounts cannot disappear.
- A storage trie that spans several replies and is not fetched in parts is hashed twice, once for the proofs and once for its cells.
- Page numbers and places in the file granted to a shard that was not sealed before a kill are not reused.
- Memory grows with the number of codes: the engine keeps about 50 bytes per distinct code hash, and the manifest lists every stored hash.
- The tool takes its pivots from what most peers announce. A node gives it confirmed heads.
