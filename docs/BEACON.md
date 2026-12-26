# The beacon chain, seen as a light client

How sidewinder learns the head and the final block of Ethereum mainnet, Sepolia and Hoodi, and how it gets blobs, without another program. The code is in three places:

- `crates/beacon`: the rules, without any input or output. SSZ containers of Altair to Gloas, the light client of consensus-specs, the check of a sync committee's signature, fork digests, custody of data columns, blobs from columns. The preset is a parameter, so the test vectors of the minimal preset run on the same code.
- `crates/lightclient`: the service. It finds peers, asks and answers them, and hands out heads and blobs.
- `crates/clnet`: what the network code of Base and of Ethereum have in common (`swarm.rs`, `connection.rs`, `reactor.rs`) and Base's node on top of it (`node.rs`).

`tools/beacon` has the driver.

## What one has to trust

The service starts from the root of a finalized beacon block, the checkpoint. Everything after it is checked against that root.

- **Two thirds of a sync committee.** A committee has 512 validators, drawn at random from all, and sits for 256 epochs (27 hours 18 minutes). If two thirds of one, 342, sign together against the rules, they can make this node believe any head, any final block and any next committee, and with the next committee everything that follows. **Nothing is taken from a validator for such a signature: the protocol punishes double votes, not this.** The node executes the blocks itself, so a false head must still be a valid block with a valid state; it cannot create money out of nothing. It can be a chain that nobody else follows.
- **The checkpoint.** It must come from somebody one trusts. A checkpoint from long ago is weak: those who sat in its committee may have left since and have nothing to lose. consensus-specs calls the time after which this matters the weak subjectivity period; with 33 million ETH at stake it is about 1,566 epochs, 7 days. Other nodes keep what a light client needs to start (`light_client_bootstrap`) only for blocks in the first slot of an epoch, and when that slot was empty the finalized root names an earlier block that nobody has it for. The client then asks for the block itself, which must hash to the root, and goes on with its parent, until it reaches a block that starts an epoch: a root vouches for all its ancestors (`Follower::step_back`). `Note::NoBootstrap` says that nothing came for two minutes. **A checkpoint is good for 1,024 epochs, 4 days and 13 hours, after its block.** The service warns when it starts from an older one (`Note::StaleCheckpoint`), and a program that has a checkpoint built in must ask its user for a newer one from then on. Once it follows the chain, the age of the checkpoint does not matter any more.
- **Two checkpoints are better than one.** With several, each is followed on its own, and nothing is handed out before all have led to the present. If they lead to different chains, the service stops.
- **What the head says.** A confirmed head can be reorganized. Only a final block is final.
- **Until Gloas** the execution block of a light client header is the one inside the beacon block. **From Gloas on it is the block that the beacon block builds on**, because the payload of a slot is published after the block. The beacon block names the hash of the payload to come. If that payload has arrived and the beacon block is confirmed, the service hands it out too, as `Revealed`: two thirds have signed for its hash, but not yet for its having come in time. If the validators find that it came late, the next block builds on the one before it, and the head goes back by one block. A consensus client that shows the newest payload has the same uncertainty.

## When the updates contradict each other

- Two blocks for the same slot, both signed by two thirds; two final blocks for one slot; two committees for one period: a third of the committee has signed both, or two checkpoints belong to different chains. The service does not choose. It reports `Note::Contradiction` with both roots, gives out no head and no final block any more, and stays that way until it is started again with a checkpoint that somebody has looked at. A message only counts as a contradiction when its signature and its proofs hold, so a single peer cannot cause this.
- Peers say in their Status which block they hold final. When peers in at least three networks (the first two bytes of the address), and more networks than agree, name another block than ours for the same epoch, the service reports `Note::Disputed` and gives out nothing until that ends.
- An update that is signed by less than two thirds is ignored, always. consensus-specs lets a client that has waited a whole period take the best such update; `Store::force` does it for the test vectors, the service never calls it. If the chain has no two thirds, the head stands still.
- An update signed for a slot in the future is refused, and so is a contribution. 500 ms are allowed for clocks that differ.

## Heads

Five sources, all through the same check:

1. `sync_committee_0` to `sync_committee_3`: the votes of the committee's members, one by one, as each sends its own when it has seen the block. `roll.rs` adds the signatures up, and with two thirds of the committee it makes the same update that the next block would carry. So a block is confirmed about 3 seconds after its slot began.
   - A vote names its validator by number, but a light client knows the members only by their keys. The signature shows which key it belongs to: it fits exactly one key of the committee. That takes two pairings for each member, once in 27 hours. From then on a vote costs one addition.
   - The sum is checked, not each vote. If the sum is wrong, each vote is checked alone, the false ones are left out, and whoever sent one gets a strike. All later votes for that block are then checked one by one.
   - Peers that carry these topics (`syncnets` in their record) are dialled first, until there are five for each of the four. On a network with few of them this can take long. Until then the next source confirms the blocks.
2. `sync_committee_contribution_and_proof`: the same votes, collected for the next proposer. The committee is split into four parts, and each contribution carries the joint signature of some members of one part. `votes.rs` checks each against the keys of its part, keeps the one with the most signers per part, and makes the update as soon as the four together reach two thirds. Contributions are sent 8 seconds after the slot began, from Gloas on 6 seconds.
3. The gossip topics `light_client_finality_update` and `light_client_optimistic_update`.
4. `beacon_block`: each block carries the committee's signature over its parent. Header, state root and signature are in the two blocks, so no light client server is needed.
5. Requests, when nothing newer came for two slots.

With `payloads`, the execution block is handed out as soon as it arrives (from `beacon_block`, since Gloas from `execution_payload`), before anybody confirmed it. It is rebuilt as an execution header and body, and only passed on if the header has the hash that the payload names.

## Blobs

Since Fulu a blob is cut into 128 columns. A node keeps the columns of as many groups as its `cgc` says (`custody_group_count`), and which ones follow from its node id. Any 64 columns give the blob back.

- Peers with 64 columns or more are dialled first. A job asks up to four of them for 64 columns together, or, if there are none, as many small ones as it takes.
- The commitments must belong to the block: until Fulu by the proof that each column carries, since Gloas from the block itself.
- The columns are put together (recovered with an FFT if the first 64 are not all there) and each blob is committed to again. Only if that commitment is wrong are the cell proofs of each column checked, to find out who lied. That peer is dropped, and its columns are asked for elsewhere: a second try, not more.
- A peer that has not answered after five seconds is passed over. After 20 seconds the job fails and says how many columns it held.

Nodes delete columns after 4,096 epochs, 18 days.

## The network

| Layer | |
|---|---|
| discovery | discv5; `eth2` (fork digest and next fork), `nfd`, `cgc` in the record; peers with another digest are not dialled; ten searches a second while fewer than half of the wanted peers are connected, then two, then one a minute |
| transport | TCP, noise, yamux. **No QUIC**: peers that offer only QUIC are not reached |
| requests | `status` 1 and 2, `metadata` 1 to 3, `ping`, `goodbye`, `light_client_bootstrap`, `light_client_updates_by_range`, `light_client_finality_update`, `light_client_optimistic_update`, `data_column_sidecars_by_root`, `beacon_blocks_by_root`; SSZ in snappy frames |
| answers | `status`, `metadata`, `ping`, `goodbye`. Requests for blocks and columns get "resource unavailable" (3): this node keeps none and says so, with `cgc` 0 and an earliest slot of now. consensus-specs allows a node to refuse peers with a `cgc` below 4, and Lighthouse does so about 20 seconds after connecting (goodbye 3). Such peers are left alone for an hour |
| gossip | mesh 8 (6 to 12), heartbeat 700 ms. Light client updates are passed on once they have been checked. **Blocks, payloads, votes and contributions are not passed on**: this node does not have the state it takes to check them (for a contribution, whether its sender was drawn to collect), or has not checked them alone (votes), and passing on what it cannot vouch for would get it banned |

A peer may make 30 requests in ten seconds. Three wrong answers end the connection, one wrong cell does so at once.

## Measured

2026-12-25, 15 minutes on all three networks at once, public internet, no inbound port, compared afterwards with a public beacon node:

| | mainnet (Fulu) | Sepolia (Gloas) | Hoodi (Gloas) |
|---|---|---|---|
| heads that agree | 77 of 77 | 67 of 67 | 71 of 71 |
| slots with a block, but without a head here | 0 | 0 | 1, the second of the run |
| heads confirmed by single votes / by contributions / otherwise | 74 / 1 / 2 | 0 / 64 / 3 | 66 / 4 / 1 |
| head after the start of its slot, p10 / p50 / p90 | 2.35 / 2.97 / 4.17 s | 6.09 / 6.13 / 7.23 s | 2.54 / 3.11 / 4.63 s |
| payloads of the slot itself that agree, and that the next block built on | | 66 of 66 | 70 of 70 |
| such a payload after the start of its slot, p50 / p90 | | 6.13 / 6.91 s | 3.14 / 4.63 s |
| peers at the end | 25 | 7 | 21 |

- The slowest ones, up to 25 s, are the first of each run, when no peer had sent anything yet.
- On Sepolia no peer that carried single votes let this node in. Few do: 37 of the 547 nodes that can be dialled there name `syncnets` in their record, 173 of 717 on Hoodi and 809 of 8,430 on mainnet, and most of them have no seat left. In a shorter run on the same day one did, and the votes of two thirds were there after 3.2 seconds.
- With contributions alone, in 15 minutes earlier that day: p50 8.12 s on mainnet, 6.13 s on Sepolia, 6.15 s on Hoodi, 212 of 212 heads agreed and no slot was without one.

The day before, without contributions, two checkpoints (the newest one, and one 300 epochs older), 30 minutes on each network. Every head and final block was compared afterwards with a beacon node: our own for mainnet, a public API for the others.

| | mainnet | Sepolia | Hoodi |
|---|---|---|---|
| heads that agree | 151 of 151 | 110 of 110 | 137 of 137 |
| final blocks that agree | 6 of 6 | 5 of 5 | 5 of 5 |
| slots with a block, but without a head here | 0 | 0 | 0 |
| head after the start of its slot, p50 / p90 | 14.1 s / 15.4 s | 12.4 s / 13.2 s | 13.2 s / 14.3 s |
| time from the start to the first head | 8 s | 413 s | 81 s |
| peers, p50 | 23 | 9 | 14 |

- Without contributions a head cannot come much sooner than 12 seconds after its slot began: the signatures over a block are in the block after it. Since Gloas it was 24 seconds for the payload of the slot.
- The start can take minutes where peers are few. In this Sepolia run 2 to 7 peers were connected at a time, and about 35 refused `light_client_bootstrap` or did not answer before both bootstraps were there; two shorter runs took 35 and 206 seconds. Once it follows the chain this does not matter any more.
- A node writes the records of up to 64 beacon peers to `beacon-peers` in its directory once a minute, those with all columns first, and dials them first at the next start. Time from the start of a Base node to its first L1 block with it, on mainnet, four tries each: 3.3 to 5.4 s; without the file 12.9 to 17.2 s.
- In a shorter run one mainnet slot, 15946400, had no head. 282 of 512 had signed it, less than two thirds; the next slot confirmed both.

Blobs of 300 consecutive mainnet blocks that carried any, 2,049 blobs, one block after the other, twice. All are the same, byte for byte, as `/eth/v1/beacon/blobs/{slot}` of a beacon node:

| | first run | second run |
|---|---|---|
| blocks whose 64 columns were found | 300 of 300 | 300 of 300 |
| time for a block, p50 / p90 / longest | 0.9 / 1.6 / 3.1 s | 1.0 / 1.9 / 13.5 s |
| blocks that needed 4 peers or fewer | 284 | 290 |
| most peers for one block | 10 | 8 |
| blocks recovered from other columns than the first 64 | 93 | 20 |
| requests refused | 3 | 4 |
| wrong cells | 0 | 0 |

A walk of the DHT over ten minutes found this many nodes that can be dialled, by the custody count in their record:

| | nodes | all 128 columns | 64 or more |
|---|---|---|---|
| mainnet | 8,762 | 1,695 | 2,197 |
| Sepolia | 604 | 235 | 312 |
| Hoodi | 746 | 344 | 387 |

## Tools

- `tools/beacon/run.py census`: walks the DHT and counts what peers offer.
- `tools/beacon/run.py follow --network mainnet --checkpoint ROOT[,ROOT] --seconds N [--peers N] [--no-payloads] [--blobs LIST --blob-out DIR]`: follows a chain and prints each head (`H`), the payload of a head's own slot (`R`), final block (`F`), payload (`P`), note (`N`) and blob job (`B`).
- `tools/beacon/run.py vectors --root DIR [--only KIND]`: runs the consensus-spec vectors and counts them by kind, with those that do not apply and why.
- `tools/beacon/compare.py --api URL heads LOG`, `pick LIST`, `blobs LIST DIR`: compares a log, or fetched blobs, with a beacon node.
